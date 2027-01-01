//! Isolated per-session MCP state, per-device mutation serialization, and lease-owner lifecycle.
//!
//! Ensures concurrent MCP sessions (HTTP `Mcp-Session-Id` clients or named stdio sessions)
//! never share `device_id` / `bundle_id` defaults, `last_snapshots` diff baselines, session
//! recordings (`record_path`), opt-in trajectory collectors, or fencing tokens.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use iosmux_core::lease::LeaseHeartbeatGuard;
use iosmux_core::{AxSnapshot, LeaseManager, TrajectoryCollector, TrajectoryConfig};
use serde::Serialize;
use serde_json::Value;
use tokio::sync::{Mutex, Notify};

/// Canonical default session ID used by un-scoped stdio MCP calls.
pub const DEFAULT_SESSION_ID: &str = "default";

/// Maximum consecutive unchanged AX/screenshot short-circuits before forcing a full refresh
/// (guards against LLM context compaction dropping earlier screen baselines).
pub const MAX_CONSECUTIVE_UNCHANGED_SHORT_CIRCUITS: usize = 3;

/// Maximum wall-clock age of an unchanged AX/screenshot baseline before forcing a full refresh.
pub const UNCHANGED_SHORT_CIRCUIT_TTL: Duration = Duration::from_secs(300);

/// Cached inline screenshot metadata for session-scoped SHA-256 pixel deduplication.
#[derive(Debug, Clone)]
pub struct CachedScreenshot {
    pub sha256: String,
    pub id: String,
    pub width: u32,
    pub height: u32,
    pub params_sig: String,
    pub unchanged_streak: usize,
    pub captured_at: Instant,
}

/// Maximum concurrent active MCP sessions permitted in the HTTP transport.
pub const MAX_SESSIONS: usize = 256;

/// Upper bound on retained per-session forced-teardown generation counters.
const MAX_FORCED_TEARDOWN_ENTRIES: usize = 1024;

/// Prune unused per-device mutation locks once the map reaches this size.
const DEVICE_LOCKS_PRUNE_THRESHOLD: usize = 64;

/// Bounded wait window for in-flight JSON-RPC requests to drain before `release_session`
/// tears down heartbeats, releases leases, and checks in ephemeral clones.
pub const DEFAULT_SESSION_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

static FALLBACK_ID_SEQ: AtomicU64 = AtomicU64::new(1);

/// Validate and normalize a caller-provided session identifier.
///
/// Rejects empty strings, whitespace, ASCII control characters, and path separators so
/// session IDs are safe in HTTP headers, lease owner tags, and remote staging paths.
pub fn sanitize_session_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return None;
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '\\' | '\0'))
    {
        return None;
    }
    Some(trimmed.to_string())
}

/// Generate a cryptographically-random 128-bit lowercase hex `Mcp-Session-Id`.
pub fn generate_session_id() -> String {
    let mut bytes = [0u8; 16];
    let filled = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .is_ok();
    if !filled {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = FALLBACK_ID_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = u64::from(std::process::id());
        let mut s1 = (nanos as u64) ^ pid.rotate_left(17) ^ seq.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut s2 = ((nanos >> 64) as u64)
            ^ (bytes.as_ptr() as usize as u64)
            ^ seq.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        // SplitMix64 mixing fallback
        for state in [&mut s1, &mut s2] {
            *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            *state = (*state ^ (*state >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            *state = (*state ^ (*state >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            *state ^= *state >> 31;
        }
        bytes[..8].copy_from_slice(&s1.to_be_bytes());
        bytes[8..].copy_from_slice(&s2.to_be_bytes());
    }
    let mut hex = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

/// Derive a session-scoped lease owner identifier compatible with `LeaseManager`'s structured
/// PID + legacy `iosmux-mcp:<pid>[:<tag>]` dead-PID parser.
///
/// Non-default session IDs are hashed with SHA-256 (`s-<hash16>`) so raw bearer `Mcp-Session-Id`
/// headers are never exposed through `lease_list` or lease files:
/// - If `IOSMUX_LEASE_OWNER` is set and non-empty: uses `<owner>` for the default session and
///   `<owner>:s-<hash16>` for non-default sessions.
/// - Otherwise: returns `iosmux-mcp:<pid>:default` for the default session and
///   `iosmux-mcp:<pid>:s-<hash16>` for non-default sessions.
pub fn session_lease_owner(session_id: &str) -> String {
    let env_val = std::env::var("IOSMUX_LEASE_OWNER").ok();
    session_lease_owner_with_env(session_id, env_val.as_deref())
}

/// Deterministic helper for testing `session_lease_owner` without mutating process env vars.
pub fn session_lease_owner_with_env(session_id: &str, env_owner: Option<&str>) -> String {
    let sid = sanitize_session_id(session_id).unwrap_or_else(|| DEFAULT_SESSION_ID.to_string());
    if sid == DEFAULT_SESSION_ID {
        if let Some(base) = env_owner.map(str::trim).filter(|s| !s.is_empty()) {
            return base.to_string();
        }
        return format!("iosmux-mcp:{}:{DEFAULT_SESSION_ID}", std::process::id());
    }
    let digest = iosmux_core::sha256_hex(sid.as_bytes());
    let short = &digest[..16.min(digest.len())];
    if let Some(base) = env_owner.map(str::trim).filter(|s| !s.is_empty()) {
        return format!("{base}:s-{short}");
    }
    format!("iosmux-mcp:{}:s-{short}", std::process::id())
}

/// Derive a filesystem-safe, collision-free, hash-only trajectory subdirectory name for a
/// `session_id` (`session-default` for `default`; `session-s-<sha256_16>` for non-default
/// sessions), matching [`session_lease_owner`] so raw bearer `Mcp-Session-Id` values are never
/// embedded in directory names on disk and distinct IDs such as `a:b` and `a?b` never collide.
pub fn trajectory_dir_name_for_session(session_id: &str) -> String {
    let sid = sanitize_session_id(session_id).unwrap_or_else(|| DEFAULT_SESSION_ID.to_string());
    if sid == DEFAULT_SESSION_ID {
        return format!("session-{DEFAULT_SESSION_ID}");
    }
    let digest = iosmux_core::sha256_hex(sid.as_bytes());
    let short = &digest[..16.min(digest.len())];
    format!("session-s-{short}")
}

/// Fully isolated mutable state belonging to a single MCP session.
pub struct SessionState {
    pub session_id: String,
    /// Generation-scoped lease owner string for this session instance.
    ///
    /// Matches [`session_lease_owner`] for clean sessions, and appends `:g<n>` whenever a prior
    /// generation sharing `session_id` was forcefully torn down with live in-flight requests so
    /// orphaned tasks from generation `S1` can never share, hijack, or revoke replacement
    /// generation `S2`'s leases even in a zero-gap concurrent race.
    pub lease_owner: String,
    pub device_id: Option<String>,
    pub bundle_id: Option<String>,
    /// Per-device AX diff baseline strictly scoped to `(session_id, device_id)`.
    pub last_snapshots: HashMap<String, AxSnapshot>,
    /// Per-device consecutive unchanged AX short-circuit counter & baseline timestamp
    /// (caps consecutive short-circuits at `MAX_CONSECUTIVE_UNCHANGED_SHORT_CIRCUITS` and TTL).
    pub ax_unchanged_streak: HashMap<String, (usize, Instant)>,
    /// Per-device SHA-256 screenshot deduplication cache scoped to `(session_id, device_id)`.
    pub last_screenshots: HashMap<String, CachedScreenshot>,
    /// Per-device AX rev for which an inline image has already been delivered in this session
    /// (prevents AX short-circuit from withholding the first image on a rev or empty AX tree).
    pub last_image_revs: HashMap<String, String>,
    /// Monotonic per-session observation counter for `obs_<n>_<rev>` IDs.
    pub next_observation_seq: u64,
    /// Most recent observation ID per `device_id` (`device_id -> observation_id`).
    pub last_observation_ids: HashMap<String, String>,
    /// Optional per-session dynamic MCP tool-group override (bounded by any server static allowlist).
    pub dynamic_tool_groups: Option<Vec<String>>,
    /// Optional per-session action recording JSONL path.
    pub record_path: Option<PathBuf>,
    /// Per-session file-append lock for `record_path`.
    pub record_lock: Arc<Mutex<()>>,
    /// Per-session opt-in trajectory collector.
    pub trajectory: TrajectoryCollector,
    pub trajectory_enabled: bool,
    pub created_at: Instant,
    pub last_active_at: Instant,
    /// Monotonic lease fencing tokens currently held by this session (`device_id -> token`).
    pub fencing_tokens: HashMap<String, u64>,
    /// Active progress-gated lease heartbeat guards for in-flight long-running tool calls.
    pub active_heartbeat_guards: HashMap<String, Arc<LeaseHeartbeatGuard>>,
    /// Devices leased by this session during its lifetime (ensures cleanup on release).
    pub leased_devices: HashSet<String>,
    /// Ephemeral simulator clones `(host_name, clone_udid)` checked out by this session.
    pub ephemeral_clones: Vec<(String, String)>,
    /// Whether this session is eligible for HTTP idle-timeout eviction.
    pub idle_evictable: bool,
    /// Number of JSON-RPC requests currently executing inside this session.
    pub in_flight_requests: usize,
    /// Monotonic flag set when `release_session` / eviction begins closing this session.
    pub closing: bool,
    /// Monotonic flag set once drain finishes (or times out) and teardown finalizes heartbeats,
    /// trajectory, and leases — rejecting any late recording from orphaned requests during
    /// asynchronous cleanup before the session entry is removed from the registry.
    pub finalized: bool,
    /// Negotiated MCP protocol version for this session (`"2025-11-25"` by default, or
    /// `"2026-07-28"` when negotiated via `initialize` or stateless 2026-07-28 requests).
    pub protocol_version: String,
    /// Client capabilities declared during `initialize` or via `_meta`.
    pub client_capabilities: Option<Value>,
    /// Requested MCP log level (RFC 5424 severity), when set.
    pub log_level: Option<String>,
    /// Whether this session is an ephemeral per-request stateless HTTP session that tears down
    /// immediately once its request (or spawned task) finishes.
    pub ephemeral_stateless: bool,
    /// Runtime-collected secret values (e.g. `secret: true` inputs or values sent to `is_secure`
    /// AX fields) scrubbed from trajectory logs, session recordings, and error messages.
    pub runtime_secrets: Vec<String>,
    /// Signaled whenever `in_flight_requests` drops so `release_session` drains cleanly.
    pub drain_notify: Arc<Notify>,
}

impl SessionState {
    pub fn new(session_id: String, trajectory: TrajectoryCollector, idle_evictable: bool) -> Self {
        let lease_owner = session_lease_owner(&session_id);
        Self::new_with_owner(session_id, lease_owner, trajectory, idle_evictable)
    }

    pub fn new_with_owner(
        session_id: String,
        lease_owner: String,
        trajectory: TrajectoryCollector,
        idle_evictable: bool,
    ) -> Self {
        let now = Instant::now();
        let trajectory_enabled = trajectory.is_enabled();
        Self {
            session_id,
            lease_owner,
            device_id: None,
            bundle_id: None,
            last_snapshots: HashMap::new(),
            ax_unchanged_streak: HashMap::new(),
            last_screenshots: HashMap::new(),
            last_image_revs: HashMap::new(),
            next_observation_seq: 1,
            last_observation_ids: HashMap::new(),
            dynamic_tool_groups: None,
            record_path: None,
            record_lock: Arc::new(Mutex::new(())),
            trajectory,
            trajectory_enabled,
            created_at: now,
            last_active_at: now,
            fencing_tokens: HashMap::new(),
            active_heartbeat_guards: HashMap::new(),
            leased_devices: HashSet::new(),
            ephemeral_clones: Vec::new(),
            idle_evictable,
            in_flight_requests: 0,
            closing: false,
            finalized: false,
            protocol_version: crate::server::MCP_PROTOCOL_VERSION_2025_11_25.to_string(),
            client_capabilities: None,
            log_level: None,
            ephemeral_stateless: false,
            runtime_secrets: Vec::new(),
            drain_notify: Arc::new(Notify::new()),
        }
    }

    pub fn remember_secret(&mut self, secret: &str) {
        if secret.is_empty() {
            return;
        }
        if !self.runtime_secrets.iter().any(|s| s == secret) {
            if self.runtime_secrets.len() >= 128 {
                self.runtime_secrets.remove(0);
            }
            self.runtime_secrets.push(secret.to_string());
        }
    }

    pub fn touch(&mut self) {
        self.last_active_at = Instant::now();
    }

    pub fn issue_observation_id(&mut self, device_id: &str, rev: &str) -> String {
        let seq = self.next_observation_seq;
        self.next_observation_seq += 1;
        let short_rev: String = rev.chars().take(12).collect();
        let obs_id = if short_rev.is_empty() {
            format!("obs_{seq}")
        } else {
            format!("obs_{seq}_{short_rev}")
        };
        self.last_observation_ids
            .insert(device_id.to_string(), obs_id.clone());
        obs_id
    }

    pub fn fencing_token(&self, device_id: &str) -> Option<u64> {
        self.fencing_tokens.get(device_id).copied()
    }

    pub fn record_lease(&mut self, device_id: impl Into<String>, fencing_token: u64) {
        let dev = device_id.into();
        self.fencing_tokens.insert(dev.clone(), fencing_token);
        self.leased_devices.insert(dev);
    }

    /// Clear a stale fencing token (and stop any stale heartbeat guard) after a fencing
    /// failure so the failing call catches stale state once without trapping the session.
    pub fn clear_fencing_token(&mut self, device_id: &str) {
        self.fencing_tokens.remove(device_id);
        if let Some(hb) = self.active_heartbeat_guards.remove(device_id) {
            hb.stop();
        }
    }

    pub fn clear_lease(&mut self, device_id: &str) {
        self.fencing_tokens.remove(device_id);
        self.leased_devices.remove(device_id);
        if let Some(hb) = self.active_heartbeat_guards.remove(device_id) {
            hb.stop();
        }
    }

    pub fn record_ephemeral_clone(
        &mut self,
        host_name: impl Into<String>,
        clone_udid: impl Into<String>,
    ) {
        let host = host_name.into();
        let udid = clone_udid.into();
        if !self
            .ephemeral_clones
            .iter()
            .any(|(h, u)| h == &host && u == &udid)
        {
            self.ephemeral_clones.push((host, udid));
        }
    }

    pub fn remove_ephemeral_clone(&mut self, host_name: &str, clone_udid: &str) {
        self.ephemeral_clones
            .retain(|(h, u)| !(h == host_name && u == clone_udid));
    }

    pub fn register_heartbeat(
        &mut self,
        device_id: impl Into<String>,
        guard: Arc<LeaseHeartbeatGuard>,
    ) {
        let dev = device_id.into();
        if let Some(prev) = self.active_heartbeat_guards.insert(dev, guard) {
            prev.stop();
        }
    }

    pub fn pulse_heartbeat(&self, device_id: &str) -> bool {
        if let Some(hb) = self.active_heartbeat_guards.get(device_id) {
            if hb.is_stopped() {
                return false;
            }
            hb.pulse();
            true
        } else {
            false
        }
    }

    pub fn is_heartbeat_stopped(&self, device_id: &str) -> bool {
        self.active_heartbeat_guards
            .get(device_id)
            .is_some_and(|hb| hb.is_stopped())
    }

    pub fn clear_heartbeat(
        &mut self,
        device_id: &str,
        expected: Option<&Arc<LeaseHeartbeatGuard>>,
    ) {
        let should_remove = match (self.active_heartbeat_guards.get(device_id), expected) {
            (Some(current), Some(exp)) => Arc::ptr_eq(current, exp),
            (Some(_), None) => true,
            (None, _) => false,
        };
        if should_remove && let Some(hb) = self.active_heartbeat_guards.remove(device_id) {
            hb.stop();
        }
    }

    pub fn stop_all_heartbeats(&mut self) {
        for (_, hb) in self.active_heartbeat_guards.drain() {
            hb.stop();
        }
    }
}

/// RAII guard tracking one active in-flight JSON-RPC request inside a [`SessionState`].
///
/// Prevents idle eviction and `DELETE /mcp` / `release_session` from tearing down heartbeats
/// or revoking leases while a mutation is still executing.
pub struct SessionRequestGuard {
    state: Arc<Mutex<SessionState>>,
    active: bool,
}

impl SessionRequestGuard {
    /// Clone the exact `SessionState` `Arc` entered by this request so downstream handlers
    /// enforce session generation identity (`Arc::ptr_eq`) even if a named session is torn down
    /// after a drain timeout and recreated with the same ID.
    pub fn state_arc(&self) -> Arc<Mutex<SessionState>> {
        Arc::clone(&self.state)
    }

    /// Deterministically decrement `in_flight_requests`, refresh `last_active_at`, and notify
    /// any waiting `release_session` drainer before returning.
    pub async fn finish(mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        let notify = {
            let mut st = self.state.lock().await;
            st.in_flight_requests = st.in_flight_requests.saturating_sub(1);
            st.touch();
            Arc::clone(&st.drain_notify)
        };
        notify.notify_waiters();
    }
}

impl Drop for SessionRequestGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        if let Ok(mut st) = self.state.try_lock() {
            st.in_flight_requests = st.in_flight_requests.saturating_sub(1);
            st.touch();
            let notify = Arc::clone(&st.drain_notify);
            drop(st);
            notify.notify_waiters();
        } else {
            let state = Arc::clone(&self.state);
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    let notify = {
                        let mut st = state.lock().await;
                        st.in_flight_requests = st.in_flight_requests.saturating_sub(1);
                        st.touch();
                        Arc::clone(&st.drain_notify)
                    };
                    notify.notify_waiters();
                });
            }
        }
    }
}

/// Summary returned when an MCP session is explicitly closed or evicted for idleness.
#[derive(Debug, Clone, Serialize)]
pub struct SessionReleaseReport {
    pub session_id: String,
    pub owner: String,
    pub existed: bool,
    pub released_devices: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checked_in_ephemeral_clones: Vec<String>,
}

/// Summary of device leases released for an idle session without closing the session itself.
#[derive(Debug, Clone, Serialize)]
pub struct IdleLeaseRelease {
    pub session_id: String,
    pub owner: String,
    pub released_devices: Vec<String>,
}

tokio::task_local! {
    static REQUEST_SESSION_BINDING: (String, Arc<Mutex<SessionState>>);
}

/// Bind an active request's `(session_id, state_arc)` for the lifetime of `fut` so every
/// session lookup, lease recording, snapshot/defaults update, and post-call bookkeeping step
/// validates exact session generation identity (`Arc::ptr_eq`) and never leaks state into a
/// newly created replacement session sharing the same ID.
pub async fn scope_request_session<F>(
    session_id: String,
    state: Arc<Mutex<SessionState>>,
    fut: F,
) -> F::Output
where
    F: std::future::Future,
{
    REQUEST_SESSION_BINDING
        .scope((session_id, state), fut)
        .await
}

/// Return the bound `SessionState` `Arc` for `session_id` when running inside
/// [`scope_request_session`] for that same `session_id`.
pub fn current_bound_session_for(session_id: &str) -> Option<Arc<Mutex<SessionState>>> {
    REQUEST_SESSION_BINDING
        .try_with(|(bound_id, bound_arc)| (bound_id == session_id).then(|| Arc::clone(bound_arc)))
        .ok()
        .flatten()
}

/// Registry holding isolated per-session `SessionState` instances and per-device mutation locks.
#[derive(Clone)]
pub struct SessionRegistry {
    sessions: Arc<StdMutex<HashMap<String, Arc<Mutex<SessionState>>>>>,
    device_locks: Arc<StdMutex<HashMap<String, Arc<Mutex<()>>>>>,
    /// Counts forced teardowns (drain timeout with live orphaned requests) per `session_id`
    /// so any subsequent generation created under the same ID gets a distinct `:g<n>` lease owner.
    forced_teardown_counts: Arc<StdMutex<HashMap<String, u64>>>,
    lease_manager: LeaseManager,
    default_trajectory: Arc<StdMutex<TrajectoryCollector>>,
    trajectory_root: Arc<StdMutex<Option<TrajectoryConfig>>>,
}

/// Result of attempting to enter a session via [`SessionRegistry::try_enter_or_create_session`].
pub enum SessionEnter {
    Entered(SessionRequestGuard),
    Missing,
    Closing,
}

impl SessionRegistry {
    pub fn new(lease_manager: LeaseManager) -> Self {
        Self {
            sessions: Arc::new(StdMutex::new(HashMap::new())),
            device_locks: Arc::new(StdMutex::new(HashMap::new())),
            forced_teardown_counts: Arc::new(StdMutex::new(HashMap::new())),
            lease_manager,
            default_trajectory: Arc::new(StdMutex::new(TrajectoryCollector::disabled())),
            trajectory_root: Arc::new(StdMutex::new(None)),
        }
    }

    fn owner_for_generation(&self, sid: &str) -> String {
        let base = session_lease_owner(sid);
        let forced_gen = self
            .forced_teardown_counts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(sid)
            .copied()
            .unwrap_or(0);
        if forced_gen == 0 {
            base
        } else {
            format!("{base}:g{forced_gen}")
        }
    }

    /// Resolve the effective generation-scoped lease owner for `session_id`, honoring the
    /// current request's bound `SessionState` `Arc` when inside [`scope_request_session`].
    pub async fn lease_owner_for(&self, session_id: &str) -> String {
        let sid = sanitize_session_id(session_id).unwrap_or_else(|| DEFAULT_SESSION_ID.to_string());
        if let Some(bound) = current_bound_session_for(&sid) {
            return bound.lock().await.lease_owner.clone();
        }
        if let Some(cur) = self.get_existing_session(&sid) {
            return cur.lock().await.lease_owner.clone();
        }
        self.owner_for_generation(&sid)
    }

    pub fn lease_manager(&self) -> &LeaseManager {
        &self.lease_manager
    }

    /// Configure the opt-in trajectory collector used by the default session (and the root
    /// directory template used to spawn isolated collectors for named/HTTP sessions).
    pub fn set_default_trajectory(&self, collector: TrajectoryCollector) {
        let status = collector.status();
        let root_cfg = if status.enabled
            && let (Some(root_dir), Some(source)) = (status.root_dir, status.source)
        {
            Some(TrajectoryConfig {
                root_dir: PathBuf::from(root_dir),
                source,
            })
        } else {
            None
        };
        *self
            .default_trajectory
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = collector;
        *self
            .trajectory_root
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = root_cfg;
    }

    pub fn default_trajectory(&self) -> TrajectoryCollector {
        self.default_trajectory
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn trajectory_for_new_session(&self, session_id: &str, owner: &str) -> TrajectoryCollector {
        if session_id == DEFAULT_SESSION_ID {
            let mut def = self
                .default_trajectory
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if def.is_finished()
                && let Some(cfg) = self
                    .trajectory_root
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone()
            {
                *def = TrajectoryCollector::new(Some(cfg), "mcp", owner);
            }
            return def.clone();
        }
        let cfg_opt = self
            .trajectory_root
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(cfg) = cfg_opt else {
            return TrajectoryCollector::disabled();
        };
        let isolated_cfg = TrajectoryConfig {
            root_dir: cfg
                .root_dir
                .join(trajectory_dir_name_for_session(session_id)),
            source: cfg.source,
        };
        TrajectoryCollector::new(Some(isolated_cfg), "mcp", owner)
    }

    /// Register a brand-new isolated HTTP MCP session with a cryptographically-random ID,
    /// enforcing an upper bound of `max_sessions` active sessions.
    ///
    /// Releases `self.sessions` before creating any trajectory directories on disk.
    pub fn try_create_http_session(
        &self,
        max_sessions: usize,
    ) -> Option<(String, Arc<Mutex<SessionState>>)> {
        loop {
            let sid = {
                let guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
                if guard.len() >= max_sessions {
                    return None;
                }
                let mut candidate = generate_session_id();
                while guard.contains_key(&candidate) {
                    candidate = generate_session_id();
                }
                candidate
            };
            let owner = self.owner_for_generation(&sid);
            let traj = self.trajectory_for_new_session(&sid, &owner);
            let state = Arc::new(Mutex::new(SessionState::new_with_owner(
                sid.clone(),
                owner,
                traj.clone(),
                true,
            )));
            let mut guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            if guard.len() >= max_sessions {
                drop(guard);
                if traj.is_enabled() {
                    traj.finish("session_limit_reached");
                }
                return None;
            }
            if guard.contains_key(&sid) {
                drop(guard);
                if traj.is_enabled() {
                    traj.finish("session_id_collision");
                }
                continue;
            }
            guard.insert(sid.clone(), Arc::clone(&state));
            return Some((sid, state));
        }
    }

    /// Register a brand-new isolated HTTP MCP session with a cryptographically-random ID.
    pub fn create_http_session(&self) -> (String, Arc<Mutex<SessionState>>) {
        self.try_create_http_session(usize::MAX)
            .expect("unbounded HTTP session creation must succeed")
    }

    /// Look up an existing session or create a new isolated session on demand (used by stdio
    /// and programmatic callers).
    ///
    /// Releases `self.sessions` before creating any trajectory directories on disk.
    pub fn get_or_create_session(&self, session_id: &str) -> Arc<Mutex<SessionState>> {
        let sid = sanitize_session_id(session_id).unwrap_or_else(|| DEFAULT_SESSION_ID.to_string());
        {
            let guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = guard.get(&sid) {
                return Arc::clone(existing);
            }
        }
        let owner = self.owner_for_generation(&sid);
        let traj = self.trajectory_for_new_session(&sid, &owner);
        let state = Arc::new(Mutex::new(SessionState::new_with_owner(
            sid.clone(),
            owner,
            traj.clone(),
            false,
        )));
        let mut guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.get(&sid) {
            let existing = Arc::clone(existing);
            drop(guard);
            if sid != DEFAULT_SESSION_ID && traj.is_enabled() {
                traj.finish("session_init_race");
            }
            return existing;
        }
        guard.insert(sid, Arc::clone(&state));
        state
    }

    /// Look up a strictly pre-existing session without creating one (used by HTTP `POST`/`DELETE /mcp`).
    pub fn get_existing_session(&self, session_id: &str) -> Option<Arc<Mutex<SessionState>>> {
        let guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        guard.get(session_id).cloned()
    }

    pub fn has_session(&self, session_id: &str) -> bool {
        let guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        guard.contains_key(session_id)
    }

    /// Look up `session_id` only if it still refers to the exact session generation (`Arc`) bound
    /// to the current request (when running inside [`scope_request_session`]).
    ///
    /// Returns `None` if `session_id` is absent OR was torn down and replaced by a new session
    /// instance sharing the same ID.
    pub fn get_bound_session(&self, session_id: &str) -> Option<Arc<Mutex<SessionState>>> {
        let cur = self.get_existing_session(session_id)?;
        if let Some(bound) = current_bound_session_for(session_id)
            && !Arc::ptr_eq(&cur, &bound)
        {
            return None;
        }
        Some(cur)
    }

    /// Returns `true` iff `session_id` exists, matches the current request's bound session
    /// generation (when scoped), and is not currently closing.
    pub async fn has_active_session(&self, session_id: &str) -> bool {
        let Some(state_arc) = self.get_bound_session(session_id) else {
            return false;
        };
        !state_arc.lock().await.closing
    }

    /// Look up a pre-existing, non-closing session matching the current request's bound session
    /// generation without ever creating or resurrecting one.
    ///
    /// Returns `Err("session `<id>` is closed or expired")` if `session_id` is missing from the
    /// registry, was replaced by a newer session instance, or has already begun closing
    /// (`closing == true`).
    pub async fn require_active_session(
        &self,
        session_id: &str,
    ) -> Result<Arc<Mutex<SessionState>>, String> {
        let Some(state_arc) = self.get_bound_session(session_id) else {
            return Err(format!("session `{session_id}` is closed or expired"));
        };
        if state_arc.lock().await.closing {
            return Err(format!("session `{session_id}` is closed or expired"));
        }
        Ok(state_arc)
    }

    /// Return `true` if `session_id` has an active, non-finalized opt-in trajectory collector.
    pub async fn is_trajectory_enabled(&self, session_id: &str) -> bool {
        let Some(sess_arc) = self.get_bound_session(session_id) else {
            return false;
        };
        let guard = sess_arc.lock().await;
        !guard.finalized && guard.trajectory.is_enabled()
    }

    /// Snapshot the current `(last_observation_id, last_rev, last_screenshot_sha256)` for
    /// `(session_id, device_id)` without mutating session state.
    pub async fn current_observation_state(
        &self,
        session_id: &str,
        device_id: &str,
    ) -> (Option<String>, Option<String>, Option<String>) {
        let Some(sess_arc) = self.get_bound_session(session_id) else {
            return (None, None, None);
        };
        let guard = sess_arc.lock().await;
        if guard.closing {
            return (None, None, None);
        }
        let obs_id = guard.last_observation_ids.get(device_id).cloned();
        let rev = guard
            .last_snapshots
            .get(device_id)
            .map(|s| s.rev.clone())
            .filter(|r| !r.is_empty());
        let img_sha = guard
            .last_screenshots
            .get(device_id)
            .map(|c| c.sha256.clone());
        (obs_id, rev, img_sha)
    }

    /// Record an accessibility snapshot baseline for `device_id` ONLY if `session_id` still
    /// matches the current request's bound session generation and is not closing.
    pub async fn record_snapshot_if_active(
        &self,
        session_id: &str,
        device_id: &str,
        snap: &iosmux_core::AxSnapshot,
    ) -> Option<iosmux_core::AxSnapshot> {
        self.record_snapshot_with_observation_if_active(session_id, device_id, snap)
            .await
            .0
    }

    /// Like [`record_snapshot_if_active`], also issuing a monotonic `observation_id` for the
    /// committed snapshot so downstream trajectory steps link cleanly.
    pub async fn record_snapshot_with_observation_if_active(
        &self,
        session_id: &str,
        device_id: &str,
        snap: &iosmux_core::AxSnapshot,
    ) -> (Option<iosmux_core::AxSnapshot>, Option<String>) {
        let Some(sess_arc) = self.get_bound_session(session_id) else {
            return (None, None);
        };
        let mut guard = sess_arc.lock().await;
        if guard.closing {
            return (None, None);
        }
        guard.ax_unchanged_streak.remove(device_id);
        guard.last_image_revs.remove(device_id);
        let obs_id = guard.issue_observation_id(device_id, &snap.rev);
        let prev = guard
            .last_snapshots
            .insert(device_id.to_string(), snap.clone());
        (prev, Some(obs_id))
    }

    /// Inspect the session's previous AX baseline WITHOUT mutating state yet, deciding whether an
    /// unchanged-screen short-circuit is safe and whether a compaction-guard full refresh fired.
    ///
    /// Returns `(previous_snapshot, should_short_circuit, forced_full_refresh)`.
    /// Callers MUST invoke [`commit_observe_snapshot`] or [`record_ax_short_circuit`] ONLY AFTER
    /// producing the tool output, so failed captures (e.g. invalid `clip`) never corrupt the
    /// session baseline.
    pub async fn plan_observe_snapshot(
        &self,
        session_id: &str,
        device_id: &str,
        snap: &iosmux_core::AxSnapshot,
        bypass_short_circuit: bool,
        include_image: bool,
    ) -> (Option<iosmux_core::AxSnapshot>, bool, bool) {
        let Some(sess_arc) = self.get_bound_session(session_id) else {
            return (None, false, false);
        };
        let guard = sess_arc.lock().await;
        if guard.closing {
            return (None, false, false);
        }
        let prev = guard.last_snapshots.get(device_id).cloned();
        let same_rev = prev
            .as_ref()
            .is_some_and(|p| !snap.rev.is_empty() && snap.rev == p.rev);

        // Never AX-short-circuit when the caller asked for an image AND either the AX tree is
        // empty (Canvas/WebView/Metal/loading pixels can change without AX changes) or no image
        // has been delivered for this rev yet. SHA-256 pixel dedup handles repeated frames.
        let image_needs_capture = include_image
            && (snap.nodes.is_empty()
                || guard
                    .last_image_revs
                    .get(device_id)
                    .is_none_or(|rev| rev != &snap.rev));

        if !same_rev || bypass_short_circuit || image_needs_capture {
            return (prev, false, same_rev);
        }

        if let Some((streak, since)) = guard.ax_unchanged_streak.get(device_id)
            && (since.elapsed() >= UNCHANGED_SHORT_CIRCUIT_TTL
                || *streak >= MAX_CONSECUTIVE_UNCHANGED_SHORT_CIRCUITS)
        {
            return (prev, false, true);
        }
        (prev, true, false)
    }

    /// Record that an unchanged-screen short-circuit was returned to the agent.
    pub async fn record_ax_short_circuit(&self, session_id: &str, device_id: &str) {
        let Some(sess_arc) = self.get_bound_session(session_id) else {
            return;
        };
        let mut guard = sess_arc.lock().await;
        if guard.closing {
            return;
        }
        let now = Instant::now();
        let entry = guard
            .ax_unchanged_streak
            .entry(device_id.to_string())
            .or_insert((0, now));
        entry.0 += 1;
    }

    /// Commit a delivered AX snapshot (and optional delivered image rev) AFTER observe output
    /// construction succeeds, resetting the compaction-safe unchanged-streak counter and issuing
    /// a monotonic `observation_id` for trajectory pairing.
    pub async fn commit_observe_snapshot(
        &self,
        session_id: &str,
        device_id: &str,
        snap: &iosmux_core::AxSnapshot,
        image_delivered: bool,
    ) -> Option<String> {
        let sess_arc = self.get_bound_session(session_id)?;
        let mut guard = sess_arc.lock().await;
        if guard.closing {
            return None;
        }
        guard
            .last_snapshots
            .insert(device_id.to_string(), snap.clone());
        guard
            .ax_unchanged_streak
            .insert(device_id.to_string(), (0, Instant::now()));
        if image_delivered {
            guard
                .last_image_revs
                .insert(device_id.to_string(), snap.rev.clone());
        } else if guard
            .last_image_revs
            .get(device_id)
            .is_some_and(|r| r != &snap.rev)
        {
            guard.last_image_revs.remove(device_id);
        }
        Some(guard.issue_observation_id(device_id, &snap.rev))
    }

    /// Check or update the per-session, per-device SHA-256 screenshot cache.
    ///
    /// Returns `Some(cached_image_id)` when pixels and capture parameters match the previous frame
    /// within the compaction-safe streak and TTL caps; otherwise stores the new frame metadata and
    /// returns `None` so the caller emits the inline image.
    #[allow(clippy::too_many_arguments)]
    pub async fn check_screenshot_dedup(
        &self,
        session_id: &str,
        device_id: &str,
        sha256: &str,
        width: u32,
        height: u32,
        params_sig: &str,
        dedup_enabled: bool,
        force_full: bool,
    ) -> Option<String> {
        let sess_arc = self.get_bound_session(session_id)?;
        let mut guard = sess_arc.lock().await;
        if guard.closing {
            return None;
        }
        let now = Instant::now();
        let short: String = sha256.chars().take(12).collect();
        let id = format!("img-{short}");

        if dedup_enabled
            && !force_full
            && let Some(prev) = guard.last_screenshots.get_mut(device_id)
            && prev.sha256 == sha256
            && prev.params_sig == params_sig
            && prev.captured_at.elapsed() < UNCHANGED_SHORT_CIRCUIT_TTL
            && prev.unchanged_streak < MAX_CONSECUTIVE_UNCHANGED_SHORT_CIRCUITS
        {
            prev.unchanged_streak += 1;
            return Some(prev.id.clone());
        }

        guard.last_screenshots.insert(
            device_id.to_string(),
            CachedScreenshot {
                sha256: sha256.to_string(),
                id,
                width,
                height,
                params_sig: params_sig.to_string(),
                unchanged_streak: 0,
                captured_at: now,
            },
        );
        None
    }

    /// Read the session's dynamic tool-group override, if any.
    pub async fn dynamic_tool_groups_for(&self, session_id: &str) -> Option<Vec<String>> {
        let sess_arc = self.get_bound_session(session_id)?;
        let guard = sess_arc.lock().await;
        if guard.closing {
            return None;
        }
        guard.dynamic_tool_groups.clone()
    }

    /// Atomically roll back an aborted/orphaned lease `(device_id, owner, fencing_token)` via
    /// fenced compare-and-release (`release_if_fencing_matches`) so an older generation can never
    /// revoke a replacement generation's lease or disturb a closing session's tracked leases.
    pub async fn release_orphan_lease_if_unheld(
        &self,
        session_id: &str,
        expected: Option<&Arc<Mutex<SessionState>>>,
        device_id: &str,
        owner: &str,
        fencing_token: u64,
    ) {
        let bound = current_bound_session_for(session_id);
        let effective_expected = expected.or(bound.as_ref());
        let current_opt = self.get_existing_session(session_id);
        match (&current_opt, effective_expected) {
            (Some(cur), Some(exp)) if Arc::ptr_eq(cur, exp) => {
                let mut st = cur.lock().await;
                if st.closing {
                    // Drain teardown owns tracked leases; only compare-and-release if untracked.
                    let already_tracked = st.leased_devices.contains(device_id);
                    drop(st);
                    if !already_tracked {
                        let _ = self.lease_manager.release_if_fencing_matches(
                            device_id,
                            owner,
                            fencing_token,
                        );
                    }
                    return;
                }
                // Only roll back if this session currently tracks this exact aborted token
                // (never clobber a newer token acquired by another call in the same session).
                if st.fencing_token(device_id) == Some(fencing_token) {
                    st.clear_lease(device_id);
                    drop(st);
                    let _ = self.lease_manager.release_if_fencing_matches(
                        device_id,
                        owner,
                        fencing_token,
                    );
                }
            }
            (Some(_), Some(_)) => {
                // Replacement generation holds a distinct generation-scoped owner/fencing token;
                // compare-and-release unconditionally so stale entries in the replacement session
                // can never mask an orphaned lease leak from the old generation.
                let _ =
                    self.lease_manager
                        .release_if_fencing_matches(device_id, owner, fencing_token);
            }
            (Some(cur), None) => {
                let mut st = cur.lock().await;
                if !st.closing && st.fencing_token(device_id) == Some(fencing_token) {
                    st.clear_lease(device_id);
                    drop(st);
                    let _ = self.lease_manager.release_if_fencing_matches(
                        device_id,
                        owner,
                        fencing_token,
                    );
                }
            }
            (None, _) => {
                let _ =
                    self.lease_manager
                        .release_if_fencing_matches(device_id, owner, fencing_token);
            }
        }
    }

    /// Atomically verify `session_id` is still active (exists, matches `expected` or the current
    /// request's bound session generation, and has `closing == false`) and record
    /// `(device_id, fencing_token)`.
    ///
    /// If the session was closed, expired, or replaced while a lease acquisition/wait was
    /// in-flight, immediately compare-and-releases `(device_id, owner, fencing_token)` unless a
    /// live/draining session already tracks that device lease, and returns
    /// `Err("session `<id>` is closed or expired")`.
    pub async fn record_lease_if_active(
        &self,
        session_id: &str,
        expected: Option<&Arc<Mutex<SessionState>>>,
        device_id: &str,
        owner: &str,
        fencing_token: u64,
    ) -> Result<(), String> {
        let bound = current_bound_session_for(session_id);
        let effective_expected = expected.or(bound.as_ref());
        let active_opt = self.get_existing_session(session_id);
        match (&active_opt, effective_expected) {
            (Some(cur), Some(exp)) if !Arc::ptr_eq(cur, exp) => {
                let _ =
                    self.lease_manager
                        .release_if_fencing_matches(device_id, owner, fencing_token);
                return Err(format!("session `{session_id}` is closed or expired"));
            }
            (None, _) => {
                let _ =
                    self.lease_manager
                        .release_if_fencing_matches(device_id, owner, fencing_token);
                return Err(format!("session `{session_id}` is closed or expired"));
            }
            _ => {}
        }
        let state_arc = active_opt.expect("active session verified above");
        let mut st = state_arc.lock().await;
        if st.closing {
            let already_tracked = st.leased_devices.contains(device_id);
            drop(st);
            if !already_tracked {
                let _ =
                    self.lease_manager
                        .release_if_fencing_matches(device_id, owner, fencing_token);
            }
            return Err(format!("session `{session_id}` is closed or expired"));
        }
        st.record_lease(device_id, fencing_token);
        Ok(())
    }

    /// Atomically enter a pre-existing, non-closing session (used by HTTP `POST /mcp`),
    /// incrementing `in_flight_requests` and refreshing `last_active_at`.
    pub async fn try_enter_existing_session(
        &self,
        session_id: &str,
    ) -> Option<SessionRequestGuard> {
        let state_arc = self.get_existing_session(session_id)?;
        let mut st = state_arc.lock().await;
        if st.closing {
            return None;
        }
        st.in_flight_requests += 1;
        st.touch();
        drop(st);
        Some(SessionRequestGuard {
            state: state_arc,
            active: true,
        })
    }

    /// Enter a session for stdio / programmatic callers.
    ///
    /// - Returns [`SessionEnter::Closing`] if the session exists and is currently `closing`.
    /// - Returns [`SessionEnter::Missing`] if `create_if_missing` is `false` and the session does not exist.
    /// - Otherwise increments `in_flight_requests`, refreshes `last_active_at`, and returns
    ///   [`SessionEnter::Entered`] wrapping an RAII [`SessionRequestGuard`].
    pub async fn try_enter_or_create_session(
        &self,
        session_id: &str,
        create_if_missing: bool,
    ) -> SessionEnter {
        let sid = sanitize_session_id(session_id).unwrap_or_else(|| DEFAULT_SESSION_ID.to_string());
        let state_arc = if let Some(existing) = self.get_existing_session(&sid) {
            existing
        } else if create_if_missing {
            self.get_or_create_session(&sid)
        } else {
            return SessionEnter::Missing;
        };
        let mut st = state_arc.lock().await;
        if st.closing {
            return SessionEnter::Closing;
        }
        st.in_flight_requests += 1;
        st.touch();
        drop(st);
        SessionEnter::Entered(SessionRequestGuard {
            state: state_arc,
            active: true,
        })
    }

    /// Pulse the active lease heartbeat guard for `(session_id, device_id)`.
    ///
    /// Returns `Ok(true)` if pulsed, `Ok(false)` if no heartbeat guard is active (e.g., an
    /// unmanaged device), or `Err(...)` if the session is closed/expired or the heartbeat guard
    /// stopped (fencing/lease lost).
    pub async fn pulse_device_heartbeat(
        &self,
        session_id: &str,
        device_id: &str,
    ) -> Result<bool, String> {
        let sess_arc = self.require_active_session(session_id).await?;
        let mut guard = sess_arc.lock().await;
        if guard.closing {
            return Err(format!("session `{session_id}` is closed or expired"));
        }
        if guard.is_heartbeat_stopped(device_id) {
            guard.clear_fencing_token(device_id);
            return Err(format!(
                "fencing check failed for `{device_id}`: lease heartbeat stopped (lease expired or superseded)"
            ));
        }
        Ok(guard.pulse_heartbeat(device_id))
    }

    /// Returns `true` if a heartbeat guard is registered for `(session_id, device_id)` (in the
    /// current request's bound session generation) and stopped.
    pub async fn is_device_heartbeat_stopped(&self, session_id: &str, device_id: &str) -> bool {
        let Some(sess_arc) = self.get_bound_session(session_id) else {
            return false;
        };
        sess_arc.lock().await.is_heartbeat_stopped(device_id)
    }

    /// Retrieve the active `LeaseHeartbeatGuard` for `(session_id, device_id)` in the current
    /// request's bound session generation, if any.
    pub async fn device_heartbeat_guard(
        &self,
        session_id: &str,
        device_id: &str,
    ) -> Option<Arc<LeaseHeartbeatGuard>> {
        let sess_arc = self.get_bound_session(session_id)?;
        sess_arc
            .lock()
            .await
            .active_heartbeat_guards
            .get(device_id)
            .cloned()
    }

    pub fn active_session_count(&self) -> usize {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// Snapshot all currently registered session IDs (used for graceful shutdown cleanup).
    pub fn all_session_ids(&self) -> Vec<String> {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect()
    }

    /// Remove idle per-device mutation lock entries that have no active waiters/holders.
    pub fn prune_unused_device_locks(&self) {
        let mut guard = self.device_locks.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, lock| Arc::strong_count(lock) > 1);
    }

    /// Return the per-device in-process mutation serialization lock for `device_id`.
    ///
    /// Two concurrent JSON-RPC requests targeting the same `device_id` inside one server
    /// process serialize cleanly on this lock, while requests targeting distinct devices
    /// proceed concurrently.
    pub fn device_mutation_lock(&self, device_id: &str) -> Arc<Mutex<()>> {
        let mut guard = self.device_locks.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= DEVICE_LOCKS_PRUNE_THRESHOLD {
            guard.retain(|_, lock| Arc::strong_count(lock) > 1);
        }
        guard
            .entry(device_id.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    /// Release all active `LeaseManager` leases held by `session_id`'s owner, wait for active
    /// in-flight mutations to drain, stop all heartbeat guards, finalize per-session trajectory,
    /// invoke `cleanup_ephemerals` for any session-owned ephemeral clones, and remove its
    /// `SessionState`.
    pub(crate) async fn release_session_with_cleanup<F, Fut>(
        &self,
        session_id: &str,
        expected_residual_in_flight: usize,
        already_claimed_closing: bool,
        drain_timeout: Duration,
        cleanup_ephemerals: F,
    ) -> SessionReleaseReport
    where
        F: FnOnce(String, Vec<(String, String)>) -> Fut,
        Fut: std::future::Future<Output = Vec<String>>,
    {
        let sid = sanitize_session_id(session_id).unwrap_or_else(|| DEFAULT_SESSION_ID.to_string());
        let bound_opt = current_bound_session_for(&sid);
        let state_arc_opt = self.get_existing_session(&sid);
        if let Some(ref bound) = bound_opt {
            let matches_bound = state_arc_opt
                .as_ref()
                .is_some_and(|cur| Arc::ptr_eq(cur, bound));
            if !matches_bound {
                let owner = bound.lock().await.lease_owner.clone();
                return SessionReleaseReport {
                    session_id: sid,
                    owner,
                    existed: false,
                    released_devices: Vec::new(),
                    checked_in_ephemeral_clones: Vec::new(),
                };
            }
        }
        let owner = if let Some(ref state_arc) = state_arc_opt {
            state_arc.lock().await.lease_owner.clone()
        } else {
            self.owner_for_generation(&sid)
        };

        let mut candidate_devices: HashSet<String> = HashSet::new();
        let mut drained_clones: Vec<(String, String)> = Vec::new();
        let mut forced_with_orphans = false;
        let existed = if let Some(ref state_arc) = state_arc_opt {
            let drain_notify = {
                let mut state = state_arc.lock().await;
                if state.closing && !already_claimed_closing {
                    // Another concurrent release or idle-eviction pass already owns teardown for
                    // this session; return immediately so duplicate `release` calls never deadlock
                    // on each other's in-flight request guards for the full 30s drain timeout.
                    return SessionReleaseReport {
                        session_id: sid,
                        owner,
                        existed: true,
                        released_devices: Vec::new(),
                        checked_in_ephemeral_clones: Vec::new(),
                    };
                }
                state.closing = true;
                Arc::clone(&state.drain_notify)
            };

            let deadline = tokio::time::Instant::now() + drain_timeout;
            loop {
                let notified = drain_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                {
                    let state = state_arc.lock().await;
                    if state.in_flight_requests <= expected_residual_in_flight {
                        break;
                    }
                }
                if tokio::time::timeout_at(deadline, notified).await.is_err() {
                    break;
                }
            }

            let mut state = state_arc.lock().await;
            forced_with_orphans = state.in_flight_requests > expected_residual_in_flight;
            state.finalized = true;
            state.stop_all_heartbeats();
            if state.trajectory.is_enabled() {
                state.trajectory.finish("session_released");
            }
            for dev in state.leased_devices.drain() {
                candidate_devices.insert(dev);
            }
            for dev in state.fencing_tokens.keys() {
                candidate_devices.insert(dev.clone());
            }
            state.fencing_tokens.clear();
            drained_clones = std::mem::take(&mut state.ephemeral_clones);
            true
        } else {
            false
        };

        // Also scan LeaseManager for any active lease owned by this session's owner (including
        // leases acquired explicitly via `iosmux_lease` / `iosmux_session lease_acquire`).
        if let Ok(active) = self.lease_manager.list() {
            for lease in active {
                if lease.owner == owner {
                    candidate_devices.insert(lease.device_id);
                }
            }
        }

        let mut released_devices: Vec<String> = Vec::new();
        let mut sorted_candidates: Vec<String> = candidate_devices.into_iter().collect();
        sorted_candidates.sort();
        for dev in sorted_candidates {
            if self
                .lease_manager
                .release(&dev, Some(&owner), false)
                .is_ok()
            {
                released_devices.push(dev);
            }
        }

        let checked_in_ephemeral_clones = cleanup_ephemerals(owner.clone(), drained_clones).await;

        if let Some(ref state_arc) = state_arc_opt {
            let mut guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            if guard
                .get(&sid)
                .is_some_and(|cur| Arc::ptr_eq(cur, state_arc))
            {
                if forced_with_orphans {
                    let mut counts = self
                        .forced_teardown_counts
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if !counts.contains_key(&sid)
                        && counts.len() >= MAX_FORCED_TEARDOWN_ENTRIES
                        && let Some(evict_key) = counts
                            .keys()
                            .find(|k| !guard.contains_key(k.as_str()))
                            .cloned()
                            .or_else(|| counts.keys().next().cloned())
                    {
                        counts.remove(&evict_key);
                    }
                    counts
                        .entry(sid.clone())
                        .and_modify(|n| *n = n.saturating_add(1))
                        .or_insert(1);
                }
                guard.remove(&sid);
            }
        }
        self.prune_unused_device_locks();

        SessionReleaseReport {
            session_id: sid,
            owner,
            existed,
            released_devices,
            checked_in_ephemeral_clones,
        }
    }

    /// Release all active `LeaseManager` leases held by `session_id`'s owner, wait for in-flight
    /// requests to drain, stop all heartbeat guards, finalize per-session trajectory, and remove
    /// its `SessionState`.
    pub async fn release_session(&self, session_id: &str) -> SessionReleaseReport {
        self.release_session_with_cleanup(
            session_id,
            0,
            false,
            DEFAULT_SESSION_DRAIN_TIMEOUT,
            |_, _| async { Vec::new() },
        )
        .await
    }

    /// Atomically mark idle HTTP sessions with zero in-flight requests as `closing = true` and
    /// return their IDs for eviction.
    pub(crate) fn collect_idle_evictable_sessions(&self, idle_timeout: Duration) -> Vec<String> {
        let snapshot: Vec<(String, Arc<Mutex<SessionState>>)> = {
            let guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .iter()
                .map(|(id, st)| (id.clone(), Arc::clone(st)))
                .collect()
        };

        let mut expired_ids = Vec::new();
        for (id, st_arc) in snapshot {
            if let Ok(mut st) = st_arc.try_lock()
                && st.idle_evictable
                && !st.closing
                && st.in_flight_requests == 0
                && st.last_active_at.elapsed() >= idle_timeout
            {
                st.closing = true;
                expired_ids.push(id);
            }
        }
        expired_ids
    }

    /// Release device leases held by idle sessions (both stdio and HTTP) that have zero
    /// in-flight requests and whose `last_active_at` exceeds `idle_timeout`, while keeping
    /// each `SessionState` alive so subsequent tool calls smoothly re-acquire on demand.
    pub(crate) async fn release_idle_leases(
        &self,
        idle_timeout: Duration,
    ) -> Vec<IdleLeaseRelease> {
        let snapshot: Vec<(String, Arc<Mutex<SessionState>>)> = {
            let guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .iter()
                .map(|(id, st)| (id.clone(), Arc::clone(st)))
                .collect()
        };
        if snapshot.is_empty() {
            return Vec::new();
        }

        // Snapshot active leases once so explicit `lease_acquire` leases are caught alongside
        // tracked auto-leases, and so we always have each lease's exact fencing token.
        let active_leases = self.lease_manager.list().unwrap_or_default();
        let mut results = Vec::new();

        for (id, st_arc) in snapshot {
            let release_plan = {
                let Ok(mut st) = st_arc.try_lock() else {
                    continue;
                };
                if st.closing
                    || st.finalized
                    || st.in_flight_requests > 0
                    || st.last_active_at.elapsed() < idle_timeout
                {
                    continue;
                }
                let owner = st.lease_owner.clone();
                let mut targets: HashMap<String, u64> = HashMap::new();
                for (dev, tok) in &st.fencing_tokens {
                    targets.insert(dev.clone(), *tok);
                }
                for lease in &active_leases {
                    if lease.owner == owner {
                        targets
                            .entry(lease.device_id.clone())
                            .or_insert(lease.fencing_token);
                    }
                }
                if targets.is_empty() && st.leased_devices.is_empty() {
                    continue;
                }
                let untracked_leased: Vec<String> = st
                    .leased_devices
                    .iter()
                    .filter(|d| !targets.contains_key(*d))
                    .cloned()
                    .collect();
                st.stop_all_heartbeats();
                st.leased_devices.clear();
                st.fencing_tokens.clear();
                Some((owner, targets, untracked_leased))
            };

            let Some((owner, targets, untracked_leased)) = release_plan else {
                continue;
            };

            let mut released_devices = Vec::new();
            let mut sorted_targets: Vec<(String, u64)> = targets.into_iter().collect();
            sorted_targets.sort_by(|a, b| a.0.cmp(&b.0));
            for (dev, token) in sorted_targets {
                if self
                    .lease_manager
                    .release_if_fencing_matches(&dev, &owner, token)
                    .ok()
                    .flatten()
                    .is_some()
                {
                    released_devices.push(dev);
                }
            }
            for dev in untracked_leased {
                if self
                    .lease_manager
                    .release(&dev, Some(&owner), false)
                    .is_ok()
                {
                    released_devices.push(dev);
                }
            }
            released_devices.sort();
            released_devices.dedup();
            if !released_devices.is_empty() {
                results.push(IdleLeaseRelease {
                    session_id: id,
                    owner,
                    released_devices,
                });
            }
        }

        results
    }

    /// Evict all idle HTTP sessions whose `last_active_at` exceeds `idle_timeout` and have zero
    /// in-flight requests, releasing their active leases and cleaning up their state.
    pub async fn evict_idle_sessions(&self, idle_timeout: Duration) -> Vec<SessionReleaseReport> {
        let expired_ids = self.collect_idle_evictable_sessions(idle_timeout);
        let mut reports = Vec::with_capacity(expired_ids.len());
        for id in expired_ids {
            reports.push(
                self.release_session_with_cleanup(
                    &id,
                    0,
                    true,
                    DEFAULT_SESSION_DRAIN_TIMEOUT,
                    |_, _| async { Vec::new() },
                )
                .await,
            );
        }
        reports
    }
}
