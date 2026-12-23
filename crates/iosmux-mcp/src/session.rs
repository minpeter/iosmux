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
use tokio::sync::Mutex;

/// Canonical default session ID used by un-scoped stdio MCP calls.
pub const DEFAULT_SESSION_ID: &str = "default";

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
/// PID + legacy `iosmux-mcp:<pid>[:<session_id>]` dead-PID parser.
///
/// - If `IOSMUX_LEASE_OWNER` is set and non-empty: uses `<owner>` for the default session and
///   `<owner>:<session_id>` for non-default sessions so concurrent sessions never collide.
/// - Otherwise: returns `iosmux-mcp:<pid>:<session_id>`.
pub fn session_lease_owner(session_id: &str) -> String {
    let env_val = std::env::var("IOSMUX_LEASE_OWNER").ok();
    session_lease_owner_with_env(session_id, env_val.as_deref())
}

/// Deterministic helper for testing `session_lease_owner` without mutating process env vars.
pub fn session_lease_owner_with_env(session_id: &str, env_owner: Option<&str>) -> String {
    let sid = sanitize_session_id(session_id).unwrap_or_else(|| DEFAULT_SESSION_ID.to_string());
    if let Some(base) = env_owner.map(str::trim).filter(|s| !s.is_empty()) {
        if sid == DEFAULT_SESSION_ID {
            return base.to_string();
        }
        return format!("{base}:{sid}");
    }
    format!("iosmux-mcp:{}:{sid}", std::process::id())
}

/// Fully isolated mutable state belonging to a single MCP session.
pub struct SessionState {
    pub session_id: String,
    pub device_id: Option<String>,
    pub bundle_id: Option<String>,
    /// Per-device AX diff baseline strictly scoped to `(session_id, device_id)`.
    pub last_snapshots: HashMap<String, AxSnapshot>,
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
    /// Whether this session is eligible for HTTP idle-timeout eviction.
    pub idle_evictable: bool,
}

impl SessionState {
    pub fn new(session_id: String, trajectory: TrajectoryCollector, idle_evictable: bool) -> Self {
        let now = Instant::now();
        let trajectory_enabled = trajectory.is_enabled();
        Self {
            session_id,
            device_id: None,
            bundle_id: None,
            last_snapshots: HashMap::new(),
            record_path: None,
            record_lock: Arc::new(Mutex::new(())),
            trajectory,
            trajectory_enabled,
            created_at: now,
            last_active_at: now,
            fencing_tokens: HashMap::new(),
            active_heartbeat_guards: HashMap::new(),
            leased_devices: HashSet::new(),
            idle_evictable,
        }
    }

    pub fn touch(&mut self) {
        self.last_active_at = Instant::now();
    }

    pub fn fencing_token(&self, device_id: &str) -> Option<u64> {
        self.fencing_tokens.get(device_id).copied()
    }

    pub fn record_lease(&mut self, device_id: impl Into<String>, fencing_token: u64) {
        let dev = device_id.into();
        self.fencing_tokens.insert(dev.clone(), fencing_token);
        self.leased_devices.insert(dev);
    }

    pub fn clear_lease(&mut self, device_id: &str) {
        self.fencing_tokens.remove(device_id);
        self.leased_devices.remove(device_id);
        if let Some(hb) = self.active_heartbeat_guards.remove(device_id) {
            hb.stop();
        }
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

/// Summary returned when an MCP session is explicitly closed or evicted for idleness.
#[derive(Debug, Clone, Serialize)]
pub struct SessionReleaseReport {
    pub session_id: String,
    pub owner: String,
    pub existed: bool,
    pub released_devices: Vec<String>,
}

/// Registry holding isolated per-session `SessionState` instances and per-device mutation locks.
#[derive(Clone)]
pub struct SessionRegistry {
    sessions: Arc<StdMutex<HashMap<String, Arc<Mutex<SessionState>>>>>,
    device_locks: Arc<StdMutex<HashMap<String, Arc<Mutex<()>>>>>,
    lease_manager: LeaseManager,
    default_trajectory: Arc<StdMutex<TrajectoryCollector>>,
    trajectory_root: Arc<StdMutex<Option<TrajectoryConfig>>>,
}

impl SessionRegistry {
    pub fn new(lease_manager: LeaseManager) -> Self {
        Self {
            sessions: Arc::new(StdMutex::new(HashMap::new())),
            device_locks: Arc::new(StdMutex::new(HashMap::new())),
            lease_manager,
            default_trajectory: Arc::new(StdMutex::new(TrajectoryCollector::disabled())),
            trajectory_root: Arc::new(StdMutex::new(None)),
        }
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

    fn trajectory_for_new_session(&self, session_id: &str) -> TrajectoryCollector {
        if session_id == DEFAULT_SESSION_ID {
            return self.default_trajectory();
        }
        let cfg_opt = self
            .trajectory_root
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(cfg) = cfg_opt else {
            return TrajectoryCollector::disabled();
        };
        let safe_sid: String = session_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .take(64)
            .collect();
        let isolated_cfg = TrajectoryConfig {
            root_dir: cfg.root_dir.join(format!("session-{safe_sid}")),
            source: cfg.source,
        };
        let owner = session_lease_owner(session_id);
        TrajectoryCollector::new(Some(isolated_cfg), "mcp", &owner)
    }

    /// Register a brand-new isolated HTTP MCP session with a cryptographically-random ID.
    pub fn create_http_session(&self) -> (String, Arc<Mutex<SessionState>>) {
        let mut guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let mut sid = generate_session_id();
        while guard.contains_key(&sid) {
            sid = generate_session_id();
        }
        let traj = self.trajectory_for_new_session(&sid);
        let state = Arc::new(Mutex::new(SessionState::new(sid.clone(), traj, true)));
        guard.insert(sid.clone(), Arc::clone(&state));
        (sid, state)
    }

    /// Look up an existing session or create a new isolated session on demand (used by stdio
    /// and programmatic callers).
    pub fn get_or_create_session(&self, session_id: &str) -> Arc<Mutex<SessionState>> {
        let sid = sanitize_session_id(session_id).unwrap_or_else(|| DEFAULT_SESSION_ID.to_string());
        let mut guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.get(&sid) {
            return Arc::clone(existing);
        }
        let traj = self.trajectory_for_new_session(&sid);
        let state = Arc::new(Mutex::new(SessionState::new(sid.clone(), traj, false)));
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

    pub fn active_session_count(&self) -> usize {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// Return the per-device in-process mutation serialization lock for `device_id`.
    ///
    /// Two concurrent JSON-RPC requests targeting the same `device_id` inside one server
    /// process serialize cleanly on this lock, while requests targeting distinct devices
    /// proceed concurrently.
    pub fn device_mutation_lock(&self, device_id: &str) -> Arc<Mutex<()>> {
        let mut guard = self.device_locks.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .entry(device_id.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    /// Release all active `LeaseManager` leases held by `session_id`'s owner, stop all
    /// heartbeat guards, finalize per-session trajectory, and remove its `SessionState`.
    pub async fn release_session(&self, session_id: &str) -> SessionReleaseReport {
        let sid = sanitize_session_id(session_id).unwrap_or_else(|| DEFAULT_SESSION_ID.to_string());
        let owner = session_lease_owner(&sid);
        let removed = {
            let mut guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            guard.remove(&sid)
        };

        let mut candidate_devices: HashSet<String> = HashSet::new();
        let existed = if let Some(state_arc) = removed {
            let mut state = state_arc.lock().await;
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

        SessionReleaseReport {
            session_id: sid,
            owner,
            existed,
            released_devices,
        }
    }

    /// Evict all idle HTTP sessions whose `last_active_at` exceeds `idle_timeout`, releasing
    /// their active leases and cleaning up their state.
    pub async fn evict_idle_sessions(&self, idle_timeout: Duration) -> Vec<SessionReleaseReport> {
        let snapshot: Vec<(String, Arc<Mutex<SessionState>>)> = {
            let guard = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .iter()
                .map(|(id, st)| (id.clone(), Arc::clone(st)))
                .collect()
        };

        let mut expired_ids = Vec::new();
        for (id, st_arc) in snapshot {
            if let Ok(st) = st_arc.try_lock()
                && st.idle_evictable
                && st.last_active_at.elapsed() >= idle_timeout
            {
                expired_ids.push(id);
            }
        }

        let mut reports = Vec::with_capacity(expired_ids.len());
        for id in expired_ids {
            reports.push(self.release_session(&id).await);
        }
        reports
    }
}
