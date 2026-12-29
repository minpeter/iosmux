//! Cross-driver TTL device lease pool (`iosmux lease`).
//!
//! Coordinates exclusive multi-agent / CI ownership of any configured iOS target
//! (`usb-iphone`, `macbox` simulator, Proxmox VM, `vphone`, `x86sim`) using an
//! `flock`-protected JSON state file so concurrent T3 Code threads or CI jobs
//! never collide on the same device.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use crate::config::DeviceConfig;
use crate::error::{IosmuxError, Result};

/// Default short TTL (seconds) for automatic device leases so stalled agents expire promptly.
pub const DEFAULT_AUTO_LEASE_TTL_SECS: u64 = 60;

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);
static QUEUE_TICKET_SEQ: AtomicU64 = AtomicU64::new(1);

/// Parse a legacy process PID encoded in `iosmux-cli:<pid>`, `iosmux-mcp:<pid>`,
/// or `iosmux-mcp:<pid>:<session_id>` owner strings.
fn parse_legacy_owner_pid(owner: &str) -> Option<u32> {
    let rest = owner
        .strip_prefix("iosmux-cli:")
        .or_else(|| owner.strip_prefix("iosmux-mcp:"))?;
    let pid_str = rest.split(':').next()?;
    let pid = pid_str.parse::<u32>().ok()?;
    (pid > 1).then_some(pid)
}

/// Resolve the default PID to associate with an automatic/in-process lease.
fn default_lease_pid(owner: &str) -> u32 {
    parse_legacy_owner_pid(owner).unwrap_or_else(std::process::id)
}

/// One active exclusive lease on a configured `iosmux` device.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceLease {
    pub lease_id: String,
    pub device_id: String,
    pub owner: String,
    pub acquired_at: String,
    pub expires_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proc_start_ticks: Option<u64>,
    #[serde(default)]
    pub fencing_token: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_heartbeat_at: Option<DateTime<Utc>>,
}

impl DeviceLease {
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        DateTime::parse_from_rfc3339(&self.expires_at)
            .map(|dt| dt.with_timezone(&Utc) <= now)
            .unwrap_or(true)
    }

    /// True if this lease belongs to a local process whose PID is dead, zombie, or reused.
    ///
    /// Checks structured `pid` + `host` + `proc_start_ticks` first (working for ANY `owner`
    /// string, including custom `IOSMUX_LEASE_OWNER` values), and falls back to parsing legacy
    /// `iosmux-cli:<pid>` / `iosmux-mcp:<pid>[:<session_id>]` owner strings when `pid` is `None`.
    pub fn is_stale_dead_pid(&self) -> bool {
        if let Some(pid) = self.pid {
            if pid <= 1 {
                return false;
            }
            if let Some(ref host) = self.host
                && !host.is_empty()
                && host != &crate::sessions::local_hostname()
            {
                return false;
            }
            return !crate::sessions::is_local_pid_alive_strict(pid, self.proc_start_ticks);
        }

        // Legacy fallback for old leases.json files without structured `pid`.
        let Some(pid) = parse_legacy_owner_pid(&self.owner) else {
            return false;
        };
        !crate::sessions::is_local_pid_alive(pid)
    }

    pub fn is_stale(&self, now: DateTime<Utc>) -> bool {
        self.is_expired(now) || self.is_stale_dead_pid()
    }

    pub fn remaining_secs(&self, now: DateTime<Utc>) -> i64 {
        DateTime::parse_from_rfc3339(&self.expires_at)
            .map(|dt| (dt.with_timezone(&Utc) - now).num_seconds().max(0))
            .unwrap_or(0)
    }

    pub fn remaining_secs_now(&self) -> i64 {
        self.remaining_secs(Utc::now())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct DeviceLastHolder {
    owner: String,
    fencing_token: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct LeaseStore {
    #[serde(default)]
    next_fencing_token: u64,
    #[serde(default)]
    leases: Vec<DeviceLease>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    device_last_holder: HashMap<String, DeviceLastHolder>,
}

impl LeaseStore {
    fn alloc_fencing_token(&mut self) -> u64 {
        let max_existing = self
            .leases
            .iter()
            .map(|l| l.fencing_token)
            .max()
            .unwrap_or(0);
        let max_last = self
            .device_last_holder
            .values()
            .map(|h| h.fencing_token)
            .max()
            .unwrap_or(0);
        let next = self
            .next_fencing_token
            .max(max_existing)
            .max(max_last)
            .saturating_add(1);
        self.next_fencing_token = next;
        next
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct QueueTicket {
    ticket_id: String,
    owner: String,
    candidate_device_ids: Vec<String>,
    pid: u32,
    host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    proc_start_ticks: Option<u64>,
    enqueued_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    /// Conservative wildcard blocker for fresh unparseable/settling ticket files inside the
    /// corruption grace window so younger waiters cannot cut in line while a ticket is settling.
    #[serde(skip)]
    blocks_all_devices: bool,
}

impl QueueTicket {
    fn settling_placeholder(ticket_id: String, now: DateTime<Utc>) -> Self {
        Self {
            ticket_id,
            owner: "<settling-ticket>".to_string(),
            candidate_device_ids: Vec::new(),
            pid: 0,
            host: String::new(),
            proc_start_ticks: None,
            enqueued_at: now,
            expires_at: now + Duration::seconds(2),
            blocks_all_devices: true,
        }
    }

    fn blocks_owner_on_device(&self, owner: &str, device_id: &str) -> bool {
        self.blocks_all_devices
            || (self.owner != owner && self.candidate_device_ids.iter().any(|d| d == device_id))
    }

    fn blocks_owner_on_any(&self, owner: &str, device_ids: &[String]) -> bool {
        self.blocks_all_devices
            || (self.owner != owner
                && self
                    .candidate_device_ids
                    .iter()
                    .any(|d| device_ids.contains(d)))
    }

    fn is_stale(&self, now: DateTime<Utc>) -> bool {
        if self.expires_at <= now {
            return true;
        }
        if self.pid > 1
            && (self.host.is_empty() || self.host == crate::sessions::local_hostname())
            && !crate::sessions::is_local_pid_alive_strict(self.pid, self.proc_start_ticks)
        {
            return true;
        }
        false
    }
}

/// RAII guard that removes a FIFO wait-queue ticket on drop/cancellation unless disarmed.
struct QueueTicketGuard {
    path: PathBuf,
    active: bool,
}

impl QueueTicketGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, active: true }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for QueueTicketGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

enum EnqueueOutcome {
    Acquired(DeviceLease),
    Enqueued {
        ticket_filename: String,
        guard: QueueTicketGuard,
    },
    Busy(String),
}

enum ClaimPollOutcome {
    Acquired(DeviceLease),
    Pending(String),
}

/// Progress-gated background lease heartbeat guard.
///
/// Renews the leased device every `ttl_secs / 2` ONLY while `pulse()` has been called within
/// `max_idle_secs`. If the owning agent hangs or stalls, pulsing stops and the lease expires
/// automatically within `ttl_secs` instead of being renewed indefinitely.
pub struct LeaseHeartbeatGuard {
    device_id: String,
    owner: String,
    fencing_token: u64,
    origin: std::time::Instant,
    last_pulse_ms: Arc<AtomicU64>,
    stopped: Arc<AtomicBool>,
    stop_notify: Arc<Notify>,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl LeaseHeartbeatGuard {
    /// Start a progress-gated background renewal task for an acquired lease.
    pub fn start(
        manager: LeaseManager,
        device_id: String,
        owner: String,
        fencing_token: u64,
        ttl_secs: u64,
        max_idle_secs: u64,
    ) -> Self {
        let origin = std::time::Instant::now();
        let last_pulse_ms = Arc::new(AtomicU64::new(0));
        let stopped = Arc::new(AtomicBool::new(false));
        let stop_notify = Arc::new(Notify::new());

        let effective_ttl = ttl_secs.clamp(1, 86_400);
        // Renew at ~1/3 TTL (min 200ms) so progress-gated renewals tolerate disk/load jitter
        // while still allowing stalled/unpulsed leases to expire promptly within TTL.
        let renew_interval =
            std::time::Duration::from_millis(((effective_ttl * 1000) / 3).max(200));
        let max_idle_ms = max_idle_secs.saturating_mul(1000);

        let task_handle = if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let device_id_bg = device_id.clone();
            let owner_bg = owner.clone();
            let last_pulse_bg = Arc::clone(&last_pulse_ms);
            let stopped_bg = Arc::clone(&stopped);
            let stop_notify_bg = Arc::clone(&stop_notify);

            Some(rt.spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = stop_notify_bg.notified() => break,
                        _ = tokio::time::sleep(renew_interval) => {}
                    }
                    if stopped_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let now_ms = origin.elapsed().as_millis().min(u64::MAX as u128) as u64;
                    let last_ms = last_pulse_bg.load(Ordering::Acquire);
                    let idle_ms = now_ms.saturating_sub(last_ms);
                    if idle_ms > max_idle_ms {
                        // Agent is stalled/idle: skip renewal so the lease expires naturally.
                        continue;
                    }

                    let mgr = manager.clone();
                    let dev = device_id_bg.clone();
                    let own = owner_bg.clone();
                    let res = tokio::task::spawn_blocking(move || {
                        mgr.renew_fenced(&dev, &own, fencing_token, effective_ttl)
                    })
                    .await;

                    match res {
                        Ok(Ok(_)) => {}
                        Ok(Err(IosmuxError::PhaseViolation { .. })) => {
                            // Lease expired or ownership/fencing token changed; stop heartbeating.
                            stopped_bg.store(true, Ordering::Release);
                            break;
                        }
                        Ok(Err(_)) | Err(_) => {
                            // Transient I/O error; try again on next interval while not stopped.
                        }
                    }
                }
            }))
        } else {
            stopped.store(true, Ordering::Release);
            None
        };

        Self {
            device_id,
            owner,
            fencing_token,
            origin,
            last_pulse_ms,
            stopped,
            stop_notify,
            handle: Mutex::new(task_handle),
        }
    }

    /// Record forward progress so the next scheduled heartbeat tick renews the lease.
    pub fn pulse(&self) {
        let elapsed_ms = self.origin.elapsed().as_millis().min(u64::MAX as u128) as u64;
        self.last_pulse_ms.store(elapsed_ms, Ordering::Release);
    }

    /// Fencing token bound to this heartbeat guard.
    pub fn fencing_token(&self) -> u64 {
        self.fencing_token
    }

    /// Device ID bound to this heartbeat guard.
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// Owner string bound to this heartbeat guard.
    pub fn owner(&self) -> &str {
        &self.owner
    }

    /// Returns true if the background heartbeat task has stopped.
    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    /// Stop background heartbeat renewals immediately.
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        self.stop_notify.notify_waiters();
        if let Ok(mut guard) = self.handle.lock()
            && let Some(handle) = guard.take()
        {
            handle.abort();
        }
    }
}

impl Drop for LeaseHeartbeatGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Cross-process file-locked lease store.
#[derive(Debug, Clone)]
pub struct LeaseManager {
    state_path: PathBuf,
    lock_path: PathBuf,
}

impl LeaseManager {
    pub fn default_store() -> Self {
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
            .unwrap_or_else(std::env::temp_dir)
            .join("iosmux");
        Self::at_dir(base)
    }

    pub fn at_dir(dir: impl AsRef<Path>) -> Self {
        let dir = dir.as_ref();
        Self {
            state_path: dir.join("leases.json"),
            lock_path: dir.join("leases.lock"),
        }
    }

    /// Directory holding file-based FIFO wait queue tickets adjacent to `leases.json`.
    pub fn queue_dir(&self) -> PathBuf {
        self.state_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("lease-queue")
    }

    fn with_exclusive_store<T>(
        &self,
        f: impl FnOnce(&mut LeaseStore, DateTime<Utc>, &mut bool) -> Result<T>,
    ) -> Result<T> {
        self.with_exclusive_store_and_pruned(|store, now, dirty, _| f(store, now, dirty))
    }

    fn with_exclusive_store_and_pruned<T>(
        &self,
        f: impl FnOnce(&mut LeaseStore, DateTime<Utc>, &mut bool, usize) -> Result<T>,
    ) -> Result<T> {
        if let Some(parent) = self.state_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&self.lock_path)?;
        let rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(IosmuxError::Io(std::io::Error::last_os_error()));
        }

        let res = (|| {
            let now = Utc::now();
            let mut store = self.read_store_unlocked()?;
            // Always auto-prune expired and dead-PID leases before mutating or reading.
            let before = store.leases.len();
            store.leases.retain(|l| !l.is_stale(now));
            let removed = before.saturating_sub(store.leases.len());
            let pruned = removed > 0;
            let mut dirty = pruned;
            let out = f(&mut store, now, &mut dirty, removed);
            if out.is_ok() && dirty {
                self.write_store_unlocked(&store)?;
            } else if out.is_err() && pruned {
                // Persist cleanup of expired/dead leases even if the follow-up check failed.
                let _ = self.write_store_unlocked(&store);
            }
            out
        })();

        let _ = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_UN) };
        drop(lock_file);
        res
    }

    fn read_store_unlocked(&self) -> Result<LeaseStore> {
        if !self.state_path.exists() {
            return Ok(LeaseStore::default());
        }
        let raw = std::fs::read_to_string(&self.state_path)?;
        if raw.trim().is_empty() {
            return Ok(LeaseStore::default());
        }
        serde_json::from_str(&raw).map_err(|e| IosmuxError::Parse {
            context: self.state_path.display().to_string(),
            detail: e.to_string(),
        })
    }

    fn write_store_unlocked(&self, store: &LeaseStore) -> Result<()> {
        let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = self
            .state_path
            .with_extension(format!("json.tmp.{}.{seq}", std::process::id()));
        let json = serde_json::to_string_pretty(store)?;
        std::fs::write(&tmp, json)?;
        // Sync directory entry atomically
        let _ = File::open(&tmp).and_then(|f| f.sync_all());
        std::fs::rename(&tmp, &self.state_path)?;
        Ok(())
    }

    fn build_new_lease(
        store: &mut LeaseStore,
        device_id: &str,
        owner: &str,
        ttl_secs: i64,
        note: Option<String>,
        pid: Option<u32>,
        now: DateTime<Utc>,
    ) -> DeviceLease {
        let host = crate::sessions::local_hostname();
        let proc_start_ticks = pid.and_then(crate::sessions::read_local_process_start_ticks);
        let fencing_token = store.alloc_fencing_token();
        store.device_last_holder.insert(
            device_id.to_string(),
            DeviceLastHolder {
                owner: owner.to_string(),
                fencing_token,
            },
        );
        DeviceLease {
            lease_id: generate_lease_id(device_id, now, fencing_token),
            device_id: device_id.to_string(),
            owner: owner.to_string(),
            acquired_at: now.to_rfc3339(),
            expires_at: (now + Duration::seconds(ttl_secs)).to_rfc3339(),
            note,
            pid,
            host: Some(host),
            proc_start_ticks,
            fencing_token,
            last_heartbeat_at: Some(now),
        }
    }

    fn compute_refreshed_expiry(
        existing: &DeviceLease,
        ttl_secs: i64,
        now: DateTime<Utc>,
        extend_only: bool,
    ) -> DateTime<Utc> {
        let candidate = now + Duration::seconds(ttl_secs);
        if extend_only && let Ok(current) = DateTime::parse_from_rfc3339(&existing.expires_at) {
            return current.with_timezone(&Utc).max(candidate);
        }
        candidate
    }

    fn refresh_existing_lease(
        existing: &mut DeviceLease,
        ttl_secs: i64,
        note: Option<String>,
        now: DateTime<Utc>,
        extend_only: bool,
    ) {
        existing.expires_at =
            Self::compute_refreshed_expiry(existing, ttl_secs, now, extend_only).to_rfc3339();
        existing.last_heartbeat_at = Some(now);
        if note.is_some() {
            existing.note = note;
        }
        // Never stamp a short-lived caller's PID onto an existing detached (`pid: None`) lease.
    }

    fn ensure_no_fifo_waiter_ahead(
        &self,
        device_id: &str,
        owner: &str,
        now: DateTime<Utc>,
    ) -> Result<()> {
        let (live_tickets, _) = self.scan_and_prune_queue_unlocked(now, None)?;
        let waiters: Vec<&QueueTicket> = live_tickets
            .iter()
            .map(|(_, t)| t)
            .filter(|t| t.blocks_owner_on_device(owner, device_id))
            .collect();
        if !waiters.is_empty() {
            return Err(IosmuxError::PhaseViolation {
                host: device_id.to_string(),
                detail: format!(
                    "device `{device_id}` has {} earlier waiter(s) ahead in FIFO queue (next: `{}`)",
                    waiters.len(),
                    waiters[0].owner
                ),
            });
        }
        Ok(())
    }

    /// Scan `lease-queue/*.json` in strict chronological FIFO filename order, reaping stale
    /// (dead-PID, expired, or aged corrupt) tickets and orphaned `.tmp` staging files while
    /// preserving `preserve_filename`. Non-`NotFound` I/O errors (such as `EMFILE` / `ENFILE` /
    /// `PermissionDenied`) are propagated WITHOUT deleting live waiter tickets.
    fn scan_and_prune_queue_unlocked(
        &self,
        now: DateTime<Utc>,
        preserve_filename: Option<&str>,
    ) -> Result<(Vec<(String, QueueTicket)>, u128)> {
        const ORPHAN_TMP_MAX_AGE_SECS: i64 = 60;
        const CORRUPT_TICKET_GRACE_SECS: i64 = 2;

        let qdir = self.queue_dir();
        if !qdir.exists() {
            return Ok((Vec::new(), 0));
        }
        let mut filenames: Vec<String> = Vec::new();
        for entry in std::fs::read_dir(&qdir)? {
            let entry = match entry {
                Ok(e) => e,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if name_str.ends_with(".json") {
                filenames.push(name_str.to_string());
            } else if name_str.ends_with(".tmp")
                && let Ok(meta) = entry.metadata()
                && let Ok(mtime) = meta.modified()
            {
                let mtime_utc: DateTime<Utc> = mtime.into();
                if now.signed_duration_since(mtime_utc)
                    >= Duration::seconds(ORPHAN_TMP_MAX_AGE_SECS)
                {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
        filenames.sort();

        let mut max_ts: u128 = 0;
        let mut live = Vec::new();
        for fname in filenames {
            if let Some(prefix) = fname.split('-').next()
                && let Ok(ts) = prefix.parse::<u128>()
            {
                max_ts = max_ts.max(ts);
            }
            let path = qdir.join(&fname);
            let is_self = preserve_filename == Some(fname.as_str());
            let raw = match std::fs::read_to_string(&path) {
                Ok(raw) => raw,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                // Propagate transient/system errors (EMFILE, ENFILE, PermissionDenied, etc.)
                // WITHOUT unlinking live waiter tickets!
                Err(e) => return Err(e.into()),
            };
            match serde_json::from_str::<QueueTicket>(&raw) {
                Ok(ticket) if is_self || !ticket.is_stale(now) => {
                    live.push((fname, ticket));
                }
                Ok(_) => {
                    let _ = std::fs::remove_file(&path);
                }
                Err(_) if is_self => {}
                Err(_) => {
                    // Only unlink corrupt JSON after a brief grace window so non-atomic staging
                    // cannot be prematurely removed.
                    let is_past_grace = std::fs::metadata(&path)
                        .and_then(|m| m.modified())
                        .map(|mtime| {
                            let mtime_utc: DateTime<Utc> = mtime.into();
                            now.signed_duration_since(mtime_utc)
                                >= Duration::seconds(CORRUPT_TICKET_GRACE_SECS)
                        })
                        .unwrap_or(false);
                    if is_past_grace {
                        let _ = std::fs::remove_file(&path);
                    } else {
                        // Fail closed while inside the grace window: insert a conservative
                        // blocking placeholder covering all devices so younger waiters cannot
                        // jump ahead of a still-settling earlier ticket.
                        live.push((fname.clone(), QueueTicket::settling_placeholder(fname, now)));
                    }
                }
            }
        }
        Ok((live, max_ts))
    }

    fn format_busy_summary(
        store: &LeaseStore,
        candidates: &[String],
        now: DateTime<Utc>,
        ahead_count: usize,
    ) -> String {
        let holders: Vec<String> = candidates
            .iter()
            .filter_map(|dev_id| {
                store
                    .leases
                    .iter()
                    .find(|l| l.device_id == *dev_id)
                    .map(|l| {
                        format!(
                            "{dev_id} held by `{}` ({}s remaining)",
                            l.owner,
                            l.remaining_secs(now)
                        )
                    })
            })
            .collect();
        if holders.is_empty() && ahead_count > 0 {
            format!("{ahead_count} earlier waiter(s) ahead in FIFO queue")
        } else if holders.is_empty() {
            "no candidate device currently available".to_string()
        } else if ahead_count > 0 {
            format!(
                "{}; {ahead_count} earlier waiter(s) ahead in FIFO queue",
                holders.join(", ")
            )
        } else {
            holders.join(", ")
        }
    }

    /// List all non-expired leases (also prunes stale entries without rewriting when clean).
    pub fn list(&self) -> Result<Vec<DeviceLease>> {
        self.with_exclusive_store(|store, _, _| Ok(store.leases.clone()))
    }

    /// Remove expired and dead-PID leases and return how many were pruned.
    pub fn prune(&self) -> Result<usize> {
        self.with_exclusive_store_and_pruned(|_, _, _, removed| Ok(removed))
    }

    /// Check whether automatic lease guarding is enabled (`IOSMUX_AUTO_LEASE` != `0`/`false`/`off`).
    pub fn auto_lease_enabled() -> bool {
        match std::env::var("IOSMUX_AUTO_LEASE") {
            Ok(v) => !matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "0" | "false" | "off" | "no"
            ),
            Err(_) => true,
        }
    }

    /// Resolve the default owner string for CLI/MCP auto-leases.
    /// Honors `IOSMUX_LEASE_OWNER` if set and non-empty.
    pub fn default_owner(context: &str) -> String {
        if let Ok(v) = std::env::var("IOSMUX_LEASE_OWNER") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        format!("{context}:{}", std::process::id())
    }

    /// Guard a mutating device operation with an automatic TTL lease.
    ///
    /// - Returns `Ok(None)` when `IOSMUX_AUTO_LEASE=0`.
    /// - Idempotently extends (never shortens!) if `owner` already holds the device.
    /// - Acquires a fresh lease if the device is unleased and no FIFO waiter is ahead.
    /// - Returns `Err(IosmuxError::PhaseViolation)` if another owner holds an active lease.
    pub fn ensure_auto_lease(
        &self,
        device_id: &str,
        owner: &str,
        ttl_secs: u64,
        note: Option<String>,
    ) -> Result<Option<DeviceLease>> {
        self.ensure_auto_lease_fenced(device_id, owner, None, ttl_secs, note)
    }

    /// Atomically verify fencing (when `expected_token` is `Some`), recover cleanly from
    /// uncontested idle TTL expiry, and extend-only (never shorten) or acquire an auto-lease.
    ///
    /// - If an active lease exists for `device_id`:
    ///   - Same `owner`: verifies `expected_token` (if `Some`), extends with
    ///     `max(existing_expiry, now + ttl_secs)`, and returns `Ok(Some(lease))`.
    ///   - Other `owner`: fails closed with `PhaseViolation`.
    /// - If NO active lease exists for `device_id`:
    ///   - If `expected_token` is `Some(tok)`: checks `device_last_holder[device_id]`.
    ///     If it still matches `(owner, tok)` (our own lease idled out with no foreign
    ///     holder or force-release in between), acquires a fresh lease (`new_token > tok`).
    ///     Otherwise fails closed with `PhaseViolation("fencing check failed ...")`.
    ///   - Respects pending live FIFO `lease-queue/` waiters for other owners before acquiring.
    pub fn ensure_auto_lease_fenced(
        &self,
        device_id: &str,
        owner: &str,
        expected_token: Option<u64>,
        ttl_secs: u64,
        note: Option<String>,
    ) -> Result<Option<DeviceLease>> {
        if !Self::auto_lease_enabled() {
            return Ok(None);
        }
        let ttl = ttl_secs.clamp(1, 86_400) as i64;
        let pid = Some(default_lease_pid(owner));
        let lease = self.with_exclusive_store(|store, now, dirty| {
            if let Some(existing) = store.leases.iter_mut().find(|l| l.device_id == device_id) {
                if existing.owner == owner {
                    if let Some(tok) = expected_token
                        && existing.fencing_token != tok
                    {
                        return Err(IosmuxError::PhaseViolation {
                            host: device_id.to_string(),
                            detail: format!(
                                "fencing check failed for `{device_id}`: stale fencing token {tok}, current token is {} (owner `{owner}`)",
                                existing.fencing_token
                            ),
                        });
                    }
                    Self::refresh_existing_lease(existing, ttl, note, now, true);
                    *dirty = true;
                    return Ok(existing.clone());
                }
                return Err(IosmuxError::PhaseViolation {
                    host: device_id.to_string(),
                    detail: format!(
                        "device `{device_id}` is already leased by `{}` ({}s remaining, lease_id={})",
                        existing.owner,
                        existing.remaining_secs(now),
                        existing.lease_id
                    ),
                });
            }

            if let Some(tok) = expected_token {
                match store.device_last_holder.get(device_id) {
                    Some(last) if last.owner == owner && last.fencing_token == tok => {}
                    Some(last) => {
                        return Err(IosmuxError::PhaseViolation {
                            host: device_id.to_string(),
                            detail: format!(
                                "fencing check failed for `{device_id}`: lease expired and device was subsequently held by `{}` (token {}); expected owner `{owner}` (token {tok})",
                                last.owner, last.fencing_token
                            ),
                        });
                    }
                    None => {
                        return Err(IosmuxError::PhaseViolation {
                            host: device_id.to_string(),
                            detail: format!(
                                "fencing check failed for `{device_id}`: no matching prior lease (expected owner `{owner}`, token {tok}; lease was forcibly released or cleared)"
                            ),
                        });
                    }
                }
            }

            self.ensure_no_fifo_waiter_ahead(device_id, owner, now)?;
            let lease = Self::build_new_lease(store, device_id, owner, ttl, note, pid, now);
            store.leases.push(lease.clone());
            *dirty = true;
            Ok(lease)
        })?;
        Ok(Some(lease))
    }

    /// Acquire an exclusive lease on a specific `device_id`, bound to the current process PID.
    /// If the same `owner` already holds the device, transparently renews its TTL.
    pub fn acquire(
        &self,
        device_id: &str,
        owner: &str,
        ttl_secs: u64,
        note: Option<String>,
    ) -> Result<DeviceLease> {
        self.acquire_with_pid(
            device_id,
            owner,
            ttl_secs,
            note,
            Some(default_lease_pid(owner)),
        )
    }

    /// Acquire an exclusive lease on a specific `device_id` with an explicit optional `pid`.
    ///
    /// Pass `pid: None` for detached TTL-only leases (e.g. manual one-shot CLI `lease acquire`)
    /// that must outlive the acquiring command, or `pid: Some(pid)` to enable automatic dead-PID
    /// and PID-reuse reaping when the owning process crashes.
    pub fn acquire_with_pid(
        &self,
        device_id: &str,
        owner: &str,
        ttl_secs: u64,
        note: Option<String>,
        pid: Option<u32>,
    ) -> Result<DeviceLease> {
        let ttl = ttl_secs.clamp(1, 86_400) as i64;
        self.with_exclusive_store(|store, now, dirty| {
            if let Some(existing) = store.leases.iter_mut().find(|l| l.device_id == device_id) {
                if existing.owner == owner {
                    Self::refresh_existing_lease(existing, ttl, note, now, false);
                    *dirty = true;
                    return Ok(existing.clone());
                }
                return Err(IosmuxError::PhaseViolation {
                    host: device_id.to_string(),
                    detail: format!(
                        "device `{device_id}` is already leased by `{}` ({}s remaining, lease_id={})",
                        existing.owner,
                        existing.remaining_secs(now),
                        existing.lease_id
                    ),
                });
            }
            self.ensure_no_fifo_waiter_ahead(device_id, owner, now)?;
            let lease = Self::build_new_lease(store, device_id, owner, ttl, note, pid, now);
            store.leases.push(lease.clone());
            *dirty = true;
            Ok(lease)
        })
    }

    /// Acquire the first free enabled device matching optional `driver` / `kind` filters,
    /// bound to the current process PID.
    pub fn acquire_matching(
        &self,
        devices: &[DeviceConfig],
        driver_filter: Option<&str>,
        kind_filter: Option<&str>,
        owner: &str,
        ttl_secs: u64,
        note: Option<String>,
    ) -> Result<DeviceLease> {
        self.acquire_matching_with_pid(
            devices,
            driver_filter,
            kind_filter,
            owner,
            ttl_secs,
            note,
            Some(default_lease_pid(owner)),
        )
    }

    /// Acquire the first free enabled device matching optional `driver` / `kind` filters with an
    /// explicit optional `pid` (`None` for detached TTL-only leases, `Some(pid)` for PID-bound).
    #[allow(clippy::too_many_arguments)]
    pub fn acquire_matching_with_pid(
        &self,
        devices: &[DeviceConfig],
        driver_filter: Option<&str>,
        kind_filter: Option<&str>,
        owner: &str,
        ttl_secs: u64,
        note: Option<String>,
        pid: Option<u32>,
    ) -> Result<DeviceLease> {
        let ttl = ttl_secs.clamp(1, 86_400) as i64;
        let candidates: Vec<&DeviceConfig> = devices
            .iter()
            .filter(|d| d.enabled)
            .filter(|d| driver_filter.is_none_or(|f| d.driver.eq_ignore_ascii_case(f)))
            .filter(|d| {
                kind_filter.is_none_or(|k| {
                    let want = k.trim().to_ascii_lowercase();
                    let debug_name = format!("{:?}", d.kind).to_ascii_lowercase();
                    let serde_name = serde_json::to_value(d.kind)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_ascii_lowercase))
                        .unwrap_or_default();
                    debug_name.contains(&want) || serde_name.contains(&want)
                })
            })
            .collect();

        if candidates.is_empty() {
            return Err(IosmuxError::NoEligibleDriver {
                target: format!("driver={:?}, kind={:?}", driver_filter, kind_filter),
                reason: "no enabled devices match the requested lease filter".to_string(),
            });
        }

        self.with_exclusive_store(|store, now, dirty| {
            // Prefer a device already leased by this owner (idempotent re-acquire)
            for cand in &candidates {
                if let Some(existing) = store
                    .leases
                    .iter_mut()
                    .find(|l| l.device_id == cand.id && l.owner == owner)
                {
                    Self::refresh_existing_lease(existing, ttl, note, now, false);
                    *dirty = true;
                    return Ok(existing.clone());
                }
            }
            // Otherwise pick the first unleased candidate with no live FIFO waiter ahead.
            let (live_tickets, _) = self.scan_and_prune_queue_unlocked(now, None)?;
            let mut skipped_for_queue = 0usize;
            for cand in &candidates {
                if store.leases.iter().any(|l| l.device_id == cand.id) {
                    continue;
                }
                let claimed_by_waiter = live_tickets
                    .iter()
                    .any(|(_, t)| t.blocks_owner_on_device(owner, &cand.id));
                if claimed_by_waiter {
                    skipped_for_queue += 1;
                    continue;
                }
                let lease = Self::build_new_lease(store, &cand.id, owner, ttl, note, pid, now);
                store.leases.push(lease.clone());
                *dirty = true;
                return Ok(lease);
            }
            let detail = if skipped_for_queue > 0 {
                let cand_ids: Vec<String> = candidates.iter().map(|c| c.id.clone()).collect();
                let ahead = live_tickets
                    .iter()
                    .filter(|(_, t)| t.blocks_owner_on_any(owner, &cand_ids))
                    .count();
                format!(
                    "all {} matching device(s) are currently leased or reserved by FIFO waiters: {}",
                    candidates.len(),
                    Self::format_busy_summary(store, &cand_ids, now, ahead)
                )
            } else {
                format!(
                    "all {} matching device(s) are currently leased",
                    candidates.len()
                )
            };
            Err(IosmuxError::PhaseViolation {
                host: "lease-pool".to_string(),
                detail,
            })
        })
    }

    /// Verify that `device_id` is still actively leased by `owner` with `expected_token`.
    ///
    /// Fails with `IosmuxError::PhaseViolation` if the lease expired, was reaped/stolen by
    /// another owner, or has a different fencing token.
    pub fn verify_fencing(
        &self,
        device_id: &str,
        owner: &str,
        expected_token: u64,
    ) -> Result<DeviceLease> {
        self.with_exclusive_store(|store, _, _| {
            let Some(lease) = store.leases.iter().find(|l| l.device_id == device_id) else {
                return Err(IosmuxError::PhaseViolation {
                    host: device_id.to_string(),
                    detail: format!(
                        "fencing check failed for `{device_id}`: no active lease (expected owner `{owner}`, token {expected_token}; lease expired or released)"
                    ),
                });
            };
            if lease.owner != owner {
                return Err(IosmuxError::PhaseViolation {
                    host: device_id.to_string(),
                    detail: format!(
                        "fencing check failed for `{device_id}`: lease owned by `{}` (token {}), expected `{owner}` (token {expected_token})",
                        lease.owner, lease.fencing_token
                    ),
                });
            }
            if lease.fencing_token != expected_token {
                return Err(IosmuxError::PhaseViolation {
                    host: device_id.to_string(),
                    detail: format!(
                        "fencing check failed for `{device_id}`: stale fencing token {expected_token}, current token is {} (owner `{owner}`)",
                        lease.fencing_token
                    ),
                });
            }
            Ok(lease.clone())
        })
    }

    /// Renew an active lease only if both `owner` and `expected_token` match.
    pub fn renew_fenced(
        &self,
        device_id: &str,
        owner: &str,
        expected_token: u64,
        ttl_secs: u64,
    ) -> Result<DeviceLease> {
        let ttl = ttl_secs.clamp(1, 86_400) as i64;
        self.with_exclusive_store(|store, now, dirty| {
            let Some(entry) = store.leases.iter_mut().find(|l| l.device_id == device_id) else {
                return Err(IosmuxError::PhaseViolation {
                    host: device_id.to_string(),
                    detail: format!(
                        "cannot renew `{device_id}`: no active lease (expected owner `{owner}`, token {expected_token})"
                    ),
                });
            };
            if entry.owner != owner {
                return Err(IosmuxError::PhaseViolation {
                    host: device_id.to_string(),
                    detail: format!(
                        "cannot renew `{device_id}`: lease owned by `{}` (token {}), expected `{owner}` (token {expected_token})",
                        entry.owner, entry.fencing_token
                    ),
                });
            }
            if entry.fencing_token != expected_token {
                return Err(IosmuxError::PhaseViolation {
                    host: device_id.to_string(),
                    detail: format!(
                        "cannot renew `{device_id}`: stale fencing token {expected_token}, current token is {}",
                        entry.fencing_token
                    ),
                });
            }
            entry.expires_at =
                Self::compute_refreshed_expiry(entry, ttl, now, true).to_rfc3339();
            entry.last_heartbeat_at = Some(now);
            *dirty = true;
            Ok(entry.clone())
        })
    }

    /// Renew an existing lease by `device_id` or `lease_id`.
    pub fn renew(
        &self,
        device_or_lease_id: &str,
        owner: Option<&str>,
        ttl_secs: u64,
    ) -> Result<DeviceLease> {
        let ttl = ttl_secs.clamp(1, 86_400) as i64;
        self.with_exclusive_store(|store, now, dirty| {
            let entry = store
                .leases
                .iter_mut()
                .find(|l| l.device_id == device_or_lease_id || l.lease_id == device_or_lease_id)
                .ok_or_else(|| {
                    IosmuxError::DeviceNotFound(format!(
                        "no active lease matching `{device_or_lease_id}`"
                    ))
                })?;
            if let Some(expected_owner) = owner
                && entry.owner != expected_owner
            {
                return Err(IosmuxError::PhaseViolation {
                    host: entry.device_id.clone(),
                    detail: format!(
                        "lease owned by `{}`, cannot renew as `{expected_owner}`",
                        entry.owner
                    ),
                });
            }
            entry.expires_at = Self::compute_refreshed_expiry(entry, ttl, now, true).to_rfc3339();
            entry.last_heartbeat_at = Some(now);
            *dirty = true;
            Ok(entry.clone())
        })
    }

    /// Release a lease by `device_id` or `lease_id`. Pass `force = true` to override owner checks.
    pub fn release(
        &self,
        device_or_lease_id: &str,
        owner: Option<&str>,
        force: bool,
    ) -> Result<DeviceLease> {
        self.with_exclusive_store(|store, _, dirty| {
            let idx = store
                .leases
                .iter()
                .position(|l| l.device_id == device_or_lease_id || l.lease_id == device_or_lease_id)
                .ok_or_else(|| {
                    IosmuxError::DeviceNotFound(format!(
                        "no active lease matching `{device_or_lease_id}`"
                    ))
                })?;
            if !force
                && let Some(expected_owner) = owner
                && store.leases[idx].owner != expected_owner
            {
                return Err(IosmuxError::PhaseViolation {
                    host: store.leases[idx].device_id.clone(),
                    detail: format!(
                        "lease owned by `{}`, pass --force to override",
                        store.leases[idx].owner
                    ),
                });
            }
            let removed = store.leases.remove(idx);
            if force {
                // Tombstone last holder so a forcibly evicted owner cannot silently recover via fencing.
                store.device_last_holder.remove(&removed.device_id);
            }
            *dirty = true;
            Ok(removed)
        })
    }

    /// Atomically release `device_id` ONLY if the active lease matches BOTH `owner` AND
    /// `expected_fencing_token` under the exclusive `leases.json` flock.
    ///
    /// Returns `Ok(Some(lease))` when released, or `Ok(None)` when absent or when a newer
    /// generation / different owner holds the device (eliminating TOCTOU races during orphan
    /// lease cleanup when replacement sessions share an owner string).
    pub fn release_if_fencing_matches(
        &self,
        device_id: &str,
        owner: &str,
        expected_fencing_token: u64,
    ) -> Result<Option<DeviceLease>> {
        self.with_exclusive_store(|store, _, dirty| {
            let Some(idx) = store.leases.iter().position(|l| l.device_id == device_id) else {
                return Ok(None);
            };
            if store.leases[idx].owner != owner
                || store.leases[idx].fencing_token != expected_fencing_token
            {
                return Ok(None);
            }
            let removed = store.leases.remove(idx);
            *dirty = true;
            Ok(Some(removed))
        })
    }

    /// Wait in fair FIFO order for an exclusive lease on `device_id` up to `wait_secs`,
    /// bound to the current process PID.
    pub async fn acquire_wait(
        &self,
        device_id: &str,
        owner: &str,
        ttl_secs: u64,
        purpose: Option<String>,
        wait_secs: u64,
    ) -> Result<DeviceLease> {
        self.acquire_wait_with_pid(
            device_id,
            owner,
            ttl_secs,
            purpose,
            wait_secs,
            Some(default_lease_pid(owner)),
        )
        .await
    }

    /// Wait in fair FIFO order for an exclusive lease on `device_id` up to `wait_secs` with an
    /// explicit optional `pid` (`None` for detached TTL-only leases, `Some(pid)` for PID-bound).
    pub async fn acquire_wait_with_pid(
        &self,
        device_id: &str,
        owner: &str,
        ttl_secs: u64,
        purpose: Option<String>,
        wait_secs: u64,
        pid: Option<u32>,
    ) -> Result<DeviceLease> {
        self.acquire_matching_wait_with_pid(
            &[device_id.to_string()],
            owner,
            ttl_secs,
            purpose,
            wait_secs,
            pid,
        )
        .await
    }

    /// Wait in fair FIFO order for an exclusive lease on any device in `candidate_device_ids`
    /// up to `wait_secs`, bound to the current process PID.
    ///
    /// Backed by a file-based FIFO ticket queue under `lease-queue/` adjacent to `leases.json`.
    /// Automatically reaps dead-PID and expired queue tickets, strictly honors head-of-line FIFO
    /// ordering per device, and cleans up its ticket on success, timeout, or drop/cancellation.
    pub async fn acquire_matching_wait(
        &self,
        candidate_device_ids: &[String],
        owner: &str,
        ttl_secs: u64,
        purpose: Option<String>,
        wait_secs: u64,
    ) -> Result<DeviceLease> {
        self.acquire_matching_wait_with_pid(
            candidate_device_ids,
            owner,
            ttl_secs,
            purpose,
            wait_secs,
            Some(default_lease_pid(owner)),
        )
        .await
    }

    /// Wait in fair FIFO order for an exclusive lease on any device in `candidate_device_ids`
    /// up to `wait_secs` with an explicit optional `pid` recorded on the acquired lease.
    ///
    /// Note: the transient FIFO queue ticket itself always tracks the waiting process's PID so a
    /// crashed waiter never blocks waiters behind it, while the resulting `DeviceLease` records
    /// `pid` (`None` for detached CLI leases, `Some(pid)` for PID-bound leases).
    pub async fn acquire_matching_wait_with_pid(
        &self,
        candidate_device_ids: &[String],
        owner: &str,
        ttl_secs: u64,
        purpose: Option<String>,
        wait_secs: u64,
        pid: Option<u32>,
    ) -> Result<DeviceLease> {
        let mut candidates: Vec<String> = Vec::with_capacity(candidate_device_ids.len());
        for dev in candidate_device_ids {
            let trimmed = dev.trim();
            if !trimmed.is_empty() && !candidates.iter().any(|c| c == trimmed) {
                candidates.push(trimmed.to_string());
            }
        }
        if candidates.is_empty() {
            return Err(IosmuxError::NoEligibleDriver {
                target: "lease-queue".to_string(),
                reason: "no candidate device IDs provided for lease wait queue".to_string(),
            });
        }

        let ttl = ttl_secs.clamp(1, 86_400) as i64;
        let host_label = if candidates.len() == 1 {
            candidates[0].clone()
        } else {
            "lease-pool".to_string()
        };
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(wait_secs);

        // Step 1: Under exclusive lock, try immediate uncontended claim or atomically enqueue.
        let mgr_init = self.clone();
        let candidates_init = candidates.clone();
        let owner_init = owner.to_string();
        let purpose_init = purpose.clone();
        let init_outcome = tokio::task::spawn_blocking(move || {
            mgr_init.try_acquire_or_enqueue(
                &candidates_init,
                &owner_init,
                ttl,
                purpose_init,
                wait_secs,
                pid,
            )
        })
        .await
        .map_err(|e| IosmuxError::Config(format!("lease queue task failed: {e}")))??;

        let (ticket_filename, mut guard) = match init_outcome {
            EnqueueOutcome::Acquired(lease) => return Ok(lease),
            EnqueueOutcome::Busy(summary) => {
                return Err(IosmuxError::PhaseViolation {
                    host: host_label,
                    detail: format!(
                        "timed out after {wait_secs}s waiting for lease on [{}]: {summary}",
                        candidates.join(", ")
                    ),
                });
            }
            EnqueueOutcome::Enqueued {
                ticket_filename,
                guard,
            } => (ticket_filename, guard),
        };

        // Step 2: Bounded-backoff poll loop while holding our FIFO ticket.
        let mut backoff_ms: u64 = 25;
        const MAX_BACKOFF_MS: u64 = 200;

        loop {
            let now_inst = tokio::time::Instant::now();
            let final_attempt = now_inst >= deadline;
            if !final_attempt {
                let remaining = deadline.saturating_duration_since(now_inst);
                tokio::time::sleep(std::time::Duration::from_millis(backoff_ms).min(remaining))
                    .await;
                backoff_ms = (backoff_ms * 2).min(MAX_BACKOFF_MS);
            }

            let mgr_poll = self.clone();
            let candidates_poll = candidates.clone();
            let owner_poll = owner.to_string();
            let purpose_poll = purpose.clone();
            let ticket_poll = ticket_filename.clone();
            let poll_outcome = tokio::task::spawn_blocking(move || {
                mgr_poll.try_claim_queued_ticket(
                    &candidates_poll,
                    &owner_poll,
                    ttl,
                    purpose_poll,
                    &ticket_poll,
                    pid,
                )
            })
            .await
            .map_err(|e| IosmuxError::Config(format!("lease queue poll task failed: {e}")))??;

            match poll_outcome {
                ClaimPollOutcome::Acquired(lease) => {
                    guard.disarm();
                    return Ok(lease);
                }
                ClaimPollOutcome::Pending(summary) => {
                    if final_attempt || tokio::time::Instant::now() >= deadline {
                        // Explicitly drop guard to remove our ticket before returning timeout.
                        drop(guard);
                        return Err(IosmuxError::PhaseViolation {
                            host: host_label,
                            detail: format!(
                                "timed out after {wait_secs}s waiting for lease on [{}]: {summary}",
                                candidates.join(", ")
                            ),
                        });
                    }
                }
            }
        }
    }

    fn try_acquire_or_enqueue(
        &self,
        candidates: &[String],
        owner: &str,
        ttl: i64,
        purpose: Option<String>,
        wait_secs: u64,
        lease_pid: Option<u32>,
    ) -> Result<EnqueueOutcome> {
        self.with_exclusive_store(|store, now, dirty| {
            let (live_tickets, max_ts) = self.scan_and_prune_queue_unlocked(now, None)?;

            // Idempotent re-acquire if caller already holds one of the candidates.
            for dev_id in candidates {
                if let Some(existing) = store
                    .leases
                    .iter_mut()
                    .find(|l| l.device_id == *dev_id && l.owner == owner)
                {
                    Self::refresh_existing_lease(existing, ttl, purpose, now, false);
                    *dirty = true;
                    return Ok(EnqueueOutcome::Acquired(existing.clone()));
                }
            }

            // Fast path: pick the first free candidate that has no earlier live waiter targeting it.
            for dev_id in candidates {
                let is_leased = store.leases.iter().any(|l| l.device_id == *dev_id);
                if is_leased {
                    continue;
                }
                let claimed_by_earlier_waiter = live_tickets
                    .iter()
                    .any(|(_, t)| t.blocks_owner_on_device(owner, dev_id));
                if !claimed_by_earlier_waiter {
                    let lease =
                        Self::build_new_lease(store, dev_id, owner, ttl, purpose, lease_pid, now);
                    store.leases.push(lease.clone());
                    *dirty = true;
                    return Ok(EnqueueOutcome::Acquired(lease));
                }
            }

            let ahead = live_tickets
                .iter()
                .filter(|(_, t)| t.blocks_owner_on_any(owner, candidates))
                .count();

            if wait_secs == 0 {
                return Ok(EnqueueOutcome::Busy(Self::format_busy_summary(
                    store, candidates, now, ahead,
                )));
            }

            // Atomically create a monotonically ordered FIFO ticket under leases.lock.
            // Does NOT dirty leases.json (avoiding unnecessary write+fsync of the lease store).
            let qdir = self.queue_dir();
            std::fs::create_dir_all(&qdir)?;
            let now_nanos = now.timestamp_nanos_opt().unwrap_or(0).max(0) as u128;
            let ts = if max_ts > 0 {
                now_nanos.max(max_ts.saturating_add(1))
            } else {
                now_nanos
            };
            let waiter_pid = std::process::id();
            let seq = QUEUE_TICKET_SEQ.fetch_add(1, Ordering::Relaxed);
            let ticket_filename = format!("{ts:020}-{waiter_pid:010}-{seq:010}.json");
            let ticket_path = qdir.join(&ticket_filename);
            let tmp_path = qdir.join(format!(".{ticket_filename}.tmp"));

            let ticket = QueueTicket {
                ticket_id: ticket_filename.clone(),
                owner: owner.to_string(),
                candidate_device_ids: candidates.to_vec(),
                pid: waiter_pid,
                host: crate::sessions::local_hostname(),
                proc_start_ticks: crate::sessions::read_local_process_start_ticks(waiter_pid),
                enqueued_at: now,
                expires_at: now + Duration::seconds(wait_secs.max(1) as i64),
                blocks_all_devices: false,
            };
            std::fs::write(&tmp_path, serde_json::to_string(&ticket)?)?;
            std::fs::rename(&tmp_path, &ticket_path)?;

            Ok(EnqueueOutcome::Enqueued {
                ticket_filename,
                guard: QueueTicketGuard::new(ticket_path),
            })
        })
    }

    fn try_claim_queued_ticket(
        &self,
        candidates: &[String],
        owner: &str,
        ttl: i64,
        purpose: Option<String>,
        ticket_filename: &str,
        lease_pid: Option<u32>,
    ) -> Result<ClaimPollOutcome> {
        let ticket_path = self.queue_dir().join(ticket_filename);
        self.with_exclusive_store(|store, now, dirty| {
            let (live_tickets, _) =
                self.scan_and_prune_queue_unlocked(now, Some(ticket_filename))?;

            // Idempotent re-acquire if caller already holds one of the candidates.
            for dev_id in candidates {
                if let Some(existing) = store
                    .leases
                    .iter_mut()
                    .find(|l| l.device_id == *dev_id && l.owner == owner)
                {
                    Self::refresh_existing_lease(existing, ttl, purpose, now, false);
                    *dirty = true;
                    let _ = std::fs::remove_file(&ticket_path);
                    return Ok(ClaimPollOutcome::Acquired(existing.clone()));
                }
            }

            // Only claim a free candidate if NO earlier live waiter (filename < ticket_filename)
            // is also waiting on that candidate.
            for dev_id in candidates {
                let is_leased = store.leases.iter().any(|l| l.device_id == *dev_id);
                if is_leased {
                    continue;
                }
                let blocked_by_earlier_waiter = live_tickets.iter().any(|(fname, t)| {
                    fname.as_str() < ticket_filename && t.blocks_owner_on_device(owner, dev_id)
                });
                if !blocked_by_earlier_waiter {
                    let lease =
                        Self::build_new_lease(store, dev_id, owner, ttl, purpose, lease_pid, now);
                    store.leases.push(lease.clone());
                    *dirty = true;
                    let _ = std::fs::remove_file(&ticket_path);
                    return Ok(ClaimPollOutcome::Acquired(lease));
                }
            }

            let ahead = live_tickets
                .iter()
                .filter(|(fname, t)| {
                    fname.as_str() < ticket_filename && t.blocks_owner_on_any(owner, candidates)
                })
                .count();
            Ok(ClaimPollOutcome::Pending(Self::format_busy_summary(
                store, candidates, now, ahead,
            )))
        })
    }
}

fn generate_lease_id(device_id: &str, now: DateTime<Utc>, fencing_token: u64) -> String {
    let ts = now.timestamp_millis();
    let pid = std::process::id();
    let seed = format!("{device_id}:{ts}:{pid}:{fencing_token}");
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in seed.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("lease-{:012x}", h & 0x0000_ffff_ffff_ffff)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::DeviceKind;

    fn temp_mgr(tag: &str) -> (PathBuf, LeaseManager) {
        let dir =
            std::env::temp_dir().join(format!("iosmux-lease-test-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        (dir.clone(), LeaseManager::at_dir(&dir))
    }

    #[test]
    fn acquire_conflict_renew_and_release_work() {
        let (dir, mgr) = temp_mgr("basic");
        let l1 = mgr
            .acquire("usb-iphone", "agent-a", 300, Some("qa".into()))
            .unwrap();
        assert_eq!(l1.device_id, "usb-iphone");

        // Different owner is blocked
        let err = mgr.acquire("usb-iphone", "agent-b", 300, None);
        assert!(err.is_err());

        // Same owner idempotently renews
        let l1_again = mgr.acquire("usb-iphone", "agent-a", 600, None).unwrap();
        assert_eq!(l1_again.lease_id, l1.lease_id);

        // Renew by lease_id works
        let renewed = mgr.renew(&l1.lease_id, Some("agent-a"), 900).unwrap();
        assert_eq!(renewed.device_id, "usb-iphone");

        // Non-force release by wrong owner rejected
        assert!(mgr.release("usb-iphone", Some("agent-b"), false).is_err());

        // Force release succeeds
        let released = mgr.release("usb-iphone", Some("agent-b"), true).unwrap();
        assert_eq!(released.lease_id, l1.lease_id);
        assert!(mgr.list().unwrap().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn acquire_matching_picks_free_eligible_device() {
        let (dir, mgr) = temp_mgr("matching");
        let devices = vec![
            DeviceConfig {
                id: "usb-1".into(),
                driver: "usb".into(),
                kind: DeviceKind::PhysicalIphone,
                enabled: true,
                host: None,
                udid: None,
                pixel_density: 3,
                agent_device_cmd: None,
                sim_backend: Default::default(),
                split_view_detail_x_ratio: 0.34,
                split_view_min_diff: 0.65,
                timeout_secs: 90,
                stream_port: None,
                binary: None,
                park_mode: Default::default(),
                fidelity: Default::default(),
                simfb_max_inflight: 1,
                darling_rpc_spin: 256,
                simfb_surface_lock: false,
                simfb_copy_threads: 4,
                io_boot_max: "400M".into(),
                max_uptime_secs: 82800,
                darling_max_mem_mb: 256,
                x86sim_pool: None,
                x86sim_pool_needs: vec![],
                x86sim_features_preset: None,
                ignore_load_limit: false,
                disable_shared_jitcache_autosave: None,
                qmp_socket: None,
                vphone_cli: None,
                vphone_transport: None,
                vphone_socket: None,
                pregrant_tcc: true,
                park_with_qmp_stop: true,
                agent_iphone_cmd: None,
                agent_iphone_socket: None,
                agent_iphone_runtime_dir: None,
                bridge_control_lock: Some(false),
                device_ip: None,
                prefer_zero_wda_ios27: true,
                fleet_url: None,
                fleet_id: None,
                fleet_token: None,
                fleet_token_env: None,
                fleet_owner: None,
                fleet_bundle_id: None,
                fleet_ttl_secs: 300,
                fleet_prefer_tier: None,
                fleet_allow_insecure_http: false,
            },
            DeviceConfig {
                id: "usb-2".into(),
                driver: "usb".into(),
                kind: DeviceKind::PhysicalIpad,
                enabled: true,
                host: None,
                udid: None,
                pixel_density: 2,
                agent_device_cmd: None,
                sim_backend: Default::default(),
                split_view_detail_x_ratio: 0.34,
                split_view_min_diff: 0.65,
                timeout_secs: 90,
                stream_port: None,
                binary: None,
                park_mode: Default::default(),
                fidelity: Default::default(),
                simfb_max_inflight: 1,
                darling_rpc_spin: 256,
                simfb_surface_lock: false,
                simfb_copy_threads: 4,
                io_boot_max: "400M".into(),
                max_uptime_secs: 82800,
                darling_max_mem_mb: 256,
                x86sim_pool: None,
                x86sim_pool_needs: vec![],
                x86sim_features_preset: None,
                ignore_load_limit: false,
                disable_shared_jitcache_autosave: None,
                qmp_socket: None,
                vphone_cli: None,
                vphone_transport: None,
                vphone_socket: None,
                pregrant_tcc: true,
                park_with_qmp_stop: true,
                agent_iphone_cmd: None,
                agent_iphone_socket: None,
                agent_iphone_runtime_dir: None,
                bridge_control_lock: Some(false),
                device_ip: None,
                prefer_zero_wda_ios27: true,
                fleet_url: None,
                fleet_id: None,
                fleet_token: None,
                fleet_token_env: None,
                fleet_owner: None,
                fleet_bundle_id: None,
                fleet_ttl_secs: 300,
                fleet_prefer_tier: None,
                fleet_allow_insecure_http: false,
            },
        ];

        let first = mgr
            .acquire_matching(&devices, Some("usb"), None, "ci-1", 120, None)
            .unwrap();
        assert_eq!(first.device_id, "usb-1");

        let second = mgr
            .acquire_matching(&devices, Some("usb"), None, "ci-2", 120, None)
            .unwrap();
        assert_eq!(second.device_id, "usb-2");

        // Pool exhausted
        assert!(
            mgr.acquire_matching(&devices, Some("usb"), None, "ci-3", 120, None)
                .is_err()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ensure_auto_lease_renews_for_same_owner_and_blocks_other() {
        let (dir, mgr) = temp_mgr("auto");
        let first = mgr
            .ensure_auto_lease("sim-iphone", "agent-1", 120, Some("auto".into()))
            .unwrap()
            .expect("auto lease enabled by default");
        let second = mgr
            .ensure_auto_lease("sim-iphone", "agent-1", 180, None)
            .unwrap()
            .unwrap();
        assert_eq!(first.lease_id, second.lease_id);
        assert!(
            mgr.ensure_auto_lease("sim-iphone", "agent-2", 120, None)
                .is_err()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reaps_stale_dead_pid_cli_leases_automatically() {
        let (dir, mgr) = temp_mgr("deadpid");
        // PID 999_999_999 does not exist on Unix systems.
        let _ = mgr
            .acquire(
                "sim-iphone",
                "iosmux-cli:999999999",
                300,
                Some("cli:dev".into()),
            )
            .unwrap();
        // A new CLI process must immediately succeed because the previous PID is dead.
        let live_owner = format!("iosmux-cli:{}", std::process::id());
        let acquired = mgr
            .ensure_auto_lease("sim-iphone", &live_owner, 300, Some("cli:dev".into()))
            .unwrap()
            .expect("should reap dead PID lease and acquire");
        assert_eq!(acquired.owner, live_owner);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reaps_structured_dead_pid_for_custom_owner_and_legacy_mcp_session() {
        let (dir, mgr) = temp_mgr("structured-deadpid");
        std::fs::create_dir_all(&dir).unwrap();
        let now = Utc::now();
        let future = (now + Duration::seconds(600)).to_rfc3339();
        let local_host = crate::sessions::local_hostname();

        // Write a store with:
        // 1. Custom non-prefixed owner with dead structured PID on local host -> MUST reap.
        // 2. Custom owner on a DIFFERENT host with dead local PID -> MUST NOT reap locally.
        // 3. Legacy leases.json entry without structured `pid` (`iosmux-mcp:<dead>:<session>`) -> MUST reap.
        let store_json = serde_json::json!({
            "leases": [
                {
                    "lease_id": "lease-custom-dead",
                    "device_id": "sim-1",
                    "owner": "t3-thread-custom-name",
                    "acquired_at": now.to_rfc3339(),
                    "expires_at": future,
                    "pid": 999_999_999u32,
                    "host": local_host
                },
                {
                    "lease_id": "lease-remote-host",
                    "device_id": "sim-2",
                    "owner": "remote-ci-agent",
                    "acquired_at": now.to_rfc3339(),
                    "expires_at": future,
                    "pid": 999_999_999u32,
                    "host": "different-remote-host.invalid"
                },
                {
                    "lease_id": "lease-legacy-mcp",
                    "device_id": "sim-3",
                    "owner": "iosmux-mcp:999999999:sess-abc",
                    "acquired_at": now.to_rfc3339(),
                    "expires_at": future
                }
            ]
        });
        std::fs::write(
            dir.join("leases.json"),
            serde_json::to_string_pretty(&store_json).unwrap(),
        )
        .unwrap();

        let active = mgr.list().unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].device_id, "sim-2");

        // Acquiring sim-1 and sim-3 now succeeds and populates structured metadata.
        let acquired = mgr
            .acquire(
                "sim-1",
                "new-custom-agent",
                DEFAULT_AUTO_LEASE_TTL_SECS,
                None,
            )
            .unwrap();
        assert_eq!(acquired.pid, Some(std::process::id()));
        assert_eq!(acquired.host.as_deref(), Some(local_host.as_str()));
        assert!(acquired.last_heartbeat_at.is_some());
        assert!(acquired.fencing_token >= 1);

        #[cfg(target_os = "linux")]
        {
            assert!(acquired.proc_start_ticks.is_some());
            // Simulate PID reuse: same live PID, wrong proc_start_ticks -> must be reaped!
            let mut reused = acquired.clone();
            reused.proc_start_ticks = reused.proc_start_ticks.map(|t| t.wrapping_add(42));
            assert!(reused.is_stale_dead_pid());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fencing_tokens_are_monotonic_and_verify_fencing_rejects_stale_holders() {
        let (dir, mgr) = temp_mgr("fencing");
        let l1 = mgr.acquire("sim-1", "agent-a", 60, None).unwrap();
        assert_eq!(l1.fencing_token, 1);

        // Valid verification passes.
        let verified = mgr
            .verify_fencing("sim-1", "agent-a", l1.fencing_token)
            .unwrap();
        assert_eq!(verified.fencing_token, 1);

        // Wrong owner fails with PhaseViolation.
        assert!(matches!(
            mgr.verify_fencing("sim-1", "agent-b", l1.fencing_token),
            Err(IosmuxError::PhaseViolation { .. })
        ));

        // Wrong token fails with PhaseViolation.
        assert!(matches!(
            mgr.verify_fencing("sim-1", "agent-a", l1.fencing_token + 1),
            Err(IosmuxError::PhaseViolation { .. })
        ));

        // Idempotent renewal keeps the same fencing token.
        let l1_renewed = mgr.acquire("sim-1", "agent-a", 120, None).unwrap();
        assert_eq!(l1_renewed.fencing_token, 1);
        assert!(mgr.verify_fencing("sim-1", "agent-a", 1).is_ok());

        // Release and re-acquire by another agent -> strictly higher fencing token.
        mgr.release("sim-1", Some("agent-a"), false).unwrap();
        assert!(matches!(
            mgr.verify_fencing("sim-1", "agent-a", 1),
            Err(IosmuxError::PhaseViolation { .. })
        ));

        let l2 = mgr.acquire("sim-1", "agent-b", 60, None).unwrap();
        assert!(l2.fencing_token > l1.fencing_token);
        assert!(matches!(
            mgr.verify_fencing("sim-1", "agent-a", l1.fencing_token),
            Err(IosmuxError::PhaseViolation { .. })
        ));
        assert!(
            mgr.verify_fencing("sim-1", "agent-b", l2.fencing_token)
                .is_ok()
        );

        // Expire l2 by rewriting expires_at into the past, then re-acquire as same owner:
        // fencing token MUST still strictly increase so an old worker holding l2.fencing_token fails!
        mgr.with_exclusive_store(|store, now, dirty| {
            store.leases[0].expires_at = (now - Duration::seconds(5)).to_rfc3339();
            *dirty = true;
            Ok(())
        })
        .unwrap();
        assert!(matches!(
            mgr.verify_fencing("sim-1", "agent-b", l2.fencing_token),
            Err(IosmuxError::PhaseViolation { .. })
        ));
        let l3 = mgr.acquire("sim-1", "agent-b", 60, None).unwrap();
        assert!(l3.fencing_token > l2.fencing_token);
        assert!(matches!(
            mgr.verify_fencing("sim-1", "agent-b", l2.fencing_token),
            Err(IosmuxError::PhaseViolation { .. })
        ));
        assert!(
            mgr.verify_fencing("sim-1", "agent-b", l3.fencing_token)
                .is_ok()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn heartbeat_guard_renews_when_pulsed_and_expires_when_stalled() {
        let (dir, mgr) = temp_mgr("heartbeat");
        let lease = mgr.acquire("sim-hb", "agent-hb", 3, None).unwrap();
        let initial_hb = lease.last_heartbeat_at.unwrap();

        let guard = LeaseHeartbeatGuard::start(
            mgr.clone(),
            "sim-hb".into(),
            "agent-hb".into(),
            lease.fencing_token,
            3,
            2,
        );
        assert_eq!(guard.fencing_token(), lease.fencing_token);

        // Phase 1: Keep pulsing every 200ms for 3.6s (longer than 3s TTL; renew interval is 1s,
        // max_idle is 2s to tolerate parallel test CPU load). Lease MUST stay alive and advance.
        for _ in 0..18 {
            guard.pulse();
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        let still_alive = mgr
            .verify_fencing("sim-hb", "agent-hb", lease.fencing_token)
            .expect("pulsed lease must stay alive past initial TTL");
        assert!(still_alive.last_heartbeat_at.unwrap() > initial_hb);

        // Phase 2: Simulate a live but stalled/hung agent — stop pulsing while guard stays alive.
        // Within max_idle_secs (2s) + ttl_secs (3s) + scheduling margin, the lease MUST expire.
        let expire_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut expired = false;
        while tokio::time::Instant::now() < expire_deadline {
            if matches!(
                mgr.verify_fencing("sim-hb", "agent-hb", lease.fencing_token),
                Err(IosmuxError::PhaseViolation { .. })
            ) {
                expired = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        }
        assert!(expired, "stalled unpulsed lease must expire automatically");
        assert!(mgr.list().unwrap().is_empty());

        // Another agent can now take over with a strictly higher fencing token.
        let takeover = mgr.acquire("sim-hb", "agent-next", 60, None).unwrap();
        assert!(takeover.fencing_token > lease.fencing_token);

        guard.stop();
        assert!(guard.is_stopped());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn count_queue_tickets(mgr: &LeaseManager) -> usize {
        let qdir = mgr.queue_dir();
        let Ok(rd) = std::fs::read_dir(&qdir) else {
            return 0;
        };
        rd.filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_str().is_some_and(|s| s.ends_with(".json")))
            .count()
    }

    async fn wait_for_queue_len(mgr: &LeaseManager, expected: usize) {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while tokio::time::Instant::now() < deadline {
            if count_queue_tickets(mgr) >= expected {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!(
            "timed out waiting for queue length {expected}, got {}",
            count_queue_tickets(mgr)
        );
    }

    #[tokio::test]
    async fn fifo_wait_queue_enforces_strict_order_and_cleans_tickets() {
        let (dir, mgr) = temp_mgr("fifo-order");
        let holder = mgr.acquire("sim-fifo", "holder", 60, None).unwrap();
        let order = Arc::new(Mutex::new(Vec::<(String, u64)>::new()));

        let mut handles = Vec::new();
        for (idx, owner) in ["waiter-1", "waiter-2", "waiter-3"].into_iter().enumerate() {
            let mgr_c = mgr.clone();
            let order_c = Arc::clone(&order);
            let owner_s = owner.to_string();
            let h = tokio::spawn(async move {
                let lease = mgr_c
                    .acquire_wait("sim-fifo", &owner_s, 60, Some("fifo-test".into()), 10)
                    .await
                    .expect("waiter should acquire in FIFO turn");
                order_c
                    .lock()
                    .unwrap()
                    .push((owner_s.clone(), lease.fencing_token));
                tokio::time::sleep(std::time::Duration::from_millis(40)).await;
                mgr_c.release("sim-fifo", Some(&owner_s), false).unwrap();
                lease
            });
            handles.push(h);
            wait_for_queue_len(&mgr, idx + 1).await;
        }

        // Release initial holder -> waiters MUST acquire in strict 1 -> 2 -> 3 order.
        mgr.release("sim-fifo", Some("holder"), false).unwrap();
        for h in handles {
            h.await.unwrap();
        }

        let recorded = order.lock().unwrap().clone();
        let owners: Vec<&str> = recorded.iter().map(|(o, _)| o.as_str()).collect();
        assert_eq!(owners, vec!["waiter-1", "waiter-2", "waiter-3"]);
        assert!(holder.fencing_token < recorded[0].1);
        assert!(recorded[0].1 < recorded[1].1);
        assert!(recorded[1].1 < recorded[2].1);
        assert_eq!(count_queue_tickets(&mgr), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fifo_queue_reaps_dead_and_expired_waiters_and_handles_matching_wait() {
        let (dir, mgr) = temp_mgr("fifo-reap");
        let qdir = mgr.queue_dir();
        std::fs::create_dir_all(&qdir).unwrap();
        let now = Utc::now();

        // Plant a dead-PID head-of-line ticket AND an expired head-of-line ticket.
        let dead_ticket = QueueTicket {
            ticket_id: "00000000000000000001-0999999999-0000000001.json".into(),
            owner: "crashed-agent".into(),
            candidate_device_ids: vec!["sim-a".into(), "sim-b".into()],
            pid: 999_999_999,
            host: crate::sessions::local_hostname(),
            proc_start_ticks: None,
            enqueued_at: now - Duration::seconds(10),
            expires_at: now + Duration::seconds(600),
            blocks_all_devices: false,
        };
        std::fs::write(
            qdir.join(&dead_ticket.ticket_id),
            serde_json::to_string(&dead_ticket).unwrap(),
        )
        .unwrap();

        let expired_ticket = QueueTicket {
            ticket_id: "00000000000000000002-0000000002-0000000002.json".into(),
            owner: "expired-agent".into(),
            candidate_device_ids: vec!["sim-a".into()],
            pid: std::process::id(),
            host: crate::sessions::local_hostname(),
            proc_start_ticks: crate::sessions::read_local_process_start_ticks(std::process::id()),
            enqueued_at: now - Duration::seconds(60),
            expires_at: now - Duration::seconds(5),
            blocks_all_devices: false,
        };
        std::fs::write(
            qdir.join(&expired_ticket.ticket_id),
            serde_json::to_string(&expired_ticket).unwrap(),
        )
        .unwrap();

        // Hold sim-a; leave sim-b free. Dead/expired tickets MUST be reaped so live waiter claims sim-b immediately!
        mgr.acquire("sim-a", "holder-a", 60, None).unwrap();
        let acquired = mgr
            .acquire_matching_wait(
                &["sim-a".into(), "sim-b".into()],
                "live-agent",
                60,
                Some("pool".into()),
                5,
            )
            .await
            .unwrap();
        assert_eq!(acquired.device_id, "sim-b");
        assert_eq!(acquired.note.as_deref(), Some("pool"));
        assert_eq!(count_queue_tickets(&mgr), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fifo_queue_cleans_ticket_on_timeout_and_drop_cancellation() {
        let (dir, mgr) = temp_mgr("fifo-cancel");
        mgr.acquire("sim-busy", "holder", 60, None).unwrap();

        // 1. Timeout returns PhaseViolation with holder diagnostic and cleans up ticket.
        let err = mgr
            .acquire_wait("sim-busy", "impatient", 60, None, 1)
            .await
            .unwrap_err();
        match err {
            IosmuxError::PhaseViolation { host, detail } => {
                assert_eq!(host, "sim-busy");
                assert!(detail.contains("holder"), "detail={detail}");
            }
            other => panic!("expected PhaseViolation, got {other:?}"),
        }
        assert_eq!(count_queue_tickets(&mgr), 0);

        // 2. External cancellation / drop while queued cleans up ticket immediately.
        let cancelled = tokio::time::timeout(
            std::time::Duration::from_millis(120),
            mgr.acquire_wait("sim-busy", "cancelled-waiter", 60, None, 30),
        )
        .await;
        assert!(cancelled.is_err(), "future should time out and be dropped");
        assert_eq!(count_queue_tickets(&mgr), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn detached_pid_none_lease_survives_and_refresh_preserves_detached_state() {
        let (dir, mgr) = temp_mgr("detached-pid");

        // Detached TTL-only lease (pid: None) has no PID and is NOT considered dead.
        let detached = mgr
            .acquire_with_pid(
                "sim-detached",
                "ci-agent-1",
                600,
                Some("manual".into()),
                None,
            )
            .unwrap();
        assert_eq!(detached.pid, None);
        assert_eq!(detached.proc_start_ticks, None);
        assert!(!detached.is_stale_dead_pid());
        assert_eq!(mgr.list().unwrap().len(), 1);

        // Refreshing via regular `acquire` (e.g. ensure_auto_lease from a short-lived CLI)
        // or `renew` MUST NOT stamp the caller's PID onto the detached lease.
        let refreshed = mgr
            .acquire("sim-detached", "ci-agent-1", 600, None)
            .unwrap();
        assert_eq!(refreshed.lease_id, detached.lease_id);
        assert_eq!(refreshed.pid, None);
        let renewed = mgr.renew("sim-detached", Some("ci-agent-1"), 900).unwrap();
        assert_eq!(renewed.pid, None);

        // Detached wait acquisition also preserves `pid: None`.
        let waited = mgr
            .acquire_wait_with_pid("sim-detached-2", "ci-agent-2", 600, None, 2, None)
            .await
            .unwrap();
        assert_eq!(waited.pid, None);
        assert!(!waited.is_stale_dead_pid());

        // Explicit dead PID passed to `acquire_with_pid` IS reaped automatically.
        let dead = mgr
            .acquire_with_pid(
                "sim-explicit-dead",
                "ci-agent-3",
                600,
                None,
                Some(999_999_999),
            )
            .unwrap();
        assert_eq!(dead.pid, Some(999_999_999));
        assert!(dead.is_stale_dead_pid());
        let active = mgr.list().unwrap();
        assert!(!active.iter().any(|l| l.device_id == "sim-explicit-dead"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn read_only_operations_and_pending_fifo_polls_do_not_rewrite_leases_json() {
        use std::os::unix::fs::MetadataExt;

        let (dir, mgr) = temp_mgr("no-rewrite-ro");
        let lease = mgr.acquire("sim-ro", "holder", 600, None).unwrap();
        let state_path = dir.join("leases.json");
        let ino_before = std::fs::metadata(&state_path).unwrap().ino();

        // Read-only `list`, `verify_fencing`, and `prune` (nothing stale) must NOT rewrite/rename.
        assert_eq!(mgr.list().unwrap().len(), 1);
        assert!(
            mgr.verify_fencing("sim-ro", "holder", lease.fencing_token)
                .is_ok()
        );
        assert_eq!(mgr.prune().unwrap(), 0);
        // Contended non-mutating acquire error must NOT rewrite/rename.
        assert!(mgr.acquire("sim-ro", "other", 60, None).is_err());
        // Pending FIFO wait-queue polls must NOT rewrite/rename leases.json either!
        let _ = tokio::time::timeout(
            std::time::Duration::from_millis(120),
            mgr.acquire_wait("sim-ro", "waiter", 60, None, 10),
        )
        .await;

        let ino_after = std::fs::metadata(&state_path).unwrap().ino();
        assert_eq!(
            ino_before, ino_after,
            "read-only lease ops and pending FIFO polls must not rewrite+fsync leases.json"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ensure_auto_lease_and_heartbeat_never_shorten_explicit_long_ttl() {
        let (dir, mgr) = temp_mgr("extend-only");

        let parse_exp = |l: &DeviceLease| {
            DateTime::parse_from_rfc3339(&l.expires_at)
                .unwrap()
                .with_timezone(&Utc)
        };
        let explicit = mgr
            .acquire_with_pid("sim-long", "agent-a", 3600, Some("manual".into()), None)
            .unwrap();
        let initial_expiry = parse_exp(&explicit);

        // Auto-lease renewal with a short TTL (60s) must NEVER shorten the 3600s lease.
        let after_auto = mgr
            .ensure_auto_lease("sim-long", "agent-a", 60, Some("exec tap".into()))
            .unwrap()
            .expect("auto-lease enabled");
        assert!(
            parse_exp(&after_auto) >= initial_expiry,
            "ensure_auto_lease shortened expiry from {initial_expiry} to {}",
            after_auto.expires_at
        );
        assert!(after_auto.remaining_secs(Utc::now()) > 3000);
        assert_eq!(after_auto.pid, None);

        // Fenced auto-lease renewal and heartbeat `renew_fenced` must also preserve the longer TTL.
        let after_fenced = mgr
            .ensure_auto_lease_fenced(
                "sim-long",
                "agent-a",
                Some(explicit.fencing_token),
                60,
                None,
            )
            .unwrap()
            .expect("auto-lease enabled");
        assert!(parse_exp(&after_fenced) >= initial_expiry);

        let after_hb = mgr
            .renew_fenced("sim-long", "agent-a", explicit.fencing_token, 60)
            .unwrap();
        assert!(parse_exp(&after_hb) >= initial_expiry);

        // A *longer* auto-lease TTL extends forward normally.
        let extended = mgr
            .ensure_auto_lease("sim-long", "agent-a", 7200, None)
            .unwrap()
            .expect("auto-lease enabled");
        assert!(parse_exp(&extended) > initial_expiry);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ensure_auto_lease_fenced_idle_recovery_vs_foreign_or_forced_eviction() {
        let (dir, mgr) = temp_mgr("fenced-idle");

        let expire_device = |device_id: &str| {
            let mut store = mgr.read_store_unlocked().unwrap();
            for l in &mut store.leases {
                if l.device_id == device_id {
                    l.expires_at = (Utc::now() - Duration::seconds(10)).to_rfc3339();
                }
            }
            mgr.write_store_unlocked(&store).unwrap();
        };

        // 1. Acquire initial lease and simulate uncontested idle expiry.
        let l1 = mgr
            .ensure_auto_lease_fenced("sim-fence", "agent-a", None, 60, Some("init".into()))
            .unwrap()
            .expect("auto-lease enabled");
        expire_device("sim-fence");

        // Same owner with last fencing token recovers cleanly with a strictly higher token!
        let l2 = mgr
            .ensure_auto_lease_fenced(
                "sim-fence",
                "agent-a",
                Some(l1.fencing_token),
                60,
                Some("idle-recover".into()),
            )
            .unwrap()
            .expect("auto-lease enabled");
        assert_eq!(l2.owner, "agent-a");
        assert!(l2.fencing_token > l1.fencing_token);

        // 2. Stale token while same owner already holds a newer active lease MUST fail closed.
        let stale_err = mgr
            .ensure_auto_lease_fenced("sim-fence", "agent-a", Some(l1.fencing_token), 60, None)
            .unwrap_err();
        assert!(
            matches!(stale_err, IosmuxError::PhaseViolation { ref detail, .. } if detail.contains("fencing check failed")),
            "expected fencing check failure, got {stale_err:?}"
        );

        // 3. Idle expiry followed by foreign acquire + release MUST fail closed for old token.
        expire_device("sim-fence");
        let foreign = mgr.acquire("sim-fence", "agent-b", 60, None).unwrap();
        assert!(foreign.fencing_token > l2.fencing_token);
        mgr.release("sim-fence", Some("agent-b"), false).unwrap();

        let foreign_err = mgr
            .ensure_auto_lease_fenced("sim-fence", "agent-a", Some(l2.fencing_token), 60, None)
            .unwrap_err();
        assert!(
            matches!(foreign_err, IosmuxError::PhaseViolation { ref detail, .. } if detail.contains("fencing check failed")),
            "expected foreign-intervention fencing failure, got {foreign_err:?}"
        );

        // 4. Explicit force-release tombstones `device_last_holder` so old token fails closed.
        let l3 = mgr
            .ensure_auto_lease_fenced("sim-fence", "agent-a", None, 60, None)
            .unwrap()
            .expect("auto-lease enabled");
        mgr.release("sim-fence", None, true).unwrap();

        let force_err = mgr
            .ensure_auto_lease_fenced("sim-fence", "agent-a", Some(l3.fencing_token), 60, None)
            .unwrap_err();
        assert!(
            matches!(force_err, IosmuxError::PhaseViolation { ref detail, .. } if detail.contains("fencing check failed")),
            "expected force-release tombstone fencing failure, got {force_err:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_waiting_acquire_and_auto_lease_respect_fifo_queue() {
        let (dir, mgr) = temp_mgr("fifo-no-jump");
        let qdir = mgr.queue_dir();
        std::fs::create_dir_all(&qdir).unwrap();
        let now = Utc::now();

        // Plant a live FIFO queue ticket for `waiter-1` waiting on `sim-q`.
        let ticket = QueueTicket {
            ticket_id: "00000000000000000001-0000000001-0000000001.json".into(),
            owner: "waiter-1".into(),
            candidate_device_ids: vec!["sim-q".into()],
            pid: std::process::id(),
            host: crate::sessions::local_hostname(),
            proc_start_ticks: crate::sessions::read_local_process_start_ticks(std::process::id()),
            enqueued_at: now - Duration::seconds(1),
            expires_at: now + Duration::seconds(300),
            blocks_all_devices: false,
        };
        std::fs::write(
            qdir.join(&ticket.ticket_id),
            serde_json::to_string(&ticket).unwrap(),
        )
        .unwrap();

        // Non-waiting acquire, auto-lease, and acquire_matching for another owner MUST NOT jump ahead!
        let err_acq = mgr.acquire("sim-q", "jumper", 60, None).unwrap_err();
        assert!(
            matches!(err_acq, IosmuxError::PhaseViolation { ref detail, .. } if detail.contains("waiter-1")),
            "expected FIFO queue rejection for acquire, got {err_acq:?}"
        );

        let err_auto = mgr
            .ensure_auto_lease("sim-q", "jumper", 60, None)
            .unwrap_err();
        assert!(
            matches!(err_auto, IosmuxError::PhaseViolation { ref detail, .. } if detail.contains("waiter-1")),
            "expected FIFO queue rejection for ensure_auto_lease, got {err_auto:?}"
        );

        let devices: Vec<DeviceConfig> = vec![
            serde_json::from_value(serde_json::json!({
                "id": "sim-q",
                "driver": "sim",
                "kind": "iphone_sim",
                "udid": "UDID-Q",
                "enabled": true
            }))
            .unwrap(),
        ];
        let err_match = mgr
            .acquire_matching(&devices, None, None, "jumper", 60, None)
            .unwrap_err();
        assert!(
            matches!(err_match, IosmuxError::PhaseViolation { .. }),
            "expected FIFO queue rejection for acquire_matching, got {err_match:?}"
        );

        // The queued waiter itself IS allowed to acquire `sim-q`.
        let lease = mgr.acquire("sim-q", "waiter-1", 60, None).unwrap();
        assert_eq!(lease.owner, "waiter-1");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn release_if_fencing_matches_is_atomic_across_same_owner_generations() {
        let (dir, mgr) = temp_mgr("cas-release");

        let gen1 = mgr.acquire("sim-cas", "same-owner", 60, None).unwrap();
        mgr.release("sim-cas", Some("same-owner"), false).unwrap();
        let gen2 = mgr.acquire("sim-cas", "same-owner", 60, None).unwrap();
        assert!(gen2.fencing_token > gen1.fencing_token);

        // Stale generation token MUST NOT release gen2 even though owner strings are identical.
        assert!(
            mgr.release_if_fencing_matches("sim-cas", "same-owner", gen1.fencing_token)
                .unwrap()
                .is_none()
        );
        assert_eq!(mgr.list().unwrap().len(), 1);

        // Matching generation token releases cleanly.
        let released = mgr
            .release_if_fencing_matches("sim-cas", "same-owner", gen2.fencing_token)
            .unwrap()
            .expect("matching fencing token must release");
        assert_eq!(released.fencing_token, gen2.fencing_token);
        assert!(mgr.list().unwrap().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn acquire_matching_accepts_snake_case_and_debug_kind_filters() {
        let (dir, mgr) = temp_mgr("kind-filter");
        let devices: Vec<DeviceConfig> = vec![
            serde_json::from_value(serde_json::json!({
                "id": "sim-1",
                "driver": "sim",
                "kind": "iphone_sim",
                "enabled": true
            }))
            .unwrap(),
            serde_json::from_value(serde_json::json!({
                "id": "usb-1",
                "driver": "usb",
                "kind": "physical_iphone",
                "enabled": true
            }))
            .unwrap(),
        ];

        let sim = mgr
            .acquire_matching(&devices, None, Some("iphone_sim"), "a1", 60, None)
            .unwrap();
        assert_eq!(sim.device_id, "sim-1");
        assert_eq!(sim.lease_id.len(), 18);

        let usb = mgr
            .acquire_matching(&devices, None, Some("PhysicalIphone"), "a2", 60, None)
            .unwrap();
        assert_eq!(usb.device_id, "usb-1");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn heartbeat_guard_outside_tokio_runtime_reports_stopped() {
        let (dir, mgr) = temp_mgr("hb-no-rt");
        let guard = LeaseHeartbeatGuard::start(mgr, "sim-no-rt".into(), "owner".into(), 1, 30, 10);
        assert!(guard.is_stopped());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_fifo_ticket_propagates_io_error_without_unlinking_live_waiter() {
        use std::os::unix::fs::PermissionsExt;

        let (dir, mgr) = temp_mgr("fifo-emfile-protect");
        let qdir = mgr.queue_dir();
        std::fs::create_dir_all(&qdir).unwrap();
        let now = Utc::now();

        let waiter_a_fname = "00000000000000000010-0000000001-0000000001.json";
        let waiter_a_path = qdir.join(waiter_a_fname);
        let live_ticket = QueueTicket {
            ticket_id: waiter_a_fname.into(),
            owner: "waiter-a".into(),
            candidate_device_ids: vec!["sim-1".into()],
            pid: std::process::id(),
            host: crate::sessions::local_hostname(),
            proc_start_ticks: crate::sessions::read_local_process_start_ticks(std::process::id()),
            enqueued_at: now,
            expires_at: now + Duration::seconds(300),
            blocks_all_devices: false,
        };
        std::fs::write(&waiter_a_path, serde_json::to_string(&live_ticket).unwrap()).unwrap();

        // Simulate a non-NotFound read error on Waiter A's live ticket:
        // - Non-root: chmod 000 triggers EACCES on read_to_string while directory remains writable
        //   (so the old buggy `remove_file` WOULD have silently deleted Waiter A's ticket!).
        // - Root fallback: also verify a non-NotFound EISDIR entry fails closed without unlinking.
        let is_root = unsafe { libc::geteuid() == 0 };
        if !is_root {
            std::fs::set_permissions(&waiter_a_path, std::fs::Permissions::from_mode(0o000))
                .unwrap();

            let err = mgr
                .acquire("sim-1", "waiter-b", 60, None)
                .expect_err("unreadable FIFO ticket must propagate I/O error");
            assert!(
                matches!(err, IosmuxError::Io(_)),
                "expected IosmuxError::Io, got {err:?}"
            );
            assert!(
                waiter_a_path.exists(),
                "Waiter A's live ticket must NOT be deleted on non-NotFound read error"
            );
            assert!(
                mgr.list().unwrap().is_empty(),
                "Waiter B must NOT steal the lease while Waiter A's ticket failed to read"
            );

            // Restore readability -> Waiter A's ticket is intact and still blocks Waiter B.
            std::fs::set_permissions(&waiter_a_path, std::fs::Permissions::from_mode(0o644))
                .unwrap();
            let blocked = mgr
                .acquire("sim-1", "waiter-b", 60, None)
                .expect_err("Waiter A ahead in FIFO queue must still block Waiter B");
            assert!(matches!(blocked, IosmuxError::PhaseViolation { .. }));
        } else {
            let dir_ticket = qdir.join("00000000000000000005-0000000001-0000000001.json");
            std::fs::create_dir(&dir_ticket).unwrap();
            let err = mgr
                .scan_and_prune_queue_unlocked(now, None)
                .expect_err("EISDIR must propagate I/O error");
            assert!(matches!(err, IosmuxError::Io(_)));
            assert!(dir_ticket.exists());
            let _ = std::fs::remove_dir(&dir_ticket);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fifo_queue_sweeps_stale_tmp_files_and_preserves_fresh_staging_files() {
        let (dir, mgr) = temp_mgr("fifo-tmp-sweep");
        let qdir = mgr.queue_dir();
        std::fs::create_dir_all(&qdir).unwrap();
        let now = Utc::now();

        let orphan_tmp = qdir.join(".00000000000000000001-0000000001-0000000001.json.tmp");
        std::fs::write(&orphan_tmp, r#"{"partial":true"#).unwrap();

        // Immediately at `now`, the fresh `.tmp` staging file must be preserved.
        mgr.scan_and_prune_queue_unlocked(now, None).unwrap();
        assert!(
            orphan_tmp.exists(),
            "fresh .tmp staging file must not be removed before 60s"
        );

        // Once older than 60s, the orphaned `.tmp` file must be swept automatically.
        mgr.scan_and_prune_queue_unlocked(now + Duration::seconds(90), None)
            .unwrap();
        assert!(
            !orphan_tmp.exists(),
            "stale orphaned .tmp file (>60s) must be pruned"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fresh_unparseable_fifo_ticket_blocks_newer_waiter_until_grace_expires() {
        let (dir, mgr) = temp_mgr("fifo-settling-block");
        let qdir = mgr.queue_dir();
        std::fs::create_dir_all(&qdir).unwrap();

        // Plant a fresh partial/unparseable earlier ticket (inside the 2s grace window).
        let settling_fname = "00000000000000000001-0000000001-0000000001.json";
        let settling_path = qdir.join(settling_fname);
        std::fs::write(&settling_path, r#"{"ticket_id":"partial-write"#).unwrap();

        // 1. Non-waiting acquire / auto-lease / acquire_matching MUST NOT cut ahead.
        let err_acq = mgr
            .acquire("sim-q", "newer-waiter", 60, None)
            .expect_err("fresh unparseable earlier ticket must block acquire");
        assert!(matches!(err_acq, IosmuxError::PhaseViolation { .. }));
        assert!(
            settling_path.exists(),
            "fresh unparseable ticket must not be prematurely unlinked inside grace window"
        );

        let err_auto = mgr
            .ensure_auto_lease("sim-q", "newer-waiter", 60, None)
            .expect_err("fresh unparseable earlier ticket must block ensure_auto_lease");
        assert!(matches!(err_auto, IosmuxError::PhaseViolation { .. }));

        let devices: Vec<DeviceConfig> = vec![
            serde_json::from_value(serde_json::json!({
                "id": "sim-q",
                "driver": "sim",
                "kind": "iphone_sim",
                "udid": "UDID-Q",
                "enabled": true
            }))
            .unwrap(),
        ];
        let err_match = mgr
            .acquire_matching(&devices, None, None, "newer-waiter", 60, None)
            .expect_err("fresh unparseable earlier ticket must block acquire_matching");
        assert!(matches!(err_match, IosmuxError::PhaseViolation { .. }));

        // 2. Waiting acquire with wait_secs=0 and queued poll with a later filename MUST stay blocked.
        let err_wait0 = mgr
            .acquire_wait("sim-q", "newer-waiter", 60, None, 0)
            .await
            .expect_err("fresh unparseable earlier ticket must block acquire_wait(0)");
        assert!(matches!(err_wait0, IosmuxError::PhaseViolation { .. }));

        let later_fname = "00000000000000000002-0000000002-0000000002.json";
        let later_outcome = mgr
            .try_claim_queued_ticket(
                &["sim-q".into()],
                "newer-waiter",
                60,
                None,
                later_fname,
                None,
            )
            .unwrap();
        assert!(
            matches!(later_outcome, ClaimPollOutcome::Pending(_)),
            "later queued waiter must remain Pending while earlier ticket is settling"
        );

        // 3. Once the corrupt ticket ages past the 2s grace window, it is pruned and acquire succeeds.
        let stale_mtime = std::time::SystemTime::now() - std::time::Duration::from_secs(5);
        OpenOptions::new()
            .write(true)
            .open(&settling_path)
            .unwrap()
            .set_modified(stale_mtime)
            .unwrap();

        let acquired = mgr
            .acquire("sim-q", "newer-waiter", 60, None)
            .expect("aged corrupt ticket must be reaped after grace window");
        assert_eq!(acquired.owner, "newer-waiter");
        assert!(
            !settling_path.exists(),
            "aged corrupt ticket should be unlinked once past grace window"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
