//! Strict 2-Phase + Upload + Cold-Boot host concurrency guards.
//!
//! Coordinates host-level access across:
//! 1. **In-process async tasks** (`tokio::sync::RwLock`, `Semaphore`, `Mutex`)
//! 2. **Cross-process local CLI/MCP invocations** (fail-closed non-blocking `flock(2)` with bounded
//!    backoff, deadlines, JSON holder metadata, and cross-process `<host>.slot-0..N-1.lock` slot caps)
//! 3. **Multi-client remote macOS hosts over SSH** ([`RemoteHostLock`] when `HostConfig::uses_remote_lock()`)
//!
//! Phases:
//! - **Phase A (`BuildPermit`)**: Exclusive `<host>.phase.lock` (`LOCK_EX`), guaranteeing zero
//!   concurrent builds or simulator sessions (`xcodebuild`, `archive`, `codesign`).
//! - **Phase B (`CrawlPermit`)**: Shared `<host>.phase.lock` (`LOCK_SH`) + exclusive slot lock
//!   `<host>.slot-<k>.lock` (`LOCK_EX`, `0 <= k < max_concurrent_sims`), mutually exclusive with
//!   Phase A while strictly enforcing `max_concurrent_sims` across separate CLI/MCP processes.
//! - **Upload (`UploadPermit`)**: Exclusive `<host>.upload.lock` (`LOCK_EX`) serializing TestFlight
//!   `altool` uploads without shutting down or blocking Phase B simulator sessions.
//! - **Cold Boot (`ColdBootPermit`)**: Exclusive `<host>.coldboot.lock` (`LOCK_EX`) serializing
//!   simulator cold boots to prevent boot storms.

use std::collections::HashMap;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::{
    Mutex, OwnedMutexGuard, OwnedRwLockReadGuard, OwnedRwLockWriteGuard, OwnedSemaphorePermit,
    RwLock, Semaphore,
};

use crate::config::{DEFAULT_LOCK_TIMEOUT_SECS, HostConfig, IosmuxConfig};
use crate::error::{IosmuxError, Result};
use crate::remote_lock::{
    RemoteHostLock, RemoteLockLease, RemoteLockPhase, local_hostname, sanitize_lock_segment,
};
use crate::sessions::is_local_pid_alive;

const DEFAULT_LOCAL_LOCK_METADATA_TTL_SECS: u64 = 900;
const INITIAL_POLL_BACKOFF: Duration = Duration::from_millis(10);
const MAX_POLL_BACKOFF: Duration = Duration::from_millis(200);

/// Structured lock holder metadata stored as JSON inside exclusive lock files.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LockHolderInfo {
    pub pid: u32,
    pub host: String,
    pub op: String,
    pub phase: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<usize>,
    pub acquired_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl LockHolderInfo {
    pub fn for_current_process(
        op: impl Into<String>,
        phase: impl Into<String>,
        slot: Option<usize>,
        ttl: Duration,
    ) -> Self {
        let now = Utc::now();
        let ttl_secs = ttl.as_secs().max(1) as i64;
        Self {
            pid: std::process::id(),
            host: local_hostname(),
            op: op.into(),
            phase: phase.into(),
            slot,
            acquired_at: now,
            expires_at: now + chrono::Duration::seconds(ttl_secs),
        }
    }

    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        self.expires_at <= now
    }

    pub fn is_dead_local_pid(&self) -> bool {
        if self.pid <= 1 {
            return false;
        }
        self.host == local_hostname() && !is_local_pid_alive(self.pid)
    }

    pub fn is_stale(&self, now: DateTime<Utc>) -> bool {
        self.is_expired(now) || self.is_dead_local_pid()
    }

    pub fn summary(&self) -> String {
        let slot_part = self.slot.map(|s| format!(" slot={s}")).unwrap_or_default();
        format!(
            "pid={} host={} op={} phase={}{} acquired_at={} expires_at={}",
            self.pid,
            self.host,
            self.op,
            self.phase,
            slot_part,
            self.acquired_at.to_rfc3339(),
            self.expires_at.to_rfc3339()
        )
    }
}

/// Diagnostic snapshot of a single local lock file under the lock directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostLockFileStatus {
    pub lock_name: String,
    pub path: String,
    pub active_flock: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub holder: Option<LockHolderInfo>,
    pub stale: bool,
}

/// Full local lock inspection report for a configured host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostLockInspection {
    pub host: String,
    pub phase_state: String,
    pub cold_boot_state: String,
    pub upload_state: String,
    pub active_crawl_slots: Vec<usize>,
    pub locks: Vec<HostLockFileStatus>,
}

/// Report returned by [`break_stale_locks`] / [`HostPhaseManager::break_stale_locks`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StaleLockCleanupReport {
    pub host: String,
    pub cleared_files: Vec<String>,
    pub skipped_active_files: Vec<String>,
}

/// Snapshot of a host's current cross-process phase lock state (used by `iosmux watch`/`doctor`).
#[derive(Debug, Clone, Serialize)]
pub struct HostLockProbe {
    pub host: String,
    pub state: &'static str,
}

/// Default lock directory (`$XDG_RUNTIME_DIR/iosmux/locks` or `<temp_dir>/iosmux/locks`).
pub fn default_lock_dir() -> PathBuf {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("iosmux").join("locks")
}

fn lock_path_in_dir(dir: &Path, host: &str, suffix: &str) -> PathBuf {
    let safe = sanitize_lock_segment(host);
    dir.join(format!("{safe}.{suffix}.lock"))
}

fn read_holder_metadata_from_path(path: &Path) -> Option<LockHolderInfo> {
    let raw = std::fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    serde_json::from_str::<LockHolderInfo>(trimmed).ok()
}

fn format_holders_for_timeout(dir: &Path, host: &str, suffix: &str, max_slots: usize) -> String {
    let mut parts = Vec::new();
    let main_path = lock_path_in_dir(dir, host, suffix);
    if let Some(info) = read_holder_metadata_from_path(&main_path) {
        parts.push(format!("{suffix}: {}", info.summary()));
    }
    if suffix == "phase" {
        for slot in 0..max_slots.max(1) {
            let sp = lock_path_in_dir(dir, host, &format!("slot-{slot}"));
            if let Some(info) = read_holder_metadata_from_path(&sp) {
                parts.push(format!("slot-{slot}: {}", info.summary()));
            }
        }
    }
    if parts.is_empty() {
        "no holder metadata recorded".to_string()
    } else {
        parts.join("; ")
    }
}

/// Cross-process advisory `flock` guard (Unix). Fail-closed on OS/filesystem errors.
struct FileFlockGuard {
    file: File,
    clear_on_drop: bool,
}

impl FileFlockGuard {
    /// Fail-closed non-blocking `flock` acquisition.
    ///
    /// - `Ok(Some(guard))`: lock acquired.
    /// - `Ok(None)`: lock is currently held by another open file description (`EWOULDBLOCK`).
    /// - `Err(e)`: directory creation, file open, or `flock` failed with a real OS error (fail-closed!).
    fn acquire_kind(dir: &Path, host: &str, suffix: &str, exclusive: bool) -> Result<Option<Self>> {
        std::fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
        let path = lock_path_in_dir(dir, host, suffix);
        // CRITICAL: `truncate(false)` so opening never wipes an active holder's metadata before lock acquisition.
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)?;
        let op = if exclusive {
            libc::LOCK_EX | libc::LOCK_NB
        } else {
            libc::LOCK_SH | libc::LOCK_NB
        };
        // SAFETY: `file.as_raw_fd()` is a valid open file descriptor owned by `file`.
        let rc = unsafe { libc::flock(file.as_raw_fd(), op) };
        if rc == 0 {
            return Ok(Some(Self {
                file,
                clear_on_drop: false,
            }));
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK)
            || err.raw_os_error() == Some(libc::EAGAIN)
            || err.kind() == std::io::ErrorKind::WouldBlock
        {
            Ok(None)
        } else {
            Err(IosmuxError::Io(err))
        }
    }

    /// Write JSON holder metadata into an exclusively locked file without prior truncation on open.
    fn write_metadata(&mut self, info: &LockHolderInfo) -> Result<()> {
        let json = serde_json::to_vec_pretty(info)?;
        self.file.seek(SeekFrom::Start(0))?;
        self.file.write_all(&json)?;
        self.file.set_len(json.len() as u64)?;
        self.file.flush()?;
        self.clear_on_drop = true;
        Ok(())
    }

    /// Acquire a single flock with `LOCK_NB` polling + bounded backoff until `deadline`.
    async fn acquire_kind_with_deadline(
        spec: FlockWaitSpec<'_>,
        metadata: Option<&LockHolderInfo>,
    ) -> Result<Self> {
        let mut backoff = INITIAL_POLL_BACKOFF;
        loop {
            if let Some(mut guard) =
                Self::acquire_kind(spec.dir, spec.host, spec.suffix, spec.exclusive)?
            {
                if spec.exclusive
                    && let Some(info) = metadata
                {
                    guard.write_metadata(info)?;
                }
                return Ok(guard);
            }
            let now = Instant::now();
            if now >= spec.deadline {
                let holders = format_holders_for_timeout(
                    spec.dir,
                    spec.host,
                    spec.suffix,
                    spec.max_slots_for_diag,
                );
                let mode = if spec.exclusive {
                    "exclusive"
                } else {
                    "shared"
                };
                return Err(IosmuxError::PhaseViolation {
                    host: spec.host.to_string(),
                    detail: format!(
                        "timed out after {:.1}s acquiring {mode} `{}` lock | holders: [{holders}]",
                        spec.timeout.as_secs_f64(),
                        spec.suffix
                    ),
                });
            }
            let remaining = spec.deadline.saturating_duration_since(now);
            tokio::time::sleep(backoff.min(remaining)).await;
            backoff = (backoff * 2).min(MAX_POLL_BACKOFF);
        }
    }
}

struct FlockWaitSpec<'a> {
    dir: &'a Path,
    host: &'a str,
    suffix: &'a str,
    exclusive: bool,
    max_slots_for_diag: usize,
    timeout: Duration,
    deadline: Instant,
}

impl Drop for FileFlockGuard {
    fn drop(&mut self) {
        if self.clear_on_drop {
            let _ = self.file.seek(SeekFrom::Start(0));
            let _ = self.file.set_len(0);
            let _ = self.file.flush();
        }
        // SAFETY: valid open file descriptor; releasing advisory lock on drop.
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn cold_boot_mutex_for(host: &str) -> Arc<Mutex<()>> {
    static REGISTRY: OnceLock<std::sync::Mutex<HashMap<String, Arc<Mutex<()>>>>> = OnceLock::new();
    let map = REGISTRY.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    let mut guard = map.lock().expect("cold boot lock registry poisoned");
    guard
        .entry(host.to_string())
        .or_insert_with(|| Arc::new(Mutex::new(())))
        .clone()
}

/// Exclusive per-host cold-boot guard serializing concurrent simulator boots across
/// async tasks, separate CLI/MCP processes, and optional remote SSH hosts.
pub struct ColdBootPermit {
    pub host: String,
    holder: LockHolderInfo,
    remote: Option<RemoteLockLease>,
    _flock: FileFlockGuard,
    _inproc: OwnedMutexGuard<()>,
}

impl fmt::Debug for ColdBootPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ColdBootPermit")
            .field("host", &self.host)
            .field("holder", &self.holder)
            .field("has_remote_lock", &self.remote.is_some())
            .finish()
    }
}

impl ColdBootPermit {
    pub fn holder(&self) -> &LockHolderInfo {
        &self.holder
    }

    pub fn remote_lease(&self) -> Option<&RemoteLockLease> {
        self.remote.as_ref()
    }

    pub fn is_remote_lock_lost(&self) -> bool {
        self.remote.as_ref().is_some_and(RemoteLockLease::is_lost)
    }

    pub async fn wait_remote_lock_lost(&self) {
        match self.remote.as_ref() {
            Some(remote) => remote.wait_lost().await,
            None => std::future::pending().await,
        }
    }

    pub async fn release(mut self) -> Result<()> {
        if let Some(remote) = self.remote.take() {
            let _ = remote.release().await?;
        }
        Ok(())
    }
}

/// Exclusive Phase A permit (`xcodebuild`, `archive`, `codesign`).
pub struct BuildPermit {
    pub host: String,
    holder: LockHolderInfo,
    remote: Option<RemoteLockLease>,
    _flock: FileFlockGuard,
    _guard: OwnedRwLockWriteGuard<()>,
}

impl fmt::Debug for BuildPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BuildPermit")
            .field("host", &self.host)
            .field("holder", &self.holder)
            .field("has_remote_lock", &self.remote.is_some())
            .finish()
    }
}

impl BuildPermit {
    pub fn holder(&self) -> &LockHolderInfo {
        &self.holder
    }

    pub fn remote_lease(&self) -> Option<&RemoteLockLease> {
        self.remote.as_ref()
    }

    pub fn is_remote_lock_lost(&self) -> bool {
        self.remote.as_ref().is_some_and(RemoteLockLease::is_lost)
    }

    pub async fn wait_remote_lock_lost(&self) {
        match self.remote.as_ref() {
            Some(remote) => remote.wait_lost().await,
            None => std::future::pending().await,
        }
    }

    pub async fn release(mut self) -> Result<()> {
        if let Some(remote) = self.remote.take() {
            let _ = remote.release().await?;
        }
        Ok(())
    }
}

/// Shared Phase B simulator crawl permit holding a cross-process slot (`0..max_concurrent_sims-1`).
pub struct CrawlPermit {
    pub host: String,
    slot_index: usize,
    holder: LockHolderInfo,
    remote: Option<RemoteLockLease>,
    _slot_flock: FileFlockGuard,
    _phase_flock: FileFlockGuard,
    _slot: OwnedSemaphorePermit,
    _guard: OwnedRwLockReadGuard<()>,
}

impl fmt::Debug for CrawlPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CrawlPermit")
            .field("host", &self.host)
            .field("slot", &self.slot_index)
            .field("holder", &self.holder)
            .field("has_remote_lock", &self.remote.is_some())
            .finish()
    }
}

impl CrawlPermit {
    pub fn slot(&self) -> usize {
        self.slot_index
    }

    pub fn holder(&self) -> &LockHolderInfo {
        &self.holder
    }

    pub fn remote_lease(&self) -> Option<&RemoteLockLease> {
        self.remote.as_ref()
    }

    pub fn is_remote_lock_lost(&self) -> bool {
        self.remote.as_ref().is_some_and(RemoteLockLease::is_lost)
    }

    pub async fn wait_remote_lock_lost(&self) {
        match self.remote.as_ref() {
            Some(remote) => remote.wait_lost().await,
            None => std::future::pending().await,
        }
    }

    pub async fn release(mut self) -> Result<()> {
        if let Some(remote) = self.remote.take() {
            let _ = remote.release().await?;
        }
        Ok(())
    }
}

/// Exclusive TestFlight / App Store Connect upload permit (`<host>.upload.lock`).
/// Serializes uploads cleanly without shutting down or blocking Phase B simulator sessions.
pub struct UploadPermit {
    pub host: String,
    holder: LockHolderInfo,
    remote: Option<RemoteLockLease>,
    _flock: FileFlockGuard,
    _inproc: OwnedMutexGuard<()>,
}

impl fmt::Debug for UploadPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UploadPermit")
            .field("host", &self.host)
            .field("holder", &self.holder)
            .field("has_remote_lock", &self.remote.is_some())
            .finish()
    }
}

impl UploadPermit {
    pub fn holder(&self) -> &LockHolderInfo {
        &self.holder
    }

    pub fn remote_lease(&self) -> Option<&RemoteLockLease> {
        self.remote.as_ref()
    }

    pub fn is_remote_lock_lost(&self) -> bool {
        self.remote.as_ref().is_some_and(RemoteLockLease::is_lost)
    }

    pub async fn wait_remote_lock_lost(&self) {
        match self.remote.as_ref() {
            Some(remote) => remote.wait_lost().await,
            None => std::future::pending().await,
        }
    }

    pub async fn release(mut self) -> Result<()> {
        if let Some(remote) = self.remote.take() {
            let _ = remote.release().await?;
        }
        Ok(())
    }
}

/// Strict 2-Phase + Upload + Cold-Boot host concurrency manager, enforced in-process,
/// cross-process via fail-closed `flock`, and optionally on remote macOS hosts over SSH.
#[derive(Clone)]
pub struct HostPhaseManager {
    lock_dir: PathBuf,
    hosts: Arc<std::sync::Mutex<HashMap<String, Arc<HostPhaseGuard>>>>,
}

impl Default for HostPhaseManager {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for HostPhaseManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let host_names: Vec<String> = self
            .hosts
            .lock()
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        f.debug_struct("HostPhaseManager")
            .field("lock_dir", &self.lock_dir)
            .field("hosts", &host_names)
            .finish()
    }
}

pub struct HostPhaseGuard {
    host: String,
    lock_dir: PathBuf,
    max_concurrent_sims: usize,
    default_timeout: Duration,
    metadata_ttl: Duration,
    phase_lock: Arc<RwLock<()>>,
    crawl_slots: Arc<Semaphore>,
    upload_lock: Arc<Mutex<()>>,
    cold_boot_lock: Arc<Mutex<()>>,
    use_global_cold_boot_mutex: bool,
    remote_lock: Option<RemoteHostLock>,
    config_error: Option<String>,
}

impl fmt::Debug for HostPhaseGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostPhaseGuard")
            .field("host", &self.host)
            .field("lock_dir", &self.lock_dir)
            .field("max_concurrent_sims", &self.max_concurrent_sims)
            .field("default_timeout", &self.default_timeout)
            .field("remote_lock", &self.remote_lock)
            .finish()
    }
}

impl HostPhaseManager {
    pub fn new() -> Self {
        Self::with_lock_dir(default_lock_dir())
    }

    pub fn with_lock_dir(lock_dir: impl Into<PathBuf>) -> Self {
        Self {
            lock_dir: lock_dir.into(),
            hosts: Arc::new(std::sync::Mutex::new(HashMap::new())),
        }
    }

    /// Build a [`HostPhaseManager`] pre-configured for every host in [`IosmuxConfig`].
    pub fn from_config(cfg: &IosmuxConfig) -> Self {
        let mgr = Self::new();
        for (name, host_cfg) in &cfg.hosts {
            mgr.configure_host(name, host_cfg);
        }
        mgr
    }

    pub fn lock_dir(&self) -> &Path {
        &self.lock_dir
    }

    fn build_guard(
        &self,
        host: String,
        max_concurrent_sims: usize,
        default_timeout: Duration,
        metadata_ttl: Duration,
        remote_lock: Option<RemoteHostLock>,
        config_error: Option<String>,
    ) -> Arc<HostPhaseGuard> {
        let max_sims = max_concurrent_sims.max(1);
        let use_global = self.lock_dir == default_lock_dir();
        Arc::new(HostPhaseGuard {
            host,
            lock_dir: self.lock_dir.clone(),
            max_concurrent_sims: max_sims,
            default_timeout: default_timeout.max(Duration::from_millis(1)),
            metadata_ttl: metadata_ttl.max(Duration::from_secs(60)),
            phase_lock: Arc::new(RwLock::new(())),
            crawl_slots: Arc::new(Semaphore::new(max_sims)),
            upload_lock: Arc::new(Mutex::new(())),
            cold_boot_lock: Arc::new(Mutex::new(())),
            use_global_cold_boot_mutex: use_global,
            remote_lock,
            config_error,
        })
    }

    /// Register a host with a `max_concurrent_sims` cap if not already present.
    pub fn register_host(&self, host: impl Into<String>, max_concurrent_sims: usize) {
        let host = host.into();
        let mut map = self.hosts.lock().expect("phase manager mutex poisoned");
        map.entry(host.clone()).or_insert_with(|| {
            self.build_guard(
                host,
                max_concurrent_sims,
                Duration::from_secs(DEFAULT_LOCK_TIMEOUT_SECS),
                Duration::from_secs(DEFAULT_LOCAL_LOCK_METADATA_TTL_SECS),
                None,
                None,
            )
        });
    }

    /// Register a host's concurrency configuration from [`HostConfig`] if not already present,
    /// automatically enabling [`RemoteHostLock`] when `config.uses_remote_lock()` is true.
    ///
    /// Preserves any existing `Arc<HostPhaseGuard>` in `self.hosts` so active in-process permits
    /// are never orphaned or bypassed by a replacement lock instance.
    pub fn configure_host(&self, host: impl Into<String>, config: &HostConfig) {
        let host = host.into();
        let mut map = self.hosts.lock().expect("phase manager mutex poisoned");
        map.entry(host.clone()).or_insert_with(|| {
            let (remote_lock, config_error) = if config.uses_remote_lock() {
                match config
                    .ssh_target
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(ssh) => (Some(RemoteHostLock::for_ssh(host.clone(), ssh)), None),
                    None => (
                        None,
                        Some(format!(
                            "host `{host}` has `remote_lock` enabled without `ssh_target`"
                        )),
                    ),
                }
            } else {
                (None, None)
            };
            let timeout = Duration::from_secs(config.effective_lock_timeout_secs());
            let metadata_ttl = Duration::from_secs(
                config
                    .effective_build_timeout_secs()
                    .max(DEFAULT_LOCAL_LOCK_METADATA_TTL_SECS),
            );
            self.build_guard(
                host,
                config.max_concurrent_sims,
                timeout,
                metadata_ttl,
                remote_lock,
                config_error,
            )
        });
    }

    /// Configure a host from [`HostConfig`] ONLY if it is not already registered in this manager.
    pub fn ensure_host_configured(&self, host: impl Into<String>, config: &HostConfig) {
        self.configure_host(host, config);
    }

    /// Configure a host with an explicit [`RemoteHostLock`] (useful for tests with mock transports).
    pub fn configure_host_with_remote_lock(
        &self,
        host: impl Into<String>,
        max_concurrent_sims: usize,
        default_timeout: Duration,
        remote_lock: Option<RemoteHostLock>,
    ) {
        let host = host.into();
        let guard = self.build_guard(
            host.clone(),
            max_concurrent_sims,
            default_timeout,
            Duration::from_secs(DEFAULT_LOCAL_LOCK_METADATA_TTL_SECS),
            remote_lock,
            None,
        );
        let mut map = self.hosts.lock().expect("phase manager mutex poisoned");
        map.insert(host, guard);
    }

    pub fn guard_for(&self, host: &str) -> Arc<HostPhaseGuard> {
        let mut map = self.hosts.lock().expect("phase manager mutex poisoned");
        map.entry(host.to_string())
            .or_insert_with(|| {
                self.build_guard(
                    host.to_string(),
                    2,
                    Duration::from_secs(DEFAULT_LOCK_TIMEOUT_SECS),
                    Duration::from_secs(DEFAULT_LOCAL_LOCK_METADATA_TTL_SECS),
                    None,
                    None,
                )
            })
            .clone()
    }

    /// Inspect all local lock files and holder metadata for `host` in this manager's lock dir.
    pub fn inspect_host_locks(&self, host: &str) -> Result<HostLockInspection> {
        inspect_host_locks_in_dir(&self.lock_dir, host)
    }

    /// Clear stale metadata for `host` in this manager's lock dir.
    pub fn break_stale_locks(&self, host: &str) -> Result<StaleLockCleanupReport> {
        break_stale_locks_in_dir(&self.lock_dir, host)
    }

    /// Probe phase state for `host` in this manager's lock dir.
    pub fn probe_host_lock_local(&self, host: &str) -> HostLockProbe {
        probe_host_lock_in_dir(&self.lock_dir, host)
    }

    /// Probe upload lock state for `host` in this manager's lock dir.
    pub fn probe_upload_lock_local(&self, host: &str) -> HostLockProbe {
        probe_upload_lock_in_dir(&self.lock_dir, host)
    }

    /// Acquire an exclusive per-host serialized cold-boot permit (fail-closed, default 300s timeout).
    pub async fn acquire_cold_boot_lock(host: &str) -> Result<ColdBootPermit> {
        Self::acquire_cold_boot_lock_with_timeout(
            host,
            Duration::from_secs(DEFAULT_LOCK_TIMEOUT_SECS),
        )
        .await
    }

    /// Acquire an exclusive per-host serialized cold-boot permit with explicit deadline.
    pub async fn acquire_cold_boot_lock_with_timeout(
        host: &str,
        timeout: Duration,
    ) -> Result<ColdBootPermit> {
        let dir = default_lock_dir();
        let mtx = cold_boot_mutex_for(host);
        acquire_cold_boot_inner(
            &dir,
            host,
            mtx,
            timeout,
            Duration::from_secs(DEFAULT_LOCAL_LOCK_METADATA_TTL_SECS),
            None,
        )
        .await
    }

    /// Acquire an exclusive per-host serialized cold-boot permit configured from [`HostConfig`].
    ///
    /// Honors `host_cfg.effective_lock_timeout_secs()` and automatically engages
    /// [`RemoteHostLock`] over SSH when `host_cfg.uses_remote_lock()` is `true`.
    pub async fn acquire_cold_boot_lock_for_host(
        host_name: &str,
        host_cfg: &HostConfig,
    ) -> Result<ColdBootPermit> {
        let remote_lock = if host_cfg.uses_remote_lock() {
            let ssh = host_cfg
                .ssh_target
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    IosmuxError::Config(format!(
                        "host `{host_name}` has `remote_lock` enabled without `ssh_target`"
                    ))
                })?;
            Some(RemoteHostLock::for_ssh(host_name, ssh))
        } else {
            None
        };
        let timeout = Duration::from_secs(host_cfg.effective_lock_timeout_secs());
        let metadata_ttl = Duration::from_secs(
            host_cfg
                .effective_build_timeout_secs()
                .max(DEFAULT_LOCAL_LOCK_METADATA_TTL_SECS),
        );
        let dir = default_lock_dir();
        let mtx = cold_boot_mutex_for(host_name);
        acquire_cold_boot_inner(
            &dir,
            host_name,
            mtx,
            timeout,
            metadata_ttl,
            remote_lock.as_ref(),
        )
        .await
    }

    /// Acquire a cold-boot permit through this manager, applying `host_cfg` if `host_name` is
    /// not yet registered (useful when sharing a manager or injecting mock remote transports).
    pub async fn acquire_cold_boot_for_host(
        &self,
        host_name: &str,
        host_cfg: &HostConfig,
    ) -> Result<ColdBootPermit> {
        self.ensure_host_configured(host_name, host_cfg);
        self.guard_for(host_name).acquire_cold_boot().await
    }

    /// Non-blocking attempt to acquire the per-host serialized cold-boot permit.
    pub fn try_acquire_cold_boot_lock(host: &str) -> Result<Option<ColdBootPermit>> {
        let dir = default_lock_dir();
        let mtx = cold_boot_mutex_for(host);
        let Ok(inproc) = mtx.try_lock_owned() else {
            return Ok(None);
        };
        let Some(mut flock) = FileFlockGuard::acquire_kind(&dir, host, "coldboot", true)? else {
            return Ok(None);
        };
        let holder = LockHolderInfo::for_current_process(
            "cold_boot",
            "cold_boot",
            None,
            Duration::from_secs(DEFAULT_LOCAL_LOCK_METADATA_TTL_SECS),
        );
        flock.write_metadata(&holder)?;
        Ok(Some(ColdBootPermit {
            host: host.to_string(),
            holder,
            remote: None,
            _flock: flock,
            _inproc: inproc,
        }))
    }

    /// Non-blocking probe of the per-host cold-boot lock state (`idle` | `cold_booting`).
    pub fn probe_cold_boot_lock(host: &str) -> HostLockProbe {
        let mtx = cold_boot_mutex_for(host);
        let Ok(inproc) = mtx.try_lock() else {
            return HostLockProbe {
                host: host.to_string(),
                state: "cold_booting",
            };
        };
        let probe = probe_cold_boot_lock_in_dir(&default_lock_dir(), host);
        drop(inproc);
        probe
    }

    /// Non-blocking probe of cross-process `flock` state for a host (`idle` | `phase_b_crawl` | `phase_a_build`).
    pub fn probe_host_lock(host: &str) -> HostLockProbe {
        probe_host_lock_in_dir(&default_lock_dir(), host)
    }

    /// Non-blocking probe of cross-process upload lock state for a host (`idle` | `uploading`).
    pub fn probe_upload_lock(host: &str) -> HostLockProbe {
        probe_upload_lock_in_dir(&default_lock_dir(), host)
    }
}

async fn acquire_cold_boot_inner(
    dir: &Path,
    host: &str,
    mtx: Arc<Mutex<()>>,
    timeout: Duration,
    metadata_ttl: Duration,
    remote_lock: Option<&RemoteHostLock>,
) -> Result<ColdBootPermit> {
    let deadline = Instant::now() + timeout;
    let remaining_inproc = deadline.saturating_duration_since(Instant::now());
    let inproc = tokio::time::timeout(remaining_inproc, mtx.lock_owned())
        .await
        .map_err(|_| IosmuxError::PhaseViolation {
            host: host.to_string(),
            detail: format!(
                "timed out after {:.1}s waiting for in-process cold_boot lock",
                timeout.as_secs_f64()
            ),
        })?;
    let holder = LockHolderInfo::for_current_process("cold_boot", "cold_boot", None, metadata_ttl);
    let flock = FileFlockGuard::acquire_kind_with_deadline(
        FlockWaitSpec {
            dir,
            host,
            suffix: "coldboot",
            exclusive: true,
            max_slots_for_diag: 1,
            timeout,
            deadline,
        },
        Some(&holder),
    )
    .await?;
    let remote = if let Some(rl) = remote_lock {
        let rem = deadline.saturating_duration_since(Instant::now());
        Some(
            rl.acquire(RemoteLockPhase::ColdBoot, 1, "cold_boot", rem)
                .await?,
        )
    } else {
        None
    };
    Ok(ColdBootPermit {
        host: host.to_string(),
        holder,
        remote,
        _flock: flock,
        _inproc: inproc,
    })
}

impl HostPhaseGuard {
    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn max_concurrent_sims(&self) -> usize {
        self.max_concurrent_sims
    }

    pub fn default_timeout(&self) -> Duration {
        self.default_timeout
    }

    pub fn has_remote_lock(&self) -> bool {
        self.remote_lock.is_some()
    }

    pub fn remote_lock_key(&self) -> Option<&str> {
        self.remote_lock.as_ref().map(RemoteHostLock::host_key)
    }

    fn check_config(&self) -> Result<()> {
        if let Some(ref msg) = self.config_error {
            return Err(IosmuxError::Config(msg.clone()));
        }
        Ok(())
    }

    /// Acquire Phase A exclusive build permit using the host's configured timeout.
    pub async fn acquire_build(&self) -> Result<BuildPermit> {
        self.acquire_build_for_op("build", self.default_timeout)
            .await
    }

    /// Acquire Phase A exclusive build permit with an explicit wait deadline.
    pub async fn acquire_build_with_timeout(&self, timeout: Duration) -> Result<BuildPermit> {
        self.acquire_build_for_op("build", timeout).await
    }

    /// Acquire Phase A exclusive build permit recording a specific operation label (`xcodebuild`, `archive`, `codesign`).
    pub async fn acquire_build_for_op(&self, op: &str, timeout: Duration) -> Result<BuildPermit> {
        self.check_config()?;
        let deadline = Instant::now() + timeout;
        let rem = deadline.saturating_duration_since(Instant::now());
        let guard = tokio::time::timeout(rem, Arc::clone(&self.phase_lock).write_owned())
            .await
            .map_err(|_| {
                let holders = format_holders_for_timeout(
                    &self.lock_dir,
                    &self.host,
                    "phase",
                    self.max_concurrent_sims,
                );
                IosmuxError::PhaseViolation {
                    host: self.host.clone(),
                    detail: format!(
                        "timed out after {:.1}s acquiring Phase A build lock (op={op}, in-process waiters active) | holders: [{holders}]",
                        timeout.as_secs_f64()
                    ),
                }
            })?;

        let holder = LockHolderInfo::for_current_process(op, "build", None, self.metadata_ttl);
        let flock = FileFlockGuard::acquire_kind_with_deadline(
            FlockWaitSpec {
                dir: &self.lock_dir,
                host: &self.host,
                suffix: "phase",
                exclusive: true,
                max_slots_for_diag: self.max_concurrent_sims,
                timeout,
                deadline,
            },
            Some(&holder),
        )
        .await?;

        let remote = if let Some(ref rl) = self.remote_lock {
            let rem = deadline.saturating_duration_since(Instant::now());
            Some(
                rl.acquire(RemoteLockPhase::Build, self.max_concurrent_sims, op, rem)
                    .await?,
            )
        } else {
            None
        };

        Ok(BuildPermit {
            host: self.host.clone(),
            holder,
            remote,
            _flock: flock,
            _guard: guard,
        })
    }

    /// Non-blocking local attempt to acquire Phase A build permit.
    /// Fails closed if `remote_lock` is enabled (use async [`Self::acquire_build`]) or on OS errors.
    pub fn try_acquire_build(&self) -> Result<Option<BuildPermit>> {
        self.check_config()?;
        if self.remote_lock.is_some() {
            return Err(IosmuxError::Config(format!(
                "host `{}` uses remote_lock; use async `acquire_build()` instead of synchronous `try_acquire_build()`",
                self.host
            )));
        }
        let Ok(guard) = Arc::clone(&self.phase_lock).try_write_owned() else {
            return Ok(None);
        };
        let Some(mut flock) =
            FileFlockGuard::acquire_kind(&self.lock_dir, &self.host, "phase", true)?
        else {
            return Ok(None);
        };
        let holder = LockHolderInfo::for_current_process("build", "build", None, self.metadata_ttl);
        flock.write_metadata(&holder)?;
        Ok(Some(BuildPermit {
            host: self.host.clone(),
            holder,
            remote: None,
            _flock: flock,
            _guard: guard,
        }))
    }

    /// Acquire Phase B simulator crawl permit (enforcing cross-process `max_concurrent_sims` slot cap).
    pub async fn acquire_crawl(&self) -> Result<CrawlPermit> {
        self.acquire_crawl_for_op("crawl", self.default_timeout)
            .await
    }

    /// Acquire Phase B simulator crawl permit with an explicit wait deadline.
    pub async fn acquire_crawl_with_timeout(&self, timeout: Duration) -> Result<CrawlPermit> {
        self.acquire_crawl_for_op("crawl", timeout).await
    }

    /// Acquire Phase B simulator crawl permit recording a custom operation name.
    pub async fn acquire_crawl_for_op(&self, op: &str, timeout: Duration) -> Result<CrawlPermit> {
        self.check_config()?;
        let deadline = Instant::now() + timeout;
        let mut backoff = INITIAL_POLL_BACKOFF;

        // Acquire in-process read lock + semaphore + cross-process phase LOCK_SH + exclusive slot-k LOCK_EX.
        // If all cross-process slots are busy, release phase LOCK_SH before backing off so pending
        // Phase A builds are never starved by waiting crawlers.
        let (guard, slot_permit, phase_flock, slot_flock, slot_idx, holder) = loop {
            let blocked_reason: String;

            if let Ok(read_guard) = Arc::clone(&self.phase_lock).try_read_owned() {
                if let Ok(sem_permit) = Arc::clone(&self.crawl_slots).try_acquire_owned() {
                    if let Some(phase_flock) =
                        FileFlockGuard::acquire_kind(&self.lock_dir, &self.host, "phase", false)?
                    {
                        let mut acquired_slot: Option<(usize, FileFlockGuard)> = None;
                        for candidate in 0..self.max_concurrent_sims {
                            let suffix = format!("slot-{candidate}");
                            if let Some(slot_flock) = FileFlockGuard::acquire_kind(
                                &self.lock_dir,
                                &self.host,
                                &suffix,
                                true,
                            )? {
                                acquired_slot = Some((candidate, slot_flock));
                                break;
                            }
                        }
                        if let Some((slot_idx, mut slot_flock)) = acquired_slot {
                            let holder = LockHolderInfo::for_current_process(
                                op,
                                "crawl",
                                Some(slot_idx),
                                self.metadata_ttl,
                            );
                            slot_flock.write_metadata(&holder)?;
                            break (
                                read_guard,
                                sem_permit,
                                phase_flock,
                                slot_flock,
                                slot_idx,
                                holder,
                            );
                        }
                        // Release phase_flock before sleeping so builds aren't starved.
                        drop(phase_flock);
                        blocked_reason = format!(
                            "all {} cross-process simulator slot(s) busy",
                            self.max_concurrent_sims
                        );
                    } else {
                        blocked_reason = "Phase A build lock active".to_string();
                    }
                } else {
                    blocked_reason = format!(
                        "all {} in-process simulator slot(s) busy",
                        self.max_concurrent_sims
                    );
                }
            } else {
                blocked_reason = "in-process Phase A build lock active".to_string();
            }

            let now = Instant::now();
            if now >= deadline {
                let holders = format_holders_for_timeout(
                    &self.lock_dir,
                    &self.host,
                    "phase",
                    self.max_concurrent_sims,
                );
                return Err(IosmuxError::PhaseViolation {
                    host: self.host.clone(),
                    detail: format!(
                        "timed out after {:.1}s acquiring Phase B crawl lock (op={op}): {blocked_reason} | holders: [{holders}]",
                        timeout.as_secs_f64(),
                    ),
                });
            }
            let remaining = deadline.saturating_duration_since(now);
            tokio::time::sleep(backoff.min(remaining)).await;
            backoff = (backoff * 2).min(MAX_POLL_BACKOFF);
        };

        let remote = if let Some(ref rl) = self.remote_lock {
            let rem = deadline.saturating_duration_since(Instant::now());
            Some(
                rl.acquire(RemoteLockPhase::Crawl, self.max_concurrent_sims, op, rem)
                    .await?,
            )
        } else {
            None
        };

        Ok(CrawlPermit {
            host: self.host.clone(),
            slot_index: slot_idx,
            holder,
            remote,
            _slot_flock: slot_flock,
            _phase_flock: phase_flock,
            _slot: slot_permit,
            _guard: guard,
        })
    }

    /// Non-blocking local attempt to acquire Phase B simulator crawl permit + slot.
    pub fn try_acquire_crawl(&self) -> Result<Option<CrawlPermit>> {
        self.check_config()?;
        if self.remote_lock.is_some() {
            return Err(IosmuxError::Config(format!(
                "host `{}` uses remote_lock; use async `acquire_crawl()` instead of synchronous `try_acquire_crawl()`",
                self.host
            )));
        }
        let Ok(guard) = Arc::clone(&self.phase_lock).try_read_owned() else {
            return Ok(None);
        };
        let Ok(slot_permit) = Arc::clone(&self.crawl_slots).try_acquire_owned() else {
            return Ok(None);
        };
        let Some(phase_flock) =
            FileFlockGuard::acquire_kind(&self.lock_dir, &self.host, "phase", false)?
        else {
            return Ok(None);
        };
        for candidate in 0..self.max_concurrent_sims {
            let suffix = format!("slot-{candidate}");
            if let Some(mut slot_flock) =
                FileFlockGuard::acquire_kind(&self.lock_dir, &self.host, &suffix, true)?
            {
                let holder = LockHolderInfo::for_current_process(
                    "crawl",
                    "crawl",
                    Some(candidate),
                    self.metadata_ttl,
                );
                slot_flock.write_metadata(&holder)?;
                return Ok(Some(CrawlPermit {
                    host: self.host.clone(),
                    slot_index: candidate,
                    holder,
                    remote: None,
                    _slot_flock: slot_flock,
                    _phase_flock: phase_flock,
                    _slot: slot_permit,
                    _guard: guard,
                }));
            }
        }
        Ok(None)
    }

    /// Acquire an exclusive Upload permit (`<host>.upload.lock`) for TestFlight/App Store Connect uploads.
    /// Serializes uploads cleanly without blocking Phase B simulator crawls.
    pub async fn acquire_upload(&self) -> Result<UploadPermit> {
        self.acquire_upload_for_op("upload", self.default_timeout)
            .await
    }

    /// Acquire an exclusive Upload permit with an explicit wait deadline.
    pub async fn acquire_upload_with_timeout(&self, timeout: Duration) -> Result<UploadPermit> {
        self.acquire_upload_for_op("upload", timeout).await
    }

    /// Acquire an exclusive Upload permit with a custom operation label.
    pub async fn acquire_upload_for_op(&self, op: &str, timeout: Duration) -> Result<UploadPermit> {
        self.check_config()?;
        let deadline = Instant::now() + timeout;
        let rem = deadline.saturating_duration_since(Instant::now());
        let inproc = tokio::time::timeout(rem, Arc::clone(&self.upload_lock).lock_owned())
            .await
            .map_err(|_| {
                let holders = format_holders_for_timeout(&self.lock_dir, &self.host, "upload", 1);
                IosmuxError::PhaseViolation {
                    host: self.host.clone(),
                    detail: format!(
                        "timed out after {:.1}s acquiring upload lock (op={op}) | holders: [{holders}]",
                        timeout.as_secs_f64()
                    ),
                }
            })?;

        let holder = LockHolderInfo::for_current_process(op, "upload", None, self.metadata_ttl);
        let flock = FileFlockGuard::acquire_kind_with_deadline(
            FlockWaitSpec {
                dir: &self.lock_dir,
                host: &self.host,
                suffix: "upload",
                exclusive: true,
                max_slots_for_diag: 1,
                timeout,
                deadline,
            },
            Some(&holder),
        )
        .await?;

        let remote = if let Some(ref rl) = self.remote_lock {
            let rem = deadline.saturating_duration_since(Instant::now());
            Some(
                rl.acquire(RemoteLockPhase::Upload, self.max_concurrent_sims, op, rem)
                    .await?,
            )
        } else {
            None
        };

        Ok(UploadPermit {
            host: self.host.clone(),
            holder,
            remote,
            _flock: flock,
            _inproc: inproc,
        })
    }

    /// Non-blocking local attempt to acquire an exclusive Upload permit.
    pub fn try_acquire_upload(&self) -> Result<Option<UploadPermit>> {
        self.check_config()?;
        if self.remote_lock.is_some() {
            return Err(IosmuxError::Config(format!(
                "host `{}` uses remote_lock; use async `acquire_upload()` instead of synchronous `try_acquire_upload()`",
                self.host
            )));
        }
        let Ok(inproc) = Arc::clone(&self.upload_lock).try_lock_owned() else {
            return Ok(None);
        };
        let Some(mut flock) =
            FileFlockGuard::acquire_kind(&self.lock_dir, &self.host, "upload", true)?
        else {
            return Ok(None);
        };
        let holder =
            LockHolderInfo::for_current_process("upload", "upload", None, self.metadata_ttl);
        flock.write_metadata(&holder)?;
        Ok(Some(UploadPermit {
            host: self.host.clone(),
            holder,
            remote: None,
            _flock: flock,
            _inproc: inproc,
        }))
    }

    /// Acquire an exclusive cold-boot permit using this host's configured timeout and optional remote lock.
    pub async fn acquire_cold_boot(&self) -> Result<ColdBootPermit> {
        self.acquire_cold_boot_with_timeout(self.default_timeout)
            .await
    }

    /// Acquire an exclusive cold-boot permit with an explicit deadline.
    pub async fn acquire_cold_boot_with_timeout(
        &self,
        timeout: Duration,
    ) -> Result<ColdBootPermit> {
        self.check_config()?;
        let mtx = if self.use_global_cold_boot_mutex {
            cold_boot_mutex_for(&self.host)
        } else {
            Arc::clone(&self.cold_boot_lock)
        };
        acquire_cold_boot_inner(
            &self.lock_dir,
            &self.host,
            mtx,
            timeout,
            self.metadata_ttl,
            self.remote_lock.as_ref(),
        )
        .await
    }

    /// Non-blocking local attempt to acquire a cold-boot permit on this guard.
    pub fn try_acquire_cold_boot(&self) -> Result<Option<ColdBootPermit>> {
        self.check_config()?;
        if self.remote_lock.is_some() {
            return Err(IosmuxError::Config(format!(
                "host `{}` uses remote_lock; use async `acquire_cold_boot()` instead of synchronous `try_acquire_cold_boot()`",
                self.host
            )));
        }
        let mtx = if self.use_global_cold_boot_mutex {
            cold_boot_mutex_for(&self.host)
        } else {
            Arc::clone(&self.cold_boot_lock)
        };
        let Ok(inproc) = mtx.try_lock_owned() else {
            return Ok(None);
        };
        let Some(mut flock) =
            FileFlockGuard::acquire_kind(&self.lock_dir, &self.host, "coldboot", true)?
        else {
            return Ok(None);
        };
        let holder =
            LockHolderInfo::for_current_process("cold_boot", "cold_boot", None, self.metadata_ttl);
        flock.write_metadata(&holder)?;
        Ok(Some(ColdBootPermit {
            host: self.host.clone(),
            holder,
            remote: None,
            _flock: flock,
            _inproc: inproc,
        }))
    }
}

fn probe_lock_file_exclusive_only(path: &Path) -> bool {
    if !path.exists() {
        return false;
    }
    let Ok(file) = OpenOptions::new()
        .read(true)
        .write(true)
        .truncate(false)
        .open(path)
    else {
        return false;
    };
    // SAFETY: `file` is a valid open file descriptor.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        // SAFETY: immediately release temporary probe lock without touching contents.
        unsafe {
            libc::flock(file.as_raw_fd(), libc::LOCK_UN);
        }
        false
    } else {
        true
    }
}

fn probe_host_lock_in_dir(dir: &Path, host: &str) -> HostLockProbe {
    let path = lock_path_in_dir(dir, host, "phase");
    if !path.exists() {
        return HostLockProbe {
            host: host.to_string(),
            state: "idle",
        };
    }
    let Ok(file) = OpenOptions::new()
        .read(true)
        .write(true)
        .truncate(false)
        .open(&path)
    else {
        return HostLockProbe {
            host: host.to_string(),
            state: "idle",
        };
    };
    // SAFETY: `file` is a valid open file descriptor.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        unsafe {
            libc::flock(file.as_raw_fd(), libc::LOCK_UN);
        }
        return HostLockProbe {
            host: host.to_string(),
            state: "idle",
        };
    }
    // SAFETY: `file` is a valid open file descriptor.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0 {
        unsafe {
            libc::flock(file.as_raw_fd(), libc::LOCK_UN);
        }
        return HostLockProbe {
            host: host.to_string(),
            state: "phase_b_crawl",
        };
    }
    HostLockProbe {
        host: host.to_string(),
        state: "phase_a_build",
    }
}

fn probe_cold_boot_lock_in_dir(dir: &Path, host: &str) -> HostLockProbe {
    let path = lock_path_in_dir(dir, host, "coldboot");
    let state = if probe_lock_file_exclusive_only(&path) {
        "cold_booting"
    } else {
        "idle"
    };
    HostLockProbe {
        host: host.to_string(),
        state,
    }
}

fn probe_upload_lock_in_dir(dir: &Path, host: &str) -> HostLockProbe {
    let path = lock_path_in_dir(dir, host, "upload");
    let state = if probe_lock_file_exclusive_only(&path) {
        "uploading"
    } else {
        "idle"
    };
    HostLockProbe {
        host: host.to_string(),
        state,
    }
}

/// Inspect all local lock files and holder metadata for `host` in the default lock directory.
pub fn inspect_host_locks(host: &str) -> Result<HostLockInspection> {
    inspect_host_locks_in_dir(&default_lock_dir(), host)
}

/// Inspect all local lock files and holder metadata for `host` in a specific directory.
pub fn inspect_host_locks_in_dir(dir: &Path, host: &str) -> Result<HostLockInspection> {
    let safe = sanitize_lock_segment(host);
    let prefix = format!("{safe}.");
    let now = Utc::now();

    let mut locks = Vec::new();
    let mut active_crawl_slots = Vec::new();

    if dir.is_dir() {
        let mut entries: Vec<(String, PathBuf)> = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let fname = entry.file_name().to_string_lossy().to_string();
            if let Some(rest) = fname.strip_prefix(&prefix)
                && let Some(lock_name) = rest.strip_suffix(".lock")
            {
                entries.push((lock_name.to_string(), entry.path()));
            }
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        for (lock_name, path) in entries {
            let active_flock = probe_lock_file_exclusive_only(&path);
            let holder = read_holder_metadata_from_path(&path);
            let stale = match &holder {
                Some(info) => !active_flock || info.is_stale(now),
                None => false,
            };
            if active_flock
                && let Some(slot_str) = lock_name.strip_prefix("slot-")
                && let Ok(slot_idx) = slot_str.parse::<usize>()
            {
                active_crawl_slots.push(slot_idx);
            }
            locks.push(HostLockFileStatus {
                lock_name,
                path: path.display().to_string(),
                active_flock,
                holder,
                stale,
            });
        }
    }

    active_crawl_slots.sort_unstable();
    let phase_probe = probe_host_lock_in_dir(dir, host);
    let cold_boot_probe = probe_cold_boot_lock_in_dir(dir, host);
    let upload_probe = probe_upload_lock_in_dir(dir, host);

    Ok(HostLockInspection {
        host: host.to_string(),
        phase_state: phase_probe.state.to_string(),
        cold_boot_state: cold_boot_probe.state.to_string(),
        upload_state: upload_probe.state.to_string(),
        active_crawl_slots,
        locks,
    })
}

/// Clear stale lock metadata for `host` in the default lock directory (when holder PID on same host
/// is dead, lease metadata is expired, or leftover metadata exists without an active kernel flock).
pub fn break_stale_locks(host: &str) -> Result<StaleLockCleanupReport> {
    break_stale_locks_in_dir(&default_lock_dir(), host)
}

/// Clear stale lock metadata for `host` in a specific directory without unlinking active inodes.
pub fn break_stale_locks_in_dir(dir: &Path, host: &str) -> Result<StaleLockCleanupReport> {
    let safe = sanitize_lock_segment(host);
    let prefix = format!("{safe}.");
    let mut report = StaleLockCleanupReport {
        host: host.to_string(),
        cleared_files: Vec::new(),
        skipped_active_files: Vec::new(),
    };

    if !dir.is_dir() {
        return Ok(report);
    }

    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let fname = entry.file_name().to_string_lossy().to_string();
        if let Some(rest) = fname.strip_prefix(&prefix)
            && let Some(lock_name) = rest.strip_suffix(".lock")
        {
            entries.push((lock_name.to_string(), entry.path()));
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (_lock_name, path) in entries {
        let mut file = match OpenOptions::new()
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)
        {
            Ok(f) => f,
            Err(_) => continue,
        };
        // Attempt non-blocking exclusive lock; if another live process holds an active flock, skip it safely.
        // SAFETY: `file` is a valid open file descriptor.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            report.skipped_active_files.push(path.display().to_string());
            continue;
        }

        // We now hold LOCK_EX, proving no live process holds a kernel flock on this lock file.
        // Because clean Drop clears metadata before LOCK_UN, any non-empty content is orphaned/stale.
        let mut raw = String::new();
        let _ = file.seek(SeekFrom::Start(0));
        let _ = file.read_to_string(&mut raw);
        let should_clear = !raw.trim().is_empty();

        if should_clear {
            let _ = file.seek(SeekFrom::Start(0));
            let _ = file.set_len(0);
            let _ = file.flush();
            report.cleared_files.push(path.display().to_string());
        }

        // SAFETY: release lock before closing `file`.
        unsafe {
            libc::flock(file.as_raw_fd(), libc::LOCK_UN);
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remote_lock::{InMemoryRemoteLockTransport, RemoteLockTransport};

    struct LockFileCleanup(PathBuf);

    impl Drop for LockFileCleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn temp_lock_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "iosmux-phase-lock-test-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[tokio::test]
    async fn build_and_crawl_are_mutually_exclusive_and_dual_crawl_allowed() {
        let dir = temp_lock_dir("basic");
        let host = "test-macbox";
        let mgr = HostPhaseManager::with_lock_dir(&dir);
        mgr.register_host(host, 2);
        let g = mgr.guard_for(host);

        let c1 = g.try_acquire_crawl().unwrap().expect("1st sim slot");
        let c2 = g.try_acquire_crawl().unwrap().expect("2nd sim slot");
        assert_eq!(c1.slot(), 0);
        assert_eq!(c2.slot(), 1);
        assert!(
            g.try_acquire_crawl().unwrap().is_none(),
            "3rd sim blocked by cap=2"
        );
        assert!(
            g.try_acquire_build().unwrap().is_none(),
            "build blocked while crawls active"
        );
        assert_eq!(mgr.probe_host_lock_local(host).state, "phase_b_crawl");

        let insp = mgr.inspect_host_locks(host).unwrap();
        assert_eq!(insp.phase_state, "phase_b_crawl");
        assert_eq!(insp.active_crawl_slots, vec![0, 1]);

        drop(c1);
        drop(c2);

        let b = g
            .try_acquire_build()
            .unwrap()
            .expect("build allowed when idle");
        assert!(
            g.try_acquire_crawl().unwrap().is_none(),
            "crawl blocked while build active"
        );
        assert_eq!(mgr.probe_host_lock_local(host).state, "phase_a_build");
        drop(b);
        assert_eq!(mgr.probe_host_lock_local(host).state, "idle");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn cold_boot_lock_serializes_concurrent_boots_and_reports_probe_state() {
        let host = format!("test-coldboot-{}", std::process::id());
        let _cleanup = LockFileCleanup(lock_path_in_dir(&default_lock_dir(), &host, "coldboot"));
        assert_eq!(HostPhaseManager::probe_cold_boot_lock(&host).state, "idle");

        let permit = HostPhaseManager::acquire_cold_boot_lock(&host)
            .await
            .unwrap();
        assert_eq!(
            HostPhaseManager::probe_cold_boot_lock(&host).state,
            "cold_booting"
        );
        assert!(
            HostPhaseManager::try_acquire_cold_boot_lock(&host)
                .unwrap()
                .is_none(),
            "second concurrent cold boot on same host must be blocked"
        );

        drop(permit);
        assert_eq!(HostPhaseManager::probe_cold_boot_lock(&host).state, "idle");
        assert!(
            HostPhaseManager::try_acquire_cold_boot_lock(&host)
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn cross_process_slot_cap_enforced_across_independent_managers() {
        // Two separate HostPhaseManager instances share NO in-process RwLock or Semaphore,
        // accurately simulating two separate `iosmux` CLI / MCP processes sharing the lock dir.
        let dir = temp_lock_dir("xproc-slots");
        let host = "shared-macbox";

        let proc1 = HostPhaseManager::with_lock_dir(&dir);
        proc1.register_host(host, 2);
        let proc2 = HostPhaseManager::with_lock_dir(&dir);
        proc2.register_host(host, 2);
        let proc3 = HostPhaseManager::with_lock_dir(&dir);
        proc3.register_host(host, 2);

        let c1 = proc1
            .guard_for(host)
            .acquire_crawl_with_timeout(Duration::from_millis(200))
            .await
            .unwrap();
        let c2 = proc2
            .guard_for(host)
            .acquire_crawl_with_timeout(Duration::from_millis(200))
            .await
            .unwrap();
        assert_eq!(c1.slot(), 0);
        assert_eq!(c2.slot(), 1);

        // 3rd independent process MUST time out with PhaseViolation and holder metadata!
        let err = proc3
            .guard_for(host)
            .acquire_crawl_with_timeout(Duration::from_millis(80))
            .await
            .unwrap_err();
        match err {
            IosmuxError::PhaseViolation { host: h, detail } => {
                assert_eq!(h, host);
                assert!(detail.contains("slot-0"));
                assert!(detail.contains("slot-1"));
            }
            other => panic!("expected PhaseViolation, got {other:?}"),
        }

        // Dropping proc1's permit frees slot-0 so proc3 immediately claims slot-0.
        drop(c1);
        let c3 = proc3
            .guard_for(host)
            .acquire_crawl_with_timeout(Duration::from_millis(200))
            .await
            .unwrap();
        assert_eq!(c3.slot(), 0);

        drop(c2);
        drop(c3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fail_closed_on_unwritable_lock_dir_and_bounded_timeout_diagnostic() {
        // 1. Pass a regular file as lock_dir so mkdir/open fails -> MUST return Err (zero silent bypass!).
        let blocking_file =
            std::env::temp_dir().join(format!("iosmux-bad-lockdir-file-{}", std::process::id()));
        std::fs::write(&blocking_file, "not-a-directory").unwrap();

        let bad_mgr = HostPhaseManager::with_lock_dir(&blocking_file);
        let g = bad_mgr.guard_for("macbox");
        assert!(
            g.acquire_build_with_timeout(Duration::from_millis(50))
                .await
                .is_err()
        );
        assert!(
            g.acquire_crawl_with_timeout(Duration::from_millis(50))
                .await
                .is_err()
        );
        assert!(
            g.acquire_upload_with_timeout(Duration::from_millis(50))
                .await
                .is_err()
        );
        assert!(
            g.acquire_cold_boot_with_timeout(Duration::from_millis(50))
                .await
                .is_err()
        );
        assert!(g.try_acquire_build().is_err());
        let _ = std::fs::remove_file(&blocking_file);

        // 2. Timeout while another holder holds Build MUST fail with PhaseViolation containing op & pid.
        let dir = temp_lock_dir("timeout-diag");
        let mgr1 = HostPhaseManager::with_lock_dir(&dir);
        let mgr2 = HostPhaseManager::with_lock_dir(&dir);
        let b = mgr1
            .guard_for("macbox")
            .acquire_build_for_op("xcodebuild-archive", Duration::from_millis(200))
            .await
            .unwrap();
        let err = mgr2
            .guard_for("macbox")
            .acquire_build_with_timeout(Duration::from_millis(60))
            .await
            .unwrap_err();
        match err {
            IosmuxError::PhaseViolation { host, detail } => {
                assert_eq!(host, "macbox");
                assert!(detail.contains("xcodebuild-archive"));
                assert!(detail.contains(&format!("pid={}", std::process::id())));
            }
            other => panic!("expected PhaseViolation, got {other:?}"),
        }
        drop(b);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn upload_lock_serializes_uploads_without_blocking_sim_crawls() {
        let dir = temp_lock_dir("upload");
        let host = "macbox";
        let mgr1 = HostPhaseManager::with_lock_dir(&dir);
        let mgr2 = HostPhaseManager::with_lock_dir(&dir);
        mgr1.register_host(host, 2);
        mgr2.register_host(host, 2);

        // Acquire crawl permit first.
        let crawl = mgr1
            .guard_for(host)
            .acquire_crawl_with_timeout(Duration::from_millis(200))
            .await
            .unwrap();

        // Upload succeeds concurrently with Phase B simulator crawls!
        let up1 = mgr1
            .guard_for(host)
            .acquire_upload_with_timeout(Duration::from_millis(200))
            .await
            .unwrap();
        assert_eq!(mgr1.probe_upload_lock_local(host).state, "uploading");

        // Second concurrent upload is blocked and times out cleanly.
        let up2_err = mgr2
            .guard_for(host)
            .acquire_upload_with_timeout(Duration::from_millis(60))
            .await
            .unwrap_err();
        assert!(matches!(up2_err, IosmuxError::PhaseViolation { .. }));

        // Another crawl slot STILL succeeds while upload is active!
        let crawl2 = mgr2
            .guard_for(host)
            .acquire_crawl_with_timeout(Duration::from_millis(200))
            .await
            .unwrap();
        assert_eq!(crawl2.slot(), 1);

        drop(up1);
        assert_eq!(mgr1.probe_upload_lock_local(host).state, "idle");
        drop(crawl);
        drop(crawl2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn inspect_and_break_stale_locks_clears_dead_pid_and_expired_without_touching_live() {
        let dir = temp_lock_dir("stale");
        std::fs::create_dir_all(&dir).unwrap();
        let host = "macbox";
        let mgr = HostPhaseManager::with_lock_dir(&dir);

        // Write a stale dead-PID phase lock file (no active flock).
        let stale_phase = LockHolderInfo {
            pid: 999_999_999,
            host: local_hostname(),
            op: "crashed-xcodebuild".into(),
            phase: "build".into(),
            slot: None,
            acquired_at: Utc::now() - chrono::Duration::hours(2),
            expires_at: Utc::now() - chrono::Duration::hours(1),
        };
        std::fs::write(
            lock_path_in_dir(&dir, host, "phase"),
            serde_json::to_string_pretty(&stale_phase).unwrap(),
        )
        .unwrap();

        // Hold a LIVE upload lock concurrently to ensure break_stale_locks skips active flocks.
        let live_upload = mgr
            .guard_for(host)
            .acquire_upload_with_timeout(Duration::from_millis(200))
            .await
            .unwrap();

        let before = mgr.inspect_host_locks(host).unwrap();
        let phase_entry = before
            .locks
            .iter()
            .find(|l| l.lock_name == "phase")
            .unwrap();
        assert!(!phase_entry.active_flock);
        assert!(phase_entry.stale);
        assert_eq!(
            phase_entry.holder.as_ref().map(|h| h.op.as_str()),
            Some("crashed-xcodebuild")
        );

        let cleaned = mgr.break_stale_locks(host).unwrap();
        assert_eq!(cleaned.cleared_files.len(), 1);
        assert!(cleaned.cleared_files[0].ends_with("macbox.phase.lock"));
        assert_eq!(cleaned.skipped_active_files.len(), 1);
        assert!(cleaned.skipped_active_files[0].ends_with("macbox.upload.lock"));

        let after = mgr.inspect_host_locks(host).unwrap();
        let phase_after = after.locks.iter().find(|l| l.lock_name == "phase").unwrap();
        assert!(phase_after.holder.is_none());
        assert!(!phase_after.stale);

        drop(live_upload);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn host_phase_manager_engages_remote_lock_across_separate_clients() {
        let dir_a = temp_lock_dir("remote-client-a");
        let dir_b = temp_lock_dir("remote-client-b");
        let shared_remote = Arc::new(InMemoryRemoteLockTransport::new());

        let mgr_a = HostPhaseManager::with_lock_dir(&dir_a);
        mgr_a.configure_host_with_remote_lock(
            "macbox",
            1,
            Duration::from_millis(80),
            Some(
                RemoteHostLock::with_transport("macbox", shared_remote.clone())
                    .with_client_host("linux-a")
                    .with_backoff(Duration::from_millis(5), Duration::from_millis(15)),
            ),
        );

        let mgr_b = HostPhaseManager::with_lock_dir(&dir_b);
        mgr_b.configure_host_with_remote_lock(
            "macbox",
            1,
            Duration::from_millis(80),
            Some(
                RemoteHostLock::with_transport("macbox", shared_remote.clone())
                    .with_client_host("linux-b")
                    .with_backoff(Duration::from_millis(5), Duration::from_millis(15)),
            ),
        );

        // Even though mgr_a and mgr_b have completely separate local lock dirs (two Linux machines!),
        // the remote lock enforces Phase A vs Phase B exclusion across them.
        let build_a = mgr_a.guard_for("macbox").acquire_build().await.unwrap();
        assert!(build_a.remote_lease().is_some());

        let crawl_b_err = mgr_b
            .guard_for("macbox")
            .acquire_crawl_with_timeout(Duration::from_millis(60))
            .await
            .unwrap_err();
        match crawl_b_err {
            IosmuxError::PhaseViolation { host, detail } => {
                assert_eq!(host, "macbox");
                assert!(detail.contains("linux-a"));
            }
            other => panic!("expected PhaseViolation, got {other:?}"),
        }

        // Release remote lock cleanly -> client B can now acquire crawl!
        build_a.release().await.unwrap();
        let crawl_b = mgr_b.guard_for("macbox").acquire_crawl().await.unwrap();
        assert_eq!(crawl_b.remote_lease().and_then(|r| r.slot()), Some(0));
        crawl_b.release().await.unwrap();

        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }

    #[test]
    fn from_config_registers_remote_lock_and_timeouts_for_ssh_hosts() {
        let cfg: IosmuxConfig = toml::from_str(
            r#"
[hosts.macbox]
transport = "ssh"
ssh_target = "macbox"
max_concurrent_sims = 3
lock_timeout_secs = 45

[hosts.local_box]
transport = "local"
max_concurrent_sims = 1
"#,
        )
        .unwrap();
        let mgr = HostPhaseManager::from_config(&cfg);
        let mac = mgr.guard_for("macbox");
        assert!(mac.has_remote_lock());
        assert_eq!(mac.max_concurrent_sims(), 3);
        assert_eq!(mac.default_timeout(), Duration::from_secs(45));

        let local = mgr.guard_for("local_box");
        assert!(!local.has_remote_lock());
        assert_eq!(local.max_concurrent_sims(), 1);
        assert_eq!(
            local.default_timeout(),
            Duration::from_secs(DEFAULT_LOCK_TIMEOUT_SECS)
        );
    }

    #[tokio::test]
    async fn break_stale_locks_clears_unflocked_metadata_even_with_live_pid_and_future_expiry() {
        let dir = temp_lock_dir("orphaned-live-pid");
        std::fs::create_dir_all(&dir).unwrap();
        let host = "macbox";
        let mgr = HostPhaseManager::with_lock_dir(&dir);

        // Write an un-flocked metadata file carrying THIS live PID and a future expires_at
        // (e.g., PID reuse or manual orphan file). No process holds a kernel flock on it.
        let orphaned = LockHolderInfo {
            pid: std::process::id(),
            host: local_hostname(),
            op: "reused-pid-orphan".into(),
            phase: "build".into(),
            slot: None,
            acquired_at: Utc::now(),
            expires_at: Utc::now() + chrono::Duration::hours(1),
        };
        std::fs::write(
            lock_path_in_dir(&dir, host, "phase"),
            serde_json::to_string_pretty(&orphaned).unwrap(),
        )
        .unwrap();

        let before = mgr.inspect_host_locks(host).unwrap();
        let entry = before
            .locks
            .iter()
            .find(|l| l.lock_name == "phase")
            .unwrap();
        assert!(!entry.active_flock);
        assert!(entry.stale, "un-flocked metadata must be marked stale");

        let report = mgr.break_stale_locks(host).unwrap();
        assert_eq!(report.cleared_files.len(), 1);
        assert!(report.cleared_files[0].ends_with("macbox.phase.lock"));

        let after = mgr.inspect_host_locks(host).unwrap();
        let entry_after = after.locks.iter().find(|l| l.lock_name == "phase").unwrap();
        assert!(entry_after.holder.is_none());
        assert!(!entry_after.stale);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn acquire_cold_boot_lock_for_host_honors_host_config_and_remote_lock() {
        // 1. Misconfigured remote_lock=true without ssh_target fails closed.
        let bad_cfg = HostConfig {
            remote_lock: Some(true),
            ssh_target: None,
            ..Default::default()
        };
        let err = HostPhaseManager::acquire_cold_boot_lock_for_host("bad-host", &bad_cfg)
            .await
            .unwrap_err();
        assert!(matches!(err, IosmuxError::Config(_)));

        // 2. Local HostConfig acquires & releases cleanly.
        let host_local = format!("test-coldboot-cfg-{}", std::process::id());
        let _cleanup = LockFileCleanup(lock_path_in_dir(
            &default_lock_dir(),
            &host_local,
            "coldboot",
        ));
        let local_cfg = HostConfig {
            lock_timeout_secs: Some(5),
            ..Default::default()
        };
        let permit = HostPhaseManager::acquire_cold_boot_lock_for_host(&host_local, &local_cfg)
            .await
            .unwrap();
        assert!(permit.remote_lease().is_none());
        permit.release().await.unwrap();

        // 3. Remote cold-boot exclusion across two independent managers sharing a remote transport.
        let dir_a = temp_lock_dir("coldboot-remote-a");
        let dir_b = temp_lock_dir("coldboot-remote-b");
        let transport = Arc::new(InMemoryRemoteLockTransport::new());

        let mgr_a = HostPhaseManager::with_lock_dir(&dir_a);
        mgr_a.configure_host_with_remote_lock(
            "macbox",
            2,
            Duration::from_millis(80),
            Some(
                RemoteHostLock::with_transport("macbox", transport.clone())
                    .with_client_host("linux-a")
                    .with_backoff(Duration::from_millis(5), Duration::from_millis(15)),
            ),
        );
        let mgr_b = HostPhaseManager::with_lock_dir(&dir_b);
        mgr_b.configure_host_with_remote_lock(
            "macbox",
            2,
            Duration::from_millis(80),
            Some(
                RemoteHostLock::with_transport("macbox", transport.clone())
                    .with_client_host("linux-b")
                    .with_backoff(Duration::from_millis(5), Duration::from_millis(15)),
            ),
        );

        let p_a = mgr_a
            .acquire_cold_boot_for_host("macbox", &local_cfg)
            .await
            .unwrap();
        assert!(p_a.remote_lease().is_some());

        let err_b = mgr_b
            .acquire_cold_boot_for_host("macbox", &local_cfg)
            .await
            .unwrap_err();
        assert!(matches!(err_b, IosmuxError::PhaseViolation { .. }));

        p_a.release().await.unwrap();
        assert!(transport.inspect("macbox").await.unwrap().is_empty());

        let p_b = mgr_b
            .acquire_cold_boot_for_host("macbox", &local_cfg)
            .await
            .unwrap();
        p_b.release().await.unwrap();

        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }

    #[tokio::test]
    async fn permits_propagate_remote_lock_loss_and_from_config_shares_canonical_key() {
        // 1. Different local aliases for SSH hosts share the canonical remote lock key.
        let cfg: IosmuxConfig = toml::from_str(
            r#"
[hosts.macbox]
transport = "ssh"
ssh_target = "10.0.0.10"

[hosts.studio]
transport = "ssh"
ssh_target = "10.0.0.10"
"#,
        )
        .unwrap();
        let cfg_mgr = HostPhaseManager::from_config(&cfg);
        assert_eq!(
            cfg_mgr.guard_for("macbox").remote_lock_key(),
            Some(crate::remote_lock::DEFAULT_REMOTE_LOCK_KEY)
        );
        assert_eq!(
            cfg_mgr.guard_for("studio").remote_lock_key(),
            Some(crate::remote_lock::DEFAULT_REMOTE_LOCK_KEY)
        );

        // 2. Local-only permit never fires wait_remote_lock_lost().
        let dir = temp_lock_dir("permit-loss");
        let local_mgr = HostPhaseManager::with_lock_dir(&dir);
        let local_build = local_mgr.guard_for("local").acquire_build().await.unwrap();
        assert!(!local_build.is_remote_lock_lost());
        assert!(
            tokio::time::timeout(
                Duration::from_millis(30),
                local_build.wait_remote_lock_lost()
            )
            .await
            .is_err()
        );
        local_build.release().await.unwrap();

        // 3. BuildPermit, CrawlPermit, UploadPermit, and ColdBootPermit all propagate remote lock loss.
        let transport = Arc::new(InMemoryRemoteLockTransport::new());
        let remote_mgr = HostPhaseManager::with_lock_dir(&dir);
        remote_mgr.configure_host_with_remote_lock(
            "macbox",
            2,
            Duration::from_secs(1),
            Some(
                RemoteHostLock::with_transport("macbox", transport.clone())
                    .with_client_host("linux-a")
                    .with_lease_ttl(Duration::from_secs(5))
                    .with_heartbeat_interval(Duration::from_millis(20)),
            ),
        );
        let guard = remote_mgr.guard_for("macbox");

        let build = guard.acquire_build().await.unwrap();
        assert!(!build.is_remote_lock_lost());
        transport.break_stale("macbox", true).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), build.wait_remote_lock_lost())
            .await
            .expect("BuildPermit must surface remote lock loss");
        assert!(build.is_remote_lock_lost());
        let _ = build.release().await;

        let crawl = guard.acquire_crawl().await.unwrap();
        transport.break_stale("macbox", true).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), crawl.wait_remote_lock_lost())
            .await
            .expect("CrawlPermit must surface remote lock loss");
        assert!(crawl.is_remote_lock_lost());
        let _ = crawl.release().await;

        let upload = guard.acquire_upload().await.unwrap();
        transport.break_stale("macbox", true).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), upload.wait_remote_lock_lost())
            .await
            .expect("UploadPermit must surface remote lock loss");
        assert!(upload.is_remote_lock_lost());
        let _ = upload.release().await;

        let cold = guard
            .acquire_cold_boot_with_timeout(Duration::from_secs(1))
            .await
            .unwrap();
        transport.break_stale("macbox", true).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), cold.wait_remote_lock_lost())
            .await
            .expect("ColdBootPermit must surface remote lock loss");
        assert!(cold.is_remote_lock_lost());
        let _ = cold.release().await;

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn configure_host_does_not_replace_active_guard() {
        let dir = temp_lock_dir("no-replace-guard");
        let mgr = HostPhaseManager::with_lock_dir(&dir);
        let cfg1 = HostConfig {
            max_concurrent_sims: 2,
            ..Default::default()
        };
        mgr.configure_host("macbox", &cfg1);
        let g1 = mgr.guard_for("macbox");
        let permit = g1.try_acquire_build().unwrap().expect("initial build lock");

        // Re-configuring the same host must NOT swap out the live Arc<HostPhaseGuard>.
        let cfg2 = HostConfig {
            max_concurrent_sims: 4,
            ..Default::default()
        };
        mgr.configure_host("macbox", &cfg2);
        let g2 = mgr.guard_for("macbox");
        assert!(Arc::ptr_eq(&g1, &g2));
        assert!(
            g2.try_acquire_crawl().unwrap().is_none(),
            "existing BuildPermit must still block crawl on guard_for()"
        );

        drop(permit);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
