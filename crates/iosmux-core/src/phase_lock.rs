use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::os::unix::io::AsRawFd;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use tokio::sync::{
    Mutex, OwnedMutexGuard, OwnedRwLockReadGuard, OwnedRwLockWriteGuard, OwnedSemaphorePermit,
    RwLock, Semaphore,
};

/// Cross-process advisory `flock` guard (Unix). Released automatically on `Drop`.
struct FileFlockGuard {
    file: File,
}

impl FileFlockGuard {
    fn lock_dir() -> PathBuf {
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        base.join("iosmux").join("locks")
    }

    fn lock_path_with_suffix(host: &str, suffix: &str) -> PathBuf {
        let safe: String = host
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        Self::lock_dir().join(format!("{safe}.{suffix}.lock"))
    }

    fn acquire_kind(host: &str, suffix: &str, exclusive: bool, nonblocking: bool) -> Option<Self> {
        let dir = Self::lock_dir();
        let _ = std::fs::create_dir_all(&dir);
        let path = Self::lock_path_with_suffix(host, suffix);
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)
            .ok()?;
        let mut op = if exclusive {
            libc::LOCK_EX
        } else {
            libc::LOCK_SH
        };
        if nonblocking {
            op |= libc::LOCK_NB;
        }
        // SAFETY: `file.as_raw_fd()` is a valid open file descriptor owned by `file`.
        let rc = unsafe { libc::flock(file.as_raw_fd(), op) };
        if rc == 0 { Some(Self { file }) } else { None }
    }

    fn acquire(host: &str, exclusive: bool, nonblocking: bool) -> Option<Self> {
        Self::acquire_kind(host, "phase", exclusive, nonblocking)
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
/// both async tasks in the same process and separate `iosmux` CLI/MCP processes.
pub struct ColdBootPermit {
    pub host: String,
    _inproc: OwnedMutexGuard<()>,
    _flock: Option<FileFlockGuard>,
}

impl Drop for FileFlockGuard {
    fn drop(&mut self) {
        // SAFETY: valid open file descriptor; releasing advisory lock on drop.
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

/// Strict 2-Phase host concurrency guard (prevents mixing `xcodebuild` with booted simulators),
/// enforced BOTH in-process (`tokio::sync::RwLock` + `Semaphore`) AND cross-process via `flock`.
///
/// - **Phase A (`acquire_build`)**: Exclusive write lock + `LOCK_EX` flock on the host; guarantees
///   0 active simulator crawl sessions across CLI and MCP processes while compilers run (`-jobs 2`).
/// - **Phase B (`acquire_crawl`)**: Shared read lock + `LOCK_SH` flock + bounded semaphore
///   (`max_concurrent_sims`), blocking any `xcodebuild` entry until all simulator sessions finish.
#[derive(Clone, Default)]
pub struct HostPhaseManager {
    hosts: Arc<std::sync::Mutex<HashMap<String, Arc<HostPhaseGuard>>>>,
}

pub struct HostPhaseGuard {
    host: String,
    phase_lock: Arc<RwLock<()>>,
    crawl_slots: Arc<Semaphore>,
}

pub struct BuildPermit {
    pub host: String,
    _guard: OwnedRwLockWriteGuard<()>,
    _flock: Option<FileFlockGuard>,
}

pub struct CrawlPermit {
    pub host: String,
    _guard: OwnedRwLockReadGuard<()>,
    _slot: OwnedSemaphorePermit,
    _flock: Option<FileFlockGuard>,
}

/// Snapshot of a host's current cross-process phase lock state (used by `iosmux watch`/`doctor`).
#[derive(Debug, Clone)]
pub struct HostLockProbe {
    pub host: String,
    pub state: &'static str,
}

impl HostPhaseManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_host(&self, host: impl Into<String>, max_concurrent_sims: usize) {
        let host = host.into();
        let mut map = self.hosts.lock().expect("phase manager mutex poisoned");
        map.entry(host.clone()).or_insert_with(|| {
            Arc::new(HostPhaseGuard {
                host,
                phase_lock: Arc::new(RwLock::new(())),
                crawl_slots: Arc::new(Semaphore::new(max_concurrent_sims.max(1))),
            })
        });
    }

    pub fn guard_for(&self, host: &str) -> Arc<HostPhaseGuard> {
        let mut map = self.hosts.lock().expect("phase manager mutex poisoned");
        map.entry(host.to_string())
            .or_insert_with(|| {
                Arc::new(HostPhaseGuard {
                    host: host.to_string(),
                    phase_lock: Arc::new(RwLock::new(())),
                    crawl_slots: Arc::new(Semaphore::new(2)),
                })
            })
            .clone()
    }

    /// Acquire an exclusive per-host serialized cold-boot permit (in-process Mutex + cross-process `flock`).
    pub async fn acquire_cold_boot_lock(host: &str) -> ColdBootPermit {
        let mtx = cold_boot_mutex_for(host);
        let inproc = mtx.lock_owned().await;
        let h = host.to_string();
        let flock = tokio::task::spawn_blocking(move || {
            FileFlockGuard::acquire_kind(&h, "coldboot", true, false)
        })
        .await
        .ok()
        .flatten();
        ColdBootPermit {
            host: host.to_string(),
            _inproc: inproc,
            _flock: flock,
        }
    }

    /// Non-blocking attempt to acquire the per-host serialized cold-boot permit.
    pub fn try_acquire_cold_boot_lock(host: &str) -> Option<ColdBootPermit> {
        let mtx = cold_boot_mutex_for(host);
        let inproc = mtx.try_lock_owned().ok()?;
        let flock = FileFlockGuard::acquire_kind(host, "coldboot", true, true)?;
        Some(ColdBootPermit {
            host: host.to_string(),
            _inproc: inproc,
            _flock: Some(flock),
        })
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
        let state = if let Some(ex) = FileFlockGuard::acquire_kind(host, "coldboot", true, true) {
            drop(ex);
            "idle"
        } else {
            "cold_booting"
        };
        drop(inproc);
        HostLockProbe {
            host: host.to_string(),
            state,
        }
    }

    /// Non-blocking probe of cross-process `flock` state for a host.
    pub fn probe_host_lock(host: &str) -> HostLockProbe {
        if let Some(ex) = FileFlockGuard::acquire(host, true, true) {
            drop(ex);
            HostLockProbe {
                host: host.to_string(),
                state: "idle",
            }
        } else if let Some(sh) = FileFlockGuard::acquire(host, false, true) {
            drop(sh);
            HostLockProbe {
                host: host.to_string(),
                state: "phase_b_crawl",
            }
        } else {
            HostLockProbe {
                host: host.to_string(),
                state: "phase_a_build",
            }
        }
    }
}

impl HostPhaseGuard {
    pub async fn acquire_build(&self) -> BuildPermit {
        let guard = Arc::clone(&self.phase_lock).write_owned().await;
        let host = self.host.clone();
        let flock =
            tokio::task::spawn_blocking(move || FileFlockGuard::acquire(&host, true, false))
                .await
                .ok()
                .flatten();
        BuildPermit {
            host: self.host.clone(),
            _guard: guard,
            _flock: flock,
        }
    }

    pub fn try_acquire_build(&self) -> Option<BuildPermit> {
        let guard = Arc::clone(&self.phase_lock).try_write_owned().ok()?;
        let flock = FileFlockGuard::acquire(&self.host, true, true)?;
        Some(BuildPermit {
            host: self.host.clone(),
            _guard: guard,
            _flock: Some(flock),
        })
    }

    pub async fn acquire_crawl(&self) -> CrawlPermit {
        let guard = Arc::clone(&self.phase_lock).read_owned().await;
        let slot = Arc::clone(&self.crawl_slots)
            .acquire_owned()
            .await
            .expect("crawl semaphore closed");
        let host = self.host.clone();
        let flock =
            tokio::task::spawn_blocking(move || FileFlockGuard::acquire(&host, false, false))
                .await
                .ok()
                .flatten();
        CrawlPermit {
            host: self.host.clone(),
            _guard: guard,
            _slot: slot,
            _flock: flock,
        }
    }

    pub fn try_acquire_crawl(&self) -> Option<CrawlPermit> {
        let guard = Arc::clone(&self.phase_lock).try_read_owned().ok()?;
        let slot = Arc::clone(&self.crawl_slots).try_acquire_owned().ok()?;
        let flock = FileFlockGuard::acquire(&self.host, false, true)?;
        Some(CrawlPermit {
            host: self.host.clone(),
            _guard: guard,
            _slot: slot,
            _flock: Some(flock),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn build_and_crawl_are_mutually_exclusive_and_dual_crawl_allowed() {
        let host = format!("test-macbox-{}", std::process::id());
        let mgr = HostPhaseManager::new();
        mgr.register_host(&host, 2);
        let g = mgr.guard_for(&host);

        let c1 = g.try_acquire_crawl().expect("1st sim slot");
        let c2 = g.try_acquire_crawl().expect("2nd sim slot");
        assert!(g.try_acquire_crawl().is_none(), "3rd sim blocked by cap=2");
        assert!(
            g.try_acquire_build().is_none(),
            "build blocked while crawls active"
        );
        assert_eq!(
            HostPhaseManager::probe_host_lock(&host).state,
            "phase_b_crawl"
        );

        drop(c1);
        drop(c2);

        let b = g.try_acquire_build().expect("build allowed when idle");
        assert!(
            g.try_acquire_crawl().is_none(),
            "crawl blocked while build active"
        );
        assert_eq!(
            HostPhaseManager::probe_host_lock(&host).state,
            "phase_a_build"
        );
        drop(b);
        assert_eq!(HostPhaseManager::probe_host_lock(&host).state, "idle");
    }

    #[tokio::test]
    async fn cold_boot_lock_serializes_concurrent_boots_and_reports_probe_state() {
        let host = format!("test-coldboot-{}", std::process::id());
        assert_eq!(HostPhaseManager::probe_cold_boot_lock(&host).state, "idle");

        let permit = HostPhaseManager::acquire_cold_boot_lock(&host).await;
        assert_eq!(
            HostPhaseManager::probe_cold_boot_lock(&host).state,
            "cold_booting"
        );
        assert!(
            HostPhaseManager::try_acquire_cold_boot_lock(&host).is_none(),
            "second concurrent cold boot on same host must be blocked"
        );

        drop(permit);
        assert_eq!(HostPhaseManager::probe_cold_boot_lock(&host).state, "idle");
        assert!(HostPhaseManager::try_acquire_cold_boot_lock(&host).is_some());
    }
}
