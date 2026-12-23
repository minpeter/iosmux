//! Cross-driver TTL device lease pool (`iosmux lease`).
//!
//! Coordinates exclusive multi-agent / CI ownership of any configured iOS target
//! (`usb-iphone`, `macbox` simulator, Proxmox VM, `vphone`, `x86sim`) using an
//! `flock`-protected JSON state file so concurrent T3 Code threads or CI jobs
//! never collide on the same device.

use std::fs::{File, OpenOptions};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::config::DeviceConfig;
use crate::error::{IosmuxError, Result};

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
}

impl DeviceLease {
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        DateTime::parse_from_rfc3339(&self.expires_at)
            .map(|dt| dt.with_timezone(&Utc) <= now)
            .unwrap_or(true)
    }

    /// True if this lease was auto-acquired by a local `iosmux-cli:<pid>` or `iosmux-mcp:<pid>`
    /// process whose PID is no longer running (prevents dead CLI commands from blocking follow-ups).
    pub fn is_stale_dead_pid(&self) -> bool {
        let Some(pid_str) = self
            .owner
            .strip_prefix("iosmux-cli:")
            .or_else(|| self.owner.strip_prefix("iosmux-mcp:"))
        else {
            return false;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            return false;
        };
        if pid <= 1 {
            return false;
        }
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct LeaseStoreFile {
    #[serde(default)]
    leases: Vec<DeviceLease>,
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

    fn with_exclusive_store<T>(
        &self,
        f: impl FnOnce(&mut LeaseStoreFile, DateTime<Utc>) -> Result<T>,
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
            // Always auto-prune expired leases before mutating or reading.
            store.leases.retain(|l| !l.is_stale(now));
            let out = f(&mut store, now)?;
            self.write_store_unlocked(&store)?;
            Ok(out)
        })();

        let _ = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_UN) };
        drop(lock_file);
        res
    }

    fn read_store_unlocked(&self) -> Result<LeaseStoreFile> {
        if !self.state_path.exists() {
            return Ok(LeaseStoreFile::default());
        }
        let raw = std::fs::read_to_string(&self.state_path)?;
        if raw.trim().is_empty() {
            return Ok(LeaseStoreFile::default());
        }
        serde_json::from_str(&raw).map_err(|e| IosmuxError::Parse {
            context: self.state_path.display().to_string(),
            detail: e.to_string(),
        })
    }

    fn write_store_unlocked(&self, store: &LeaseStoreFile) -> Result<()> {
        let tmp = self
            .state_path
            .with_extension(format!("json.tmp.{}", std::process::id()));
        let json = serde_json::to_string_pretty(store)?;
        std::fs::write(&tmp, json)?;
        // Sync directory entry atomically
        let _ = File::open(&tmp).and_then(|f| f.sync_all());
        std::fs::rename(&tmp, &self.state_path)?;
        Ok(())
    }

    /// List all non-expired leases (also prunes stale entries).
    pub fn list(&self) -> Result<Vec<DeviceLease>> {
        self.with_exclusive_store(|store, _| Ok(store.leases.clone()))
    }

    /// Remove expired leases and return how many were pruned.
    pub fn prune(&self) -> Result<usize> {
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
            let before = store.leases.len();
            store.leases.retain(|l| !l.is_stale(now));
            let removed = before.saturating_sub(store.leases.len());
            self.write_store_unlocked(&store)?;
            Ok(removed)
        })();
        let _ = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_UN) };
        res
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
    /// - Idempotently renews if `owner` already holds the device.
    /// - Acquires a fresh lease if the device is unleased.
    /// - Returns `Err(IosmuxError::PhaseViolation)` if another owner holds an active lease.
    pub fn ensure_auto_lease(
        &self,
        device_id: &str,
        owner: &str,
        ttl_secs: u64,
        note: Option<String>,
    ) -> Result<Option<DeviceLease>> {
        if !Self::auto_lease_enabled() {
            return Ok(None);
        }
        let lease = self.acquire(device_id, owner, ttl_secs, note)?;
        Ok(Some(lease))
    }

    /// Acquire an exclusive lease on a specific `device_id`.
    /// If the same `owner` already holds the device, transparently renews its TTL.
    pub fn acquire(
        &self,
        device_id: &str,
        owner: &str,
        ttl_secs: u64,
        note: Option<String>,
    ) -> Result<DeviceLease> {
        let ttl = ttl_secs.clamp(10, 86_400) as i64;
        self.with_exclusive_store(|store, now| {
            if let Some(existing) = store.leases.iter_mut().find(|l| l.device_id == device_id) {
                if existing.owner == owner {
                    existing.expires_at = (now + Duration::seconds(ttl)).to_rfc3339();
                    if note.is_some() {
                        existing.note = note;
                    }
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
            let lease = DeviceLease {
                lease_id: generate_lease_id(device_id, now),
                device_id: device_id.to_string(),
                owner: owner.to_string(),
                acquired_at: now.to_rfc3339(),
                expires_at: (now + Duration::seconds(ttl)).to_rfc3339(),
                note,
            };
            store.leases.push(lease.clone());
            Ok(lease)
        })
    }

    /// Acquire the first free enabled device matching optional `driver` / `kind` filters.
    pub fn acquire_matching(
        &self,
        devices: &[DeviceConfig],
        driver_filter: Option<&str>,
        kind_filter: Option<&str>,
        owner: &str,
        ttl_secs: u64,
        note: Option<String>,
    ) -> Result<DeviceLease> {
        let ttl = ttl_secs.clamp(10, 86_400) as i64;
        let candidates: Vec<&DeviceConfig> = devices
            .iter()
            .filter(|d| d.enabled)
            .filter(|d| driver_filter.is_none_or(|f| d.driver.eq_ignore_ascii_case(f)))
            .filter(|d| {
                kind_filter.is_none_or(|k| {
                    let ks = format!("{:?}", d.kind).to_ascii_lowercase();
                    ks.contains(&k.to_ascii_lowercase())
                })
            })
            .collect();

        if candidates.is_empty() {
            return Err(IosmuxError::NoEligibleDriver {
                target: format!("driver={:?}, kind={:?}", driver_filter, kind_filter),
                reason: "no enabled devices match the requested lease filter".to_string(),
            });
        }

        self.with_exclusive_store(|store, now| {
            // Prefer a device already leased by this owner (idempotent re-acquire)
            for cand in &candidates {
                if let Some(existing) = store
                    .leases
                    .iter_mut()
                    .find(|l| l.device_id == cand.id && l.owner == owner)
                {
                    existing.expires_at = (now + Duration::seconds(ttl)).to_rfc3339();
                    if note.is_some() {
                        existing.note = note;
                    }
                    return Ok(existing.clone());
                }
            }
            // Otherwise pick the first unleased candidate
            for cand in &candidates {
                if !store.leases.iter().any(|l| l.device_id == cand.id) {
                    let lease = DeviceLease {
                        lease_id: generate_lease_id(&cand.id, now),
                        device_id: cand.id.clone(),
                        owner: owner.to_string(),
                        acquired_at: now.to_rfc3339(),
                        expires_at: (now + Duration::seconds(ttl)).to_rfc3339(),
                        note,
                    };
                    store.leases.push(lease.clone());
                    return Ok(lease);
                }
            }
            Err(IosmuxError::PhaseViolation {
                host: "lease-pool".to_string(),
                detail: format!(
                    "all {} matching device(s) are currently leased",
                    candidates.len()
                ),
            })
        })
    }

    /// Renew an existing lease by `device_id` or `lease_id`.
    pub fn renew(
        &self,
        device_or_lease_id: &str,
        owner: Option<&str>,
        ttl_secs: u64,
    ) -> Result<DeviceLease> {
        let ttl = ttl_secs.clamp(10, 86_400) as i64;
        self.with_exclusive_store(|store, now| {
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
            entry.expires_at = (now + Duration::seconds(ttl)).to_rfc3339();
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
        self.with_exclusive_store(|store, _| {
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
            Ok(store.leases.remove(idx))
        })
    }
}

fn generate_lease_id(device_id: &str, now: DateTime<Utc>) -> String {
    let ts = now.timestamp_millis();
    let pid = std::process::id();
    let seed = format!("{device_id}:{ts}:{pid}");
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in seed.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("lease-{h:012x}")[..18].to_string()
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
                disable_shared_jitcache_autosave: true,
                qmp_socket: None,
                vphone_cli: None,
                pregrant_tcc: true,
                park_with_qmp_stop: true,
                agent_iphone_cmd: None,
                agent_iphone_socket: None,
                agent_iphone_runtime_dir: None,
                bridge_control_lock: false,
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
                disable_shared_jitcache_autosave: true,
                qmp_socket: None,
                vphone_cli: None,
                pregrant_tcc: true,
                park_with_qmp_stop: true,
                agent_iphone_cmd: None,
                agent_iphone_socket: None,
                agent_iphone_runtime_dir: None,
                bridge_control_lock: false,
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
}
