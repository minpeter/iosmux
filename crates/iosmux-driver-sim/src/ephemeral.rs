//! Ephemeral `xcrun simctl clone` per-agent macOS Simulator pool.
//!
//! Instead of forcing concurrent agents onto static `[[devices]]` entries on a
//! macOS / remote-Mac host, each agent can check out its own APFS Copy-on-Write
//! cloned simulator (`xcrun simctl clone <template_udid> iosmux-ephemeral-<id>`),
//! receive a ready `DeviceConfig`, and return it on `checkin` — with automatic
//! TTL expiry and dead-PID garbage collection so crashed agents never leak
//! simulators.

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use iosmux_core::sessions::{
    is_local_pid_alive_strict, local_hostname, read_local_process_start_ticks,
};
use iosmux_core::{
    DeviceConfig, DeviceKind, HostConfig, HostMemorySnapshot, HostPhaseManager, IosmuxError,
    POSIX_DISK_PROBE_SHELL, Result, SimBackend, SimslimMode, evaluate_disk_gate,
    evaluate_memory_gate, parse_df_disk_probe, parse_linux_meminfo, parse_macos_memory_probe,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::commands::validate_simslim_profile;
use crate::{DEFAULT_HOST_SHELL_TIMEOUT_SECS, parse_sim_json_tolerant, shell_escape, unique_nanos};

/// Canonical prefix for simulator names owned by the ephemeral pool.
pub const EPHEMERAL_NAME_PREFIX: &str = "iosmux-ephemeral-";
/// Default maximum number of concurrent ephemeral simulator clones per host.
pub const DEFAULT_MAX_CLONES: usize = 4;
/// Default lease TTL for checked-out ephemeral simulators (30 minutes).
pub const DEFAULT_EPHEMERAL_TTL_SECS: u64 = 1800;
/// Portable shell snippet to probe available host RAM on either Linux (`/proc/meminfo`)
/// or macOS (`sysctl -n hw.memsize` + `vm_stat`).
pub const HOST_MEMORY_PROBE_SHELL: &str = "if [ -r /proc/meminfo ]; then cat /proc/meminfo; else sysctl -n hw.memsize 2>/dev/null || true; vm_stat 2>/dev/null || true; fi";
const MIN_EPHEMERAL_TTL_SECS: u64 = 1;
const MAX_EPHEMERAL_TTL_SECS: u64 = 86_400;
const MIN_BOOT_TIMEOUT_SECS: u64 = 30;
const MAX_BOOT_TIMEOUT_SECS: u64 = 600;
const PENDING_RESERVATION_TTL_SECS: i64 = (DEFAULT_HOST_SHELL_TIMEOUT_SECS + 60) as i64;
const MAX_UDID_LEN: usize = 64;
const MAX_OWNER_LEN: usize = 256;

static CLONE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Injectable command runner for executing `xcrun simctl` commands on a host.
#[async_trait]
pub trait SimctlRunner: Send + Sync {
    async fn run(&self, host: &HostConfig, script: &str, timeout_secs: u64) -> Result<String>;
}

/// Default [`SimctlRunner`] delegating to [`crate::run_host_shell_with_timeout_secs`].
#[derive(Debug, Default, Clone, Copy)]
pub struct HostSimctlRunner;

#[async_trait]
impl SimctlRunner for HostSimctlRunner {
    async fn run(&self, host: &HostConfig, script: &str, timeout_secs: u64) -> Result<String> {
        crate::run_host_shell_with_timeout_secs(host, script, timeout_secs).await
    }
}

/// Lifecycle state of an ephemeral simulator slot in the pool registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EphemeralSlotState {
    /// Actively checked out to an agent.
    #[default]
    CheckedOut,
    /// Returned to the warm pool and retained until `warm_until` for instant reuse.
    WarmIdle,
}

/// Persistent registry entry tracking a single cloned ephemeral simulator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralSimRecord {
    pub clone_udid: String,
    pub name: String,
    pub host_name: String,
    pub template_udid: String,
    pub owner: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proc_start_ticks: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_machine: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    #[serde(default)]
    pub state: EphemeralSlotState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warm_until: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub installed_apps: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warm_idle_secs: Option<u64>,
}

impl EphemeralSimRecord {
    /// Returns `true` when this slot is parked in the warm idle pool awaiting reuse.
    pub fn is_warm_idle(&self) -> bool {
        self.state == EphemeralSlotState::WarmIdle
    }

    /// Returns `true` if this is a `WarmIdle` slot whose idle TTL (`warm_until`) has elapsed.
    pub fn is_warm_expired(&self, now: DateTime<Utc>) -> bool {
        self.is_warm_idle() && self.warm_until.is_none_or(|wu| wu <= now)
    }

    /// Returns `true` if `bundle_id` is recorded as already installed on this clone
    /// (case-insensitive match after trimming).
    pub fn has_installed_app(&self, bundle_id: &str) -> bool {
        let needle = bundle_id.trim();
        !needle.is_empty()
            && self
                .installed_apps
                .iter()
                .any(|app| app.trim().eq_ignore_ascii_case(needle))
    }

    /// Returns `true` if `expires_at <= now` (or `warm_until <= now` for `WarmIdle` slots).
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        if self.is_warm_idle() {
            self.is_warm_expired(now)
        } else {
            self.expires_at <= now
        }
    }

    /// Returns `true` if this record is actively checked out with a local process PID on the
    /// current host machine that is no longer alive (dead, zombie, or PID reused).
    /// `WarmIdle` records have already been checked in and are governed by `warm_until` instead.
    pub fn is_dead_local_pid(&self) -> bool {
        if self.is_warm_idle() {
            return false;
        }
        is_dead_recorded_local_pid(
            self.pid,
            self.proc_start_ticks,
            self.host_machine.as_deref(),
        )
    }

    /// Returns `true` if the record is expired or its owning local process died.
    pub fn is_stale(&self, now: DateTime<Utc>) -> bool {
        self.is_expired(now) || self.is_dead_local_pid()
    }

    /// Remaining seconds before expiry (`warm_until` for `WarmIdle`, `expires_at` otherwise).
    pub fn remaining_secs(&self, now: DateTime<Utc>) -> i64 {
        let deadline = if self.is_warm_idle() {
            self.warm_until.unwrap_or(self.expires_at)
        } else {
            self.expires_at
        };
        (deadline - now).num_seconds().max(0)
    }
}

/// Short-lived in-flight reservation recorded *before* `xcrun simctl clone` so
/// concurrent `reconcile_orphans` and capacity checks never delete or race an
/// in-progress clone before its UDID is committed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingEphemeralReservation {
    pub name: String,
    pub host_name: String,
    pub template_udid: String,
    pub owner: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proc_start_ticks: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_machine: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl PendingEphemeralReservation {
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        self.expires_at <= now
    }

    pub fn is_dead_local_pid(&self) -> bool {
        is_dead_recorded_local_pid(
            self.pid,
            self.proc_start_ticks,
            self.host_machine.as_deref(),
        )
    }

    pub fn is_stale(&self, now: DateTime<Utc>) -> bool {
        self.is_expired(now) || self.is_dead_local_pid()
    }
}

/// JSON file payload persisted in `ephemeral-sims.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralSimRegistry {
    #[serde(default)]
    pub records: Vec<EphemeralSimRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending: Vec<PendingEphemeralReservation>,
}

/// Parameters controlling [`EphemeralSimPool::checkout`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralCheckoutSpec {
    pub template_udid: String,
    pub owner: String,
    #[serde(default = "default_ephemeral_ttl_secs")]
    pub ttl_secs: u64,
    #[serde(default = "default_max_clones")]
    pub max_clones: usize,
    #[serde(default)]
    pub boot: bool,
    #[serde(default = "default_device_kind")]
    pub kind: DeviceKind,
    #[serde(default = "default_sim_backend")]
    pub sim_backend: SimBackend,
    #[serde(default = "default_current_pid")]
    pub pid: Option<u32>,
    #[serde(default)]
    pub proc_start_ticks: Option<u64>,
    #[serde(default = "current_host_machine")]
    pub host_machine: Option<String>,
    #[serde(default)]
    pub reconcile_orphans: bool,
    /// Optional bundle identifier preferred when reusing a `WarmIdle` clone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_affinity: Option<String>,
    /// Optional per-checkout warm idle retention TTL override (seconds) applied on checkin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warm_idle_secs: Option<u64>,
}

impl Default for EphemeralCheckoutSpec {
    fn default() -> Self {
        Self {
            template_udid: String::new(),
            owner: String::new(),
            ttl_secs: DEFAULT_EPHEMERAL_TTL_SECS,
            max_clones: DEFAULT_MAX_CLONES,
            boot: false,
            kind: DeviceKind::IphoneSim,
            sim_backend: SimBackend::Auto,
            pid: Some(std::process::id()),
            proc_start_ticks: None,
            host_machine: current_host_machine(),
            reconcile_orphans: false,
            app_affinity: None,
            warm_idle_secs: None,
        }
    }
}

impl EphemeralCheckoutSpec {
    pub fn new(template_udid: impl Into<String>, owner: impl Into<String>) -> Self {
        Self {
            template_udid: template_udid.into(),
            owner: owner.into(),
            ..Self::default()
        }
    }
}

/// Summary returned by [`EphemeralSimPool::gc_stale`] and [`EphemeralSimPool::reconcile_orphans`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralGcReport {
    pub host_name: String,
    /// Cloned UDIDs deleted because their lease TTL expired.
    pub reaped_expired: Vec<String>,
    /// Cloned UDIDs deleted because their owning local PID exited.
    pub reaped_dead_pid: Vec<String>,
    /// Untracked `iosmux-ephemeral-*` UDIDs deleted during orphan reconciliation.
    pub reaped_orphans: Vec<String>,
    /// Non-fatal delete failures encountered during GC (kept for retry).
    pub delete_errors: Vec<String>,
    /// Number of active ephemeral clones remaining on this host after GC.
    pub remaining_active: usize,
}

impl EphemeralGcReport {
    pub fn total_reaped(&self) -> usize {
        self.reaped_expired.len() + self.reaped_dead_pid.len() + self.reaped_orphans.len()
    }
}

/// Cross-process locked manager for APFS Copy-on-Write ephemeral macOS simulators.
#[derive(Clone)]
pub struct EphemeralSimPool {
    state_path: PathBuf,
    lock_path: PathBuf,
    runner: Arc<dyn SimctlRunner>,
}

impl std::fmt::Debug for EphemeralSimPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EphemeralSimPool")
            .field("state_path", &self.state_path)
            .field("lock_path", &self.lock_path)
            .finish()
    }
}

impl Default for EphemeralSimPool {
    fn default() -> Self {
        Self::new()
    }
}

impl EphemeralSimPool {
    /// Resolve the default state directory (`$XDG_RUNTIME_DIR/iosmux`, fallback
    /// `~/.cache/iosmux`, then OS temp dir).
    pub fn default_registry_dir() -> PathBuf {
        resolve_registry_dir(
            std::env::var_os("XDG_RUNTIME_DIR").as_deref(),
            std::env::var_os("HOME").as_deref(),
        )
    }

    /// Resolve the default registry JSON path (`.../ephemeral-sims.json`).
    pub fn default_registry_path() -> PathBuf {
        Self::default_registry_dir().join("ephemeral-sims.json")
    }

    /// Create a pool backed by the default registry directory and [`HostSimctlRunner`].
    pub fn new() -> Self {
        Self::at_dir(Self::default_registry_dir())
    }

    /// Alias for [`Self::new`] mirroring `LeaseManager::default_store`.
    pub fn default_store() -> Self {
        Self::new()
    }

    /// Create a pool storing `ephemeral-sims.json` and `ephemeral-sims.lock` inside `dir`.
    pub fn at_dir(dir: impl AsRef<Path>) -> Self {
        Self::with_runner(dir, Arc::new(HostSimctlRunner))
    }

    /// Create a pool inside `dir` with a custom [`SimctlRunner`].
    pub fn with_runner(dir: impl AsRef<Path>, runner: Arc<dyn SimctlRunner>) -> Self {
        let dir = dir.as_ref();
        Self {
            state_path: dir.join("ephemeral-sims.json"),
            lock_path: dir.join("ephemeral-sims.lock"),
            runner,
        }
    }

    /// Create a pool with explicit state/lock file paths and a custom [`SimctlRunner`].
    pub fn with_paths_and_runner(
        state_path: impl Into<PathBuf>,
        lock_path: impl Into<PathBuf>,
        runner: Arc<dyn SimctlRunner>,
    ) -> Self {
        Self {
            state_path: state_path.into(),
            lock_path: lock_path.into(),
            runner,
        }
    }

    pub fn state_path(&self) -> &Path {
        &self.state_path
    }

    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }

    /// Provision a new APFS CoW cloned simulator for an agent on `host_name`.
    ///
    /// Steps:
    /// 1. Validate `host_name`, `template_udid`, `owner`, `kind`, and `max_clones`.
    /// 2. Run [`Self::gc_stale_with_options`] for `host_name` to reclaim expired / dead-PID clones.
    /// 3. Reserve the clone name and capacity slot in the `flock`-protected registry *before*
    ///    spawning `xcrun simctl clone` so concurrent `reconcile_orphans` and `checkout` calls
    ///    never delete or over-allocate an in-flight clone.
    /// 4. Run `xcrun simctl clone <template_udid> iosmux-ephemeral-<short_id>`.
    /// 5. Immediately commit the [`EphemeralSimRecord`] (with `clone_udid`) into the registry
    ///    *before* booting so `reconcile_orphans` never deletes a booting simulator.
    /// 6. Optionally boot via `xcrun simctl boot <clone_udid>` when `spec.boot` is `true`.
    /// 7. If boot or persistence fails after clone, best-effort shutdown + delete the clone and
    ///    clean up any registry/pending entries.
    pub async fn checkout(
        &self,
        host_name: &str,
        host: &HostConfig,
        spec: &EphemeralCheckoutSpec,
    ) -> Result<(EphemeralSimRecord, DeviceConfig)> {
        let host_name = validate_host_name(host_name)?;
        let template_udid = validate_udid(&spec.template_udid)?;
        let owner = validate_owner(&spec.owner)?;
        if spec.max_clones == 0 {
            return Err(IosmuxError::Config(
                "ephemeral pool `max_clones` must be at least 1".into(),
            ));
        }
        if !is_apple_sim_kind(spec.kind) {
            return Err(IosmuxError::Config(format!(
                "ephemeral sim pool requires an Apple Simulator DeviceKind, got `{:?}`",
                spec.kind
            )));
        }

        // Reclaim expired and dead-PID clones before checking warm reuse or capacity.
        let _gc = self
            .gc_stale_with_options(host_name, host, spec.reconcile_orphans)
            .await?;

        let resolved_host_machine = spec.host_machine.clone().or_else(current_host_machine);
        let ttl = spec
            .ttl_secs
            .clamp(MIN_EPHEMERAL_TTL_SECS, MAX_EPHEMERAL_TTL_SECS) as i64;
        let is_local_record = resolved_host_machine
            .as_deref()
            .is_none_or(|h| h == local_hostname());
        let proc_start_ticks = spec.proc_start_ticks.or_else(|| {
            if is_local_record {
                spec.pid.and_then(read_local_process_start_ticks)
            } else {
                None
            }
        });

        // Fast path: reuse an unexpired `WarmIdle` clone on the same `(host_name, template_udid)`
        // before creating a new clone (preferring `--app` affinity, else freshest `warm_until`).
        let host_name_warm = host_name.to_string();
        let template_warm = template_udid.to_string();
        let owner_warm = owner.to_string();
        let app_affinity_warm = spec.app_affinity.clone();
        let pid_warm = spec.pid;
        let host_machine_warm = resolved_host_machine.clone();
        let warm_idle_secs_spec = spec.warm_idle_secs;
        let promoted_warm = self
            .with_exclusive_registry_async(true, move |registry, now| {
                let best_idx = registry
                    .records
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| {
                        r.host_name == host_name_warm
                            && r.template_udid == template_warm
                            && r.is_warm_idle()
                            && !r.is_warm_expired(now)
                    })
                    .max_by(|(_, a), (_, b)| {
                        let a_match = app_affinity_warm
                            .as_deref()
                            .is_some_and(|app| a.has_installed_app(app));
                        let b_match = app_affinity_warm
                            .as_deref()
                            .is_some_and(|app| b.has_installed_app(app));
                        a_match
                            .cmp(&b_match)
                            .then_with(|| a.warm_until.cmp(&b.warm_until))
                            .then_with(|| a.created_at.cmp(&b.created_at))
                    })
                    .map(|(idx, _)| idx);

                if let Some(idx) = best_idx {
                    let rec = &mut registry.records[idx];
                    rec.state = EphemeralSlotState::CheckedOut;
                    rec.owner = owner_warm;
                    rec.pid = pid_warm;
                    rec.proc_start_ticks = proc_start_ticks;
                    rec.host_machine = host_machine_warm;
                    rec.expires_at = now + Duration::seconds(ttl);
                    rec.warm_until = None;
                    rec.warm_idle_secs = warm_idle_secs_spec;
                    return Ok(Some(rec.clone()));
                }
                Ok(None)
            })
            .await?;

        if let Some(record) = promoted_warm {
            let dev_id = ephemeral_device_id_from_name(&record.name);
            let device_cfg = build_ephemeral_device_config(
                &dev_id,
                host_name,
                &record.clone_udid,
                spec.kind,
                spec.sim_backend,
            )?;
            return Ok((record, device_cfg));
        }

        // If the host is at capacity because of `WarmIdle` clones (e.g. for another template),
        // evict oldest warm idle slot(s) first so fresh checkouts can proceed cleanly.
        let host_name_cap = host_name.to_string();
        let max_clones = spec.max_clones;
        let warm_slots_to_evict = self
            .with_exclusive_registry_async(false, move |registry, now| {
                let active_records = registry
                    .records
                    .iter()
                    .filter(|r| r.host_name == host_name_cap && !r.is_stale(now))
                    .count();
                let active_pending = registry
                    .pending
                    .iter()
                    .filter(|p| p.host_name == host_name_cap && !p.is_stale(now))
                    .count();
                let warm_count = registry
                    .records
                    .iter()
                    .filter(|r| {
                        r.host_name == host_name_cap && r.is_warm_idle() && !r.is_warm_expired(now)
                    })
                    .count();
                let total = active_records + active_pending;
                if total >= max_clones && warm_count > 0 {
                    let needed = (total - max_clones) + 1;
                    Ok(needed.min(warm_count))
                } else {
                    Ok(0)
                }
            })
            .await?;
        if warm_slots_to_evict > 0 {
            let _ = self
                .evict_warm_idle(host_name, host, Some(warm_slots_to_evict))
                .await?;
        }

        // Pre-boot RAM and disk headroom admission gates (`min_free_ram_pct` / `min_free_disk_gb` > 0).
        // When free RAM or writable disk falls below threshold, attempt soft eviction of oldest
        // `WarmIdle` clones on this host and re-check before rejecting.
        if spec.boot && (host.min_free_ram_pct > 0 || host.min_free_disk_gb > 0) {
            self.enforce_boot_headroom_gate(host_name, host).await?;
        }

        let clone_host_prefix = resolved_host_machine
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ephemeral_name_prefix_for_host)
            .unwrap_or_else(local_ephemeral_name_prefix);
        let short_id = generate_short_id(host_name, template_udid, owner);
        let clone_name = format!("{clone_host_prefix}{short_id}");
        validate_clone_name(&clone_name)?;

        // Build and validate clone command (including `host.simslim_profile`) before reserving slot.
        let clone_script = build_ephemeral_clone_cmd(host, template_udid, &clone_name)?;

        // Atomically verify capacity and reserve `clone_name` BEFORE `simctl clone` starts.
        // The pending reservation always tracks *this* process so a crash mid-clone is reaped.
        let proc_pid = std::process::id();
        let proc_ticks = read_local_process_start_ticks(proc_pid);
        let proc_machine = local_hostname();
        let host_name_owned = host_name.to_string();
        let clone_name_owned = clone_name.clone();
        let template_udid_owned = template_udid.to_string();
        let owner_owned = owner.to_string();
        self.with_exclusive_registry_async(true, move |registry, now| {
            registry
                .pending
                .retain(|p| !(p.host_name == host_name_owned && p.is_stale(now)));
            check_host_capacity(registry, &host_name_owned, max_clones, now)?;
            registry.pending.push(PendingEphemeralReservation {
                name: clone_name_owned,
                host_name: host_name_owned,
                template_udid: template_udid_owned,
                owner: owner_owned,
                pid: Some(proc_pid),
                proc_start_ticks: proc_ticks,
                host_machine: Some(proc_machine),
                created_at: now,
                expires_at: now + Duration::seconds(PENDING_RESERVATION_TTL_SECS),
            });
            Ok(())
        })
        .await?;

        let clone_udid = match self
            .runner
            .run(host, &clone_script, DEFAULT_HOST_SHELL_TIMEOUT_SECS)
            .await
            .and_then(|out| parse_cloned_udid(&out, template_udid))
        {
            Ok(udid) => udid,
            Err(err) => {
                self.remove_pending_best_effort_async(host_name, &clone_name)
                    .await;
                return Err(err);
            }
        };

        let now = Utc::now();
        let boot_timeout = host
            .boot_timeout_secs
            .clamp(MIN_BOOT_TIMEOUT_SECS, MAX_BOOT_TIMEOUT_SECS);
        let short_ttl_during_boot = spec.boot && (ttl as u64) < boot_timeout;
        let initial_ttl = if short_ttl_during_boot {
            boot_timeout as i64
        } else {
            ttl
        };
        let mut record = EphemeralSimRecord {
            clone_udid: clone_udid.clone(),
            name: clone_name.clone(),
            host_name: host_name.to_string(),
            template_udid: template_udid.to_string(),
            owner: owner.to_string(),
            pid: spec.pid,
            proc_start_ticks,
            host_machine: resolved_host_machine,
            created_at: now,
            expires_at: now + Duration::seconds(initial_ttl),
            state: EphemeralSlotState::CheckedOut,
            warm_until: None,
            installed_apps: Vec::new(),
            warm_idle_secs: spec.warm_idle_secs,
        };

        // Promote pending reservation -> committed record IMMEDIATELY after `simctl clone`,
        // BEFORE optional `simctl boot`, so concurrent `reconcile_orphans` sees the UDID.
        let host_name_owned = host_name.to_string();
        let clone_name_owned = clone_name.clone();
        let record_to_insert = record.clone();
        let persist_res = self
            .with_exclusive_registry_async(true, move |registry, lock_now| {
                registry.pending.retain(|p| {
                    !(p.host_name == host_name_owned
                        && (p.name == clone_name_owned || p.is_stale(lock_now)))
                });
                check_host_capacity(registry, &host_name_owned, max_clones, lock_now)?;
                if registry
                    .records
                    .iter()
                    .any(|r| r.clone_udid == record_to_insert.clone_udid)
                {
                    return Err(IosmuxError::PhaseViolation {
                        host: host_name_owned,
                        detail: format!(
                            "ephemeral simulator `{}` is already registered",
                            record_to_insert.clone_udid
                        ),
                    });
                }
                registry.records.push(record_to_insert);
                Ok(())
            })
            .await;

        if let Err(persist_err) = persist_res {
            self.remove_pending_best_effort_async(host_name, &clone_name)
                .await;
            self.rollback_delete(host, &clone_udid).await;
            return Err(persist_err);
        }

        if spec.boot {
            let cold_boot_permit = if host.serialize_cold_boots {
                match HostPhaseManager::acquire_cold_boot_lock_for_host(host_name, host).await {
                    Ok(permit) => Some(permit),
                    Err(lock_err) => {
                        self.rollback_delete(host, &clone_udid).await;
                        let udid_to_remove = clone_udid.clone();
                        let _ = self
                            .with_exclusive_registry_async(true, move |registry, _| {
                                registry.records.retain(|r| r.clone_udid != udid_to_remove);
                                Ok(())
                            })
                            .await;
                        return Err(lock_err);
                    }
                }
            } else {
                None
            };

            let boot_script = format!("xcrun simctl boot {}", shell_escape(&clone_udid));
            let boot_res = match cold_boot_permit.as_ref() {
                Some(permit) => {
                    tokio::select! {
                        biased;
                        _ = permit.wait_remote_lock_lost() => {
                            Err(IosmuxError::PhaseViolation {
                                host: host_name.to_string(),
                                detail: "remote cold_boot lock was lost while booting ephemeral simulator".into(),
                            })
                        }
                        res = self.runner.run(host, &boot_script, boot_timeout) => {
                            if permit.is_remote_lock_lost() {
                                Err(IosmuxError::PhaseViolation {
                                    host: host_name.to_string(),
                                    detail: "remote cold_boot lock was lost while booting ephemeral simulator".into(),
                                })
                            } else {
                                res
                            }
                        }
                    }
                }
                None => self.runner.run(host, &boot_script, boot_timeout).await,
            };

            if let Some(permit) = cold_boot_permit {
                let _ = permit.release().await;
            }

            if let Err(boot_err) = boot_res {
                self.rollback_delete(host, &clone_udid).await;
                let udid_to_remove = clone_udid.clone();
                let _ = self
                    .with_exclusive_registry_async(true, move |registry, _| {
                        registry.records.retain(|r| r.clone_udid != udid_to_remove);
                        Ok(())
                    })
                    .await;
                return Err(boot_err);
            }
            if short_ttl_during_boot {
                let updated_expires = Utc::now() + Duration::seconds(ttl);
                let udid_to_update = clone_udid.clone();
                if let Ok(Some(updated)) = self
                    .with_exclusive_registry_async(true, move |registry, _| {
                        if let Some(rec) = registry
                            .records
                            .iter_mut()
                            .find(|r| r.clone_udid == udid_to_update)
                        {
                            rec.expires_at = updated_expires;
                            return Ok(Some(rec.clone()));
                        }
                        Ok(None)
                    })
                    .await
                {
                    record = updated;
                }
            }
        }

        let device_cfg = build_ephemeral_device_config(
            &format!("ephemeral-{short_id}"),
            host_name,
            &clone_udid,
            spec.kind,
            spec.sim_backend,
        )?;

        Ok((record, device_cfg))
    }

    /// Check in an ephemeral simulator clone.
    ///
    /// When `host.warm_idle_secs` (or the clone's checkout `warm_idle_secs`) is configured (> 0)
    /// and the record is active, transitions the clone to [`EphemeralSlotState::WarmIdle`] for
    /// instant reuse instead of deleting it. Otherwise shuts down and deletes the simulator and
    /// removes it from the registry.
    ///
    /// Returns `Ok(true)` if a tracked record was checked in (deleted or parked warm), or
    /// `Ok(false)` if `clone_udid` was not checked out in the registry. When `owner` is `Some`,
    /// fails with [`IosmuxError::PhaseViolation`] without mutating or deleting if the record
    /// belongs to another owner.
    pub async fn checkin(
        &self,
        host: &HostConfig,
        clone_udid: &str,
        owner: Option<&str>,
    ) -> Result<bool> {
        self.checkin_with_options(host, clone_udid, owner, &[], None)
            .await
    }

    /// Check in an ephemeral simulator clone with optional installed-app affinity metadata and
    /// warm-idle TTL override.
    ///
    /// Effective warm TTL is resolved as:
    /// `warm_idle_override.or(record.warm_idle_secs).or(host.warm_idle_secs).filter(|&s| s > 0)`.
    /// Passing `warm_idle_override = Some(0)` forces immediate shutdown and deletion even when
    /// `host.warm_idle_secs` is configured.
    pub async fn checkin_with_options(
        &self,
        host: &HostConfig,
        clone_udid: &str,
        owner: Option<&str>,
        installed_apps: &[String],
        warm_idle_override: Option<u64>,
    ) -> Result<bool> {
        let udid = validate_udid(clone_udid)?;
        let expected_owner = match owner {
            Some(o) => Some(validate_owner(o)?),
            None => None,
        };

        enum CheckinAction {
            NotFound,
            AlreadyWarm,
            TransitionedWarm,
            DeleteNow,
        }

        let udid_owned = udid.to_string();
        let expected_owner_owned = expected_owner.map(ToOwned::to_owned);
        let apps_owned: Vec<String> = installed_apps
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        let host_warm_idle = host.warm_idle_secs;

        let action = self
            .with_exclusive_registry_async(true, move |registry, now| {
                let Some(rec) = registry
                    .records
                    .iter_mut()
                    .find(|r| r.clone_udid == udid_owned)
                else {
                    return Ok(CheckinAction::NotFound);
                };
                if let Some(ref exp) = expected_owner_owned
                    && rec.owner != *exp
                {
                    return Err(IosmuxError::PhaseViolation {
                        host: rec.host_name.clone(),
                        detail: format!(
                            "ephemeral simulator `{udid_owned}` is owned by `{}`, cannot check in as `{exp}`",
                            rec.owner
                        ),
                    });
                }

                if rec.is_warm_idle() {
                    if warm_idle_override == Some(0) || expected_owner_owned.is_none() {
                        return Ok(CheckinAction::DeleteNow);
                    }
                    return Ok(CheckinAction::AlreadyWarm);
                }

                let effective_warm_secs = warm_idle_override
                    .or(rec.warm_idle_secs)
                    .or(host_warm_idle)
                    .filter(|&s| s > 0);
                if let Some(warm_secs) = effective_warm_secs
                    && !rec.is_stale(now)
                {
                    let clamped =
                        warm_secs.clamp(MIN_EPHEMERAL_TTL_SECS, MAX_EPHEMERAL_TTL_SECS) as i64;
                    let deadline = now + Duration::seconds(clamped);
                    rec.state = EphemeralSlotState::WarmIdle;
                    rec.warm_until = Some(deadline);
                    rec.expires_at = deadline;
                    rec.pid = None;
                    rec.proc_start_ticks = None;
                    for app in apps_owned {
                        if !rec.has_installed_app(&app) {
                            rec.installed_apps.push(app);
                        }
                    }
                    return Ok(CheckinAction::TransitionedWarm);
                }

                Ok(CheckinAction::DeleteNow)
            })
            .await?;

        match action {
            CheckinAction::NotFound | CheckinAction::AlreadyWarm => return Ok(false),
            CheckinAction::TransitionedWarm => return Ok(true),
            CheckinAction::DeleteNow => {}
        }

        self.shutdown_and_delete_sim(host, udid).await?;

        let udid_owned = udid.to_string();
        let expected_owner_owned = expected_owner.map(ToOwned::to_owned);
        let removed = self
            .with_exclusive_registry_async(true, move |registry, _| {
                let Some(pos) = registry
                    .records
                    .iter()
                    .position(|r| r.clone_udid == udid_owned)
                else {
                    return Ok(false);
                };
                if let Some(ref exp) = expected_owner_owned
                    && registry.records[pos].owner != *exp
                {
                    return Err(IosmuxError::PhaseViolation {
                        host: registry.records[pos].host_name.clone(),
                        detail: format!(
                            "ephemeral simulator `{udid_owned}` ownership changed to `{}` during checkin",
                            registry.records[pos].owner
                        ),
                    });
                }
                registry.records.remove(pos);
                Ok(true)
            })
            .await?;

        Ok(removed)
    }

    /// Evict `WarmIdle` clones on `host_name` (oldest `warm_until` first) to reclaim RAM or
    /// explicitly drain the warm pool.
    ///
    /// When `max_evict` is `Some(n)`, evicts at most `n` clones; when `None`, drains all
    /// `WarmIdle` clones on `host_name`. Returns the evicted clone UDIDs.
    pub async fn evict_warm_idle(
        &self,
        host_name: &str,
        host: &HostConfig,
        max_evict: Option<usize>,
    ) -> Result<Vec<String>> {
        let host_name = validate_host_name(host_name)?;
        if max_evict == Some(0) {
            return Ok(Vec::new());
        }
        let limit = max_evict.unwrap_or(usize::MAX);
        let host_name_owned = host_name.to_string();

        // Atomically claim/remove candidate `WarmIdle` records before deleting so concurrent
        // `checkout()` calls cannot promote a clone that is being shut down and deleted.
        let claimed: Vec<EphemeralSimRecord> = self
            .with_exclusive_registry_async(true, move |registry, _| {
                let mut candidates: Vec<(usize, Option<DateTime<Utc>>, DateTime<Utc>)> = registry
                    .records
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| r.host_name == host_name_owned && r.is_warm_idle())
                    .map(|(idx, r)| (idx, r.warm_until, r.created_at))
                    .collect();
                candidates.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.2.cmp(&b.2)));
                candidates.truncate(limit);
                let mut remove_indices: Vec<usize> =
                    candidates.into_iter().map(|(idx, _, _)| idx).collect();
                remove_indices.sort_unstable_by(|a, b| b.cmp(a));
                let mut removed = Vec::with_capacity(remove_indices.len());
                for idx in remove_indices {
                    removed.push(registry.records.remove(idx));
                }
                removed.reverse();
                Ok(removed)
            })
            .await?;

        let mut evicted = Vec::new();
        let mut failed_restore = Vec::new();
        for rec in claimed {
            if validate_udid(&rec.clone_udid).is_err() {
                continue;
            }
            match self.shutdown_and_delete_sim(host, &rec.clone_udid).await {
                Ok(()) => evicted.push(rec.clone_udid),
                Err(_) => failed_restore.push(rec),
            }
        }

        if !failed_restore.is_empty() {
            let _ = self
                .with_exclusive_registry_async(true, move |registry, _| {
                    for rec in failed_restore {
                        if !registry
                            .records
                            .iter()
                            .any(|existing| existing.clone_udid == rec.clone_udid)
                        {
                            registry.records.push(rec);
                        }
                    }
                    Ok(())
                })
                .await;
        }

        Ok(evicted)
    }

    async fn enforce_boot_headroom_gate(&self, host_name: &str, host: &HostConfig) -> Result<()> {
        let check_ram = host.min_free_ram_pct > 0;
        let check_disk = host.min_free_disk_gb > 0;
        if !check_ram && !check_disk {
            return Ok(());
        }
        let probe_script = match (check_ram, check_disk) {
            (true, true) => format!(
                "{HOST_MEMORY_PROBE_SHELL}; echo '---IOSMUX_DISK_SEP---'; {POSIX_DISK_PROBE_SHELL}"
            ),
            (true, false) => HOST_MEMORY_PROBE_SHELL.to_string(),
            (false, true) => POSIX_DISK_PROBE_SHELL.to_string(),
            (false, false) => unreachable!(),
        };

        loop {
            let Ok(raw) = self
                .runner
                .run(host, &probe_script, DEFAULT_HOST_SHELL_TIMEOUT_SECS)
                .await
            else {
                return Ok(());
            };
            let (mem_part, disk_part) = match (check_ram, check_disk) {
                (true, true) => {
                    let mut parts = raw.split("---IOSMUX_DISK_SEP---");
                    (parts.next().unwrap_or(""), parts.next().unwrap_or(""))
                }
                (true, false) => (raw.as_str(), ""),
                (false, true) => ("", raw.as_str()),
                (false, false) => unreachable!(),
            };

            let mut block_reason: Option<(&'static str, String)> = None;
            if check_ram && let Some(snap) = parse_host_memory_probe(mem_part) {
                let gate = evaluate_memory_gate(&snap, host.min_free_ram_pct);
                if !gate.allowed {
                    block_reason = Some(("RAM", gate.reason));
                }
            }
            if block_reason.is_none()
                && check_disk
                && let Some(disk) = parse_df_disk_probe(disk_part)
            {
                let gate = evaluate_disk_gate(&disk, host.min_free_disk_gb);
                if !gate.allowed {
                    block_reason = Some(("disk", gate.reason));
                }
            }

            let Some((kind, reason)) = block_reason else {
                return Ok(());
            };
            let evicted = self.evict_warm_idle(host_name, host, Some(1)).await?;
            if evicted.is_empty() {
                return Err(IosmuxError::CommandFailed {
                    cmd: format!("ephemeral checkout({host_name}): pre-boot {kind} headroom gate"),
                    stderr: reason,
                });
            }
        }
    }

    /// Extend `expires_at` for an active ephemeral simulator owned by `owner`.
    pub fn renew(
        &self,
        clone_udid: &str,
        owner: &str,
        ttl_secs: u64,
    ) -> Result<EphemeralSimRecord> {
        let udid = validate_udid(clone_udid)?;
        let owner = validate_owner(owner)?;
        let ttl = ttl_secs.clamp(MIN_EPHEMERAL_TTL_SECS, MAX_EPHEMERAL_TTL_SECS) as i64;

        self.with_exclusive_registry(true, |registry, now| {
            let rec = registry
                .records
                .iter_mut()
                .find(|r| r.clone_udid == udid)
                .ok_or_else(|| {
                    IosmuxError::DeviceNotFound(format!(
                        "no ephemeral simulator record for `{udid}`"
                    ))
                })?;
            if rec.is_warm_idle() {
                return Err(IosmuxError::PhaseViolation {
                    host: rec.host_name.clone(),
                    detail: format!(
                        "ephemeral simulator `{udid}` is parked warm-idle and not checked out"
                    ),
                });
            }
            if rec.owner != owner {
                return Err(IosmuxError::PhaseViolation {
                    host: rec.host_name.clone(),
                    detail: format!(
                        "ephemeral simulator `{udid}` is owned by `{}`, cannot renew as `{owner}`",
                        rec.owner
                    ),
                });
            }
            if rec.is_expired(now) {
                return Err(IosmuxError::PhaseViolation {
                    host: rec.host_name.clone(),
                    detail: format!(
                        "ephemeral simulator `{udid}` already expired at {}",
                        rec.expires_at
                    ),
                });
            }
            rec.expires_at = now + Duration::seconds(ttl);
            Ok(rec.clone())
        })
    }

    /// List tracked ephemeral simulator records, optionally filtered by `host_name`.
    pub fn list(&self, host_name: Option<&str>) -> Result<Vec<EphemeralSimRecord>> {
        let filter = match host_name {
            Some(h) => Some(validate_host_name(h)?),
            None => None,
        };
        self.with_exclusive_registry(false, |registry, _| {
            let rows = registry
                .records
                .iter()
                .filter(|r| filter.is_none_or(|h| r.host_name == h))
                .cloned()
                .collect();
            Ok(rows)
        })
    }

    /// Reap expired and dead-PID ephemeral simulator clones tracked for `host_name`.
    pub async fn gc_stale(&self, host_name: &str, host: &HostConfig) -> Result<EphemeralGcReport> {
        self.gc_stale_with_options(host_name, host, false).await
    }

    /// Reap expired and dead-PID clones AND reconcile untracked `iosmux-ephemeral-*`
    /// simulators reported by `xcrun simctl list devices -j` on `host_name`.
    pub async fn reconcile_orphans(
        &self,
        host_name: &str,
        host: &HostConfig,
    ) -> Result<EphemeralGcReport> {
        self.gc_stale_with_options(host_name, host, true).await
    }

    /// Reap stale clones on `host_name`, optionally reconciling untracked
    /// `iosmux-ephemeral-*` devices from `xcrun simctl list devices -j`.
    pub async fn gc_stale_with_options(
        &self,
        host_name: &str,
        host: &HostConfig,
        reconcile_orphans: bool,
    ) -> Result<EphemeralGcReport> {
        let host_name = validate_host_name(host_name)?;

        #[derive(Clone, Copy)]
        enum StaleReason {
            Expired,
            DeadPid,
        }

        let host_name_owned = host_name.to_string();
        let (stale_candidates, has_stale_pending): (Vec<(String, StaleReason)>, bool) = self
            .with_exclusive_registry_async(false, move |registry, now| {
                let mut out = Vec::new();
                for rec in &registry.records {
                    if rec.host_name != host_name_owned {
                        continue;
                    }
                    if rec.is_expired(now) {
                        out.push((rec.clone_udid.clone(), StaleReason::Expired));
                    } else if rec.is_dead_local_pid() {
                        out.push((rec.clone_udid.clone(), StaleReason::DeadPid));
                    }
                }
                let stale_pending = registry
                    .pending
                    .iter()
                    .any(|p| p.host_name == host_name_owned && p.is_stale(now));
                Ok((out, stale_pending))
            })
            .await?;

        let mut report = EphemeralGcReport {
            host_name: host_name.to_string(),
            ..EphemeralGcReport::default()
        };

        let mut deleted_udids: HashSet<String> = HashSet::new();
        for (udid, reason) in stale_candidates {
            if validate_udid(&udid).is_err() {
                // Corrupt/invalid UDID in registry: drop record safely without passing to shell.
                deleted_udids.insert(udid.clone());
                report.delete_errors.push(format!(
                    "skipped shell delete for invalid registry UDID `{udid}`"
                ));
                continue;
            }
            match self.shutdown_and_delete_sim(host, &udid).await {
                Ok(()) => {
                    deleted_udids.insert(udid.clone());
                    match reason {
                        StaleReason::Expired => report.reaped_expired.push(udid),
                        StaleReason::DeadPid => report.reaped_dead_pid.push(udid),
                    }
                }
                Err(err) => {
                    report.delete_errors.push(format!("{udid}: {err}"));
                }
            }
        }

        if !deleted_udids.is_empty() || has_stale_pending {
            let host_name_owned = host_name.to_string();
            let deleted_owned = deleted_udids;
            self.with_exclusive_registry_async(true, move |registry, now| {
                registry.records.retain(|r| {
                    !(r.host_name == host_name_owned && deleted_owned.contains(&r.clone_udid))
                });
                registry
                    .pending
                    .retain(|p| !(p.host_name == host_name_owned && p.is_stale(now)));
                Ok(())
            })
            .await?;
        }

        if reconcile_orphans {
            let list_out = self
                .runner
                .run(
                    host,
                    "xcrun simctl list devices -j",
                    DEFAULT_HOST_SHELL_TIMEOUT_SECS,
                )
                .await?;
            let host_ephemerals = parse_ephemeral_simctl_devices(&list_out)?;

            let (protected_udids, protected_names): (HashSet<String>, HashSet<String>) = self
                .with_exclusive_registry_async(false, |registry, now| {
                    let mut udids = HashSet::new();
                    let mut names = HashSet::new();
                    for rec in &registry.records {
                        udids.insert(rec.clone_udid.clone());
                        udids.insert(rec.template_udid.clone());
                        names.insert(rec.name.clone());
                    }
                    for pending in &registry.pending {
                        if !pending.is_stale(now) {
                            udids.insert(pending.template_udid.clone());
                            names.insert(pending.name.clone());
                        }
                    }
                    Ok((udids, names))
                })
                .await?;

            let local_prefix = local_ephemeral_name_prefix();
            for (orphan_udid, orphan_name) in host_ephemerals {
                if protected_udids.contains(&orphan_udid)
                    || protected_names.contains(&orphan_name)
                    || !orphan_name.starts_with(&local_prefix)
                {
                    continue;
                }
                match self.shutdown_and_delete_sim(host, &orphan_udid).await {
                    Ok(()) => report.reaped_orphans.push(orphan_udid),
                    Err(err) => report.delete_errors.push(format!("{orphan_udid}: {err}")),
                }
            }
        }

        let host_name_owned = host_name.to_string();
        report.remaining_active = self
            .with_exclusive_registry_async(false, move |registry, now| {
                Ok(registry
                    .records
                    .iter()
                    .filter(|r| r.host_name == host_name_owned && !r.is_stale(now))
                    .count())
            })
            .await?;

        Ok(report)
    }

    async fn shutdown_and_delete_sim(&self, host: &HostConfig, udid: &str) -> Result<()> {
        let udid = validate_udid(udid)?;
        let u = shell_escape(udid);
        let script =
            format!("xcrun simctl shutdown {u} 2>/dev/null || true; xcrun simctl delete {u}");
        match self
            .runner
            .run(host, &script, DEFAULT_HOST_SHELL_TIMEOUT_SECS)
            .await
        {
            Ok(_) => Ok(()),
            Err(err) if is_already_deleted_error(&err) => Ok(()),
            Err(err) => Err(err),
        }
    }

    async fn rollback_delete(&self, host: &HostConfig, clone_udid: &str) {
        let _ = self.shutdown_and_delete_sim(host, clone_udid).await;
    }

    async fn remove_pending_best_effort_async(&self, host_name: &str, clone_name: &str) {
        let host_name_owned = host_name.to_string();
        let clone_name_owned = clone_name.to_string();
        let _ = self
            .with_exclusive_registry_async(true, move |registry, _| {
                registry
                    .pending
                    .retain(|p| !(p.host_name == host_name_owned && p.name == clone_name_owned));
                Ok(())
            })
            .await;
    }

    async fn with_exclusive_registry_async<T: Send + 'static>(
        &self,
        write_back: bool,
        f: impl FnOnce(&mut EphemeralSimRegistry, DateTime<Utc>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let pool = self.clone();
        tokio::task::spawn_blocking(move || pool.with_exclusive_registry(write_back, f))
            .await
            .map_err(|e| IosmuxError::CommandFailed {
                cmd: "ephemeral-registry".into(),
                stderr: format!("blocking registry task join failed: {e}"),
            })?
    }

    fn with_exclusive_registry<T>(
        &self,
        write_back: bool,
        f: impl FnOnce(&mut EphemeralSimRegistry, DateTime<Utc>) -> Result<T>,
    ) -> Result<T> {
        if let Some(parent) = self.state_path.parent()
            && !parent.as_os_str().is_empty()
        {
            ensure_private_dir(parent)?;
        }
        if let Some(lock_parent) = self.lock_path.parent()
            && !lock_parent.as_os_str().is_empty()
            && self.state_path.parent() != Some(lock_parent)
        {
            ensure_private_dir(lock_parent)?;
        }

        let lock_file = open_private_lock_file(&self.lock_path)?;
        lock_file.lock().map_err(IosmuxError::Io)?;

        let res = (|| {
            let now = Utc::now();
            let mut registry = self.read_registry_unlocked()?;
            let out = f(&mut registry, now)?;
            if write_back {
                self.write_registry_unlocked(&registry)?;
            }
            Ok(out)
        })();

        let _ = lock_file.unlock();
        drop(lock_file);
        res
    }

    fn read_registry_unlocked(&self) -> Result<EphemeralSimRegistry> {
        if !self.state_path.exists() {
            return Ok(EphemeralSimRegistry::default());
        }
        let raw = std::fs::read_to_string(&self.state_path)?;
        if raw.trim().is_empty() {
            return Ok(EphemeralSimRegistry::default());
        }
        serde_json::from_str(&raw).map_err(|e| IosmuxError::Parse {
            context: self.state_path.display().to_string(),
            detail: e.to_string(),
        })
    }

    fn write_registry_unlocked(&self, registry: &EphemeralSimRegistry) -> Result<()> {
        let tmp_name = format!(
            "{}.tmp.{}.{}",
            self.state_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("ephemeral-sims.json"),
            std::process::id(),
            unique_nanos(),
        );
        let tmp_path = match self.state_path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
            _ => PathBuf::from(tmp_name),
        };

        let json_bytes = serde_json::to_vec_pretty(registry)?;
        let write_result = (|| -> std::io::Result<()> {
            let mut file = create_private_file(&tmp_path)?;
            file.write_all(&json_bytes)?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(IosmuxError::Io(err));
        }

        if let Err(err) = std::fs::rename(&tmp_path, &self.state_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(IosmuxError::Io(err));
        }
        Ok(())
    }
}

/// Build the clone command for an ephemeral simulator.
///
/// When `host.simslim_mode != SimslimMode::Off`, prefers `simslim clone <template_udid> <name>`
/// (with `--profile <profile>` if `host.simslim_profile` is set) and falls back cleanly to
/// `xcrun simctl clone <template_udid> <name>` if `simslim` is not installed on the host.
pub fn build_ephemeral_clone_cmd(
    host: &HostConfig,
    template_udid: &str,
    clone_name: &str,
) -> Result<String> {
    let template_udid = validate_udid(template_udid)?;
    let clone_name = validate_clone_name(clone_name)?;
    let t = shell_escape(template_udid);
    let n = shell_escape(clone_name);
    let fallback = format!("xcrun simctl clone {t} {n}");
    if host.simslim_mode == SimslimMode::Off {
        return Ok(fallback);
    }
    let profile_flag = if let Some(raw_profile) = host.simslim_profile.as_deref() {
        let valid = validate_simslim_profile(raw_profile)?;
        format!(" --profile {}", shell_escape(valid))
    } else {
        String::new()
    };
    Ok(format!(
        "if command -v simslim >/dev/null 2>&1; then simslim clone {t} {n}{profile_flag}; else {fallback}; fi"
    ))
}

/// Parse host memory probe output from either Linux (`/proc/meminfo`) or macOS (`sysctl`/`vm_stat`).
pub fn parse_host_memory_probe(raw: &str) -> Option<HostMemorySnapshot> {
    if raw.contains("MemTotal:") {
        parse_linux_meminfo(raw).or_else(|| parse_macos_memory_probe(raw))
    } else {
        parse_macos_memory_probe(raw).or_else(|| parse_linux_meminfo(raw))
    }
}

fn ephemeral_device_id_from_name(name: &str) -> String {
    let suffix = name
        .rsplit('-')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(name);
    format!("ephemeral-{suffix}")
}

/// Validate a simulator UDID to prevent shell or CLI-flag injection.
///
/// Accepts `1..=64` ASCII alphanumeric/dash characters starting with an ASCII
/// alphanumeric character (covers canonical CoreSimulator UUIDs and hex UDIDs).
pub fn validate_udid(udid: &str) -> Result<&str> {
    if udid.is_empty() || udid.len() > MAX_UDID_LEN {
        return Err(IosmuxError::Config(format!(
            "invalid simulator UDID `{udid}`: must be 1..={MAX_UDID_LEN} characters matching [A-Za-z0-9][A-Za-z0-9-]*"
        )));
    }
    let mut chars = udid.chars();
    let Some(first) = chars.next() else {
        return Err(IosmuxError::Config(
            "simulator UDID must not be empty".into(),
        ));
    };
    if !first.is_ascii_alphanumeric() || !chars.all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err(IosmuxError::Config(format!(
            "invalid simulator UDID `{udid}`: only ASCII alphanumeric and `-` characters are allowed"
        )));
    }
    Ok(udid)
}

/// Sanitize a workstation hostname into a hyphen-free `[a-z0-9_]` segment (max 24 chars)
/// embedded in `iosmux-ephemeral-<host_seg>-<short_id>` so orphan reconciliation never
/// collides across workstations sharing a remote Mac.
pub fn sanitize_ephemeral_host_segment(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        return "local".to_string();
    }
    if trimmed.len() <= 24 {
        return trimmed.to_string();
    }
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in raw.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    let prefix: String = trimmed.chars().take(15).collect();
    let prefix = prefix.trim_end_matches('_');
    if prefix.is_empty() {
        format!("h_{:08x}", (h & 0xffff_ffff) as u32)
    } else {
        format!("{prefix}_{:08x}", (h & 0xffff_ffff) as u32)
    }
}

/// Return the workstation-scoped clone name prefix (`iosmux-ephemeral-<host_seg>-`).
pub fn ephemeral_name_prefix_for_host(host_machine: &str) -> String {
    format!(
        "{EPHEMERAL_NAME_PREFIX}{}-",
        sanitize_ephemeral_host_segment(host_machine)
    )
}

/// Return the clone name prefix owned by the current local workstation.
pub fn local_ephemeral_name_prefix() -> String {
    ephemeral_name_prefix_for_host(&local_hostname())
}

/// Validate a generated ephemeral simulator clone name.
pub fn validate_clone_name(name: &str) -> Result<&str> {
    if !name.starts_with(EPHEMERAL_NAME_PREFIX)
        || name.len() <= EPHEMERAL_NAME_PREFIX.len()
        || name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(IosmuxError::Config(format!(
            "invalid ephemeral simulator clone name `{name}`"
        )));
    }
    Ok(name)
}

/// Extract untracked/tracked `iosmux-ephemeral-*` `(udid, name)` pairs from
/// `xcrun simctl list devices -j` stdout.
pub fn parse_ephemeral_simctl_devices(raw_json: &str) -> Result<Vec<(String, String)>> {
    let val = parse_sim_json_tolerant(raw_json, "simctl list devices -j")?;
    let devices_map = val
        .get("devices")
        .and_then(Value::as_object)
        .ok_or_else(|| IosmuxError::Parse {
            context: "simctl list devices -j".into(),
            detail: "missing top-level `devices` object".into(),
        })?;

    let mut seen = HashSet::new();
    let mut results = Vec::new();
    for entries in devices_map.values() {
        let Some(arr) = entries.as_array() else {
            continue;
        };
        for dev in arr {
            let Some(name) = dev.get("name").and_then(Value::as_str) else {
                continue;
            };
            if !name.starts_with(EPHEMERAL_NAME_PREFIX) {
                continue;
            }
            let Some(udid) = dev.get("udid").and_then(Value::as_str) else {
                continue;
            };
            if validate_udid(udid).is_ok() && seen.insert(udid.to_string()) {
                results.push((udid.to_string(), name.to_string()));
            }
        }
    }
    results.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(results)
}

fn validate_host_name(host_name: &str) -> Result<&str> {
    let trimmed = host_name.trim();
    if trimmed.is_empty()
        || trimmed != host_name
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(IosmuxError::Config(format!(
            "invalid host_name `{host_name}`: must be non-empty without whitespace or control characters"
        )));
    }
    Ok(trimmed)
}

fn validate_owner(owner: &str) -> Result<&str> {
    let trimmed = owner.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_OWNER_LEN || trimmed.chars().any(char::is_control)
    {
        return Err(IosmuxError::Config(format!(
            "invalid owner `{owner}`: must be 1..={MAX_OWNER_LEN} printable characters"
        )));
    }
    Ok(trimmed)
}

fn is_apple_sim_kind(kind: DeviceKind) -> bool {
    matches!(
        kind,
        DeviceKind::IphoneSim
            | DeviceKind::IpadSim
            | DeviceKind::WatchSim
            | DeviceKind::VisionSim
            | DeviceKind::TvSim
            | DeviceKind::DuoSim
    )
}

fn is_canonical_uuid(s: &str) -> bool {
    if s.len() != 36 {
        return false;
    }
    let bytes = s.as_bytes();
    for (idx, b) in bytes.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if *b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn parse_cloned_udid(stdout: &str, template_udid: &str) -> Result<String> {
    let lines: Vec<&str> = stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();

    let candidate = lines
        .iter()
        .rev()
        .copied()
        .find(|line| is_canonical_uuid(line))
        .or_else(|| {
            lines.iter().rev().copied().find(|line| {
                line.len() >= 32
                    && line.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
                    && validate_udid(line).is_ok()
            })
        })
        .ok_or_else(|| IosmuxError::Parse {
            context: "simctl clone".into(),
            detail: format!(
                "could not parse cloned simulator UDID from output: {}",
                stdout.trim().chars().take(160).collect::<String>()
            ),
        })?;

    let udid = validate_udid(candidate)?;
    if udid.eq_ignore_ascii_case(template_udid) {
        return Err(IosmuxError::Parse {
            context: "simctl clone".into(),
            detail: format!(
                "refusing cloned UDID `{udid}` identical to template UDID `{template_udid}`"
            ),
        });
    }
    Ok(udid.to_string())
}

fn is_dead_recorded_local_pid(
    pid: Option<u32>,
    proc_start_ticks: Option<u64>,
    recorded_machine: Option<&str>,
) -> bool {
    let Some(pid) = pid else {
        return false;
    };
    if pid <= 1 {
        return false;
    }
    if let Some(machine) = recorded_machine
        && machine != local_hostname()
    {
        return false;
    }
    !is_local_pid_alive_strict(pid, proc_start_ticks)
}

fn check_host_capacity(
    registry: &EphemeralSimRegistry,
    host_name: &str,
    max_clones: usize,
    now: DateTime<Utc>,
) -> Result<()> {
    let active_records: Vec<&EphemeralSimRecord> = registry
        .records
        .iter()
        .filter(|r| r.host_name == host_name && !r.is_stale(now))
        .collect();
    let active_pending: Vec<&PendingEphemeralReservation> = registry
        .pending
        .iter()
        .filter(|p| p.host_name == host_name && !p.is_stale(now))
        .collect();
    let total_active = active_records.len() + active_pending.len();
    if total_active >= max_clones {
        let mut owners: Vec<String> = active_records
            .iter()
            .map(|r| {
                format!(
                    "{} ({}, {}s left)",
                    r.owner,
                    r.clone_udid,
                    r.remaining_secs(now)
                )
            })
            .collect();
        for p in &active_pending {
            owners.push(format!("{} (cloning:{})", p.owner, p.name));
        }
        return Err(IosmuxError::PhaseViolation {
            host: host_name.to_string(),
            detail: format!(
                "ephemeral simulator pool on `{host_name}` is at capacity ({total_active}/{max_clones} active): {}",
                owners.join(", ")
            ),
        });
    }
    Ok(())
}

fn build_ephemeral_device_config(
    device_id: &str,
    host_name: &str,
    clone_udid: &str,
    kind: DeviceKind,
    sim_backend: SimBackend,
) -> Result<DeviceConfig> {
    let mut cfg: DeviceConfig = serde_json::from_value(json!({
        "id": device_id,
        "driver": "sim",
        "kind": kind,
        "enabled": true,
        "host": host_name,
        "udid": clone_udid,
        "sim_backend": sim_backend,
    }))?;
    cfg.enabled = true;
    cfg.host = Some(host_name.to_string());
    cfg.udid = Some(clone_udid.to_string());
    cfg.sim_backend = sim_backend;
    Ok(cfg)
}

fn generate_short_id(host_name: &str, template_udid: &str, owner: &str) -> String {
    let seq = CLONE_SEQ.fetch_add(1, Ordering::Relaxed);
    let seed = format!(
        "{host_name}:{template_udid}:{owner}:{}:{}:{seq}",
        unique_nanos(),
        std::process::id()
    );
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in seed.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{h:016x}")[..8].to_string()
}

fn is_already_deleted_error(err: &IosmuxError) -> bool {
    match err {
        IosmuxError::CommandFailed { stderr, .. } => {
            let lower = stderr.to_ascii_lowercase();
            lower.contains("invalid device")
                || lower.contains("does not exist")
                || lower.contains("no such device")
        }
        _ => false,
    }
}

fn resolve_registry_dir(
    xdg_runtime_dir: Option<&std::ffi::OsStr>,
    home: Option<&std::ffi::OsStr>,
) -> PathBuf {
    if let Some(xdg) = xdg_runtime_dir.filter(|s| !s.is_empty()) {
        return PathBuf::from(xdg).join("iosmux");
    }
    if let Some(home) = home.filter(|s| !s.is_empty()) {
        return PathBuf::from(home).join(".cache").join("iosmux");
    }
    std::env::temp_dir().join("iosmux")
}

fn current_host_machine() -> Option<String> {
    Some(local_hostname())
}

fn default_ephemeral_ttl_secs() -> u64 {
    DEFAULT_EPHEMERAL_TTL_SECS
}

fn default_max_clones() -> usize {
    DEFAULT_MAX_CLONES
}

fn default_device_kind() -> DeviceKind {
    DeviceKind::IphoneSim
}

fn default_sim_backend() -> SimBackend {
    SimBackend::Auto
}

fn default_current_pid() -> Option<u32> {
    Some(std::process::id())
}

fn ensure_private_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn open_private_lock_file(path: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(file)
}

fn create_private_file(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    type MockResponder = Box<dyn Fn(&str, u64) -> Result<String> + Send + Sync>;

    struct MockSimctlRunner {
        calls: Mutex<Vec<(String, u64)>>,
        responders: Mutex<VecDeque<MockResponder>>,
        fallback: Mutex<Option<MockResponder>>,
    }

    impl MockSimctlRunner {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                calls: Mutex::new(Vec::new()),
                responders: Mutex::new(VecDeque::new()),
                fallback: Mutex::new(None),
            })
        }

        fn push_ok(&self, out: impl Into<String>) {
            let s = out.into();
            self.responders
                .lock()
                .unwrap()
                .push_back(Box::new(move |_, _| Ok(s.clone())));
        }

        fn push_err(&self, err_msg: impl Into<String>) {
            let msg = err_msg.into();
            self.responders
                .lock()
                .unwrap()
                .push_back(Box::new(move |script, _| {
                    Err(IosmuxError::CommandFailed {
                        cmd: script.to_string(),
                        stderr: msg.clone(),
                    })
                }));
        }

        fn set_handler(&self, f: impl Fn(&str, u64) -> Result<String> + Send + Sync + 'static) {
            *self.fallback.lock().unwrap() = Some(Box::new(f));
        }

        fn scripts(&self) -> Vec<String> {
            self.calls
                .lock()
                .unwrap()
                .iter()
                .map(|(s, _)| s.clone())
                .collect()
        }
    }

    #[async_trait]
    impl SimctlRunner for MockSimctlRunner {
        async fn run(&self, _host: &HostConfig, script: &str, timeout_secs: u64) -> Result<String> {
            self.calls
                .lock()
                .unwrap()
                .push((script.to_string(), timeout_secs));
            let next = self.responders.lock().unwrap().pop_front();
            if let Some(f) = next {
                return f(script, timeout_secs);
            }
            let fb = self.fallback.lock().unwrap();
            if let Some(ref f) = *fb {
                return f(script, timeout_secs);
            }
            Ok(String::new())
        }
    }

    fn temp_pool(tag: &str, runner: Arc<dyn SimctlRunner>) -> (PathBuf, EphemeralSimPool) {
        let dir = std::env::temp_dir().join(format!(
            "iosmux-ephemeral-test-{tag}-{}-{}",
            std::process::id(),
            unique_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let pool = EphemeralSimPool::with_runner(&dir, runner);
        (dir, pool)
    }

    #[tokio::test]
    async fn checkout_happy_path_clones_boots_persists_and_returns_device_config() {
        let mock = MockSimctlRunner::new();
        let cloned_udid = "AAAAAAAA-1111-2222-3333-444444444444";
        // Simulate noisy vGPU preamble before cloned UUID
        mock.push_ok(format!("RGFX: feature profile 10002\n{cloned_udid}\n"));
        // Boot output
        mock.push_ok("");

        let (dir, pool) = temp_pool("happy", mock.clone());
        let host = HostConfig {
            min_free_ram_pct: 0,
            min_free_disk_gb: 0,
            ..Default::default()
        };
        let spec = EphemeralCheckoutSpec {
            template_udid: "11111111-2222-3333-4444-555555555555".into(),
            owner: "agent-alpha".into(),
            ttl_secs: 600,
            max_clones: 4,
            boot: true,
            kind: DeviceKind::IpadSim,
            sim_backend: SimBackend::Axe,
            ..Default::default()
        };

        let (rec, dev) = pool.checkout("macbox", &host, &spec).await.unwrap();
        assert_eq!(rec.clone_udid, cloned_udid);
        assert!(rec.name.starts_with(EPHEMERAL_NAME_PREFIX));
        assert_eq!(rec.host_name, "macbox");
        assert_eq!(rec.template_udid, spec.template_udid);
        assert_eq!(rec.owner, "agent-alpha");
        assert_eq!(rec.pid, Some(std::process::id()));
        assert_eq!(
            rec.proc_start_ticks,
            read_local_process_start_ticks(std::process::id())
        );
        assert_eq!(rec.host_machine.as_deref(), Some(local_hostname().as_str()));
        assert!(rec.expires_at > rec.created_at);
        assert_eq!(rec.state, EphemeralSlotState::CheckedOut);
        assert_eq!(rec.warm_until, None);

        assert!(dev.id.starts_with("ephemeral-"));
        assert_eq!(dev.driver, "sim");
        assert_eq!(dev.kind, DeviceKind::IpadSim);
        assert_eq!(dev.host.as_deref(), Some("macbox"));
        assert_eq!(dev.udid.as_deref(), Some(cloned_udid));
        assert_eq!(dev.sim_backend, SimBackend::Axe);
        assert!(dev.enabled);

        let scripts = mock.scripts();
        assert_eq!(scripts.len(), 2);
        assert!(
            scripts[0]
                .contains("simslim clone 11111111-2222-3333-4444-555555555555 iosmux-ephemeral-")
        );
        assert!(
            scripts[0].contains(
                "xcrun simctl clone 11111111-2222-3333-4444-555555555555 iosmux-ephemeral-"
            )
        );
        assert_eq!(scripts[1], format!("xcrun simctl boot {cloned_udid}"));

        // Persisted in registry with 0o700 dir / 0o600 file on Unix
        let listed = pool.list(Some("macbox")).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0], rec);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            let state_mode = std::fs::metadata(pool.state_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let lock_mode = std::fs::metadata(pool.lock_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(state_mode, 0o600);
            assert_eq!(lock_mode, 0o600);
        }

        // Renew works for owner, rejected for non-owner
        let renewed = pool.renew(cloned_udid, "agent-alpha", 1200).unwrap();
        assert!(renewed.expires_at >= rec.expires_at);
        let renew_err = pool.renew(cloned_udid, "agent-beta", 1200).unwrap_err();
        assert!(matches!(renew_err, IosmuxError::PhaseViolation { .. }));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn max_clones_cap_is_enforced_with_active_owners_diagnostic() {
        let mock = MockSimctlRunner::new();
        mock.push_ok("AAAAAAAA-0000-0000-0000-000000000001\n");
        mock.push_ok("AAAAAAAA-0000-0000-0000-000000000002\n");

        let (dir, pool) = temp_pool("cap", mock.clone());
        let host = HostConfig::default();

        let spec1 = EphemeralCheckoutSpec {
            template_udid: "11111111-2222-3333-4444-555555555555".into(),
            owner: "agent-1".into(),
            max_clones: 2,
            boot: false,
            ..Default::default()
        };
        let spec2 = EphemeralCheckoutSpec {
            owner: "agent-2".into(),
            ..spec1.clone()
        };
        let spec3 = EphemeralCheckoutSpec {
            owner: "agent-3".into(),
            ..spec1.clone()
        };

        let _ = pool.checkout("macbox", &host, &spec1).await.unwrap();
        let _ = pool.checkout("macbox", &host, &spec2).await.unwrap();

        let err = pool.checkout("macbox", &host, &spec3).await.unwrap_err();
        match err {
            IosmuxError::PhaseViolation { host: h, detail } => {
                assert_eq!(h, "macbox");
                assert!(detail.contains("2/2"), "detail was: {detail}");
                assert!(detail.contains("agent-1"), "detail was: {detail}");
                assert!(detail.contains("agent-2"), "detail was: {detail}");
            }
            other => panic!("expected PhaseViolation, got {other:?}"),
        }

        // Third checkout must fail BEFORE invoking a 3rd simctl clone.
        assert_eq!(mock.scripts().len(), 2);

        // Zero max_clones rejected as Config error
        let bad_cap = EphemeralCheckoutSpec {
            max_clones: 0,
            ..spec1
        };
        assert!(matches!(
            pool.checkout("macbox", &host, &bad_cap).await,
            Err(IosmuxError::Config(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn rollback_deletes_clone_when_boot_fails_after_clone() {
        let mock = MockSimctlRunner::new();
        let cloned_udid = "BBBBBBBB-1111-2222-3333-444444444444";
        // 1. clone succeeds
        mock.push_ok(format!("{cloned_udid}\n"));
        // 2. boot fails
        mock.push_err("Unable to boot device: CoreSimulatorService crashed");
        // 3. rollback shutdown + delete succeeds
        mock.push_ok("");

        let (dir, pool) = temp_pool("rollback-boot", mock.clone());
        let host = HostConfig {
            min_free_ram_pct: 0,
            min_free_disk_gb: 0,
            ..Default::default()
        };
        let spec = EphemeralCheckoutSpec {
            template_udid: "11111111-2222-3333-4444-555555555555".into(),
            owner: "agent-boot-fail".into(),
            boot: true,
            ..Default::default()
        };

        let err = pool.checkout("macbox", &host, &spec).await.unwrap_err();
        assert!(err.to_string().contains("CoreSimulatorService crashed"));

        let scripts = mock.scripts();
        assert_eq!(scripts.len(), 3);
        assert!(scripts[0].contains("xcrun simctl clone"));
        assert_eq!(scripts[1], format!("xcrun simctl boot {cloned_udid}"));
        assert_eq!(
            scripts[2],
            format!(
                "xcrun simctl shutdown {cloned_udid} 2>/dev/null || true; xcrun simctl delete {cloned_udid}"
            )
        );

        // No leaked record in registry
        assert!(pool.list(None).unwrap().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn checkin_validates_owner_deletes_simulator_and_removes_record() {
        let mock = MockSimctlRunner::new();
        let cloned_udid = "CCCCCCCC-1111-2222-3333-444444444444";
        mock.push_ok(format!("{cloned_udid}\n"));
        mock.push_ok("");

        let (dir, pool) = temp_pool("checkin", mock.clone());
        let host = HostConfig::default();
        let spec = EphemeralCheckoutSpec {
            template_udid: "11111111-2222-3333-4444-555555555555".into(),
            owner: "agent-owner".into(),
            boot: false,
            ..Default::default()
        };

        let _ = pool.checkout("macbox", &host, &spec).await.unwrap();
        assert_eq!(pool.list(Some("macbox")).unwrap().len(), 1);

        // Wrong owner is rejected without calling simctl delete
        let err = pool
            .checkin(&host, cloned_udid, Some("agent-intruder"))
            .await
            .unwrap_err();
        assert!(matches!(err, IosmuxError::PhaseViolation { .. }));
        assert_eq!(mock.scripts().len(), 1);
        assert_eq!(pool.list(Some("macbox")).unwrap().len(), 1);

        // Correct owner checks in cleanly
        let removed = pool
            .checkin(&host, cloned_udid, Some("agent-owner"))
            .await
            .unwrap();
        assert!(removed);
        assert!(pool.list(Some("macbox")).unwrap().is_empty());

        let scripts = mock.scripts();
        assert_eq!(scripts.len(), 2);
        assert_eq!(
            scripts[1],
            format!(
                "xcrun simctl shutdown {cloned_udid} 2>/dev/null || true; xcrun simctl delete {cloned_udid}"
            )
        );

        // Second checkin is idempotent and returns Ok(false)
        let second = pool
            .checkin(&host, cloned_udid, Some("agent-owner"))
            .await
            .unwrap();
        assert!(!second);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn gc_stale_reaps_expired_and_dead_pid_and_reconciles_only_ephemeral_orphans() {
        let mock = MockSimctlRunner::new();
        let expired_udid = "DDDDDDDD-0000-0000-0000-000000000001";
        let dead_pid_udid = "DDDDDDDD-0000-0000-0000-000000000002";
        let live_udid = "DDDDDDDD-0000-0000-0000-000000000003";
        let remote_other_host_udid = "DDDDDDDD-0000-0000-0000-000000000004";
        let orphan_udid = "EEEEEEEE-0000-0000-0000-000000000099";
        let user_sim_udid = "FFFFFFFF-0000-0000-0000-000000000001";
        let template_udid = "11111111-2222-3333-4444-555555555555";

        let local_orphan_name = format!("{}orphan99", local_ephemeral_name_prefix());
        let simctl_list_json = json!({
            "devices": {
                "com.apple.CoreSimulator.SimRuntime.iOS-18-5": [
                    {
                        "udid": user_sim_udid,
                        "name": "iPhone 17 Pro",
                        "state": "Booted",
                        "isAvailable": true
                    },
                    {
                        "udid": template_udid,
                        "name": "iPhone 17 Pro Template",
                        "state": "Shutdown",
                        "isAvailable": true
                    },
                    {
                        "udid": live_udid,
                        "name": "iosmux-ephemeral-live0001",
                        "state": "Booted",
                        "isAvailable": true
                    },
                    {
                        "udid": orphan_udid,
                        "name": local_orphan_name,
                        "state": "Shutdown",
                        "isAvailable": true
                    }
                ]
            }
        })
        .to_string();

        mock.set_handler(move |script, _timeout| {
            if script == "xcrun simctl list devices -j" {
                Ok(simctl_list_json.clone())
            } else {
                Ok(String::new())
            }
        });

        let (dir, pool) = temp_pool("gc", mock.clone());
        let now = Utc::now();
        let live_ticks = read_local_process_start_ticks(std::process::id());
        let initial_registry = EphemeralSimRegistry {
            records: vec![
                // 1. Expired clone on macbox
                EphemeralSimRecord {
                    clone_udid: expired_udid.into(),
                    name: "iosmux-ephemeral-exp00001".into(),
                    host_name: "macbox".into(),
                    template_udid: template_udid.into(),
                    owner: "agent-expired".into(),
                    pid: Some(std::process::id()),
                    proc_start_ticks: live_ticks,
                    host_machine: current_host_machine(),
                    created_at: now - Duration::seconds(600),
                    expires_at: now - Duration::seconds(10),
                    state: EphemeralSlotState::CheckedOut,
                    warm_until: None,
                    installed_apps: Vec::new(),
                    warm_idle_secs: None,
                },
                // 2. Unexpired clone whose local PID is dead
                EphemeralSimRecord {
                    clone_udid: dead_pid_udid.into(),
                    name: "iosmux-ephemeral-dead0002".into(),
                    host_name: "macbox".into(),
                    template_udid: template_udid.into(),
                    owner: "agent-crashed".into(),
                    pid: Some(999_999_999),
                    proc_start_ticks: None,
                    host_machine: current_host_machine(),
                    created_at: now - Duration::seconds(30),
                    expires_at: now + Duration::seconds(600),
                    state: EphemeralSlotState::CheckedOut,
                    warm_until: None,
                    installed_apps: Vec::new(),
                    warm_idle_secs: None,
                },
                // 3. Healthy active clone on macbox (current live PID, unexpired)
                EphemeralSimRecord {
                    clone_udid: live_udid.into(),
                    name: "iosmux-ephemeral-live0001".into(),
                    host_name: "macbox".into(),
                    template_udid: template_udid.into(),
                    owner: "agent-live".into(),
                    pid: Some(std::process::id()),
                    proc_start_ticks: live_ticks,
                    host_machine: current_host_machine(),
                    created_at: now - Duration::seconds(10),
                    expires_at: now + Duration::seconds(600),
                    state: EphemeralSlotState::CheckedOut,
                    warm_until: None,
                    installed_apps: Vec::new(),
                    warm_idle_secs: None,
                },
                // 4. Clone owned by a different machine with non-local PID (must NOT be reaped as dead local PID)
                EphemeralSimRecord {
                    clone_udid: remote_other_host_udid.into(),
                    name: "iosmux-ephemeral-rem00004".into(),
                    host_name: "macbox".into(),
                    template_udid: template_udid.into(),
                    owner: "agent-remote-client".into(),
                    pid: Some(999_999_999),
                    proc_start_ticks: None,
                    host_machine: Some("other-linux-workstation.local".into()),
                    created_at: now - Duration::seconds(10),
                    expires_at: now + Duration::seconds(600),
                    state: EphemeralSlotState::CheckedOut,
                    warm_until: None,
                    installed_apps: Vec::new(),
                    warm_idle_secs: None,
                },
            ],
            pending: Vec::new(),
        };
        pool.with_exclusive_registry(true, |reg, _| {
            *reg = initial_registry;
            Ok(())
        })
        .unwrap();

        let host = HostConfig::default();
        let report = pool.reconcile_orphans("macbox", &host).await.unwrap();

        assert_eq!(report.host_name, "macbox");
        assert_eq!(report.reaped_expired, vec![expired_udid.to_string()]);
        assert_eq!(report.reaped_dead_pid, vec![dead_pid_udid.to_string()]);
        assert_eq!(report.reaped_orphans, vec![orphan_udid.to_string()]);
        assert!(report.delete_errors.is_empty());
        assert_eq!(report.total_reaped(), 3);
        assert_eq!(report.remaining_active, 2);

        // Verify remaining tracked records
        let remaining = pool.list(Some("macbox")).unwrap();
        let remaining_udids: Vec<&str> = remaining.iter().map(|r| r.clone_udid.as_str()).collect();
        assert_eq!(remaining_udids, vec![live_udid, remote_other_host_udid]);

        // Verify non-ephemeral user simulator, template, and live tracked clone were NEVER deleted
        let scripts = mock.scripts();
        assert!(
            scripts
                .iter()
                .any(|s| s.contains(&format!("simctl delete {expired_udid}")))
        );
        assert!(
            scripts
                .iter()
                .any(|s| s.contains(&format!("simctl delete {dead_pid_udid}")))
        );
        assert!(
            scripts
                .iter()
                .any(|s| s.contains(&format!("simctl delete {orphan_udid}")))
        );
        assert!(
            !scripts.iter().any(|s| s.contains(user_sim_udid)),
            "must never touch non-ephemeral user simulators"
        );
        assert!(
            !scripts.iter().any(|s| s.contains(template_udid)),
            "must never delete template simulator"
        );
        assert!(
            !scripts
                .iter()
                .any(|s| s.contains(&format!("simctl delete {live_udid}"))),
            "must never delete live tracked clone"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn checkout_auto_reaps_stale_clone_before_checking_max_clones() {
        let mock = MockSimctlRunner::new();
        let stale_udid = "11111111-0000-0000-0000-000000000001";
        let fresh_udid = "22222222-0000-0000-0000-000000000002";
        // 1. gc_stale deletes stale_udid
        mock.push_ok("");
        // 2. simctl clone returns fresh_udid
        mock.push_ok(format!("{fresh_udid}\n"));

        let (dir, pool) = temp_pool("gc-before-cap", mock.clone());
        let now = Utc::now();
        pool.with_exclusive_registry(true, |reg, _| {
            reg.records.push(EphemeralSimRecord {
                clone_udid: stale_udid.into(),
                name: "iosmux-ephemeral-old00001".into(),
                host_name: "macbox".into(),
                template_udid: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE".into(),
                owner: "dead-agent".into(),
                pid: Some(999_999_999),
                proc_start_ticks: None,
                host_machine: current_host_machine(),
                created_at: now - Duration::seconds(100),
                expires_at: now + Duration::seconds(500),
                state: EphemeralSlotState::CheckedOut,
                warm_until: None,
                installed_apps: Vec::new(),
                warm_idle_secs: None,
            });
            Ok(())
        })
        .unwrap();

        let host = HostConfig::default();
        let spec = EphemeralCheckoutSpec {
            template_udid: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE".into(),
            owner: "new-agent".into(),
            max_clones: 1,
            boot: false,
            ..Default::default()
        };

        let (rec, _dev) = pool.checkout("macbox", &host, &spec).await.unwrap();
        assert_eq!(rec.clone_udid, fresh_udid);
        let listed = pool.list(Some("macbox")).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].clone_udid, fresh_udid);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn rejects_shell_injection_in_template_udid_and_clone_udid() {
        let mock = MockSimctlRunner::new();
        let (dir, pool) = temp_pool("injection", mock.clone());
        let host = HostConfig::default();

        let malicious_udids = [
            "",
            "   ",
            "11111111; rm -rf /",
            "11111111$(whoami)",
            "11111111`id`",
            "11111111\nrm -rf /",
            "11111111 | cat /etc/passwd",
            "--all",
            "-rf",
            "../escape",
            "1111'2222",
        ];

        for bad in malicious_udids {
            assert!(
                validate_udid(bad).is_err(),
                "expected validate_udid to reject `{bad:?}`"
            );

            let spec = EphemeralCheckoutSpec {
                template_udid: bad.to_string(),
                owner: "agent-sec".into(),
                ..Default::default()
            };
            assert!(
                matches!(
                    pool.checkout("macbox", &host, &spec).await,
                    Err(IosmuxError::Config(_))
                ),
                "expected checkout to reject `{bad:?}`"
            );

            assert!(
                matches!(
                    pool.checkin(&host, bad, Some("agent-sec")).await,
                    Err(IosmuxError::Config(_))
                ),
                "expected checkin to reject `{bad:?}`"
            );

            assert!(
                matches!(
                    pool.renew(bad, "agent-sec", 300),
                    Err(IosmuxError::Config(_))
                ),
                "expected renew to reject `{bad:?}`"
            );
        }

        // Zero commands were ever sent to the runner!
        assert!(mock.scripts().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn timeout_clamping_and_registry_dir_resolution_work() {
        assert_eq!(crate::DEFAULT_HOST_SHELL_TIMEOUT_SECS, 90);
        assert_eq!(crate::DEFAULT_BUILD_SHELL_TIMEOUT_SECS, 600);
        assert_eq!(crate::DEFAULT_XCTEST_SHELL_TIMEOUT_SECS, 900);
        assert_eq!(crate::clamp_host_shell_timeout_secs(0), 1);
        assert_eq!(crate::clamp_host_shell_timeout_secs(600), 600);
        assert_eq!(crate::clamp_host_shell_timeout_secs(99_999), 7200);

        let xdg = resolve_registry_dir(
            Some(std::ffi::OsStr::new("/run/user/1000")),
            Some(std::ffi::OsStr::new("/home/alice")),
        );
        assert_eq!(xdg, PathBuf::from("/run/user/1000/iosmux"));

        let fallback_home = resolve_registry_dir(None, Some(std::ffi::OsStr::new("/home/alice")));
        assert_eq!(fallback_home, PathBuf::from("/home/alice/.cache/iosmux"));
    }

    #[tokio::test]
    async fn rollback_deletes_clone_when_registry_persist_or_concurrent_cap_fails() {
        // Case 1: Registry persist fails because state_path is a directory (rename fails).
        let mock = MockSimctlRunner::new();
        let cloned_udid = "99999999-1111-2222-3333-444444444444";
        mock.push_ok(format!("{cloned_udid}\n"));
        mock.push_ok(""); // rollback delete

        let dir = std::env::temp_dir().join(format!(
            "iosmux-ephemeral-test-persist-fail-{}-{}",
            std::process::id(),
            unique_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let state_dir_blocker = dir.join("ephemeral-sims.json");
        std::fs::create_dir_all(&state_dir_blocker).unwrap();
        let pool = EphemeralSimPool::with_runner(&dir, mock.clone());
        let host = HostConfig::default();
        let spec = EphemeralCheckoutSpec {
            template_udid: "11111111-2222-3333-4444-555555555555".into(),
            owner: "agent-persist-fail".into(),
            boot: false,
            ..Default::default()
        };

        // read_registry_unlocked fails first when state_path is a dir — test post-clone race via Case 2!
        let _ = std::fs::remove_dir_all(&state_dir_blocker);
        assert!(pool.list(None).unwrap().is_empty());

        // Inject a directory at state_path *during* simctl clone to force post-clone write failure.
        let state_path_for_cb = pool.state_path().to_path_buf();
        let mock_race = MockSimctlRunner::new();
        mock_race.set_handler(move |script, _| {
            if script.contains("simctl clone ") {
                let _ = std::fs::remove_file(&state_path_for_cb);
                std::fs::create_dir_all(&state_path_for_cb).unwrap();
                Ok(format!("{cloned_udid}\n"))
            } else {
                Ok(String::new())
            }
        });
        let pool_race = EphemeralSimPool::with_runner(&dir, mock_race.clone());
        let err = pool_race
            .checkout("macbox", &host, &spec)
            .await
            .unwrap_err();
        assert!(matches!(err, IosmuxError::Io(_)));
        let scripts = mock_race.scripts();
        assert_eq!(scripts.len(), 2);
        assert!(scripts[1].contains(&format!("simctl delete {cloned_udid}")));
        let _ = std::fs::remove_dir_all(&dir);

        // Case 2: Concurrent agent fills max_clones while simctl clone is in flight -> rollback!
        let dir2 = std::env::temp_dir().join(format!(
            "iosmux-ephemeral-test-cap-race-{}-{}",
            std::process::id(),
            unique_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir2);
        let cap_race_mock = MockSimctlRunner::new();
        let dir2_for_cb = dir2.clone();
        let loser_udid = "88888888-1111-2222-3333-444444444444";
        let winner_udid = "77777777-1111-2222-3333-444444444444";
        cap_race_mock.set_handler(move |script, _| {
            if script.contains("simctl clone ") {
                // Another agent commits to the registry while our clone is running.
                let other_pool = EphemeralSimPool::at_dir(&dir2_for_cb);
                let now = Utc::now();
                other_pool
                    .with_exclusive_registry(true, |reg, _| {
                        reg.records.push(EphemeralSimRecord {
                            clone_udid: winner_udid.into(),
                            name: "iosmux-ephemeral-winner01".into(),
                            host_name: "macbox".into(),
                            template_udid: "11111111-2222-3333-4444-555555555555".into(),
                            owner: "agent-winner".into(),
                            pid: Some(std::process::id()),
                            proc_start_ticks: read_local_process_start_ticks(std::process::id()),
                            host_machine: current_host_machine(),
                            created_at: now,
                            expires_at: now + Duration::seconds(600),
                            state: EphemeralSlotState::CheckedOut,
                            warm_until: None,
                            installed_apps: Vec::new(),
                            warm_idle_secs: None,
                        });
                        Ok(())
                    })
                    .unwrap();
                Ok(format!("{loser_udid}\n"))
            } else {
                Ok(String::new())
            }
        });
        let pool2 = EphemeralSimPool::with_runner(&dir2, cap_race_mock.clone());
        let spec_cap1 = EphemeralCheckoutSpec {
            template_udid: "11111111-2222-3333-4444-555555555555".into(),
            owner: "agent-loser".into(),
            max_clones: 1,
            boot: false,
            ..Default::default()
        };
        let err = pool2
            .checkout("macbox", &host, &spec_cap1)
            .await
            .unwrap_err();
        assert!(matches!(err, IosmuxError::PhaseViolation { .. }));
        let scripts2 = cap_race_mock.scripts();
        assert_eq!(scripts2.len(), 2);
        assert!(scripts2[1].contains(&format!("simctl delete {loser_udid}")));
        let listed = pool2.list(Some("macbox")).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].clone_udid, winner_udid);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[tokio::test]
    async fn rejects_cloned_udid_matching_template_and_supports_force_checkin_and_already_deleted()
    {
        let mock = MockSimctlRunner::new();
        let template_udid = "11111111-2222-3333-4444-555555555555";
        let cloned_udid = "66666666-1111-2222-3333-444444444444";
        // 1. Misbehaving output echoes template UDID -> rejected
        mock.push_ok(format!("{template_udid}\n"));
        // 2. Valid clone
        mock.push_ok(format!("{cloned_udid}\n"));
        // 3. Force checkin where simulator was already deleted on host
        mock.push_err("Invalid device: 66666666-1111-2222-3333-444444444444");

        let (dir, pool) = temp_pool("edge", mock.clone());
        let host = HostConfig::default();
        let spec = EphemeralCheckoutSpec {
            template_udid: template_udid.into(),
            owner: "agent-a".into(),
            boot: false,
            ..Default::default()
        };

        assert!(matches!(
            pool.checkout("macbox", &host, &spec).await,
            Err(IosmuxError::Parse { .. })
        ));
        assert!(pool.list(None).unwrap().is_empty());

        let (rec, _) = pool.checkout("macbox", &host, &spec).await.unwrap();
        assert_eq!(rec.clone_udid, cloned_udid);

        // gc_stale without reconcile_orphans does NOT invoke `simctl list devices -j`
        let gc = pool.gc_stale("macbox", &host).await.unwrap();
        assert_eq!(gc.total_reaped(), 0);
        assert_eq!(gc.remaining_active, 1);
        assert!(
            !mock
                .scripts()
                .iter()
                .any(|s| s.contains("simctl list devices"))
        );

        // Force checkin (owner = None) succeeds even when simctl reports Invalid device
        let removed = pool.checkin(&host, cloned_udid, None).await.unwrap();
        assert!(removed);
        assert!(pool.list(None).unwrap().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn gc_stale_detects_pid_reuse_via_proc_start_ticks_and_deserializes_legacy_json() {
        let mock = MockSimctlRunner::new();
        let reused_udid = "55555555-0000-0000-0000-000000000001";
        mock.push_ok("");

        let (dir, pool) = temp_pool("pid-reuse", mock.clone());
        let now = Utc::now();

        // Verify legacy JSON without `proc_start_ticks` deserializes cleanly.
        let legacy_json = json!({
            "clone_udid": reused_udid,
            "name": "iosmux-ephemeral-legacy01",
            "host_name": "macbox",
            "template_udid": "11111111-2222-3333-4444-555555555555",
            "owner": "legacy-agent",
            "pid": 12345,
            "host_machine": local_hostname(),
            "created_at": now,
            "expires_at": now + Duration::seconds(600)
        });
        let legacy_rec: EphemeralSimRecord = serde_json::from_value(legacy_json).unwrap();
        assert_eq!(legacy_rec.proc_start_ticks, None);
        assert_eq!(legacy_rec.state, EphemeralSlotState::CheckedOut);
        assert_eq!(legacy_rec.warm_until, None);
        assert!(legacy_rec.installed_apps.is_empty());

        // On Linux (where read_local_process_start_ticks returns Some), a record carrying
        // the current live PID with mismatched start ticks must be reaped as PID reuse.
        if let Some(actual_ticks) = read_local_process_start_ticks(std::process::id()) {
            let mismatched_ticks = actual_ticks.wrapping_add(99_999);
            pool.with_exclusive_registry(true, |reg, _| {
                reg.records.push(EphemeralSimRecord {
                    clone_udid: reused_udid.into(),
                    name: "iosmux-ephemeral-reused01".into(),
                    host_name: "macbox".into(),
                    template_udid: "11111111-2222-3333-4444-555555555555".into(),
                    owner: "old-reused-pid-agent".into(),
                    pid: Some(std::process::id()),
                    proc_start_ticks: Some(mismatched_ticks),
                    host_machine: Some(local_hostname()),
                    created_at: now - Duration::seconds(30),
                    expires_at: now + Duration::seconds(600),
                    state: EphemeralSlotState::CheckedOut,
                    warm_until: None,
                    installed_apps: Vec::new(),
                    warm_idle_secs: None,
                });
                Ok(())
            })
            .unwrap();

            let host = HostConfig::default();
            let report = pool.gc_stale("macbox", &host).await.unwrap();
            assert_eq!(report.reaped_dead_pid, vec![reused_udid.to_string()]);
            assert_eq!(report.remaining_active, 0);
            assert!(pool.list(Some("macbox")).unwrap().is_empty());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn reconcile_orphans_preserves_in_flight_cloning_and_booting_simulators() {
        let in_flight_udid = "12121212-3434-5656-7878-909090909090";
        let clone_phase_orphan = "AAAAAAAA-DEAD-BEEF-0000-000000000001";
        let boot_phase_orphan = "BBBBBBBB-CAFE-BABE-0000-000000000002";
        let user_sim_udid = "CCCCCCCC-0000-0000-0000-000000000003";
        let template_udid = "11111111-2222-3333-4444-555555555555";

        let dir = std::env::temp_dir().join(format!(
            "iosmux-ephemeral-test-inflight-reconcile-{}-{}",
            std::process::id(),
            unique_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);

        struct ReentrantRunner {
            dir: PathBuf,
            host: HostConfig,
            phase: Mutex<&'static str>,
            clone_name: Mutex<Option<String>>,
            deleted: Mutex<Vec<String>>,
            clone_reconcile_report: Mutex<Option<EphemeralGcReport>>,
            boot_reconcile_report: Mutex<Option<EphemeralGcReport>>,
            concurrent_cap_rejected: Mutex<bool>,
        }

        #[async_trait]
        impl SimctlRunner for ReentrantRunner {
            async fn run(
                &self,
                host: &HostConfig,
                script: &str,
                _timeout_secs: u64,
            ) -> Result<String> {
                if script == "xcrun simctl list devices -j" {
                    let phase = *self.phase.lock().unwrap();
                    let in_flight_name = self
                        .clone_name
                        .lock()
                        .unwrap()
                        .clone()
                        .unwrap_or_else(|| "iosmux-ephemeral-unknown".into());
                    let orphan_udid = if phase == "clone" {
                        "AAAAAAAA-DEAD-BEEF-0000-000000000001"
                    } else {
                        "BBBBBBBB-CAFE-BABE-0000-000000000002"
                    };
                    let local_prefix = local_ephemeral_name_prefix();
                    let orphan_name = if phase == "clone" {
                        format!("{local_prefix}deadbeef")
                    } else {
                        format!("{local_prefix}cafebabe")
                    };
                    return Ok(json!({
                        "devices": {
                            "com.apple.CoreSimulator.SimRuntime.iOS-18-5": [
                                { "udid": "CCCCCCCC-0000-0000-0000-000000000003", "name": "iPhone 17 Pro" },
                                { "udid": "11111111-2222-3333-4444-555555555555", "name": "Template Sim" },
                                { "udid": "12121212-3434-5656-7878-909090909090", "name": in_flight_name },
                                { "udid": orphan_udid, "name": orphan_name }
                            ]
                        }
                    })
                    .to_string());
                }
                if let Some(udid) = script.rsplit("simctl delete ").next()
                    && script.contains("simctl delete ")
                {
                    self.deleted.lock().unwrap().push(udid.trim().to_string());
                    return Ok(String::new());
                }
                if script.contains("simctl clone ") {
                    let after_clone = script
                        .split("xcrun simctl clone ")
                        .nth(1)
                        .expect("simctl clone fallback");
                    let name = after_clone
                        .split_whitespace()
                        .nth(1)
                        .expect("clone name arg")
                        .trim_end_matches(';')
                        .to_string();
                    *self.clone_name.lock().unwrap() = Some(name);
                    *self.phase.lock().unwrap() = "clone";

                    // Simulate concurrent `reconcile_orphans` AND concurrent `checkout` while
                    // `simctl clone` is still in flight (before clone_udid is known!).
                    let list_runner = MockSimctlRunner::new();
                    let list_payload = self
                        .run(host, "xcrun simctl list devices -j", 90)
                        .await
                        .unwrap();
                    let deleted_clone = Arc::new(Mutex::new(Vec::<String>::new()));
                    let deleted_clone_cb = deleted_clone.clone();
                    list_runner.set_handler(move |s, _| {
                        if s == "xcrun simctl list devices -j" {
                            Ok(list_payload.clone())
                        } else {
                            if let Some(u) = s.rsplit("simctl delete ").next() {
                                deleted_clone_cb.lock().unwrap().push(u.trim().to_string());
                            }
                            Ok(String::new())
                        }
                    });
                    let peer_pool = EphemeralSimPool::with_runner(&self.dir, list_runner);
                    let rep = peer_pool
                        .reconcile_orphans("macbox", &self.host)
                        .await
                        .unwrap();
                    *self.clone_reconcile_report.lock().unwrap() = Some(rep);
                    self.deleted
                        .lock()
                        .unwrap()
                        .extend(deleted_clone.lock().unwrap().iter().cloned());

                    // Concurrent checkout with max_clones=1 must be rejected by the pending slot.
                    let peer_spec = EphemeralCheckoutSpec {
                        template_udid: "11111111-2222-3333-4444-555555555555".into(),
                        owner: "agent-concurrent".into(),
                        max_clones: 1,
                        boot: false,
                        ..Default::default()
                    };
                    let cap_err = peer_pool
                        .checkout("macbox", &self.host, &peer_spec)
                        .await
                        .unwrap_err();
                    if matches!(cap_err, IosmuxError::PhaseViolation { .. }) {
                        *self.concurrent_cap_rejected.lock().unwrap() = true;
                    }

                    return Ok("12121212-3434-5656-7878-909090909090\n".into());
                }
                if script.starts_with("xcrun simctl boot ") {
                    *self.phase.lock().unwrap() = "boot";
                    let list_runner = MockSimctlRunner::new();
                    let list_payload = self
                        .run(host, "xcrun simctl list devices -j", 90)
                        .await
                        .unwrap();
                    let deleted_boot = Arc::new(Mutex::new(Vec::<String>::new()));
                    let deleted_boot_cb = deleted_boot.clone();
                    list_runner.set_handler(move |s, _| {
                        if s == "xcrun simctl list devices -j" {
                            Ok(list_payload.clone())
                        } else {
                            if let Some(u) = s.rsplit("simctl delete ").next() {
                                deleted_boot_cb.lock().unwrap().push(u.trim().to_string());
                            }
                            Ok(String::new())
                        }
                    });
                    let peer_pool = EphemeralSimPool::with_runner(&self.dir, list_runner);
                    let rep = peer_pool
                        .reconcile_orphans("macbox", &self.host)
                        .await
                        .unwrap();
                    *self.boot_reconcile_report.lock().unwrap() = Some(rep);
                    self.deleted
                        .lock()
                        .unwrap()
                        .extend(deleted_boot.lock().unwrap().iter().cloned());
                    return Ok(String::new());
                }
                Ok(String::new())
            }
        }

        let host = HostConfig::default();
        let runner = Arc::new(ReentrantRunner {
            dir: dir.clone(),
            host: host.clone(),
            phase: Mutex::new("init"),
            clone_name: Mutex::new(None),
            deleted: Mutex::new(Vec::new()),
            clone_reconcile_report: Mutex::new(None),
            boot_reconcile_report: Mutex::new(None),
            concurrent_cap_rejected: Mutex::new(false),
        });
        let pool = EphemeralSimPool::with_runner(&dir, runner.clone());
        let spec = EphemeralCheckoutSpec {
            template_udid: template_udid.into(),
            owner: "agent-booting".into(),
            max_clones: 1,
            boot: true,
            pid: None, // Also verify detached CLI checkout stays protected mid-boot!
            ..Default::default()
        };

        let (rec, _dev) = pool.checkout("macbox", &host, &spec).await.unwrap();
        assert_eq!(rec.clone_udid, in_flight_udid);

        let clone_rep = runner
            .clone_reconcile_report
            .lock()
            .unwrap()
            .clone()
            .expect("reconcile ran during simctl clone");
        assert_eq!(clone_rep.reaped_orphans, vec![clone_phase_orphan]);

        let boot_rep = runner
            .boot_reconcile_report
            .lock()
            .unwrap()
            .clone()
            .expect("reconcile ran during simctl boot");
        assert_eq!(boot_rep.reaped_orphans, vec![boot_phase_orphan]);

        assert!(
            *runner.concurrent_cap_rejected.lock().unwrap(),
            "concurrent checkout must respect pending reservation cap"
        );

        let deleted = runner.deleted.lock().unwrap().clone();
        assert_eq!(deleted, vec![clone_phase_orphan, boot_phase_orphan]);
        assert!(!deleted.contains(&in_flight_udid.to_string()));
        assert!(!deleted.contains(&user_sim_udid.to_string()));
        assert!(!deleted.contains(&template_udid.to_string()));

        // Pending reservations cleaned up; committed record persisted.
        let reg = pool
            .with_exclusive_registry(false, |r, _| Ok(r.clone()))
            .unwrap();
        assert!(reg.pending.is_empty());
        assert_eq!(reg.records.len(), 1);
        assert_eq!(reg.records[0].clone_udid, in_flight_udid);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn reconcile_orphans_is_workstation_scoped_and_checkout_serializes_cold_boots() {
        // 1. Host segment sanitization prevents prefix collisions (e.g., `dev` vs `dev-2`).
        let dev_prefix = ephemeral_name_prefix_for_host("dev");
        let dev2_prefix = ephemeral_name_prefix_for_host("dev-2");
        assert_eq!(dev_prefix, "iosmux-ephemeral-dev-");
        assert_eq!(dev2_prefix, "iosmux-ephemeral-dev_2-");
        assert!(!dev2_prefix.starts_with(&dev_prefix));

        // 2. Cross-workstation orphan isolation: only untracked clones matching THIS workstation's
        //    prefix are reaped; another workstation's live clones and legacy clones stay untouched.
        let local_orphan_udid = "11111111-AAAA-0000-0000-000000000001";
        let peer_ws_udid = "22222222-BBBB-0000-0000-000000000002";
        let legacy_udid = "33333333-CCCC-0000-0000-000000000003";
        let local_orphan_name = format!("{}local01", local_ephemeral_name_prefix());
        let peer_ws_name = format!(
            "{}peer0001",
            ephemeral_name_prefix_for_host("other-workstation-9999")
        );
        let simctl_list_json = json!({
            "devices": {
                "com.apple.CoreSimulator.SimRuntime.iOS-18-5": [
                    { "udid": local_orphan_udid, "name": local_orphan_name },
                    { "udid": peer_ws_udid, "name": peer_ws_name },
                    { "udid": legacy_udid, "name": "iosmux-ephemeral-legacy99" }
                ]
            }
        })
        .to_string();

        let mock = MockSimctlRunner::new();
        mock.set_handler(move |script, _| {
            if script == "xcrun simctl list devices -j" {
                Ok(simctl_list_json.clone())
            } else {
                Ok(String::new())
            }
        });
        let (dir, pool) = temp_pool("ws-scope", mock.clone());
        let host = HostConfig::default();
        let report = pool.reconcile_orphans("macbox", &host).await.unwrap();
        assert_eq!(report.reaped_orphans, vec![local_orphan_udid.to_string()]);
        let scripts = mock.scripts();
        assert!(scripts.iter().any(|s| s.contains(local_orphan_udid)));
        assert!(
            !scripts.iter().any(|s| s.contains(peer_ws_udid)),
            "must never delete another workstation's ephemeral clone"
        );
        assert!(
            !scripts.iter().any(|s| s.contains(legacy_udid)),
            "must not reap unscoped legacy clones from other workstations"
        );
        let _ = std::fs::remove_dir_all(&dir);

        // 3. `checkout(..., boot: true)` honors `host.serialize_cold_boots`, rolls back on lock
        //    contention, and releases the cold-boot lock unconditionally after boot succeeds.
        struct ColdBootLockCleanup(PathBuf);
        impl Drop for ColdBootLockCleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let unique_host = format!(
            "test-ephemeral-cb-{}-{}",
            std::process::id(),
            unique_nanos()
        );
        let _cb_lock_cleanup = ColdBootLockCleanup(
            iosmux_core::default_lock_dir().join(format!("{unique_host}.coldboot.lock")),
        );
        let cb_host = HostConfig {
            serialize_cold_boots: true,
            lock_timeout_secs: Some(1),
            min_free_ram_pct: 0,
            min_free_disk_gb: 0,
            ..Default::default()
        };
        let blocked_udid = "44444444-1111-2222-3333-444444444444";
        let ok_udid = "55555555-1111-2222-3333-444444444444";
        let cb_mock = MockSimctlRunner::new();
        // Attempt 1: clone succeeds -> cold-boot lock times out -> rollback delete runs.
        cb_mock.push_ok(format!("{blocked_udid}\n"));
        cb_mock.push_ok("");
        // Attempt 2 (after lock released): clone succeeds -> boot succeeds.
        cb_mock.push_ok(format!("{ok_udid}\n"));
        cb_mock.push_ok("");

        let (dir2, pool2) = temp_pool("coldboot-lock", cb_mock.clone());
        let spec = EphemeralCheckoutSpec {
            template_udid: "11111111-2222-3333-4444-555555555555".into(),
            owner: "agent-cb".into(),
            boot: true,
            ..Default::default()
        };

        let held_permit = HostPhaseManager::acquire_cold_boot_lock_for_host(&unique_host, &cb_host)
            .await
            .unwrap();
        let err = pool2
            .checkout(&unique_host, &cb_host, &spec)
            .await
            .unwrap_err();
        assert!(matches!(err, IosmuxError::PhaseViolation { .. }));
        assert!(
            cb_mock
                .scripts()
                .iter()
                .any(|s| s.contains(&format!("simctl delete {blocked_udid}"))),
            "clone must be rolled back when cold-boot lock acquisition fails"
        );
        assert!(pool2.list(Some(&unique_host)).unwrap().is_empty());

        held_permit.release().await.unwrap();

        let (rec, _) = pool2.checkout(&unique_host, &cb_host, &spec).await.unwrap();
        assert_eq!(rec.clone_udid, ok_udid);
        assert!(rec.name.starts_with(&local_ephemeral_name_prefix()));
        assert_eq!(
            HostPhaseManager::probe_cold_boot_lock(&unique_host).state,
            "idle"
        );

        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn parse_cloned_udid_rejects_short_status_words_and_accepts_real_uuids() {
        let template = "11111111-2222-3333-4444-555555555555";
        let cloned = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE";
        assert_eq!(
            parse_cloned_udid(&format!("Cloning...\n{cloned}\nOK\n"), template).unwrap(),
            cloned
        );
        // 32-char hex fallback accepted
        let hex32 = "0123456789abcdef0123456789abcdef";
        assert_eq!(parse_cloned_udid(hex32, template).unwrap(), hex32);

        // Plain short status words MUST be rejected
        for bogus in ["OK", "Done", "OK\nDone\n", "success-123"] {
            assert!(
                parse_cloned_udid(bogus, template).is_err(),
                "expected parse_cloned_udid to reject `{bogus:?}`"
            );
        }
    }

    #[test]
    fn build_ephemeral_clone_cmd_prefers_simslim_with_fallback_and_validates_profile() {
        let template = "11111111-2222-3333-4444-555555555555";
        let name = "iosmux-ephemeral-dev-abcd1234";

        // Off mode emits plain xcrun simctl clone
        let off_host = HostConfig {
            simslim_mode: SimslimMode::Off,
            ..Default::default()
        };
        assert_eq!(
            build_ephemeral_clone_cmd(&off_host, template, name).unwrap(),
            format!("xcrun simctl clone {template} {name}")
        );

        // Auto mode prefers simslim clone with clean fallback to xcrun simctl clone
        let auto_host = HostConfig {
            simslim_mode: SimslimMode::Auto,
            simslim_profile: None,
            ..Default::default()
        };
        assert_eq!(
            build_ephemeral_clone_cmd(&auto_host, template, name).unwrap(),
            format!(
                "if command -v simslim >/dev/null 2>&1; then simslim clone {template} {name}; else xcrun simctl clone {template} {name}; fi"
            )
        );

        // Profile flag passed when configured
        let profile_host = HostConfig {
            simslim_mode: SimslimMode::Manual,
            simslim_profile: Some("ci-lean.json".into()),
            ..Default::default()
        };
        assert_eq!(
            build_ephemeral_clone_cmd(&profile_host, template, name).unwrap(),
            format!(
                "if command -v simslim >/dev/null 2>&1; then simslim clone {template} {name} --profile ci-lean.json; else xcrun simctl clone {template} {name}; fi"
            )
        );

        // Unsafe profile rejected
        let bad_host = HostConfig {
            simslim_mode: SimslimMode::Auto,
            simslim_profile: Some("--bad;rm -rf /".into()),
            ..Default::default()
        };
        assert!(build_ephemeral_clone_cmd(&bad_host, template, name).is_err());
    }

    #[test]
    fn parse_host_memory_probe_handles_macos_and_linux_formats() {
        let macos_raw = "\
17179869184
Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free: 50000.
Pages inactive: 150000.
Pages speculative: 9715.
";
        let mac_snap = parse_host_memory_probe(macos_raw).expect("parse macOS memory");
        assert_eq!(mac_snap.source, "macos:vm_stat");
        assert!((mac_snap.free_pct - 20.0).abs() < 0.2);

        let linux_raw = "\
MemTotal:       16384000 kB
MemFree:         1024000 kB
MemAvailable:    4096000 kB
";
        let lin_snap = parse_host_memory_probe(linux_raw).expect("parse Linux meminfo");
        assert_eq!(lin_snap.source, "linux:/proc/meminfo");
        assert!((lin_snap.free_pct - 25.0).abs() < 0.1);

        assert!(parse_host_memory_probe("").is_none());
    }

    #[tokio::test]
    async fn min_free_ram_pct_gate_evicts_warm_idle_or_blocks_with_actionable_error() {
        let low_ram_linux = "MemTotal: 16384000 kB\nMemAvailable: 1638400 kB\n"; // 10%
        let ok_ram_linux = "MemTotal: 16384000 kB\nMemAvailable: 4096000 kB\n"; // 25%

        // Case 1: No warm idle clones -> fails immediately before cloning with actionable error
        let mock_block = MockSimctlRunner::new();
        mock_block.push_ok(low_ram_linux);
        let (dir1, pool1) = temp_pool("ram-block", mock_block.clone());
        let host = HostConfig {
            min_free_ram_pct: 20,
            min_free_disk_gb: 0,
            ..Default::default()
        };
        let spec = EphemeralCheckoutSpec {
            template_udid: "11111111-2222-3333-4444-555555555555".into(),
            owner: "agent-ram".into(),
            boot: true,
            ..Default::default()
        };
        let err = pool1.checkout("macbox", &host, &spec).await.unwrap_err();
        assert!(
            err.to_string().contains("min_free_ram_pct"),
            "error must mention min_free_ram_pct: {err}"
        );
        // Only the RAM probe ran; no clone or boot was invoked.
        assert_eq!(mock_block.scripts().len(), 1);
        assert!(mock_block.scripts()[0].contains("/proc/meminfo"));
        let _ = std::fs::remove_dir_all(&dir1);

        // Case 2: Low RAM triggers soft eviction of oldest WarmIdle clone, RAM recovers, clone+boot succeeds
        let warm_udid = "AAAAAAAA-0000-0000-0000-000000000010";
        let fresh_udid = "BBBBBBBB-0000-0000-0000-000000000020";
        let mock_evict = MockSimctlRunner::new();
        // 1. First RAM probe -> low (10%)
        mock_evict.push_ok(low_ram_linux);
        // 2. Evict oldest WarmIdle clone (shutdown + delete)
        mock_evict.push_ok("");
        // 3. Re-probe RAM -> healthy (25%)
        mock_evict.push_ok(ok_ram_linux);
        // 4. Clone succeeds
        mock_evict.push_ok(format!("{fresh_udid}\n"));
        // 5. Boot succeeds
        mock_evict.push_ok("");

        let (dir2, pool2) = temp_pool("ram-evict-recover", mock_evict.clone());
        let now = Utc::now();
        pool2
            .with_exclusive_registry(true, |reg, _| {
                // Warm clone on a different template so checkout misses warm reuse and hits RAM gate.
                reg.records.push(EphemeralSimRecord {
                    clone_udid: warm_udid.into(),
                    name: "iosmux-ephemeral-warmold1".into(),
                    host_name: "macbox".into(),
                    template_udid: "99999999-2222-3333-4444-555555555555".into(),
                    owner: "prev-agent".into(),
                    pid: None,
                    proc_start_ticks: None,
                    host_machine: current_host_machine(),
                    created_at: now - Duration::seconds(120),
                    expires_at: now + Duration::seconds(300),
                    state: EphemeralSlotState::WarmIdle,
                    warm_until: Some(now + Duration::seconds(300)),
                    installed_apps: vec!["com.other.App".into()],
                    warm_idle_secs: Some(300),
                });
                Ok(())
            })
            .unwrap();

        let (rec, _) = pool2.checkout("macbox", &host, &spec).await.unwrap();
        assert_eq!(rec.clone_udid, fresh_udid);
        let scripts = mock_evict.scripts();
        assert_eq!(scripts.len(), 5);
        assert!(scripts[1].contains(&format!("simctl delete {warm_udid}")));
        let remaining = pool2.list(Some("macbox")).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].clone_udid, fresh_udid);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[tokio::test]
    async fn min_free_disk_gb_gate_evicts_warm_idle_or_blocks_with_actionable_error() {
        let low_disk_pk = "/dev/disk1s1 167772160 166700000 939008 100% /System/Volumes/Data\n";
        let ok_disk_pk = "/dev/disk1s1 167772160 120000000 47772160 72% /System/Volumes/Data\n";

        // Case 1: Low disk with no warm idle clones blocks before cloning
        let mock_block = MockSimctlRunner::new();
        mock_block.push_ok(low_disk_pk);
        let (dir1, pool1) = temp_pool("disk-block", mock_block.clone());
        let host = HostConfig {
            min_free_ram_pct: 0,
            min_free_disk_gb: 5,
            ..Default::default()
        };
        let spec = EphemeralCheckoutSpec {
            template_udid: "11111111-2222-3333-4444-555555555555".into(),
            owner: "agent-disk".into(),
            boot: true,
            ..Default::default()
        };
        let err = pool1.checkout("macbox", &host, &spec).await.unwrap_err();
        assert!(
            err.to_string().contains("min_free_disk_gb"),
            "error must mention min_free_disk_gb: {err}"
        );
        assert_eq!(mock_block.scripts().len(), 1);
        assert!(mock_block.scripts()[0].contains("df -Pk"));
        let _ = std::fs::remove_dir_all(&dir1);

        // Case 2: Low disk evicts WarmIdle clone, re-probes, recovers, and boots
        let warm_udid = "CCCCCCCC-0000-0000-0000-000000000010";
        let fresh_udid = "DDDDDDDD-0000-0000-0000-000000000020";
        let mock_evict = MockSimctlRunner::new();
        mock_evict.push_ok(low_disk_pk);
        mock_evict.push_ok(""); // evict warm clone
        mock_evict.push_ok(ok_disk_pk);
        mock_evict.push_ok(format!("{fresh_udid}\n"));
        mock_evict.push_ok(""); // boot
        let (dir2, pool2) = temp_pool("disk-evict-recover", mock_evict.clone());
        let now = Utc::now();
        pool2
            .with_exclusive_registry(true, |reg, _| {
                reg.records.push(EphemeralSimRecord {
                    clone_udid: warm_udid.into(),
                    name: "iosmux-ephemeral-warmdisk1".into(),
                    host_name: "macbox".into(),
                    template_udid: "99999999-2222-3333-4444-555555555555".into(),
                    owner: "prev-agent".into(),
                    pid: None,
                    proc_start_ticks: None,
                    host_machine: current_host_machine(),
                    created_at: now - Duration::seconds(120),
                    expires_at: now + Duration::seconds(300),
                    state: EphemeralSlotState::WarmIdle,
                    warm_until: Some(now + Duration::seconds(300)),
                    installed_apps: vec![],
                    warm_idle_secs: Some(300),
                });
                Ok(())
            })
            .unwrap();
        let (rec, _) = pool2.checkout("macbox", &host, &spec).await.unwrap();
        assert_eq!(rec.clone_udid, fresh_udid);
        assert_eq!(mock_evict.scripts().len(), 5);
        assert!(mock_evict.scripts()[1].contains(&format!("simctl delete {warm_udid}")));
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[tokio::test]
    async fn warm_clone_pool_reuses_with_app_affinity_and_gc_reconcile_rules() {
        let template_udid = "11111111-2222-3333-4444-555555555555";
        let udid_a = "AAAAAAAA-1111-2222-3333-000000000001";
        let udid_b = "BBBBBBBB-1111-2222-3333-000000000002";

        let mock = MockSimctlRunner::new();
        mock.push_ok(format!("{udid_a}\n"));
        mock.push_ok(format!("{udid_b}\n"));

        let (dir, pool) = temp_pool("warm-pool", mock.clone());
        let host = HostConfig {
            warm_idle_secs: Some(300),
            min_free_ram_pct: 0,
            ..Default::default()
        };

        let spec_a = EphemeralCheckoutSpec {
            template_udid: template_udid.into(),
            owner: "agent-a".into(),
            max_clones: 4,
            boot: false,
            ..Default::default()
        };
        let spec_b = EphemeralCheckoutSpec {
            owner: "agent-b".into(),
            ..spec_a.clone()
        };

        let (rec_a, _) = pool.checkout("macbox", &host, &spec_a).await.unwrap();
        let (rec_b, _) = pool.checkout("macbox", &host, &spec_b).await.unwrap();
        assert_eq!(rec_a.clone_udid, udid_a);
        assert_eq!(rec_b.clone_udid, udid_b);
        assert_eq!(mock.scripts().len(), 2);

        // Check in A with com.acme.Alpha (parks warm, no simctl delete!)
        let parked_a = pool
            .checkin_with_options(
                &host,
                udid_a,
                Some("agent-a"),
                &["com.acme.Alpha".into()],
                None,
            )
            .await
            .unwrap();
        assert!(parked_a);

        // Check in B later with com.acme.Beta (fresher warm_until than A)
        let parked_b = pool
            .checkin_with_options(
                &host,
                udid_b,
                Some("agent-b"),
                &["com.acme.Beta".into()],
                Some(600),
            )
            .await
            .unwrap();
        assert!(parked_b);

        // Zero delete commands were executed!
        assert_eq!(mock.scripts().len(), 2);
        let listed = pool.list(Some("macbox")).unwrap();
        assert_eq!(listed.len(), 2);
        assert!(
            listed
                .iter()
                .all(|r| r.state == EphemeralSlotState::WarmIdle)
        );
        assert!(listed.iter().all(|r| r.warm_until.is_some()));

        // Re-checking in an already WarmIdle clone by same owner is idempotent Ok(false)
        assert!(!pool.checkin(&host, udid_a, Some("agent-a")).await.unwrap());

        // reconcile_orphans MUST NOT reap active unexpired WarmIdle clones!
        let local_prefix = local_ephemeral_name_prefix();
        let orphan_udid = "EEEEEEEE-0000-0000-0000-000000000077";
        let simctl_list = json!({
            "devices": {
                "com.apple.CoreSimulator.SimRuntime.iOS-18-5": [
                    { "udid": udid_a, "name": rec_a.name },
                    { "udid": udid_b, "name": rec_b.name },
                    { "udid": orphan_udid, "name": format!("{local_prefix}orph77") }
                ]
            }
        })
        .to_string();
        mock.push_ok(simctl_list);
        mock.push_ok(""); // delete orphan
        let rec_rep = pool.reconcile_orphans("macbox", &host).await.unwrap();
        assert_eq!(rec_rep.reaped_orphans, vec![orphan_udid.to_string()]);
        assert!(rec_rep.reaped_expired.is_empty());
        assert!(rec_rep.reaped_dead_pid.is_empty());
        assert_eq!(rec_rep.remaining_active, 2);

        // Checkout with app_affinity = "COM.ACME.ALPHA" (case-insensitive) MUST pick udid_a
        // even though udid_b has a fresher warm_until, and MUST NOT call simctl clone!
        let calls_before = mock.scripts().len();
        let spec_alpha = EphemeralCheckoutSpec {
            template_udid: template_udid.into(),
            owner: "agent-c".into(),
            app_affinity: Some("COM.ACME.ALPHA".into()),
            ..Default::default()
        };
        let (reused_a, dev_a) = pool.checkout("macbox", &host, &spec_alpha).await.unwrap();
        assert_eq!(reused_a.clone_udid, udid_a);
        assert_eq!(reused_a.state, EphemeralSlotState::CheckedOut);
        assert_eq!(reused_a.owner, "agent-c");
        assert_eq!(reused_a.warm_until, None);
        assert_eq!(dev_a.udid.as_deref(), Some(udid_a));
        assert_eq!(
            mock.scripts().len(),
            calls_before,
            "warm reuse must not invoke simctl clone"
        );

        // Checkout without app_affinity picks remaining warm clone udid_b immediately
        let spec_any = EphemeralCheckoutSpec {
            template_udid: template_udid.into(),
            owner: "agent-d".into(),
            ..Default::default()
        };
        let (reused_b, _) = pool.checkout("macbox", &host, &spec_any).await.unwrap();
        assert_eq!(reused_b.clone_udid, udid_b);
        assert_eq!(reused_b.owner, "agent-d");
        assert_eq!(mock.scripts().len(), calls_before);

        // Explicit warm_idle_override = Some(0) forces immediate deletion even with host.warm_idle_secs
        mock.push_ok(""); // delete udid_a
        let deleted_a = pool
            .checkin_with_options(&host, udid_a, Some("agent-c"), &[], Some(0))
            .await
            .unwrap();
        assert!(deleted_a);
        assert!(
            mock.scripts()
                .last()
                .unwrap()
                .contains(&format!("simctl delete {udid_a}"))
        );

        // Park udid_b warm, backdate warm_until into the past -> gc_stale reaps it!
        assert!(pool.checkin(&host, udid_b, Some("agent-d")).await.unwrap());
        pool.with_exclusive_registry(true, |reg, now| {
            let r = reg
                .records
                .iter_mut()
                .find(|r| r.clone_udid == udid_b)
                .unwrap();
            r.warm_until = Some(now - Duration::seconds(5));
            r.expires_at = now - Duration::seconds(5);
            Ok(())
        })
        .unwrap();
        mock.push_ok(""); // delete expired warm udid_b
        let gc = pool.gc_stale("macbox", &host).await.unwrap();
        assert_eq!(gc.reaped_expired, vec![udid_b.to_string()]);
        assert_eq!(gc.remaining_active, 0);
        assert!(pool.list(Some("macbox")).unwrap().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn evict_warm_idle_drains_oldest_first() {
        let udid_old = "11111111-AAAA-0000-0000-000000000001";
        let udid_new = "22222222-BBBB-0000-0000-000000000002";
        let mock = MockSimctlRunner::new();
        mock.push_ok("");
        mock.push_ok("");

        let (dir, pool) = temp_pool("evict-order", mock.clone());
        let now = Utc::now();
        pool.with_exclusive_registry(true, |reg, _| {
            reg.records.push(EphemeralSimRecord {
                clone_udid: udid_new.into(),
                name: "iosmux-ephemeral-new00002".into(),
                host_name: "macbox".into(),
                template_udid: "99999999-2222-3333-4444-555555555555".into(),
                owner: "a".into(),
                pid: None,
                proc_start_ticks: None,
                host_machine: current_host_machine(),
                created_at: now - Duration::seconds(10),
                expires_at: now + Duration::seconds(600),
                state: EphemeralSlotState::WarmIdle,
                warm_until: Some(now + Duration::seconds(600)),
                installed_apps: Vec::new(),
                warm_idle_secs: None,
            });
            reg.records.push(EphemeralSimRecord {
                clone_udid: udid_old.into(),
                name: "iosmux-ephemeral-old00001".into(),
                host_name: "macbox".into(),
                template_udid: "99999999-2222-3333-4444-555555555555".into(),
                owner: "b".into(),
                pid: None,
                proc_start_ticks: None,
                host_machine: current_host_machine(),
                created_at: now - Duration::seconds(50),
                expires_at: now + Duration::seconds(120),
                state: EphemeralSlotState::WarmIdle,
                warm_until: Some(now + Duration::seconds(120)),
                installed_apps: Vec::new(),
                warm_idle_secs: None,
            });
            Ok(())
        })
        .unwrap();

        let host = HostConfig::default();
        let first = pool
            .evict_warm_idle("macbox", &host, Some(1))
            .await
            .unwrap();
        assert_eq!(first, vec![udid_old.to_string()]);
        let second = pool.evict_warm_idle("macbox", &host, None).await.unwrap();
        assert_eq!(second, vec![udid_new.to_string()]);
        assert!(pool.list(Some("macbox")).unwrap().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
