mod ax;
mod commands;
mod pool;
pub mod simfb;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use chrono::Utc;
use iosmux_core::{
    A11ySettings, AppArtifact, Appearance, AxAuditReport, AxSnapshot, BiometricAction,
    BiometricKind, DeviceConfig, DeviceKind, DeviceOrientation, DriverCapabilities,
    DynamicTypeSize, FpsProfileReport, FrameMeta, HardwareAction, HealthReport, HealthStatus,
    InstalledApp, IosDriver, IosmuxError, KeyAction, LaunchOptions, LocationSpec, NetworkAction,
    PoolLease, PrivacyAction, RecordAction, RecoverResult, ResolvedTapTarget, Result, RgbFrame,
    SavedStateInfo, ScrollDir, SensorAction, SettleResult, StatusBarSpec, TapTarget,
    X86SimFidelity, X86SimParkMode, X86SimVersion, audit_ax_snapshot,
    detect_x86sim_version_with_env, should_disable_shared_jitcache_autosave,
};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::Mutex as AsyncMutex;

const X86SIM_CHECK_CACHE_TTL: Duration = Duration::from_secs(10);
const X86SIM_HEALTH_CHECK_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct X86SimCheckCacheKey {
    binary: String,
    file_len: u64,
    mtime_nanos: u128,
}

type X86SimCheckCacheEntry = Arc<AsyncMutex<Option<(Instant, Value)>>>;

fn x86sim_binary_cache_key_from_metadata(
    binary: &str,
    meta: std::io::Result<std::fs::Metadata>,
) -> X86SimCheckCacheKey {
    let (file_len, mtime_nanos) = meta
        .map(|m| {
            let nanos = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            (m.len(), nanos)
        })
        .unwrap_or((0, 0));
    X86SimCheckCacheKey {
        binary: binary.to_string(),
        file_len,
        mtime_nanos,
    }
}

fn x86sim_binary_cache_key(binary: &str) -> X86SimCheckCacheKey {
    x86sim_binary_cache_key_from_metadata(binary, std::fs::metadata(binary))
}

async fn x86sim_binary_cache_key_async(binary: &str) -> X86SimCheckCacheKey {
    x86sim_binary_cache_key_from_metadata(binary, tokio::fs::metadata(binary).await)
}

fn x86sim_check_cache() -> &'static StdMutex<HashMap<X86SimCheckCacheKey, X86SimCheckCacheEntry>> {
    static CACHE: OnceLock<StdMutex<HashMap<X86SimCheckCacheKey, X86SimCheckCacheEntry>>> =
        OnceLock::new();
    CACHE.get_or_init(|| StdMutex::new(HashMap::new()))
}

async fn x86sim_check_cache_slot_async(binary: &str) -> X86SimCheckCacheEntry {
    let key = x86sim_binary_cache_key_async(binary).await;
    let mut guard = x86sim_check_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    Arc::clone(
        guard
            .entry(key)
            .or_insert_with(|| Arc::new(AsyncMutex::new(None))),
    )
}

fn invalidate_x86sim_check_cache(binary: &str) {
    x86sim_check_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|k, _| k.binary != binary);
}

fn x86sim_version_cache() -> &'static StdMutex<HashMap<X86SimCheckCacheKey, Option<X86SimVersion>>>
{
    static VERSION_CACHE: OnceLock<StdMutex<HashMap<X86SimCheckCacheKey, Option<X86SimVersion>>>> =
        OnceLock::new();
    VERSION_CACHE.get_or_init(|| StdMutex::new(HashMap::new()))
}

fn try_get_cached_x86sim_version(bin: &str) -> Option<Option<X86SimVersion>> {
    let key = x86sim_binary_cache_key(bin);
    x86sim_version_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&key)
        .cloned()
}

fn detect_x86sim_version_cached(bin: &str) -> Option<X86SimVersion> {
    let key = x86sim_binary_cache_key(bin);
    let map = x86sim_version_cache();
    if let Some(cached) = map.lock().unwrap_or_else(|e| e.into_inner()).get(&key) {
        return cached.clone();
    }

    let mut extra_env: Vec<(&str, std::ffi::OsString)> = Vec::new();
    if let Some(ctx) = raw_launcher_context(Path::new(bin)) {
        if std::env::var_os("X86SIM_ROOT").is_none() {
            extra_env.push(("X86SIM_ROOT", ctx.x86sim_root.into_os_string()));
        }
        if std::env::var_os("X86SIM_APP").is_none() {
            extra_env.push(("X86SIM_APP", ctx.app_version_dir.into_os_string()));
        }
        if std::env::var_os("X86SIM_VERSION").is_none() {
            extra_env.push(("X86SIM_VERSION", ctx.version.into()));
        }
    }
    let env_refs: Vec<(&str, &std::ffi::OsStr)> =
        extra_env.iter().map(|(k, v)| (*k, v.as_os_str())).collect();
    let detected = detect_x86sim_version_with_env(bin, &env_refs);
    map.lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(key, detected.clone());
    detected
}

struct X86SimHealthLocalProbe {
    binary_detail: String,
    udmabuf_rw: bool,
    detected_ver: Option<X86SimVersion>,
    mtlvk_states: Vec<String>,
    uptime_secs: Option<u64>,
    darling_mem: Option<(u32, u64)>,
    jetsam_mark_count: usize,
    #[cfg(target_os = "linux")]
    inotify_max_inst: Option<u64>,
}

fn dir_mtime(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).ok()?.modified().ok()
}

#[derive(Debug, Clone)]
struct ResolvedBinCache {
    bin: String,
    /// `<data_home>/x86sim/app` directory + last-observed mtime when resolved from
    /// raw-launcher discovery (or bare `"x86sim"` / AppImage), so an in-place upgrade
    /// (e.g. `0.19.1` -> `0.20.0`) automatically invalidates the cached binary path.
    app_dir: Option<(PathBuf, Option<SystemTime>)>,
}

pub use ax::parse_x86sim_snapshot;
pub use commands::{
    X86SimDeviceMode, X86SimListedDevice, X86SimRecordResult, annotate_x86sim_device_list,
    classify_x86sim_device_entry, classify_x86sim_device_kind, extract_bundle_id,
    is_x86sim_retail_entry, is_x86sim_retail_kind, parse_json_tolerant, parse_wait_still_output,
    parse_x86sim_device_list, parse_x86sim_device_mode, parse_x86sim_record_json,
    parse_x86sim_record_output, parse_x86sim_saved_list,
};

/// Minimum `x86sim` release that removed `SIMFB_COPY_THREADS` in favor of a single-piece
/// ring copy (`x86sim/x86sim#896`, shipped in `v0.20.0`).
pub const LEGACY_SIMFB_COPY_THREADS_REMOVED_VERSION: (u64, u64, u64) = (0, 20, 0);

/// Returns `true` when legacy `SIMFB_COPY_THREADS` should still be injected (`x86sim < 0.20.0`
/// or unknown-legacy version). Omitted on `>= 0.20.0` where `#896` switched to single-piece copy.
pub fn should_inject_legacy_simfb_copy_threads(detected_version: Option<&X86SimVersion>) -> bool {
    let Some(ver) = detected_version else {
        return true;
    };
    match (ver.major, ver.minor, ver.patch).cmp(&LEGACY_SIMFB_COPY_THREADS_REMOVED_VERSION) {
        std::cmp::Ordering::Less => true,
        std::cmp::Ordering::Greater => false,
        std::cmp::Ordering::Equal => match ver.prerelease.as_deref() {
            None => false,
            Some(pre) => !pre.eq_ignore_ascii_case("dirty"),
        },
    }
}
pub use pool::{
    JetsamMarkPruneReport, count_jetsam_mark_files, format_inotify_instance_warning,
    inspect_darlingserver_mem_mb, parse_mtlvk_state_content, parse_proc_stat_uptime,
    parse_smaps_rollup_total_mem_mb, prune_stale_jetsam_marks, prune_stale_jetsam_marks_for_state,
    prune_stale_jetsam_marks_in_scratch, prune_stale_jetsam_marks_in_scratch_with_cgroup,
    resolve_preferred_x86sim_binary, resolve_raw_launcher_from_paths,
};

use ax::merge_x86sim_audit_findings;
use commands::{
    form_requires_secure_stdin_fallback, is_sensitive_or_ref_form_key, parse_simple_xml_plist_map,
    parse_x86sim_listapps, resolve_safe_file_pull_path, validate_remote_pull_path,
    validate_x86sim_bundle_id,
};
#[cfg(test)]
use pool::extract_phone_runtime_info;
#[cfg(target_os = "linux")]
use pool::read_linux_inotify_max_user_instances;
use pool::{
    PhoneRuntimeInfo, default_x86sim_scratch_dir, extract_phone_runtime_json, find_matched_phone,
    format_binary_detail, inspect_mtlvk_state_files, invalidate_darlingserver_mem_cache,
    is_appimage_path, is_executable_file, prepend_dir_to_path, process_uptime_secs,
    raw_launcher_context, resolve_preferred_x86sim_binary_with_data_home,
    resolve_x86sim_scratch_dir, xdg_data_home,
};

/// Process-isolated adapter for Linux x86_64 VM-less `x86sim` iOS 27.x Simulators
/// (ARM64->x86_64 AOT binary translation + Darling userns + Metal-to-Vulkan `mtlvk`).
///
/// Communicates strictly over external CLI/IPC and out-of-process SHM so `iosmux`
/// stays 100% MIT-licensed without statically linking GPL-3.0 code.
/// Upstream `x86sim`: https://github.com/x86sim/x86sim
pub struct X86SimDriver {
    cfg: DeviceConfig,
    #[cfg(test)]
    data_home_override: Option<PathBuf>,
    resolved_bin: StdMutex<Option<ResolvedBinCache>>,
}

impl X86SimDriver {
    pub fn new(cfg: DeviceConfig) -> Self {
        Self {
            cfg,
            #[cfg(test)]
            data_home_override: None,
            resolved_bin: StdMutex::new(None),
        }
    }

    #[cfg(test)]
    fn with_data_home_override(mut self, data_home: PathBuf) -> Self {
        self.data_home_override = Some(data_home);
        self
    }

    fn effective_data_home(&self) -> Option<PathBuf> {
        #[cfg(test)]
        if let Some(ref custom) = self.data_home_override {
            return Some(custom.clone());
        }
        xdg_data_home()
    }

    fn invalidate_resolved_bin(&self) {
        *self.resolved_bin.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    fn invalidate_check_cache(&self) {
        let resolved = self
            .resolved_bin
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|c| c.bin.clone());
        if let Some(ref bin) = resolved {
            invalidate_x86sim_check_cache(bin);
        }
        if let Some(cfg_bin) = self
            .cfg
            .binary
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && resolved.as_deref() != Some(cfg_bin)
        {
            invalidate_x86sim_check_cache(cfg_bin);
        }
    }

    fn bin(&self) -> String {
        let mut guard = self.resolved_bin.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref cached) = *guard {
            let path = Path::new(&cached.bin);
            let path_still_ok =
                if raw_launcher_context(path).is_some() || path.components().count() > 1 {
                    is_executable_file(path)
                } else {
                    true
                };
            let app_dir_unchanged = cached
                .app_dir
                .as_ref()
                .is_none_or(|(dir, saved_mtime)| dir_mtime(dir) == *saved_mtime);
            if path_still_ok && app_dir_unchanged {
                return cached.bin.clone();
            }
        }

        let data_home = self.effective_data_home();
        let resolved = resolve_preferred_x86sim_binary_with_data_home(
            self.cfg.binary.as_deref(),
            data_home.as_deref(),
        );
        let configured_raw = self
            .cfg
            .binary
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("x86sim");
        let tracks_app_dir = raw_launcher_context(Path::new(&resolved)).is_some()
            || configured_raw == "x86sim"
            || is_appimage_path(Path::new(configured_raw));
        let app_dir = if tracks_app_dir {
            data_home.map(|dh| {
                let p = dh.join("x86sim").join("app");
                let mt = dir_mtime(&p);
                (p, mt)
            })
        } else {
            None
        };
        *guard = Some(ResolvedBinCache {
            bin: resolved.clone(),
            app_dir,
        });
        resolved
    }

    fn effective_pixel_scale(&self) -> f32 {
        match self.cfg.fidelity {
            X86SimFidelity::Fast => self.cfg.pixel_density.clamp(1, 2) as f32,
            X86SimFidelity::High => self.cfg.pixel_density.max(1) as f32,
        }
    }

    /// Detect the installed `x86sim` version via `<bin> --version` (cached globally per
    /// binary path + size + mtime so sibling drivers share one probe and upgrades refresh).
    pub fn detected_version(&self) -> Option<X86SimVersion> {
        let bin = self.bin();
        detect_x86sim_version_cached(&bin)
    }

    fn phone_name(&self) -> Option<&str> {
        self.cfg.udid.as_deref().filter(|s| !s.is_empty())
    }

    fn command_timeout(&self) -> Duration {
        Duration::from_secs(self.cfg.timeout_secs.max(10))
    }

    fn pool_name<'a>(&'a self, override_pool: Option<&'a str>) -> &'a str {
        override_pool
            .filter(|s| !s.trim().is_empty())
            .or(self
                .cfg
                .x86sim_pool
                .as_deref()
                .filter(|s| !s.trim().is_empty()))
            .unwrap_or("pool")
    }

    /// Build Linux x86_64 performance tuning env vars for a given detected `x86sim` version.
    pub fn tuned_env_pairs_for_version(
        &self,
        detected_version: Option<&X86SimVersion>,
    ) -> Vec<(&'static str, String)> {
        let mut pairs = vec![
            (
                "SIMFB_MAX_INFLIGHT",
                self.cfg.simfb_max_inflight.max(1).to_string(),
            ),
            ("DARLING_RPC_SPIN", self.cfg.darling_rpc_spin.to_string()),
            (
                "SIMFB_SURFACE_LOCK",
                if self.cfg.simfb_surface_lock {
                    "1"
                } else {
                    "0"
                }
                .to_string(),
            ),
            ("X86SIM_IO_BOOT_MAX", self.cfg.io_boot_max.clone()),
            ("X86SIM_IO_TEST_MAX", self.cfg.io_boot_max.clone()),
        ];
        // Legacy `< 0.20.0` knob removed upstream in `x86sim v0.20.0` (`#896` single-piece ring copy).
        if should_inject_legacy_simfb_copy_threads(detected_version) {
            pairs.push((
                "SIMFB_COPY_THREADS",
                self.cfg.simfb_copy_threads.max(1).to_string(),
            ));
        }
        if self.cfg.ignore_load_limit {
            pairs.push(("X86SIM_MAX_LOAD", "0".to_string()));
        }
        if should_disable_shared_jitcache_autosave(
            self.cfg.disable_shared_jitcache_autosave,
            detected_version,
        ) {
            // Version-aware guard for `x86sim < 0.19.1` (or unparseable / explicit `true`):
            // prevents cross-PID-namespace `.tmp.<getpid()>` shared JIT/AOT cache corruption
            // (`x86sim/x86sim#843`, fixed upstream in `v0.19.1` via `#844` + `dynarmic#19` / `#851`)
            // while keeping read-only `.aot`/`.bin` cache loads fast.
            pairs.push(("X86SIM_A64_JITCACHE_AUTOSAVE", "0".to_string()));
            pairs.push(("X86SIM_A64_AOT_LIVE", "0".to_string()));
        }
        pairs
    }

    /// Detect the installed `x86sim` version without blocking Tokio workers on cache miss.
    async fn detected_version_async(&self, bin: &str) -> Option<X86SimVersion> {
        if let Some(cached) = try_get_cached_x86sim_version(bin) {
            return cached;
        }
        let bin_owned = bin.to_string();
        tokio::task::spawn_blocking(move || detect_x86sim_version_cached(&bin_owned))
            .await
            .unwrap_or(None)
    }

    /// Build Linux x86_64 performance tuning env vars (Polaris/RDNA Vulkan + Darling RPC + I/O cap).
    pub fn tuned_env_pairs(&self) -> Vec<(&'static str, String)> {
        let version = self.detected_version();
        self.tuned_env_pairs_for_version(version.as_ref())
    }

    fn build_cli_command(
        &self,
        bin: &str,
        detected_version: Option<&X86SimVersion>,
        args: &[&str],
        has_stdin: bool,
    ) -> Command {
        let mut cmd = Command::new(bin);
        cmd.args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(if has_stdin {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .kill_on_drop(true);
        if let Some(ctx) = raw_launcher_context(Path::new(bin)) {
            // Upstream x86sim >= 0.19.0 (#812) auto-discovers its data dir from payload copies,
            // but we retain X86SIM_ROOT / X86SIM_APP / X86SIM_VERSION / X86SIM_SCRATCH fallbacks
            // for < 0.19.0 compatibility and consistent AppRun parity.
            if std::env::var_os("X86SIM_ROOT").is_none() {
                cmd.env("X86SIM_ROOT", &ctx.x86sim_root);
            }
            if std::env::var_os("X86SIM_APP").is_none() {
                cmd.env("X86SIM_APP", &ctx.app_version_dir);
            }
            if std::env::var_os("X86SIM_VERSION").is_none() {
                cmd.env("X86SIM_VERSION", &ctx.version);
            }
            if std::env::var_os("X86SIM_SCRATCH").is_none()
                && let Some(scratch) = default_x86sim_scratch_dir()
            {
                cmd.env("X86SIM_SCRATCH", scratch);
            }
            if ctx.app_bin_dir.is_dir()
                && let Some(new_path) = prepend_dir_to_path(&ctx.app_bin_dir)
            {
                cmd.env("PATH", new_path);
            }
        }
        for (k, v) in self.tuned_env_pairs_for_version(detected_version) {
            if matches!(k, "X86SIM_A64_JITCACHE_AUTOSAVE" | "X86SIM_A64_AOT_LIVE")
                && std::env::var_os(k).is_some()
            {
                continue;
            }
            cmd.env(k, v);
        }
        cmd
    }

    async fn run_cli_raw(
        &self,
        args: &[&str],
        timeout: Duration,
        stdin_bytes: Option<&[u8]>,
        cmd_desc: &str,
    ) -> Result<Output> {
        let mut bin = self.bin();
        let detected_version = self.detected_version_async(&bin).await;
        let mut cmd =
            self.build_cli_command(&bin, detected_version.as_ref(), args, stdin_bytes.is_some());
        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Re-resolve once in case an in-place `x86sim` upgrade unlinked the previous
                // raw launcher between cache validation and `spawn()`.
                self.invalidate_resolved_bin();
                let retry_bin = self.bin();
                if retry_bin != bin {
                    bin = retry_bin;
                    let retry_ver = self.detected_version_async(&bin).await;
                    let mut retry_cmd = self.build_cli_command(
                        &bin,
                        retry_ver.as_ref(),
                        args,
                        stdin_bytes.is_some(),
                    );
                    retry_cmd
                        .spawn()
                        .map_err(|retry_err| IosmuxError::spawn_failed(&bin, retry_err))?
                } else {
                    return Err(IosmuxError::spawn_failed(&bin, e));
                }
            }
            Err(e) => return Err(IosmuxError::spawn_failed(&bin, e)),
        };

        let fut = async {
            if let Some(bytes) = stdin_bytes
                && let Some(mut stdin) = child.stdin.take()
            {
                if let Err(e) = stdin.write_all(bytes).await
                    && e.kind() != std::io::ErrorKind::BrokenPipe
                {
                    return Err(e);
                }
                if let Err(e) = stdin.shutdown().await
                    && e.kind() != std::io::ErrorKind::BrokenPipe
                {
                    return Err(e);
                }
            }
            child.wait_with_output().await
        };

        let out =
            tokio::time::timeout(timeout, fut)
                .await
                .map_err(|_| IosmuxError::Timeout {
                    cmd: cmd_desc.to_string(),
                    timeout_secs: timeout.as_secs(),
                })??;
        Ok(out)
    }

    async fn run_cli_with_timeout(&self, args: &[&str], timeout: Duration) -> Result<String> {
        let cmd_desc = format!("{} {}", self.bin(), args.join(" "));
        let out = self.run_cli_raw(args, timeout, None, &cmd_desc).await?;
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(IosmuxError::command_failed_with_output(
                cmd_desc, out.status, &stdout, &stderr,
            ));
        }
        Ok(stdout)
    }

    async fn run_cli(&self, args: &[&str]) -> Result<String> {
        self.run_cli_with_timeout(args, self.command_timeout())
            .await
    }

    async fn run_phone_cli_with_timeout(&self, args: &[&str], timeout: Duration) -> Result<String> {
        let mut full: Vec<&str> = Vec::with_capacity(args.len() + 2);
        if let Some(p) = self.phone_name() {
            full.push("--phone");
            full.push(p);
        }
        full.extend_from_slice(args);
        self.run_cli_with_timeout(&full, timeout)
            .await
            .map_err(|err| self.map_parked_cli_error(err))
    }

    async fn run_phone_cli_stdin(&self, args: &[&str], stdin_bytes: &[u8]) -> Result<String> {
        let mut full: Vec<&str> = Vec::with_capacity(args.len() + 2);
        if let Some(p) = self.phone_name() {
            full.push("--phone");
            full.push(p);
        }
        full.extend_from_slice(args);
        let cmd_desc = format!("{} {}", self.bin(), full.join(" "));
        let out = self
            .run_cli_raw(&full, self.command_timeout(), Some(stdin_bytes), &cmd_desc)
            .await?;
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(
                self.map_parked_cli_error(IosmuxError::command_failed_with_output(
                    cmd_desc, out.status, &stdout, &stderr,
                )),
            );
        }
        Ok(stdout)
    }

    fn map_parked_cli_error(&self, err: IosmuxError) -> IosmuxError {
        classify_x86sim_parked_error(&self.cfg.id, self.phone_name(), err)
    }

    fn uses_standard_x86sim_binary(&self) -> bool {
        let bin = self.bin();
        let path = Path::new(&bin);
        raw_launcher_context(path).is_some()
            || is_appimage_path(path)
            || path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name == "x86sim")
    }

    fn parked_missing_ring_error(&self) -> IosmuxError {
        let target = self.phone_name().unwrap_or(&self.cfg.id);
        IosmuxError::PhaseViolation {
            host: self.cfg.id.clone(),
            detail: format!(
                "DEVICE_PARKED: x86sim device `{target}` is off/parked; boot or acquire it before live capture or interaction (SIMFB ring file missing)"
            ),
        }
    }

    async fn run_phone_cli(&self, args: &[&str]) -> Result<String> {
        self.run_phone_cli_with_timeout(args, self.command_timeout())
            .await
    }

    /// Execute a CLI command and parse stdout JSON even if the command exits non-zero
    /// (for example `x86sim check --json --no-aot` exits 1 when a host check fails while
    /// still emitting full structured JSON including device states).
    pub async fn run_cli_json_tolerant(&self, args: &[&str]) -> Result<Value> {
        self.run_cli_json_tolerant_with_timeout(args, self.command_timeout())
            .await
    }

    async fn run_cli_json_tolerant_with_timeout(
        &self,
        args: &[&str],
        timeout: Duration,
    ) -> Result<Value> {
        let cmd_desc = format!("{} {}", self.bin(), args.join(" "));
        let out = self.run_cli_raw(args, timeout, None, &cmd_desc).await?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        match parse_json_tolerant(&stdout, &cmd_desc) {
            Ok(val) => Ok(val),
            Err(parse_err) => {
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    Err(IosmuxError::command_failed_with_output(
                        cmd_desc, out.status, &stdout, &stderr,
                    ))
                } else {
                    Err(parse_err)
                }
            }
        }
    }

    async fn query_phone_info(&self) -> Option<PhoneRuntimeInfo> {
        let parsed = self
            .run_cli_json_tolerant(&["check", "--json", "--no-aot"])
            .await
            .ok()?;
        let (state, pid, json_uptime_secs) =
            extract_phone_runtime_json(&parsed, self.phone_name())?;
        let uptime_secs = match json_uptime_secs {
            Some(secs) => Some(secs),
            None => match pid {
                Some(p) => tokio::task::spawn_blocking(move || process_uptime_secs(p))
                    .await
                    .unwrap_or(None),
                None => None,
            },
        };
        Some(PhoneRuntimeInfo { state, uptime_secs })
    }

    async fn query_phone_state(&self) -> Option<String> {
        self.query_phone_info().await.map(|i| i.state)
    }

    // -------------------------------------------------------------------------
    // Pool management helpers (public async methods for CLI / MCP)
    // -------------------------------------------------------------------------

    /// Query `x86sim pool status --pool <pool> --json`.
    pub async fn pool_status(&self, pool: Option<&str>) -> Result<Value> {
        let pool_name = self.pool_name(pool);
        match self
            .run_cli_json_tolerant(&["pool", "status", "--pool", pool_name, "--json"])
            .await
        {
            Ok(v) => Ok(v),
            Err(_) => {
                let raw = self
                    .run_cli(&["pool", "status", "--pool", pool_name])
                    .await?;
                Ok(json!({ "pool": pool_name, "raw": raw.trim() }))
            }
        }
    }

    /// Bring up a pool of `count` devices (`x86sim pool up`).
    pub async fn pool_up(
        &self,
        count: usize,
        preset: Option<&str>,
        pool: Option<&str>,
        freeze: bool,
    ) -> Result<String> {
        let pool_name = self.pool_name(pool);
        let count_str = count.max(1).to_string();
        let freeze_str = if freeze { "on" } else { "off" };
        let mut args: Vec<&str> = vec![
            "pool", "up", &count_str, "--pool", pool_name, "--freeze", freeze_str,
        ];
        if let Some(p) = preset.filter(|s| !s.trim().is_empty()) {
            args.push("--preset");
            args.push(p);
        }
        let timeout = self.command_timeout().max(Duration::from_secs(300));
        let out = self.run_cli_with_timeout(&args, timeout).await?;
        self.invalidate_check_cache();
        Ok(out)
    }

    /// Checkout a phone lease from a pool (`x86sim pool take`).
    pub async fn pool_take(
        &self,
        pool: Option<&str>,
        ttl_secs: u64,
        reset: Option<&str>,
        needs: &[String],
    ) -> Result<PoolLease> {
        let pool_name = self.pool_name(pool);
        let ttl_str = ttl_secs.max(60).to_string();
        let effective_needs: &[String] = if needs.is_empty() {
            &self.cfg.x86sim_pool_needs
        } else {
            needs
        };
        let needs_joined = effective_needs.join(",");
        let mut args: Vec<&str> = vec![
            "pool", "take", "--pool", pool_name, "--ttl", &ttl_str, "--json",
        ];
        if let Some(r) = reset.filter(|s| !s.trim().is_empty()) {
            args.push("--reset");
            args.push(r);
        }
        if !needs_joined.is_empty() {
            args.push("--needs");
            args.push(&needs_joined);
        }
        let raw = self.run_cli(&args).await?;
        let phone = if let Ok(v) = parse_json_tolerant(&raw, "x86sim pool take") {
            v.get("name")
                .or_else(|| v.get("phone"))
                .or_else(|| v.get("id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
        } else {
            None
        }
        .or_else(|| {
            raw.lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .map(ToString::to_string)
        })
        .ok_or_else(|| IosmuxError::Parse {
            context: "x86sim pool take".into(),
            detail: "pool take returned empty phone name".into(),
        })?;

        Ok(PoolLease {
            pool: pool_name.to_string(),
            phone,
            ttl_secs: ttl_secs.max(60),
            frozen: false,
        })
    }

    /// Return a leased phone to the pool (`x86sim pool release`).
    pub async fn pool_release(
        &self,
        phone: &str,
        pool: Option<&str>,
        reset: Option<&str>,
    ) -> Result<String> {
        let pool_name = self.pool_name(pool);
        let mut args: Vec<&str> = vec!["pool", "release", phone, "--pool", pool_name];
        if let Some(r) = reset.filter(|s| !s.trim().is_empty()) {
            args.push("--reset");
            args.push(r);
        }
        self.run_cli(&args).await
    }

    /// Stop (and optionally delete) all phones in a pool (`x86sim pool down`).
    pub async fn pool_down(&self, pool: Option<&str>, delete: bool) -> Result<String> {
        let pool_name = self.pool_name(pool);
        let mut args: Vec<&str> = vec!["pool", "down", "--pool", pool_name];
        if delete {
            args.push("--delete");
        }
        let out = self.run_cli(&args).await?;
        self.invalidate_check_cache();
        Ok(out)
    }

    /// Query or toggle Kernel Same-page Merging for pools (`x86sim pool ksm [mode]`).
    pub async fn pool_ksm(&self, mode: Option<&str>) -> Result<String> {
        let mut args: Vec<&str> = vec!["pool", "ksm"];
        if let Some(m) = mode.filter(|s| !s.trim().is_empty()) {
            args.push(m);
        }
        self.run_cli(&args).await
    }

    // -------------------------------------------------------------------------
    // Reflink Saved States (`x86sim saved`) & Device Provisioning (`x86sim device`)
    // -------------------------------------------------------------------------

    /// List saved reflink device states (`x86sim saved list --json`).
    pub async fn saved_list(&self, include_sizes: bool) -> Result<Vec<SavedStateInfo>> {
        let mut args: Vec<&str> = vec!["saved", "list", "--json"];
        if include_sizes {
            args.push("--sizes");
        }
        let val = self.run_cli_json_tolerant(&args).await?;
        Ok(parse_x86sim_saved_list(&val))
    }

    /// Save a stopped phone's state as a named reflink snapshot (`x86sim saved save`).
    pub async fn saved_save(&self, phone: &str, name: &str, replace: bool) -> Result<Value> {
        let mut args: Vec<&str> = vec!["saved", "save", phone, name];
        if replace {
            args.push("--replace");
        }
        let timeout = self.command_timeout().max(Duration::from_secs(180));
        let raw = self.run_cli_with_timeout(&args, timeout).await?;
        Ok(
            parse_json_tolerant(&raw, "x86sim saved save").unwrap_or_else(
                |_| json!({ "ok": true, "phone": phone, "saved": name, "raw": raw.trim() }),
            ),
        )
    }

    /// Restore a saved snapshot into a new phone (`x86sim saved restore`).
    pub async fn saved_restore(
        &self,
        saved_name: &str,
        new_phone: &str,
        replace: bool,
    ) -> Result<Value> {
        let mut args: Vec<&str> = vec!["saved", "restore", saved_name, new_phone];
        if replace {
            args.push("--replace");
        }
        let timeout = self.command_timeout().max(Duration::from_secs(180));
        let raw = self.run_cli_with_timeout(&args, timeout).await?;
        self.invalidate_check_cache();
        Ok(parse_json_tolerant(&raw, "x86sim saved restore")
            .unwrap_or_else(|_| json!({ "ok": true, "saved": saved_name, "phone": new_phone, "raw": raw.trim() })))
    }

    /// Delete a saved reflink snapshot (`x86sim saved delete`).
    pub async fn saved_delete(&self, name: &str) -> Result<Value> {
        let raw = self.run_cli(&["saved", "delete", name]).await?;
        Ok(json!({ "ok": true, "deleted": name, "raw": raw.trim() }))
    }

    /// List all provisioned `x86sim` devices (`x86sim device list --json`), tagging any
    /// `v0.20.0+` `#866` `"kind": "retail"` entries so callers never misclassify them as
    /// full-AX simulators.
    pub async fn device_list(&self) -> Result<Value> {
        let raw = self
            .run_cli_json_tolerant(&["device", "list", "--json"])
            .await?;
        Ok(annotate_x86sim_device_list(raw))
    }

    /// List available ARM64 device models (`x86sim device models`).
    pub async fn device_models(&self) -> Result<Value> {
        let raw = self.run_cli(&["device", "models"]).await?;
        let models: Vec<String> = raw
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        Ok(json!({ "count": models.len(), "models": models }))
    }

    /// Provision a new `x86sim` device (`x86sim device create`).
    pub async fn device_create(&self, name: &str, model: Option<&str>) -> Result<Value> {
        let mut args: Vec<&str> = vec!["device", "create"];
        if let Some(m) = model.filter(|s| !s.trim().is_empty()) {
            args.extend(["--model", m]);
        }
        args.push(name);
        let timeout = self.command_timeout().max(Duration::from_secs(180));
        let raw = self.run_cli_with_timeout(&args, timeout).await?;
        self.invalidate_check_cache();
        Ok(json!({ "ok": true, "name": name, "model": model, "path": raw.trim() }))
    }

    /// Delete an `x86sim` device (`x86sim device delete`).
    pub async fn device_delete(&self, name: &str, stop_first: bool) -> Result<Value> {
        let mut args: Vec<&str> = vec!["device", "delete", name, "--json"];
        if stop_first {
            args.push("--stop");
        }
        let raw = self.run_cli(&args).await?;
        self.invalidate_check_cache();
        Ok(parse_json_tolerant(&raw, "x86sim device delete")
            .unwrap_or_else(|_| json!({ "ok": true, "deleted": name, "raw": raw.trim() })))
    }

    /// Prune orphaned `x86sim` LaunchAngels/workdirs/sockets (`x86sim device prune`).
    pub async fn device_prune(&self, dry_run: bool) -> Result<Value> {
        let mut args: Vec<&str> = vec!["device", "prune", "--json"];
        if dry_run {
            args.push("--dry-run");
        }
        let raw = self.run_cli(&args).await?;
        if !dry_run {
            self.invalidate_check_cache();
        }
        Ok(parse_json_tolerant(&raw, "x86sim device prune")
            .unwrap_or_else(|_| json!({ "ok": true, "dry_run": dry_run, "raw": raw.trim() })))
    }

    /// List available Apple 27.x / 26.x simulator runtimes (`ios`, `watchos`, `xros`, `tvos`, `all`).
    pub async fn runtime_list(&self, platform: Option<&str>) -> Result<Value> {
        let plat = platform.filter(|s| !s.trim().is_empty()).unwrap_or("all");
        let raw = self.run_cli(&["runtime", "list", plat, "--json"]).await?;
        Ok(parse_json_tolerant(&raw, "x86sim runtime list")
            .unwrap_or_else(|_| json!({ "platform": plat, "raw": raw.trim() })))
    }

    /// Download and extract an Apple simulator runtime build without a Mac or Apple ID (`x86sim runtime fetch <BUILD>`).
    pub async fn runtime_fetch(&self, build: &str) -> Result<Value> {
        let timeout = Duration::from_secs(3600);
        let raw = self
            .run_cli_with_timeout(&["runtime", "fetch", build], timeout)
            .await?;
        Ok(json!({ "ok": true, "build": build, "raw": raw.trim() }))
    }

    /// Pair an Apple Watch simulator with an iPhone simulator (`x86sim pair <WATCH> <PHONE>`).
    pub async fn pair_watch(&self, watch: &str, phone: &str) -> Result<Value> {
        let raw = self.run_cli(&["pair", watch, phone]).await?;
        Ok(json!({ "ok": true, "watch": watch, "phone": phone, "raw": raw.trim() }))
    }

    async fn run_check_json_coalesced(&self) -> Result<Value> {
        let bin = self.bin();
        let slot = x86sim_check_cache_slot_async(&bin).await;
        let mut guard = slot.lock().await;
        if let Some((ts, ref cached)) = *guard
            && ts.elapsed() < X86SIM_CHECK_CACHE_TTL
        {
            return Ok(cached.clone());
        }
        let health_timeout = self.command_timeout().min(X86SIM_HEALTH_CHECK_TIMEOUT);
        let parsed = self
            .run_cli_json_tolerant_with_timeout(&["check", "--json", "--no-aot"], health_timeout)
            .await?;
        *guard = Some((Instant::now(), parsed.clone()));
        Ok(parsed)
    }
}

#[async_trait]
impl IosDriver for X86SimDriver {
    fn id(&self) -> &str {
        &self.cfg.id
    }

    fn kind(&self) -> DeviceKind {
        self.cfg.kind
    }

    fn capabilities(&self) -> DriverCapabilities {
        DriverCapabilities {
            supports_source_build: false,
            supports_arm64_ipa: true, // x86sim converts decrypted ARM64 .ipa -> simulator .app
            supports_simulator_app: true,
            native_ax_tree: true,
            instant_appearance: true,
            deterministic_status_bar: true,
            fast_resume: true,
            split_view: false,
            zero_wda: true,
        }
    }

    async fn health_check(&self) -> Result<HealthReport> {
        let parsed = match self.run_check_json_coalesced().await {
            Ok(v) => v,
            Err(err) => {
                let bin = self.bin();
                let bin_for_detail = bin.clone();
                let binary_detail =
                    tokio::task::spawn_blocking(move || format_binary_detail(&bin_for_detail))
                        .await
                        .unwrap_or_else(|_| format!("binary={bin}"));
                return Ok(HealthReport {
                    device_id: self.cfg.id.clone(),
                    kind: self.cfg.kind,
                    status: HealthStatus::Unavailable,
                    summary: format!(
                        "`{bin}` not found or check failed (Linux x86_64 VM-less iOS 27.x lane)"
                    ),
                    details: vec![
                        binary_detail,
                        err.to_string(),
                        "install: https://github.com/x86sim/x86sim".into(),
                    ],
                    checked_at: Utc::now(),
                });
            }
        };

        let bin = self.bin();
        let ready = parsed
            .get("ready")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let target_phone = self.phone_name();
        let matched = find_matched_phone(&parsed, target_phone);
        let runtime_json = extract_phone_runtime_json(&parsed, target_phone);
        let runtime_pid = runtime_json.as_ref().and_then(|(_, pid, _)| *pid);
        let runtime_json_uptime = runtime_json.as_ref().and_then(|(_, _, up)| *up);

        // Batch all synchronous local filesystem / `/proc` / `/dev/udmabuf` / version probes
        // into a single `spawn_blocking` call, overlapped with any fallback `limits --json` CLI call.
        let bin_for_probe = bin.clone();
        let phone_for_probe = target_phone.map(ToOwned::to_owned);
        let local_probe_fut = tokio::task::spawn_blocking(move || {
            let binary_detail = format_binary_detail(&bin_for_probe);
            let udmabuf_rw = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/udmabuf")
                .is_ok();
            let detected_ver = detect_x86sim_version_cached(&bin_for_probe);
            let mtlvk_states = inspect_mtlvk_state_files();
            let uptime_secs =
                runtime_json_uptime.or_else(|| runtime_pid.and_then(process_uptime_secs));
            let darling_mem = phone_for_probe
                .as_deref()
                .and_then(inspect_darlingserver_mem_mb);
            let jetsam_mark_count = phone_for_probe
                .as_deref()
                .and_then(|p| resolve_x86sim_scratch_dir().map(|s| count_jetsam_mark_files(p, &s)))
                .unwrap_or(0);
            #[cfg(target_os = "linux")]
            let inotify_max_inst = read_linux_inotify_max_user_instances();
            X86SimHealthLocalProbe {
                binary_detail,
                udmabuf_rw,
                detected_ver,
                mtlvk_states,
                uptime_secs,
                darling_mem,
                jetsam_mark_count,
                #[cfg(target_os = "linux")]
                inotify_max_inst,
            }
        });

        // `x86sim check --json --no-aot` already embeds the full `limits` object in modern
        // launchers; only spawn a fallback `x86sim limits --json` subprocess when absent.
        let embedded_limits = parsed.get("limits").filter(|v| v.is_object()).cloned();
        let limits_fut = async {
            match embedded_limits {
                Some(v) => Some(v),
                None => self.run_cli_json_tolerant(&["limits", "--json"]).await.ok(),
            }
        };

        let (local_probe_res, limits_json) = tokio::join!(local_probe_fut, limits_fut);
        let local_probe = local_probe_res.unwrap_or_else(|_| X86SimHealthLocalProbe {
            binary_detail: format!("binary={bin}"),
            udmabuf_rw: false,
            detected_ver: None,
            mtlvk_states: Vec::new(),
            uptime_secs: runtime_json_uptime,
            darling_mem: None,
            jetsam_mark_count: 0,
            #[cfg(target_os = "linux")]
            inotify_max_inst: None,
        });

        let jitcache_guard_on = should_disable_shared_jitcache_autosave(
            self.cfg.disable_shared_jitcache_autosave,
            local_probe.detected_ver.as_ref(),
        );
        let jitcache_guard_label = match (
            self.cfg.disable_shared_jitcache_autosave,
            &local_probe.detected_ver,
        ) {
            (Some(true), _) => "on (explicit)".to_string(),
            (Some(false), _) => "off (explicit)".to_string(),
            (None, Some(v)) if !jitcache_guard_on => format!("off (auto, x86sim {v} >= 0.19.1)"),
            (None, Some(v)) => format!("on (auto, x86sim {v} < 0.19.1)"),
            (None, None) => "on (auto, version unknown)".to_string(),
        };

        let mut details = vec![
            "mode=process-isolated CLI + zero-copy SIMFB SHM (MIT-clean)".into(),
            local_probe.binary_detail,
            format!(
                "x86sim_version={}, jitcache_autosave_guard={jitcache_guard_label}",
                local_probe
                    .detected_ver
                    .as_ref()
                    .map(ToString::to_string)
                    .unwrap_or_else(|| "unknown".into()),
            ),
            format!(
                "tuning=fidelity:{:?}, park:{:?}, inflight:{}, rpc_spin:{}, io_boot:{}, max_uptime:{}s, darling_max_mem:{}MiB, udmabuf_rw:{}",
                self.cfg.fidelity,
                self.cfg.park_mode,
                self.cfg.simfb_max_inflight,
                self.cfg.darling_rpc_spin,
                self.cfg.io_boot_max,
                self.cfg.max_uptime_secs,
                self.cfg.darling_max_mem_mb,
                local_probe.udmabuf_rw,
            ),
        ];

        if let Some(lim) = limits_json.as_ref() {
            let devices = lim
                .pointer("/usage/devices")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let mem_avail = lim
                .pointer("/usage/mem_available_mb")
                .and_then(Value::as_u64);
            let device_swap = lim.pointer("/limits/device_swap").and_then(Value::as_bool);
            let swap_why = lim
                .pointer("/limits/device_swap_why")
                .and_then(Value::as_str)
                .unwrap_or("");
            let can_boot = lim.get("can_boot").and_then(Value::as_bool);

            let mut parts = vec![format!("devices={devices}")];
            if let Some(mb) = mem_avail {
                parts.push(format!("mem_available_mb={mb}"));
            }
            if let Some(sw) = device_swap {
                if swap_why.is_empty() {
                    parts.push(format!("device_swap={sw}"));
                } else {
                    parts.push(format!("device_swap={sw} ({swap_why})"));
                }
            }
            if let Some(cb) = can_boot {
                if !cb
                    && let Some(reasons) = lim.get("reasons").and_then(Value::as_array)
                    && !reasons.is_empty()
                {
                    let rs: Vec<&str> = reasons.iter().filter_map(Value::as_str).collect();
                    parts.push(format!("can_boot=false ({})", rs.join("; ")));
                } else {
                    parts.push(format!("can_boot={cb}"));
                }
            }
            details.push(format!("host_density={}", parts.join(", ")));
        }

        // Inspect `/run/user/<uid>/x86sim*/mtlvk*.state` for udmabuf / mirrored buffer metrics.
        details.extend(local_probe.mtlvk_states);

        if let Some(checks) = parsed.get("checks").and_then(Value::as_array) {
            for c in checks {
                let name = c.get("name").and_then(Value::as_str).unwrap_or("");
                let level = c.get("level").and_then(Value::as_str).unwrap_or("ok");
                let detail = c.get("detail").and_then(Value::as_str).unwrap_or("");
                if matches!(
                    name,
                    "GPU for phones" | "GPU buffers (AMD)" | "Darling" | "Apple's simulator parts"
                ) && !detail.is_empty()
                {
                    details.push(format!("{name}={detail}"));
                } else if !matches!(level, "ok" | "info" | "warn") && !detail.is_empty() {
                    details.push(format!("check_fail[{name}]={detail}"));
                }
            }
        }

        let (mut status, mut summary) = if let Some(p) = matched {
            let name = p.get("name").and_then(Value::as_str).unwrap_or("phone");
            let model = p.get("model").and_then(Value::as_str).unwrap_or("iPhone");
            let os = p.get("os").and_then(Value::as_str).unwrap_or("iOS 27.x");
            let state = p.get("state").and_then(Value::as_str).unwrap_or("off");
            let is_retail = is_x86sim_retail_entry(p);
            if is_retail {
                details.push(
                    "device_mode=retail (x86sim#866; source-built retail iOS/macOS image lacks simctl/AX simulator IPC)"
                        .into(),
                );
            }
            let st = if !ready || is_retail {
                HealthStatus::Degraded
            } else {
                match state.to_ascii_lowercase().as_str() {
                    "booted" | "running" | "on" => HealthStatus::Ready,
                    "off" | "paused" | "stopped" => HealthStatus::Parked,
                    _ => HealthStatus::Degraded,
                }
            };
            let suffix = if is_retail {
                " (retail mode: no simctl/AX)"
            } else if ready {
                ""
            } else {
                " (host check degraded)"
            };
            (st, format!("{name} ({model}, {os}) state={state}{suffix}"))
        } else if !ready {
            (
                HealthStatus::Degraded,
                "x86sim host checks not ready".to_string(),
            )
        } else {
            (
                HealthStatus::Parked,
                "x86sim ready (no device created yet)".to_string(),
            )
        };

        // Enforce `darlingserver` memory bloat watchdog (PSS + SwapPss via `/proc/<pid>/smaps_rollup`).
        if let Some((ds_pid, mem_mb)) = local_probe.darling_mem {
            let limit = self.cfg.darling_max_mem_mb;
            details.push(format!(
                "darlingserver_mem={mem_mb} MiB (limit={limit} MiB)"
            ));
            if limit > 0 && mem_mb > limit {
                details.push(format!(
                    "WARN: darlingserver memory bloat ({mem_mb} MiB > limit {limit} MiB, pid={ds_pid}); will auto-rotate on next prepare()"
                ));
                if status == HealthStatus::Ready {
                    status = HealthStatus::Degraded;
                    summary = format!(
                        "{summary}; darlingserver memory bloat ({mem_mb} MiB > {limit} MiB)"
                    );
                }
            }
        }

        // Enforce 23h `max_uptime_secs` watchdog (`x86sim#763`).
        if let Some(uptime) = local_probe.uptime_secs {
            details.push(format!(
                "uptime_secs={uptime} (max_uptime_secs={})",
                self.cfg.max_uptime_secs
            ));
            if self.cfg.max_uptime_secs > 0 && uptime >= self.cfg.max_uptime_secs {
                status = HealthStatus::Degraded;
                let notice = format!(
                    "rotation required: uptime {uptime}s >= max_uptime_secs {}s (x86sim#763)",
                    self.cfg.max_uptime_secs
                );
                summary = format!("{summary}; {notice}");
                details.push(notice);
            }
        }

        // Surface stale `x86sim-jetsam` mark file buildup (read-only diagnostic; pruned automatically on prepare/park).
        if local_probe.jetsam_mark_count > 0 {
            let mark_count = local_probe.jetsam_mark_count;
            details.push(format!("jetsam_mark_files={mark_count}"));
            if mark_count >= 500 {
                details.push(format!(
                    "stale jetsam marks detected ({mark_count} files; will auto-prune on prepare/park)"
                ));
            }
        }

        // Advisory Linux kernel inotify limit check (each x86sim device consumes ~52-70 instances).
        #[cfg(target_os = "linux")]
        if let Some(max_inst) = local_probe.inotify_max_inst
            && let Some(warn) = format_inotify_instance_warning(max_inst)
        {
            details.push(warn);
        }

        Ok(HealthReport {
            device_id: self.cfg.id.clone(),
            kind: self.cfg.kind,
            status,
            summary,
            details,
            checked_at: Utc::now(),
        })
    }

    async fn prepare(&self) -> Result<()> {
        let phone = self.phone_name().ok_or_else(|| {
            IosmuxError::Config(format!(
                "x86sim `{}` missing `udid` (phone name)",
                self.cfg.id
            ))
        })?;

        let info = self.query_phone_info().await;
        let mut state = info
            .as_ref()
            .map(|i| i.state.clone())
            .unwrap_or_else(|| "off".into());

        // Auto-rotate long-lived instances before upstream's 24h ceiling (`x86sim#763`).
        let needs_rotation = self.cfg.max_uptime_secs > 0
            && info
                .as_ref()
                .and_then(|i| i.uptime_secs)
                .is_some_and(|u| u >= self.cfg.max_uptime_secs);
        if needs_rotation && matches!(state.as_str(), "booted" | "running" | "on" | "paused") {
            let _ = self.run_cli(&["stop", phone]).await;
            invalidate_darlingserver_mem_cache();
            self.invalidate_check_cache();
            state = "off".into();
        }

        // Auto-rotate bloated `darlingserver` instances before resuming/reusing so the next boot starts fresh.
        let needs_darling_rotation = if self.cfg.darling_max_mem_mb > 0
            && matches!(
                state.as_str(),
                "booted" | "running" | "on" | "paused" | "frozen"
            ) {
            let phone_owned = phone.to_string();
            let limit = self.cfg.darling_max_mem_mb;
            tokio::task::spawn_blocking(move || inspect_darlingserver_mem_mb(&phone_owned))
                .await
                .unwrap_or(None)
                .is_some_and(|(_, mem_mb)| mem_mb > limit)
        } else {
            false
        };
        if needs_darling_rotation {
            let _ = self.force_stop().await;
            state = "off".into();
        }

        match state.as_str() {
            "booted" | "running" | "on" | "paused" | "frozen" => {
                // Live-PID-aware, openat/unlinkat TOCTOU-safe stale jetsam mark GC (>120s dead marks)
                // drops stock `x86sim ctl jetsam` syscall rate by ~99% with zero downtime.
                // Fails closed if live guest PIDs cannot be enumerated from cgroup v2.
                let phone_owned = phone.to_string();
                let _ = tokio::task::spawn_blocking(move || {
                    prune_stale_jetsam_marks_for_state(&phone_owned, Duration::from_secs(120), true)
                })
                .await;
                // `x86sim check --json --no-aot` can report a cgroup-paused device as
                // `booted`/`on`. Calling `x86sim resume <phone>` is idempotent (~30ms no-op
                // if already running, ~140ms cgroup v2 thaw if paused).
                let _ = self.run_cli(&["resume", phone]).await;
                self.invalidate_check_cache();
                if matches!(state.as_str(), "paused" | "frozen") {
                    for delay_ms in [150u64, 250, 400, 500, 500] {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        if let Some(st) = self.query_phone_state().await
                            && matches!(st.as_str(), "booted" | "running" | "on")
                        {
                            break;
                        }
                    }
                }
                // Warm-probe SpringBoard/CoreSimulatorBridge IPC (~200ms) so follow-up
                // `launch`/`open` never races a just-thawed bridge.
                let _ = self
                    .run_phone_cli_with_timeout(&["snapshot", "--compact"], Duration::from_secs(5))
                    .await;
                return Ok(());
            }
            _ => {
                // Stopped simulator: prune all dead jetsam marks before cold boot.
                let phone_owned = phone.to_string();
                let _ = tokio::task::spawn_blocking(move || {
                    prune_stale_jetsam_marks(&phone_owned, Duration::ZERO)
                })
                .await;
                let fidelity = match self.cfg.fidelity {
                    X86SimFidelity::Fast => "fast",
                    X86SimFidelity::High => "high",
                };
                let _ = self.run_phone_cli(&["fidelity", fidelity]).await;
                if let Some(preset) = self
                    .cfg
                    .x86sim_features_preset
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let _ = self
                        .run_cli(&["aot", "--device", phone, "features", "preset", preset])
                        .await;
                }
                let start_timeout = self.command_timeout().max(Duration::from_secs(90));
                let start_res = self
                    .run_cli_with_timeout(&["start", phone, "--wait", "45"], start_timeout)
                    .await;
                self.invalidate_check_cache();
                start_res?;
                let wait_home_secs = self.cfg.timeout_secs.max(120);
                let wait_home_arg = wait_home_secs.to_string();
                let wait_timeout = Duration::from_secs(wait_home_secs + 30);
                if let Err(err) = self
                    .run_phone_cli_with_timeout(&["wait", "home", &wait_home_arg], wait_timeout)
                    .await
                {
                    // On occasional cold boots SpringBoard renders Home Screen (`seq > 0`)
                    // while its AX daemon stalls naming icons. Self-heal once via SpringBoard kickstart.
                    let msg = err.to_string();
                    if msg.contains("accessibility") || msg.contains("SpringBoard") {
                        let _ = self
                            .run_cli_with_timeout(
                                &["recover", phone, "--service", "springboard", "--wait", "45"],
                                Duration::from_secs(60),
                            )
                            .await;
                        self.run_phone_cli_with_timeout(&["wait", "home", "60"], wait_timeout)
                            .await?;
                    } else {
                        return Err(err);
                    }
                }
            }
        }

        // Apply deterministic status bar once on fresh cold boot.
        let _ = self
            .run_phone_cli(&[
                "status_bar",
                "override",
                "--time",
                "9:41",
                "--dataNetwork",
                "wifi",
                "--wifiBars",
                "3",
                "--batteryState",
                "charged",
                "--batteryLevel",
                "100",
            ])
            .await;
        Ok(())
    }

    async fn install(&self, artifact: &AppArtifact) -> Result<String> {
        match artifact {
            AppArtifact::BundleId { id } => Ok(id.clone()),
            AppArtifact::AppBundle { path } | AppArtifact::IpaFile { path } => {
                let p = path.to_string_lossy();
                let out = self.run_phone_cli(&["install", &p]).await?;
                Ok(extract_bundle_id(&out, path))
            }
            _ => Err(IosmuxError::Unsupported {
                driver: self.cfg.id.clone(),
                op: format!("install({})", artifact.describe()),
            }),
        }
    }

    async fn open(&self, bundle_id: &str) -> Result<()> {
        let launch_timeout = self.command_timeout().min(Duration::from_secs(25));
        // `--terminate-running-process` prevents FrontBoard from hanging when re-launching an
        // already-frontmost app (especially after cgroup v2 `pause`/`resume`).
        let launch_res = self
            .run_phone_cli_with_timeout(
                &["launch", "--terminate-running-process", bundle_id],
                launch_timeout,
            )
            .await;
        match launch_res {
            Ok(_) => {}
            Err(IosmuxError::Timeout { .. }) => {
                // Reset active FrontBoard scene (`terminate` + `home`), then retry; if that fails,
                // force SpringBoard recovery (`recover --service springboard`) and retry once more.
                let _ = self
                    .run_phone_cli_with_timeout(&["terminate", bundle_id], Duration::from_secs(8))
                    .await;
                let _ = self
                    .run_phone_cli_with_timeout(&["home"], Duration::from_secs(8))
                    .await;
                if self
                    .run_phone_cli_with_timeout(&["launch", bundle_id], launch_timeout)
                    .await
                    .is_err()
                {
                    if let Some(phone) = self.phone_name() {
                        let _ = self
                            .run_cli_with_timeout(
                                &["recover", phone, "--service", "springboard", "--wait", "30"],
                                Duration::from_secs(40),
                            )
                            .await;
                    }
                    self.run_phone_cli_with_timeout(&["launch", bundle_id], launch_timeout)
                        .await?;
                }
            }
            Err(IosmuxError::CommandFailed { stderr, .. })
                if stderr.contains("unknown")
                    || stderr.contains("unrecognized")
                    || stderr.contains("usage:") =>
            {
                // Fallback for older x86sim binaries without `--terminate-running-process`.
                self.run_phone_cli_with_timeout(&["launch", bundle_id], launch_timeout)
                    .await?;
            }
            Err(e) => return Err(e),
        }
        // Wait briefly for the launched app's initial UI frame so follow-up AX/tap won't race SpringBoard.
        let _ = self
            .run_phone_cli_with_timeout(&["wait", "app", "4"], Duration::from_secs(6))
            .await;
        Ok(())
    }

    async fn terminate(&self, bundle_id: &str) -> Result<()> {
        let _ = self.run_phone_cli(&["terminate", bundle_id]).await;
        Ok(())
    }

    async fn snapshot_ax(&self) -> Result<AxSnapshot> {
        let raw = self.run_phone_cli(&["snapshot", "--compact"]).await?;
        parse_x86sim_snapshot(&raw)
    }

    async fn screenshot(&self, out_path: &Path) -> Result<FrameMeta> {
        // Fast zero-subprocess path (~15ms) directly from SIMFB v1/v2/v3 SHM ring.
        // When using the standard `x86sim` binary without a custom `SIMFB_RING` override,
        // a missing ring file means `fb2png` would deterministically fail with ENOENT; fail
        // fast with `DEVICE_PARKED` instead of spawning `x86sim` -> `fb2png` (~20-50ms).
        let phone = self.phone_name().unwrap_or("").to_string();
        let out_buf = out_path.to_path_buf();
        let standard_bin = self.uses_standard_x86sim_binary();
        let has_custom_ring_env = std::env::var_os("SIMFB_RING").is_some_and(|v| !v.is_empty());
        let shm_res = tokio::task::spawn_blocking(move || {
            let ring_path = simfb::locate_ring_file(&phone)?;
            Some(simfb::capture_png_from_path(&ring_path, &out_buf))
        })
        .await;
        match shm_res {
            Ok(Some(Some(meta))) => return Ok(meta),
            Ok(None) if standard_bin && !has_custom_ring_env => {
                return Err(self.parked_missing_ring_error());
            }
            _ => {}
        }

        // Fallback to CLI screenshot + real PNG dimension inspection.
        let p = out_path.to_string_lossy();
        self.run_phone_cli(&["screenshot", &p]).await?;
        let meta_path = out_path.to_path_buf();
        let (width, height, bytes) = tokio::task::spawn_blocking(move || {
            let (w, h) = image::image_dimensions(&meta_path).unwrap_or((0, 0));
            let b = std::fs::metadata(&meta_path).map(|m| m.len()).unwrap_or(0);
            (w, h, b)
        })
        .await
        .unwrap_or((0, 0, 0));
        Ok(FrameMeta {
            path: out_path.to_path_buf(),
            width,
            height,
            bytes,
            captured_at: Utc::now(),
        })
    }

    async fn screenshot_rgb(&self) -> Result<Option<RgbFrame>> {
        let phone = self.phone_name().unwrap_or("").to_string();
        let standard_bin = self.uses_standard_x86sim_binary();
        let has_custom_ring_env = std::env::var_os("SIMFB_RING").is_some_and(|v| !v.is_empty());
        let res = tokio::task::spawn_blocking(move || {
            let ring_path = simfb::locate_ring_file(&phone)?;
            Some(simfb::capture_rgb_from_path(&ring_path))
        })
        .await;
        match res {
            Ok(Some(frame)) => Ok(frame),
            Ok(None) if standard_bin && !has_custom_ring_env => {
                Err(self.parked_missing_ring_error())
            }
            _ => Ok(None),
        }
    }

    async fn tap(&self, x: f32, y: f32) -> Result<()> {
        let scale = self.effective_pixel_scale();
        let px = (x * scale).round() as i32;
        let py = (y * scale).round() as i32;
        self.run_phone_cli(&["tap", &px.to_string(), &py.to_string()])
            .await?;
        Ok(())
    }

    async fn tap_target(&self, target: &TapTarget) -> Result<()> {
        self.tap_target_resolved(target).await.map(|_| ())
    }

    async fn tap_target_resolved(&self, target: &TapTarget) -> Result<Option<ResolvedTapTarget>> {
        match target {
            TapTarget::Point { x, y } => {
                self.tap(*x, *y).await?;
                Ok(Some(ResolvedTapTarget::from_point(*x, *y)))
            }
            TapTarget::Ref { ref_id } => {
                let normalized = if !ref_id.starts_with('@')
                    && ref_id.starts_with('e')
                    && ref_id[1..].chars().all(|c| c.is_ascii_digit())
                {
                    format!("@{ref_id}")
                } else {
                    ref_id.clone()
                };
                // `--after none` avoids a redundant post-tap settle + full AX re-snapshot (~2-3s speedup).
                match self
                    .run_phone_cli(&["tap", &normalized, "--after", "none"])
                    .await
                {
                    Ok(_) => Ok(None),
                    Err(IosmuxError::CommandFailed { stderr, .. })
                        if stderr.contains("unknown")
                            || stderr.contains("unrecognized")
                            || stderr.contains("usage:") =>
                    {
                        self.run_phone_cli(&["tap", &normalized]).await?;
                        Ok(None)
                    }
                    Err(e) => Err(e),
                }
            }
            TapTarget::Text { query } => {
                // Structured CSS-like selectors (`id:...`, `#...`, `role:...`, `button:...`,
                // `text~=...`) are resolved via our unified `Selector` engine on `snapshot_ax()`,
                // while plain text queries keep the single-command `x86sim tap` fast path.
                if !matches!(
                    iosmux_core::Selector::parse(query),
                    iosmux_core::Selector::Text(_)
                ) {
                    let snap = self.snapshot_ax().await?;
                    let node = snap.find_first_selector(query).ok_or_else(|| {
                        IosmuxError::CommandFailed {
                            cmd: format!("{}:tap_target", self.cfg.id),
                            stderr: format!("selector `{query}` not found in current AX tree"),
                        }
                    })?;
                    if node.occluded {
                        return Err(IosmuxError::CommandFailed {
                            cmd: format!("{}:tap_target", self.cfg.id),
                            stderr: format!(
                                "target \"{}\" is occluded by {}",
                                node.label,
                                node.under.as_deref().unwrap_or("an overlapping overlay")
                            ),
                        });
                    }
                    let (x, y) = node.tap_point();
                    let receipt = ResolvedTapTarget::from_ax_node(node, target, None);
                    self.tap(x, y).await?;
                    return Ok(Some(receipt));
                }
                match self.run_phone_cli(&["tap", query, "--after", "none"]).await {
                    Ok(_) => Ok(None),
                    Err(IosmuxError::CommandFailed { stderr, .. })
                        if stderr.contains("unknown")
                            || stderr.contains("unrecognized")
                            || stderr.contains("usage:") =>
                    {
                        self.run_phone_cli(&["tap", query]).await?;
                        Ok(None)
                    }
                    Err(e) => Err(e),
                }
            }
        }
    }

    async fn type_text(&self, text: &str, secret: bool) -> Result<()> {
        let mut stdin_args: Vec<&str> = Vec::with_capacity(4);
        if let Some(p) = self.phone_name() {
            stdin_args.push("--phone");
            stdin_args.push(p);
        }
        stdin_args.push("type");
        stdin_args.push("--stdin");

        let cmd_desc = if secret {
            format!("{} type --stdin [REDACTED]", self.bin())
        } else {
            format!("{} {}", self.bin(), stdin_args.join(" "))
        };

        let out = self
            .run_cli_raw(
                &stdin_args,
                self.command_timeout(),
                Some(text.as_bytes()),
                &cmd_desc,
            )
            .await?;

        if out.status.success() {
            return Ok(());
        }

        let raw_stdout = String::from_utf8_lossy(&out.stdout);
        let raw_stderr = String::from_utf8_lossy(&out.stderr);

        // Only fall back to positional `type <text>` when NOT secret AND stderr explicitly
        // indicates `--stdin` is an unknown/unrecognized flag (never on arbitrary runtime or
        // partial-delivery failures). Also reject leading `-` text on positional fallback to
        // prevent CLI flag injection.
        if !secret && is_unknown_stdin_flag_error(&raw_stdout, &raw_stderr) {
            if text.starts_with('-') {
                return Err(IosmuxError::CommandFailed {
                    cmd: cmd_desc,
                    stderr: "x86sim `type --stdin` is unsupported and positional fallback refuses text starting with `-` to prevent flag injection".into(),
                });
            }
            return self.run_phone_cli(&["type", text]).await.map(|_| ());
        }

        let safe_stdout = if !secret || text.is_empty() {
            raw_stdout.into_owned()
        } else {
            raw_stdout.replace(text, "[REDACTED]")
        };
        let safe_stderr = if !secret || text.is_empty() {
            raw_stderr.into_owned()
        } else {
            raw_stderr.replace(text, "[REDACTED]")
        };
        Err(
            self.map_parked_cli_error(IosmuxError::command_failed_with_output(
                cmd_desc,
                out.status,
                &safe_stdout,
                &safe_stderr,
            )),
        )
    }

    async fn press_key(&self, key: &KeyAction) -> Result<()> {
        match key {
            KeyAction::Home => {
                self.run_phone_cli(&["home"]).await?;
            }
            KeyAction::Back => match self.run_phone_cli(&["key", "escape"]).await {
                Ok(_) => {}
                Err(e @ IosmuxError::PhaseViolation { .. }) => return Err(e),
                Err(_) => {
                    self.run_phone_cli(&["swipe", "back"]).await?;
                }
            },
            KeyAction::Enter => {
                self.run_phone_cli(&["key", "return"]).await?;
            }
            KeyAction::Escape => {
                self.run_phone_cli(&["key", "escape"]).await?;
            }
            KeyAction::Delete => {
                self.run_phone_cli(&["key", "delete"]).await?;
            }
            KeyAction::Tab => {
                self.run_phone_cli(&["key", "tab"]).await?;
            }
            KeyAction::Named(k) => {
                self.run_phone_cli(&["key", k]).await?;
            }
        }
        Ok(())
    }

    async fn open_url(&self, url: &str) -> Result<()> {
        self.run_phone_cli(&["openurl", url]).await?;
        Ok(())
    }

    async fn wait_still(&self, timeout_secs: u32) -> Result<SettleResult> {
        let secs = timeout_secs.max(1);
        // Zero-subprocess fast path directly over the `SIMFB` SHM ring (~260 ms vs ~800 ms CLI).
        let phone = self.phone_name().unwrap_or("").to_string();
        if let Ok(Some(res)) =
            tokio::task::spawn_blocking(move || simfb::wait_still_shm(&phone, secs)).await
        {
            return Ok(res);
        }

        let start = Instant::now();
        let secs_str = secs.to_string();
        let cli_timeout = self
            .command_timeout()
            .max(Duration::from_secs(secs as u64 + 15));
        let raw = self
            .run_phone_cli_with_timeout(&["wait", "still", &secs_str], cli_timeout)
            .await?;
        let wall_ms = start.elapsed().as_millis() as u64;
        Ok(parse_wait_still_output(&raw, wall_ms))
    }

    async fn logs(&self, bundle_id: Option<&str>, lines: usize) -> Result<String> {
        match bundle_id.filter(|s| !s.trim().is_empty()) {
            Some(bid) => {
                let n = lines.max(1).to_string();
                self.run_phone_cli(&["logs", bid, "--lines", &n]).await
            }
            None => self.run_phone_cli(&["logs"]).await,
        }
    }

    async fn recover(&self) -> Result<RecoverResult> {
        let phone = self.phone_name().ok_or_else(|| {
            IosmuxError::Config(format!(
                "x86sim `{}` missing `udid` (phone name)",
                self.cfg.id
            ))
        })?;
        let start = Instant::now();
        let timeout = self.command_timeout().max(Duration::from_secs(135));
        let out = self
            .run_cli_with_timeout(&["recover", phone], timeout)
            .await?;
        Ok(RecoverResult {
            recovered: true,
            method: "x86sim-recover".into(),
            elapsed_ms: start.elapsed().as_millis() as u64,
            detail: out.trim().to_string(),
        })
    }

    fn stream_command(&self, port: Option<u16>) -> Result<Vec<String>> {
        let p = port.or(self.cfg.stream_port).unwrap_or(7380);
        Ok(vec![
            self.bin(),
            "serve".into(),
            "--listen".into(),
            format!("127.0.0.1:{p}"),
        ])
    }

    async fn scroll(&self, dir: ScrollDir, distance_ratio: f32) -> Result<()> {
        let d = match dir {
            ScrollDir::Down => "down",
            ScrollDir::Up => "up",
            ScrollDir::Left => "left",
            ScrollDir::Right => "right",
        };
        let screens = format!("{distance_ratio:.2}");
        self.run_phone_cli(&["scroll", d, &screens]).await?;
        Ok(())
    }

    async fn set_appearance(&self, mode: Appearance) -> Result<()> {
        let m = match mode {
            Appearance::Light => "light",
            Appearance::Dark => "dark",
        };
        self.run_phone_cli(&["ui", "appearance", m]).await?;
        Ok(())
    }

    async fn park(&self) -> Result<()> {
        if let Some(phone) = self.phone_name() {
            match self.cfg.park_mode {
                X86SimParkMode::Pause => {
                    // Fallback to stop if device isn't in a pausable state
                    let paused_ok = self.run_cli(&["pause", phone]).await.is_ok();
                    if !paused_ok {
                        if let Some(ring_path) = simfb::locate_ring_file(phone) {
                            simfb::evict_ring_cache_entry(&ring_path);
                        }
                        let _ = self.run_cli(&["stop", phone]).await;
                        simfb::prune_deleted_ring_cache();
                        invalidate_darlingserver_mem_cache();
                    }
                    self.invalidate_check_cache();
                    let phone_owned = phone.to_string();
                    let min_age = if paused_ok {
                        Duration::from_secs(120)
                    } else {
                        Duration::ZERO
                    };
                    let _ = tokio::task::spawn_blocking(move || {
                        prune_stale_jetsam_marks_for_state(&phone_owned, min_age, paused_ok)
                    })
                    .await;
                }
                X86SimParkMode::Stop => {
                    if let Some(ring_path) = simfb::locate_ring_file(phone) {
                        simfb::evict_ring_cache_entry(&ring_path);
                    }
                    let _ = self.run_cli(&["stop", phone]).await;
                    simfb::prune_deleted_ring_cache();
                    invalidate_darlingserver_mem_cache();
                    self.invalidate_check_cache();
                    let phone_owned = phone.to_string();
                    let _ = tokio::task::spawn_blocking(move || {
                        prune_stale_jetsam_marks_for_state(&phone_owned, Duration::ZERO, false)
                    })
                    .await;
                }
            }
        }
        Ok(())
    }

    async fn force_stop(&self) -> Result<()> {
        if let Some(phone) = self.phone_name() {
            if let Some(ring_path) = simfb::locate_ring_file(phone) {
                simfb::evict_ring_cache_entry(&ring_path);
            }
            let stop_res = self.run_cli(&["stop", phone]).await;
            simfb::prune_deleted_ring_cache();
            invalidate_darlingserver_mem_cache();
            self.invalidate_check_cache();
            stop_res?;
            let phone_owned = phone.to_string();
            let _ = tokio::task::spawn_blocking(move || {
                prune_stale_jetsam_marks_for_state(&phone_owned, Duration::ZERO, false)
            })
            .await;
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Rich Gestures & Hardware Controls
    // -------------------------------------------------------------------------

    async fn long_press(&self, target: &TapTarget, duration_ms: u64) -> Result<()> {
        let ms = duration_ms.clamp(100, 10_000).to_string();
        match target {
            TapTarget::Ref { ref_id } => {
                self.run_phone_cli(&["long-press", ref_id, "--ms", &ms, "--after", "none"])
                    .await?;
            }
            TapTarget::Text { query } => {
                self.run_phone_cli(&["long-press", query, "--ms", &ms, "--after", "none"])
                    .await?;
            }
            TapTarget::Point { x, y } => {
                let pt = format!("{x:.0},{y:.0}");
                self.run_phone_cli(&["long-press", &pt, "--ms", &ms, "--after", "none"])
                    .await?;
            }
        }
        Ok(())
    }

    async fn drag(
        &self,
        from: &TapTarget,
        to: &TapTarget,
        hold_ms: u64,
        duration_ms: u64,
    ) -> Result<()> {
        let fmt_target = |t: &TapTarget| -> String {
            match t {
                TapTarget::Ref { ref_id } => ref_id.clone(),
                TapTarget::Text { query } => query.clone(),
                TapTarget::Point { x, y } => format!("{x:.0},{y:.0}"),
            }
        };
        let f = fmt_target(from);
        let t = fmt_target(to);
        let hold = hold_ms.clamp(50, 5000).to_string();
        let dur = duration_ms.clamp(50, 5000).to_string();
        self.run_phone_cli(&["drag", &f, &t, "--hold", &hold, "--ms", &dur])
            .await?;
        Ok(())
    }

    async fn pinch(&self, cx: f32, cy: f32, r1: f32, r2: f32, duration_ms: u64) -> Result<()> {
        let scale = self.effective_pixel_scale();
        let cx_px = format!("{:.0}", cx * scale);
        let cy_px = format!("{:.0}", cy * scale);
        let r1_px = format!("{:.0}", r1 * scale);
        let r2_px = format!("{:.0}", r2 * scale);
        let dur = duration_ms.clamp(50, 5000).to_string();
        self.run_phone_cli(&["pinch", &cx_px, &cy_px, &r1_px, &r2_px, &dur])
            .await?;
        Ok(())
    }

    async fn set_value(&self, target: &TapTarget, value: &str) -> Result<()> {
        let tgt = match target {
            TapTarget::Ref { ref_id } => ref_id.clone(),
            TapTarget::Text { query } => query.clone(),
            TapTarget::Point { x, y } => format!("{x:.0},{y:.0}"),
        };
        self.run_phone_cli(&["set-value", &tgt, value]).await?;
        Ok(())
    }

    async fn fill_form(&self, fields: &[(String, String)], submit: bool) -> Result<()> {
        if fields.is_empty() {
            return Ok(());
        }
        // Avoid passing sensitive values or opaque `@eN` refs via `x86sim fill k=v` argv;
        // fall back to tapping each field and typing via stdin (`type_text(..., true)`).
        if form_requires_secure_stdin_fallback(fields) {
            for (target_label, value) in fields {
                let target = if target_label.starts_with('@') {
                    TapTarget::Ref {
                        ref_id: target_label.clone(),
                    }
                } else {
                    TapTarget::Text {
                        query: target_label.clone(),
                    }
                };
                self.tap_target(&target).await?;
                let is_secret = is_sensitive_or_ref_form_key(target_label);
                self.type_text(value, is_secret).await?;
            }
            if submit {
                let _ = self.press_key(&KeyAction::Enter).await;
            }
            return Ok(());
        }
        let mut args: Vec<String> = vec!["fill".into()];
        for (k, v) in fields {
            args.push(format!("{k}={v}"));
        }
        if submit {
            args.push("--submit".into());
        }
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.run_phone_cli(&refs).await?;
        Ok(())
    }

    async fn set_orientation(&self, orientation: DeviceOrientation) -> Result<()> {
        self.run_phone_cli(&["orientation", orientation.as_sim_arg()])
            .await?;
        Ok(())
    }

    async fn hardware_action(&self, action: HardwareAction) -> Result<()> {
        match action {
            HardwareAction::Shake => {
                self.run_phone_cli(&["shake"]).await?;
            }
            HardwareAction::MemoryWarning => {
                self.run_phone_cli(&["memwarn"]).await?;
            }
            HardwareAction::AppSwitcher => {
                self.run_phone_cli(&["appswitcher"]).await?;
            }
            HardwareAction::Lock => {
                self.run_phone_cli(&["button", "lock"]).await?;
            }
            HardwareAction::Side => {
                self.run_phone_cli(&["button", "side"]).await?;
            }
            HardwareAction::VolumeUp => {
                self.run_phone_cli(&["button", "volup"]).await?;
            }
            HardwareAction::VolumeDown => {
                self.run_phone_cli(&["button", "voldown"]).await?;
            }
            HardwareAction::Siri => {
                self.run_phone_cli(&["button", "siri"]).await?;
            }
            HardwareAction::ActionButton => {
                self.run_phone_cli(&["button", "action"]).await?;
            }
            HardwareAction::Wallet => {
                self.run_phone_cli(&["button", "wallet"]).await?;
            }
            HardwareAction::Mute => {
                self.run_phone_cli(&["button", "mute"]).await?;
            }
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // iOS System Environment, Accessibility & Localization
    // -------------------------------------------------------------------------

    async fn set_content_size(&self, size: DynamicTypeSize) -> Result<()> {
        self.run_phone_cli(&["ui", "content_size", size.as_simctl_arg()])
            .await?;
        Ok(())
    }

    async fn set_a11y_settings(&self, settings: &A11ySettings) -> Result<()> {
        if let Some(v) = settings.increase_contrast {
            self.run_phone_cli(&[
                "ui",
                "increase_contrast",
                if v { "enabled" } else { "disabled" },
            ])
            .await?;
        }
        if let Some(v) = settings.reduce_transparency {
            self.run_phone_cli(&[
                "ui",
                "reduce_transparency",
                if v { "enabled" } else { "disabled" },
            ])
            .await?;
        }
        if let Some(v) = settings.reduce_motion {
            self.run_phone_cli(&[
                "ui",
                "reduce_motion",
                if v { "enabled" } else { "disabled" },
            ])
            .await?;
        }
        Ok(())
    }

    async fn set_locale(
        &self,
        language: Option<&str>,
        locale: Option<&str>,
        timezone: Option<&str>,
    ) -> Result<()> {
        if language.is_some() || locale.is_some() {
            let mut args: Vec<&str> = vec!["locale"];
            if let Some(lang) = language.filter(|s| !s.trim().is_empty()) {
                args.extend(["--language", lang]);
            }
            if let Some(loc) = locale.filter(|s| !s.trim().is_empty()) {
                args.extend(["--locale", loc]);
            }
            self.run_phone_cli(&args).await?;
        }
        if let Some(tz) = timezone.filter(|s| !s.trim().is_empty()) {
            self.run_phone_cli(&["timezone", tz]).await?;
        }
        Ok(())
    }

    async fn set_status_bar(&self, spec: &StatusBarSpec) -> Result<()> {
        if spec.clear {
            self.run_phone_cli(&["status_bar", "clear"]).await?;
            return Ok(());
        }
        let mut args: Vec<String> = vec!["status_bar".into(), "override".into()];
        if let Some(t) = &spec.time {
            args.extend(["--time".into(), t.clone()]);
        }
        if let Some(dn) = &spec.data_network {
            args.extend(["--dataNetwork".into(), dn.clone()]);
        }
        if let Some(w) = spec.wifi_bars {
            args.extend(["--wifiBars".into(), w.min(3).to_string()]);
        }
        if let Some(c) = spec.cellular_bars {
            args.extend(["--cellularBars".into(), c.min(4).to_string()]);
        }
        if let Some(bs) = &spec.battery_state {
            args.extend(["--batteryState".into(), bs.clone()]);
        }
        if let Some(bl) = spec.battery_level {
            args.extend(["--batteryLevel".into(), bl.min(100).to_string()]);
        }
        if let Some(op) = &spec.operator_name {
            args.extend(["--operatorName".into(), op.clone()]);
        }
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.run_phone_cli(&refs).await?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Security, Permissions (TCC), Biometrics & Push Notifications
    // -------------------------------------------------------------------------

    async fn privacy(
        &self,
        action: PrivacyAction,
        service: &str,
        bundle_id: Option<&str>,
    ) -> Result<()> {
        let mut args = vec!["privacy", action.as_str(), service];
        if let Some(bid) = bundle_id.filter(|s| !s.trim().is_empty()) {
            args.push(bid);
        }
        self.run_phone_cli(&args).await?;
        Ok(())
    }

    async fn biometric(&self, action: BiometricAction, kind: BiometricKind) -> Result<()> {
        self.run_phone_cli(&["biometric", action.as_str(), kind.as_str()])
            .await?;
        Ok(())
    }

    async fn push_notification(&self, bundle_id: &str, payload: &Value) -> Result<()> {
        let body = serde_json::to_vec(payload).map_err(|e| IosmuxError::Parse {
            context: "push_notification payload".into(),
            detail: e.to_string(),
        })?;
        self.run_phone_cli_stdin(&["push", bundle_id, "-"], &body)
            .await?;
        Ok(())
    }

    async fn keychain_reset(&self) -> Result<()> {
        self.run_phone_cli(&["keychain", "reset"]).await?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // GPS Location, Pasteboard, Media & File Transfer
    // -------------------------------------------------------------------------

    async fn set_location(&self, spec: &LocationSpec) -> Result<()> {
        match spec {
            LocationSpec::Point { lat, lon } => {
                let coords = format!("{lat:.6},{lon:.6}");
                self.run_phone_cli(&["location", "set", &coords]).await?;
            }
            LocationSpec::Clear => {
                self.run_phone_cli(&["location", "clear"]).await?;
            }
            LocationSpec::Scenario { name } => {
                self.run_phone_cli(&["location", "run", name]).await?;
            }
            LocationSpec::Route {
                waypoints,
                speed_mps,
                interval_secs,
            } => {
                if waypoints.len() < 2 {
                    return Err(IosmuxError::Config(
                        "location route requires at least 2 waypoints".into(),
                    ));
                }
                let mut args: Vec<String> = vec!["location".into(), "start".into()];
                if let Some(s) = speed_mps {
                    args.push(format!("--speed={s:.2}"));
                }
                if let Some(i) = interval_secs {
                    args.push(format!("--interval={i:.2}"));
                }
                for (lat, lon) in waypoints {
                    args.push(format!("{lat:.6},{lon:.6}"));
                }
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                self.run_phone_cli(&refs).await?;
            }
        }
        Ok(())
    }

    async fn clipboard_set(&self, text: &str) -> Result<()> {
        self.run_phone_cli_stdin(&["pbcopy"], text.as_bytes())
            .await?;
        Ok(())
    }

    async fn clipboard_get(&self) -> Result<String> {
        self.run_phone_cli(&["pbpaste"]).await
    }

    async fn add_media(&self, paths: &[PathBuf]) -> Result<()> {
        if paths.is_empty() {
            return Ok(());
        }
        let mut args: Vec<String> = vec!["addmedia".into()];
        for p in paths {
            args.push(p.to_string_lossy().into_owned());
        }
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.run_phone_cli(&refs).await?;
        Ok(())
    }

    async fn file_push(&self, local: &Path, remote: &str) -> Result<()> {
        let local_str = local.to_string_lossy().into_owned();
        let phone = self.phone_name().unwrap_or("default");
        if remote.trim().is_empty() || remote == "/" {
            self.run_cli(&["documents", phone, "add", &local_str])
                .await?;
        } else {
            self.run_cli(&["documents", phone, "add", &local_str, "--folder", remote])
                .await?;
        }
        Ok(())
    }

    async fn file_pull(&self, remote: &str, local: &Path) -> Result<()> {
        // Validate remote path upfront before spawning `x86sim device path`.
        validate_remote_pull_path(remote)?;
        let phone = self.phone_name().unwrap_or("default");
        let dev_path = self.run_cli(&["device", "path", phone]).await?;
        let base = PathBuf::from(dev_path.trim());
        let remote_owned = remote.to_string();
        let src =
            tokio::task::spawn_blocking(move || resolve_safe_file_pull_path(&base, &remote_owned))
                .await
                .map_err(|e| IosmuxError::CommandFailed {
                    cmd: format!("x86sim:file_pull({remote})"),
                    stderr: e.to_string(),
                })??;
        if let Some(parent) = local.parent()
            && !parent.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(parent).await?;
        }
        tokio::fs::copy(&src, local).await?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // App Lifecycle, Diagnostics, Accessibility Audit, Perf, Network & Sensors
    // -------------------------------------------------------------------------

    async fn uninstall(&self, bundle_id: &str) -> Result<()> {
        self.run_phone_cli(&["uninstall", bundle_id]).await?;
        Ok(())
    }

    async fn list_apps(&self) -> Result<Vec<InstalledApp>> {
        let raw = self.run_phone_cli(&["listapps", "--json"]).await?;
        let val = parse_json_tolerant(&raw, "x86sim listapps")?;
        Ok(parse_x86sim_listapps(&val))
    }

    async fn app_state(&self, bundle_id: Option<&str>) -> Result<Value> {
        let raw = match bundle_id.filter(|s| !s.trim().is_empty()) {
            Some(bid) => self.run_phone_cli(&["app-state", bid]).await?,
            None => self.run_phone_cli(&["app-state"]).await?,
        };
        Ok(parse_json_tolerant(&raw, "x86sim app-state")
            .unwrap_or_else(|_| json!({ "raw": raw.trim() })))
    }

    async fn launch_app(&self, bundle_id: &str, opts: &LaunchOptions) -> Result<()> {
        let mut args: Vec<String> = vec!["launch".into()];
        if opts.terminate_running {
            args.push("--terminate-running-process".into());
        }
        for (k, v) in &opts.env {
            args.push("--env".into());
            args.push(format!("{k}={v}"));
        }
        args.push(bundle_id.to_string());
        args.extend(opts.args.iter().cloned());
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.run_phone_cli(&refs).await?;
        Ok(())
    }

    async fn crashes(&self, process_or_bundle: Option<&str>, limit: usize) -> Result<Value> {
        let n = limit.max(1).to_string();
        let raw = match process_or_bundle.filter(|s| !s.trim().is_empty()) {
            Some(bid) => self.run_phone_cli(&["logs", bid, "--lines", &n]).await?,
            None => self.run_phone_cli(&["logs"]).await?,
        };
        Ok(json!({
            "source": "x86sim_logs",
            "target": process_or_bundle,
            "raw": raw.trim(),
        }))
    }

    async fn ax_audit(&self, dynamic_type: bool) -> Result<AxAuditReport> {
        let snap = self.snapshot_ax().await?;
        let mut report = audit_ax_snapshot(&snap);
        let phone = self.phone_name().unwrap_or("default");
        let mut args: Vec<&str> = vec!["ax-audit", phone, "--json"];
        if dynamic_type {
            args.push("--dynamic-type");
        }
        if let Ok(raw) = self.run_cli(&args).await
            && let Ok(native) = parse_json_tolerant(&raw, "x86sim ax-audit")
        {
            report.source = "x86sim+iosmux-core".into();
            merge_x86sim_audit_findings(&mut report, &native);
            report.native_raw = Some(native);
        }
        Ok(report)
    }

    async fn record_video(&self, action: &RecordAction) -> Result<Value> {
        let phone = self.phone_name().unwrap_or("default");
        let raw = match action {
            RecordAction::Start { out_path, max_secs } => {
                let p = out_path.to_string_lossy().into_owned();
                let mut args: Vec<String> = vec!["record".into(), phone.into(), "start".into(), p];
                if let Some(m) = max_secs {
                    args.extend(["--max".into(), m.to_string()]);
                }
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                self.run_cli(&refs).await?
            }
            RecordAction::Stop => self.run_cli(&["record", phone, "stop"]).await?,
            RecordAction::Status => self.run_cli(&["record", phone, "status"]).await?,
            RecordAction::Clip { out_path, seconds } => {
                let p = out_path.to_string_lossy().into_owned();
                let s = (*seconds).clamp(1, 300).to_string();
                self.run_phone_cli(&["io", "recordVideo", "--secs", &s, &p])
                    .await?
            }
        };
        Ok(parse_x86sim_record_json(&raw))
    }

    async fn profile_fps(&self, duration_secs: f64) -> Result<FpsProfileReport> {
        let phone = self.phone_name().unwrap_or("").to_string();
        let res =
            tokio::task::spawn_blocking(move || simfb::profile_fps_shm(&phone, duration_secs))
                .await
                .map_err(|e| IosmuxError::CommandFailed {
                    cmd: "simfb:profile_fps".into(),
                    stderr: e.to_string(),
                })?;
        res.ok_or_else(|| IosmuxError::CommandFailed {
            cmd: "simfb:profile_fps".into(),
            stderr: "SIMFB shared-memory ring unavailable (is the simulator booted?)".into(),
        })
    }

    async fn network_ctl(&self, action: &NetworkAction) -> Result<Value> {
        let phone = self.phone_name().unwrap_or("default");
        let raw = match action {
            NetworkAction::Capture {
                bundle_id,
                enable,
                relaunch,
            } => {
                let mut args = vec![
                    "net",
                    phone,
                    "capture",
                    bundle_id.as_str(),
                    if *enable { "on" } else { "off" },
                ];
                if *relaunch {
                    args.push("--relaunch");
                }
                self.run_cli(&args).await?
            }
            NetworkAction::Log { bundle_id, filter } => {
                let mut args: Vec<&str> = vec!["net", phone, "log"];
                if let Some(bid) = bundle_id.as_deref().filter(|s| !s.trim().is_empty()) {
                    args.push(bid);
                }
                if let Some(f) = filter.as_deref().filter(|s| !s.trim().is_empty()) {
                    args.extend(["--filter", f]);
                }
                self.run_cli(&args).await?
            }
            NetworkAction::Clear => self.run_cli(&["net", phone, "clear"]).await?,
            NetworkAction::MockAdd {
                url,
                status,
                body,
                body_file,
                latency_ms,
                fail,
            } => {
                let mut args: Vec<String> = vec![
                    "net".into(),
                    phone.into(),
                    "mock".into(),
                    "add".into(),
                    url.clone(),
                ];
                if let Some(st) = status {
                    args.extend(["--status".into(), st.to_string()]);
                }
                if let Some(b) = body {
                    args.extend(["--body".into(), b.clone()]);
                }
                if let Some(bf) = body_file {
                    args.extend(["--body-file".into(), bf.to_string_lossy().into_owned()]);
                }
                if let Some(lat) = latency_ms {
                    args.extend(["--latency".into(), lat.to_string()]);
                }
                if let Some(fl) = fail {
                    args.extend(["--fail".into(), fl.clone()]);
                }
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                self.run_cli(&refs).await?
            }
            NetworkAction::MockList => self.run_cli(&["net", phone, "mock", "list"]).await?,
            NetworkAction::MockRemove { id } => {
                self.run_cli(&["net", phone, "mock", "remove", id]).await?
            }
            NetworkAction::MockClear => self.run_cli(&["net", phone, "mock", "clear"]).await?,
        };
        Ok(parse_json_tolerant(&raw, "x86sim net")
            .unwrap_or_else(|_| json!({ "ok": true, "raw": raw.trim() })))
    }

    async fn sensor_ctl(&self, action: &SensorAction) -> Result<Value> {
        let phone = self.phone_name().unwrap_or("default");
        let raw = match action {
            SensorAction::Camera { mode, source } => {
                let mut args: Vec<&str> = vec!["camera", phone, mode.as_str()];
                if let Some(s) = source.as_deref().filter(|s| !s.trim().is_empty()) {
                    args.push(s);
                }
                self.run_cli(&args).await?
            }
            SensorAction::Motion {
                mode,
                preset,
                attitude,
                gravity,
                file,
            } => {
                let mut args: Vec<String> = vec!["motion".into(), mode.clone()];
                if let Some(p) = preset {
                    args.push(p.clone());
                }
                if let Some(a) = attitude {
                    args.extend(["--attitude".into(), a.clone()]);
                }
                if let Some(g) = gravity {
                    args.extend(["--gravity".into(), g.clone()]);
                }
                if let Some(f) = file {
                    args.push(f.to_string_lossy().into_owned());
                }
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                self.run_phone_cli(&refs).await?
            }
            SensorAction::Nfc { mode, file } => {
                let mut args: Vec<String> = vec!["nfc".into(), phone.into(), mode.clone()];
                if let Some(f) = file {
                    args.push(f.to_string_lossy().into_owned());
                }
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                self.run_cli(&refs).await?
            }
            SensorAction::Bluetooth {
                mode,
                file,
                name,
                characteristic,
                value,
            } => {
                let mut args: Vec<String> = vec!["bluetooth".into(), phone.into(), mode.clone()];
                if let Some(f) = file {
                    args.push(f.to_string_lossy().into_owned());
                }
                if let Some(n) = name {
                    args.push(n.clone());
                }
                if let Some(c) = characteristic {
                    args.push(c.clone());
                }
                if let Some(v) = value {
                    args.push(v.clone());
                }
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                self.run_cli(&refs).await?
            }
            SensorAction::BgTask {
                bundle_id,
                identifier,
                expire,
            } => {
                let mut args: Vec<&str> = vec!["bgtask", bundle_id.as_str()];
                if let Some(id) = identifier.as_deref().filter(|s| !s.trim().is_empty()) {
                    args.push(id);
                }
                if *expire {
                    args.push("--expire");
                }
                self.run_phone_cli(&args).await?
            }
            SensorAction::AudioRecord { out_path, secs } => {
                let s = (*secs).clamp(1, 300).to_string();
                let p = out_path.to_string_lossy().into_owned();
                self.run_cli(&["audio", phone, "record", "--secs", &s, "--json", &p])
                    .await?
            }
            SensorAction::Haptics { mode } => {
                let mut args = vec!["haptics", phone, mode.as_str()];
                if mode == "log" {
                    args.push("--json");
                }
                self.run_cli(&args).await?
            }
        };
        Ok(parse_json_tolerant(&raw, "x86sim sensor")
            .unwrap_or_else(|_| json!({ "ok": true, "raw": raw.trim() })))
    }

    async fn clone_device(&self, new_name: &str) -> Result<String> {
        let timeout = self.command_timeout().max(Duration::from_secs(180));
        let phone = self.phone_name();
        let out = match phone {
            Some(p) => {
                self.run_cli_with_timeout(&["--phone", p, "clone", new_name], timeout)
                    .await?
            }
            None => {
                self.run_cli_with_timeout(&["clone", new_name], timeout)
                    .await?
            }
        };
        let trimmed = out.trim();
        Ok(if trimmed.is_empty() {
            new_name.to_string()
        } else {
            trimmed.to_string()
        })
    }

    async fn erase_device(&self) -> Result<()> {
        self.run_phone_cli(&["erase"]).await?;
        Ok(())
    }

    async fn defaults_read(&self, bundle_id: &str, key: Option<&str>) -> Result<Value> {
        let bid = validate_x86sim_bundle_id(bundle_id)?;
        let container = self
            .run_phone_cli(&["get_app_container", bid, "data"])
            .await?;
        let container_dir = container.trim();
        let plist_path = PathBuf::from(container_dir)
            .join("Library")
            .join("Preferences")
            .join(format!("{bid}.plist"));
        if !tokio::fs::metadata(&plist_path)
            .await
            .is_ok_and(|m| m.is_file())
        {
            return Ok(json!({
                "bundle_id": bid,
                "plist_path": plist_path,
                "exists": false,
                "values": {},
            }));
        }
        let raw_bytes = tokio::fs::read(&plist_path).await?;
        if let Ok(text) = std::str::from_utf8(&raw_bytes)
            && text.contains("<plist")
        {
            let map = parse_simple_xml_plist_map(text);
            if let Some(k) = key {
                return Ok(json!({
                    "bundle_id": bid,
                    "plist_path": plist_path,
                    "key": k,
                    "value": map.get(k),
                }));
            }
            return Ok(json!({
                "bundle_id": bid,
                "plist_path": plist_path,
                "format": "xml",
                "values": map,
            }));
        }
        Ok(json!({
            "bundle_id": bid,
            "plist_path": plist_path,
            "format": "binary_plist",
            "bytes": raw_bytes.len(),
        }))
    }

    async fn set_condition(&self, cond: iosmux_core::DeviceCondition) -> Result<()> {
        use iosmux_core::DeviceCondition;
        match cond {
            DeviceCondition::Reset | DeviceCondition::NetworkWifi => {
                // Propagate MockClear errors instead of silently leaving stale drop/throttle rules active.
                self.network_ctl(&NetworkAction::MockClear).await?;
                let _ = self
                    .set_status_bar(&StatusBarSpec {
                        clear: true,
                        ..StatusBarSpec::default()
                    })
                    .await;
                Ok(())
            }
            DeviceCondition::NetworkLoss100 => {
                self.network_ctl(&NetworkAction::MockClear).await?;
                for url in ["https://*", "http://*"] {
                    self.network_ctl(&NetworkAction::MockAdd {
                        url: url.into(),
                        status: None,
                        body: None,
                        body_file: None,
                        latency_ms: None,
                        fail: Some("drop".into()),
                    })
                    .await?;
                }
                let _ = self
                    .set_status_bar(&StatusBarSpec {
                        wifi_bars: Some(0),
                        cellular_bars: Some(0),
                        ..StatusBarSpec::default()
                    })
                    .await;
                Ok(())
            }
            DeviceCondition::NetworkVeryBad => {
                self.network_ctl(&NetworkAction::MockClear).await?;
                for url in ["https://*", "http://*"] {
                    self.network_ctl(&NetworkAction::MockAdd {
                        url: url.into(),
                        status: None,
                        body: None,
                        body_file: None,
                        latency_ms: Some(1200),
                        fail: None,
                    })
                    .await?;
                }
                let _ = self
                    .set_status_bar(&StatusBarSpec {
                        data_network: Some("3g".into()),
                        cellular_bars: Some(1),
                        ..StatusBarSpec::default()
                    })
                    .await;
                Ok(())
            }
            DeviceCondition::Network3G => {
                self.network_ctl(&NetworkAction::MockClear).await?;
                for url in ["https://*", "http://*"] {
                    self.network_ctl(&NetworkAction::MockAdd {
                        url: url.into(),
                        status: None,
                        body: None,
                        body_file: None,
                        latency_ms: Some(250),
                        fail: None,
                    })
                    .await?;
                }
                let _ = self
                    .set_status_bar(&StatusBarSpec {
                        data_network: Some("3g".into()),
                        cellular_bars: Some(2),
                        ..StatusBarSpec::default()
                    })
                    .await;
                Ok(())
            }
            DeviceCondition::NetworkLte => {
                self.network_ctl(&NetworkAction::MockClear).await?;
                for url in ["https://*", "http://*"] {
                    self.network_ctl(&NetworkAction::MockAdd {
                        url: url.into(),
                        status: None,
                        body: None,
                        body_file: None,
                        latency_ms: Some(60),
                        fail: None,
                    })
                    .await?;
                }
                let _ = self
                    .set_status_bar(&StatusBarSpec {
                        data_network: Some("lte".into()),
                        cellular_bars: Some(3),
                        ..StatusBarSpec::default()
                    })
                    .await;
                Ok(())
            }
            other => Err(IosmuxError::Unsupported {
                driver: self.id().into(),
                op: format!("set_condition({})", other.as_str()),
            }),
        }
    }
}

fn is_unknown_stdin_flag_error(stdout: &str, stderr: &str) -> bool {
    let combined = format!("{stdout}\n{stderr}").to_ascii_lowercase();
    let mentions_stdin = combined.contains("--stdin");
    let mentions_flag_err = combined.contains("unknown")
        || combined.contains("unrecognized")
        || combined.contains("unexpected")
        || combined.contains("invalid option")
        || combined.contains("no such option")
        || combined.contains("usage:");
    mentions_stdin && mentions_flag_err
}

/// Detect `x86sim` CLI error output caused by targeting an off/parked device and reclassify it
/// as [`IosmuxError::PhaseViolation`] with a `DEVICE_PARKED` marker so HTTP/MCP callers return
/// `409 Conflict` instead of `502 Bad Gateway` even after health-cache TTL expiry.
fn classify_x86sim_parked_error(
    device_id: &str,
    phone: Option<&str>,
    err: IosmuxError,
) -> IosmuxError {
    match &err {
        IosmuxError::CommandFailed { stderr, .. } if is_x86sim_parked_stderr(stderr) => {
            let target = phone.unwrap_or(device_id);
            IosmuxError::PhaseViolation {
                host: device_id.to_string(),
                detail: format!(
                    "DEVICE_PARKED: x86sim device `{target}` is off/parked; boot or acquire it before live capture or interaction ({stderr})"
                ),
            }
        }
        _ => err,
    }
}

fn is_x86sim_parked_stderr(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    (lower.contains("fb2png: ring:")
        && (lower.contains("no such file") || lower.contains("os error 2")))
        || lower.contains(" is off (")
        || lower.contains("start it: sim_start")
        || lower.contains("device is off")
        || lower.contains("is not running")
        || lower.contains("not booted")
        || (lower.contains("simhid.sock")
            && (lower.contains("connection refused")
                || lower.contains("no such file")
                || lower.contains("is the device running?")))
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn test_device_config(binary: &str) -> DeviceConfig {
        toml::from_str(&format!(
            r#"
id = "x86sim-local"
driver = "x86sim"
kind = "x86sim"
udid = "sim-main"
binary = "{binary}"
fidelity = "fast"
park_mode = "pause"
simfb_max_inflight = 1
darling_rpc_spin = 256
io_boot_max = "400M"
max_uptime_secs = 82800
"#
        ))
        .unwrap()
    }

    #[tokio::test]
    async fn check_exit_1_tolerant_json_parsing() {
        // Simulates `x86sim check --json --no-aot` exiting with code 1 when one host check fails
        // while stdout still contains valid JSON with device states.
        let drv = X86SimDriver::new(test_device_config("/bin/sh"));
        let val = drv
            .run_cli_json_tolerant(&[
                "-c",
                r#"printf 'warning: optional tool missing\n{"ready":false,"phones":[{"name":"sim-main","state":"paused"}]}\n'; exit 1"#,
            ])
            .await
            .expect("exit-1 with valid JSON stdout must succeed");

        assert_eq!(val.get("ready").and_then(Value::as_bool), Some(false));
        let info = extract_phone_runtime_info(&val, Some("sim-main")).unwrap();
        assert_eq!(info.state, "paused");
    }

    #[test]
    fn tuned_env_sets_polaris_and_io_knobs() {
        let drv = X86SimDriver::new(test_device_config("x86sim"));
        let v19_1 = iosmux_core::parse_x86sim_version("0.19.1").unwrap();
        let v20_0 = iosmux_core::parse_x86sim_version("0.20.0").unwrap();
        let v20_0_rc1 = iosmux_core::parse_x86sim_version("0.20.0-rc1").unwrap();
        let v20_0_dirty = iosmux_core::parse_x86sim_version("0.20.0-dirty").unwrap();
        let v20_1 = iosmux_core::parse_x86sim_version("0.20.1").unwrap();

        // Legacy `< 0.20.0` (and unknown-legacy `None` / `0.20.0-rc1`) still injects `SIMFB_COPY_THREADS=4`.
        for ver in [None, Some(&v19_1), Some(&v20_0_rc1)] {
            let envs = drv.tuned_env_pairs_for_version(ver);
            assert!(envs.contains(&("SIMFB_MAX_INFLIGHT", "1".into())));
            assert!(envs.contains(&("DARLING_RPC_SPIN", "256".into())));
            assert!(envs.contains(&("SIMFB_SURFACE_LOCK", "0".into())));
            assert!(
                envs.contains(&("SIMFB_COPY_THREADS", "4".into())),
                "expected legacy SIMFB_COPY_THREADS for version {ver:?}"
            );
            assert!(envs.contains(&("X86SIM_IO_BOOT_MAX", "400M".into())));
            assert!(envs.contains(&("X86SIM_IO_TEST_MAX", "400M".into())));
        }

        // `>= 0.20.0` (`#896` single-piece ring copy) omits legacy `SIMFB_COPY_THREADS`.
        for ver in [Some(&v20_0), Some(&v20_0_dirty), Some(&v20_1)] {
            let envs = drv.tuned_env_pairs_for_version(ver);
            assert!(
                !envs.iter().any(|(k, _)| *k == "SIMFB_COPY_THREADS"),
                "SIMFB_COPY_THREADS must be omitted on x86sim {ver:?} (>= 0.20.0 #896)"
            );
            assert!(envs.contains(&("SIMFB_MAX_INFLIGHT", "1".into())));
            assert!(envs.contains(&("X86SIM_IO_BOOT_MAX", "400M".into())));
        }

        let resolved_bin = drv.bin();
        assert_eq!(
            drv.stream_command(None).unwrap(),
            vec![
                resolved_bin.clone(),
                "serve".into(),
                "--listen".into(),
                "127.0.0.1:7380".into()
            ]
        );
        assert_eq!(
            drv.stream_command(Some(8088)).unwrap(),
            vec![
                resolved_bin,
                "serve".into(),
                "--listen".into(),
                "127.0.0.1:8088".into()
            ]
        );
    }

    #[tokio::test]
    async fn secret_type_text_never_leaks_value_on_error() {
        let drv = X86SimDriver::new(test_device_config("false"));
        let err = drv
            .type_text("top-secret-password-999", true)
            .await
            .expect_err("false should fail");
        let msg = err.to_string();
        assert!(!msg.contains("top-secret-password-999"));
        assert!(msg.contains("[REDACTED]"));
    }

    #[test]
    fn classifies_multi_os_x86sim_device_kinds_and_load_limit_env() {
        assert_eq!(
            classify_x86sim_device_kind("watchos-27.2", "Apple Watch Ultra 4"),
            DeviceKind::X86SimWatch
        );
        assert_eq!(
            classify_x86sim_device_kind("xros-27.2", "Apple Vision Pro"),
            DeviceKind::X86SimVision
        );
        assert_eq!(
            classify_x86sim_device_kind("tvos-27.2", "Apple TV 4K"),
            DeviceKind::X86SimTv
        );
        assert_eq!(
            classify_x86sim_device_kind("ios-27.2", "iPhone Duo"),
            DeviceKind::X86SimDuo
        );
        assert_eq!(
            classify_x86sim_device_kind("ios-27.2", "iPhone 17 Pro"),
            DeviceKind::X86Sim
        );

        let mut cfg: DeviceConfig = serde_json::from_value(json!({
            "id": "x86sim-watch",
            "driver": "x86sim",
            "kind": "x86sim_watch",
            "udid": "watch",
            "ignore_load_limit": false
        }))
        .expect("valid DeviceConfig");
        let drv_default = X86SimDriver::new(cfg.clone());
        assert!(
            !drv_default
                .tuned_env_pairs()
                .iter()
                .any(|(k, _)| *k == "X86SIM_MAX_LOAD")
        );

        cfg.ignore_load_limit = true;
        let drv_override = X86SimDriver::new(cfg.clone());
        let v18 = iosmux_core::parse_x86sim_version("0.18.0").unwrap();
        let v19_0 = iosmux_core::parse_x86sim_version("0.19.0").unwrap();
        let v19_1_rc = iosmux_core::parse_x86sim_version("0.19.1-rc1").unwrap();
        let v19_1 = iosmux_core::parse_x86sim_version("0.19.1").unwrap();
        let v20 = iosmux_core::parse_x86sim_version("0.20.0").unwrap();

        assert!(
            drv_override
                .tuned_env_pairs_for_version(Some(&v18))
                .iter()
                .any(|(k, v)| *k == "X86SIM_MAX_LOAD" && v == "0")
        );

        // Auto (None): guard ON for < 0.19.1, 0.19.1-rc1, and unparseable/unknown versions (#843).
        for ver in [None, Some(&v18), Some(&v19_0), Some(&v19_1_rc)] {
            let pairs = drv_override.tuned_env_pairs_for_version(ver);
            assert!(
                pairs
                    .iter()
                    .any(|(k, v)| *k == "X86SIM_A64_JITCACHE_AUTOSAVE" && v == "0"),
                "expected guard ON for version {ver:?}"
            );
            assert!(
                pairs
                    .iter()
                    .any(|(k, v)| *k == "X86SIM_A64_AOT_LIVE" && v == "0"),
                "expected AOT_LIVE guard ON for version {ver:?}"
            );
        }

        // Auto (None): live autosave allowed on >= 0.19.1 (#844 + dynarmic#19 / #851).
        for ver in [Some(&v19_1), Some(&v20)] {
            let pairs = drv_override.tuned_env_pairs_for_version(ver);
            assert!(
                !pairs
                    .iter()
                    .any(|(k, _)| *k == "X86SIM_A64_JITCACHE_AUTOSAVE"
                        || *k == "X86SIM_A64_AOT_LIVE"),
                "expected live autosave allowed for version {ver:?}"
            );
        }

        // Explicit Some(true): always guards, even on >= 0.19.1.
        let mut cfg_force_on = cfg.clone();
        cfg_force_on.disable_shared_jitcache_autosave = Some(true);
        let drv_force_on = X86SimDriver::new(cfg_force_on);
        assert!(
            drv_force_on
                .tuned_env_pairs_for_version(Some(&v19_1))
                .iter()
                .any(|(k, v)| *k == "X86SIM_A64_JITCACHE_AUTOSAVE" && v == "0")
        );
        assert!(
            drv_force_on
                .tuned_env_pairs_for_version(Some(&v20))
                .iter()
                .any(|(k, v)| *k == "X86SIM_A64_AOT_LIVE" && v == "0")
        );

        // Explicit Some(false): always disables guard, even on < 0.19.1 or unknown.
        cfg.disable_shared_jitcache_autosave = Some(false);
        let drv_opt_out = X86SimDriver::new(cfg);
        assert!(
            !drv_opt_out
                .tuned_env_pairs_for_version(Some(&v18))
                .iter()
                .any(|(k, _)| *k == "X86SIM_A64_JITCACHE_AUTOSAVE" || *k == "X86SIM_A64_AOT_LIVE")
        );
        assert!(
            !drv_opt_out
                .tuned_env_pairs_for_version(None)
                .iter()
                .any(|(k, _)| *k == "X86SIM_A64_JITCACHE_AUTOSAVE" || *k == "X86SIM_A64_AOT_LIVE")
        );

        assert!(format_inotify_instance_warning(1024).is_some());
        assert!(format_inotify_instance_warning(4096).is_none());
        assert!(format_inotify_instance_warning(8192).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn auto_detects_installed_x86sim_version_for_jitcache_guard() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "iosmux-x86sim-ver-probe-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let make_fake_x86sim = |name: &str, banner: &str| -> PathBuf {
            let p = root.join(name);
            let script = format!("#!/bin/sh\necho '{}'\n", banner.replace('\'', "'\\''"));
            std::fs::write(&p, script).unwrap();
            let mut perms = std::fs::metadata(&p).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&p, perms).unwrap();
            p
        };

        let cases = [
            (
                "v018",
                "x86Sim 0.18.0 (Darling abc, userns mode)",
                true,
                true,
            ),
            (
                "v0190",
                "x86Sim 0.19.0 (Darling abc, userns mode)",
                true,
                true,
            ),
            (
                "v0191rc1",
                "x86Sim 0.19.1-rc1 (Darling abc, userns mode)",
                true,
                true,
            ),
            (
                "v0191",
                "x86Sim 0.19.1 (Darling abc, userns mode)",
                false,
                true,
            ),
            (
                "v0200",
                "x86Sim 0.20.0 (Darling abc, userns mode)",
                false,
                false,
            ),
            ("garbage", "x86Sim unknown-dev-build", true, true),
        ];

        for (name, banner, expect_guard, expect_copy_threads) in cases {
            let bin = make_fake_x86sim(name, banner);
            let cfg: DeviceConfig = serde_json::from_value(json!({
                "id": format!("x86-{name}"),
                "driver": "x86sim",
                "kind": "x86sim",
                "udid": "phone",
                "binary": bin.to_string_lossy(),
            }))
            .unwrap();
            let drv = X86SimDriver::new(cfg);
            let pairs = drv.tuned_env_pairs();
            assert_eq!(
                pairs
                    .iter()
                    .any(|(k, v)| *k == "X86SIM_A64_JITCACHE_AUTOSAVE" && v == "0"),
                expect_guard,
                "JITCACHE_AUTOSAVE mismatch for {name} ({banner})"
            );
            assert_eq!(
                pairs
                    .iter()
                    .any(|(k, v)| *k == "X86SIM_A64_AOT_LIVE" && v == "0"),
                expect_guard,
                "AOT_LIVE mismatch for {name} ({banner})"
            );
            assert_eq!(
                pairs.iter().any(|(k, _)| *k == "SIMFB_COPY_THREADS"),
                expect_copy_threads,
                "SIMFB_COPY_THREADS mismatch for {name} ({banner})"
            );
        }

        // Verify explicit override wins over probed version in end-to-end driver.
        let bin_191 = root.join("v0191");
        let cfg_force_true: DeviceConfig = serde_json::from_value(json!({
            "id": "x86-force-true",
            "driver": "x86sim",
            "kind": "x86sim",
            "udid": "phone",
            "binary": bin_191.to_string_lossy(),
            "disable_shared_jitcache_autosave": true,
        }))
        .unwrap();
        assert!(
            X86SimDriver::new(cfg_force_true)
                .tuned_env_pairs()
                .iter()
                .any(|(k, v)| *k == "X86SIM_A64_JITCACHE_AUTOSAVE" && v == "0")
        );

        let bin_180 = root.join("v018");
        let cfg_force_false: DeviceConfig = serde_json::from_value(json!({
            "id": "x86-force-false",
            "driver": "x86sim",
            "kind": "x86sim",
            "udid": "phone",
            "binary": bin_180.to_string_lossy(),
            "disable_shared_jitcache_autosave": false,
        }))
        .unwrap();
        assert!(
            !X86SimDriver::new(cfg_force_false)
                .tuned_env_pairs()
                .iter()
                .any(|(k, _)| *k == "X86SIM_A64_JITCACHE_AUTOSAVE" || *k == "X86SIM_A64_AOT_LIVE")
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn health_check_surfaces_resolved_binary_without_overriding_mock_script() {
        use std::os::unix::fs::PermissionsExt;

        let dir =
            std::env::temp_dir().join(format!("iosmux-x86sim-health-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mock = dir.join("mock-x86sim.sh");
        std::fs::write(
            &mock,
            r#"#!/bin/sh
if [ "$1" = "check" ]; then
  printf '{"ready":true,"phones":[{"name":"unit-test-phone-nonexistent","model":"iPhone 17 Pro","os":"iOS 27.2","state":"booted"}]}\n'
  exit 0
fi
if [ "$1" = "limits" ]; then
  printf '{"can_boot":true,"usage":{"devices":1,"mem_available_mb":32000}}\n'
  exit 0
fi
exit 0
"#,
        )
        .unwrap();
        let mut perms = std::fs::metadata(&mock).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&mock, perms).unwrap();

        let mock_str = mock.to_string_lossy().into_owned();
        let mut cfg = test_device_config(&mock_str);
        cfg.udid = Some("unit-test-phone-nonexistent".into());
        let drv = X86SimDriver::new(cfg);

        assert_eq!(drv.bin(), mock_str);
        let rep = drv
            .health_check()
            .await
            .expect("health_check should succeed");
        assert_eq!(rep.status, HealthStatus::Ready);
        assert!(
            rep.details
                .iter()
                .any(|d| d == &format!("binary={mock_str}")),
            "expected binary detail in {:?}",
            rep.details
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn health_check_uses_embedded_limits_and_coalesces_concurrent_check_calls() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "iosmux-x86sim-coalesce-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let counter_path = dir.join("check-count");
        let limits_marker = dir.join("limits-called");
        let mock = dir.join("mock-x86sim-coalesce.sh");
        std::fs::write(
            &mock,
            format!(
                r#"#!/bin/sh
if [ "$1" = "check" ]; then
  printf 'x\n' >> '{counter}'
  sleep 0.1
  printf '{{"ready":true,"phones":[{{"name":"phone-a","model":"iPhone 17 Pro","os":"iOS 27.2","state":"booted"}},{{"name":"phone-b","model":"Apple Watch","os":"watchOS 27.2","state":"off"}}],"limits":{{"can_boot":true,"usage":{{"devices":1,"mem_available_mb":32000}},"limits":{{"device_swap":true,"device_swap_why":"auto: zram only"}}}}}}\n'
  exit 0
fi
if [ "$1" = "limits" ]; then
  printf 'called\n' >> '{limits}'
  exit 1
fi
exit 0
"#,
                counter = counter_path.display(),
                limits = limits_marker.display(),
            ),
        )
        .unwrap();
        let mut perms = std::fs::metadata(&mock).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&mock, perms).unwrap();

        let mock_str = mock.to_string_lossy().into_owned();
        let mut cfg_a = test_device_config(&mock_str);
        cfg_a.id = "x86sim-a".into();
        cfg_a.udid = Some("phone-a".into());
        let mut cfg_b = test_device_config(&mock_str);
        cfg_b.id = "x86sim-b".into();
        cfg_b.udid = Some("phone-b".into());

        let drv_a = X86SimDriver::new(cfg_a);
        let drv_b = X86SimDriver::new(cfg_b);

        let (rep_a, rep_b) = tokio::join!(drv_a.health_check(), drv_b.health_check());
        let rep_a = rep_a.expect("drv_a health_check should succeed");
        let rep_b = rep_b.expect("drv_b health_check should succeed");

        assert_eq!(rep_a.status, HealthStatus::Ready);
        assert_eq!(rep_b.status, HealthStatus::Parked);
        assert!(
            rep_a
                .details
                .iter()
                .any(|d| d.contains("host_density=devices=1, mem_available_mb=32000")),
            "expected embedded limits in {:?}",
            rep_a.details
        );
        assert!(
            rep_b
                .details
                .iter()
                .any(|d| d.contains("host_density=devices=1, mem_available_mb=32000")),
            "expected embedded limits in {:?}",
            rep_b.details
        );
        let invocations = std::fs::read_to_string(&counter_path)
            .unwrap_or_default()
            .lines()
            .count();
        assert_eq!(
            invocations, 1,
            "concurrent health checks on the same x86sim binary should coalesce to 1 check call"
        );
        assert!(
            !limits_marker.exists(),
            "x86sim limits --json should not be spawned when check embeds limits"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn raw_launcher_upgrade_auto_refreshes_cached_binary_and_version() {
        use std::os::unix::fs::PermissionsExt;

        let dir =
            std::env::temp_dir().join(format!("iosmux-x86sim-upgrade-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let data_home = dir.join("share");
        let v1_dir = data_home.join("x86sim/app/0.19.1/tools/launcher/target/release");
        std::fs::create_dir_all(&v1_dir).unwrap();
        let v1_bin = v1_dir.join("x86sim");
        let write_launcher = |path: &Path, ver: &str| {
            std::fs::write(
                path,
                format!(
                    r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "x86sim {ver}"
  exit 0
fi
if [ "$1" = "check" ]; then
  printf '{{"ready":true,"phones":[{{"name":"upgrade-phone","model":"iPhone 17 Pro","os":"iOS 27.2","state":"booted"}}],"limits":{{"can_boot":true,"usage":{{"devices":1,"mem_available_mb":32000}}}}}}\n'
  exit 0
fi
exit 0
"#
                ),
            )
            .unwrap();
            let mut perms = std::fs::metadata(path).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(path, perms).unwrap();
        };
        write_launcher(&v1_bin, "0.19.1");

        let mut cfg = test_device_config("x86sim");
        cfg.udid = Some("upgrade-phone".into());
        let drv = X86SimDriver::new(cfg).with_data_home_override(data_home.clone());

        assert_eq!(drv.bin(), v1_bin.to_string_lossy());
        assert_eq!(
            drv.detected_version().map(|v| v.to_string()).as_deref(),
            Some("0.19.1")
        );
        let rep1 = drv.health_check().await.expect("v1 health_check");
        assert_eq!(rep1.status, HealthStatus::Ready);

        // Simulate in-place `x86sim` auto-upgrade: old 0.19.1 raw launcher removed, 0.20.0 installed.
        std::fs::remove_dir_all(data_home.join("x86sim/app/0.19.1")).unwrap();
        let v2_dir = data_home.join("x86sim/app/0.20.0/tools/launcher/target/release");
        std::fs::create_dir_all(&v2_dir).unwrap();
        let v2_bin = v2_dir.join("x86sim");
        write_launcher(&v2_bin, "0.20.0");

        assert_eq!(drv.bin(), v2_bin.to_string_lossy());
        assert_eq!(
            drv.detected_version().map(|v| v.to_string()).as_deref(),
            Some("0.20.0")
        );
        let rep2 = drv.health_check().await.expect("v2 health_check");
        assert_eq!(rep2.status, HealthStatus::Ready);
        assert!(
            rep2.details.iter().any(|d| d.contains("0.20.0")),
            "expected upgraded 0.20.0 details in {:?}",
            rep2.details
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn v020_device_list_health_check_retail_guard_and_record_video_vfr_fields() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "iosmux-x86sim-v020-hygiene-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mock = dir.join("mock-x86sim-v020.sh");
        std::fs::write(
            &mock,
            r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  printf 'x86Sim 0.20.1 (Darling abc, userns mode)\n'
  exit 0
fi
if [ "$1" = "device" ] && [ "$2" = "list" ]; then
  printf '{"devices":[{"name":"sim-main","model":"iPhone 17 Pro","os":"iOS 27.3","state":"booted"},{"name":"retail-ios","kind":"retail","model":"iPhone 17 Pro","os":"iOS 27.2.1","state":"booted"}]}\n'
  exit 0
fi
if [ "$1" = "check" ]; then
  printf '{"ready":true,"phones":[{"name":"retail-ios","kind":"retail","model":"iPhone 17 Pro","os":"iOS 27.2.1","state":"booted"}]}\n'
  exit 0
fi
if [ "$1" = "record" ]; then
  printf '{"ok":true,"path":"/tmp/vfr.mp4","duration_secs":3.2,"frames":180,"lost_frames":1}\n'
  exit 0
fi
exit 0
"#,
        )
        .unwrap();
        let mut perms = std::fs::metadata(&mock).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&mock, perms).unwrap();

        let mock_str = mock.to_string_lossy().into_owned();
        let mut cfg = test_device_config(&mock_str);
        cfg.udid = Some("retail-ios".into());
        let drv = X86SimDriver::new(cfg);

        // 1. SIMFB_COPY_THREADS omitted on v0.20.1
        assert!(
            !drv.tuned_env_pairs()
                .iter()
                .any(|(k, _)| *k == "SIMFB_COPY_THREADS")
        );

        // 2. device_list tags retail device vs simulator cleanly
        let list = drv.device_list().await.unwrap();
        let devs = list["devices"].as_array().unwrap();
        assert_eq!(devs[0]["is_retail"], false);
        assert_eq!(devs[0]["iosmux_kind"], "x86sim");
        assert_eq!(devs[1]["kind"], "retail");
        assert_eq!(devs[1]["is_retail"], true);
        assert_eq!(devs[1]["supports_simctl"], false);
        assert_eq!(devs[1]["supports_ax"], false);
        assert!(devs[1]["iosmux_kind"].is_null());

        // 3. health_check surfaces Degraded warning for retail device
        let health = drv.health_check().await.unwrap();
        assert_eq!(health.status, HealthStatus::Degraded);
        assert!(health.summary.contains("retail mode: no simctl/AX"));
        assert!(
            health
                .details
                .iter()
                .any(|d| d.contains("device_mode=retail"))
        );

        // 4. record_video safely accepts v0.20.1+ `#911` `frames` & `lost_frames`
        let rec = drv.record_video(&RecordAction::Stop).await.unwrap();
        assert_eq!(rec["ok"], true);
        assert_eq!(rec["frames"], 180);
        assert_eq!(rec["lost_frames"], 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn classifies_parked_x86sim_cli_errors_as_phase_violation() {
        for sample in [
            "fb2png: ring: No such file or directory (os error 2)",
            "x86sim: bench-ocr is off (start it: sim_start); its last boot said: ...",
            "simtouch: cannot connect to /home/u/.local/share/x86sim/var/device-a64-bench-ocr/data/simhid.sock (is the device running?): Connection refused (os error 111)",
        ] {
            let err = classify_x86sim_parked_error(
                "x86sim-local",
                Some("bench-ocr"),
                IosmuxError::CommandFailed {
                    cmd: "x86sim --phone bench-ocr screenshot /tmp/a.png".into(),
                    stderr: sample.into(),
                },
            );
            match err {
                IosmuxError::PhaseViolation { host, detail } => {
                    assert_eq!(host, "x86sim-local");
                    assert!(
                        detail.contains("DEVICE_PARKED"),
                        "expected DEVICE_PARKED tag for `{sample}`, got: {detail}"
                    );
                }
                other => panic!("expected PhaseViolation for `{sample}`, got: {other:?}"),
            }
        }

        // Unrelated command failures must remain CommandFailed (not false-positive parked).
        let other_err = classify_x86sim_parked_error(
            "x86sim-local",
            Some("bench-ocr"),
            IosmuxError::CommandFailed {
                cmd: "x86sim --phone bench-ocr launch com.example.bad".into(),
                stderr: "unknown option --bad-flag".into(),
            },
        );
        assert!(matches!(other_err, IosmuxError::CommandFailed { .. }));
    }

    #[tokio::test]
    async fn screenshot_rgb_and_png_fail_fast_with_device_parked_when_ring_missing() {
        let mut cfg = test_device_config("x86sim");
        cfg.udid = Some("nonexistent-parked-phone-999999".into());
        let drv = X86SimDriver::new(cfg);

        let err_rgb = drv
            .screenshot_rgb()
            .await
            .expect_err("missing SIMFB ring on standard x86sim must fast-fail as DEVICE_PARKED");
        assert!(matches!(
            err_rgb,
            IosmuxError::PhaseViolation { ref host, ref detail }
                if host == "x86sim-local" && detail.contains("DEVICE_PARKED")
        ));

        let out_png = std::env::temp_dir().join(format!(
            "iosmux-x86sim-parked-fastfail-{}.png",
            std::process::id()
        ));
        let err_png = drv
            .screenshot(&out_png)
            .await
            .expect_err("screenshot() must also fast-fail without spawning x86sim/fb2png");
        assert!(matches!(
            err_png,
            IosmuxError::PhaseViolation { ref host, ref detail }
                if host == "x86sim-local" && detail.contains("DEVICE_PARKED")
        ));
        assert!(!out_png.exists());

        // Custom mock scripts keep CLI fallback (`Ok(None)` from `screenshot_rgb`).
        let mut mock_cfg = test_device_config("/bin/false");
        mock_cfg.udid = Some("nonexistent-parked-phone-999999".into());
        let mock_drv = X86SimDriver::new(mock_cfg);
        assert!(mock_drv.screenshot_rgb().await.unwrap().is_none());
    }

    #[test]
    fn extract_phone_runtime_json_parses_pid_and_uptime_without_proc_io() {
        let payload = json!({
            "phones": [{
                "name": "bench-ocr",
                "state": "Booted",
                "uptime_secs": 4242
            }],
            "limits": {
                "usage": {
                    "running": [{ "name": "bench-ocr", "pid": 12345 }]
                }
            }
        });
        let parsed = extract_phone_runtime_json(&payload, Some("bench-ocr")).unwrap();
        assert_eq!(parsed, ("booted".to_string(), Some(12345), Some(4242)));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn detected_version_async_caches_probe_across_calls() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "iosmux-x86sim-ver-async-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let counter = dir.join("count");
        let mock = dir.join("mock-x86sim");
        let script = format!(
            "#!/bin/sh\necho x >> \"{}\"\necho \"x86sim 0.20.1\"\n",
            counter.display()
        );
        std::fs::write(&mock, script).unwrap();
        let mut perms = std::fs::metadata(&mock).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&mock, perms).unwrap();

        let drv = X86SimDriver::new(test_device_config(&mock.to_string_lossy()));
        let bin = drv.bin();
        let v1 = drv.detected_version_async(&bin).await.unwrap();
        let v2 = drv.detected_version_async(&bin).await.unwrap();
        assert_eq!(v1, v2);
        assert_eq!((v1.major, v1.minor, v1.patch), (0, 20, 1));
        let lines = std::fs::read_to_string(&counter).unwrap().lines().count();
        assert_eq!(lines, 1, "version probe must be cached after first call");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn set_condition_propagates_mock_clear_errors_and_drops_http_and_https() {
        use std::os::unix::fs::PermissionsExt;

        let dir =
            std::env::temp_dir().join(format!("iosmux-x86sim-cond-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // 1. Reset must propagate MockClear failure instead of swallowing with `let _ =`.
        let fail_bin = dir.join("mock-fail-clear");
        std::fs::write(
            &fail_bin,
            "#!/bin/sh\necho 'mock clear failed' >&2\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&fail_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let drv_fail = X86SimDriver::new(test_device_config(&fail_bin.to_string_lossy()));
        let err = drv_fail
            .set_condition(iosmux_core::DeviceCondition::Reset)
            .await
            .expect_err("Reset must propagate MockClear failure");
        assert!(err.to_string().contains("mock clear failed"));

        // 2. NetworkLoss100 must install drop rules for BOTH https://* and http://*.
        let log_path = dir.join("net.log");
        let ok_bin = dir.join("mock-ok-net");
        std::fs::write(
            &ok_bin,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\necho '{{\"ok\":true}}'\n",
                log_path.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&ok_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let drv_ok = X86SimDriver::new(test_device_config(&ok_bin.to_string_lossy()));
        drv_ok
            .set_condition(iosmux_core::DeviceCondition::NetworkLoss100)
            .await
            .expect("NetworkLoss100 succeeds");
        let recorded = std::fs::read_to_string(&log_path).unwrap();
        assert!(recorded.contains("https://*"), "must drop https://*");
        assert!(recorded.contains("http://*"), "must drop http://*");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn type_text_only_falls_back_on_unknown_stdin_flag_and_blocks_leading_dash() {
        use std::os::unix::fs::PermissionsExt;

        let dir =
            std::env::temp_dir().join(format!("iosmux-x86sim-type-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // 1. Runtime failure on `type --stdin` MUST NOT trigger positional retry!
        let rt_log = dir.join("rt.log");
        let rt_bin = dir.join("mock-rt-fail");
        std::fs::write(
            &rt_bin,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\necho 'HID injection timed out' >&2\nexit 1\n",
                rt_log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&rt_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let drv_rt = X86SimDriver::new(test_device_config(&rt_bin.to_string_lossy()));
        drv_rt
            .type_text("hello", false)
            .await
            .expect_err("runtime error must fail closed without positional retry");
        let rt_recorded = std::fs::read_to_string(&rt_log).unwrap();
        let type_calls: Vec<&str> = rt_recorded
            .lines()
            .filter(|line| line.contains("type"))
            .collect();
        assert_eq!(
            type_calls.len(),
            1,
            "runtime failure must not retry positionally; calls={type_calls:?}"
        );
        assert!(
            !rt_recorded.contains("hello"),
            "positional `type hello` must never be invoked on runtime failure"
        );

        // 2. Explicit unknown `--stdin` flag falls back for safe text, but rejects `-flag` injection.
        let legacy_log = dir.join("legacy.log");
        let legacy_bin = dir.join("mock-legacy");
        std::fs::write(
            &legacy_bin,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\nfor a in \"$@\"; do\n  if [ \"$a\" = \"--stdin\" ]; then\n    echo 'error: unrecognized option --stdin' >&2\n    exit 2\n  fi\ndone\nexit 0\n",
                legacy_log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&legacy_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let drv_legacy = X86SimDriver::new(test_device_config(&legacy_bin.to_string_lossy()));
        drv_legacy
            .type_text("hello", false)
            .await
            .expect("safe text falls back when --stdin is unknown");
        let dash_err = drv_legacy
            .type_text("--evil-flag", false)
            .await
            .expect_err("leading dash text must be refused on positional fallback");
        assert!(dash_err.to_string().contains("flag injection"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn health_check_cache_hits_within_ttl_and_invalidates_on_lifecycle_mutations() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "iosmux-x86sim-cache-inv-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let state_file = dir.join("state");
        let counter_file = dir.join("check-count");
        std::fs::write(&state_file, "booted").unwrap();
        let mock = dir.join("mock-x86sim-inv.sh");
        std::fs::write(
            &mock,
            format!(
                r#"#!/bin/sh
STATE_FILE='{state}'
COUNTER_FILE='{counter}'
if [ "$1" = "check" ]; then
  printf 'x\n' >> "$COUNTER_FILE"
  st=$(cat "$STATE_FILE")
  printf '{{"ready":true,"phones":[{{"name":"inv-phone","model":"iPhone 17 Pro","os":"iOS 27.2","state":"%s"}}],"limits":{{"can_boot":true,"usage":{{"devices":1,"mem_available_mb":32000}}}}}}\n' "$st"
  exit 0
fi
if [ "$1" = "pause" ]; then
  printf 'paused' > "$STATE_FILE"
  exit 0
fi
if [ "$1" = "stop" ]; then
  printf 'off' > "$STATE_FILE"
  exit 0
fi
if [ "$1" = "resume" ]; then
  printf 'booted' > "$STATE_FILE"
  exit 0
fi
exit 0
"#,
                state = state_file.display(),
                counter = counter_file.display(),
            ),
        )
        .unwrap();
        std::fs::set_permissions(&mock, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mock_str = mock.to_string_lossy().into_owned();
        let mut cfg = test_device_config(&mock_str);
        cfg.id = "x86sim-inv".into();
        cfg.udid = Some("inv-phone".into());
        cfg.park_mode = X86SimParkMode::Pause;
        let drv = X86SimDriver::new(cfg);

        // First check populates cache; second consecutive check hits TTL cache without re-spawning.
        assert_eq!(
            drv.health_check().await.unwrap().status,
            HealthStatus::Ready
        );
        assert_eq!(
            drv.health_check().await.unwrap().status,
            HealthStatus::Ready
        );
        let checks = || {
            std::fs::read_to_string(&counter_file)
                .unwrap_or_default()
                .lines()
                .count()
        };
        assert_eq!(
            checks(),
            1,
            "consecutive health_check within TTL should hit cache"
        );

        // `park()` mutates state -> must invalidate check cache immediately.
        drv.park().await.unwrap();
        assert_eq!(
            drv.health_check().await.unwrap().status,
            HealthStatus::Parked,
            "health_check after park() must observe fresh parked state"
        );
        assert_eq!(checks(), 2, "park() must invalidate cached check result");

        // `force_stop()` mutates state -> must invalidate check cache immediately.
        drv.force_stop().await.unwrap();
        assert_eq!(
            drv.health_check().await.unwrap().status,
            HealthStatus::Parked
        );
        assert_eq!(
            checks(),
            3,
            "force_stop() must invalidate cached check result"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
