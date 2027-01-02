use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::Utc;
pub(crate) use iosmux_core::shell_escape;
use iosmux_core::{
    A11ySettings, AppArtifact, Appearance, AxSnapshot, AxSource, BiometricAction, BiometricKind,
    DaemonLogDiagnosis, DeviceConfig, DeviceKind, DriverCapabilities, DynamicTypeSize, FrameMeta,
    HardwareAction, HealthReport, HealthStatus, HostConfig, HostPhaseManager, HostTransport,
    InstalledApp, IosDriver, IosmuxError, KeyAction, LaunchOptions, LocationSpec,
    MACOS_DYLD_CACHE_FILES_PROBE_SHELL, MACOS_MEMORY_PROBE_SHELL, POSIX_DISK_PROBE_SHELL,
    PrivacyAction, RecordAction, RecoverResult, ResolvedTapTarget, Result, RgbFrame, ScrollDir,
    SettleResult, SimBackend, SimslimMode, StatusBarSpec, TapTarget, diagnose_disabled_daemon_logs,
    evaluate_disk_gate, evaluate_memory_gate, is_ssh_mux_error_stderr, parse_df_disk_probe,
    parse_macos_memory_probe, reset_ssh_control_master, scrub_secret_in_error, validate_ssh_host,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::Mutex;

mod ax;
mod backend;
mod commands;
pub mod ephemeral;

pub use backend::{
    BAGUETTE_DEFAULT_VIEWPORT_H, BAGUETTE_DEFAULT_VIEWPORT_W, BaguetteInputCommand,
    build_baguette_input_pipe_args, format_baguette_ndjson_batch, format_baguette_ndjson_command,
    parse_baguette_ndjson_response, parse_baguette_result,
};
#[cfg(test)]
pub(crate) use commands::clamp_host_shell_timeout_secs;
pub(crate) use commands::unique_nanos;
pub use commands::{
    DEFAULT_BUILD_SHELL_TIMEOUT_SECS, DEFAULT_HOST_SHELL_TIMEOUT_SECS,
    DEFAULT_PREPARE_SHELL_TIMEOUT_SECS, DEFAULT_SIMSLIM_BOOT_TIMEOUT_SECS,
    DEFAULT_XCTEST_SHELL_TIMEOUT_SECS, build_clear_app_data_cmd, build_set_locale_cmd,
    build_sim_hardware_notify_cmd, parse_sim_container_remote_path, parse_sim_json_tolerant,
    run_host_shell_with, run_host_shell_with_timeout_secs, shutdown_all_simulators,
    validate_simslim_profile,
};
pub use ephemeral::{
    EphemeralCheckoutSpec, EphemeralGcReport, EphemeralSimPool, EphemeralSimRecord,
    EphemeralSimRegistry, EphemeralSlotState, HOST_MEMORY_PROBE_SHELL, HostSimctlRunner,
    SimctlRunner, build_ephemeral_clone_cmd, parse_host_memory_probe,
};

use ax::{
    default_point_size_for_kind, extract_root_app_label, parse_sim_ax_unfinalized,
    parse_sim_ax_value_unfinalized, well_known_apple_bundle_id,
};
use backend::{
    AxeServeChild, UiOp, build_axe_serve_line, build_backend_command, clamp_scroll_ratio,
    enrich_baguette_command_error, is_missing_backend_error, is_prebound_wrapper,
    is_synthesized_ref, parse_auto_backend_probe, parse_axe_serve_envelope_value,
};
use commands::{
    HEALTH_CHECK_SHELL_TIMEOUT_SECS, HEALTH_CHECK_SSH_CONNECT_TIMEOUT_SECS,
    SCREENSHOT_SHELL_TIMEOUT_SECS, append_daemon_diagnosis_to_error, build_a11y_settings_cmd,
    build_biometric_cmd, build_crashes_cmd, build_defaults_delete_cmd, build_defaults_read_cmd,
    build_defaults_write_cmd, build_launch_cmd, build_location_cmd, build_logs_script,
    build_prepare_boot_and_slim_script, build_privacy_cmd, build_sim_file_pull_local_cmd,
    build_sim_file_pull_ssh_cmd, build_sim_file_push_local_cmd, build_sim_file_push_ssh_script,
    build_sim_record_video_start_cmd, build_sim_record_video_status_cmd,
    build_sim_record_video_stop_cmd, build_ssh_args, build_status_bar_cmd, ensure_ssh_control_dir,
    parse_launchctl_app_state, parse_listapps_json, parse_sim_health_probe,
    run_command_with_stdin_timeout, run_command_with_timeout, run_host_shell_bytes_with_timeout,
    run_host_shell_with_ssh_timeout, run_host_shell_with_timeout,
};

const MIN_CMD_TIMEOUT_SECS: u64 = 15;
const WAIT_STILL_POLL_MS: u64 = 300;
const WAIT_STILL_REQUIRED_STABLE_POLLS: usize = 2;
const AX_TRANSIENT_RETRY_FIRST_MS: u64 = 250;
const AX_TRANSIENT_RETRY_SECOND_MS: u64 = 350;
const APP_LABEL_CACHE_TTL_SECS: u64 = 30;
/// Short negative cache TTL when `xcrun simctl listapps` fails so repeated AX snapshots
/// don't storm the SSH/host bridge on every poll while still recovering promptly.
const APP_LABEL_CACHE_ERR_TTL_SECS: u64 = 5;
const REMOTE_PATH_PREFIX: &str =
    "export PATH=\"$HOME/.local/bin:$HOME/go/bin:/opt/homebrew/bin:/usr/local/bin:$PATH\"; ";
const MAX_AXE_SERVE_STDERR_BYTES: usize = 4096;
const SIM_HOST_HEALTH_CACHE_TTL: Duration = Duration::from_secs(3);
/// Short negative cache TTL for failed/timed-out host health probes so sibling
/// simulators on the same host share a failure immediately instead of cascading
/// `N * 12s` SSH timeouts, while still auto-recovering cleanly after 2 seconds.
const SIM_HOST_HEALTH_ERR_CACHE_TTL: Duration = Duration::from_secs(2);
/// Long TTL for static/slow-changing macOS host metadata (`simslim --version`,
/// `sysctl -n hw.memsize`, and the 18-glob `dyld_shared_cache` probe) when healthy.
const SIM_HOST_STATIC_HEALTH_CACHE_TTL: Duration = Duration::from_secs(300);
/// Shorter TTL when any static host check was missing/degraded so newly installed
/// tools or warmed caches surface quickly without waiting 5 minutes.
const SIM_HOST_STATIC_HEALTH_DEGRADED_TTL: Duration = Duration::from_secs(30);
/// Idle TTL for persistent `axe serve` pipes (aligned with SSH `ControlPersist=120s`),
/// preventing idle local `ssh` and remote `axe serve` daemons on `macbox` from leaking.
const DEFAULT_AXE_SERVE_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const AXE_SERVE_SHUTDOWN_GRACE: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SimHostHealthCacheKey {
    transport: &'static str,
    target: String,
}

#[derive(Debug, Clone)]
enum CachedSimHostProbeError {
    Timeout { cmd: String, timeout_secs: u64 },
    CommandFailed { cmd: String, stderr: String },
    Other(String),
}

impl CachedSimHostProbeError {
    fn from_error(err: &IosmuxError) -> Self {
        match err {
            IosmuxError::Timeout { cmd, timeout_secs } => Self::Timeout {
                cmd: cmd.clone(),
                timeout_secs: *timeout_secs,
            },
            IosmuxError::CommandFailed { cmd, stderr } => Self::CommandFailed {
                cmd: cmd.clone(),
                stderr: stderr.clone(),
            },
            other => Self::Other(other.to_string()),
        }
    }

    fn to_error(&self) -> IosmuxError {
        match self {
            Self::Timeout { cmd, timeout_secs } => IosmuxError::Timeout {
                cmd: cmd.clone(),
                timeout_secs: *timeout_secs,
            },
            Self::CommandFailed { cmd, stderr } => IosmuxError::CommandFailed {
                cmd: cmd.clone(),
                stderr: stderr.clone(),
            },
            Self::Other(msg) => IosmuxError::CommandFailed {
                cmd: "simctl health probe".into(),
                stderr: msg.clone(),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CachedSimHostStaticMeta {
    simslim_line: String,
    hw_memsize_line: Option<String>,
    dyld_section: String,
}

impl CachedSimHostStaticMeta {
    fn is_complete_healthy(&self) -> bool {
        !self.simslim_line.is_empty()
            && self.simslim_line != "simslim:missing"
            && self.hw_memsize_line.is_some()
            && self.dyld_section.contains("DYLD_CACHE_FILES=present")
    }

    fn effective_ttl(&self, healthy_ttl: Duration, degraded_ttl: Duration) -> Duration {
        if self.is_complete_healthy() {
            healthy_ttl
        } else {
            degraded_ttl
        }
    }
}

#[derive(Default)]
struct SimHostHealthCacheState {
    recent: Option<(
        Instant,
        std::result::Result<String, CachedSimHostProbeError>,
    )>,
    static_meta: Option<(Instant, CachedSimHostStaticMeta)>,
}

type SimHostHealthCacheEntry = Arc<Mutex<SimHostHealthCacheState>>;

fn build_sim_health_full_probe() -> String {
    format!(
        "{REMOTE_PATH_PREFIX}xcrun simctl list devices || true; echo '---IOSMUX_SEP---'; \
         (which simslim >/dev/null 2>&1 && simslim --version 2>/dev/null || echo 'simslim:missing'); echo '---IOSMUX_SEP---'; \
         {disk_probe}; echo '---IOSMUX_SEP---'; \
         {mem_probe}; echo '---IOSMUX_SEP---'; \
         {dyld_probe}",
        disk_probe = POSIX_DISK_PROBE_SHELL,
        mem_probe = MACOS_MEMORY_PROBE_SHELL,
        dyld_probe = MACOS_DYLD_CACHE_FILES_PROBE_SHELL,
    )
}

fn build_sim_health_dynamic_probe() -> String {
    format!(
        "{REMOTE_PATH_PREFIX}xcrun simctl list devices || true; echo '---IOSMUX_SEP---'; \
         {disk_probe}; echo '---IOSMUX_SEP---'; \
         vm_stat 2>/dev/null || true",
        disk_probe = POSIX_DISK_PROBE_SHELL,
    )
}

fn extract_sim_host_static_meta(full_probe_output: &str) -> Option<CachedSimHostStaticMeta> {
    let mut parts = full_probe_output.split("---IOSMUX_SEP---");
    let _dev_section = parts.next()?;
    let simslim_line = parts.next()?.trim().to_string();
    let _disk_line = parts.next()?;
    let mem_section = parts.next()?;
    let dyld_section = parts.next()?.trim().to_string();
    let hw_memsize_line = mem_section
        .lines()
        .map(str::trim)
        .find(|line| {
            !line.is_empty()
                && line.chars().all(|c| c.is_ascii_digit())
                && line
                    .parse::<u64>()
                    .is_ok_and(|bytes| bytes >= 64 * 1024 * 1024)
        })
        .map(ToOwned::to_owned);
    Some(CachedSimHostStaticMeta {
        simslim_line,
        hw_memsize_line,
        dyld_section,
    })
}

fn reassemble_sim_health_probe(
    dynamic_output: &str,
    static_meta: &CachedSimHostStaticMeta,
) -> String {
    let mut parts = dynamic_output.split("---IOSMUX_SEP---");
    let dev_section = parts.next().map(str::trim).unwrap_or("");
    let disk_line = parts.next().map(str::trim).unwrap_or("");
    let vm_stat_section = parts.next().map(str::trim).unwrap_or("");
    let mem_section = match static_meta.hw_memsize_line.as_deref() {
        Some(memsize) if !vm_stat_section.is_empty() => format!("{memsize}\n{vm_stat_section}"),
        Some(memsize) => memsize.to_string(),
        None => vm_stat_section.to_string(),
    };
    format!(
        "{dev_section}\n---IOSMUX_SEP---\n{simslim}\n---IOSMUX_SEP---\n{disk_line}\n---IOSMUX_SEP---\n{mem_section}\n---IOSMUX_SEP---\n{dyld}\n",
        simslim = static_meta.simslim_line,
        dyld = static_meta.dyld_section,
    )
}

fn sim_host_health_cache_key(host: &HostConfig) -> SimHostHealthCacheKey {
    match host.transport {
        HostTransport::Local => SimHostHealthCacheKey {
            transport: "local",
            target: String::new(),
        },
        HostTransport::Ssh => SimHostHealthCacheKey {
            transport: "ssh",
            target: host.ssh_target.as_deref().unwrap_or("").trim().to_string(),
        },
    }
}

fn sim_host_health_cache_slot(key: SimHostHealthCacheKey) -> SimHostHealthCacheEntry {
    static CACHE: OnceLock<StdMutex<HashMap<SimHostHealthCacheKey, SimHostHealthCacheEntry>>> =
        OnceLock::new();
    let map = CACHE.get_or_init(|| StdMutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    Arc::clone(
        guard
            .entry(key)
            .or_insert_with(|| Arc::new(Mutex::new(SimHostHealthCacheState::default()))),
    )
}

async fn invalidate_sim_host_health_cache(host: &HostConfig) {
    let slot = sim_host_health_cache_slot(sim_host_health_cache_key(host));
    let mut guard = slot.lock().await;
    guard.recent = None;
}

#[cfg(test)]
async fn run_sim_host_health_probe_coalesced<F, Fut>(
    slot: &SimHostHealthCacheEntry,
    ttl: Duration,
    err_ttl: Duration,
    probe_fn: F,
) -> Result<String>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<String>>,
{
    let mut guard = slot.lock().await;
    if let Some((ts, ref cached)) = guard.recent {
        let elapsed = ts.elapsed();
        match cached {
            Ok(val) if elapsed < ttl => return Ok(val.clone()),
            Err(err) if !err_ttl.is_zero() && elapsed < err_ttl => return Err(err.to_error()),
            _ => {}
        }
    }
    match probe_fn().await {
        Ok(out) => {
            guard.recent = Some((Instant::now(), Ok(out.clone())));
            Ok(out)
        }
        Err(err) => {
            if !err_ttl.is_zero() {
                guard.recent = Some((
                    Instant::now(),
                    Err(CachedSimHostProbeError::from_error(&err)),
                ));
            } else {
                guard.recent = None;
            }
            Err(err)
        }
    }
}

async fn run_sim_host_health_probe_split_coalesced<F, Fut>(
    slot: &SimHostHealthCacheEntry,
    ttl: Duration,
    err_ttl: Duration,
    static_healthy_ttl: Duration,
    static_degraded_ttl: Duration,
    probe_fn: F,
) -> Result<String>
where
    F: FnOnce(bool) -> Fut,
    Fut: std::future::Future<Output = Result<String>>,
{
    let mut guard = slot.lock().await;
    if let Some((ts, ref cached)) = guard.recent {
        let elapsed = ts.elapsed();
        match cached {
            Ok(val) if elapsed < ttl => return Ok(val.clone()),
            Err(err) if !err_ttl.is_zero() && elapsed < err_ttl => return Err(err.to_error()),
            _ => {}
        }
    }
    let cached_static = guard.static_meta.as_ref().and_then(|(ts, meta)| {
        let st_ttl = meta.effective_ttl(static_healthy_ttl, static_degraded_ttl);
        (ts.elapsed() < st_ttl).then(|| meta.clone())
    });
    let dynamic_only = cached_static.is_some();
    match probe_fn(dynamic_only).await {
        Ok(raw_out) => {
            let assembled = if let Some(ref meta) = cached_static {
                reassemble_sim_health_probe(&raw_out, meta)
            } else {
                if let Some(meta) = extract_sim_host_static_meta(&raw_out) {
                    guard.static_meta = Some((Instant::now(), meta));
                }
                raw_out
            };
            guard.recent = Some((Instant::now(), Ok(assembled.clone())));
            Ok(assembled)
        }
        Err(err) => {
            if !err_ttl.is_zero() {
                guard.recent = Some((
                    Instant::now(),
                    Err(CachedSimHostProbeError::from_error(&err)),
                ));
            } else {
                guard.recent = None;
            }
            Err(err)
        }
    }
}

#[derive(Default)]
struct AppLabelCache {
    fetched_at: Option<Instant>,
    last_error_at: Option<Instant>,
    by_label_lower: HashMap<String, String>,
}

async fn resolve_app_label_coalesced<F, Fut>(
    cache_mutex: &Mutex<AppLabelCache>,
    refresh_mutex: &Mutex<()>,
    app_label: &str,
    ttl: Duration,
    err_ttl: Duration,
    can_refresh: bool,
    fetch_apps: F,
) -> Option<String>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<Vec<InstalledApp>>>,
{
    let should_refresh = {
        let cache = cache_mutex.lock().await;
        if let Some(hit) = lookup_cached_bundle_id(&cache.by_label_lower, app_label) {
            return Some(hit);
        }
        let stale = cache.fetched_at.is_none_or(|t| t.elapsed() >= ttl);
        let in_err_cooldown =
            !err_ttl.is_zero() && cache.last_error_at.is_some_and(|t| t.elapsed() < err_ttl);
        can_refresh && stale && !in_err_cooldown
    };

    if !should_refresh {
        return None;
    }

    let _refresh_guard = refresh_mutex.lock().await;
    {
        let cache = cache_mutex.lock().await;
        if let Some(hit) = lookup_cached_bundle_id(&cache.by_label_lower, app_label) {
            return Some(hit);
        }
        let stale = cache.fetched_at.is_none_or(|t| t.elapsed() >= ttl);
        let in_err_cooldown =
            !err_ttl.is_zero() && cache.last_error_at.is_some_and(|t| t.elapsed() < err_ttl);
        if !stale || in_err_cooldown {
            return None;
        }
    }

    match fetch_apps().await {
        Ok(apps) => {
            let map = build_app_label_map(&apps);
            let resolved = lookup_cached_bundle_id(&map, app_label);
            let mut cache = cache_mutex.lock().await;
            cache.by_label_lower = map;
            cache.fetched_at = Some(Instant::now());
            cache.last_error_at = None;
            resolved
        }
        Err(_) => {
            let mut cache = cache_mutex.lock().await;
            cache.last_error_at = Some(Instant::now());
            None
        }
    }
}

fn is_blank_transient_ax(snap: &AxSnapshot) -> bool {
    snap.nodes.is_empty() || (snap.nodes.len() == 1 && snap.nodes[0].label.trim().is_empty())
}

fn lookup_cached_bundle_id(cache: &HashMap<String, String>, app_label: &str) -> Option<String> {
    let key = app_label.trim().to_ascii_lowercase();
    if key.is_empty() {
        return None;
    }
    cache.get(&key).cloned()
}

fn build_app_label_map(apps: &[InstalledApp]) -> HashMap<String, String> {
    let mut map = HashMap::with_capacity(apps.len() * 2);
    for app in apps {
        let name_key = app.name.trim().to_ascii_lowercase();
        if !name_key.is_empty() {
            map.entry(name_key).or_insert_with(|| app.bundle_id.clone());
        }
        if let Some(suffix) = app.bundle_id.rsplit('.').next() {
            let suffix_key = suffix.trim().to_ascii_lowercase();
            if !suffix_key.is_empty() {
                map.entry(suffix_key)
                    .or_insert_with(|| app.bundle_id.clone());
            }
        }
    }
    map
}

fn read_stderr_tail(buf: &StdMutex<String>) -> String {
    buf.lock()
        .unwrap_or_else(|e| e.into_inner())
        .trim()
        .to_string()
}

async fn shutdown_axe_serve_child(mut child: AxeServeChild) {
    let _ = child._reaper_cancel.take();
    let _ = child.stdin.shutdown().await;
    drop(child.stdin);
    if tokio::time::timeout(AXE_SERVE_SHUTDOWN_GRACE, child._child.wait())
        .await
        .is_err()
    {
        let _ = child._child.start_kill();
        let _ = tokio::time::timeout(AXE_SERVE_SHUTDOWN_GRACE, child._child.wait()).await;
    }
}

/// Kill a stale `axe serve` child and spawn a background reaper so `wait()` always collects its
/// exit status instead of leaking a Unix zombie process.
fn kill_and_reap_axe_serve_child(mut stale: AxeServeChild) {
    let _ = stale._reaper_cancel.take();
    let _ = stale._child.start_kill();
    tokio::spawn(async move {
        let _ = stale._child.wait().await;
    });
}

/// Classify whether an `axe serve` command line is read-only / idempotent and therefore safe to
/// auto-retry on stdout EOF after write. Mutating UI commands (`tap`, `swipe`, `type`, `key`,
/// `button`, `gesture`, `touch`, or any unknown command) return `false`.
fn is_idempotent_axe_serve_cmd(cmd_line: &str) -> bool {
    let verb = cmd_line
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        verb.as_str(),
        "describe-ui" | "list-simulators" | "version" | "ping" | "status" | "help"
    )
}

enum UiOpOutput {
    Text(String),
    Json(Value),
}

#[derive(Debug, Clone)]
struct ActiveSimRecording {
    pid_file: String,
    remote_out_path: String,
    local_out_path: PathBuf,
    is_remote_temp: bool,
}

pub struct SimDriver {
    cfg: DeviceConfig,
    host: HostConfig,
    axe_serve: Arc<Mutex<Option<AxeServeChild>>>,
    axe_serve_gen: Arc<AtomicU64>,
    axe_serve_idle_timeout: Duration,
    resolved_backend: Arc<Mutex<Option<SimBackend>>>,
    app_label_cache: Arc<Mutex<AppLabelCache>>,
    app_label_refresh_lock: Arc<Mutex<()>>,
    last_opened_bundle: Arc<StdMutex<Option<String>>>,
    active_recording: Arc<Mutex<Option<ActiveSimRecording>>>,
}

impl SimDriver {
    pub fn new(cfg: DeviceConfig, host: HostConfig) -> Self {
        Self {
            cfg,
            host,
            axe_serve: Arc::new(Mutex::new(None)),
            axe_serve_gen: Arc::new(AtomicU64::new(0)),
            axe_serve_idle_timeout: DEFAULT_AXE_SERVE_IDLE_TIMEOUT,
            resolved_backend: Arc::new(Mutex::new(None)),
            app_label_cache: Arc::new(Mutex::new(AppLabelCache::default())),
            app_label_refresh_lock: Arc::new(Mutex::new(())),
            last_opened_bundle: Arc::new(StdMutex::new(None)),
            active_recording: Arc::new(Mutex::new(None)),
        }
    }

    /// Terminate an app and clear its simulator data container contents while preserving
    /// `.com.apple.mobile_container_manager.metadata.plist`.
    pub async fn clear_app_data(&self, bundle_id: &str) -> Result<()> {
        let udid = self.udid()?;
        let script = build_clear_app_data_cmd(udid, bundle_id)?;
        self.run_host_shell(&script).await?;
        Ok(())
    }

    #[cfg(test)]
    fn with_axe_serve_idle_timeout(mut self, timeout: Duration) -> Self {
        self.axe_serve_idle_timeout = timeout;
        self
    }

    fn record_opened_bundle(&self, bundle_id: &str) {
        let trimmed = bundle_id.trim();
        if !trimmed.is_empty() {
            *self
                .last_opened_bundle
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(trimmed.to_string());
        }
    }

    async fn invalidate_app_label_cache(&self) {
        let mut cache = self.app_label_cache.lock().await;
        cache.fetched_at = None;
        cache.last_error_at = None;
    }

    async fn snapshot_ax_once_unfinalized(&self) -> Result<AxSnapshot> {
        let (dw, dh) = self.default_point_size();
        match self.run_ui_op(UiOp::Snapshot, None).await? {
            UiOpOutput::Json(val) => parse_sim_ax_value_unfinalized(&val, self.ax_source(), dw, dh),
            UiOpOutput::Text(raw) => parse_sim_ax_unfinalized(&raw, self.ax_source(), dw, dh),
        }
    }

    async fn resolve_front_bundle_id(&self, mut snap: AxSnapshot) -> AxSnapshot {
        if snap.front_bundle_id.is_none() {
            if let Some(app_label) = extract_root_app_label(&snap) {
                if let Some(known) = well_known_apple_bundle_id(&app_label) {
                    snap.front_bundle_id = Some(known.to_string());
                } else if let Some(bundle_id) = resolve_app_label_coalesced(
                    &self.app_label_cache,
                    &self.app_label_refresh_lock,
                    &app_label,
                    Duration::from_secs(APP_LABEL_CACHE_TTL_SECS),
                    Duration::from_secs(APP_LABEL_CACHE_ERR_TTL_SECS),
                    !self.is_local_prebound_wrapper(),
                    || self.list_apps(),
                )
                .await
                {
                    snap.front_bundle_id = Some(bundle_id);
                }
            } else if let Some(bundle_id) = self
                .last_opened_bundle
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
            {
                // Only fall back to `last_opened_bundle` when the AX root exposed no app label at all.
                snap.front_bundle_id = Some(bundle_id);
            }
        }
        snap
    }

    async fn resolve_backend(&self) -> SimBackend {
        if self.cfg.sim_backend != SimBackend::Auto {
            return self.cfg.sim_backend;
        }
        {
            let guard = self.resolved_backend.lock().await;
            if let Some(b) = *guard {
                return b;
            }
        }
        let probe = format!(
            "{REMOTE_PATH_PREFIX}for b in axe sim-use agent-device baguette; do command -v \"$b\" >/dev/null 2>&1 && echo \"$b\" && break; done"
        );
        let detected = match self.run_host_shell(&probe).await {
            Ok(out) => parse_auto_backend_probe(&out).unwrap_or(SimBackend::AgentDevice),
            Err(_) => SimBackend::AgentDevice,
        };
        let mut guard = self.resolved_backend.lock().await;
        *guard = Some(detected);
        detected
    }

    fn default_point_size(&self) -> (f32, f32) {
        default_point_size_for_kind(self.cfg.kind)
    }

    async fn close_axe_serve(&self) {
        let child = {
            let mut guard = self.axe_serve.lock().await;
            guard.take()
        };
        if let Some(child) = child {
            shutdown_axe_serve_child(child).await;
        }
    }

    fn spawn_axe_serve_idle_reaper(
        &self,
        generation: u64,
        mut cancel_rx: tokio::sync::oneshot::Receiver<()>,
    ) {
        let idle_timeout = self.axe_serve_idle_timeout;
        if idle_timeout.is_zero() {
            return;
        }
        let slot_weak = Arc::downgrade(&self.axe_serve);
        tokio::spawn(async move {
            let mut sleep_for = idle_timeout;
            loop {
                tokio::select! {
                    _ = &mut cancel_rx => break,
                    _ = tokio::time::sleep(sleep_for) => {}
                }
                let Some(slot) = slot_weak.upgrade() else {
                    break;
                };
                let expired_child = {
                    let mut guard = slot.lock().await;
                    match guard.as_ref() {
                        Some(proc) if proc.generation == generation => {
                            let elapsed = proc.last_used.elapsed();
                            if elapsed >= idle_timeout {
                                guard.take()
                            } else {
                                sleep_for = idle_timeout
                                    .saturating_sub(elapsed)
                                    .max(Duration::from_millis(10));
                                None
                            }
                        }
                        _ => break,
                    }
                };
                if let Some(child) = expired_child {
                    shutdown_axe_serve_child(child).await;
                    break;
                }
            }
        });
    }

    async fn spawn_axe_serve(&self, udid: &str) -> Result<AxeServeChild> {
        let timeout = self.cmd_timeout();
        let ssh_target = match self.host.transport {
            HostTransport::Local => None,
            HostTransport::Ssh => {
                let raw = self
                    .host
                    .ssh_target
                    .as_deref()
                    .ok_or_else(|| IosmuxError::Config("ssh host missing ssh_target".into()))?;
                Some(validate_ssh_host(raw)?.to_string())
            }
        };
        let mut cmd = match ssh_target.as_deref() {
            None => {
                let mut c = Command::new("axe");
                c.args(["serve", "--udid", udid]);
                c
            }
            Some(target) => {
                let control_dir = ensure_ssh_control_dir();
                let remote_cmd = build_ssh_axe_serve_cmd(udid);
                let ssh_args = build_ssh_args(&control_dir, target, &remote_cmd);
                let mut c = Command::new("ssh");
                c.args(&ssh_args);
                c
            }
        };
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd
            .spawn()
            .map_err(|e| IosmuxError::spawn_failed("axe serve", e))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| IosmuxError::CommandFailed {
                cmd: "axe serve".into(),
                stderr: "failed to capture stdin pipe".into(),
            })?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| IosmuxError::CommandFailed {
                cmd: "axe serve".into(),
                stderr: "failed to capture stdout pipe".into(),
            })?;
        let stderr_tail = Arc::new(StdMutex::new(String::new()));
        let stderr_task = child.stderr.take().map(|mut stderr_pipe| {
            let tail = Arc::clone(&stderr_tail);
            tokio::spawn(async move {
                let mut chunk = [0u8; 1024];
                while let Ok(n) = stderr_pipe.read(&mut chunk).await {
                    if n == 0 {
                        break;
                    }
                    let text = String::from_utf8_lossy(&chunk[..n]);
                    let mut guard = tail.lock().unwrap_or_else(|e| e.into_inner());
                    guard.push_str(&text);
                    if guard.len() > MAX_AXE_SERVE_STDERR_BYTES {
                        let drop_to = guard.len() - MAX_AXE_SERVE_STDERR_BYTES;
                        let cut = guard
                            .char_indices()
                            .find(|(idx, _)| *idx >= drop_to)
                            .map(|(idx, _)| idx)
                            .unwrap_or(guard.len());
                        guard.drain(..cut);
                    }
                }
            })
        });
        let mut reader = BufReader::new(stdout);
        let mut ready_line = String::new();
        let n = tokio::time::timeout(timeout, reader.read_line(&mut ready_line))
            .await
            .map_err(|_| IosmuxError::Timeout {
                cmd: "axe serve (ready)".into(),
                timeout_secs: timeout.as_secs(),
            })?
            .map_err(IosmuxError::Io)?;
        if n == 0 {
            let _ = tokio::time::timeout(Duration::from_millis(250), child.wait()).await;
            if let Some(handle) = stderr_task {
                let _ = tokio::time::timeout(Duration::from_millis(250), handle).await;
            }
            let captured = read_stderr_tail(&stderr_tail);
            if let Some(target) = ssh_target.as_deref()
                && is_ssh_mux_error_stderr(&captured)
            {
                reset_ssh_control_master(target).await;
            }
            let detail = if captured.is_empty() {
                "axe serve exited before printing ready line".to_string()
            } else {
                format!("axe serve exited before printing ready line: {captured}")
            };
            return Err(IosmuxError::CommandFailed {
                cmd: "axe serve".into(),
                stderr: detail,
            });
        }
        let _ = parse_axe_serve_envelope_value(&ready_line, "axe serve (ready)")?;
        let generation = self.axe_serve_gen.fetch_add(1, Ordering::Relaxed) + 1;
        let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
        self.spawn_axe_serve_idle_reaper(generation, cancel_rx);
        Ok(AxeServeChild {
            _child: child,
            stdin,
            stdout: reader,
            stderr_tail,
            generation,
            last_used: Instant::now(),
            _reaper_cancel: Some(cancel_tx),
        })
    }

    async fn run_axe_serve_once(&self, cmd_line: &str, display_cmd: &str) -> Result<Value> {
        let udid = self.udid()?;
        let timeout = self.cmd_timeout();
        let idempotent = is_idempotent_axe_serve_cmd(cmd_line);
        let mut guard = self.axe_serve.lock().await;
        for attempt in 0..2 {
            // Reap any already-exited idle child before writing so mutating commands get a fresh
            // connection cleanly instead of hitting a broken pipe mid-write.
            if let Some(proc) = guard.as_mut()
                && matches!(proc._child.try_wait(), Ok(Some(_)))
            {
                let _ = guard.take();
            }
            if guard.is_none() {
                *guard = Some(self.spawn_axe_serve(udid).await?);
            }
            let Some(proc) = guard.as_mut() else {
                continue;
            };
            proc.last_used = Instant::now();
            let write_res = tokio::time::timeout(timeout, async {
                proc.stdin.write_all(cmd_line.as_bytes()).await?;
                proc.stdin.write_all(b"\n").await?;
                proc.stdin.flush().await
            })
            .await;
            let write_succeeded = matches!(write_res, Ok(Ok(())));

            let mut line = String::new();
            let read_res = match write_res {
                Ok(Ok(())) => tokio::time::timeout(timeout, proc.stdout.read_line(&mut line)).await,
                Ok(Err(e)) => Ok(Err(e)),
                Err(elapsed) => Err(elapsed),
            };

            match read_res {
                Ok(Ok(n)) if n > 0 => {
                    proc.last_used = Instant::now();
                    return parse_axe_serve_envelope_value(&line, display_cmd);
                }
                Ok(Ok(_)) => {
                    // EOF from axe serve -> kill & reap stale child.
                    let captured = guard
                        .as_ref()
                        .map(|p| read_stderr_tail(&p.stderr_tail))
                        .unwrap_or_default();
                    if let Some(stale) = guard.take() {
                        kill_and_reap_axe_serve_child(stale);
                    }
                    if let Some(target) = self.host.ssh_target.as_deref()
                        && is_ssh_mux_error_stderr(&captured)
                    {
                        reset_ssh_control_master(target).await;
                    }
                    // NEVER auto-retry mutating UI commands after writing to `axe serve`
                    // (the tap/swipe/type may have already executed before stdout closed!).
                    if !idempotent && write_succeeded {
                        let stderr = if captured.is_empty() {
                            "axe serve closed stdout after mutating command (not auto-retried to prevent duplicate UI action)".to_string()
                        } else {
                            format!(
                                "axe serve closed stdout after mutating command (not auto-retried to prevent duplicate UI action): {captured}"
                            )
                        };
                        return Err(IosmuxError::CommandFailed {
                            cmd: display_cmd.to_string(),
                            stderr,
                        });
                    }
                    if attempt == 1 {
                        let stderr = if captured.is_empty() {
                            "axe serve closed stdout unexpectedly".to_string()
                        } else {
                            format!("axe serve closed stdout unexpectedly: {captured}")
                        };
                        return Err(IosmuxError::CommandFailed {
                            cmd: display_cmd.to_string(),
                            stderr,
                        });
                    }
                }
                Ok(Err(e)) => {
                    if let Some(stale) = guard.take() {
                        kill_and_reap_axe_serve_child(stale);
                    }
                    if (!idempotent && write_succeeded) || attempt == 1 {
                        return Err(IosmuxError::Io(e));
                    }
                }
                Err(_) => {
                    if let Some(stale) = guard.take() {
                        kill_and_reap_axe_serve_child(stale);
                    }
                    return Err(IosmuxError::Timeout {
                        cmd: display_cmd.to_string(),
                        timeout_secs: timeout.as_secs(),
                    });
                }
            }
        }
        Err(IosmuxError::CommandFailed {
            cmd: display_cmd.to_string(),
            stderr: "axe serve failed after reconnect".into(),
        })
    }

    async fn run_axe_serve(
        &self,
        cmd_line: &str,
        display_cmd: &str,
        secret: Option<&str>,
        retry_on_ax_cold: bool,
    ) -> Result<Value> {
        let mut res = self.run_axe_serve_once(cmd_line, display_cmd).await;
        if let Err(IosmuxError::CommandFailed { ref stderr, .. }) = res
            && ((retry_on_ax_cold && stderr.contains("No translation object"))
                || stderr.contains("The input was refused"))
        {
            tokio::time::sleep(Duration::from_millis(450)).await;
            res = self.run_axe_serve_once(cmd_line, display_cmd).await;
        }
        match secret {
            Some(sec) if !sec.is_empty() => res.map_err(|err| scrub_secret_in_error(err, sec)),
            _ => res,
        }
    }

    fn udid(&self) -> Result<&str> {
        self.cfg
            .udid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                IosmuxError::Config(format!("sim device `{}` missing `udid`", self.cfg.id))
            })
    }

    fn cmd_timeout(&self) -> Duration {
        Duration::from_secs(self.cfg.timeout_secs.max(MIN_CMD_TIMEOUT_SECS))
    }

    fn screenshot_timeout(&self) -> Duration {
        self.cmd_timeout()
            .min(Duration::from_secs(SCREENSHOT_SHELL_TIMEOUT_SECS))
    }

    fn ad_cmd(&self) -> &str {
        self.cfg
            .agent_device_cmd
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("agent-device")
    }

    fn cached_backend(&self) -> SimBackend {
        if self.cfg.sim_backend != SimBackend::Auto {
            return self.cfg.sim_backend;
        }
        self.resolved_backend
            .try_lock()
            .ok()
            .and_then(|g| *g)
            .unwrap_or(SimBackend::Auto)
    }

    fn ax_source_for(backend: SimBackend) -> AxSource {
        match backend {
            SimBackend::Auto | SimBackend::Axe => AxSource::Axe,
            SimBackend::AgentDevice => AxSource::AgentDevice,
            SimBackend::Baguette => AxSource::Baguette,
            SimBackend::SimUse => AxSource::SimUse,
        }
    }

    fn ax_source(&self) -> AxSource {
        Self::ax_source_for(self.cached_backend())
    }

    fn is_local_prebound_wrapper(&self) -> bool {
        if self.cached_backend() != SimBackend::AgentDevice {
            return false;
        }
        let cmd = self.ad_cmd();
        is_prebound_wrapper(cmd, self.host.transport) && Path::new(cmd).exists()
    }

    /// Run a shell command on the simulator's host (local macOS or SSH `macbox`).
    pub async fn run_host_shell(&self, script: &str) -> Result<String> {
        run_host_shell_with_timeout(&self.host, script, self.cmd_timeout(), None).await
    }

    /// Run a shell command on the simulator's host and return raw binary stdout without UTF-8 loss.
    pub async fn run_host_shell_bytes(&self, script: &str) -> Result<Vec<u8>> {
        run_host_shell_bytes_with_timeout(&self.host, script, self.cmd_timeout(), None).await
    }

    fn host_lock_key(&self) -> &str {
        self.cfg
            .host
            .as_deref()
            .or(self.host.ssh_target.as_deref())
            .unwrap_or("local")
    }

    /// Inspect recent simulator error/fault logs for disabled-daemon failure signatures
    /// (`SimPilot`-style post-failure diagnosis) and suggest `simslim_except` / `x86sim --needs` updates.
    pub async fn diagnose_disabled_daemons(
        &self,
        lookback_secs: u64,
    ) -> Result<DaemonLogDiagnosis> {
        let udid = self.udid()?;
        let secs = lookback_secs.clamp(10, 3600);
        let u = shell_escape(udid);
        let script = format!(
            "xcrun simctl spawn {u} log show --last {secs}s --style compact --predicate 'messageType >= 16' 2>/dev/null | tail -n 250 || true"
        );
        let raw = self.run_host_shell(&script).await?;
        Ok(diagnose_disabled_daemon_logs(
            &raw,
            &self.host.simslim_except,
        ))
    }

    async fn enrich_simslim_error(&self, err: IosmuxError, lookback_secs: u64) -> IosmuxError {
        if self.host.simslim_mode == SimslimMode::Off {
            return err;
        }
        match self.diagnose_disabled_daemons(lookback_secs).await {
            Ok(diag) if !diag.findings.is_empty() => append_daemon_diagnosis_to_error(err, &diag),
            _ => err,
        }
    }

    /// Run a shell command on the simulator's host with an explicit display string / secret redaction.
    async fn run_host_shell_redacted(
        &self,
        script: &str,
        display_cmd: &str,
        secret: Option<&str>,
    ) -> Result<String> {
        let res =
            run_host_shell_with_timeout(&self.host, script, self.cmd_timeout(), Some(display_cmd))
                .await;
        match secret {
            Some(sec) if !sec.is_empty() => res.map_err(|err| scrub_secret_in_error(err, sec)),
            _ => res,
        }
    }

    /// Run the configured UI automation command (local T3-bound `agent-device` wrapper,
    /// or `axe` / `sim-use` / `agent-device` / `baguette` on the host).
    /// When `sim_backend = "auto"`, automatically resolves the best available backend
    /// and falls back down the chain if the primary backend is missing or fails to spawn.
    async fn run_ui_op(&self, op: UiOp<'_>, secret: Option<&str>) -> Result<UiOpOutput> {
        let primary = self.resolve_backend().await;
        let chain: Vec<SimBackend> = if self.cfg.sim_backend == SimBackend::Auto {
            let mut order = vec![primary];
            for b in SimBackend::AUTO_CHAIN {
                if !order.contains(&b) {
                    order.push(b);
                }
            }
            order
        } else {
            vec![primary]
        };

        let mut last_err = None;
        for (idx, backend) in chain.iter().copied().enumerate() {
            match self.run_ui_op_with_backend(backend, &op, secret).await {
                Ok(out) => {
                    if self.cfg.sim_backend == SimBackend::Auto && idx > 0 {
                        let mut guard = self.resolved_backend.lock().await;
                        *guard = Some(backend);
                    }
                    return Ok(out);
                }
                Err(err) => {
                    let retryable_fallback =
                        idx + 1 < chain.len() && is_missing_backend_error(&err);
                    last_err = Some(err);
                    if !retryable_fallback {
                        break;
                    }
                }
            }
        }
        Err(classify_sim_parked_error(
            &self.cfg.id,
            last_err.unwrap_or_else(|| IosmuxError::CommandFailed {
                cmd: "sim-ui".into(),
                stderr: "no simulator UI backend available".into(),
            }),
        ))
    }

    async fn run_ui_op_with_backend(
        &self,
        backend: SimBackend,
        op: &UiOp<'_>,
        secret: Option<&str>,
    ) -> Result<UiOpOutput> {
        let viewport = self.default_point_size();

        // AXe, sim-use, and baguette do not understand iosmux's synthesized `@eN` refs; resolve
        // `@eN` to point coordinates (or real AXLabel if frameless) via AX snapshot before dispatch.
        if matches!(
            backend,
            SimBackend::Axe | SimBackend::SimUse | SimBackend::Baguette
        ) {
            match op {
                UiOp::PressRef(ref_id) if is_synthesized_ref(ref_id) => {
                    let snap = Box::pin(self.snapshot_ax()).await?;
                    let target = TapTarget::Ref {
                        ref_id: (*ref_id).to_string(),
                    };
                    let node =
                        snap.resolve_target(&target)
                            .ok_or_else(|| IosmuxError::CommandFailed {
                                cmd: format!("{}:press_ref", self.cfg.id),
                                stderr: format!("target {target:?} not found in current AX tree"),
                            })?;
                    if node.activation_point.is_some() || node.frame.w > 0.0 || node.frame.h > 0.0 {
                        let (x, y) = node.tap_point();
                        let tap_op = UiOp::Tap {
                            x: format!("{x:.1}"),
                            y: format!("{y:.1}"),
                        };
                        return Box::pin(self.run_ui_op_with_backend(backend, &tap_op, None)).await;
                    }
                    if !node.label.is_empty() && !is_synthesized_ref(&node.label) {
                        let label_op = UiOp::PressRef(&node.label);
                        return Box::pin(self.run_ui_op_with_backend(backend, &label_op, None))
                            .await;
                    }
                    return Err(IosmuxError::CommandFailed {
                        cmd: format!("{}:press_ref", self.cfg.id),
                        stderr: format!(
                            "{backend:?} cannot press synthesized ref `{ref_id}` without frame coordinates or label"
                        ),
                    });
                }
                UiOp::LongPressRef {
                    ref_id,
                    duration_ms,
                } if is_synthesized_ref(ref_id) => {
                    let snap = Box::pin(self.snapshot_ax()).await?;
                    let target = TapTarget::Ref {
                        ref_id: (*ref_id).to_string(),
                    };
                    let node =
                        snap.resolve_target(&target)
                            .ok_or_else(|| IosmuxError::CommandFailed {
                                cmd: format!("{}:long_press_ref", self.cfg.id),
                                stderr: format!("target {target:?} not found in current AX tree"),
                            })?;
                    if node.activation_point.is_some() || node.frame.w > 0.0 || node.frame.h > 0.0 {
                        let (x, y) = node.tap_point();
                        let lp_op = UiOp::LongPressPoint {
                            x: format!("{x:.1}"),
                            y: format!("{y:.1}"),
                            duration_ms: *duration_ms,
                        };
                        return Box::pin(self.run_ui_op_with_backend(backend, &lp_op, None)).await;
                    }
                    if !node.label.is_empty() && !is_synthesized_ref(&node.label) {
                        let label_op = UiOp::LongPressRef {
                            ref_id: &node.label,
                            duration_ms: *duration_ms,
                        };
                        return Box::pin(self.run_ui_op_with_backend(backend, &label_op, None))
                            .await;
                    }
                    return Err(IosmuxError::CommandFailed {
                        cmd: format!("{}:long_press_ref", self.cfg.id),
                        stderr: format!(
                            "{backend:?} cannot long-press synthesized ref `{ref_id}` without frame coordinates or label"
                        ),
                    });
                }
                _ => {}
            }

            if backend == SimBackend::Axe
                && let Some(cmd_line) = build_axe_serve_line(op, viewport.0, viewport.1)
            {
                let display_cmd = if secret.is_some() {
                    "axe serve: type [REDACTED]".to_string()
                } else {
                    format!("axe serve: {cmd_line}")
                };
                let retry_ax = matches!(op, UiOp::Snapshot);
                return self
                    .run_axe_serve(&cmd_line, &display_cmd, secret, retry_ax)
                    .await
                    .map(UiOpOutput::Json);
            }
        }

        let (bin, args) = build_backend_command(
            backend,
            self.cfg.agent_device_cmd.as_deref(),
            self.cfg.udid.as_deref(),
            self.host.transport,
            viewport,
            op,
        );

        let display_cmd = if secret.is_some() {
            format!("{bin} type [REDACTED]")
        } else {
            format!("{bin} {}", args.join(" "))
        };

        let run_local = self.host.transport == HostTransport::Local
            || (backend == SimBackend::AgentDevice && Path::new(&bin).exists());

        let raw_res = if run_local {
            run_command_with_timeout(&bin, &args, &display_cmd, self.cmd_timeout()).await
        } else {
            let precheck_booted = !matches!(op, UiOp::Open(_));
            let script =
                build_ssh_ui_op_script(&bin, &args, self.cfg.udid.as_deref(), precheck_booted);
            self.run_host_shell_redacted(&script, &display_cmd, secret)
                .await
        };

        let res = if backend == SimBackend::Baguette {
            match raw_res {
                Ok(out) => parse_baguette_result(&out, &display_cmd),
                Err(err) => Err(enrich_baguette_command_error(err, &display_cmd)),
            }
        } else {
            raw_res
        };

        let out = match secret {
            Some(sec) if !sec.is_empty() => res.map_err(|err| scrub_secret_in_error(err, sec)),
            _ => res,
        }?;
        Ok(UiOpOutput::Text(out))
    }

    async fn install_local_app_over_ssh(&self, udid: &str, local_path: &Path) -> Result<String> {
        let target = self
            .host
            .ssh_target
            .as_deref()
            .ok_or_else(|| IosmuxError::Config("ssh host missing ssh_target".into()))?;
        let name = local_path.file_name().ok_or_else(|| {
            IosmuxError::Config(format!(
                "invalid app bundle path `{}` (missing file name)",
                local_path.display()
            ))
        })?;
        let parent = local_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));

        let stage = format!("/tmp/iosmux-app-{}", unique_nanos());
        let remote_unpack = format!(
            "mkdir -p {s} && tar -xzf - -C {s}",
            s = shell_escape(&stage)
        );
        let control_dir = ensure_ssh_control_dir();
        let ssh_args = build_ssh_args(&control_dir, target, &remote_unpack);
        let timeout = self.cmd_timeout();

        let mut tar_cmd = Command::new("tar");
        tar_cmd
            .args(["-czf", "-", "-C"])
            .arg(parent)
            .arg(name)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut tar_child = tar_cmd
            .spawn()
            .map_err(|e| IosmuxError::spawn_failed("tar", e))?;

        let mut ssh_cmd = Command::new("ssh");
        ssh_cmd
            .args(&ssh_args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut ssh_child = ssh_cmd
            .spawn()
            .map_err(|e| IosmuxError::spawn_failed("ssh", e))?;

        let mut tar_stdout = tar_child
            .stdout
            .take()
            .ok_or_else(|| IosmuxError::CommandFailed {
                cmd: "tar".into(),
                stderr: "failed to capture tar stdout pipe".into(),
            })?;
        let mut ssh_stdin = ssh_child
            .stdin
            .take()
            .ok_or_else(|| IosmuxError::CommandFailed {
                cmd: "ssh".into(),
                stderr: "failed to capture ssh stdin pipe".into(),
            })?;

        let transfer = async {
            let copy_fut = async move {
                let res = tokio::io::copy(&mut tar_stdout, &mut ssh_stdin).await;
                drop(ssh_stdin);
                res
            };
            let (copy_res, tar_res, ssh_res) = tokio::join!(
                copy_fut,
                tar_child.wait_with_output(),
                ssh_child.wait_with_output(),
            );
            Ok::<_, std::io::Error>((copy_res, tar_res?, ssh_res?))
        };

        let transfer_result =
            tokio::time::timeout(timeout, transfer)
                .await
                .map_err(|_| IosmuxError::Timeout {
                    cmd: format!("tar | ssh {target} {remote_unpack}"),
                    timeout_secs: timeout.as_secs(),
                });

        let (copy_res, tar_out, ssh_out) = match transfer_result {
            Ok(Ok(tuple)) => tuple,
            Ok(Err(io_err)) => {
                let _ = self
                    .run_host_shell(&format!("rm -rf {}", shell_escape(&stage)))
                    .await;
                return Err(IosmuxError::Io(io_err));
            }
            Err(timeout_err) => {
                let _ = self
                    .run_host_shell(&format!("rm -rf {}", shell_escape(&stage)))
                    .await;
                return Err(timeout_err);
            }
        };

        if !tar_out.status.success() {
            let _ = self
                .run_host_shell(&format!("rm -rf {}", shell_escape(&stage)))
                .await;
            return Err(IosmuxError::command_failed_with_output(
                format!(
                    "tar -czf - -C {} {}",
                    parent.display(),
                    name.to_string_lossy()
                ),
                tar_out.status,
                &String::from_utf8_lossy(&tar_out.stdout),
                &String::from_utf8_lossy(&tar_out.stderr),
            ));
        }

        if !ssh_out.status.success() {
            let _ = self
                .run_host_shell(&format!("rm -rf {}", shell_escape(&stage)))
                .await;
            return Err(IosmuxError::command_failed_with_output(
                format!("ssh {target} {remote_unpack}"),
                ssh_out.status,
                &String::from_utf8_lossy(&ssh_out.stdout),
                &String::from_utf8_lossy(&ssh_out.stderr),
            ));
        }

        if let Err(io_err) = copy_res {
            let _ = self
                .run_host_shell(&format!("rm -rf {}", shell_escape(&stage)))
                .await;
            return Err(IosmuxError::Io(io_err));
        }

        let name_str = name.to_string_lossy();
        let remote_entry = format!("{stage}/{name_str}");
        let is_zip = name_str.to_ascii_lowercase().ends_with(".zip");
        let install_script = if is_zip {
            format!(
                "trap 'rm -rf {s}' EXIT; \
                 unzip -q {e} -d {s} && \
                 APP=$(find {s} -maxdepth 3 -name '*.app' -type d | head -n 1) && \
                 test -n \"$APP\" && \
                 xcrun simctl install {u} \"$APP\" && \
                 /usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' \"$APP/Info.plist\"",
                s = shell_escape(&stage),
                e = shell_escape(&remote_entry),
                u = shell_escape(udid),
            )
        } else {
            format!(
                "trap 'rm -rf {s}' EXIT; \
                 xcrun simctl install {u} {p} && \
                 /usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' {p}/Info.plist",
                s = shell_escape(&stage),
                u = shell_escape(udid),
                p = shell_escape(&remote_entry),
            )
        };

        let out = self.run_host_shell(&install_script).await?;
        Ok(out.trim().to_string())
    }

    async fn add_media_over_ssh(&self, udid: &str, paths: &[PathBuf]) -> Result<()> {
        let target = self
            .host
            .ssh_target
            .as_deref()
            .ok_or_else(|| IosmuxError::Config("ssh host missing ssh_target".into()))?;

        let pid = std::process::id();
        let mut remote_tmp_files: Vec<String> = Vec::new();
        let mut remote_add_args: Vec<String> = Vec::new();
        let mut body = String::new();

        for (idx, path) in paths.iter().enumerate() {
            if path.exists() {
                let bytes = tokio::fs::read(path).await?;
                let ext = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(str::trim)
                    .filter(|e| !e.is_empty() && e.chars().all(|c| c.is_ascii_alphanumeric()))
                    .unwrap_or("bin");
                let remote_path = format!("/tmp/iosmux-media-{pid}-{}-{idx}.{ext}", unique_nanos());
                let b64 = iosmux_core::base64::encode(&bytes);
                body.push_str(&format!(
                    "base64 -d <<'__IOSMUX_MEDIA_EOF__' > {}\n",
                    shell_escape(&remote_path)
                ));
                for chunk in b64.as_bytes().chunks(76) {
                    let line = std::str::from_utf8(chunk).unwrap_or("");
                    body.push_str(line);
                    body.push('\n');
                }
                body.push_str("__IOSMUX_MEDIA_EOF__\n");
                remote_tmp_files.push(remote_path.clone());
                remote_add_args.push(shell_escape(&remote_path));
            } else {
                remote_add_args.push(shell_escape(&path.to_string_lossy()));
            }
        }

        let mut script = String::from("set -e\n");
        if !remote_tmp_files.is_empty() {
            let rm_list = remote_tmp_files
                .iter()
                .map(|p| shell_escape(p))
                .collect::<Vec<_>>()
                .join(" ");
            script.push_str(&format!("trap 'rm -f {rm_list}' EXIT\n"));
        }
        script.push_str(&body);
        script.push_str(&format!(
            "xcrun simctl addmedia {} {}\n",
            shell_escape(udid),
            remote_add_args.join(" ")
        ));

        let control_dir = ensure_ssh_control_dir();
        let ssh_args = build_ssh_args(&control_dir, target, "sh -s");
        let display = format!("xcrun simctl addmedia {udid} ({} file(s))", paths.len());
        run_command_with_stdin_timeout(
            "ssh",
            &ssh_args,
            script.as_bytes(),
            &display,
            self.cmd_timeout(),
        )
        .await?;
        Ok(())
    }
}

#[async_trait]
impl IosDriver for SimDriver {
    fn id(&self) -> &str {
        &self.cfg.id
    }

    fn kind(&self) -> DeviceKind {
        self.cfg.kind
    }

    fn host_name(&self) -> Option<&str> {
        self.cfg.host.as_deref()
    }

    fn capabilities(&self) -> DriverCapabilities {
        DriverCapabilities {
            supports_source_build: true,
            supports_arm64_ipa: false,
            supports_simulator_app: true,
            native_ax_tree: true,
            instant_appearance: true,
            deterministic_status_bar: true,
            fast_resume: true,
            split_view: self.cfg.kind.is_ipad(),
            zero_wda: matches!(
                self.cached_backend(),
                SimBackend::Auto | SimBackend::Baguette | SimBackend::SimUse | SimBackend::Axe
            ),
        }
    }

    async fn health_check(&self) -> Result<HealthReport> {
        let udid = match self.udid() {
            Ok(u) => u,
            Err(e) => {
                return Ok(HealthReport {
                    device_id: self.cfg.id.clone(),
                    kind: self.cfg.kind,
                    status: HealthStatus::Unavailable,
                    summary: e.to_string(),
                    details: vec![],
                    checked_at: Utc::now(),
                });
            }
        };

        let health_timeout = self
            .cmd_timeout()
            .min(Duration::from_secs(HEALTH_CHECK_SHELL_TIMEOUT_SECS));
        let slot = sim_host_health_cache_slot(sim_host_health_cache_key(&self.host));
        match run_sim_host_health_probe_split_coalesced(
            &slot,
            SIM_HOST_HEALTH_CACHE_TTL,
            SIM_HOST_HEALTH_ERR_CACHE_TTL,
            SIM_HOST_STATIC_HEALTH_CACHE_TTL,
            SIM_HOST_STATIC_HEALTH_DEGRADED_TTL,
            |dynamic_only| {
                let probe = if dynamic_only {
                    build_sim_health_dynamic_probe()
                } else {
                    build_sim_health_full_probe()
                };
                async move {
                    run_host_shell_with_ssh_timeout(
                        &self.host,
                        &probe,
                        health_timeout,
                        HEALTH_CHECK_SSH_CONNECT_TIMEOUT_SECS,
                        Some("simctl health probe"),
                    )
                    .await
                }
            },
        )
        .await
        {
            Ok(out) => {
                let (status, summary, mut details) =
                    parse_sim_health_probe(&out, udid, &self.cfg, &self.host);
                if self.cfg.kind.is_ipad() {
                    details.push(format!(
                        "split_view_x>={:.2}, min_diff={:.2}",
                        self.cfg.split_view_detail_x_ratio, self.cfg.split_view_min_diff
                    ));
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
            Err(e) => Ok(HealthReport {
                device_id: self.cfg.id.clone(),
                kind: self.cfg.kind,
                status: HealthStatus::Unavailable,
                summary: format!("host unreachable: {e}"),
                details: vec![],
                checked_at: Utc::now(),
            }),
        }
    }

    async fn prepare(&self) -> Result<()> {
        let udid = self.udid()?;
        let u = shell_escape(udid);

        // Detect whether this is a cold boot so we only serialize + apply the pre-boot RAM gate
        // when transitioning a shutdown simulator to Booted (never blocking already-booted sims).
        let state_check = format!("xcrun simctl list devices | grep -F {u} || true");
        let already_booted = self
            .run_host_shell(&state_check)
            .await
            .map(|out| out.contains("(Booted)"))
            .unwrap_or(false);

        let cold_boot_permit = if !already_booted && self.host.serialize_cold_boots {
            Some(
                HostPhaseManager::acquire_cold_boot_lock_for_host(self.host_lock_key(), &self.host)
                    .await?,
            )
        } else {
            None
        };

        let boot_result: Result<()> = async {
            if !already_booted
                && (self.host.min_free_ram_pct > 0 || self.host.min_free_disk_gb > 0)
            {
                let probe = format!(
                    "{MACOS_MEMORY_PROBE_SHELL}; echo '---IOSMUX_DISK_SEP---'; {POSIX_DISK_PROBE_SHELL}"
                );
                if let Ok(out) = self.run_host_shell(&probe).await {
                    let mut parts = out.split("---IOSMUX_DISK_SEP---");
                    let mem_part = parts.next().unwrap_or("");
                    let disk_part = parts.next().unwrap_or("");
                    if self.host.min_free_ram_pct > 0
                        && let Some(snap) = parse_macos_memory_probe(mem_part)
                    {
                        let gate = evaluate_memory_gate(&snap, self.host.min_free_ram_pct);
                        if !gate.allowed {
                            return Err(IosmuxError::CommandFailed {
                                cmd: format!("prepare({udid}): pre-boot RAM headroom gate"),
                                stderr: gate.reason,
                            });
                        }
                    }
                    if self.host.min_free_disk_gb > 0
                        && let Some(disk) = parse_df_disk_probe(disk_part)
                    {
                        let gate = evaluate_disk_gate(&disk, self.host.min_free_disk_gb);
                        if !gate.allowed {
                            return Err(IosmuxError::CommandFailed {
                                cmd: format!("prepare({udid}): pre-boot disk headroom gate"),
                                stderr: gate.reason,
                            });
                        }
                    }
                }
            }

            let boot_and_slim = build_prepare_boot_and_slim_script(udid, &self.host, already_booted)?;
            let script = format!(
                "{REMOTE_PATH_PREFIX}{boot_and_slim}; \
                 defaults write com.apple.iphonesimulator UIAnimationDragCoefficient -float {drag}; \
                 xcrun simctl status_bar {u} override --time 9:41 --dataNetwork 5g --wifiMode active --wifiBars 3 --cellularMode active --cellularBars 4 --batteryState charged --batteryLevel 100",
                drag = self.host.animation_drag_coefficient,
            );
            let prepare_timeout = self
                .cmd_timeout()
                .max(Duration::from_secs(DEFAULT_PREPARE_SHELL_TIMEOUT_SECS));
            if let Err(err) =
                run_host_shell_with_timeout(&self.host, &script, prepare_timeout, None).await
            {
                return Err(self.enrich_simslim_error(err, 120).await);
            }
            Ok(())
        }
        .await;

        if let Some(permit) = cold_boot_permit {
            let _ = permit.release().await;
        }
        invalidate_sim_host_health_cache(&self.host).await;
        boot_result
    }

    async fn install(&self, artifact: &AppArtifact) -> Result<String> {
        let udid = self.udid()?;
        match artifact {
            AppArtifact::BundleId { id } => Ok(id.clone()),
            AppArtifact::AppBundle { path } => {
                if self.host.transport == HostTransport::Ssh
                    && tokio::fs::try_exists(path).await.unwrap_or(false)
                {
                    let bid = self.install_local_app_over_ssh(udid, path).await?;
                    self.invalidate_app_label_cache().await;
                    return Ok(bid);
                }
                let p = path.to_string_lossy();
                let script = format!(
                    "xcrun simctl install {u} {p} && /usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' {p}/Info.plist",
                    u = shell_escape(udid),
                    p = shell_escape(&p),
                );
                let out = self.run_host_shell(&script).await?;
                self.invalidate_app_label_cache().await;
                Ok(out.trim().to_string())
            }
            _ => Err(IosmuxError::Unsupported {
                driver: self.cfg.id.clone(),
                op: format!("install({})", artifact.describe()),
            }),
        }
    }

    async fn open(&self, bundle_id: &str) -> Result<()> {
        let backend = self.resolve_backend().await;
        if backend == SimBackend::AgentDevice {
            match self
                .run_ui_op_with_backend(backend, &UiOp::Open(bundle_id), None)
                .await
            {
                Ok(_) => {
                    self.record_opened_bundle(bundle_id);
                    return Ok(());
                }
                Err(err) => {
                    if !self.is_local_prebound_wrapper()
                        && is_missing_backend_error(&err)
                        && let Ok(udid) = self.udid()
                    {
                        let script = format!(
                            "xcrun simctl launch {} {}",
                            shell_escape(udid),
                            shell_escape(bundle_id)
                        );
                        if let Err(simctl_err) = self.run_host_shell(&script).await {
                            return Err(self.enrich_simslim_error(simctl_err, 60).await);
                        }
                        self.record_opened_bundle(bundle_id);
                        return Ok(());
                    }
                    return Err(self.enrich_simslim_error(err, 60).await);
                }
            }
        }
        if !self.is_local_prebound_wrapper()
            && let Ok(udid) = self.udid()
        {
            let script = format!(
                "xcrun simctl launch {} {}",
                shell_escape(udid),
                shell_escape(bundle_id)
            );
            if let Err(err) = self.run_host_shell(&script).await {
                return Err(self.enrich_simslim_error(err, 60).await);
            }
            self.record_opened_bundle(bundle_id);
            return Ok(());
        }
        if let Err(err) = self.run_ui_op(UiOp::Open(bundle_id), None).await {
            return Err(self.enrich_simslim_error(err, 60).await);
        }
        self.record_opened_bundle(bundle_id);
        Ok(())
    }

    async fn terminate(&self, bundle_id: &str) -> Result<()> {
        let udid = self.udid()?;
        let script = format!(
            "xcrun simctl terminate {} {} 2>/dev/null || true",
            shell_escape(udid),
            shell_escape(bundle_id)
        );
        self.run_host_shell(&script).await?;
        Ok(())
    }

    async fn snapshot_ax(&self) -> Result<AxSnapshot> {
        let mut snap = self.snapshot_ax_once_unfinalized().await?;
        if snap.nodes.len() <= 1 {
            let delays: &[u64] = if is_blank_transient_ax(&snap) {
                &[AX_TRANSIENT_RETRY_FIRST_MS, AX_TRANSIENT_RETRY_SECOND_MS]
            } else {
                &[AX_TRANSIENT_RETRY_FIRST_MS]
            };
            for &delay_ms in delays {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                if let Ok(retry) = self.snapshot_ax_once_unfinalized().await
                    && retry.nodes.len() > snap.nodes.len()
                {
                    snap = retry;
                    if snap.nodes.len() > 1 {
                        break;
                    }
                }
            }
        }
        Ok(self.resolve_front_bundle_id(snap).await.finalize())
    }

    async fn screenshot(&self, out_path: &Path) -> Result<FrameMeta> {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(parent).await?;
        }

        let mut ssh_png_bytes: Option<Vec<u8>> = None;
        if self.is_local_prebound_wrapper() {
            let out_str = out_path.to_string_lossy();
            self.run_ui_op(UiOp::Screenshot(&out_str), None).await?;
        } else {
            match self.host.transport {
                HostTransport::Local => {
                    if let Ok(udid) = self.udid() {
                        let out_str = out_path.to_string_lossy();
                        let script = build_local_screenshot_png_script(udid, &out_str);
                        let display = format!("{}:screenshot", self.cfg.id);
                        run_host_shell_with_timeout(
                            &self.host,
                            &script,
                            self.screenshot_timeout(),
                            Some(&display),
                        )
                        .await
                        .map_err(|e| classify_sim_parked_error(&self.cfg.id, e))?;
                    } else {
                        let out_str = out_path.to_string_lossy();
                        self.run_ui_op(UiOp::Screenshot(&out_str), None).await?;
                    }
                }
                HostTransport::Ssh => {
                    let udid = self.udid()?;
                    let remote_tmp = format!(
                        "/tmp/iosmux-shot-{}-{}.png",
                        std::process::id(),
                        unique_nanos()
                    );
                    let script = build_ssh_screenshot_png_script(udid, &remote_tmp);
                    let display = format!("{}:screenshot", self.cfg.id);
                    let png_bytes = run_host_shell_bytes_with_timeout(
                        &self.host,
                        &script,
                        self.screenshot_timeout(),
                        Some(&display),
                    )
                    .await
                    .map_err(|e| classify_sim_parked_error(&self.cfg.id, e))?;
                    if png_bytes.is_empty() {
                        return Err(IosmuxError::CommandFailed {
                            cmd: display,
                            stderr: "remote screenshot returned 0 bytes".into(),
                        });
                    }
                    ssh_png_bytes = Some(png_bytes);
                }
            }
        }

        let out_buf = out_path.to_path_buf();
        let (width, height, bytes) =
            tokio::task::spawn_blocking(move || -> Result<(u32, u32, u64)> {
                if let Some(png_bytes) = ssh_png_bytes {
                    std::fs::write(&out_buf, &png_bytes)?;
                    let reader = image::ImageReader::new(std::io::Cursor::new(&png_bytes))
                        .with_guessed_format()
                        .map_err(|e| IosmuxError::Parse {
                            context: format!("screenshot dimensions ({})", out_buf.display()),
                            detail: e.to_string(),
                        })?;
                    let (w, h) = reader.into_dimensions().map_err(|e| IosmuxError::Parse {
                        context: format!("screenshot dimensions ({})", out_buf.display()),
                        detail: e.to_string(),
                    })?;
                    Ok((w, h, png_bytes.len() as u64))
                } else {
                    let (w, h) =
                        image::image_dimensions(&out_buf).map_err(|e| IosmuxError::Parse {
                            context: format!("screenshot dimensions ({})", out_buf.display()),
                            detail: e.to_string(),
                        })?;
                    let b = std::fs::metadata(&out_buf)?.len();
                    Ok((w, h, b))
                }
            })
            .await
            .map_err(|e| IosmuxError::CommandFailed {
                cmd: format!("{}:screenshot", self.cfg.id),
                stderr: e.to_string(),
            })??;

        Ok(FrameMeta {
            path: out_path.to_path_buf(),
            width,
            height,
            bytes,
            captured_at: Utc::now(),
        })
    }

    async fn screenshot_rgb(&self) -> Result<Option<RgbFrame>> {
        if self.is_local_prebound_wrapper() {
            return Ok(None);
        }
        let udid = self.udid()?;
        // Capture to a unique self-cleaning temp JPEG (macOS BSD `mktemp` does NOT substitute
        // `XXXXXX` when followed by a `.jpg` suffix, so using a unique PID+nanos path avoids
        // concurrent/cross-device collisions) and stream raw binary JPEG over multiplexed SSH
        // (avoiding ~33% base64 transfer overhead and remote/local base64 CPU work).
        let jpeg_bytes = match self.host.transport {
            HostTransport::Local => {
                let local_tmp = std::env::temp_dir().join(format!(
                    "iosmux-rgb-{}-{}.jpg",
                    std::process::id(),
                    unique_nanos()
                ));
                let tmp_str = local_tmp.to_string_lossy();
                let cmd = build_local_screenshot_rgb_script(udid, &tmp_str);
                let display = format!("{}:screenshot_rgb", self.cfg.id);
                let run_res = run_host_shell_with_timeout(
                    &self.host,
                    &cmd,
                    self.screenshot_timeout(),
                    Some(&display),
                )
                .await
                .map_err(|e| classify_sim_parked_error(&self.cfg.id, e));
                if let Err(e) = run_res {
                    let _ = tokio::fs::remove_file(&local_tmp).await;
                    return Err(e);
                }
                let read_res = tokio::fs::read(&local_tmp).await;
                let _ = tokio::fs::remove_file(&local_tmp).await;
                read_res?
            }
            HostTransport::Ssh => {
                let remote_tmp = format!(
                    "/tmp/iosmux-rgb-{}-{}.jpg",
                    std::process::id(),
                    unique_nanos()
                );
                let cmd = build_ssh_screenshot_rgb_script(udid, &remote_tmp);
                let display = format!("{}:screenshot_rgb", self.cfg.id);
                run_host_shell_bytes_with_timeout(
                    &self.host,
                    &cmd,
                    self.screenshot_timeout(),
                    Some(&display),
                )
                .await
                .map_err(|e| classify_sim_parked_error(&self.cfg.id, e))?
            }
        };
        if jpeg_bytes.len() < 4 || jpeg_bytes[0] != 0xFF || jpeg_bytes[1] != 0xD8 {
            return Ok(None);
        }
        let frame =
            tokio::task::spawn_blocking(move || -> std::result::Result<RgbFrame, String> {
                let img =
                    image::load_from_memory_with_format(&jpeg_bytes, image::ImageFormat::Jpeg)
                        .map_err(|e| e.to_string())?
                        .to_rgb8();
                Ok(RgbFrame {
                    width: img.width(),
                    height: img.height(),
                    rgb: img.into_raw(),
                })
            })
            .await
            .map_err(|e| IosmuxError::Parse {
                context: "simctl rgb screenshot decode join".into(),
                detail: e.to_string(),
            })?
            .map_err(|e| IosmuxError::Parse {
                context: "simctl rgb screenshot decode".into(),
                detail: e,
            })?;
        Ok(Some(frame))
    }

    async fn tap(&self, x: f32, y: f32) -> Result<()> {
        let xs = format!("{x:.1}");
        let ys = format!("{y:.1}");
        self.run_ui_op(UiOp::Tap { x: xs, y: ys }, None).await?;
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
                let snap = self.snapshot_ax().await?;
                let node =
                    snap.resolve_target(target)
                        .ok_or_else(|| IosmuxError::CommandFailed {
                            cmd: format!("{}:tap_target", self.cfg.id),
                            stderr: format!("target {target:?} not found in current AX tree"),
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
                if node.activation_point.is_some() || node.frame.w > 0.0 || node.frame.h > 0.0 {
                    let (x, y) = node.tap_point();
                    let receipt = ResolvedTapTarget::from_ax_node(node, target, None);
                    self.tap(x, y).await?;
                    Ok(Some(receipt))
                } else if matches!(
                    self.resolve_backend().await,
                    SimBackend::Axe | SimBackend::SimUse | SimBackend::Baguette
                ) {
                    if !node.label.is_empty() && !is_synthesized_ref(&node.label) {
                        let receipt =
                            ResolvedTapTarget::from_ax_node(node, target, Some("ax_press_label"));
                        self.run_ui_op(UiOp::PressRef(&node.label), None).await?;
                        Ok(Some(receipt))
                    } else {
                        Err(IosmuxError::CommandFailed {
                            cmd: format!("{}:tap_target", self.cfg.id),
                            stderr: format!(
                                "backend cannot tap ref `{ref_id}` without frame coordinates or label"
                            ),
                        })
                    }
                } else {
                    let receipt =
                        ResolvedTapTarget::from_ax_node(node, target, Some("ax_press_ref"));
                    self.run_ui_op(UiOp::PressRef(ref_id), None).await?;
                    Ok(Some(receipt))
                }
            }
            TapTarget::Text { .. } => {
                let snap = self.snapshot_ax().await?;
                let node =
                    snap.resolve_target(target)
                        .ok_or_else(|| IosmuxError::CommandFailed {
                            cmd: format!("{}:tap_target", self.cfg.id),
                            stderr: format!("target {target:?} not found in current AX tree"),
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
                Ok(Some(receipt))
            }
        }
    }

    async fn scroll(&self, dir: ScrollDir, distance_ratio: f32) -> Result<()> {
        let d = match dir {
            ScrollDir::Down => "down",
            ScrollDir::Up => "up",
            ScrollDir::Left => "left",
            ScrollDir::Right => "right",
        };
        let distance = format!("{:.2}", clamp_scroll_ratio(distance_ratio));
        self.run_ui_op(UiOp::Scroll { dir: d, distance }, None)
            .await?;
        Ok(())
    }

    async fn type_text(&self, text: &str, secret: bool) -> Result<()> {
        self.run_ui_op(UiOp::TypeText(text), secret.then_some(text))
            .await?;
        Ok(())
    }

    async fn press_key(&self, key: &KeyAction) -> Result<()> {
        self.run_ui_op(UiOp::PressKey(key), None).await?;
        Ok(())
    }

    async fn open_url(&self, url: &str) -> Result<()> {
        let udid = self.udid()?;
        let script = format!(
            "xcrun simctl openurl {} {}",
            shell_escape(udid),
            shell_escape(url)
        );
        self.run_host_shell(&script).await?;
        Ok(())
    }

    async fn wait_still(&self, timeout_secs: u32) -> Result<SettleResult> {
        let start = tokio::time::Instant::now();
        let budget = Duration::from_secs(u64::from(timeout_secs.max(1)));

        let initial = self.snapshot_ax().await?;
        let mut prev_rev = initial.rev;
        let mut moved = false;
        let mut stable_polls = 0usize;

        while start.elapsed() < budget {
            let remaining = budget.saturating_sub(start.elapsed());
            let step = Duration::from_millis(WAIT_STILL_POLL_MS).min(remaining);
            if step.is_zero() {
                break;
            }
            tokio::time::sleep(step).await;

            let cur = self.snapshot_ax().await?;
            if cur.rev != prev_rev {
                moved = true;
                prev_rev = cur.rev;
                stable_polls = 0;
            } else {
                stable_polls += 1;
                if stable_polls >= WAIT_STILL_REQUIRED_STABLE_POLLS {
                    return Ok(SettleResult {
                        moved,
                        settled: true,
                        elapsed_ms: start.elapsed().as_millis() as u64,
                        detail: format!(
                            "AX rev {prev_rev} stable across {} consecutive checks",
                            stable_polls + 1
                        ),
                    });
                }
            }
        }

        Ok(SettleResult {
            moved,
            settled: false,
            elapsed_ms: start.elapsed().as_millis() as u64,
            detail: format!(
                "UI did not settle within {}s (last rev {prev_rev})",
                timeout_secs.max(1)
            ),
        })
    }

    async fn logs(&self, bundle_id: Option<&str>, lines: usize) -> Result<String> {
        let udid = self.udid()?;
        let script = build_logs_script(udid, bundle_id, lines);
        self.run_host_shell(&script).await
    }

    async fn recover(&self) -> Result<RecoverResult> {
        let udid = self.udid()?;
        let start = tokio::time::Instant::now();
        let u = shell_escape(udid);

        // Tier 1: fast SpringBoard restart via launchctl kickstart.
        let kickstart_script =
            format!("xcrun simctl spawn {u} launchctl kickstart -k system/com.apple.SpringBoard");
        if self.run_host_shell(&kickstart_script).await.is_ok() {
            return Ok(RecoverResult {
                recovered: true,
                method: "launchctl-kickstart-springboard".into(),
                elapsed_ms: start.elapsed().as_millis() as u64,
                detail: "restarted SpringBoard via simctl spawn launchctl kickstart".into(),
            });
        }

        // Tier 2: full simulator shutdown + prepare (boot + bootstatus -b + simslim + status_bar).
        let _ = self
            .run_host_shell(&format!("xcrun simctl shutdown {u} 2>/dev/null || true"))
            .await;
        self.prepare().await?;
        Ok(RecoverResult {
            recovered: true,
            method: "simctl-shutdown-reboot".into(),
            elapsed_ms: start.elapsed().as_millis() as u64,
            detail: "shut down and rebooted simulator via simctl bootstatus -b".into(),
        })
    }

    async fn set_appearance(&self, mode: Appearance) -> Result<()> {
        let m = match mode {
            Appearance::Light => "light",
            Appearance::Dark => "dark",
        };
        if self.is_local_prebound_wrapper() {
            self.run_ui_op(UiOp::SetAppearance(m), None).await?;
            return Ok(());
        }
        let udid = self.udid()?;
        let script = format!("xcrun simctl ui {} appearance {m}", shell_escape(udid));
        self.run_host_shell(&script).await?;
        Ok(())
    }

    async fn on_lease_released(&self, _owner: &str) -> Result<()> {
        self.close_axe_serve().await;
        Ok(())
    }

    async fn park(&self) -> Result<()> {
        self.close_axe_serve().await;
        let udid = self.udid()?;
        let script = format!(
            "xcrun simctl shutdown {} 2>/dev/null || true",
            shell_escape(udid)
        );
        self.run_host_shell(&script).await?;
        invalidate_sim_host_health_cache(&self.host).await;
        Ok(())
    }

    async fn force_stop(&self) -> Result<()> {
        self.close_axe_serve().await;
        let udid = self.udid()?;
        let script = format!("xcrun simctl shutdown {}", shell_escape(udid));
        let res = match self.run_host_shell(&script).await {
            Ok(_) => Ok(()),
            Err(IosmuxError::CommandFailed { stderr, .. })
                if stderr.contains("current state: Shutdown") =>
            {
                Ok(())
            }
            Err(err) => Err(err),
        };
        invalidate_sim_host_health_cache(&self.host).await;
        res
    }

    async fn long_press(&self, target: &TapTarget, duration_ms: u64) -> Result<()> {
        let backend = self.resolve_backend().await;
        if !matches!(
            backend,
            SimBackend::AgentDevice | SimBackend::Axe | SimBackend::SimUse | SimBackend::Baguette
        ) {
            return Err(IosmuxError::Unsupported {
                driver: self.cfg.id.clone(),
                op: "long_press".into(),
            });
        }
        match target {
            TapTarget::Point { x, y } => {
                self.run_ui_op(
                    UiOp::LongPressPoint {
                        x: format!("{x:.1}"),
                        y: format!("{y:.1}"),
                        duration_ms,
                    },
                    None,
                )
                .await?;
                Ok(())
            }
            TapTarget::Ref { ref_id } => {
                let snap = self.snapshot_ax().await?;
                let node =
                    snap.resolve_target(target)
                        .ok_or_else(|| IosmuxError::CommandFailed {
                            cmd: format!("{}:long_press", self.cfg.id),
                            stderr: format!("target {target:?} not found in current AX tree"),
                        })?;
                if node.occluded {
                    return Err(IosmuxError::CommandFailed {
                        cmd: format!("{}:long_press", self.cfg.id),
                        stderr: format!(
                            "target \"{}\" is occluded by {}",
                            node.label,
                            node.under.as_deref().unwrap_or("an overlapping overlay")
                        ),
                    });
                }
                if node.activation_point.is_some() || node.frame.w > 0.0 || node.frame.h > 0.0 {
                    let (x, y) = node.tap_point();
                    self.run_ui_op(
                        UiOp::LongPressPoint {
                            x: format!("{x:.1}"),
                            y: format!("{y:.1}"),
                            duration_ms,
                        },
                        None,
                    )
                    .await?;
                } else if matches!(
                    backend,
                    SimBackend::Axe | SimBackend::SimUse | SimBackend::Baguette
                ) {
                    if !node.label.is_empty() && !is_synthesized_ref(&node.label) {
                        self.run_ui_op(
                            UiOp::LongPressRef {
                                ref_id: &node.label,
                                duration_ms,
                            },
                            None,
                        )
                        .await?;
                    } else {
                        return Err(IosmuxError::CommandFailed {
                            cmd: format!("{}:long_press", self.cfg.id),
                            stderr: format!(
                                "{backend:?} cannot long-press ref `{ref_id}` without frame coordinates or label"
                            ),
                        });
                    }
                } else {
                    self.run_ui_op(
                        UiOp::LongPressRef {
                            ref_id,
                            duration_ms,
                        },
                        None,
                    )
                    .await?;
                }
                Ok(())
            }
            TapTarget::Text { .. } => {
                let snap = self.snapshot_ax().await?;
                let node =
                    snap.resolve_target(target)
                        .ok_or_else(|| IosmuxError::CommandFailed {
                            cmd: format!("{}:long_press", self.cfg.id),
                            stderr: format!("target {target:?} not found in current AX tree"),
                        })?;
                if node.occluded {
                    return Err(IosmuxError::CommandFailed {
                        cmd: format!("{}:long_press", self.cfg.id),
                        stderr: format!(
                            "target \"{}\" is occluded by {}",
                            node.label,
                            node.under.as_deref().unwrap_or("an overlapping overlay")
                        ),
                    });
                }
                let (x, y) = node.tap_point();
                self.run_ui_op(
                    UiOp::LongPressPoint {
                        x: format!("{x:.1}"),
                        y: format!("{y:.1}"),
                        duration_ms,
                    },
                    None,
                )
                .await?;
                Ok(())
            }
        }
    }

    async fn drag(
        &self,
        from: &TapTarget,
        to: &TapTarget,
        hold_ms: u64,
        duration_ms: u64,
    ) -> Result<()> {
        if hold_ms > 100 {
            return Err(IosmuxError::Unsupported {
                driver: self.cfg.id.clone(),
                op: format!(
                    "drag with hold_ms={hold_ms} (>100ms touch-and-hold lift is not supported by plain-swipe simulator HID backends; pass hold_ms<=100 for a direct drag/swipe)"
                ),
            });
        }
        let needs_ax =
            !matches!(from, TapTarget::Point { .. }) || !matches!(to, TapTarget::Point { .. });
        let snap = if needs_ax {
            Some(self.snapshot_ax().await?)
        } else {
            None
        };
        let resolve_pt = |target: &TapTarget| -> Result<(f32, f32)> {
            match target {
                TapTarget::Point { x, y } => Ok((*x, *y)),
                other => {
                    let s = snap.as_ref().ok_or_else(|| IosmuxError::CommandFailed {
                        cmd: format!("{}:drag", self.cfg.id),
                        stderr: "missing AX snapshot for drag target resolution".into(),
                    })?;
                    let node =
                        s.resolve_target(other)
                            .ok_or_else(|| IosmuxError::CommandFailed {
                                cmd: format!("{}:drag", self.cfg.id),
                                stderr: format!(
                                    "drag target {other:?} not found in current AX tree"
                                ),
                            })?;
                    if node.occluded {
                        return Err(IosmuxError::CommandFailed {
                            cmd: format!("{}:drag", self.cfg.id),
                            stderr: format!(
                                "drag target \"{}\" is occluded by {}",
                                node.label,
                                node.under.as_deref().unwrap_or("an overlapping overlay")
                            ),
                        });
                    }
                    Ok(node.tap_point())
                }
            }
        };
        let (x1, y1) = resolve_pt(from)?;
        let (x2, y2) = resolve_pt(to)?;
        self.run_ui_op(
            UiOp::Drag {
                x1: format!("{x1:.1}"),
                y1: format!("{y1:.1}"),
                x2: format!("{x2:.1}"),
                y2: format!("{y2:.1}"),
                duration_ms: duration_ms.clamp(50, 10_000),
            },
            None,
        )
        .await?;
        Ok(())
    }

    async fn hardware_action(&self, action: HardwareAction) -> Result<()> {
        if let Ok(udid) = self.udid()
            && let Some(script) = build_sim_hardware_notify_cmd(udid, action)
        {
            self.run_host_shell(&script).await?;
            return Ok(());
        }
        match action {
            HardwareAction::Lock => {
                self.run_ui_op(UiOp::HardwareButton("lock"), None).await?;
                Ok(())
            }
            HardwareAction::Side => {
                self.run_ui_op(UiOp::HardwareButton("side-button"), None)
                    .await?;
                Ok(())
            }
            HardwareAction::Siri => {
                self.run_ui_op(UiOp::HardwareButton("siri"), None).await?;
                Ok(())
            }
            HardwareAction::Wallet => {
                self.run_ui_op(UiOp::HardwareButton("apple-pay"), None)
                    .await?;
                Ok(())
            }
            HardwareAction::VolumeUp => {
                self.run_ui_op(UiOp::HardwareButton("volume-up"), None)
                    .await?;
                Ok(())
            }
            HardwareAction::VolumeDown => {
                self.run_ui_op(UiOp::HardwareButton("volume-down"), None)
                    .await?;
                Ok(())
            }
            HardwareAction::AppSwitcher => {
                // Slow drag from bottom home-indicator edge to lower-mid screen (distinct from
                // the fast 220ms Home flick) to open the iOS App Switcher on Face ID simulators.
                let (w, h) = self.default_point_size();
                self.run_ui_op(
                    UiOp::Drag {
                        x1: format!("{:.1}", w * 0.5),
                        y1: format!("{:.1}", (h - 4.0).max(1.0)),
                        x2: format!("{:.1}", w * 0.5),
                        y2: format!("{:.1}", h * 0.62),
                        duration_ms: 900,
                    },
                    None,
                )
                .await?;
                Ok(())
            }
            HardwareAction::ActionButton | HardwareAction::Mute => Err(IosmuxError::Unsupported {
                driver: self.cfg.id.clone(),
                op: format!(
                    "hardware_action({action:?}): simulator HID backends do not expose physical ActionButton/Mute switch"
                ),
            }),
            other => Err(IosmuxError::Unsupported {
                driver: self.cfg.id.clone(),
                op: format!("hardware_action({other:?})"),
            }),
        }
    }

    async fn set_locale(
        &self,
        language: Option<&str>,
        locale: Option<&str>,
        timezone: Option<&str>,
    ) -> Result<()> {
        let udid = self.udid()?;
        let script = build_set_locale_cmd(udid, language, locale, timezone)?;
        self.run_host_shell(&script).await?;
        Ok(())
    }

    async fn file_push(&self, local: &Path, remote: &str) -> Result<()> {
        if !local.is_file() {
            return Err(IosmuxError::Config(format!(
                "local file not found: {}",
                local.display()
            )));
        }
        let udid = self.udid()?;
        let (bundle_id, rel_path) = parse_sim_container_remote_path(remote)?;
        match self.host.transport {
            HostTransport::Local => {
                let script = build_sim_file_push_local_cmd(udid, local, &bundle_id, &rel_path);
                self.run_host_shell(&script).await?;
                Ok(())
            }
            HostTransport::Ssh => {
                let target = self
                    .host
                    .ssh_target
                    .as_deref()
                    .ok_or_else(|| IosmuxError::Config("ssh host missing ssh_target".into()))?;
                iosmux_core::validate_ssh_host(target)?;
                let bytes = tokio::fs::read(local).await?;
                let b64 = iosmux_core::base64::encode(&bytes);
                let script = build_sim_file_push_ssh_script(udid, &b64, &bundle_id, &rel_path);
                let control_dir = ensure_ssh_control_dir();
                let ssh_args = build_ssh_args(&control_dir, target, "sh -s");
                let display = format!(
                    "sim file_push {} -> {bundle_id}:{rel_path}",
                    local.display()
                );
                run_command_with_stdin_timeout(
                    "ssh",
                    &ssh_args,
                    script.as_bytes(),
                    &display,
                    self.cmd_timeout(),
                )
                .await?;
                Ok(())
            }
        }
    }

    async fn file_pull(&self, remote: &str, local: &Path) -> Result<()> {
        let udid = self.udid()?;
        let (bundle_id, rel_path) = parse_sim_container_remote_path(remote)?;
        if let Some(parent) = local.parent()
            && !parent.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(parent).await?;
        }
        match self.host.transport {
            HostTransport::Local => {
                let script = build_sim_file_pull_local_cmd(udid, &bundle_id, &rel_path, local);
                self.run_host_shell(&script).await?;
                Ok(())
            }
            HostTransport::Ssh => {
                let script = build_sim_file_pull_ssh_cmd(udid, &bundle_id, &rel_path);
                let display = format!(
                    "sim file_pull {bundle_id}:{rel_path} -> {}",
                    local.display()
                );
                let bytes = run_host_shell_bytes_with_timeout(
                    &self.host,
                    &script,
                    self.cmd_timeout(),
                    Some(&display),
                )
                .await?;
                tokio::fs::write(local, &bytes).await?;
                Ok(())
            }
        }
    }

    async fn record_video(&self, action: &RecordAction) -> Result<Value> {
        let udid = self.udid()?;
        let safe_id = iosmux_core::sanitize_device_id_for_path(&self.cfg.id);
        match action {
            RecordAction::Start { out_path, max_secs } => {
                if self.active_recording.lock().await.is_some() {
                    return Err(IosmuxError::Config(format!(
                        "simulator `{}` already has an active video recording; stop it before starting another",
                        self.cfg.id
                    )));
                }
                let is_remote = self.host.transport == HostTransport::Ssh;
                let remote_out = if is_remote {
                    format!(
                        "/tmp/iosmux-rec-{safe_id}-{}-{}.mp4",
                        std::process::id(),
                        unique_nanos()
                    )
                } else {
                    out_path.to_string_lossy().into_owned()
                };
                let script =
                    build_sim_record_video_start_cmd(udid, &safe_id, &remote_out, *max_secs);
                let pid_out = self.run_host_shell(&script).await?;
                let rec = ActiveSimRecording {
                    pid_file: safe_id,
                    remote_out_path: remote_out.clone(),
                    local_out_path: out_path.clone(),
                    is_remote_temp: is_remote,
                };
                *self.active_recording.lock().await = Some(rec);
                Ok(json!({
                    "recording": true,
                    "pid": pid_out.trim(),
                    "out_path": out_path.display().to_string(),
                    "max_secs": max_secs,
                }))
            }
            RecordAction::Stop => {
                let active = self.active_recording.lock().await.clone();
                let Some(rec) = active else {
                    return Ok(json!({
                        "recording": false,
                        "stopped": false,
                        "detail": "no active simulator recording",
                    }));
                };
                let stop_cmd = build_sim_record_video_stop_cmd(&rec.pid_file, &rec.remote_out_path);
                let size_str = self.run_host_shell(&stop_cmd).await?;
                let mut bytes = size_str.trim().parse::<u64>().unwrap_or(0);
                if rec.is_remote_temp {
                    if let Some(parent) = rec.local_out_path.parent()
                        && !parent.as_os_str().is_empty()
                    {
                        tokio::fs::create_dir_all(parent).await?;
                    }
                    let fetch_cmd = format!(
                        "cat -- {} && rm -f -- {}",
                        shell_escape(&rec.remote_out_path),
                        shell_escape(&rec.remote_out_path),
                    );
                    let mp4 = run_host_shell_bytes_with_timeout(
                        &self.host,
                        &fetch_cmd,
                        self.cmd_timeout(),
                        Some("sim record_video fetch"),
                    )
                    .await?;
                    bytes = mp4.len() as u64;
                    tokio::fs::write(&rec.local_out_path, &mp4).await?;
                }
                *self.active_recording.lock().await = None;
                Ok(json!({
                    "recording": false,
                    "stopped": true,
                    "out_path": rec.local_out_path.display().to_string(),
                    "bytes": bytes,
                }))
            }
            RecordAction::Status => {
                let active = self.active_recording.lock().await.clone();
                let Some(rec) = active else {
                    return Ok(json!({ "recording": false }));
                };
                let cmd = build_sim_record_video_status_cmd(&rec.pid_file, &rec.remote_out_path);
                let out = self.run_host_shell(&cmd).await?;
                let running = out.contains("running=1");
                let bytes = out
                    .split_whitespace()
                    .find_map(|tok| tok.strip_prefix("bytes="))
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
                Ok(json!({
                    "recording": running,
                    "out_path": rec.local_out_path.display().to_string(),
                    "bytes": bytes,
                }))
            }
            RecordAction::Clip { out_path, seconds } => {
                let secs = (*seconds).clamp(1, 300);
                let _ = self
                    .record_video(&RecordAction::Start {
                        out_path: out_path.clone(),
                        max_secs: Some(secs.saturating_add(5)),
                    })
                    .await?;
                tokio::time::sleep(Duration::from_secs(u64::from(secs))).await;
                self.record_video(&RecordAction::Stop).await
            }
        }
    }

    async fn set_content_size(&self, size: DynamicTypeSize) -> Result<()> {
        let udid = self.udid()?;
        let script = format!(
            "xcrun simctl ui {} content_size {}",
            shell_escape(udid),
            size.as_simctl_arg(),
        );
        self.run_host_shell(&script).await?;
        Ok(())
    }

    async fn set_a11y_settings(&self, settings: &A11ySettings) -> Result<()> {
        let udid = self.udid()?;
        if let Some(script) = build_a11y_settings_cmd(udid, settings) {
            self.run_host_shell(&script).await?;
        }
        Ok(())
    }

    async fn set_status_bar(&self, spec: &StatusBarSpec) -> Result<()> {
        let udid = self.udid()?;
        if !spec.clear
            && spec.time.is_none()
            && spec.data_network.is_none()
            && spec.wifi_bars.is_none()
            && spec.cellular_bars.is_none()
            && spec.battery_state.is_none()
            && spec.battery_level.is_none()
            && spec.operator_name.is_none()
        {
            return Ok(());
        }
        let script = build_status_bar_cmd(udid, spec);
        self.run_host_shell(&script).await?;
        Ok(())
    }

    async fn privacy(
        &self,
        action: PrivacyAction,
        service: &str,
        bundle_id: Option<&str>,
    ) -> Result<()> {
        let udid = self.udid()?;
        let script = build_privacy_cmd(udid, action, service, bundle_id)?;
        self.run_host_shell(&script).await?;
        Ok(())
    }

    async fn biometric(&self, action: BiometricAction, kind: BiometricKind) -> Result<()> {
        let udid = self.udid()?;
        let script = build_biometric_cmd(&self.cfg.id, udid, action, kind)?;
        self.run_host_shell(&script).await?;
        Ok(())
    }

    async fn push_notification(&self, bundle_id: &str, payload: &Value) -> Result<()> {
        let udid = self.udid()?;
        let bid = bundle_id.trim();
        if bid.is_empty() {
            return Err(IosmuxError::Config(
                "push_notification bundle_id must not be empty".into(),
            ));
        }
        let json_bytes = serde_json::to_vec(payload)?;
        let b64 = iosmux_core::base64::encode(&json_bytes);
        let script = format!(
            "printf '%s' {} | base64 -d | xcrun simctl push {} {} -",
            shell_escape(&b64),
            shell_escape(udid),
            shell_escape(bid),
        );
        let display = format!("xcrun simctl push {udid} {bid} -");
        self.run_host_shell_redacted(&script, &display, None)
            .await?;
        Ok(())
    }

    async fn keychain_reset(&self) -> Result<()> {
        let udid = self.udid()?;
        let script = format!("xcrun simctl keychain {} reset", shell_escape(udid));
        self.run_host_shell(&script).await?;
        Ok(())
    }

    async fn set_location(&self, spec: &LocationSpec) -> Result<()> {
        let udid = self.udid()?;
        let script = build_location_cmd(&self.cfg.id, udid, spec)?;
        self.run_host_shell(&script).await?;
        Ok(())
    }

    async fn clipboard_set(&self, text: &str) -> Result<()> {
        let udid = self.udid()?;
        let b64 = iosmux_core::base64::encode(text.as_bytes());
        let script = format!(
            "printf '%s' {} | base64 -d | xcrun simctl pbcopy {}",
            shell_escape(&b64),
            shell_escape(udid),
        );
        let display = format!("xcrun simctl pbcopy {udid}");
        self.run_host_shell_redacted(&script, &display, (!text.is_empty()).then_some(text))
            .await?;
        Ok(())
    }

    async fn clipboard_get(&self) -> Result<String> {
        let udid = self.udid()?;
        let script = format!("xcrun simctl pbpaste {}", shell_escape(udid));
        self.run_host_shell(&script).await
    }

    async fn add_media(&self, paths: &[PathBuf]) -> Result<()> {
        if paths.is_empty() {
            return Ok(());
        }
        let udid = self.udid()?;
        match self.host.transport {
            HostTransport::Local => {
                let escaped_paths = paths
                    .iter()
                    .map(|p| shell_escape(&p.to_string_lossy()))
                    .collect::<Vec<_>>()
                    .join(" ");
                let script = format!(
                    "xcrun simctl addmedia {} {escaped_paths}",
                    shell_escape(udid),
                );
                self.run_host_shell(&script).await?;
                Ok(())
            }
            HostTransport::Ssh => self.add_media_over_ssh(udid, paths).await,
        }
    }

    async fn uninstall(&self, bundle_id: &str) -> Result<()> {
        let udid = self.udid()?;
        let bid = bundle_id.trim();
        if bid.is_empty() {
            return Err(IosmuxError::Config(
                "uninstall bundle_id must not be empty".into(),
            ));
        }
        let script = format!(
            "xcrun simctl uninstall {} {}",
            shell_escape(udid),
            shell_escape(bid),
        );
        self.run_host_shell(&script).await?;
        Ok(())
    }

    async fn list_apps(&self) -> Result<Vec<InstalledApp>> {
        let udid = self.udid()?;
        let script = format!(
            "set -o pipefail 2>/dev/null || true; \
             xcrun simctl listapps {} | plutil -convert json -o - -",
            shell_escape(udid),
        );
        let raw = self.run_host_shell(&script).await?;
        parse_listapps_json(&raw)
    }

    async fn launch_app(&self, bundle_id: &str, opts: &LaunchOptions) -> Result<()> {
        let udid = self.udid()?;
        let script = build_launch_cmd(udid, bundle_id, opts)?;
        let display = format!("xcrun simctl launch {udid} {}", bundle_id.trim());
        self.run_host_shell_redacted(&script, &display, None)
            .await?;
        Ok(())
    }

    async fn clone_device(&self, new_name: &str) -> Result<String> {
        let udid = self.udid()?;
        let cmd = format!(
            "xcrun simctl clone {} {}",
            shell_escape(udid),
            shell_escape(new_name.trim())
        );
        let out = self.run_host_shell(&cmd).await?;
        Ok(out.trim().to_string())
    }

    async fn app_state(&self, bundle_id: Option<&str>) -> Result<Value> {
        let udid = self.udid()?;
        let cmd = format!(
            "xcrun simctl spawn {} launchctl list 2>/dev/null",
            shell_escape(udid)
        );
        let raw = self.run_host_shell(&cmd).await?;
        Ok(parse_launchctl_app_state(&raw, bundle_id))
    }

    async fn crashes(&self, process_or_bundle: Option<&str>, limit: usize) -> Result<Value> {
        let cmd = build_crashes_cmd(process_or_bundle, limit);
        let raw = self.run_host_shell(&cmd).await.unwrap_or_default();
        let files: Vec<String> = raw
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        Ok(json!({
            "source": "macos_diagnostic_reports",
            "filter": process_or_bundle,
            "count": files.len(),
            "reports": files,
        }))
    }

    async fn erase_device(&self) -> Result<()> {
        let udid = self.udid()?;
        let q = shell_escape(udid);
        let cmd = format!("xcrun simctl shutdown {q} 2>/dev/null || true; xcrun simctl erase {q}");
        self.run_host_shell(&cmd).await?;
        Ok(())
    }

    async fn defaults_read(&self, bundle_id: &str, key: Option<&str>) -> Result<Value> {
        let udid = self.udid()?;
        let script = build_defaults_read_cmd(udid, bundle_id, key)?;
        let raw = self.run_host_shell(&script).await?;
        if key.is_some() {
            Ok(json!({
                "bundle_id": bundle_id,
                "key": key,
                "value": raw.trim(),
            }))
        } else {
            Ok(parse_sim_json_tolerant(&raw, "sim defaults_read")
                .unwrap_or_else(|_| json!({ "raw": raw.trim() })))
        }
    }

    async fn defaults_write(
        &self,
        bundle_id: &str,
        key: &str,
        value: &str,
        value_type: Option<&str>,
    ) -> Result<()> {
        let udid = self.udid()?;
        let script = build_defaults_write_cmd(udid, bundle_id, key, value, value_type)?;
        self.run_host_shell(&script).await?;
        Ok(())
    }

    async fn defaults_delete(&self, bundle_id: &str, key: &str) -> Result<()> {
        let udid = self.udid()?;
        let script = build_defaults_delete_cmd(udid, bundle_id, key)?;
        self.run_host_shell(&script).await?;
        Ok(())
    }

    async fn trust_cert(&self, cert_path: &Path) -> Result<()> {
        if !cert_path.is_file() {
            return Err(IosmuxError::Config(format!(
                "certificate file not found: {}",
                cert_path.display()
            )));
        }
        let udid = self.udid()?;
        let u = shell_escape(udid);
        match self.host.transport {
            HostTransport::Local => {
                let p = shell_escape(&cert_path.to_string_lossy());
                let cmd = format!("xcrun simctl keychain {u} add-root-cert {p}");
                self.run_host_shell(&cmd).await?;
                Ok(())
            }
            HostTransport::Ssh => {
                let bytes = tokio::fs::read(cert_path).await?;
                let b64 = iosmux_core::base64::encode(&bytes);
                let script = build_ssh_trust_cert_script(udid, &b64);
                let display = format!(
                    "xcrun simctl keychain {udid} add-root-cert {}",
                    cert_path.display()
                );
                self.run_host_shell_redacted(&script, &display, None)
                    .await?;
                Ok(())
            }
        }
    }

    async fn set_condition(&self, cond: iosmux_core::DeviceCondition) -> Result<()> {
        use iosmux_core::DeviceCondition;
        match cond {
            // CoreSimulator never installs packet-shaping conditions via `set_condition`, so
            // `Reset` is a safe no-op that avoids clobbering unrelated status-bar overrides.
            DeviceCondition::Reset => Ok(()),
            other => Err(IosmuxError::Unsupported {
                driver: self.id().into(),
                op: format!(
                    "set_condition({}) — CoreSimulator `xcrun simctl status_bar` overrides are cosmetic-only and do not drop or shape network packets; use `set_status_bar` for visual status-bar overrides or a host proxy/Network Link Conditioner for real packet shaping",
                    other.as_str()
                ),
            }),
        }
    }
}

/// Reclassify `simctl` / simulator UI failures caused by a shut-down (parked) simulator as
/// [`IosmuxError::PhaseViolation`] with a `DEVICE_PARKED` marker so HTTP/MCP callers return
/// `409 Conflict` immediately without retry loops or `502 Bad Gateway` noise.
/// Fast (~10ms) `device.plist` `SimDeviceState` pre-check (`3` == `Booted`).
///
/// On iOS 26.5+ CoreSimulator, `xcrun simctl io <UDID> screenshot` against a `Shutdown`
/// simulator prints `Defaulting to display: ...` and hangs indefinitely instead of exiting
/// with error 405, leaving orphan remote `simctl` processes after SSH timeout. Similarly,
/// `axe serve` / UI backends against a `Shutdown` simulator pay ~500-900ms of Metal +
/// FBSimulatorControl startup before failing. Checking `device.plist` inside the same shell
/// avoids any extra SSH RTT while failing fast when the simulator is not booted (and falls
/// through safely if `device.plist` is absent, e.g. for `"booted"` aliases or custom device
/// sets).
fn build_sim_booted_precheck_fragment_for(udid: &str, op_name: &str) -> String {
    if udid.is_empty()
        || udid.eq_ignore_ascii_case("booted")
        || !udid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return String::new();
    }
    let safe_op: String = op_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.'))
        .collect();
    let label = if safe_op.is_empty() {
        "sim"
    } else {
        safe_op.as_str()
    };
    format!(
        "p=\"$HOME/Library/Developer/CoreSimulator/Devices/{udid}/device.plist\"; \
         if [ -f \"$p\" ]; then \
           st=$(plutil -extract state raw \"$p\" 2>/dev/null || true); \
           if [ -n \"$st\" ] && [ \"$st\" != \"3\" ]; then \
             echo \"Unable to run command '{label}' because device is not booted (state=$st)\" >&2; \
             exit 1; \
           fi; \
         fi; "
    )
}

fn build_sim_booted_precheck_fragment(udid: &str) -> String {
    build_sim_booted_precheck_fragment_for(udid, "screenshot")
}

fn build_ssh_axe_serve_cmd(udid: &str) -> String {
    format!(
        "{REMOTE_PATH_PREFIX}{pre}exec axe serve --udid {u}",
        pre = build_sim_booted_precheck_fragment_for(udid, "axe serve"),
        u = shell_escape(udid),
    )
}

fn build_ssh_ui_op_script(
    bin: &str,
    args: &[String],
    udid: Option<&str>,
    precheck_booted: bool,
) -> String {
    let pre = if precheck_booted {
        udid.map(str::trim)
            .map(|u| build_sim_booted_precheck_fragment_for(u, bin))
            .unwrap_or_default()
    } else {
        String::new()
    };
    let escaped_args = args
        .iter()
        .map(|a| shell_escape(a))
        .collect::<Vec<_>>()
        .join(" ");
    if escaped_args.is_empty() {
        format!("{REMOTE_PATH_PREFIX}{pre}{}", shell_escape(bin))
    } else {
        format!(
            "{REMOTE_PATH_PREFIX}{pre}{} {escaped_args}",
            shell_escape(bin)
        )
    }
}

fn build_local_screenshot_png_script(udid: &str, out_str: &str) -> String {
    format!(
        "{pre}xcrun simctl io {u} screenshot {out}",
        pre = build_sim_booted_precheck_fragment(udid),
        u = shell_escape(udid),
        out = shell_escape(out_str),
    )
}

fn build_local_screenshot_rgb_script(udid: &str, tmp_str: &str) -> String {
    format!(
        "{pre}xcrun simctl io {u} screenshot --type=jpeg {tmp} >/dev/null",
        pre = build_sim_booted_precheck_fragment(udid),
        u = shell_escape(udid),
        tmp = shell_escape(tmp_str),
    )
}

fn build_ssh_screenshot_png_script(udid: &str, remote_tmp: &str) -> String {
    format!(
        "{pre}trap 'rm -f {r}' EXIT; \
         xcrun simctl io {u} screenshot {r} >/dev/null && cat {r}",
        pre = build_sim_booted_precheck_fragment(udid),
        u = shell_escape(udid),
        r = shell_escape(remote_tmp),
    )
}

fn build_ssh_screenshot_rgb_script(udid: &str, remote_tmp: &str) -> String {
    format!(
        "{pre}trap 'rm -f {r}' EXIT; \
         xcrun simctl io {u} screenshot --type=jpeg {r} >/dev/null && cat {r}",
        pre = build_sim_booted_precheck_fragment(udid),
        u = shell_escape(udid),
        r = shell_escape(remote_tmp),
    )
}

fn build_ssh_trust_cert_script(udid: &str, cert_b64: &str) -> String {
    format!(
        "d=$(mktemp -d /tmp/iosmux-cert-XXXXXX) && trap 'rm -rf \"$d\"' EXIT && \
         f=\"$d/cert.pem\" && printf '%s' {b64} | base64 -d > \"$f\" && \
         xcrun simctl keychain {u} add-root-cert \"$f\"",
        b64 = shell_escape(cert_b64),
        u = shell_escape(udid),
    )
}

fn classify_sim_parked_error(device_id: &str, err: IosmuxError) -> IosmuxError {
    match &err {
        IosmuxError::CommandFailed { stderr, .. } if is_sim_parked_stderr(stderr) => {
            IosmuxError::PhaseViolation {
                host: device_id.to_string(),
                detail: format!(
                    "DEVICE_PARKED: simulator `{device_id}` is shut down/parked; boot or acquire it before live capture or interaction ({stderr})"
                ),
            }
        }
        _ => err,
    }
}

fn is_sim_parked_stderr(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("state: shutdown")
        || lower.contains("invalid device state")
        || lower.contains("device is not booted")
        || lower.contains("simulator is not booted")
        || lower.contains("is not booted")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn resolved_auto_backend_updates_ax_source_and_capabilities() {
        let dcfg: DeviceConfig = serde_json::from_value(json!({
            "id": "sim-auto",
            "driver": "sim",
            "kind": "iphone_sim",
            "udid": "UDID-1",
            "sim_backend": "auto"
        }))
        .unwrap();
        let drv = SimDriver::new(dcfg, HostConfig::default());
        assert_eq!(drv.ax_source(), AxSource::Axe);
        assert!(drv.capabilities().zero_wda);

        *drv.resolved_backend.lock().await = Some(SimBackend::AgentDevice);
        assert_eq!(drv.ax_source(), AxSource::AgentDevice);
        assert!(!drv.capabilities().zero_wda);
    }

    #[tokio::test]
    async fn agent_device_open_binds_session_instead_of_bypassing_to_simctl() {
        let udid = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE";
        let (bin, args) = build_backend_command(
            SimBackend::AgentDevice,
            Some("agent-device"),
            Some(udid),
            HostTransport::Ssh,
            (402.0, 874.0),
            &UiOp::Open("com.apple.Preferences"),
        );
        assert_eq!(bin, "agent-device");
        assert_eq!(
            args,
            vec![
                "--udid",
                udid,
                "open",
                "com.apple.Preferences",
                "--no-snapshot"
            ]
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let dir = std::env::temp_dir().join(format!(
                "iosmux-sim-open-ad-test-{}-{}",
                std::process::id(),
                unique_nanos()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let log_path = dir.join("invoked.log");
            let fake_bin = dir.join("agent-device");
            let script = format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > {}\n",
                shell_escape(&log_path.to_string_lossy())
            );
            std::fs::write(&fake_bin, script).unwrap();
            std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

            let dcfg: DeviceConfig = serde_json::from_value(json!({
                "id": "sim-ad-open",
                "driver": "sim",
                "kind": "iphone_sim",
                "udid": udid,
                "sim_backend": "agent-device",
                "agent_device_cmd": fake_bin.to_string_lossy()
            }))
            .unwrap();
            let drv = SimDriver::new(dcfg, HostConfig::default());
            assert!(
                !drv.is_local_prebound_wrapper(),
                "plain agent-device binary must not be treated as a pre-bound wrapper"
            );

            drv.open("com.apple.Preferences").await.unwrap();
            let recorded = std::fs::read_to_string(&log_path).unwrap();
            let argv: Vec<&str> = recorded.lines().collect();
            assert_eq!(
                argv,
                vec![
                    "--udid",
                    udid,
                    "open",
                    "com.apple.Preferences",
                    "--no-snapshot"
                ]
            );

            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn snapshot_ax_retries_transient_single_node_and_resolves_custom_app_bundle() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "iosmux-sim-ax-retry-test-{}-{}",
            std::process::id(),
            unique_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let count_file = dir.join("count");
        let fake_ad = dir.join("fake-agent-device");
        let script = format!(
            r#"#!/bin/sh
c=0
if [ -f "{cf}" ]; then c=$(cat "{cf}"); fi
c=$((c + 1))
echo "$c" > "{cf}"
if [ "$c" -eq 1 ]; then
  echo '[{{"role":null,"type":null,"AXLabel":null,"frame":{{"x":0,"y":0,"width":402,"height":874}}}}]'
else
  echo '[{{"role":"AXApplication","type":"Application","AXLabel":"NocturneApp","frame":{{"x":0,"y":0,"width":402,"height":874}},"children":[{{"role":"AXButton","AXLabel":"Continue","frame":{{"x":16,"y":200,"width":370,"height":44}},"enabled":true}}]}}]'
fi
"#,
            cf = count_file.display()
        );
        std::fs::write(&fake_ad, script).unwrap();
        std::fs::set_permissions(&fake_ad, std::fs::Permissions::from_mode(0o755)).unwrap();

        let dcfg: DeviceConfig = serde_json::from_value(json!({
            "id": "sim-retry-test",
            "driver": "sim",
            "kind": "iphone_sim",
            "udid": "UDID-RETRY",
            "sim_backend": "agent-device",
            "agent_device_cmd": fake_ad.to_string_lossy()
        }))
        .unwrap();
        let drv = SimDriver::new(dcfg, HostConfig::default());

        // Pre-seed app label cache to verify custom third-party app resolution without xcrun.
        {
            let mut cache = drv.app_label_cache.lock().await;
            cache.by_label_lower = build_app_label_map(&[InstalledApp {
                bundle_id: "com.example.NocturneApp".into(),
                name: "NocturneApp".into(),
                version: Some("1.0".into()),
                app_type: "User".into(),
                bundle_path: None,
            }]);
            cache.fetched_at = Some(Instant::now());
        }

        let snap = drv.snapshot_ax().await.unwrap();
        assert_eq!(snap.nodes.len(), 2, "expected retry to recover full tree");
        assert_eq!(
            snap.front_bundle_id.as_deref(),
            Some("com.example.NocturneApp")
        );
        assert_eq!(snap.screen_identity, "com.example.NocturneApp");
        let calls: usize = std::fs::read_to_string(&count_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(calls, 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn host_health_probe_coalesces_concurrent_simulators_and_does_not_cache_errors() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let slot: SimHostHealthCacheEntry =
            Arc::new(Mutex::new(SimHostHealthCacheState::default()));
        let invocations = Arc::new(AtomicUsize::new(0));
        let sample_raw = "\
== Devices ==
    iPhone 17 Pro (UDID-IPHONE) (Booted)
    iPad Pro 13-inch (M5) (UDID-IPAD) (Shutdown)
---IOSMUX_SEP---
simslim 0.18.0
---IOSMUX_SEP---
/dev/disk1s4s1 160Gi 12Gi 21Gi 36% /
---IOSMUX_SEP---
17179869184
Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free: 200000.
Pages inactive: 200000.
Pages speculative: 10000.
---IOSMUX_SEP---
DYLD_CACHE_FILES=present
";

        let s1 = Arc::clone(&slot);
        let c1 = Arc::clone(&invocations);
        let s2 = Arc::clone(&slot);
        let c2 = Arc::clone(&invocations);

        let (r1, r2) = tokio::join!(
            run_sim_host_health_probe_coalesced(
                &s1,
                Duration::from_secs(3),
                Duration::from_secs(2),
                || async move {
                    c1.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    Ok(sample_raw.to_string())
                }
            ),
            run_sim_host_health_probe_coalesced(
                &s2,
                Duration::from_secs(3),
                Duration::from_secs(2),
                || async move {
                    c2.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    Ok(sample_raw.to_string())
                }
            )
        );

        let raw1 = r1.unwrap();
        let raw2 = r2.unwrap();
        assert_eq!(
            invocations.load(Ordering::SeqCst),
            1,
            "concurrent health probes for the same host must coalesce into a single SSH probe"
        );

        let iphone_cfg: DeviceConfig = serde_json::from_value(json!({
            "id": "sim-iphone",
            "driver": "sim",
            "kind": "iphone_sim",
            "udid": "UDID-IPHONE"
        }))
        .unwrap();
        let ipad_cfg: DeviceConfig = serde_json::from_value(json!({
            "id": "sim-ipad",
            "driver": "sim",
            "kind": "ipad_sim",
            "udid": "UDID-IPAD"
        }))
        .unwrap();
        let host = HostConfig::default();

        let (st_iphone, _, _) = parse_sim_health_probe(&raw1, "UDID-IPHONE", &iphone_cfg, &host);
        let (st_ipad, _, _) = parse_sim_health_probe(&raw2, "UDID-IPAD", &ipad_cfg, &host);
        assert_eq!(st_iphone, HealthStatus::Ready);
        assert_eq!(st_ipad, HealthStatus::Parked);

        // Concurrent failing probes coalesce via short negative cache (no N * 12s cascade)
        // and preserve the original error variant/message.
        let err_slot: SimHostHealthCacheEntry =
            Arc::new(Mutex::new(SimHostHealthCacheState::default()));
        let err_calls = Arc::new(AtomicUsize::new(0));
        let es1 = Arc::clone(&err_slot);
        let es2 = Arc::clone(&err_slot);
        let ec1 = Arc::clone(&err_calls);
        let ec2 = Arc::clone(&err_calls);
        let neg_ttl = Duration::from_millis(80);
        let (e1, e2) = tokio::join!(
            run_sim_host_health_probe_coalesced(
                &es1,
                Duration::from_secs(3),
                neg_ttl,
                || async move {
                    ec1.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    Err(IosmuxError::Timeout {
                        cmd: "simctl health probe".into(),
                        timeout_secs: 12,
                    })
                }
            ),
            run_sim_host_health_probe_coalesced(
                &es2,
                Duration::from_secs(3),
                neg_ttl,
                || async move {
                    ec2.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    Err(IosmuxError::Timeout {
                        cmd: "simctl health probe".into(),
                        timeout_secs: 12,
                    })
                }
            )
        );
        assert_eq!(
            err_calls.load(Ordering::SeqCst),
            1,
            "concurrent failing probes must share short negative cache instead of cascading timeouts"
        );
        assert!(matches!(
            e1,
            Err(IosmuxError::Timeout {
                timeout_secs: 12,
                ..
            })
        ));
        assert!(matches!(
            e2,
            Err(IosmuxError::Timeout {
                timeout_secs: 12,
                ..
            })
        ));

        // Once the short negative TTL expires, the next probe retries cleanly (no permanent poisoning).
        tokio::time::sleep(Duration::from_millis(100)).await;
        let ec3 = Arc::clone(&err_calls);
        let recovered = run_sim_host_health_probe_coalesced(
            &err_slot,
            Duration::from_secs(3),
            neg_ttl,
            || async move {
                ec3.fetch_add(1, Ordering::SeqCst);
                Ok(sample_raw.to_string())
            },
        )
        .await;
        assert!(recovered.is_ok());
        assert_eq!(err_calls.load(Ordering::SeqCst), 2);
    }

    #[cfg(unix)]
    async fn spawn_mock_axe_pipe(drv: &SimDriver) -> u32 {
        let mut child = Command::new("/bin/sh")
            .args(["-c", "while IFS= read -r _line; do :; done"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn mock pipe");
        let pid = child.id().expect("child pid");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let generation = drv.axe_serve_gen.fetch_add(1, Ordering::Relaxed) + 1;
        let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
        drv.spawn_axe_serve_idle_reaper(generation, cancel_rx);
        let mut guard = drv.axe_serve.lock().await;
        *guard = Some(AxeServeChild {
            _child: child,
            stdin,
            stdout,
            stderr_tail: Arc::new(StdMutex::new(String::new())),
            generation,
            last_used: Instant::now(),
            _reaper_cancel: Some(cancel_tx),
        });
        pid
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn on_lease_released_closes_and_reaps_axe_serve_child() {
        let dcfg: DeviceConfig = serde_json::from_value(json!({
            "id": "sim-lease-close",
            "driver": "sim",
            "kind": "iphone_sim",
            "udid": "UDID-LEASE-CLOSE"
        }))
        .unwrap();
        let drv = SimDriver::new(dcfg, HostConfig::default())
            .with_axe_serve_idle_timeout(Duration::from_secs(60));
        let pid = spawn_mock_axe_pipe(&drv).await;
        assert!(drv.axe_serve.lock().await.is_some());

        drv.on_lease_released("iosmux-mcp:123:default")
            .await
            .expect("on_lease_released should succeed");
        assert!(
            drv.axe_serve.lock().await.is_none(),
            "axe_serve child must be closed immediately on lease release"
        );
        // Verify child process was reaped and is no longer alive.
        assert!(
            !std::path::Path::new(&format!("/proc/{pid}")).exists(),
            "mock axe_serve child pid {pid} should be exited and reaped"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn idle_reaper_closes_axe_serve_after_timeout_and_respects_activity() {
        let dcfg: DeviceConfig = serde_json::from_value(json!({
            "id": "sim-idle-reap",
            "driver": "sim",
            "kind": "iphone_sim",
            "udid": "UDID-IDLE-REAP"
        }))
        .unwrap();
        let drv = SimDriver::new(dcfg, HostConfig::default())
            .with_axe_serve_idle_timeout(Duration::from_millis(120));
        let pid = spawn_mock_axe_pipe(&drv).await;

        // Touch `last_used` before timeout to confirm active pipes stay alive.
        tokio::time::sleep(Duration::from_millis(70)).await;
        {
            let mut guard = drv.axe_serve.lock().await;
            let proc = guard.as_mut().expect("pipe should still be alive");
            proc.last_used = Instant::now();
        }
        tokio::time::sleep(Duration::from_millis(70)).await;
        assert!(
            drv.axe_serve.lock().await.is_some(),
            "recently used axe_serve pipe must not be reaped early"
        );

        // Now let it sit idle past the 120ms timeout.
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(
            drv.axe_serve.lock().await.is_none(),
            "idle axe_serve pipe must be reaped automatically after idle timeout"
        );
        assert!(
            !std::path::Path::new(&format!("/proc/{pid}")).exists(),
            "reaped axe_serve child pid {pid} should no longer exist"
        );
    }

    #[test]
    fn classifies_shutdown_simctl_error_as_device_parked_phase_violation() {
        for sample in [
            "An error was encountered processing the command (domain=com.apple.CoreSimulator.SimError, code=405):\nUnable to run command 'screenshot' because device is in state: Shutdown",
            "Invalid device state",
            "Unable to lookup in current state: Shutdown",
            "Error: simulator is not booted",
        ] {
            let err = classify_sim_parked_error(
                "sim-iphone",
                IosmuxError::CommandFailed {
                    cmd: "xcrun simctl io UDID screenshot".into(),
                    stderr: sample.into(),
                },
            );
            match err {
                IosmuxError::PhaseViolation { host, detail } => {
                    assert_eq!(host, "sim-iphone");
                    assert!(
                        detail.contains("DEVICE_PARKED"),
                        "expected DEVICE_PARKED for `{sample}`, got: {detail}"
                    );
                }
                other => panic!("expected PhaseViolation for `{sample}`, got: {other:?}"),
            }
        }

        let unrelated = classify_sim_parked_error(
            "sim-iphone",
            IosmuxError::CommandFailed {
                cmd: "xcrun simctl io UDID screenshot".into(),
                stderr: "ssh: connect to host macbox port 22: Operation timed out".into(),
            },
        );
        assert!(matches!(unrelated, IosmuxError::CommandFailed { .. }));
    }

    #[test]
    fn ssh_screenshot_and_cert_scripts_avoid_bsd_mktemp_suffix_bug_and_base64_overhead() {
        let rgb = build_ssh_screenshot_rgb_script("SIM-UDID-1", "/tmp/iosmux-rgb-42-99.jpg");
        assert!(rgb.contains("--type=jpeg"));
        assert!(rgb.contains("cat /tmp/iosmux-rgb-42-99.jpg"));
        assert!(rgb.contains("CoreSimulator/Devices/SIM-UDID-1/device.plist"));
        assert!(rgb.contains("plutil -extract state raw"));
        assert!(rgb.contains("\"$st\" != \"3\""));
        assert!(!rgb.contains("base64"));
        assert!(!rgb.contains("XXXXXX."));

        let png = build_ssh_screenshot_png_script("SIM-UDID-1", "/tmp/iosmux-shot-42-100.png");
        assert!(png.contains("cat /tmp/iosmux-shot-42-100.png"));
        assert!(png.contains("CoreSimulator/Devices/SIM-UDID-1/device.plist"));
        assert!(!png.contains("base64"));
        assert!(!png.contains("XXXXXX."));

        // `"booted"` alias and unsafe UDIDs skip the `device.plist` path precheck cleanly.
        assert!(build_sim_booted_precheck_fragment("booted").is_empty());
        assert!(build_sim_booted_precheck_fragment("BOOTED").is_empty());
        assert!(build_sim_booted_precheck_fragment("../escape").is_empty());
        assert!(build_sim_booted_precheck_fragment("bad udid").is_empty());

        // Precheck stderr message maps cleanly into `DEVICE_PARKED` PhaseViolation.
        let err = classify_sim_parked_error(
            "sim-iphone",
            IosmuxError::CommandFailed {
                cmd: "sim-iphone:screenshot_rgb".into(),
                stderr: "Unable to run command 'screenshot' because device is not booted (state=1)"
                    .into(),
            },
        );
        assert!(matches!(
            err,
            IosmuxError::PhaseViolation { ref detail, .. } if detail.contains("DEVICE_PARKED")
        ));

        let cert = build_ssh_trust_cert_script("SIM-UDID-1", "Zm9v");
        assert!(cert.contains("mktemp -d /tmp/iosmux-cert-XXXXXX"));
        assert!(!cert.contains("XXXXXX.pem"));
        assert!(cert.contains("add-root-cert \"$f\""));
    }

    #[test]
    fn ssh_axe_serve_and_ui_op_scripts_include_booted_precheck() {
        let axe_cmd = build_ssh_axe_serve_cmd("SIM-UDID-1");
        assert!(axe_cmd.contains("CoreSimulator/Devices/SIM-UDID-1/device.plist"));
        assert!(axe_cmd.contains("Unable to run command 'axe serve' because device is not booted"));
        assert!(axe_cmd.contains("exec axe serve --udid SIM-UDID-1"));

        let booted_alias = build_ssh_axe_serve_cmd("booted");
        assert!(!booted_alias.contains("device.plist"));
        assert!(booted_alias.contains("exec axe serve --udid booted"));

        let tap_cmd = build_ssh_ui_op_script(
            "sim-use",
            &["tap".into(), "10".into(), "20".into()],
            Some("SIM-UDID-1"),
            true,
        );
        assert!(tap_cmd.contains("CoreSimulator/Devices/SIM-UDID-1/device.plist"));
        assert!(tap_cmd.contains("Unable to run command 'sim-use' because device is not booted"));
        assert!(tap_cmd.contains("sim-use tap 10 20"));

        // `open` skips the booted precheck so backends that auto-boot remain unaffected.
        let open_cmd = build_ssh_ui_op_script(
            "agent-device",
            &["open".into(), "com.apple.Preferences".into()],
            Some("SIM-UDID-1"),
            false,
        );
        assert!(!open_cmd.contains("device.plist"));
        assert!(open_cmd.contains("agent-device open com.apple.Preferences"));

        let err = classify_sim_parked_error(
            "sim-iphone",
            IosmuxError::CommandFailed {
                cmd: "axe serve".into(),
                stderr: "axe serve exited before printing ready line: Unable to run command 'axe serve' because device is not booted (state=1)".into(),
            },
        );
        assert!(matches!(
            err,
            IosmuxError::PhaseViolation { ref detail, .. } if detail.contains("DEVICE_PARKED")
        ));
    }

    #[tokio::test]
    async fn host_health_probe_caches_static_meta_and_preserves_parse_parity() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let slot: SimHostHealthCacheEntry =
            Arc::new(Mutex::new(SimHostHealthCacheState::default()));
        let full_calls = Arc::new(AtomicUsize::new(0));
        let dynamic_calls = Arc::new(AtomicUsize::new(0));

        let full_raw = "\
== Devices ==
    iPhone 17 Pro (UDID-IPHONE) (Booted)
    iPad Pro 13-inch (M5) (UDID-IPAD) (Shutdown)
---IOSMUX_SEP---
simslim 0.19.0
---IOSMUX_SEP---
/dev/disk1s4s1 160Gi 12Gi 21Gi 36% /
---IOSMUX_SEP---
17179869184
Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free: 200000.
Pages inactive: 200000.
Pages speculative: 10000.
---IOSMUX_SEP---
DYLD_CACHE_FILES=present
";
        let dynamic_raw = "\
== Devices ==
    iPhone 17 Pro (UDID-IPHONE) (Booted)
    iPad Pro 13-inch (M5) (UDID-IPAD) (Shutdown)
---IOSMUX_SEP---
/dev/disk1s4s1 160Gi 12Gi 21Gi 36% /
---IOSMUX_SEP---
Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free: 200000.
Pages inactive: 200000.
Pages speculative: 10000.
";

        let fc = Arc::clone(&full_calls);
        let dc = Arc::clone(&dynamic_calls);
        let first = run_sim_host_health_probe_split_coalesced(
            &slot,
            Duration::from_millis(20),
            Duration::from_secs(1),
            Duration::from_secs(60),
            Duration::from_millis(40),
            move |dynamic_only| async move {
                if dynamic_only {
                    dc.fetch_add(1, Ordering::SeqCst);
                    Ok(dynamic_raw.to_string())
                } else {
                    fc.fetch_add(1, Ordering::SeqCst);
                    Ok(full_raw.to_string())
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(full_calls.load(Ordering::SeqCst), 1);
        assert_eq!(dynamic_calls.load(Ordering::SeqCst), 0);

        tokio::time::sleep(Duration::from_millis(30)).await;

        let fc2 = Arc::clone(&full_calls);
        let dc2 = Arc::clone(&dynamic_calls);
        let second = run_sim_host_health_probe_split_coalesced(
            &slot,
            Duration::from_millis(20),
            Duration::from_secs(1),
            Duration::from_secs(60),
            Duration::from_millis(40),
            move |dynamic_only| async move {
                if dynamic_only {
                    dc2.fetch_add(1, Ordering::SeqCst);
                    Ok(dynamic_raw.to_string())
                } else {
                    fc2.fetch_add(1, Ordering::SeqCst);
                    Ok(full_raw.to_string())
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(full_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            dynamic_calls.load(Ordering::SeqCst),
            1,
            "second probe after dynamic TTL should reuse cached static meta and run dynamic-only probe"
        );

        let dcfg: DeviceConfig = serde_json::from_value(json!({
            "id": "sim-iphone",
            "driver": "sim",
            "kind": "iphone_sim",
            "udid": "UDID-IPHONE"
        }))
        .unwrap();
        let host = HostConfig::default();
        assert_eq!(
            parse_sim_health_probe(&first, "UDID-IPHONE", &dcfg, &host),
            parse_sim_health_probe(&second, "UDID-IPHONE", &dcfg, &host),
            "reassembled dynamic probe must match full probe output identically"
        );

        // Verify dynamic probe omits static checks (`simslim`, `hw.memsize`, `dyld_sim_shared_cache`).
        let dyn_script = build_sim_health_dynamic_probe();
        assert!(dyn_script.contains("xcrun simctl list devices"));
        assert!(dyn_script.contains("df -Pk"));
        assert!(dyn_script.contains("vm_stat"));
        assert!(!dyn_script.contains("simslim"));
        assert!(!dyn_script.contains("hw.memsize"));
        assert!(!dyn_script.contains("dyld_sim_shared_cache"));
    }

    #[tokio::test]
    async fn host_health_static_meta_refreshes_sooner_when_degraded() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let slot: SimHostHealthCacheEntry =
            Arc::new(Mutex::new(SimHostHealthCacheState::default()));
        let full_calls = Arc::new(AtomicUsize::new(0));
        let degraded_raw = "\
== Devices ==
    iPhone 17 Pro (UDID-IPHONE) (Booted)
---IOSMUX_SEP---
simslim:missing
---IOSMUX_SEP---
/dev/disk1s4s1 160Gi 12Gi 21Gi 36% /
---IOSMUX_SEP---
17179869184
Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free: 200000.
---IOSMUX_SEP---
DYLD_CACHE_FILES=missing
";
        let recovered_raw = degraded_raw
            .replace("simslim:missing", "simslim 0.19.0")
            .replace("DYLD_CACHE_FILES=missing", "DYLD_CACHE_FILES=present");

        let fc1 = Arc::clone(&full_calls);
        let _ = run_sim_host_health_probe_split_coalesced(
            &slot,
            Duration::from_millis(10),
            Duration::from_secs(1),
            Duration::from_secs(300),
            Duration::from_millis(25),
            move |dynamic_only| async move {
                assert!(!dynamic_only);
                fc1.fetch_add(1, Ordering::SeqCst);
                Ok(degraded_raw.to_string())
            },
        )
        .await
        .unwrap();

        tokio::time::sleep(Duration::from_millis(35)).await;

        let fc2 = Arc::clone(&full_calls);
        let out = run_sim_host_health_probe_split_coalesced(
            &slot,
            Duration::from_millis(10),
            Duration::from_secs(1),
            Duration::from_secs(300),
            Duration::from_millis(25),
            move |dynamic_only| async move {
                assert!(
                    !dynamic_only,
                    "degraded static meta must expire after degraded_ttl and trigger full re-probe"
                );
                fc2.fetch_add(1, Ordering::SeqCst);
                Ok(recovered_raw)
            },
        )
        .await
        .unwrap();
        assert_eq!(full_calls.load(Ordering::SeqCst), 2);
        assert!(out.contains("simslim 0.19.0"));
        assert!(out.contains("DYLD_CACHE_FILES=present"));
    }

    #[tokio::test]
    async fn app_label_cache_coalesces_concurrent_misses_and_applies_negative_ttl() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let cache = Arc::new(Mutex::new(AppLabelCache::default()));
        let refresh_lock = Arc::new(Mutex::new(()));
        let fetch_calls = Arc::new(AtomicUsize::new(0));

        // 1. Concurrent misses coalesce into a single `list_apps` invocation.
        let c1 = Arc::clone(&cache);
        let r1 = Arc::clone(&refresh_lock);
        let f1 = Arc::clone(&fetch_calls);
        let c2 = Arc::clone(&cache);
        let r2 = Arc::clone(&refresh_lock);
        let f2 = Arc::clone(&fetch_calls);

        let (a, b) = tokio::join!(
            resolve_app_label_coalesced(
                &c1,
                &r1,
                "NocturneApp",
                Duration::from_secs(30),
                Duration::from_millis(60),
                true,
                || async move {
                    f1.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    Ok(vec![InstalledApp {
                        bundle_id: "com.example.NocturneApp".into(),
                        name: "NocturneApp".into(),
                        version: Some("1.0".into()),
                        app_type: "User".into(),
                        bundle_path: None,
                    }])
                }
            ),
            resolve_app_label_coalesced(
                &c2,
                &r2,
                "NocturneApp",
                Duration::from_secs(30),
                Duration::from_millis(60),
                true,
                || async move {
                    f2.fetch_add(1, Ordering::SeqCst);
                    Ok(Vec::new())
                }
            )
        );
        assert_eq!(a.as_deref(), Some("com.example.NocturneApp"));
        assert_eq!(b.as_deref(), Some("com.example.NocturneApp"));
        assert_eq!(
            fetch_calls.load(Ordering::SeqCst),
            1,
            "concurrent misses must coalesce into one fetch"
        );

        // 2. Failed fetch applies negative TTL so immediate retry does not storm `list_apps`.
        let err_cache = Arc::new(Mutex::new(AppLabelCache::default()));
        let err_lock = Arc::new(Mutex::new(()));
        let err_calls = Arc::new(AtomicUsize::new(0));

        let ec1 = Arc::clone(&err_calls);
        let first_err = resolve_app_label_coalesced(
            &err_cache,
            &err_lock,
            "MissingApp",
            Duration::from_secs(30),
            Duration::from_millis(60),
            true,
            || async move {
                ec1.fetch_add(1, Ordering::SeqCst);
                Err(IosmuxError::CommandFailed {
                    cmd: "simctl listapps".into(),
                    stderr: "transient ssh error".into(),
                })
            },
        )
        .await;
        assert!(first_err.is_none());
        assert_eq!(err_calls.load(Ordering::SeqCst), 1);

        let ec2 = Arc::clone(&err_calls);
        let second_during_cooldown = resolve_app_label_coalesced(
            &err_cache,
            &err_lock,
            "MissingApp",
            Duration::from_secs(30),
            Duration::from_millis(60),
            true,
            || async move {
                ec2.fetch_add(1, Ordering::SeqCst);
                Ok(Vec::new())
            },
        )
        .await;
        assert!(second_during_cooldown.is_none());
        assert_eq!(
            err_calls.load(Ordering::SeqCst),
            1,
            "negative TTL must suppress immediate re-fetch after error"
        );

        // 3. After negative TTL expires, fetch retries and recovers.
        tokio::time::sleep(Duration::from_millis(75)).await;
        let ec3 = Arc::clone(&err_calls);
        let recovered = resolve_app_label_coalesced(
            &err_cache,
            &err_lock,
            "MissingApp",
            Duration::from_secs(30),
            Duration::from_millis(60),
            true,
            || async move {
                ec3.fetch_add(1, Ordering::SeqCst);
                Ok(vec![InstalledApp {
                    bundle_id: "com.example.MissingApp".into(),
                    name: "MissingApp".into(),
                    version: None,
                    app_type: "User".into(),
                    bundle_path: None,
                }])
            },
        )
        .await;
        assert_eq!(recovered.as_deref(), Some("com.example.MissingApp"));
        assert_eq!(err_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn sim_set_condition_returns_unsupported_for_packet_shaping_and_safe_reset() {
        let cfg: DeviceConfig = serde_json::from_value(json!({
            "id": "sim-cond",
            "driver": "sim",
            "kind": "iphone_sim",
            "udid": "UDID-COND"
        }))
        .unwrap();
        let host: HostConfig = serde_json::from_value(json!({
            "transport": "local"
        }))
        .unwrap();
        let drv = SimDriver::new(cfg, host);

        for cond in [
            iosmux_core::DeviceCondition::NetworkLoss100,
            iosmux_core::DeviceCondition::NetworkVeryBad,
            iosmux_core::DeviceCondition::Network3G,
            iosmux_core::DeviceCondition::NetworkLte,
            iosmux_core::DeviceCondition::NetworkWifi,
        ] {
            let err = drv
                .set_condition(cond)
                .await
                .expect_err("CoreSimulator must reject packet-shaping condition");
            assert!(matches!(err, IosmuxError::Unsupported { .. }));
            assert!(err.to_string().contains("cosmetic-only"));
        }

        // Reset stays safe.
        drv.set_condition(iosmux_core::DeviceCondition::Reset)
            .await
            .expect("Reset is a safe no-op");
    }

    #[test]
    fn axe_serve_idempotency_classifier_distinguishes_reads_from_ui_mutations() {
        assert!(is_idempotent_axe_serve_cmd("describe-ui --minimal-keys"));
        assert!(is_idempotent_axe_serve_cmd("ping"));
        assert!(!is_idempotent_axe_serve_cmd("tap -x 100 -y 200"));
        assert!(!is_idempotent_axe_serve_cmd(
            "swipe --start-x 1 --start-y 2 --end-x 3 --end-y 4"
        ));
        assert!(!is_idempotent_axe_serve_cmd("type \"hello\""));
        assert!(!is_idempotent_axe_serve_cmd("key 40"));
        assert!(!is_idempotent_axe_serve_cmd("button home"));
        assert!(!is_idempotent_axe_serve_cmd("gesture pinch"));
        assert!(!is_idempotent_axe_serve_cmd("touch -x 10 -y 20"));
        assert!(!is_idempotent_axe_serve_cmd("unknown-cmd"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn run_axe_serve_once_does_not_retry_mutating_command_on_eof_after_write() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("iosmux-axe-noretry-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("calls.log");
        let fake_axe = dir.join("axe");

        // Fake `axe serve`: prints ready line, logs every received command, and exits (EOF)
        // immediately on any `tap` command while succeeding on `describe-ui` after 1st EOF.
        let script = format!(
            "#!/bin/sh\n\
             echo '{{\"ok\":true,\"ready\":true}}'\n\
             while IFS= read -r line; do\n\
               printf '%s\\n' \"$line\" >> \"{}\"\n\
               case \"$line\" in\n\
                 tap*) exit 0 ;;\n\
                 describe-ui*)\n\
                   if [ ! -f \"{}/retried\" ]; then\n\
                     touch \"{}/retried\"\n\
                     exit 0\n\
                   fi\n\
                   echo '{{\"ok\":true,\"data\":[]}}'\n\
                   ;;\n\
               esac\n\
             done\n",
            log_path.display(),
            dir.display(),
            dir.display(),
        );
        std::fs::write(&fake_axe, script).unwrap();
        std::fs::set_permissions(&fake_axe, std::fs::Permissions::from_mode(0o755)).unwrap();

        let cfg: DeviceConfig = serde_json::from_value(json!({
            "id": "sim-axe-noretry",
            "driver": "sim",
            "kind": "iphone_sim",
            "udid": "UDID-AXE-1",
            "sim_backend": "axe"
        }))
        .unwrap();
        let host: HostConfig = serde_json::from_value(json!({
            "transport": "local"
        }))
        .unwrap();
        let drv = SimDriver::new(cfg, host);

        // Pre-seed `axe_serve` with our fake script child directly to avoid modifying global PATH.
        let mut child = tokio::process::Command::new(&fake_axe)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let mut reader = BufReader::new(stdout);
        let mut ready = String::new();
        reader.read_line(&mut ready).await.unwrap();
        *drv.axe_serve.lock().await = Some(AxeServeChild {
            _child: child,
            stdin,
            stdout: reader,
            stderr_tail: Arc::new(StdMutex::new(String::new())),
            generation: 1,
            last_used: Instant::now(),
            _reaper_cancel: None,
        });

        let err = drv
            .run_axe_serve_once("tap -x 100 -y 200", "axe serve: tap -x 100 -y 200")
            .await
            .expect_err("mutating tap must fail closed on EOF instead of auto-retrying");
        assert!(
            err.to_string().contains("not auto-retried"),
            "unexpected error: {err}"
        );

        let recorded = std::fs::read_to_string(&log_path).unwrap();
        assert_eq!(
            recorded.lines().count(),
            1,
            "mutating tap must be sent at most ONCE, never auto-retried"
        );
        assert!(
            drv.axe_serve.lock().await.is_none(),
            "stale child must be dropped so subsequent commands reconnect"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
