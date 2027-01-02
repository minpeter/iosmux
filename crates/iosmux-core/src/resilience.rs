//! Round 15: Self-healing circuit-breaker & bounded-backoff retry middleware for `IosDriver`.
//!
//! Wraps any `Arc<dyn IosDriver>` to provide:
//! - Bounded exponential-backoff retries on transient errors (`Timeout`, transient I/O, SSH reset)
//!   strictly for **idempotent read operations** (never blindly replaying mutating taps/payments).
//! - Automatic `inner.recover()` trigger (with cooldown) after `recovery_threshold` consecutive
//!   transient failures (e.g., wedged SpringBoard / backboardd / SSH mux).
//! - Half-open circuit breaker preventing thundering-herd hangs against a dead simulator/host.
//! - Lock-free atomic metrics (`ResilienceMetrics`) for observability.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::audit::AxAuditReport;
use crate::driver::IosDriver;
use crate::error::{IosmuxError, Result};
use crate::types::{
    A11ySettings, AppArtifact, Appearance, AxSnapshot, BiometricAction, BiometricKind,
    DeviceCondition, DeviceKind, DeviceOrientation, DriverCapabilities, DynamicTypeSize,
    EdgeSwipeKind, FpsProfileReport, FrameMeta, HardwareAction, HealthReport, InstalledApp,
    KeyAction, LaunchOptions, LocationSpec, NetworkAction, PrivacyAction, RecordAction,
    RecoverResult, ResolvedTapTarget, RgbFrame, ScrollDir, SensorAction, SettleResult,
    StatusBarSpec, TapTarget,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResilienceConfig {
    /// Maximum retry attempts for idempotent read operations (0 = disabled).
    pub max_retries: usize,
    /// Initial exponential backoff delay in milliseconds.
    pub base_backoff_ms: u64,
    /// Trigger automatic `inner.recover()` after this many consecutive transient failures.
    pub recovery_threshold: u32,
    /// Open circuit breaker after this many consecutive transient failures.
    pub circuit_open_threshold: u32,
    /// Circuit-open cooldown (and minimum interval between auto-recoveries) in seconds.
    pub cooldown_secs: u64,
    /// Enable automatic `inner.recover()` when `recovery_threshold` is crossed.
    pub auto_recover: bool,
}

impl Default for ResilienceConfig {
    fn default() -> Self {
        Self {
            max_retries: 2,
            base_backoff_ms: 150,
            recovery_threshold: 3,
            circuit_open_threshold: 6,
            cooldown_secs: 15,
            auto_recover: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResilienceMetrics {
    pub total_ops: u64,
    pub retries: u64,
    pub recoveries_attempted: u64,
    pub recoveries_succeeded: u64,
    pub circuit_rejects: u64,
    pub consecutive_failures: u32,
    pub circuit_state: String,
}

#[derive(Default)]
struct BreakerTimers {
    opened_at: Option<Instant>,
    last_recovery_at: Option<Instant>,
}

/// Self-healing wrapper around any `IosDriver`.
pub struct ResilientDriver {
    inner: Arc<dyn IosDriver>,
    cfg: ResilienceConfig,
    total_ops: AtomicU64,
    retries: AtomicU64,
    recoveries_attempted: AtomicU64,
    recoveries_succeeded: AtomicU64,
    circuit_rejects: AtomicU64,
    consecutive_failures: AtomicU32,
    timers: Mutex<BreakerTimers>,
}

impl ResilientDriver {
    pub fn wrap(inner: Arc<dyn IosDriver>, cfg: ResilienceConfig) -> Self {
        Self {
            inner,
            cfg,
            total_ops: AtomicU64::new(0),
            retries: AtomicU64::new(0),
            recoveries_attempted: AtomicU64::new(0),
            recoveries_succeeded: AtomicU64::new(0),
            circuit_rejects: AtomicU64::new(0),
            consecutive_failures: AtomicU32::new(0),
            timers: Mutex::new(BreakerTimers::default()),
        }
    }

    pub fn inner(&self) -> &Arc<dyn IosDriver> {
        &self.inner
    }

    /// Snapshot current middleware metrics & circuit state.
    pub fn metrics(&self) -> ResilienceMetrics {
        let cf = self.consecutive_failures.load(Ordering::Relaxed);
        let state = {
            let guard = self.timers.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(opened) = guard.opened_at {
                if opened.elapsed() >= Duration::from_secs(self.cfg.cooldown_secs) {
                    "half_open"
                } else {
                    "open"
                }
            } else {
                "closed"
            }
        };
        ResilienceMetrics {
            total_ops: self.total_ops.load(Ordering::Relaxed),
            retries: self.retries.load(Ordering::Relaxed),
            recoveries_attempted: self.recoveries_attempted.load(Ordering::Relaxed),
            recoveries_succeeded: self.recoveries_succeeded.load(Ordering::Relaxed),
            circuit_rejects: self.circuit_rejects.load(Ordering::Relaxed),
            consecutive_failures: cf,
            circuit_state: state.to_string(),
        }
    }

    fn check_circuit(&self, op: &str) -> Result<()> {
        let mut guard = self.timers.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(opened) = guard.opened_at {
            let cooldown = Duration::from_secs(self.cfg.cooldown_secs);
            let elapsed = opened.elapsed();
            if elapsed < cooldown {
                let remaining = cooldown.saturating_sub(elapsed).as_secs().max(1);
                self.circuit_rejects.fetch_add(1, Ordering::Relaxed);
                return Err(IosmuxError::CommandFailed {
                    cmd: format!("{}:{op}", self.inner.id()),
                    stderr: format!(
                        "circuit breaker OPEN after {} consecutive failures (retry in ~{remaining}s)",
                        self.consecutive_failures.load(Ordering::Relaxed)
                    ),
                });
            }
            // Cooldown elapsed: transition to half-open probe by clearing `opened_at`.
            guard.opened_at = None;
        }
        Ok(())
    }

    fn record_success(&self) {
        self.consecutive_failures.store(0, Ordering::Relaxed);
        let mut guard = self.timers.lock().unwrap_or_else(|e| e.into_inner());
        guard.opened_at = None;
    }

    async fn record_failure(&self, err: &IosmuxError) {
        if !is_transient_error(err) {
            return;
        }
        let fails = self.consecutive_failures.fetch_add(1, Ordering::Relaxed) + 1;

        // Open circuit breaker if threshold reached.
        if self.cfg.circuit_open_threshold > 0 && fails >= self.cfg.circuit_open_threshold {
            let mut guard = self.timers.lock().unwrap_or_else(|e| e.into_inner());
            guard.opened_at = Some(Instant::now());
            return;
        }

        // Trigger auto-recover once per cooldown window if recovery_threshold is crossed.
        if self.cfg.auto_recover
            && self.cfg.recovery_threshold > 0
            && fails >= self.cfg.recovery_threshold
        {
            let should_recover = {
                let mut guard = self.timers.lock().unwrap_or_else(|e| e.into_inner());
                let due = guard
                    .last_recovery_at
                    .is_none_or(|t| t.elapsed() >= Duration::from_secs(self.cfg.cooldown_secs));
                if due {
                    guard.last_recovery_at = Some(Instant::now());
                }
                due
            };
            if should_recover {
                self.recoveries_attempted.fetch_add(1, Ordering::Relaxed);
                if let Ok(rep) = self.inner.recover().await
                    && rep.recovered
                {
                    self.recoveries_succeeded.fetch_add(1, Ordering::Relaxed);
                    self.consecutive_failures.store(0, Ordering::Relaxed);
                }
            }
        }
    }

    /// Execute an idempotent read operation with circuit-breaker + bounded exponential backoff retry.
    async fn exec_read<T, F, Fut>(&self, op: &str, mut f: F) -> Result<T>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<T>>,
    {
        self.total_ops.fetch_add(1, Ordering::Relaxed);
        self.check_circuit(op)?;

        let mut attempt = 0usize;
        loop {
            match f().await {
                Ok(v) => {
                    self.record_success();
                    return Ok(v);
                }
                Err(e) => {
                    let retryable = is_transient_error(&e);
                    self.record_failure(&e).await;
                    if !retryable || attempt >= self.cfg.max_retries {
                        return Err(e);
                    }
                    // Abort retry if circuit just tripped open.
                    if self.check_circuit(op).is_err() {
                        return Err(e);
                    }
                    attempt += 1;
                    self.retries.fetch_add(1, Ordering::Relaxed);
                    let delay_ms = self
                        .cfg
                        .base_backoff_ms
                        .saturating_mul(1u64 << (attempt - 1).min(4))
                        .min(2000);
                    if delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    }
                }
            }
        }
    }

    /// Execute a mutating / non-idempotent operation through the circuit breaker (no blind retries).
    async fn exec_write<T, F, Fut>(&self, op: &str, f: F) -> Result<T>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<T>>,
    {
        self.total_ops.fetch_add(1, Ordering::Relaxed);
        self.check_circuit(op)?;
        match f().await {
            Ok(v) => {
                self.record_success();
                Ok(v)
            }
            Err(e) => {
                self.record_failure(&e).await;
                Err(e)
            }
        }
    }
}

/// Classify whether an `IosmuxError` is transient (worth retrying / counting toward circuit breaker)
/// vs. deterministic (`Unsupported`, `Config`, `Parse`, target-not-found).
pub fn is_transient_error(err: &IosmuxError) -> bool {
    match err {
        IosmuxError::Timeout { .. } | IosmuxError::Qmp(_) => true,
        IosmuxError::Io(io_err) => !matches!(
            io_err.kind(),
            std::io::ErrorKind::PermissionDenied
                | std::io::ErrorKind::NotFound
                | std::io::ErrorKind::InvalidInput
        ),
        IosmuxError::CommandFailed { stderr, .. } => {
            let s = stderr.to_ascii_lowercase();
            crate::shell::is_transient_ssh_stderr(stderr)
                || s.contains("springboard")
                || s.contains("backboardd")
        }
        IosmuxError::Unsupported { .. }
        | IosmuxError::Config(_)
        | IosmuxError::Parse { .. }
        | IosmuxError::DeviceNotFound(_)
        | IosmuxError::NoEligibleDriver { .. }
        | IosmuxError::PhaseViolation { .. }
        | IosmuxError::Json(_) => false,
    }
}

#[async_trait]
impl IosDriver for ResilientDriver {
    fn id(&self) -> &str {
        self.inner.id()
    }

    fn kind(&self) -> DeviceKind {
        self.inner.kind()
    }

    fn host_name(&self) -> Option<&str> {
        self.inner.host_name()
    }

    fn capabilities(&self) -> DriverCapabilities {
        self.inner.capabilities()
    }

    async fn health_check(&self) -> Result<HealthReport> {
        self.exec_read("health_check", || self.inner.health_check())
            .await
    }

    async fn prepare(&self) -> Result<()> {
        self.exec_write("prepare", || self.inner.prepare()).await
    }

    async fn install(&self, artifact: &AppArtifact) -> Result<String> {
        self.exec_write("install", || self.inner.install(artifact))
            .await
    }

    async fn open(&self, bundle_id: &str) -> Result<()> {
        self.exec_write("open", || self.inner.open(bundle_id)).await
    }

    async fn terminate(&self, bundle_id: &str) -> Result<()> {
        self.exec_write("terminate", || self.inner.terminate(bundle_id))
            .await
    }

    async fn snapshot_ax(&self) -> Result<AxSnapshot> {
        self.exec_read("snapshot_ax", || self.inner.snapshot_ax())
            .await
    }

    async fn screenshot(&self, out_path: &Path) -> Result<FrameMeta> {
        self.exec_read("screenshot", || self.inner.screenshot(out_path))
            .await
    }

    async fn screenshot_rgb(&self) -> Result<Option<RgbFrame>> {
        self.exec_read("screenshot_rgb", || self.inner.screenshot_rgb())
            .await
    }

    async fn screenshot_jpeg(&self, max_dim: u32, quality: u8) -> Result<Option<Vec<u8>>> {
        self.exec_read("screenshot_jpeg", || {
            self.inner.screenshot_jpeg(max_dim, quality)
        })
        .await
    }

    async fn tap(&self, x: f32, y: f32) -> Result<()> {
        self.exec_write("tap", || self.inner.tap(x, y)).await
    }

    async fn scroll(&self, dir: ScrollDir, distance_ratio: f32) -> Result<()> {
        self.exec_write("scroll", || self.inner.scroll(dir, distance_ratio))
            .await
    }

    async fn set_appearance(&self, mode: Appearance) -> Result<()> {
        self.exec_write("set_appearance", || self.inner.set_appearance(mode))
            .await
    }

    async fn park(&self) -> Result<()> {
        self.exec_write("park", || self.inner.park()).await
    }

    async fn force_stop(&self) -> Result<()> {
        self.exec_write("force_stop", || self.inner.force_stop())
            .await
    }

    async fn on_lease_acquired(&self, owner: &str, ttl_secs: u64, reason: &str) -> Result<()> {
        self.inner.on_lease_acquired(owner, ttl_secs, reason).await
    }

    async fn on_lease_renewed(&self, owner: &str, ttl_secs: u64) -> Result<()> {
        self.inner.on_lease_renewed(owner, ttl_secs).await
    }

    async fn on_lease_released(&self, owner: &str) -> Result<()> {
        self.inner.on_lease_released(owner).await
    }

    async fn tap_target(&self, target: &TapTarget) -> Result<()> {
        self.exec_write("tap_target", || self.inner.tap_target(target))
            .await
    }

    async fn tap_target_resolved(&self, target: &TapTarget) -> Result<Option<ResolvedTapTarget>> {
        self.exec_write("tap_target", || self.inner.tap_target_resolved(target))
            .await
    }

    async fn type_text(&self, text: &str, secret: bool) -> Result<()> {
        self.exec_write("type_text", || self.inner.type_text(text, secret))
            .await
    }

    async fn press_key(&self, key: &KeyAction) -> Result<()> {
        self.exec_write("press_key", || self.inner.press_key(key))
            .await
    }

    async fn open_url(&self, url: &str) -> Result<()> {
        self.exec_write("open_url", || self.inner.open_url(url))
            .await
    }

    async fn wait_still(&self, timeout_secs: u32) -> Result<SettleResult> {
        self.exec_read("wait_still", || self.inner.wait_still(timeout_secs))
            .await
    }

    async fn logs(&self, bundle_id: Option<&str>, lines: usize) -> Result<String> {
        self.exec_read("logs", || self.inner.logs(bundle_id, lines))
            .await
    }

    async fn recover(&self) -> Result<RecoverResult> {
        // Explicit recover bypasses the circuit gate so operators can manually heal an open breaker.
        self.total_ops.fetch_add(1, Ordering::Relaxed);
        let res = self.inner.recover().await;
        if let Ok(ref rep) = res
            && rep.recovered
        {
            self.record_success();
        }
        res
    }

    fn stream_command(&self, port: Option<u16>) -> Result<Vec<String>> {
        self.inner.stream_command(port)
    }

    async fn long_press(&self, target: &TapTarget, duration_ms: u64) -> Result<()> {
        self.exec_write("long_press", || self.inner.long_press(target, duration_ms))
            .await
    }

    async fn drag(
        &self,
        from: &TapTarget,
        to: &TapTarget,
        hold_ms: u64,
        duration_ms: u64,
    ) -> Result<()> {
        self.exec_write("drag", || self.inner.drag(from, to, hold_ms, duration_ms))
            .await
    }

    async fn pinch(&self, cx: f32, cy: f32, r1: f32, r2: f32, duration_ms: u64) -> Result<()> {
        self.exec_write("pinch", || self.inner.pinch(cx, cy, r1, r2, duration_ms))
            .await
    }

    async fn set_value(&self, target: &TapTarget, value: &str) -> Result<()> {
        self.exec_write("set_value", || self.inner.set_value(target, value))
            .await
    }

    async fn fill_form(&self, fields: &[(String, String)], submit: bool) -> Result<()> {
        self.exec_write("fill_form", || self.inner.fill_form(fields, submit))
            .await
    }

    async fn set_orientation(&self, orientation: DeviceOrientation) -> Result<()> {
        self.exec_write("set_orientation", || {
            self.inner.set_orientation(orientation)
        })
        .await
    }

    async fn hardware_action(&self, action: HardwareAction) -> Result<()> {
        self.exec_write("hardware_action", || self.inner.hardware_action(action))
            .await
    }

    async fn set_content_size(&self, size: DynamicTypeSize) -> Result<()> {
        self.exec_write("set_content_size", || self.inner.set_content_size(size))
            .await
    }

    async fn set_a11y_settings(&self, settings: &A11ySettings) -> Result<()> {
        self.exec_write("set_a11y_settings", || {
            self.inner.set_a11y_settings(settings)
        })
        .await
    }

    async fn set_locale(
        &self,
        language: Option<&str>,
        locale: Option<&str>,
        timezone: Option<&str>,
    ) -> Result<()> {
        self.exec_write("set_locale", || {
            self.inner.set_locale(language, locale, timezone)
        })
        .await
    }

    async fn set_status_bar(&self, spec: &StatusBarSpec) -> Result<()> {
        self.exec_write("set_status_bar", || self.inner.set_status_bar(spec))
            .await
    }

    async fn privacy(
        &self,
        action: PrivacyAction,
        service: &str,
        bundle_id: Option<&str>,
    ) -> Result<()> {
        self.exec_write("privacy", || self.inner.privacy(action, service, bundle_id))
            .await
    }

    async fn biometric(&self, action: BiometricAction, kind: BiometricKind) -> Result<()> {
        self.exec_write("biometric", || self.inner.biometric(action, kind))
            .await
    }

    async fn push_notification(&self, bundle_id: &str, payload: &Value) -> Result<()> {
        self.exec_write("push_notification", || {
            self.inner.push_notification(bundle_id, payload)
        })
        .await
    }

    async fn keychain_reset(&self) -> Result<()> {
        self.exec_write("keychain_reset", || self.inner.keychain_reset())
            .await
    }

    async fn set_location(&self, spec: &LocationSpec) -> Result<()> {
        self.exec_write("set_location", || self.inner.set_location(spec))
            .await
    }

    async fn clipboard_set(&self, text: &str) -> Result<()> {
        self.exec_write("clipboard_set", || self.inner.clipboard_set(text))
            .await
    }

    async fn clipboard_get(&self) -> Result<String> {
        self.exec_read("clipboard_get", || self.inner.clipboard_get())
            .await
    }

    async fn add_media(&self, paths: &[PathBuf]) -> Result<()> {
        self.exec_write("add_media", || self.inner.add_media(paths))
            .await
    }

    async fn file_push(&self, local: &Path, remote: &str) -> Result<()> {
        self.exec_write("file_push", || self.inner.file_push(local, remote))
            .await
    }

    async fn file_pull(&self, remote: &str, local: &Path) -> Result<()> {
        self.exec_read("file_pull", || self.inner.file_pull(remote, local))
            .await
    }

    async fn uninstall(&self, bundle_id: &str) -> Result<()> {
        self.exec_write("uninstall", || self.inner.uninstall(bundle_id))
            .await
    }

    async fn list_apps(&self) -> Result<Vec<InstalledApp>> {
        self.exec_read("list_apps", || self.inner.list_apps()).await
    }

    async fn app_state(&self, bundle_id: Option<&str>) -> Result<Value> {
        self.exec_read("app_state", || self.inner.app_state(bundle_id))
            .await
    }

    async fn launch_app(&self, bundle_id: &str, opts: &LaunchOptions) -> Result<()> {
        self.exec_write("launch_app", || self.inner.launch_app(bundle_id, opts))
            .await
    }

    async fn crashes(&self, process_or_bundle: Option<&str>, limit: usize) -> Result<Value> {
        self.exec_read("crashes", || self.inner.crashes(process_or_bundle, limit))
            .await
    }

    async fn ax_audit(&self, dynamic_type: bool) -> Result<AxAuditReport> {
        self.exec_read("ax_audit", || self.inner.ax_audit(dynamic_type))
            .await
    }

    async fn record_video(&self, action: &RecordAction) -> Result<Value> {
        self.exec_write("record_video", || self.inner.record_video(action))
            .await
    }

    async fn profile_fps(&self, duration_secs: f64) -> Result<FpsProfileReport> {
        self.exec_read("profile_fps", || self.inner.profile_fps(duration_secs))
            .await
    }

    async fn network_ctl(&self, action: &NetworkAction) -> Result<Value> {
        self.exec_write("network_ctl", || self.inner.network_ctl(action))
            .await
    }

    async fn sensor_ctl(&self, action: &SensorAction) -> Result<Value> {
        self.exec_write("sensor_ctl", || self.inner.sensor_ctl(action))
            .await
    }

    async fn clone_device(&self, new_name: &str) -> Result<String> {
        self.exec_write("clone_device", || self.inner.clone_device(new_name))
            .await
    }

    async fn erase_device(&self) -> Result<()> {
        self.exec_write("erase_device", || self.inner.erase_device())
            .await
    }

    async fn defaults_read(&self, bundle_id: &str, key: Option<&str>) -> Result<Value> {
        self.exec_read("defaults_read", || self.inner.defaults_read(bundle_id, key))
            .await
    }

    async fn defaults_write(
        &self,
        bundle_id: &str,
        key: &str,
        value: &str,
        value_type: Option<&str>,
    ) -> Result<()> {
        self.exec_write("defaults_write", || {
            self.inner.defaults_write(bundle_id, key, value, value_type)
        })
        .await
    }

    async fn defaults_delete(&self, bundle_id: &str, key: &str) -> Result<()> {
        self.exec_write("defaults_delete", || {
            self.inner.defaults_delete(bundle_id, key)
        })
        .await
    }

    async fn trust_cert(&self, cert_path: &Path) -> Result<()> {
        self.exec_write("trust_cert", || self.inner.trust_cert(cert_path))
            .await
    }

    async fn set_condition(&self, cond: DeviceCondition) -> Result<()> {
        self.exec_write("set_condition", || self.inner.set_condition(cond))
            .await
    }

    async fn edge_swipe(&self, edge: EdgeSwipeKind) -> Result<()> {
        self.exec_write("edge_swipe", || self.inner.edge_swipe(edge))
            .await
    }

    async fn key_combo(&self, keys: &[String]) -> Result<()> {
        self.exec_write("key_combo", || self.inner.key_combo(keys))
            .await
    }

    async fn handle_alert(
        &self,
        action: &str,
        label: Option<&str>,
        confirm_risky: bool,
    ) -> Result<Value> {
        if action.eq_ignore_ascii_case("status") {
            self.exec_read("handle_alert", || {
                self.inner.handle_alert(action, label, confirm_risky)
            })
            .await
        } else {
            self.exec_write("handle_alert", || {
                self.inner.handle_alert(action, label, confirm_risky)
            })
            .await
        }
    }

    async fn ax_action(&self, target: &TapTarget, action: &str) -> Result<Value> {
        self.exec_write("ax_action", || self.inner.ax_action(target, action))
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{AxSource, HealthStatus};
    use std::sync::atomic::AtomicUsize;

    struct FlakyMockDriver {
        fail_remaining: AtomicUsize,
        recover_calls: AtomicUsize,
    }

    #[async_trait]
    impl IosDriver for FlakyMockDriver {
        fn id(&self) -> &str {
            "mock-flaky"
        }
        fn kind(&self) -> DeviceKind {
            DeviceKind::X86Sim
        }
        fn capabilities(&self) -> DriverCapabilities {
            DriverCapabilities::default()
        }
        async fn health_check(&self) -> Result<HealthReport> {
            Ok(HealthReport {
                device_id: "mock-flaky".into(),
                kind: DeviceKind::X86Sim,
                status: HealthStatus::Ready,
                summary: "ok".into(),
                details: vec![],
                checked_at: chrono::Utc::now(),
            })
        }
        async fn prepare(&self) -> Result<()> {
            Ok(())
        }
        async fn install(&self, _: &AppArtifact) -> Result<String> {
            Ok("com.test".into())
        }
        async fn open(&self, _: &str) -> Result<()> {
            Ok(())
        }
        async fn terminate(&self, _: &str) -> Result<()> {
            Ok(())
        }
        async fn snapshot_ax(&self) -> Result<AxSnapshot> {
            let prev = self.fail_remaining.load(Ordering::SeqCst);
            if prev > 0 {
                self.fail_remaining.fetch_sub(1, Ordering::SeqCst);
                return Err(IosmuxError::Timeout {
                    cmd: "ax".into(),
                    timeout_secs: 5,
                });
            }
            Ok(AxSnapshot {
                source: AxSource::X86Sim,
                point_width: 393.0,
                point_height: 852.0,
                front_bundle_id: Some("com.apple.Preferences".into()),
                rev: String::new(),
                screen_identity: String::new(),
                nodes: vec![],
            }
            .finalize())
        }
        async fn screenshot(&self, out_path: &Path) -> Result<FrameMeta> {
            Ok(FrameMeta {
                path: out_path.to_path_buf(),
                width: 1,
                height: 1,
                bytes: 0,
                captured_at: chrono::Utc::now(),
            })
        }
        async fn tap(&self, _: f32, _: f32) -> Result<()> {
            let prev = self.fail_remaining.load(Ordering::SeqCst);
            if prev > 0 {
                self.fail_remaining.fetch_sub(1, Ordering::SeqCst);
                return Err(IosmuxError::Timeout {
                    cmd: "tap".into(),
                    timeout_secs: 5,
                });
            }
            Ok(())
        }
        async fn scroll(&self, _: ScrollDir, _: f32) -> Result<()> {
            Ok(())
        }
        async fn set_appearance(&self, _: Appearance) -> Result<()> {
            Ok(())
        }
        async fn park(&self) -> Result<()> {
            Ok(())
        }
        async fn recover(&self) -> Result<RecoverResult> {
            self.recover_calls.fetch_add(1, Ordering::SeqCst);
            self.fail_remaining.store(0, Ordering::SeqCst);
            Ok(RecoverResult {
                recovered: true,
                method: "mock_recover".into(),
                elapsed_ms: 1,
                detail: "healed".into(),
            })
        }
        async fn handle_alert(
            &self,
            action: &str,
            label: Option<&str>,
            confirm_risky: bool,
        ) -> Result<Value> {
            Ok(serde_json::json!({
                "action": action,
                "label": label,
                "confirm_risky": confirm_risky,
            }))
        }
        async fn ax_action(&self, target: &TapTarget, action: &str) -> Result<Value> {
            Ok(serde_json::json!({
                "target": target,
                "action": action,
            }))
        }
    }

    #[tokio::test]
    async fn retries_transient_read_and_succeeds() {
        let mock = Arc::new(FlakyMockDriver {
            fail_remaining: AtomicUsize::new(2),
            recover_calls: AtomicUsize::new(0),
        });
        let drv = ResilientDriver::wrap(
            mock,
            ResilienceConfig {
                max_retries: 2,
                base_backoff_ms: 1,
                recovery_threshold: 5,
                circuit_open_threshold: 6,
                cooldown_secs: 10,
                auto_recover: false,
            },
        );
        let snap = drv.snapshot_ax().await.unwrap();
        assert_eq!(
            snap.front_bundle_id.as_deref(),
            Some("com.apple.Preferences")
        );
        let m = drv.metrics();
        assert_eq!(m.retries, 2);
        assert_eq!(m.consecutive_failures, 0);
        assert_eq!(m.circuit_state, "closed");
    }

    #[tokio::test]
    async fn auto_recovers_after_threshold_and_heals() {
        let mock = Arc::new(FlakyMockDriver {
            fail_remaining: AtomicUsize::new(10),
            recover_calls: AtomicUsize::new(0),
        });
        let drv = ResilientDriver::wrap(
            mock.clone(),
            ResilienceConfig {
                max_retries: 3,
                base_backoff_ms: 1,
                recovery_threshold: 2,
                circuit_open_threshold: 6,
                cooldown_secs: 10,
                auto_recover: true,
            },
        );
        let snap = drv.snapshot_ax().await.unwrap();
        assert_eq!(
            snap.front_bundle_id.as_deref(),
            Some("com.apple.Preferences")
        );
        assert_eq!(mock.recover_calls.load(Ordering::SeqCst), 1);
        let m = drv.metrics();
        assert_eq!(m.recoveries_attempted, 1);
        assert_eq!(m.recoveries_succeeded, 1);
    }

    #[tokio::test]
    async fn circuit_breaker_opens_and_fast_fails_writes() {
        let mock = Arc::new(FlakyMockDriver {
            fail_remaining: AtomicUsize::new(10),
            recover_calls: AtomicUsize::new(0),
        });
        let drv = ResilientDriver::wrap(
            mock,
            ResilienceConfig {
                max_retries: 0,
                base_backoff_ms: 1,
                recovery_threshold: 10,
                circuit_open_threshold: 2,
                cooldown_secs: 60,
                auto_recover: false,
            },
        );
        assert!(drv.tap(1.0, 2.0).await.is_err());
        assert!(drv.tap(1.0, 2.0).await.is_err());
        // 3rd call must be rejected by open breaker immediately
        let err = drv.tap(1.0, 2.0).await.unwrap_err().to_string();
        assert!(err.contains("circuit breaker OPEN"));
        let m = drv.metrics();
        assert_eq!(m.circuit_rejects, 1);
        assert_eq!(m.circuit_state, "open");
        // Manual recover heals & closes the breaker
        let rec = drv.recover().await.unwrap();
        assert!(rec.recovered);
        assert_eq!(drv.metrics().circuit_state, "closed");
    }

    #[tokio::test]
    async fn forwards_handle_alert_and_ax_action() {
        let mock = Arc::new(FlakyMockDriver {
            fail_remaining: AtomicUsize::new(0),
            recover_calls: AtomicUsize::new(0),
        });
        let drv = ResilientDriver::wrap(mock, ResilienceConfig::default());

        let alert_res = drv
            .handle_alert("accept", Some("Allow"), true)
            .await
            .unwrap();
        assert_eq!(alert_res["action"], "accept");
        assert_eq!(alert_res["label"], "Allow");
        assert_eq!(alert_res["confirm_risky"], true);

        let ax_res = drv
            .ax_action(
                &TapTarget::Ref {
                    ref_id: "@e1".into(),
                },
                "activate",
            )
            .await
            .unwrap();
        assert_eq!(ax_res["action"], "activate");
    }

    #[tokio::test]
    async fn forwards_lease_lifecycle_hooks_even_when_circuit_open() {
        struct LeaseHookMock {
            events: std::sync::Mutex<Vec<String>>,
        }

        #[async_trait]
        impl IosDriver for LeaseHookMock {
            fn id(&self) -> &str {
                "lease-hook-mock"
            }
            fn kind(&self) -> DeviceKind {
                DeviceKind::PhysicalIphone
            }
            fn capabilities(&self) -> DriverCapabilities {
                DriverCapabilities::default()
            }
            async fn health_check(&self) -> Result<HealthReport> {
                Ok(HealthReport {
                    device_id: "lease-hook-mock".into(),
                    kind: DeviceKind::PhysicalIphone,
                    status: HealthStatus::Ready,
                    summary: "ok".into(),
                    details: vec![],
                    checked_at: chrono::Utc::now(),
                })
            }
            async fn prepare(&self) -> Result<()> {
                Ok(())
            }
            async fn install(&self, _: &AppArtifact) -> Result<String> {
                Ok("com.test".into())
            }
            async fn open(&self, _: &str) -> Result<()> {
                Ok(())
            }
            async fn terminate(&self, _: &str) -> Result<()> {
                Ok(())
            }
            async fn snapshot_ax(&self) -> Result<AxSnapshot> {
                Err(IosmuxError::Timeout {
                    cmd: "ax".into(),
                    timeout_secs: 1,
                })
            }
            async fn screenshot(&self, _: &Path) -> Result<FrameMeta> {
                Err(IosmuxError::Timeout {
                    cmd: "screenshot".into(),
                    timeout_secs: 1,
                })
            }
            async fn tap(&self, _: f32, _: f32) -> Result<()> {
                Err(IosmuxError::Timeout {
                    cmd: "tap".into(),
                    timeout_secs: 1,
                })
            }
            async fn scroll(&self, _: ScrollDir, _: f32) -> Result<()> {
                Ok(())
            }
            async fn set_appearance(&self, _: Appearance) -> Result<()> {
                Ok(())
            }
            async fn park(&self) -> Result<()> {
                Ok(())
            }
            async fn on_lease_acquired(
                &self,
                owner: &str,
                ttl_secs: u64,
                reason: &str,
            ) -> Result<()> {
                self.events
                    .lock()
                    .unwrap()
                    .push(format!("acquire:{owner}:{ttl_secs}:{reason}"));
                Ok(())
            }
            async fn on_lease_renewed(&self, owner: &str, ttl_secs: u64) -> Result<()> {
                self.events
                    .lock()
                    .unwrap()
                    .push(format!("renew:{owner}:{ttl_secs}"));
                Ok(())
            }
            async fn on_lease_released(&self, owner: &str) -> Result<()> {
                self.events.lock().unwrap().push(format!("release:{owner}"));
                Ok(())
            }
        }

        let mock = Arc::new(LeaseHookMock {
            events: std::sync::Mutex::new(Vec::new()),
        });
        let drv = ResilientDriver::wrap(
            Arc::clone(&mock) as Arc<dyn IosDriver>,
            ResilienceConfig {
                max_retries: 0,
                base_backoff_ms: 1,
                recovery_threshold: 10,
                circuit_open_threshold: 1,
                cooldown_secs: 60,
                auto_recover: false,
            },
        );
        // Trip the circuit breaker open first; lease hooks must still pass through
        // so external locks are never silently dropped or leaked.
        assert!(drv.tap(1.0, 2.0).await.is_err());
        assert_eq!(drv.metrics().circuit_state, "open");

        drv.on_lease_acquired("owner-1", 60, "test-acquire")
            .await
            .unwrap();
        drv.on_lease_renewed("owner-1", 90).await.unwrap();
        drv.on_lease_released("owner-1").await.unwrap();

        let recorded = mock.events.lock().unwrap().clone();
        assert_eq!(
            recorded,
            vec![
                "acquire:owner-1:60:test-acquire".to_string(),
                "renew:owner-1:90".to_string(),
                "release:owner-1".to_string(),
            ]
        );
    }

    #[test]
    fn non_transient_io_errors_are_not_classified_as_transient() {
        for kind in [
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::NotFound,
            std::io::ErrorKind::InvalidInput,
        ] {
            assert!(!is_transient_error(&IosmuxError::Io(std::io::Error::new(
                kind, "fatal"
            ))));
        }
        for kind in [
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::TimedOut,
            std::io::ErrorKind::BrokenPipe,
        ] {
            assert!(is_transient_error(&IosmuxError::Io(std::io::Error::new(
                kind,
                "retryable"
            ))));
        }
        assert!(is_transient_error(&IosmuxError::CommandFailed {
            cmd: "ssh macbox".into(),
            stderr: "Connection timed out during banner exchange".into(),
        }));
        assert!(is_transient_error(&IosmuxError::CommandFailed {
            cmd: "ssh macbox".into(),
            stderr: "mux_client_request_session: read from master failed: Broken pipe".into(),
        }));
    }
}
