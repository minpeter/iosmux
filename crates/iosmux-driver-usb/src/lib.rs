mod ax;
mod commands;
mod daemon;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::Utc;
use iosmux_core::{
    AppArtifact, Appearance, AxSnapshot, AxSource, DeviceConfig, DeviceKind, DeviceOrientation,
    DriverCapabilities, EdgeSwipeKind, FrameMeta, HardwareAction, HealthReport, HealthStatus,
    InstalledApp, IosDriver, IosmuxError, KeyAction, LocationSpec, NetworkAction, RecordAction,
    RecoverResult, ResolvedTapTarget, Result, RgbFrame, ScrollDir, SettleResult, TapTarget,
    scrub_secret, scrub_secret_in_error,
};
use serde_json::{Value, json};
use tokio::process::Command;

pub use ax::parse_agent_iphone_ax;
pub use commands::{StatusRsdCapabilities, parse_apps_json, parse_status_rsd_capabilities};
pub use daemon::{resolve_agent_iphone_socket, resolve_agent_iphone_socket_for_device};

use ax::{has_keyboard_or_text_input, resolve_tap_target_point};
use commands::{
    DeviceSelection, build_alert_act_and_cli, build_appearance_subcmd,
    build_ax_action_payload_and_cli, build_crashes_subcmd, build_drag_subcmd,
    build_edge_swipe_subcmd, build_file_pull_subcmd, build_file_push_subcmd, build_fill_act_json,
    build_go_ios_location_args, build_hardware_action_subcmd, build_key_combo_spec,
    build_location_subcmd, build_long_press_act_json, build_network_ctl_subcmd,
    build_open_url_subcmd, build_orientation_subcmd, build_pinch_act_json, build_press_key_subcmd,
    build_record_subcmd, build_scroll_subcmd, build_syslog_subcmd, build_tap_target_subcmd,
    build_type_text_subcmd, build_uninstall_subcmd, clamp_scroll_ratio, enrich_control_lock_error,
    format_syslog_output, is_tailnet_ip, map_condition_to_dvt_profile, parse_clipboard_get_value,
    parse_go_ios_device_list, parse_json_or_raw, scroll_duration_secs, select_device_from_list,
    unique_capture_filename, unique_screenshot_filename, zero_wda_diagnostic,
};
use daemon::{
    DaemonCallOutcome, call_daemon_rpc, classify_cli_error, probe_usbmuxd_socket,
    resolve_agent_iphone_socket_for_fields,
};

/// Minimum consecutive low-byte HEVC P-frames (or identical AX `rev` polls) required
/// before declaring a live screen visually settled (`iospilot` heuristic).
pub const MIN_SETTLED_FRAMES: usize = 3;

/// Default maximum foreground AX elements requested from `agent-iphone ax --max-elements`.
const DEFAULT_AX_MAX_ELEMENTS: &str = "250";

/// Default port for `agent-iphone serve-mirror`.
const DEFAULT_MIRROR_PORT: u16 = 8765;

/// TTL for per-driver cached `agent-iphone` daemon socket discovery.
const DAEMON_SOCKET_CACHE_TTL: Duration = Duration::from_secs(5);

struct CachedDaemonSocket {
    path: Option<PathBuf>,
    resolved_at: Instant,
    verified_reachable: bool,
}

/// Physical USB / Wi-Fi CoreDevice iPhone / iPad driver backed by `agent-iphone`
/// (Rust `idevice` / `usbmuxd` / iOS 27+ zero-WDA `com.apple.coredevice.displayservice`).
pub struct UsbDriver {
    cfg: DeviceConfig,
    /// Active `(owner, session_key, generation)` tuple synchronized with `agent-iphone`
    /// `control_lock` when `bridge_control_lock = true`.
    active_lock: std::sync::RwLock<Option<(String, String, u64)>>,
    /// Async mutex serializing `control_lock` acquire / renew / release / park transitions
    /// so concurrent lifecycle calls cannot interleave or clobber a newer lease.
    lock_transition_mu: tokio::sync::Mutex<()>,
    /// Monotonic generation counter for `active_lock` transitions.
    lock_generation: std::sync::atomic::AtomicU64,
    /// Per-driver 5s TTL cache for discovered `agent-iphone` daemon Unix socket path
    /// (populated off-thread via `spawn_blocking` to keep Tokio worker threads non-blocking).
    socket_cache: std::sync::Mutex<Option<CachedDaemonSocket>>,
}

impl UsbDriver {
    pub fn new(cfg: DeviceConfig) -> Self {
        Self {
            cfg,
            active_lock: std::sync::RwLock::new(None),
            lock_transition_mu: tokio::sync::Mutex::new(()),
            lock_generation: std::sync::atomic::AtomicU64::new(0),
            socket_cache: std::sync::Mutex::new(None),
        }
    }

    fn default_lock_identity(&self) -> (String, String) {
        let base = format!("iosmux:{}", self.cfg.id);
        (base.clone(), base)
    }

    fn lock_identity_for_owner(&self, owner: &str) -> (String, String) {
        let trimmed = owner.trim();
        if trimmed.is_empty() {
            return self.default_lock_identity();
        }
        let safe_owner: String = trimmed.chars().take(128).collect();
        let key = format!("iosmux:{}:{safe_owner}", self.cfg.id);
        (safe_owner, key)
    }

    fn current_lock_identity(&self) -> (String, String) {
        if let Some((owner, key, _gen)) = self
            .active_lock
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            return (owner, key);
        }
        if let Ok(env_owner) = std::env::var("IOSMUX_LEASE_OWNER") {
            let trimmed = env_owner.trim();
            if !trimmed.is_empty() {
                return self.lock_identity_for_owner(trimmed);
            }
        }
        self.default_lock_identity()
    }

    fn rpc_accepts_session_key(method: &str) -> bool {
        matches!(
            method,
            "control_lock"
                | "phone_control_lock"
                | "act"
                | "phone_act"
                | "read"
                | "phone_read"
                | "observe"
                | "phone_observe"
                | "clipboard_get"
                | "clipboard_set"
                | "alert_status"
                | "dnd"
                | "fill_secret"
                | "push"
                | "pull"
                | "wait_ready"
        )
    }

    async fn bridge_acquire_control_lock(
        &self,
        owner: &str,
        session_key: &str,
        ttl_secs: u64,
        reason: &str,
    ) -> Result<()> {
        let ttl = ttl_secs.clamp(1, 3600);
        let safe_owner: String = {
            let t = owner.trim();
            if t.is_empty() {
                format!("iosmux:{}", self.cfg.id)
            } else {
                t.chars().take(128).collect()
            }
        };
        let safe_reason: String = {
            let t = reason.trim();
            if t.is_empty() {
                "iosmux lease".to_string()
            } else {
                t.chars().take(512).collect()
            }
        };

        if let Some(res) = self
            .try_daemon_rpc(
                "control_lock",
                json!({
                    "operation": "acquire",
                    "session_key": session_key,
                    "owner": safe_owner,
                    "reason": safe_reason,
                    "ttl": ttl,
                }),
            )
            .await
        {
            res?;
            return Ok(());
        }

        let ttl_str = ttl.to_string();
        let subcmd = [
            "lock",
            "acquire",
            "--owner",
            safe_owner.as_str(),
            "--reason",
            safe_reason.as_str(),
            "--ttl",
            ttl_str.as_str(),
        ];
        let args = self.build_cli_args(true, None, &subcmd);
        self.run_cli_with_options_and_session(&args, None, None, None, Some(session_key))
            .await?;
        Ok(())
    }

    async fn bridge_release_control_lock(&self, owner: &str, session_key: &str) -> Result<()> {
        let safe_owner: String = {
            let t = owner.trim();
            if t.is_empty() {
                format!("iosmux:{}", self.cfg.id)
            } else {
                t.chars().take(128).collect()
            }
        };

        if let Some(res) = self
            .try_daemon_rpc(
                "control_lock",
                json!({
                    "operation": "release",
                    "session_key": session_key,
                    "owner": safe_owner,
                    "end_keep_awake": false,
                }),
            )
            .await
        {
            res?;
            return Ok(());
        }

        let subcmd = ["lock", "release", "--owner", safe_owner.as_str()];
        let args = self.build_cli_args(true, None, &subcmd);
        self.run_cli_with_options_and_session(&args, None, None, None, Some(session_key))
            .await?;
        Ok(())
    }

    fn bin(&self) -> &str {
        self.cfg
            .agent_iphone_cmd
            .as_deref()
            .unwrap_or("agent-iphone")
    }

    fn uses_standard_binary(&self) -> bool {
        let bin = self.bin().trim();
        bin == "agent-iphone"
            || Path::new(bin)
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n == "agent-iphone")
    }

    fn default_point_size(&self) -> (f32, f32) {
        if self.cfg.kind.is_ipad() {
            (1032.0, 1376.0)
        } else {
            (393.0, 852.0)
        }
    }

    async fn resolve_socket_uncached(&self) -> Option<PathBuf> {
        let cfg_socket = self.cfg.agent_iphone_socket.clone();
        let cfg_runtime_dir = self.cfg.agent_iphone_runtime_dir.clone();
        let udid = self.cfg.udid.clone();
        let path = tokio::task::spawn_blocking(move || {
            resolve_agent_iphone_socket_for_fields(
                cfg_socket.as_deref(),
                cfg_runtime_dir.as_deref(),
                udid.as_deref(),
            )
        })
        .await
        .ok()
        .flatten();
        if let Ok(mut guard) = self.socket_cache.lock() {
            *guard = Some(CachedDaemonSocket {
                path: path.clone(),
                resolved_at: Instant::now(),
                verified_reachable: false,
            });
        }
        path
    }

    async fn resolved_socket_cached(&self) -> (Option<PathBuf>, bool) {
        if let Ok(guard) = self.socket_cache.lock()
            && let Some(entry) = guard.as_ref()
            && entry.resolved_at.elapsed() < DAEMON_SOCKET_CACHE_TTL
        {
            return (entry.path.clone(), entry.verified_reachable);
        }
        (self.resolve_socket_uncached().await, false)
    }

    fn mark_socket_reachable(&self, sock: &Path) {
        if let Ok(mut guard) = self.socket_cache.lock()
            && let Some(entry) = guard.as_mut()
            && entry.path.as_deref() == Some(sock)
        {
            entry.verified_reachable = true;
        }
    }

    fn invalidate_socket_cache(&self) {
        if let Ok(mut guard) = self.socket_cache.lock() {
            *guard = None;
        }
    }

    async fn try_daemon_rpc_with_timeout(
        &self,
        method: &str,
        mut params: Value,
        timeout: Duration,
    ) -> Option<Result<Value>> {
        if !self.uses_standard_binary() {
            return None;
        }
        let (sock_opt, was_verified_cache) = self.resolved_socket_cached().await;
        let mut sock = sock_opt?;
        let bridge_enabled = self.cfg.effective_bridge_control_lock();
        if let Some(obj) = params.as_object_mut() {
            if !obj.contains_key("udid")
                && let Some(udid) = self
                    .cfg
                    .udid
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                obj.insert("udid".into(), Value::String(udid.to_string()));
            }
            if bridge_enabled
                && Self::rpc_accepts_session_key(method)
                && !obj.contains_key("session_key")
            {
                let (_, key) = self.current_lock_identity();
                obj.insert("session_key".into(), Value::String(key));
            }
        }
        let mut outcome = call_daemon_rpc(&sock, method, &params, timeout).await;
        if matches!(outcome, DaemonCallOutcome::Unreachable) && was_verified_cache {
            // Previously healthy daemon disappeared or rotated to a new socket path:
            // invalidate cache and retry once if re-discovery finds a different socket.
            self.invalidate_socket_cache();
            if let Some(fresh_sock) = self.resolve_socket_uncached().await
                && fresh_sock != sock
            {
                sock = fresh_sock;
                outcome = call_daemon_rpc(&sock, method, &params, timeout).await;
            }
        }
        match outcome {
            DaemonCallOutcome::Unreachable => None,
            DaemonCallOutcome::Response(Ok(val)) => {
                self.mark_socket_reachable(&sock);
                Some(Ok(val))
            }
            DaemonCallOutcome::Response(Err(err)) => {
                self.mark_socket_reachable(&sock);
                let err = match err {
                    IosmuxError::PhaseViolation { detail, .. } => IosmuxError::PhaseViolation {
                        host: self.cfg.id.clone(),
                        detail,
                    },
                    other => other,
                };
                Some(Err(enrich_control_lock_error(
                    &self.cfg.id,
                    err,
                    bridge_enabled,
                )))
            }
        }
    }

    async fn try_daemon_rpc(&self, method: &str, params: Value) -> Option<Result<Value>> {
        self.try_daemon_rpc_with_timeout(
            method,
            params,
            Duration::from_secs(self.command_timeout_secs()),
        )
        .await
    }

    async fn run_act_payload(&self, payload: Value) -> Result<Value> {
        if let Some(res) = self.try_daemon_rpc("act", payload.clone()).await {
            return res;
        }
        let encoded = serde_json::to_string(&payload).map_err(|e| IosmuxError::Parse {
            context: "agent-iphone act payload".into(),
            detail: e.to_string(),
        })?;
        let raw = self.run_cli_control(&["act", &encoded]).await?;
        Ok(parse_json_or_raw(&raw))
    }

    async fn resolve_target_point_with_guard(
        &self,
        target: &TapTarget,
        op_name: &str,
    ) -> Result<(f32, f32)> {
        if let TapTarget::Point { x, y } = target {
            return Ok((*x, *y));
        }
        let snap = self.snapshot_ax().await?;
        let node = snap
            .resolve_target(target)
            .ok_or_else(|| IosmuxError::CommandFailed {
                cmd: format!("{}:{op_name}", self.cfg.id),
                stderr: format!("target {target:?} not found in current AX tree"),
            })?;
        if node.occluded {
            return Err(IosmuxError::CommandFailed {
                cmd: format!("{}:{op_name}", self.cfg.id),
                stderr: format!(
                    "target \"{}\" is occluded by {}",
                    node.label,
                    node.under.as_deref().unwrap_or("an overlapping overlay")
                ),
            });
        }
        Ok(node.tap_point())
    }

    fn command_timeout_secs(&self) -> u64 {
        self.cfg.timeout_secs.max(15)
    }

    fn build_cli_args(
        &self,
        allow_control: bool,
        udid_override: Option<&str>,
        subcommand_args: &[&str],
    ) -> Vec<String> {
        let mut args = Vec::with_capacity(subcommand_args.len() + 5);
        if allow_control {
            args.push("--allow-control".to_string());
        }
        if let Some(udid) = udid_override
            .or(self.cfg.udid.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            args.push("--udid".to_string());
            args.push(udid.to_string());
        }
        if let Some(host) = self
            .cfg
            .device_ip
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if is_tailnet_ip(host) {
                args.push("--tailnet-ip".to_string());
            } else {
                args.push("--wifi-host".to_string());
            }
            args.push(host.to_string());
        }
        args.extend(subcommand_args.iter().map(|s| (*s).to_string()));
        args
    }

    fn build_cli_args_owned(
        &self,
        allow_control: bool,
        udid_override: Option<&str>,
        subcommand_args: &[String],
    ) -> Vec<String> {
        let refs: Vec<&str> = subcommand_args.iter().map(String::as_str).collect();
        self.build_cli_args(allow_control, udid_override, &refs)
    }

    async fn run_cli_with_options(
        &self,
        args: &[String],
        display_cmd: Option<&str>,
        secret_to_scrub: Option<&str>,
        timeout_override: Option<Duration>,
    ) -> Result<String> {
        let session_override = self
            .cfg
            .effective_bridge_control_lock()
            .then(|| self.current_lock_identity().1);
        self.run_cli_with_options_and_session(
            args,
            display_cmd,
            secret_to_scrub,
            timeout_override,
            session_override.as_deref(),
        )
        .await
    }

    async fn run_cli_with_options_and_session(
        &self,
        args: &[String],
        display_cmd: Option<&str>,
        secret_to_scrub: Option<&str>,
        timeout_override: Option<Duration>,
        session_key: Option<&str>,
    ) -> Result<String> {
        let timeout =
            timeout_override.unwrap_or_else(|| Duration::from_secs(self.command_timeout_secs()));
        let cmd_label = display_cmd
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("{} {}", self.bin(), args.join(" ")));

        let mut attempt = 0u8;
        let out = loop {
            let mut cmd = Command::new(self.bin());
            cmd.args(args).kill_on_drop(true);
            if let Some(sock) = self
                .cfg
                .agent_iphone_socket
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                cmd.env("AGENT_IPHONE_SOCKET", sock);
            }
            if let Some(runtime_dir) = self
                .cfg
                .agent_iphone_runtime_dir
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                cmd.env("AGENT_IPHONE_RUNTIME_DIR", runtime_dir);
            }
            if let Some(sk) = session_key.map(str::trim).filter(|s| !s.is_empty()) {
                cmd.env("AGENT_IPHONE_SESSION", sk);
            }

            match tokio::time::timeout(timeout, cmd.output()).await {
                Ok(Ok(out)) => break out,
                Ok(Err(err))
                    if err.kind() == std::io::ErrorKind::ExecutableFileBusy && attempt < 3 =>
                {
                    attempt += 1;
                    tokio::time::sleep(Duration::from_millis(25 * u64::from(attempt))).await;
                }
                Ok(Err(err)) => return Err(IosmuxError::spawn_failed(self.bin(), err)),
                Err(_) => {
                    return Err(IosmuxError::Timeout {
                        cmd: cmd_label,
                        timeout_secs: timeout.as_secs().max(1),
                    });
                }
            }
        };

        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let (safe_stdout, safe_stderr) = if let Some(secret) = secret_to_scrub {
                (scrub_secret(&stdout, secret), scrub_secret(&stderr, secret))
            } else {
                (stdout, stderr.into_owned())
            };
            let classified = classify_cli_error(
                &self.cfg.id,
                &cmd_label,
                out.status,
                &safe_stdout,
                &safe_stderr,
            );
            return Err(enrich_control_lock_error(
                &self.cfg.id,
                classified,
                self.cfg.effective_bridge_control_lock(),
            ));
        }
        Ok(stdout)
    }

    async fn run_cli_raw(&self, args: &[String]) -> Result<String> {
        self.run_cli_with_options(args, None, None, None).await
    }

    async fn run_cli_ro(&self, subcommand_args: &[&str]) -> Result<String> {
        let args = self.build_cli_args(false, None, subcommand_args);
        self.run_cli_raw(&args).await
    }

    async fn run_cli_control(&self, subcommand_args: &[&str]) -> Result<String> {
        let args = self.build_cli_args(true, None, subcommand_args);
        self.run_cli_raw(&args).await
    }

    fn build_status_health_report(
        &self,
        caps: &StatusRsdCapabilities,
        udid: &str,
        transport: &str,
        mut details: Vec<String>,
    ) -> HealthReport {
        let product = caps.product_type.as_deref().unwrap_or("unknown");
        let ios_ver = caps.ios_version.as_deref().unwrap_or("unknown");
        let zero_wda_svcs = caps.zero_wda_service_names();
        let rsd_label = if zero_wda_svcs.is_empty() {
            "none".to_string()
        } else {
            zero_wda_svcs.join(",")
        };
        let (effective_mode, zero_wda_note) =
            zero_wda_diagnostic(self.cfg.prefer_zero_wda_ios27, caps);
        details.push(format!("product_type={product}"));
        details.push(format!("ios_version={ios_ver}"));
        details.push(format!("transport={transport}"));
        details.push(format!("rsd_zero_wda_services={rsd_label}"));
        details.push(format!("zero_wda_ready={}", caps.is_zero_wda_ready()));
        details.push(format!("effective_mode={effective_mode}"));
        details.push(format!("zero_wda_diagnostic={zero_wda_note}"));
        if let Some(locked) = caps.locked {
            details.push(format!("locked={locked}"));
        }
        if let Some(ddi) = caps.ddi_mounted {
            details.push(format!("ddi_mounted={ddi}"));
        }
        let summary = format!(
            "Physical iOS {product} (iOS {ios_ver}, {transport}, {udid}, mode: {effective_mode}, RSD: {rsd_label})"
        );
        HealthReport {
            device_id: self.cfg.id.clone(),
            kind: self.cfg.kind,
            status: if caps.connected {
                HealthStatus::Ready
            } else {
                HealthStatus::Degraded
            },
            summary,
            details,
            checked_at: Utc::now(),
        }
    }

    async fn snapshot_ax_via_daemon(&self) -> Option<Result<AxSnapshot>> {
        let source = if self.cfg.prefer_zero_wda_ios27 {
            AxSource::CoreDeviceZeroWda
        } else {
            AxSource::Wda
        };
        let (dw, dh) = self.default_point_size();
        let res = self
            .try_daemon_rpc(
                "read",
                json!({
                    "app_only": false,
                    "include_offscreen": false,
                    "full": false,
                    "raw": false
                }),
            )
            .await?;
        Some(res.and_then(|val| {
            let raw = serde_json::to_string(&val).map_err(|e| IosmuxError::Parse {
                context: "agent-iphone daemon:read".into(),
                detail: e.to_string(),
            })?;
            parse_agent_iphone_ax(&raw, source, dw, dh)
        }))
    }

    async fn tap_via_ax_snapshot(
        &self,
        snap: AxSnapshot,
        target: &TapTarget,
    ) -> Result<ResolvedTapTarget> {
        let node = snap
            .resolve_target(target)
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
        Ok(receipt)
    }
}

#[async_trait]
impl IosDriver for UsbDriver {
    fn id(&self) -> &str {
        &self.cfg.id
    }

    fn kind(&self) -> DeviceKind {
        self.cfg.kind
    }

    fn capabilities(&self) -> DriverCapabilities {
        DriverCapabilities {
            supports_source_build: false,
            supports_arm64_ipa: true,
            supports_simulator_app: false,
            native_ax_tree: true,
            instant_appearance: true,
            deterministic_status_bar: false,
            fast_resume: true,
            split_view: self.cfg.kind.is_ipad(),
            zero_wda: self.cfg.prefer_zero_wda_ios27,
        }
    }

    async fn health_check(&self) -> Result<HealthReport> {
        let (resolved_sock, _) = self.resolved_socket_cached().await;
        let usbmux_socket = probe_usbmuxd_socket(resolved_sock.as_deref()).await;
        let usbmux_exists = usbmux_socket.is_some();
        let usbmux_path_detail = usbmux_socket
            .as_deref()
            .filter(|p| *p != Path::new("/var/run/usbmuxd"))
            .map(|p| format!("usbmuxd_socket_path={}", p.display()));
        let devices_args = vec!["devices".to_string()];

        // If a specific host (Tailscale/Wi-Fi) is configured, allow a slightly wider 3.5s
        // WAN status budget and bypass the local mDNS/devices.json gate when `status` succeeds.
        let configured_host = self
            .cfg
            .device_ip
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let configured_udid = self
            .cfg
            .udid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let status_budget = if configured_host.is_some() {
            Duration::from_millis(3500)
        } else {
            Duration::from_millis(2500)
        };

        // Fast-path: call `status` directly on the local `agent-iphone daemon` socket instead
        // of burning a redundant `ping` RTT beforehand. `try_daemon_rpc_with_timeout` returns
        // `None` when the socket is missing/refused (or non-standard binary), preserving the
        // `cli_fallback` path while saving one Unix socket round-trip on every healthy poll.
        let daemon_status_budget = status_budget.max(Duration::from_secs(4));
        let daemon_ipc_state = match self
            .try_daemon_rpc_with_timeout("status", json!({}), daemon_status_budget)
            .await
        {
            Some(Ok(val)) => {
                if let Ok(raw_status) = serde_json::to_string(&val)
                    && let Some(caps) = parse_status_rsd_capabilities(&raw_status)
                {
                    let mut details = vec![
                        format!("usbmuxd_socket={usbmux_exists}"),
                        "daemon_ipc=connected".to_string(),
                        format!("prefer_zero_wda_ios27={}", self.cfg.prefer_zero_wda_ios27),
                    ];
                    if let Some(ref up) = usbmux_path_detail {
                        details.push(up.clone());
                    }
                    if let Some(ref sock) = resolved_sock {
                        details.push(format!("daemon_socket={}", sock.display()));
                    }
                    let udid = caps.udid.as_deref().or(configured_udid).unwrap_or("?");
                    details.push(format!("udid={udid}"));
                    if let Some(host) = configured_host {
                        details.push(format!("endpoint={host}"));
                    }
                    let transport = caps.transport.as_deref().unwrap_or("wifi");
                    return Ok(self.build_status_health_report(&caps, udid, transport, details));
                }
                "connected"
            }
            Some(Err(err)) => {
                let mut details = vec![
                    format!("usbmuxd_socket={usbmux_exists}"),
                    "daemon_ipc=connected".to_string(),
                    format!("prefer_zero_wda_ios27={}", self.cfg.prefer_zero_wda_ios27),
                    format!("daemon_status_error={err}"),
                ];
                if let Some(ref up) = usbmux_path_detail {
                    details.push(up.clone());
                }
                if let Some(ref sock) = resolved_sock {
                    details.push(format!("daemon_socket={}", sock.display()));
                }
                if let Some(u) = configured_udid {
                    details.push(format!("udid={u}"));
                }
                if let Some(host) = configured_host {
                    details.push(format!("endpoint={host}"));
                }
                return Ok(HealthReport {
                    device_id: self.cfg.id.clone(),
                    kind: self.cfg.kind,
                    status: HealthStatus::Degraded,
                    summary: format!(
                        "agent-iphone daemon reachable, but device status probe failed: {err}"
                    ),
                    details,
                    checked_at: Utc::now(),
                });
            }
            None => "cli_fallback",
        };

        // Direct explicit host (e.g. Tailscale WAN IP) probe: `agent-iphone devices` only
        // enumerates USB + local `devices.json`, so probe `status` directly when `host` is set.
        if let Some(host) = configured_host {
            let status_args = self.build_cli_args(false, configured_udid, &["status"]);
            let mut details = vec![
                format!("usbmuxd_socket={usbmux_exists}"),
                format!("daemon_ipc={daemon_ipc_state}"),
                format!("prefer_zero_wda_ios27={}", self.cfg.prefer_zero_wda_ios27),
                format!("endpoint={host}"),
            ];
            if let Some(ref up) = usbmux_path_detail {
                details.push(up.clone());
            }
            if let Some(u) = configured_udid {
                details.push(format!("udid={u}"));
            }
            return match self
                .run_cli_with_options(&status_args, None, None, Some(status_budget))
                .await
            {
                Ok(status_out) => {
                    if let Some(caps) = parse_status_rsd_capabilities(&status_out) {
                        let udid = caps.udid.as_deref().or(configured_udid).unwrap_or("?");
                        let transport = caps.transport.as_deref().unwrap_or("wifi");
                        Ok(self.build_status_health_report(&caps, udid, transport, details))
                    } else {
                        details.push("status_probe=unparseable_or_error".into());
                        Ok(HealthReport {
                            device_id: self.cfg.id.clone(),
                            kind: self.cfg.kind,
                            status: HealthStatus::Degraded,
                            summary: format!(
                                "Physical iOS device at {host} — status payload unavailable"
                            ),
                            details,
                            checked_at: Utc::now(),
                        })
                    }
                }
                Err(err) => {
                    details.push(format!("status_error={err}"));
                    Ok(HealthReport {
                        device_id: self.cfg.id.clone(),
                        kind: self.cfg.kind,
                        status: HealthStatus::Degraded,
                        summary: format!("Physical iOS device at {host} — unreachable via status"),
                        details,
                        checked_at: Utc::now(),
                    })
                }
            };
        }

        // Run `devices` before `status` sequentially so two `agent-iphone` CLI subprocesses
        // never contend for the same USB `nusb` interface at the same instant.
        let devices_res = self.run_cli_raw(&devices_args).await;

        match devices_res {
            Ok(out) => {
                let v: Value = serde_json::from_str(out.trim()).unwrap_or(Value::Null);
                let devices = v
                    .get("devices")
                    .and_then(Value::as_array)
                    .map(Vec::as_slice);

                let mut details = vec![
                    format!("usbmuxd_socket={usbmux_exists}"),
                    format!("daemon_ipc={daemon_ipc_state}"),
                    format!("prefer_zero_wda_ios27={}", self.cfg.prefer_zero_wda_ios27),
                ];
                if let Some(ref up) = usbmux_path_detail {
                    details.push(up.clone());
                }

                let d = match select_device_from_list(devices, self.cfg.udid.as_deref()) {
                    DeviceSelection::Matched(dev) => dev,
                    DeviceSelection::ConfiguredMissing {
                        configured_udid,
                        attached_udids,
                    } => {
                        details.push(format!("configured_udid={configured_udid}"));
                        details.push(format!("attached_udids=[{}]", attached_udids.join(", ")));
                        return Ok(HealthReport {
                            device_id: self.cfg.id.clone(),
                            kind: self.cfg.kind,
                            status: HealthStatus::Unavailable,
                            summary: format!(
                                "configured UDID {configured_udid} not connected; attached: [{}]",
                                attached_udids.join(", ")
                            ),
                            details,
                            checked_at: Utc::now(),
                        });
                    }
                    DeviceSelection::NoneAttached => {
                        return Ok(HealthReport {
                            device_id: self.cfg.id.clone(),
                            kind: self.cfg.kind,
                            status: HealthStatus::Parked,
                            summary: "No physical USB/Wi-Fi iOS device attached".into(),
                            details,
                            checked_at: Utc::now(),
                        });
                    }
                };

                let udid = d.get("udid").and_then(Value::as_str).unwrap_or("?");
                let conn = d
                    .get("connection_type")
                    .and_then(Value::as_str)
                    .unwrap_or("usb");
                let dev_transport = d.get("transport").and_then(Value::as_str);
                let addr = d.get("address").and_then(Value::as_str).unwrap_or("");
                details.push(format!("udid={udid}"));
                if !addr.is_empty() {
                    details.push(format!("endpoint={addr}"));
                }

                let is_usb_attached = conn.eq_ignore_ascii_case("usb")
                    || dev_transport.is_some_and(|t| t.eq_ignore_ascii_case("usb"));
                let udid_opt = (udid != "?").then_some(udid);
                let status_args = self.build_cli_args(false, udid_opt, &["status"]);
                // Allow 4s for cabled USB CoreDevice tunnel setup and 2.5s for saved Wi-Fi
                // CLI fallback probes (Wi-Fi cold status RTT is ~1.4s on iOS 27).
                let budget = if is_usb_attached {
                    Duration::from_millis(4000)
                } else {
                    Duration::from_millis(2500)
                };
                let status_res = self
                    .run_cli_with_options(&status_args, None, None, Some(budget))
                    .await;
                match status_res {
                    Ok(status_out) => {
                        if let Some(caps) = parse_status_rsd_capabilities(&status_out) {
                            let transport =
                                caps.transport.as_deref().or(dev_transport).unwrap_or(conn);
                            Ok(self.build_status_health_report(&caps, udid, transport, details))
                        } else {
                            if let Some(t) = dev_transport {
                                details.push(format!("transport={t}"));
                            }
                            details.push("status_probe=unparseable_or_error".into());
                            Ok(HealthReport {
                                device_id: self.cfg.id.clone(),
                                kind: self.cfg.kind,
                                status: HealthStatus::Degraded,
                                summary: format!(
                                    "Physical iOS device paired ({udid}, {conn}) — status payload unavailable"
                                ),
                                details,
                                checked_at: Utc::now(),
                            })
                        }
                    }
                    Err(err) => {
                        if let Some(t) = dev_transport {
                            details.push(format!("transport={t}"));
                        }
                        details.push(format!("status_error={err}"));
                        Ok(HealthReport {
                            device_id: self.cfg.id.clone(),
                            kind: self.cfg.kind,
                            status: HealthStatus::Degraded,
                            summary: format!(
                                "Physical iOS device paired ({udid}, {conn}) — unreachable via status"
                            ),
                            details,
                            checked_at: Utc::now(),
                        })
                    }
                }
            }
            Err(err) => {
                // Automatic fallback: if `agent-iphone` fails or is missing, try `go-ios` (`ios list --details`)
                // out-of-process so physical device inventory still degrades gracefully.
                if let Some(report) = self
                    .try_go_ios_health_fallback(usbmux_exists, daemon_ipc_state, &err)
                    .await
                {
                    return Ok(report);
                }
                let mut details = vec![
                    format!("usbmuxd_socket={usbmux_exists}"),
                    format!("daemon_ipc={daemon_ipc_state}"),
                    format!("prefer_zero_wda_ios27={}", self.cfg.prefer_zero_wda_ios27),
                    format!("devices_error={err}"),
                ];
                if let Some(ref up) = usbmux_path_detail {
                    details.push(up.clone());
                }
                Ok(HealthReport {
                    device_id: self.cfg.id.clone(),
                    kind: self.cfg.kind,
                    status: HealthStatus::Unavailable,
                    summary: format!(
                        "`{}` device probe failed (usbmuxd={usbmux_exists}): {err}",
                        self.bin()
                    ),
                    details,
                    checked_at: Utc::now(),
                })
            }
        }
    }

    async fn on_lease_acquired(&self, owner: &str, ttl_secs: u64, reason: &str) -> Result<()> {
        if !self.cfg.effective_bridge_control_lock() {
            return Ok(());
        }
        let _guard = self.lock_transition_mu.lock().await;
        let (safe_owner, key) = self.lock_identity_for_owner(owner);
        self.bridge_acquire_control_lock(&safe_owner, &key, ttl_secs, reason)
            .await?;
        let next_gen = self
            .lock_generation
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel)
            + 1;
        *self.active_lock.write().unwrap_or_else(|e| e.into_inner()) =
            Some((safe_owner, key, next_gen));
        Ok(())
    }

    async fn on_lease_renewed(&self, owner: &str, ttl_secs: u64) -> Result<()> {
        if !self.cfg.effective_bridge_control_lock() {
            return Ok(());
        }
        let _guard = self.lock_transition_mu.lock().await;
        let (safe_owner, key) = self.lock_identity_for_owner(owner);
        self.bridge_acquire_control_lock(&safe_owner, &key, ttl_secs, "iosmux lease renew")
            .await?;
        let next_gen = self
            .lock_generation
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel)
            + 1;
        *self.active_lock.write().unwrap_or_else(|e| e.into_inner()) =
            Some((safe_owner, key, next_gen));
        Ok(())
    }

    async fn on_lease_released(&self, owner: &str) -> Result<()> {
        if !self.cfg.effective_bridge_control_lock() {
            return Ok(());
        }
        let _guard = self.lock_transition_mu.lock().await;
        let (safe_owner, key) = self.lock_identity_for_owner(owner);
        let expected_gen = self
            .active_lock
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|(_, cur_key, _)| cur_key == &key || owner.trim().is_empty())
            .map(|(_, _, g)| *g);
        let res = self.bridge_release_control_lock(&safe_owner, &key).await;
        match &res {
            Ok(()) => {
                let mut guard = self.active_lock.write().unwrap_or_else(|e| e.into_inner());
                if guard.as_ref().is_some_and(|(_, cur_key, cur_gen)| {
                    (cur_key == &key || owner.trim().is_empty())
                        && expected_gen.is_none_or(|g| *cur_gen == g)
                }) {
                    *guard = None;
                }
            }
            Err(err) => {
                eprintln!(
                    "iosmux usb({}): failed to release control_lock for owner `{safe_owner}`: {err}",
                    self.cfg.id
                );
            }
        }
        res
    }

    async fn prepare(&self) -> Result<()> {
        if self.cfg.effective_bridge_control_lock() {
            let _guard = self.lock_transition_mu.lock().await;
            let (owner, key) = self.current_lock_identity();
            self.bridge_acquire_control_lock(&owner, &key, 600, "iosmux prepare")
                .await?;
            let next_gen = self
                .lock_generation
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel)
                + 1;
            *self.active_lock.write().unwrap_or_else(|e| e.into_inner()) =
                Some((owner, key, next_gen));
        }
        Ok(())
    }

    async fn install(&self, artifact: &AppArtifact) -> Result<String> {
        match artifact {
            AppArtifact::BundleId { id } => Ok(id.clone()),
            AppArtifact::IpaFile { path } => {
                let p = path.to_string_lossy();
                let out = self
                    .run_cli_control(&["app", "install", "--upgrade", "--confirm-risky", &p])
                    .await?;
                if let Ok(v) = serde_json::from_str::<Value>(out.trim())
                    && let Some(bid) = v.get("bundle_id").and_then(Value::as_str)
                {
                    return Ok(bid.to_string());
                }
                Ok(out.trim().to_string())
            }
            _ => Err(IosmuxError::Unsupported {
                driver: self.cfg.id.clone(),
                op: format!("install({})", artifact.describe()),
            }),
        }
    }

    async fn open(&self, bundle_id: &str) -> Result<()> {
        if let Some(res) = self
            .try_daemon_rpc(
                "act",
                json!({ "action": "launch_app", "bundle_id": bundle_id }),
            )
            .await
        {
            res?;
            return Ok(());
        }
        self.run_cli_control(&["launch", bundle_id]).await?;
        Ok(())
    }

    async fn terminate(&self, bundle_id: &str) -> Result<()> {
        if let Some(res) = self
            .try_daemon_rpc(
                "act",
                json!({ "action": "terminate_app", "bundle_id": bundle_id }),
            )
            .await
        {
            let _ = res;
            return Ok(());
        }
        let _ = self.run_cli_control(&["terminate", bundle_id]).await;
        Ok(())
    }

    async fn snapshot_ax(&self) -> Result<AxSnapshot> {
        if let Some(res) = self.snapshot_ax_via_daemon().await {
            return res;
        }
        let source = if self.cfg.prefer_zero_wda_ios27 {
            AxSource::CoreDeviceZeroWda
        } else {
            AxSource::Wda
        };
        let (dw, dh) = self.default_point_size();
        let raw = self
            .run_cli_ro(&["ax", "--max-elements", DEFAULT_AX_MAX_ELEMENTS])
            .await?;
        parse_agent_iphone_ax(&raw, source, dw, dh)
    }

    async fn screenshot(&self, out_path: &Path) -> Result<FrameMeta> {
        let file_name = unique_screenshot_filename();
        let v: Value = if let Some(res) = self
            .try_daemon_rpc(
                "observe",
                json!({
                    "output_path": file_name,
                    "elements_mode": "none",
                    "include_image": false,
                }),
            )
            .await
        {
            res?
        } else {
            let raw = self
                .run_cli_ro(&["screenshot", "--output", &file_name])
                .await?;
            serde_json::from_str(raw.trim()).map_err(|err| IosmuxError::Parse {
                context: "agent-iphone screenshot".into(),
                detail: format!("malformed JSON: {err}"),
            })?
        };

        let width = v
            .pointer("/geometry/width")
            .or_else(|| v.pointer("/geometry/source_width"))
            .or_else(|| v.get("width"))
            .or_else(|| v.get("screen_width"))
            .and_then(Value::as_u64)
            .unwrap_or(0) as u32;
        let height = v
            .pointer("/geometry/height")
            .or_else(|| v.pointer("/geometry/source_height"))
            .or_else(|| v.get("height"))
            .or_else(|| v.get("screen_height"))
            .and_then(Value::as_u64)
            .unwrap_or(0) as u32;

        if let Some(saved_path) = v
            .get("screenshot_path")
            .or_else(|| v.get("path"))
            .and_then(Value::as_str)
            .map(PathBuf::from)
            && saved_path != out_path
            && tokio::fs::try_exists(&saved_path).await.unwrap_or(false)
        {
            if let Some(parent) = out_path.parent()
                && !parent.as_os_str().is_empty()
            {
                tokio::fs::create_dir_all(parent).await?;
            }
            let copy_res = tokio::fs::copy(&saved_path, out_path).await;
            let _ = tokio::fs::remove_file(&saved_path).await;
            copy_res?;
        }

        let bytes = tokio::fs::metadata(out_path)
            .await
            .map_err(|err| IosmuxError::CommandFailed {
                cmd: format!("{}:screenshot", self.cfg.id),
                stderr: format!(
                    "screenshot output `{}` was not created: {err}",
                    out_path.display()
                ),
            })?
            .len();
        if bytes == 0 {
            return Err(IosmuxError::CommandFailed {
                cmd: format!("{}:screenshot", self.cfg.id),
                stderr: format!(
                    "screenshot output `{}` is empty (0 bytes)",
                    out_path.display()
                ),
            });
        }
        Ok(FrameMeta {
            path: out_path.to_path_buf(),
            width,
            height,
            bytes,
            captured_at: Utc::now(),
        })
    }

    async fn screenshot_jpeg(&self, max_dim: u32, quality: u8) -> Result<Option<Vec<u8>>> {
        let clamped_dim = max_dim.clamp(64, 4096);
        let clamped_quality = quality.clamp(1, 100);
        // Request `.jpg` + `image_format: "jpeg"` + `include_image: false` directly from the
        // `agent-iphone` daemon so iOS on-device hardware JPEG is returned verbatim with zero
        // CPU decode/re-encode overhead.
        let file_name = unique_capture_filename("jpg");
        let v: Value = if let Some(res) = self
            .try_daemon_rpc(
                "observe",
                json!({
                    "output_path": file_name,
                    "elements_mode": "none",
                    "max_dim": clamped_dim,
                    "include_image": false,
                    "image_format": "jpeg",
                    "image_quality": clamped_quality,
                }),
            )
            .await
        {
            res?
        } else {
            let max_dim_str = clamped_dim.to_string();
            let raw = self
                .run_cli_ro(&[
                    "screenshot",
                    "--fast",
                    "--max-dim",
                    &max_dim_str,
                    "--output",
                    &file_name,
                ])
                .await?;
            serde_json::from_str(raw.trim()).map_err(|err| IosmuxError::Parse {
                context: "agent-iphone screenshot --fast".into(),
                detail: format!("malformed JSON: {err}"),
            })?
        };

        let Some(saved_path) = v
            .get("screenshot_path")
            .or_else(|| v.get("path"))
            .and_then(Value::as_str)
            .map(PathBuf::from)
        else {
            return Ok(None);
        };
        if !tokio::fs::try_exists(&saved_path).await.unwrap_or(false) {
            return Ok(None);
        }

        let bytes = tokio::fs::read(&saved_path).await?;
        let _ = tokio::fs::remove_file(&saved_path).await;
        // Verify JPEG SOI (`FF D8 FF`) before passthrough; if the backend produced a PNG or
        // other image format (e.g. older `agent-iphone` CLI ignoring `.jpg`), return `Ok(None)`
        // so the caller cleanly falls back to `screenshot_rgb()`.
        if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
            Ok(Some(bytes))
        } else {
            Ok(None)
        }
    }

    async fn screenshot_rgb(&self) -> Result<Option<RgbFrame>> {
        // Request `.jpg` + `image_format: "jpeg"` + `include_image: false` so `agent-iphone`
        // uses iOS on-device hardware JPEG (~150-250 KB vs ~2-5 MB PNG) and skips base64 JSON encoding.
        let file_name = unique_capture_filename("jpg");
        let v: Value = if let Some(res) = self
            .try_daemon_rpc(
                "observe",
                json!({
                    "output_path": file_name,
                    "elements_mode": "none",
                    "max_dim": 720,
                    "include_image": false,
                    "image_format": "jpeg",
                    "image_quality": 85,
                }),
            )
            .await
        {
            res?
        } else {
            let raw = self
                .run_cli_ro(&["screenshot", "--fast", "--output", &file_name])
                .await?;
            serde_json::from_str(raw.trim()).map_err(|err| IosmuxError::Parse {
                context: "agent-iphone screenshot --fast".into(),
                detail: format!("malformed JSON: {err}"),
            })?
        };

        let Some(saved_path) = v
            .get("screenshot_path")
            .or_else(|| v.get("path"))
            .and_then(Value::as_str)
            .map(PathBuf::from)
        else {
            return Ok(None);
        };
        if !tokio::fs::try_exists(&saved_path).await.unwrap_or(false) {
            return Ok(None);
        }

        let bytes = tokio::fs::read(&saved_path).await?;
        let _ = tokio::fs::remove_file(&saved_path).await;
        let rgb_frame = tokio::task::spawn_blocking(move || -> Result<RgbFrame> {
            let img = image::load_from_memory(&bytes)
                .map_err(|e| IosmuxError::Parse {
                    context: "usb screenshot_rgb decode".into(),
                    detail: e.to_string(),
                })?
                .to_rgb8();
            Ok(RgbFrame {
                width: img.width(),
                height: img.height(),
                rgb: img.into_raw(),
            })
        })
        .await
        .map_err(|e| IosmuxError::CommandFailed {
            cmd: format!("{}:screenshot_rgb", self.cfg.id),
            stderr: format!("decode task join error: {e}"),
        })??;

        Ok(Some(rgb_frame))
    }

    async fn tap(&self, x: f32, y: f32) -> Result<()> {
        if let Some(res) = self
            .try_daemon_rpc(
                "act",
                json!({
                    "action": "tap",
                    "x": x,
                    "y": y,
                    "coord_space": "point"
                }),
            )
            .await
        {
            res?;
            return Ok(());
        }
        let xs = format!("{x:.1}");
        let ys = format!("{y:.1}");
        self.run_cli_control(&["tap", "--x", &xs, "--y", &ys, "--coord-space", "point"])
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
            TapTarget::Ref { .. } | TapTarget::Text { .. } => {
                // Fast-path: call daemon `read` directly without a redundant preceding `ping`
                // RTT. `snapshot_ax_via_daemon()` returns `None` only when the daemon socket is
                // absent/unreachable (or a custom binary is configured), preserving CLI
                // `tap --ref/--text` precedence when no daemon is running.
                if let Some(snap_res) = self.snapshot_ax_via_daemon().await {
                    return self.tap_via_ax_snapshot(snap_res?, target).await.map(Some);
                }
                let subcmd = build_tap_target_subcmd(target);
                let args = self.build_cli_args_owned(true, None, &subcmd);
                if self.run_cli_raw(&args).await.is_ok() {
                    return Ok(None);
                }
                let snap = self.snapshot_ax().await?;
                self.tap_via_ax_snapshot(snap, target).await.map(Some)
            }
        }
    }

    async fn scroll(&self, dir: ScrollDir, distance_ratio: f32) -> Result<()> {
        let dir_str = match dir {
            ScrollDir::Down => "down",
            ScrollDir::Up => "up",
            ScrollDir::Left => "left",
            ScrollDir::Right => "right",
        };
        let ratio = clamp_scroll_ratio(distance_ratio);
        let duration = ((scroll_duration_secs(ratio) as f64) * 100.0).round() / 100.0;
        if let Some(res) = self
            .try_daemon_rpc(
                "act",
                json!({
                    "action": "scroll",
                    "direction": dir_str,
                    "distance_ratio": ratio,
                    "duration": duration,
                }),
            )
            .await
        {
            res?;
            return Ok(());
        }
        let subcmd = build_scroll_subcmd(dir, distance_ratio);
        let args = self.build_cli_args_owned(true, None, &subcmd);
        self.run_cli_raw(&args).await?;
        Ok(())
    }

    async fn set_appearance(&self, mode: Appearance) -> Result<()> {
        let subcmd = build_appearance_subcmd(mode);
        let args = self.build_cli_args_owned(true, None, &subcmd);
        self.run_cli_raw(&args).await?;
        Ok(())
    }

    async fn type_text(&self, text: &str, secret: bool) -> Result<()> {
        if let Some(res) = self
            .try_daemon_rpc("act", json!({ "action": "type", "text": text }))
            .await
        {
            if secret {
                res.map_err(|err| scrub_secret_in_error(err, text))?;
            } else {
                res?;
            }
            return Ok(());
        }
        let subcmd = build_type_text_subcmd(text);
        let args = self.build_cli_args_owned(true, None, &subcmd);
        if secret {
            let redacted_subcmd = ["type", "--", "[REDACTED]"];
            let redacted_args = self.build_cli_args(true, None, &redacted_subcmd);
            let display_cmd = format!("{} {}", self.bin(), redacted_args.join(" "));
            self.run_cli_with_options(&args, Some(&display_cmd), Some(text), None)
                .await?;
        } else {
            self.run_cli_raw(&args).await?;
        }
        Ok(())
    }

    async fn press_key(&self, key: &KeyAction) -> Result<()> {
        // Guard against firing Return/Enter when no software keyboard or text input is present.
        if matches!(key, KeyAction::Enter)
            && let Ok(snap) = self.snapshot_ax().await
            && !snap.nodes.is_empty()
            && !has_keyboard_or_text_input(&snap)
        {
            return Err(IosmuxError::CommandFailed {
                cmd: format!("{}:press_key(enter)", self.cfg.id),
                stderr: "refusing to press Enter: no software keyboard or text input field is visible in the current AX tree".into(),
            });
        }

        let daemon_payload = match key {
            KeyAction::Home => Some(json!({ "action": "home", "allow_while_locked": true })),
            KeyAction::Back => Some(json!({ "action": "swipe", "direction": "back" })),
            KeyAction::Enter => Some(json!({ "action": "press_key", "key": "enter" })),
            KeyAction::Escape => Some(json!({ "action": "press_key", "key": "escape" })),
            KeyAction::Delete => Some(json!({ "action": "press_key", "key": "delete" })),
            KeyAction::Tab => Some(json!({ "action": "press_key", "key": "tab" })),
            KeyAction::Named(name) => {
                let trimmed = name.trim();
                if trimmed.is_empty() {
                    return Err(IosmuxError::Config("empty key name".into()));
                }
                let lower = trimmed.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "lock" | "volume_up" | "volume_down" | "mute" | "siri" | "action"
                ) {
                    Some(json!({ "action": "press_button", "button": lower }))
                } else {
                    Some(json!({ "action": "press_key", "key": trimmed }))
                }
            }
        };
        if let Some(payload) = daemon_payload
            && let Some(res) = self.try_daemon_rpc("act", payload).await
        {
            res?;
            return Ok(());
        }

        let subcmd = build_press_key_subcmd(key)?;
        let args = self.build_cli_args_owned(true, None, &subcmd);
        self.run_cli_raw(&args).await?;
        Ok(())
    }

    async fn open_url(&self, url: &str) -> Result<()> {
        let subcmd = build_open_url_subcmd(url)?;
        if let Some(res) = self
            .try_daemon_rpc("act", json!({ "action": "open_url", "uri": url.trim() }))
            .await
        {
            res?;
            return Ok(());
        }
        let args = self.build_cli_args_owned(true, None, &subcmd);
        self.run_cli_raw(&args).await?;
        Ok(())
    }

    async fn wait_still(&self, timeout_secs: u32) -> Result<SettleResult> {
        let budget = u64::from(timeout_secs.max(1));
        let started = tokio::time::Instant::now();
        let deadline = started + Duration::from_secs(budget);

        let mut last_rev: Option<String> = None;
        let mut stable_count = 0usize;
        let mut moved = false;

        while tokio::time::Instant::now() < deadline {
            match self.snapshot_ax().await {
                Ok(snap) => {
                    if last_rev.as_deref() == Some(snap.rev.as_str()) {
                        stable_count += 1;
                    } else {
                        if last_rev.is_some() {
                            moved = true;
                        }
                        last_rev = Some(snap.rev);
                        stable_count = 1;
                    }
                    if stable_count >= MIN_SETTLED_FRAMES {
                        return Ok(SettleResult {
                            moved,
                            settled: true,
                            elapsed_ms: started.elapsed().as_millis() as u64,
                            detail: format!(
                                "AX rev {} stable for {stable_count} consecutive polls",
                                last_rev.unwrap_or_default()
                            ),
                        });
                    }
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    tokio::time::sleep(remaining.min(Duration::from_millis(250))).await;
                }
                Err(_) => {
                    // Fallback to `agent-iphone wait --screen-changed --timeout 1` when AX is unavailable.
                    let wait_args = self.build_cli_args(
                        false,
                        None,
                        &["wait", "--screen-changed", "--timeout", "1"],
                    );
                    match self.run_cli_raw(&wait_args).await {
                        Ok(out) => {
                            let changed = parse_wait_screen_changed_json(&out, &self.cfg.id)?;
                            if changed {
                                moved = true;
                                stable_count = 0;
                            } else {
                                return Ok(SettleResult {
                                    moved,
                                    settled: true,
                                    elapsed_ms: started.elapsed().as_millis() as u64,
                                    detail: "no screen change detected over 1s visual wait window"
                                        .into(),
                                });
                            }
                        }
                        Err(err) => {
                            // Never convert transport/timeout errors into `settled: true`,
                            // which would falsely call `ResilientDriver::record_success()` and
                            // reset the circuit breaker. Only treat an explicit domain non-change
                            // CLI response as quiet.
                            if is_explicit_no_change_domain_error(&err) {
                                return Ok(SettleResult {
                                    moved,
                                    settled: true,
                                    elapsed_ms: started.elapsed().as_millis() as u64,
                                    detail: "visual wait window elapsed without screen change"
                                        .into(),
                                });
                            }
                            return Err(err);
                        }
                    }
                }
            }
        }

        Ok(SettleResult {
            moved,
            settled: false,
            elapsed_ms: started.elapsed().as_millis() as u64,
            detail: format!("timed out after {budget}s waiting for UI to settle"),
        })
    }

    async fn logs(&self, bundle_id: Option<&str>, lines: usize) -> Result<String> {
        let subcmd = build_syslog_subcmd(bundle_id, lines);
        let args = self.build_cli_args_owned(false, None, &subcmd);
        let raw = self.run_cli_raw(&args).await?;
        Ok(format_syslog_output(&raw))
    }

    async fn recover(&self) -> Result<RecoverResult> {
        let started = tokio::time::Instant::now();
        let resume_res = self.run_cli_control(&["resume"]).await;
        let doctor_res = self
            .run_cli_ro(&["doctor", "--device", "--reset-stream"])
            .await;

        let (recovered, method, detail) = match (resume_res, doctor_res) {
            (Ok(_), Ok(_)) => (
                true,
                "resume+doctor_reset_stream".to_string(),
                "cleared manual stop/locks via `resume` and reset CoreDevice stream via `doctor --device --reset-stream`".to_string(),
            ),
            (Err(e), Ok(_)) => {
                // Partial recovery: verify the device actually responds before reporting `recovered: true`.
                match self.verify_post_recovery_probe().await {
                    Ok(probe) => (
                        true,
                        "doctor_reset_stream".to_string(),
                        format!(
                            "stream reset succeeded and post-recovery {probe} probe passed (`resume` note: {e})"
                        ),
                    ),
                    Err(probe_err) => (
                        false,
                        "doctor_reset_stream".to_string(),
                        format!(
                            "stream reset succeeded but post-recovery probe failed ({probe_err}); `resume` also failed: {e}"
                        ),
                    ),
                }
            }
            (Ok(_), Err(e)) => {
                // Partial recovery: `resume` alone does not prove the USB/stream channel recovered.
                match self.verify_post_recovery_probe().await {
                    Ok(probe) => (
                        true,
                        "resume".to_string(),
                        format!(
                            "control resumed and post-recovery {probe} probe passed (`doctor --device --reset-stream` failed: {e})"
                        ),
                    ),
                    Err(probe_err) => (
                        false,
                        "resume".to_string(),
                        format!(
                            "control resumed but post-recovery probe failed ({probe_err}); `doctor --device --reset-stream` failed: {e}"
                        ),
                    ),
                }
            }
            (Err(e1), Err(e2)) => (
                false,
                "resume+doctor_reset_stream".to_string(),
                format!("resume failed: {e1}; doctor --reset-stream failed: {e2}"),
            ),
        };
        let elapsed_ms = started.elapsed().as_millis() as u64;

        Ok(RecoverResult {
            recovered,
            method,
            elapsed_ms,
            detail,
        })
    }

    fn stream_command(&self, port: Option<u16>) -> Result<Vec<String>> {
        let bind_port = port.or(self.cfg.stream_port).unwrap_or(DEFAULT_MIRROR_PORT);
        let bind_addr = format!("127.0.0.1:{bind_port}");
        let mut cmd = vec![self.bin().to_string()];
        cmd.extend(self.build_cli_args(false, None, &["serve-mirror", "--bind", &bind_addr]));
        Ok(cmd)
    }

    async fn drag(
        &self,
        from: &TapTarget,
        to: &TapTarget,
        hold_ms: u64,
        duration_ms: u64,
    ) -> Result<()> {
        let needs_ax =
            !matches!(from, TapTarget::Point { .. }) || !matches!(to, TapTarget::Point { .. });
        let snap = if needs_ax {
            Some(self.snapshot_ax().await?)
        } else {
            None
        };
        let (x1, y1) = resolve_tap_target_point(from, snap.as_ref(), &self.cfg.id, "drag")?;
        let (x2, y2) = resolve_tap_target_point(to, snap.as_ref(), &self.cfg.id, "drag")?;
        let duration_secs = (duration_ms.max(50) as f64) / 1000.0;
        if hold_ms > 0 {
            let hold_secs = ((hold_ms as f64) / 1000.0).clamp(0.05, 10.0);
            let payload = json!({
                "action": "drag",
                "x": x1,
                "y": y1,
                "x2": x2,
                "y2": y2,
                "coord_space": "point",
                "hold": (hold_secs * 100.0).round() / 100.0,
                "hold_ms": hold_ms,
                "duration": (duration_secs * 100.0).round() / 100.0,
            });
            self.run_act_payload(payload).await?;
            return Ok(());
        }
        if let Some(res) = self
            .try_daemon_rpc(
                "act",
                json!({
                    "action": "swipe",
                    "x": x1,
                    "y": y1,
                    "x2": x2,
                    "y2": y2,
                    "coord_space": "point",
                    "duration": (duration_secs * 100.0).round() / 100.0,
                }),
            )
            .await
        {
            res?;
            return Ok(());
        }
        let subcmd = build_drag_subcmd(x1, y1, x2, y2, duration_ms);
        let args = self.build_cli_args_owned(true, None, &subcmd);
        self.run_cli_raw(&args).await?;
        Ok(())
    }

    async fn long_press(&self, target: &TapTarget, duration_ms: u64) -> Result<()> {
        let (x, y) = self
            .resolve_target_point_with_guard(target, "long_press")
            .await?;
        self.run_act_payload(build_long_press_act_json(x, y, duration_ms))
            .await?;
        Ok(())
    }

    async fn pinch(&self, cx: f32, cy: f32, r1: f32, r2: f32, duration_ms: u64) -> Result<()> {
        self.run_act_payload(build_pinch_act_json(cx, cy, r1, r2, duration_ms))
            .await?;
        Ok(())
    }

    async fn set_value(&self, target: &TapTarget, value: &str) -> Result<()> {
        let (x, y) = self
            .resolve_target_point_with_guard(target, "set_value")
            .await?;
        self.run_act_payload(build_fill_act_json(x, y, value))
            .await?;
        Ok(())
    }

    async fn uninstall(&self, bundle_id: &str) -> Result<()> {
        if let Some(res) = self
            .try_daemon_rpc(
                "act",
                json!({
                    "action": "uninstall_app",
                    "bundle_id": bundle_id,
                    "confirm_risky": true
                }),
            )
            .await
        {
            res?;
            return Ok(());
        }
        let subcmd = build_uninstall_subcmd(bundle_id);
        let args = self.build_cli_args_owned(true, None, &subcmd);
        self.run_cli_raw(&args).await?;
        Ok(())
    }

    async fn app_state(&self, bundle_id: Option<&str>) -> Result<Value> {
        let mut state: Value = if let Some(res) = self.try_daemon_rpc("status", json!({})).await {
            res?
        } else {
            let raw = self.run_cli_ro(&["status"]).await?;
            parse_json_or_raw(&raw)
        };
        if let Some(bid) = bundle_id.map(str::trim).filter(|s| !s.is_empty()) {
            let front = state
                .get("foreground_bundle_id")
                .or_else(|| state.get("front_bundle_id"))
                .or_else(|| state.pointer("/foreground_app/bundle_id"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            let is_fg = front.as_deref() == Some(bid);
            if let Some(obj) = state.as_object_mut() {
                obj.insert("queried_bundle_id".into(), Value::String(bid.to_string()));
                obj.insert("is_foreground".into(), Value::Bool(is_fg));
            }
        }
        Ok(state)
    }

    async fn key_combo(&self, keys: &[String]) -> Result<()> {
        let spec = build_key_combo_spec(keys)?;
        if let Some(res) = self
            .try_daemon_rpc("act", json!({ "action": "press_key", "key": spec }))
            .await
        {
            res?;
            return Ok(());
        }
        self.run_cli_control(&["key", &spec]).await?;
        Ok(())
    }

    async fn edge_swipe(&self, edge: EdgeSwipeKind) -> Result<()> {
        let (dw, dh) = match edge {
            EdgeSwipeKind::BackEdge | EdgeSwipeKind::HomeIndicator => self.default_point_size(),
            EdgeSwipeKind::ControlCenter | EdgeSwipeKind::NotificationCenter => self
                .snapshot_ax()
                .await
                .ok()
                .filter(|s| s.point_width > 50.0 && s.point_height > 50.0)
                .map(|s| (s.point_width, s.point_height))
                .unwrap_or_else(|| self.default_point_size()),
        };
        let daemon_payload = match edge {
            EdgeSwipeKind::BackEdge => json!({ "action": "swipe", "direction": "back" }),
            EdgeSwipeKind::HomeIndicator => json!({ "action": "swipe", "direction": "home_bar" }),
            EdgeSwipeKind::ControlCenter => json!({
                "action": "swipe",
                "x": dw * 0.88,
                "y": 12.0,
                "x2": dw * 0.88,
                "y2": dh * 0.45,
                "coord_space": "point",
                "duration": 0.25,
            }),
            EdgeSwipeKind::NotificationCenter => json!({
                "action": "swipe",
                "x": dw * 0.50,
                "y": 12.0,
                "x2": dw * 0.50,
                "y2": dh * 0.55,
                "coord_space": "point",
                "duration": 0.25,
            }),
        };
        if let Some(res) = self.try_daemon_rpc("act", daemon_payload).await {
            res?;
            return Ok(());
        }
        let subcmd = build_edge_swipe_subcmd(edge, dw, dh);
        let args = self.build_cli_args_owned(true, None, &subcmd);
        self.run_cli_raw(&args).await?;
        Ok(())
    }

    async fn network_ctl(&self, action: &NetworkAction) -> Result<Value> {
        let (allow_control, subcmd) = build_network_ctl_subcmd(&self.cfg.id, action)?;
        let args = self.build_cli_args_owned(allow_control, None, &subcmd);
        let raw = self.run_cli_raw(&args).await?;
        Ok(parse_json_or_raw(&raw))
    }

    async fn set_orientation(&self, orientation: DeviceOrientation) -> Result<()> {
        let subcmd = build_orientation_subcmd(&self.cfg.id, orientation)?;
        let args = self.build_cli_args_owned(true, None, &subcmd);
        self.run_cli_raw(&args).await?;
        Ok(())
    }

    async fn hardware_action(&self, action: HardwareAction) -> Result<()> {
        let subcmd = build_hardware_action_subcmd(&self.cfg.id, action)?;
        if let Some(btn) = subcmd.get(1)
            && let Some(res) = self
                .try_daemon_rpc("act", json!({ "action": "press_button", "button": btn }))
                .await
        {
            res?;
            return Ok(());
        }
        let args = self.build_cli_args_owned(true, None, &subcmd);
        self.run_cli_raw(&args).await?;
        Ok(())
    }

    async fn set_location(&self, spec: &LocationSpec) -> Result<()> {
        let subcmd = build_location_subcmd(&self.cfg.id, spec)?;
        let args = self.build_cli_args_owned(true, None, &subcmd);
        match self.run_cli_raw(&args).await {
            Ok(_) => Ok(()),
            Err(primary_err) => {
                // Automatic fallback to `go-ios` (`ios setlocation`) if available on PATH.
                if self.try_go_ios_set_location(spec).await.is_ok() {
                    return Ok(());
                }
                Err(primary_err)
            }
        }
    }

    async fn file_push(&self, local: &Path, remote: &str) -> Result<()> {
        let subcmd = build_file_push_subcmd(local, remote)?;
        let args = self.build_cli_args_owned(true, None, &subcmd);
        self.run_cli_raw(&args).await?;
        Ok(())
    }

    async fn file_pull(&self, remote: &str, local: &Path) -> Result<()> {
        let subcmd = build_file_pull_subcmd(remote, local)?;
        if let Some(parent) = local.parent()
            && !parent.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(parent).await?;
        }
        let args = self.build_cli_args_owned(false, None, &subcmd);
        self.run_cli_raw(&args).await?;
        Ok(())
    }

    async fn list_apps(&self) -> Result<Vec<InstalledApp>> {
        if let Some(res) = self.try_daemon_rpc("apps", json!({})).await {
            let val = res?;
            let raw = serde_json::to_string(&val).map_err(|e| IosmuxError::Parse {
                context: "agent-iphone daemon:apps".into(),
                detail: e.to_string(),
            })?;
            return parse_apps_json(&raw);
        }
        let raw = self.run_cli_ro(&["apps"]).await?;
        parse_apps_json(&raw)
    }

    async fn crashes(&self, process_or_bundle: Option<&str>, limit: usize) -> Result<Value> {
        let subcmd = build_crashes_subcmd(process_or_bundle, limit);
        let args = self.build_cli_args_owned(false, None, &subcmd);
        let raw = self.run_cli_raw(&args).await?;
        Ok(parse_json_or_raw(&raw))
    }

    async fn record_video(&self, action: &RecordAction) -> Result<Value> {
        let subcmd = build_record_subcmd(action);
        let args = self.build_cli_args_owned(true, None, &subcmd);
        let timeout_override = match action {
            RecordAction::Clip { seconds, .. } => Some(Duration::from_secs(
                self.command_timeout_secs()
                    .max(u64::from(*seconds).saturating_add(15)),
            )),
            _ => None,
        };
        let raw = self
            .run_cli_with_options(&args, None, None, timeout_override)
            .await?;
        Ok(parse_json_or_raw(&raw))
    }

    async fn set_condition(&self, cond: iosmux_core::DeviceCondition) -> Result<()> {
        // Upstream `pymobiledevice3 developer dvt condition set <profile>` only holds a DVT
        // ConditionInducer profile active while its process stays alive waiting on stdin; running
        // it as a one-shot `cmd.output()` either hangs until timeout (killing & clearing the
        // condition) or exits immediately on EOF (tearing down the condition and reporting false
        // success). Fail closed with an explicit `Unsupported` error for non-Reset profiles while
        // keeping one-shot `clear` functional for `DeviceCondition::Reset`.
        if !matches!(cond, iosmux_core::DeviceCondition::Reset) {
            let profile = map_condition_to_dvt_profile(cond);
            return Err(IosmuxError::Unsupported {
                driver: self.id().into(),
                op: format!(
                    "set_condition({}) — one-shot `pymobiledevice3 developer dvt condition set {profile}` tears down the DVT ConditionInducer profile as soon as the process exits (requires a persistent DVT session); use `reset` to clear an active condition",
                    cond.as_str()
                ),
            });
        }
        let mut args = vec!["developer", "dvt", "condition"];
        let udid_owned = self.cfg.udid.clone();
        if let Some(ref u) = udid_owned
            && !u.trim().is_empty()
        {
            args.extend(["--udid", u.as_str()]);
        }
        args.push("clear");
        let timeout = Duration::from_secs(self.cfg.timeout_secs.max(15));
        let mut cmd = tokio::process::Command::new("pymobiledevice3");
        cmd.args(&args)
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true);
        let out = tokio::time::timeout(timeout, cmd.output())
            .await
            .map_err(|_| IosmuxError::Timeout {
                cmd: format!("pymobiledevice3 {}", args.join(" ")),
                timeout_secs: timeout.as_secs(),
            })?
            .map_err(|e| IosmuxError::spawn_failed("pymobiledevice3", e))?;
        if !out.status.success() {
            return Err(IosmuxError::command_failed_with_output(
                format!("pymobiledevice3 {}", args.join(" ")),
                out.status,
                &String::from_utf8_lossy(&out.stdout),
                &String::from_utf8_lossy(&out.stderr),
            ));
        }
        Ok(())
    }

    async fn clipboard_get(&self) -> Result<String> {
        if let Some(res) = self.try_daemon_rpc("clipboard_get", json!({})).await {
            let val = res?;
            return parse_clipboard_get_value(&val);
        }
        let raw = self.run_cli_ro(&["clipboard", "get"]).await?;
        let val = parse_json_or_raw(&raw);
        parse_clipboard_get_value(&val)
    }

    async fn clipboard_set(&self, text: &str) -> Result<()> {
        if let Some(res) = self
            .try_daemon_rpc("clipboard_set", json!({ "text": text }))
            .await
        {
            res?;
            return Ok(());
        }
        self.run_cli_control(&["clipboard", "set", "--", text])
            .await?;
        Ok(())
    }

    async fn handle_alert(
        &self,
        action: &str,
        label: Option<&str>,
        confirm_risky: bool,
    ) -> Result<Value> {
        let (act_payload_opt, cli_subcmd) = build_alert_act_and_cli(action, label, confirm_risky)?;
        if let Some(payload) = act_payload_opt {
            if let Some(res) = self.try_daemon_rpc("act", payload).await {
                return res;
            }
            let args = self.build_cli_args_owned(true, None, &cli_subcmd);
            let raw = self.run_cli_raw(&args).await?;
            Ok(parse_json_or_raw(&raw))
        } else {
            if let Some(res) = self.try_daemon_rpc("alert_status", json!({})).await {
                return res;
            }
            let args = self.build_cli_args_owned(false, None, &cli_subcmd);
            let raw = self.run_cli_raw(&args).await?;
            Ok(parse_json_or_raw(&raw))
        }
    }

    async fn ax_action(&self, target: &TapTarget, action: &str) -> Result<Value> {
        let (payload, cli_subcmd) = build_ax_action_payload_and_cli(target, action)?;
        if let Some(res) = self.try_daemon_rpc("act", payload).await {
            return res;
        }
        let args = self.build_cli_args_owned(true, None, &cli_subcmd);
        let raw = self.run_cli_raw(&args).await?;
        Ok(parse_json_or_raw(&raw))
    }

    async fn park(&self) -> Result<()> {
        if self.cfg.effective_bridge_control_lock() {
            let _guard = self.lock_transition_mu.lock().await;
            let current = self
                .active_lock
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let (owner, key, expected_gen) = match current {
                Some((o, k, g)) => (o, k, Some(g)),
                None => {
                    let (o, k) = self.current_lock_identity();
                    (o, k, None)
                }
            };
            match self.bridge_release_control_lock(&owner, &key).await {
                Ok(()) => {
                    let mut guard = self.active_lock.write().unwrap_or_else(|e| e.into_inner());
                    if guard
                        .as_ref()
                        .is_some_and(|(_, _, g)| expected_gen.is_none_or(|eg| *g == eg))
                    {
                        *guard = None;
                    }
                }
                Err(err) => {
                    eprintln!(
                        "iosmux usb({}): park control_lock release failed for owner `{owner}`: {err}",
                        self.cfg.id
                    );
                }
            }
        }
        // Gently put DisplayService/virtual HID to sleep if the local daemon is active
        // (never stops keep-awake or disconnects user pairing).
        let _ = self
            .try_daemon_rpc("daemon_sleep", json!({ "end_keep_awake": false }))
            .await;
        Ok(())
    }
}

impl UsbDriver {
    async fn try_go_ios_health_fallback(
        &self,
        usbmux_exists: bool,
        daemon_ipc_state: &str,
        primary_err: &IosmuxError,
    ) -> Option<HealthReport> {
        let out = tokio::time::timeout(
            Duration::from_secs(4),
            Command::new("ios").args(["list", "--details"]).output(),
        )
        .await
        .ok()?
        .ok()?;
        if !out.status.success() {
            return None;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let entry = parse_go_ios_device_list(&stdout, self.cfg.udid.as_deref())?;
        let product = entry.product_type.as_deref().unwrap_or("unknown");
        let ios_ver = entry.ios_version.as_deref().unwrap_or("unknown");
        let mut details = vec![
            format!("usbmuxd_socket={usbmux_exists}"),
            format!("daemon_ipc={daemon_ipc_state}"),
            "fallback=go-ios".to_string(),
            format!("udid={}", entry.udid),
            format!("product_type={product}"),
            format!("ios_version={ios_ver}"),
            format!("primary_error={primary_err}"),
        ];
        if let Some(name) = entry.device_name {
            details.push(format!("device_name={name}"));
        }
        Some(HealthReport {
            device_id: self.cfg.id.clone(),
            kind: self.cfg.kind,
            status: HealthStatus::Degraded,
            summary: format!(
                "Physical iOS {product} (iOS {ios_ver}, {}, fallback: go-ios; primary agent-iphone failed)",
                entry.udid
            ),
            details,
            checked_at: Utc::now(),
        })
    }

    async fn try_go_ios_set_location(&self, spec: &LocationSpec) -> Result<()> {
        let args = build_go_ios_location_args(self.cfg.udid.as_deref(), spec).ok_or_else(|| {
            IosmuxError::Unsupported {
                driver: self.cfg.id.clone(),
                op: "go-ios setlocation preset".into(),
            }
        })?;
        let out = tokio::time::timeout(
            Duration::from_secs(10),
            Command::new("ios").args(&args).output(),
        )
        .await
        .map_err(|_| IosmuxError::Timeout {
            cmd: format!("ios {}", args.join(" ")),
            timeout_secs: 10,
        })?
        .map_err(|e| IosmuxError::spawn_failed("ios", e))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(IosmuxError::CommandFailed {
                cmd: format!("ios {}", args.join(" ")),
                stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
            })
        }
    }

    async fn verify_post_recovery_probe(&self) -> Result<&'static str> {
        if self.snapshot_ax().await.is_ok() {
            return Ok("snapshot_ax");
        }
        let raw = self.run_cli_ro(&["status"]).await?;
        let val = serde_json::from_str::<Value>(raw.trim()).map_err(|e| IosmuxError::Parse {
            context: format!("{}:recover:status", self.cfg.id),
            detail: e.to_string(),
        })?;
        let ok_flag = val.get("ok").and_then(Value::as_bool);
        let connected_flag = val.get("connected").and_then(Value::as_bool);
        if ok_flag == Some(false) || connected_flag == Some(false) {
            return Err(IosmuxError::CommandFailed {
                cmd: format!("{}:recover:status", self.cfg.id),
                stderr: format!(
                    "post-recovery status reported unhealthy device: {}",
                    raw.trim()
                ),
            });
        }
        if ok_flag == Some(true) || connected_flag == Some(true) {
            return Ok("status");
        }
        Err(IosmuxError::CommandFailed {
            cmd: format!("{}:recover:status", self.cfg.id),
            stderr: format!(
                "post-recovery status lacked explicit `ok`/`connected` boolean: {}",
                raw.trim()
            ),
        })
    }
}

fn parse_wait_screen_changed_json(raw: &str, device_id: &str) -> Result<bool> {
    let trimmed = raw.trim();
    let val = serde_json::from_str::<Value>(trimmed).map_err(|e| IosmuxError::CommandFailed {
        cmd: format!("{device_id}:wait_still"),
        stderr: format!(
            "malformed JSON from `agent-iphone wait --screen-changed`: {e} (output: {trimmed})"
        ),
    })?;
    val.get("matched")
        .or_else(|| val.get("changed"))
        .or_else(|| val.get("screen_changed"))
        .and_then(Value::as_bool)
        .ok_or_else(|| IosmuxError::CommandFailed {
            cmd: format!("{device_id}:wait_still"),
            stderr: format!(
                "missing explicit boolean `matched`/`changed`/`screen_changed` field in `agent-iphone wait` JSON: {trimmed}"
            ),
        })
}

fn is_explicit_no_change_domain_error(err: &IosmuxError) -> bool {
    let IosmuxError::CommandFailed { stderr, .. } = err else {
        return false;
    };
    let lower = stderr.to_ascii_lowercase();
    let mentions_no_change = lower.contains("no change") || lower.contains("did not change");
    let mentions_transport_or_timeout = lower.contains("timeout")
        || lower.contains("timed out")
        || lower.contains("disconnect")
        || lower.contains("unreachable")
        || lower.contains("refused")
        || lower.contains("broken pipe")
        || lower.contains("not connected");
    mentions_no_change && !mentions_transport_or_timeout
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    pub(crate) fn test_driver(udid: Option<&str>) -> UsbDriver {
        let cfg: DeviceConfig = serde_json::from_value(serde_json::json!({
            "id": "usb-iphone",
            "driver": "usb",
            "kind": "physical_iphone",
            "udid": udid,
            "agent_iphone_cmd": "agent-iphone",
            "prefer_zero_wda_ios27": true,
            "stream_port": 8899
        }))
        .expect("deserialize minimal DeviceConfig");
        UsbDriver::new(cfg)
    }

    #[test]
    fn cli_arg_builders_emit_exact_agent_iphone_flags() {
        let drv = test_driver(Some("00008140-0000000000000001"));

        assert_eq!(
            drv.build_cli_args(
                true,
                None,
                &[
                    "tap",
                    "--x",
                    "120.0",
                    "--y",
                    "340.5",
                    "--coord-space",
                    "point"
                ]
            ),
            vec![
                "--allow-control",
                "--udid",
                "00008140-0000000000000001",
                "tap",
                "--x",
                "120.0",
                "--y",
                "340.5",
                "--coord-space",
                "point"
            ]
        );

        assert_eq!(
            drv.build_cli_args_owned(true, None, &build_appearance_subcmd(Appearance::Dark)),
            vec![
                "--allow-control",
                "--udid",
                "00008140-0000000000000001",
                "env-sim",
                "appearance",
                "dark"
            ]
        );

        assert_eq!(
            drv.build_cli_args_owned(true, None, &build_scroll_subcmd(ScrollDir::Down, 0.5)),
            vec![
                "--allow-control",
                "--udid",
                "00008140-0000000000000001",
                "swipe",
                "down",
                "--duration",
                "0.38"
            ]
        );

        assert_eq!(
            build_tap_target_subcmd(&TapTarget::Ref {
                ref_id: "@e7".into()
            }),
            vec!["tap", "--ref", "@e7"]
        );
        assert_eq!(
            build_tap_target_subcmd(&TapTarget::Text {
                query: "General".into()
            }),
            vec!["tap", "General"]
        );
        assert_eq!(
            build_tap_target_subcmd(&TapTarget::Text { query: "-5".into() }),
            vec!["tap", "--", "-5"]
        );

        assert_eq!(build_type_text_subcmd("hello"), vec!["type", "--", "hello"]);

        assert_eq!(
            build_press_key_subcmd(&KeyAction::Home).unwrap(),
            vec!["home"]
        );
        assert_eq!(
            build_press_key_subcmd(&KeyAction::Back).unwrap(),
            vec!["swipe", "back"]
        );
        assert_eq!(
            build_press_key_subcmd(&KeyAction::Enter).unwrap(),
            vec!["key", "enter"]
        );
        assert_eq!(
            build_press_key_subcmd(&KeyAction::Named("volume_up".into())).unwrap(),
            vec!["button", "volume_up"]
        );
        assert_eq!(
            build_press_key_subcmd(&KeyAction::Named("cmd+a".into())).unwrap(),
            vec!["key", "cmd+a"]
        );

        assert_eq!(
            build_open_url_subcmd("https://example.com").unwrap(),
            vec!["open-url", "https://example.com"]
        );

        assert_eq!(
            build_syslog_subcmd(Some("com.example.App"), 120),
            vec![
                "syslog",
                "read",
                "--max",
                "120",
                "--grep",
                "com.example.App"
            ]
        );
        assert_eq!(
            build_syslog_subcmd(None, 50),
            vec!["syslog", "read", "--max", "50"]
        );

        assert_eq!(
            drv.stream_command(Some(9123)).unwrap(),
            vec![
                "agent-iphone",
                "--udid",
                "00008140-0000000000000001",
                "serve-mirror",
                "--bind",
                "127.0.0.1:9123"
            ]
        );
        assert_eq!(
            drv.stream_command(None).unwrap(),
            vec![
                "agent-iphone",
                "--udid",
                "00008140-0000000000000001",
                "serve-mirror",
                "--bind",
                "127.0.0.1:8899"
            ]
        );
    }

    #[cfg(unix)]
    fn write_mock_script(name: &str, body: &str) -> (PathBuf, PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "iosmux-usb-test-{name}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        let script = dir.join("mock-agent-iphone");
        std::fs::write(&script, body).expect("write mock script");
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).expect("chmod +x mock script");
        (dir, script)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn health_check_reports_unavailable_when_configured_udid_is_not_attached() {
        let (dir, script) = write_mock_script(
            "udid-missing",
            r#"#!/bin/sh
echo '{"ok":true,"devices":[{"udid":"OTHER-DEVICE-1","connection_type":"usb"}]}'
"#,
        );
        let cfg: DeviceConfig = serde_json::from_value(serde_json::json!({
            "id": "usb-iphone",
            "driver": "usb",
            "kind": "physical_iphone",
            "udid": "EXPECTED-UDID-999",
            "agent_iphone_cmd": script.to_string_lossy(),
            "prefer_zero_wda_ios27": true
        }))
        .unwrap();
        let drv = UsbDriver::new(cfg);

        let report = drv.health_check().await.expect("health_check returns Ok");
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(report.status, HealthStatus::Unavailable);
        assert!(
            report
                .summary
                .contains("configured UDID EXPECTED-UDID-999 not connected")
        );
        assert!(report.summary.contains("OTHER-DEVICE-1"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn screenshot_copies_and_removes_runtime_temp_file() {
        let dir = std::env::temp_dir().join(format!(
            "iosmux-usb-shot-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let runtime_dir = dir.join("runtime");
        std::fs::create_dir_all(&runtime_dir).unwrap();
        let out_path = dir.join("dest/frame.png");

        let script = dir.join("mock-agent-iphone");
        let body = format!(
            r#"#!/bin/sh
out_name=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--output" ]; then
    shift
    out_name="$1"
  fi
  shift
done
saved="{}/$out_name"
printf 'PNGDATA' > "$saved"
printf '{{"ok":true,"screenshot_path":"%s","geometry":{{"width":393,"height":852}}}}\n' "$saved"
"#,
            runtime_dir.display()
        );
        std::fs::write(&script, body).unwrap();
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();

        let cfg: DeviceConfig = serde_json::from_value(serde_json::json!({
            "id": "usb-iphone",
            "driver": "usb",
            "kind": "physical_iphone",
            "agent_iphone_cmd": script.to_string_lossy()
        }))
        .unwrap();
        let drv = UsbDriver::new(cfg);

        let meta = drv.screenshot(&out_path).await.expect("screenshot ok");
        assert_eq!(meta.width, 393);
        assert_eq!(meta.height, 852);
        assert_eq!(meta.bytes, 7);
        assert!(out_path.exists());
        // Verify runtime directory has no leaked screenshot files.
        let leaked: Vec<_> = std::fs::read_dir(&runtime_dir).unwrap().collect();
        assert!(
            leaked.is_empty(),
            "runtime screenshot file was not cleaned up"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn type_text_secret_never_leaks_plaintext_in_error() {
        let (dir, script) = write_mock_script(
            "secret-fail",
            r#"#!/bin/sh
echo "HID error while typing: $*" >&2
exit 1
"#,
        );
        let cfg: DeviceConfig = serde_json::from_value(serde_json::json!({
            "id": "usb-iphone",
            "driver": "usb",
            "kind": "physical_iphone",
            "agent_iphone_cmd": script.to_string_lossy()
        }))
        .unwrap();
        let drv = UsbDriver::new(cfg);

        let err = drv
            .type_text("super-secret-token-987", true)
            .await
            .expect_err("mock fails");
        let _ = std::fs::remove_dir_all(&dir);

        let rendered = err.to_string();
        assert!(!rendered.contains("super-secret-token-987"));
        assert!(rendered.contains("[REDACTED]"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn drag_resolves_ax_targets_and_invokes_swipe() {
        let (dir, script) = write_mock_script(
            "drag-ax",
            r#"#!/bin/sh
cmd_log="$0.log"
printf '%s\n' "$*" >> "$cmd_log"
for arg in "$@"; do
  if [ "$arg" = "ax" ]; then
    echo '{"ok":true,"point_width":393,"point_height":852,"elements":[{"id":"src","role":"button","label":"Card A","frame":{"x":20,"y":100,"w":100,"h":40}},{"id":"dst","role":"button","label":"Drop Zone","frame":{"x":200,"y":500,"w":100,"h":40}}]}'
    exit 0
  fi
done
echo '{"ok":true}'
"#,
        );
        let cfg: DeviceConfig = serde_json::from_value(serde_json::json!({
            "id": "usb-iphone",
            "driver": "usb",
            "kind": "physical_iphone",
            "agent_iphone_cmd": script.to_string_lossy()
        }))
        .unwrap();
        let drv = UsbDriver::new(cfg);

        drv.drag(
            &TapTarget::Ref {
                ref_id: "@e1".into(),
            },
            &TapTarget::Text {
                query: "Drop Zone".into(),
            },
            150,
            450,
        )
        .await
        .expect("drag succeeds");

        let log = std::fs::read_to_string(format!("{}.log", script.display())).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let lines: Vec<&str> = log.lines().collect();
        assert_eq!(lines.len(), 2, "expected single AX snapshot + single drag");
        assert!(lines[0].contains("ax --max-elements"));
        assert!(
            lines[1].starts_with("--allow-control act "),
            "drag with hold_ms > 0 should dispatch `act` drag payload, got: {}",
            lines[1]
        );
        let payload: Value =
            serde_json::from_str(lines[1].trim_start_matches("--allow-control act "))
                .expect("valid drag act json");
        assert_eq!(payload["action"], "drag");
        assert_eq!(payload["x"], 70.0);
        assert_eq!(payload["y"], 120.0);
        assert_eq!(payload["x2"], 250.0);
        assert_eq!(payload["y2"], 520.0);
        assert_eq!(payload["hold_ms"], 150);
        assert!((payload["hold"].as_f64().unwrap() - 0.15).abs() < 1e-4);
        assert!((payload["duration"].as_f64().unwrap() - 0.45).abs() < 1e-4);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn screenshot_rgb_decodes_png_and_cleans_up_temp_file() {
        let dir = std::env::temp_dir().join(format!(
            "iosmux-usb-rgb-{}-{}",
            std::process::id(),
            unique_screenshot_filename()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let png_path = dir.join("frame.png");
        let img = image::RgbImage::from_fn(2, 2, |x, y| {
            image::Rgb([(x * 100) as u8, (y * 100) as u8, 42])
        });
        img.save(&png_path).unwrap();

        let script_body = format!(
            "#!/bin/sh\necho '{{\"ok\":true,\"screenshot_path\":\"{}\"}}'\n",
            png_path.display()
        );
        let (script_dir, script) = write_mock_script("rgb-frame", &script_body);
        let cfg: DeviceConfig = serde_json::from_value(serde_json::json!({
            "id": "usb-iphone",
            "driver": "usb",
            "kind": "physical_iphone",
            "agent_iphone_cmd": script.to_string_lossy()
        }))
        .unwrap();
        let drv = UsbDriver::new(cfg);

        let frame = drv
            .screenshot_rgb()
            .await
            .expect("screenshot_rgb succeeds")
            .expect("returns Some(RgbFrame)");
        assert_eq!(frame.width, 2);
        assert_eq!(frame.height, 2);
        assert_eq!(frame.rgb.len(), 2 * 2 * 3);
        assert_eq!(&frame.rgb[0..3], &[0, 0, 42]);
        assert!(!png_path.exists(), "temp PNG must be removed after decode");

        let _ = std::fs::remove_dir_all(&script_dir);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn parity_ops_dispatch_expected_cli_invocations() {
        let (dir, script) = write_mock_script(
            "parity-ops",
            r#"#!/bin/sh
cmd_log="$0.log"
printf '%s\n' "$*" >> "$cmd_log"
for arg in "$@"; do
  if [ "$arg" = "ax" ]; then
    echo '{"ok":true,"point_width":393,"point_height":852,"elements":[{"id":"tf","role":"textfield","label":"Search","frame":{"x":10,"y":100,"w":200,"h":40}}]}'
    exit 0
  fi
  if [ "$arg" = "status" ]; then
    echo '{"ok":true,"connected":true,"foreground_bundle_id":"com.apple.Preferences"}'
    exit 0
  fi
done
echo '{"ok":true}'
"#,
        );
        let cfg: DeviceConfig = serde_json::from_value(serde_json::json!({
            "id": "usb-iphone",
            "driver": "usb",
            "kind": "physical_iphone",
            "agent_iphone_cmd": script.to_string_lossy()
        }))
        .unwrap();
        let drv = UsbDriver::new(cfg);

        drv.long_press(&TapTarget::Point { x: 50.0, y: 60.0 }, 750)
            .await
            .unwrap();
        drv.pinch(196.0, 426.0, 40.0, 80.0, 300).await.unwrap();
        drv.set_value(
            &TapTarget::Text {
                query: "Search".into(),
            },
            "iosmux",
        )
        .await
        .unwrap();
        drv.key_combo(&["cmd".into(), "a".into()]).await.unwrap();
        drv.edge_swipe(EdgeSwipeKind::BackEdge).await.unwrap();
        drv.hardware_action(HardwareAction::ActionButton)
            .await
            .unwrap();
        drv.uninstall("com.example.OldApp").await.unwrap();
        let _ = drv
            .network_ctl(&NetworkAction::Log {
                bundle_id: None,
                filter: None,
            })
            .await
            .unwrap();

        let state = drv.app_state(Some("com.apple.Preferences")).await.unwrap();
        assert_eq!(state["queried_bundle_id"], "com.apple.Preferences");
        assert_eq!(state["is_foreground"], true);

        let log = std::fs::read_to_string(format!("{}.log", script.display())).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(log.contains("\"action\":\"long_press\""));
        assert!(log.contains("\"hold\":0.75"));
        assert!(log.contains("\"action\":\"pinch\""));
        assert!(log.contains("\"scale\":2.0"));
        assert!(log.contains("\"action\":\"fill\""));
        assert!(log.contains("\"text\":\"iosmux\""));
        assert!(log.contains("--allow-control key cmd+a"));
        assert!(log.contains("--allow-control swipe back"));
        assert!(log.contains("--allow-control button action"));
        assert!(log.contains("--allow-control app uninstall com.example.OldApp --confirm-risky"));
        assert!(log.contains("traffic --mitm exchanges"));
    }

    #[test]
    fn host_config_routes_tailnet_vs_lan_wifi_cli_flags() {
        assert!(is_tailnet_ip("100.64.0.42"));
        assert!(is_tailnet_ip("100.127.255.254"));
        assert!(is_tailnet_ip("fd7a:115c:a1e0::1"));
        assert!(!is_tailnet_ip("192.168.0.14"));
        assert!(!is_tailnet_ip("10.10.10.5"));
        assert!(!is_tailnet_ip("100.63.0.1"));

        let cfg_ts: DeviceConfig = serde_json::from_value(serde_json::json!({
            "id": "usb-ipad",
            "driver": "usb",
            "kind": "physical_ipad",
            "udid": "00008101-0000000000000002",
            "device_ip": "100.64.0.42"
        }))
        .unwrap();
        let args_ts = UsbDriver::new(cfg_ts).build_cli_args(false, None, &["status"]);
        assert_eq!(
            args_ts,
            vec![
                "--udid",
                "00008101-0000000000000002",
                "--tailnet-ip",
                "100.64.0.42",
                "status"
            ]
        );

        let cfg_lan: DeviceConfig = serde_json::from_value(serde_json::json!({
            "id": "usb-iphone",
            "driver": "usb",
            "kind": "physical_iphone",
            "udid": "00008140-0000000000000001",
            "device_ip": "192.168.0.14"
        }))
        .unwrap();
        let args_lan = UsbDriver::new(cfg_lan).build_cli_args(true, None, &["tap"]);
        assert_eq!(
            args_lan,
            vec![
                "--allow-control",
                "--udid",
                "00008140-0000000000000001",
                "--wifi-host",
                "192.168.0.14",
                "tap"
            ]
        );
    }

    #[cfg(unix)]
    struct TestDaemonDir(PathBuf);

    #[cfg(unix)]
    impl TestDaemonDir {
        fn new() -> Self {
            static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            // Keep the Unix socket path well under macOS `SUN_LEN` (104 bytes); `std::env::temp_dir()`
            // on macOS (`/var/folders/.../T/`) consumes ~49 bytes before our subdir + `daemon.sock`.
            let dir = PathBuf::from("/tmp").join(format!("im-u-{}-{seq}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let sock = dir.join("daemon.sock");
            debug_assert!(
                sock.as_os_str().len() < 100,
                "test Unix socket path must stay below macOS SUN_LEN (104B): {}",
                sock.display()
            );
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }

        fn join(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    #[cfg(unix)]
    impl Drop for TestDaemonDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn daemon_ipc_roundtrip_for_clipboard_alert_ax_action_and_control_lock() {
        use tokio::net::UnixListener;

        let dir = TestDaemonDir::new();
        let sock_path = dir.join("daemon.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let seen = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::<(String, Value)>::new()));
        let seen_srv = std::sync::Arc::clone(&seen);
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let seen_conn = std::sync::Arc::clone(&seen_srv);
                tokio::spawn(async move {
                    let (r, mut w) = stream.into_split();
                    let mut reader = BufReader::new(r);
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let req: Value = serde_json::from_str(line.trim()).unwrap_or(Value::Null);
                    let id = req.get("id").cloned().unwrap_or(json!(1));
                    let method = req
                        .get("method")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let params = req.get("params").cloned().unwrap_or(Value::Null);
                    seen_conn
                        .lock()
                        .await
                        .push((method.clone(), params.clone()));
                    let result = match method.as_str() {
                        "clipboard_get" => json!({"ok": true, "text": "copied from ipad"}),
                        "clipboard_set" => json!({"ok": true, "kind": "text"}),
                        "alert_status" => {
                            json!({"ok": true, "has_alert": true, "active_alert": {"title": "Allow Paste"}})
                        }
                        "act" => json!({"ok": true, "echo": params}),
                        "control_lock" => json!({"ok": true, "operation": params["operation"]}),
                        "daemon_sleep" => json!({"ok": true}),
                        _ => json!({"ok": true}),
                    };
                    let resp = json!({"jsonrpc": "2.0", "id": id, "result": result});
                    let mut out = serde_json::to_string(&resp).unwrap();
                    out.push('\n');
                    let _ = w.write_all(out.as_bytes()).await;
                    let _ = w.flush().await;
                });
            }
        });

        let cfg: DeviceConfig = serde_json::from_value(json!({
            "id": "usb-ipad-test",
            "driver": "usb",
            "kind": "physical_ipad",
            "udid": "00008101-TEST",
            "agent_iphone_runtime_dir": dir.path().to_string_lossy(),
            "bridge_control_lock": true
        }))
        .unwrap();
        let drv = UsbDriver::new(cfg);

        drv.prepare().await.unwrap();
        assert_eq!(drv.clipboard_get().await.unwrap(), "copied from ipad");
        drv.clipboard_set("hello clipboard").await.unwrap();
        let st = drv.handle_alert("status", None, false).await.unwrap();
        assert_eq!(st["has_alert"], true);
        let dm = drv.handle_alert("dismiss", None, false).await.unwrap();
        assert_eq!(dm["echo"]["action"], "handle_alert");
        assert_eq!(dm["echo"]["prefer"], "cancel");
        let ax = drv
            .ax_action(
                &TapTarget::Ref {
                    ref_id: "@e4".into(),
                },
                "activate",
            )
            .await
            .unwrap();
        assert_eq!(ax["echo"]["action"], "ax_action");
        assert_eq!(ax["echo"]["ax_action"], "activate");
        drv.park().await.unwrap();

        let recorded = seen.lock().await;
        let methods: Vec<&str> = recorded.iter().map(|(m, _)| m.as_str()).collect();
        assert_eq!(
            methods,
            vec![
                "control_lock",
                "clipboard_get",
                "clipboard_set",
                "alert_status",
                "act",
                "act",
                "control_lock",
                "daemon_sleep",
            ]
        );
        assert_eq!(recorded[0].1["operation"], "acquire");
        assert_eq!(recorded[0].1["session_key"], "iosmux:usb-ipad-test");
        assert_eq!(recorded[4].1["session_key"], "iosmux:usb-ipad-test");
        assert_eq!(recorded[5].1["session_key"], "iosmux:usb-ipad-test");
        assert_eq!(recorded[6].1["operation"], "release");
        assert_eq!(recorded[6].1["session_key"], "iosmux:usb-ipad-test");
        assert_eq!(recorded[6].1["end_keep_awake"], false);

        server_task.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn control_lock_lifecycle_hooks_enforce_session_key_and_map_conflicts_to_phase_violation()
    {
        use tokio::net::UnixListener;

        let dir = TestDaemonDir::new();
        let sock_path = dir.join("daemon.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let held_key = std::sync::Arc::new(tokio::sync::Mutex::new(Option::<String>::None));
        let held_srv = std::sync::Arc::clone(&held_key);
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let held_conn = std::sync::Arc::clone(&held_srv);
                tokio::spawn(async move {
                    let (r, mut w) = stream.into_split();
                    let mut reader = BufReader::new(r);
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let req: Value = serde_json::from_str(line.trim()).unwrap_or(Value::Null);
                    let id = req.get("id").cloned().unwrap_or(json!(1));
                    let method = req
                        .get("method")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let params = req.get("params").cloned().unwrap_or(Value::Null);
                    let sk = params
                        .get("session_key")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned);

                    let resp = match method.as_str() {
                        "control_lock" => {
                            let op = params
                                .get("operation")
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            let Some(key) = sk else {
                                let err = json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "error": {"ok": false, "error": "SESSION_REQUIRED", "message": "session_key is required"}
                                });
                                let mut out = serde_json::to_string(&err).unwrap();
                                out.push('\n');
                                let _ = w.write_all(out.as_bytes()).await;
                                return;
                            };
                            let mut guard = held_conn.lock().await;
                            match op {
                                "acquire" => {
                                    if guard.as_deref() == Some("estop-trigger") {
                                        json!({
                                            "jsonrpc": "2.0",
                                            "id": id,
                                            "error": {"ok": false, "error": "DEVICE_ESTOPPED", "message": "Emergency stop active"}
                                        })
                                    } else if let Some(cur) = guard.as_deref()
                                        && cur != key
                                    {
                                        json!({
                                            "jsonrpc": "2.0",
                                            "id": id,
                                            "error": {
                                                "ok": false,
                                                "error": "CONTROL_LOCKED",
                                                "message": "Control is held by external-agent: manual run",
                                                "hint": "Wait for release"
                                            }
                                        })
                                    } else {
                                        *guard = Some(key);
                                        json!({"jsonrpc": "2.0", "id": id, "result": {"ok": true}})
                                    }
                                }
                                "release" => {
                                    if guard.as_deref() == Some(key.as_str()) {
                                        *guard = None;
                                        json!({"jsonrpc": "2.0", "id": id, "result": {"ok": true}})
                                    } else {
                                        json!({
                                            "jsonrpc": "2.0",
                                            "id": id,
                                            "error": {"ok": false, "error": "CONTROL_LOCKED", "message": "not lock owner"}
                                        })
                                    }
                                }
                                _ => json!({"jsonrpc": "2.0", "id": id, "result": {"ok": true}}),
                            }
                        }
                        "act" | "read" => {
                            let guard = held_conn.lock().await;
                            if let Some(cur) = guard.as_deref()
                                && sk.as_deref() != Some(cur)
                            {
                                json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "error": {"ok": false, "error": "CONTROL_LOCKED", "message": "Control is held by another session"}
                                })
                            } else if method == "read" {
                                json!({"jsonrpc": "2.0", "id": id, "result": {"elements": []}})
                            } else {
                                json!({"jsonrpc": "2.0", "id": id, "result": {"ok": true}})
                            }
                        }
                        _ => json!({"jsonrpc": "2.0", "id": id, "result": {"ok": true}}),
                    };
                    let mut out = serde_json::to_string(&resp).unwrap();
                    out.push('\n');
                    let _ = w.write_all(out.as_bytes()).await;
                    let _ = w.flush().await;
                });
            }
        });

        let cfg: DeviceConfig = serde_json::from_value(json!({
            "id": "usb-iphone-lock",
            "driver": "usb",
            "kind": "physical_iphone",
            "udid": "00008140-LOCK",
            "agent_iphone_runtime_dir": dir.path().to_string_lossy(),
            "bridge_control_lock": true
        }))
        .unwrap();
        let drv = UsbDriver::new(cfg);

        // 1. External agent holds agent-iphone control_lock -> PhaseViolation
        *held_key.lock().await = Some("external-agent-session".into());
        let err = drv
            .on_lease_acquired("iosmux-mcp:99:sess-a", 120, "mcp:tap")
            .await
            .unwrap_err();
        assert!(
            matches!(err, IosmuxError::PhaseViolation { ref host, ref detail } if host == "usb-iphone-lock" && detail.contains("CONTROL_LOCKED")),
            "expected PhaseViolation for CONTROL_LOCKED, got {err:?}"
        );

        // 2. External agent releases -> iosmux acquires, executes tap with matching session_key, renews, releases
        *held_key.lock().await = None;
        drv.on_lease_acquired("iosmux-mcp:99:sess-a", 120, "mcp:tap")
            .await
            .unwrap();
        assert_eq!(
            held_key.lock().await.as_deref(),
            Some("iosmux:usb-iphone-lock:iosmux-mcp:99:sess-a")
        );
        drv.tap(100.0, 200.0).await.unwrap();
        drv.snapshot_ax().await.unwrap();
        drv.on_lease_renewed("iosmux-mcp:99:sess-a", 180)
            .await
            .unwrap();
        drv.on_lease_released("iosmux-mcp:99:sess-a").await.unwrap();
        assert!(held_key.lock().await.is_none());

        // 3. Emergency stop -> PhaseViolation carrying DEVICE_ESTOPPED
        *held_key.lock().await = Some("estop-trigger".into());
        let estop_err = drv
            .on_lease_acquired("iosmux-mcp:99:sess-b", 60, "mcp:tap")
            .await
            .unwrap_err();
        assert!(
            matches!(estop_err, IosmuxError::PhaseViolation { ref detail, .. } if detail.contains("DEVICE_ESTOPPED")),
            "expected PhaseViolation for DEVICE_ESTOPPED, got {estop_err:?}"
        );

        server_task.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn control_lock_cli_fallback_forwards_session_env_and_classifies_conflict() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "iosmux-usb-lock-cli-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("cli.log");
        let script = dir.join("fake-agent-iphone.sh");
        let body = format!(
            "#!/bin/sh\necho \"SESSION=$AGENT_IPHONE_SESSION ARGS=$*\" >> \"{}\"\nif [ \"$AGENT_IPHONE_SESSION\" = \"iosmux:usb-cli:blocked-owner\" ]; then\n  echo '{{\"ok\":false,\"error\":\"CONTROL_LOCKED\",\"message\":\"Control is held by other\"}}'\n  exit 1\nfi\necho '{{\"ok\":true}}'\n",
            log_path.display()
        );
        std::fs::write(&script, body).unwrap();
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();

        let cfg: DeviceConfig = serde_json::from_value(json!({
            "id": "usb-cli",
            "driver": "usb",
            "kind": "physical_iphone",
            "udid": "00008140-CLI",
            "agent_iphone_cmd": script.to_string_lossy(),
            "agent_iphone_runtime_dir": dir.to_string_lossy(),
            "bridge_control_lock": true
        }))
        .unwrap();
        let drv = UsbDriver::new(cfg);

        // Acquire + tap + release all go through CLI fallback with AGENT_IPHONE_SESSION set.
        drv.on_lease_acquired("owner-a", 90, "cli:exec:tap")
            .await
            .unwrap();
        drv.tap(10.0, 20.0).await.unwrap();
        drv.on_lease_released("owner-a").await.unwrap();

        // Contested owner receives structured CONTROL_LOCKED JSON from CLI -> PhaseViolation.
        let err = drv
            .on_lease_acquired("blocked-owner", 90, "cli:exec:tap")
            .await
            .unwrap_err();
        assert!(
            matches!(err, IosmuxError::PhaseViolation { ref host, ref detail } if host == "usb-cli" && detail.contains("CONTROL_LOCKED")),
            "expected PhaseViolation from CLI CONTROL_LOCKED, got {err:?}"
        );

        let log = std::fs::read_to_string(&log_path).unwrap();
        assert!(log.contains(
            "SESSION=iosmux:usb-cli:owner-a ARGS=--allow-control --udid 00008140-CLI lock acquire --owner owner-a --reason cli:exec:tap --ttl 90"
        ));
        assert!(log.contains(
            "SESSION=iosmux:usb-cli:owner-a ARGS=--allow-control --udid 00008140-CLI tap"
        ));
        assert!(log.contains(
            "SESSION=iosmux:usb-cli:owner-a ARGS=--allow-control --udid 00008140-CLI lock release --owner owner-a"
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn daemon_ipc_handles_secret_type_text_scroll_distance_and_rejects_empty_screenshot() {
        use tokio::net::UnixListener;

        let dir = TestDaemonDir::new();
        let sock_path = dir.join("daemon.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let seen = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::<(String, Value)>::new()));
        let seen_srv = std::sync::Arc::clone(&seen);
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let seen_conn = std::sync::Arc::clone(&seen_srv);
                tokio::spawn(async move {
                    let (r, mut w) = stream.into_split();
                    let mut reader = BufReader::new(r);
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let req: Value = serde_json::from_str(line.trim()).unwrap_or(Value::Null);
                    let id = req.get("id").cloned().unwrap_or(json!(1));
                    let method = req
                        .get("method")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let params = req.get("params").cloned().unwrap_or(Value::Null);
                    seen_conn
                        .lock()
                        .await
                        .push((method.clone(), params.clone()));
                    let result = match method.as_str() {
                        "observe" => json!({"ok": true, "width": 393, "height": 852}),
                        _ => json!({"ok": true}),
                    };
                    let resp = json!({"jsonrpc": "2.0", "id": id, "result": result});
                    let mut out = serde_json::to_string(&resp).unwrap();
                    out.push('\n');
                    let _ = w.write_all(out.as_bytes()).await;
                    let _ = w.flush().await;
                });
            }
        });

        let cfg: DeviceConfig = serde_json::from_value(json!({
            "id": "usb-sec-test",
            "driver": "usb",
            "kind": "physical_iphone",
            "udid": "00008140-TEST",
            "agent_iphone_runtime_dir": dir.path().to_string_lossy()
        }))
        .unwrap();
        let drv = UsbDriver::new(cfg);

        // Secret type_text MUST go over private Unix-socket daemon IPC rather than argv.
        drv.type_text("my-top-secret-pw", true).await.unwrap();
        // Scroll MUST forward distance_ratio over daemon IPC.
        drv.scroll(ScrollDir::Down, 0.75).await.unwrap();
        // Screenshot with missing/0-byte file MUST fail instead of returning Ok(bytes: 0).
        let missing_shot = dir.join("missing.png");
        assert!(drv.screenshot(&missing_shot).await.is_err());

        let recorded = seen.lock().await;
        assert_eq!(recorded[0].0, "act");
        assert_eq!(recorded[0].1["action"], "type");
        assert_eq!(recorded[0].1["text"], "my-top-secret-pw");

        assert_eq!(recorded[1].0, "act");
        assert_eq!(recorded[1].1["action"], "scroll");
        assert_eq!(recorded[1].1["direction"], "down");
        assert!((recorded[1].1["distance_ratio"].as_f64().unwrap() - 0.75).abs() < 1e-6);

        server_task.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn default_omitted_bridge_control_lock_bridges_usb_and_surfaces_strict_not_held_guidance()
    {
        use tokio::net::UnixListener;

        let dir = TestDaemonDir::new();
        let sock_path = dir.join("daemon.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let seen = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::<(String, Value)>::new()));
        let seen_srv = std::sync::Arc::clone(&seen);
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let seen_conn = std::sync::Arc::clone(&seen_srv);
                tokio::spawn(async move {
                    let (r, mut w) = stream.into_split();
                    let mut reader = BufReader::new(r);
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let req: Value = serde_json::from_str(line.trim()).unwrap_or(Value::Null);
                    let id = req.get("id").cloned().unwrap_or(json!(1));
                    let method = req
                        .get("method")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let params = req.get("params").cloned().unwrap_or(Value::Null);
                    seen_conn
                        .lock()
                        .await
                        .push((method.clone(), params.clone()));
                    let resp = if method == "act" && params.get("session_key").is_none() {
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": {
                                "code": -32000,
                                "message": "CONTROL_LOCK_NOT_HELD: strict lock policy active"
                            }
                        })
                    } else {
                        json!({"jsonrpc": "2.0", "id": id, "result": {"ok": true}})
                    };
                    let mut out = serde_json::to_string(&resp).unwrap();
                    out.push('\n');
                    let _ = w.write_all(out.as_bytes()).await;
                    let _ = w.flush().await;
                });
            }
        });

        // 1. Omitted `bridge_control_lock` defaults to true on USB devices -> attaches `session_key`.
        let default_cfg: DeviceConfig = serde_json::from_value(json!({
            "id": "usb-auto-lock",
            "driver": "usb",
            "kind": "physical_iphone",
            "udid": "00008140-AUTO",
            "agent_iphone_runtime_dir": dir.path().to_string_lossy()
        }))
        .unwrap();
        assert!(default_cfg.effective_bridge_control_lock());
        let drv = UsbDriver::new(default_cfg);
        drv.prepare().await.unwrap();
        drv.tap(10.0, 20.0).await.unwrap();

        // 2. Explicit `bridge_control_lock = false` omits `session_key` and surfaces strict guidance.
        let opt_out_cfg: DeviceConfig = serde_json::from_value(json!({
            "id": "usb-optout-lock",
            "driver": "usb",
            "kind": "physical_iphone",
            "udid": "00008140-OPT",
            "bridge_control_lock": false,
            "agent_iphone_runtime_dir": dir.path().to_string_lossy()
        }))
        .unwrap();
        assert!(!opt_out_cfg.effective_bridge_control_lock());
        let opt_drv = UsbDriver::new(opt_out_cfg);
        let err = opt_drv.tap(10.0, 20.0).await.unwrap_err();
        match err {
            IosmuxError::PhaseViolation { host, detail } => {
                assert_eq!(host, "usb-optout-lock");
                assert!(detail.contains("CONTROL_LOCK_NOT_HELD"));
                assert!(detail.contains("bridge_control_lock = false"));
            }
            other => panic!("expected PhaseViolation for CONTROL_LOCK_NOT_HELD, got {other:?}"),
        }

        let recorded = seen.lock().await;
        assert_eq!(recorded[0].0, "control_lock");
        assert_eq!(
            recorded[0].1.get("operation").and_then(Value::as_str),
            Some("acquire")
        );
        assert_eq!(recorded[1].0, "act");
        assert!(recorded[1].1.get("session_key").is_some());
        assert_eq!(recorded[2].0, "act");
        assert!(recorded[2].1.get("session_key").is_none());

        server_task.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn health_check_calls_daemon_status_directly_without_redundant_ping_rpc() {
        use tokio::net::UnixListener;

        let dir = TestDaemonDir::new();
        let sock_path = dir.join("daemon.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let seen = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
        let seen_srv = std::sync::Arc::clone(&seen);
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let seen_conn = std::sync::Arc::clone(&seen_srv);
                tokio::spawn(async move {
                    let (r, mut w) = stream.into_split();
                    let mut reader = BufReader::new(r);
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let req: Value = serde_json::from_str(line.trim()).unwrap_or(Value::Null);
                    let id = req.get("id").cloned().unwrap_or(json!(1));
                    let method = req
                        .get("method")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    seen_conn.lock().await.push(method.clone());
                    let result = if method == "status" {
                        json!({
                            "ok": true,
                            "connected": true,
                            "udid": "00008140-DIRECT",
                            "product_type": "iPhone17,3",
                            "ios_version": "27.2.1",
                            "transport": "wifi",
                            "rsd_services": ["com.apple.coredevice.displayservice"]
                        })
                    } else {
                        json!({"ok": true})
                    };
                    let resp = json!({"jsonrpc": "2.0", "id": id, "result": result});
                    let mut out = serde_json::to_string(&resp).unwrap();
                    out.push('\n');
                    let _ = w.write_all(out.as_bytes()).await;
                    let _ = w.flush().await;
                });
            }
        });

        let cfg: DeviceConfig = serde_json::from_value(json!({
            "id": "usb-direct-status",
            "driver": "usb",
            "kind": "physical_iphone",
            "udid": "00008140-DIRECT",
            "agent_iphone_runtime_dir": dir.path().to_string_lossy()
        }))
        .unwrap();
        let drv = UsbDriver::new(cfg);

        let report = drv.health_check().await.expect("health_check succeeds");
        assert_eq!(report.status, HealthStatus::Ready);
        assert!(
            report.details.iter().any(|d| d == "daemon_ipc=connected"),
            "details should report daemon_ipc=connected: {:?}",
            report.details
        );
        let methods = seen.lock().await.clone();
        assert_eq!(
            methods,
            vec!["status".to_string()],
            "health_check must call `status` directly without a redundant `ping` RTT"
        );

        server_task.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn screenshot_jpeg_passes_through_daemon_jpeg_bytes_verbatim_and_rejects_non_jpeg() {
        use tokio::net::UnixListener;

        let dir = TestDaemonDir::new();
        let sock_path = dir.join("daemon.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        // Prepare one real JPEG file and one PNG file (to verify non-JPEG returns Ok(None)).
        let jpeg_path = dir.join("hw_frame.jpg");
        let png_path = dir.join("non_jpeg.png");
        let sample_img = image::RgbImage::from_fn(4, 4, |x, y| {
            image::Rgb([(x * 50) as u8, (y * 50) as u8, 200])
        });
        sample_img.save(&jpeg_path).unwrap();
        sample_img.save(&png_path).unwrap();
        let expected_jpeg_bytes = std::fs::read(&jpeg_path).unwrap();
        assert_eq!(&expected_jpeg_bytes[..3], &[0xFF, 0xD8, 0xFF]);

        let seen = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::<(String, Value)>::new()));
        let seen_srv = std::sync::Arc::clone(&seen);
        let call_no = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let call_no_srv = std::sync::Arc::clone(&call_no);
        let jp = jpeg_path.clone();
        let pp = png_path.clone();
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let seen_conn = std::sync::Arc::clone(&seen_srv);
                let idx = call_no_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let target_path = if idx == 0 { jp.clone() } else { pp.clone() };
                tokio::spawn(async move {
                    let (r, mut w) = stream.into_split();
                    let mut reader = BufReader::new(r);
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let req: Value = serde_json::from_str(line.trim()).unwrap_or(Value::Null);
                    let id = req.get("id").cloned().unwrap_or(json!(1));
                    let method = req
                        .get("method")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let params = req.get("params").cloned().unwrap_or(Value::Null);
                    seen_conn.lock().await.push((method, params));
                    let resp = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "ok": true,
                            "screenshot_path": target_path.to_string_lossy()
                        }
                    });
                    let mut out = serde_json::to_string(&resp).unwrap();
                    out.push('\n');
                    let _ = w.write_all(out.as_bytes()).await;
                    let _ = w.flush().await;
                });
            }
        });

        let cfg: DeviceConfig = serde_json::from_value(json!({
            "id": "usb-jpeg-pass",
            "driver": "usb",
            "kind": "physical_iphone",
            "udid": "00008140-JPEG",
            "agent_iphone_runtime_dir": dir.path().to_string_lossy()
        }))
        .unwrap();
        let drv = UsbDriver::new(cfg);

        let passthrough = drv
            .screenshot_jpeg(640, 72)
            .await
            .expect("screenshot_jpeg succeeds")
            .expect("returns verbatim JPEG bytes");
        assert_eq!(
            passthrough, expected_jpeg_bytes,
            "JPEG bytes must be returned verbatim without CPU re-encoding"
        );
        assert!(
            !jpeg_path.exists(),
            "temp JPEG file must be cleaned up after read"
        );

        let non_jpeg = drv
            .screenshot_jpeg(640, 72)
            .await
            .expect("non-JPEG gracefully returns Ok(None)");
        assert!(non_jpeg.is_none());
        assert!(
            !png_path.exists(),
            "temp non-JPEG file must also be cleaned up"
        );

        let recorded = seen.lock().await;
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0].0, "observe");
        assert_eq!(recorded[0].1["max_dim"], 640);
        assert_eq!(recorded[0].1["image_quality"], 72);
        assert_eq!(recorded[0].1["image_format"], "jpeg");
        assert_eq!(recorded[0].1["elements_mode"], "none");
        assert_eq!(recorded[0].1["include_image"], false);

        server_task.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn tap_target_calls_daemon_read_and_act_directly_without_ping_rpc() {
        use tokio::net::UnixListener;

        let dir = TestDaemonDir::new();
        let sock_path = dir.join("daemon.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let seen = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::<(String, Value)>::new()));
        let seen_srv = std::sync::Arc::clone(&seen);
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let seen_conn = std::sync::Arc::clone(&seen_srv);
                tokio::spawn(async move {
                    let (r, mut w) = stream.into_split();
                    let mut reader = BufReader::new(r);
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let req: Value = serde_json::from_str(line.trim()).unwrap_or(Value::Null);
                    let id = req.get("id").cloned().unwrap_or(json!(1));
                    let method = req
                        .get("method")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let params = req.get("params").cloned().unwrap_or(Value::Null);
                    seen_conn.lock().await.push((method.clone(), params));
                    let resp = if method == "read" {
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "ok": true,
                                "screen": {"width": 393.0, "height": 852.0},
                                "elements": [
                                    {
                                        "ref": "e1",
                                        "role": "Button",
                                        "label": "Continue",
                                        "frame": {"x": 100.0, "y": 400.0, "width": 120.0, "height": 44.0}
                                    }
                                ]
                            }
                        })
                    } else {
                        json!({"jsonrpc": "2.0", "id": id, "result": {"ok": true}})
                    };
                    let mut out = serde_json::to_string(&resp).unwrap();
                    out.push('\n');
                    let _ = w.write_all(out.as_bytes()).await;
                    let _ = w.flush().await;
                });
            }
        });

        let cfg: DeviceConfig = serde_json::from_value(json!({
            "id": "usb-tap-direct",
            "driver": "usb",
            "kind": "physical_iphone",
            "udid": "00008140-TAP",
            "agent_iphone_runtime_dir": dir.path().to_string_lossy()
        }))
        .unwrap();
        let drv = UsbDriver::new(cfg);

        drv.tap_target(&TapTarget::Text {
            query: "Continue".into(),
        })
        .await
        .expect("tap_target succeeds via direct daemon read + act");

        let recorded = seen.lock().await;
        let methods: Vec<&str> = recorded.iter().map(|(m, _)| m.as_str()).collect();
        assert_eq!(
            methods,
            vec!["read", "act"],
            "tap_target must skip redundant `ping` RTT and call `read` -> `act` directly"
        );
        assert_eq!(recorded[1].1["action"], "tap");
        assert_eq!(recorded[1].1["x"], 160.0);
        assert_eq!(recorded[1].1["y"], 422.0);

        server_task.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn tap_target_propagates_daemon_read_error_without_cli_fallback() {
        use tokio::net::UnixListener;

        let dir = TestDaemonDir::new();
        let sock_path = dir.join("daemon.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let server_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let (r, mut w) = stream.into_split();
                    let mut reader = BufReader::new(r);
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let req: Value = serde_json::from_str(line.trim()).unwrap_or(Value::Null);
                    let id = req.get("id").cloned().unwrap_or(json!(1));
                    let resp = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {
                            "code": -32010,
                            "message": "CONTROL_LOCK_NOT_HELD: strict lock active"
                        }
                    });
                    let mut out = serde_json::to_string(&resp).unwrap();
                    out.push('\n');
                    let _ = w.write_all(out.as_bytes()).await;
                    let _ = w.flush().await;
                });
            }
        });

        let cfg: DeviceConfig = serde_json::from_value(json!({
            "id": "usb-tap-err",
            "driver": "usb",
            "kind": "physical_iphone",
            "udid": "00008140-ERR",
            "agent_iphone_runtime_dir": dir.path().to_string_lossy()
        }))
        .unwrap();
        let drv = UsbDriver::new(cfg);

        let err = drv
            .tap_target(&TapTarget::Ref {
                ref_id: "e1".into(),
            })
            .await
            .expect_err("daemon read error must propagate directly");
        assert!(
            matches!(err, IosmuxError::PhaseViolation { .. }),
            "expected PhaseViolation from daemon error, got: {err:?}"
        );

        server_task.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn daemon_socket_cache_marks_reachable_and_invalidates_on_unreachable() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let dir = PathBuf::from("/tmp").join(format!("im-ucache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("daemon.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (r, mut w) = stream.into_split();
            let mut reader = BufReader::new(r);
            let mut line = String::new();
            let _ = reader.read_line(&mut line).await;
            let req: Value = serde_json::from_str(line.trim()).unwrap_or(Value::Null);
            let id = req.get("id").cloned().unwrap_or(json!(1));
            let resp = json!({"jsonrpc": "2.0", "id": id, "result": {"ok": true}});
            let mut out = serde_json::to_string(&resp).unwrap();
            out.push('\n');
            let _ = w.write_all(out.as_bytes()).await;
            let _ = w.flush().await;
        });

        let cfg: DeviceConfig = serde_json::from_value(json!({
            "id": "usb-cache-test",
            "driver": "usb",
            "kind": "physical_iphone",
            "udid": "00008140-CACHE",
            "agent_iphone_socket": sock.to_string_lossy()
        }))
        .unwrap();
        let drv = UsbDriver::new(cfg);

        // First RPC populates cache and marks it verified_reachable.
        let res = drv
            .try_daemon_rpc_with_timeout("ping", json!({}), Duration::from_secs(2))
            .await
            .expect("daemon should respond")
            .expect("ping should succeed");
        assert_eq!(res["ok"], true);
        let (cached_path, verified) = drv.resolved_socket_cached().await;
        assert_eq!(cached_path.as_deref(), Some(sock.as_path()));
        assert!(verified);

        server_task.await.unwrap();
        let _ = std::fs::remove_file(&sock);

        // Once the previously reachable daemon vanishes, Unreachable invalidates the verified flag.
        let missing = drv
            .try_daemon_rpc_with_timeout("ping", json!({}), Duration::from_secs(1))
            .await;
        assert!(missing.is_none());
        let (_, verified_after) = drv.resolved_socket_cached().await;
        assert!(!verified_after);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn wait_still_fails_closed_on_malformed_json_and_timeout_instead_of_false_settle() {
        // 1. AX fails + wait --screen-changed prints malformed/empty JSON `{}` -> MUST return Err!
        let (dir_bad, script_bad) = write_mock_script(
            "wait-still-bad-json",
            r#"#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = "ax" ]; then
    echo "ax unavailable" >&2
    exit 1
  fi
done
echo '{}'
"#,
        );
        let cfg_bad: DeviceConfig = serde_json::from_value(json!({
            "id": "usb-wait-bad",
            "driver": "usb",
            "kind": "physical_iphone",
            "agent_iphone_cmd": script_bad.to_string_lossy()
        }))
        .unwrap();
        let drv_bad = UsbDriver::new(cfg_bad);
        let err_bad = drv_bad
            .wait_still(2)
            .await
            .expect_err("missing boolean field in wait JSON must fail closed");
        assert!(matches!(err_bad, IosmuxError::CommandFailed { .. }));
        let _ = std::fs::remove_dir_all(&dir_bad);

        // 2. AX fails + wait --screen-changed fails with "timed out" -> MUST return Err!
        let (dir_to, script_to) = write_mock_script(
            "wait-still-timeout",
            r#"#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = "ax" ]; then
    echo "ax unavailable" >&2
    exit 1
  fi
done
echo "transport timed out waiting for device" >&2
exit 1
"#,
        );
        let cfg_to: DeviceConfig = serde_json::from_value(json!({
            "id": "usb-wait-timeout",
            "driver": "usb",
            "kind": "physical_iphone",
            "agent_iphone_cmd": script_to.to_string_lossy()
        }))
        .unwrap();
        let drv_to = UsbDriver::new(cfg_to);
        let err_to = drv_to
            .wait_still(2)
            .await
            .expect_err("timeout error must propagate instead of settling true");
        assert!(matches!(err_to, IosmuxError::CommandFailed { .. }));
        let _ = std::fs::remove_dir_all(&dir_to);

        // 3. Explicit boolean `{"matched": false}` cleanly settles true.
        let (dir_ok, script_ok) = write_mock_script(
            "wait-still-explicit-false",
            r#"#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = "ax" ]; then
    echo "ax unavailable" >&2
    exit 1
  fi
done
echo '{"matched":false}'
"#,
        );
        let cfg_ok: DeviceConfig = serde_json::from_value(json!({
            "id": "usb-wait-ok",
            "driver": "usb",
            "kind": "physical_iphone",
            "agent_iphone_cmd": script_ok.to_string_lossy()
        }))
        .unwrap();
        let drv_ok = UsbDriver::new(cfg_ok);
        let settled = drv_ok
            .wait_still(2)
            .await
            .expect("explicit matched=false settles cleanly");
        assert!(settled.settled);
        let _ = std::fs::remove_dir_all(&dir_ok);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn recover_requires_post_recovery_probe_on_partial_step_failure() {
        // `resume` succeeds, `doctor` fails, AND `ax`/`status` probe fails -> recovered MUST be false!
        let (dir_fail, script_fail) = write_mock_script(
            "recover-partial-unhealthy",
            r#"#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = "resume" ]; then
    echo '{"ok":true}'
    exit 0
  fi
done
echo "device unreachable" >&2
exit 1
"#,
        );
        let cfg_fail: DeviceConfig = serde_json::from_value(json!({
            "id": "usb-rec-fail",
            "driver": "usb",
            "kind": "physical_iphone",
            "agent_iphone_cmd": script_fail.to_string_lossy()
        }))
        .unwrap();
        let drv_fail = UsbDriver::new(cfg_fail);
        let res_fail = drv_fail.recover().await.expect("recover returns report");
        assert!(
            !res_fail.recovered,
            "partial recovery with failing health probe must report recovered=false"
        );
        let _ = std::fs::remove_dir_all(&dir_fail);

        // `resume` succeeds, `doctor` fails, BUT `status` probe confirms healthy -> recovered=true.
        let (dir_ok, script_ok) = write_mock_script(
            "recover-partial-healthy",
            r#"#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = "resume" ]; then
    echo '{"ok":true}'
    exit 0
  fi
  if [ "$arg" = "status" ]; then
    echo '{"ok":true,"connected":true}'
    exit 0
  fi
done
echo "doctor failed" >&2
exit 1
"#,
        );
        let cfg_ok: DeviceConfig = serde_json::from_value(json!({
            "id": "usb-rec-ok",
            "driver": "usb",
            "kind": "physical_iphone",
            "agent_iphone_cmd": script_ok.to_string_lossy()
        }))
        .unwrap();
        let drv_ok = UsbDriver::new(cfg_ok);
        let res_ok = drv_ok.recover().await.expect("recover returns report");
        assert!(
            res_ok.recovered,
            "partial recovery verified by live status probe should report recovered=true"
        );
        let _ = std::fs::remove_dir_all(&dir_ok);
    }

    #[tokio::test]
    async fn set_condition_non_reset_returns_explicit_unsupported_instead_of_false_success() {
        let cfg: DeviceConfig = serde_json::from_value(json!({
            "id": "usb-cond",
            "driver": "usb",
            "kind": "physical_iphone"
        }))
        .unwrap();
        let drv = UsbDriver::new(cfg);
        let err = drv
            .set_condition(iosmux_core::DeviceCondition::NetworkLoss100)
            .await
            .expect_err("non-reset one-shot DVT condition must fail closed as Unsupported");
        assert!(matches!(err, IosmuxError::Unsupported { .. }));
        assert!(err.to_string().contains("persistent DVT session"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn edge_swipe_uses_live_landscape_ax_dimensions_and_drag_forwards_hold_ms() {
        use std::sync::Arc;
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;
        use tokio::sync::Mutex;

        let dir = PathBuf::from("/tmp").join(format!("im-ugeom-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("daemon.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let recorded: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let recorded_srv = recorded.clone();
        let server_task = tokio::spawn(async move {
            for _ in 0..4 {
                let (stream, _) = listener.accept().await.unwrap();
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                let _ = reader.read_line(&mut line).await;
                let req: Value = serde_json::from_str(line.trim()).unwrap_or(Value::Null);
                let id = req.get("id").cloned().unwrap_or(json!(1));
                let method = req["method"].as_str().unwrap_or("");
                recorded_srv.lock().await.push(req.clone());
                let resp = if method == "read" {
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "ok": true,
                            "point_width": 852.0,
                            "point_height": 393.0,
                            "elements": []
                        }
                    })
                } else {
                    json!({"jsonrpc": "2.0", "id": id, "result": {"ok": true}})
                };
                let mut out = serde_json::to_string(&resp).unwrap();
                out.push('\n');
                let _ = w.write_all(out.as_bytes()).await;
                let _ = w.flush().await;
            }
        });

        let cfg: DeviceConfig = serde_json::from_value(json!({
            "id": "usb-geom-test",
            "driver": "usb",
            "kind": "physical_iphone",
            "udid": "00008140-GEOM",
            "agent_iphone_socket": sock.to_string_lossy()
        }))
        .unwrap();
        let drv = UsbDriver::new(cfg);

        // 0. BackEdge on daemon fast path skips AX `read` and makes only 1 RPC (`act`).
        drv.edge_swipe(EdgeSwipeKind::BackEdge).await.unwrap();

        // 1. ControlCenter edge_swipe lazily queries AX -> gets 852x393 landscape -> x ≈ 852 * 0.88.
        drv.edge_swipe(EdgeSwipeKind::ControlCenter).await.unwrap();

        // 2. drag with hold_ms=450 forwards hold + hold_ms + action="drag".
        drv.drag(
            &TapTarget::Point { x: 100.0, y: 200.0 },
            &TapTarget::Point { x: 300.0, y: 200.0 },
            450,
            600,
        )
        .await
        .unwrap();

        server_task.await.unwrap();
        let calls = recorded.lock().await;
        assert_eq!(calls.len(), 4);
        assert_eq!(calls[0]["method"], "act");
        assert_eq!(calls[0]["params"]["action"], "swipe");
        assert_eq!(calls[0]["params"]["direction"], "back");

        assert_eq!(calls[1]["method"], "read");
        assert_eq!(calls[2]["method"], "act");
        let cc_x = calls[2]["params"]["x"].as_f64().unwrap();
        let cc_y2 = calls[2]["params"]["y2"].as_f64().unwrap();
        assert!((cc_x - 852.0 * 0.88).abs() < 0.2, "got cc_x={cc_x}");
        assert!((cc_y2 - 393.0 * 0.45).abs() < 0.2, "got cc_y2={cc_y2}");

        assert_eq!(calls[3]["method"], "act");
        assert_eq!(calls[3]["params"]["action"], "drag");
        assert_eq!(calls[3]["params"]["hold_ms"], 450);
        assert!((calls[3]["params"]["hold"].as_f64().unwrap() - 0.45).abs() < 0.01);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn active_lock_retains_state_on_release_error_and_clears_on_success() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixListener;

        let dir = PathBuf::from("/tmp").join(format!("im-ulock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("daemon.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let fail_release = Arc::new(AtomicBool::new(true));
        let fail_srv = fail_release.clone();
        let server_task = tokio::spawn(async move {
            for _ in 0..3 {
                let (stream, _) = listener.accept().await.unwrap();
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                let _ = reader.read_line(&mut line).await;
                let req: Value = serde_json::from_str(line.trim()).unwrap_or(Value::Null);
                let id = req.get("id").cloned().unwrap_or(json!(1));
                let op = req["params"]["operation"].as_str().unwrap_or("");
                let resp = if op == "release" && fail_srv.load(Ordering::SeqCst) {
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {"code": -32000, "message": "transient release failure"}
                    })
                } else {
                    json!({"jsonrpc": "2.0", "id": id, "result": {"ok": true}})
                };
                let mut out = serde_json::to_string(&resp).unwrap();
                out.push('\n');
                let _ = w.write_all(out.as_bytes()).await;
                let _ = w.flush().await;
            }
        });

        let cfg: DeviceConfig = serde_json::from_value(json!({
            "id": "usb-lock-err",
            "driver": "usb",
            "kind": "physical_iphone",
            "udid": "00008140-LOCKERR",
            "agent_iphone_socket": sock.to_string_lossy(),
            "bridge_control_lock": true
        }))
        .unwrap();
        let drv = UsbDriver::new(cfg);

        drv.on_lease_acquired("owner-1", 60, "test").await.unwrap();
        assert!(drv.active_lock.read().unwrap().is_some());

        // Failed release must NOT silently clear active_lock.
        assert!(drv.on_lease_released("owner-1").await.is_err());
        assert!(
            drv.active_lock.read().unwrap().is_some(),
            "active_lock must remain recorded when release fails"
        );

        // Subsequent successful release clears active_lock.
        fail_release.store(false, Ordering::SeqCst);
        drv.on_lease_released("owner-1").await.unwrap();
        assert!(drv.active_lock.read().unwrap().is_none());

        server_task.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
