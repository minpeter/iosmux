use std::future::Future;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use image::codecs::jpeg::JpegEncoder;
use image::codecs::png::PngEncoder;
use image::{ExtendedColorType, ImageEncoder};
use iosmux_core::lease::{DEFAULT_AUTO_LEASE_TTL_SECS, LeaseHeartbeatGuard};
use iosmux_core::{
    A11ySettings, AppArtifact, Appearance, AxAuditReport, AxSnapshot, BiometricAction,
    BiometricKind, DeviceCondition, DeviceKind, DeviceLease, DeviceOrientation, DriverCapabilities,
    DynamicTypeSize, EdgeSwipeKind, FpsProfileReport, FrameMeta, HardwareAction, HealthReport,
    HostPhaseManager, ImageCoordinateMap, InstalledApp, IosDriver, IosmuxConfig, IosmuxError,
    KeyAction, LaunchOptions, LeaseManager, LocationSpec, NetworkAction, PrivacyAction,
    RecordAction, RecoverResult, ResolvedTapTarget, RgbFrame, ScreenClipRect, ScrollDir,
    SensorAction, SettleResult, StatusBarSpec, TapTarget, TaskRouter, TrajectoryCollector,
    TrajectoryRecordInput, TrajectoryStatus, base64, crop_rgb_by_points, downscale_rgb,
    render_som_overlay_clipped, sha256_hex,
};
use iosmux_driver_sim::EphemeralSimPool;
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{Mutex, OwnedMutexGuard};
use tokio::task::JoinSet;

use crate::resources::{ResourceReadError, prompt_schemas, render_prompt};
use crate::schema::{
    all_tool_definitions_slice, canonicalize_json, tool_group_for, tool_schema_ref,
};
use crate::session::{
    self, DEFAULT_SESSION_ID, SessionRegistry, SessionReleaseReport, SessionState,
    sanitize_session_id,
};
use crate::tasks::{ASYNC_TASK_TOOLS, TaskRegistry, TaskStatus};
use crate::validator::{ToolError, classify_runtime_error_with_mutation, validate_tool_arguments};

/// Baseline MCP protocol version preserved as default for full backward compatibility.
pub const MCP_PROTOCOL_VERSION_2025_11_25: &str = "2025-11-25";

/// MCP `2026-07-28` protocol version supporting zero-handshake `server/discover`, stateless
/// per-request `_meta` context, `resultType` envelopes, and async task primitives.
pub const MCP_PROTOCOL_VERSION_2026_07_28: &str = "2026-07-28";

/// Per-request MCP `2026-07-28` `_meta` context extracted from incoming JSON-RPC params.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RequestMetaContext {
    pub protocol_version: Option<String>,
    pub client_capabilities: Option<Value>,
    pub log_level: Option<String>,
    pub task_requested: bool,
    pub task_ttl_ms: Option<u64>,
}

tokio::task_local! {
    static REQUEST_META_CONTEXT: RequestMetaContext;
    static MUTATION_DISPATCHED: Arc<std::sync::atomic::AtomicBool>;
}

/// Record that the current MCP tool call has passed preflight/lease/permit checks and is
/// actually dispatching a mutating operation against the target device.
pub(crate) fn mark_mutation_dispatched() {
    let _ = MUTATION_DISPATCHED.try_with(|flag| {
        flag.store(true, std::sync::atomic::Ordering::Release);
    });
}

/// Inspect the active request's parsed MCP `_meta` context (when inside a JSON-RPC request).
pub fn current_request_meta_context() -> Option<RequestMetaContext> {
    REQUEST_META_CONTEXT.try_with(Clone::clone).ok()
}

fn is_valid_mcp_log_level(level: &str) -> bool {
    matches!(
        level,
        "debug" | "info" | "notice" | "warning" | "error" | "critical" | "alert" | "emergency"
    )
}

fn parse_request_meta_context(params: &Value) -> Result<RequestMetaContext, String> {
    let mut ctx = RequestMetaContext::default();
    if let Some(meta_val) = params.get("_meta")
        && !meta_val.is_null()
    {
        let Some(meta) = meta_val.as_object() else {
            return Err("invalid params: `_meta` must be an object".to_string());
        };
        if let Some(pv_val) = meta.get("io.modelcontextprotocol/protocolVersion")
            && !pv_val.is_null()
        {
            let Some(pv) = pv_val.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                return Err(
                    "invalid params: `_meta[\"io.modelcontextprotocol/protocolVersion\"]` must be a non-empty string"
                        .to_string(),
                );
            };
            ctx.protocol_version = Some(pv.to_string());
        }
        if let Some(caps_val) = meta.get("io.modelcontextprotocol/clientCapabilities")
            && !caps_val.is_null()
        {
            if !caps_val.is_object() {
                return Err(
                    "invalid params: `_meta[\"io.modelcontextprotocol/clientCapabilities\"]` must be an object"
                        .to_string(),
                );
            }
            ctx.client_capabilities = Some(caps_val.clone());
        }
        if let Some(level_val) = meta.get("io.modelcontextprotocol/logLevel")
            && !level_val.is_null()
        {
            let Some(raw) = level_val.as_str() else {
                return Err(
                    "invalid params: `_meta[\"io.modelcontextprotocol/logLevel\"]` must be a string"
                        .to_string(),
                );
            };
            let norm = raw.trim().to_ascii_lowercase();
            if !is_valid_mcp_log_level(&norm) {
                return Err(format!(
                    "invalid params: unsupported `_meta[\"io.modelcontextprotocol/logLevel\"]` `{raw}` (expected debug|info|notice|warning|error|critical|alert|emergency)"
                ));
            }
            ctx.log_level = Some(norm);
        }
        if let Some(task_val) = meta.get("io.modelcontextprotocol/task")
            && !task_val.is_null()
        {
            match task_val {
                Value::Bool(b) => ctx.task_requested = *b,
                Value::Object(obj) => {
                    ctx.task_requested = true;
                    ctx.task_ttl_ms = obj.get("ttl").and_then(Value::as_u64);
                }
                Value::String(s) => {
                    let trimmed = s.trim();
                    ctx.task_requested =
                        !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("false");
                }
                _ => {
                    return Err(
                        "invalid params: `_meta[\"io.modelcontextprotocol/task\"]` must be a boolean or object"
                            .to_string(),
                    );
                }
            }
        }
    }

    if let Some(task_param) = params.get("task")
        && !task_param.is_null()
    {
        match task_param {
            Value::Object(obj) => {
                ctx.task_requested = true;
                if ctx.task_ttl_ms.is_none() {
                    ctx.task_ttl_ms = obj.get("ttl").and_then(Value::as_u64);
                }
            }
            Value::Bool(b) => {
                ctx.task_requested = ctx.task_requested || *b;
            }
            _ => {
                return Err("invalid params: `params.task` must be an object".to_string());
            }
        }
    }

    Ok(ctx)
}

/// Internal-only trajectory sidecar attached to [`ToolOutput`] (never serialized into MCP
/// responses) carrying full AX snapshots, disk-ingested/deduplicated screenshots, and SFT/VLM
/// observation/revision pairing metadata for [`TrajectoryCollector`].
#[derive(Debug, Default)]
pub(crate) struct ToolTrajectoryData {
    pub(crate) ax_snapshot: Option<AxSnapshot>,
    pub(crate) captured_images: Vec<(Vec<u8>, String)>,
    pub(crate) clean_images: Vec<(Vec<u8>, String)>,
    pub(crate) deduplicated_screenshot_sha256: Option<String>,
    pub(crate) rev_before: Option<String>,
    pub(crate) rev_after: Option<String>,
    pub(crate) screen_changed: Option<bool>,
    pub(crate) pre_observation_id: Option<String>,
    pub(crate) observation_id: Option<String>,
    pub(crate) resolved_target: Option<ResolvedTapTarget>,
}

/// Structured MCP tool return payload supporting text + inline multimodal image blocks.
pub(crate) struct ToolOutput {
    pub(crate) content: Vec<Value>,
    pub(crate) tools_list_changed: bool,
    pub(crate) trajectory: ToolTrajectoryData,
}

/// Detect image MIME type from magic bytes with filename extension fallback.
pub(crate) fn detect_image_mime(bytes: &[u8], path: &Path) -> &'static str {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return "image/png";
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return "image/jpeg";
    }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return "image/webp";
    }
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("png") => "image/png",
        Some("webp") => "image/webp",
        _ => "image/jpeg",
    }
}

/// Wait for an OS termination signal (`SIGINT`, and `SIGTERM`/`SIGHUP` on Unix) so stdio and
/// HTTP MCP servers finalize active trajectory manifests cleanly before process exit.
pub(crate) async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let mut sighup = signal(SignalKind::hangup()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                match sigterm.as_mut() {
                    Some(s) => {
                        let _ = s.recv().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            } => {}
            _ = async {
                match sighup.as_mut() {
                    Some(s) => {
                        let _ = s.recv().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Fence untrusted device/app-originated text (AX trees, syslog streams, alert labels)
/// to mitigate indirect prompt injection from arbitrary app content.
pub(crate) fn fence_untrusted_text(source: &str, text: &str) -> String {
    let clean_source: String = source
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-'))
        .collect();
    let safe_source = if clean_source.is_empty() {
        "unknown"
    } else {
        clean_source.as_str()
    };
    let mut escaped = String::with_capacity(text.len());
    for ch in text.chars() {
        let cp = ch as u32;
        // Strip Unicode Bidi control characters and invisible Unicode Tag code points.
        if matches!(
            cp,
            0x200E..=0x200F | 0x202A..=0x202E | 0x2066..=0x2069 | 0xE0000..=0xE007F
        ) {
            continue;
        }
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            _ => escaped.push(ch),
        }
    }
    format!("<untrusted source=\"{safe_source}\">\n{escaped}\n</untrusted>")
}

impl ToolOutput {
    pub(crate) fn text(s: impl Into<String>) -> Self {
        Self {
            content: vec![json!({ "type": "text", "text": s.into() })],
            tools_list_changed: false,
            trajectory: ToolTrajectoryData::default(),
        }
    }

    pub(crate) fn json_val(v: &Value) -> Self {
        Self::text(serde_json::to_string(v).unwrap_or_else(|_| v.to_string()))
    }

    pub(crate) fn text_and_image(text: impl Into<String>, b64_data: String, mime: &str) -> Self {
        Self {
            content: vec![
                json!({ "type": "text", "text": text.into() }),
                json!({
                    "type": "image",
                    "data": b64_data,
                    "mimeType": mime,
                }),
            ],
            tools_list_changed: false,
            trajectory: ToolTrajectoryData::default(),
        }
    }

    pub(crate) fn with_extra_text(mut self, text: impl Into<String>) -> Self {
        self.content
            .push(json!({ "type": "text", "text": text.into() }));
        self
    }

    pub(crate) fn with_tools_list_changed(mut self, changed: bool) -> Self {
        self.tools_list_changed = changed;
        self
    }

    pub(crate) fn with_trajectory_ax(mut self, snap: AxSnapshot) -> Self {
        self.trajectory.ax_snapshot = Some(snap);
        self
    }

    pub(crate) fn with_trajectory_image(mut self, bytes: Vec<u8>, mime: impl Into<String>) -> Self {
        self.trajectory.captured_images.push((bytes, mime.into()));
        self
    }

    pub(crate) fn with_trajectory_clean_image(
        mut self,
        bytes: Vec<u8>,
        mime: impl Into<String>,
    ) -> Self {
        self.trajectory.clean_images.push((bytes, mime.into()));
        self
    }

    pub(crate) fn with_trajectory_resolved_target(mut self, resolved: ResolvedTapTarget) -> Self {
        self.trajectory.resolved_target = Some(resolved);
        self
    }

    pub(crate) fn with_trajectory_dedup_sha256(mut self, sha256: String) -> Self {
        self.trajectory.deduplicated_screenshot_sha256 = Some(sha256);
        self
    }

    pub(crate) fn with_trajectory_pairing(
        mut self,
        rev_before: Option<String>,
        rev_after: Option<String>,
        screen_changed: Option<bool>,
        pre_observation_id: Option<String>,
        observation_id: Option<String>,
    ) -> Self {
        self.trajectory.rev_before = rev_before;
        self.trajectory.rev_after = rev_after;
        self.trajectory.screen_changed = screen_changed;
        self.trajectory.pre_observation_id = pre_observation_id;
        self.trajectory.observation_id = observation_id;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]

pub enum McpProfile {
    /// Organic 15-tool agent facade covering dev loop, observation, interaction,
    /// flows, managed streaming/preview services, devices/doctor/route/ecosystem,
    /// session+leases, and device exec escape hatch.
    Agent,
    /// Full catalog exposing all 49 tools (including raw ecosystem bridges).
    #[default]
    Full,
}

impl McpProfile {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "agent" | "core" | "compact" => Ok(Self::Agent),
            "full" | "all" => Ok(Self::Full),
            other => Err(format!(
                "unknown MCP profile `{other}` (expected `agent` or `full`)"
            )),
        }
    }
}

/// The 15 organic core tools advertised in `McpProfile::Agent`.
pub const AGENT_CORE_TOOLS: [&str; 15] = [
    "iosmux_dev",
    "iosmux_observe",
    "iosmux_tap",
    "iosmux_type",
    "iosmux_key",
    "iosmux_scroll",
    "iosmux_gesture",
    "iosmux_wait_for",
    "iosmux_assert",
    "iosmux_batch",
    "iosmux_flow",
    "iosmux_service",
    "iosmux_devices",
    "iosmux_session",
    "iosmux_exec",
];

/// Mutation classification for every MCP tool, driving centralized lease enforcement
/// and per-device in-process serialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolMutationKind {
    /// Strictly read-only inspection / observation / assertions / routing. Never acquires a
    /// device lease and never blocks on per-device mutation locks.
    ReadOnly,
    /// Mutates state on a specific iOS device. Enforces per-device serialization, session-scoped
    /// auto-leasing, fencing-token verification, and heartbeat guards for long-running calls.
    MutatingDevice,
    /// Mutates host, pool, lease, session, proxy, or local build state (not a single target device).
    HostLevel,
}

/// Explicitly classify EVERY MCP tool invocation as `ReadOnly`, `MutatingDevice`, or `HostLevel`.
pub fn classify_tool_mutation(tool_name: &str, args: &Value) -> ToolMutationKind {
    match tool_name {
        // Strictly read-only tools
        "iosmux_devices" | "iosmux_doctor" | "iosmux_host_status" | "iosmux_ecosystem"
        | "iosmux_route" | "iosmux_observe" | "iosmux_wait_still" | "iosmux_wait_for"
        | "iosmux_assert" | "iosmux_logs" | "iosmux_perf" | "iosmux_visual_diff"
        | "iosmux_maestro" => ToolMutationKind::ReadOnly,

        // Unconditionally mutating device tools
        "iosmux_tap"
        | "iosmux_type"
        | "iosmux_key"
        | "iosmux_scroll"
        | "iosmux_open_url"
        | "iosmux_batch"
        | "iosmux_gesture"
        | "iosmux_flow"
        | "iosmux_crawl"
        | "iosmux_condition"
        | "iosmux_env"
        | "iosmux_recover"
        | "iosmux_launch_bench" => ToolMutationKind::MutatingDevice,

        // Mode/action-dependent device tools
        "iosmux_dev" => {
            let mode = args
                .get("mode")
                .and_then(Value::as_str)
                .unwrap_or("run")
                .to_ascii_lowercase();
            match mode.as_str() {
                "plan" => ToolMutationKind::ReadOnly,
                "preview" => ToolMutationKind::HostLevel,
                _ => ToolMutationKind::MutatingDevice,
            }
        }
        "iosmux_defaults" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("read")
                .to_ascii_lowercase();
            if action == "read" {
                ToolMutationKind::ReadOnly
            } else {
                ToolMutationKind::MutatingDevice
            }
        }
        "iosmux_system" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            match action.as_str() {
                "clipboard_get" | "file_pull" | "list_apps" | "app_state" | "crashes" => {
                    ToolMutationKind::ReadOnly
                }
                "record_video" => {
                    let rec_action = args
                        .get("record_action")
                        .and_then(Value::as_str)
                        .unwrap_or("status")
                        .to_ascii_lowercase();
                    if rec_action == "status" {
                        ToolMutationKind::ReadOnly
                    } else {
                        ToolMutationKind::MutatingDevice
                    }
                }
                _ => ToolMutationKind::MutatingDevice,
            }
        }
        "iosmux_network" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            match action.as_str() {
                "log" | "mock_list" => ToolMutationKind::ReadOnly,
                _ => ToolMutationKind::MutatingDevice,
            }
        }
        "iosmux_sensors" => {
            let mode = args
                .get("mode")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            if mode == "status" {
                ToolMutationKind::ReadOnly
            } else {
                ToolMutationKind::MutatingDevice
            }
        }
        "iosmux_audit" => {
            if args
                .get("dynamic_type")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                ToolMutationKind::MutatingDevice
            } else {
                ToolMutationKind::ReadOnly
            }
        }
        "iosmux_exec" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            match action.as_str() {
                "ax" | "screenshot" | "logs" | "wait_still" | "clipboard_get" => {
                    ToolMutationKind::ReadOnly
                }
                "alert" => {
                    let alert_action = args
                        .get("alert_action")
                        .and_then(Value::as_str)
                        .unwrap_or("status")
                        .to_ascii_lowercase();
                    if alert_action == "status" {
                        ToolMutationKind::ReadOnly
                    } else {
                        ToolMutationKind::MutatingDevice
                    }
                }
                _ => ToolMutationKind::MutatingDevice,
            }
        }

        // Host / pool / lease / session / artifact / ecosystem bridge tools
        "iosmux_build" => ToolMutationKind::HostLevel,
        "iosmux_host_lifecycle" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            if action == "lock_status" {
                ToolMutationKind::ReadOnly
            } else {
                ToolMutationKind::HostLevel
            }
        }
        "iosmux_pool" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            match action.as_str() {
                "status" | "ephemeral_list" => ToolMutationKind::ReadOnly,
                "ksm" => {
                    let mode = args
                        .get("mode")
                        .and_then(Value::as_str)
                        .unwrap_or("status")
                        .to_ascii_lowercase();
                    if mode == "status" {
                        ToolMutationKind::ReadOnly
                    } else {
                        ToolMutationKind::HostLevel
                    }
                }
                _ => ToolMutationKind::HostLevel,
            }
        }
        "iosmux_lease" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("list")
                .to_ascii_lowercase();
            if action == "list" {
                ToolMutationKind::ReadOnly
            } else {
                ToolMutationKind::HostLevel
            }
        }
        "iosmux_session" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("get")
                .to_ascii_lowercase();
            if matches!(action.as_str(), "get" | "lease_list") {
                ToolMutationKind::ReadOnly
            } else if action == "tool_groups" {
                let mode = args
                    .get("tool_groups_mode")
                    .and_then(Value::as_str)
                    .map(str::to_ascii_lowercase);
                let has_groups = args
                    .get("tool_groups")
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty());
                if matches!(mode.as_deref(), Some("get")) || (mode.is_none() && !has_groups) {
                    ToolMutationKind::ReadOnly
                } else {
                    ToolMutationKind::HostLevel
                }
            } else {
                ToolMutationKind::HostLevel
            }
        }
        "iosmux_artifact" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("inspect")
                .to_ascii_lowercase();
            match action.as_str() {
                "inspect" => ToolMutationKind::ReadOnly,
                "ship" => {
                    let execute = args
                        .get("execute")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let is_usb = args
                        .get("destination")
                        .and_then(Value::as_str)
                        .is_some_and(|d| d.eq_ignore_ascii_case("usb"));
                    let has_device = args
                        .get("device_id")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .is_some_and(|s| !s.is_empty());
                    if execute && is_usb && has_device {
                        ToolMutationKind::MutatingDevice
                    } else {
                        ToolMutationKind::HostLevel
                    }
                }
                _ => ToolMutationKind::HostLevel,
            }
        }
        "iosmux_service" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("list")
                .to_ascii_lowercase();
            if matches!(action.as_str(), "list" | "logs" | "probe") {
                ToolMutationKind::ReadOnly
            } else {
                ToolMutationKind::HostLevel
            }
        }
        "iosmux_farm" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            if matches!(
                action.as_str(),
                "usbip_list"
                    | "usbip_ports"
                    | "pmd3_list"
                    | "uhubctl_list"
                    | "devicectl_list"
                    | "wda_status"
                    | "go_ios_list"
            ) {
                ToolMutationKind::ReadOnly
            } else {
                ToolMutationKind::HostLevel
            }
        }
        "iosmux_proxy" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("status")
                .to_ascii_lowercase();
            if action == "status" {
                ToolMutationKind::ReadOnly
            } else {
                ToolMutationKind::HostLevel
            }
        }
        "iosmux_simbox" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("status")
                .to_ascii_lowercase();
            match action.as_str() {
                "status" | "doctor" | "verify" | "diff" | "equiv" => ToolMutationKind::ReadOnly,
                "driver" => {
                    let sub = args
                        .get("driver_action")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if matches!(sub.as_str(), "probe" | "devices") {
                        ToolMutationKind::ReadOnly
                    } else {
                        ToolMutationKind::HostLevel
                    }
                }
                _ => ToolMutationKind::HostLevel,
            }
        }
        "iosmux_xtool" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("status")
                .to_ascii_lowercase();
            if action == "status" {
                ToolMutationKind::ReadOnly
            } else {
                ToolMutationKind::HostLevel
            }
        }
        "iosmux_preview" => {
            let run_now = args.get("run").and_then(Value::as_bool).unwrap_or(false);
            let bg = args
                .get("background")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !run_now && !bg {
                ToolMutationKind::ReadOnly
            } else {
                ToolMutationKind::HostLevel
            }
        }
        "iosmux_argent" => ToolMutationKind::HostLevel,
        "iosmux_runtime" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("list")
                .to_ascii_lowercase();
            if action == "list" {
                ToolMutationKind::ReadOnly
            } else {
                ToolMutationKind::HostLevel
            }
        }
        "iosmux_saved" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            let dry_run = args.get("dry_run").and_then(Value::as_bool).unwrap_or(true);
            if matches!(action.as_str(), "list" | "device_list")
                || (action == "device_prune" && dry_run)
            {
                ToolMutationKind::ReadOnly
            } else {
                ToolMutationKind::HostLevel
            }
        }
        "iosmux_qa" => {
            if args.get("fix").and_then(Value::as_bool).unwrap_or(false) {
                ToolMutationKind::HostLevel
            } else {
                ToolMutationKind::ReadOnly
            }
        }

        // Conservative fail-closed default for any future unknown tool
        _ => ToolMutationKind::HostLevel,
    }
}

/// Active RAII guard held across every `MutatingDevice` MCP tool invocation.
///
/// Enforces:
/// 1. Per-device in-process serialization (`OwnedMutexGuard`).
/// 2. Session-scoped TTL lease + atomic monotonic fencing token verification / idle recovery.
/// 3. Progress-gated `LeaseHeartbeatGuard` covering both crawl-permit waits and tool execution
///    (stopped automatically on drop).
pub(crate) struct DeviceMutationGuard {
    device_id: String,
    pub(crate) lease: Option<DeviceLease>,
    heartbeat: Option<Arc<LeaseHeartbeatGuard>>,
    session_arc: Arc<Mutex<SessionState>>,
    _device_lock: OwnedMutexGuard<()>,
}

impl DeviceMutationGuard {
    pub(crate) fn pulse(&self) -> Result<(), String> {
        if let Some(ref hb) = self.heartbeat {
            if hb.is_stopped() {
                return Err(format!(
                    "fencing check failed for `{}`: lease heartbeat stopped (lease expired or superseded)",
                    self.device_id
                ));
            }
            hb.pulse();
        }
        Ok(())
    }

    pub(crate) async fn pulse_or_clear(&self) -> Result<(), String> {
        if let Err(err) = self.pulse() {
            self.session_arc
                .lock()
                .await
                .clear_fencing_token(&self.device_id);
            return Err(err);
        }
        Ok(())
    }
}

impl Drop for DeviceMutationGuard {
    fn drop(&mut self) {
        if let Some(hb) = self.heartbeat.take() {
            hb.stop();
            if let Ok(mut state) = self.session_arc.try_lock() {
                state.clear_heartbeat(&self.device_id, Some(&hb));
            } else {
                let dev = self.device_id.clone();
                let sess = Arc::clone(&self.session_arc);
                if let Ok(rt) = tokio::runtime::Handle::try_current() {
                    rt.spawn(async move {
                        let mut state = sess.lock().await;
                        state.clear_heartbeat(&dev, Some(&hb));
                    });
                }
            }
        }
    }
}

/// Default idle timeout before long-lived MCP sessions (stdio or HTTP) automatically release
/// held device leases while keeping the session itself alive (override via
/// `IOSMUX_MCP_IDLE_LEASE_SECS`; `0` disables).
pub const DEFAULT_IDLE_LEASE_TIMEOUT_SECS: u64 = 180;

fn idle_lease_timeout_from_env() -> Option<Duration> {
    match std::env::var("IOSMUX_MCP_IDLE_LEASE_SECS") {
        Ok(raw) => match raw.trim().parse::<u64>() {
            Ok(0) => None,
            Ok(secs) => Some(Duration::from_secs(secs)),
            Err(_) => Some(Duration::from_secs(DEFAULT_IDLE_LEASE_TIMEOUT_SECS)),
        },
        Err(_) => Some(Duration::from_secs(DEFAULT_IDLE_LEASE_TIMEOUT_SECS)),
    }
}

struct FilteredToolCache {
    tools_value: Value,
    tools_array_json: String,
    tool_count: usize,
}

static FULL_TOOL_CACHE: OnceLock<Arc<FilteredToolCache>> = OnceLock::new();
static AGENT_TOOL_CACHE: OnceLock<Arc<FilteredToolCache>> = OnceLock::new();

fn is_tool_enabled_for(profile: McpProfile, tool_groups: Option<&[String]>, name: &str) -> bool {
    if let Some(groups) = tool_groups {
        let grp = tool_group_for(name);
        return groups
            .iter()
            .any(|g| g == "all" || g == grp || (g == "agent" && AGENT_CORE_TOOLS.contains(&name)));
    }
    if profile == McpProfile::Agent {
        return AGENT_CORE_TOOLS.contains(&name);
    }
    true
}

pub(crate) fn is_tool_enabled_with_session(
    profile: McpProfile,
    static_groups: Option<&[String]>,
    session_groups: Option<&[String]>,
    name: &str,
) -> bool {
    if let Some(static_allow) = static_groups
        && !is_tool_enabled_for(profile, Some(static_allow), name)
    {
        return false;
    }
    if let Some(dyn_groups) = session_groups {
        if name == "iosmux_session" {
            return true;
        }
        return is_tool_enabled_for(profile, Some(dyn_groups), name);
    }
    is_tool_enabled_for(profile, static_groups, name)
}

fn build_filtered_tool_cache(
    profile: McpProfile,
    tool_groups: Option<&[String]>,
) -> Arc<FilteredToolCache> {
    let items = all_tool_definitions_slice();
    let tools_vec: Vec<Value> = if tool_groups.is_none() && profile == McpProfile::Full {
        items.to_vec()
    } else {
        items
            .iter()
            .filter(|t| {
                let name = t.get("name").and_then(Value::as_str).unwrap_or("");
                is_tool_enabled_for(profile, tool_groups, name)
            })
            .cloned()
            .collect()
    };
    let tool_count = tools_vec.len();
    let tools_value = Value::Array(tools_vec);
    // Every element of `all_tool_definitions_slice()` is already recursively canonicalized
    // in `cached_catalog()`, so `serde_json::to_string(&tools_value)` emits canonical JSON.
    let tools_array_json = serde_json::to_string(&tools_value).unwrap_or_else(|_| "[]".to_string());
    Arc::new(FilteredToolCache {
        tools_value,
        tools_array_json,
        tool_count,
    })
}

/// JSON-RPC response payload supporting either a structured `serde_json::Value` or a
/// pre-serialized canonical JSON string (used on hot paths like `tools/list` and `ping`
/// to avoid per-call cloning and re-serialization of large tool catalogs).
pub(crate) enum JsonRpcResponse {
    Value(Value),
    ValueWithToolsChanged(Value),
    PreSerialized(String),
}

impl JsonRpcResponse {
    pub(crate) fn into_json_string(self) -> Result<String, serde_json::Error> {
        match self {
            Self::PreSerialized(s) => Ok(s),
            Self::Value(v) | Self::ValueWithToolsChanged(v) => serde_json::to_string(&v),
        }
    }

    pub(crate) fn into_value(self) -> Value {
        match self {
            Self::Value(v) | Self::ValueWithToolsChanged(v) => v,
            Self::PreSerialized(s) => serde_json::from_str(&s).unwrap_or(Value::Null),
        }
    }

    pub(crate) fn has_spawned_task(&self) -> bool {
        match self {
            Self::PreSerialized(_) => false,
            Self::Value(v) | Self::ValueWithToolsChanged(v) => {
                v.get("result").and_then(|r| r.get("task")).is_some()
            }
        }
    }

    pub(crate) fn tools_list_changed(&self) -> bool {
        matches!(self, Self::ValueWithToolsChanged(_))
    }
}

/// Pure lightweight stdio JSON-RPC methods that touch no external I/O and can safely run
/// inline on the stdio reader loop without spawning a `JoinSet` task or cloning `McpServer`.
fn is_inline_stdio_method(req: &Value) -> bool {
    let Some(method) = req.get("method").and_then(Value::as_str) else {
        return true;
    };
    matches!(
        method,
        "ping" | "tools/list" | "server/discover" | "initialize" | "prompts/list" | "initialized"
    ) || method.starts_with("notifications/")
}

#[derive(Clone)]

pub struct McpServer {
    pub config: Arc<IosmuxConfig>,
    pub router: Arc<TaskRouter>,
    pub phase_manager: HostPhaseManager,
    pub(crate) sessions: SessionRegistry,
    pub(crate) tasks: TaskRegistry,
    profile: McpProfile,
    pub(crate) auto_lease: bool,
    tool_groups: Option<Arc<[String]>>,
    tool_cache: Arc<OnceLock<Arc<FilteredToolCache>>>,
    /// Default JSONL recording path used only by the un-scoped `default` stdio session
    /// when it has no session-specific `record_path`.
    pub(crate) default_record_path: Option<PathBuf>,
    default_record_lock: Arc<Mutex<()>>,
    pub(crate) ephemeral_pool: EphemeralSimPool,
    adhoc_drivers: Arc<std::sync::Mutex<std::collections::HashMap<String, Arc<dyn IosDriver>>>>,
    session_drain_timeout: Duration,
    pub(crate) idle_lease_timeout: Option<Duration>,
}

impl McpServer {
    pub fn new(config: IosmuxConfig, router: Arc<TaskRouter>) -> Self {
        let phase_manager = HostPhaseManager::from_config(&config);
        let lease_manager = LeaseManager::default_store();
        Self {
            config: Arc::new(config),
            router,
            phase_manager,
            sessions: SessionRegistry::new(lease_manager),
            tasks: TaskRegistry::default(),
            profile: McpProfile::Full,
            auto_lease: true,
            tool_groups: None,
            tool_cache: Arc::new(OnceLock::new()),
            default_record_path: None,
            default_record_lock: Arc::new(Mutex::new(())),
            ephemeral_pool: EphemeralSimPool::default_store(),
            adhoc_drivers: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            session_drain_timeout: session::DEFAULT_SESSION_DRAIN_TIMEOUT,
            idle_lease_timeout: idle_lease_timeout_from_env(),
        }
    }

    /// Resolve a configured driver from `TaskRouter` or build and cache an ad-hoc
    /// `sim:<host>:<udid>[@iphone|@ipad|@watch|@vision|@tv|@duo]` `SimDriver`.
    ///
    /// Configured devices that are absent from `TaskRouter` (for example `enabled = false`)
    /// are intentionally NOT resurrected here; only genuine ad-hoc `sim:<host>:<udid>` targets
    /// are synthesized on demand.
    pub(crate) fn find_or_build_driver(&self, device_id: &str) -> Option<Arc<dyn IosDriver>> {
        if let Some(drv) = self.router.find(device_id) {
            return Some(drv);
        }
        if let Ok(cache) = self.adhoc_drivers.lock()
            && let Some(drv) = cache.get(device_id)
        {
            return Some(Arc::clone(drv));
        }
        iosmux_core::parse_adhoc_sim_target(device_id)
            .ok()
            .flatten()?;
        let dev = self.config.resolve_device(device_id).ok()?;
        if dev.driver != "sim" {
            return None;
        }
        let host = dev
            .host
            .as_deref()
            .and_then(|h| self.config.hosts.get(h))
            .cloned()
            .unwrap_or_default();
        let raw: Arc<dyn IosDriver> = Arc::new(iosmux_driver_sim::SimDriver::new(dev, host));
        let wrapped: Arc<dyn IosDriver> = Arc::new(iosmux_core::ResilientDriver::wrap(
            raw,
            iosmux_core::ResilienceConfig::default(),
        ));
        if let Ok(mut cache) = self.adhoc_drivers.lock() {
            if let Some(existing) = cache.get(device_id) {
                return Some(Arc::clone(existing));
            }
            if cache.len() >= 128 {
                cache.clear();
            }
            cache.insert(device_id.to_string(), Arc::clone(&wrapped));
        }
        Some(wrapped)
    }

    /// Look up an already-registered configured or cached ad-hoc driver without creating one.
    fn find_cached_driver(&self, device_id: &str) -> Option<Arc<dyn IosDriver>> {
        if let Some(drv) = self.router.find(device_id) {
            return Some(drv);
        }
        self.adhoc_drivers
            .lock()
            .ok()
            .and_then(|cache| cache.get(device_id).cloned())
    }

    /// True when `device_id` resolves to a configured device or valid ad-hoc `sim:<host>:<udid>`.
    pub(crate) fn is_lease_managed_device(&self, device_id: &str) -> bool {
        self.config.devices.iter().any(|d| d.id == device_id)
            || (iosmux_core::parse_adhoc_sim_target(device_id)
                .ok()
                .flatten()
                .is_some()
                && self.config.resolve_device(device_id).is_ok())
    }

    /// Access the server's bounded in-memory async MCP [`TaskRegistry`].
    pub fn task_registry(&self) -> &TaskRegistry {
        &self.tasks
    }

    /// Canonical MCP server capabilities advertised in `initialize` and `server/discover`.
    /// `tools.listChanged` is only advertised on transports that actively emit
    /// `notifications/tools/list_changed` (stdio), not stateless HTTP POST responses.
    pub(crate) fn server_capabilities(supports_list_changed: bool) -> Value {
        let tools_cap = if supports_list_changed {
            json!({ "listChanged": true })
        } else {
            json!({})
        };
        json!({
            "tools": tools_cap,
            "resources": {},
            "prompts": {},
            "tasks": {
                "list": {},
                "cancel": {},
                "requests": {
                    "tools": {
                        "call": {}
                    }
                }
            }
        })
    }

    /// Build the `server/discover` JSON-RPC result payload without requiring a session.
    pub(crate) fn discover_result(&self, supports_list_changed: bool) -> Value {
        let tool_count = self.filtered_tool_cache().tool_count;
        let profile = match self.profile {
            McpProfile::Agent => "agent",
            McpProfile::Full => "full",
        };
        json!({
            "serverInfo": {
                "name": "iosmux",
                "version": env!("CARGO_PKG_VERSION")
            },
            "protocolVersions": [
                MCP_PROTOCOL_VERSION_2026_07_28,
                MCP_PROTOCOL_VERSION_2025_11_25
            ],
            "capabilities": Self::server_capabilities(supports_list_changed),
            "profile": profile,
            "toolCount": tool_count,
            "statelessSupported": true
        })
    }

    /// Handle a zero-handshake `server/discover` JSON-RPC request without creating or entering
    /// any session. Returns `(is_valid_envelope, jsonrpc_response)`.
    pub(crate) fn handle_discover_request(
        &self,
        msg: &Value,
        supports_list_changed: bool,
    ) -> (bool, Value) {
        if !msg.is_object() {
            return (
                false,
                json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32600, "message": "invalid request: expected JSON-RPC object" }
                }),
            );
        }
        let raw_id = msg.get("id").cloned().unwrap_or(Value::Null);
        if msg.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return (
                false,
                json!({
                    "jsonrpc": "2.0",
                    "id": raw_id,
                    "error": { "code": -32600, "message": "invalid request: jsonrpc must be \"2.0\"" }
                }),
            );
        }
        let id = match msg.get("id") {
            Some(v) if v.is_string() || v.is_number() => v.clone(),
            _ => {
                return (
                    false,
                    json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32600, "message": "invalid request: missing required non-null `id`" }
                    }),
                );
            }
        };
        let params = msg.get("params").cloned().unwrap_or(Value::Null);
        if let Err(err_msg) = parse_request_meta_context(&params) {
            return (
                false,
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32602, "message": err_msg }
                }),
            );
        }
        (
            true,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": self.discover_result(supports_list_changed)
            }),
        )
    }

    /// Override the automatic idle lease release timeout for long-lived stdio and HTTP sessions.
    /// Pass `None` (or `Duration::ZERO`) to disable automatic idle lease release.
    pub fn with_idle_lease_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.idle_lease_timeout = timeout.filter(|d| !d.is_zero());
        self
    }

    /// Override the `LeaseManager` store (useful for hermetic tests and custom cache dirs).
    pub fn with_lease_manager(mut self, lease_manager: LeaseManager) -> Self {
        let prev_traj = self.sessions.default_trajectory();
        self.sessions = SessionRegistry::new(lease_manager);
        self.sessions.set_default_trajectory(prev_traj);
        self
    }

    /// Override the `HostPhaseManager` (useful for hermetic tests with isolated lock dirs).
    pub fn with_phase_manager(mut self, phase_manager: HostPhaseManager) -> Self {
        self.phase_manager = phase_manager;
        self
    }

    /// Override the `EphemeralSimPool` (useful for tests with mock `SimctlRunner`).
    pub fn with_ephemeral_pool(mut self, pool: EphemeralSimPool) -> Self {
        self.ephemeral_pool = pool;
        self
    }

    /// Override the bounded drain timeout waited by `release_session` / `DELETE /mcp` before
    /// forcing teardown of in-flight requests (default: 30s).
    pub fn with_session_drain_timeout(mut self, timeout: Duration) -> Self {
        self.session_drain_timeout = timeout;
        self
    }

    /// Access the active `LeaseManager` used by all MCP sessions and tools.
    pub fn lease_manager(&self) -> &LeaseManager {
        self.sessions.lease_manager()
    }

    /// Number of currently registered active MCP sessions.
    pub fn active_session_count(&self) -> usize {
        self.sessions.active_session_count()
    }

    /// Release all leases held by `session_id`, check in any session-owned ephemeral clones,
    /// and remove its isolated `SessionState` after draining in-flight requests.
    pub async fn release_session(&self, session_id: &str) -> SessionReleaseReport {
        self.release_session_with_residual(session_id, 0).await
    }

    /// Release all currently active sessions, freeing their leases, stopping heartbeats,
    /// finalizing trajectories, and checking in any ephemeral clones.
    pub async fn release_all_sessions(&self) -> Vec<SessionReleaseReport> {
        let session_ids = self.sessions.all_session_ids();
        let mut reports = Vec::with_capacity(session_ids.len());
        for sid in session_ids {
            reports.push(self.release_session(&sid).await);
        }
        reports
    }

    pub(crate) async fn release_session_with_residual(
        &self,
        session_id: &str,
        expected_residual_in_flight: usize,
    ) -> SessionReleaseReport {
        self.release_session_internal(session_id, expected_residual_in_flight, false)
            .await
    }

    pub(crate) async fn notify_driver_lease_acquired(
        &self,
        device_id: &str,
        owner: &str,
        ttl_secs: u64,
        reason: &str,
    ) -> Result<(), String> {
        if let Some(drv) = self.find_or_build_driver(device_id) {
            drv.on_lease_acquired(owner, ttl_secs, reason)
                .await
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    pub(crate) async fn notify_driver_lease_renewed(
        &self,
        device_id: &str,
        owner: &str,
        ttl_secs: u64,
    ) -> Result<(), String> {
        if let Some(drv) = self.find_or_build_driver(device_id) {
            drv.on_lease_renewed(owner, ttl_secs)
                .await
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    pub(crate) async fn notify_driver_lease_released(&self, device_id: &str, owner: &str) {
        if let Some(drv) = self.find_cached_driver(device_id) {
            let _ = drv.on_lease_released(owner).await;
        }
    }

    pub(crate) async fn release_session_internal(
        &self,
        session_id: &str,
        expected_residual_in_flight: usize,
        already_claimed_closing: bool,
    ) -> SessionReleaseReport {
        let rep = self
            .sessions
            .release_session_with_cleanup(
                session_id,
                expected_residual_in_flight,
                already_claimed_closing,
                self.session_drain_timeout,
                |owner, clones| async move {
                    self.cleanup_session_ephemeral_clones(owner, clones).await
                },
            )
            .await;
        for dev in &rep.released_devices {
            self.notify_driver_lease_released(dev, &rep.owner).await;
        }
        rep
    }

    async fn cleanup_session_ephemeral_clones(
        &self,
        owner: String,
        clones: Vec<(String, String)>,
    ) -> Vec<String> {
        let mut checked_in = Vec::new();
        for (host_name, clone_udid) in clones {
            let Some(hcfg) = self.config.hosts.get(&host_name) else {
                continue;
            };
            if let Ok(true) = self
                .ephemeral_pool
                .checkin(hcfg, &clone_udid, Some(&owner))
                .await
            {
                checked_in.push(clone_udid);
            }
        }
        checked_in
    }

    /// Evict all idle HTTP sessions with zero in-flight requests whose `last_active_at` exceeds
    /// `idle_timeout`, releasing their leases and best-effort checking in their ephemeral clones.
    pub async fn evict_idle_sessions(&self, idle_timeout: Duration) -> Vec<SessionReleaseReport> {
        let expired_ids = self.sessions.collect_idle_evictable_sessions(idle_timeout);
        let mut reports = Vec::with_capacity(expired_ids.len());
        for id in expired_ids {
            reports.push(self.release_session_internal(&id, 0, true).await);
        }
        reports
    }

    /// Release device leases held by idle sessions (stdio or HTTP) whose `last_active_at` exceeds
    /// `idle_timeout` and have zero in-flight requests, while keeping each session intact so
    /// subsequent tool calls seamlessly re-acquire leases on demand.
    pub async fn release_idle_leases(
        &self,
        idle_timeout: Duration,
    ) -> Vec<session::IdleLeaseRelease> {
        let releases = self.sessions.release_idle_leases(idle_timeout).await;
        for rel in &releases {
            for dev in &rel.released_devices {
                self.notify_driver_lease_released(dev, &rel.owner).await;
            }
        }
        releases
    }

    /// Select the tool disclosure profile (`McpProfile::Agent` = 15 core tools, `McpProfile::Full` = all tools).
    pub fn with_profile(mut self, profile: McpProfile) -> Self {
        self.profile = profile;
        self.tool_cache = Arc::new(OnceLock::new());
        self
    }

    /// Enable or disable automatic TTL lease guarding on mutating device calls.
    pub fn with_auto_lease(mut self, enabled: bool) -> Self {
        self.auto_lease = enabled;
        self
    }

    /// Compute the lease heartbeat `max_idle_secs` for `device_id`, scaled to cover the target
    /// host's `effective_lock_timeout_secs()` (and device timeout) with a 300s minimum floor,
    /// matching CLI `exec_single_device`.
    pub(crate) fn device_heartbeat_max_idle_secs(&self, device_id: &str) -> u64 {
        let dev_cfg = self.config.resolve_device(device_id).ok();
        let host_lock_timeout = dev_cfg
            .as_ref()
            .and_then(|d| d.host.as_deref())
            .and_then(|h| self.config.hosts.get(h))
            .or_else(|| {
                let drv = self.find_cached_driver(device_id)?;
                let h = drv.host_name()?;
                self.config.hosts.get(h)
            })
            .map(|h| h.effective_lock_timeout_secs())
            .unwrap_or(0);
        let device_timeout = dev_cfg.map(|d| d.timeout_secs).unwrap_or(0);
        host_lock_timeout.saturating_add(device_timeout).max(300)
    }

    /// Acquire the centralized per-device serialization lock, enforce session-scoped auto-lease
    /// with atomic fencing verification / idle-expiry recovery, and attach a progress-gated
    /// `LeaseHeartbeatGuard` covering both crawl-permit waits and tool execution.
    pub(crate) async fn acquire_device_mutation_guard(
        &self,
        session_id: &str,
        device_id: &str,
        op: &str,
        wait_secs: u64,
    ) -> Result<DeviceMutationGuard, String> {
        let session_arc = self.sessions.require_active_session(session_id).await?;
        let owner = session_arc.lock().await.lease_owner.clone();
        let lease_managed = self.auto_lease
            && LeaseManager::auto_lease_enabled()
            && self.is_lease_managed_device(device_id);

        let (device_lock, acquired_lease, freshly_acquired) = if lease_managed && wait_secs > 0 {
            // Wait path: acquire/wait on FIFO lease queue BEFORE locking the in-process device
            // mutex so the current lease owner can continue running and release cleanly.
            let existing_token = {
                let st = session_arc.lock().await;
                if st.closing {
                    return Err(format!("session `{session_id}` is closed or expired"));
                }
                st.fencing_token(device_id)
            };
            let maybe_lease = if let Some(token) = existing_token {
                let mgr = self.lease_manager().clone();
                let dev = device_id.to_string();
                let own = owner.clone();
                let note = Some(format!("mcp:{op}"));
                let res = tokio::task::spawn_blocking(move || {
                    mgr.ensure_auto_lease_fenced(
                        &dev,
                        &own,
                        Some(token),
                        DEFAULT_AUTO_LEASE_TTL_SECS,
                        note,
                    )
                })
                .await
                .map_err(|e| format!("lease verify task error: {e}"))?;
                match res {
                    Ok(opt) => {
                        if let Some(ref l) = opt {
                            self.sessions
                                .record_lease_if_active(
                                    session_id,
                                    Some(&session_arc),
                                    device_id,
                                    &owner,
                                    l.fencing_token,
                                )
                                .await?;
                        } else {
                            let active_arc =
                                self.sessions.require_active_session(session_id).await?;
                            if !Arc::ptr_eq(&active_arc, &session_arc) {
                                return Err(format!("session `{session_id}` is closed or expired"));
                            }
                        }
                        opt
                    }
                    Err(err) => {
                        if matches!(err, IosmuxError::PhaseViolation { .. }) {
                            session_arc.lock().await.clear_fencing_token(device_id);
                        }
                        return Err(err.to_string());
                    }
                }
            } else {
                let acquired = self
                    .lease_manager()
                    .acquire_wait(
                        device_id,
                        &owner,
                        DEFAULT_AUTO_LEASE_TTL_SECS,
                        Some(format!("mcp:{op}")),
                        wait_secs,
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                self.sessions
                    .record_lease_if_active(
                        session_id,
                        Some(&session_arc),
                        device_id,
                        &owner,
                        acquired.fencing_token,
                    )
                    .await?;
                Some(acquired)
            };

            let lock = self
                .sessions
                .device_mutation_lock(device_id)
                .lock_owned()
                .await;

            // Re-verify session liveness after waiting on device_lock.
            let active_res = self.sessions.require_active_session(session_id).await;
            if active_res.is_err()
                || active_res
                    .as_ref()
                    .is_ok_and(|cur| !Arc::ptr_eq(cur, &session_arc))
            {
                let current_opt = self.sessions.get_existing_session(session_id);
                let held_by_same_closing = match &current_opt {
                    Some(cur) if Arc::ptr_eq(cur, &session_arc) => {
                        existing_token.is_some()
                            && cur.lock().await.leased_devices.contains(device_id)
                    }
                    _ => false,
                };
                if !held_by_same_closing && let Some(ref l) = maybe_lease {
                    let _ = self.lease_manager().release_if_fencing_matches(
                        device_id,
                        &owner,
                        l.fencing_token,
                    );
                }
                return Err(format!("session `{session_id}` is closed or expired"));
            }

            // Re-verify fencing under device_lock to close any TOCTOU window.
            let verified = if let Some(lease) = maybe_lease {
                let mgr = self.lease_manager().clone();
                let dev = device_id.to_string();
                let own = owner.clone();
                let token = lease.fencing_token;
                let res =
                    tokio::task::spawn_blocking(move || mgr.verify_fencing(&dev, &own, token))
                        .await
                        .map_err(|e| format!("lease verify task error: {e}"))?;
                match res {
                    Ok(v) => Some(v),
                    Err(err) => {
                        if matches!(err, IosmuxError::PhaseViolation { .. }) {
                            session_arc.lock().await.clear_fencing_token(device_id);
                        }
                        return Err(err.to_string());
                    }
                }
            } else {
                None
            };
            (lock, verified, existing_token.is_none())
        } else {
            // Fast path (`wait_secs == 0` or unmanaged mock device): serialize per-device first,
            // then run immediate non-blocking atomic lease / fencing enforcement.
            let lock = self
                .sessions
                .device_mutation_lock(device_id)
                .lock_owned()
                .await;
            let active_arc = self.sessions.require_active_session(session_id).await?;
            if !Arc::ptr_eq(&active_arc, &session_arc) {
                return Err(format!("session `{session_id}` is closed or expired"));
            }
            let (lease, fresh) = if lease_managed {
                let existing_token = {
                    let st = session_arc.lock().await;
                    if st.closing {
                        return Err(format!("session `{session_id}` is closed or expired"));
                    }
                    st.fencing_token(device_id)
                };
                let mgr = self.lease_manager().clone();
                let dev = device_id.to_string();
                let own = owner.clone();
                let note = Some(format!("mcp:{op}"));
                let res = tokio::task::spawn_blocking(move || {
                    mgr.ensure_auto_lease_fenced(
                        &dev,
                        &own,
                        existing_token,
                        DEFAULT_AUTO_LEASE_TTL_SECS,
                        note,
                    )
                })
                .await
                .map_err(|e| format!("lease guard task error: {e}"))?;
                match res {
                    Ok(opt) => {
                        if let Some(ref l) = opt {
                            self.sessions
                                .record_lease_if_active(
                                    session_id,
                                    Some(&session_arc),
                                    device_id,
                                    &owner,
                                    l.fencing_token,
                                )
                                .await?;
                        } else {
                            let cur = self.sessions.require_active_session(session_id).await?;
                            if !Arc::ptr_eq(&cur, &session_arc) {
                                return Err(format!("session `{session_id}` is closed or expired"));
                            }
                        }
                        (opt, existing_token.is_none())
                    }
                    Err(err) => {
                        if existing_token.is_some()
                            && matches!(err, IosmuxError::PhaseViolation { .. })
                        {
                            session_arc.lock().await.clear_fencing_token(device_id);
                        }
                        return Err(err.to_string());
                    }
                }
            } else {
                (None, false)
            };
            (lock, lease, fresh)
        };

        if let Some(ref lease) = acquired_lease
            && let Err(err) = self
                .notify_driver_lease_acquired(
                    device_id,
                    &lease.owner,
                    DEFAULT_AUTO_LEASE_TTL_SECS,
                    &format!("mcp:{op}"),
                )
                .await
        {
            if freshly_acquired {
                let _ = self.lease_manager().release_if_fencing_matches(
                    device_id,
                    &lease.owner,
                    lease.fencing_token,
                );
                session_arc.lock().await.clear_lease(device_id);
            }
            return Err(err);
        }

        // Always start a progress-gated heartbeat guard whenever a device lease is held so
        // waiting >60s behind a Phase A host build or executing multi-step tools never lets
        // the lease expire mid-call. Scale max_idle_secs with the target host's lock timeout.
        let heartbeat_max_idle_secs = self.device_heartbeat_max_idle_secs(device_id);
        let heartbeat = if let Some(ref lease) = acquired_lease {
            let current_opt = self.sessions.get_existing_session(session_id);
            let current_matches = current_opt
                .as_ref()
                .is_some_and(|cur| Arc::ptr_eq(cur, &session_arc));
            let mut st = session_arc.lock().await;
            if !current_matches || st.closing {
                let already_tracked = current_matches && st.leased_devices.contains(device_id);
                drop(st);
                if !already_tracked {
                    let _ = self.lease_manager().release_if_fencing_matches(
                        device_id,
                        &owner,
                        lease.fencing_token,
                    );
                }
                return Err(format!("session `{session_id}` is closed or expired"));
            }
            let hb = Arc::new(LeaseHeartbeatGuard::start(
                self.lease_manager().clone(),
                device_id.to_string(),
                owner,
                lease.fencing_token,
                DEFAULT_AUTO_LEASE_TTL_SECS,
                heartbeat_max_idle_secs,
            ));
            hb.pulse();
            st.register_heartbeat(device_id, Arc::clone(&hb));
            Some(hb)
        } else {
            let active_arc = self.sessions.require_active_session(session_id).await?;
            if !Arc::ptr_eq(&active_arc, &session_arc) {
                return Err(format!("session `{session_id}` is closed or expired"));
            }
            None
        };

        Ok(DeviceMutationGuard {
            device_id: device_id.to_string(),
            lease: acquired_lease,
            heartbeat,
            session_arc,
            _device_lock: device_lock,
        })
    }

    /// Record successful action tool calls as JSONL (`iosmux compile-flow` input) for the
    /// default stdio session. Named/HTTP sessions must opt in via `iosmux_session` `record_path`
    /// so recordings never cross-contaminate across sessions.
    pub fn with_record_path(mut self, path: PathBuf) -> Self {
        self.default_record_path = Some(path);
        self
    }

    /// Attach a strictly opt-in `agent-trajectory/v1` collector.
    pub fn with_trajectory(self, collector: TrajectoryCollector) -> Self {
        self.sessions.set_default_trajectory(collector);
        self
    }

    /// Inspect current opt-in trajectory collector state.
    pub fn trajectory_status(&self) -> TrajectoryStatus {
        self.sessions.default_trajectory().status()
    }

    /// Sweep TTL-expired MCP async tasks and release any associated ephemeral stateless sessions.
    pub(crate) async fn sweep_expired_tasks(&self) {
        for sid in self.tasks.sweep_expired_tasks() {
            let _ = self.release_session(&sid).await;
        }
    }

    pub(crate) async fn remember_session_secret(&self, session_id: &str, secret: &str) {
        if secret.is_empty() {
            return;
        }
        if let Some(session_arc) = self.sessions.get_bound_session(session_id) {
            let mut guard = session_arc.lock().await;
            guard.remember_secret(secret);
        }
    }

    fn strip_pinned_ref_rev(target: &str) -> &str {
        let trimmed = target.trim();
        if (trimmed.starts_with("@e") || trimmed.starts_with("@E"))
            && let Some(second_at) = trimmed[1..].find('@')
        {
            return &trimmed[..1 + second_at];
        }
        trimmed
    }

    fn is_ax_node_secure(node: &iosmux_core::AxNode) -> bool {
        node.is_secure
            || iosmux_core::is_secure_role_or_label(&node.role, &node.label)
            || node.role.to_ascii_lowercase().contains("secure")
            || iosmux_core::is_sensitive_key(&node.label)
            || iosmux_core::is_sensitive_key(&node.id)
    }

    pub(crate) async fn is_field_target_secure(
        &self,
        session_id: &str,
        device_id: &str,
        target: &str,
    ) -> bool {
        let trimmed = target.trim();
        if trimmed.is_empty() {
            return false;
        }
        if iosmux_core::is_sensitive_key(trimmed)
            || trimmed.to_ascii_lowercase().contains("securetextfield")
        {
            return true;
        }
        let Some(session_arc) = self.sessions.get_bound_session(session_id) else {
            return false;
        };
        let guard = session_arc.lock().await;
        let Some(snap) = guard.last_snapshots.get(device_id) else {
            return false;
        };
        let canonical = Self::strip_pinned_ref_rev(trimmed);
        if canonical.starts_with('@')
            && snap
                .resolve_target(&TapTarget::Ref {
                    ref_id: canonical.to_string(),
                })
                .is_some_and(Self::is_ax_node_secure)
        {
            return true;
        }
        if snap
            .resolve_target(&TapTarget::Text {
                query: canonical.to_string(),
            })
            .is_some_and(Self::is_ax_node_secure)
        {
            return true;
        }
        if iosmux_core::Selector::parse(canonical)
            .find_first(snap)
            .is_some_and(Self::is_ax_node_secure)
        {
            return true;
        }
        let normalized_ref = canonical.strip_prefix('@').unwrap_or(canonical);
        snap.nodes.iter().enumerate().any(|(idx, node)| {
            let display_ref = node.display_ref(idx);
            let matches_ref = display_ref.eq_ignore_ascii_case(canonical)
                || display_ref
                    .strip_prefix('@')
                    .unwrap_or(&display_ref)
                    .eq_ignore_ascii_case(normalized_ref)
                || node.ref_id.as_deref().is_some_and(|r| {
                    r.eq_ignore_ascii_case(canonical)
                        || r.strip_prefix('@')
                            .unwrap_or(r)
                            .eq_ignore_ascii_case(normalized_ref)
                });
            let matches_id = !node.id.is_empty() && node.id.eq_ignore_ascii_case(canonical);
            let matches_label =
                !node.label.is_empty() && node.label.eq_ignore_ascii_case(canonical);
            (matches_ref || matches_id || matches_label) && Self::is_ax_node_secure(node)
        })
    }

    pub(crate) async fn resolve_cached_tap_target(
        &self,
        session_id: &str,
        device_id: &str,
        target: &TapTarget,
    ) -> Option<ResolvedTapTarget> {
        match target {
            TapTarget::Point { x, y } => Some(ResolvedTapTarget::from_point(*x, *y)),
            TapTarget::Ref { .. } | TapTarget::Text { .. } => {
                let session_arc = self.sessions.get_bound_session(session_id)?;
                let guard = session_arc.lock().await;
                let snap = guard.last_snapshots.get(device_id)?;
                let node = snap.resolve_target(target)?;
                Some(ResolvedTapTarget::from_ax_node(
                    node,
                    target,
                    Some("session_ax_cache"),
                ))
            }
        }
    }

    pub(crate) async fn is_tap_target_secure(
        &self,
        session_id: &str,
        device_id: &str,
        target: &TapTarget,
    ) -> bool {
        match target {
            TapTarget::Ref { ref_id } => {
                self.is_field_target_secure(session_id, device_id, ref_id)
                    .await
            }
            TapTarget::Text { query } => {
                self.is_field_target_secure(session_id, device_id, query)
                    .await
            }
            TapTarget::Point { x, y } => {
                let Some(session_arc) = self.sessions.get_bound_session(session_id) else {
                    return false;
                };
                let guard = session_arc.lock().await;
                let Some(snap) = guard.last_snapshots.get(device_id) else {
                    return false;
                };
                if snap
                    .node_at_point(*x, *y)
                    .is_some_and(Self::is_ax_node_secure)
                {
                    return true;
                }
                snap.nodes.iter().any(|node| {
                    let inside = *x >= node.frame.x
                        && *x <= node.frame.x + node.frame.w
                        && *y >= node.frame.y
                        && *y <= node.frame.y + node.frame.h;
                    inside && Self::is_ax_node_secure(node)
                })
            }
        }
    }

    async fn capture_pre_observation_pairing(
        &self,
        session_id: &str,
        name: &str,
        args: &Value,
    ) -> (Option<String>, Option<String>) {
        if !iosmux_core::is_substantive_trajectory_step(name, args)
            || !self.sessions.is_trajectory_enabled(session_id).await
        {
            return (None, None);
        }
        let Some(dev_id) = self.resolve_target_device_id(session_id, args).await else {
            return (None, None);
        };
        let (obs_id, rev, _) = self
            .sessions
            .current_observation_state(session_id, &dev_id)
            .await;
        (obs_id, rev)
    }

    #[allow(clippy::too_many_arguments)]
    async fn record_trajectory_step(
        &self,
        session_id: &str,
        name: &str,
        args: &Value,
        mcp_meta: Option<Value>,
        duration_ms: u64,
        pre_obs: (Option<String>, Option<String>),
        result: &Result<ToolOutput, String>,
    ) {
        let Some(session_arc) = self.sessions.get_bound_session(session_id) else {
            return;
        };
        let (traj, session_device_id, mut runtime_secrets) = {
            let guard = session_arc.lock().await;
            if guard.finalized || !guard.trajectory.is_enabled() {
                return;
            }
            (
                guard.trajectory.clone(),
                guard.device_id.clone(),
                guard.runtime_secrets.clone(),
            )
        };
        if args.get("secret").and_then(Value::as_bool).unwrap_or(false) {
            for key in ["text", "value"] {
                if let Some(s) = args.get(key).and_then(Value::as_str)
                    && !s.is_empty()
                {
                    runtime_secrets.push(s.to_string());
                }
            }
            if let Some(fields_obj) = args.get("fields").and_then(Value::as_object) {
                for v in fields_obj.values() {
                    if let Some(s) = v.as_str()
                        && !s.is_empty()
                    {
                        runtime_secrets.push(s.to_string());
                    }
                }
            }
        }
        let device_id = args
            .get("device_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or(session_device_id);
        let driver = device_id.as_deref().and_then(|did| {
            self.config
                .resolve_device(did)
                .ok()
                .map(|d| d.driver)
                .or_else(|| {
                    self.find_cached_driver(did)
                        .map(|d| format!("{:?}", d.kind()).to_ascii_lowercase())
                })
        });
        let (pre_obs_id, pre_rev) = pre_obs;

        match result {
            Ok(output) => {
                let mut response_bytes = 0u64;
                let mut short_circuited = false;
                let mut inline_image: Option<(Vec<u8>, String)> = None;
                let mut text_preview: Option<String> = None;

                for block in &output.content {
                    match block.get("type").and_then(Value::as_str) {
                        Some("text") => {
                            if let Some(txt) = block.get("text").and_then(Value::as_str) {
                                response_bytes = response_bytes.saturating_add(txt.len() as u64);
                                if txt.starts_with("The screen did not change.") {
                                    short_circuited = true;
                                }
                                if text_preview.is_none() {
                                    let preview = if txt.len() > 512 {
                                        let mut end = 512;
                                        while !txt.is_char_boundary(end) && end > 0 {
                                            end -= 1;
                                        }
                                        format!("{}...", &txt[..end])
                                    } else {
                                        txt.to_string()
                                    };
                                    text_preview = Some(preview);
                                }
                            }
                        }
                        Some("image") => {
                            if let Some(b64) = block.get("data").and_then(Value::as_str) {
                                response_bytes = response_bytes.saturating_add(b64.len() as u64);
                                if inline_image.is_none()
                                    && let Ok(bytes) = base64::decode(b64)
                                {
                                    let mime = block
                                        .get("mimeType")
                                        .and_then(Value::as_str)
                                        .unwrap_or("image/jpeg")
                                        .to_string();
                                    inline_image = Some((bytes, mime));
                                }
                            }
                        }
                        _ => {}
                    }
                }

                let response_summary = text_preview.map(|preview| {
                    json!({
                        "blocks": output.content.len(),
                        "preview": preview,
                    })
                });
                let sidecar = &output.trajectory;
                let rev_before = sidecar.rev_before.clone().or(pre_rev);
                let rev_after = sidecar.rev_after.clone().or_else(|| {
                    sidecar
                        .ax_snapshot
                        .as_ref()
                        .map(|s| s.rev.clone())
                        .filter(|r| !r.is_empty())
                });
                let screen_changed = sidecar.screen_changed.or_else(|| {
                    match (rev_before.as_deref(), rev_after.as_deref()) {
                        (Some(b), Some(a)) => Some(b != a),
                        _ => None,
                    }
                });
                let pre_observation_id = sidecar.pre_observation_id.clone().or(pre_obs_id);
                let observation_id = sidecar.observation_id.clone();
                let foreground_app = sidecar
                    .ax_snapshot
                    .as_ref()
                    .and_then(|s| s.front_bundle_id.clone());
                let ax_snapshot_json = sidecar
                    .ax_snapshot
                    .as_ref()
                    .and_then(|s| serde_json::to_value(s).ok());

                traj.record_step(TrajectoryRecordInput {
                    source: "mcp".into(),
                    method: name.to_string(),
                    device_id,
                    driver,
                    duration_ms,
                    mcp_meta,
                    request: args.clone(),
                    ok: true,
                    error_message: None,
                    response_bytes: Some(response_bytes),
                    short_circuited,
                    response: response_summary,
                    inline_image,
                    extra_images: sidecar.captured_images.clone(),
                    clean_images: sidecar.clean_images.clone(),
                    deduplicated_screenshot_sha256: sidecar.deduplicated_screenshot_sha256.clone(),
                    ax_snapshot_json,
                    observation_id,
                    pre_observation_id,
                    rev_before,
                    rev_after,
                    screen_changed,
                    foreground_app,
                    resolved_target: sidecar.resolved_target.clone(),
                    runtime_secrets,
                });
            }
            Err(err_msg) => {
                let effective_err = if err_msg.trim().is_empty() {
                    format!("`{name}` failed with an empty error response")
                } else {
                    err_msg.clone()
                };
                traj.record_step(TrajectoryRecordInput {
                    source: "mcp".into(),
                    method: name.to_string(),
                    device_id,
                    driver,
                    duration_ms,
                    mcp_meta,
                    request: args.clone(),
                    ok: false,
                    error_message: Some(effective_err.clone()),
                    response_bytes: Some(effective_err.len() as u64),
                    short_circuited: false,
                    response: None,
                    inline_image: None,
                    extra_images: Vec::new(),
                    clean_images: Vec::new(),
                    deduplicated_screenshot_sha256: None,
                    ax_snapshot_json: None,
                    observation_id: None,
                    pre_observation_id: pre_obs_id,
                    rev_before: pre_rev,
                    rev_after: None,
                    screen_changed: None,
                    foreground_app: None,
                    resolved_target: None,
                    runtime_secrets,
                });
            }
        }
    }

    /// Filter advertised tools in `tools/list` to specific groups (`core`, `qa`, `system`, `flow`, `session`).
    pub fn with_tool_groups(mut self, groups: Vec<String>) -> Self {
        let normalized: Vec<String> = groups
            .into_iter()
            .map(|g| g.trim().to_ascii_lowercase())
            .filter(|g| !g.is_empty())
            .collect();
        if !normalized.is_empty() {
            self.tool_groups = Some(normalized.into());
            self.tool_cache = Arc::new(OnceLock::new());
        }
        self
    }

    fn filtered_tool_cache(&self) -> &Arc<FilteredToolCache> {
        if self.tool_groups.is_none() {
            return match self.profile {
                McpProfile::Full => FULL_TOOL_CACHE
                    .get_or_init(|| build_filtered_tool_cache(McpProfile::Full, None)),
                McpProfile::Agent => AGENT_TOOL_CACHE
                    .get_or_init(|| build_filtered_tool_cache(McpProfile::Agent, None)),
            };
        }
        self.tool_cache
            .get_or_init(|| build_filtered_tool_cache(self.profile, self.tool_groups.as_deref()))
    }

    fn format_tools_list_response(&self, id: &Value) -> String {
        let id_json = serde_json::to_string(id).unwrap_or_else(|_| "null".to_string());
        let tools_json = &self.filtered_tool_cache().tools_array_json;
        // Reserve 1 extra byte for the trailing '\n' appended by stdio framing.
        let mut out = String::with_capacity(45 + id_json.len() + tools_json.len());
        out.push_str(r#"{"id":"#);
        out.push_str(&id_json);
        out.push_str(r#","jsonrpc":"2.0","result":{"tools":"#);
        out.push_str(tools_json);
        out.push_str("}}");
        out
    }

    fn format_ping_response(id: &Value) -> String {
        let id_json = serde_json::to_string(id).unwrap_or_else(|_| "null".to_string());
        // Reserve 1 extra byte for the trailing '\n' appended by stdio framing.
        let mut out = String::with_capacity(35 + id_json.len());
        out.push_str(r#"{"id":"#);
        out.push_str(&id_json);
        out.push_str(r#","jsonrpc":"2.0","result":{}}"#);
        out
    }

    /// Export the canonicalized `tools/list` JSON array for the active profile/groups.
    pub fn export_tools_json(&self) -> Value {
        self.filtered_tool_schemas()
    }

    pub(crate) fn static_tool_groups(&self) -> Option<&[String]> {
        self.tool_groups.as_deref()
    }

    pub(crate) fn profile(&self) -> McpProfile {
        self.profile
    }

    pub(crate) fn enabled_tool_names_for_groups(
        &self,
        session_groups: Option<&[String]>,
    ) -> Vec<String> {
        all_tool_definitions_slice()
            .iter()
            .filter_map(|t| t.get("name").and_then(Value::as_str))
            .filter(|name| {
                is_tool_enabled_with_session(
                    self.profile,
                    self.tool_groups.as_deref(),
                    session_groups,
                    name,
                )
            })
            .map(ToOwned::to_owned)
            .collect()
    }

    fn filtered_tool_schemas_for_session(&self, session_groups: Option<&[String]>) -> Value {
        if session_groups.is_none() {
            return self.filtered_tool_schemas();
        }
        let tools: Vec<Value> = all_tool_definitions_slice()
            .iter()
            .filter(|t| {
                let name = t.get("name").and_then(Value::as_str).unwrap_or("");
                is_tool_enabled_with_session(
                    self.profile,
                    self.tool_groups.as_deref(),
                    session_groups,
                    name,
                )
            })
            .cloned()
            .collect();
        Value::Array(tools)
    }

    fn format_tools_list_response_for_session(
        &self,
        id: &Value,
        session_groups: Option<&[String]>,
    ) -> String {
        if session_groups.is_none() {
            return self.format_tools_list_response(id);
        }
        let id_json = serde_json::to_string(id).unwrap_or_else(|_| "null".to_string());
        let tools_val = self.filtered_tool_schemas_for_session(session_groups);
        let tools_json = serde_json::to_string(&tools_val).unwrap_or_else(|_| "[]".to_string());
        let mut out = String::with_capacity(45 + id_json.len() + tools_json.len());
        out.push_str(r#"{"id":"#);
        out.push_str(&id_json);
        out.push_str(r#","jsonrpc":"2.0","result":{"tools":"#);
        out.push_str(&tools_json);
        out.push_str("}}");
        out
    }

    /// Validate a `tools/call` invocation strictly against the active filtered tool catalog
    /// and its semantic source contract before handler dispatch.
    pub fn validate_tool_call(&self, name: &str, args: &Value) -> Result<(), ToolError> {
        self.validate_tool_call_with_session_groups(None, name, args)
    }

    pub(crate) async fn validate_tool_call_for_session(
        &self,
        session_id: &str,
        name: &str,
        args: &Value,
    ) -> Result<(), ToolError> {
        let dyn_groups = self.sessions.dynamic_tool_groups_for(session_id).await;
        self.validate_tool_call_with_session_groups(dyn_groups.as_deref(), name, args)
    }

    fn validate_tool_call_with_session_groups(
        &self,
        session_groups: Option<&[String]>,
        name: &str,
        args: &Value,
    ) -> Result<(), ToolError> {
        let enabled = |n: &str| {
            is_tool_enabled_with_session(
                self.profile,
                self.tool_groups.as_deref(),
                session_groups,
                n,
            )
        };
        let Some(tool_def) = tool_schema_ref(name) else {
            let known: Vec<&str> = all_tool_definitions_slice()
                .iter()
                .filter_map(|t| t.get("name").and_then(Value::as_str))
                .filter(|n| enabled(n))
                .collect();
            return Err(ToolError::unknown_tool(name, &known));
        };
        if !enabled(name) {
            return Err(ToolError::hidden_tool(name));
        }
        let Some(input_schema) = tool_def.get("inputSchema") else {
            return Ok(());
        };
        validate_tool_arguments(name, input_schema, args)
    }

    fn filtered_tool_schemas(&self) -> Value {
        self.filtered_tool_cache().tools_value.clone()
    }

    async fn record_tool_call(&self, session_id: &str, name: &str, args: &Value) {
        let Some(session_arc) = self.sessions.get_bound_session(session_id) else {
            return;
        };
        let (path_opt, lock_arc, session_device_id, runtime_secrets) = {
            let guard = session_arc.lock().await;
            if guard.finalized {
                return;
            }
            let p = guard.record_path.clone().or_else(|| {
                if session_id == DEFAULT_SESSION_ID {
                    self.default_record_path.clone()
                } else {
                    None
                }
            });
            let l = if guard.record_path.is_some() {
                Arc::clone(&guard.record_lock)
            } else {
                Arc::clone(&self.default_record_lock)
            };
            (p, l, guard.device_id.clone(), guard.runtime_secrets.clone())
        };
        let Some(path) = path_opt else {
            return;
        };
        let mut sanitized =
            iosmux_core::sanitize_json_value_with_secrets(args, false, &runtime_secrets);
        if let Some(obj) = sanitized.as_object_mut() {
            let is_secret = obj.get("secret").and_then(Value::as_bool).unwrap_or(false);
            if is_secret {
                if obj.contains_key("text") {
                    obj.insert("text".into(), Value::String("[REDACTED]".into()));
                }
                if obj.contains_key("value") {
                    obj.insert("value".into(), Value::String("[REDACTED]".into()));
                }
                if let Some(fields_obj) = obj.get_mut("fields").and_then(Value::as_object_mut) {
                    for v in fields_obj.values_mut() {
                        *v = Value::String("[REDACTED]".into());
                    }
                }
            }
        }
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let rec = iosmux_core::RecordedAction {
            timestamp: ts_ms.to_string(),
            tool: name.to_string(),
            device_id: args
                .get("device_id")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .or(session_device_id),
            args: sanitized,
        };
        if let Ok(mut line) = serde_json::to_string(&rec) {
            line.push('\n');
            let _write_guard = lock_arc.lock().await;
            // Re-check `finalized` while holding the session lock across the append so forced
            // teardown cannot race past an earlier check and leave post-finalization JSONL writes.
            let st = session_arc.lock().await;
            if st.finalized {
                return;
            }
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                let _ = tokio::fs::create_dir_all(parent).await;
            }
            if let Ok(mut f) = tokio::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .await
                && f.write_all(line.as_bytes()).await.is_ok()
            {
                let _ = f.flush().await;
            }
        }
    }

    /// Run stdio JSON-RPC 2.0 loop with inline fast-path handling for lightweight RPCs
    /// (`ping`, `tools/list`, `server/discover`, `initialize`, `prompts/list`, notifications)
    /// and concurrent per-request `JoinSet` dispatch for device/I/O operations so slow calls
    /// on one device never head-of-line block fast calls or other devices.
    pub async fn run_stdio(&self) -> std::io::Result<()> {
        let reader = BufReader::new(tokio::io::stdin());
        self.run_stdio_io_with_shutdown(reader, tokio::io::stdout(), wait_for_shutdown_signal())
            .await
    }

    pub async fn run_stdio_io<R, W>(&self, reader: R, writer: W) -> std::io::Result<()>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Send + Unpin + 'static,
    {
        self.run_stdio_io_with_shutdown(reader, writer, std::future::pending::<()>())
            .await
    }

    pub(crate) async fn run_stdio_io_with_shutdown<R, W, S>(
        &self,
        mut reader: R,
        writer: W,
        shutdown: S,
    ) -> std::io::Result<()>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Send + Unpin + 'static,
        S: Future<Output = ()>,
    {
        let stdout = Arc::new(Mutex::new(writer));
        let mut line = String::new();
        let mut inflight = JoinSet::new();
        let mut loop_res: std::io::Result<()> = Ok(());
        let mut signaled = false;

        let idle_lease_reaper = self.idle_lease_timeout.map(|idle_timeout| {
            let reaper_srv = self.clone();
            let interval = if idle_timeout <= Duration::from_secs(2) {
                Duration::from_millis(250)
            } else {
                Duration::from_secs((idle_timeout.as_secs() / 4).clamp(1, 15))
            };
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(interval);
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    let _ = reaper_srv.release_idle_leases(idle_timeout).await;
                }
            })
        });

        tokio::pin!(shutdown);

        loop {
            line.clear();
            let n = tokio::select! {
                biased;
                _ = &mut shutdown => {
                    signaled = true;
                    break;
                }
                read_res = reader.read_line(&mut line) => match read_res {
                    Ok(n) => n,
                    Err(e) => {
                        loop_res = Err(e);
                        break;
                    }
                }
            };
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let req: Value = match serde_json::from_str(trimmed) {
                Ok(v) => v,
                Err(e) => {
                    let err_resp = json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32700, "message": format!("parse error: {e}") }
                    });
                    let mut serialized = serde_json::to_string(&err_resp).unwrap_or_else(|_| {
                        "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"parse error\"}}".into()
                    });
                    serialized.push('\n');
                    let mut out = stdout.lock().await;
                    if let Err(err) = out.write_all(serialized.as_bytes()).await {
                        loop_res = Err(err);
                        break;
                    }
                    if let Err(err) = out.flush().await {
                        loop_res = Err(err);
                        break;
                    }
                    continue;
                }
            };

            if is_inline_stdio_method(&req) {
                if let Some((mut serialized, notify_changed)) =
                    self.handle_message_serialized_with_notify(req).await
                {
                    serialized.push('\n');
                    if notify_changed {
                        serialized.push_str(
                            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n",
                        );
                    }
                    let mut out = stdout.lock().await;
                    if let Err(err) = out.write_all(serialized.as_bytes()).await {
                        loop_res = Err(err);
                        break;
                    }
                    if let Err(err) = out.flush().await {
                        loop_res = Err(err);
                        break;
                    }
                }
            } else {
                let srv = self.clone();
                let out_w = Arc::clone(&stdout);
                inflight.spawn(async move {
                    if let Some((mut serialized, notify_changed)) =
                        srv.handle_message_serialized_with_notify(req).await
                    {
                        serialized.push('\n');
                        if notify_changed {
                            serialized.push_str(
                                "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n",
                            );
                        }
                        let mut out = out_w.lock().await;
                        let _ = out.write_all(serialized.as_bytes()).await;
                        let _ = out.flush().await;
                    }
                });
            }

            // Reap completed tasks without blocking reads.
            while inflight.try_join_next().is_some() {}
        }

        if let Some(reaper) = idle_lease_reaper {
            reaper.abort();
        }
        if signaled {
            let _ = tokio::time::timeout(Duration::from_secs(2), async {
                while inflight.join_next().await.is_some() {}
            })
            .await;
            inflight.abort_all();
        } else {
            while inflight.join_next().await.is_some() {}
        }
        self.release_all_sessions().await;
        self.sessions.default_trajectory().finish("shutdown");
        loop_res
    }

    /// Handle a single JSON-RPC 2.0 message over stdio and return its compact canonical
    /// JSON string directly (avoiding cloning/re-serializing cached responses like `tools/list`).
    #[cfg(test)]
    pub(crate) async fn handle_message_serialized(&self, msg: Value) -> Option<String> {
        self.handle_message_response(msg, true)
            .await
            .and_then(|resp| resp.into_json_string().ok())
    }

    pub(crate) async fn handle_message_serialized_with_notify(
        &self,
        msg: Value,
    ) -> Option<(String, bool)> {
        let resp = self.handle_message_response(msg, true).await?;
        let notify = resp.tools_list_changed();
        let s = resp.into_json_string().ok()?;
        Some((s, notify))
    }

    /// Handle a single JSON-RPC 2.0 message over stdio (or programmatic callers).
    ///
    /// Supports optional named session isolation via `params.arguments._session_id`,
    /// `params._meta.session_id`, or `iosmux_session`'s `session_id` argument.
    pub async fn handle_message(&self, msg: Value) -> Option<Value> {
        self.handle_message_response(msg, false)
            .await
            .map(JsonRpcResponse::into_value)
    }

    async fn handle_message_response(
        &self,
        mut msg: Value,
        prefer_preserialized: bool,
    ) -> Option<JsonRpcResponse> {
        if msg.get("method").and_then(Value::as_str) == Some("server/discover") {
            let (_, resp) = self.handle_discover_request(&msg, true);
            return Some(JsonRpcResponse::Value(resp));
        }
        let session_id = extract_stdio_session_id(&mut msg);
        let create_if_missing = !is_session_release_call(&msg);
        let req_guard = match self
            .sessions
            .try_enter_or_create_session(&session_id, create_if_missing)
            .await
        {
            session::SessionEnter::Entered(g) => Some(g),
            session::SessionEnter::Missing => None,
            session::SessionEnter::Closing => {
                return session_closing_jsonrpc_error(&msg).map(JsonRpcResponse::Value);
            }
        };
        let resp = self
            .dispatch_validated_jsonrpc(
                &session_id,
                msg,
                req_guard
                    .as_ref()
                    .map(session::SessionRequestGuard::state_arc),
                false,
                req_guard.is_some(),
                None,
                prefer_preserialized,
            )
            .await;
        if let Some(g) = req_guard {
            g.finish().await;
        }
        resp
    }

    /// Handle a single JSON-RPC 2.0 message bound strictly to an isolated session ID
    /// (used by the Streamable HTTP MCP transport via `Mcp-Session-Id` and programmatic callers).
    pub async fn handle_jsonrpc_for_session(
        &self,
        session_id: &str,
        mut msg: Value,
    ) -> Option<Value> {
        let sid = sanitize_session_id(session_id).unwrap_or_else(|| DEFAULT_SESSION_ID.to_string());
        let create_if_missing = !is_session_release_call(&msg);
        let req_guard = match self
            .sessions
            .try_enter_or_create_session(&sid, create_if_missing)
            .await
        {
            session::SessionEnter::Entered(g) => Some(g),
            session::SessionEnter::Missing => None,
            session::SessionEnter::Closing => return session_closing_jsonrpc_error(&msg),
        };
        let session_proto = if let Some(ref g) = req_guard {
            g.state_arc().lock().await.protocol_version.clone()
        } else {
            MCP_PROTOCOL_VERSION_2025_11_25.to_string()
        };
        let resp = if let Some(err_resp) =
            check_and_strip_http_session_override(&sid, &mut msg, &session_proto, None)
        {
            Some(JsonRpcResponse::Value(err_resp))
        } else {
            self.dispatch_validated_jsonrpc(
                &sid,
                msg,
                req_guard
                    .as_ref()
                    .map(session::SessionRequestGuard::state_arc),
                true,
                req_guard.is_some(),
                None,
                false,
            )
            .await
        };
        if let Some(g) = req_guard {
            g.finish().await;
        }
        resp.map(JsonRpcResponse::into_value)
    }

    /// Handle an HTTP `/mcp` JSON-RPC 2.0 message whose [`SessionRequestGuard`] was already
    /// atomically acquired via [`SessionRegistry::try_enter_existing_session`].
    pub(crate) async fn handle_http_jsonrpc_with_guard(
        &self,
        session_id: &str,
        msg: Value,
        req_guard: session::SessionRequestGuard,
    ) -> Option<JsonRpcResponse> {
        self.handle_http_jsonrpc_with_guard_and_protocol(session_id, msg, req_guard, None)
            .await
    }

    /// Handle an HTTP `/mcp` JSON-RPC 2.0 message with an optional `Mcp-Protocol-Version` header hint.
    pub(crate) async fn handle_http_jsonrpc_with_guard_and_protocol(
        &self,
        session_id: &str,
        mut msg: Value,
        req_guard: session::SessionRequestGuard,
        header_protocol_version: Option<&str>,
    ) -> Option<JsonRpcResponse> {
        let sid = sanitize_session_id(session_id).unwrap_or_else(|| DEFAULT_SESSION_ID.to_string());
        let session_proto = req_guard.state_arc().lock().await.protocol_version.clone();
        let resp = if let Some(err_resp) = check_and_strip_http_session_override(
            &sid,
            &mut msg,
            &session_proto,
            header_protocol_version,
        ) {
            Some(JsonRpcResponse::Value(err_resp))
        } else {
            self.dispatch_validated_jsonrpc(
                &sid,
                msg,
                Some(req_guard.state_arc()),
                true,
                true,
                header_protocol_version,
                true,
            )
            .await
        };
        req_guard.finish().await;
        resp
    }

    /// Validate JSON-RPC 2.0 envelope + `_meta` + session touch once, serving pure lightweight
    /// methods (`ping`, `tools/list`, notifications, errors) directly without heap-boxing the
    /// full `tools/call` dispatch future, and forwarding all other methods to `handle_jsonrpc_inner`.
    #[allow(clippy::too_many_arguments)]
    async fn dispatch_validated_jsonrpc(
        &self,
        session_id: &str,
        msg: Value,
        session_state: Option<Arc<Mutex<SessionState>>>,
        strict_http_session: bool,
        has_self_in_flight: bool,
        header_protocol_version: Option<&str>,
        prefer_preserialized: bool,
    ) -> Option<JsonRpcResponse> {
        if !msg.is_object() {
            return Some(JsonRpcResponse::Value(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32600, "message": "invalid request: expected JSON-RPC object" }
            })));
        }

        let raw_id = msg.get("id").cloned().unwrap_or(Value::Null);
        if msg.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return Some(JsonRpcResponse::Value(json!({
                "jsonrpc": "2.0",
                "id": raw_id,
                "error": { "code": -32600, "message": "invalid request: jsonrpc must be \"2.0\"" }
            })));
        }

        let Some(method_str) = msg
            .get("method")
            .and_then(Value::as_str)
            .filter(|m| !m.is_empty())
        else {
            return Some(JsonRpcResponse::Value(json!({
                "jsonrpc": "2.0",
                "id": raw_id,
                "error": { "code": -32600, "message": "invalid request: missing or non-string `method`" }
            })));
        };

        // Notifications (`notifications/*` or legacy `initialized`) expect no reply.
        if method_str.starts_with("notifications/") || method_str == "initialized" {
            return None;
        }
        let id = match msg.get("id") {
            Some(v) if v.is_string() || v.is_number() => v.clone(),
            _ => {
                return Some(JsonRpcResponse::Value(json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32600, "message": "invalid request: missing required non-null `id`" }
                })));
            }
        };

        let meta_ctx = {
            let params_ref = msg.get("params").unwrap_or(&Value::Null);
            match parse_request_meta_context(params_ref) {
                Ok(ctx) => ctx,
                Err(err_msg) => {
                    return Some(JsonRpcResponse::Value(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": err_msg }
                    })));
                }
            }
        };

        let fallback_state;
        let active_state = match session_state.as_ref() {
            Some(arc) => Some(arc),
            None => {
                fallback_state = self.sessions.get_bound_session(session_id);
                fallback_state.as_ref()
            }
        };
        let (session_protocol_version, is_ephemeral_stateless, session_dyn_groups) =
            if let Some(state_arc) = active_state {
                let mut st = state_arc.lock().await;
                st.touch();
                if let Some(ref caps) = meta_ctx.client_capabilities {
                    st.client_capabilities = Some(caps.clone());
                }
                if let Some(ref lvl) = meta_ctx.log_level {
                    st.log_level = Some(lvl.clone());
                }
                (
                    st.protocol_version.clone(),
                    st.ephemeral_stateless,
                    st.dynamic_tool_groups.clone(),
                )
            } else {
                (MCP_PROTOCOL_VERSION_2025_11_25.to_string(), false, None)
            };

        match method_str {
            "ping" => {
                if prefer_preserialized {
                    return Some(JsonRpcResponse::PreSerialized(Self::format_ping_response(
                        &id,
                    )));
                }
                return Some(JsonRpcResponse::Value(
                    json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
                ));
            }
            "tools/list" => {
                if prefer_preserialized {
                    return Some(JsonRpcResponse::PreSerialized(
                        self.format_tools_list_response_for_session(
                            &id,
                            session_dyn_groups.as_deref(),
                        ),
                    ));
                }
                return Some(JsonRpcResponse::Value(json!({
                    "id": canonicalize_json(&id),
                    "jsonrpc": "2.0",
                    "result": {
                        "tools": self.filtered_tool_schemas_for_session(session_dyn_groups.as_deref())
                    }
                })));
            }
            _ => {}
        }

        let effective_protocol_version = meta_ctx
            .protocol_version
            .as_deref()
            .or(header_protocol_version)
            .unwrap_or(&session_protocol_version)
            .to_string();
        let is_2026 = effective_protocol_version == MCP_PROTOCOL_VERSION_2026_07_28;
        let method = method_str.to_string();
        let params = msg.get("params").cloned().unwrap_or(Value::Null);

        if let Some(state_arc) = session_state {
            session::scope_request_session(
                session_id.to_string(),
                state_arc,
                Box::pin(self.handle_jsonrpc_inner(
                    session_id,
                    &method,
                    id,
                    params,
                    meta_ctx,
                    is_2026,
                    is_ephemeral_stateless,
                    strict_http_session,
                    has_self_in_flight,
                )),
            )
            .await
        } else {
            Box::pin(self.handle_jsonrpc_inner(
                session_id,
                &method,
                id,
                params,
                meta_ctx,
                is_2026,
                is_ephemeral_stateless,
                strict_http_session,
                has_self_in_flight,
            ))
            .await
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_jsonrpc_inner(
        &self,
        session_id: &str,
        method: &str,
        id: Value,
        params: Value,
        meta_ctx: RequestMetaContext,
        is_2026: bool,
        is_ephemeral_stateless: bool,
        strict_http_session: bool,
        has_self_in_flight: bool,
    ) -> Option<JsonRpcResponse> {
        let mut tools_list_changed = false;
        let out = self
            .handle_jsonrpc_inner_value(
                session_id,
                method,
                id,
                params,
                meta_ctx,
                is_2026,
                is_ephemeral_stateless,
                strict_http_session,
                has_self_in_flight,
                &mut tools_list_changed,
            )
            .await?;
        Some(if tools_list_changed {
            JsonRpcResponse::ValueWithToolsChanged(out)
        } else {
            JsonRpcResponse::Value(out)
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_jsonrpc_inner_value(
        &self,
        session_id: &str,
        method: &str,
        id: Value,
        params: Value,
        meta_ctx: RequestMetaContext,
        is_2026: bool,
        is_ephemeral_stateless: bool,
        strict_http_session: bool,
        has_self_in_flight: bool,
        tools_list_changed_out: &mut bool,
    ) -> Option<Value> {
        const SUPPORTED_PROTOCOL_VERSIONS: [&str; 5] = [
            MCP_PROTOCOL_VERSION_2026_07_28,
            MCP_PROTOCOL_VERSION_2025_11_25,
            "2025-06-18",
            "2025-03-26",
            "2024-11-05",
        ];

        match method {
            "server/discover" => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": self.discover_result(!strict_http_session)
            })),
            "initialize" => {
                let requested = params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let negotiated = SUPPORTED_PROTOCOL_VERSIONS
                    .iter()
                    .copied()
                    .find(|&v| v == requested)
                    .unwrap_or(MCP_PROTOCOL_VERSION_2025_11_25);
                if let Some(state_arc) = self.sessions.get_bound_session(session_id) {
                    let mut st = state_arc.lock().await;
                    st.protocol_version = negotiated.to_string();
                    if let Some(caps) = params.get("capabilities").filter(|v| v.is_object()) {
                        st.client_capabilities = Some(caps.clone());
                    }
                }
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": negotiated,
                        "capabilities": Self::server_capabilities(!strict_http_session),
                        "serverInfo": {
                            "name": "iosmux",
                            "version": env!("CARGO_PKG_VERSION")
                        }
                    }
                }))
            }
            "resources/list" => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "resources": self.list_resources() }
            })),
            "resources/read" => {
                let Some(uri) = params
                    .get("uri")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                else {
                    return Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": "invalid params: `resources/read` requires string `params.uri`" }
                    }));
                };
                match self.read_resource(session_id, uri).await {
                    Ok(contents) => Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "contents": contents }
                    })),
                    Err(ResourceReadError::NotFound(msg)) => Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32002, "message": msg }
                    })),
                    Err(ResourceReadError::Internal(msg)) => Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32603, "message": msg }
                    })),
                }
            }
            "prompts/list" => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "prompts": prompt_schemas() }
            })),
            "prompts/get" => {
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match render_prompt(name, &args) {
                    Ok(res) => Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": res
                    })),
                    Err(msg) => Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": msg }
                    })),
                }
            }
            "tasks/get" => {
                self.sweep_expired_tasks().await;
                let Some(task_id) = params
                    .get("taskId")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    return Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": "invalid params: `tasks/get` requires string `params.taskId`" }
                    }));
                };
                match self.tasks.get_task(task_id) {
                    Ok(summary) => Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": summary
                    })),
                    Err(err) => Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": err.jsonrpc_code(), "message": err.message() }
                    })),
                }
            }
            "tasks/list" => {
                self.sweep_expired_tasks().await;
                let cursor = params.get("cursor").and_then(Value::as_str);
                let limit = match params.get("limit") {
                    None | Some(Value::Null) => None,
                    Some(v) => match v.as_u64() {
                        Some(n) => Some(n as usize),
                        None => {
                            return Some(json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": { "code": -32602, "message": "invalid params: `tasks/list` `limit` must be a positive integer" }
                            }));
                        }
                    },
                };
                match self.tasks.list_tasks(cursor, limit) {
                    Ok(res) => Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": res
                    })),
                    Err(err) => Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": err.jsonrpc_code(), "message": err.message() }
                    })),
                }
            }
            "tasks/cancel" => {
                self.sweep_expired_tasks().await;
                let Some(task_id) = params
                    .get("taskId")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    return Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": "invalid params: `tasks/cancel` requires string `params.taskId`" }
                    }));
                };
                match self.tasks.cancel_task(task_id) {
                    Ok((summary, ephemeral_sid)) => {
                        if let Some(sid) = ephemeral_sid {
                            let _ = self.release_session(&sid).await;
                        }
                        Some(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": summary
                        }))
                    }
                    Err(err) => Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": err.jsonrpc_code(), "message": err.message() }
                    })),
                }
            }
            "tasks/update" => {
                self.sweep_expired_tasks().await;
                let Some(task_id) = params
                    .get("taskId")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    return Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": "invalid params: `tasks/update` requires string `params.taskId`" }
                    }));
                };
                let status = match params.get("status") {
                    None | Some(Value::Null) => None,
                    Some(v) => match v.as_str().and_then(TaskStatus::parse) {
                        Some(st) => Some(st),
                        None => {
                            return Some(json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": { "code": -32602, "message": "invalid params: `tasks/update` `status` must be one of working|input_required|completed|failed|cancelled" }
                            }));
                        }
                    },
                };
                let status_message = match params.get("statusMessage") {
                    None | Some(Value::Null) => None,
                    Some(v) => match v.as_str() {
                        Some(s) => Some(s.to_string()),
                        None => {
                            return Some(json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": { "code": -32602, "message": "invalid params: `tasks/update` `statusMessage` must be a string" }
                            }));
                        }
                    },
                };
                let progress = params.get("progress").filter(|v| !v.is_null()).cloned();
                match self
                    .tasks
                    .update_task(task_id, status, status_message, progress)
                {
                    Ok((summary, ephemeral_sid)) => {
                        if let Some(sid) = ephemeral_sid {
                            let _ = self.release_session(&sid).await;
                        }
                        Some(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": summary
                        }))
                    }
                    Err(err) => Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": err.jsonrpc_code(), "message": err.message() }
                    })),
                }
            }
            "tasks/result" => {
                self.sweep_expired_tasks().await;
                let Some(task_id) = params
                    .get("taskId")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    return Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": "invalid params: `tasks/result` requires string `params.taskId`" }
                    }));
                };
                match self.tasks.get_task_result(task_id, is_2026) {
                    Ok(res) => Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": res
                    })),
                    Err(err) => Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": err.jsonrpc_code(), "message": err.message() }
                    })),
                }
            }
            "tools/call" => {
                let Some(name) = params.get("name").and_then(Value::as_str) else {
                    return Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {
                            "code": -32602,
                            "message": "invalid params: `tools/call` requires string `params.name`"
                        }
                    }));
                };
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let mcp_meta = params.get("_meta").cloned();

                // Async task spawn path for long-running tools when requested via `params.task`
                // or `params._meta["io.modelcontextprotocol/task"]`.
                if meta_ctx.task_requested && ASYNC_TASK_TOOLS.contains(&name) {
                    if let Err(tool_err) = self
                        .validate_tool_call_for_session(session_id, name, &args)
                        .await
                    {
                        let err_msg = tool_err.to_mcp_json_string();
                        self.record_trajectory_step(
                            session_id,
                            name,
                            &args,
                            mcp_meta,
                            0,
                            (None, None),
                            &Err(err_msg.clone()),
                        )
                        .await;
                        return Some(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": build_tool_call_result(
                                vec![json!({ "type": "text", "text": err_msg })],
                                true,
                                is_2026,
                            )
                        }));
                    }

                    self.sweep_expired_tasks().await;
                    let (task_id, task_summary) = match self.tasks.create_task(
                        name,
                        session_id,
                        is_ephemeral_stateless,
                        meta_ctx.task_ttl_ms,
                    ) {
                        Ok(pair) => pair,
                        Err(err) => {
                            return Some(json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": { "code": err.jsonrpc_code(), "message": err.message() }
                            }));
                        }
                    };

                    let bg_guard = if let Some(g) =
                        self.sessions.try_enter_existing_session(session_id).await
                    {
                        Some(g)
                    } else if !strict_http_session {
                        match self
                            .sessions
                            .try_enter_or_create_session(session_id, true)
                            .await
                        {
                            session::SessionEnter::Entered(g) => Some(g),
                            _ => None,
                        }
                    } else {
                        None
                    };

                    let srv = self.clone();
                    let sid_owned = session_id.to_string();
                    let tool_name_owned = name.to_string();
                    let args_owned = args.clone();
                    let meta_owned = mcp_meta.clone();
                    let req_meta_owned = meta_ctx.clone();
                    let task_id_owned = task_id.clone();

                    let join_handle = tokio::spawn(async move {
                        let started = Instant::now();
                        let run_fut = async {
                            let pre_obs = srv
                                .capture_pre_observation_pairing(
                                    &sid_owned,
                                    &tool_name_owned,
                                    &args_owned,
                                )
                                .await;
                            let is_mutating_dev =
                                classify_tool_mutation(&tool_name_owned, &args_owned)
                                    == ToolMutationKind::MutatingDevice;
                            let mutation_dispatched =
                                Arc::new(std::sync::atomic::AtomicBool::new(false));
                            let dispatch_res = MUTATION_DISPATCHED
                                .scope(
                                    Arc::clone(&mutation_dispatched),
                                    Box::pin(srv.dispatch_tool_for_session(
                                        &sid_owned,
                                        &tool_name_owned,
                                        args_owned.clone(),
                                        strict_http_session,
                                        true,
                                    )),
                                )
                                .await
                                .map_err(|raw| {
                                    let dispatched = mutation_dispatched
                                        .load(std::sync::atomic::Ordering::Acquire);
                                    classify_runtime_error_with_mutation(
                                        &tool_name_owned,
                                        is_mutating_dev && dispatched,
                                        &raw,
                                    )
                                    .to_mcp_json_string()
                                });
                            let duration_ms =
                                started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
                            srv.record_trajectory_step(
                                &sid_owned,
                                &tool_name_owned,
                                &args_owned,
                                meta_owned,
                                duration_ms,
                                pre_obs,
                                &dispatch_res,
                            )
                            .await;
                            match dispatch_res {
                                Ok(output) => {
                                    srv.record_tool_call(&sid_owned, &tool_name_owned, &args_owned)
                                        .await;
                                    let final_val = json!({
                                        "content": output.content,
                                        "isError": false
                                    });
                                    srv.tasks.complete_task(&task_id_owned, final_val);
                                }
                                Err(err_msg) => {
                                    srv.tasks.fail_task(&task_id_owned, err_msg);
                                }
                            }
                        };

                        if let Some(ref g) = bg_guard {
                            session::scope_request_session(
                                sid_owned.clone(),
                                g.state_arc(),
                                REQUEST_META_CONTEXT.scope(req_meta_owned, run_fut),
                            )
                            .await;
                        } else {
                            REQUEST_META_CONTEXT.scope(req_meta_owned, run_fut).await;
                        }
                        if let Some(g) = bg_guard {
                            g.finish().await;
                        }
                        if is_ephemeral_stateless {
                            let _ = srv.release_session(&sid_owned).await;
                        }
                    });
                    self.tasks
                        .attach_abort_handle(&task_id, join_handle.abort_handle());

                    let result_val = if is_2026 {
                        json!({
                            "resultType": "task",
                            "task": task_summary
                        })
                    } else {
                        json!({
                            "task": task_summary
                        })
                    };
                    return Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": result_val
                    }));
                }

                let started = Instant::now();
                let pre_obs = self
                    .capture_pre_observation_pairing(session_id, name, &args)
                    .await;
                let is_mutating_dev =
                    classify_tool_mutation(name, &args) == ToolMutationKind::MutatingDevice;
                let mutation_dispatched = Arc::new(std::sync::atomic::AtomicBool::new(false));
                let dispatch_res = match self
                    .validate_tool_call_for_session(session_id, name, &args)
                    .await
                {
                    Ok(()) => REQUEST_META_CONTEXT
                        .scope(
                            meta_ctx,
                            MUTATION_DISPATCHED.scope(
                                Arc::clone(&mutation_dispatched),
                                Box::pin(self.dispatch_tool_for_session(
                                    session_id,
                                    name,
                                    args.clone(),
                                    strict_http_session,
                                    has_self_in_flight,
                                )),
                            ),
                        )
                        .await
                        .map_err(|raw| {
                            let dispatched =
                                mutation_dispatched.load(std::sync::atomic::Ordering::Acquire);
                            classify_runtime_error_with_mutation(
                                name,
                                is_mutating_dev && dispatched,
                                &raw,
                            )
                            .to_mcp_json_string()
                        }),
                    Err(tool_err) => Err(tool_err.to_mcp_json_string()),
                };
                let duration_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
                self.record_trajectory_step(
                    session_id,
                    name,
                    &args,
                    mcp_meta,
                    duration_ms,
                    pre_obs,
                    &dispatch_res,
                )
                .await;
                match dispatch_res {
                    Ok(output) => {
                        if output.tools_list_changed {
                            *tools_list_changed_out = true;
                        }
                        self.record_tool_call(session_id, name, &args).await;
                        Some(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": build_tool_call_result(output.content, false, is_2026)
                        }))
                    }
                    Err(err_msg) => Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": build_tool_call_result(
                            vec![json!({ "type": "text", "text": err_msg })],
                            true,
                            is_2026,
                        )
                    })),
                }
            }
            _ => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("method not found: {method}") }
            })),
        }
    }

    pub(crate) async fn acquire_crawl_if_needed(
        &self,
        drv: &Arc<dyn IosDriver>,
    ) -> Result<Option<iosmux_core::CrawlPermit>, String> {
        let Some(host) = drv.host_name() else {
            return Ok(None);
        };
        let enforce = self
            .config
            .hosts
            .get(host)
            .map(|h| h.enforce_two_phase)
            .unwrap_or(false);
        if !enforce {
            return Ok(None);
        }
        let guard = self.phase_manager.guard_for(host);
        let permit = guard.acquire_crawl().await.map_err(|e| e.to_string())?;
        Ok(Some(permit))
    }

    pub(crate) async fn verify_active_device_lease(
        &self,
        session_id: &str,
        device_id: &str,
    ) -> Result<(), String> {
        let lease_managed = self.auto_lease
            && LeaseManager::auto_lease_enabled()
            && self.is_lease_managed_device(device_id);
        if !lease_managed {
            return Ok(());
        }
        let sess_arc = self.sessions.require_active_session(session_id).await?;
        let (token_opt, hb_stopped) = {
            let guard = sess_arc.lock().await;
            if guard.closing {
                return Err(format!("session `{session_id}` is closed or expired"));
            }
            let stopped = guard.is_heartbeat_stopped(device_id);
            if !stopped {
                guard.pulse_heartbeat(device_id);
            }
            (guard.fencing_token(device_id), stopped)
        };
        if hb_stopped {
            sess_arc.lock().await.clear_fencing_token(device_id);
            return Err(format!(
                "fencing check failed for `{device_id}`: lease heartbeat stopped (lease expired or superseded)"
            ));
        }
        let Some(token) = token_opt else {
            return Err(format!(
                "fencing check failed for `{device_id}`: no active fencing token held by session"
            ));
        };
        let mgr = self.lease_manager().clone();
        let dev = device_id.to_string();
        let owner = sess_arc.lock().await.lease_owner.clone();
        let res = tokio::task::spawn_blocking(move || mgr.verify_fencing(&dev, &owner, token))
            .await
            .map_err(|e| format!("lease verify task error: {e}"))?;
        if let Err(err) = res {
            if matches!(err, IosmuxError::PhaseViolation { .. }) {
                sess_arc.lock().await.clear_fencing_token(device_id);
            }
            return Err(err.to_string());
        }
        Ok(())
    }

    /// Acquire a Phase B host `CrawlPermit` (when `enforce_two_phase` is enabled on the device's
    /// host), pulse/verify the active device lease and remote lock status before running `fut`,
    /// race `fut` against `permit.wait_remote_lock_lost()`, and unconditionally await
    /// `permit.release().await` on every exit path.
    pub(crate) async fn with_crawl_permit<T, F>(
        &self,
        session_id: &str,
        device_id: &str,
        drv: &Arc<dyn IosDriver>,
        verify_lease: bool,
        fut: F,
    ) -> Result<T, String>
    where
        F: Future<Output = Result<T, String>>,
    {
        if verify_lease {
            self.sessions.require_active_session(session_id).await?;
            self.sessions
                .pulse_device_heartbeat(session_id, device_id)
                .await?;
        }
        let permit = self.acquire_crawl_if_needed(drv).await?;
        let res = async {
            if let Some(ref p) = permit
                && p.is_remote_lock_lost()
            {
                return Err(format!(
                    "phase violation: remote host lock lost on `{}` before executing operation on `{device_id}`",
                    p.host
                ));
            }
            if verify_lease {
                self.sessions.require_active_session(session_id).await?;
                if permit.is_some() {
                    self.verify_active_device_lease(session_id, device_id)
                        .await?;
                }
                mark_mutation_dispatched();
            }
            if let Some(ref p) = permit {
                tokio::select! {
                    biased;
                    _ = p.wait_remote_lock_lost() => Err(format!(
                        "phase violation: remote host lock lost on `{}` during operation on `{device_id}`",
                        p.host
                    )),
                    out = fut => out,
                }
            } else {
                fut.await
            }
        }
        .await;
        if let Some(p) = permit {
            let _ = p.release().await;
        }
        res
    }

    pub(crate) async fn resolve_target_device_id(
        &self,
        session_id: &str,
        args: &Value,
    ) -> Option<String> {
        if let Some(explicit) = args
            .get("device_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(explicit.to_string());
        }
        let session_arc = self.sessions.get_bound_session(session_id)?;
        session_arc.lock().await.device_id.clone()
    }

    async fn dispatch_tool_for_session(
        &self,
        session_id: &str,
        name: &str,
        args: Value,
        strict_http_session: bool,
        has_self_in_flight: bool,
    ) -> Result<ToolOutput, String> {
        // Centralized mutating device guard: enforces per-device in-process serialization,
        // session-scoped auto-leasing, fencing-token verification, and progress-gated heartbeats
        // for EVERY `MutatingDevice` tool so no handler can bypass lease isolation.
        //
        // `iosmux_dev` always defers device guard acquisition until AFTER its build stage
        // finishes so a >300s `xcodebuild` never holds a device idle or expires its lease mid-build.
        let mutation_kind = classify_tool_mutation(name, &args);
        let mut _mutation_guard: Option<DeviceMutationGuard> = None;

        if mutation_kind == ToolMutationKind::MutatingDevice
            && name != "iosmux_dev"
            && let Some(did) = self.resolve_target_device_id(session_id, &args).await
            && (self.router.find(&did).is_some() || self.is_lease_managed_device(&did))
        {
            let wait_secs = args
                .get("wait_secs")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .clamp(0, 3600);
            let op_label = name.strip_prefix("iosmux_").unwrap_or(name);
            let guard = self
                .acquire_device_mutation_guard(session_id, &did, op_label, wait_secs)
                .await?;
            _mutation_guard = Some(guard);
        }

        match name {
            // Core interactive device & session tools (`tools_core.rs`)
            "iosmux_devices" => self.devices_tool(session_id, args).await,
            "iosmux_session" => {
                self.session_tool(session_id, args, strict_http_session, has_self_in_flight)
                    .await
            }
            "iosmux_observe" => self.observe_tool(session_id, args).await,
            "iosmux_tap" => self.tap_tool(session_id, args).await,
            "iosmux_type" => self.type_tool(session_id, args).await,
            "iosmux_key" => self.key_tool(session_id, args).await,
            "iosmux_scroll" => self.scroll_tool(session_id, args).await,
            "iosmux_open_url" => self.open_url_tool(session_id, args).await,
            "iosmux_wait_still" => self.wait_still_tool(session_id, args).await,
            "iosmux_wait_for" => self.wait_for_tool(session_id, args).await,
            "iosmux_assert" => self.assert_tool(session_id, args).await,
            "iosmux_batch" => self.batch_tool(session_id, args).await,
            "iosmux_logs" => self.logs_tool(session_id, args).await,
            "iosmux_recover" => self.recover_tool(session_id, args).await,
            "iosmux_gesture" => self.gesture_tool(session_id, args).await,
            "iosmux_env" => self.env_tool(session_id, args).await,
            "iosmux_system" => self.system_tool(session_id, args).await,
            "iosmux_network" => self.network_tool(session_id, args).await,
            "iosmux_sensors" => self.sensors_tool(session_id, args).await,
            "iosmux_defaults" => self.defaults_tool(session_id, args).await,
            "iosmux_condition" => self.condition_tool(session_id, args).await,
            "iosmux_flow" => self.flow_tool(session_id, args).await,
            "iosmux_exec" => self.exec_tool(session_id, args).await,

            // QA, vision, audit, crawl, diff, benchmark & flow-bridge tools (`tools_qa.rs`)
            "iosmux_qa" => self.qa_tool(args).await,
            "iosmux_audit" => self.audit_tool(session_id, args).await,
            "iosmux_perf" => self.perf_tool(session_id, args).await,
            "iosmux_visual_diff" => self.visual_diff_tool(session_id, args).await,
            "iosmux_crawl" => self.crawl_tool(session_id, args).await,
            "iosmux_launch_bench" => self.launch_bench_tool(session_id, args).await,
            "iosmux_maestro" => self.maestro_tool(args).await,
            "iosmux_simbox" => self.simbox_tool(args).await,
            "iosmux_argent" => self.argent_tool(args).await,

            // Dev, build, host, farm, lease, service, preview, proxy & pool tools (`tools_ops.rs`)
            "iosmux_doctor" => self.doctor_tool().await,
            "iosmux_ecosystem" => self.ecosystem_tool().await,
            "iosmux_route" => self.route_tool(session_id, args).await,
            "iosmux_host_status" => self.host_status_tool(args).await,
            "iosmux_host_lifecycle" => self.host_lifecycle_tool(args).await,
            "iosmux_lease" => self.lease_tool(session_id, args, strict_http_session).await,
            "iosmux_artifact" => {
                self.artifact_tool(session_id, args, _mutation_guard.as_ref())
                    .await
            }
            "iosmux_farm" => self.farm_tool(args).await,
            "iosmux_proxy" => self.proxy_tool(args).await,
            "iosmux_service" => self.service_tool(args).await,
            "iosmux_dev" => self.dev_tool(session_id, args).await,
            "iosmux_xtool" => self.xtool_tool(args).await,
            "iosmux_preview" => self.preview_tool(args).await,
            "iosmux_runtime" => self.runtime_tool(args).await,
            "iosmux_pool" => self.pool_tool(session_id, args, strict_http_session).await,
            "iosmux_build" => self.build_tool(args).await,
            "iosmux_saved" => self.saved_tool(args).await,

            other => Err(format!("unknown tool: {other}")),
        }
    }

    pub(crate) async fn run_doctor(&self) -> Vec<Result<HealthReport, String>> {
        let mut set: JoinSet<(usize, Result<HealthReport, String>)> = JoinSet::new();
        for (idx, drv) in self.router.drivers().iter().enumerate() {
            let drv: Arc<dyn IosDriver> = Arc::clone(drv);
            set.spawn(async move {
                let res = drv.health_check().await.map_err(|e| e.to_string());
                (idx, res)
            });
        }
        let mut ordered = Vec::new();
        while let Some(joined) = set.join_next().await {
            match joined {
                Ok((idx, res)) => ordered.push((idx, res)),
                Err(e) => ordered.push((usize::MAX, Err(e.to_string()))),
            }
        }
        ordered.sort_by_key(|(idx, _)| *idx);
        ordered.into_iter().map(|(_, r)| r).collect()
    }

    pub(crate) async fn resolve_driver(
        &self,
        session_id: &str,
        args: &Value,
    ) -> Result<(String, Arc<dyn IosDriver>), String> {
        let device_id = self
            .resolve_target_device_id(session_id, args)
            .await
            .ok_or_else(|| {
                "missing required argument `device_id` (or set a default via `iosmux_session`)"
                    .to_string()
            })?;
        let drv = self.find_or_build_driver(&device_id).ok_or_else(|| {
            let valid: Vec<&str> = self.router.drivers().iter().map(|d| d.id()).collect();
            format!(
                "device `{device_id}` not found; available devices: [{}] (ad-hoc simulator syntax: `sim:<host>:<udid>`)",
                valid.join(", ")
            )
        })?;
        Ok((device_id, drv))
    }

    pub(crate) async fn resolve_bundle_id(&self, session_id: &str, args: &Value) -> Option<String> {
        if let Some(explicit) = args
            .get("bundle_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(explicit.to_string());
        }
        let session_arc = self.sessions.get_bound_session(session_id)?;
        session_arc.lock().await.bundle_id.clone()
    }
}

/// Thin `IosDriver` proxy that pulses the active `LeaseHeartbeatGuard` before every driver call
/// inside long multi-step `iosmux-core` loops (`run_flow`, `shrink_flow_on_driver`, `crawl_app`,
/// `measure_cold_launch`) and aborts immediately with `PhaseViolation` if the heartbeat stopped.
pub(crate) struct HeartbeatPulsingDriver {
    inner: Arc<dyn IosDriver>,
    heartbeat: Option<Arc<LeaseHeartbeatGuard>>,
}

impl HeartbeatPulsingDriver {
    pub(crate) fn new(
        inner: Arc<dyn IosDriver>,
        heartbeat: Option<Arc<LeaseHeartbeatGuard>>,
    ) -> Self {
        Self { inner, heartbeat }
    }

    fn pulse_or_err(&self) -> iosmux_core::Result<()> {
        if let Some(ref hb) = self.heartbeat {
            if hb.is_stopped() {
                return Err(IosmuxError::PhaseViolation {
                    host: self.inner.host_name().unwrap_or("local").to_string(),
                    detail: format!(
                        "fencing check failed for `{}`: lease heartbeat stopped (lease expired or superseded)",
                        self.inner.id()
                    ),
                });
            }
            hb.pulse();
        }
        Ok(())
    }
}

macro_rules! delegate_pulsing_async {
    ($fn_name:ident < $($lt:lifetime),* > ( $($arg:ident : $ty:ty),* $(,)? ) -> $ret:ty) => {
        fn $fn_name<'life0, $($lt,)* 'async_trait>(
            &'life0 self,
            $($arg: $ty,)*
        ) -> Pin<Box<dyn Future<Output = iosmux_core::Result<$ret>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            $($lt: 'async_trait,)*
            Self: 'async_trait,
        {
            Box::pin(async move {
                self.pulse_or_err()?;
                self.inner.$fn_name($($arg,)*).await
            })
        }
    };
}

impl IosDriver for HeartbeatPulsingDriver {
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

    fn stream_command(&self, port: Option<u16>) -> iosmux_core::Result<Vec<String>> {
        self.inner.stream_command(port)
    }

    delegate_pulsing_async!(health_check<>() -> HealthReport);
    delegate_pulsing_async!(prepare<>() -> ());
    delegate_pulsing_async!(install<'a>(artifact: &'a AppArtifact) -> String);
    delegate_pulsing_async!(open<'a>(bundle_id: &'a str) -> ());
    delegate_pulsing_async!(terminate<'a>(bundle_id: &'a str) -> ());
    delegate_pulsing_async!(snapshot_ax<>() -> AxSnapshot);
    delegate_pulsing_async!(screenshot<'a>(out_path: &'a Path) -> FrameMeta);
    delegate_pulsing_async!(screenshot_rgb<>() -> Option<RgbFrame>);
    delegate_pulsing_async!(screenshot_jpeg<>(max_dim: u32, quality: u8) -> Option<Vec<u8>>);
    delegate_pulsing_async!(tap<>(x: f32, y: f32) -> ());
    delegate_pulsing_async!(scroll<>(dir: ScrollDir, distance_ratio: f32) -> ());
    delegate_pulsing_async!(set_appearance<>(mode: Appearance) -> ());
    delegate_pulsing_async!(park<>() -> ());
    delegate_pulsing_async!(force_stop<>() -> ());
    delegate_pulsing_async!(tap_target<'a>(target: &'a TapTarget) -> ());
    delegate_pulsing_async!(type_text<'a>(text: &'a str, secret: bool) -> ());
    delegate_pulsing_async!(press_key<'a>(key: &'a KeyAction) -> ());
    delegate_pulsing_async!(open_url<'a>(url: &'a str) -> ());
    delegate_pulsing_async!(wait_still<>(timeout_secs: u32) -> SettleResult);
    delegate_pulsing_async!(logs<'a>(bundle_id: Option<&'a str>, lines: usize) -> String);
    delegate_pulsing_async!(recover<>() -> RecoverResult);
    delegate_pulsing_async!(long_press<'a>(target: &'a TapTarget, duration_ms: u64) -> ());
    delegate_pulsing_async!(drag<'a, 'b>(from: &'a TapTarget, to: &'b TapTarget, hold_ms: u64, duration_ms: u64) -> ());
    delegate_pulsing_async!(pinch<>(cx: f32, cy: f32, r1: f32, r2: f32, duration_ms: u64) -> ());
    delegate_pulsing_async!(set_value<'a, 'b>(target: &'a TapTarget, value: &'b str) -> ());
    delegate_pulsing_async!(fill_form<'a>(fields: &'a [(String, String)], submit: bool) -> ());
    delegate_pulsing_async!(set_orientation<>(orientation: DeviceOrientation) -> ());
    delegate_pulsing_async!(hardware_action<>(action: HardwareAction) -> ());
    delegate_pulsing_async!(set_content_size<>(size: DynamicTypeSize) -> ());
    delegate_pulsing_async!(set_a11y_settings<'a>(settings: &'a A11ySettings) -> ());
    delegate_pulsing_async!(set_locale<'a, 'b, 'c>(language: Option<&'a str>, locale: Option<&'b str>, timezone: Option<&'c str>) -> ());
    delegate_pulsing_async!(set_status_bar<'a>(spec: &'a StatusBarSpec) -> ());
    delegate_pulsing_async!(privacy<'a, 'b>(action: PrivacyAction, service: &'a str, bundle_id: Option<&'b str>) -> ());
    delegate_pulsing_async!(biometric<>(action: BiometricAction, kind: BiometricKind) -> ());
    delegate_pulsing_async!(push_notification<'a, 'b>(bundle_id: &'a str, payload: &'b Value) -> ());
    delegate_pulsing_async!(keychain_reset<>() -> ());
    delegate_pulsing_async!(set_location<'a>(spec: &'a LocationSpec) -> ());
    delegate_pulsing_async!(clipboard_set<'a>(text: &'a str) -> ());
    delegate_pulsing_async!(clipboard_get<>() -> String);
    delegate_pulsing_async!(add_media<'a>(paths: &'a [PathBuf]) -> ());
    delegate_pulsing_async!(file_push<'a, 'b>(local: &'a Path, remote: &'b str) -> ());
    delegate_pulsing_async!(file_pull<'a, 'b>(remote: &'a str, local: &'b Path) -> ());
    delegate_pulsing_async!(uninstall<'a>(bundle_id: &'a str) -> ());
    delegate_pulsing_async!(list_apps<>() -> Vec<InstalledApp>);
    delegate_pulsing_async!(app_state<'a>(bundle_id: Option<&'a str>) -> Value);
    delegate_pulsing_async!(launch_app<'a, 'b>(bundle_id: &'a str, opts: &'b LaunchOptions) -> ());
    delegate_pulsing_async!(crashes<'a>(process_or_bundle: Option<&'a str>, limit: usize) -> Value);
    delegate_pulsing_async!(ax_audit<>(dynamic_type: bool) -> AxAuditReport);
    delegate_pulsing_async!(record_video<'a>(action: &'a RecordAction) -> Value);
    delegate_pulsing_async!(profile_fps<>(duration_secs: f64) -> FpsProfileReport);
    delegate_pulsing_async!(network_ctl<'a>(action: &'a NetworkAction) -> Value);
    delegate_pulsing_async!(sensor_ctl<'a>(action: &'a SensorAction) -> Value);
    delegate_pulsing_async!(clone_device<'a>(new_name: &'a str) -> String);
    delegate_pulsing_async!(erase_device<>() -> ());
    delegate_pulsing_async!(defaults_read<'a, 'b>(bundle_id: &'a str, key: Option<&'b str>) -> Value);
    delegate_pulsing_async!(defaults_write<'a, 'b, 'c, 'd>(bundle_id: &'a str, key: &'b str, value: &'c str, value_type: Option<&'d str>) -> ());
    delegate_pulsing_async!(defaults_delete<'a, 'b>(bundle_id: &'a str, key: &'b str) -> ());
    delegate_pulsing_async!(trust_cert<'a>(cert_path: &'a Path) -> ());
    delegate_pulsing_async!(set_condition<>(cond: DeviceCondition) -> ());
    delegate_pulsing_async!(edge_swipe<>(edge: EdgeSwipeKind) -> ());
    delegate_pulsing_async!(key_combo<'a>(keys: &'a [String]) -> ());
    delegate_pulsing_async!(handle_alert<'a, 'b>(action: &'a str, label: Option<&'b str>, confirm_risky: bool) -> Value);
    delegate_pulsing_async!(ax_action<'a, 'b>(target: &'a TapTarget, action: &'b str) -> Value);
}

fn is_session_release_call(msg: &Value) -> bool {
    if msg.get("method").and_then(Value::as_str) != Some("tools/call") {
        return false;
    }
    let Some(params) = msg.get("params") else {
        return false;
    };
    if params.get("name").and_then(Value::as_str) != Some("iosmux_session") {
        return false;
    }
    params
        .get("arguments")
        .and_then(|a| a.get("action"))
        .and_then(Value::as_str)
        .is_some_and(|a| a.eq_ignore_ascii_case("release"))
}

fn session_closing_jsonrpc_error(msg: &Value) -> Option<Value> {
    let id = msg.get("id").cloned().unwrap_or(Value::Null);
    if id.is_null() {
        return None;
    }
    Some(json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32001,
            "message": "session is closing or expired",
        }
    }))
}

fn extract_stdio_session_id(msg: &mut Value) -> String {
    let mut resolved: Option<String> = None;
    let is_tools_call = msg.get("method").and_then(Value::as_str) == Some("tools/call");

    if let Some(params) = msg.get_mut("params").and_then(Value::as_object_mut) {
        if is_tools_call {
            let tool_name = params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if let Some(args_obj) = params.get_mut("arguments").and_then(Value::as_object_mut) {
                if let Some(raw_val) = args_obj.remove("_session_id")
                    && let Some(raw_str) = raw_val.as_str()
                    && let Some(clean) = sanitize_session_id(raw_str)
                {
                    resolved = Some(clean);
                }
                if resolved.is_none()
                    && tool_name == "iosmux_session"
                    && let Some(raw_str) = args_obj.get("session_id").and_then(Value::as_str)
                    && let Some(clean) = sanitize_session_id(raw_str)
                {
                    resolved = Some(clean);
                }
            }
        }
        if resolved.is_none()
            && let Some(meta_sid) = params
                .get("_meta")
                .and_then(|m| m.get("session_id"))
                .and_then(Value::as_str)
            && let Some(clean) = sanitize_session_id(meta_sid)
        {
            resolved = Some(clean);
        }
    }

    resolved.unwrap_or_else(|| DEFAULT_SESSION_ID.to_string())
}

fn build_tool_call_result(content: Vec<Value>, is_error: bool, is_2026: bool) -> Value {
    if is_2026 {
        json!({
            "resultType": "complete",
            "content": content,
            "isError": is_error
        })
    } else {
        json!({
            "content": content,
            "isError": is_error
        })
    }
}

fn check_and_strip_http_session_override(
    bound_session_id: &str,
    msg: &mut Value,
    session_protocol_version: &str,
    header_protocol_version: Option<&str>,
) -> Option<Value> {
    let req_id = msg.get("id").cloned().unwrap_or(Value::Null);
    let is_tools_call = msg.get("method").and_then(Value::as_str) == Some("tools/call");
    if !is_tools_call {
        return None;
    }
    let meta_proto = msg
        .get("params")
        .and_then(|p| p.get("_meta"))
        .and_then(|m| m.get("io.modelcontextprotocol/protocolVersion"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let is_2026 = meta_proto
        .or(header_protocol_version)
        .unwrap_or(session_protocol_version)
        == MCP_PROTOCOL_VERSION_2026_07_28;
    if let Some(params) = msg.get_mut("params").and_then(Value::as_object_mut)
        && let Some(args_obj) = params.get_mut("arguments").and_then(Value::as_object_mut)
        && let Some(raw_val) = args_obj.remove("_session_id")
    {
        let valid_match = raw_val
            .as_str()
            .and_then(sanitize_session_id)
            .is_some_and(|s| s == bound_session_id);
        if !valid_match {
            let err_text = ToolError::validation(
                "cannot override HTTP Mcp-Session-Id via `_session_id`".to_string(),
                format!(
                    "Omit `_session_id` or set it to the bound Mcp-Session-Id `{bound_session_id}`."
                ),
            )
            .to_mcp_json_string();
            return Some(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": build_tool_call_result(
                    vec![json!({ "type": "text", "text": err_text })],
                    true,
                    is_2026,
                )
            }));
        }
    }
    None
}

pub(crate) fn matching_enabled_device_ids(
    config: &IosmuxConfig,
    driver_filter: Option<&str>,
    kind_filter: Option<&str>,
) -> Vec<String> {
    config
        .devices
        .iter()
        .filter(|d| d.enabled)
        .filter(|d| driver_filter.is_none_or(|f| d.driver.eq_ignore_ascii_case(f)))
        .filter(|d| {
            kind_filter.is_none_or(|k| {
                let ks = format!("{:?}", d.kind).to_ascii_lowercase();
                ks.contains(&k.to_ascii_lowercase())
            })
        })
        .map(|d| d.id.clone())
        .collect()
}

pub(crate) fn parse_scroll_dir(s: &str) -> Result<ScrollDir, String> {
    match s.to_ascii_lowercase().as_str() {
        "up" => Ok(ScrollDir::Up),
        "down" => Ok(ScrollDir::Down),
        "left" => Ok(ScrollDir::Left),
        "right" => Ok(ScrollDir::Right),
        other => Err(format!("invalid scroll direction `{other}`")),
    }
}

pub(crate) fn parse_tap_target_from_obj(obj: &Value) -> Result<TapTarget, String> {
    if let Some(r) = obj.get("ref_id").and_then(Value::as_str) {
        Ok(TapTarget::Ref {
            ref_id: r.to_string(),
        })
    } else if let Some(t) = obj.get("text").and_then(Value::as_str) {
        Ok(TapTarget::Text {
            query: t.to_string(),
        })
    } else if let (Some(x), Some(y)) = (
        obj.get("x").and_then(Value::as_f64),
        obj.get("y").and_then(Value::as_f64),
    ) {
        Ok(TapTarget::Point {
            x: x as f32,
            y: y as f32,
        })
    } else {
        Err("target requires `ref_id`, `text`, or numeric `x` & `y`".into())
    }
}

pub(crate) fn parse_location_spec(val: &Value) -> Result<LocationSpec, String> {
    if let Some(s) = val.as_str()
        && s.eq_ignore_ascii_case("clear")
    {
        return Ok(LocationSpec::Clear);
    }
    if val.get("clear").and_then(Value::as_bool).unwrap_or(false) {
        return Ok(LocationSpec::Clear);
    }
    if let Some(sc) = val.get("scenario").and_then(Value::as_str) {
        return Ok(LocationSpec::Scenario {
            name: sc.to_string(),
        });
    }
    if let Some(arr) = val.get("waypoints").and_then(Value::as_array) {
        let mut pts = Vec::with_capacity(arr.len());
        for pt in arr {
            if let Some(pair) = pt.as_array()
                && pair.len() >= 2
                && let (Some(lat), Some(lon)) = (pair[0].as_f64(), pair[1].as_f64())
            {
                pts.push((lat, lon));
            } else if let (Some(lat), Some(lon)) = (
                pt.get("lat").and_then(Value::as_f64),
                pt.get("lon").and_then(Value::as_f64),
            ) {
                pts.push((lat, lon));
            }
        }
        return Ok(LocationSpec::Route {
            waypoints: pts,
            speed_mps: val.get("speed_mps").and_then(Value::as_f64),
            interval_secs: val.get("interval_secs").and_then(Value::as_f64),
        });
    }
    if let (Some(lat), Some(lon)) = (
        val.get("lat").and_then(Value::as_f64),
        val.get("lon").and_then(Value::as_f64),
    ) {
        return Ok(LocationSpec::Point { lat, lon });
    }
    serde_json::from_value(val.clone()).map_err(|e| format!("invalid location spec: {e}"))
}

pub(crate) fn temp_screenshot_path(device_id: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let safe: String = device_id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    std::env::temp_dir().join(format!(
        "iosmux-mcp-{safe}-{}-{nanos}.png",
        std::process::id()
    ))
}

/// Encoded inline MCP image together with an optional lossless unannotated clean-pixel
/// companion (`Some((png_bytes, "image/png"))`) whenever Set-of-Mark annotations were rendered.
pub(crate) struct CapturedMcpImage {
    pub(crate) b64: String,
    pub(crate) mime: &'static str,
    pub(crate) cmap: ImageCoordinateMap,
    pub(crate) digest: String,
    pub(crate) clean_image: Option<(Vec<u8>, &'static str)>,
}

/// Capture an inline JPEG directly from hardware JPEG passthrough (zero pixel decode/re-encode)
/// or zero-copy RGB SHM when available (zero disk I/O, zero PNG encode/decode), falling back to
/// temp PNG only for drivers without in-memory capture.
pub(crate) async fn capture_inline_image_for_mcp(
    drv: &Arc<dyn IosDriver>,
    device_id: &str,
    max_dim: u32,
    annotate: Option<(&AxSnapshot, bool)>,
) -> Result<(String, &'static str, u32, u32), String> {
    let point_size = annotate
        .map(|(s, _)| (s.point_width, s.point_height))
        .unwrap_or((402.0, 874.0));
    let cap = capture_inline_image_for_mcp_with_clip_full(
        drv, device_id, max_dim, annotate, None, point_size,
    )
    .await?;
    Ok((
        cap.b64,
        cap.mime,
        cap.cmap.image_width,
        cap.cmap.image_height,
    ))
}

/// Capture an inline JPEG with optional screen-point `clip` crop, returning exact pixel-to-point
/// [`ImageCoordinateMap`] metadata, SHA-256 hex digest, and clean-pixel companion when annotated.
pub(crate) async fn capture_inline_image_for_mcp_with_clip_full(
    drv: &Arc<dyn IosDriver>,
    device_id: &str,
    max_dim: u32,
    annotate: Option<(&AxSnapshot, bool)>,
    clip: Option<ScreenClipRect>,
    point_size: (f32, f32),
) -> Result<CapturedMcpImage, String> {
    if clip.is_none() && annotate.is_none() && max_dim > 0 {
        match drv.screenshot_jpeg(max_dim, 80).await {
            Ok(Some(jpeg)) => {
                let (w, h) =
                    image::ImageReader::with_format(Cursor::new(&jpeg), image::ImageFormat::Jpeg)
                        .into_dimensions()
                        .unwrap_or((0, 0));
                let digest = sha256_hex(&jpeg);
                let cmap = ImageCoordinateMap::compute(w, h, point_size.0, point_size.1, None);
                return Ok(CapturedMcpImage {
                    b64: base64::encode(&jpeg),
                    mime: "image/jpeg",
                    cmap,
                    digest,
                    clean_image: None,
                });
            }
            Ok(None) => {}
            Err(e @ (IosmuxError::PhaseViolation { .. } | IosmuxError::Timeout { .. })) => {
                return Err(e.to_string());
            }
            Err(_) => {}
        }
    }
    match drv.screenshot_rgb().await {
        Ok(Some(frame)) => {
            return encode_rgb_for_mcp_with_clip_full_async(
                frame, max_dim, annotate, clip, point_size,
            )
            .await;
        }
        Ok(None) => {}
        Err(e @ (IosmuxError::PhaseViolation { .. } | IosmuxError::Timeout { .. })) => {
            return Err(e.to_string());
        }
        Err(_) => {}
    }
    let tmp_path = temp_screenshot_path(device_id);
    let meta = drv.screenshot(&tmp_path).await.map_err(|e| e.to_string())?;
    let res = encode_path_image_for_mcp_with_clip_full_async(
        meta.path, max_dim, annotate, clip, point_size,
    )
    .await;
    let _ = tokio::fs::remove_file(&tmp_path).await;
    res
}

pub(crate) async fn encode_rgb_for_mcp_with_clip_full_async(
    frame: RgbFrame,
    max_dim: u32,
    annotate: Option<(&AxSnapshot, bool)>,
    clip: Option<ScreenClipRect>,
    point_size: (f32, f32),
) -> Result<CapturedMcpImage, String> {
    let owned_annotate = annotate.map(|(snap, interactive_only)| (snap.clone(), interactive_only));
    tokio::task::spawn_blocking(move || {
        encode_rgb_for_mcp_with_clip_full(
            frame.width,
            frame.height,
            &frame.rgb,
            max_dim,
            owned_annotate
                .as_ref()
                .map(|(snap, interactive_only)| (snap, *interactive_only)),
            clip,
            point_size,
        )
    })
    .await
    .map_err(|e| format!("image encode task join error: {e}"))?
}

pub(crate) async fn encode_path_image_for_mcp_with_clip_full_async(
    path: PathBuf,
    max_dim: u32,
    annotate: Option<(&AxSnapshot, bool)>,
    clip: Option<ScreenClipRect>,
    point_size: (f32, f32),
) -> Result<CapturedMcpImage, String> {
    let owned_annotate = annotate.map(|(snap, interactive_only)| (snap.clone(), interactive_only));
    tokio::task::spawn_blocking(move || {
        encode_path_image_for_mcp_with_clip_full(
            &path,
            max_dim,
            owned_annotate
                .as_ref()
                .map(|(snap, interactive_only)| (snap, *interactive_only)),
            clip,
            point_size,
        )
    })
    .await
    .map_err(|e| format!("image encode task join error: {e}"))?
}

#[cfg(test)]
pub(crate) async fn encode_rgb_for_mcp_async(
    frame: RgbFrame,
    max_dim: u32,
    annotate: Option<(&AxSnapshot, bool)>,
) -> Result<(String, &'static str, u32, u32), String> {
    let point_size = annotate
        .map(|(s, _)| (s.point_width, s.point_height))
        .unwrap_or((402.0, 874.0));
    let cap =
        encode_rgb_for_mcp_with_clip_full_async(frame, max_dim, annotate, None, point_size).await?;
    Ok((
        cap.b64,
        cap.mime,
        cap.cmap.image_width,
        cap.cmap.image_height,
    ))
}

#[cfg(test)]
pub(crate) async fn encode_path_image_for_mcp_async(
    path: PathBuf,
    max_dim: u32,
    annotate: Option<(&AxSnapshot, bool)>,
) -> Result<(String, &'static str, u32, u32), String> {
    let cap = encode_path_image_for_mcp_full_async(path, max_dim, annotate).await?;
    Ok((
        cap.b64,
        cap.mime,
        cap.cmap.image_width,
        cap.cmap.image_height,
    ))
}

pub(crate) async fn encode_path_image_for_mcp_full_async(
    path: PathBuf,
    max_dim: u32,
    annotate: Option<(&AxSnapshot, bool)>,
) -> Result<CapturedMcpImage, String> {
    let point_size = annotate
        .map(|(s, _)| (s.point_width, s.point_height))
        .unwrap_or((402.0, 874.0));
    encode_path_image_for_mcp_with_clip_full_async(path, max_dim, annotate, None, point_size).await
}

pub(crate) fn encode_rgb_for_mcp_with_clip_full(
    width: u32,
    height: u32,
    rgb: &[u8],
    max_dim: u32,
    annotate: Option<(&AxSnapshot, bool)>,
    clip: Option<ScreenClipRect>,
    point_size: (f32, f32),
) -> Result<CapturedMcpImage, String> {
    let (src_w, src_h, src_owned, actual_clip) = if let Some(c) = clip {
        let (cw, ch, cropped, clamped) =
            crop_rgb_by_points(width, height, rgb, point_size.0, point_size.1, c)
                .map_err(|e| e.to_string())?;
        (cw, ch, Some(cropped), Some(clamped))
    } else {
        (width, height, None, None)
    };
    let src_slice: &[u8] = src_owned.as_deref().unwrap_or(rgb);
    let (dw, dh, mut scaled) = if max_dim > 0 {
        downscale_rgb(src_w, src_h, src_slice, max_dim)
    } else {
        (src_w, src_h, src_slice.to_vec())
    };
    // Whenever Set-of-Mark annotations will be drawn onto `scaled`, archive a lossless
    // unannotated clean-pixel companion BEFORE mutating the pixel buffer.
    let clean_image = if annotate.is_some() {
        let mut clean_buf = Cursor::new(Vec::with_capacity((dw as usize * dh as usize) / 2));
        let png_encoder = PngEncoder::new(&mut clean_buf);
        png_encoder
            .write_image(&scaled, dw, dh, ExtendedColorType::Rgb8)
            .map_err(|e| format!("failed to encode clean companion PNG: {e}"))?;
        Some((clean_buf.into_inner(), "image/png"))
    } else {
        None
    };
    if let Some((snap, interactive_only)) = annotate {
        render_som_overlay_clipped(dw, dh, &mut scaled, snap, interactive_only, actual_clip);
    }
    let mut buf = Cursor::new(Vec::with_capacity((dw as usize * dh as usize) / 4));
    let encoder = JpegEncoder::new_with_quality(&mut buf, 80);
    encoder
        .write_image(&scaled, dw, dh, ExtendedColorType::Rgb8)
        .map_err(|e| format!("failed to encode JPEG: {e}"))?;
    let jpeg_bytes = buf.into_inner();
    let digest = sha256_hex(&jpeg_bytes);
    let cmap = ImageCoordinateMap::compute(dw, dh, point_size.0, point_size.1, actual_clip);
    Ok(CapturedMcpImage {
        b64: base64::encode(&jpeg_bytes),
        mime: "image/jpeg",
        cmap,
        digest,
        clean_image,
    })
}

pub(crate) fn encode_path_image_for_mcp_with_clip_full(
    path: &Path,
    max_dim: u32,
    annotate: Option<(&AxSnapshot, bool)>,
    clip: Option<ScreenClipRect>,
    point_size: (f32, f32),
) -> Result<CapturedMcpImage, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("failed to read screenshot: {e}"))?;
    match image::load_from_memory(&bytes) {
        Ok(img) => {
            let rgb_img = img.to_rgb8();
            encode_rgb_for_mcp_with_clip_full(
                rgb_img.width(),
                rgb_img.height(),
                rgb_img.as_raw(),
                max_dim,
                annotate,
                clip,
                point_size,
            )
        }
        Err(err) if clip.is_some() || annotate.is_some() => Err(format!(
            "cannot apply clip/annotate to undecodable screenshot `{}`: {err}",
            path.display()
        )),
        Err(_) => {
            let digest = sha256_hex(&bytes);
            let cmap = ImageCoordinateMap::compute(0, 0, point_size.0, point_size.1, None);
            Ok(CapturedMcpImage {
                b64: base64::encode(&bytes),
                mime: "image/png",
                cmap,
                digest,
                clean_image: None,
            })
        }
    }
}

pub(crate) fn string_array(v: &Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default()
}
