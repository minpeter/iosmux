//! `agent-iphone` CLI subcommand builders, status/device discovery, and `go-ios` fallback helpers.

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use iosmux_core::{
    Appearance, DeviceOrientation, EdgeSwipeKind, HardwareAction, InstalledApp, IosmuxError,
    KeyAction, LocationSpec, NetworkAction, RecordAction, Result, ScrollDir, TapTarget,
};
use serde_json::{Value, json};

/// Parsed device metadata and iOS 27+ zero-WDA CoreDevice RSD capabilities from
/// `agent-iphone status` JSON output.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatusRsdCapabilities {
    pub connected: bool,
    pub udid: Option<String>,
    pub device_name: Option<String>,
    pub product_type: Option<String>,
    pub ios_version: Option<String>,
    pub transport: Option<String>,
    pub locked: Option<bool>,
    pub ddi_mounted: Option<bool>,
    pub point_width: Option<u32>,
    pub point_height: Option<u32>,
    pub has_displayservice: bool,
    pub has_universalhid: bool,
    pub has_remote_ax: bool,
    pub has_pasteboardservice: bool,
    pub detected_services: Vec<String>,
}

impl StatusRsdCapabilities {
    /// Short canonical names of detected iOS 27+ zero-WDA CoreDevice RSD services.
    pub fn zero_wda_service_names(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.has_displayservice {
            out.push("displayservice");
        }
        if self.has_universalhid {
            out.push("universalhid");
        }
        if self.has_remote_ax {
            out.push("remoteAXService");
        }
        if self.has_pasteboardservice {
            out.push("pasteboardservice");
        }
        out
    }

    /// True when the core zero-WDA stack (display + HID + RemoteAX) is advertised via RSD.
    pub fn is_zero_wda_ready(&self) -> bool {
        self.has_displayservice && self.has_universalhid && self.has_remote_ax
    }
}

/// Parse `agent-iphone status` JSON output into device metadata and detected
/// iOS 27+ zero-WDA CoreDevice RSD services (`displayservice`, `universalhid`,
/// `remoteAXService`, `pasteboardservice`).
///
/// Returns `None` if `raw` is not valid JSON or represents an error payload (`"ok": false`).
pub fn parse_status_rsd_capabilities(raw: &str) -> Option<StatusRsdCapabilities> {
    let v: Value = serde_json::from_str(raw.trim()).ok()?;
    if v.get("ok").and_then(Value::as_bool) == Some(false) {
        return None;
    }

    let device = v.get("device");
    let str_field = |top_key: &str, nested_key: &str| -> Option<String> {
        v.get(top_key)
            .and_then(Value::as_str)
            .or_else(|| {
                device
                    .and_then(|d| d.get(nested_key))
                    .and_then(Value::as_str)
            })
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
    };

    let mut caps = StatusRsdCapabilities {
        connected: v.get("connected").and_then(Value::as_bool).unwrap_or(true),
        udid: str_field("udid", "udid"),
        device_name: str_field("device_name", "device_name"),
        product_type: str_field("product_type", "product_type"),
        ios_version: str_field("ios_version", "ios_version"),
        transport: str_field("transport", "tunnel_mode"),
        locked: v.get("locked").and_then(Value::as_bool),
        ddi_mounted: v.get("ddi_mounted").and_then(Value::as_bool),
        point_width: v
            .get("point_width")
            .and_then(Value::as_u64)
            .map(|n| n as u32),
        point_height: v
            .get("point_height")
            .and_then(Value::as_u64)
            .map(|n| n as u32),
        ..Default::default()
    };

    if let Some(services) = v.get("rsd_services").and_then(Value::as_array) {
        for svc in services.iter().filter_map(Value::as_str) {
            let lower = svc.to_ascii_lowercase();
            let mut matched = false;
            if lower.contains("displayservice") {
                caps.has_displayservice = true;
                matched = true;
            }
            if lower.contains("universalhid") {
                caps.has_universalhid = true;
                matched = true;
            }
            if lower.contains("remoteaxservice") {
                caps.has_remote_ax = true;
                matched = true;
            }
            if lower.contains("pasteboardservice") {
                caps.has_pasteboardservice = true;
                matched = true;
            }
            if matched && !caps.detected_services.iter().any(|s| s == svc) {
                caps.detected_services.push(svc.to_string());
            }
        }
    }

    Some(caps)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DeviceSelection<'a> {
    Matched(&'a Value),
    ConfiguredMissing {
        configured_udid: String,
        attached_udids: Vec<String>,
    },
    NoneAttached,
}

pub(crate) fn select_device_from_list<'a>(
    devices: Option<&'a [Value]>,
    configured_udid: Option<&str>,
) -> DeviceSelection<'a> {
    let arr = devices.unwrap_or(&[]);
    let target = configured_udid.map(str::trim).filter(|s| !s.is_empty());

    if let Some(target_udid) = target {
        if let Some(found) = arr.iter().find(|d| {
            d.get("udid")
                .and_then(Value::as_str)
                .map(str::trim)
                .is_some_and(|u| u.eq_ignore_ascii_case(target_udid))
        }) {
            return DeviceSelection::Matched(found);
        }
        let attached_udids = arr
            .iter()
            .filter_map(|d| d.get("udid").and_then(Value::as_str).map(str::trim))
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        return DeviceSelection::ConfiguredMissing {
            configured_udid: target_udid.to_string(),
            attached_udids,
        };
    }

    match arr.first() {
        Some(first) => DeviceSelection::Matched(first),
        None => DeviceSelection::NoneAttached,
    }
}

pub(crate) fn zero_wda_diagnostic(
    prefer_zero_wda_ios27: bool,
    caps: &StatusRsdCapabilities,
) -> (&'static str, String) {
    let ready = caps.is_zero_wda_ready();
    let svcs = caps.zero_wda_service_names();
    let rsd_label = if svcs.is_empty() {
        "none".to_string()
    } else {
        svcs.join(",")
    };
    match (prefer_zero_wda_ios27, ready) {
        (true, true) => ("zero_wda_ios27", format!("active (RSD: {rsd_label})")),
        (true, false) => (
            "wda_fallback",
            format!("prefer_zero_wda_ios27=true but RSD stack incomplete (detected: {rsd_label})"),
        ),
        (false, true) => (
            "wda",
            format!("prefer_zero_wda_ios27=false (device advertises zero-WDA RSD: {rsd_label})"),
        ),
        (false, false) => (
            "wda",
            format!("prefer_zero_wda_ios27=false (RSD: {rsd_label})"),
        ),
    }
}

pub(crate) fn unique_capture_filename(ext: &str) -> String {
    static LAST_NANOS: AtomicU64 = AtomicU64::new(0);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut prev = LAST_NANOS.load(Ordering::Relaxed);
    let nanos = loop {
        let next = now.max(prev.saturating_add(1));
        match LAST_NANOS.compare_exchange_weak(prev, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break next,
            Err(actual) => prev = actual,
        }
    };
    format!("iosmux-{}-{nanos}.{ext}", std::process::id())
}

pub(crate) fn unique_screenshot_filename() -> String {
    unique_capture_filename("png")
}

pub(crate) fn clamp_scroll_ratio(distance_ratio: f32) -> f32 {
    if distance_ratio.is_finite() && distance_ratio > 0.0 {
        distance_ratio.clamp(0.1, 1.0)
    } else {
        0.5
    }
}

pub(crate) fn scroll_duration_secs(distance_ratio: f32) -> f32 {
    0.15 + clamp_scroll_ratio(distance_ratio) * 0.45
}

pub(crate) fn build_scroll_subcmd(dir: ScrollDir, distance_ratio: f32) -> Vec<String> {
    let d = match dir {
        ScrollDir::Down => "down",
        ScrollDir::Up => "up",
        ScrollDir::Left => "left",
        ScrollDir::Right => "right",
    };
    let duration = scroll_duration_secs(distance_ratio);
    vec![
        "swipe".to_string(),
        d.to_string(),
        "--duration".to_string(),
        format!("{duration:.2}"),
    ]
}

pub(crate) fn build_appearance_subcmd(mode: Appearance) -> Vec<String> {
    let m = match mode {
        Appearance::Light => "light",
        Appearance::Dark => "dark",
    };
    vec![
        "env-sim".to_string(),
        "appearance".to_string(),
        m.to_string(),
    ]
}

pub(crate) fn build_tap_target_subcmd(target: &TapTarget) -> Vec<String> {
    match target {
        TapTarget::Point { x, y } => vec![
            "tap".to_string(),
            "--x".to_string(),
            format!("{x:.1}"),
            "--y".to_string(),
            format!("{y:.1}"),
            "--coord-space".to_string(),
            "point".to_string(),
        ],
        TapTarget::Ref { ref_id } => vec![
            "tap".to_string(),
            "--ref".to_string(),
            ref_id.trim().to_string(),
        ],
        TapTarget::Text { query } => {
            let q = query.trim();
            if q.starts_with('-') {
                vec!["tap".to_string(), "--".to_string(), q.to_string()]
            } else {
                vec!["tap".to_string(), q.to_string()]
            }
        }
    }
}

pub(crate) fn build_type_text_subcmd(text: &str) -> Vec<String> {
    vec!["type".to_string(), "--".to_string(), text.to_string()]
}

pub(crate) fn build_press_key_subcmd(key: &KeyAction) -> Result<Vec<String>> {
    match key {
        KeyAction::Home => Ok(vec!["home".to_string()]),
        KeyAction::Back => Ok(vec!["swipe".to_string(), "back".to_string()]),
        KeyAction::Enter => Ok(vec!["key".to_string(), "enter".to_string()]),
        KeyAction::Escape => Ok(vec!["key".to_string(), "escape".to_string()]),
        KeyAction::Delete => Ok(vec!["key".to_string(), "delete".to_string()]),
        KeyAction::Tab => Ok(vec!["key".to_string(), "tab".to_string()]),
        KeyAction::Named(name) => {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err(IosmuxError::Config("empty key name".into()));
            }
            let lower = trimmed.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "lock" | "volume_up" | "volume_down" | "mute" | "siri"
            ) {
                Ok(vec!["button".to_string(), lower])
            } else {
                Ok(vec!["key".to_string(), trimmed.to_string()])
            }
        }
    }
}

pub(crate) fn build_open_url_subcmd(url: &str) -> Result<Vec<String>> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err(IosmuxError::Config("empty URL".into()));
    }
    if trimmed.starts_with('-') {
        Ok(vec![
            "open-url".to_string(),
            "--".to_string(),
            trimmed.to_string(),
        ])
    } else {
        Ok(vec!["open-url".to_string(), trimmed.to_string()])
    }
}

pub(crate) fn build_syslog_subcmd(bundle_id: Option<&str>, lines: usize) -> Vec<String> {
    let mut args = vec![
        "syslog".to_string(),
        "read".to_string(),
        "--max".to_string(),
        lines.max(1).to_string(),
    ];
    if let Some(bid) = bundle_id.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("--grep".to_string());
        args.push(bid.to_string());
    }
    args
}

pub(crate) fn build_location_subcmd(driver_id: &str, spec: &LocationSpec) -> Result<Vec<String>> {
    match spec {
        LocationSpec::Point { lat, lon } => Ok(vec![
            "env-sim".to_string(),
            "location".to_string(),
            "--lat".to_string(),
            lat.to_string(),
            "--lon".to_string(),
            lon.to_string(),
        ]),
        LocationSpec::Clear => Ok(vec![
            "env-sim".to_string(),
            "location".to_string(),
            "--clear".to_string(),
        ]),
        LocationSpec::Scenario { .. } => Err(IosmuxError::Unsupported {
            driver: driver_id.to_string(),
            op: "set_location(scenario)".into(),
        }),
        LocationSpec::Route { .. } => Err(IosmuxError::Unsupported {
            driver: driver_id.to_string(),
            op: "set_location(route)".into(),
        }),
    }
}

pub(crate) fn build_orientation_subcmd(
    driver_id: &str,
    orientation: DeviceOrientation,
) -> Result<Vec<String>> {
    match orientation {
        DeviceOrientation::LandscapeLeft => Ok(vec!["rotate".to_string(), "left".to_string()]),
        DeviceOrientation::LandscapeRight => Ok(vec!["rotate".to_string(), "right".to_string()]),
        DeviceOrientation::Portrait => Err(IosmuxError::Unsupported {
            driver: driver_id.to_string(),
            op: "set_orientation(portrait): agent-iphone rotate only supports left or right".into(),
        }),
        DeviceOrientation::PortraitUpsideDown => Err(IosmuxError::Unsupported {
            driver: driver_id.to_string(),
            op: "set_orientation(portrait_upside_down): agent-iphone rotate only supports left or right".into(),
        }),
    }
}

pub(crate) fn build_hardware_action_subcmd(
    driver_id: &str,
    action: HardwareAction,
) -> Result<Vec<String>> {
    let button = match action {
        HardwareAction::Lock | HardwareAction::Side => "lock",
        HardwareAction::VolumeUp => "volume_up",
        HardwareAction::VolumeDown => "volume_down",
        HardwareAction::Mute => "mute",
        HardwareAction::Siri => "siri",
        HardwareAction::ActionButton => "action",
        other => {
            return Err(IosmuxError::Unsupported {
                driver: driver_id.to_string(),
                op: format!("hardware_action({other:?})"),
            });
        }
    };
    Ok(vec!["button".to_string(), button.to_string()])
}

pub(crate) fn build_long_press_act_json(x: f32, y: f32, duration_ms: u64) -> Value {
    let hold_secs = ((duration_ms.max(100) as f64) / 1000.0).clamp(0.1, 10.0);
    json!({
        "action": "long_press",
        "x": x,
        "y": y,
        "coord_space": "point",
        "hold": (hold_secs * 100.0).round() / 100.0,
    })
}

pub(crate) fn build_pinch_act_json(cx: f32, cy: f32, r1: f32, r2: f32, duration_ms: u64) -> Value {
    let scale = (f64::from(r2.max(1.0)) / f64::from(r1.max(1.0))).clamp(0.1, 10.0);
    let duration_secs = ((duration_ms.max(80) as f64) / 1000.0).clamp(0.08, 5.0);
    json!({
        "action": "pinch",
        "x": cx,
        "y": cy,
        "coord_space": "point",
        "scale": (scale * 1000.0).round() / 1000.0,
        "duration": (duration_secs * 100.0).round() / 100.0,
    })
}

pub(crate) fn build_fill_act_json(x: f32, y: f32, value: &str) -> Value {
    json!({
        "action": "fill",
        "x": x,
        "y": y,
        "coord_space": "point",
        "text": value,
        "clear": true,
    })
}

pub(crate) fn build_key_combo_spec(keys: &[String]) -> Result<String> {
    let cleaned: Vec<String> = keys
        .iter()
        .map(|k| k.trim().to_ascii_lowercase())
        .filter(|k| !k.is_empty())
        .collect();
    if cleaned.is_empty() {
        return Err(IosmuxError::Config(
            "key_combo requires at least one key".into(),
        ));
    }
    Ok(cleaned.join("+"))
}

pub(crate) fn build_edge_swipe_subcmd(edge: EdgeSwipeKind, dw: f32, dh: f32) -> Vec<String> {
    match edge {
        EdgeSwipeKind::BackEdge => vec!["swipe".into(), "back".into()],
        EdgeSwipeKind::HomeIndicator => vec!["swipe".into(), "home_bar".into()],
        EdgeSwipeKind::ControlCenter => {
            let x = format!("{:.1}", dw * 0.88);
            let y2 = format!("{:.1}", dh * 0.45);
            vec![
                "swipe".into(),
                "--x".into(),
                x.clone(),
                "--y".into(),
                "12.0".into(),
                "--x2".into(),
                x,
                "--y2".into(),
                y2,
                "--coord-space".into(),
                "point".into(),
                "--duration".into(),
                "0.25".into(),
            ]
        }
        EdgeSwipeKind::NotificationCenter => {
            let x = format!("{:.1}", dw * 0.50);
            let y2 = format!("{:.1}", dh * 0.55);
            vec![
                "swipe".into(),
                "--x".into(),
                x.clone(),
                "--y".into(),
                "12.0".into(),
                "--x2".into(),
                x,
                "--y2".into(),
                y2,
                "--coord-space".into(),
                "point".into(),
                "--duration".into(),
                "0.25".into(),
            ]
        }
    }
}

pub(crate) fn build_uninstall_subcmd(bundle_id: &str) -> Vec<String> {
    vec![
        "app".into(),
        "uninstall".into(),
        bundle_id.to_string(),
        "--confirm-risky".into(),
    ]
}

pub(crate) fn build_network_ctl_subcmd(
    driver_id: &str,
    action: &NetworkAction,
) -> Result<(bool, Vec<String>)> {
    match action {
        NetworkAction::Capture { enable, .. } => {
            let sub = if *enable { "start" } else { "stop" };
            Ok((true, vec!["traffic".into(), "--mitm".into(), sub.into()]))
        }
        NetworkAction::Log { .. } => Ok((
            false,
            vec!["traffic".into(), "--mitm".into(), "exchanges".into()],
        )),
        NetworkAction::Clear => Ok((
            true,
            vec![
                "traffic".into(),
                "--mitm".into(),
                "exchanges".into(),
                "--mitm-clear".into(),
            ],
        )),
        other => Err(IosmuxError::Unsupported {
            driver: driver_id.to_string(),
            op: format!("network_ctl({other:?})"),
        }),
    }
}

pub(crate) fn parse_clipboard_get_value(val: &Value) -> Result<String> {
    if val.get("ok").and_then(Value::as_bool) == Some(false) {
        let msg = val
            .get("message")
            .or_else(|| val.get("error"))
            .and_then(Value::as_str)
            .unwrap_or("agent-iphone clipboard get returned ok=false");
        return Err(IosmuxError::CommandFailed {
            cmd: "agent-iphone clipboard get".into(),
            stderr: msg.to_string(),
        });
    }
    if let Some(text) = val
        .get("text")
        .or_else(|| val.pointer("/clipboard/text"))
        .and_then(Value::as_str)
    {
        return Ok(text.to_string());
    }
    Ok(String::new())
}

pub(crate) fn build_alert_act_and_cli(
    action: &str,
    label: Option<&str>,
    confirm_risky: bool,
) -> Result<(Option<Value>, Vec<String>)> {
    let norm = action.trim().to_ascii_lowercase();
    let clean_label = label.map(str::trim).filter(|s| !s.is_empty());
    match norm.as_str() {
        "status" => Ok((None, vec!["alert".into(), "status".into()])),
        "dismiss" | "accept" | "tap" => {
            if norm == "tap" && clean_label.is_none() {
                return Err(IosmuxError::Config(
                    "handle_alert(\"tap\") requires a non-empty button label".into(),
                ));
            }
            let prefer = if norm == "accept" { "accept" } else { "cancel" };
            let mut payload = json!({
                "action": "handle_alert",
                "prefer": prefer,
                "confirm_risky": confirm_risky,
            });
            if let Some(lbl) = clean_label
                && let Some(obj) = payload.as_object_mut()
            {
                obj.insert("label".into(), Value::String(lbl.to_string()));
            }
            let mut subcmd = vec!["alert".into(), norm];
            if let Some(lbl) = clean_label {
                subcmd.push(lbl.to_string());
            }
            if confirm_risky {
                subcmd.push("--confirm-risky".into());
            }
            Ok((Some(payload), subcmd))
        }
        other => Err(IosmuxError::Config(format!(
            "unsupported alert action `{other}` (use status|dismiss|accept|tap)"
        ))),
    }
}

pub(crate) fn build_ax_action_payload_and_cli(
    target: &TapTarget,
    action: &str,
) -> Result<(Value, Vec<String>)> {
    let norm = action.trim().to_ascii_lowercase();
    if !matches!(
        norm.as_str(),
        "activate" | "increment" | "decrement" | "scroll_to_visible" | "show_menu" | "magic_tap"
    ) {
        return Err(IosmuxError::Config(format!(
            "unsupported ax_action `{action}` (use activate|increment|decrement|scroll_to_visible|show_menu|magic_tap)"
        )));
    }
    match target {
        TapTarget::Ref { ref_id } => {
            let trimmed = ref_id.trim();
            if trimmed.is_empty() {
                return Err(IosmuxError::Config(
                    "ax_action ref_id must not be empty".into(),
                ));
            }
            let payload = json!({
                "action": "ax_action",
                "ax_action": norm,
                "ref": trimmed,
            });
            Ok((payload, vec!["ax-action".into(), trimmed.to_string(), norm]))
        }
        TapTarget::Text { query } => {
            let trimmed = query.trim();
            if trimmed.is_empty() {
                return Err(IosmuxError::Config(
                    "ax_action text query must not be empty".into(),
                ));
            }
            let payload = if let Some(id) = trimmed.strip_prefix("id:") {
                json!({
                    "action": "ax_action",
                    "ax_action": norm,
                    "identifier": id.trim(),
                })
            } else if let Some((role, label)) = trimmed.split_once(':') {
                json!({
                    "action": "ax_action",
                    "ax_action": norm,
                    "role": role.trim(),
                    "label": label.trim(),
                })
            } else {
                json!({
                    "action": "ax_action",
                    "ax_action": norm,
                    "label": trimmed,
                })
            };
            Ok((payload, vec!["ax-action".into(), trimmed.to_string(), norm]))
        }
        TapTarget::Point { .. } => Err(IosmuxError::Config(
            "ax_action requires a Ref or Text target (not raw x,y Point coordinates)".into(),
        )),
    }
}

/// Parse `agent-iphone apps` JSON output into a list of [`InstalledApp`] entries.
pub fn parse_apps_json(raw: &str) -> Result<Vec<InstalledApp>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(IosmuxError::Parse {
            context: "agent-iphone apps".into(),
            detail: "empty output (expected JSON)".into(),
        });
    }

    let val: Value = serde_json::from_str(trimmed).map_err(|err| IosmuxError::Parse {
        context: "agent-iphone apps".into(),
        detail: format!("malformed JSON: {err}"),
    })?;

    if val.get("ok").and_then(Value::as_bool) == Some(false) {
        let msg = val
            .get("message")
            .or_else(|| val.get("error"))
            .and_then(Value::as_str)
            .unwrap_or("agent-iphone apps returned ok=false");
        return Err(IosmuxError::Parse {
            context: "agent-iphone apps".into(),
            detail: msg.to_string(),
        });
    }

    let items = val
        .as_array()
        .or_else(|| {
            val.get("apps")
                .or_else(|| val.get("applications"))
                .and_then(Value::as_array)
        })
        .ok_or_else(|| IosmuxError::Parse {
            context: "agent-iphone apps".into(),
            detail: "missing `apps` array in apps JSON".into(),
        })?;

    let mut apps = Vec::with_capacity(items.len());
    for item in items {
        let Some(bundle_id) = item
            .get("bundle_id")
            .or_else(|| item.get("bundleId"))
            .or_else(|| item.get("CFBundleIdentifier"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };

        let name = item
            .get("name")
            .or_else(|| item.get("display_name"))
            .or_else(|| item.get("CFBundleDisplayName"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        let app_type = item
            .get("app_type")
            .or_else(|| item.get("type"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| {
                if item.get("is_developer_app").and_then(Value::as_bool) == Some(true) {
                    "developer".to_string()
                } else if item.get("is_internal").and_then(Value::as_bool) == Some(true) {
                    "internal".to_string()
                } else if item.get("is_first_party").and_then(Value::as_bool) == Some(true) {
                    "system".to_string()
                } else {
                    "user".to_string()
                }
            });

        let version = item
            .get("version")
            .or_else(|| item.get("bundle_version"))
            .or_else(|| item.get("CFBundleShortVersionString"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        let bundle_path = item
            .get("bundle_path")
            .or_else(|| item.get("path"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        apps.push(InstalledApp {
            bundle_id: bundle_id.to_string(),
            name,
            app_type,
            version,
            bundle_path,
        });
    }

    Ok(apps)
}

/// Enrich `agent-iphone` control-lock errors (`CONTROL_LOCKED`, `CONTROL_BUSY`,
/// `CONTROL_LOCK_NOT_HELD`) with actionable lock-holder & strict-policy guidance.
///
/// Starting in `agent-iphone v0.4.33`, `lock_policy = "strict"` is the default, so interactive
/// commands fail with `CONTROL_LOCK_NOT_HELD` unless `iosmux` bridges the lock (`bridge_control_lock`
/// enabled, now the USB default) and a lease / `prepare()` has acquired control.
pub(crate) fn enrich_control_lock_error(
    device_id: &str,
    err: IosmuxError,
    bridge_enabled: bool,
) -> IosmuxError {
    let raw_detail = match &err {
        IosmuxError::PhaseViolation { detail, .. } => detail.as_str(),
        IosmuxError::CommandFailed { stderr, .. } => stderr.as_str(),
        _ => return err,
    };
    let upper = raw_detail.to_ascii_uppercase();
    let is_not_held = upper.contains("CONTROL_LOCK_NOT_HELD")
        || upper.contains("CONTROL LOCK IS NOT HELD")
        || upper.contains("NO CONTROL LOCK HELD");
    let is_locked = upper.contains("CONTROL_LOCKED")
        || upper.contains("CONTROL_BUSY")
        || raw_detail.contains("Control is held by");

    if is_not_held {
        let guidance = if !bridge_enabled {
            format!(
                "action: `agent-iphone >= 0.4.33` defaults to `lock_policy = \"strict\"`, but `bridge_control_lock = false` is set for `{device_id}`; remove `bridge_control_lock = false` (or set `true`) and run `iosmux lease acquire {device_id}` / `iosmux prepare {device_id}`, or inspect via `agent-iphone lock status`"
            )
        } else {
            format!(
                "action: `agent-iphone >= 0.4.33` enforces `lock_policy = \"strict\"`; run `iosmux lease acquire {device_id}` or `iosmux prepare {device_id}` before interactive commands, or inspect current lock state via `agent-iphone lock status`"
            )
        };
        return IosmuxError::PhaseViolation {
            host: device_id.to_string(),
            detail: format!("agent-iphone CONTROL_LOCK_NOT_HELD: {raw_detail} ({guidance})"),
        };
    }

    if is_locked {
        let guidance = format!(
            "action: inspect active holder with `agent-iphone lock status` and `iosmux lease list`; wait for the holder to finish, or release an orphaned lock with `agent-iphone lock release` / `iosmux lease release {device_id} --force`"
        );
        let detail = if raw_detail.contains("agent-iphone lock status") {
            raw_detail.to_string()
        } else {
            format!("{raw_detail} ({guidance})")
        };
        return IosmuxError::PhaseViolation {
            host: device_id.to_string(),
            detail,
        };
    }

    err
}

pub(crate) fn build_crashes_subcmd(process_or_bundle: Option<&str>, limit: usize) -> Vec<String> {
    let mut args = vec!["crashes".to_string()];
    if let Some(proc_name) = process_or_bundle.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("--process".to_string());
        args.push(proc_name.to_string());
    }
    args.push("--limit".to_string());
    args.push(limit.max(1).to_string());
    args
}

pub(crate) fn parse_json_or_raw(raw: &str) -> Value {
    let trimmed = raw.trim();
    serde_json::from_str::<Value>(trimmed).unwrap_or_else(|_| serde_json::json!({ "raw": trimmed }))
}

pub(crate) fn build_file_push_subcmd(local: &Path, remote: &str) -> Result<Vec<String>> {
    let local_str = local.to_string_lossy();
    if local_str.trim().is_empty() {
        return Err(IosmuxError::Config("empty local path".into()));
    }
    let remote_trimmed = remote.trim();
    if remote_trimmed.is_empty() {
        return Err(IosmuxError::Config("empty remote path".into()));
    }
    if local_str.starts_with('-') || remote_trimmed.starts_with('-') {
        Ok(vec![
            "push".to_string(),
            "--".to_string(),
            local_str.into_owned(),
            remote_trimmed.to_string(),
        ])
    } else {
        Ok(vec![
            "push".to_string(),
            local_str.into_owned(),
            remote_trimmed.to_string(),
        ])
    }
}

pub(crate) fn build_file_pull_subcmd(remote: &str, local: &Path) -> Result<Vec<String>> {
    let remote_trimmed = remote.trim();
    if remote_trimmed.is_empty() {
        return Err(IosmuxError::Config("empty remote path".into()));
    }
    let local_str = local.to_string_lossy();
    if local_str.trim().is_empty() {
        return Err(IosmuxError::Config("empty local path".into()));
    }
    if remote_trimmed.starts_with('-') || local_str.starts_with('-') {
        Ok(vec![
            "pull".to_string(),
            "--overwrite".to_string(),
            "--".to_string(),
            remote_trimmed.to_string(),
            local_str.into_owned(),
        ])
    } else {
        Ok(vec![
            "pull".to_string(),
            remote_trimmed.to_string(),
            local_str.into_owned(),
            "--overwrite".to_string(),
        ])
    }
}

pub(crate) fn build_record_subcmd(action: &RecordAction) -> Vec<String> {
    match action {
        RecordAction::Start { out_path, max_secs } => {
            let mut args = vec![
                "record".to_string(),
                "start".to_string(),
                "--output".to_string(),
                out_path.to_string_lossy().into_owned(),
            ];
            if let Some(secs) = max_secs {
                args.push("--max-seconds".to_string());
                args.push(secs.to_string());
            }
            args
        }
        RecordAction::Stop => vec!["record".to_string(), "stop".to_string()],
        RecordAction::Status => vec!["record".to_string(), "status".to_string()],
        RecordAction::Clip { out_path, seconds } => vec![
            "record".to_string(),
            "clip".to_string(),
            "--output".to_string(),
            out_path.to_string_lossy().into_owned(),
            "--max-seconds".to_string(),
            (*seconds).max(1).to_string(),
        ],
    }
}

pub(crate) fn build_drag_subcmd(
    x1: f32,
    y1: f32,
    x2: f32,
    y2: f32,
    duration_ms: u64,
) -> Vec<String> {
    let duration_secs = (duration_ms.max(50) as f64) / 1000.0;
    vec![
        "swipe".to_string(),
        "--x".to_string(),
        format!("{x1:.1}"),
        "--y".to_string(),
        format!("{y1:.1}"),
        "--x2".to_string(),
        format!("{x2:.1}"),
        "--y2".to_string(),
        format!("{y2:.1}"),
        "--coord-space".to_string(),
        "point".to_string(),
        "--duration".to_string(),
        format!("{duration_secs:.2}"),
    ]
}

pub(crate) fn format_syslog_output(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        if let Some(arr) = val
            .get("entries")
            .or_else(|| val.get("lines"))
            .or_else(|| val.get("logs"))
            .and_then(Value::as_array)
        {
            let formatted: Vec<String> = arr
                .iter()
                .map(|entry| {
                    if let Some(s) = entry.as_str() {
                        return s.to_string();
                    }
                    let ts = entry.get("timestamp").and_then(Value::as_str).unwrap_or("");
                    let proc_name = entry
                        .get("process")
                        .or_else(|| entry.get("subsystem"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let level = entry.get("level").and_then(Value::as_str).unwrap_or("");
                    let msg = entry
                        .get("message")
                        .or_else(|| entry.get("line"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if !msg.is_empty() {
                        let mut parts = Vec::new();
                        if !ts.is_empty() {
                            parts.push(ts.to_string());
                        }
                        if !proc_name.is_empty() {
                            parts.push(proc_name.to_string());
                        }
                        if !level.is_empty() {
                            parts.push(format!("[{level}]"));
                        }
                        parts.push(msg.to_string());
                        parts.join(" ")
                    } else {
                        entry.to_string()
                    }
                })
                .collect();
            return formatted.join("\n");
        }
        if let Some(text) = val
            .get("output")
            .or_else(|| val.get("text"))
            .and_then(Value::as_str)
        {
            return text.to_string();
        }
    }
    trimmed.to_string()
}

pub(crate) fn is_tailnet_ip(host: &str) -> bool {
    let trimmed = host.trim();
    if let Ok(v4) = trimmed.parse::<std::net::Ipv4Addr>() {
        let [a, b, _, _] = v4.octets();
        return a == 100 && (64..=127).contains(&b);
    }
    trimmed.to_ascii_lowercase().starts_with("fd7a:115c:a1e0:")
}

pub(crate) fn map_condition_to_dvt_profile(cond: iosmux_core::DeviceCondition) -> &'static str {
    use iosmux_core::DeviceCondition;
    match cond {
        DeviceCondition::Network3G => "SlowNetwork3G",
        DeviceCondition::NetworkLte => "SlowNetworkLTE",
        DeviceCondition::NetworkVeryBad => "SlowNetworkVeryBadNetwork",
        DeviceCondition::NetworkLoss100 => "SlowNetwork100PercentLoss",
        DeviceCondition::NetworkWifi => "SlowNetworkWiFi",
        DeviceCondition::ThermalFair => "ThermalFair",
        DeviceCondition::ThermalSerious => "ThermalSerious",
        DeviceCondition::ThermalCritical => "ThermalCritical",
        DeviceCondition::LowPowerOn => "LowPowerModeOn",
        DeviceCondition::LowPowerOff => "LowPowerModeOff",
        DeviceCondition::Reset => "clear",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GoIosDeviceEntry {
    pub(crate) udid: String,
    pub(crate) device_name: Option<String>,
    pub(crate) product_type: Option<String>,
    pub(crate) ios_version: Option<String>,
}

pub(crate) fn parse_go_ios_device_list(
    raw: &str,
    target_udid: Option<&str>,
) -> Option<GoIosDeviceEntry> {
    let v: Value = serde_json::from_str(raw.trim()).ok()?;
    let list = v.get("deviceList").and_then(Value::as_array)?;
    let target = target_udid.map(str::trim).filter(|s| !s.is_empty());
    for entry in list {
        let udid = entry
            .get("Udid")
            .or_else(|| entry.get("udid"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        if let Some(t) = target
            && !udid.eq_ignore_ascii_case(t)
        {
            continue;
        }
        return Some(GoIosDeviceEntry {
            udid: udid.to_string(),
            device_name: entry
                .get("DeviceName")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            product_type: entry
                .get("ProductType")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            ios_version: entry
                .get("ProductVersion")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
        });
    }
    None
}

pub(crate) fn build_go_ios_location_args(
    udid: Option<&str>,
    spec: &LocationSpec,
) -> Option<Vec<String>> {
    let mut args = vec!["setlocation".to_string()];
    if let Some(u) = udid.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("--udid".into());
        args.push(u.to_string());
    }
    match spec {
        LocationSpec::Point { lat, lon } => {
            args.push(lat.to_string());
            args.push(lon.to_string());
            Some(args)
        }
        LocationSpec::Clear => {
            args.push("reset".into());
            Some(args)
        }
        LocationSpec::Scenario { .. } | LocationSpec::Route { .. } => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::test_driver;
    use std::path::PathBuf;

    #[test]
    fn parse_status_rsd_capabilities_extracts_device_and_zero_wda_services() {
        let sample = r#"{
            "ok": true,
            "connected": true,
            "device_name": "Test iPhone 16 Pro",
            "product_type": "iPhone17,1",
            "ios_version": "27.3",
            "transport": "wifi",
            "udid": "00008140-0000000000000001",
            "locked": false,
            "ddi_mounted": true,
            "point_width": 393,
            "point_height": 852,
            "rsd_services": [
                "com.apple.coredevice.deviceinfo",
                "com.apple.coredevice.displayservice",
                "com.apple.coredevice.hid.universalhidservice",
                "com.apple.accessibility.axAuditDaemon.remoteAXService",
                "com.apple.coredevice.pasteboardservice"
            ]
        }"#;

        let caps = parse_status_rsd_capabilities(sample).expect("valid status JSON");
        assert!(caps.connected);
        assert_eq!(caps.product_type.as_deref(), Some("iPhone17,1"));
        assert_eq!(caps.ios_version.as_deref(), Some("27.3"));
        assert_eq!(caps.transport.as_deref(), Some("wifi"));
        assert_eq!(caps.locked, Some(false));
        assert_eq!(caps.ddi_mounted, Some(true));
        assert!(caps.has_displayservice);
        assert!(caps.has_universalhid);
        assert!(caps.has_remote_ax);
        assert!(caps.has_pasteboardservice);
        assert!(caps.is_zero_wda_ready());
        assert_eq!(
            caps.zero_wda_service_names(),
            vec![
                "displayservice",
                "universalhid",
                "remoteAXService",
                "pasteboardservice"
            ]
        );
        assert_eq!(caps.detected_services.len(), 4);

        let (mode, diag) = zero_wda_diagnostic(true, &caps);
        assert_eq!(mode, "zero_wda_ios27");
        assert!(diag.contains("active"));

        let (mode_disabled, _) = zero_wda_diagnostic(false, &caps);
        assert_eq!(mode_disabled, "wda");

        let partial = StatusRsdCapabilities {
            has_displayservice: true,
            ..Default::default()
        };
        let (mode_fallback, diag_fallback) = zero_wda_diagnostic(true, &partial);
        assert_eq!(mode_fallback, "wda_fallback");
        assert!(diag_fallback.contains("incomplete"));

        let err_payload = r#"{"ok":false,"error":"PROTOCOL_ERROR","message":"No route to host"}"#;
        assert!(parse_status_rsd_capabilities(err_payload).is_none());
    }

    #[test]
    fn configured_udid_missing_does_not_fall_back_to_another_device() {
        let attached = vec![
            serde_json::json!({"udid": "AAA-1111", "connection_type": "usb"}),
            serde_json::json!({"udid": "BBB-2222", "connection_type": "wifi"}),
        ];

        // Configured UDID missing MUST NOT silently fall back to AAA-1111.
        let sel = select_device_from_list(Some(&attached), Some("CCC-9999"));
        assert_eq!(
            sel,
            DeviceSelection::ConfiguredMissing {
                configured_udid: "CCC-9999".to_string(),
                attached_udids: vec!["AAA-1111".to_string(), "BBB-2222".to_string()],
            }
        );

        // Configured UDID missing when no devices are attached.
        let empty: Vec<Value> = vec![];
        let sel_empty = select_device_from_list(Some(&empty), Some("CCC-9999"));
        assert_eq!(
            sel_empty,
            DeviceSelection::ConfiguredMissing {
                configured_udid: "CCC-9999".to_string(),
                attached_udids: vec![],
            }
        );

        // Matching configured UDID (case-insensitive) selects the exact device.
        let sel_match = select_device_from_list(Some(&attached), Some("bbb-2222"));
        assert_eq!(sel_match, DeviceSelection::Matched(&attached[1]));

        // Unconfigured UDID falls back to the first attached device or NoneAttached.
        assert_eq!(
            select_device_from_list(Some(&attached), None),
            DeviceSelection::Matched(&attached[0])
        );
        assert_eq!(
            select_device_from_list(Some(&empty), None),
            DeviceSelection::NoneAttached
        );
    }

    #[test]
    fn unique_screenshot_filename_is_collision_free_and_well_formatted() {
        let a = unique_screenshot_filename();
        let b = unique_screenshot_filename();
        assert_ne!(a, b);
        assert!(a.starts_with(&format!("iosmux-{}-", std::process::id())));
        assert!(a.ends_with(".png"));
    }

    #[test]
    fn full_platform_command_builders_emit_verified_agent_iphone_flags() {
        let drv = test_driver(Some("00008140-0000000000000001"));

        // set_location
        let loc_pt = build_location_subcmd(
            "usb-iphone",
            &LocationSpec::Point {
                lat: 37.3349,
                lon: -122.009,
            },
        )
        .unwrap();
        assert_eq!(
            drv.build_cli_args_owned(true, None, &loc_pt),
            vec![
                "--allow-control",
                "--udid",
                "00008140-0000000000000001",
                "env-sim",
                "location",
                "--lat",
                "37.3349",
                "--lon",
                "-122.009",
            ]
        );
        let loc_clear = build_location_subcmd("usb-iphone", &LocationSpec::Clear).unwrap();
        assert_eq!(
            drv.build_cli_args_owned(true, None, &loc_clear),
            vec![
                "--allow-control",
                "--udid",
                "00008140-0000000000000001",
                "env-sim",
                "location",
                "--clear",
            ]
        );
        assert!(matches!(
            build_location_subcmd(
                "usb-iphone",
                &LocationSpec::Scenario {
                    name: "City Run".into()
                }
            ),
            Err(IosmuxError::Unsupported { .. })
        ));
        assert!(matches!(
            build_location_subcmd(
                "usb-iphone",
                &LocationSpec::Route {
                    waypoints: vec![(37.0, -122.0)],
                    speed_mps: None,
                    interval_secs: None,
                }
            ),
            Err(IosmuxError::Unsupported { .. })
        ));

        // set_orientation
        assert_eq!(
            drv.build_cli_args_owned(
                true,
                None,
                &build_orientation_subcmd("usb-iphone", DeviceOrientation::LandscapeLeft).unwrap()
            ),
            vec![
                "--allow-control",
                "--udid",
                "00008140-0000000000000001",
                "rotate",
                "left",
            ]
        );
        assert_eq!(
            build_orientation_subcmd("usb-iphone", DeviceOrientation::LandscapeRight).unwrap(),
            vec!["rotate", "right"]
        );
        assert!(matches!(
            build_orientation_subcmd("usb-iphone", DeviceOrientation::Portrait),
            Err(IosmuxError::Unsupported { .. })
        ));
        assert!(matches!(
            build_orientation_subcmd("usb-iphone", DeviceOrientation::PortraitUpsideDown),
            Err(IosmuxError::Unsupported { .. })
        ));

        // hardware_action
        assert_eq!(
            build_hardware_action_subcmd("usb-iphone", HardwareAction::Lock).unwrap(),
            vec!["button", "lock"]
        );
        assert_eq!(
            build_hardware_action_subcmd("usb-iphone", HardwareAction::Side).unwrap(),
            vec!["button", "lock"]
        );
        assert_eq!(
            build_hardware_action_subcmd("usb-iphone", HardwareAction::VolumeUp).unwrap(),
            vec!["button", "volume_up"]
        );
        assert_eq!(
            build_hardware_action_subcmd("usb-iphone", HardwareAction::VolumeDown).unwrap(),
            vec!["button", "volume_down"]
        );
        assert_eq!(
            build_hardware_action_subcmd("usb-iphone", HardwareAction::Mute).unwrap(),
            vec!["button", "mute"]
        );
        assert_eq!(
            build_hardware_action_subcmd("usb-iphone", HardwareAction::Siri).unwrap(),
            vec!["button", "siri"]
        );
        assert!(matches!(
            build_hardware_action_subcmd("usb-iphone", HardwareAction::Shake),
            Err(IosmuxError::Unsupported { .. })
        ));
        assert!(matches!(
            build_hardware_action_subcmd("usb-iphone", HardwareAction::MemoryWarning),
            Err(IosmuxError::Unsupported { .. })
        ));

        // crashes (read-only)
        assert_eq!(
            drv.build_cli_args_owned(false, None, &build_crashes_subcmd(Some("MyApp"), 10)),
            vec![
                "--udid",
                "00008140-0000000000000001",
                "crashes",
                "--process",
                "MyApp",
                "--limit",
                "10",
            ]
        );
        assert_eq!(
            build_crashes_subcmd(None, 0),
            vec!["crashes", "--limit", "1"]
        );

        // file_push & file_pull
        let push_cmd = build_file_push_subcmd(Path::new("/tmp/a.txt"), "remote/a.txt").unwrap();
        assert_eq!(
            drv.build_cli_args_owned(true, None, &push_cmd),
            vec![
                "--allow-control",
                "--udid",
                "00008140-0000000000000001",
                "push",
                "/tmp/a.txt",
                "remote/a.txt",
            ]
        );
        let pull_cmd = build_file_pull_subcmd("remote/a.txt", Path::new("/tmp/out.txt")).unwrap();
        assert_eq!(
            drv.build_cli_args_owned(false, None, &pull_cmd),
            vec![
                "--udid",
                "00008140-0000000000000001",
                "pull",
                "remote/a.txt",
                "/tmp/out.txt",
                "--overwrite",
            ]
        );
        assert!(matches!(
            build_file_push_subcmd(Path::new(""), "remote.txt"),
            Err(IosmuxError::Config(_))
        ));
        assert!(matches!(
            build_file_pull_subcmd("   ", Path::new("/tmp/out.txt")),
            Err(IosmuxError::Config(_))
        ));

        // record_video
        assert_eq!(
            drv.build_cli_args_owned(
                true,
                None,
                &build_record_subcmd(&RecordAction::Start {
                    out_path: PathBuf::from("/tmp/rec.mp4"),
                    max_secs: Some(30),
                })
            ),
            vec![
                "--allow-control",
                "--udid",
                "00008140-0000000000000001",
                "record",
                "start",
                "--output",
                "/tmp/rec.mp4",
                "--max-seconds",
                "30",
            ]
        );
        assert_eq!(
            build_record_subcmd(&RecordAction::Start {
                out_path: PathBuf::from("/tmp/rec.mp4"),
                max_secs: None,
            }),
            vec!["record", "start", "--output", "/tmp/rec.mp4"]
        );
        assert_eq!(
            build_record_subcmd(&RecordAction::Stop),
            vec!["record", "stop"]
        );
        assert_eq!(
            build_record_subcmd(&RecordAction::Status),
            vec!["record", "status"]
        );
        assert_eq!(
            build_record_subcmd(&RecordAction::Clip {
                out_path: PathBuf::from("/tmp/clip.mp4"),
                seconds: 5,
            }),
            vec![
                "record",
                "clip",
                "--output",
                "/tmp/clip.mp4",
                "--max-seconds",
                "5",
            ]
        );

        // drag -> swipe --x --y --x2 --y2 --coord-space point --duration
        assert_eq!(
            drv.build_cli_args_owned(
                true,
                None,
                &build_drag_subcmd(50.0, 400.5, 310.25, 120.0, 600)
            ),
            vec![
                "--allow-control",
                "--udid",
                "00008140-0000000000000001",
                "swipe",
                "--x",
                "50.0",
                "--y",
                "400.5",
                "--x2",
                "310.2",
                "--y2",
                "120.0",
                "--coord-space",
                "point",
                "--duration",
                "0.60",
            ]
        );
    }

    #[test]
    fn parse_apps_json_handles_agent_iphone_payload_and_errors() {
        let sample = r#"{
            "ok": true,
            "count": 3,
            "apps": [
                {
                    "bundle_id": "com.apple.Preferences",
                    "name": "Settings",
                    "version": "1.0",
                    "is_first_party": true,
                    "is_removable": false
                },
                {
                    "bundle_id": "com.example.DevApp",
                    "name": "DevApp",
                    "bundle_version": "42",
                    "is_developer_app": true,
                    "bundle_path": "/var/containers/Bundle/Application/UUID/DevApp.app"
                },
                {
                    "bundle_id": "com.example.StoreApp",
                    "name": "StoreApp",
                    "version": "2.3.4",
                    "is_removable": true
                }
            ]
        }"#;

        let apps = parse_apps_json(sample).expect("valid apps JSON");
        assert_eq!(apps.len(), 3);

        assert_eq!(apps[0].bundle_id, "com.apple.Preferences");
        assert_eq!(apps[0].name, "Settings");
        assert_eq!(apps[0].app_type, "system");
        assert_eq!(apps[0].version.as_deref(), Some("1.0"));
        assert_eq!(apps[0].bundle_path, None);

        assert_eq!(apps[1].bundle_id, "com.example.DevApp");
        assert_eq!(apps[1].name, "DevApp");
        assert_eq!(apps[1].app_type, "developer");
        assert_eq!(apps[1].version.as_deref(), Some("42"));
        assert_eq!(
            apps[1].bundle_path.as_deref(),
            Some("/var/containers/Bundle/Application/UUID/DevApp.app")
        );

        assert_eq!(apps[2].bundle_id, "com.example.StoreApp");
        assert_eq!(apps[2].app_type, "user");
        assert_eq!(apps[2].version.as_deref(), Some("2.3.4"));

        // Bare array with explicit app_type also parses cleanly.
        let bare = r#"[{"bundleId":"com.example.Bare","display_name":"Bare","app_type":"custom"}]"#;
        let bare_apps = parse_apps_json(bare).expect("bare array JSON");
        assert_eq!(bare_apps.len(), 1);
        assert_eq!(bare_apps[0].bundle_id, "com.example.Bare");
        assert_eq!(bare_apps[0].name, "Bare");
        assert_eq!(bare_apps[0].app_type, "custom");

        // Error cases.
        assert!(matches!(
            parse_apps_json(""),
            Err(IosmuxError::Parse { .. })
        ));
        assert!(matches!(
            parse_apps_json("not json"),
            Err(IosmuxError::Parse { .. })
        ));
        assert!(matches!(
            parse_apps_json(r#"{"ok":false,"error":"NO_DEVICE"}"#),
            Err(IosmuxError::Parse { .. })
        ));
        assert!(matches!(
            parse_apps_json(r#"{"ok":true}"#),
            Err(IosmuxError::Parse { .. })
        ));
    }

    #[test]
    fn parse_json_or_raw_falls_back_to_raw_object() {
        assert_eq!(
            parse_json_or_raw(r#"{"ok":true,"count":2}"#),
            serde_json::json!({"ok": true, "count": 2})
        );
        assert_eq!(
            parse_json_or_raw("plain crash output\n"),
            serde_json::json!({"raw": "plain crash output"})
        );
    }

    #[test]
    fn parity_payload_and_subcmd_builders_match_agent_iphone_schema() {
        let lp = build_long_press_act_json(120.0, 240.0, 850);
        assert_eq!(lp["action"], "long_press");
        assert_eq!(lp["x"], 120.0);
        assert_eq!(lp["y"], 240.0);
        assert_eq!(lp["coord_space"], "point");
        assert_eq!(lp["hold"], 0.85);

        let lp_min = build_long_press_act_json(10.0, 20.0, 10);
        assert_eq!(lp_min["hold"], 0.1);

        let pinch = build_pinch_act_json(200.0, 400.0, 50.0, 125.0, 350);
        assert_eq!(pinch["action"], "pinch");
        assert_eq!(pinch["x"], 200.0);
        assert_eq!(pinch["y"], 400.0);
        assert_eq!(pinch["scale"], 2.5);
        assert_eq!(pinch["duration"], 0.35);

        let fill = build_fill_act_json(50.0, 80.0, "hello world");
        assert_eq!(fill["action"], "fill");
        assert_eq!(fill["text"], "hello world");
        assert_eq!(fill["clear"], true);

        assert_eq!(
            build_key_combo_spec(&["Cmd".into(), " Shift ".into(), "A".into()]).unwrap(),
            "cmd+shift+a"
        );
        assert!(build_key_combo_spec(&["  ".into()]).is_err());

        assert_eq!(
            build_edge_swipe_subcmd(EdgeSwipeKind::BackEdge, 393.0, 852.0),
            vec!["swipe", "back"]
        );
        assert_eq!(
            build_edge_swipe_subcmd(EdgeSwipeKind::HomeIndicator, 393.0, 852.0),
            vec!["swipe", "home_bar"]
        );
        let cc = build_edge_swipe_subcmd(EdgeSwipeKind::ControlCenter, 393.0, 852.0);
        assert_eq!(cc[0], "swipe");
        assert!(cc.contains(&"12.0".to_string()));
        let nc = build_edge_swipe_subcmd(EdgeSwipeKind::NotificationCenter, 393.0, 852.0);
        assert_eq!(nc[0], "swipe");
        assert!(nc.contains(&"196.5".to_string()));

        assert_eq!(
            build_uninstall_subcmd("com.example.App"),
            vec!["app", "uninstall", "com.example.App", "--confirm-risky"]
        );

        assert_eq!(
            build_hardware_action_subcmd("usb-iphone", HardwareAction::ActionButton).unwrap(),
            vec!["button", "action"]
        );

        assert_eq!(
            build_network_ctl_subcmd(
                "usb-iphone",
                &NetworkAction::Capture {
                    bundle_id: "com.example.App".into(),
                    enable: true,
                    relaunch: false,
                }
            )
            .unwrap(),
            (
                true,
                vec!["traffic".into(), "--mitm".into(), "start".into()]
            )
        );
        assert_eq!(
            build_network_ctl_subcmd(
                "usb-iphone",
                &NetworkAction::Capture {
                    bundle_id: "com.example.App".into(),
                    enable: false,
                    relaunch: false,
                }
            )
            .unwrap(),
            (true, vec!["traffic".into(), "--mitm".into(), "stop".into()])
        );
        assert_eq!(
            build_network_ctl_subcmd(
                "usb-iphone",
                &NetworkAction::Log {
                    bundle_id: None,
                    filter: None,
                }
            )
            .unwrap(),
            (
                false,
                vec!["traffic".into(), "--mitm".into(), "exchanges".into()]
            )
        );
        assert_eq!(
            build_network_ctl_subcmd("usb-iphone", &NetworkAction::Clear).unwrap(),
            (
                true,
                vec![
                    "traffic".into(),
                    "--mitm".into(),
                    "exchanges".into(),
                    "--mitm-clear".into()
                ]
            )
        );
        assert!(matches!(
            build_network_ctl_subcmd(
                "usb-iphone",
                &NetworkAction::MockAdd {
                    url: "*".into(),
                    status: Some(200),
                    body: None,
                    body_file: None,
                    latency_ms: None,
                    fail: None,
                }
            ),
            Err(IosmuxError::Unsupported { .. })
        ));
    }

    #[test]
    fn go_ios_fallback_parsers_and_location_args() {
        let sample = r#"{"deviceList":[{"Udid":"00008140-0000000000000001","DeviceName":"iPhone 16","ProductVersion":"27.2.1","ProductType":"iPhone17,3"}]}"#;
        let parsed = parse_go_ios_device_list(sample, Some("00008140-0000000000000001")).unwrap();
        assert_eq!(parsed.udid, "00008140-0000000000000001");
        assert_eq!(parsed.product_type.as_deref(), Some("iPhone17,3"));
        assert_eq!(parsed.ios_version.as_deref(), Some("27.2.1"));

        let args = build_go_ios_location_args(
            Some("00008140-0000000000000001"),
            &LocationSpec::Point {
                lat: 37.5665,
                lon: 126.978,
            },
        )
        .unwrap();
        assert_eq!(
            args,
            vec![
                "setlocation",
                "--udid",
                "00008140-0000000000000001",
                "37.5665",
                "126.978"
            ]
        );
        let reset = build_go_ios_location_args(None, &LocationSpec::Clear).unwrap();
        assert_eq!(reset, vec!["setlocation", "reset"]);
    }

    #[test]
    fn clipboard_alert_and_ax_action_builders_validate_inputs() {
        assert_eq!(
            parse_clipboard_get_value(&json!({"ok": true, "text": "hello iOS"})).unwrap(),
            "hello iOS"
        );
        assert_eq!(
            parse_clipboard_get_value(&json!({"ok": true, "text": null, "empty": true})).unwrap(),
            ""
        );
        assert!(parse_clipboard_get_value(&json!({"ok": false, "message": "denied"})).is_err());

        let (st_payload, st_cli) = build_alert_act_and_cli("status", None, false).unwrap();
        assert!(st_payload.is_none());
        assert_eq!(st_cli, vec!["alert", "status"]);

        let (ac_payload, ac_cli) = build_alert_act_and_cli("accept", Some("Allow"), true).unwrap();
        let ac_val = ac_payload.unwrap();
        assert_eq!(ac_val["action"], "handle_alert");
        assert_eq!(ac_val["prefer"], "accept");
        assert_eq!(ac_val["label"], "Allow");
        assert_eq!(ac_val["confirm_risky"], true);
        assert_eq!(ac_cli, vec!["alert", "accept", "Allow", "--confirm-risky"]);

        assert!(build_alert_act_and_cli("tap", None, false).is_err());
        assert!(build_alert_act_and_cli("bogus", None, false).is_err());

        let (ax_ref_payload, ax_ref_cli) = build_ax_action_payload_and_cli(
            &TapTarget::Ref {
                ref_id: "@e7".into(),
            },
            "increment",
        )
        .unwrap();
        assert_eq!(ax_ref_payload["action"], "ax_action");
        assert_eq!(ax_ref_payload["ax_action"], "increment");
        assert_eq!(ax_ref_payload["ref"], "@e7");
        assert_eq!(ax_ref_cli, vec!["ax-action", "@e7", "increment"]);

        let (ax_id_payload, _) = build_ax_action_payload_and_cli(
            &TapTarget::Text {
                query: "id:volumeSlider".into(),
            },
            "decrement",
        )
        .unwrap();
        assert_eq!(ax_id_payload["identifier"], "volumeSlider");
        assert!(
            build_ax_action_payload_and_cli(&TapTarget::Point { x: 10.0, y: 20.0 }, "activate")
                .is_err()
        );
        assert!(
            build_ax_action_payload_and_cli(
                &TapTarget::Ref {
                    ref_id: "@e1".into()
                },
                "invalid_op"
            )
            .is_err()
        );
    }

    #[test]
    fn enriches_control_lock_not_held_and_control_locked_errors_with_guidance() {
        let raw_not_held = IosmuxError::CommandFailed {
            cmd: "agent-iphone tap".into(),
            stderr: r#"{"ok":false,"error":"CONTROL_LOCK_NOT_HELD","message":"Control lock required under strict policy"}"#.into(),
        };
        let upgraded = enrich_control_lock_error("usb-iphone", raw_not_held, false);
        match upgraded {
            IosmuxError::PhaseViolation { host, detail } => {
                assert_eq!(host, "usb-iphone");
                assert!(detail.contains("CONTROL_LOCK_NOT_HELD"));
                assert!(detail.contains("bridge_control_lock = false"));
                assert!(detail.contains("agent-iphone lock status"));
            }
            other => panic!("expected PhaseViolation, got {other:?}"),
        }

        let raw_not_held_bridged = IosmuxError::CommandFailed {
            cmd: "agent-iphone tap".into(),
            stderr: "[CONTROL_LOCK_NOT_HELD] strict lock policy active".into(),
        };
        let upgraded_bridged = enrich_control_lock_error("usb-iphone", raw_not_held_bridged, true);
        match upgraded_bridged {
            IosmuxError::PhaseViolation { host, detail } => {
                assert_eq!(host, "usb-iphone");
                assert!(detail.contains("iosmux lease acquire usb-iphone"));
                assert!(!detail.contains("bridge_control_lock = false"));
            }
            other => panic!("expected PhaseViolation, got {other:?}"),
        }

        let raw_locked = IosmuxError::PhaseViolation {
            host: "usb-iphone".into(),
            detail: "agent-iphone CONTROL_LOCKED (external control_lock lease conflict): Control is held by claude-agent".into(),
        };
        let enriched = enrich_control_lock_error("usb-iphone", raw_locked, true);
        match enriched {
            IosmuxError::PhaseViolation { host, detail } => {
                assert_eq!(host, "usb-iphone");
                assert!(detail.contains("Control is held by claude-agent"));
                assert!(detail.contains("agent-iphone lock status"));
                assert!(detail.contains("iosmux lease list"));
            }
            other => panic!("expected PhaseViolation, got {other:?}"),
        }
    }
}
