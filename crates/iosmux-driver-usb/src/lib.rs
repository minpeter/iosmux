use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use chrono::Utc;
use iosmux_core::{
    AppArtifact, Appearance, AxNode, AxSnapshot, AxSource, DeviceConfig, DeviceKind,
    DeviceOrientation, DriverCapabilities, EdgeSwipeKind, FrameMeta, HardwareAction, HealthReport,
    HealthStatus, InstalledApp, IosDriver, IosmuxError, KeyAction, LocationSpec, NetworkAction,
    RecordAction, RecoverResult, RectF32, Result, RgbFrame, ScrollDir, SettleResult, TapTarget,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

/// Minimum consecutive low-byte HEVC P-frames (or identical AX `rev` polls) required
/// before declaring a live screen visually settled (`iospilot` heuristic).
pub const MIN_SETTLED_FRAMES: usize = 3;

/// Default maximum foreground AX elements requested from `agent-iphone ax --max-elements`.
const DEFAULT_AX_MAX_ELEMENTS: &str = "250";

/// Bottom viewport height (pt) where iOS 27 Liquid Glass floating tab/search/tool bars sit.
const LIQUID_GLASS_BAR_ZONE_PT: f32 = 90.0;

/// Bottom viewport band (pt) occluded by iOS 27 Liquid Glass floating chrome.
const LIQUID_GLASS_OCCLUSION_BAND_PT: f32 = 40.0;

/// Default port for `agent-iphone serve-mirror`.
const DEFAULT_MIRROR_PORT: u16 = 8765;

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
enum DeviceSelection<'a> {
    Matched(&'a Value),
    ConfiguredMissing {
        configured_udid: String,
        attached_udids: Vec<String>,
    },
    NoneAttached,
}

fn select_device_from_list<'a>(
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

fn zero_wda_diagnostic(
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

fn unique_capture_filename(ext: &str) -> String {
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

fn unique_screenshot_filename() -> String {
    unique_capture_filename("png")
}

fn is_interactive_role(role: &str) -> bool {
    matches!(
        role.to_ascii_lowercase().as_str(),
        "button"
            | "link"
            | "textfield"
            | "text_field"
            | "securetextfield"
            | "secure_text_field"
            | "searchfield"
            | "search_field"
            | "switch"
            | "toggle"
            | "checkbox"
            | "tab"
            | "tabbaritem"
            | "tab_bar_item"
            | "cell"
            | "menuitem"
            | "menu_item"
            | "slider"
            | "stepper"
            | "segmentedcontrol"
            | "segmented_control"
            | "picker"
            | "pickerwheel"
            | "keyboardkey"
            | "key"
    )
}

fn has_interactive_trait(item: &Value) -> bool {
    item.get("traits")
        .and_then(Value::as_array)
        .map(|traits| {
            traits.iter().filter_map(Value::as_str).any(|t| {
                matches!(
                    t.to_ascii_lowercase().as_str(),
                    "button" | "link" | "adjustable" | "search_field" | "keyboard_key"
                )
            })
        })
        .unwrap_or(false)
}

fn json_value_to_string(v: &Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn parse_activation_point(item: &Value) -> Option<(f32, f32)> {
    let ap = item
        .get("activation_point")
        .or_else(|| item.get("accessibilityActivationPoint"))?;
    if let (Some(x), Some(y)) = (
        ap.get("x").and_then(Value::as_f64),
        ap.get("y").and_then(Value::as_f64),
    ) {
        return Some((x as f32, y as f32));
    }
    if let Some(arr) = ap.as_array()
        && arr.len() >= 2
        && let (Some(x), Some(y)) = (arr[0].as_f64(), arr[1].as_f64())
    {
        return Some((x as f32, y as f32));
    }
    None
}

fn is_floating_bottom_bar_role(role: &str) -> bool {
    let r = role.to_ascii_lowercase();
    r.contains("tabbar")
        || r.contains("tab_bar")
        || r.contains("toolbar")
        || r.contains("tool_bar")
        || r.contains("searchbar")
        || r.contains("search_bar")
        || r.contains("floatingbar")
        || r.contains("floating_bar")
}

fn is_chrome_or_container_role(role: &str) -> bool {
    let r = role.to_ascii_lowercase();
    is_floating_bottom_bar_role(&r)
        || matches!(
            r.as_str(),
            "application"
                | "window"
                | "scrollview"
                | "scroll_view"
                | "table"
                | "collectionview"
                | "collection_view"
                | "group"
                | "statusbar"
                | "status_bar"
                | "navigationbar"
                | "navigation_bar"
                | "tab"
                | "tabbaritem"
                | "tab_bar_item"
                | "searchfield"
                | "search_field"
        )
}

/// Apply the iOS 27 Liquid Glass bottom floating-bar occlusion heuristic (`iospilot` pattern).
///
/// When a floating bottom tab bar, toolbar, or search bar sits in the bottom 90pt of the
/// viewport, underlying content nodes that horizontally overlap the floating bar and either
/// intersect the bar's rect or have their tap point inside the bottom 40pt floating-bar band
/// are tagged `occluded = true` with `under = Some("liquid_glass:...")`. Explicit occlusion
/// already present on a node is preserved untouched.
fn apply_liquid_glass_occlusion(nodes: &mut [AxNode], point_height: f32) {
    if point_height <= 0.0 || nodes.is_empty() {
        return;
    }
    let bar_zone_top = (point_height - LIQUID_GLASS_BAR_ZONE_PT).max(0.0);
    let band_top = (point_height - LIQUID_GLASS_OCCLUSION_BAND_PT).max(0.0);

    let floating_bars: Vec<(usize, RectF32, String)> = nodes
        .iter()
        .enumerate()
        .filter_map(|(idx, n)| {
            let f = n.frame;
            if !is_floating_bottom_bar_role(&n.role) {
                return None;
            }
            if f.w <= 0.0 || f.h <= 0.0 || f.h > 100.0 || f.y < bar_zone_top {
                return None;
            }
            let desc = if n.label.trim().is_empty() {
                format!("liquid_glass:{}", n.role)
            } else {
                format!("liquid_glass:{}({})", n.role, n.label.trim())
            };
            Some((idx, f, desc))
        })
        .collect();

    if floating_bars.is_empty() {
        return;
    }

    for (idx, node) in nodes.iter_mut().enumerate() {
        if node.occluded || is_chrome_or_container_role(&node.role) {
            continue;
        }
        let nf = node.frame;
        if nf.w <= 0.0 || nf.h <= 0.0 || nf.h >= point_height * 0.5 {
            continue;
        }
        let (_, cy) = node.tap_point();
        let node_right = nf.x + nf.w;
        let node_bottom = nf.y + nf.h;

        for (bar_idx, bf, desc) in &floating_bars {
            if idx == *bar_idx {
                continue;
            }
            let bar_right = bf.x + bf.w;
            let bar_bottom = bf.y + bf.h;
            let horiz_overlap = nf.x < bar_right && node_right > bf.x;
            if !horiz_overlap {
                continue;
            }
            let overlaps_bar = node_bottom > bf.y && nf.y < bar_bottom;
            let in_bottom_40pt = cy >= band_top;
            if overlaps_bar || in_bottom_40pt {
                node.occluded = true;
                node.under = Some(desc.clone());
                break;
            }
        }
    }
}

/// Parse `agent-iphone ax` (or `agent-iphone read`) JSON output into a finalized [`AxSnapshot`].
///
/// Fails with [`IosmuxError::Parse`] when `raw` is not valid JSON or represents an error payload.
/// Screen logical dimensions are resolved in order:
/// 1. Top-level `point_width`/`width` & `point_height`/`height` (or `/geometry/*`, `/viewport/*`)
/// 2. Frame dimensions of the foreground `application` root element if non-zero
/// 3. Caller-supplied `(default_w, default_h)`
pub fn parse_agent_iphone_ax(
    raw: &str,
    source: AxSource,
    default_w: f32,
    default_h: f32,
) -> Result<AxSnapshot> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(IosmuxError::Parse {
            context: "agent-iphone ax".into(),
            detail: "empty output (expected JSON)".into(),
        });
    }

    let val: Value = serde_json::from_str(trimmed).map_err(|err| IosmuxError::Parse {
        context: "agent-iphone ax".into(),
        detail: format!("malformed JSON: {err}"),
    })?;

    if !val.is_object() {
        return Err(IosmuxError::Parse {
            context: "agent-iphone ax".into(),
            detail: "expected JSON object root".into(),
        });
    }

    if val.get("ok").and_then(Value::as_bool) == Some(false) {
        let msg = val
            .get("message")
            .or_else(|| val.get("error"))
            .and_then(Value::as_str)
            .unwrap_or("agent-iphone ax returned ok=false");
        return Err(IosmuxError::Parse {
            context: "agent-iphone ax".into(),
            detail: msg.to_string(),
        });
    }

    let mut nodes = Vec::new();
    let mut pw = default_w;
    let mut ph = default_h;
    let mut found_explicit_dims = false;

    let mut front_bundle_id = val
        .get("front_bundle_id")
        .or_else(|| val.get("bundle_id"))
        .or_else(|| val.get("app_bundle_id"))
        .or_else(|| val.pointer("/app/bundle_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    if let Some(w) = val
        .get("point_width")
        .or_else(|| val.get("width"))
        .or_else(|| val.pointer("/geometry/width"))
        .or_else(|| val.pointer("/viewport/width"))
        .and_then(Value::as_f64)
        && w > 0.0
    {
        pw = w as f32;
        found_explicit_dims = true;
    }
    if let Some(h) = val
        .get("point_height")
        .or_else(|| val.get("height"))
        .or_else(|| val.pointer("/geometry/height"))
        .or_else(|| val.pointer("/viewport/height"))
        .and_then(Value::as_f64)
        && h > 0.0
    {
        ph = h as f32;
        found_explicit_dims = true;
    }

    let items = val
        .get("elements")
        .or_else(|| val.get("nodes"))
        .or_else(|| val.pointer("/data/elements"))
        .and_then(Value::as_array)
        .ok_or_else(|| IosmuxError::Parse {
            context: "agent-iphone ax".into(),
            detail: "missing `elements` or `nodes` array in AX JSON".into(),
        })?;

    for (idx, item) in items.iter().enumerate() {
        let id = item
            .get("id")
            .or_else(|| item.get("ref"))
            .or_else(|| item.get("identifier"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("ax_{idx}"));

        let ref_id = item
            .get("ref")
            .or_else(|| item.get("ref_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        let role = item
            .get("role")
            .or_else(|| item.get("type"))
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();

        let label = item
            .get("label")
            .or_else(|| item.get("name"))
            .or_else(|| item.get("title"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        let value = item.get("value").and_then(json_value_to_string);

        let frame_v = item.get("frame").or_else(|| item.get("rect"));
        let frame = RectF32 {
            x: frame_v
                .and_then(|r| r.get("x"))
                .and_then(Value::as_f64)
                .unwrap_or(0.0) as f32,
            y: frame_v
                .and_then(|r| r.get("y"))
                .and_then(Value::as_f64)
                .unwrap_or(0.0) as f32,
            w: frame_v
                .and_then(|r| r.get("w").or_else(|| r.get("width")))
                .and_then(Value::as_f64)
                .unwrap_or(0.0) as f32,
            h: frame_v
                .and_then(|r| r.get("h").or_else(|| r.get("height")))
                .and_then(Value::as_f64)
                .unwrap_or(0.0) as f32,
        };

        if role.eq_ignore_ascii_case("application") {
            if !found_explicit_dims && frame.w > 0.0 && frame.h > 0.0 {
                pw = frame.w;
                ph = frame.h;
                found_explicit_dims = true;
            }
            if front_bundle_id.is_none()
                && let Some(ident) = item
                    .get("identifier")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                front_bundle_id = Some(ident.to_string());
            }
        }

        let clickable = if let Some(explicit) = item
            .get("clickable")
            .or_else(|| item.get("hittable"))
            .and_then(Value::as_bool)
        {
            explicit
        } else if item.get("enabled").and_then(Value::as_bool) == Some(false) {
            false
        } else {
            is_interactive_role(&role) || has_interactive_trait(item)
        };

        let hidden_content_below = item
            .get("hidden_content_below")
            .or_else(|| item.get("hiddenContentBelow"))
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let occluded = item
            .get("occluded")
            .or_else(|| item.get("covered"))
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let under = item
            .get("under")
            .or_else(|| item.get("occluded_by"))
            .or_else(|| item.get("covered_by"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        let activation_point = parse_activation_point(item);

        let is_secure = item
            .get("is_secure")
            .or_else(|| item.get("secure"))
            .and_then(Value::as_bool)
            .unwrap_or(false);

        nodes.push(AxNode {
            id,
            ref_id,
            role,
            label,
            value,
            clickable,
            frame,
            hidden_content_below,
            occluded,
            under,
            activation_point,
            is_secure,
        });
    }

    apply_liquid_glass_occlusion(&mut nodes, ph);

    Ok(AxSnapshot {
        source,
        point_width: pw,
        point_height: ph,
        front_bundle_id,
        rev: String::new(),
        screen_identity: String::new(),
        nodes,
    }
    .finalize())
}

/// Zero-decode HEVC packet-size settling heuristic inspired by `iospilot` for future
/// `jkcoxson/idevice` live `com.apple.coredevice.displayservice` streams.
///
/// During UI animations/scrolls, VideoToolbox emits large HEVC P/IDR packets; once the
/// screen settles, consecutive inter-frame packets drop to tiny skip-macroblock deltas.
/// Returns `true` when at least [`MIN_SETTLED_FRAMES`] trailing packets are all `<= threshold`.
pub fn is_frame_settled(packet_sizes: &[usize], threshold: usize) -> bool {
    if packet_sizes.len() < MIN_SETTLED_FRAMES {
        return false;
    }
    packet_sizes[packet_sizes.len() - MIN_SETTLED_FRAMES..]
        .iter()
        .all(|&sz| sz <= threshold)
}

fn has_keyboard_or_text_input(snap: &AxSnapshot) -> bool {
    snap.nodes.iter().any(|n| {
        let r = n.role.to_ascii_lowercase();
        r.contains("keyboard")
            || r == "key"
            || r.contains("textfield")
            || r.contains("text_field")
            || r.contains("searchfield")
            || r.contains("search_field")
            || r.contains("textview")
            || r.contains("text_view")
            || r.contains("textarea")
            || r.contains("text_area")
    })
}

fn build_scroll_subcmd(dir: ScrollDir, distance_ratio: f32) -> Vec<String> {
    let d = match dir {
        ScrollDir::Down => "down",
        ScrollDir::Up => "up",
        ScrollDir::Left => "left",
        ScrollDir::Right => "right",
    };
    let ratio = if distance_ratio.is_finite() && distance_ratio > 0.0 {
        distance_ratio.clamp(0.1, 1.0)
    } else {
        0.5
    };
    let duration = 0.15 + ratio * 0.45;
    vec![
        "swipe".to_string(),
        d.to_string(),
        "--duration".to_string(),
        format!("{duration:.2}"),
    ]
}

fn build_appearance_subcmd(mode: Appearance) -> Vec<String> {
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

fn build_tap_target_subcmd(target: &TapTarget) -> Vec<String> {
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

fn build_type_text_subcmd(text: &str) -> Vec<String> {
    vec!["type".to_string(), "--".to_string(), text.to_string()]
}

fn build_press_key_subcmd(key: &KeyAction) -> Result<Vec<String>> {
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

fn build_open_url_subcmd(url: &str) -> Result<Vec<String>> {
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

fn build_syslog_subcmd(bundle_id: Option<&str>, lines: usize) -> Vec<String> {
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

fn build_location_subcmd(driver_id: &str, spec: &LocationSpec) -> Result<Vec<String>> {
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

fn build_orientation_subcmd(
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

fn build_hardware_action_subcmd(driver_id: &str, action: HardwareAction) -> Result<Vec<String>> {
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

fn build_long_press_act_json(x: f32, y: f32, duration_ms: u64) -> Value {
    let hold_secs = ((duration_ms.max(100) as f64) / 1000.0).clamp(0.1, 10.0);
    json!({
        "action": "long_press",
        "x": x,
        "y": y,
        "coord_space": "point",
        "hold": (hold_secs * 100.0).round() / 100.0,
    })
}

fn build_pinch_act_json(cx: f32, cy: f32, r1: f32, r2: f32, duration_ms: u64) -> Value {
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

fn build_fill_act_json(x: f32, y: f32, value: &str) -> Value {
    json!({
        "action": "fill",
        "x": x,
        "y": y,
        "coord_space": "point",
        "text": value,
        "clear": true,
    })
}

fn build_key_combo_spec(keys: &[String]) -> Result<String> {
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

fn build_edge_swipe_subcmd(edge: EdgeSwipeKind, dw: f32, dh: f32) -> Vec<String> {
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

fn build_uninstall_subcmd(bundle_id: &str) -> Vec<String> {
    vec![
        "app".into(),
        "uninstall".into(),
        bundle_id.to_string(),
        "--confirm-risky".into(),
    ]
}

fn build_network_ctl_subcmd(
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

/// Resolve candidate local `agent-iphone` JSON-RPC 2.0 Unix domain socket paths in priority order.
///
/// Priority:
/// 1. Per-device `agent_iphone_socket` (strict — no fallback to another device's socket)
/// 2. Per-device `agent_iphone_runtime_dir` + `/daemon.sock` (strict)
/// 3. `AGENT_IPHONE_SOCKET` env var (strict)
/// 4. `AGENT_IPHONE_RUNTIME_DIR` env var + `/daemon.sock` (strict)
/// 5. `$XDG_RUNTIME_DIR/agent-iphone/daemon.sock` (modern `agent-iphone v0.4.x` default)
/// 6. `$XDG_CACHE_HOME/agent-iphone/daemon.sock` (legacy fallback)
/// 7. `$HOME/.cache/agent-iphone/daemon.sock` (legacy fallback)
fn resolve_agent_iphone_socket_candidates(
    cfg_socket: Option<&str>,
    cfg_runtime_dir: Option<&str>,
    env_socket: Option<&str>,
    env_runtime_dir: Option<&str>,
    xdg_runtime_dir: Option<&str>,
    xdg_cache_home: Option<&str>,
    home: Option<&str>,
) -> Vec<PathBuf> {
    fn clean_opt(opt: Option<&str>) -> Option<&str> {
        opt.map(str::trim).filter(|s| !s.is_empty())
    }

    if let Some(s) = clean_opt(cfg_socket) {
        return vec![PathBuf::from(s)];
    }
    if let Some(dir) = clean_opt(cfg_runtime_dir) {
        return vec![PathBuf::from(dir).join("daemon.sock")];
    }
    if let Some(s) = clean_opt(env_socket) {
        return vec![PathBuf::from(s)];
    }
    if let Some(dir) = clean_opt(env_runtime_dir) {
        return vec![PathBuf::from(dir).join("daemon.sock")];
    }

    let mut candidates = Vec::with_capacity(3);
    if let Some(xdg_runtime) = clean_opt(xdg_runtime_dir) {
        candidates.push(PathBuf::from(xdg_runtime).join("agent-iphone/daemon.sock"));
    }
    if let Some(xdg_cache) = clean_opt(xdg_cache_home) {
        candidates.push(PathBuf::from(xdg_cache).join("agent-iphone/daemon.sock"));
    }
    if let Some(h) = clean_opt(home) {
        candidates.push(PathBuf::from(h).join(".cache/agent-iphone/daemon.sock"));
    }
    candidates
}

fn pick_agent_iphone_socket(candidates: &[PathBuf]) -> Option<PathBuf> {
    if let Some(existing) = candidates
        .iter()
        .find(|p| std::fs::symlink_metadata(p).is_ok())
    {
        return Some(existing.clone());
    }
    candidates.first().cloned()
}

/// Resolve the local `agent-iphone` JSON-RPC 2.0 Unix domain socket path using environment
/// variables (`AGENT_IPHONE_SOCKET`, `AGENT_IPHONE_RUNTIME_DIR`, `$XDG_RUNTIME_DIR`,
/// legacy `$XDG_CACHE_HOME` / `$HOME/.cache`).
pub fn resolve_agent_iphone_socket() -> Option<PathBuf> {
    let env_socket = std::env::var("AGENT_IPHONE_SOCKET").ok();
    let env_runtime = std::env::var("AGENT_IPHONE_RUNTIME_DIR").ok();
    let xdg_runtime = std::env::var("XDG_RUNTIME_DIR").ok();
    let xdg_cache = std::env::var("XDG_CACHE_HOME").ok();
    let home = std::env::var("HOME").ok();
    let candidates = resolve_agent_iphone_socket_candidates(
        None,
        None,
        env_socket.as_deref(),
        env_runtime.as_deref(),
        xdg_runtime.as_deref(),
        xdg_cache.as_deref(),
        home.as_deref(),
    );
    pick_agent_iphone_socket(&candidates)
}

/// Resolve the `agent-iphone` daemon socket for a specific configured USB device,
/// honoring per-device `agent_iphone_socket` / `agent_iphone_runtime_dir` overrides
/// before global env vars and XDG runtime/cache defaults.
pub fn resolve_agent_iphone_socket_for_device(cfg: &DeviceConfig) -> Option<PathBuf> {
    let env_socket = std::env::var("AGENT_IPHONE_SOCKET").ok();
    let env_runtime = std::env::var("AGENT_IPHONE_RUNTIME_DIR").ok();
    let xdg_runtime = std::env::var("XDG_RUNTIME_DIR").ok();
    let xdg_cache = std::env::var("XDG_CACHE_HOME").ok();
    let home = std::env::var("HOME").ok();
    let candidates = resolve_agent_iphone_socket_candidates(
        cfg.agent_iphone_socket.as_deref(),
        cfg.agent_iphone_runtime_dir.as_deref(),
        env_socket.as_deref(),
        env_runtime.as_deref(),
        xdg_runtime.as_deref(),
        xdg_cache.as_deref(),
        home.as_deref(),
    );
    pick_agent_iphone_socket(&candidates)
}

fn parse_clipboard_get_value(val: &Value) -> Result<String> {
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

fn build_alert_act_and_cli(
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

fn build_ax_action_payload_and_cli(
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

enum DaemonCallOutcome {
    Unreachable,
    Response(Result<Value>),
}

/// Call a single JSON-RPC 2.0 method on an `agent-iphone daemon` Unix domain socket.
/// Returns `DaemonCallOutcome::Unreachable` only when no daemon is listening (`NotFound`
/// or `ConnectionRefused`), allowing safe fallback to the CLI subprocess.
#[cfg(unix)]
async fn call_daemon_rpc(
    sock_path: &Path,
    method: &str,
    params: Value,
    timeout: Duration,
) -> DaemonCallOutcome {
    use tokio::net::UnixStream;

    let stream =
        match tokio::time::timeout(Duration::from_secs(3), UnixStream::connect(sock_path)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                ) =>
            {
                return DaemonCallOutcome::Unreachable;
            }
            Ok(Err(e)) => return DaemonCallOutcome::Response(Err(IosmuxError::Io(e))),
            Err(_) => {
                return DaemonCallOutcome::Response(Err(IosmuxError::Timeout {
                    cmd: format!("agent-iphone daemon connect ({method})"),
                    timeout_secs: 3,
                }));
            }
        };

    static DAEMON_RPC_ID: AtomicU64 = AtomicU64::new(1);
    let req_id = DAEMON_RPC_ID.fetch_add(1, Ordering::Relaxed);
    let payload = json!({
        "jsonrpc": "2.0",
        "id": req_id,
        "method": method,
        "params": params,
    });
    let Ok(mut line_out) = serde_json::to_string(&payload) else {
        return DaemonCallOutcome::Unreachable;
    };
    line_out.push('\n');

    let (read_half, mut write_half) = stream.into_split();
    let io_res = tokio::time::timeout(timeout, async {
        write_half.write_all(line_out.as_bytes()).await?;
        write_half.flush().await?;
        let mut reader = BufReader::new(read_half);
        let mut resp_line = String::new();
        let n = reader.read_line(&mut resp_line).await?;
        Ok::<(usize, String), std::io::Error>((n, resp_line))
    })
    .await;

    match io_res {
        Err(_) => DaemonCallOutcome::Response(Err(IosmuxError::Timeout {
            cmd: format!("agent-iphone daemon:{method}"),
            timeout_secs: timeout.as_secs().max(1),
        })),
        Ok(Err(e)) => DaemonCallOutcome::Response(Err(IosmuxError::Io(e))),
        Ok(Ok((0, _))) => DaemonCallOutcome::Response(Err(IosmuxError::CommandFailed {
            cmd: format!("agent-iphone daemon:{method}"),
            stderr: "daemon closed IPC socket before responding".into(),
        })),
        Ok(Ok((_, resp_line))) => {
            let val: Value = match serde_json::from_str(resp_line.trim()) {
                Ok(v) => v,
                Err(e) => {
                    return DaemonCallOutcome::Response(Err(IosmuxError::Parse {
                        context: format!("agent-iphone daemon:{method}"),
                        detail: format!("malformed JSON-RPC response: {e}"),
                    }));
                }
            };
            if let Some(err_obj) = val.get("error").filter(|e| !e.is_null()) {
                let msg = err_obj
                    .get("message")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| err_obj.to_string());
                return DaemonCallOutcome::Response(Err(IosmuxError::CommandFailed {
                    cmd: format!("agent-iphone daemon:{method}"),
                    stderr: msg,
                }));
            }
            let result = val.get("result").cloned().unwrap_or(Value::Null);
            DaemonCallOutcome::Response(Ok(result))
        }
    }
}

#[cfg(not(unix))]
async fn call_daemon_rpc(
    _sock_path: &Path,
    _method: &str,
    _params: Value,
    _timeout: Duration,
) -> DaemonCallOutcome {
    DaemonCallOutcome::Unreachable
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

fn build_crashes_subcmd(process_or_bundle: Option<&str>, limit: usize) -> Vec<String> {
    let mut args = vec!["crashes".to_string()];
    if let Some(proc_name) = process_or_bundle.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("--process".to_string());
        args.push(proc_name.to_string());
    }
    args.push("--limit".to_string());
    args.push(limit.max(1).to_string());
    args
}

fn parse_json_or_raw(raw: &str) -> Value {
    let trimmed = raw.trim();
    serde_json::from_str::<Value>(trimmed).unwrap_or_else(|_| serde_json::json!({ "raw": trimmed }))
}

fn build_file_push_subcmd(local: &Path, remote: &str) -> Result<Vec<String>> {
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

fn build_file_pull_subcmd(remote: &str, local: &Path) -> Result<Vec<String>> {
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

fn build_record_subcmd(action: &RecordAction) -> Vec<String> {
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

fn resolve_tap_target_point(
    target: &TapTarget,
    snap: Option<&AxSnapshot>,
    driver_id: &str,
    op: &str,
) -> Result<(f32, f32)> {
    match target {
        TapTarget::Point { x, y } => Ok((*x, *y)),
        TapTarget::Ref { .. } | TapTarget::Text { .. } => {
            let node = snap.and_then(|s| s.resolve_target(target)).ok_or_else(|| {
                IosmuxError::CommandFailed {
                    cmd: format!("{driver_id}:{op}"),
                    stderr: format!("target {target:?} not found in current AX tree"),
                }
            })?;
            Ok(node.tap_point())
        }
    }
}

fn build_drag_subcmd(x1: f32, y1: f32, x2: f32, y2: f32, duration_ms: u64) -> Vec<String> {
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

fn format_syslog_output(raw: &str) -> String {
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

fn is_tailnet_ip(host: &str) -> bool {
    let trimmed = host.trim();
    if let Ok(v4) = trimmed.parse::<std::net::Ipv4Addr>() {
        let [a, b, _, _] = v4.octets();
        return a == 100 && (64..=127).contains(&b);
    }
    trimmed.to_ascii_lowercase().starts_with("fd7a:115c:a1e0:")
}

fn scrub_secret(text: &str, secret: &str) -> String {
    if secret.is_empty() {
        text.to_string()
    } else {
        text.replace(secret, "[REDACTED]")
    }
}

/// Physical USB / Wi-Fi CoreDevice iPhone / iPad driver backed by `agent-iphone`
/// (Rust `idevice` / `usbmuxd` / iOS 27+ zero-WDA `com.apple.coredevice.displayservice`).
pub struct UsbDriver {
    cfg: DeviceConfig,
}

impl UsbDriver {
    pub fn new(cfg: DeviceConfig) -> Self {
        Self { cfg }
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

    fn resolved_socket(&self) -> Option<PathBuf> {
        resolve_agent_iphone_socket_for_device(&self.cfg)
    }

    async fn probe_daemon_ipc(&self) -> &'static str {
        if !self.uses_standard_binary() {
            return "cli_fallback";
        }
        let Some(sock) = self.resolved_socket() else {
            return "cli_fallback";
        };
        match call_daemon_rpc(&sock, "ping", json!({}), Duration::from_millis(300)).await {
            DaemonCallOutcome::Response(Ok(_)) => "connected",
            _ => "cli_fallback",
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
        let sock = self.resolved_socket()?;
        if let Some(obj) = params.as_object_mut()
            && !obj.contains_key("udid")
            && let Some(udid) = self
                .cfg
                .udid
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            obj.insert("udid".into(), Value::String(udid.to_string()));
        }
        match call_daemon_rpc(&sock, method, params, timeout).await {
            DaemonCallOutcome::Unreachable => None,
            DaemonCallOutcome::Response(res) => Some(res),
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
            return Err(IosmuxError::command_failed_with_output(
                cmd_label,
                out.status,
                &safe_stdout,
                &safe_stderr,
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

    async fn tap_via_ax_with_occlusion_guard(&self, target: &TapTarget) -> Result<()> {
        let snap = self.snapshot_ax().await?;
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
        self.tap(x, y).await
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
        let usbmux_exists = tokio::fs::try_exists("/var/run/usbmuxd")
            .await
            .unwrap_or(false);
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
            Duration::from_millis(1200)
        };

        // Fast-path: if the local `agent-iphone daemon` socket answers `status` directly,
        // avoid spawning `devices` + `status` subprocesses altogether. Bound by a short
        // doctor budget so an offline/busy remote device behind a running daemon never
        // blocks `iosmux doctor` for the full 90s command timeout.
        let daemon_ipc_state = self.probe_daemon_ipc().await;
        if daemon_ipc_state == "connected" {
            let daemon_status_budget = status_budget.max(Duration::from_secs(4));
            match self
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
                        if let Some(sock) = self.resolved_socket() {
                            details.push(format!("daemon_socket={}", sock.display()));
                        }
                        let udid = caps.udid.as_deref().or(configured_udid).unwrap_or("?");
                        details.push(format!("udid={udid}"));
                        if let Some(host) = configured_host {
                            details.push(format!("endpoint={host}"));
                        }
                        let product = caps.product_type.as_deref().unwrap_or("unknown");
                        let ios_ver = caps.ios_version.as_deref().unwrap_or("unknown");
                        let transport = caps.transport.as_deref().unwrap_or("wifi");
                        let zero_wda_svcs = caps.zero_wda_service_names();
                        let rsd_label = if zero_wda_svcs.is_empty() {
                            "none".to_string()
                        } else {
                            zero_wda_svcs.join(",")
                        };
                        let (effective_mode, zero_wda_note) =
                            zero_wda_diagnostic(self.cfg.prefer_zero_wda_ios27, &caps);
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
                        return Ok(HealthReport {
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
                        });
                    }
                }
                Some(Err(err)) => {
                    let mut details = vec![
                        format!("usbmuxd_socket={usbmux_exists}"),
                        "daemon_ipc=connected".to_string(),
                        format!("prefer_zero_wda_ios27={}", self.cfg.prefer_zero_wda_ios27),
                        format!("daemon_status_error={err}"),
                    ];
                    if let Some(sock) = self.resolved_socket() {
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
                None => {}
            }
        }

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
                        let product = caps.product_type.as_deref().unwrap_or("unknown");
                        let ios_ver = caps.ios_version.as_deref().unwrap_or("unknown");
                        let transport = caps.transport.as_deref().unwrap_or("wifi");
                        let zero_wda_svcs = caps.zero_wda_service_names();
                        let rsd_label = if zero_wda_svcs.is_empty() {
                            "none".to_string()
                        } else {
                            zero_wda_svcs.join(",")
                        };
                        let (effective_mode, zero_wda_note) =
                            zero_wda_diagnostic(self.cfg.prefer_zero_wda_ios27, &caps);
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
                        Ok(HealthReport {
                            device_id: self.cfg.id.clone(),
                            kind: self.cfg.kind,
                            status: if caps.connected {
                                HealthStatus::Ready
                            } else {
                                HealthStatus::Degraded
                            },
                            summary: format!(
                                "Physical iOS {product} (iOS {ios_ver}, {transport}, {udid}, mode: {effective_mode}, RSD: {rsd_label})"
                            ),
                            details,
                            checked_at: Utc::now(),
                        })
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
                // Bound unreachable saved Wi-Fi probes to 1.2s; allow 4s for cabled USB
                // CoreDevice tunnel setup so `iosmux doctor` reliably reports Ready.
                let budget = if is_usb_attached {
                    Duration::from_millis(4000)
                } else {
                    Duration::from_millis(1200)
                };
                let status_res = self
                    .run_cli_with_options(&status_args, None, None, Some(budget))
                    .await;
                match status_res {
                    Ok(status_out) => {
                        if let Some(caps) = parse_status_rsd_capabilities(&status_out) {
                            let product = caps.product_type.as_deref().unwrap_or("unknown");
                            let ios_ver = caps.ios_version.as_deref().unwrap_or("unknown");
                            let transport =
                                caps.transport.as_deref().or(dev_transport).unwrap_or(conn);
                            let zero_wda_svcs = caps.zero_wda_service_names();
                            let rsd_label = if zero_wda_svcs.is_empty() {
                                "none".to_string()
                            } else {
                                zero_wda_svcs.join(",")
                            };
                            let (effective_mode, zero_wda_note) =
                                zero_wda_diagnostic(self.cfg.prefer_zero_wda_ios27, &caps);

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
                            Ok(HealthReport {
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
                            })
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
                Ok(HealthReport {
                    device_id: self.cfg.id.clone(),
                    kind: self.cfg.kind,
                    status: HealthStatus::Unavailable,
                    summary: format!(
                        "`{}` device probe failed (usbmuxd={usbmux_exists}): {err}",
                        self.bin()
                    ),
                    details: vec![
                        format!("usbmuxd_socket={usbmux_exists}"),
                        format!("daemon_ipc={daemon_ipc_state}"),
                        format!("prefer_zero_wda_ios27={}", self.cfg.prefer_zero_wda_ios27),
                        format!("devices_error={err}"),
                    ],
                    checked_at: Utc::now(),
                })
            }
        }
    }

    async fn prepare(&self) -> Result<()> {
        if self.cfg.bridge_control_lock
            && let Some(res) = self
                .try_daemon_rpc(
                    "control_lock",
                    json!({
                        "operation": "acquire",
                        "owner": format!("iosmux:{}", self.cfg.id),
                        "reason": "iosmux prepare",
                        "ttl": 600,
                    }),
                )
                .await
        {
            res?;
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
        let source = if self.cfg.prefer_zero_wda_ios27 {
            AxSource::CoreDeviceZeroWda
        } else {
            AxSource::Wda
        };
        let (dw, dh) = self.default_point_size();
        if let Some(res) = self
            .try_daemon_rpc(
                "read",
                json!({
                    "app_only": false,
                    "include_offscreen": false,
                    "full": false,
                    "raw": false
                }),
            )
            .await
        {
            let val = res?;
            let raw = serde_json::to_string(&val).map_err(|e| IosmuxError::Parse {
                context: "agent-iphone daemon:read".into(),
                detail: e.to_string(),
            })?;
            return parse_agent_iphone_ax(&raw, source, dw, dh);
        }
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
            .map(|m| m.len())
            .unwrap_or(0);
        Ok(FrameMeta {
            path: out_path.to_path_buf(),
            width,
            height,
            bytes,
            captured_at: Utc::now(),
        })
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
        match target {
            TapTarget::Point { x, y } => self.tap(*x, *y).await,
            TapTarget::Ref { .. } | TapTarget::Text { .. } => {
                if self.probe_daemon_ipc().await == "connected" {
                    return self.tap_via_ax_with_occlusion_guard(target).await;
                }
                let subcmd = build_tap_target_subcmd(target);
                let args = self.build_cli_args_owned(true, None, &subcmd);
                if self.run_cli_raw(&args).await.is_ok() {
                    return Ok(());
                }
                self.tap_via_ax_with_occlusion_guard(target).await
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
        if let Some(res) = self
            .try_daemon_rpc("act", json!({ "action": "scroll", "direction": dir_str }))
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
        if !secret
            && let Some(res) = self
                .try_daemon_rpc("act", json!({ "action": "type", "text": text }))
                .await
        {
            res?;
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
                            let changed = serde_json::from_str::<Value>(out.trim())
                                .ok()
                                .and_then(|v| {
                                    v.get("matched")
                                        .or_else(|| v.get("changed"))
                                        .or_else(|| v.get("screen_changed"))
                                        .and_then(Value::as_bool)
                                })
                                .unwrap_or(false);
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
                            let msg = err.to_string().to_ascii_lowercase();
                            if matches!(err, IosmuxError::Timeout { .. })
                                || msg.contains("timeout")
                                || msg.contains("timed out")
                                || msg.contains("no change")
                                || msg.contains("did not change")
                            {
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
        let elapsed_ms = started.elapsed().as_millis() as u64;

        let (recovered, method, detail) = match (resume_res, doctor_res) {
            (Ok(_), Ok(_)) => (
                true,
                "resume+doctor_reset_stream".to_string(),
                "cleared manual stop/locks via `resume` and reset CoreDevice stream via `doctor --device --reset-stream`".to_string(),
            ),
            (Err(e), Ok(_)) => (
                true,
                "doctor_reset_stream".to_string(),
                format!("stream reset succeeded (`resume` note: {e})"),
            ),
            (Ok(_), Err(e)) => (
                true,
                "resume".to_string(),
                format!("control resumed (`doctor --device --reset-stream` failed: {e})"),
            ),
            (Err(e1), Err(e2)) => (
                false,
                "resume+doctor_reset_stream".to_string(),
                format!("resume failed: {e1}; doctor --reset-stream failed: {e2}"),
            ),
        };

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
        _hold_ms: u64,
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
        let (dw, dh) = self.default_point_size();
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
        let mut args = vec!["developer", "dvt", "condition"];
        let udid_owned = self.cfg.udid.clone();
        if let Some(ref u) = udid_owned
            && !u.trim().is_empty()
        {
            args.extend(["--udid", u.as_str()]);
        }
        if matches!(cond, iosmux_core::DeviceCondition::Reset) {
            args.push("clear");
        } else {
            let profile = map_condition_to_dvt_profile(cond);
            args.extend(["set", profile]);
        }
        let timeout = Duration::from_secs(self.cfg.timeout_secs.max(15));
        let mut cmd = tokio::process::Command::new("pymobiledevice3");
        cmd.args(&args).kill_on_drop(true);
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
        if self.cfg.bridge_control_lock {
            let _ = self
                .try_daemon_rpc(
                    "control_lock",
                    json!({
                        "operation": "release",
                        "owner": format!("iosmux:{}", self.cfg.id),
                        "end_keep_awake": false,
                    }),
                )
                .await;
        }
        // Gently put DisplayService/virtual HID to sleep if the local daemon is active
        // (never stops keep-awake or disconnects user pairing).
        let _ = self
            .try_daemon_rpc("daemon_sleep", json!({ "end_keep_awake": false }))
            .await;
        Ok(())
    }
}

fn map_condition_to_dvt_profile(cond: iosmux_core::DeviceCondition) -> &'static str {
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
struct GoIosDeviceEntry {
    udid: String,
    device_name: Option<String>,
    product_type: Option<String>,
    ios_version: Option<String>,
}

fn parse_go_ios_device_list(raw: &str, target_udid: Option<&str>) -> Option<GoIosDeviceEntry> {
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

fn build_go_ios_location_args(udid: Option<&str>, spec: &LocationSpec) -> Option<Vec<String>> {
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
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_driver(udid: Option<&str>) -> UsbDriver {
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
    fn parse_agent_iphone_ax_maps_elements_and_infers_screen_dimensions() {
        let sample = r#"{
            "count": 3,
            "elements": [
                {
                    "frame": { "h": 852.0, "w": 393.0, "x": 0.0, "y": 0.0 },
                    "id": "app00001",
                    "identifier": "com.apple.Preferences",
                    "label": "Settings",
                    "role": "application",
                    "value": null
                },
                {
                    "frame": { "h": 44.0, "w": 361.0, "x": 16.0, "y": 200.0 },
                    "id": "btn00001",
                    "identifier": "GENERAL_ROW",
                    "label": "General",
                    "role": "button",
                    "value": null
                },
                {
                    "frame": { "h": 44.0, "w": 361.0, "x": 16.0, "y": 150.0 },
                    "id": "btn00002",
                    "identifier": "WIFI_ROW",
                    "label": "Wi-Fi, HomeNet",
                    "role": "button",
                    "value": "HomeNet"
                }
            ],
            "ok": true
        }"#;

        let snap = parse_agent_iphone_ax(sample, AxSource::CoreDeviceZeroWda, 402.0, 874.0)
            .expect("valid AX JSON");
        assert_eq!(snap.source, AxSource::CoreDeviceZeroWda);
        assert_eq!(snap.point_width, 393.0);
        assert_eq!(snap.point_height, 852.0);
        assert_eq!(
            snap.front_bundle_id.as_deref(),
            Some("com.apple.Preferences")
        );
        assert_eq!(snap.rev.len(), 16);
        assert_eq!(snap.screen_identity, "com.apple.Preferences");
        assert_eq!(snap.nodes.len(), 3);

        assert_eq!(snap.nodes[0].id, "app00001");
        assert_eq!(snap.nodes[0].ref_id.as_deref(), Some("@e1"));
        assert_eq!(snap.nodes[0].role, "application");
        assert!(!snap.nodes[0].clickable);

        assert_eq!(snap.nodes[1].id, "btn00001");
        assert_eq!(snap.nodes[1].ref_id.as_deref(), Some("@e2"));
        assert_eq!(snap.nodes[1].label, "General");
        assert_eq!(snap.nodes[1].value, None);
        assert!(snap.nodes[1].clickable);
        assert_eq!(snap.nodes[1].frame.x, 16.0);
        assert_eq!(snap.nodes[1].frame.y, 200.0);
        assert_eq!(snap.nodes[1].frame.w, 361.0);
        assert_eq!(snap.nodes[1].frame.h, 44.0);

        assert_eq!(snap.nodes[2].id, "btn00002");
        assert_eq!(snap.nodes[2].value.as_deref(), Some("HomeNet"));
        assert!(snap.nodes[2].clickable);
    }

    #[test]
    fn parse_agent_iphone_ax_fails_on_malformed_json_and_error_payloads() {
        let err =
            parse_agent_iphone_ax("not json at all", AxSource::CoreDeviceZeroWda, 393.0, 852.0)
                .expect_err("malformed JSON must return Parse error");
        assert!(matches!(err, IosmuxError::Parse { .. }));

        let err2 = parse_agent_iphone_ax(
            r#"{"ok":false,"message":"remoteAXService disconnected"}"#,
            AxSource::CoreDeviceZeroWda,
            393.0,
            852.0,
        )
        .expect_err("ok=false must return Parse error");
        assert!(matches!(err2, IosmuxError::Parse { .. }));
    }

    #[test]
    fn parse_agent_iphone_ax_applies_liquid_glass_occlusion_and_finalize_redaction() {
        let sample = r#"{
            "ok": true,
            "point_width": 393,
            "point_height": 852,
            "bundle_id": "com.example.App",
            "elements": [
                {
                    "id": "hdr1",
                    "role": "heading",
                    "label": "Sign In",
                    "frame": { "x": 16, "y": 60, "w": 361, "h": 34 }
                },
                {
                    "id": "pw1",
                    "role": "secureTextField",
                    "label": "Password",
                    "value": "hunter2-secret",
                    "frame": { "x": 16, "y": 140, "w": 361, "h": 44 }
                },
                {
                    "id": "explicit_occ",
                    "role": "button",
                    "label": "Dismissed Behind Sheet",
                    "occluded": true,
                    "under": "sheet:Confirm",
                    "frame": { "x": 16, "y": 300, "w": 361, "h": 44 }
                },
                {
                    "id": "row_under_glass",
                    "role": "cell",
                    "label": "Privacy Policy",
                    "frame": { "x": 16, "y": 768, "w": 361, "h": 48 }
                },
                {
                    "id": "tab_bar",
                    "role": "tabBar",
                    "label": "Main Tabs",
                    "frame": { "x": 12, "y": 784, "w": 369, "h": 56 }
                },
                {
                    "id": "tab_home",
                    "role": "tab",
                    "label": "Home",
                    "frame": { "x": 24, "y": 790, "w": 80, "h": 44 }
                }
            ]
        }"#;

        let snap = parse_agent_iphone_ax(sample, AxSource::CoreDeviceZeroWda, 393.0, 852.0)
            .expect("valid AX JSON");

        // Finalize populated rev, screen_identity, refs, and secret redaction.
        assert_eq!(snap.rev.len(), 16);
        assert_eq!(snap.screen_identity, "com.example.App|Sign In");

        let pw = &snap.nodes[1];
        assert!(pw.is_secure);
        assert_eq!(pw.value.as_deref(), Some("[REDACTED]"));
        assert!(!pw.occluded);

        // Explicit occlusion from upstream is preserved verbatim.
        let explicit = &snap.nodes[2];
        assert!(explicit.occluded);
        assert_eq!(explicit.under.as_deref(), Some("sheet:Confirm"));

        // Underlying cell overlapping the Liquid Glass floating bottom bar is tagged occluded.
        let under_glass = &snap.nodes[3];
        assert!(under_glass.occluded);
        assert_eq!(
            under_glass.under.as_deref(),
            Some("liquid_glass:tabBar(Main Tabs)")
        );

        // The floating tab bar itself and its tab items remain clickable / unoccluded.
        assert!(!snap.nodes[4].occluded);
        assert!(!snap.nodes[5].occluded);
    }

    #[test]
    fn is_frame_settled_detects_hevc_quiet_tail() {
        assert!(!is_frame_settled(&[], 512));
        assert!(!is_frame_settled(&[120, 110], 512));
        assert!(is_frame_settled(&[180, 160, 150], 512));
        assert!(is_frame_settled(
            &[28_400, 12_100, 3_600, 220, 195, 180],
            512
        ));
        assert!(is_frame_settled(&[512, 512, 512], 512));
        assert!(!is_frame_settled(&[513, 180, 160], 512));
        assert!(!is_frame_settled(&[28_400, 180, 160, 9_200], 512));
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
    fn keyboard_guard_and_secret_scrubbing_work() {
        let no_kb = AxSnapshot {
            source: AxSource::CoreDeviceZeroWda,
            point_width: 393.0,
            point_height: 852.0,
            front_bundle_id: None,
            rev: String::new(),
            screen_identity: String::new(),
            nodes: vec![AxNode {
                id: "b1".into(),
                role: "button".into(),
                label: "Continue".into(),
                clickable: true,
                ..Default::default()
            }],
        };
        assert!(!has_keyboard_or_text_input(&no_kb));

        let with_tf = AxSnapshot {
            nodes: vec![AxNode {
                id: "tf1".into(),
                role: "textField".into(),
                label: "Email".into(),
                clickable: true,
                ..Default::default()
            }],
            ..no_kb
        };
        assert!(has_keyboard_or_text_input(&with_tf));

        let scrubbed = scrub_secret(
            "failed typing my-super-secret into field",
            "my-super-secret",
        );
        assert!(!scrubbed.contains("my-super-secret"));
        assert!(scrubbed.contains("[REDACTED]"));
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
        assert_eq!(lines.len(), 2, "expected single AX snapshot + single swipe");
        assert!(lines[0].contains("ax --max-elements"));
        assert_eq!(
            lines[1],
            "--allow-control swipe --x 70.0 --y 120.0 --x2 250.0 --y2 520.0 --coord-space point --duration 0.45"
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

    #[cfg(unix)]
    #[tokio::test]
    async fn call_daemon_rpc_handles_success_error_and_unreachable() {
        use tokio::net::UnixListener;

        // Keep the Unix socket path short (< 104 bytes) so macOS SUN_LEN never rejects it.
        let dir = PathBuf::from("/tmp").join(format!("im-uds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let missing = dir.join("missing.sock");
        assert!(matches!(
            call_daemon_rpc(&missing, "ping", json!({}), Duration::from_secs(1)).await,
            DaemonCallOutcome::Unreachable
        ));

        let sock = dir.join("daemon.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.unwrap();
                let (read_half, mut write_half) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let req: Value = serde_json::from_str(line.trim()).unwrap();
                assert_eq!(req["jsonrpc"], "2.0");
                let id = req["id"].clone();
                let resp = if req["method"] == "ping" {
                    json!({"jsonrpc": "2.0", "id": id, "result": {"ok": true, "pong": true}})
                } else {
                    json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32000, "message": "boom"}})
                };
                let mut out = serde_json::to_string(&resp).unwrap();
                out.push('\n');
                write_half.write_all(out.as_bytes()).await.unwrap();
                write_half.flush().await.unwrap();
            }
        });

        match call_daemon_rpc(&sock, "ping", json!({"udid": "U1"}), Duration::from_secs(2)).await {
            DaemonCallOutcome::Response(Ok(v)) => {
                assert_eq!(v["pong"], true);
            }
            other => panic!(
                "expected Ok response, got {:?}",
                std::mem::discriminant(&other)
            ),
        }

        match call_daemon_rpc(&sock, "act", json!({}), Duration::from_secs(2)).await {
            DaemonCallOutcome::Response(Err(IosmuxError::CommandFailed { stderr, .. })) => {
                assert!(stderr.contains("boom"));
            }
            other => panic!(
                "expected CommandFailed, got {:?}",
                std::mem::discriminant(&other)
            ),
        }

        server.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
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
    fn socket_resolution_honors_per_device_and_xdg_runtime_priority() {
        // 1. Per-device socket wins exclusively
        let c1 = resolve_agent_iphone_socket_candidates(
            Some("/run/user/1000/agent-iphone-ipad/daemon.sock"),
            Some("/run/user/1000/ignored"),
            Some("/tmp/env.sock"),
            Some("/tmp/env-rt"),
            Some("/run/user/1000"),
            Some("/home/u/.cache"),
            Some("/home/u"),
        );
        assert_eq!(
            c1,
            vec![PathBuf::from(
                "/run/user/1000/agent-iphone-ipad/daemon.sock"
            )]
        );

        // 2. Per-device runtime_dir wins exclusively over env/XDG
        let c2 = resolve_agent_iphone_socket_candidates(
            None,
            Some("/run/user/1000/agent-iphone-ipad"),
            Some("/tmp/env.sock"),
            None,
            Some("/run/user/1000"),
            None,
            Some("/home/u"),
        );
        assert_eq!(
            c2,
            vec![PathBuf::from(
                "/run/user/1000/agent-iphone-ipad/daemon.sock"
            )]
        );

        // 3. AGENT_IPHONE_RUNTIME_DIR wins over XDG_RUNTIME_DIR
        let c3 = resolve_agent_iphone_socket_candidates(
            None,
            None,
            None,
            Some("/run/user/1000/custom-rt"),
            Some("/run/user/1000"),
            None,
            Some("/home/u"),
        );
        assert_eq!(
            c3,
            vec![PathBuf::from("/run/user/1000/custom-rt/daemon.sock")]
        );

        // 4. Default order prioritizes XDG_RUNTIME_DIR ahead of legacy XDG_CACHE_HOME / HOME/.cache
        let c4 = resolve_agent_iphone_socket_candidates(
            None,
            None,
            None,
            None,
            Some("/run/user/1000"),
            Some("/home/u/.cache"),
            Some("/home/u"),
        );
        assert_eq!(
            c4,
            vec![
                PathBuf::from("/run/user/1000/agent-iphone/daemon.sock"),
                PathBuf::from("/home/u/.cache/agent-iphone/daemon.sock"),
                PathBuf::from("/home/u/.cache/agent-iphone/daemon.sock"),
            ]
        );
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

    #[cfg(unix)]
    #[tokio::test]
    async fn daemon_ipc_roundtrip_for_clipboard_alert_ax_action_and_control_lock() {
        use tokio::net::UnixListener;

        let dir = std::env::temp_dir().join(format!(
            "iosmux-usb-ipc-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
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
            "agent_iphone_runtime_dir": dir.to_string_lossy(),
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
        assert_eq!(recorded[6].1["operation"], "release");
        assert_eq!(recorded[6].1["end_keep_awake"], false);

        server_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
