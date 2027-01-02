use std::collections::HashSet;
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    IphoneSim,
    IpadSim,
    WatchSim,
    VisionSim,
    TvSim,
    DuoSim,
    #[serde(rename = "x86sim", alias = "x86_sim")]
    X86Sim,
    #[serde(rename = "x86sim_watch", alias = "x86_sim_watch")]
    X86SimWatch,
    #[serde(rename = "x86sim_vision", alias = "x86_sim_vision")]
    X86SimVision,
    #[serde(rename = "x86sim_tv", alias = "x86_sim_tv")]
    X86SimTv,
    #[serde(rename = "x86sim_duo", alias = "x86_sim_duo")]
    X86SimDuo,
    Vphone,
    PhysicalIphone,
    PhysicalIpad,
    MacCatalystIpa,
}

impl DeviceKind {
    pub fn is_ipad(&self) -> bool {
        matches!(self, DeviceKind::IpadSim | DeviceKind::PhysicalIpad)
    }

    pub fn is_watch(&self) -> bool {
        matches!(self, DeviceKind::WatchSim | DeviceKind::X86SimWatch)
    }

    pub fn is_vision(&self) -> bool {
        matches!(self, DeviceKind::VisionSim | DeviceKind::X86SimVision)
    }

    pub fn is_tv(&self) -> bool {
        matches!(self, DeviceKind::TvSim | DeviceKind::X86SimTv)
    }

    pub fn is_duo(&self) -> bool {
        matches!(self, DeviceKind::DuoSim | DeviceKind::X86SimDuo)
    }

    pub fn is_x86sim(&self) -> bool {
        matches!(
            self,
            DeviceKind::X86Sim
                | DeviceKind::X86SimWatch
                | DeviceKind::X86SimVision
                | DeviceKind::X86SimTv
                | DeviceKind::X86SimDuo
        )
    }

    pub fn is_simulator(&self) -> bool {
        matches!(
            self,
            DeviceKind::IphoneSim
                | DeviceKind::IpadSim
                | DeviceKind::WatchSim
                | DeviceKind::VisionSim
                | DeviceKind::TvSim
                | DeviceKind::DuoSim
                | DeviceKind::X86Sim
                | DeviceKind::X86SimWatch
                | DeviceKind::X86SimVision
                | DeviceKind::X86SimTv
                | DeviceKind::X86SimDuo
        )
    }

    /// Apple OS platform identifier (`ios`, `ipados`, `watchos`, `visionos`, `tvos`, `macos`).
    pub fn platform(&self) -> &'static str {
        match self {
            DeviceKind::IpadSim | DeviceKind::PhysicalIpad => "ipados",
            DeviceKind::WatchSim | DeviceKind::X86SimWatch => "watchos",
            DeviceKind::VisionSim | DeviceKind::X86SimVision => "visionos",
            DeviceKind::TvSim | DeviceKind::X86SimTv => "tvos",
            DeviceKind::MacCatalystIpa => "macos",
            DeviceKind::IphoneSim
            | DeviceKind::DuoSim
            | DeviceKind::X86Sim
            | DeviceKind::X86SimDuo
            | DeviceKind::Vphone
            | DeviceKind::PhysicalIphone => "ios",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DriverCapabilities {
    pub supports_source_build: bool,
    pub supports_arm64_ipa: bool,
    pub supports_simulator_app: bool,
    pub native_ax_tree: bool,
    pub instant_appearance: bool,
    pub deterministic_status_bar: bool,
    pub fast_resume: bool,
    pub split_view: bool,
    pub zero_wda: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AppArtifact {
    BundleId {
        id: String,
    },
    AppBundle {
        path: PathBuf,
    },
    IpaFile {
        path: PathBuf,
    },
    SourceRepo {
        url_or_path: String,
        scheme: Option<String>,
    },
}

impl AppArtifact {
    /// Heuristic classifier for CLI/MCP string targets.
    pub fn parse(input: &str) -> Self {
        let trimmed = input.trim();
        let effective = if trimmed.len() > 1 {
            let stripped = trimmed.trim_end_matches('/');
            if stripped.is_empty() { "/" } else { stripped }
        } else {
            trimmed
        };
        let lower = effective.to_ascii_lowercase();
        if lower.ends_with(".ipa") || lower.ends_with(".xcarchive") {
            return Self::IpaFile {
                path: PathBuf::from(effective),
            };
        }
        if lower.ends_with(".app") || lower.ends_with(".app.zip") {
            return Self::AppBundle {
                path: PathBuf::from(effective),
            };
        }
        if lower.starts_with("http://")
            || lower.starts_with("https://")
            || lower.starts_with("git@")
            || lower.ends_with(".git")
            || lower.ends_with(".xcodeproj")
            || lower.ends_with(".xcworkspace")
            || effective.contains('/')
        {
            return Self::SourceRepo {
                url_or_path: effective.to_string(),
                scheme: None,
            };
        }
        Self::BundleId {
            id: effective.to_string(),
        }
    }

    pub fn describe(&self) -> String {
        match self {
            Self::BundleId { id } => format!("bundle:{id}"),
            Self::AppBundle { path } => format!("app:{}", path.display()),
            Self::IpaFile { path } => format!("ipa:{}", path.display()),
            Self::SourceRepo { url_or_path, .. } => format!("source:{url_or_path}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Appearance {
    Light,
    Dark,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScrollDir {
    Up,
    Down,
    Left,
    Right,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TapTarget {
    Point { x: f32, y: f32 },
    Ref { ref_id: String },
    Text { query: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyAction {
    Home,
    Back,
    Enter,
    Escape,
    Delete,
    Tab,
    Named(String),
}

impl KeyAction {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "home" => Self::Home,
            "back" => Self::Back,
            "enter" | "return" => Self::Enter,
            "esc" | "escape" => Self::Escape,
            "delete" | "backspace" => Self::Delete,
            "tab" => Self::Tab,
            other => Self::Named(other.to_string()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettleResult {
    pub moved: bool,
    pub settled: bool,
    pub elapsed_ms: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoverResult {
    pub recovered: bool,
    pub method: String,
    pub elapsed_ms: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolLease {
    pub pool: String,
    pub phone: String,
    pub ttl_secs: u64,
    pub frozen: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct RectF32 {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl RectF32 {
    pub fn center(&self) -> (f32, f32) {
        (self.x + self.w * 0.5, self.y + self.h * 0.5)
    }
}

/// Concrete resolution receipt for a `tap_target` invocation, preserving the actual tapped
/// screen coordinates, matched AX node bounds, and selector/ref/source provenance in trajectory
/// logs even when post-action settle or `return_diff` follows.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResolvedTapTarget {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bounds: Option<RectF32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ref_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// How the tap target was resolved (e.g. `"point"`, `"ax_activation_point"`,
    /// `"ax_frame_center"`, `"ax_press_ref"`, `"session_ax_cache"`).
    pub source: String,
}

impl ResolvedTapTarget {
    pub fn from_point(x: f32, y: f32) -> Self {
        Self {
            x: Some(x),
            y: Some(y),
            bounds: None,
            ref_id: None,
            selector: None,
            node_id: None,
            role: None,
            label: None,
            source: "point".to_string(),
        }
    }

    pub fn from_ax_node(node: &AxNode, target: &TapTarget, source_override: Option<&str>) -> Self {
        let has_coords =
            node.activation_point.is_some() || node.frame.w > 0.0 || node.frame.h > 0.0;
        let (x, y) = if has_coords {
            let (tx, ty) = node.tap_point();
            (Some(tx), Some(ty))
        } else {
            (None, None)
        };
        let bounds = if node.frame.w > 0.0 || node.frame.h > 0.0 {
            Some(node.frame)
        } else {
            None
        };
        let ref_id = node.ref_id.clone().or_else(|| match target {
            TapTarget::Ref { ref_id } => Some(ref_id.clone()),
            _ => None,
        });
        let selector = match target {
            TapTarget::Text { query } => Some(query.clone()),
            _ => None,
        };
        let source = if let Some(s) = source_override {
            s.to_string()
        } else if node.activation_point.is_some() {
            "ax_activation_point".to_string()
        } else if bounds.is_some() {
            "ax_frame_center".to_string()
        } else {
            "ax_node".to_string()
        };
        Self {
            x,
            y,
            bounds,
            ref_id,
            selector,
            node_id: (!node.id.is_empty()).then(|| node.id.clone()),
            role: (!node.role.is_empty()).then(|| node.role.clone()),
            label: (!node.label.is_empty()).then(|| node.label.clone()),
            source,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AxSource {
    AgentDevice,
    Baguette,
    SimUse,
    Axe,
    X86Sim,
    VphoneUiTree,
    CoreDeviceZeroWda,
    Wda,
    OcrFallback,
}

/// Centralized secret/secure-field redaction (inspired by simee#4627/#4631 & sim-use#193).
pub fn is_secure_role_or_label(role: &str, label: &str) -> bool {
    let r = role.to_ascii_lowercase();
    let l = label.to_ascii_lowercase();
    r.contains("secure")
        || r.contains("password")
        || l.contains("password")
        || l.contains("passcode")
        || l.contains("secret")
        || l.contains("api key")
        || l.contains("api_key")
        || l.contains("api-key")
        || l.contains("private key")
        || l.contains("private_key")
        || l.contains("token")
        || l.contains("bearer")
        || l.contains("otp")
        || l.contains("totp")
        || l.contains("2fa")
        || l.contains("cvv")
        || l.contains("cvc")
        || l.contains("pin code")
        || l.contains("pin_code")
        || l.contains("verification code")
}

pub fn redact_secret_value(
    is_secure: bool,
    role: &str,
    label: &str,
    value: Option<String>,
) -> Option<String> {
    let val = value?;
    if val.is_empty() {
        return None;
    }
    if is_secure || is_secure_role_or_label(role, label) {
        Some("[REDACTED]".into())
    } else {
        Some(val)
    }
}

/// Parse a generation-pinned accessibility ref such as `@e12@a3f9` into
/// `("@e12", Some("a3f9"))`, while keeping bare refs like `@e12` 100% backward compatible
/// (`("@e12", None)`).
pub fn parse_generation_pinned_ref(ref_str: &str) -> (&str, Option<&str>) {
    let trimmed = ref_str.trim();
    if let Some(after_at) = trimmed.strip_prefix('@')
        && let Some(sep) = after_at.find('@')
    {
        let base_len = 1 + sep;
        let rev_prefix = &after_at[sep + 1..];
        if sep > 0 && !rev_prefix.is_empty() {
            return (&trimmed[..base_len], Some(rev_prefix));
        }
    }
    (trimmed, None)
}

/// Normalize an iOS / XCTest / AX / UIKit accessibility role name by stripping common
/// framework prefixes (`XCUIElementType`, `AX`, `UI`) and punctuation.
pub fn normalize_ax_role(role: &str) -> String {
    let mut s = role.trim().to_ascii_lowercase();
    for prefix in ["xcuielementtype", "ax", "ui"] {
        if let Some(stripped) = s.strip_prefix(prefix)
            && !stripped.is_empty()
        {
            s = stripped.to_string();
            break;
        }
    }
    s.retain(|c| c.is_ascii_alphanumeric());
    s
}

/// Unified cross-driver classification of interactive accessibility roles.
///
/// Static text (`AXStaticText`), images (`AXImage`), headings (`AXHeading`), and generic
/// layout containers (`AXGroup`, `AXScrollView`, `AXApplication`) are NOT interactive by default.
pub fn is_interactive_ax_role(role: &str) -> bool {
    matches!(
        normalize_ax_role(role).as_str(),
        "button"
            | "link"
            | "textfield"
            | "securetextfield"
            | "searchfield"
            | "textarea"
            | "textview"
            | "switch"
            | "toggle"
            | "checkbox"
            | "radiobutton"
            | "tab"
            | "tabbaritem"
            | "cell"
            | "menuitem"
            | "slider"
            | "stepper"
            | "segmentedcontrol"
            | "picker"
            | "pickerwheel"
            | "keyboardkey"
            | "key"
            | "popupbutton"
            | "combobox"
            | "disclosuretriangle"
    )
}

/// Bottom viewport height (pt) where iOS 27 Liquid Glass floating tab/search/tool bars sit.
const LIQUID_GLASS_BAR_ZONE_PT: f32 = 90.0;

/// Bottom viewport band (pt) occluded by iOS 27 Liquid Glass floating chrome.
const LIQUID_GLASS_OCCLUSION_BAND_PT: f32 = 40.0;

/// Tolerance (pt) when testing whether a flat-list node following a floating bottom bar
/// geometrically belongs to that bar's own controls (e.g. Back/Share `AXButton`s inside `AXToolbar`).
const LIQUID_GLASS_BAR_CHILD_TOLERANCE_PT: f32 = 6.0;

pub fn is_floating_bottom_bar_ax_role(role: &str) -> bool {
    let r = normalize_ax_role(role);
    r.contains("tabbar")
        || r.contains("toolbar")
        || r.contains("searchbar")
        || r.contains("floatingbar")
}

fn is_chrome_or_container_ax_role(role: &str) -> bool {
    let r = normalize_ax_role(role);
    is_floating_bottom_bar_ax_role(&r)
        || matches!(
            r.as_str(),
            "application"
                | "window"
                | "scrollview"
                | "table"
                | "collectionview"
                | "group"
                | "statusbar"
                | "navigationbar"
                | "tab"
                | "tabbaritem"
                | "searchfield"
        )
}

/// Apply the iOS 27 Liquid Glass bottom floating-bar occlusion heuristic across drivers.
///
/// When a floating bottom tab bar, toolbar, or search bar sits in the bottom 90pt of the
/// viewport, underlying content nodes that horizontally overlap the floating bar and either
/// intersect the bar's rect or have their tap point inside the bottom 40pt floating-bar band
/// are tagged `occluded = true` with `under = Some("liquid_glass:...")`. Explicit occlusion
/// already present on a node is preserved untouched.
///
/// Controls that appear in DFS pre-order after a floating bar and are geometrically contained
/// within that bar's frame (e.g., `AXButton` children inside a bottom `AXToolbar`/`AXTabBar`)
/// are exempted so toolbar controls are never falsely marked occluded.
pub fn apply_liquid_glass_occlusion(nodes: &mut [AxNode], point_height: f32) {
    apply_liquid_glass_occlusion_inner(nodes, point_height, None);
}

/// Variant of [`apply_liquid_glass_occlusion`] for hierarchical tree parsers that already know
/// the exact set of node indices belonging to floating bar subtrees (`exempt_indices`).
pub fn apply_liquid_glass_occlusion_with_exempt(
    nodes: &mut [AxNode],
    point_height: f32,
    exempt_indices: &HashSet<usize>,
) {
    apply_liquid_glass_occlusion_inner(nodes, point_height, Some(exempt_indices));
}

fn apply_liquid_glass_occlusion_inner(
    nodes: &mut [AxNode],
    point_height: f32,
    explicit_exempt: Option<&HashSet<usize>>,
) {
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
            if !is_floating_bottom_bar_ax_role(&n.role) {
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
        if node.occluded || is_chrome_or_container_ax_role(&node.role) {
            continue;
        }
        if explicit_exempt.is_some_and(|set| set.contains(&idx)) {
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
            if explicit_exempt.is_none()
                && idx > *bar_idx
                && nf.x >= bf.x - LIQUID_GLASS_BAR_CHILD_TOLERANCE_PT
                && nf.y >= bf.y - LIQUID_GLASS_BAR_CHILD_TOLERANCE_PT
                && node_right <= bar_right + LIQUID_GLASS_BAR_CHILD_TOLERANCE_PT
                && node_bottom <= bar_bottom + LIQUID_GLASS_BAR_CHILD_TOLERANCE_PT
            {
                // Node follows the floating bar in DFS pre-order and sits inside its bounds:
                // treat it as one of the floating bar's own controls (e.g. Back/Share AXButton).
                continue;
            }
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AxNode {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ref_id: Option<String>,
    pub role: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    pub clickable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hittable: Option<bool>,
    pub frame: RectF32,
    #[serde(default)]
    pub hidden_content_below: bool,
    #[serde(default)]
    pub occluded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub under: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activation_point: Option<(f32, f32)>,
    #[serde(default)]
    pub is_secure: bool,
}

impl AxNode {
    /// Preferred tap coordinate: explicit `accessibilityActivationPoint` if present, else frame center.
    pub fn tap_point(&self) -> (f32, f32) {
        self.activation_point.unwrap_or_else(|| self.frame.center())
    }

    pub fn display_ref(&self, idx: usize) -> String {
        self.ref_id
            .clone()
            .unwrap_or_else(|| format!("@e{}", idx + 1))
    }

    /// Returns `true` when this node belongs to the iOS system status bar band or indicators.
    pub fn is_status_bar(&self) -> bool {
        let role_l = self.role.to_ascii_lowercase();
        let label_l = self.label.to_ascii_lowercase();
        role_l.contains("statusbar")
            || role_l.contains("status_bar")
            || (self.frame.y >= 0.0
                && self.frame.y < 54.0
                && self.frame.h > 0.0
                && self.frame.h <= 44.0)
            || label_l.contains("battery power")
            || label_l == "cellular"
            || label_l.contains("wi-fi")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AxSnapshot {
    pub source: AxSource,
    pub point_width: f32,
    pub point_height: f32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub front_bundle_id: Option<String>,
    #[serde(default)]
    pub rev: String,
    #[serde(default)]
    pub screen_identity: String,
    pub nodes: Vec<AxNode>,
}

impl AxSnapshot {
    /// Sanitize secure values, fill missing `@eN` refs, and compute deterministic
    /// 64-bit `rev` hash + `screen_identity` (excluding volatile status-bar clocks).
    pub fn finalize(mut self) -> Self {
        for (i, node) in self.nodes.iter_mut().enumerate() {
            if node.ref_id.is_none() {
                node.ref_id = Some(format!("@e{}", i + 1));
            }
            if is_secure_role_or_label(&node.role, &node.label) {
                node.is_secure = true;
            }
            node.value =
                redact_secret_value(node.is_secure, &node.role, &node.label, node.value.take());
        }
        self.rev = self.compute_rev();
        self.screen_identity = self.compute_screen_identity();
        self
    }

    /// 64-bit FNV-1a hash over normalized AX nodes (ignoring status bar / volatile clocks).
    pub fn compute_rev(&self) -> String {
        let mut h: u64 = 0xcbf29ce484222325;
        let mix = |h: &mut u64, s: &str| {
            for b in s.as_bytes() {
                *h ^= *b as u64;
                *h = h.wrapping_mul(0x100000001b3);
            }
            *h ^= 0xff;
            *h = h.wrapping_mul(0x100000001b3);
        };
        if let Some(b) = &self.front_bundle_id {
            mix(&mut h, b);
        }
        let structured_count = self
            .nodes
            .iter()
            .filter(|n| {
                let r = n.role.to_ascii_lowercase();
                !matches!(r.as_str(), "text" | "ocr" | "statictext") && !n.is_status_bar()
            })
            .count();
        let has_native_structure = structured_count >= 3;

        let mut item_keys: Vec<String> = Vec::with_capacity(self.nodes.len());
        for n in &self.nodes {
            if n.is_status_bar() {
                continue;
            }
            let role_l = n.role.to_ascii_lowercase();
            // Ignore sporadic supplemental OCR / anonymous text nodes on screens with rich native AX structure.
            if has_native_structure
                && !n.clickable
                && matches!(role_l.as_str(), "ocr" | "text")
                && (n.id.is_empty() || n.id.starts_with('@'))
            {
                continue;
            }
            // Quantize frame (origin + dimensions) and activation point to 4pt buckets
            // to absorb 1pt jitter while invalidating rev when elements grow/shrink or shift tap targets.
            let qx = (n.frame.x / 4.0).round() as i32;
            let qy = (n.frame.y / 4.0).round() as i32;
            let qw = (n.frame.w / 4.0).round() as i32;
            let qh = (n.frame.h / 4.0).round() as i32;
            let ap_part = match n.activation_point {
                Some((ax, ay)) => format!(
                    "|ap:{},{}",
                    (ax / 4.0).round() as i32,
                    (ay / 4.0).round() as i32
                ),
                None => String::new(),
            };
            item_keys.push(format!(
                "{}|{}|{}|{}|{}|{qx},{qy},{qw},{qh}{ap_part}",
                n.role,
                n.label,
                n.value.as_deref().unwrap_or(""),
                if n.clickable { '1' } else { '0' },
                if n.occluded { 'c' } else { 'v' },
            ));
        }
        item_keys.sort();
        for k in &item_keys {
            mix(&mut h, k);
        }
        format!("{h:016x}")
    }

    /// Structured screen identity (`front_bundle|heading|sheet/alert`), inspired by simee#4623.
    pub fn compute_screen_identity(&self) -> String {
        let front = self.front_bundle_id.as_deref().unwrap_or("unknown");
        let heading = self
            .nodes
            .iter()
            .find(|n| {
                let r = n.role.to_ascii_lowercase();
                (r.contains("heading") || r.contains("navigationbar") || r.contains("title"))
                    && !n.label.is_empty()
            })
            .map(|n| n.label.as_str())
            .unwrap_or("");
        let alert = self
            .nodes
            .iter()
            .find(|n| {
                let r = n.role.to_ascii_lowercase();
                r.contains("alert") || r.contains("sheet") || r.contains("dialog")
            })
            .map(|n| {
                if n.label.is_empty() {
                    n.role.as_str()
                } else {
                    n.label.as_str()
                }
            })
            .unwrap_or("");
        if alert.is_empty() && heading.is_empty() {
            front.to_string()
        } else if alert.is_empty() {
            format!("{front}|{heading}")
        } else {
            format!("{front}|{heading}|overlay:{alert}")
        }
    }

    /// Extract right-pane nodes on iPad SplitView layouts (`x >= detail_x_ratio * point_width`).
    pub fn split_view_detail_nodes(&self, detail_x_ratio: f32) -> Vec<&AxNode> {
        let cutoff = self.point_width * detail_x_ratio;
        self.nodes.iter().filter(|n| n.frame.x >= cutoff).collect()
    }

    /// Case-insensitive substring check across all node labels, values, identifiers, and `screen_identity`.
    pub fn contains_text(&self, needle: &str) -> bool {
        let q = needle.trim().to_ascii_lowercase();
        if q.is_empty() {
            return true;
        }
        if self.screen_identity.to_ascii_lowercase().contains(&q) {
            return true;
        }
        self.nodes.iter().any(|n| {
            n.label.to_ascii_lowercase().contains(&q)
                || n.id.to_ascii_lowercase().contains(&q)
                || n.value
                    .as_deref()
                    .is_some_and(|v| v.to_ascii_lowercase().contains(&q))
        })
    }

    /// Query all nodes matching a CSS-like selector (`@eN`, `id:...`, `#id`, `role:...`,
    /// `button:Label`, `text~=glob`, or plain label/substring).
    pub fn query_selector(&self, raw: &str) -> Vec<&AxNode> {
        crate::selector::Selector::parse(raw).query(self)
    }

    /// Return the highest-priority node matching a CSS-like selector.
    pub fn find_first_selector(&self, raw: &str) -> Option<&AxNode> {
        crate::selector::Selector::parse(raw).find_first(self)
    }

    /// Hit-test a point `(x, y)` in screen points and return the deepest non-occluded node.
    pub fn node_at_point(&self, x: f32, y: f32) -> Option<&AxNode> {
        crate::selector::node_at_point(self, x, y)
    }

    /// Resolve a `TapTarget` (`Ref` or `Text`/selector) to a concrete node.
    pub fn resolve_target(&self, target: &TapTarget) -> Option<&AxNode> {
        match target {
            TapTarget::Point { .. } => None,
            TapTarget::Ref { ref_id } => {
                crate::selector::Selector::Ref(ref_id.trim().to_string()).find_first(self)
            }
            TapTarget::Text { query } => self.find_first_selector(query),
        }
    }

    /// Resolve a `TapTarget` (`Ref` or `Text`/selector), returning an explicit `STALE_REF` error
    /// when a generation-pinned `@eN@<rev_prefix>` ref does not match this snapshot's `rev`.
    pub fn resolve_target_checked(
        &self,
        target: &TapTarget,
        cmd: &str,
    ) -> crate::error::Result<&AxNode> {
        match target {
            TapTarget::Point { .. } => Err(crate::error::IosmuxError::CommandFailed {
                cmd: cmd.to_string(),
                stderr: "cannot resolve raw Point target as an AX node".into(),
            }),
            TapTarget::Ref { ref_id } => {
                crate::selector::Selector::Ref(ref_id.trim().to_string()).resolve_checked(self, cmd)
            }
            TapTarget::Text { query } => {
                crate::selector::Selector::parse(query).resolve_checked(self, cmd)
            }
        }
    }

    /// Token-efficient compact rendering for LLMs & CLI (3-5x smaller than pretty JSON).
    pub fn to_compact_text(&self, interactive_only: bool, max_nodes: Option<usize>) -> String {
        let mut lines = Vec::new();
        let front = self.front_bundle_id.as_deref().unwrap_or("-");
        lines.push(format!(
            "screen {}x{} pt · front {} · rev {} · id {} · nodes {}",
            self.point_width as i32,
            self.point_height as i32,
            front,
            if self.rev.is_empty() { "-" } else { &self.rev },
            if self.screen_identity.is_empty() {
                "-"
            } else {
                &self.screen_identity
            },
            self.nodes.len()
        ));
        let filtered: Vec<(usize, &AxNode)> = self
            .nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| !interactive_only || n.clickable)
            .collect();
        let total = filtered.len();
        let limit = max_nodes.unwrap_or(total);
        for (i, n) in filtered.iter().take(limit) {
            let ref_id = n.display_ref(*i);
            let (cx, cy) = n.tap_point();
            let mut flags = Vec::new();
            if n.occluded {
                if let Some(u) = &n.under {
                    flags.push(format!("[covered:{u}]"));
                } else {
                    flags.push("[covered]".into());
                }
            }
            if n.is_secure {
                flags.push("[secure]".into());
            }
            if n.hidden_content_below {
                flags.push("[more-below]".into());
            }
            let val_part = n
                .value
                .as_deref()
                .map(|v| format!(" val=\"{v}\""))
                .unwrap_or_default();
            let id_part =
                if !n.id.is_empty() && n.id != ref_id && n.id != ref_id.trim_start_matches('@') {
                    if n.id.contains(char::is_whitespace) {
                        format!(" id=\"{}\"", n.id)
                    } else {
                        format!(" id={}", n.id)
                    }
                } else {
                    String::new()
                };
            let flag_part = if flags.is_empty() {
                String::new()
            } else {
                format!(" {}", flags.join(" "))
            };
            lines.push(format!(
                "{ref_id} {} \"{}\"{val_part}{id_part}{flag_part} ({:.0},{:.0})",
                n.role, n.label, cx, cy
            ));
        }
        if total > limit {
            lines.push(format!(
                "... ({} more nodes truncated; pass --all or higher limit)",
                total - limit
            ));
        }
        lines.join("\n")
    }

    /// Compact diff against a previous snapshot; returns `"The screen did not change."` if `rev` matches.
    pub fn diff_against(&self, prev: &AxSnapshot) -> String {
        if !self.rev.is_empty() && self.rev == prev.rev {
            return format!("The screen did not change. (rev {})", self.rev);
        }
        let prev_keys: HashSet<String> = prev
            .nodes
            .iter()
            .map(|n| {
                format!(
                    "{}|{}|{}",
                    n.role,
                    n.label,
                    n.value.as_deref().unwrap_or("")
                )
            })
            .collect();
        let cur_keys: HashSet<String> = self
            .nodes
            .iter()
            .map(|n| {
                format!(
                    "{}|{}|{}",
                    n.role,
                    n.label,
                    n.value.as_deref().unwrap_or("")
                )
            })
            .collect();

        let mut lines = vec![format!(
            "diff rev {} -> {} · front {} · id {}",
            prev.rev,
            self.rev,
            self.front_bundle_id.as_deref().unwrap_or("-"),
            self.screen_identity
        )];
        let mut added = 0usize;
        for (i, n) in self.nodes.iter().enumerate() {
            let k = format!(
                "{}|{}|{}",
                n.role,
                n.label,
                n.value.as_deref().unwrap_or("")
            );
            if !prev_keys.contains(&k) {
                let (cx, cy) = n.tap_point();
                lines.push(format!(
                    "+ {} {} \"{}\" ({:.0},{:.0})",
                    n.display_ref(i),
                    n.role,
                    n.label,
                    cx,
                    cy
                ));
                added += 1;
            }
        }
        let mut removed = 0usize;
        for n in &prev.nodes {
            let k = format!(
                "{}|{}|{}",
                n.role,
                n.label,
                n.value.as_deref().unwrap_or("")
            );
            if !cur_keys.contains(&k) {
                lines.push(format!("- {} \"{}\"", n.role, n.label));
                removed += 1;
            }
        }
        if added == 0 && removed == 0 {
            lines.push("(layout positions changed; node labels unchanged)".into());
        }
        lines.join("\n")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrameMeta {
    pub path: PathBuf,
    pub width: u32,
    pub height: u32,
    pub bytes: u64,
    pub captured_at: DateTime<Utc>,
}

/// Raw in-memory RGB24 frame for zero-disk-I/O image pipelines (MCP inline JPEG, Set-of-Mark).
#[derive(Debug, Clone)]
pub struct RgbFrame {
    pub width: u32,
    pub height: u32,
    pub rgb: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus {
    Ready,
    Parked,
    Degraded,
    Unavailable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthReport {
    pub device_id: String,
    pub kind: DeviceKind,
    pub status: HealthStatus,
    pub summary: String,
    #[serde(default)]
    pub details: Vec<String>,
    pub checked_at: DateTime<Utc>,
}

impl HealthReport {
    pub fn unavailable(
        device_id: impl Into<String>,
        kind: DeviceKind,
        summary: impl Into<String>,
    ) -> Self {
        Self {
            device_id: device_id.into(),
            kind,
            status: HealthStatus::Unavailable,
            summary: summary.into(),
            details: Vec::new(),
            checked_at: Utc::now(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RouteRequest {
    pub artifact: Option<AppArtifact>,
    #[serde(default)]
    pub form_factors: Vec<String>,
    #[serde(default)]
    pub driver_override: Vec<String>,
    #[serde(default)]
    pub require_native_ax: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteCandidate {
    pub device_id: String,
    pub kind: DeviceKind,
    pub score: i32,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteDecision {
    pub target: String,
    pub lane: String,
    pub selected: Vec<RouteCandidate>,
    pub rejected: Vec<(String, String)>,
}

/// Device orientation for rotation testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceOrientation {
    Portrait,
    PortraitUpsideDown,
    LandscapeLeft,
    LandscapeRight,
}

impl DeviceOrientation {
    pub fn as_sim_arg(self) -> &'static str {
        match self {
            Self::Portrait => "portrait",
            Self::PortraitUpsideDown => "portraitUpsideDown",
            Self::LandscapeLeft => "landscapeLeft",
            Self::LandscapeRight => "landscapeRight",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        let norm = s.trim().to_ascii_lowercase().replace('-', "_");
        match norm.as_str() {
            "portrait" | "p" | "0" => Some(Self::Portrait),
            "portrait_upside_down" | "portraitupsidedown" | "upsidedown" | "180" => {
                Some(Self::PortraitUpsideDown)
            }
            "landscape_left" | "landscapeleft" | "landscape" | "left" | "90" => {
                Some(Self::LandscapeLeft)
            }
            "landscape_right" | "landscaperight" | "right" | "270" => Some(Self::LandscapeRight),
            _ => None,
        }
    }
}

/// Physical/system hardware button or device event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HardwareAction {
    Shake,
    MemoryWarning,
    AppSwitcher,
    Lock,
    Side,
    VolumeUp,
    VolumeDown,
    Siri,
    ActionButton,
    Wallet,
    Mute,
}

impl HardwareAction {
    pub fn parse_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "shake" => Some(Self::Shake),
            "memory_warning" | "memwarn" | "memory-warning" => Some(Self::MemoryWarning),
            "app_switcher" | "appswitcher" | "app-switcher" => Some(Self::AppSwitcher),
            "lock" => Some(Self::Lock),
            "side" | "power" => Some(Self::Side),
            "volume_up" | "volup" | "volume-up" => Some(Self::VolumeUp),
            "volume_down" | "voldown" | "volume-down" => Some(Self::VolumeDown),
            "siri" => Some(Self::Siri),
            "action" | "action_button" | "action-button" => Some(Self::ActionButton),
            "wallet" | "apple_pay" => Some(Self::Wallet),
            "mute" | "ringer" => Some(Self::Mute),
            _ => None,
        }
    }
}

/// iOS Dynamic Type (`UIContentSizeCategory`) setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DynamicTypeSize {
    ExtraSmall,
    Small,
    Medium,
    Large,
    ExtraLarge,
    ExtraExtraLarge,
    ExtraExtraExtraLarge,
    AccessibilityMedium,
    AccessibilityLarge,
    AccessibilityExtraLarge,
    AccessibilityExtraExtraLarge,
    AccessibilityExtraExtraExtraLarge,
    Increment,
    Decrement,
}

impl DynamicTypeSize {
    pub fn as_simctl_arg(self) -> &'static str {
        match self {
            Self::ExtraSmall => "extra-small",
            Self::Small => "small",
            Self::Medium => "medium",
            Self::Large => "large",
            Self::ExtraLarge => "extra-large",
            Self::ExtraExtraLarge => "extra-extra-large",
            Self::ExtraExtraExtraLarge => "extra-extra-extra-large",
            Self::AccessibilityMedium => "accessibility-medium",
            Self::AccessibilityLarge => "accessibility-large",
            Self::AccessibilityExtraLarge => "accessibility-extra-large",
            Self::AccessibilityExtraExtraLarge => "accessibility-extra-extra-large",
            Self::AccessibilityExtraExtraExtraLarge => "accessibility-extra-extra-extra-large",
            Self::Increment => "increment",
            Self::Decrement => "decrement",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "extra-small" | "xs" => Some(Self::ExtraSmall),
            "small" | "s" => Some(Self::Small),
            "medium" | "m" => Some(Self::Medium),
            "large" | "l" | "default" => Some(Self::Large),
            "extra-large" | "xl" => Some(Self::ExtraLarge),
            "extra-extra-large" | "xxl" => Some(Self::ExtraExtraLarge),
            "extra-extra-extra-large" | "xxxl" => Some(Self::ExtraExtraExtraLarge),
            "accessibility-medium" | "ax1" | "ax-m" => Some(Self::AccessibilityMedium),
            "accessibility-large" | "ax2" | "ax-l" => Some(Self::AccessibilityLarge),
            "accessibility-extra-large" | "ax3" | "ax-xl" => Some(Self::AccessibilityExtraLarge),
            "accessibility-extra-extra-large" | "ax4" | "ax-xxl" => {
                Some(Self::AccessibilityExtraExtraLarge)
            }
            "accessibility-extra-extra-extra-large" | "ax5" | "ax-xxxl" => {
                Some(Self::AccessibilityExtraExtraExtraLarge)
            }
            "increment" | "inc" | "+" => Some(Self::Increment),
            "decrement" | "dec" | "-" => Some(Self::Decrement),
            _ => None,
        }
    }
}

/// Visual accessibility toggles (iOS Settings > Accessibility > Display & Motion).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct A11ySettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub increase_contrast: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reduce_transparency: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reduce_motion: Option<bool>,
}

/// Deterministic iOS status bar override (or `clear: true` to restore live status bar).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StatusBarSpec {
    #[serde(default)]
    pub clear: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_network: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wifi_bars: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cellular_bars: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub battery_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub battery_level: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_name: Option<String>,
}

/// TCC privacy permission mutation action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyAction {
    Grant,
    Revoke,
    Reset,
}

impl PrivacyAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Grant => "grant",
            Self::Revoke => "revoke",
            Self::Reset => "reset",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "grant" | "allow" => Some(Self::Grant),
            "revoke" | "deny" => Some(Self::Revoke),
            "reset" | "clear" => Some(Self::Reset),
            _ => None,
        }
    }
}

/// Biometric simulation action (Face ID / Touch ID / Optic ID).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BiometricAction {
    Enroll,
    Unenroll,
    Match,
    NoMatch,
}

impl BiometricAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enroll => "enroll",
            Self::Unenroll => "unenroll",
            Self::Match => "match",
            Self::NoMatch => "nomatch",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "enroll" => Some(Self::Enroll),
            "unenroll" => Some(Self::Unenroll),
            "match" | "pass" | "succeed" => Some(Self::Match),
            "nomatch" | "no_match" | "no-match" | "fail" => Some(Self::NoMatch),
            _ => None,
        }
    }
}

/// Biometric sensor type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BiometricKind {
    #[default]
    Face,
    Touch,
    Optic,
}

impl BiometricKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Face => "face",
            Self::Touch => "touch",
            Self::Optic => "optic",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "face" | "faceid" | "face_id" => Some(Self::Face),
            "touch" | "touchid" | "touch_id" => Some(Self::Touch),
            "optic" | "opticid" | "optic_id" => Some(Self::Optic),
            _ => None,
        }
    }
}

/// Simulated GPS location, built-in scenario, moving waypoint route, or clear.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum LocationSpec {
    Point {
        lat: f64,
        lon: f64,
    },
    Clear,
    Scenario {
        name: String,
    },
    Route {
        waypoints: Vec<(f64, f64)>,
        #[serde(default)]
        speed_mps: Option<f64>,
        #[serde(default)]
        interval_secs: Option<f64>,
    },
}

/// Installed iOS application metadata returned by `list_apps`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledApp {
    pub bundle_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub app_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_path: Option<String>,
}

/// Rich launch options for starting an iOS app with custom arguments and environment variables.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LaunchOptions {
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub terminate_running: bool,
}

/// Screen video recording control action.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum RecordAction {
    Start {
        out_path: PathBuf,
        #[serde(default)]
        max_secs: Option<u32>,
    },
    Stop,
    Status,
    Clip {
        out_path: PathBuf,
        seconds: u32,
    },
}

/// Zero-proxy iOS network traffic capture and URLSession HTTP mocking actions.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum NetworkAction {
    Capture {
        bundle_id: String,
        enable: bool,
        #[serde(default)]
        relaunch: bool,
    },
    Log {
        #[serde(default)]
        bundle_id: Option<String>,
        #[serde(default)]
        filter: Option<String>,
    },
    Clear,
    MockAdd {
        url: String,
        #[serde(default)]
        status: Option<u16>,
        #[serde(default)]
        body: Option<String>,
        #[serde(default)]
        body_file: Option<PathBuf>,
        #[serde(default)]
        latency_ms: Option<u64>,
        #[serde(default)]
        fail: Option<String>,
    },
    MockList,
    MockRemove {
        id: String,
    },
    MockClear,
}

/// Virtual iOS hardware sensors & background task simulation actions.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "sensor", rename_all = "snake_case")]
pub enum SensorAction {
    Camera {
        mode: String,
        #[serde(default)]
        source: Option<String>,
    },
    Motion {
        mode: String,
        #[serde(default)]
        preset: Option<String>,
        #[serde(default)]
        attitude: Option<String>,
        #[serde(default)]
        gravity: Option<String>,
        #[serde(default)]
        file: Option<PathBuf>,
    },
    Nfc {
        mode: String,
        #[serde(default)]
        file: Option<PathBuf>,
    },
    Bluetooth {
        mode: String,
        #[serde(default)]
        file: Option<PathBuf>,
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        characteristic: Option<String>,
        #[serde(default)]
        value: Option<String>,
    },
    BgTask {
        bundle_id: String,
        #[serde(default)]
        identifier: Option<String>,
        #[serde(default)]
        expire: bool,
    },
    AudioRecord {
        out_path: PathBuf,
        secs: u32,
    },
    Haptics {
        mode: String,
    },
}

/// Real-time frame-pacing, FPS, and GPU jank profile captured from the display pipeline.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FpsProfileReport {
    pub duration_ms: u64,
    pub frames_delivered: u64,
    pub delivered_fps: f64,
    pub gap_p50_ms: f64,
    pub gap_p90_ms: f64,
    pub gap_p99_ms: f64,
    pub gap_max_ms: f64,
    pub jank_frames_over_33ms: u64,
    pub gpu_age_avg_ms: f64,
    pub gpu_age_max_ms: f64,
    pub source: String,
}

/// Metadata for a saved reflink device state snapshot (e.g., `x86sim saved`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedStateInfo {
    pub name: String,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub runtime: Option<String>,
    #[serde(default)]
    pub home_reached: bool,
    #[serde(default)]
    pub size_mb: Option<u64>,
    #[serde(default)]
    pub path: Option<String>,
}

/// Device environmental / network / thermal condition inducer (Round 24).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceCondition {
    Network3G,
    NetworkLte,
    NetworkVeryBad,
    NetworkLoss100,
    NetworkWifi,
    ThermalFair,
    ThermalSerious,
    ThermalCritical,
    LowPowerOn,
    LowPowerOff,
    Reset,
}

impl DeviceCondition {
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "3g" | "network_3g" | "network3g" => Some(Self::Network3G),
            "lte" | "4g" | "network_lte" | "networklte" => Some(Self::NetworkLte),
            "very_bad" | "bad" | "network_very_bad" => Some(Self::NetworkVeryBad),
            "loss100" | "offline" | "network_loss100" | "100_loss" => Some(Self::NetworkLoss100),
            "wifi" | "network_wifi" => Some(Self::NetworkWifi),
            "thermal_fair" => Some(Self::ThermalFair),
            "thermal_serious" => Some(Self::ThermalSerious),
            "thermal_critical" => Some(Self::ThermalCritical),
            "low_power_on" | "low_power" | "lpm_on" => Some(Self::LowPowerOn),
            "low_power_off" | "lpm_off" => Some(Self::LowPowerOff),
            "reset" | "clear" | "normal" => Some(Self::Reset),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Network3G => "network_3g",
            Self::NetworkLte => "network_lte",
            Self::NetworkVeryBad => "network_very_bad",
            Self::NetworkLoss100 => "network_loss100",
            Self::NetworkWifi => "network_wifi",
            Self::ThermalFair => "thermal_fair",
            Self::ThermalSerious => "thermal_serious",
            Self::ThermalCritical => "thermal_critical",
            Self::LowPowerOn => "low_power_on",
            Self::LowPowerOff => "low_power_off",
            Self::Reset => "reset",
        }
    }
}

/// Standard iOS system edge-swipe gestures (Round 24).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeSwipeKind {
    ControlCenter,
    NotificationCenter,
    BackEdge,
    HomeIndicator,
}

impl EdgeSwipeKind {
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "control_center" | "cc" => Some(Self::ControlCenter),
            "notification_center" | "nc" | "notifications" => Some(Self::NotificationCenter),
            "back" | "back_edge" | "left_edge" => Some(Self::BackEdge),
            "home" | "home_indicator" | "bottom" => Some(Self::HomeIndicator),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ControlCenter => "control_center",
            Self::NotificationCenter => "notification_center",
            Self::BackEdge => "back_edge",
            Self::HomeIndicator => "home_indicator",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ax_snapshot_computes_rev_redacts_secrets_and_diffs() {
        let s1 = AxSnapshot {
            source: AxSource::X86Sim,
            point_width: 402.0,
            point_height: 874.0,
            front_bundle_id: Some("com.apple.Preferences".into()),
            rev: String::new(),
            screen_identity: String::new(),
            nodes: vec![
                AxNode {
                    id: "pw".into(),
                    role: "secureTextField".into(),
                    label: "Password".into(),
                    value: Some("super-secret-123".into()),
                    clickable: true,
                    frame: RectF32 {
                        x: 20.0,
                        y: 100.0,
                        w: 360.0,
                        h: 44.0,
                    },
                    ..Default::default()
                },
                AxNode {
                    id: "gen".into(),
                    role: "button".into(),
                    label: "General".into(),
                    clickable: true,
                    frame: RectF32 {
                        x: 20.0,
                        y: 200.0,
                        w: 360.0,
                        h: 44.0,
                    },
                    ..Default::default()
                },
            ],
        }
        .finalize();

        assert_eq!(s1.nodes[0].value.as_deref(), Some("[REDACTED]"));
        assert!(s1.nodes[0].is_secure);
        assert_eq!(s1.rev.len(), 16);
        assert!(
            s1.diff_against(&s1)
                .starts_with("The screen did not change.")
        );
        let compact = s1.to_compact_text(true, None);
        assert!(compact.contains("@e1"));
        assert!(compact.contains("[REDACTED]"));
        assert!(!compact.contains("super-secret-123"));

        // Status-bar band jitter (y >= 0 && y < 54, 0 < h <= 44) should not invalidate rev.
        let mut s2 = s1.clone();
        s2.nodes.push(AxNode {
            id: "clock".into(),
            role: "text".into(),
            label: "9:42".into(),
            frame: RectF32 {
                x: 20.0,
                y: 0.0,
                w: 50.0,
                h: 22.0,
            },
            ..Default::default()
        });
        assert!(s2.nodes.last().unwrap().is_status_bar());
        let s2 = s2.finalize();
        assert_eq!(s1.rev, s2.rev);

        // Zero-height default frame should not be misclassified as a status bar.
        let default_btn = AxNode {
            id: "unplaced".into(),
            role: "button".into(),
            label: "Continue".into(),
            ..Default::default()
        };
        assert!(!default_btn.is_status_bar());

        // Supplemental OCR/anonymous text echoes on a structured screen (>=3 native nodes)
        // must not cause spurious rev invalidation.
        let mut s3 = s1.clone();
        s3.nodes.push(AxNode {
            id: "about".into(),
            role: "button".into(),
            label: "About".into(),
            clickable: true,
            frame: RectF32 {
                x: 20.0,
                y: 300.0,
                w: 360.0,
                h: 44.0,
            },
            ..Default::default()
        });
        let s3 = s3.finalize();
        let mut s4 = s3.clone();
        s4.nodes.push(AxNode {
            id: "@e29".into(),
            ref_id: Some("@e29".into()),
            role: "text".into(),
            label: "About".into(),
            clickable: false,
            frame: RectF32 {
                x: 100.0,
                y: 320.0,
                w: 40.0,
                h: 16.0,
            },
            ..Default::default()
        });
        let s4 = s4.finalize();
        assert_eq!(s3.rev, s4.rev);
    }

    #[test]
    fn artifact_parse_handles_xcarchive_app_zip_and_trailing_slashes() {
        assert_eq!(
            AppArtifact::parse("/tmp/MyApp.xcarchive/"),
            AppArtifact::IpaFile {
                path: PathBuf::from("/tmp/MyApp.xcarchive"),
            }
        );
        assert_eq!(
            AppArtifact::parse("/tmp/MyApp.app/"),
            AppArtifact::AppBundle {
                path: PathBuf::from("/tmp/MyApp.app"),
            }
        );
        assert!(matches!(
            AppArtifact::parse("/tmp/MyApp.app.zip"),
            AppArtifact::AppBundle { .. }
        ));
        assert_eq!(
            AppArtifact::parse("/"),
            AppArtifact::SourceRepo {
                url_or_path: "/".into(),
                scheme: None,
            }
        );
    }

    #[test]
    fn compute_rev_invalidates_on_size_or_activation_point_change() {
        let base = AxSnapshot {
            source: AxSource::Axe,
            point_width: 393.0,
            point_height: 852.0,
            front_bundle_id: Some("com.example.App".into()),
            rev: String::new(),
            screen_identity: String::new(),
            nodes: vec![AxNode {
                id: "cta".into(),
                role: "AXButton".into(),
                label: "Continue".into(),
                clickable: true,
                frame: RectF32 {
                    x: 20.0,
                    y: 400.0,
                    w: 353.0,
                    h: 52.0,
                },
                ..Default::default()
            }],
        }
        .finalize();

        // Shrinking width at fixed (x, y) must change rev.
        let mut shrunk = base.clone();
        shrunk.nodes[0].frame.w = 120.0;
        let shrunk = shrunk.finalize();
        assert_ne!(base.rev, shrunk.rev);

        // Changing height at fixed (x, y) must change rev.
        let mut taller = base.clone();
        taller.nodes[0].frame.h = 84.0;
        let taller = taller.finalize();
        assert_ne!(base.rev, taller.rev);

        // Adding/moving activation_point must change rev.
        let mut shifted_ap = base.clone();
        shifted_ap.nodes[0].activation_point = Some((260.0, 426.0));
        let shifted_ap = shifted_ap.finalize();
        assert_ne!(base.rev, shifted_ap.rev);

        // Sub-pixel / 1pt jitter within the 4pt bucket keeps rev stable.
        let mut jittered = base.clone();
        jittered.nodes[0].frame.w = 353.4;
        let jittered = jittered.finalize();
        assert_eq!(base.rev, jittered.rev);
    }

    #[test]
    fn parse_generation_pinned_ref_supports_pinned_and_bare_refs() {
        assert_eq!(
            parse_generation_pinned_ref("@e12@a3f9"),
            ("@e12", Some("a3f9"))
        );
        assert_eq!(
            parse_generation_pinned_ref("  @e1@deadbeef  "),
            ("@e1", Some("deadbeef"))
        );
        assert_eq!(parse_generation_pinned_ref("@e12"), ("@e12", None));
        assert_eq!(parse_generation_pinned_ref("@e12@"), ("@e12@", None));
        assert_eq!(
            parse_generation_pinned_ref("user@example.com"),
            ("user@example.com", None)
        );
    }

    #[test]
    fn interactive_ax_role_excludes_static_text_images_headings_and_groups() {
        for static_role in [
            "AXStaticText",
            "StaticText",
            "AXImage",
            "Image",
            "AXHeading",
            "Heading",
            "AXGroup",
            "Group",
            "Application",
            "ScrollView",
        ] {
            assert!(
                !is_interactive_ax_role(static_role),
                "expected `{static_role}` to be non-interactive"
            );
        }
        for interactive_role in [
            "AXButton",
            "Button",
            "XCUIElementTypeSwitch",
            "AXTextField",
            "AXSecureTextField",
            "AXSlider",
            "AXCell",
            "AXTab",
            "AXLink",
        ] {
            assert!(
                is_interactive_ax_role(interactive_role),
                "expected `{interactive_role}` to be interactive"
            );
        }
    }

    #[test]
    fn liquid_glass_occlusion_exempts_toolbar_child_buttons_while_occluding_content_behind() {
        let mut nodes = vec![
            AxNode {
                id: "scrolled_cta".into(),
                role: "AXButton".into(),
                label: "Buy Now".into(),
                clickable: true,
                frame: RectF32 {
                    x: 16.0,
                    y: 786.0,
                    w: 361.0,
                    h: 44.0,
                },
                ..Default::default()
            },
            AxNode {
                id: "bottom_toolbar".into(),
                role: "AXToolbar".into(),
                label: "Browser Toolbar".into(),
                clickable: false,
                frame: RectF32 {
                    x: 12.0,
                    y: 784.0,
                    w: 369.0,
                    h: 56.0,
                },
                ..Default::default()
            },
            AxNode {
                id: "tb_back".into(),
                role: "AXButton".into(),
                label: "Back".into(),
                clickable: true,
                frame: RectF32 {
                    x: 24.0,
                    y: 790.0,
                    w: 44.0,
                    h: 44.0,
                },
                ..Default::default()
            },
            AxNode {
                id: "tb_share".into(),
                role: "AXButton".into(),
                label: "Share".into(),
                clickable: true,
                frame: RectF32 {
                    x: 320.0,
                    y: 790.0,
                    w: 44.0,
                    h: 44.0,
                },
                ..Default::default()
            },
        ];

        apply_liquid_glass_occlusion(&mut nodes, 852.0);

        assert!(
            nodes[0].occluded,
            "scrolled content AXButton behind toolbar must be occluded"
        );
        assert_eq!(
            nodes[0].under.as_deref(),
            Some("liquid_glass:AXToolbar(Browser Toolbar)")
        );
        assert!(!nodes[1].occluded, "toolbar itself must stay unoccluded");
        assert!(
            !nodes[2].occluded,
            "Back AXButton inside bottom AXToolbar must stay unoccluded"
        );
        assert!(
            !nodes[3].occluded,
            "Share AXButton inside bottom AXToolbar must stay unoccluded"
        );
    }
}
