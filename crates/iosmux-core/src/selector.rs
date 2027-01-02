//! Round 18 + Round 21: Unified CSS-like & Spatial Accessibility `Selector` Engine,
//! Coordinate Hit-Testing, and Cross-Driver Scoped Scroll-Into-View.
//!
//! Supported selector grammar (zero external dependencies, zero ReDoS risk):
//! - `@eN` — exact accessibility ref (`@e1`, `@e12`) or node `id`
//! - `id:<identifier>` — exact accessibility identifier (`#identifier` shorthand also supported)
//! - `role:<role>` — match nodes by AX role (`button`, `switch`, `cell`, `textfield`, ...)
//! - `<role>:<label>` — combined role + label when `<role>` is a known iOS AX role token
//!   (e.g. `button:Save`, `switch:Wi-Fi`, `cell:General`, `heading:Settings`);
//!   arbitrary text with colons like `"09:41"` stays plain text!
//! - `text~=<glob>` — case-insensitive wildcard glob (`*`, `?`) against label or value
//! - Spatial/Relative operators (Maestro-style, composable with any target & anchor):
//!   - `<target>:right_of(<anchor>)` (e.g. `switch:right_of(Wi-Fi)`)
//!   - `<target>:left_of(<anchor>)` (e.g. `button:left_of(Delete)`)
//!   - `<target>:below(<anchor>)` (e.g. `textfield:below(Email)`)
//!   - `<target>:above(<anchor>)` (e.g. `button:above(Continue)`)
//!   - `<target>:inside(<container>)` (e.g. `button:inside(Toolbar)`)
//!   - Also works without `<target>:` prefix (e.g. `right_of(Wi-Fi)` matches any node)
//! - `<plain text>` — exact label match first, then substring match
//!
//! All queries prioritize **non-occluded clickable** nodes over passive or occluded nodes.

use crate::driver::IosDriver;
use crate::error::{IosmuxError, Result};
use crate::types::{AxNode, AxSnapshot, RectF32, ScrollDir, TapTarget};

/// Recognized iOS / XCTest / SwiftUI accessibility role prefixes for `<role>:<label>` syntax.
const KNOWN_ROLE_PREFIXES: &[&str] = &[
    "button",
    "switch",
    "toggle",
    "cell",
    "textfield",
    "securetextfield",
    "searchfield",
    "text",
    "statictext",
    "heading",
    "link",
    "tab",
    "slider",
    "stepper",
    "picker",
    "image",
    "checkbox",
    "alert",
    "sheet",
    "navigationbar",
    "tabbar",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpatialRelation {
    RightOf,
    LeftOf,
    Above,
    Below,
    Inside,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selector {
    Any,
    Ref(String),
    Id(String),
    Role(String),
    RoleAndLabel {
        role: String,
        label: String,
    },
    TextGlob(String),
    Text(String),
    Spatial {
        target: Box<Selector>,
        relation: SpatialRelation,
        anchor: Box<Selector>,
    },
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len()
        && s.is_char_boundary(prefix.len())
        && s[..prefix.len()].eq_ignore_ascii_case(prefix)
    {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

/// Returns `true` if the `(` at `open_paren_idx` matches the closing `)` at `s.len() - 1`.
fn paren_closes_at_end(s: &str, open_paren_idx: usize) -> bool {
    let bytes = s.as_bytes();
    if bytes.get(open_paren_idx) != Some(&b'(') {
        return false;
    }
    let mut depth = 0usize;
    for (idx, &b) in bytes.iter().enumerate().skip(open_paren_idx) {
        match b {
            b'(' => depth += 1,
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return idx == bytes.len() - 1;
                }
            }
            _ => {}
        }
    }
    false
}

fn try_parse_spatial(s: &str) -> Option<Selector> {
    if !s.ends_with(')') {
        return None;
    }
    let ops = [
        ("right_of(", SpatialRelation::RightOf),
        ("left_of(", SpatialRelation::LeftOf),
        ("below(", SpatialRelation::Below),
        ("above(", SpatialRelation::Above),
        ("inside(", SpatialRelation::Inside),
    ];
    let lower = s.to_ascii_lowercase();

    // Case 1: bare `right_of(Anchor)` where the opening `(` closes at the very end of `s`.
    for (kw, relation) in ops {
        if lower.starts_with(kw) && paren_closes_at_end(&lower, kw.len() - 1) {
            let inner = s[kw.len()..s.len() - 1].trim();
            if !inner.is_empty() {
                return Some(Selector::Spatial {
                    target: Box::new(Selector::Any),
                    relation,
                    anchor: Box::new(Selector::parse(inner)),
                });
            }
        }
    }

    // Case 2: `<target>:<op>(<anchor>)` — scan only at parenthesis depth 0 so nested
    // spatial expressions like `button:below(label:right_of(Header))` split at the outer op.
    let bytes = lower.as_bytes();
    let mut depth = 0usize;
    for (pos, &b) in bytes.iter().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            b':' if depth == 0 => {
                let after_colon = &lower[pos + 1..];
                for (kw, relation) in ops {
                    if after_colon.starts_with(kw) && paren_closes_at_end(&lower, pos + kw.len()) {
                        let lhs = s[..pos].trim();
                        let inner = s[pos + 1 + kw.len()..s.len() - 1].trim();
                        if !lhs.is_empty() && !inner.is_empty() {
                            let target_sel =
                                if KNOWN_ROLE_PREFIXES.contains(&normalize_role(lhs).as_str()) {
                                    Selector::Role(normalize_role(lhs))
                                } else {
                                    Selector::parse(lhs)
                                };
                            return Some(Selector::Spatial {
                                target: Box::new(target_sel),
                                relation,
                                anchor: Box::new(Selector::parse(inner)),
                            });
                        }
                    }
                }
            }
            _ => {}
        }
    }
    None
}

impl Selector {
    pub fn parse(raw: &str) -> Self {
        let s = raw.trim();
        if s == "*" {
            return Self::Any;
        }
        if let Some(spatial) = try_parse_spatial(s) {
            return spatial;
        }
        if s.starts_with('@') && s.len() > 1 {
            return Self::Ref(s.to_string());
        }
        if let Some(rest) = strip_prefix_ci(s, "id:") {
            return Self::Id(rest.trim().to_string());
        }
        if let Some(rest) = s.strip_prefix('#')
            && !rest.trim().is_empty()
        {
            return Self::Id(rest.trim().to_string());
        }
        if let Some(rest) = strip_prefix_ci(s, "role:") {
            return Self::Role(rest.trim().to_ascii_lowercase());
        }
        if let Some(rest) = strip_prefix_ci(s, "text~=") {
            return Self::TextGlob(rest.trim().to_string());
        }
        if let Some(rest) = strip_prefix_ci(s, "label:")
            && !rest.trim().is_empty()
        {
            return Self::Text(rest.trim().to_string());
        }
        if let Some((prefix, rest)) = s.split_once(':') {
            let role_norm = normalize_role(prefix);
            if KNOWN_ROLE_PREFIXES.contains(&role_norm.as_str()) && !rest.trim().is_empty() {
                return Self::RoleAndLabel {
                    role: role_norm,
                    label: rest.trim().to_string(),
                };
            }
        }
        Self::Text(s.to_string())
    }

    /// Return all matching nodes ordered by interaction priority
    /// (exact match + non-occluded + clickable first; for spatial selectors, nearest to anchor first).
    pub fn query<'a>(&self, snap: &'a AxSnapshot) -> Vec<&'a AxNode> {
        if let Self::Spatial {
            target,
            relation,
            anchor,
        } = self
        {
            let Some(anc) = anchor.find_first(snap) else {
                return Vec::new();
            };
            let candidates = target.query(snap);
            let mut matched: Vec<(u8, u32, usize, &'a AxNode)> = Vec::new();
            for (rank_i, node) in candidates.into_iter().enumerate() {
                if std::ptr::eq(node, anc) {
                    continue;
                }
                if let Some(dist_sq) = spatial_distance_sq(&node.frame, &anc.frame, *relation) {
                    let vis_penalty = match (node.occluded, node.clickable) {
                        (false, true) => 0u8,
                        (false, false) => 1u8,
                        (true, true) => 2u8,
                        (true, false) => 3u8,
                    };
                    matched.push((vis_penalty, dist_sq, rank_i, node));
                }
            }
            matched.sort_by_key(|&(vis, dist, idx, _)| (vis, dist, idx));
            return matched.into_iter().map(|(_, _, _, n)| n).collect();
        }

        if let Self::Ref(r) = self {
            let (_, pinned_rev) = crate::types::parse_generation_pinned_ref(r);
            if let Some(rev_prefix) = pinned_rev
                && (snap.rev.is_empty()
                    || !snap
                        .rev
                        .to_ascii_lowercase()
                        .starts_with(&rev_prefix.to_ascii_lowercase()))
            {
                return Vec::new();
            }
        }

        let mut scored: Vec<(u8, usize, &'a AxNode)> = Vec::new();
        for (i, n) in snap.nodes.iter().enumerate() {
            if let Some(match_tier) = self.match_node(i, n) {
                // Lower rank = higher priority:
                // bit 0..1: occlusion/clickability penalty
                let vis_penalty = match (n.occluded, n.clickable) {
                    (false, true) => 0u8,
                    (false, false) => 1u8,
                    (true, true) => 2u8,
                    (true, false) => 3u8,
                };
                scored.push((match_tier * 4 + vis_penalty, i, n));
            }
        }
        scored.sort_by_key(|&(rank, idx, _)| (rank, idx));
        scored.into_iter().map(|(_, _, n)| n).collect()
    }

    pub fn find_first<'a>(&self, snap: &'a AxSnapshot) -> Option<&'a AxNode> {
        self.query(snap).into_iter().next()
    }

    /// Resolve this selector against `snap`, returning a clear stale-ref error when a
    /// generation-pinned `@eN@<rev_prefix>` ref does not match `snap.rev`.
    pub fn resolve_checked<'a>(&self, snap: &'a AxSnapshot, cmd: &str) -> Result<&'a AxNode> {
        if let Self::Ref(r) = self {
            let (_, pinned_rev) = crate::types::parse_generation_pinned_ref(r);
            if let Some(rev_prefix) = pinned_rev
                && (snap.rev.is_empty()
                    || !snap
                        .rev
                        .to_ascii_lowercase()
                        .starts_with(&rev_prefix.to_ascii_lowercase()))
            {
                return Err(IosmuxError::CommandFailed {
                    cmd: cmd.to_string(),
                    stderr: format!(
                        "STALE_REF: target `{r}` requires snapshot rev prefix `{rev_prefix}`, but current AX snapshot rev is `{}` (re-snapshot before interacting)",
                        if snap.rev.is_empty() {
                            "<empty>"
                        } else {
                            &snap.rev
                        }
                    ),
                });
            }
        }
        self.find_first(snap)
            .ok_or_else(|| IosmuxError::CommandFailed {
                cmd: cmd.to_string(),
                stderr: format!("target `{self:?}` not found in current AX tree"),
            })
    }

    /// Returns `Some(tier)` if matched (`0` = exact, `1` = substring/fuzzy), else `None`.
    fn match_node(&self, idx: usize, n: &AxNode) -> Option<u8> {
        match self {
            Self::Any => Some(0),
            Self::Spatial { .. } => None,
            Self::Ref(r) => {
                let (base_ref, _) = crate::types::parse_generation_pinned_ref(r);
                if n.display_ref(idx).eq_ignore_ascii_case(base_ref)
                    || n.id.eq_ignore_ascii_case(base_ref)
                {
                    Some(0)
                } else {
                    None
                }
            }
            Self::Id(id) => {
                if !n.id.is_empty() && n.id.eq_ignore_ascii_case(id) {
                    Some(0)
                } else {
                    None
                }
            }
            Self::Role(role) => role_matches(&n.role, role).then_some(0),
            Self::RoleAndLabel { role, label } => {
                if !role_matches(&n.role, role) {
                    return None;
                }
                let q = label.to_ascii_lowercase();
                let lbl = n.label.to_ascii_lowercase();
                if lbl == q {
                    Some(0)
                } else if lbl.contains(&q)
                    || n.value
                        .as_deref()
                        .is_some_and(|v| v.to_ascii_lowercase().contains(&q))
                {
                    Some(1)
                } else {
                    None
                }
            }
            Self::TextGlob(pat) => {
                if glob_match_ci(pat, &n.label) {
                    Some(0)
                } else if n.value.as_deref().is_some_and(|v| glob_match_ci(pat, v)) {
                    Some(1)
                } else {
                    None
                }
            }
            Self::Text(query) => {
                let q = query.to_ascii_lowercase();
                if q.is_empty() {
                    return None;
                }
                let lbl = n.label.to_ascii_lowercase();
                if lbl == q {
                    Some(0)
                } else if lbl.contains(&q)
                    || n.value
                        .as_deref()
                        .is_some_and(|v| v.to_ascii_lowercase().contains(&q))
                {
                    Some(1)
                } else {
                    None
                }
            }
        }
    }
}

fn normalize_role(raw: &str) -> String {
    let mut s = raw.trim().to_ascii_lowercase();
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

fn role_matches(node_role: &str, want_role: &str) -> bool {
    let nr = normalize_role(node_role);
    let wr = normalize_role(want_role);
    if nr.is_empty() || wr.is_empty() {
        return false;
    }
    if nr == wr {
        return true;
    }
    // Helpful aliases across XCTest / AX / SwiftUI naming conventions
    match wr.as_str() {
        "switch" | "toggle" => nr == "switch" || nr == "toggle",
        "text" | "statictext" => nr == "text" || nr == "statictext",
        "textfield" => nr == "textfield" || nr == "securetextfield" || nr == "searchfield",
        _ => nr.contains(&wr),
    }
}

/// Case-insensitive wildcard glob matcher (`*` matches 0+ chars, `?` matches 1 char).
/// Iterative O(N*M) worst-case with zero allocations beyond char slices (immune to ReDoS).
pub fn glob_match_ci(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_ascii_lowercase().chars().collect();
    let t: Vec<char> = text.to_ascii_lowercase().chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Check spatial relationship between `cand` and `anchor`, returning quantized squared center
/// distance if satisfied (smaller = closer to anchor).
fn spatial_distance_sq(cand: &RectF32, anchor: &RectF32, rel: SpatialRelation) -> Option<u32> {
    let (cx, cy) = cand.center();
    let (ax, ay) = anchor.center();
    let dx = cx - ax;
    let dy = cy - ay;
    // Allow generous alignment band (overlapping span or within 36 pt of anchor bounds)
    let y_aligned = cand.y + cand.h >= anchor.y - 36.0 && cand.y <= anchor.y + anchor.h + 36.0;
    let x_aligned = cand.x + cand.w >= anchor.x - 48.0 && cand.x <= anchor.x + anchor.w + 48.0;

    let ok = match rel {
        SpatialRelation::RightOf => dx > 2.0 && y_aligned,
        SpatialRelation::LeftOf => dx < -2.0 && y_aligned,
        SpatialRelation::Below => dy > 2.0 && x_aligned,
        SpatialRelation::Above => dy < -2.0 && x_aligned,
        SpatialRelation::Inside => {
            cx >= anchor.x
                && cx <= anchor.x + anchor.w
                && cy >= anchor.y
                && cy <= anchor.y + anchor.h
        }
    };
    if !ok {
        return None;
    }
    if rel == SpatialRelation::Inside {
        // Preserve natural AX / visibility order inside containers rather than center proximity.
        return Some(0);
    }
    let dist_sq = (dx * dx + dy * dy).round().clamp(0.0, u32::MAX as f32) as u32;
    Some(dist_sq)
}

fn is_modal_or_overlay_role(role: &str) -> bool {
    let r = normalize_role(role);
    matches!(
        r.as_str(),
        "alert"
            | "sheet"
            | "actionsheet"
            | "dialog"
            | "popover"
            | "modal"
            | "tabbar"
            | "toolbar"
            | "floatingbar"
            | "keyboard"
    )
}

fn rect_contains_point(r: &RectF32, x: f32, y: f32) -> bool {
    r.w > 0.0 && r.h > 0.0 && x >= r.x && x <= r.x + r.w && y >= r.y && y <= r.y + r.h
}

/// Hit-test a point `(x, y)` in screen points against an `AxSnapshot`.
///
/// Ranking order:
/// 1. Non-occluded nodes strictly over occluded nodes.
/// 2. Higher z-order / later-rendered modal/overlay layer (e.g. alerts, sheets, popovers,
///    floating bars, keyboards) before background elements.
/// 3. Smallest bounding-box area (deepest node within the same layer), with later-rendered
///    node index breaking equal-area ties.
pub fn node_at_point(snap: &AxSnapshot, x: f32, y: f32) -> Option<&AxNode> {
    let overlays: Vec<(usize, RectF32)> = snap
        .nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| {
            !n.occluded && n.frame.w > 0.0 && n.frame.h > 0.0 && is_modal_or_overlay_role(&n.role)
        })
        .map(|(idx, n)| (idx, n.frame))
        .collect();

    let modal_layer_for = |idx: usize, node: &AxNode| -> usize {
        let (cx, cy) = node.tap_point();
        let mut layer = 0usize;
        for &(ov_idx, ov_rect) in &overlays {
            if ov_idx == idx || (ov_idx < idx && rect_contains_point(&ov_rect, cx, cy)) {
                layer = layer.max(ov_idx + 1);
            }
        }
        layer
    };

    snap.nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| rect_contains_point(&n.frame, x, y))
        .min_by(|&(ia, a), &(ib, b)| {
            let occ = a.occluded.cmp(&b.occluded);
            if occ != std::cmp::Ordering::Equal {
                return occ;
            }
            let layer_a = modal_layer_for(ia, a);
            let layer_b = modal_layer_for(ib, b);
            // Higher modal/overlay layer wins (reverse order because `min_by` picks Less).
            let layer_ord = layer_b.cmp(&layer_a);
            if layer_ord != std::cmp::Ordering::Equal {
                return layer_ord;
            }
            let area_a = a.frame.w * a.frame.h;
            let area_b = b.frame.w * b.frame.h;
            let area_ord = area_a
                .partial_cmp(&area_b)
                .unwrap_or(std::cmp::Ordering::Equal);
            if area_ord != std::cmp::Ordering::Equal {
                return area_ord;
            }
            // Equal area: prefer later-rendered node (higher index).
            ib.cmp(&ia)
        })
        .map(|(_, n)| n)
}

/// Cross-driver scroll-into-view helper: repeatedly checks `snapshot_ax()` for `selector`
/// and scrolls in `dir` up to `max_scrolls` times, stopping early if the AX `rev` stops changing.
pub async fn scroll_to_target(
    drv: &dyn IosDriver,
    selector: &str,
    dir: ScrollDir,
    max_scrolls: usize,
) -> Result<AxNode> {
    scroll_to_target_inside(drv, selector, None, dir, max_scrolls).await
}

/// Scoped scroll-into-view: when `container_selector` is `Some(...)`, drags strictly inside that
/// container's bounding box (ideal for horizontal carousels, toolbars, and SplitView panes).
pub async fn scroll_to_target_inside(
    drv: &dyn IosDriver,
    selector: &str,
    container_selector: Option<&str>,
    dir: ScrollDir,
    max_scrolls: usize,
) -> Result<AxNode> {
    let parsed = Selector::parse(selector);
    let container_parsed = container_selector.map(Selector::parse);
    let mut prev_rev: Option<String> = None;

    for attempt in 0..=max_scrolls {
        let snap = drv.snapshot_ax().await?;
        if let Some(node) = parsed.find_first(&snap)
            && !node.occluded
        {
            return Ok(node.clone());
        }
        if attempt == max_scrolls {
            break;
        }
        if prev_rev.as_deref() == Some(snap.rev.as_str()) && !snap.rev.is_empty() {
            // Reached end of scroll container without finding target.
            break;
        }
        prev_rev = Some(snap.rev.clone());

        let mut scrolled_inside = false;
        if let Some(ref csel) = container_parsed
            && let Some(container) = csel.find_first(&snap)
            && container.frame.w >= 20.0
            && container.frame.h >= 20.0
        {
            let f = container.frame;
            let (cx, cy) = f.center();
            let (from, to) = match dir {
                ScrollDir::Down => (
                    TapTarget::Point {
                        x: cx,
                        y: f.y + f.h * 0.78,
                    },
                    TapTarget::Point {
                        x: cx,
                        y: f.y + f.h * 0.22,
                    },
                ),
                ScrollDir::Up => (
                    TapTarget::Point {
                        x: cx,
                        y: f.y + f.h * 0.22,
                    },
                    TapTarget::Point {
                        x: cx,
                        y: f.y + f.h * 0.78,
                    },
                ),
                ScrollDir::Right => (
                    TapTarget::Point {
                        x: f.x + f.w * 0.80,
                        y: cy,
                    },
                    TapTarget::Point {
                        x: f.x + f.w * 0.20,
                        y: cy,
                    },
                ),
                ScrollDir::Left => (
                    TapTarget::Point {
                        x: f.x + f.w * 0.20,
                        y: cy,
                    },
                    TapTarget::Point {
                        x: f.x + f.w * 0.80,
                        y: cy,
                    },
                ),
            };
            if drv.drag(&from, &to, 50, 260).await.is_ok() {
                scrolled_inside = true;
            }
        }
        if !scrolled_inside {
            drv.scroll(dir, 0.55).await?;
        }
        if let Err(err) = drv.wait_still(3).await {
            match err {
                IosmuxError::Unsupported { .. } | IosmuxError::Timeout { .. } => {}
                fatal => return Err(fatal),
            }
        }
    }

    Err(IosmuxError::CommandFailed {
        cmd: format!("{}:scroll_to", drv.id()),
        stderr: format!("selector `{selector}` not found after up to {max_scrolls} scrolls"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{
        AppArtifact, Appearance, AxSource, DeviceKind, DriverCapabilities, FrameMeta, HealthReport,
        HealthStatus, RectF32,
    };
    use async_trait::async_trait;
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn sample_snap() -> AxSnapshot {
        AxSnapshot {
            source: AxSource::X86Sim,
            point_width: 393.0,
            point_height: 852.0,
            front_bundle_id: Some("com.apple.Preferences".into()),
            rev: String::new(),
            screen_identity: String::new(),
            nodes: vec![
                AxNode {
                    id: "nav_title".into(),
                    ref_id: Some("@e1".into()),
                    role: "AXHeading".into(),
                    label: "Settings".into(),
                    value: None,
                    frame: RectF32 {
                        x: 16.0,
                        y: 64.0,
                        w: 200.0,
                        h: 34.0,
                    },
                    clickable: false,
                    hittable: None,
                    hidden_content_below: false,
                    occluded: false,
                    under: None,
                    activation_point: None,
                    is_secure: false,
                },
                AxNode {
                    id: "wifi_toggle".into(),
                    ref_id: Some("@e2".into()),
                    role: "XCUIElementTypeSwitch".into(),
                    label: "Wi-Fi".into(),
                    value: Some("1".into()),
                    frame: RectF32 {
                        x: 320.0,
                        y: 140.0,
                        w: 51.0,
                        h: 31.0,
                    },
                    clickable: true,
                    hittable: None,
                    hidden_content_below: false,
                    occluded: false,
                    under: None,
                    activation_point: None,
                    is_secure: false,
                },
                AxNode {
                    id: "gen_cell".into(),
                    ref_id: Some("@e3".into()),
                    role: "Button".into(),
                    label: "General".into(),
                    value: None,
                    frame: RectF32 {
                        x: 16.0,
                        y: 220.0,
                        w: 360.0,
                        h: 48.0,
                    },
                    clickable: true,
                    hittable: None,
                    hidden_content_below: false,
                    occluded: false,
                    under: None,
                    activation_point: None,
                    is_secure: false,
                },
                AxNode {
                    id: "clock_lbl".into(),
                    ref_id: Some("@e4".into()),
                    role: "StaticText".into(),
                    label: "09:41".into(),
                    value: None,
                    frame: RectF32 {
                        x: 20.0,
                        y: 12.0,
                        w: 44.0,
                        h: 20.0,
                    },
                    clickable: false,
                    hittable: None,
                    hidden_content_below: false,
                    occluded: false,
                    under: None,
                    activation_point: None,
                    is_secure: false,
                },
            ],
        }
        .finalize()
    }

    #[test]
    fn parses_all_selector_forms_without_breaking_colon_text() {
        assert_eq!(Selector::parse("@e3"), Selector::Ref("@e3".into()));
        assert_eq!(
            Selector::parse("id:wifi_toggle"),
            Selector::Id("wifi_toggle".into())
        );
        assert_eq!(
            Selector::parse("#wifi_toggle"),
            Selector::Id("wifi_toggle".into())
        );
        assert_eq!(
            Selector::parse("role:switch"),
            Selector::Role("switch".into())
        );
        assert_eq!(
            Selector::parse("button:General"),
            Selector::RoleAndLabel {
                role: "button".into(),
                label: "General".into()
            }
        );
        assert_eq!(
            Selector::parse("text~=Gen*al"),
            Selector::TextGlob("Gen*al".into())
        );
        // Time with colon stays plain Text!
        assert_eq!(Selector::parse("09:41"), Selector::Text("09:41".into()));
    }

    #[test]
    fn queries_match_by_id_role_glob_and_ref() {
        let snap = sample_snap();
        assert_eq!(
            Selector::parse("#wifi_toggle")
                .find_first(&snap)
                .unwrap()
                .label,
            "Wi-Fi"
        );
        assert_eq!(
            Selector::parse("switch:Wi-Fi")
                .find_first(&snap)
                .unwrap()
                .id,
            "wifi_toggle"
        );
        assert_eq!(
            Selector::parse("heading:Settings")
                .find_first(&snap)
                .unwrap()
                .id,
            "nav_title"
        );
        assert_eq!(
            Selector::parse("text~=Gen*ral")
                .find_first(&snap)
                .unwrap()
                .id,
            "gen_cell"
        );
        assert_eq!(
            Selector::parse("09:41").find_first(&snap).unwrap().id,
            "clock_lbl"
        );
    }

    struct ScrollMockDriver {
        scrolls: AtomicUsize,
        drags: AtomicUsize,
    }

    #[async_trait]
    impl IosDriver for ScrollMockDriver {
        fn id(&self) -> &str {
            "scroll-mock"
        }
        fn kind(&self) -> DeviceKind {
            DeviceKind::X86Sim
        }
        fn capabilities(&self) -> DriverCapabilities {
            DriverCapabilities::default()
        }
        async fn health_check(&self) -> Result<HealthReport> {
            Ok(HealthReport {
                device_id: "scroll-mock".into(),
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
            let n = self.scrolls.load(Ordering::SeqCst) + self.drags.load(Ordering::SeqCst);
            let label = if n >= 2 {
                "Privacy & Security"
            } else {
                "General"
            };
            Ok(AxSnapshot {
                source: AxSource::X86Sim,
                point_width: 393.0,
                point_height: 852.0,
                front_bundle_id: Some("com.apple.Preferences".into()),
                rev: String::new(),
                screen_identity: String::new(),
                nodes: vec![
                    AxNode {
                        id: "carousel".into(),
                        ref_id: Some("@e1".into()),
                        role: "ScrollView".into(),
                        label: "Carousel".into(),
                        value: None,
                        frame: RectF32 {
                            x: 16.0,
                            y: 120.0,
                            w: 360.0,
                            h: 220.0,
                        },
                        clickable: false,
                        hittable: None,
                        hidden_content_below: false,
                        occluded: false,
                        under: None,
                        activation_point: None,
                        is_secure: false,
                    },
                    AxNode {
                        id: format!("item_{n}"),
                        ref_id: Some("@e2".into()),
                        role: "Button".into(),
                        label: label.into(),
                        value: None,
                        frame: RectF32 {
                            x: 16.0,
                            y: 200.0 + (n as f32) * 10.0,
                            w: 360.0,
                            h: 48.0,
                        },
                        clickable: true,
                        hittable: None,
                        hidden_content_below: false,
                        occluded: false,
                        under: None,
                        activation_point: None,
                        is_secure: false,
                    },
                ],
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
            Ok(())
        }
        async fn drag(&self, _from: &TapTarget, _to: &TapTarget, _: u64, _: u64) -> Result<()> {
            self.drags.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        async fn scroll(&self, _: ScrollDir, _: f32) -> Result<()> {
            self.scrolls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        async fn set_appearance(&self, _: Appearance) -> Result<()> {
            Ok(())
        }
        async fn park(&self) -> Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn scroll_to_target_scrolls_until_selector_matches() {
        let drv = ScrollMockDriver {
            scrolls: AtomicUsize::new(0),
            drags: AtomicUsize::new(0),
        };
        let found = scroll_to_target(&drv, "button:Privacy & Security", ScrollDir::Down, 5)
            .await
            .unwrap();
        assert_eq!(found.label, "Privacy & Security");
        assert_eq!(drv.scrolls.load(Ordering::SeqCst), 2);
        assert_eq!(drv.drags.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn scroll_to_target_inside_drags_scoped_container() {
        let drv = ScrollMockDriver {
            scrolls: AtomicUsize::new(0),
            drags: AtomicUsize::new(0),
        };
        let found = scroll_to_target_inside(
            &drv,
            "button:Privacy & Security",
            Some("#carousel"),
            ScrollDir::Right,
            5,
        )
        .await
        .unwrap();
        assert_eq!(found.label, "Privacy & Security");
        assert_eq!(drv.drags.load(Ordering::SeqCst), 2);
        assert_eq!(drv.scrolls.load(Ordering::SeqCst), 0);
    }

    fn spatial_snap() -> AxSnapshot {
        AxSnapshot {
            source: AxSource::X86Sim,
            point_width: 393.0,
            point_height: 852.0,
            front_bundle_id: Some("com.example.App".into()),
            rev: String::new(),
            screen_identity: String::new(),
            nodes: vec![
                AxNode {
                    id: "wifi_lbl".into(),
                    ref_id: Some("@e1".into()),
                    role: "StaticText".into(),
                    label: "Wi-Fi".into(),
                    value: None,
                    frame: RectF32 {
                        x: 20.0,
                        y: 140.0,
                        w: 120.0,
                        h: 32.0,
                    },
                    clickable: false,
                    ..AxNode::default()
                },
                AxNode {
                    id: "wifi_sw".into(),
                    ref_id: Some("@e2".into()),
                    role: "Switch".into(),
                    label: "Toggle".into(),
                    value: Some("1".into()),
                    frame: RectF32 {
                        x: 320.0,
                        y: 140.0,
                        w: 51.0,
                        h: 31.0,
                    },
                    clickable: true,
                    ..AxNode::default()
                },
                AxNode {
                    id: "email_lbl".into(),
                    ref_id: Some("@e3".into()),
                    role: "StaticText".into(),
                    label: "Email".into(),
                    value: None,
                    frame: RectF32 {
                        x: 20.0,
                        y: 210.0,
                        w: 100.0,
                        h: 22.0,
                    },
                    clickable: false,
                    ..AxNode::default()
                },
                AxNode {
                    id: "email_input".into(),
                    ref_id: Some("@e4".into()),
                    role: "TextField".into(),
                    label: "Input".into(),
                    value: None,
                    frame: RectF32 {
                        x: 20.0,
                        y: 240.0,
                        w: 350.0,
                        h: 44.0,
                    },
                    clickable: true,
                    ..AxNode::default()
                },
                AxNode {
                    id: "toolbar".into(),
                    ref_id: Some("@e5".into()),
                    role: "NavigationBar".into(),
                    label: "Toolbar".into(),
                    value: None,
                    frame: RectF32 {
                        x: 0.0,
                        y: 780.0,
                        w: 393.0,
                        h: 72.0,
                    },
                    clickable: false,
                    ..AxNode::default()
                },
                AxNode {
                    id: "cancel_btn".into(),
                    ref_id: Some("@e6".into()),
                    role: "Button".into(),
                    label: "Cancel".into(),
                    value: None,
                    frame: RectF32 {
                        x: 20.0,
                        y: 794.0,
                        w: 110.0,
                        h: 44.0,
                    },
                    clickable: true,
                    ..AxNode::default()
                },
                AxNode {
                    id: "delete_btn".into(),
                    ref_id: Some("@e7".into()),
                    role: "Button".into(),
                    label: "Delete".into(),
                    value: None,
                    frame: RectF32 {
                        x: 260.0,
                        y: 794.0,
                        w: 110.0,
                        h: 44.0,
                    },
                    clickable: true,
                    ..AxNode::default()
                },
                AxNode {
                    id: "continue_btn".into(),
                    ref_id: Some("@e8".into()),
                    role: "Button".into(),
                    label: "Continue".into(),
                    value: None,
                    frame: RectF32 {
                        x: 20.0,
                        y: 340.0,
                        w: 350.0,
                        h: 48.0,
                    },
                    clickable: true,
                    ..AxNode::default()
                },
            ],
        }
        .finalize()
    }

    #[test]
    fn spatial_selectors_resolve_all_five_relations_and_hit_test() {
        let snap = spatial_snap();

        // right_of (targeted + bare)
        assert_eq!(
            Selector::parse("switch:right_of(Wi-Fi)")
                .find_first(&snap)
                .unwrap()
                .id,
            "wifi_sw"
        );
        assert_eq!(
            Selector::parse("right_of(Wi-Fi)")
                .find_first(&snap)
                .unwrap()
                .id,
            "wifi_sw"
        );
        // below
        assert_eq!(
            Selector::parse("textfield:below(Email)")
                .find_first(&snap)
                .unwrap()
                .id,
            "email_input"
        );
        // above
        assert_eq!(
            Selector::parse("textfield:above(Continue)")
                .find_first(&snap)
                .unwrap()
                .id,
            "email_input"
        );
        // left_of
        assert_eq!(
            Selector::parse("button:left_of(Delete)")
                .find_first(&snap)
                .unwrap()
                .id,
            "cancel_btn"
        );
        // inside
        assert_eq!(
            Selector::parse("button:inside(Toolbar)")
                .find_first(&snap)
                .unwrap()
                .id,
            "cancel_btn"
        );
        // hit-test picks smallest non-occluded node (cancel_btn inside toolbar)
        assert_eq!(node_at_point(&snap, 50.0, 810.0).unwrap().id, "cancel_btn");
        assert_eq!(node_at_point(&snap, 180.0, 810.0).unwrap().id, "toolbar");
        assert!(node_at_point(&snap, 5.0, 5.0).is_none());
    }

    #[test]
    fn parses_nested_spatial_selectors_and_mixed_case_prefixes() {
        let nested = Selector::parse("button:below(label:right_of(Header))");
        assert_eq!(
            nested,
            Selector::Spatial {
                target: Box::new(Selector::Role("button".into())),
                relation: SpatialRelation::Below,
                anchor: Box::new(Selector::Spatial {
                    target: Box::new(Selector::Text("label".into())),
                    relation: SpatialRelation::RightOf,
                    anchor: Box::new(Selector::Text("Header".into())),
                }),
            }
        );

        let chained = Selector::parse("switch:right_of(Wi-Fi):below(Settings)");
        assert_eq!(
            chained,
            Selector::Spatial {
                target: Box::new(Selector::Spatial {
                    target: Box::new(Selector::Role("switch".into())),
                    relation: SpatialRelation::RightOf,
                    anchor: Box::new(Selector::Text("Wi-Fi".into())),
                }),
                relation: SpatialRelation::Below,
                anchor: Box::new(Selector::Text("Settings".into())),
            }
        );

        // Mixed-case prefixes
        assert_eq!(
            Selector::parse("Id:wifi_toggle"),
            Selector::Id("wifi_toggle".into())
        );
        assert_eq!(
            Selector::parse("Role:Switch"),
            Selector::Role("switch".into())
        );
        assert_eq!(
            Selector::parse("Text~=Gen*al"),
            Selector::TextGlob("Gen*al".into())
        );
        assert_eq!(
            Selector::parse("Text:Settings"),
            Selector::RoleAndLabel {
                role: "text".into(),
                label: "Settings".into(),
            }
        );
        assert_eq!(
            Selector::parse("Label:Continue"),
            Selector::Text("Continue".into())
        );
    }

    #[test]
    fn generation_pinned_ref_matches_valid_rev_and_rejects_stale_rev() {
        let snap = sample_snap();
        let prefix = &snap.rev[..4];
        let valid_ref = format!("@e3@{prefix}");
        let stale_ref = "@e3@0000".to_string();
        assert_ne!(prefix, "0000");

        // Matching rev prefix resolves normally.
        let found = Selector::parse(&valid_ref)
            .resolve_checked(&snap, "test:tap")
            .expect("matching rev prefix must resolve");
        assert_eq!(found.id, "gen_cell");

        // Bare ref remains 100% backward compatible.
        let bare = Selector::parse("@e3")
            .resolve_checked(&snap, "test:tap")
            .expect("bare ref must resolve");
        assert_eq!(bare.id, "gen_cell");

        // Mismatched rev prefix returns None on find_first and clear STALE_REF error on resolve_checked.
        assert!(Selector::parse(&stale_ref).find_first(&snap).is_none());
        let err = Selector::parse(&stale_ref)
            .resolve_checked(&snap, "test:tap")
            .expect_err("stale generation pin must fail");
        let msg = err.to_string();
        assert!(msg.contains("STALE_REF"), "unexpected error: {msg}");
        assert!(msg.contains("0000"), "unexpected error: {msg}");

        // TapTarget::Ref through AxSnapshot::resolve_target_checked also rejects stale pins.
        let tgt_err = snap
            .resolve_target_checked(&TapTarget::Ref { ref_id: stale_ref }, "test:tap")
            .expect_err("stale TapTarget::Ref must fail");
        assert!(tgt_err.to_string().contains("STALE_REF"));
    }

    #[test]
    fn node_at_point_prefers_non_occluded_and_higher_modal_layer_over_smaller_bg_node() {
        let snap = AxSnapshot {
            source: AxSource::Axe,
            point_width: 393.0,
            point_height: 852.0,
            front_bundle_id: Some("com.example.App".into()),
            rev: String::new(),
            screen_identity: String::new(),
            nodes: vec![
                // Tiny background button rendered first (layer 0)
                AxNode {
                    id: "bg_tiny_btn".into(),
                    role: "AXButton".into(),
                    label: "Delete Account".into(),
                    clickable: true,
                    frame: RectF32 {
                        x: 150.0,
                        y: 320.0,
                        w: 40.0,
                        h: 24.0,
                    },
                    ..Default::default()
                },
                // Occluded tiny node right on top of the point
                AxNode {
                    id: "occluded_chip".into(),
                    role: "AXButton".into(),
                    label: "Hidden".into(),
                    clickable: true,
                    occluded: true,
                    frame: RectF32 {
                        x: 160.0,
                        y: 324.0,
                        w: 20.0,
                        h: 16.0,
                    },
                    ..Default::default()
                },
                // Later-rendered modal sheet (layer > 0) covering the background button
                AxNode {
                    id: "confirm_sheet".into(),
                    role: "AXSheet".into(),
                    label: "Confirm".into(),
                    clickable: false,
                    frame: RectF32 {
                        x: 40.0,
                        y: 240.0,
                        w: 313.0,
                        h: 320.0,
                    },
                    ..Default::default()
                },
                // Modal button inside the sheet (larger than bg_tiny_btn, smaller than confirm_sheet)
                AxNode {
                    id: "sheet_cancel".into(),
                    role: "AXButton".into(),
                    label: "Cancel".into(),
                    clickable: true,
                    frame: RectF32 {
                        x: 60.0,
                        y: 300.0,
                        w: 273.0,
                        h: 56.0,
                    },
                    ..Default::default()
                },
            ],
        }
        .finalize();

        // Inside sheet_cancel AND overlapping bg_tiny_btn & occluded_chip -> must hit sheet_cancel!
        let hit = node_at_point(&snap, 170.0, 330.0).unwrap();
        assert_eq!(hit.id, "sheet_cancel");

        // Inside confirm_sheet outside sheet_cancel -> hits confirm_sheet.
        let hit_sheet = node_at_point(&snap, 100.0, 260.0).unwrap();
        assert_eq!(hit_sheet.id, "confirm_sheet");
    }

    struct FatalWaitStillDriver;

    #[async_trait]
    impl IosDriver for FatalWaitStillDriver {
        fn id(&self) -> &str {
            "fatal-wait-still"
        }
        fn kind(&self) -> DeviceKind {
            DeviceKind::X86Sim
        }
        fn capabilities(&self) -> DriverCapabilities {
            DriverCapabilities::default()
        }
        async fn health_check(&self) -> Result<HealthReport> {
            Ok(HealthReport {
                device_id: "fatal-wait-still".into(),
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
            Ok(sample_snap())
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
            Ok(())
        }
        async fn scroll(&self, _: ScrollDir, _: f32) -> Result<()> {
            Ok(())
        }
        async fn wait_still(&self, _: u32) -> Result<crate::types::SettleResult> {
            Err(IosmuxError::Io(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "ssh transport dropped",
            )))
        }
        async fn set_appearance(&self, _: Appearance) -> Result<()> {
            Ok(())
        }
        async fn park(&self) -> Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn scroll_to_target_inside_propagates_fatal_wait_still_transport_error() {
        let drv = FatalWaitStillDriver;
        let err = scroll_to_target(&drv, "NonExistentLabel", ScrollDir::Down, 3)
            .await
            .expect_err("fatal transport error from wait_still must not be swallowed");
        assert!(matches!(err, IosmuxError::Io(_)), "got {err:?}");
    }
}
