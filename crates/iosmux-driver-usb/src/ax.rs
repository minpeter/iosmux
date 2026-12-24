//! Accessibility snapshot parsing, Liquid Glass occlusion detection, and target resolution for `agent-iphone`.

use iosmux_core::{AxNode, AxSnapshot, AxSource, IosmuxError, RectF32, Result, TapTarget};
use serde_json::Value;

/// Bottom viewport height (pt) where iOS 27 Liquid Glass floating tab/search/tool bars sit.
const LIQUID_GLASS_BAR_ZONE_PT: f32 = 90.0;

/// Bottom viewport band (pt) occluded by iOS 27 Liquid Glass floating chrome.
const LIQUID_GLASS_OCCLUSION_BAND_PT: f32 = 40.0;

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

pub(crate) fn has_keyboard_or_text_input(snap: &AxSnapshot) -> bool {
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

pub(crate) fn resolve_tap_target_point(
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

#[cfg(test)]
mod tests {
    use super::*;
    use iosmux_core::scrub_secret;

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
}
