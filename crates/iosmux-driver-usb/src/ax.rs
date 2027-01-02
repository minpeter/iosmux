//! Accessibility snapshot parsing, Liquid Glass occlusion detection, and target resolution for `agent-iphone`.

use iosmux_core::{AxNode, AxSnapshot, AxSource, IosmuxError, RectF32, Result, TapTarget};
use serde_json::Value;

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

        let hittable = item.get("hittable").and_then(Value::as_bool);
        let clickable = if hittable == Some(false) {
            false
        } else if let Some(explicit) = item.get("clickable").and_then(Value::as_bool) {
            explicit
        } else if item.get("enabled").and_then(Value::as_bool) == Some(false) {
            false
        } else if let Some(hit) = hittable {
            hit
        } else {
            iosmux_core::types::is_interactive_ax_role(&role) || has_interactive_trait(item)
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
            hittable,
            frame,
            hidden_content_below,
            occluded,
            under,
            activation_point,
            is_secure,
        });
    }

    iosmux_core::types::apply_liquid_glass_occlusion(&mut nodes, ph);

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
            let cmd = format!("{driver_id}:{op}");
            let snap = snap.ok_or_else(|| IosmuxError::CommandFailed {
                cmd: cmd.clone(),
                stderr: format!("target {target:?} not found in current AX tree"),
            })?;
            let node = snap.resolve_target_checked(target, &cmd)?;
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
    fn parse_agent_iphone_ax_exempts_toolbar_child_buttons_and_occludes_scrolled_button_behind() {
        let sample = r#"{
            "ok": true,
            "point_width": 393,
            "point_height": 852,
            "bundle_id": "com.apple.mobilesafari",
            "elements": [
                {
                    "id": "content_cta",
                    "role": "AXButton",
                    "label": "Scrolled Article Action",
                    "frame": { "x": 16, "y": 788, "w": 361, "h": 44 }
                },
                {
                    "id": "toolbar",
                    "role": "AXToolbar",
                    "label": "Bottom Toolbar",
                    "frame": { "x": 12, "y": 784, "w": 369, "h": 56 }
                },
                {
                    "id": "tb_back",
                    "role": "AXButton",
                    "label": "Back",
                    "frame": { "x": 24, "y": 790, "w": 44, "h": 44 }
                },
                {
                    "id": "tb_share",
                    "role": "AXButton",
                    "label": "Share",
                    "frame": { "x": 320, "y": 790, "w": 44, "h": 44 }
                }
            ]
        }"#;

        let snap = parse_agent_iphone_ax(sample, AxSource::CoreDeviceZeroWda, 393.0, 852.0)
            .expect("valid AX JSON");

        assert!(
            snap.nodes[0].occluded,
            "scrolled AXButton behind toolbar must be occluded"
        );
        assert_eq!(
            snap.nodes[0].under.as_deref(),
            Some("liquid_glass:AXToolbar(Bottom Toolbar)")
        );
        assert!(!snap.nodes[1].occluded);
        assert!(
            !snap.nodes[2].occluded,
            "Back AXButton inside AXToolbar must stay unoccluded"
        );
        assert!(
            !snap.nodes[3].occluded,
            "Share AXButton inside AXToolbar must stay unoccluded"
        );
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
    fn parse_usb_ax_hittable_false_overrides_clickable_true() {
        let raw = r#"{
            "elements": [
                {
                    "id": "hidden_cta",
                    "role": "AXButton",
                    "label": "Hidden CTA",
                    "clickable": true,
                    "hittable": false,
                    "frame": { "x": 10, "y": 200, "w": 120, "h": 44 }
                },
                {
                    "id": "visible_cta",
                    "role": "AXButton",
                    "label": "Visible CTA",
                    "clickable": true,
                    "hittable": true,
                    "frame": { "x": 10, "y": 260, "w": 120, "h": 44 }
                }
            ]
        }"#;
        let snap = parse_agent_iphone_ax(raw, AxSource::Wda, 393.0, 852.0).unwrap();
        assert!(!snap.nodes[0].clickable);
        assert_eq!(snap.nodes[0].hittable, Some(false));
        assert!(snap.nodes[1].clickable);
        assert_eq!(snap.nodes[1].hittable, Some(true));
    }
}
