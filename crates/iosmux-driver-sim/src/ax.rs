//! Simulator accessibility tree parsing and screen geometry helpers.

use std::collections::HashSet;

use iosmux_core::{AxNode, AxSnapshot, AxSource, DeviceKind, IosmuxError, RectF32, Result};
use serde_json::Value;

use crate::commands::parse_sim_json_tolerant;

pub(crate) fn default_point_size_for_kind(kind: DeviceKind) -> (f32, f32) {
    if kind.is_ipad() {
        (1032.0, 1376.0)
    } else {
        (402.0, 874.0)
    }
}

pub(crate) fn json_value_to_string(v: &Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn parse_frame(item: &Value) -> RectF32 {
    let Some(f) = item.get("rect").or_else(|| item.get("frame")) else {
        return RectF32::default();
    };
    if let Some(arr) = f.as_array()
        && arr.len() >= 4
    {
        return RectF32 {
            x: arr[0].as_f64().unwrap_or(0.0) as f32,
            y: arr[1].as_f64().unwrap_or(0.0) as f32,
            w: arr[2].as_f64().unwrap_or(0.0) as f32,
            h: arr[3].as_f64().unwrap_or(0.0) as f32,
        };
    }
    RectF32 {
        x: f.get("x").and_then(Value::as_f64).unwrap_or(0.0) as f32,
        y: f.get("y").and_then(Value::as_f64).unwrap_or(0.0) as f32,
        w: f.get("width")
            .or_else(|| f.get("w"))
            .and_then(Value::as_f64)
            .unwrap_or(0.0) as f32,
        h: f.get("height")
            .or_else(|| f.get("h"))
            .and_then(Value::as_f64)
            .unwrap_or(0.0) as f32,
    }
}

fn parse_activation_point(item: &Value) -> Option<(f32, f32)> {
    let ap = item
        .get("activationPoint")
        .or_else(|| item.get("activation_point"))?;
    if let Some(arr) = ap.as_array()
        && arr.len() >= 2
    {
        return Some((arr[0].as_f64()? as f32, arr[1].as_f64()? as f32));
    }
    let x = ap.get("x").and_then(Value::as_f64)? as f32;
    let y = ap.get("y").and_then(Value::as_f64)? as f32;
    Some((x, y))
}

/// Resolve a well-known iOS Simulator system / Apple built-in app display name
/// (as reported on the root `AXApplication` `AXLabel` by `axe describe-ui`) to its
/// canonical `CFBundleIdentifier`.
pub(crate) fn well_known_apple_bundle_id(app_label: &str) -> Option<&'static str> {
    match app_label.trim().to_ascii_lowercase().as_str() {
        "settings" | "preferences" => Some("com.apple.Preferences"),
        "contacts" => Some("com.apple.MobileAddressBook"),
        "calendar" => Some("com.apple.mobilecal"),
        "reminders" => Some("com.apple.reminders"),
        "photos" => Some("com.apple.mobileslideshow"),
        "safari" => Some("com.apple.mobilesafari"),
        "messages" => Some("com.apple.MobileSMS"),
        "files" => Some("com.apple.DocumentsApp"),
        "maps" => Some("com.apple.Maps"),
        "notes" => Some("com.apple.mobilenotes"),
        "springboard" | "home screen" => Some("com.apple.springboard"),
        "shortcuts" => Some("com.apple.shortcuts"),
        "health" => Some("com.apple.Health"),
        "wallet" => Some("com.apple.Passbook"),
        "app store" => Some("com.apple.AppStore"),
        "clock" => Some("com.apple.mobiletimer"),
        "news" => Some("com.apple.news"),
        "mail" => Some("com.apple.mobilemail"),
        "watch" => Some("com.apple.Bridge"),
        "passwords" => Some("com.apple.Passwords"),
        "fitness" => Some("com.apple.Fitness"),
        "stocks" => Some("com.apple.stocks"),
        "books" => Some("com.apple.iBooks"),
        "music" => Some("com.apple.Music"),
        "podcasts" => Some("com.apple.podcasts"),
        "tv" => Some("com.apple.tv"),
        "freeform" => Some("com.apple.freeform"),
        "journal" => Some("com.apple.journal"),
        "translate" => Some("com.apple.Translate"),
        "voice memos" => Some("com.apple.VoiceMemos"),
        "calculator" => Some("com.apple.calculator"),
        "weather" => Some("com.apple.weather"),
        "camera" => Some("com.apple.camera"),
        "phone" => Some("com.apple.mobilephone"),
        "facetime" => Some("com.apple.facetime"),
        "find my" => Some("com.apple.findmy"),
        "home" => Some("com.apple.Home"),
        "tips" => Some("com.apple.tips"),
        "compass" => Some("com.apple.compass"),
        "measure" => Some("com.apple.measure"),
        _ => None,
    }
}

/// Extract the foreground application display label from a parsed simulator AX snapshot.
///
/// Inspects the root `AXApplication`/`Application` node's non-empty label, and detects
/// SpringBoard Home Screen snapshots where `axe` emits a blank root label alongside
/// `"Home screen icons"`.
pub(crate) fn extract_root_app_label(snap: &AxSnapshot) -> Option<String> {
    let mut saw_blank_app_root = false;
    for node in &snap.nodes {
        let is_app = node.role.eq_ignore_ascii_case("AXApplication")
            || node.role.eq_ignore_ascii_case("Application");
        if is_app {
            let trimmed = node.label.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
            saw_blank_app_root = true;
        }
    }
    if saw_blank_app_root
        && snap.nodes.iter().any(|n| {
            n.id.eq_ignore_ascii_case("Home screen icons")
                || n.label.eq_ignore_ascii_case("Home screen icons")
        })
    {
        return Some("SpringBoard".to_string());
    }
    None
}

pub(crate) fn parse_sim_ax_unfinalized(
    raw: &str,
    source: AxSource,
    default_w: f32,
    default_h: f32,
) -> Result<AxSnapshot> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(AxSnapshot {
            source,
            point_width: default_w,
            point_height: default_h,
            front_bundle_id: None,
            rev: String::new(),
            screen_identity: String::new(),
            nodes: Vec::new(),
        });
    }

    let val = parse_sim_json_tolerant(trimmed, &format!("{source:?} AX snapshot"))?;
    parse_sim_ax_value_unfinalized(&val, source, default_w, default_h)
}

#[cfg(test)]
pub(crate) fn parse_sim_ax(
    raw: &str,
    source: AxSource,
    default_w: f32,
    default_h: f32,
) -> Result<AxSnapshot> {
    parse_sim_ax_unfinalized(raw, source, default_w, default_h).map(AxSnapshot::finalize)
}

pub(crate) fn parse_sim_ax_value_unfinalized(
    val: &Value,
    source: AxSource,
    default_w: f32,
    default_h: f32,
) -> Result<AxSnapshot> {
    if !val.is_object() && !val.is_array() {
        return Err(IosmuxError::Parse {
            context: format!("{source:?} AX snapshot"),
            detail: format!("expected JSON object or array, got `{val}`"),
        });
    }

    if val.get("ok").and_then(Value::as_bool) == Some(false)
        || val.get("success").and_then(Value::as_bool) == Some(false)
    {
        let msg = val
            .get("error")
            .or_else(|| val.get("message"))
            .and_then(Value::as_str)
            .unwrap_or("backend reported snapshot failure");
        return Err(IosmuxError::Parse {
            context: format!("{source:?} AX snapshot"),
            detail: msg.to_string(),
        });
    }

    let mut pw = default_w;
    let mut ph = default_h;
    if let Some(w) = val
        .pointer("/viewport/width")
        .or_else(|| val.pointer("/data/viewport/width"))
        .or_else(|| val.pointer("/screen/width"))
        .or_else(|| val.get("point_width"))
        .or_else(|| val.get("width"))
        .and_then(Value::as_f64)
        && w > 0.0
    {
        pw = w as f32;
    }
    if let Some(h) = val
        .pointer("/viewport/height")
        .or_else(|| val.pointer("/data/viewport/height"))
        .or_else(|| val.pointer("/screen/height"))
        .or_else(|| val.get("point_height"))
        .or_else(|| val.get("height"))
        .and_then(Value::as_f64)
        && h > 0.0
    {
        ph = h as f32;
    }

    let front_bundle_id = val
        .get("front_bundle_id")
        .or_else(|| val.get("bundleId"))
        .or_else(|| val.get("bundle_id"))
        .or_else(|| val.get("appPackage"))
        .or_else(|| val.pointer("/data/bundleId"))
        .or_else(|| val.pointer("/data/bundle_id"))
        .or_else(|| val.pointer("/data/appPackage"))
        .or_else(|| val.pointer("/app/bundleId"))
        .or_else(|| val.pointer("/data/app/bundleId"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let items = if let Some(arr) = val.as_array() {
        Some(arr)
    } else {
        val.get("nodes")
            .or_else(|| val.get("elements"))
            .or_else(|| val.pointer("/data/nodes"))
            .or_else(|| val.pointer("/data/elements"))
            .or_else(|| {
                val.pointer("/data/entries")
                    .filter(|v| v.as_array().is_some_and(|a| !a.is_empty()))
            })
            .or_else(|| val.pointer("/data/raw"))
            .or_else(|| val.pointer("/data/entries"))
            .and_then(Value::as_array)
    };

    if items.is_none() && val.get("error").is_some() {
        let msg = val
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("unexpected error object in AX snapshot");
        return Err(IosmuxError::Parse {
            context: format!("{source:?} AX snapshot"),
            detail: msg.to_string(),
        });
    }

    let mut nodes = Vec::new();
    let mut floating_bar_descendants = HashSet::new();
    let mut has_nested_children = false;
    if let Some(items) = items {
        collect_sim_ax_nodes(
            items,
            &mut nodes,
            false,
            &mut floating_bar_descendants,
            &mut has_nested_children,
        );
    }

    if has_nested_children {
        iosmux_core::types::apply_liquid_glass_occlusion_with_exempt(
            &mut nodes,
            ph,
            &floating_bar_descendants,
        );
    } else {
        iosmux_core::types::apply_liquid_glass_occlusion(&mut nodes, ph);
    }

    let mut snap = AxSnapshot {
        source,
        point_width: pw,
        point_height: ph,
        front_bundle_id,
        rev: String::new(),
        screen_identity: String::new(),
        nodes,
    };
    if snap.front_bundle_id.is_none()
        && let Some(app_label) = extract_root_app_label(&snap)
        && let Some(bundle_id) = well_known_apple_bundle_id(&app_label)
    {
        snap.front_bundle_id = Some(bundle_id.to_string());
    }

    Ok(snap)
}

#[cfg(test)]
pub(crate) fn parse_sim_ax_value(
    val: &Value,
    source: AxSource,
    default_w: f32,
    default_h: f32,
) -> Result<AxSnapshot> {
    parse_sim_ax_value_unfinalized(val, source, default_w, default_h).map(AxSnapshot::finalize)
}

fn has_interactive_trait_or_action(item: &Value) -> bool {
    let trait_hit = item
        .get("traits")
        .or_else(|| item.get("AXTraits"))
        .and_then(Value::as_array)
        .is_some_and(|traits| {
            traits.iter().filter_map(Value::as_str).any(|t| {
                matches!(
                    t.to_ascii_lowercase().as_str(),
                    "button"
                        | "link"
                        | "adjustable"
                        | "search_field"
                        | "searchfield"
                        | "keyboard_key"
                        | "keyboardkey"
                        | "clickable"
                        | "interactive"
                )
            })
        });
    if trait_hit {
        return true;
    }
    item.get("actions")
        .or_else(|| item.get("AXActions"))
        .and_then(Value::as_array)
        .is_some_and(|actions| {
            actions.iter().filter_map(Value::as_str).any(|a| {
                matches!(
                    a.to_ascii_lowercase().as_str(),
                    "axpress" | "press" | "activate" | "tap" | "click"
                )
            })
        })
}

fn collect_sim_ax_nodes(
    items: &[Value],
    nodes: &mut Vec<AxNode>,
    in_floating_bar: bool,
    floating_bar_descendants: &mut HashSet<usize>,
    has_nested_children: &mut bool,
) {
    for item in items {
        let idx = nodes.len();
        let ref_id = item
            .get("ref")
            .or_else(|| item.get("ref_id"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let id = item
            .get("id")
            .or_else(|| item.get("identifier"))
            .or_else(|| item.get("uniqueId"))
            .or_else(|| item.get("AXUniqueId"))
            .or_else(|| item.get("ref"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("e{idx}"));
        let role = item
            .get("role")
            .or_else(|| item.get("type"))
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let label = item
            .get("label")
            .or_else(|| item.get("AXLabel"))
            .or_else(|| item.get("name"))
            .or_else(|| item.get("title"))
            .or_else(|| item.get("AXTitle"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let value = item
            .get("value")
            .or_else(|| item.get("AXValue"))
            .and_then(json_value_to_string);
        let frame = parse_frame(item);
        let disabled_in_states = item
            .get("states")
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter().any(|s| {
                    s.as_str()
                        .is_some_and(|v| v.eq_ignore_ascii_case("disabled"))
                })
            });
        let hittable = item.get("hittable").and_then(Value::as_bool);
        let clickable = if hittable == Some(false) {
            // Explicit `hittable == false` (occluded/offscreen/non-hittable) must never be
            // overridden by `clickable == true` or `actionable == true`.
            false
        } else if let Some(explicit) = item
            .get("clickable")
            .or_else(|| item.get("actionable"))
            .and_then(Value::as_bool)
        {
            explicit
        } else if disabled_in_states || item.get("enabled").and_then(Value::as_bool) == Some(false)
        {
            false
        } else if let Some(hit) = hittable {
            hit
        } else {
            iosmux_core::types::is_interactive_ax_role(&role)
                || has_interactive_trait_or_action(item)
        };
        let hidden_content_below = item
            .get("hiddenContentBelow")
            .or_else(|| item.get("hidden_content_below"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let occluded = item
            .get("occluded")
            .or_else(|| item.get("covered"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let under = item
            .get("under")
            .or_else(|| item.get("coveredBy"))
            .or_else(|| item.get("covered_by"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let activation_point = parse_activation_point(item);
        let is_secure = item
            .get("isSecure")
            .or_else(|| item.get("is_secure"))
            .or_else(|| item.get("secure"))
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let is_floating_bar_node = iosmux_core::types::is_floating_bottom_bar_ax_role(&role);
        let has_children = item
            .get("children")
            .and_then(Value::as_array)
            .is_some_and(|c| !c.is_empty());
        let is_container_noise = label.is_empty()
            && ((role.eq_ignore_ascii_case("Application") && item.get("children").is_some())
                || (role == "unknown" && frame.w == 0.0 && frame.h == 0.0 && has_children));
        if !is_container_noise {
            if in_floating_bar {
                floating_bar_descendants.insert(nodes.len());
            }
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
        if let Some(children) = item.get("children").and_then(Value::as_array) {
            if !children.is_empty() {
                *has_nested_children = true;
            }
            collect_sim_ax_nodes(
                children,
                nodes,
                in_floating_bar || is_floating_bar_node,
                floating_bar_descendants,
                has_nested_children,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{UiOp, build_backend_command};
    use iosmux_core::{HostTransport, SimBackend};

    #[test]
    fn axe_backend_builds_commands_and_parses_nested_describe_ui_tree() {
        let udid = Some("11111111-2222-3333-4444-555555555555");
        let (bin, args) = build_backend_command(
            SimBackend::Axe,
            None,
            udid,
            HostTransport::Ssh,
            (402.0, 874.0),
            &UiOp::Snapshot,
        );
        assert_eq!(bin, "axe");
        assert_eq!(
            args,
            vec![
                "describe-ui",
                "--minimal-keys",
                "--udid",
                "11111111-2222-3333-4444-555555555555"
            ]
        );

        let (_, tap_args) = build_backend_command(
            SimBackend::Axe,
            None,
            udid,
            HostTransport::Local,
            (402.0, 874.0),
            &UiOp::Tap {
                x: "120.0".into(),
                y: "240.0".into(),
            },
        );
        assert_eq!(
            tap_args,
            vec![
                "tap",
                "-x",
                "120.0",
                "-y",
                "240.0",
                "--udid",
                "11111111-2222-3333-4444-555555555555"
            ]
        );

        let axe_json = r#"[{
            "type": "Application",
            "frame": {"x": 0, "y": 0, "width": 393, "height": 852},
            "children": [
                {
                    "type": "Button",
                    "AXUniqueId": "gen_btn",
                    "AXLabel": "General",
                    "frame": {"x": 16, "y": 200, "width": 360, "height": 44},
                    "enabled": true
                }
            ]
        }]"#;
        let snap = parse_sim_ax(axe_json, AxSource::Axe, 393.0, 852.0).unwrap();
        assert_eq!(snap.source, AxSource::Axe);
        assert_eq!(snap.nodes.len(), 1);
        assert_eq!(snap.nodes[0].id, "gen_btn");
        assert_eq!(snap.nodes[0].label, "General");
    }

    #[test]
    fn parse_sim_ax_parses_sim_use_entries_and_raw_payloads() {
        let sim_use_no_raw = r#"{
            "data": {
                "appLabel": "Settings",
                "appPackage": "com.apple.Preferences",
                "entries": [
                    {
                        "aliases": {"at": 1},
                        "depth": 1,
                        "frame": {"x": 16, "y": 120, "width": 133, "height": 41},
                        "label": "Settings",
                        "role": "Heading",
                        "states": []
                    },
                    {
                        "aliases": {"at": 2},
                        "depth": 2,
                        "frame": {"x": 16, "y": 293, "width": 370, "height": 52},
                        "label": "General",
                        "role": "Button",
                        "states": [],
                        "uniqueId": "com.apple.settings.general"
                    },
                    {
                        "aliases": {"at": 3},
                        "depth": 2,
                        "frame": {"x": 16, "y": 350, "width": 370, "height": 52},
                        "label": "Locked Option",
                        "role": "Button",
                        "states": ["disabled"]
                    }
                ],
                "orientation": "portrait",
                "platform": "ios"
            }
        }"#;
        let snap = parse_sim_ax(sim_use_no_raw, AxSource::SimUse, 402.0, 874.0).unwrap();
        assert_eq!(snap.source, AxSource::SimUse);
        assert_eq!(
            snap.front_bundle_id.as_deref(),
            Some("com.apple.Preferences")
        );
        assert_eq!(snap.nodes.len(), 3);
        assert_eq!(snap.nodes[1].id, "com.apple.settings.general");
        assert_eq!(snap.nodes[1].label, "General");
        assert!(snap.nodes[1].clickable);
        assert!(!snap.nodes[2].clickable);

        // Fallback to `/data/raw` when `entries` is empty
        let sim_use_raw_only = r#"{
            "data": {
                "appPackage": "com.apple.MobileAddressBook",
                "entries": [],
                "raw": [{
                    "AXLabel": null,
                    "frame": {"x": 0, "y": 0, "width": 0, "height": 0},
                    "children": [{
                        "type": "StaticText",
                        "AXLabel": "Contacts",
                        "AXUniqueId": "contacts_hdr",
                        "frame": {"x": 16, "y": 80, "width": 120, "height": 34},
                        "enabled": true,
                        "children": []
                    }]
                }]
            }
        }"#;
        let raw_snap = parse_sim_ax(sim_use_raw_only, AxSource::SimUse, 402.0, 874.0).unwrap();
        assert_eq!(
            raw_snap.front_bundle_id.as_deref(),
            Some("com.apple.MobileAddressBook")
        );
        assert_eq!(raw_snap.nodes.len(), 1);
        assert_eq!(raw_snap.nodes[0].id, "contacts_hdr");
        assert_eq!(raw_snap.nodes[0].label, "Contacts");
    }

    #[test]
    fn parse_sim_ax_finalizes_rev_identity_and_redacts_secrets() {
        let raw = r#"{
            "bundleId": "com.example.App",
            "viewport": { "width": 402, "height": 874 },
            "nodes": [
                {
                    "role": "navigationBar",
                    "label": "Sign In",
                    "clickable": false,
                    "rect": { "x": 0, "y": 44, "width": 402, "height": 44 }
                },
                {
                    "id": "pw_field",
                    "role": "secureTextField",
                    "label": "Password",
                    "value": "hunter2-secret",
                    "clickable": true,
                    "rect": { "x": 20, "y": 140, "width": 362, "height": 44 }
                },
                {
                    "ref": "@e9",
                    "role": "button",
                    "label": "Continue",
                    "clickable": true,
                    "frame": [20, 220, 362, 50],
                    "activationPoint": { "x": 180, "y": 245 }
                },
                {
                    "role": "button",
                    "label": "BehindSheet",
                    "occluded": true,
                    "under": "AlertSheet",
                    "rect": { "x": 20, "y": 300, "width": 100, "height": 44 }
                }
            ]
        }"#;

        let snap = parse_sim_ax(raw, AxSource::AgentDevice, 390.0, 844.0).unwrap();
        assert_eq!(snap.source, AxSource::AgentDevice);
        assert_eq!(snap.point_width, 402.0);
        assert_eq!(snap.point_height, 874.0);
        assert_eq!(snap.front_bundle_id.as_deref(), Some("com.example.App"));
        assert_eq!(snap.rev.len(), 16);
        assert_eq!(snap.screen_identity, "com.example.App|Sign In");
        assert_eq!(snap.nodes.len(), 4);

        // Missing refs are auto-populated by finalize()
        assert_eq!(snap.nodes[0].ref_id.as_deref(), Some("@e1"));
        assert_eq!(snap.nodes[1].ref_id.as_deref(), Some("@e2"));
        // Explicit ref preserved
        assert_eq!(snap.nodes[2].ref_id.as_deref(), Some("@e9"));

        // Secret redaction performed by finalize()
        assert!(snap.nodes[1].is_secure);
        assert_eq!(snap.nodes[1].value.as_deref(), Some("[REDACTED]"));

        // Activation point overrides frame center
        assert_eq!(snap.nodes[2].tap_point(), (180.0, 245.0));

        // Occlusion metadata preserved
        assert!(snap.nodes[3].occluded);
        assert_eq!(snap.nodes[3].under.as_deref(), Some("AlertSheet"));
    }

    #[test]
    fn parse_sim_ax_rejects_unparseable_non_empty_stdout() {
        let err = parse_sim_ax(
            "Error: simulator is not booted",
            AxSource::AgentDevice,
            402.0,
            874.0,
        )
        .unwrap_err();
        assert!(matches!(err, IosmuxError::Parse { .. }));

        let scalar_err = parse_sim_ax("12345", AxSource::Baguette, 402.0, 874.0).unwrap_err();
        assert!(matches!(scalar_err, IosmuxError::Parse { .. }));

        let failed_obj = parse_sim_ax(
            r#"{"ok": false, "message": "runner disconnected"}"#,
            AxSource::SimUse,
            402.0,
            874.0,
        )
        .unwrap_err();
        assert!(matches!(failed_obj, IosmuxError::Parse { .. }));

        let empty = parse_sim_ax("   \n", AxSource::AgentDevice, 402.0, 874.0).unwrap();
        assert!(empty.nodes.is_empty());
        assert_eq!(empty.rev.len(), 16);
    }

    #[test]
    fn parse_sim_ax_resolves_front_bundle_id_for_axe_system_apps_and_springboard() {
        let settings_axe = r#"[{
            "role": "AXApplication",
            "type": "Application",
            "AXLabel": "Settings",
            "frame": {"x": 0, "y": 0, "width": 402, "height": 874},
            "children": [{
                "role": "AXHeading",
                "AXLabel": "Settings",
                "frame": {"x": 16, "y": 80, "width": 160, "height": 40},
                "enabled": true
            }, {
                "role": "AXButton",
                "AXLabel": "General",
                "frame": {"x": 16, "y": 200, "width": 370, "height": 44},
                "enabled": true
            }]
        }]"#;
        let snap = parse_sim_ax(settings_axe, AxSource::Axe, 402.0, 874.0).unwrap();
        assert_eq!(
            snap.front_bundle_id.as_deref(),
            Some("com.apple.Preferences")
        );
        assert_eq!(snap.screen_identity, "com.apple.Preferences|Settings");

        let springboard_axe = r#"[{
            "role": "AXApplication",
            "type": "Application",
            "AXLabel": " ",
            "frame": {"x": 0, "y": 0, "width": 402, "height": 874},
            "children": [{
                "role": "AXGroup",
                "AXUniqueId": "Home screen icons",
                "frame": {"x": 0, "y": 80, "width": 402, "height": 600},
                "enabled": true
            }]
        }]"#;
        let sb = parse_sim_ax(springboard_axe, AxSource::Axe, 402.0, 874.0).unwrap();
        assert_eq!(sb.front_bundle_id.as_deref(), Some("com.apple.springboard"));
    }

    #[test]
    fn parse_sim_ax_unfinalized_defers_finalize_until_called() {
        let custom_axe = r#"[{
            "role": "AXApplication",
            "type": "Application",
            "AXLabel": "CustomApp",
            "frame": {"x": 0, "y": 0, "width": 402, "height": 874},
            "children": [{
                "role": "AXButton",
                "AXLabel": "Continue",
                "frame": {"x": 16, "y": 200, "width": 370, "height": 44},
                "enabled": true
            }]
        }]"#;
        let mut raw_snap =
            parse_sim_ax_unfinalized(custom_axe, AxSource::Axe, 402.0, 874.0).unwrap();
        assert!(
            raw_snap.rev.is_empty(),
            "unfinalized snapshot must skip rev hashing"
        );
        assert!(
            raw_snap.screen_identity.is_empty(),
            "unfinalized snapshot must skip screen_identity computation"
        );
        assert!(raw_snap.front_bundle_id.is_none());

        raw_snap.front_bundle_id = Some("com.example.CustomApp".into());
        let finalized = raw_snap.finalize();
        assert_eq!(finalized.rev.len(), 16);
        assert_eq!(finalized.screen_identity, "com.example.CustomApp");
        assert_eq!(finalized.nodes[0].ref_id.as_deref(), Some("@e1"));
    }

    #[test]
    fn parse_sim_ax_does_not_mark_static_text_image_heading_group_clickable_and_applies_liquid_glass()
     {
        let axe_json = r#"[{
            "role": "AXApplication",
            "AXLabel": "Settings",
            "frame": {"x": 0, "y": 0, "width": 393, "height": 852},
            "children": [
                {
                    "role": "AXHeading",
                    "AXLabel": "Settings",
                    "frame": {"x": 16, "y": 60, "width": 200, "height": 34},
                    "enabled": true
                },
                {
                    "role": "AXStaticText",
                    "AXLabel": "Version 1.0",
                    "frame": {"x": 16, "y": 110, "width": 120, "height": 20},
                    "enabled": true
                },
                {
                    "role": "AXImage",
                    "AXLabel": "Avatar",
                    "frame": {"x": 16, "y": 140, "width": 48, "height": 48},
                    "enabled": true
                },
                {
                    "role": "AXGroup",
                    "AXLabel": "CardContainer",
                    "frame": {"x": 16, "y": 200, "width": 361, "height": 120},
                    "enabled": true
                },
                {
                    "role": "AXStaticText",
                    "AXLabel": "Tappable Link Label",
                    "frame": {"x": 16, "y": 340, "width": 160, "height": 24},
                    "enabled": true,
                    "traits": ["link"]
                },
                {
                    "role": "AXButton",
                    "AXLabel": "General",
                    "frame": {"x": 16, "y": 400, "width": 361, "height": 44},
                    "enabled": true
                },
                {
                    "role": "AXCell",
                    "AXLabel": "Covered Row",
                    "frame": {"x": 16, "y": 772, "width": 361, "height": 48},
                    "enabled": true
                },
                {
                    "role": "AXTabBar",
                    "AXLabel": "Main Tabs",
                    "frame": {"x": 12, "y": 784, "width": 369, "height": 56},
                    "enabled": true
                }
            ]
        }]"#;

        let snap = parse_sim_ax(axe_json, AxSource::Axe, 393.0, 852.0).unwrap();
        let by_label = |lbl: &str| {
            snap.nodes
                .iter()
                .find(|n| n.label == lbl)
                .expect("expected node")
        };

        assert!(
            !by_label("Settings").clickable,
            "AXHeading must not be clickable"
        );
        assert!(
            !by_label("Version 1.0").clickable,
            "AXStaticText must not be clickable"
        );
        assert!(
            !by_label("Avatar").clickable,
            "AXImage must not be clickable"
        );
        assert!(
            !by_label("CardContainer").clickable,
            "AXGroup must not be clickable"
        );
        assert!(
            by_label("Tappable Link Label").clickable,
            "explicit interactive trait must be clickable"
        );
        assert!(by_label("General").clickable, "AXButton must be clickable");
        assert!(
            by_label("Covered Row").clickable,
            "AXCell must be clickable"
        );
        assert!(
            by_label("Covered Row").occluded,
            "AXCell under AXTabBar must be marked occluded by Liquid Glass heuristic"
        );
        assert_eq!(
            by_label("Covered Row").under.as_deref(),
            Some("liquid_glass:AXTabBar(Main Tabs)")
        );
        assert!(!by_label("Main Tabs").occluded);
    }

    #[test]
    fn parse_sim_ax_keeps_bottom_toolbar_child_buttons_unoccluded_while_marking_content_behind_occluded()
     {
        let axe_json = r#"[{
            "role": "AXApplication",
            "AXLabel": "Safari",
            "frame": {"x": 0, "y": 0, "width": 393, "height": 852},
            "children": [
                {
                    "role": "AXButton",
                    "AXLabel": "Scrolled Content CTA",
                    "frame": {"x": 20, "y": 788, "width": 353, "height": 44},
                    "enabled": true
                },
                {
                    "role": "AXToolbar",
                    "AXLabel": "Bottom Toolbar",
                    "frame": {"x": 12, "y": 784, "width": 369, "height": 56},
                    "enabled": true,
                    "children": [
                        {
                            "role": "AXButton",
                            "AXLabel": "Back",
                            "frame": {"x": 24, "y": 790, "width": 44, "height": 44},
                            "enabled": true
                        },
                        {
                            "role": "AXButton",
                            "AXLabel": "Share",
                            "frame": {"x": 320, "y": 790, "width": 44, "height": 44},
                            "enabled": true
                        }
                    ]
                }
            ]
        }]"#;

        let snap = parse_sim_ax(axe_json, AxSource::Axe, 393.0, 852.0).unwrap();
        let by_label = |lbl: &str| {
            snap.nodes
                .iter()
                .find(|n| n.label == lbl)
                .expect("expected node")
        };

        assert!(
            by_label("Scrolled Content CTA").occluded,
            "content AXButton behind AXToolbar must be marked occluded"
        );
        assert_eq!(
            by_label("Scrolled Content CTA").under.as_deref(),
            Some("liquid_glass:AXToolbar(Bottom Toolbar)")
        );
        assert!(
            !by_label("Back").occluded,
            "Back AXButton child inside AXToolbar must remain unoccluded"
        );
        assert!(
            !by_label("Share").occluded,
            "Share AXButton child inside AXToolbar must remain unoccluded"
        );
    }

    #[test]
    fn parse_sim_ax_hittable_false_overrides_clickable_true_and_preserves_raw_hittable() {
        let raw = r#"{
            "bundleId": "com.example.App",
            "viewport": { "width": 393, "height": 852 },
            "nodes": [
                {
                    "id": "occluded_btn",
                    "role": "AXButton",
                    "label": "Occluded Submit",
                    "clickable": true,
                    "hittable": false,
                    "enabled": true,
                    "rect": { "x": 16, "y": 200, "width": 360, "height": 44 }
                },
                {
                    "id": "offscreen_actionable",
                    "role": "AXButton",
                    "label": "Offscreen CTA",
                    "actionable": true,
                    "hittable": false,
                    "rect": { "x": 16, "y": 1200, "width": 360, "height": 44 }
                },
                {
                    "id": "non_clickable_hittable",
                    "role": "AXStaticText",
                    "label": "Visible Title",
                    "clickable": false,
                    "hittable": true,
                    "rect": { "x": 16, "y": 80, "width": 200, "height": 30 }
                },
                {
                    "id": "hittable_clickable_btn",
                    "role": "AXButton",
                    "label": "Active Confirm",
                    "clickable": true,
                    "hittable": true,
                    "rect": { "x": 16, "y": 300, "width": 360, "height": 44 }
                },
                {
                    "id": "disabled_hittable_btn",
                    "role": "AXButton",
                    "label": "Disabled Button",
                    "hittable": true,
                    "enabled": false,
                    "rect": { "x": 16, "y": 360, "width": 360, "height": 44 }
                },
                {
                    "id": "no_hittable_btn",
                    "role": "AXButton",
                    "label": "Standard Button",
                    "enabled": true,
                    "rect": { "x": 16, "y": 420, "width": 360, "height": 44 }
                }
            ]
        }"#;

        let snap = parse_sim_ax(raw, AxSource::AgentDevice, 393.0, 852.0).unwrap();
        let by_id = |id: &str| {
            snap.nodes
                .iter()
                .find(|n| n.id == id)
                .expect("expected node")
        };

        let occluded = by_id("occluded_btn");
        assert!(
            !occluded.clickable,
            "explicit hittable=false must override clickable=true"
        );
        assert_eq!(occluded.hittable, Some(false));

        let offscreen = by_id("offscreen_actionable");
        assert!(
            !offscreen.clickable,
            "explicit hittable=false must override actionable=true"
        );
        assert_eq!(offscreen.hittable, Some(false));

        let static_hit = by_id("non_clickable_hittable");
        assert!(
            !static_hit.clickable,
            "explicit clickable=false must remain false when hittable=true"
        );
        assert_eq!(static_hit.hittable, Some(true));

        let active = by_id("hittable_clickable_btn");
        assert!(active.clickable);
        assert_eq!(active.hittable, Some(true));

        let disabled = by_id("disabled_hittable_btn");
        assert!(
            !disabled.clickable,
            "disabled button must not be clickable even when hittable=true"
        );
        assert_eq!(disabled.hittable, Some(true));

        let std_btn = by_id("no_hittable_btn");
        assert!(std_btn.clickable);
        assert_eq!(std_btn.hittable, None);
    }
}
