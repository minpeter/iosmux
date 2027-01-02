//! Accessibility snapshot parsing, ref synthesis, and native audit finding merge for `x86sim`.

use iosmux_core::{AxAuditReport, AxNode, AxSnapshot, AxSource, IosmuxError, RectF32, Result};
use serde_json::Value;

/// Merge structured findings emitted by `x86sim ax-audit --json` into our unified `AxAuditReport`
/// while avoiding duplicate issues for the same `(ref_id, rule)` pair.
pub(crate) fn merge_x86sim_audit_findings(report: &mut AxAuditReport, native: &Value) {
    let Some(findings) = native.get("findings").and_then(Value::as_array) else {
        return;
    };
    for f in findings {
        let rule = f
            .get("rule")
            .and_then(Value::as_str)
            .unwrap_or("x86sim_audit")
            .to_string();
        let ref_id = f.get("ref").and_then(Value::as_str).map(|r| {
            if r.starts_with('@') {
                r.to_string()
            } else {
                format!("@{r}")
            }
        });
        let sev = match f
            .get("severity")
            .and_then(Value::as_str)
            .unwrap_or("warning")
            .to_ascii_lowercase()
            .as_str()
        {
            "error" | "critical" | "high" => iosmux_core::AuditSeverity::Error,
            "info" | "note" => iosmux_core::AuditSeverity::Info,
            _ => iosmux_core::AuditSeverity::Warning,
        };
        let label = f
            .get("label")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let role = f
            .get("role")
            .and_then(Value::as_str)
            .unwrap_or("element")
            .to_string();
        let msg = f
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let frame = f
            .get("frame")
            .and_then(Value::as_array)
            .filter(|a| a.len() >= 4)
            .map(|a| RectF32 {
                x: a[0].as_f64().unwrap_or(0.0) as f32,
                y: a[1].as_f64().unwrap_or(0.0) as f32,
                w: a[2].as_f64().unwrap_or(0.0) as f32,
                h: a[3].as_f64().unwrap_or(0.0) as f32,
            });

        let dup = report.issues.iter().any(|existing| {
            existing.ref_id == ref_id
                && (existing.rule == rule
                    || (existing.rule == "touch_target_small" && rule == "hit-region")
                    || (existing.rule == "missing_label" && rule == "missing-label")
                    || (existing.rule == "duplicate_interactive_label"
                        && rule == "duplicate-label"))
        });
        if dup {
            continue;
        }
        report.issues.push(iosmux_core::AxAuditIssue {
            severity: sev,
            rule,
            ref_id,
            role,
            label,
            frame: frame.unwrap_or_default(),
            message: msg,
        });
    }
    report.error_count = report
        .issues
        .iter()
        .filter(|i| i.severity == iosmux_core::AuditSeverity::Error)
        .count();
    report.warning_count = report
        .issues
        .iter()
        .filter(|i| i.severity == iosmux_core::AuditSeverity::Warning)
        .count();
    report.passed = report.error_count == 0;
}

/// Parse `x86sim snapshot --compact` output in EITHER JSON format OR `x86sim v0.18.0+`
/// compact text format, returning `Err(IosmuxError::Parse)` on unrecognized garbage.
/// Always calls `.finalize()` so `rev`, `screen_identity`, and secret redaction are populated.
pub fn parse_x86sim_snapshot(raw: &str) -> Result<AxSnapshot> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(IosmuxError::Parse {
            context: "x86sim snapshot".into(),
            detail: "empty snapshot output".into(),
        });
    }

    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return parse_x86sim_snapshot_json(trimmed);
    }

    parse_x86sim_snapshot_compact_text(trimmed)
}

fn parse_x86sim_snapshot_json(trimmed: &str) -> Result<AxSnapshot> {
    let v: Value = serde_json::from_str(trimmed).map_err(|e| IosmuxError::Parse {
        context: "x86sim snapshot json".into(),
        detail: e.to_string(),
    })?;

    let elements = if let Some(arr) = v.as_array() {
        arr.clone()
    } else {
        v.get("elements")
            .or_else(|| v.get("nodes"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };

    let mut nodes = Vec::with_capacity(elements.len());
    for (i, el) in elements.iter().enumerate() {
        let ref_id = el
            .get("ref")
            .or_else(|| el.get("ref_id"))
            .and_then(Value::as_str)
            .map(|r| {
                if r.starts_with('@') {
                    r.to_string()
                } else {
                    format!("@{r}")
                }
            })
            .or_else(|| Some(format!("@e{}", i + 1)));
        let id = el
            .get("id")
            .or_else(|| el.get("identifier"))
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .or_else(|| ref_id.clone())
            .unwrap_or_else(|| format!("@e{}", i + 1));
        let is_ocr = el.get("ocr").and_then(Value::as_bool).unwrap_or(false)
            || el
                .get("layer")
                .and_then(Value::as_str)
                .is_some_and(|s| s.eq_ignore_ascii_case("ocr"))
            || el
                .get("source")
                .and_then(Value::as_str)
                .is_some_and(|s| s.eq_ignore_ascii_case("ocr"));
        let role = if is_ocr {
            "ocr".to_string()
        } else {
            el.get("role")
                .or_else(|| el.get("type"))
                .and_then(Value::as_str)
                .unwrap_or("element")
                .to_string()
        };
        let label = el
            .get("label")
            .or_else(|| el.get("title"))
            .or_else(|| el.get("text"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let value = el.get("value").and_then(|val| match val {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            Value::Bool(b) => Some(b.to_string()),
            _ => None,
        });
        let frame = parse_frame(el);
        let activation_point = parse_activation_point(el);
        let occluded = el
            .get("occluded")
            .or_else(|| el.get("covered"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let under = el
            .get("under")
            .or_else(|| el.get("covered_by"))
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let is_secure = el
            .get("is_secure")
            .or_else(|| el.get("secure"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let hidden_content_below = el
            .get("hidden_content_below")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let hittable = el.get("hittable").and_then(Value::as_bool);
        let clickable = if hittable == Some(false) {
            false
        } else {
            el.get("actionable")
                .or_else(|| el.get("clickable"))
                .and_then(Value::as_bool)
                .unwrap_or_else(|| role_is_clickable(&role))
        };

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
            occluded: occluded || under.is_some(),
            under,
            activation_point,
            is_secure,
        });
    }

    let pw = v
        .get("screen")
        .and_then(|s| s.get("width"))
        .or_else(|| v.get("point_width"))
        .or_else(|| v.get("width"))
        .and_then(Value::as_f64)
        .unwrap_or(402.0) as f32;
    let ph = v
        .get("screen")
        .and_then(|s| s.get("height"))
        .or_else(|| v.get("point_height"))
        .or_else(|| v.get("height"))
        .and_then(Value::as_f64)
        .unwrap_or(874.0) as f32;
    let front_bundle_id = v
        .get("front_bundle_id")
        .or_else(|| v.get("front"))
        .or_else(|| v.get("bundle_id"))
        .and_then(Value::as_str)
        .or_else(|| {
            v.get("app").and_then(|a| {
                a.as_str().or_else(|| {
                    a.get("bundle_id")
                        .or_else(|| a.get("bundleId"))
                        .and_then(Value::as_str)
                })
            })
        })
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "-")
        .map(ToString::to_string);

    Ok(AxSnapshot {
        source: AxSource::X86Sim,
        point_width: pw,
        point_height: ph,
        front_bundle_id,
        rev: String::new(),
        screen_identity: String::new(),
        nodes,
    }
    .finalize())
}

fn parse_x86sim_snapshot_compact_text(trimmed: &str) -> Result<AxSnapshot> {
    let mut point_width: f32 = 402.0;
    let mut point_height: f32 = 874.0;
    let mut front_bundle_id: Option<String> = None;
    let mut saw_header = false;
    let mut nodes: Vec<AxNode> = Vec::new();

    for raw_line in trimmed.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        if let Some((w, h, front)) = parse_compact_header_line(line) {
            saw_header = true;
            if let Some(pw) = w {
                point_width = pw;
            }
            if let Some(ph) = h {
                point_height = ph;
            }
            if front.is_some() {
                front_bundle_id = front;
            }
            continue;
        }

        if let Some(node) = parse_compact_element_line(line) {
            nodes.push(node);
        }
    }

    if nodes.is_empty() && !saw_header {
        return Err(IosmuxError::Parse {
            context: "x86sim snapshot".into(),
            detail: format!(
                "unrecognized snapshot output (0 nodes, no header): {}",
                trimmed.chars().take(160).collect::<String>()
            ),
        });
    }

    Ok(AxSnapshot {
        source: AxSource::X86Sim,
        point_width,
        point_height,
        front_bundle_id,
        rev: String::new(),
        screen_identity: String::new(),
        nodes,
    }
    .finalize())
}

/// Parse a header line such as:
/// `device sim-main · 402x874 pt · front com.apple.Preferences`
/// or `screen 402x874 pt · front com.apple.Preferences`
fn parse_compact_header_line(line: &str) -> Option<(Option<f32>, Option<f32>, Option<String>)> {
    let is_header = line.starts_with("device ")
        || line.starts_with("screen ")
        || (line.contains(" pt") && (line.contains('·') || line.contains("front ")));
    if !is_header {
        return None;
    }

    let mut width = None;
    let mut height = None;
    let mut front = None;

    for segment in line.split(['·', '|']) {
        let seg = segment.trim();
        if let Some((w, h)) = extract_dims_from_segment(seg) {
            width = Some(w);
            height = Some(h);
        }
        if let Some(rest) = seg.strip_prefix("front ") {
            let bundle = rest
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | '"'));
            if !bundle.is_empty() && bundle != "-" {
                front = Some(bundle.to_string());
            }
        }
    }

    Some((width, height, front))
}

fn extract_dims_from_segment(seg: &str) -> Option<(f32, f32)> {
    for tok in seg.split_whitespace() {
        if let Some((w_s, h_s)) = tok.split_once('x').or_else(|| tok.split_once('×'))
            && let (Ok(w), Ok(h)) = (w_s.parse::<f32>(), h_s.parse::<f32>())
            && w > 0.0
            && h > 0.0
        {
            return Some((w, h));
        }
    }
    None
}

/// Parse a compact element line such as:
/// `@e6 button "General" id=com.apple.settings.general [covered] (201,338)`
fn parse_compact_element_line(line: &str) -> Option<AxNode> {
    let (ref_id, role, mut rest) = if line.starts_with('@') {
        let (r, after_ref) = split_first_ws(line)?;
        let (role_tok, after_role) = split_first_ws(after_ref.trim_start())?;
        (Some(r.to_string()), role_tok.to_string(), after_role.trim())
    } else {
        let after_ocr = line.strip_prefix("[ocr]")?;
        (None, "ocr".to_string(), after_ocr.trim())
    };

    // Extract trailing coordinate `(x,y)` or `(x, y)` or `(x,y pt)`.
    let mut activation_point = None;
    if let Some((before_pt, pt)) = strip_trailing_point(rest) {
        activation_point = Some(pt);
        rest = before_pt.trim();
    }

    let mut label = String::new();
    let mut id = String::new();
    let mut value: Option<String> = None;
    let mut occluded = false;
    let mut under: Option<String> = None;
    let mut is_secure = false;
    let mut hidden_content_below = false;
    let mut explicit_clickable: Option<bool> = None;

    let bytes = rest.as_bytes();
    let mut idx = 0usize;
    let mut saw_label = false;

    while idx < bytes.len() {
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx >= bytes.len() {
            break;
        }

        let slice = &rest[idx..];
        if slice.starts_with('"') {
            if let Some((quoted, consumed)) = parse_quoted_str(slice) {
                if !saw_label {
                    label = quoted;
                    saw_label = true;
                }
                idx += consumed;
                continue;
            }
        } else if slice.starts_with('[')
            && let Some(end_rel) = slice.find(']')
        {
            let bracket_content = &slice[1..end_rel];
            parse_bracket_flags(
                bracket_content,
                &mut occluded,
                &mut under,
                &mut is_secure,
                &mut hidden_content_below,
                &mut explicit_clickable,
            );
            idx += end_rel + 1;
            continue;
        }

        // Key=value tokens (`id=...`, `val=...`, `value=...`, `under=...`) or bare words.
        if let Some(after_id) = slice.strip_prefix("id=") {
            let (v, consumed) = parse_kv_value(after_id);
            id = v;
            idx += "id=".len() + consumed;
            continue;
        }
        if let Some(after_val) = slice
            .strip_prefix("value=")
            .or_else(|| slice.strip_prefix("val="))
        {
            let prefix_len = if slice.starts_with("value=") { 6 } else { 4 };
            let (v, consumed) = parse_kv_value(after_val);
            if !v.is_empty() {
                value = Some(v);
            }
            idx += prefix_len + consumed;
            continue;
        }
        if let Some(after_under) = slice.strip_prefix("under=") {
            let (v, consumed) = parse_kv_value(after_under);
            if !v.is_empty() {
                occluded = true;
                under = Some(v);
            }
            idx += "under=".len() + consumed;
            continue;
        }

        // Skip unrecognized token safely.
        let step = slice
            .find(char::is_whitespace)
            .unwrap_or(slice.len())
            .max(1);
        idx += step;
    }

    if id.is_empty() {
        id = ref_id.clone().unwrap_or_default();
    }

    let frame = match activation_point {
        Some((cx, cy)) => RectF32 {
            x: cx,
            y: cy,
            w: 0.0,
            h: 0.0,
        },
        None => RectF32::default(),
    };

    let clickable = explicit_clickable.unwrap_or_else(|| role_is_clickable(&role));

    Some(AxNode {
        id,
        ref_id,
        role,
        label,
        value,
        clickable,
        hittable: None,
        frame,
        hidden_content_below,
        occluded: occluded || under.is_some(),
        under,
        activation_point,
        is_secure,
    })
}

fn split_first_ws(s: &str) -> Option<(&str, &str)> {
    let trimmed = s.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.find(char::is_whitespace) {
        Some(pos) => Some((&trimmed[..pos], &trimmed[pos..])),
        None => Some((trimmed, "")),
    }
}

fn parse_quoted_str(s: &str) -> Option<(String, usize)> {
    let mut chars = s.char_indices();
    let (_, first) = chars.next()?;
    if first != '"' {
        return None;
    }
    let mut out = String::new();
    let mut escaped = false;
    for (i, ch) in chars {
        if escaped {
            out.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Some((out, i + 1));
        } else {
            out.push(ch);
        }
    }
    Some((out, s.len()))
}

fn parse_kv_value(s: &str) -> (String, usize) {
    if s.starts_with('"')
        && let Some((quoted, consumed)) = parse_quoted_str(s)
    {
        return (quoted, consumed);
    }
    let end = s
        .find(|c: char| c.is_whitespace() || c == '[' || c == '(')
        .unwrap_or(s.len());
    (s[..end].to_string(), end)
}

fn parse_bracket_flags(
    content: &str,
    occluded: &mut bool,
    under: &mut Option<String>,
    is_secure: &mut bool,
    hidden_content_below: &mut bool,
    explicit_clickable: &mut Option<bool>,
) {
    for raw_part in content.split(',') {
        let part = raw_part.trim();
        if part.is_empty() {
            continue;
        }
        let lower = part.to_ascii_lowercase();
        if lower == "covered" || lower == "occluded" {
            *occluded = true;
        } else if let Some(u) = part
            .strip_prefix("covered:")
            .or_else(|| part.strip_prefix("covered="))
            .or_else(|| part.strip_prefix("covered by "))
            .or_else(|| part.strip_prefix("under:"))
            .or_else(|| part.strip_prefix("under="))
        {
            *occluded = true;
            let trimmed_u = u.trim();
            if !trimmed_u.is_empty() {
                *under = Some(trimmed_u.to_string());
            }
        } else if lower == "secure" {
            *is_secure = true;
        } else if lower == "more-below" || lower == "hidden-below" {
            *hidden_content_below = true;
        } else if lower == "disabled" {
            *explicit_clickable = Some(false);
        } else if lower == "actionable" || lower == "clickable" {
            *explicit_clickable = Some(true);
        }
    }
}

fn strip_trailing_point(s: &str) -> Option<(&str, (f32, f32))> {
    let trimmed = s.trim_end();
    if !trimmed.ends_with(')') {
        return None;
    }
    let open = trimmed.rfind('(')?;
    let inside = &trimmed[open + 1..trimmed.len() - 1];
    let cleaned = inside
        .trim()
        .trim_end_matches("points")
        .trim_end_matches("pt")
        .trim();
    let (x_s, y_s) = cleaned.split_once(',')?;
    let x = x_s.trim().parse::<f32>().ok()?;
    let y = y_s.trim().parse::<f32>().ok()?;
    Some((&trimmed[..open], (x, y)))
}

fn role_is_clickable(role: &str) -> bool {
    matches!(
        role.to_ascii_lowercase().as_str(),
        "button"
            | "cell"
            | "tab"
            | "link"
            | "switch"
            | "icon"
            | "textfield"
            | "securetextfield"
            | "searchfield"
            | "slider"
            | "stepper"
            | "segmentedcontrol"
            | "checkbox"
            | "menuitem"
            | "control"
            | "toggle"
            | "picker"
    )
}

fn parse_activation_point(el: &Value) -> Option<(f32, f32)> {
    let pt = el
        .get("activation_point")
        .or_else(|| el.get("activationPoint"))
        .or_else(|| el.get("center"))?;
    if let Some(arr) = pt.as_array()
        && arr.len() >= 2
    {
        return Some((arr[0].as_f64()? as f32, arr[1].as_f64()? as f32));
    }
    if let (Some(x), Some(y)) = (
        pt.get("x").and_then(Value::as_f64),
        pt.get("y").and_then(Value::as_f64),
    ) {
        return Some((x as f32, y as f32));
    }
    None
}

fn parse_frame(el: &Value) -> RectF32 {
    if let Some(f) = el.get("frame") {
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
        return RectF32 {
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
        };
    }
    RectF32 {
        x: el.get("x").and_then(Value::as_f64).unwrap_or(0.0) as f32,
        y: el.get("y").and_then(Value::as_f64).unwrap_or(0.0) as f32,
        w: el.get("w").and_then(Value::as_f64).unwrap_or(0.0) as f32,
        h: el.get("h").and_then(Value::as_f64).unwrap_or(0.0) as f32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_compact_text_snapshot_with_header_refs_covered_and_points() {
        let raw = r#"
device sim-main · 402x874 pt · front com.apple.Preferences
@e1 heading "Settings" (201,64)
@e6 button "General" id=com.apple.settings.general [covered] (201,338)
@e7 secureTextField "Password" val="super-secret" id=pw.field [covered:Alert] (201,420)
"#;
        let snap = parse_x86sim_snapshot(raw).expect("compact text should parse");
        assert_eq!(snap.source, AxSource::X86Sim);
        assert_eq!(snap.point_width, 402.0);
        assert_eq!(snap.point_height, 874.0);
        assert_eq!(
            snap.front_bundle_id.as_deref(),
            Some("com.apple.Preferences")
        );
        assert_eq!(snap.rev.len(), 16);
        assert_eq!(snap.screen_identity, "com.apple.Preferences|Settings");
        assert_eq!(snap.nodes.len(), 3);

        let general = &snap.nodes[1];
        assert_eq!(general.ref_id.as_deref(), Some("@e6"));
        assert_eq!(general.role, "button");
        assert_eq!(general.label, "General");
        assert_eq!(general.id, "com.apple.settings.general");
        assert!(general.clickable);
        assert!(general.occluded);
        assert_eq!(general.under, None);
        assert_eq!(general.activation_point, Some((201.0, 338.0)));
        assert_eq!(general.frame.center(), (201.0, 338.0));

        let pw = &snap.nodes[2];
        assert_eq!(pw.ref_id.as_deref(), Some("@e7"));
        assert!(pw.is_secure);
        assert_eq!(pw.value.as_deref(), Some("[REDACTED]"));
        assert!(pw.occluded);
        assert_eq!(pw.under.as_deref(), Some("Alert"));
        assert_eq!(pw.activation_point, Some((201.0, 420.0)));
    }

    #[test]
    fn parses_compact_snapshot_json() {
        let raw = r#"{"screen":{"width":402,"height":874},"front":"com.apple.Preferences","elements":[{"ref":"@e6","role":"button","label":"General","id":"com.apple.settings.general","frame":[16,120,370,44],"covered":true,"under":"Sheet"}]}"#;
        let snap = parse_x86sim_snapshot(raw).expect("json snapshot should parse");
        assert_eq!(snap.source, AxSource::X86Sim);
        assert_eq!(snap.point_width, 402.0);
        assert_eq!(snap.point_height, 874.0);
        assert_eq!(
            snap.front_bundle_id.as_deref(),
            Some("com.apple.Preferences")
        );
        assert_eq!(snap.rev.len(), 16);
        assert_eq!(snap.nodes.len(), 1);
        assert_eq!(snap.nodes[0].ref_id.as_deref(), Some("@e6"));
        assert_eq!(snap.nodes[0].id, "com.apple.settings.general");
        assert_eq!(snap.nodes[0].label, "General");
        assert!(snap.nodes[0].clickable);
        assert!(snap.nodes[0].occluded);
        assert_eq!(snap.nodes[0].under.as_deref(), Some("Sheet"));
        assert_eq!(snap.nodes[0].frame.w, 370.0);
    }

    #[test]
    fn rejects_garbage_and_empty_snapshot_output() {
        assert!(matches!(
            parse_x86sim_snapshot(""),
            Err(IosmuxError::Parse { .. })
        ));
        assert!(matches!(
            parse_x86sim_snapshot("error: simulator disconnected\nsomething unexpected"),
            Err(IosmuxError::Parse { .. })
        ));
        assert!(matches!(
            parse_x86sim_snapshot("{not valid json"),
            Err(IosmuxError::Parse { .. })
        ));
        // Valid header with 0 elements should succeed.
        let empty_screen =
            parse_x86sim_snapshot("device sim-main · 402x874 pt · front com.apple.springboard")
                .expect("valid header with 0 nodes should parse");
        assert_eq!(empty_screen.nodes.len(), 0);
        assert_eq!(
            empty_screen.front_bundle_id.as_deref(),
            Some("com.apple.springboard")
        );
    }
}
