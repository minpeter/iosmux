//! Bidirectional Maestro YAML <-> `iosmux` `FlowSpec` (TOML) converter.
//!
//! Allows existing mobile QA teams to import Maestro `.yaml` flows straight into
//! `iosmux run` across all 4 lanes, or export `iosmux` recorded flows back to
//! Maestro YAML without any external dependencies.

use std::collections::BTreeMap;

use crate::error::{IosmuxError, Result};
use crate::flow::{FlowSpec, FlowStep};

/// Result of importing a Maestro YAML flow alongside any warnings about skipped/unsupported commands.
#[derive(Debug, Clone)]
pub struct MaestroImportReport {
    pub spec: FlowSpec,
    pub warnings: Vec<String>,
    pub unsupported_commands: Vec<String>,
}

/// Parse a Maestro YAML flow document (`appId: ...\n---\n- launchApp\n- tapOn: ...`)
/// into an `iosmux` `FlowSpec`.
pub fn import_maestro_yaml(name: &str, yaml: &str) -> Result<FlowSpec> {
    Ok(import_maestro_yaml_with_warnings(name, yaml)?.spec)
}

/// Parse a Maestro YAML flow document and also report any unsupported/unknown commands
/// instead of silently dropping them.
pub fn import_maestro_yaml_with_warnings(name: &str, yaml: &str) -> Result<MaestroImportReport> {
    let mut bundle_id: Option<String> = None;
    let mut vars: BTreeMap<String, String> = BTreeMap::new();
    let mut steps: Vec<FlowStep> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut unsupported_commands: Vec<String> = Vec::new();

    let mut in_body = false;
    let mut in_env = false;
    let mut pending_cmd: Option<String> = None;
    let mut pending_map: BTreeMap<String, String> = BTreeMap::new();

    let record_cmd = |cmd: &str,
                      scalar: Option<&str>,
                      map: &BTreeMap<String, String>,
                      out: &mut Vec<FlowStep>,
                      warns: &mut Vec<String>,
                      unsupported: &mut Vec<String>| {
        if let Some(step) = map_maestro_command(cmd, scalar, map) {
            out.push(step);
        } else {
            unsupported.push(cmd.to_string());
            warns.push(format!("unsupported Maestro command `{cmd}` skipped"));
        }
    };

    let flush_pending = |cmd_opt: &mut Option<String>,
                         map: &mut BTreeMap<String, String>,
                         out: &mut Vec<FlowStep>,
                         warns: &mut Vec<String>,
                         unsupported: &mut Vec<String>| {
        if let Some(cmd) = cmd_opt.take() {
            record_cmd(&cmd, None, map, out, warns, unsupported);
            map.clear();
        }
    };

    for raw_line in yaml.lines() {
        let stripped = strip_yaml_comment(raw_line);
        let trimmed = stripped.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "---" {
            in_body = true;
            in_env = false;
            continue;
        }

        if !in_body {
            if let Some(rest) = trimmed.strip_prefix("appId:") {
                bundle_id = Some(unquote(rest.trim()));
                in_env = false;
            } else if trimmed == "env:" {
                in_env = true;
            } else if in_env
                && raw_line.starts_with([' ', '\t'])
                && let Some((k, v)) = trimmed.split_once(':')
            {
                vars.insert(k.trim().to_string(), unquote(v.trim()));
            }
            continue;
        }

        // Body lines: list items start with `- `
        let indent = raw_line.chars().take_while(|c| *c == ' ').count();
        if let Some(item) = trimmed.strip_prefix("- ") {
            flush_pending(
                &mut pending_cmd,
                &mut pending_map,
                &mut steps,
                &mut warnings,
                &mut unsupported_commands,
            );
            let item = item.trim();
            if let Some((cmd, val)) = item.split_once(':') {
                let cmd = cmd.trim();
                let val = val.trim();
                if val.is_empty() {
                    pending_cmd = Some(cmd.to_string());
                } else {
                    record_cmd(
                        cmd,
                        Some(&unquote(val)),
                        &BTreeMap::new(),
                        &mut steps,
                        &mut warnings,
                        &mut unsupported_commands,
                    );
                }
            } else {
                record_cmd(
                    item,
                    None,
                    &BTreeMap::new(),
                    &mut steps,
                    &mut warnings,
                    &mut unsupported_commands,
                );
            }
        } else if indent >= 2
            && pending_cmd.is_some()
            && let Some((k, v)) = trimmed.split_once(':')
        {
            pending_map.insert(k.trim().to_string(), unquote(v.trim()));
        }
    }
    flush_pending(
        &mut pending_cmd,
        &mut pending_map,
        &mut steps,
        &mut warnings,
        &mut unsupported_commands,
    );

    if steps.is_empty() {
        return Err(IosmuxError::Parse {
            context: "maestro-yaml".into(),
            detail: "no Maestro flow steps found (ensure `---` header separator is present)".into(),
        });
    }

    Ok(MaestroImportReport {
        spec: FlowSpec {
            name: name.to_string(),
            bundle_id,
            vars,
            steps,
        },
        warnings,
        unsupported_commands,
    })
}

/// Strictly parse a Maestro YAML flow, failing if any unknown/unsupported command is present.
pub fn import_maestro_yaml_strict(name: &str, yaml: &str) -> Result<FlowSpec> {
    let report = import_maestro_yaml_with_warnings(name, yaml)?;
    if !report.unsupported_commands.is_empty() {
        return Err(IosmuxError::Parse {
            context: "maestro-yaml".into(),
            detail: format!(
                "unsupported Maestro command(s): {}",
                report.unsupported_commands.join(", ")
            ),
        });
    }
    Ok(report.spec)
}

fn parse_maestro_coord_axis(raw: &str) -> Option<(f32, bool)> {
    let t = raw.trim();
    if let Some(pct_str) = t.strip_suffix('%') {
        let pct = pct_str.trim().parse::<f32>().ok()?;
        Some(((pct / 100.0).clamp(0.0, 1.0), true))
    } else {
        let pt = t.parse::<f32>().ok()?;
        Some((pt, false))
    }
}

fn apply_maestro_point_coords(map: &BTreeMap<String, String>, step: &mut FlowStep) {
    if let Some(pt) = map.get("point")
        && let Some((xs, ys)) = pt.split_once(',')
        && let (Some((xv, x_is_pct)), Some((yv, y_is_pct))) =
            (parse_maestro_coord_axis(xs), parse_maestro_coord_axis(ys))
    {
        if x_is_pct {
            step.x_ratio = Some(xv);
        } else {
            step.x = Some(xv);
        }
        if y_is_pct {
            step.y_ratio = Some(yv);
        } else {
            step.y = Some(yv);
        }
    }
}

fn format_maestro_target_step(cmd: &str, step: &FlowStep) -> Option<String> {
    if let Some(ref text) = step.text {
        Some(format!("- {cmd}: \"{}\"\n", escape_yaml(text)))
    } else if step.x_ratio.is_some() || step.y_ratio.is_some() {
        let x_fmt = match (step.x_ratio, step.x) {
            (Some(xr), _) => format!("{}%", (xr * 100.0).round() as i32),
            (None, Some(x)) => format!("{x}"),
            (None, None) => "50%".into(),
        };
        let y_fmt = match (step.y_ratio, step.y) {
            (Some(yr), _) => format!("{}%", (yr * 100.0).round() as i32),
            (None, Some(y)) => format!("{y}"),
            (None, None) => "50%".into(),
        };
        Some(format!("- {cmd}:\n    point: \"{x_fmt},{y_fmt}\"\n"))
    } else if let (Some(x), Some(y)) = (step.x, step.y) {
        Some(format!("- {cmd}:\n    point: \"{x},{y}\"\n"))
    } else {
        None
    }
}

fn map_maestro_command(
    cmd: &str,
    scalar: Option<&str>,
    map: &BTreeMap<String, String>,
) -> Option<FlowStep> {
    let mut step = FlowStep::default();
    match cmd {
        "launchApp" => {
            step.op = "open".into();
            if let Some(id) = scalar.or_else(|| map.get("appId").map(String::as_str)) {
                step.bundle_id = Some(id.to_string());
            }
        }
        "stopApp" => {
            step.op = "terminate".into();
            if let Some(id) = scalar.or_else(|| map.get("appId").map(String::as_str)) {
                step.bundle_id = Some(id.to_string());
            }
        }
        "tapOn" => {
            step.op = "tap".into();
            if let Some(t) = scalar
                .or_else(|| map.get("text").map(String::as_str))
                .or_else(|| map.get("id").map(String::as_str))
            {
                step.text = Some(t.to_string());
            }
            apply_maestro_point_coords(map, &mut step);
        }
        "longPressOn" => {
            step.op = "long_press".into();
            step.text = scalar
                .or_else(|| map.get("text").map(String::as_str))
                .or_else(|| map.get("id").map(String::as_str))
                .map(ToOwned::to_owned);
            apply_maestro_point_coords(map, &mut step);
            step.duration_ms = Some(900);
        }
        "inputText" => {
            step.op = "type".into();
            step.text = scalar.map(ToOwned::to_owned);
        }
        "assertVisible" => {
            step.op = "assert".into();
            if let Some(t) = scalar
                .or_else(|| map.get("text").map(String::as_str))
                .or_else(|| map.get("id").map(String::as_str))
            {
                step.contains.push(t.to_string());
            }
        }
        "assertNotVisible" => {
            step.op = "assert".into();
            if let Some(t) = scalar
                .or_else(|| map.get("text").map(String::as_str))
                .or_else(|| map.get("id").map(String::as_str))
            {
                step.not_contains.push(t.to_string());
            }
        }
        "scroll" => {
            step.op = "scroll".into();
            step.direction = Some(
                map.get("direction")
                    .map(|d| d.to_ascii_lowercase())
                    .unwrap_or_else(|| "down".into()),
            );
        }
        "swipe" => {
            step.op = "scroll".into();
            step.direction = Some(
                map.get("direction")
                    .map(|d| d.to_ascii_lowercase())
                    .unwrap_or_else(|| "up".into()),
            );
        }
        "pressKey" | "back" => {
            step.op = "key".into();
            let k = if cmd == "back" {
                "back"
            } else {
                scalar.unwrap_or("enter")
            };
            step.key = Some(match k.to_ascii_lowercase().as_str() {
                "enter" | "return" => "enter".into(),
                "backspace" | "delete" => "backspace".into(),
                "home" => "home".into(),
                other => other.to_string(),
            });
        }
        "openLink" => {
            step.op = "open_url".into();
            step.url = scalar.map(ToOwned::to_owned);
        }
        "waitForAnimationToEnd" => {
            step.op = "wait_still".into();
            step.timeout_secs = map
                .get("timeout")
                .and_then(|t| t.parse::<u32>().ok())
                .map(|ms| (ms / 1000).max(1));
        }
        "extendedWaitUntil" => {
            step.op = "wait_for".into();
            if let Some(t) = map.get("visible") {
                step.text = Some(t.clone());
            } else if let Some(t) = map.get("notVisible") {
                step.text = Some(t.clone());
                step.gone = true;
            }
            step.timeout_secs = map
                .get("timeout")
                .and_then(|t| t.parse::<u32>().ok())
                .map(|ms| (ms / 1000).max(1));
        }
        "takeScreenshot" => {
            step.op = "screenshot".into();
            step.out_path = scalar.map(|s| {
                if s.ends_with(".png") {
                    s.to_string()
                } else {
                    format!("{s}.png")
                }
            });
        }
        "runFlow" => {
            step.op = "include".into();
            step.include = scalar
                .or_else(|| map.get("file").map(String::as_str))
                .map(ToOwned::to_owned);
        }
        _ => return None,
    }
    Some(step)
}

/// Export an `iosmux` `FlowSpec` to a Maestro YAML document.
pub fn export_maestro_yaml(spec: &FlowSpec) -> String {
    let mut out = String::new();
    if let Some(ref bid) = spec.bundle_id {
        out.push_str(&format!("appId: {bid}\n"));
    } else {
        out.push_str("appId: com.example.app\n");
    }
    if !spec.vars.is_empty() {
        out.push_str("env:\n");
        for (k, v) in &spec.vars {
            out.push_str(&format!("  {k}: \"{}\"\n", escape_yaml(v)));
        }
    }
    out.push_str("---\n");

    for step in &spec.steps {
        match step.op.as_str() {
            "open" | "launch" => {
                if let Some(ref bid) = step.bundle_id {
                    out.push_str(&format!("- launchApp:\n    appId: {bid}\n"));
                } else {
                    out.push_str("- launchApp\n");
                }
            }
            "terminate" | "stop" => {
                if let Some(ref bid) = step.bundle_id {
                    out.push_str(&format!("- stopApp: {bid}\n"));
                } else {
                    out.push_str("- stopApp\n");
                }
            }
            "tap" => {
                if let Some(line) = format_maestro_target_step("tapOn", step) {
                    out.push_str(&line);
                }
            }
            "long_press" => {
                if let Some(line) = format_maestro_target_step("longPressOn", step) {
                    out.push_str(&line);
                }
            }
            "type" => {
                let text = if step.secret {
                    "${SECRET}"
                } else {
                    step.text.as_deref().unwrap_or("")
                };
                out.push_str(&format!("- inputText: \"{}\"\n", escape_yaml(text)));
            }
            "assert" => {
                for c in &step.contains {
                    out.push_str(&format!("- assertVisible: \"{}\"\n", escape_yaml(c)));
                }
                for nc in &step.not_contains {
                    out.push_str(&format!("- assertNotVisible: \"{}\"\n", escape_yaml(nc)));
                }
            }
            "scroll" => {
                let dir = step
                    .direction
                    .as_deref()
                    .unwrap_or("down")
                    .to_ascii_uppercase();
                out.push_str(&format!("- swipe:\n    direction: {dir}\n"));
            }
            "key" => {
                let k = step.key.as_deref().unwrap_or("Enter");
                out.push_str(&format!("- pressKey: {k}\n"));
            }
            "open_url" => {
                if let Some(ref url) = step.url {
                    out.push_str(&format!("- openLink: \"{}\"\n", escape_yaml(url)));
                }
            }
            "wait_still" => {
                if let Some(t) = step.timeout_secs {
                    out.push_str(&format!(
                        "- waitForAnimationToEnd:\n    timeout: {}\n",
                        t * 1000
                    ));
                } else {
                    out.push_str("- waitForAnimationToEnd\n");
                }
            }
            "wait_for" => {
                if let Some(ref text) = step.text {
                    let key = if step.gone { "notVisible" } else { "visible" };
                    let ms = step.timeout_secs.unwrap_or(10) * 1000;
                    out.push_str(&format!(
                        "- extendedWaitUntil:\n    {key}: \"{}\"\n    timeout: {ms}\n",
                        escape_yaml(text)
                    ));
                }
            }
            "screenshot" => {
                let name = step
                    .out_path
                    .as_deref()
                    .unwrap_or("capture")
                    .trim_end_matches(".png");
                out.push_str(&format!("- takeScreenshot: {name}\n"));
            }
            "include" => {
                if let Some(ref inc) = step.include {
                    out.push_str(&format!("- runFlow: {inc}\n"));
                }
            }
            other => {
                out.push_str(&format!("# unsupported iosmux op: {other}\n"));
            }
        }
    }
    out
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn unquote(s: &str) -> String {
    let t = s.trim();
    if t.starts_with('"') && t.ends_with('"') && t.len() >= 2 {
        let inner = &t[1..t.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('\'') => out.push('\''),
                    Some('/') => out.push('/'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(ch);
            }
        }
        out
    } else if t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2 {
        t[1..t.len() - 1].replace("''", "'")
    } else {
        t.to_string()
    }
}

fn escape_yaml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_maestro_yaml_to_flow_spec_and_back() {
        let yaml = r#"
appId: com.example.shop
env:
  USER_EMAIL: "demo@example.com"
---
- launchApp
- tapOn: "Sign In"
- inputText: "${USER_EMAIL}"
- pressKey: Enter
- extendedWaitUntil:
    visible: "Dashboard"
    timeout: 8000
- assertVisible: "Dashboard"
- swipe:
    direction: DOWN
- takeScreenshot: home_screen
"#;
        let spec = import_maestro_yaml("login-flow", yaml).unwrap();
        assert_eq!(spec.bundle_id.as_deref(), Some("com.example.shop"));
        assert_eq!(
            spec.vars.get("USER_EMAIL").map(String::as_str),
            Some("demo@example.com")
        );
        assert_eq!(spec.steps.len(), 8);
        assert_eq!(spec.steps[0].op, "open");
        assert_eq!(spec.steps[1].op, "tap");
        assert_eq!(spec.steps[1].text.as_deref(), Some("Sign In"));
        assert_eq!(spec.steps[4].op, "wait_for");
        assert_eq!(spec.steps[4].timeout_secs, Some(8));

        let exported = export_maestro_yaml(&spec);
        assert!(exported.contains("appId: com.example.shop"));
        assert!(exported.contains("- launchApp"));
        assert!(exported.contains("- tapOn: \"Sign In\""));
        assert!(exported.contains("- assertVisible: \"Dashboard\""));
        assert!(exported.contains("- takeScreenshot: home_screen"));
    }

    #[test]
    fn handles_quotes_escapes_and_legacy_launch_export() {
        let yaml = r#"
appId: com.example.app
---
- tapOn: "Say \"hi\" #1\nnext" # trailing comment
- inputText: 'It''s a \path'
"#;
        let spec = import_maestro_yaml("quotes", yaml).unwrap();
        assert_eq!(spec.steps[0].text.as_deref(), Some("Say \"hi\" #1\nnext"));
        assert_eq!(spec.steps[1].text.as_deref(), Some("It's a \\path"));

        let exported = export_maestro_yaml(&spec);
        let reimported = import_maestro_yaml("quotes-rt", &exported).unwrap();
        assert_eq!(reimported.steps[0].text, spec.steps[0].text);
        assert_eq!(reimported.steps[1].text, spec.steps[1].text);

        let legacy_spec = FlowSpec {
            name: "legacy".into(),
            bundle_id: Some("com.example.app".into()),
            vars: BTreeMap::new(),
            steps: vec![FlowStep {
                op: "launch".into(),
                ..FlowStep::default()
            }],
        };
        assert!(export_maestro_yaml(&legacy_spec).contains("- launchApp"));
    }

    #[test]
    fn distinguishes_percentage_ratio_coords_from_absolute_points_and_tracks_unknown_cmds() {
        let yaml = r#"
appId: com.example.app
---
- launchApp
- tapOn:
    point: "50%, 80%"
- tapOn:
    point: "120, 340"
- setClipboard: "hello"
- evalScript: "console.log(1)"
"#;
        let report = import_maestro_yaml_with_warnings("ratio-and-warn", yaml).unwrap();
        assert_eq!(report.spec.steps.len(), 3);

        // Percentage point -> normalized ratio fields (NOT raw 50.0, 80.0 points!).
        let pct_step = &report.spec.steps[1];
        assert!(pct_step.x.is_none());
        assert!(pct_step.y.is_none());
        assert!((pct_step.x_ratio.unwrap() - 0.50).abs() < 1e-5);
        assert!((pct_step.y_ratio.unwrap() - 0.80).abs() < 1e-5);

        // Absolute point -> raw point fields (NOT ratio!).
        let abs_step = &report.spec.steps[2];
        assert_eq!(abs_step.x, Some(120.0));
        assert_eq!(abs_step.y, Some(340.0));
        assert!(abs_step.x_ratio.is_none());
        assert!(abs_step.y_ratio.is_none());

        // Export preserves `%` for ratio points and raw numbers for absolute points.
        let exported = export_maestro_yaml(&report.spec);
        assert!(exported.contains("point: \"50%,80%\""));
        assert!(exported.contains("point: \"120,340\""));

        // Unsupported commands are surfaced in warnings & unsupported_commands (not silently dropped).
        assert_eq!(
            report.unsupported_commands,
            vec!["setClipboard", "evalScript"]
        );
        assert_eq!(report.warnings.len(), 2);

        // Strict mode rejects unsupported commands explicitly.
        let strict_err = import_maestro_yaml_strict("strict-test", yaml).unwrap_err();
        assert!(strict_err.to_string().contains("setClipboard"));
    }

    #[test]
    fn long_press_on_round_trips_percentage_ratio_and_absolute_point_coords() {
        let yaml = r#"
appId: com.example.app
---
- longPressOn:
    point: "50%,80%"
- longPressOn:
    point: "120,340"
- longPressOn: "Hold Me"
"#;
        let spec = import_maestro_yaml("lp-coords", yaml).unwrap();
        assert_eq!(spec.steps.len(), 3);

        let ratio_step = &spec.steps[0];
        assert_eq!(ratio_step.op, "long_press");
        assert!(ratio_step.x.is_none());
        assert!(ratio_step.y.is_none());
        assert!((ratio_step.x_ratio.unwrap() - 0.50).abs() < 1e-5);
        assert!((ratio_step.y_ratio.unwrap() - 0.80).abs() < 1e-5);
        assert_eq!(ratio_step.duration_ms, Some(900));

        let abs_step = &spec.steps[1];
        assert_eq!(abs_step.op, "long_press");
        assert_eq!(abs_step.x, Some(120.0));
        assert_eq!(abs_step.y, Some(340.0));
        assert!(abs_step.x_ratio.is_none());
        assert!(abs_step.y_ratio.is_none());

        let exported = export_maestro_yaml(&spec);
        assert!(exported.contains("- longPressOn:\n    point: \"50%,80%\""));
        assert!(exported.contains("- longPressOn:\n    point: \"120,340\""));
        assert!(exported.contains("- longPressOn: \"Hold Me\""));

        let reimported = import_maestro_yaml("lp-coords-rt", &exported).unwrap();
        assert!((reimported.steps[0].x_ratio.unwrap() - 0.50).abs() < 1e-5);
        assert!((reimported.steps[0].y_ratio.unwrap() - 0.80).abs() < 1e-5);
        assert_eq!(reimported.steps[1].x, Some(120.0));
        assert_eq!(reimported.steps[1].y, Some(340.0));
        assert_eq!(reimported.steps[2].text.as_deref(), Some("Hold Me"));
    }
}
