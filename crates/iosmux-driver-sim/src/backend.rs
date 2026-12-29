//! Simulator UI automation backend probing, command builders, and AXe/agent-device helpers.

use std::path::Path;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Instant;

use iosmux_core::{
    HostTransport, IosmuxError, KeyAction, Result, SimBackend, is_transient_ssh_stderr,
};
use serde_json::{Value, json};
use tokio::io::BufReader;
use tokio::process::{Child, ChildStdin, ChildStdout};

pub const BAGUETTE_DEFAULT_VIEWPORT_W: f32 = 393.0;
pub const BAGUETTE_DEFAULT_VIEWPORT_H: f32 = 852.0;

/// Structured command for `baguette input --udid <udid>` persistent NDJSON pipe mode.
#[derive(Debug, Clone, PartialEq)]
pub enum BaguetteInputCommand {
    Tap {
        x: f32,
        y: f32,
        width: f32,
        height: f32,
        duration: Option<f64>,
    },
    Swipe {
        x1: f32,
        y1: f32,
        x2: f32,
        y2: f32,
        width: f32,
        height: f32,
        duration: f64,
    },
    TypeText {
        text: String,
    },
    Key {
        code: u32,
    },
    Press {
        button: String,
    },
}

fn baguette_viewport_dims(viewport: (f32, f32)) -> (f32, f32) {
    let w = if viewport.0.is_finite() && viewport.0 > 0.0 {
        viewport.0
    } else {
        BAGUETTE_DEFAULT_VIEWPORT_W
    };
    let h = if viewport.1.is_finite() && viewport.1 > 0.0 {
        viewport.1
    } else {
        BAGUETTE_DEFAULT_VIEWPORT_H
    };
    (w, h)
}

fn format_viewport_dim(v: f32) -> String {
    if (v - v.round()).abs() < 1e-4 {
        format!("{}", v.round() as i64)
    } else {
        format!("{v:.1}")
    }
}

enum BaguetteKeyDispatch {
    Press(String),
    Key(String),
}

fn baguette_key_dispatch(key: &KeyAction) -> BaguetteKeyDispatch {
    match key {
        KeyAction::Home => BaguetteKeyDispatch::Press("home".into()),
        KeyAction::Enter => BaguetteKeyDispatch::Key("40".into()),
        KeyAction::Escape | KeyAction::Back => BaguetteKeyDispatch::Key("41".into()),
        KeyAction::Delete => BaguetteKeyDispatch::Key("42".into()),
        KeyAction::Tab => BaguetteKeyDispatch::Key("43".into()),
        KeyAction::Named(raw) => {
            let trimmed = raw.trim();
            match trimmed.to_ascii_lowercase().as_str() {
                "home" | "lock" | "siri" | "side-button" | "apple-pay" | "volume-up"
                | "volume-down" => BaguetteKeyDispatch::Press(trimmed.to_ascii_lowercase()),
                "enter" | "return" => BaguetteKeyDispatch::Key("40".into()),
                "escape" | "esc" => BaguetteKeyDispatch::Key("41".into()),
                "delete" | "backspace" => BaguetteKeyDispatch::Key("42".into()),
                "tab" => BaguetteKeyDispatch::Key("43".into()),
                "space" => BaguetteKeyDispatch::Key("44".into()),
                "right" => BaguetteKeyDispatch::Key("79".into()),
                "left" => BaguetteKeyDispatch::Key("80".into()),
                "down" => BaguetteKeyDispatch::Key("81".into()),
                "up" => BaguetteKeyDispatch::Key("82".into()),
                _ => BaguetteKeyDispatch::Key(trimmed.to_string()),
            }
        }
    }
}

/// Build arguments for `baguette input [--udid <udid>]` persistent NDJSON pipe mode.
pub fn build_baguette_input_pipe_args(udid: Option<&str>) -> Vec<String> {
    let mut args = vec!["input".to_string()];
    if let Some(u) = udid.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("--udid".to_string());
        args.push(u.to_string());
    }
    args
}

/// Format a single [`BaguetteInputCommand`] as a compact NDJSON line (without trailing newline).
pub fn format_baguette_ndjson_command(cmd: &BaguetteInputCommand) -> Result<String> {
    let val = match cmd {
        BaguetteInputCommand::Tap {
            x,
            y,
            width,
            height,
            duration,
        } => {
            if !x.is_finite() || !y.is_finite() {
                return Err(IosmuxError::Config(
                    "baguette tap coordinates must be finite numbers".into(),
                ));
            }
            let (w, h) = baguette_viewport_dims((*width, *height));
            let mut obj = json!({
                "cmd": "tap",
                "x": x,
                "y": y,
                "width": w,
                "height": h,
            });
            if let Some(secs) = duration {
                if !secs.is_finite() || *secs < 0.0 {
                    return Err(IosmuxError::Config(
                        "baguette tap duration must be a non-negative finite number".into(),
                    ));
                }
                obj["duration"] = json!(secs);
            }
            obj
        }
        BaguetteInputCommand::Swipe {
            x1,
            y1,
            x2,
            y2,
            width,
            height,
            duration,
        } => {
            if !x1.is_finite() || !y1.is_finite() || !x2.is_finite() || !y2.is_finite() {
                return Err(IosmuxError::Config(
                    "baguette swipe coordinates must be finite numbers".into(),
                ));
            }
            if !duration.is_finite() || *duration <= 0.0 {
                return Err(IosmuxError::Config(
                    "baguette swipe duration must be a positive finite number".into(),
                ));
            }
            let (w, h) = baguette_viewport_dims((*width, *height));
            json!({
                "cmd": "swipe",
                "x1": x1,
                "y1": y1,
                "x2": x2,
                "y2": y2,
                "width": w,
                "height": h,
                "duration": duration,
            })
        }
        BaguetteInputCommand::TypeText { text } => json!({
            "cmd": "type",
            "text": text,
        }),
        BaguetteInputCommand::Key { code } => json!({
            "cmd": "key",
            "code": code,
        }),
        BaguetteInputCommand::Press { button } => {
            let b = button.trim();
            if b.is_empty() {
                return Err(IosmuxError::Config(
                    "baguette press button must not be empty".into(),
                ));
            }
            json!({
                "cmd": "press",
                "button": b,
            })
        }
    };
    serde_json::to_string(&val).map_err(IosmuxError::Json)
}

/// Format a batch of [`BaguetteInputCommand`]s into a newline-delimited NDJSON stream payload.
pub fn format_baguette_ndjson_batch(cmds: &[BaguetteInputCommand]) -> Result<String> {
    let mut out = String::new();
    for cmd in cmds {
        out.push_str(&format_baguette_ndjson_command(cmd)?);
        out.push('\n');
    }
    Ok(out)
}

fn extract_baguette_error_detail(val: &Value) -> String {
    if let Some(err_val) = val.get("error") {
        if let Some(s) = err_val.as_str()
            && !s.trim().is_empty()
        {
            return s.trim().to_string();
        }
        if let Some(obj) = err_val.as_object() {
            let code = obj
                .get("code")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let msg = obj
                .get("message")
                .or_else(|| obj.get("detail"))
                .or_else(|| obj.get("reason"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let hint = obj
                .get("hint")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());

            let mut parts = Vec::new();
            if let Some(c) = code {
                parts.push(format!("[{c}]"));
            }
            if let Some(m) = msg {
                parts.push(m.to_string());
            }
            if let Some(h) = hint {
                parts.push(format!("(hint: {h})"));
            }
            if !parts.is_empty() {
                return parts.join(" ");
            }
        }
        if !err_val.is_null() {
            return err_val.to_string();
        }
    }
    if let Some(msg) = val
        .get("message")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return msg.to_string();
    }
    "baguette reported command failure (`ok: false`)".to_string()
}

fn try_parse_json_object(raw: &str) -> Option<Value> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        return Some(v);
    }
    let start = trimmed.find('{')?;
    let slice = &trimmed[start..];
    if let Ok(v) = serde_json::from_str::<Value>(slice) {
        return Some(v);
    }
    let mut stream = serde_json::Deserializer::from_str(slice).into_iter::<Value>();
    stream.next().and_then(std::result::Result::ok)
}

/// Inspect `baguette` stdout for structured `{"ok":false,"error":...}` failures (typically
/// emitted alongside exit code `3`) and surface actionable error details.
pub fn parse_baguette_result(stdout: &str, display_cmd: &str) -> Result<String> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if let Some(val) = try_parse_json_object(trimmed)
        && val.get("ok").and_then(Value::as_bool) == Some(false)
    {
        return Err(IosmuxError::CommandFailed {
            cmd: display_cmd.to_string(),
            stderr: extract_baguette_error_detail(&val),
        });
    }
    Ok(stdout.to_string())
}

/// Parse a single NDJSON response line emitted by `baguette input --udid <udid>`.
pub fn parse_baguette_ndjson_response(line: &str, display_cmd: &str) -> Result<Value> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err(IosmuxError::Parse {
            context: display_cmd.to_string(),
            detail: "empty NDJSON response line from baguette input".into(),
        });
    }
    let val: Value = serde_json::from_str(trimmed).map_err(|e| IosmuxError::Parse {
        context: display_cmd.to_string(),
        detail: format!("invalid JSON from baguette input: {e}"),
    })?;
    if val.get("ok").and_then(Value::as_bool) == Some(false) {
        return Err(IosmuxError::CommandFailed {
            cmd: display_cmd.to_string(),
            stderr: extract_baguette_error_detail(&val),
        });
    }
    Ok(val)
}

pub(crate) fn enrich_baguette_command_error(err: IosmuxError, display_cmd: &str) -> IosmuxError {
    match err {
        IosmuxError::CommandFailed { cmd, stderr } => {
            if let Err(parsed) = parse_baguette_result(&stderr, display_cmd) {
                return parsed;
            }
            IosmuxError::CommandFailed { cmd, stderr }
        }
        other => other,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UiOp<'a> {
    Open(&'a str),
    Snapshot,
    Screenshot(&'a str),
    Tap {
        x: String,
        y: String,
    },
    PressRef(&'a str),
    LongPressPoint {
        x: String,
        y: String,
        duration_ms: u64,
    },
    LongPressRef {
        ref_id: &'a str,
        duration_ms: u64,
    },
    Scroll {
        dir: &'static str,
        distance: String,
    },
    Drag {
        x1: String,
        y1: String,
        x2: String,
        y2: String,
        duration_ms: u64,
    },
    TypeText(&'a str),
    PressKey(&'a KeyAction),
    HardwareButton(&'a str),
    SetAppearance(&'static str),
}

pub(crate) struct AxeServeChild {
    pub(crate) _child: Child,
    pub(crate) stdin: ChildStdin,
    pub(crate) stdout: BufReader<ChildStdout>,
    pub(crate) stderr_tail: Arc<StdMutex<String>>,
    pub(crate) generation: u64,
    pub(crate) last_used: Instant,
    pub(crate) _reaper_cancel: Option<tokio::sync::oneshot::Sender<()>>,
}

pub(crate) fn is_prebound_wrapper(cmd: &str, transport: HostTransport) -> bool {
    let p = Path::new(cmd);
    let file_name = p.file_name().and_then(|s| s.to_str()).unwrap_or(cmd);
    if !file_name.eq_ignore_ascii_case("agent-device") {
        return true;
    }
    transport == HostTransport::Ssh && p.is_absolute() && p.exists()
}

pub(crate) fn clamp_scroll_ratio(distance_ratio: f32) -> f32 {
    if distance_ratio.is_finite() {
        distance_ratio.clamp(0.1, 1.0)
    } else {
        0.5
    }
}

pub(crate) fn canonical_key_name(key: &KeyAction) -> &str {
    match key {
        KeyAction::Home => "home",
        KeyAction::Back => "back",
        KeyAction::Enter => "enter",
        KeyAction::Escape => "escape",
        KeyAction::Delete => "delete",
        KeyAction::Tab => "tab",
        KeyAction::Named(name) => name.as_str(),
    }
}

pub(crate) fn agent_device_key_args(key: &KeyAction) -> Vec<String> {
    match key {
        KeyAction::Home => vec!["home".into()],
        KeyAction::Back => vec!["back".into()],
        KeyAction::Enter => vec!["keyboard".into(), "enter".into()],
        KeyAction::Escape => vec!["keyboard".into(), "dismiss".into()],
        KeyAction::Delete => vec!["type".into(), "\u{0008}".into()],
        KeyAction::Tab => vec!["type".into(), "\t".into()],
        KeyAction::Named(raw) => match raw.trim().to_ascii_lowercase().as_str() {
            "home" => vec!["home".into()],
            "back" => vec!["back".into()],
            "enter" | "return" => vec!["keyboard".into(), "enter".into()],
            "escape" | "esc" | "dismiss" => vec!["keyboard".into(), "dismiss".into()],
            "delete" | "backspace" => vec!["type".into(), "\u{0008}".into()],
            "tab" => vec!["type".into(), "\t".into()],
            other => vec!["keyboard".into(), other.to_string()],
        },
    }
}

pub(crate) fn is_synthesized_ref(s: &str) -> bool {
    s.strip_prefix("@e")
        .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()))
}

pub(crate) fn build_backend_command(
    backend: SimBackend,
    agent_device_cmd: Option<&str>,
    udid: Option<&str>,
    transport: HostTransport,
    viewport: (f32, f32),
    op: &UiOp<'_>,
) -> (String, Vec<String>) {
    let udid_clean = udid.map(str::trim).filter(|s| !s.is_empty());

    let backend = match backend {
        SimBackend::Auto => SimBackend::Axe,
        other => other,
    };

    let (bin, include_udid) = match backend {
        SimBackend::Auto => ("axe".to_string(), false),
        SimBackend::AgentDevice => {
            let cmd = agent_device_cmd
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("agent-device");
            (cmd.to_string(), !is_prebound_wrapper(cmd, transport))
        }
        SimBackend::Baguette => ("baguette".to_string(), false),
        SimBackend::SimUse => ("sim-use".to_string(), false),
        SimBackend::Axe => ("axe".to_string(), false),
    };

    let mut args = Vec::new();
    if include_udid && let Some(u) = udid_clean {
        args.push("--udid".to_string());
        args.push(u.to_string());
    }

    match backend {
        SimBackend::AgentDevice => match op {
            UiOp::Open(bundle_id) => {
                args.push("open".into());
                args.push((*bundle_id).to_string());
                args.push("--no-snapshot".into());
            }
            UiOp::Snapshot => {
                args.push("snapshot".into());
                args.push("-i".into());
                args.push("--json".into());
            }
            UiOp::Screenshot(path) => {
                args.push("screenshot".into());
                args.push((*path).to_string());
            }
            UiOp::Tap { x, y } => {
                args.push("press".into());
                args.push(x.clone());
                args.push(y.clone());
            }
            UiOp::PressRef(ref_id) => {
                args.push("press".into());
                args.push((*ref_id).to_string());
            }
            UiOp::LongPressPoint { x, y, duration_ms } => {
                args.push("longpress".into());
                args.push(x.clone());
                args.push(y.clone());
                if *duration_ms > 0 {
                    args.push(duration_ms.to_string());
                }
            }
            UiOp::LongPressRef {
                ref_id,
                duration_ms,
            } => {
                args.push("longpress".into());
                args.push((*ref_id).to_string());
                if *duration_ms > 0 {
                    args.push(duration_ms.to_string());
                }
            }
            UiOp::Scroll { dir, distance } => {
                args.push("scroll".into());
                args.push((*dir).to_string());
                args.push(distance.clone());
            }
            UiOp::Drag {
                x1,
                y1,
                x2,
                y2,
                duration_ms,
            } => {
                args.push("swipe".into());
                args.push(x1.clone());
                args.push(y1.clone());
                args.push(x2.clone());
                args.push(y2.clone());
                args.push((*duration_ms).clamp(50, 10_000).to_string());
            }
            UiOp::TypeText(text) => {
                args.push("type".into());
                args.push((*text).to_string());
            }
            UiOp::PressKey(key) => {
                args.extend(agent_device_key_args(key));
            }
            UiOp::HardwareButton(btn) => {
                if btn.eq_ignore_ascii_case("home") {
                    args.push("home".into());
                } else {
                    args.push("button".into());
                    args.push((*btn).to_string());
                }
            }
            UiOp::SetAppearance(mode) => {
                args.push("settings".into());
                args.push("appearance".into());
                args.push((*mode).to_string());
            }
        },
        SimBackend::Baguette => {
            // Verified `baguette` v0.6.1 CLI syntax: subcommand first, `--udid <UDID>` after.
            let (bw, bh) = baguette_viewport_dims(viewport);
            let w_str = format_viewport_dim(bw);
            let h_str = format_viewport_dim(bh);
            let push_udid = |args: &mut Vec<String>| {
                if let Some(u) = udid_clean {
                    args.push("--udid".into());
                    args.push(u.to_string());
                }
            };
            match op {
                UiOp::Open(bundle_id) => {
                    args.push("launch".into());
                    push_udid(&mut args);
                    args.push("--bundle-id".into());
                    args.push((*bundle_id).to_string());
                }
                UiOp::Snapshot => {
                    args.push("describe-ui".into());
                    push_udid(&mut args);
                }
                UiOp::Screenshot(path) => {
                    args.push("screenshot".into());
                    push_udid(&mut args);
                    args.push("--output".into());
                    args.push((*path).to_string());
                }
                UiOp::Tap { x, y } => {
                    args.push("tap".into());
                    push_udid(&mut args);
                    args.push("--x".into());
                    args.push(x.clone());
                    args.push("--y".into());
                    args.push(y.clone());
                    args.push("--width".into());
                    args.push(w_str);
                    args.push("--height".into());
                    args.push(h_str);
                }
                UiOp::PressRef(ref_id) => {
                    args.push("tap".into());
                    push_udid(&mut args);
                    args.push("--label".into());
                    args.push((*ref_id).to_string());
                }
                UiOp::LongPressPoint { x, y, duration_ms } => {
                    args.push("tap".into());
                    push_udid(&mut args);
                    args.push("--x".into());
                    args.push(x.clone());
                    args.push("--y".into());
                    args.push(y.clone());
                    args.push("--width".into());
                    args.push(w_str);
                    args.push("--height".into());
                    args.push(h_str);
                    let secs = ((*duration_ms).max(100) as f64) / 1000.0;
                    args.push("--duration".into());
                    args.push(format!("{secs:.2}"));
                }
                UiOp::LongPressRef {
                    ref_id,
                    duration_ms,
                } => {
                    args.push("tap".into());
                    push_udid(&mut args);
                    args.push("--label".into());
                    args.push((*ref_id).to_string());
                    let secs = ((*duration_ms).max(100) as f64) / 1000.0;
                    args.push("--duration".into());
                    args.push(format!("{secs:.2}"));
                }
                UiOp::Scroll { dir, distance } => {
                    let (sx, sy, ex, ey) = axe_scroll_swipe_coords(dir, distance, bw, bh);
                    args.push("swipe".into());
                    push_udid(&mut args);
                    args.push("--x1".into());
                    args.push(format!("{sx:.1}"));
                    args.push("--y1".into());
                    args.push(format!("{sy:.1}"));
                    args.push("--x2".into());
                    args.push(format!("{ex:.1}"));
                    args.push("--y2".into());
                    args.push(format!("{ey:.1}"));
                    args.push("--width".into());
                    args.push(w_str);
                    args.push("--height".into());
                    args.push(h_str);
                    args.push("--duration".into());
                    args.push("0.25".into());
                }
                UiOp::Drag {
                    x1,
                    y1,
                    x2,
                    y2,
                    duration_ms,
                } => {
                    let secs = ((*duration_ms).clamp(50, 10_000) as f64) / 1000.0;
                    args.push("swipe".into());
                    push_udid(&mut args);
                    args.push("--x1".into());
                    args.push(x1.clone());
                    args.push("--y1".into());
                    args.push(y1.clone());
                    args.push("--x2".into());
                    args.push(x2.clone());
                    args.push("--y2".into());
                    args.push(y2.clone());
                    args.push("--width".into());
                    args.push(w_str);
                    args.push("--height".into());
                    args.push(h_str);
                    args.push("--duration".into());
                    args.push(format!("{secs:.2}"));
                }
                UiOp::TypeText(text) => {
                    args.push("type".into());
                    push_udid(&mut args);
                    args.push("--text".into());
                    args.push((*text).to_string());
                }
                UiOp::PressKey(key) => match baguette_key_dispatch(key) {
                    BaguetteKeyDispatch::Press(button) => {
                        args.push("press".into());
                        push_udid(&mut args);
                        args.push("--button".into());
                        args.push(button);
                    }
                    BaguetteKeyDispatch::Key(code) => {
                        args.push("key".into());
                        push_udid(&mut args);
                        args.push("--code".into());
                        args.push(code);
                    }
                },
                UiOp::HardwareButton(btn) => {
                    args.push("press".into());
                    push_udid(&mut args);
                    args.push("--button".into());
                    args.push((*btn).to_string());
                }
                UiOp::SetAppearance(mode) => {
                    args.push("interface".into());
                    push_udid(&mut args);
                    args.push("appearance".into());
                    args.push((*mode).to_string());
                }
            }
        }
        SimBackend::SimUse => {
            // `sim-use` uses Swift ArgumentParser: subcommand first, `--device <UDID>` after.
            match op {
                UiOp::Open(bundle_id) => {
                    // `SimDriver::open()` dispatches to `xcrun simctl launch` when `udid` is set.
                    args.push("launch".into());
                    args.push((*bundle_id).to_string());
                }
                UiOp::Snapshot => {
                    args.push("describe-ui".into());
                    args.push("--no-raw".into());
                    args.push("--json".into());
                }
                UiOp::Screenshot(path) => {
                    args.push("screenshot".into());
                    args.push("--output".into());
                    args.push((*path).to_string());
                }
                UiOp::Tap { x, y } => {
                    args.push("tap".into());
                    args.push("-x".into());
                    args.push(x.clone());
                    args.push("-y".into());
                    args.push(y.clone());
                }
                UiOp::PressRef(ref_id) => {
                    args.push("tap".into());
                    args.push("--label".into());
                    args.push((*ref_id).to_string());
                }
                UiOp::LongPressPoint { x, y, duration_ms } => {
                    args.push("long-press".into());
                    args.push("-x".into());
                    args.push(x.clone());
                    args.push("-y".into());
                    args.push(y.clone());
                    let secs = ((*duration_ms).max(100) as f64) / 1000.0;
                    args.push("--duration".into());
                    args.push(format!("{secs:.2}"));
                }
                UiOp::LongPressRef {
                    ref_id,
                    duration_ms,
                } => {
                    args.push("long-press".into());
                    args.push("--label".into());
                    args.push((*ref_id).to_string());
                    let secs = ((*duration_ms).max(100) as f64) / 1000.0;
                    args.push("--duration".into());
                    args.push(format!("{secs:.2}"));
                }
                UiOp::Scroll { dir, distance } => {
                    let (sx, sy, ex, ey) =
                        axe_scroll_swipe_coords(dir, distance, viewport.0, viewport.1);
                    args.push("swipe".into());
                    args.push("--start-x".into());
                    args.push(format!("{sx:.1}"));
                    args.push("--start-y".into());
                    args.push(format!("{sy:.1}"));
                    args.push("--end-x".into());
                    args.push(format!("{ex:.1}"));
                    args.push("--end-y".into());
                    args.push(format!("{ey:.1}"));
                    args.push("--duration".into());
                    args.push("0.25".into());
                }
                UiOp::Drag {
                    x1,
                    y1,
                    x2,
                    y2,
                    duration_ms,
                } => {
                    let secs = ((*duration_ms).clamp(50, 10_000) as f64) / 1000.0;
                    args.push("swipe".into());
                    args.push("--start-x".into());
                    args.push(x1.clone());
                    args.push("--start-y".into());
                    args.push(y1.clone());
                    args.push("--end-x".into());
                    args.push(x2.clone());
                    args.push("--end-y".into());
                    args.push(y2.clone());
                    args.push("--duration".into());
                    args.push(format!("{secs:.2}"));
                }
                UiOp::TypeText(text) => {
                    args.push("type".into());
                    args.push((*text).to_string());
                }
                UiOp::PressKey(key) => match key {
                    KeyAction::Home => {
                        args.push("button".into());
                        args.push("home".into());
                    }
                    KeyAction::Back => {
                        args.push("button".into());
                        args.push("back".into());
                    }
                    KeyAction::Enter => {
                        args.push("ios".into());
                        args.push("key".into());
                        args.push("40".into());
                    }
                    KeyAction::Escape => {
                        args.push("ios".into());
                        args.push("key".into());
                        args.push("41".into());
                    }
                    KeyAction::Delete => {
                        args.push("ios".into());
                        args.push("key".into());
                        args.push("42".into());
                    }
                    KeyAction::Tab => {
                        args.push("ios".into());
                        args.push("key".into());
                        args.push("43".into());
                    }
                    KeyAction::Named(raw) => match raw.trim().to_ascii_lowercase().as_str() {
                        "home" | "lock" | "back" | "recents" | "apple-pay" | "side-button"
                        | "siri" => {
                            args.push("button".into());
                            args.push(raw.trim().to_ascii_lowercase());
                        }
                        "enter" | "return" => {
                            args.push("ios".into());
                            args.push("key".into());
                            args.push("40".into());
                        }
                        "escape" | "esc" => {
                            args.push("ios".into());
                            args.push("key".into());
                            args.push("41".into());
                        }
                        "delete" | "backspace" => {
                            args.push("ios".into());
                            args.push("key".into());
                            args.push("42".into());
                        }
                        "tab" => {
                            args.push("ios".into());
                            args.push("key".into());
                            args.push("43".into());
                        }
                        "space" => {
                            args.push("ios".into());
                            args.push("key".into());
                            args.push("44".into());
                        }
                        _ => {
                            args.push("ios".into());
                            args.push("key".into());
                            args.push(raw.trim().to_string());
                        }
                    },
                },
                UiOp::HardwareButton(btn) => {
                    args.push("button".into());
                    args.push((*btn).to_string());
                }
                UiOp::SetAppearance(mode) => {
                    args.push("appearance".into());
                    args.push((*mode).to_string());
                }
            }
            if let Some(u) = udid_clean {
                args.push("--device".into());
                args.push(u.to_string());
            }
        }
        SimBackend::Auto | SimBackend::Axe => {
            // AXe v2.3+ takes subcommand first and `--udid <U>` after subcommand.
            match op {
                UiOp::Open(bundle_id) => {
                    // AXe focuses on HID/AX; launch falls back to xcrun simctl in SimDriver::open()
                    args.push("launch".into());
                    args.push((*bundle_id).to_string());
                }
                UiOp::Snapshot => {
                    args.push("describe-ui".into());
                    args.push("--minimal-keys".into());
                }
                UiOp::Screenshot(path) => {
                    args.push("screenshot".into());
                    args.push("--output".into());
                    args.push((*path).to_string());
                }
                UiOp::Tap { x, y } => {
                    args.push("tap".into());
                    args.push("-x".into());
                    args.push(x.clone());
                    args.push("-y".into());
                    args.push(y.clone());
                }
                UiOp::PressRef(ref_id) => {
                    args.push("tap".into());
                    args.push("--label".into());
                    args.push((*ref_id).to_string());
                }
                UiOp::LongPressPoint { x, y, duration_ms } => {
                    args.push("tap".into());
                    args.push("-x".into());
                    args.push(x.clone());
                    args.push("-y".into());
                    args.push(y.clone());
                    let secs = ((*duration_ms).max(100) as f64) / 1000.0;
                    args.push("--hold".into());
                    args.push(format!("{secs:.2}"));
                }
                UiOp::LongPressRef {
                    ref_id,
                    duration_ms,
                } => {
                    args.push("tap".into());
                    args.push("--label".into());
                    args.push((*ref_id).to_string());
                    let secs = ((*duration_ms).max(100) as f64) / 1000.0;
                    args.push("--hold".into());
                    args.push(format!("{secs:.2}"));
                }
                UiOp::Scroll { dir, distance } => {
                    let (sx, sy, ex, ey) =
                        axe_scroll_swipe_coords(dir, distance, viewport.0, viewport.1);
                    args.push("swipe".into());
                    args.push("--start-x".into());
                    args.push(format!("{sx:.1}"));
                    args.push("--start-y".into());
                    args.push(format!("{sy:.1}"));
                    args.push("--end-x".into());
                    args.push(format!("{ex:.1}"));
                    args.push("--end-y".into());
                    args.push(format!("{ey:.1}"));
                    args.push("--duration".into());
                    args.push("0.25".into());
                }
                UiOp::Drag {
                    x1,
                    y1,
                    x2,
                    y2,
                    duration_ms,
                } => {
                    let secs = ((*duration_ms).clamp(50, 10_000) as f64) / 1000.0;
                    args.push("swipe".into());
                    args.push("--start-x".into());
                    args.push(x1.clone());
                    args.push("--start-y".into());
                    args.push(y1.clone());
                    args.push("--end-x".into());
                    args.push(x2.clone());
                    args.push("--end-y".into());
                    args.push(y2.clone());
                    args.push("--duration".into());
                    args.push(format!("{secs:.2}"));
                }
                UiOp::TypeText(text) => {
                    args.push("type".into());
                    args.push((*text).to_string());
                }
                UiOp::PressKey(key) => match key {
                    KeyAction::Home => {
                        args.push("button".into());
                        args.push("home".into());
                    }
                    KeyAction::Enter => {
                        args.push("key".into());
                        args.push("40".into());
                    }
                    KeyAction::Escape => {
                        args.push("key".into());
                        args.push("41".into());
                    }
                    KeyAction::Delete => {
                        args.push("key".into());
                        args.push("42".into());
                    }
                    KeyAction::Tab => {
                        args.push("key".into());
                        args.push("43".into());
                    }
                    other => {
                        args.push("key".into());
                        args.push(canonical_key_name(other).to_string());
                    }
                },
                UiOp::HardwareButton(btn) => {
                    args.push("button".into());
                    args.push((*btn).to_string());
                }
                UiOp::SetAppearance(mode) => {
                    args.push("settings".into());
                    args.push("set".into());
                    args.push("--appearance".into());
                    args.push((*mode).to_string());
                }
            }
            if let Some(u) = udid_clean {
                args.push("--udid".into());
                args.push(u.to_string());
            }
        }
    }

    (bin, args)
}

pub(crate) fn axe_scroll_swipe_coords(
    dir: &str,
    distance_str: &str,
    dw: f32,
    dh: f32,
) -> (f32, f32, f32, f32) {
    let ratio = distance_str
        .trim()
        .parse::<f32>()
        .unwrap_or(0.55)
        .clamp(0.10, 0.90);
    let cx = dw * 0.50;
    let cy = dh * 0.50;
    match dir {
        // Scroll up -> finger moves downward so content above comes into view
        "up" => {
            let span = (dh * 0.65 * ratio).max(60.0);
            let sy = (dh * 0.25).clamp(80.0, dh - 80.0);
            let ey = (sy + span).clamp(80.0, dh - 80.0);
            (cx, sy, cx, ey)
        }
        "left" => {
            let span = (dw * 0.72 * ratio).max(50.0);
            let sx = (dw * 0.20).clamp(24.0, dw - 24.0);
            let ex = (sx + span).clamp(24.0, dw - 24.0);
            (sx, cy, ex, cy)
        }
        "right" => {
            let span = (dw * 0.72 * ratio).max(50.0);
            let sx = (dw * 0.80).clamp(24.0, dw - 24.0);
            let ex = (sx - span).clamp(24.0, dw - 24.0);
            (sx, cy, ex, cy)
        }
        // Default: scroll down -> finger swipes upward
        _ => {
            let span = (dh * 0.65 * ratio).max(60.0);
            let sy = (dh * 0.75).clamp(80.0, dh - 80.0);
            let ey = (sy - span).clamp(80.0, dh - 80.0);
            (cx, sy, cx, ey)
        }
    }
}

pub(crate) fn axe_serve_quote(raw: &str) -> String {
    if !raw.is_empty()
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | ':' | '@'))
    {
        return raw.to_string();
    }
    let escaped = raw.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

pub(crate) fn build_axe_serve_line(op: &UiOp<'_>, dw: f32, dh: f32) -> Option<String> {
    match op {
        UiOp::Snapshot => Some("describe-ui --minimal-keys".to_string()),
        UiOp::Tap { x, y } => Some(format!("tap -x {x} -y {y}")),
        UiOp::PressRef(ref_id) => {
            if ref_id.contains('\n') || ref_id.contains('\r') || is_synthesized_ref(ref_id) {
                None
            } else {
                Some(format!("tap --label {}", axe_serve_quote(ref_id)))
            }
        }
        UiOp::LongPressPoint { x, y, duration_ms } => {
            let secs = ((*duration_ms).max(100) as f64) / 1000.0;
            Some(format!("tap -x {x} -y {y} --hold {secs:.2}"))
        }
        UiOp::LongPressRef {
            ref_id,
            duration_ms,
        } => {
            if ref_id.contains('\n') || ref_id.contains('\r') || is_synthesized_ref(ref_id) {
                None
            } else {
                let secs = ((*duration_ms).max(100) as f64) / 1000.0;
                Some(format!(
                    "tap --label {} --hold {secs:.2}",
                    axe_serve_quote(ref_id)
                ))
            }
        }
        UiOp::Scroll { dir, distance } => {
            let (sx, sy, ex, ey) = axe_scroll_swipe_coords(dir, distance, dw, dh);
            Some(format!(
                "swipe --start-x {sx:.1} --start-y {sy:.1} --end-x {ex:.1} --end-y {ey:.1} --duration 0.25"
            ))
        }
        UiOp::Drag {
            x1,
            y1,
            x2,
            y2,
            duration_ms,
        } => {
            let secs = ((*duration_ms).clamp(50, 10_000) as f64) / 1000.0;
            Some(format!(
                "swipe --start-x {x1} --start-y {y1} --end-x {x2} --end-y {y2} --duration {secs:.2}"
            ))
        }
        UiOp::TypeText(text) => {
            if text.contains('\n') || text.contains('\r') {
                None
            } else {
                Some(format!("type {}", axe_serve_quote(text)))
            }
        }
        UiOp::PressKey(key) => match key {
            KeyAction::Home => Some("button home".to_string()),
            KeyAction::Enter => Some("key 40".to_string()),
            KeyAction::Escape => Some("key 41".to_string()),
            KeyAction::Delete => Some("key 42".to_string()),
            KeyAction::Tab => Some("key 43".to_string()),
            _ => None,
        },
        UiOp::HardwareButton(btn) => {
            if btn.contains('\n') || btn.contains('\r') {
                None
            } else {
                Some(format!("button {}", axe_serve_quote(btn)))
            }
        }
        UiOp::Open(_) | UiOp::Screenshot(_) | UiOp::SetAppearance(_) => None,
    }
}

pub(crate) fn parse_axe_serve_envelope_value(line: &str, display_cmd: &str) -> Result<Value> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err(IosmuxError::Parse {
            context: display_cmd.to_string(),
            detail: "empty response line from axe serve".into(),
        });
    }
    let mut val: Value = serde_json::from_str(trimmed).map_err(|e| IosmuxError::Parse {
        context: display_cmd.to_string(),
        detail: format!("invalid JSON from axe serve: {e}"),
    })?;
    if val
        .get("didError")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        let msg = val
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str)
            .unwrap_or("axe serve reported error");
        return Err(IosmuxError::CommandFailed {
            cmd: display_cmd.to_string(),
            stderr: msg.to_string(),
        });
    }
    if let Some(mut data) = val.as_object_mut().and_then(|obj| obj.remove("data")) {
        if let Some(result) = data.as_object_mut().and_then(|obj| obj.remove("result")) {
            return Ok(result);
        }
        return Ok(data);
    }
    Ok(val)
}

#[cfg(test)]
pub(crate) fn parse_axe_serve_envelope(line: &str, display_cmd: &str) -> Result<String> {
    let payload = parse_axe_serve_envelope_value(line, display_cmd)?;
    serde_json::to_string(&payload).map_err(|e| IosmuxError::Parse {
        context: display_cmd.to_string(),
        detail: e.to_string(),
    })
}

pub(crate) fn parse_auto_backend_probe(output: &str) -> Option<SimBackend> {
    for line in output.lines() {
        match line.trim() {
            "axe" => return Some(SimBackend::Axe),
            "sim-use" => return Some(SimBackend::SimUse),
            "agent-device" => return Some(SimBackend::AgentDevice),
            "baguette" => return Some(SimBackend::Baguette),
            _ => {}
        }
    }
    None
}

pub(crate) fn is_missing_backend_error(err: &IosmuxError) -> bool {
    match err {
        IosmuxError::CommandFailed { stderr, .. } => {
            let lower = stderr.to_ascii_lowercase();
            // Never misclassify a shutdown simulator or SSH transport failure as a missing backend.
            if is_transient_ssh_stderr(stderr)
                || lower.contains("not booted")
                || lower.contains("current state: shutdown")
                || lower.contains("is shutdown")
                || lower.contains("no route to host")
                || lower.contains("host key verification")
                || lower.contains("permission denied")
            {
                return false;
            }
            lower.contains("command not found")
                || lower.contains("not found")
                || lower.contains("no such file or directory")
                || lower.contains("failed to spawn")
                || lower.contains("unknown command")
                || lower.contains("unrecognized command")
                || lower.contains("exited before printing ready line")
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ax::{parse_sim_ax, parse_sim_ax_value};
    use iosmux_core::AxSource;

    #[test]
    fn sim_backend_command_construction_and_udid_targeting() {
        let udid = Some("11111111-2222-3333-4444-555555555555");

        // Plain `agent-device` includes --udid
        let (bin, args) = build_backend_command(
            SimBackend::AgentDevice,
            Some("agent-device"),
            udid,
            HostTransport::Ssh,
            (402.0, 874.0),
            &UiOp::Snapshot,
        );
        assert_eq!(bin, "agent-device");
        assert_eq!(
            args,
            vec![
                "--udid",
                "11111111-2222-3333-4444-555555555555",
                "snapshot",
                "-i",
                "--json"
            ]
        );

        // Pre-bound custom wrapper omits --udid
        let (bin, args) = build_backend_command(
            SimBackend::AgentDevice,
            Some("/tmp/t3-device-open-bound-sim"),
            udid,
            HostTransport::Ssh,
            (402.0, 874.0),
            &UiOp::Tap {
                x: "120.0".into(),
                y: "340.5".into(),
            },
        );
        assert_eq!(bin, "/tmp/t3-device-open-bound-sim");
        assert_eq!(args, vec!["press", "120.0", "340.5"]);

        // Baguette v0.6.1 backend dispatches `swipe --udid <U> --x1 ... --width ... --height ... --duration 0.25`
        let (bin, args) = build_backend_command(
            SimBackend::Baguette,
            Some("agent-device"),
            udid,
            HostTransport::Ssh,
            (402.0, 874.0),
            &UiOp::Scroll {
                dir: "down",
                distance: format!("{:.2}", clamp_scroll_ratio(1.8)),
            },
        );
        assert_eq!(bin, "baguette");
        assert_eq!(args[0], "swipe");
        assert_eq!(
            &args[1..3],
            &["--udid", "11111111-2222-3333-4444-555555555555"]
        );
        assert!(args.contains(&"--x1".to_string()));
        assert!(args.contains(&"--y1".to_string()));
        assert!(args.contains(&"--x2".to_string()));
        assert!(args.contains(&"--y2".to_string()));
        assert!(args.contains(&"--width".to_string()));
        assert!(args.contains(&"402".to_string()));
        assert!(args.contains(&"--height".to_string()));
        assert!(args.contains(&"874".to_string()));
        assert!(args.contains(&"--duration".to_string()));
        assert!(args.contains(&"0.25".to_string()));

        // SimUse backend places subcommand first and `--device <UDID>` after (ArgumentParser CLI)
        let (bin, args) = build_backend_command(
            SimBackend::SimUse,
            None,
            udid,
            HostTransport::Local,
            (402.0, 874.0),
            &UiOp::PressKey(&KeyAction::Escape),
        );
        assert_eq!(bin, "sim-use");
        assert_eq!(
            args,
            vec![
                "ios",
                "key",
                "41",
                "--device",
                "11111111-2222-3333-4444-555555555555"
            ]
        );

        let (bin, snap_args) = build_backend_command(
            SimBackend::SimUse,
            None,
            udid,
            HostTransport::Ssh,
            (402.0, 874.0),
            &UiOp::Snapshot,
        );
        assert_eq!(bin, "sim-use");
        assert_eq!(
            snap_args,
            vec![
                "describe-ui",
                "--no-raw",
                "--json",
                "--device",
                "11111111-2222-3333-4444-555555555555"
            ]
        );

        let (_, simuse_scroll) = build_backend_command(
            SimBackend::SimUse,
            None,
            udid,
            HostTransport::Ssh,
            (1032.0, 1376.0),
            &UiOp::Scroll {
                dir: "down",
                distance: "0.55".into(),
            },
        );
        assert_eq!(simuse_scroll[0], "swipe");
        assert!(simuse_scroll.contains(&"516.0".to_string()));
        assert_eq!(
            &simuse_scroll[simuse_scroll.len() - 2..],
            &["--device", "11111111-2222-3333-4444-555555555555"]
        );

        let (_, simuse_tap) = build_backend_command(
            SimBackend::SimUse,
            None,
            udid,
            HostTransport::Ssh,
            (402.0, 874.0),
            &UiOp::Tap {
                x: "120.0".into(),
                y: "240.0".into(),
            },
        );
        assert_eq!(
            simuse_tap,
            vec![
                "tap",
                "-x",
                "120.0",
                "-y",
                "240.0",
                "--device",
                "11111111-2222-3333-4444-555555555555"
            ]
        );

        let (_, simuse_lp) = build_backend_command(
            SimBackend::SimUse,
            None,
            udid,
            HostTransport::Ssh,
            (402.0, 874.0),
            &UiOp::LongPressPoint {
                x: "80.0".into(),
                y: "160.0".into(),
                duration_ms: 800,
            },
        );
        assert_eq!(
            simuse_lp,
            vec![
                "long-press",
                "-x",
                "80.0",
                "-y",
                "160.0",
                "--duration",
                "0.80",
                "--device",
                "11111111-2222-3333-4444-555555555555"
            ]
        );

        let (_, simuse_home) = build_backend_command(
            SimBackend::SimUse,
            None,
            udid,
            HostTransport::Local,
            (402.0, 874.0),
            &UiOp::PressKey(&KeyAction::Home),
        );
        assert_eq!(
            simuse_home,
            vec![
                "button",
                "home",
                "--device",
                "11111111-2222-3333-4444-555555555555"
            ]
        );

        // AgentDevice key mapping
        let (_, home_args) = build_backend_command(
            SimBackend::AgentDevice,
            None,
            None,
            HostTransport::Local,
            (402.0, 874.0),
            &UiOp::PressKey(&KeyAction::Home),
        );
        assert_eq!(home_args, vec!["home"]);

        let (_, enter_args) = build_backend_command(
            SimBackend::AgentDevice,
            None,
            None,
            HostTransport::Local,
            (402.0, 874.0),
            &UiOp::PressKey(&KeyAction::Enter),
        );
        assert_eq!(enter_args, vec!["keyboard", "enter"]);

        let (_, del_args) = build_backend_command(
            SimBackend::AgentDevice,
            None,
            None,
            HostTransport::Local,
            (402.0, 874.0),
            &UiOp::PressKey(&KeyAction::Delete),
        );
        assert_eq!(del_args, vec!["type", "\u{0008}"]);

        // Scroll distance clamping
        assert!((clamp_scroll_ratio(0.01) - 0.1).abs() < f32::EPSILON);
        assert!((clamp_scroll_ratio(0.65) - 0.65).abs() < f32::EPSILON);
        assert!((clamp_scroll_ratio(5.0) - 1.0).abs() < f32::EPSILON);
        assert!((clamp_scroll_ratio(f32::NAN) - 0.5).abs() < f32::EPSILON);
    }

    #[test]
    fn axe_serve_lines_and_envelope_parsing_work() {
        assert_eq!(
            build_axe_serve_line(&UiOp::Snapshot, 402.0, 874.0).as_deref(),
            Some("describe-ui --minimal-keys")
        );
        let scroll = build_axe_serve_line(
            &UiOp::Scroll {
                dir: "down",
                distance: "0.50".into(),
            },
            402.0,
            874.0,
        )
        .unwrap();
        assert!(scroll.starts_with("swipe --start-x 201.0"));
        assert!(scroll.ends_with("--duration 0.25"));

        let lp = build_axe_serve_line(
            &UiOp::LongPressPoint {
                x: "100.0".into(),
                y: "200.0".into(),
                duration_ms: 800,
            },
            402.0,
            874.0,
        )
        .unwrap();
        assert_eq!(lp, "tap -x 100.0 -y 200.0 --hold 0.80");
        assert_eq!(
            build_axe_serve_line(&UiOp::TypeText("hello world"), 402.0, 874.0).as_deref(),
            Some("type \"hello world\"")
        );
        assert!(build_axe_serve_line(&UiOp::TypeText("line1\nline2"), 402.0, 874.0).is_none());

        let ok_env = r#"{"command":"describe-ui","data":{"result":[{"AXLabel":"Settings","children":[]}]},"didError":false}"#;
        let payload = parse_axe_serve_envelope(ok_env, "axe serve").unwrap();
        let snap = parse_sim_ax(&payload, AxSource::Axe, 402.0, 874.0).unwrap();
        let payload_val = parse_axe_serve_envelope_value(ok_env, "axe serve").unwrap();
        let direct_snap = parse_sim_ax_value(&payload_val, AxSource::Axe, 402.0, 874.0).unwrap();
        assert_eq!(snap.nodes.len(), 1);
        assert_eq!(snap.nodes[0].label, "Settings");
        assert_eq!(direct_snap.nodes.len(), snap.nodes.len());
        assert_eq!(direct_snap.nodes[0].label, snap.nodes[0].label);
        assert_eq!(direct_snap.rev, snap.rev);
        assert_eq!(direct_snap.screen_identity, snap.screen_identity);
        assert_eq!(direct_snap.front_bundle_id, snap.front_bundle_id);

        // Envelopes without `data.result` return `data` (or root when `data` is absent) without cloning.
        let data_only = r#"{"command":"tap","data":{"ok":true},"didError":false}"#;
        assert_eq!(
            parse_axe_serve_envelope_value(data_only, "axe serve").unwrap(),
            json!({"ok": true})
        );
        let no_data = r#"{"ready":true,"didError":false}"#;
        assert_eq!(
            parse_axe_serve_envelope_value(no_data, "axe serve").unwrap(),
            json!({"ready": true, "didError": false})
        );

        let err_env = r#"{"command":"describe-ui","data":{},"didError":true,"error":{"code":"commandFailed","message":"No translation object returned"}}"#;
        let err = parse_axe_serve_envelope_value(err_env, "axe serve").unwrap_err();
        assert!(err.to_string().contains("No translation object"));
    }

    #[test]
    fn auto_backend_probe_and_missing_error_classification() {
        assert_eq!(parse_auto_backend_probe("axe\n"), Some(SimBackend::Axe));
        assert_eq!(
            parse_auto_backend_probe("  sim-use  \n"),
            Some(SimBackend::SimUse)
        );
        assert_eq!(
            parse_auto_backend_probe("agent-device"),
            Some(SimBackend::AgentDevice)
        );
        assert_eq!(parse_auto_backend_probe(""), None);

        assert!(is_missing_backend_error(&IosmuxError::CommandFailed {
            cmd: "axe".into(),
            stderr: "zsh:1: command not found: axe".into(),
        }));
        assert!(!is_missing_backend_error(&IosmuxError::CommandFailed {
            cmd: "axe".into(),
            stderr: "invalid coordinate".into(),
        }));
        assert!(!is_missing_backend_error(&IosmuxError::CommandFailed {
            cmd: "axe serve".into(),
            stderr: "axe serve exited before printing ready line: Cannot run accessibility commands against UDID as it is not booted".into(),
        }));
        assert!(!is_missing_backend_error(&IosmuxError::CommandFailed {
            cmd: "axe serve".into(),
            stderr: "axe serve exited before printing ready line: Connection timed out during banner exchange".into(),
        }));
    }

    #[test]
    fn axe_serve_rejects_newlines_and_synthesized_refs_and_uses_viewport() {
        // Stdin injection via newlines/CR in PressRef / LongPressRef must return None
        assert!(build_axe_serve_line(&UiOp::PressRef("OK\ntap -x 1 -y 1"), 402.0, 874.0).is_none());
        assert!(build_axe_serve_line(&UiOp::PressRef("OK\r"), 402.0, 874.0).is_none());
        assert!(
            build_axe_serve_line(
                &UiOp::LongPressRef {
                    ref_id: "Hold\nbutton home",
                    duration_ms: 800,
                },
                402.0,
                874.0,
            )
            .is_none()
        );

        // Synthesized @eN refs must never be sent as `--label @e5` on axe serve
        assert!(build_axe_serve_line(&UiOp::PressRef("@e5"), 402.0, 874.0).is_none());
        assert!(
            build_axe_serve_line(
                &UiOp::LongPressRef {
                    ref_id: "@e12",
                    duration_ms: 600,
                },
                402.0,
                874.0,
            )
            .is_none()
        );
        // Real labels still work on axe serve
        assert_eq!(
            build_axe_serve_line(&UiOp::PressRef("Continue"), 402.0, 874.0).as_deref(),
            Some("tap --label Continue")
        );

        // Non-serve Axe scroll uses the passed iPad viewport instead of hardcoded iPhone dimensions
        let (_, ipad_scroll_args) = build_backend_command(
            SimBackend::Axe,
            None,
            Some("UDID-IPAD"),
            HostTransport::Local,
            (1032.0, 1376.0),
            &UiOp::Scroll {
                dir: "down",
                distance: "0.50".into(),
            },
        );
        // cx = 1032 * 0.5 = 516.0 (not 201.0)
        assert!(
            ipad_scroll_args.contains(&"516.0".to_string()),
            "expected iPad center x=516.0 in {ipad_scroll_args:?}"
        );
    }

    #[test]
    fn baguette_v061_cli_commands_and_axe_and_agent_device_upgrades() {
        let udid = Some("11111111-2222-3333-4444-555555555555");

        // launch
        let (bin, args) = build_backend_command(
            SimBackend::Baguette,
            None,
            udid,
            HostTransport::Ssh,
            (402.0, 874.0),
            &UiOp::Open("com.apple.Preferences"),
        );
        assert_eq!(bin, "baguette");
        assert_eq!(
            args,
            vec![
                "launch",
                "--udid",
                "11111111-2222-3333-4444-555555555555",
                "--bundle-id",
                "com.apple.Preferences"
            ]
        );

        // describe-ui
        let (_, args) = build_backend_command(
            SimBackend::Baguette,
            None,
            udid,
            HostTransport::Ssh,
            (402.0, 874.0),
            &UiOp::Snapshot,
        );
        assert_eq!(
            args,
            vec![
                "describe-ui",
                "--udid",
                "11111111-2222-3333-4444-555555555555"
            ]
        );

        // tap with viewport fallback (0, 0) -> 393 x 852
        let (_, args) = build_backend_command(
            SimBackend::Baguette,
            None,
            udid,
            HostTransport::Local,
            (0.0, 0.0),
            &UiOp::Tap {
                x: "120.5".into(),
                y: "240.0".into(),
            },
        );
        assert_eq!(
            args,
            vec![
                "tap",
                "--udid",
                "11111111-2222-3333-4444-555555555555",
                "--x",
                "120.5",
                "--y",
                "240.0",
                "--width",
                "393",
                "--height",
                "852"
            ]
        );

        // long-press uses tap --duration <sec>
        let (_, args) = build_backend_command(
            SimBackend::Baguette,
            None,
            udid,
            HostTransport::Local,
            (402.0, 874.0),
            &UiOp::LongPressPoint {
                x: "100.0".into(),
                y: "200.0".into(),
                duration_ms: 850,
            },
        );
        assert_eq!(
            args,
            vec![
                "tap",
                "--udid",
                "11111111-2222-3333-4444-555555555555",
                "--x",
                "100.0",
                "--y",
                "200.0",
                "--width",
                "402",
                "--height",
                "874",
                "--duration",
                "0.85"
            ]
        );

        // type
        let (_, args) = build_backend_command(
            SimBackend::Baguette,
            None,
            udid,
            HostTransport::Local,
            (402.0, 874.0),
            &UiOp::TypeText("hello world"),
        );
        assert_eq!(
            args,
            vec![
                "type",
                "--udid",
                "11111111-2222-3333-4444-555555555555",
                "--text",
                "hello world"
            ]
        );

        // key vs press
        let (_, enter_args) = build_backend_command(
            SimBackend::Baguette,
            None,
            udid,
            HostTransport::Local,
            (402.0, 874.0),
            &UiOp::PressKey(&KeyAction::Enter),
        );
        assert_eq!(
            enter_args,
            vec![
                "key",
                "--udid",
                "11111111-2222-3333-4444-555555555555",
                "--code",
                "40"
            ]
        );

        let (_, home_args) = build_backend_command(
            SimBackend::Baguette,
            None,
            udid,
            HostTransport::Local,
            (402.0, 874.0),
            &UiOp::PressKey(&KeyAction::Home),
        );
        assert_eq!(
            home_args,
            vec![
                "press",
                "--udid",
                "11111111-2222-3333-4444-555555555555",
                "--button",
                "home"
            ]
        );

        let lock_key = KeyAction::Named("lock".into());
        let (_, lock_args) = build_backend_command(
            SimBackend::Baguette,
            None,
            udid,
            HostTransport::Local,
            (402.0, 874.0),
            &UiOp::PressKey(&lock_key),
        );
        assert_eq!(
            lock_args,
            vec![
                "press",
                "--udid",
                "11111111-2222-3333-4444-555555555555",
                "--button",
                "lock"
            ]
        );

        // screenshot
        let (_, shot_args) = build_backend_command(
            SimBackend::Baguette,
            None,
            udid,
            HostTransport::Local,
            (402.0, 874.0),
            &UiOp::Screenshot("/tmp/shot.png"),
        );
        assert_eq!(
            shot_args,
            vec![
                "screenshot",
                "--udid",
                "11111111-2222-3333-4444-555555555555",
                "--output",
                "/tmp/shot.png"
            ]
        );

        // interface appearance
        let (_, app_args) = build_backend_command(
            SimBackend::Baguette,
            None,
            udid,
            HostTransport::Local,
            (402.0, 874.0),
            &UiOp::SetAppearance("dark"),
        );
        assert_eq!(
            app_args,
            vec![
                "interface",
                "--udid",
                "11111111-2222-3333-4444-555555555555",
                "appearance",
                "dark"
            ]
        );

        // AXe v2.3.0 settings set --appearance
        let (axe_bin, axe_app_args) = build_backend_command(
            SimBackend::Axe,
            None,
            udid,
            HostTransport::Ssh,
            (402.0, 874.0),
            &UiOp::SetAppearance("dark"),
        );
        assert_eq!(axe_bin, "axe");
        assert_eq!(
            axe_app_args,
            vec![
                "settings",
                "set",
                "--appearance",
                "dark",
                "--udid",
                "11111111-2222-3333-4444-555555555555"
            ]
        );

        // AgentDevice v0.22.14 open appends --no-snapshot
        let (ad_bin, ad_open_args) = build_backend_command(
            SimBackend::AgentDevice,
            Some("agent-device"),
            udid,
            HostTransport::Ssh,
            (402.0, 874.0),
            &UiOp::Open("com.apple.Preferences"),
        );
        assert_eq!(ad_bin, "agent-device");
        assert_eq!(
            ad_open_args,
            vec![
                "--udid",
                "11111111-2222-3333-4444-555555555555",
                "open",
                "com.apple.Preferences",
                "--no-snapshot"
            ]
        );
    }

    #[test]
    fn baguette_error_parsing_and_ndjson_pipe_protocol() {
        // String error envelope
        let err1 = parse_baguette_result(
            r#"{"ok":false,"error":"simulator UDID not booted"}"#,
            "baguette tap",
        )
        .unwrap_err();
        assert!(err1.to_string().contains("simulator UDID not booted"));

        // Structured object error envelope with code/message/hint
        let err2 = parse_baguette_result(
            r#"{"ok":false,"error":{"code":"DEVICE_NOT_BOOTED","message":"device is Shutdown","hint":"boot with simctl boot"}}"#,
            "baguette describe-ui",
        )
        .unwrap_err();
        let msg2 = err2.to_string();
        assert!(msg2.contains("[DEVICE_NOT_BOOTED]"));
        assert!(msg2.contains("device is Shutdown"));
        assert!(msg2.contains("boot with simctl boot"));

        // Enriching CommandFailed stderr containing stdout JSON from exit code 3
        let raw_cmd_err = IosmuxError::CommandFailed {
            cmd: "baguette tap".into(),
            stderr: r#"exit 3 | stdout: {"ok":false,"error":{"code":"BAD_COORD","message":"x out of bounds"}}"#.into(),
        };
        let enriched = enrich_baguette_command_error(raw_cmd_err, "baguette tap");
        assert!(enriched.to_string().contains("[BAD_COORD]"));
        assert!(enriched.to_string().contains("x out of bounds"));

        // Success payloads pass through untouched
        let ok_out = parse_baguette_result(r#"{"ok":true,"nodes":[]}"#, "baguette").unwrap();
        assert!(ok_out.contains("\"ok\":true"));

        // Persistent NDJSON input pipe args & payloads
        assert_eq!(
            build_baguette_input_pipe_args(Some("UDID-1")),
            vec!["input", "--udid", "UDID-1"]
        );
        assert_eq!(build_baguette_input_pipe_args(None), vec!["input"]);

        let batch = format_baguette_ndjson_batch(&[
            BaguetteInputCommand::Tap {
                x: 100.0,
                y: 200.0,
                width: 0.0,
                height: 0.0,
                duration: Some(0.5),
            },
            BaguetteInputCommand::Swipe {
                x1: 200.0,
                y1: 600.0,
                x2: 200.0,
                y2: 200.0,
                width: 402.0,
                height: 874.0,
                duration: 0.25,
            },
            BaguetteInputCommand::TypeText {
                text: "line1\nline2".into(),
            },
            BaguetteInputCommand::Key { code: 40 },
            BaguetteInputCommand::Press {
                button: "home".into(),
            },
        ])
        .unwrap();
        let lines: Vec<&str> = batch.lines().collect();
        assert_eq!(lines.len(), 5);
        let tap_v: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(tap_v["cmd"], "tap");
        assert_eq!(tap_v["width"], 393.0);
        assert_eq!(tap_v["height"], 852.0);
        assert_eq!(tap_v["duration"], 0.5);

        let swipe_v: Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(swipe_v["cmd"], "swipe");
        assert_eq!(swipe_v["x1"], 200.0);
        assert_eq!(swipe_v["y2"], 200.0);

        let type_v: Value = serde_json::from_str(lines[2]).unwrap();
        assert_eq!(type_v["cmd"], "type");
        assert_eq!(type_v["text"], "line1\nline2");

        let key_v: Value = serde_json::from_str(lines[3]).unwrap();
        assert_eq!(key_v["cmd"], "key");
        assert_eq!(key_v["code"], 40);

        let press_v: Value = serde_json::from_str(lines[4]).unwrap();
        assert_eq!(press_v["cmd"], "press");
        assert_eq!(press_v["button"], "home");

        // NDJSON response parsing
        let ok_resp =
            parse_baguette_ndjson_response(r#"{"ok":true,"seq":1}"#, "baguette input").unwrap();
        assert_eq!(ok_resp["seq"], 1);
        let err_resp = parse_baguette_ndjson_response(
            r#"{"ok":false,"error":"pipe closed"}"#,
            "baguette input",
        )
        .unwrap_err();
        assert!(err_resp.to_string().contains("pipe closed"));

        // Invalid inputs rejected
        assert!(
            format_baguette_ndjson_command(&BaguetteInputCommand::Press {
                button: "   ".into(),
            })
            .is_err()
        );
        assert!(
            format_baguette_ndjson_command(&BaguetteInputCommand::Tap {
                x: f32::NAN,
                y: 10.0,
                width: 393.0,
                height: 852.0,
                duration: None,
            })
            .is_err()
        );
    }

    #[test]
    fn drag_and_hardware_button_dispatch_across_all_sim_backends_and_axe_serve_line() {
        let udid = Some("00008110-1234567890ABCDEF");
        let vp = (393.0, 852.0);
        let drag = UiOp::Drag {
            x1: "50.0".into(),
            y1: "700.0".into(),
            x2: "340.0".into(),
            y2: "200.0".into(),
            duration_ms: 450,
        };
        let hw = UiOp::HardwareButton("lock");

        for backend in [
            SimBackend::AgentDevice,
            SimBackend::Baguette,
            SimBackend::SimUse,
            SimBackend::Axe,
        ] {
            let (_, drag_args) =
                build_backend_command(backend, None, udid, HostTransport::Local, vp, &drag);
            assert!(
                !drag_args.is_empty(),
                "backend {backend:?} produced empty drag args"
            );
            assert!(
                drag_args.iter().any(|a| a == "swipe"),
                "backend {backend:?} drag should invoke swipe: {drag_args:?}"
            );

            let (_, hw_args) =
                build_backend_command(backend, None, udid, HostTransport::Local, vp, &hw);
            assert!(
                hw_args.iter().any(|a| a == "lock"),
                "backend {backend:?} hardware action should include button: {hw_args:?}"
            );
        }

        // Persistent `axe serve` NDJSON line builder handles Drag & HardwareButton cleanly.
        let drag_line = build_axe_serve_line(&drag, vp.0, vp.1).expect("axe serve drag line");
        assert!(drag_line.contains("swipe") && drag_line.contains("340.0"));
        let hw_line = build_axe_serve_line(&hw, vp.0, vp.1).expect("axe serve hardware line");
        assert!(hw_line.contains("button") && hw_line.contains("lock"));
    }
}
