//! Simulator UI automation backend probing, command builders, and AXe/agent-device helpers.

use std::path::Path;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Instant;

use iosmux_core::{
    HostTransport, IosmuxError, KeyAction, Result, SimBackend, is_transient_ssh_stderr,
};
use serde_json::Value;
use tokio::io::BufReader;
use tokio::process::{Child, ChildStdin, ChildStdout};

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
    TypeText(&'a str),
    PressKey(&'a KeyAction),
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
        SimBackend::Baguette => ("baguette".to_string(), true),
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
            UiOp::TypeText(text) => {
                args.push("type".into());
                args.push((*text).to_string());
            }
            UiOp::PressKey(key) => {
                args.extend(agent_device_key_args(key));
            }
            UiOp::SetAppearance(mode) => {
                args.push("settings".into());
                args.push("appearance".into());
                args.push((*mode).to_string());
            }
        },
        SimBackend::Baguette => match op {
            UiOp::Open(bundle_id) => {
                args.push("open".into());
                args.push((*bundle_id).to_string());
            }
            UiOp::Snapshot => {
                args.push("snapshot".into());
                args.push("--json".into());
            }
            UiOp::Screenshot(path) => {
                args.push("screenshot".into());
                args.push((*path).to_string());
            }
            UiOp::Tap { x, y } => {
                args.push("tap".into());
                args.push(x.clone());
                args.push(y.clone());
            }
            UiOp::PressRef(ref_id) => {
                args.push("tap".into());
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
            UiOp::TypeText(text) => {
                args.push("type".into());
                args.push((*text).to_string());
            }
            UiOp::PressKey(key) => {
                args.push("key".into());
                args.push(canonical_key_name(key).to_string());
            }
            UiOp::SetAppearance(mode) => {
                args.push("appearance".into());
                args.push((*mode).to_string());
            }
        },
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
                UiOp::SetAppearance(mode) => {
                    args.push("appearance".into());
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
        UiOp::Open(_) | UiOp::Screenshot(_) | UiOp::SetAppearance(_) => None,
    }
}

pub(crate) fn parse_axe_serve_envelope(line: &str, display_cmd: &str) -> Result<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err(IosmuxError::Parse {
            context: display_cmd.to_string(),
            detail: "empty response line from axe serve".into(),
        });
    }
    let val: Value = serde_json::from_str(trimmed).map_err(|e| IosmuxError::Parse {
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
    let payload = val
        .get("data")
        .and_then(|d| d.get("result").or(Some(d)))
        .unwrap_or(&val);
    serde_json::to_string(payload).map_err(|e| IosmuxError::Parse {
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
    use crate::ax::parse_sim_ax;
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

        // Baguette backend dispatches to `baguette` with --udid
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
        assert_eq!(
            args,
            vec![
                "--udid",
                "11111111-2222-3333-4444-555555555555",
                "scroll",
                "down",
                "1.00"
            ]
        );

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
        assert_eq!(snap.nodes.len(), 1);
        assert_eq!(snap.nodes[0].label, "Settings");

        let err_env = r#"{"command":"describe-ui","data":{},"didError":true,"error":{"code":"commandFailed","message":"No translation object returned"}}"#;
        let err = parse_axe_serve_envelope(err_env, "axe serve").unwrap_err();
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
}
