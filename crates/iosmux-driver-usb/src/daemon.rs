//! Persistent `agent-iphone` daemon socket discovery and JSON-RPC 2.0 transport.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use iosmux_core::{DeviceConfig, IosmuxError, Result};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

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

pub(crate) enum DaemonCallOutcome {
    Unreachable,
    Response(Result<Value>),
}

/// Map structured `agent-iphone` error codes (`CONTROL_LOCKED`, `CONTROL_BUSY`,
/// `DEVICE_ESTOPPED`, etc.) into structured `IosmuxError` variants so CLI and MCP
/// surface retryable conflict/precondition semantics instead of generic command failures.
pub(crate) fn classify_agent_iphone_error(
    device_id: &str,
    cmd: &str,
    code: Option<&str>,
    msg: &str,
    hint: Option<&str>,
) -> IosmuxError {
    let normalized_code = code
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase)
        .or_else(|| {
            if msg.contains("CONTROL_LOCKED") || msg.contains("Control is held by") {
                Some("CONTROL_LOCKED".to_string())
            } else if msg.contains("CONTROL_BUSY") {
                Some("CONTROL_BUSY".to_string())
            } else if msg.contains("DEVICE_ESTOPPED") {
                Some("DEVICE_ESTOPPED".to_string())
            } else {
                None
            }
        });

    let clean_msg = msg.trim();
    let suffix = hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|h| format!(" ({h})"))
        .unwrap_or_default();

    match normalized_code.as_deref() {
        Some("CONTROL_LOCKED" | "CONTROL_BUSY") => IosmuxError::PhaseViolation {
            host: device_id.to_string(),
            detail: format!(
                "agent-iphone {} (external control_lock lease conflict): {}{}",
                normalized_code.as_deref().unwrap_or("CONTROL_LOCKED"),
                clean_msg,
                suffix
            ),
        },
        Some("DEVICE_ESTOPPED") => IosmuxError::PhaseViolation {
            host: device_id.to_string(),
            detail: format!(
                "agent-iphone DEVICE_ESTOPPED (emergency stop active): {}{}",
                clean_msg, suffix
            ),
        },
        Some(other) => IosmuxError::CommandFailed {
            cmd: cmd.to_string(),
            stderr: format!("[{other}] {clean_msg}{suffix}"),
        },
        None => IosmuxError::CommandFailed {
            cmd: cmd.to_string(),
            stderr: format!("{clean_msg}{suffix}"),
        },
    }
}

/// Classify a failed `agent-iphone` CLI subprocess invocation, upgrading structured
/// `CONTROL_LOCKED` / `CONTROL_BUSY` / `DEVICE_ESTOPPED` JSON or text errors into
/// `IosmuxError::PhaseViolation`.
pub(crate) fn classify_cli_error(
    device_id: &str,
    cmd: &str,
    status: std::process::ExitStatus,
    stdout: &str,
    stderr: &str,
) -> IosmuxError {
    for candidate in [stdout.trim(), stderr.trim()] {
        if candidate.starts_with('{')
            && let Ok(val) = serde_json::from_str::<Value>(candidate)
        {
            let code = val
                .get("error")
                .and_then(Value::as_str)
                .or_else(|| val.pointer("/error/error").and_then(Value::as_str));
            if let Some(code_str) = code
                && matches!(
                    code_str.trim().to_ascii_uppercase().as_str(),
                    "CONTROL_LOCKED" | "CONTROL_BUSY" | "DEVICE_ESTOPPED"
                )
            {
                let msg = val
                    .get("message")
                    .and_then(Value::as_str)
                    .or_else(|| val.pointer("/error/message").and_then(Value::as_str))
                    .unwrap_or(candidate);
                let hint = val
                    .get("hint")
                    .and_then(Value::as_str)
                    .or_else(|| val.pointer("/error/hint").and_then(Value::as_str));
                return classify_agent_iphone_error(device_id, cmd, Some(code_str), msg, hint);
            }
        }
    }

    let combined = if stderr.trim().is_empty() {
        stdout.trim()
    } else {
        stderr.trim()
    };
    if combined.contains("CONTROL_LOCKED")
        || combined.contains("CONTROL_BUSY")
        || combined.contains("DEVICE_ESTOPPED")
        || combined.contains("Control is held by")
    {
        return classify_agent_iphone_error(device_id, cmd, None, combined, None);
    }

    IosmuxError::command_failed_with_output(cmd, status, stdout, stderr)
}

/// Call a single JSON-RPC 2.0 method on an `agent-iphone daemon` Unix domain socket.
/// Returns `DaemonCallOutcome::Unreachable` only when no daemon is listening (`NotFound`
/// or `ConnectionRefused`), allowing safe fallback to the CLI subprocess.
#[cfg(unix)]
pub(crate) async fn call_daemon_rpc(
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
                let code = err_obj.get("error").and_then(Value::as_str);
                let msg = err_obj
                    .get("message")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| err_obj.to_string());
                let hint = err_obj.get("hint").and_then(Value::as_str);
                return DaemonCallOutcome::Response(Err(classify_agent_iphone_error(
                    "agent-iphone",
                    &format!("agent-iphone daemon:{method}"),
                    code,
                    &msg,
                    hint,
                )));
            }
            let result = val.get("result").cloned().unwrap_or(Value::Null);
            DaemonCallOutcome::Response(Ok(result))
        }
    }
}

#[cfg(not(unix))]
pub(crate) async fn call_daemon_rpc(
    _sock_path: &Path,
    _method: &str,
    _params: Value,
    _timeout: Duration,
) -> DaemonCallOutcome {
    DaemonCallOutcome::Unreachable
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
