//! Persistent `agent-iphone` daemon socket discovery and JSON-RPC 2.0 transport.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use iosmux_core::{DeviceConfig, IosmuxError, Result};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// Check that a configured UDID is a single safe path segment before probing
/// `<runtime_dir>/agent-iphone-*/devices/<udid>` on disk.
fn is_safe_udid_path_segment(udid: &str) -> bool {
    !udid.is_empty()
        && udid != "."
        && udid != ".."
        && !udid.contains('/')
        && !udid.contains('\\')
        && !udid.contains('\0')
}

/// Discover per-instance `agent-iphone-*/daemon.sock` sockets under `base_dir` that
/// explicitly own `udid` (verified via `<instance>/devices/<udid>`). Never matches
/// another device's instance directory.
fn discover_udid_instance_sockets(base_dir: &Path, udid: &str) -> Vec<PathBuf> {
    if !is_safe_udid_path_segment(udid) {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(base_dir) else {
        return Vec::new();
    };
    let mut matched: Vec<(Option<std::time::SystemTime>, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if !name.starts_with("agent-iphone-") || name.len() <= "agent-iphone-".len() {
            continue;
        }
        let dir_path = entry.path();
        let sock_path = dir_path.join("daemon.sock");
        if std::fs::symlink_metadata(&sock_path).is_err() {
            continue;
        }
        let dev_marker = dir_path.join("devices").join(udid);
        let Ok(dev_meta) = std::fs::symlink_metadata(&dev_marker) else {
            continue;
        };
        matched.push((dev_meta.modified().ok(), sock_path));
    }
    // Prefer the most recently active matching instance, with deterministic path tie-breaker.
    matched.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    matched.into_iter().map(|(_, p)| p).collect()
}

/// Resolve candidate local `agent-iphone` JSON-RPC 2.0 Unix domain socket paths in priority order.
///
/// Priority:
/// 1. Per-device `agent_iphone_socket` (strict — no fallback to another device's socket)
/// 2. Per-device `agent_iphone_runtime_dir` + `/daemon.sock` (strict)
/// 3. `AGENT_IPHONE_SOCKET` env var (strict)
/// 4. `AGENT_IPHONE_RUNTIME_DIR` env var + `/daemon.sock` (strict)
/// 5. Per-device `$XDG_RUNTIME_DIR/agent-iphone-*/daemon.sock` matching `devices/<udid>`
/// 6. `$XDG_RUNTIME_DIR/agent-iphone/daemon.sock` (modern `agent-iphone v0.4.x` default)
/// 7. `$XDG_CACHE_HOME/agent-iphone-*/daemon.sock` (UDID-matched) & `/agent-iphone/daemon.sock`
/// 8. `$HOME/.cache/agent-iphone-*/daemon.sock` (UDID-matched) & `/agent-iphone/daemon.sock`
#[allow(clippy::too_many_arguments)]
fn resolve_agent_iphone_socket_candidates(
    cfg_socket: Option<&str>,
    cfg_runtime_dir: Option<&str>,
    udid: Option<&str>,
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

    let clean_udid = clean_opt(udid);
    let mut candidates = Vec::with_capacity(6);
    let mut push_unique = |p: PathBuf| {
        if !candidates.contains(&p) {
            candidates.push(p);
        }
    };

    if let Some(xdg_runtime) = clean_opt(xdg_runtime_dir) {
        let base = Path::new(xdg_runtime);
        if let Some(u) = clean_udid {
            for sock in discover_udid_instance_sockets(base, u) {
                push_unique(sock);
            }
        }
        push_unique(base.join("agent-iphone/daemon.sock"));
    }
    if let Some(xdg_cache) = clean_opt(xdg_cache_home) {
        let base = Path::new(xdg_cache);
        if let Some(u) = clean_udid {
            for sock in discover_udid_instance_sockets(base, u) {
                push_unique(sock);
            }
        }
        push_unique(base.join("agent-iphone/daemon.sock"));
    }
    if let Some(h) = clean_opt(home) {
        let base = Path::new(h).join(".cache");
        if let Some(u) = clean_udid {
            for sock in discover_udid_instance_sockets(&base, u) {
                push_unique(sock);
            }
        }
        push_unique(base.join("agent-iphone/daemon.sock"));
    }
    candidates
}

/// Resolve candidate `usbmuxd` Unix domain socket paths in priority order:
/// 1. `USBMUXD_SOCKET_ADDRESS` (when pointing to a local path or `UNIX:<path>`)
/// 2. `<daemon_socket parent>/usbmuxd.sock` (co-located instance usbmuxd bridge)
/// 3. `$XDG_RUNTIME_DIR/agent-iphone/usbmuxd.sock` (userspace `agent-iphone` usbmuxd)
/// 4. `/var/run/usbmuxd` (system default)
/// 5. `/run/usbmuxd` (systemd runtime path)
pub(crate) fn resolve_usbmuxd_socket_candidates(
    env_usbmuxd_addr: Option<&str>,
    daemon_socket: Option<&Path>,
    xdg_runtime_dir: Option<&str>,
) -> Vec<PathBuf> {
    let mut candidates = Vec::with_capacity(5);
    let mut push_unique = |p: PathBuf| {
        if !candidates.contains(&p) {
            candidates.push(p);
        }
    };

    if let Some(raw) = env_usbmuxd_addr.map(str::trim).filter(|s| !s.is_empty()) {
        let stripped = raw
            .strip_prefix("UNIX:")
            .or_else(|| raw.strip_prefix("unix:"))
            .map(str::trim);
        if let Some(path) = stripped.filter(|p| !p.is_empty()) {
            push_unique(PathBuf::from(path));
        } else if raw.starts_with('/') {
            push_unique(PathBuf::from(raw));
        }
    }

    if let Some(parent) = daemon_socket.and_then(Path::parent)
        && !parent.as_os_str().is_empty()
    {
        push_unique(parent.join("usbmuxd.sock"));
    }

    if let Some(xdg_runtime) = xdg_runtime_dir.map(str::trim).filter(|s| !s.is_empty()) {
        push_unique(PathBuf::from(xdg_runtime).join("agent-iphone/usbmuxd.sock"));
    }

    push_unique(PathBuf::from("/var/run/usbmuxd"));
    push_unique(PathBuf::from("/run/usbmuxd"));
    candidates
}

/// Probe for an active local `usbmuxd` Unix domain socket (system or user-scoped
/// `agent-iphone` userspace bridge) and return the first existing path.
pub(crate) async fn probe_usbmuxd_socket(daemon_socket: Option<&Path>) -> Option<PathBuf> {
    let env_addr = std::env::var("USBMUXD_SOCKET_ADDRESS").ok();
    let xdg_runtime = std::env::var("XDG_RUNTIME_DIR").ok();
    let candidates = resolve_usbmuxd_socket_candidates(
        env_addr.as_deref(),
        daemon_socket,
        xdg_runtime.as_deref(),
    );
    for path in candidates {
        if tokio::fs::try_exists(&path).await.unwrap_or(false) {
            return Some(path);
        }
    }
    None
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
        None,
        env_socket.as_deref(),
        env_runtime.as_deref(),
        xdg_runtime.as_deref(),
        xdg_cache.as_deref(),
        home.as_deref(),
    );
    pick_agent_iphone_socket(&candidates)
}

/// Resolve the `agent-iphone` daemon socket from explicit device config fields,
/// honoring per-device `agent_iphone_socket` / `agent_iphone_runtime_dir` overrides
/// before global env vars, UDID-matched multi-instance `$XDG_RUNTIME_DIR/agent-iphone-*`
/// daemons, and XDG runtime/cache defaults.
pub(crate) fn resolve_agent_iphone_socket_for_fields(
    cfg_socket: Option<&str>,
    cfg_runtime_dir: Option<&str>,
    udid: Option<&str>,
) -> Option<PathBuf> {
    let env_socket = std::env::var("AGENT_IPHONE_SOCKET").ok();
    let env_runtime = std::env::var("AGENT_IPHONE_RUNTIME_DIR").ok();
    let xdg_runtime = std::env::var("XDG_RUNTIME_DIR").ok();
    let xdg_cache = std::env::var("XDG_CACHE_HOME").ok();
    let home = std::env::var("HOME").ok();
    let candidates = resolve_agent_iphone_socket_candidates(
        cfg_socket,
        cfg_runtime_dir,
        udid,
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
/// before global env vars, UDID-matched multi-instance `$XDG_RUNTIME_DIR/agent-iphone-*`
/// daemons, and XDG runtime/cache defaults.
pub fn resolve_agent_iphone_socket_for_device(cfg: &DeviceConfig) -> Option<PathBuf> {
    resolve_agent_iphone_socket_for_fields(
        cfg.agent_iphone_socket.as_deref(),
        cfg.agent_iphone_runtime_dir.as_deref(),
        cfg.udid.as_deref(),
    )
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
    params: &Value,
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
    _params: &Value,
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
            call_daemon_rpc(&missing, "ping", &json!({}), Duration::from_secs(1)).await,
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

        match call_daemon_rpc(
            &sock,
            "ping",
            &json!({"udid": "U1"}),
            Duration::from_secs(2),
        )
        .await
        {
            DaemonCallOutcome::Response(Ok(v)) => {
                assert_eq!(v["pong"], true);
            }
            other => panic!(
                "expected Ok response, got {:?}",
                std::mem::discriminant(&other)
            ),
        }

        match call_daemon_rpc(&sock, "act", &json!({}), Duration::from_secs(2)).await {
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
            Some("00008140-000E49383A30801C"),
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
            Some("00008140-000E49383A30801C"),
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
            Some("00008140-000E49383A30801C"),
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
        //    and deduplicates identical paths.
        let c4 = resolve_agent_iphone_socket_candidates(
            None,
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
            ]
        );
    }

    #[test]
    fn multi_instance_socket_discovery_matches_udid_and_isolates_other_devices() {
        let root = std::env::temp_dir().join(format!(
            "iosmux-multi-inst-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&root);

        let iphone_dir = root.join("agent-iphone-iphone");
        let ipad_dir = root.join("agent-iphone-ipad");
        std::fs::create_dir_all(iphone_dir.join("devices/00008140-IPHONE")).unwrap();
        std::fs::create_dir_all(ipad_dir.join("devices/00008101-IPAD")).unwrap();
        std::fs::write(iphone_dir.join("daemon.sock"), b"").unwrap();
        std::fs::write(ipad_dir.join("daemon.sock"), b"").unwrap();

        let root_str = root.to_str().unwrap();

        // Matching iPhone UDID discovers agent-iphone-iphone/daemon.sock first, never iPad's socket.
        let c_iphone = resolve_agent_iphone_socket_candidates(
            None,
            None,
            Some("00008140-IPHONE"),
            None,
            None,
            Some(root_str),
            None,
            None,
        );
        assert_eq!(
            c_iphone,
            vec![
                iphone_dir.join("daemon.sock"),
                root.join("agent-iphone/daemon.sock"),
            ]
        );
        assert_eq!(
            pick_agent_iphone_socket(&c_iphone),
            Some(iphone_dir.join("daemon.sock"))
        );

        // Matching iPad UDID discovers agent-iphone-ipad/daemon.sock only.
        let c_ipad = resolve_agent_iphone_socket_candidates(
            None,
            None,
            Some("00008101-IPAD"),
            None,
            None,
            Some(root_str),
            None,
            None,
        );
        assert_eq!(
            pick_agent_iphone_socket(&c_ipad),
            Some(ipad_dir.join("daemon.sock"))
        );

        // Unmatched UDID never crosses over to another device's socket.
        let c_other = resolve_agent_iphone_socket_candidates(
            None,
            None,
            Some("00009999-OTHER"),
            None,
            None,
            Some(root_str),
            None,
            None,
        );
        assert_eq!(c_other, vec![root.join("agent-iphone/daemon.sock")]);

        // Path traversal UDID is safely ignored.
        let c_traversal = resolve_agent_iphone_socket_candidates(
            None,
            None,
            Some("../agent-iphone-iphone"),
            None,
            None,
            Some(root_str),
            None,
            None,
        );
        assert_eq!(c_traversal, vec![root.join("agent-iphone/daemon.sock")]);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn usbmuxd_socket_candidates_cover_env_instance_xdg_and_system_paths() {
        let c1 = resolve_usbmuxd_socket_candidates(
            Some("UNIX:/tmp/custom-usbmuxd.sock"),
            Some(Path::new("/run/user/1000/agent-iphone-iphone/daemon.sock")),
            Some("/run/user/1000"),
        );
        assert_eq!(
            c1,
            vec![
                PathBuf::from("/tmp/custom-usbmuxd.sock"),
                PathBuf::from("/run/user/1000/agent-iphone-iphone/usbmuxd.sock"),
                PathBuf::from("/run/user/1000/agent-iphone/usbmuxd.sock"),
                PathBuf::from("/var/run/usbmuxd"),
                PathBuf::from("/run/usbmuxd"),
            ]
        );

        // TCP USBMUXD_SOCKET_ADDRESS is ignored as a filesystem path; duplicates are removed.
        let c2 = resolve_usbmuxd_socket_candidates(
            Some("127.0.0.1:27015"),
            Some(Path::new("/run/user/1000/agent-iphone/daemon.sock")),
            Some("/run/user/1000"),
        );
        assert_eq!(
            c2,
            vec![
                PathBuf::from("/run/user/1000/agent-iphone/usbmuxd.sock"),
                PathBuf::from("/var/run/usbmuxd"),
                PathBuf::from("/run/usbmuxd"),
            ]
        );
    }
}
