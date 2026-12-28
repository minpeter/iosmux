//! Persistent `agent-iphone` daemon socket discovery and JSON-RPC 2.0 transport.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use iosmux_core::{DeviceConfig, IosmuxError, Result};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

/// Upper bound (16 MiB) on a single JSON-RPC 2.0 response line from `agent-iphone daemon`
/// so runaway/malformed output cannot OOM the server.
pub(crate) const MAX_RPC_LINE_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum mismatched stale JSON-RPC reply lines drained before failing with an ID mismatch error.
const MAX_STALE_RPC_REPLIES: usize = 8;

/// Platform `sockaddr_un.sun_path` byte limit excluding the trailing NUL byte
/// (`104` bytes on macOS, `108` bytes on Linux).
#[cfg(target_os = "macos")]
pub(crate) const MAX_UNIX_SOCKET_PATH_BYTES: usize = 103;
#[cfg(not(target_os = "macos"))]
pub(crate) const MAX_UNIX_SOCKET_PATH_BYTES: usize = 107;

/// Validate that a Unix domain socket path fits within the platform `SUN_LEN` limit.
#[cfg(unix)]
pub(crate) fn validate_unix_socket_path_len(path: &Path) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let byte_len = path.as_os_str().as_bytes().len();
    if byte_len == 0 || byte_len > MAX_UNIX_SOCKET_PATH_BYTES {
        return Err(IosmuxError::Config(format!(
            "Unix domain socket path length ({byte_len} bytes) exceeds platform SUN_LEN limit ({MAX_UNIX_SOCKET_PATH_BYTES} bytes): {}",
            path.display()
        )));
    }
    Ok(())
}

/// Explicit `usbmuxd` endpoint parsed from `USBMUXD_SOCKET_ADDRESS` or local defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UsbmuxdEndpoint {
    Unix(PathBuf),
    Tcp(String),
}

fn parse_tcp_usbmuxd_addr(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed
        .strip_prefix("TCP:")
        .or_else(|| trimmed.strip_prefix("tcp:"))
    {
        let addr = rest.trim();
        if !addr.is_empty() && addr.contains(':') {
            return Some(addr.to_string());
        }
        return None;
    }
    // Bare `host:port` (e.g. `127.0.0.1:27015`, `[::1]:27015`, `mac-mini.local:27015`)
    if !trimmed.starts_with('/')
        && !trimmed.starts_with("UNIX:")
        && !trimmed.starts_with("unix:")
        && let Some((host, port)) = trimmed.rsplit_once(':')
        && !host.is_empty()
        && port.parse::<u16>().is_ok()
    {
        return Some(trimmed.to_string());
    }
    None
}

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

/// Resolve explicit `usbmuxd` endpoints from `USBMUXD_SOCKET_ADDRESS` or local Unix defaults.
///
/// When `USBMUXD_SOCKET_ADDRESS` specifies a TCP endpoint (`TCP:host:port` or `host:port`),
/// it returns ONLY that TCP endpoint and NEVER silently falls back to local `/var/run/usbmuxd`.
/// Malformed non-empty `USBMUXD_SOCKET_ADDRESS` values return an explicit `IosmuxError::Config`.
pub(crate) fn resolve_usbmuxd_endpoints(
    env_usbmuxd_addr: Option<&str>,
    daemon_socket: Option<&Path>,
    xdg_runtime_dir: Option<&str>,
) -> Result<Vec<UsbmuxdEndpoint>> {
    if let Some(raw) = env_usbmuxd_addr.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(tcp_addr) = parse_tcp_usbmuxd_addr(raw) {
            return Ok(vec![UsbmuxdEndpoint::Tcp(tcp_addr)]);
        }
        if raw.starts_with("TCP:") || raw.starts_with("tcp:") {
            return Err(IosmuxError::Config(format!(
                "invalid TCP USBMUXD_SOCKET_ADDRESS `{raw}` (expected `TCP:host:port`)"
            )));
        }
        let unix_path = if let Some(stripped) = raw
            .strip_prefix("UNIX:")
            .or_else(|| raw.strip_prefix("unix:"))
        {
            let p = stripped.trim();
            if p.is_empty() {
                return Err(IosmuxError::Config(format!(
                    "invalid UNIX USBMUXD_SOCKET_ADDRESS `{raw}` (empty path)"
                )));
            }
            PathBuf::from(p)
        } else if raw.starts_with('/') {
            PathBuf::from(raw)
        } else {
            return Err(IosmuxError::Config(format!(
                "unrecognized USBMUXD_SOCKET_ADDRESS `{raw}` (expected `UNIX:/path`, `/path`, `TCP:host:port`, or `host:port`)"
            )));
        };

        let mut endpoints = vec![UsbmuxdEndpoint::Unix(unix_path)];
        let mut push_unix = |p: PathBuf| {
            let ep = UsbmuxdEndpoint::Unix(p);
            if !endpoints.contains(&ep) {
                endpoints.push(ep);
            }
        };
        if let Some(parent) = daemon_socket.and_then(Path::parent)
            && !parent.as_os_str().is_empty()
        {
            push_unix(parent.join("usbmuxd.sock"));
        }
        if let Some(xdg_runtime) = xdg_runtime_dir.map(str::trim).filter(|s| !s.is_empty()) {
            push_unix(PathBuf::from(xdg_runtime).join("agent-iphone/usbmuxd.sock"));
        }
        push_unix(PathBuf::from("/var/run/usbmuxd"));
        push_unix(PathBuf::from("/run/usbmuxd"));
        return Ok(endpoints);
    }

    let mut endpoints = Vec::with_capacity(4);
    let mut push_unix = |p: PathBuf| {
        let ep = UsbmuxdEndpoint::Unix(p);
        if !endpoints.contains(&ep) {
            endpoints.push(ep);
        }
    };
    if let Some(parent) = daemon_socket.and_then(Path::parent)
        && !parent.as_os_str().is_empty()
    {
        push_unix(parent.join("usbmuxd.sock"));
    }
    if let Some(xdg_runtime) = xdg_runtime_dir.map(str::trim).filter(|s| !s.is_empty()) {
        push_unix(PathBuf::from(xdg_runtime).join("agent-iphone/usbmuxd.sock"));
    }
    push_unix(PathBuf::from("/var/run/usbmuxd"));
    push_unix(PathBuf::from("/run/usbmuxd"));
    Ok(endpoints)
}

/// Resolve candidate local `usbmuxd` Unix domain socket paths in priority order.
/// Returns an empty list if `USBMUXD_SOCKET_ADDRESS` specifies a remote TCP endpoint or is invalid
/// so callers never silently probe the wrong host's local `/var/run/usbmuxd`.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn resolve_usbmuxd_socket_candidates(
    env_usbmuxd_addr: Option<&str>,
    daemon_socket: Option<&Path>,
    xdg_runtime_dir: Option<&str>,
) -> Vec<PathBuf> {
    let Ok(endpoints) = resolve_usbmuxd_endpoints(env_usbmuxd_addr, daemon_socket, xdg_runtime_dir)
    else {
        return Vec::new();
    };
    endpoints
        .into_iter()
        .filter_map(|ep| match ep {
            UsbmuxdEndpoint::Unix(p) => Some(p),
            UsbmuxdEndpoint::Tcp(_) => None,
        })
        .collect()
}

/// Probe for an active `usbmuxd` endpoint (TCP when `USBMUXD_SOCKET_ADDRESS` targets TCP,
/// otherwise local Unix domain socket).
pub(crate) async fn probe_usbmuxd_endpoint(
    daemon_socket: Option<&Path>,
) -> Result<Option<UsbmuxdEndpoint>> {
    let env_addr = std::env::var("USBMUXD_SOCKET_ADDRESS").ok();
    let xdg_runtime = std::env::var("XDG_RUNTIME_DIR").ok();
    let endpoints =
        resolve_usbmuxd_endpoints(env_addr.as_deref(), daemon_socket, xdg_runtime.as_deref())?;
    for ep in endpoints {
        match &ep {
            UsbmuxdEndpoint::Unix(path) => {
                if tokio::fs::try_exists(path).await.unwrap_or(false) {
                    return Ok(Some(ep));
                }
            }
            UsbmuxdEndpoint::Tcp(addr) => {
                if tokio::time::timeout(
                    Duration::from_secs(1),
                    tokio::net::TcpStream::connect(addr),
                )
                .await
                .is_ok_and(|res| res.is_ok())
                {
                    return Ok(Some(ep));
                }
            }
        }
    }
    Ok(None)
}

/// Probe for an active `usbmuxd` endpoint and return its displayable path (or `tcp://host:port`).
pub(crate) async fn probe_usbmuxd_socket(daemon_socket: Option<&Path>) -> Option<PathBuf> {
    match probe_usbmuxd_endpoint(daemon_socket).await {
        Ok(Some(UsbmuxdEndpoint::Unix(path))) => Some(path),
        Ok(Some(UsbmuxdEndpoint::Tcp(addr))) => Some(PathBuf::from(format!("tcp://{addr}"))),
        Ok(None) | Err(_) => None,
    }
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

    if let Err(err) = validate_unix_socket_path_len(sock_path) {
        return DaemonCallOutcome::Response(Err(err));
    }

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
        let mut skipped_ids: Vec<String> = Vec::new();
        for _ in 0..=MAX_STALE_RPC_REPLIES {
            let mut resp_line = String::new();
            let n = (&mut reader)
                .take(MAX_RPC_LINE_BYTES + 1)
                .read_line(&mut resp_line)
                .await?;
            if n == 0 {
                if !skipped_ids.is_empty() {
                    return Ok(Err(IosmuxError::Parse {
                        context: format!("agent-iphone daemon:{method}"),
                        detail: format!(
                            "JSON-RPC response id mismatch: expected id={req_id}, only saw stale ids [{}]",
                            skipped_ids.join(", ")
                        ),
                    }));
                }
                return Ok(Err(IosmuxError::CommandFailed {
                    cmd: format!("agent-iphone daemon:{method}"),
                    stderr: "daemon closed IPC socket before responding".into(),
                }));
            }
            if (resp_line.len() as u64) > MAX_RPC_LINE_BYTES {
                return Ok(Err(IosmuxError::Parse {
                    context: format!("agent-iphone daemon:{method}"),
                    detail: format!(
                        "JSON-RPC response line exceeded {MAX_RPC_LINE_BYTES} byte limit"
                    ),
                }));
            }
            let val: Value = match serde_json::from_str(resp_line.trim()) {
                Ok(v) => v,
                Err(e) => {
                    return Ok(Err(IosmuxError::Parse {
                        context: format!("agent-iphone daemon:{method}"),
                        detail: format!("malformed JSON-RPC response: {e}"),
                    }));
                }
            };
            if val.get("id").and_then(Value::as_u64) == Some(req_id) {
                return Ok(Ok(val));
            }
            let got = val
                .get("id")
                .map(ToString::to_string)
                .unwrap_or_else(|| "missing".into());
            skipped_ids.push(got);
        }
        Ok(Err(IosmuxError::Parse {
            context: format!("agent-iphone daemon:{method}"),
            detail: format!(
                "JSON-RPC response id mismatch: expected id={req_id} after draining {} stale replies [{}]",
                skipped_ids.len(),
                skipped_ids.join(", ")
            ),
        }))
    })
    .await;

    match io_res {
        Err(_) => DaemonCallOutcome::Response(Err(IosmuxError::Timeout {
            cmd: format!("agent-iphone daemon:{method}"),
            timeout_secs: timeout.as_secs().max(1),
        })),
        Ok(Err(e)) => DaemonCallOutcome::Response(Err(IosmuxError::Io(e))),
        Ok(Ok(Err(err))) => DaemonCallOutcome::Response(Err(err)),
        Ok(Ok(Ok(val))) => {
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

        // TCP USBMUXD_SOCKET_ADDRESS MUST NOT silently fall back to local /var/run/usbmuxd!
        let c2 = resolve_usbmuxd_socket_candidates(
            Some("127.0.0.1:27015"),
            Some(Path::new("/run/user/1000/agent-iphone/daemon.sock")),
            Some("/run/user/1000"),
        );
        assert!(
            c2.is_empty(),
            "TCP USBMUXD_SOCKET_ADDRESS must not fall back to local Unix paths: {c2:?}"
        );

        let ep_tcp = resolve_usbmuxd_endpoints(
            Some("127.0.0.1:27015"),
            Some(Path::new("/run/user/1000/agent-iphone/daemon.sock")),
            Some("/run/user/1000"),
        )
        .unwrap();
        assert_eq!(ep_tcp, vec![UsbmuxdEndpoint::Tcp("127.0.0.1:27015".into())]);

        let ep_tcp_prefixed = resolve_usbmuxd_endpoints(
            Some("TCP:10.0.0.42:27015"),
            Some(Path::new("/run/user/1000/agent-iphone/daemon.sock")),
            Some("/run/user/1000"),
        )
        .unwrap();
        assert_eq!(
            ep_tcp_prefixed,
            vec![UsbmuxdEndpoint::Tcp("10.0.0.42:27015".into())]
        );

        let ep_bad = resolve_usbmuxd_endpoints(Some("not-a-valid-endpoint"), None, None);
        assert!(matches!(ep_bad, Err(IosmuxError::Config(_))));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn call_daemon_rpc_drains_stale_ids_rejects_mismatch_and_validates_sun_len() {
        use tokio::net::UnixListener;

        // 1. Overlong Unix socket path rejected before connect with Config error.
        let overlong = PathBuf::from(format!("/tmp/{}.sock", "a".repeat(120)));
        match call_daemon_rpc(&overlong, "ping", &json!({}), Duration::from_secs(1)).await {
            DaemonCallOutcome::Response(Err(IosmuxError::Config(msg))) => {
                assert!(msg.contains("SUN_LEN"), "unexpected msg: {msg}");
            }
            other => panic!(
                "expected SUN_LEN Config error, got {:?}",
                std::mem::discriminant(&other)
            ),
        }

        // 2. Stale reply with wrong id followed by matching reply succeeds.
        let dir = PathBuf::from("/tmp").join(format!("im-uds-id-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("daemon.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let server = tokio::spawn(async move {
            // Connection 1: stale reply then real reply.
            let (stream, _) = listener.accept().await.unwrap();
            let (read_half, mut write_half) = stream.into_split();
            let mut reader = BufReader::new(read_half);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            let req: Value = serde_json::from_str(line.trim()).unwrap();
            let id = req["id"].as_u64().unwrap();
            let stale = json!({"jsonrpc": "2.0", "id": id + 9999, "result": {"stale": true}});
            let real = json!({"jsonrpc": "2.0", "id": id, "result": {"fresh": true}});
            let payload = format!("{stale}\n{real}\n");
            write_half.write_all(payload.as_bytes()).await.unwrap();
            write_half.flush().await.unwrap();

            // Connection 2: only mismatched id then EOF -> must error.
            let (stream2, _) = listener.accept().await.unwrap();
            let (read_half2, mut write_half2) = stream2.into_split();
            let mut reader2 = BufReader::new(read_half2);
            let mut line2 = String::new();
            reader2.read_line(&mut line2).await.unwrap();
            let wrong = json!({"jsonrpc": "2.0", "id": 0, "result": {"wrong": true}});
            write_half2
                .write_all(format!("{wrong}\n").as_bytes())
                .await
                .unwrap();
            write_half2.flush().await.unwrap();
        });

        match call_daemon_rpc(&sock, "ping", &json!({}), Duration::from_secs(2)).await {
            DaemonCallOutcome::Response(Ok(v)) => assert_eq!(v["fresh"], true),
            other => panic!(
                "expected Ok fresh response, got {:?}",
                std::mem::discriminant(&other)
            ),
        }

        match call_daemon_rpc(&sock, "ping", &json!({}), Duration::from_secs(2)).await {
            DaemonCallOutcome::Response(Err(IosmuxError::Parse { detail, .. })) => {
                assert!(detail.contains("mismatch"), "unexpected detail: {detail}");
            }
            other => panic!(
                "expected Parse id mismatch error, got {:?}",
                std::mem::discriminant(&other)
            ),
        }

        server.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
