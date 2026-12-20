//! Self-hosted physical iOS device farm & legacy protocol bridges (`iosmux farm`):
//! - `usbip`: remote USB-over-IP device listing, bind, attach, detach, and port status
//! - `netmuxd`: remote TCP/Tailscale `usbmuxd` multiplexing command helpers
//! - `uhubctl`: smart USB hub port power cycling for unattended 24/7 physical farms
//! - `pymobiledevice3`: USB/RSD device listing, DDI mounting, recovery/DFU detection, crash pull
//! - `devicectl`: Apple official CoreDevice CLI over macOS host (SSH or local)
//! - `wda`: zero-dependency async HTTP/1.1 WebDriverAgent client (iOS 15-18 legacy fallback)
//! - `idb`: Facebook `idb` CLI bridge (`list-targets`, `ui tap`, `screenshot`)

use std::path::Path;
use std::process::{Output, Stdio};
use std::time::{Duration, Instant};

use iosmux_core::{IosmuxError, Result, base64};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::Command;

const FARM_TIMEOUT: Duration = Duration::from_secs(45);
const WDA_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FarmCommandResult {
    pub tool: String,
    pub action: String,
    pub ok: bool,
    pub stdout: String,
    pub stderr: String,
    pub elapsed_ms: u64,
}

async fn run_local(bin: &str, args: &[String], timeout: Duration) -> Result<FarmCommandResult> {
    let started = Instant::now();
    let child = Command::new(bin)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| IosmuxError::spawn_failed(bin, e))?;
    let out: Output = tokio::time::timeout(timeout, child.wait_with_output())
        .await
        .map_err(|_| IosmuxError::Timeout {
            cmd: format!("{bin} {}", args.join(" ")),
            timeout_secs: timeout.as_secs(),
        })?
        .map_err(IosmuxError::Io)?;
    Ok(FarmCommandResult {
        tool: bin.to_string(),
        action: args.join(" "),
        ok: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).trim().to_string(),
        stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

async fn run_maybe_ssh(
    ssh_host: Option<&str>,
    bin: &str,
    args: &[String],
    timeout: Duration,
) -> Result<FarmCommandResult> {
    if let Some(host) = ssh_host.filter(|s| !s.trim().is_empty()) {
        let mut remote = shell_quote(bin);
        for a in args {
            remote.push(' ');
            remote.push_str(&shell_quote(a));
        }
        let ssh_args = vec![
            "-o".to_string(),
            "BatchMode=yes".to_string(),
            "-o".to_string(),
            "ConnectTimeout=8".to_string(),
            host.to_string(),
            remote,
        ];
        let mut res = run_local("ssh", &ssh_args, timeout).await?;
        res.tool = format!("ssh:{host}:{bin}");
        res.action = args.join(" ");
        Ok(res)
    } else {
        run_local(bin, args, timeout).await
    }
}

fn shell_quote(s: &str) -> String {
    if s.is_empty() {
        return "''".to_string();
    }
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn validate_busid(busid: &str) -> Result<()> {
    if busid.is_empty()
        || busid.len() > 32
        || !busid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
    {
        return Err(IosmuxError::Config(format!(
            "invalid usbip busid `{busid}`"
        )));
    }
    Ok(())
}

// ============================================================================
// 1. USB/IP (remote physical iPhone passthrough across Linux / Proxmox / Pi)
// ============================================================================

pub async fn usbip_list_local() -> Result<FarmCommandResult> {
    run_local("usbip", &["list".into(), "-l".into()], FARM_TIMEOUT).await
}

pub async fn usbip_list_remote(remote_host: &str) -> Result<FarmCommandResult> {
    run_local(
        "usbip",
        &["list".into(), "-r".into(), remote_host.to_string()],
        FARM_TIMEOUT,
    )
    .await
}

pub async fn usbip_ports() -> Result<FarmCommandResult> {
    run_local("usbip", &["port".into()], FARM_TIMEOUT).await
}

pub async fn usbip_bind(busid: &str) -> Result<FarmCommandResult> {
    validate_busid(busid)?;
    run_local(
        "usbip",
        &["bind".into(), "-b".into(), busid.to_string()],
        FARM_TIMEOUT,
    )
    .await
}

pub async fn usbip_attach(remote_host: &str, busid: &str) -> Result<FarmCommandResult> {
    validate_busid(busid)?;
    run_local(
        "usbip",
        &[
            "attach".into(),
            "-r".into(),
            remote_host.to_string(),
            "-b".into(),
            busid.to_string(),
        ],
        FARM_TIMEOUT,
    )
    .await
}

pub async fn usbip_detach(port: u16) -> Result<FarmCommandResult> {
    run_local(
        "usbip",
        &["detach".into(), "-p".into(), port.to_string()],
        FARM_TIMEOUT,
    )
    .await
}

// ============================================================================
// 2. netmuxd (remote TCP / Tailscale usbmuxd bridge)
// ============================================================================

pub fn netmuxd_command(listen_addr: &str, port: u16, disable_unix: bool) -> Vec<String> {
    let mut args = vec![
        "--host".to_string(),
        listen_addr.to_string(),
        "--port".to_string(),
        port.to_string(),
    ];
    if disable_unix {
        args.push("--disable-unix".to_string());
    }
    args
}

pub async fn netmuxd_version() -> Result<FarmCommandResult> {
    run_local("netmuxd", &["--version".into()], FARM_TIMEOUT).await
}

// ============================================================================
// 3. uhubctl (smart USB hub port power-cycle recovery)
// ============================================================================

pub async fn uhubctl_list(ssh_host: Option<&str>) -> Result<FarmCommandResult> {
    run_maybe_ssh(ssh_host, "uhubctl", &[], FARM_TIMEOUT).await
}

pub async fn uhubctl_power_action(
    ssh_host: Option<&str>,
    location: &str,
    port: u8,
    action: &str,
    delay_secs: u8,
) -> Result<FarmCommandResult> {
    if !matches!(action, "cycle" | "off" | "on") {
        return Err(IosmuxError::Config(format!(
            "invalid uhubctl action `{action}` (use cycle|off|on)"
        )));
    }
    validate_busid(location)?;
    let mut args = vec![
        "-l".to_string(),
        location.to_string(),
        "-p".to_string(),
        port.to_string(),
        "-a".to_string(),
        action.to_string(),
    ];
    if action == "cycle" && delay_secs > 0 {
        args.push("-d".to_string());
        args.push(delay_secs.to_string());
    }
    run_maybe_ssh(ssh_host, "uhubctl", &args, FARM_TIMEOUT).await
}

// ============================================================================
// 4. pymobiledevice3 (USB/RSD inventory, DDI mount, recovery/DFU, crash logs)
// ============================================================================

pub async fn pmd3_list_devices(bin: Option<&str>) -> Result<FarmCommandResult> {
    let b = bin.unwrap_or("pymobiledevice3");
    run_local(b, &["usbmux".into(), "list".into()], FARM_TIMEOUT).await
}

pub async fn pmd3_mount_ddi(bin: Option<&str>, udid: Option<&str>) -> Result<FarmCommandResult> {
    let b = bin.unwrap_or("pymobiledevice3");
    let mut args = vec!["mounter".into(), "auto-mount".into()];
    if let Some(u) = udid.filter(|s| !s.trim().is_empty()) {
        args.push("--udid".into());
        args.push(u.to_string());
    }
    run_local(b, &args, FARM_TIMEOUT).await
}

pub async fn pmd3_pull_crashes(
    bin: Option<&str>,
    udid: Option<&str>,
    out_dir: &Path,
) -> Result<FarmCommandResult> {
    let b = bin.unwrap_or("pymobiledevice3");
    std::fs::create_dir_all(out_dir)?;
    let mut args = vec!["crash".into(), "pull".into()];
    if let Some(u) = udid.filter(|s| !s.trim().is_empty()) {
        args.push("--udid".into());
        args.push(u.to_string());
    }
    args.push(out_dir.display().to_string());
    run_local(b, &args, FARM_TIMEOUT).await
}

pub async fn pmd3_detect_recovery(bin: Option<&str>) -> Result<FarmCommandResult> {
    let b = bin.unwrap_or("pymobiledevice3");
    run_local(b, &["irecv".into(), "info".into()], Duration::from_secs(10)).await
}

// ============================================================================
// 5. Apple `xcrun devicectl` (CoreDevice on macOS hosts via SSH or local)
// ============================================================================

pub async fn devicectl_list_devices(mac_ssh_host: Option<&str>) -> Result<FarmCommandResult> {
    run_maybe_ssh(
        mac_ssh_host,
        "xcrun",
        &[
            "devicectl".into(),
            "list".into(),
            "devices".into(),
            "--json-output".into(),
            "-".into(),
        ],
        FARM_TIMEOUT,
    )
    .await
}

pub async fn devicectl_install_app(
    mac_ssh_host: Option<&str>,
    device_id: &str,
    app_path: &str,
) -> Result<FarmCommandResult> {
    run_maybe_ssh(
        mac_ssh_host,
        "xcrun",
        &[
            "devicectl".into(),
            "device".into(),
            "install".into(),
            "app".into(),
            "--device".into(),
            device_id.to_string(),
            app_path.to_string(),
        ],
        Duration::from_secs(120),
    )
    .await
}

pub async fn devicectl_launch_app(
    mac_ssh_host: Option<&str>,
    device_id: &str,
    bundle_id: &str,
) -> Result<FarmCommandResult> {
    run_maybe_ssh(
        mac_ssh_host,
        "xcrun",
        &[
            "devicectl".into(),
            "device".into(),
            "process".into(),
            "launch".into(),
            "--device".into(),
            device_id.to_string(),
            bundle_id.to_string(),
        ],
        FARM_TIMEOUT,
    )
    .await
}

// ============================================================================
// 6. WebDriverAgent (WDA) HTTP/1.1 client (legacy iOS 15-18 fallback, zero deps)
// ============================================================================

#[derive(Debug, Clone)]
pub struct WdaClient {
    pub host: String,
    pub port: u16,
}

impl WdaClient {
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
        }
    }

    pub fn from_endpoint(endpoint: &str) -> Result<Self> {
        let trimmed = endpoint
            .trim()
            .trim_start_matches("http://")
            .trim_start_matches("https://")
            .trim_end_matches('/');
        let (host, port) = if let Some((h, p)) = trimmed.rsplit_once(':') {
            let port = p.parse::<u16>().map_err(|_| {
                IosmuxError::Config(format!("invalid WDA port in endpoint `{endpoint}`"))
            })?;
            (h.to_string(), port)
        } else {
            (trimmed.to_string(), 8100)
        };
        if host.is_empty() {
            return Err(IosmuxError::Config(format!(
                "empty WDA host in endpoint `{endpoint}`"
            )));
        }
        Ok(Self { host, port })
    }

    async fn http_json(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
        let addr = format!("{}:{}", self.host, self.port);
        let mut stream = tokio::time::timeout(WDA_TIMEOUT, TcpStream::connect(&addr))
            .await
            .map_err(|_| IosmuxError::Timeout {
                cmd: format!("wda:{method} {path}"),
                timeout_secs: WDA_TIMEOUT.as_secs(),
            })?
            .map_err(IosmuxError::Io)?;

        let body_bytes = match body {
            Some(v) => serde_json::to_vec(v)?,
            None => Vec::new(),
        };
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body_bytes.len()
        );
        tokio::time::timeout(WDA_TIMEOUT, async {
            stream.write_all(req.as_bytes()).await?;
            if !body_bytes.is_empty() {
                stream.write_all(&body_bytes).await?;
            }
            stream.flush().await
        })
        .await
        .map_err(|_| IosmuxError::Timeout {
            cmd: format!("wda:{method} {path}:write"),
            timeout_secs: WDA_TIMEOUT.as_secs(),
        })?
        .map_err(IosmuxError::Io)?;

        let mut raw = Vec::new();
        tokio::time::timeout(WDA_TIMEOUT, stream.read_to_end(&mut raw))
            .await
            .map_err(|_| IosmuxError::Timeout {
                cmd: format!("wda:{method} {path}:read"),
                timeout_secs: WDA_TIMEOUT.as_secs(),
            })?
            .map_err(IosmuxError::Io)?;

        let (status_code, body_slice) = parse_http_response(&raw)?;
        let val: Value = serde_json::from_slice(body_slice).unwrap_or_else(
            |_| json!({ "raw": String::from_utf8_lossy(body_slice).trim().to_string() }),
        );
        if status_code >= 400 {
            return Err(IosmuxError::CommandFailed {
                cmd: format!("WDA {method} {path}"),
                stderr: format!("HTTP {status_code}: {val}"),
            });
        }
        Ok(val)
    }

    pub async fn status(&self) -> Result<Value> {
        self.http_json("GET", "/status", None).await
    }

    pub async fn ensure_session(&self) -> Result<String> {
        let st = self.status().await?;
        if let Some(sid) = st
            .get("sessionId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            return Ok(sid.to_string());
        }
        let created = self
            .http_json("POST", "/session", Some(&json!({ "capabilities": {} })))
            .await?;
        created
            .get("sessionId")
            .or_else(|| created.get("value").and_then(|v| v.get("sessionId")))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .ok_or_else(|| IosmuxError::Parse {
                context: "wda:session".into(),
                detail: format!("missing sessionId in WDA response: {created}"),
            })
    }

    pub async fn screenshot_png(&self, out_path: &Path) -> Result<usize> {
        let resp = self.http_json("GET", "/screenshot", None).await?;
        let b64 = resp
            .get("value")
            .and_then(Value::as_str)
            .ok_or_else(|| IosmuxError::Parse {
                context: "wda:screenshot".into(),
                detail: "missing base64 PNG in WDA `value`".into(),
            })?;
        let bytes = base64::decode(b64).map_err(|e| IosmuxError::Parse {
            context: "wda:screenshot".into(),
            detail: format!("invalid base64: {e}"),
        })?;
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(out_path, &bytes)?;
        Ok(bytes.len())
    }

    pub async fn tap(&self, x: f32, y: f32) -> Result<Value> {
        let sid = self.ensure_session().await?;
        self.http_json(
            "POST",
            &format!("/session/{sid}/wda/tap/0"),
            Some(&json!({ "x": x, "y": y })),
        )
        .await
    }

    pub async fn home(&self) -> Result<Value> {
        self.http_json("POST", "/wda/homescreen", Some(&json!({})))
            .await
    }

    pub async fn source_json(&self) -> Result<Value> {
        self.http_json("GET", "/source?format=json", None).await
    }
}

fn parse_http_response(raw: &[u8]) -> Result<(u16, &[u8])> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| IosmuxError::Parse {
            context: "wda:http".into(),
            detail: "malformed HTTP response (missing header separator)".into(),
        })?;
    let header_str = String::from_utf8_lossy(&raw[..sep]);
    let status_line = header_str.lines().next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(500);
    Ok((status_code, &raw[sep + 4..]))
}

// ============================================================================
// 7. Facebook `idb` CLI bridge (macOS simulator/device companion fallback)
// ============================================================================

pub async fn idb_list_targets(mac_ssh_host: Option<&str>) -> Result<FarmCommandResult> {
    run_maybe_ssh(
        mac_ssh_host,
        "idb",
        &["list-targets".into(), "--json".into()],
        FARM_TIMEOUT,
    )
    .await
}

pub async fn idb_tap(
    mac_ssh_host: Option<&str>,
    udid: &str,
    x: i32,
    y: i32,
) -> Result<FarmCommandResult> {
    run_maybe_ssh(
        mac_ssh_host,
        "idb",
        &[
            "ui".into(),
            "tap".into(),
            "--udid".into(),
            udid.to_string(),
            x.to_string(),
            y.to_string(),
        ],
        FARM_TIMEOUT,
    )
    .await
}

// ============================================================================
// 8. `go-ios` (`danielpaulus/go-ios`) cross-platform Go iOS bridge
// ============================================================================

pub async fn go_ios_list(bin: Option<&str>) -> Result<FarmCommandResult> {
    let prog = bin.filter(|s| !s.trim().is_empty()).unwrap_or("ios");
    run_local(prog, &["list".into()], FARM_TIMEOUT).await
}

pub async fn go_ios_launch(
    bin: Option<&str>,
    udid: Option<&str>,
    bundle_id: &str,
) -> Result<FarmCommandResult> {
    let prog = bin.filter(|s| !s.trim().is_empty()).unwrap_or("ios");
    let mut args = vec!["launch".to_string(), bundle_id.to_string()];
    if let Some(u) = udid.filter(|s| !s.trim().is_empty()) {
        args.push("--udid".into());
        args.push(u.to_string());
    }
    run_local(prog, &args, FARM_TIMEOUT).await
}

pub async fn go_ios_set_location(
    bin: Option<&str>,
    udid: Option<&str>,
    lat: f64,
    lon: f64,
) -> Result<FarmCommandResult> {
    let prog = bin.filter(|s| !s.trim().is_empty()).unwrap_or("ios");
    let mut args = vec![
        "setlocation".to_string(),
        format!("--lat={lat}"),
        format!("--lon={lon}"),
    ];
    if let Some(u) = udid.filter(|s| !s.trim().is_empty()) {
        args.push("--udid".into());
        args.push(u.to_string());
    }
    run_local(prog, &args, FARM_TIMEOUT).await
}

pub fn go_ios_tunnel_command(bin: Option<&str>) -> Vec<String> {
    let prog = bin.filter(|s| !s.trim().is_empty()).unwrap_or("ios");
    vec![prog.to_string(), "tunnel".into(), "start".into()]
}

// ============================================================================
// 9. `maestro-runner` (`devicelab-dev/maestro-runner`) OSS Maestro runner
// ============================================================================

pub async fn maestro_runner_exec(
    bin: Option<&str>,
    flow_path: &str,
    udid: Option<&str>,
    platform: Option<&str>,
) -> Result<FarmCommandResult> {
    maestro_runner_exec_on(None, bin, flow_path, udid, platform).await
}

pub async fn maestro_runner_exec_on(
    ssh_host: Option<&str>,
    bin: Option<&str>,
    flow_path: &str,
    udid: Option<&str>,
    platform: Option<&str>,
) -> Result<FarmCommandResult> {
    let prog = bin
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("maestro-runner");
    let args = maestro_runner_args(flow_path, udid, platform);
    run_maybe_ssh(ssh_host, prog, &args, Duration::from_secs(300)).await
}

pub fn maestro_runner_args(
    flow_path: &str,
    udid: Option<&str>,
    platform: Option<&str>,
) -> Vec<String> {
    // `maestro-runner` (urfave/cli) requires global flags (`--platform`, `--device`) BEFORE `test`.
    let mut args = Vec::new();
    if let Some(p) = platform.filter(|s| !s.trim().is_empty()) {
        args.push("--platform".into());
        args.push(p.to_string());
    }
    if let Some(u) = udid.filter(|s| !s.trim().is_empty()) {
        args.push("--device".into());
        args.push(u.to_string());
    }
    args.push("test".to_string());
    args.push(flow_path.to_string());
    args
}

// ============================================================================
// 10. `Reloc` (`Reukix/Reloc`) on-device iOS virtual GPS URL-scheme helper
// ============================================================================

/// Build a `reloc://` deep-link URL for the on-device Reloc iOS app (`start` / `stop` / `route` / `favorite`).
pub fn reloc_url_scheme(action: &str, lat: Option<f64>, lon: Option<f64>) -> String {
    match action.trim().to_ascii_lowercase().as_str() {
        "stop" => "reloc://stop".to_string(),
        "route" => "reloc://route".to_string(),
        "favorite" => "reloc://favorite".to_string(),
        _ => match (lat, lon) {
            (Some(la), Some(lo)) => format!("reloc://start?lat={la}&lon={lo}"),
            _ => "reloc://start".to_string(),
        },
    }
}

/// Legacy compatibility helper returning the `reloc://` deep-link invocation summary.
pub fn reloc_set_location_command(lat: f64, lon: f64, udid: Option<&str>) -> Vec<String> {
    let url = reloc_url_scheme("start", Some(lat), Some(lon));
    match udid.filter(|s| !s.trim().is_empty()) {
        Some(u) => vec!["open_url".into(), "--udid".into(), u.to_string(), url],
        None => vec!["open_url".into(), url],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn parses_wda_endpoint_and_netmuxd_args() {
        let c1 = WdaClient::from_endpoint("http://127.0.0.1:8100/").unwrap();
        assert_eq!(c1.host, "127.0.0.1");
        assert_eq!(c1.port, 8100);
        let c2 = WdaClient::from_endpoint("100.64.0.42").unwrap();
        assert_eq!(c2.port, 8100);

        let args = netmuxd_command("0.0.0.0", 27015, true);
        assert_eq!(
            args,
            vec!["--host", "0.0.0.0", "--port", "27015", "--disable-unix"]
        );

        assert_eq!(go_ios_tunnel_command(None), vec!["ios", "tunnel", "start"]);
        assert_eq!(
            maestro_runner_args("./flows/smoke.yaml", Some("UDID-9"), Some("ios")),
            vec![
                "--platform",
                "ios",
                "--device",
                "UDID-9",
                "test",
                "./flows/smoke.yaml"
            ]
        );
        assert_eq!(
            reloc_url_scheme("start", Some(37.5665), Some(126.978)),
            "reloc://start?lat=37.5665&lon=126.978"
        );
        assert_eq!(reloc_url_scheme("stop", None, None), "reloc://stop");
        assert_eq!(
            reloc_set_location_command(37.5665, 126.978, Some("UDID-9")),
            vec![
                "open_url",
                "--udid",
                "UDID-9",
                "reloc://start?lat=37.5665&lon=126.978"
            ]
        );
    }

    #[tokio::test]
    async fn wda_client_round_trips_status_tap_and_screenshot() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let png_b64 = base64::encode(b"\x89PNG\r\n\x1a\nDEMO");

        let srv_b64 = png_b64.clone();
        let server = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut req_bytes = Vec::new();
                let mut buf = [0u8; 2048];
                let mut header_end = None;
                let mut content_len = 0usize;
                loop {
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    req_bytes.extend_from_slice(&buf[..n]);
                    if header_end.is_none()
                        && let Some(pos) = req_bytes.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos);
                        if let Ok(head) = std::str::from_utf8(&req_bytes[..pos]) {
                            for line in head.lines().skip(1) {
                                if let Some((k, v)) = line.split_once(':')
                                    && k.trim().eq_ignore_ascii_case("content-length")
                                {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                    }
                    if let Some(pos) = header_end
                        && req_bytes.len() >= pos + 4 + content_len
                    {
                        break;
                    }
                }
                let req = String::from_utf8_lossy(&req_bytes);
                let body = if req.starts_with("GET /status") {
                    r#"{"sessionId":"sess-1","value":{"ready":true}}"#.to_string()
                } else if req.starts_with("GET /screenshot") {
                    format!(r#"{{"value":"{srv_b64}"}}"#)
                } else {
                    r#"{"value":null}"#.to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        let client = WdaClient::new("127.0.0.1", port);
        let st = client.status().await.unwrap();
        assert_eq!(st["sessionId"], "sess-1");

        let tap = client.tap(120.0, 240.0).await.unwrap();
        assert!(tap.get("value").is_some());

        let out_png =
            std::env::temp_dir().join(format!("iosmux-wda-test-{}.png", std::process::id()));
        let written = client.screenshot_png(&out_png).await.unwrap();
        assert_eq!(written, 12);
        let _ = std::fs::remove_file(&out_png);
        server.abort();
    }
}
