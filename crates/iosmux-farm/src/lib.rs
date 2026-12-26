//! Self-hosted physical iOS device farm & legacy protocol bridges (`iosmux farm`):
//! - `usbip`: remote USB-over-IP device listing, bind, attach, detach, and port status
//! - `netmuxd`: remote TCP/Tailscale `usbmuxd` multiplexing command helpers
//! - `uhubctl`: smart USB hub port power cycling for unattended 24/7 physical farms
//! - `pymobiledevice3` (`v11.83.2+`): USB/RSD device listing, DDI mounting (`--replace`),
//!   federated `tunneld --upstream` (circuit-breaker + CSRF/Origin hardening),
//!   rootless `--remotepairing-host` (VPN/Tailscale), on-device `screen-capture record`
//!   (+ `dtscreencaptured` orphan cleanup), thermal/StandBy probes, and `webinspector cdp`
//! - `devicectl`: Apple official CoreDevice CLI over macOS host (SSH or local)
//! - `wda`: zero-dependency async HTTP/1.1 WebDriverAgent client (iOS 15-18 legacy fallback)
//! - `idb`: Facebook `idb` CLI bridge (`list-targets`, `ui tap`, `screenshot`)
//! - `go-ios`: cross-platform Go iOS bridge (`list`, `launch`, `setlocation`, `tunnel`)
//! - `maestro-runner`: OSS Maestro runner with `--launch-env NAME=value` support
//! - Virtual GPS: DVT/CoreDevice simulation (`agent-iphone env-sim location`, `go-ios setlocation`,
//!   `pymobiledevice3 developer dvt simulate-location`), `GeoPort` (`geoport://`, active iOS 16–27+
//!   successor), and legacy `Reloc` (`reloc://`, **discontinued & incompatible with iOS 27.4 beta**)

use std::path::Path;
use std::process::{Output, Stdio};
use std::time::{Duration, Instant};

use iosmux_core::{IosmuxError, Result, base64, shell_escape, validate_ssh_host};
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
    if let Some(raw_host) = ssh_host.filter(|s| !s.trim().is_empty()) {
        let host = validate_ssh_host(raw_host)?;
        let mut remote = shell_escape(bin);
        for a in args {
            remote.push(' ');
            remote.push_str(&shell_escape(a));
        }
        let control_dir = iosmux_core::ensure_ssh_control_dir();
        let ssh_args = iosmux_core::build_ssh_multiplex_args(
            &control_dir,
            host,
            &remote,
            iosmux_core::DEFAULT_SSH_CONNECT_TIMEOUT_SECS,
        );
        let mut res = run_local("ssh", &ssh_args, timeout).await?;
        res.tool = format!("ssh:{host}:{bin}");
        res.action = args.join(" ");
        Ok(res)
    } else {
        run_local(bin, args, timeout).await
    }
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

/// Format an argv slice into a POSIX shell-safe command string by quoting every token.
pub fn format_shell_command(argv: &[String]) -> String {
    argv.iter()
        .map(|arg| shell_escape(arg))
        .collect::<Vec<_>>()
        .join(" ")
}

fn validate_no_control_chars(label: &str, value: &str) -> Result<()> {
    if value
        .bytes()
        .any(|b| b == 0 || b == b'\n' || b == b'\r' || b < 0x20 || b == 0x7f)
    {
        return Err(IosmuxError::Config(format!(
            "{label} contains control characters"
        )));
    }
    Ok(())
}

fn validate_udid(udid: &str) -> Result<&str> {
    let trimmed = udid.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.starts_with('-')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(IosmuxError::Config(format!(
            "invalid iOS device UDID `{udid}`"
        )));
    }
    Ok(trimmed)
}

fn validate_host_addr<'a>(label: &str, host: &'a str) -> Result<&'a str> {
    let trimmed = host.trim();
    if trimmed.is_empty()
        || trimmed.len() > 253
        || trimmed.starts_with('-')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
    {
        return Err(IosmuxError::Config(format!("invalid {label} `{host}`")));
    }
    Ok(trimmed)
}

fn validate_host_port<'a>(label: &str, host_port: &'a str) -> Result<&'a str> {
    let trimmed = host_port.trim();
    if trimmed.is_empty() || trimmed.len() > 260 || trimmed.starts_with('-') {
        return Err(IosmuxError::Config(format!(
            "invalid {label} `{host_port}`"
        )));
    }
    validate_no_control_chars(label, trimmed)?;
    if trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(IosmuxError::Config(format!(
            "{label} must not contain whitespace: `{host_port}`"
        )));
    }

    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((ipv6, suffix)) = rest.split_once(']') else {
            return Err(IosmuxError::Config(format!(
                "invalid bracketed IPv6 {label} `{host_port}`"
            )));
        };
        if ipv6.is_empty() || !ipv6.bytes().all(|b| b.is_ascii_hexdigit() || b == b':') {
            return Err(IosmuxError::Config(format!(
                "invalid IPv6 address in {label} `{host_port}`"
            )));
        }
        if !suffix.is_empty() {
            let Some(port_str) = suffix.strip_prefix(':') else {
                return Err(IosmuxError::Config(format!(
                    "invalid port suffix in {label} `{host_port}`"
                )));
            };
            let port: u16 = port_str.parse().map_err(|_| {
                IosmuxError::Config(format!("invalid port in {label} `{host_port}`"))
            })?;
            if port == 0 {
                return Err(IosmuxError::Config(format!(
                    "port must be > 0 in {label} `{host_port}`"
                )));
            }
        }
        return Ok(trimmed);
    }

    let colon_count = trimmed.bytes().filter(|&b| b == b':').count();
    if colon_count == 1 {
        let (host, port_str) = trimmed.split_once(':').unwrap_or(("", ""));
        if host.is_empty()
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        {
            return Err(IosmuxError::Config(format!(
                "invalid host in {label} `{host_port}`"
            )));
        }
        let port: u16 = port_str
            .parse()
            .map_err(|_| IosmuxError::Config(format!("invalid port in {label} `{host_port}`")))?;
        if port == 0 {
            return Err(IosmuxError::Config(format!(
                "port must be > 0 in {label} `{host_port}`"
            )));
        }
        Ok(trimmed)
    } else if colon_count > 1 {
        // Bare IPv6 address without port.
        if !trimmed
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return Err(IosmuxError::Config(format!(
                "invalid IPv6 {label} `{host_port}`"
            )));
        }
        Ok(trimmed)
    } else {
        if !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        {
            return Err(IosmuxError::Config(format!(
                "invalid host in {label} `{host_port}`"
            )));
        }
        Ok(trimmed)
    }
}

fn validate_upstream_spec(upstream: &str) -> Result<&str> {
    let trimmed = upstream.trim();
    if trimmed.is_empty() || trimmed.len() > 512 || trimmed.starts_with('-') {
        return Err(IosmuxError::Config(format!(
            "invalid tunneld upstream `{upstream}`"
        )));
    }
    validate_no_control_chars("tunneld upstream", trimmed)?;
    if trimmed.bytes().any(|b| {
        b.is_ascii_whitespace()
            || matches!(
                b,
                b';' | b'&' | b'|' | b'$' | b'`' | b'(' | b')' | b'<' | b'>' | b'"' | b'\'' | b'\\'
            )
    }) {
        return Err(IosmuxError::Config(format!(
            "tunneld upstream contains unsafe characters: `{upstream}`"
        )));
    }
    let without_scheme = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .unwrap_or(trimmed);
    let authority = without_scheme.split('/').next().unwrap_or("");
    validate_host_port("tunneld upstream", authority)?;
    Ok(trimmed)
}

fn validate_output_path<'a>(label: &str, path: &'a str) -> Result<&'a str> {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return Err(IosmuxError::Config(format!("invalid {label} `{path}`")));
    }
    validate_no_control_chars(label, trimmed)?;
    Ok(trimmed)
}

fn validate_codec(codec: &str) -> Result<&str> {
    let trimmed = codec.trim();
    if trimmed.is_empty()
        || trimmed.len() > 32
        || trimmed.starts_with('-')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(IosmuxError::Config(format!(
            "invalid screen-capture codec `{codec}`"
        )));
    }
    Ok(trimmed)
}

fn validate_lat_lon(lat: f64, lon: f64) -> Result<()> {
    if !lat.is_finite() || !(-90.0..=90.0).contains(&lat) {
        return Err(IosmuxError::Config(format!(
            "invalid latitude `{lat}` (must be finite within -90.0..=90.0)"
        )));
    }
    if !lon.is_finite() || !(-180.0..=180.0).contains(&lon) {
        return Err(IosmuxError::Config(format!(
            "invalid longitude `{lon}` (must be finite within -180.0..=180.0)"
        )));
    }
    Ok(())
}

fn validate_env_pair(name: &str, value: &str) -> Result<()> {
    if name.is_empty() || name.len() > 128 {
        return Err(IosmuxError::Config(format!(
            "invalid launch-env variable name `{name}`"
        )));
    }
    let mut bytes = name.bytes();
    let first = bytes.next().unwrap_or(0);
    if !(first.is_ascii_alphabetic() || first == b'_')
        || !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(IosmuxError::Config(format!(
            "invalid launch-env variable name `{name}` (must match [A-Za-z_][A-Za-z0-9_]*)"
        )));
    }
    validate_no_control_chars("launch-env value", value)?;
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
// 4. pymobiledevice3 v11.83.2+ (USB/RSD inventory, federated tunneld, DDI mount,
//    remotepairing-host, screen-capture, thermal/StandBy, webinspector CDP)
// ============================================================================

/// Minimum recommended `pymobiledevice3` version providing:
/// - **GHSA-37x3-57cr-78rg** CDP WebSocket origin/DNS-rebinding hardening (`v11.77.4+`)
/// - `tunneld --upstream` dead-host circuit-breaker + CSRF/Origin hardening (`v11.83.2+`)
/// - `mounter auto-mount --replace` for Xcode 27.3 (`27C47`) & multi-platform DDIs (`v11.79.0+`/`v11.83.0+`)
/// - On-device `developer core-device screen-capture record` MP4 capture (`v11.79.0+`)
/// - `developer core-device monitor-standby-state` (`v11.74.0+`) & thermal recipes (`v11.80.0+`)
pub const PMD3_RECOMMENDED_MIN_VERSION: &str = "11.83.2";

/// Thermal & StandBy health-probe commands for `pymobiledevice3 v11.74.0`–`v11.80.0+`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pmd3ThermalStandbyCommands {
    /// Single-shot IORegistry battery snapshot (`Temperature` is reported in hundredths of °C,
    /// e.g. `3519` = `35.19 °C`; `v11.80.0` device-operator hot-device recipe).
    pub battery_temperature: Vec<String>,
    /// Continuous 1 Hz JSON-line stream of battery `Temperature`, `InstantAmperage`, `Voltage`,
    /// `IsCharging`, and `CurrentCapacity`.
    pub battery_monitor: Vec<String>,
    /// CoreDevice StandBy & lock-screen state JSON-line stream (`v11.74.0+`).
    pub monitor_standby_state: Vec<String>,
}

pub async fn pmd3_list_devices(bin: Option<&str>) -> Result<FarmCommandResult> {
    let b = bin.unwrap_or("pymobiledevice3");
    run_local(b, &["usbmux".into(), "list".into()], FARM_TIMEOUT).await
}

pub async fn pmd3_mount_ddi(bin: Option<&str>, udid: Option<&str>) -> Result<FarmCommandResult> {
    pmd3_mount_ddi_replace(bin, udid, false).await
}

/// Execute `pymobiledevice3 mounter auto-mount` with optional `--replace` for upgrading already-mounted
/// DeveloperDiskImages to Xcode 27.3 (`27C47`) and multi-platform DDIs.
pub async fn pmd3_mount_ddi_replace(
    bin: Option<&str>,
    udid: Option<&str>,
    replace: bool,
) -> Result<FarmCommandResult> {
    let b = bin
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("pymobiledevice3");
    let full = pmd3_mount_ddi_with_options(udid, replace)?;
    run_local(b, &full[1..], FARM_TIMEOUT).await
}

/// Build `pymobiledevice3 remote tunneld --host <host> --port <port> [--upstream <u1> ...]`.
///
/// Leverages `pymobiledevice3 v11.83.2` multi-host federation with the dead-host circuit-breaker
/// (skips unresponsive upstreams after 2 failures and auto-recovers once healthy) and CSRF/Origin
/// hardening on `tunneld`.
pub fn pmd3_tunneld_federated_command(
    host: &str,
    port: u16,
    upstreams: &[String],
) -> Result<Vec<String>> {
    let host = validate_host_addr("tunneld host", host)?;
    if port == 0 {
        return Err(IosmuxError::Config("tunneld port must be > 0".to_string()));
    }
    let mut cmd = vec![
        "pymobiledevice3".to_string(),
        "remote".to_string(),
        "tunneld".to_string(),
        "--host".to_string(),
        host.to_string(),
        "--port".to_string(),
        port.to_string(),
    ];
    for upstream in upstreams {
        let valid = validate_upstream_spec(upstream)?;
        cmd.push("--upstream".to_string());
        cmd.push(valid.to_string());
    }
    Ok(cmd)
}

/// Build `pymobiledevice3 mounter auto-mount [--udid <udid>] [--replace]`.
///
/// Pass `replace = true` when upgrading an already-mounted DDI to Xcode 27.3 (`27C47`) or
/// multi-platform DDIs (`pymobiledevice3 >= 11.79.0`; `v11.83.0+` also verifies an image is
/// available before unmounting the existing one).
pub fn pmd3_mount_ddi_with_options(udid: Option<&str>, replace: bool) -> Result<Vec<String>> {
    let mut cmd = vec![
        "pymobiledevice3".to_string(),
        "mounter".to_string(),
        "auto-mount".to_string(),
    ];
    if let Some(u) = udid.filter(|s| !s.trim().is_empty()) {
        let valid = validate_udid(u)?;
        cmd.push("--udid".to_string());
        cmd.push(valid.to_string());
    }
    if replace {
        cmd.push("--replace".to_string());
    }
    Ok(cmd)
}

/// Build rootless `--remotepairing-host <ip[:port]>` arguments for direct VPN/Tailscale
/// CoreDevice access without local mDNS/Bonjour discovery (`pymobiledevice3 v11.83.2+`).
pub fn pmd3_remotepairing_host_args(host_port: &str) -> Result<Vec<String>> {
    let valid = validate_host_port("remotepairing-host", host_port)?;
    Ok(vec!["--remotepairing-host".to_string(), valid.to_string()])
}

/// Build `pymobiledevice3 developer core-device screen-capture record <out_path> [...]`.
///
/// Encodes MP4 directly on the device (`v11.79.0+`, requires Xcode 27.3 `27C47` DDI mounted via
/// `mounter auto-mount --replace`) with zero network frame drops. Stop with `SIGINT` (Ctrl+C),
/// never `SIGKILL`; if a recording is orphaned, call [`pmd3_cleanup_screen_record_command`].
pub fn pmd3_screen_record_command(
    udid: Option<&str>,
    out_path: &str,
    duration_secs: Option<u64>,
    codec: Option<&str>,
) -> Result<Vec<String>> {
    let out = validate_output_path("screen-capture out_path", out_path)?;
    let mut cmd = vec![
        "pymobiledevice3".to_string(),
        "developer".to_string(),
        "core-device".to_string(),
        "screen-capture".to_string(),
        "record".to_string(),
        out.to_string(),
    ];
    if let Some(u) = udid.filter(|s| !s.trim().is_empty()) {
        let valid = validate_udid(u)?;
        cmd.push("--udid".to_string());
        cmd.push(valid.to_string());
    }
    if let Some(secs) = duration_secs {
        if secs == 0 {
            return Err(IosmuxError::Config(
                "screen-capture duration_secs must be > 0".to_string(),
            ));
        }
        cmd.push("--duration".to_string());
        cmd.push(secs.to_string());
    }
    if let Some(c) = codec.filter(|s| !s.trim().is_empty()) {
        let valid = validate_codec(c)?;
        cmd.push("--codec".to_string());
        cmd.push(valid.to_string());
    }
    Ok(cmd)
}

/// Build `pymobiledevice3 developer dvt pkill [--udid <udid>] dtscreencaptured` to release an
/// orphaned on-device screen recording left behind if `screen-capture record` was killed.
pub fn pmd3_cleanup_screen_record_command(udid: Option<&str>) -> Result<Vec<String>> {
    let mut cmd = vec![
        "pymobiledevice3".to_string(),
        "developer".to_string(),
        "dvt".to_string(),
        "pkill".to_string(),
    ];
    if let Some(u) = udid.filter(|s| !s.trim().is_empty()) {
        let valid = validate_udid(u)?;
        cmd.push("--udid".to_string());
        cmd.push(valid.to_string());
    }
    cmd.push("dtscreencaptured".to_string());
    Ok(cmd)
}

/// Build `pymobiledevice3` thermal & StandBy monitoring commands (`v11.74.0`/`v11.80.0+`).
///
/// - `battery_temperature`: `diagnostics battery single` (IORegistry `Temperature` in hundredths of °C)
/// - `battery_monitor`: `diagnostics battery monitor` (1 Hz JSON-line telemetry)
/// - `monitor_standby_state`: `developer core-device monitor-standby-state` (StandBy & lock-screen stream)
pub fn pmd3_thermal_standby_commands(udid: Option<&str>) -> Result<Pmd3ThermalStandbyCommands> {
    let validated_udid = match udid.filter(|s| !s.trim().is_empty()) {
        Some(u) => Some(validate_udid(u)?.to_string()),
        None => None,
    };
    let append_udid = |cmd: &mut Vec<String>| {
        if let Some(ref u) = validated_udid {
            cmd.push("--udid".to_string());
            cmd.push(u.clone());
        }
    };

    let mut battery_temperature = vec![
        "pymobiledevice3".to_string(),
        "diagnostics".to_string(),
        "battery".to_string(),
        "single".to_string(),
    ];
    append_udid(&mut battery_temperature);

    let mut battery_monitor = vec![
        "pymobiledevice3".to_string(),
        "diagnostics".to_string(),
        "battery".to_string(),
        "monitor".to_string(),
    ];
    append_udid(&mut battery_monitor);

    let mut monitor_standby_state = vec![
        "pymobiledevice3".to_string(),
        "developer".to_string(),
        "core-device".to_string(),
        "monitor-standby-state".to_string(),
    ];
    append_udid(&mut monitor_standby_state);

    Ok(Pmd3ThermalStandbyCommands {
        battery_temperature,
        battery_monitor,
        monitor_standby_state,
    })
}

/// Build `pymobiledevice3 webinspector cdp [--udid <udid>] [--host <host>] [--port <port>]`.
///
/// Modern peer to `ios-webkit-debug-proxy`. In `pymobiledevice3 >= 11.77.4` (post-**GHSA-37x3-57cr-78rg**),
/// the CDP bridge rejects foreign WebSocket `Origin` headers and non-`localhost`/non-IP DNS-rebinding
/// `Host` headers; address the bridge by IP (e.g. `127.0.0.1` or LAN IP) or `localhost`.
pub fn pmd3_webinspector_cdp_command(
    udid: Option<&str>,
    host: Option<&str>,
    port: Option<u16>,
) -> Result<Vec<String>> {
    let mut cmd = vec![
        "pymobiledevice3".to_string(),
        "webinspector".to_string(),
        "cdp".to_string(),
    ];
    if let Some(u) = udid.filter(|s| !s.trim().is_empty()) {
        let valid = validate_udid(u)?;
        cmd.push("--udid".to_string());
        cmd.push(valid.to_string());
    }
    if let Some(h) = host.filter(|s| !s.trim().is_empty()) {
        let valid = validate_host_addr("webinspector cdp host", h)?;
        cmd.push("--host".to_string());
        cmd.push(valid.to_string());
    }
    if let Some(p) = port {
        if p == 0 {
            return Err(IosmuxError::Config(
                "webinspector cdp port must be > 0".to_string(),
            ));
        }
        cmd.push("--port".to_string());
        cmd.push(p.to_string());
    }
    Ok(cmd)
}

/// Build `pymobiledevice3 developer dvt simulate-location set [--udid <udid>] -- <lat> <lon>`.
///
/// Uses `--` before coordinates so negative latitudes/longitudes are never parsed as CLI flags.
pub fn pmd3_simulate_location_command(
    udid: Option<&str>,
    lat: f64,
    lon: f64,
) -> Result<Vec<String>> {
    validate_lat_lon(lat, lon)?;
    let mut cmd = vec![
        "pymobiledevice3".to_string(),
        "developer".to_string(),
        "dvt".to_string(),
        "simulate-location".to_string(),
        "set".to_string(),
    ];
    if let Some(u) = udid.filter(|s| !s.trim().is_empty()) {
        let valid = validate_udid(u)?;
        cmd.push("--udid".to_string());
        cmd.push(valid.to_string());
    }
    cmd.push("--".to_string());
    cmd.push(lat.to_string());
    cmd.push(lon.to_string());
    Ok(cmd)
}

/// Build `pymobiledevice3 developer dvt simulate-location clear [--udid <udid>]`.
pub fn pmd3_clear_location_command(udid: Option<&str>) -> Result<Vec<String>> {
    let mut cmd = vec![
        "pymobiledevice3".to_string(),
        "developer".to_string(),
        "dvt".to_string(),
        "simulate-location".to_string(),
        "clear".to_string(),
    ];
    if let Some(u) = udid.filter(|s| !s.trim().is_empty()) {
        let valid = validate_udid(u)?;
        cmd.push("--udid".to_string());
        cmd.push(valid.to_string());
    }
    Ok(cmd)
}

pub async fn pmd3_pull_crashes(
    bin: Option<&str>,
    udid: Option<&str>,
    out_dir: &Path,
) -> Result<FarmCommandResult> {
    let b = bin.unwrap_or("pymobiledevice3");
    tokio::fs::create_dir_all(out_dir).await?;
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
            "{method} {path} HTTP/1.0\r\nHost: {addr}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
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
            tokio::fs::create_dir_all(parent).await?;
        }
        tokio::fs::write(out_path, &bytes).await?;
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

/// Execute a Maestro flow with `maestro-runner` locally.
///
/// Note on `devicelab-dev/maestro-runner` post-`v1.1.31` YAML breaking changes:
/// multi-flow suite execution now requires explicit `suite: true` in suite config/YAML,
/// and `runFlow` lifecycle hooks (`onFlowStart`/`onFlowComplete`) semantics changed.
pub async fn maestro_runner_exec(
    bin: Option<&str>,
    flow_path: &str,
    udid: Option<&str>,
    platform: Option<&str>,
) -> Result<FarmCommandResult> {
    maestro_runner_exec_on(None, bin, flow_path, udid, platform).await
}

/// Execute a Maestro flow with `maestro-runner` locally or over SSH.
///
/// See [`maestro_runner_exec_with_env`] to pass repeatable `--launch-env NAME=value` pairs.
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

/// Execute a Maestro flow with `maestro-runner` and repeatable `--launch-env NAME=value` pairs.
///
/// Post-`v1.1.31` note: `devicelab-dev/maestro-runner` introduced breaking YAML semantics around
/// `suite: true` and `runFlow` lifecycle hooks; ensure flow suites opt in explicitly when upgrading.
pub async fn maestro_runner_exec_with_env(
    ssh_host: Option<&str>,
    bin: Option<&str>,
    flow_path: &str,
    udid: Option<&str>,
    platform: Option<&str>,
    launch_env: &[(String, String)],
) -> Result<FarmCommandResult> {
    let prog = bin
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("maestro-runner");
    let args = maestro_runner_args_with_env(flow_path, udid, platform, launch_env)?;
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

/// Build validated `maestro-runner` argument list (without binary name) including repeatable
/// `--launch-env NAME=value` global flags.
///
/// `maestro-runner` (`urfave/cli`) defines `--platform`, `--device`, and `--launch-env` as global
/// flags that MUST appear before the `test` subcommand. Values are passed verbatim (commas and
/// embedded `=` signs are preserved by `maestro-runner`'s `strings.Cut(v, "=")` parser).
///
/// Post-`v1.1.31` breaking YAML notice: `devicelab-dev/maestro-runner` requires `suite: true` for
/// multi-flow suite hooks and revised `runFlow` hook invocation rules.
pub fn maestro_runner_args_with_env(
    flow_path: &str,
    udid: Option<&str>,
    platform: Option<&str>,
    launch_env: &[(String, String)],
) -> Result<Vec<String>> {
    let flow = validate_output_path("maestro flow_path", flow_path)?;
    let mut args = Vec::new();
    if let Some(p) = platform.filter(|s| !s.trim().is_empty()) {
        let p_trim = p.trim();
        if p_trim.starts_with('-')
            || !p_trim
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(IosmuxError::Config(format!(
                "invalid maestro-runner platform `{p}`"
            )));
        }
        args.push("--platform".into());
        args.push(p_trim.to_string());
    }
    if let Some(u) = udid.filter(|s| !s.trim().is_empty()) {
        let valid = validate_udid(u)?;
        args.push("--device".into());
        args.push(valid.to_string());
    }
    for (name, value) in launch_env {
        validate_env_pair(name, value)?;
        args.push("--launch-env".into());
        args.push(format!("{name}={value}"));
    }
    args.push("test".to_string());
    args.push(flow.to_string());
    Ok(args)
}

/// Build a full `maestro-runner` command (`[bin, ...global flags..., "test", flow_path]`) with
/// repeatable `--launch-env NAME=value` pairs for WDA/iOS session & `launchApp` launches.
///
/// `maestro-runner` post-`v1.1.31` breaking change note: multi-flow suite config requires
/// `suite: true` and `runFlow` hook ordering/scoping changed; review existing flow suites when
/// upgrading past `v1.1.31`.
pub fn maestro_runner_command_with_env(
    bin: Option<&str>,
    flow_path: &str,
    udid: Option<&str>,
    platform: Option<&str>,
    launch_env: &[(String, String)],
) -> Result<Vec<String>> {
    let prog = bin
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("maestro-runner");
    validate_no_control_chars("maestro-runner binary", prog)?;
    let mut cmd = vec![prog.trim().to_string()];
    cmd.extend(maestro_runner_args_with_env(
        flow_path, udid, platform, launch_env,
    )?);
    Ok(cmd)
}

// ============================================================================
// 10. Virtual GPS simulation: DVT/CoreDevice (preferred), GeoPort (active
//     iOS 16–27+ successor), and legacy Reloc (DISCONTINUED / iOS 27.4 broken)
// ============================================================================

/// Diagnostic notice for legacy `Reloc` (`Reukix/Reloc`).
pub const RELOC_DEPRECATION_NOTICE: &str = "Reloc (Reukix/Reloc) is DISCONTINUED and incompatible with iOS 27.4 beta (iAP2/MFi-v3 GPS spoofing broken). Prefer DVT/CoreDevice simulation (`agent-iphone env-sim location`, `go-ios setlocation`, or `pymobiledevice3 developer dvt simulate-location`) or `GeoPort` (`GeoPortApp/geoport-desktop`, `geoport://`, active iOS 16-27+ successor).";

/// Supported physical-device virtual GPS backends in priority order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VirtualGpsBackend {
    /// Preferred: DVT/CoreDevice simulation via `agent-iphone env-sim location`.
    AgentIphoneEnvSim,
    /// Preferred: DVT/CoreDevice simulation via `go-ios setlocation`.
    GoIosSetLocation,
    /// Preferred: DVT/CoreDevice simulation via `pymobiledevice3 developer dvt simulate-location`.
    Pmd3SimulateLocation,
    /// Active iOS 16–27+ on-device/desktop successor (`GeoPortApp/geoport-desktop`, `geoport://`).
    GeoPort,
    /// Legacy `Reukix/Reloc` (`reloc://`): **Discontinued & incompatible with iOS 27.4 beta**.
    Reloc,
}

/// Structured status and diagnostics for a virtual GPS backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualGpsBackendInfo {
    pub backend: VirtualGpsBackend,
    /// Lower number = higher preference (`1` is highest).
    pub priority: u8,
    /// Whether the backend is actively maintained and supported on iOS 27.4+.
    pub active: bool,
    pub ios_support: &'static str,
    pub transport: &'static str,
    pub diagnostic: &'static str,
}

/// Return all virtual GPS backends ordered by preference:
/// DVT/CoreDevice simulation first (`agent-iphone env-sim location`, `go-ios setlocation`,
/// `pymobiledevice3`), then active `GeoPort` (`GeoPortApp/geoport-desktop`), with discontinued
/// `Reloc` (`Reukix/Reloc`, incompatible with iOS 27.4 beta) listed last.
pub fn virtual_gps_backends() -> Vec<VirtualGpsBackendInfo> {
    vec![
        VirtualGpsBackendInfo {
            backend: VirtualGpsBackend::AgentIphoneEnvSim,
            priority: 1,
            active: true,
            ios_support: "iOS 17-27.4+",
            transport: "DVT/CoreDevice (agent-iphone env-sim location)",
            diagnostic: "Preferred: native CoreDevice/DVT location simulation via `agent-iphone env-sim location`.",
        },
        VirtualGpsBackendInfo {
            backend: VirtualGpsBackend::GoIosSetLocation,
            priority: 2,
            active: true,
            ios_support: "iOS 15-27.4+",
            transport: "DVT/CoreDevice (go-ios setlocation)",
            diagnostic: "Preferred: cross-platform DVT location simulation via `go-ios setlocation`.",
        },
        VirtualGpsBackendInfo {
            backend: VirtualGpsBackend::Pmd3SimulateLocation,
            priority: 3,
            active: true,
            ios_support: "iOS 15-27.4+",
            transport: "DVT/CoreDevice (pymobiledevice3 developer dvt simulate-location)",
            diagnostic: "Preferred: DVT location simulation via `pymobiledevice3 developer dvt simulate-location`.",
        },
        VirtualGpsBackendInfo {
            backend: VirtualGpsBackend::GeoPort,
            priority: 4,
            active: true,
            ios_support: "iOS 16-27+",
            transport: "GeoPort (GeoPortApp/geoport-desktop + geoport://)",
            diagnostic: "Active successor to Reloc for desktop/deep-link GPS simulation across iOS 16-27+.",
        },
        VirtualGpsBackendInfo {
            backend: VirtualGpsBackend::Reloc,
            priority: 5,
            active: false,
            ios_support: "Discontinued (broken on iOS 27.4 beta)",
            transport: "Legacy iAP2/MFi-v3 (Reukix/Reloc + reloc://)",
            diagnostic: RELOC_DEPRECATION_NOTICE,
        },
    ]
}

/// Return the diagnostic message for a specific [`VirtualGpsBackend`].
pub fn virtual_gps_diagnostic(backend: VirtualGpsBackend) -> &'static str {
    match backend {
        VirtualGpsBackend::AgentIphoneEnvSim => {
            "Preferred: DVT/CoreDevice simulation via `agent-iphone env-sim location`."
        }
        VirtualGpsBackend::GoIosSetLocation => {
            "Preferred: DVT/CoreDevice simulation via `go-ios setlocation`."
        }
        VirtualGpsBackend::Pmd3SimulateLocation => {
            "Preferred: DVT/CoreDevice simulation via `pymobiledevice3 developer dvt simulate-location`."
        }
        VirtualGpsBackend::GeoPort => {
            "Active iOS 16-27+ successor (`GeoPortApp/geoport-desktop`, `geoport://`)."
        }
        VirtualGpsBackend::Reloc => RELOC_DEPRECATION_NOTICE,
    }
}

/// Build a `geoport://` deep-link URL for `GeoPort` (`GeoPortApp/geoport-desktop`), the active
/// iOS 16–27+ successor to discontinued `Reloc`.
///
/// For automated CI and physical device farms, prefer DVT/CoreDevice simulation
/// (`agent-iphone env-sim location`, `go-ios setlocation`, or [`pmd3_simulate_location_command`])
/// before falling back to deep-link schemes.
pub fn geoport_url_scheme(action: &str, lat: Option<f64>, lon: Option<f64>) -> Result<String> {
    if let Some(la) = lat
        && (!la.is_finite() || !(-90.0..=90.0).contains(&la))
    {
        return Err(IosmuxError::Config(format!(
            "invalid GeoPort latitude `{la}` (must be finite within -90.0..=90.0)"
        )));
    }
    if let Some(lo) = lon
        && (!lo.is_finite() || !(-180.0..=180.0).contains(&lo))
    {
        return Err(IosmuxError::Config(format!(
            "invalid GeoPort longitude `{lo}` (must be finite within -180.0..=180.0)"
        )));
    }
    match action.trim().to_ascii_lowercase().as_str() {
        "stop" | "clear" => Ok("geoport://stop".to_string()),
        "route" => Ok("geoport://route".to_string()),
        "favorite" => Ok("geoport://favorite".to_string()),
        "" | "start" | "set" | "location" => match (lat, lon) {
            (Some(la), Some(lo)) => Ok(format!("geoport://set?lat={la}&lon={lo}")),
            (None, None) => Ok("geoport://start".to_string()),
            _ => Err(IosmuxError::Config(
                "geoport_url_scheme requires both lat and lon when setting coordinates".to_string(),
            )),
        },
        other => Err(IosmuxError::Config(format!(
            "unsupported GeoPort action `{other}` (use start|set|stop|clear|route|favorite)"
        ))),
    }
}

/// Build a legacy `reloc://` deep-link URL for `Reukix/Reloc` (`start` / `stop` / `route` / `favorite`).
///
/// **WARNING — Discontinued & incompatible with iOS 27.4 beta:** `Reukix/Reloc` is no longer
/// maintained and its iAP2/MFi-v3 GPS spoofing fails on iOS 27.4 beta. Prefer DVT/CoreDevice
/// simulation (`agent-iphone env-sim location`, `go-ios setlocation`, or
/// [`pmd3_simulate_location_command`]) or [`geoport_url_scheme`] (`GeoPortApp/geoport-desktop`).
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
    }

    #[test]
    fn pmd3_tunneld_federated_builder_and_validation() {
        let upstreams = vec![
            "http://100.64.0.10:49151".to_string(),
            "https://lab-mac.ts.net:49151".to_string(),
        ];
        let cmd = pmd3_tunneld_federated_command("0.0.0.0", 49151, &upstreams).unwrap();
        assert_eq!(
            cmd,
            vec![
                "pymobiledevice3",
                "remote",
                "tunneld",
                "--host",
                "0.0.0.0",
                "--port",
                "49151",
                "--upstream",
                "http://100.64.0.10:49151",
                "--upstream",
                "https://lab-mac.ts.net:49151",
            ]
        );

        let standalone = pmd3_tunneld_federated_command("127.0.0.1", 49151, &[]).unwrap();
        assert_eq!(
            standalone,
            vec![
                "pymobiledevice3",
                "remote",
                "tunneld",
                "--host",
                "127.0.0.1",
                "--port",
                "49151",
            ]
        );

        assert!(pmd3_tunneld_federated_command("", 49151, &[]).is_err());
        assert!(pmd3_tunneld_federated_command("--evil", 49151, &[]).is_err());
        assert!(pmd3_tunneld_federated_command("127.0.0.1", 0, &[]).is_err());
        assert!(
            pmd3_tunneld_federated_command(
                "127.0.0.1",
                49151,
                &["http://lab-1:49151; rm -rf /".to_string()]
            )
            .is_err()
        );
        assert!(
            pmd3_tunneld_federated_command("127.0.0.1", 49151, &["--flag".to_string()]).is_err()
        );
    }

    #[test]
    fn pmd3_mount_ddi_and_remotepairing_host_builders() {
        assert_eq!(
            pmd3_mount_ddi_with_options(Some("00008140-001234567890ABCD"), true).unwrap(),
            vec![
                "pymobiledevice3",
                "mounter",
                "auto-mount",
                "--udid",
                "00008140-001234567890ABCD",
                "--replace",
            ]
        );
        assert_eq!(
            pmd3_mount_ddi_with_options(None, false).unwrap(),
            vec!["pymobiledevice3", "mounter", "auto-mount"]
        );
        assert_eq!(
            pmd3_mount_ddi_with_options(Some("   "), true).unwrap(),
            vec!["pymobiledevice3", "mounter", "auto-mount", "--replace"]
        );
        assert!(pmd3_mount_ddi_with_options(Some("--bad-udid"), true).is_err());
        assert!(pmd3_mount_ddi_with_options(Some("abc;whoami"), false).is_err());

        assert_eq!(
            pmd3_remotepairing_host_args("100.64.0.22:49151").unwrap(),
            vec!["--remotepairing-host", "100.64.0.22:49151"]
        );
        assert_eq!(
            pmd3_remotepairing_host_args("100.64.0.22").unwrap(),
            vec!["--remotepairing-host", "100.64.0.22"]
        );
        assert_eq!(
            pmd3_remotepairing_host_args("[fd7a:115c:a1e0::1]:49151").unwrap(),
            vec!["--remotepairing-host", "[fd7a:115c:a1e0::1]:49151"]
        );
        assert_eq!(
            pmd3_remotepairing_host_args("[::1]").unwrap(),
            vec!["--remotepairing-host", "[::1]"]
        );
        assert!(pmd3_remotepairing_host_args("").is_err());
        assert!(pmd3_remotepairing_host_args("-evil").is_err());
        assert!(pmd3_remotepairing_host_args("100.64.0.22:0").is_err());
        assert!(pmd3_remotepairing_host_args("100.64.0.22:99999").is_err());
        assert!(pmd3_remotepairing_host_args("100.64.0.22; id").is_err());
    }

    #[test]
    fn pmd3_screen_record_cleanup_thermal_standby_and_cdp() {
        let rec = pmd3_screen_record_command(
            Some("UDID-1"),
            "/tmp/my recording.mp4",
            Some(15),
            Some("h264"),
        )
        .unwrap();
        assert_eq!(
            rec,
            vec![
                "pymobiledevice3",
                "developer",
                "core-device",
                "screen-capture",
                "record",
                "/tmp/my recording.mp4",
                "--udid",
                "UDID-1",
                "--duration",
                "15",
                "--codec",
                "h264",
            ]
        );
        // Shell-safe quoting preserves spaces without splitting or injection
        let quoted = format_shell_command(&rec);
        assert!(quoted.contains("'/tmp/my recording.mp4'"));

        assert!(pmd3_screen_record_command(None, "", None, None).is_err());
        assert!(pmd3_screen_record_command(None, "-out.mp4", None, None).is_err());
        assert!(pmd3_screen_record_command(None, "out.mp4", Some(0), None).is_err());
        assert!(pmd3_screen_record_command(None, "out.mp4", None, Some("h264;id")).is_err());

        assert_eq!(
            pmd3_cleanup_screen_record_command(Some("UDID-1")).unwrap(),
            vec![
                "pymobiledevice3",
                "developer",
                "dvt",
                "pkill",
                "--udid",
                "UDID-1",
                "dtscreencaptured",
            ]
        );
        assert_eq!(
            pmd3_cleanup_screen_record_command(None).unwrap(),
            vec![
                "pymobiledevice3",
                "developer",
                "dvt",
                "pkill",
                "dtscreencaptured",
            ]
        );

        let thermal = pmd3_thermal_standby_commands(Some("UDID-2")).unwrap();
        assert_eq!(
            thermal.battery_temperature,
            vec![
                "pymobiledevice3",
                "diagnostics",
                "battery",
                "single",
                "--udid",
                "UDID-2",
            ]
        );
        assert_eq!(
            thermal.battery_monitor,
            vec![
                "pymobiledevice3",
                "diagnostics",
                "battery",
                "monitor",
                "--udid",
                "UDID-2",
            ]
        );
        assert_eq!(
            thermal.monitor_standby_state,
            vec![
                "pymobiledevice3",
                "developer",
                "core-device",
                "monitor-standby-state",
                "--udid",
                "UDID-2",
            ]
        );

        let cdp =
            pmd3_webinspector_cdp_command(Some("UDID-2"), Some("127.0.0.1"), Some(9222)).unwrap();
        assert_eq!(
            cdp,
            vec![
                "pymobiledevice3",
                "webinspector",
                "cdp",
                "--udid",
                "UDID-2",
                "--host",
                "127.0.0.1",
                "--port",
                "9222",
            ]
        );
        assert!(pmd3_webinspector_cdp_command(None, None, Some(0)).is_err());
        assert!(pmd3_webinspector_cdp_command(None, Some("--bad"), None).is_err());
    }

    #[test]
    fn virtual_gps_prioritizes_dvt_and_geoport_over_discontinued_reloc() {
        let backends = virtual_gps_backends();
        assert_eq!(backends[0].backend, VirtualGpsBackend::AgentIphoneEnvSim);
        assert_eq!(backends[1].backend, VirtualGpsBackend::GoIosSetLocation);
        assert_eq!(backends[2].backend, VirtualGpsBackend::Pmd3SimulateLocation);
        assert_eq!(backends[3].backend, VirtualGpsBackend::GeoPort);
        assert_eq!(backends[4].backend, VirtualGpsBackend::Reloc);
        assert!(backends[3].active);
        assert!(!backends[4].active);
        assert!(
            backends[4]
                .diagnostic
                .to_ascii_lowercase()
                .contains("discontinued")
        );
        assert!(backends[4].diagnostic.contains("27.4"));
        assert!(
            virtual_gps_diagnostic(VirtualGpsBackend::Reloc)
                .to_ascii_lowercase()
                .contains("27.4")
        );

        assert_eq!(
            geoport_url_scheme("set", Some(37.5665), Some(126.978)).unwrap(),
            "geoport://set?lat=37.5665&lon=126.978"
        );
        assert_eq!(
            geoport_url_scheme("stop", None, None).unwrap(),
            "geoport://stop"
        );
        assert_eq!(
            geoport_url_scheme("clear", None, None).unwrap(),
            "geoport://stop"
        );
        assert_eq!(
            geoport_url_scheme("route", None, None).unwrap(),
            "geoport://route"
        );
        assert!(geoport_url_scheme("set", Some(95.0), Some(0.0)).is_err());
        assert!(geoport_url_scheme("set", Some(37.0), None).is_err());
        assert!(geoport_url_scheme("unknown-op", None, None).is_err());

        // Negative latitude/longitude must be preceded by `--` so click does not parse them as flags
        assert_eq!(
            pmd3_simulate_location_command(Some("UDID-9"), -33.8688, -151.2093).unwrap(),
            vec![
                "pymobiledevice3",
                "developer",
                "dvt",
                "simulate-location",
                "set",
                "--udid",
                "UDID-9",
                "--",
                "-33.8688",
                "-151.2093",
            ]
        );
        assert!(pmd3_simulate_location_command(None, f64::NAN, 0.0).is_err());
        assert!(pmd3_simulate_location_command(None, 0.0, 181.0).is_err());
        assert_eq!(
            pmd3_clear_location_command(Some("UDID-9")).unwrap(),
            vec![
                "pymobiledevice3",
                "developer",
                "dvt",
                "simulate-location",
                "clear",
                "--udid",
                "UDID-9",
            ]
        );
    }

    #[test]
    fn maestro_runner_command_with_env_places_global_flags_before_test_and_validates() {
        let env = vec![
            (
                "API_URL".to_string(),
                "https://staging.example.com/v1?a=1&b=2".to_string(),
            ),
            ("FEATURE_FLAGS".to_string(), "alpha,beta=true".to_string()),
        ];
        let cmd = maestro_runner_command_with_env(
            None,
            "./flows/login smoke.yaml",
            Some("UDID-9"),
            Some("ios"),
            &env,
        )
        .unwrap();
        assert_eq!(
            cmd,
            vec![
                "maestro-runner",
                "--platform",
                "ios",
                "--device",
                "UDID-9",
                "--launch-env",
                "API_URL=https://staging.example.com/v1?a=1&b=2",
                "--launch-env",
                "FEATURE_FLAGS=alpha,beta=true",
                "test",
                "./flows/login smoke.yaml",
            ]
        );

        let quoted = format_shell_command(&cmd);
        assert!(quoted.contains("'API_URL=https://staging.example.com/v1?a=1&b=2'"));
        assert!(quoted.contains("'./flows/login smoke.yaml'"));

        assert!(
            maestro_runner_command_with_env(
                None,
                "./flow.yaml",
                None,
                None,
                &[("BAD-NAME".to_string(), "1".to_string())]
            )
            .is_err()
        );
        assert!(
            maestro_runner_command_with_env(
                None,
                "./flow.yaml",
                None,
                None,
                &[("1STARTS_DIGIT".to_string(), "1".to_string())]
            )
            .is_err()
        );
        assert!(
            maestro_runner_command_with_env(
                None,
                "./flow.yaml",
                None,
                None,
                &[("OK".to_string(), "line1\nline2".to_string())]
            )
            .is_err()
        );
        assert!(maestro_runner_command_with_env(None, "--evil", None, None, &[]).is_err());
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
