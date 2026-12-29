//! Host shell execution, SSH ControlMaster setup, and `xcrun simctl` command/parser helpers.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iosmux_core::{
    A11ySettings, BiometricAction, BiometricKind, DEFAULT_SSH_CONNECT_TIMEOUT_SECS,
    DaemonLogDiagnosis, DeviceConfig, DyldCacheStatus, HardwareAction, HealthStatus, HostConfig,
    HostTransport, InstalledApp, IosmuxError, LaunchOptions, LocationSpec, PrivacyAction, Result,
    SimslimMode, StatusBarSpec, analyze_dyld_shared_cache_probe, build_ssh_multiplex_args,
    ensure_ssh_control_dir as core_ensure_ssh_control_dir, evaluate_disk_gate,
    evaluate_memory_gate, is_ssh_mux_error_stderr, parse_df_disk_probe, parse_macos_memory_probe,
    reset_ssh_control_master, shell_escape, validate_ssh_host,
};
use serde_json::{Value, json};

use crate::ax::json_value_to_string;

pub const DEFAULT_HOST_SHELL_TIMEOUT_SECS: u64 = 90;
pub const DEFAULT_PREPARE_SHELL_TIMEOUT_SECS: u64 = 240;
pub const DEFAULT_BUILD_SHELL_TIMEOUT_SECS: u64 = 600;
pub const DEFAULT_XCTEST_SHELL_TIMEOUT_SECS: u64 = 900;
pub const DEFAULT_SIMSLIM_BOOT_TIMEOUT_SECS: u64 = 180;
pub(crate) const HEALTH_CHECK_SSH_CONNECT_TIMEOUT_SECS: u64 = 5;
pub(crate) const HEALTH_CHECK_SHELL_TIMEOUT_SECS: u64 = 12;
pub(crate) const SCREENSHOT_SHELL_TIMEOUT_SECS: u64 = 20;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Phase A helper: shut down all simulators on a host before launching `xcodebuild -jobs N`.
pub async fn shutdown_all_simulators(host: &HostConfig) -> Result<()> {
    run_host_shell_with(host, "xcrun simctl shutdown all").await?;
    Ok(())
}

/// Execute a shell command on a host via local `sh -lc` or multiplexed SSH using the default quick-control timeout.
pub async fn run_host_shell_with(host: &HostConfig, script: &str) -> Result<String> {
    run_host_shell_with_timeout_secs(host, script, DEFAULT_HOST_SHELL_TIMEOUT_SECS).await
}

/// Execute a shell command on a host with an explicit timeout in seconds (clamped to `1..=7200`).
pub async fn run_host_shell_with_timeout_secs(
    host: &HostConfig,
    script: &str,
    timeout_secs: u64,
) -> Result<String> {
    let clamped = clamp_host_shell_timeout_secs(timeout_secs);
    run_host_shell_with_timeout(host, script, Duration::from_secs(clamped), None).await
}

pub(crate) fn clamp_host_shell_timeout_secs(timeout_secs: u64) -> u64 {
    timeout_secs.clamp(1, 7200)
}

pub(crate) async fn run_host_shell_with_timeout(
    host: &HostConfig,
    script: &str,
    timeout: Duration,
    display_override: Option<&str>,
) -> Result<String> {
    run_host_shell_with_ssh_timeout(
        host,
        script,
        timeout,
        DEFAULT_SSH_CONNECT_TIMEOUT_SECS,
        display_override,
    )
    .await
}

pub(crate) async fn run_host_shell_bytes_with_timeout(
    host: &HostConfig,
    script: &str,
    timeout: Duration,
    display_override: Option<&str>,
) -> Result<Vec<u8>> {
    run_host_shell_bytes_with_ssh_timeout(
        host,
        script,
        timeout,
        DEFAULT_SSH_CONNECT_TIMEOUT_SECS,
        display_override,
    )
    .await
}

pub(crate) async fn run_host_shell_with_ssh_timeout(
    host: &HostConfig,
    script: &str,
    timeout: Duration,
    ssh_connect_timeout_secs: u64,
    display_override: Option<&str>,
) -> Result<String> {
    let bytes = run_host_shell_bytes_with_ssh_timeout(
        host,
        script,
        timeout,
        ssh_connect_timeout_secs,
        display_override,
    )
    .await?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

pub(crate) async fn run_host_shell_bytes_with_ssh_timeout(
    host: &HostConfig,
    script: &str,
    timeout: Duration,
    ssh_connect_timeout_secs: u64,
    display_override: Option<&str>,
) -> Result<Vec<u8>> {
    let display_cmd = display_override.unwrap_or(script);
    match host.transport {
        HostTransport::Local => {
            let args = vec!["-lc".to_string(), script.to_string()];
            run_command_bytes_with_timeout("sh", &args, display_cmd, timeout).await
        }
        HostTransport::Ssh => {
            let raw_target = host
                .ssh_target
                .as_deref()
                .ok_or_else(|| IosmuxError::Config("ssh host missing ssh_target".into()))?;
            let target = validate_ssh_host(raw_target)?;
            let control_dir = ensure_ssh_control_dir();
            let args =
                build_ssh_multiplex_args(&control_dir, target, script, ssh_connect_timeout_secs);
            let res = run_command_bytes_with_timeout("ssh", &args, display_cmd, timeout).await;
            if let Err(IosmuxError::CommandFailed { ref stderr, .. }) = res
                && is_ssh_mux_error_stderr(stderr)
            {
                reset_ssh_control_master(target).await;
            }
            res
        }
    }
}

pub(crate) async fn run_command_with_timeout(
    bin: &str,
    args: &[String],
    display_cmd: &str,
    timeout: Duration,
) -> Result<String> {
    let bytes = run_command_bytes_with_timeout(bin, args, display_cmd, timeout).await?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

pub(crate) async fn run_command_bytes_with_timeout(
    bin: &str,
    args: &[String],
    display_cmd: &str,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let out = iosmux_core::ecosystem::run_process_capture_with_timeout(
        bin,
        args,
        None,
        None,
        display_cmd,
        timeout,
        timeout.as_secs(),
    )
    .await?;
    if !out.status.success() {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(IosmuxError::command_failed_with_output(
            display_cmd,
            out.status,
            &stdout,
            &stderr,
        ));
    }
    Ok(out.stdout)
}

pub(crate) async fn run_command_with_stdin_timeout(
    bin: &str,
    args: &[String],
    stdin_bytes: &[u8],
    display_cmd: &str,
    timeout: Duration,
) -> Result<String> {
    let out = iosmux_core::ecosystem::run_process_capture_with_timeout(
        bin,
        args,
        None,
        Some(stdin_bytes),
        display_cmd,
        timeout,
        timeout.as_secs(),
    )
    .await?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    if !out.status.success() {
        return Err(IosmuxError::command_failed_with_output(
            display_cmd,
            out.status,
            &stdout,
            &stderr,
        ));
    }
    if let Some(write_res) = out.stdin_write_result {
        write_res.map_err(IosmuxError::Io)?;
    }
    Ok(stdout)
}

pub(crate) fn unique_nanos() -> u128 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    nanos.saturating_add(u128::from(TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)))
}

#[cfg(test)]
pub(crate) fn resolve_ssh_control_dir(xdg_runtime_dir: Option<&str>) -> PathBuf {
    iosmux_core::resolve_ssh_control_dir(xdg_runtime_dir)
}

pub(crate) fn ensure_ssh_control_dir() -> PathBuf {
    core_ensure_ssh_control_dir()
}

pub(crate) fn build_ssh_args(control_dir: &Path, target: &str, script: &str) -> Vec<String> {
    build_ssh_multiplex_args(
        control_dir,
        target,
        script,
        DEFAULT_SSH_CONNECT_TIMEOUT_SECS,
    )
}

/// Validate a `simslim --profile <profile>` value to prevent shell or CLI-flag injection.
pub fn validate_simslim_profile(profile: &str) -> Result<&str> {
    let trimmed = profile.trim();
    if trimmed.is_empty() {
        return Err(IosmuxError::Config(
            "simslim_profile must not be empty".into(),
        ));
    }
    if trimmed.starts_with('-') {
        return Err(IosmuxError::Config(format!(
            "invalid simslim_profile `{trimmed}`: must not start with `-`"
        )));
    }
    if trimmed.contains("..") {
        return Err(IosmuxError::Config(format!(
            "invalid simslim_profile `{trimmed}`: path traversal `..` is not allowed"
        )));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/' | ':' | '@'))
    {
        return Err(IosmuxError::Config(format!(
            "invalid simslim_profile `{trimmed}`: contains disallowed characters or shell metacharacters"
        )));
    }
    Ok(trimmed)
}

pub(crate) fn effective_simslim_boot_timeout_secs(host: &HostConfig) -> u64 {
    if host.boot_timeout_secs == 0 {
        DEFAULT_SIMSLIM_BOOT_TIMEOUT_SECS
    } else {
        host.boot_timeout_secs.clamp(30, 600)
    }
}

pub(crate) fn build_simslim_flags(except: &[String], profile: Option<&str>) -> Result<String> {
    let mut flags = String::new();
    if let Some(raw_profile) = profile {
        let valid = validate_simslim_profile(raw_profile)?;
        flags.push_str(&format!(" --profile {}", shell_escape(valid)));
    }
    let except_csv = except
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(",");
    if !except_csv.is_empty() {
        flags.push_str(&format!(" --except {}", shell_escape(&except_csv)));
    }
    Ok(flags)
}

/// Build a `simslim v0.19.0` command for either an already-booted or shutdown simulator.
///
/// - Already booted (`already_booted == true`): uses `--no-reboot` (`simslim auto --udid <U> --no-reboot`
///   or `simslim on --udid <U> --no-reboot`) so it never triggers an expensive reboot.
/// - Shutdown (`already_booted == false`): uses `simslim on --udid <U> --no-boot` to slim offline
///   BEFORE `xcrun simctl boot <U>`, preventing double-boots.
pub(crate) fn build_simslim_cmd(
    udid: &str,
    mode: SimslimMode,
    except: &[String],
    profile: Option<&str>,
    boot_timeout_secs: u64,
    already_booted: bool,
) -> Result<String> {
    if mode == SimslimMode::Off {
        return Ok("true".to_string());
    }
    let u = shell_escape(udid);
    let flags = build_simslim_flags(except, profile)?;
    let timeout = if boot_timeout_secs == 0 {
        DEFAULT_SIMSLIM_BOOT_TIMEOUT_SECS
    } else {
        boot_timeout_secs.clamp(30, 600)
    };
    let env_prefix = format!("SIMSLIM_BOOT_TIMEOUT={timeout}");

    if already_booted {
        match mode {
            SimslimMode::Auto => Ok(format!(
                "{env_prefix} simslim auto --udid {u} --no-reboot{flags} 2>/dev/null || \
                 {env_prefix} simslim on --udid {u} --no-reboot{flags} 2>/dev/null || true"
            )),
            SimslimMode::Manual => Ok(format!(
                "{env_prefix} simslim on --udid {u} --no-reboot{flags} 2>/dev/null || true"
            )),
            SimslimMode::Off => unreachable!(),
        }
    } else {
        // Shutdown simulator: slim offline BEFORE `xcrun simctl boot` to prevent double-boot!
        Ok(format!(
            "{env_prefix} simslim on --udid {u} --no-boot{flags} 2>/dev/null || true"
        ))
    }
}

/// Build the combined `simslim` + `xcrun simctl boot` + `bootstatus -b` shell fragment for
/// [`crate::SimDriver::prepare`].
pub(crate) fn build_prepare_boot_and_slim_script(
    udid: &str,
    host: &HostConfig,
    already_booted: bool,
) -> Result<String> {
    let u = shell_escape(udid);
    if host.simslim_mode == SimslimMode::Off {
        return Ok(format!(
            "xcrun simctl boot {u} 2>/dev/null || true; \
             xcrun simctl bootstatus {u} -b"
        ));
    }
    let timeout = effective_simslim_boot_timeout_secs(host);
    let profile = host.simslim_profile.as_deref();
    if already_booted {
        let simslim_booted = build_simslim_cmd(
            udid,
            host.simslim_mode,
            &host.simslim_except,
            profile,
            timeout,
            true,
        )?;
        Ok(format!(
            "export SIMSLIM_BOOT_TIMEOUT={timeout}; \
             (command -v simslim >/dev/null 2>&1 && {{ {simslim_booted}; }}) || true; \
             xcrun simctl boot {u} 2>/dev/null || true; \
             xcrun simctl bootstatus {u} -b"
        ))
    } else {
        // Shutdown simulator: run `simslim on --udid <udid> --no-boot` BEFORE `xcrun simctl boot`
        // to prevent double-boot; in `Auto` mode also register `simslim auto --udid <udid> --no-reboot`
        // once booted.
        let pre_boot_slim = build_simslim_cmd(
            udid,
            host.simslim_mode,
            &host.simslim_except,
            profile,
            timeout,
            false,
        )?;
        let post_boot_auto = if host.simslim_mode == SimslimMode::Auto {
            let flags = build_simslim_flags(&host.simslim_except, profile)?;
            format!(
                "; (command -v simslim >/dev/null 2>&1 && SIMSLIM_BOOT_TIMEOUT={timeout} simslim auto --udid {u} --no-reboot{flags} 2>/dev/null) || true"
            )
        } else {
            String::new()
        };
        Ok(format!(
            "export SIMSLIM_BOOT_TIMEOUT={timeout}; \
             (command -v simslim >/dev/null 2>&1 && {{ {pre_boot_slim}; }}) || true; \
             xcrun simctl boot {u} 2>/dev/null || true; \
             xcrun simctl bootstatus {u} -b{post_boot_auto}"
        ))
    }
}

pub(crate) fn build_logs_script(udid: &str, bundle_id: Option<&str>, lines: usize) -> String {
    let limit = lines.max(1);
    let u = shell_escape(udid);
    if let Some(bid) = bundle_id.map(str::trim).filter(|s| !s.is_empty()) {
        let escaped_bid = bid.replace('\\', "\\\\").replace('"', "\\\"");
        let short = bid
            .rsplit('.')
            .next()
            .unwrap_or(bid)
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        let predicate = format!(
            "subsystem == \"{escaped_bid}\" OR process == \"{short}\" OR eventMessage CONTAINS[c] \"{escaped_bid}\""
        );
        format!(
            "set -o pipefail 2>/dev/null || true; \
             xcrun simctl spawn {u} log show --style compact --last 2m --predicate {p} | tail -n {limit}",
            p = shell_escape(&predicate),
        )
    } else {
        format!(
            "set -o pipefail 2>/dev/null || true; \
             xcrun simctl spawn {u} log show --style compact --last 2m | tail -n {limit}"
        )
    }
}

pub(crate) fn is_valid_env_key(key: &str) -> bool {
    let mut chars = key.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub(crate) fn build_a11y_settings_cmd(udid: &str, settings: &A11ySettings) -> Option<String> {
    let u = shell_escape(udid);
    let mut cmds = Vec::new();
    let mut push_toggle = |key: &str, val: Option<bool>| {
        if let Some(enabled) = val {
            let state = if enabled { "enabled" } else { "disabled" };
            cmds.push(format!("xcrun simctl ui {u} {key} {state}"));
        }
    };
    push_toggle("increase_contrast", settings.increase_contrast);
    push_toggle("reduce_transparency", settings.reduce_transparency);
    push_toggle("reduce_motion", settings.reduce_motion);
    if cmds.is_empty() {
        None
    } else {
        Some(cmds.join(" && "))
    }
}

pub(crate) fn build_status_bar_cmd(udid: &str, spec: &StatusBarSpec) -> String {
    let u = shell_escape(udid);
    if spec.clear {
        return format!("xcrun simctl status_bar {u} clear");
    }
    let mut parts = vec![
        "xcrun".to_string(),
        "simctl".to_string(),
        "status_bar".to_string(),
        u,
        "override".to_string(),
    ];
    if let Some(time) = spec
        .time
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        parts.push("--time".into());
        parts.push(shell_escape(time));
    }
    if let Some(net) = spec
        .data_network
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        parts.push("--dataNetwork".into());
        parts.push(shell_escape(net));
    }
    if let Some(wifi) = spec.wifi_bars {
        parts.push("--wifiBars".into());
        parts.push(wifi.to_string());
    }
    if let Some(cell) = spec.cellular_bars {
        parts.push("--cellularBars".into());
        parts.push(cell.to_string());
    }
    if let Some(state) = spec
        .battery_state
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        parts.push("--batteryState".into());
        parts.push(shell_escape(state));
    }
    if let Some(level) = spec.battery_level {
        parts.push("--batteryLevel".into());
        parts.push(level.to_string());
    }
    if let Some(op) = spec.operator_name.as_deref() {
        parts.push("--operatorName".into());
        parts.push(shell_escape(op));
    }
    parts.join(" ")
}

pub(crate) fn build_privacy_cmd(
    udid: &str,
    action: PrivacyAction,
    service: &str,
    bundle_id: Option<&str>,
) -> Result<String> {
    let svc = service.trim();
    if svc.is_empty() {
        return Err(IosmuxError::Config(
            "privacy service must not be empty".into(),
        ));
    }
    let mut cmd = format!(
        "xcrun simctl privacy {} {} {}",
        shell_escape(udid),
        action.as_str(),
        shell_escape(svc),
    );
    if let Some(raw_bid) = bundle_id {
        let bid = raw_bid.trim();
        if bid.is_empty() {
            return Err(IosmuxError::Config(
                "privacy bundle_id must not be empty or whitespace-only (pass None explicitly for simulator-wide reset)".into(),
            ));
        }
        cmd.push(' ');
        cmd.push_str(&shell_escape(bid));
    }
    Ok(cmd)
}

pub(crate) fn build_location_cmd(
    driver_id: &str,
    udid: &str,
    spec: &LocationSpec,
) -> Result<String> {
    let u = shell_escape(udid);
    match spec {
        LocationSpec::Point { lat, lon } => {
            if !lat.is_finite() || !lon.is_finite() {
                return Err(IosmuxError::Config(
                    "location coordinates must be finite numbers".into(),
                ));
            }
            Ok(format!("xcrun simctl location {u} set {lat},{lon}"))
        }
        LocationSpec::Clear => Ok(format!("xcrun simctl location {u} clear")),
        LocationSpec::Scenario { name } => Err(IosmuxError::Unsupported {
            driver: driver_id.to_string(),
            op: format!("set_location(scenario:{name})"),
        }),
        LocationSpec::Route {
            waypoints,
            speed_mps,
            interval_secs,
        } => {
            if waypoints.is_empty() {
                return Err(IosmuxError::Config(
                    "location route requires at least one waypoint".into(),
                ));
            }
            let mut cmd = format!("xcrun simctl location {u} start");
            if let Some(speed) = speed_mps {
                if !speed.is_finite() || *speed <= 0.0 {
                    return Err(IosmuxError::Config(
                        "location route speed_mps must be a positive finite number".into(),
                    ));
                }
                cmd.push_str(&format!(" --speed={speed}"));
            }
            if let Some(interval) = interval_secs {
                if !interval.is_finite() || *interval <= 0.0 {
                    return Err(IosmuxError::Config(
                        "location route interval_secs must be a positive finite number".into(),
                    ));
                }
                cmd.push_str(&format!(" --interval={interval}"));
            }
            for (lat, lon) in waypoints {
                if !lat.is_finite() || !lon.is_finite() {
                    return Err(IosmuxError::Config(
                        "location route waypoints must be finite numbers".into(),
                    ));
                }
                cmd.push_str(&format!(" {lat},{lon}"));
            }
            Ok(cmd)
        }
    }
}

pub(crate) fn validate_defaults_bundle_id<'a>(op: &str, bundle_id: &'a str) -> Result<&'a str> {
    let bid = bundle_id.trim();
    if bid.is_empty() {
        return Err(IosmuxError::Config(format!(
            "{op} bundle_id must not be empty"
        )));
    }
    if bid.contains('/')
        || bid.contains('\\')
        || bid.contains("..")
        || bid.contains('\0')
        || bid.contains('\n')
        || bid.contains('\r')
    {
        return Err(IosmuxError::Config(format!(
            "{op} bundle_id contains forbidden path or control characters"
        )));
    }
    Ok(bid)
}

pub(crate) fn build_defaults_read_cmd(
    udid: &str,
    bundle_id: &str,
    key: Option<&str>,
) -> Result<String> {
    let bid = validate_defaults_bundle_id("defaults_read", bundle_id)?;
    let u = shell_escape(udid);
    let b = shell_escape(bid);
    if let Some(k) = key.map(str::trim).filter(|s| !s.is_empty()) {
        Ok(format!(
            "c=$(xcrun simctl get_app_container {u} {b} data) && defaults read \"$c/Library/Preferences/\"{b}\".plist\" {}",
            shell_escape(k)
        ))
    } else {
        Ok(format!(
            "c=$(xcrun simctl get_app_container {u} {b} data) && p=\"$c/Library/Preferences/\"{b}\".plist\" && if [ -f \"$p\" ]; then plutil -convert json -o - \"$p\"; else echo '{{}}'; fi"
        ))
    }
}

pub(crate) fn build_defaults_write_cmd(
    udid: &str,
    bundle_id: &str,
    key: &str,
    value: &str,
    value_type: Option<&str>,
) -> Result<String> {
    let bid = validate_defaults_bundle_id("defaults_write", bundle_id)?;
    let k = key.trim();
    if k.is_empty() {
        return Err(IosmuxError::Config(
            "defaults_write requires non-empty bundle_id and key".into(),
        ));
    }
    let type_flag = match value_type
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("string")
        .to_ascii_lowercase()
        .as_str()
    {
        "string" | "str" => "-string",
        "int" | "integer" => "-int",
        "float" | "double" => "-float",
        "bool" | "boolean" => "-bool",
        other => {
            return Err(IosmuxError::Config(format!(
                "unsupported defaults value_type `{other}` (use string|int|float|bool)"
            )));
        }
    };
    let u = shell_escape(udid);
    let b = shell_escape(bid);
    Ok(format!(
        "c=$(xcrun simctl get_app_container {u} {b} data) && mkdir -p \"$c/Library/Preferences\" && defaults write \"$c/Library/Preferences/\"{b}\".plist\" {} {type_flag} {}",
        shell_escape(k),
        shell_escape(value)
    ))
}

pub(crate) fn build_defaults_delete_cmd(udid: &str, bundle_id: &str, key: &str) -> Result<String> {
    let bid = validate_defaults_bundle_id("defaults_delete", bundle_id)?;
    let k = key.trim();
    if k.is_empty() {
        return Err(IosmuxError::Config(
            "defaults_delete requires non-empty bundle_id and key".into(),
        ));
    }
    let u = shell_escape(udid);
    let b = shell_escape(bid);
    Ok(format!(
        "c=$(xcrun simctl get_app_container {u} {b} data) && defaults delete \"$c/Library/Preferences/\"{b}\".plist\" {}",
        shell_escape(k)
    ))
}

pub(crate) fn build_launch_cmd(
    udid: &str,
    bundle_id: &str,
    opts: &LaunchOptions,
) -> Result<String> {
    let bid = bundle_id.trim();
    if bid.is_empty() {
        return Err(IosmuxError::Config(
            "launch_app bundle_id must not be empty".into(),
        ));
    }

    let mut parts = Vec::new();
    for (k, v) in &opts.env {
        if !is_valid_env_key(k) {
            return Err(IosmuxError::Config(format!(
                "invalid environment variable name `{k}`: must match [A-Za-z_][A-Za-z0-9_]*"
            )));
        }
        parts.push(format!("export SIMCTL_CHILD_{k}={}", shell_escape(v)));
    }

    let mut launch = String::from("xcrun simctl launch");
    if opts.terminate_running {
        launch.push_str(" --terminate-running-process");
    }
    launch.push(' ');
    launch.push_str(&shell_escape(udid));
    launch.push(' ');
    launch.push_str(&shell_escape(bid));
    for arg in &opts.args {
        launch.push(' ');
        launch.push_str(&shell_escape(arg));
    }
    parts.push(launch);

    Ok(parts.join("; "))
}

pub(crate) fn build_biometric_cmd(
    driver_id: &str,
    udid: &str,
    action: BiometricAction,
    kind: BiometricKind,
) -> Result<String> {
    if kind == BiometricKind::Optic {
        return Err(IosmuxError::Unsupported {
            driver: driver_id.to_string(),
            op: "biometric(optic)".into(),
        });
    }
    let u = shell_escape(udid);
    let cmd = match action {
        BiometricAction::Enroll => format!(
            "xcrun simctl spawn {u} notifyutil -s com.apple.BiometricKit.enrollmentChanged 1 -p com.apple.BiometricKit.enrollmentChanged"
        ),
        BiometricAction::Unenroll => format!(
            "xcrun simctl spawn {u} notifyutil -s com.apple.BiometricKit.enrollmentChanged 0 -p com.apple.BiometricKit.enrollmentChanged"
        ),
        BiometricAction::Match => {
            let key = match kind {
                BiometricKind::Touch => "com.apple.BiometricKit_Sim.fingerTouch.match",
                BiometricKind::Face => "com.apple.BiometricKit_Sim.pearl.match",
                BiometricKind::Optic => unreachable!(),
            };
            format!("xcrun simctl spawn {u} notifyutil -p {key}")
        }
        BiometricAction::NoMatch => {
            let key = match kind {
                BiometricKind::Touch => "com.apple.BiometricKit_Sim.fingerTouch.nomatch",
                BiometricKind::Face => "com.apple.BiometricKit_Sim.pearl.nomatch",
                BiometricKind::Optic => unreachable!(),
            };
            format!("xcrun simctl spawn {u} notifyutil -p {key}")
        }
    };
    Ok(cmd)
}

/// Extract the first JSON object or array from stdout even when macOS / `reims-vgpu`
/// (`RGFX: feature profile ...`) emits leading diagnostic lines.
pub fn parse_sim_json_tolerant(raw: &str, context: &str) -> Result<Value> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(IosmuxError::Parse {
            context: context.to_string(),
            detail: "empty output".into(),
        });
    }
    if let Ok(v) = serde_json::from_str::<Value>(trimmed)
        && (v.is_object() || v.is_array())
    {
        return Ok(v);
    }
    let start = match (trimmed.find('{'), trimmed.find('[')) {
        (Some(a), Some(b)) => a.min(b),
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => {
            return Err(IosmuxError::Parse {
                context: context.to_string(),
                detail: format!(
                    "no JSON object/array found in output: {}",
                    trimmed.chars().take(160).collect::<String>()
                ),
            });
        }
    };
    let slice = &trimmed[start..];
    if let Ok(v) = serde_json::from_str::<Value>(slice)
        && (v.is_object() || v.is_array())
    {
        return Ok(v);
    }
    let mut stream = serde_json::Deserializer::from_str(slice).into_iter::<Value>();
    if let Some(Ok(v)) = stream.next()
        && (v.is_object() || v.is_array())
    {
        return Ok(v);
    }
    Err(IosmuxError::Parse {
        context: context.to_string(),
        detail: format!("invalid JSON after preamble in `{context}`"),
    })
}

pub(crate) fn parse_launchctl_app_state(raw: &str, filter_bundle: Option<&str>) -> Value {
    let needle = filter_bundle
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let mut running = Vec::new();
    for line in raw.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        let pid = parts[0].parse::<u32>().ok();
        let status = parts[1].to_string();
        let label = parts[2..].join(" ");
        if let Some(ref q) = needle {
            if !label.to_ascii_lowercase().contains(q) {
                continue;
            }
        } else if pid.is_none() || !label.contains("UIKitApplication:") {
            continue;
        }
        running.push(json!({
            "pid": pid,
            "running": pid.is_some(),
            "last_exit_status": status,
            "label": label,
        }));
    }
    json!({
        "source": "simctl_launchctl",
        "filter": filter_bundle,
        "count": running.len(),
        "processes": running,
    })
}

pub(crate) fn parse_listapps_json(raw: &str) -> Result<Vec<InstalledApp>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let val = parse_sim_json_tolerant(trimmed, "simctl listapps")?;
    let Some(map) = val.as_object() else {
        return Err(IosmuxError::Parse {
            context: "simctl listapps".into(),
            detail: "expected top-level JSON object keyed by bundle identifier".into(),
        });
    };

    let mut apps = Vec::with_capacity(map.len());
    for (key, entry) in map {
        let bundle_id = entry
            .get("CFBundleIdentifier")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(key)
            .to_string();
        let name = entry
            .get("CFBundleDisplayName")
            .or_else(|| entry.get("CFBundleName"))
            .or_else(|| entry.get("CFBundleExecutable"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let app_type = entry
            .get("ApplicationType")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let version = entry
            .get("CFBundleShortVersionString")
            .or_else(|| entry.get("CFBundleVersion"))
            .and_then(json_value_to_string)
            .filter(|s| !s.is_empty());
        let bundle_path = entry
            .get("Path")
            .or_else(|| entry.get("Bundle"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(|s| s.strip_prefix("file://").unwrap_or(s).to_string());

        apps.push(InstalledApp {
            bundle_id,
            name,
            app_type,
            version,
            bundle_path,
        });
    }
    apps.sort_by(|a, b| a.bundle_id.cmp(&b.bundle_id));
    Ok(apps)
}

pub(crate) fn build_crashes_cmd(process_or_bundle: Option<&str>, limit: usize) -> String {
    let n = limit.clamp(1, 200);
    let filter = process_or_bundle
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!(" | grep -i -F -- {}", shell_escape(s)))
        .unwrap_or_default();
    format!(
        "ls -1t ~/Library/Logs/DiagnosticReports/*.ips ~/Library/Logs/DiagnosticReports/*.crash 2>/dev/null{filter} | head -n {n}"
    )
}

pub(crate) fn parse_sim_health_probe(
    raw: &str,
    udid: &str,
    cfg: &DeviceConfig,
    host: &HostConfig,
) -> (HealthStatus, String, Vec<String>) {
    let parts: Vec<&str> = raw.split("---IOSMUX_SEP---").map(str::trim).collect();
    let dev_section = parts.first().copied().unwrap_or("");
    let dev_line = if udid.is_empty() {
        ""
    } else {
        let paren_udid = format!("({udid})");
        dev_section
            .lines()
            .map(str::trim)
            .find(|line| line.contains(&paren_udid))
            .or_else(|| {
                dev_section
                    .lines()
                    .map(str::trim)
                    .find(|line| line.contains(udid))
            })
            .unwrap_or("")
    };
    let simslim_line = parts.get(1).copied().unwrap_or("");
    let disk_line = parts.get(2).copied().unwrap_or("");
    let mem_section = parts.get(3).copied().unwrap_or("");
    let dyld_section = parts.get(4).copied().unwrap_or("");

    let (mut status, mut summary) = if dev_line.is_empty() {
        (
            HealthStatus::Unavailable,
            format!("UDID {udid} not found on host"),
        )
    } else if dev_line.contains("(Booted)") {
        (HealthStatus::Ready, format!("Booted ({dev_line})"))
    } else {
        (HealthStatus::Parked, format!("Shutdown/idle ({dev_line})"))
    };

    let mut details = vec![
        format!("backend={:?}", cfg.sim_backend),
        format!("simslim={simslim_line}"),
        format!("disk={disk_line}"),
    ];

    if let Some(disk) = parse_df_disk_probe(disk_line) {
        let gate = evaluate_disk_gate(&disk, host.min_free_disk_gb);
        details.push(format!(
            "disk_free={:.2} GiB ({:.0}% used, gate>={} GiB)",
            gate.available_gb, gate.used_pct, gate.min_free_disk_gb
        ));
        if !gate.allowed {
            details.push(format!("WARN: {}", gate.reason));
            if status == HealthStatus::Ready {
                status = HealthStatus::Degraded;
                summary.push_str(" [low host disk]");
            }
        }
    }

    if let Some(mem) = parse_macos_memory_probe(mem_section) {
        let gate = evaluate_memory_gate(&mem, host.min_free_ram_pct);
        details.push(format!(
            "ram_free={:.1}% ({}/{} MiB, gate>={}%)",
            gate.free_pct, gate.available_mb, gate.total_mb, gate.min_free_ram_pct
        ));
        if !gate.allowed {
            details.push(format!("WARN: {}", gate.reason));
            if status == HealthStatus::Ready {
                status = HealthStatus::Degraded;
                summary.push_str(" [low host RAM]");
            }
        }
    }

    let dyld = analyze_dyld_shared_cache_probe(dyld_section);
    details.push(format!("dyld_shared_cache={}", dyld.detail));
    if let Some(warn) = dyld.warning {
        details.push(warn);
        if dyld.status == DyldCacheStatus::MissingOrUnshared && status == HealthStatus::Ready {
            status = HealthStatus::Degraded;
            summary.push_str(" [dyld_shared_cache missing/unshared]");
        }
    }

    (status, summary, details)
}

pub(crate) fn append_daemon_diagnosis_to_error(
    err: IosmuxError,
    diag: &DaemonLogDiagnosis,
) -> IosmuxError {
    if diag.findings.is_empty() {
        return err;
    }
    match err {
        IosmuxError::CommandFailed { cmd, stderr } => IosmuxError::CommandFailed {
            cmd,
            stderr: format!("{stderr}\n[simslim-log-diagnosis] {}", diag.summary),
        },
        other => IosmuxError::CommandFailed {
            cmd: "sim-driver".into(),
            stderr: format!("{other}\n[simslim-log-diagnosis] {}", diag.summary),
        },
    }
}

fn validate_locale_token<'a>(field: &str, raw: &'a str) -> Result<&'a str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') || trimmed.contains("..") {
        return Err(IosmuxError::Config(format!(
            "invalid {field} `{raw}`: must be a non-empty locale/language identifier"
        )));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '@' | '=' | ';' | '.'))
    {
        return Err(IosmuxError::Config(format!(
            "invalid {field} `{raw}`: contains disallowed characters"
        )));
    }
    Ok(trimmed)
}

fn validate_bundle_id_strict(field: &str, raw: &str) -> Result<String> {
    let bid = raw.trim();
    let valid_chars = !bid.is_empty()
        && !bid.starts_with('-')
        && !bid.contains("..")
        && bid
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
    if !valid_chars {
        return Err(IosmuxError::Config(format!(
            "invalid {field} bundle_id `{raw}`"
        )));
    }
    Ok(bid.to_string())
}

/// Build an `xcrun simctl spawn <udid> defaults write -g ...` command to update simulator
/// language and/or locale. Timezone changes are rejected explicitly because CoreSimulator shares
/// the host macOS timezone rather than maintaining a per-simulator timezone.
pub fn build_set_locale_cmd(
    udid: &str,
    language: Option<&str>,
    locale: Option<&str>,
    timezone: Option<&str>,
) -> Result<String> {
    if timezone.is_some_and(|tz| !tz.trim().is_empty()) {
        return Err(IosmuxError::Unsupported {
            driver: "sim".into(),
            op: "set_locale(timezone) — CoreSimulator shares the host macOS timezone".into(),
        });
    }
    let u = shell_escape(udid);
    let mut parts = Vec::new();
    if let Some(raw_lang) = language {
        let lang = validate_locale_token("language", raw_lang)?;
        parts.push(format!(
            "xcrun simctl spawn {u} defaults write -g AppleLanguages -array {}",
            shell_escape(lang)
        ));
    }
    if let Some(raw_loc) = locale {
        let loc = validate_locale_token("locale", raw_loc)?;
        parts.push(format!(
            "xcrun simctl spawn {u} defaults write -g AppleLocale -string {}",
            shell_escape(loc)
        ));
    }
    if parts.is_empty() {
        return Err(IosmuxError::Config(
            "set_locale requires at least one of `language` or `locale`".into(),
        ));
    }
    Ok(parts.join(" && "))
}

/// Build a command that terminates an app and clears its simulator data container contents while
/// preserving `.com.apple.mobile_container_manager.metadata.plist` so the app remains launchable.
pub fn build_clear_app_data_cmd(udid: &str, bundle_id: &str) -> Result<String> {
    let bid = validate_bundle_id_strict("clear_app_data", bundle_id)?;
    let u = shell_escape(udid);
    let b = shell_escape(&bid);
    Ok(format!(
        "xcrun simctl terminate {u} {b} 2>/dev/null || true; \
         c=$(xcrun simctl get_app_container {u} {b} data) && test -n \"$c\" && test -d \"$c\" && \
         find \"$c\" -mindepth 1 -maxdepth 1 ! -name '.com.apple.mobile_container_manager.metadata.plist' -exec rm -rf -- {{}} +"
    ))
}

/// Parse and strictly validate a simulator app-container remote path of the form
/// `<bundle_id>:<relative/path>` (rejecting absolute paths, `..`, backslashes, NUL, newlines).
pub fn parse_sim_container_remote_path(remote: &str) -> Result<(String, String)> {
    let (raw_bid, raw_rel) = remote.split_once(':').ok_or_else(|| {
        IosmuxError::Config(format!(
            "invalid simulator remote path `{remote}`: expected `<bundle_id>:<relative_path>` (e.g. `com.example.App:Documents/config.json`)"
        ))
    })?;
    let bid = validate_bundle_id_strict("remote_path", raw_bid)?;
    let rel = raw_rel.trim();
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.contains('\\')
        || rel.contains('\0')
        || rel.contains('\n')
        || rel.contains('\r')
    {
        return Err(IosmuxError::Config(format!(
            "invalid simulator container relative path `{rel}`: must be a relative path without control characters"
        )));
    }
    for segment in rel.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(IosmuxError::Config(format!(
                "invalid simulator container relative path `{rel}`: traversal or empty path segments are not allowed"
            )));
        }
    }
    Ok((bid, rel.to_string()))
}

pub(crate) fn build_sim_file_push_local_cmd(
    udid: &str,
    local: &Path,
    bundle_id: &str,
    rel_path: &str,
) -> String {
    let u = shell_escape(udid);
    let b = shell_escape(bundle_id);
    let r = shell_escape(rel_path);
    let l = shell_escape(&local.to_string_lossy());
    format!(
        "c=$(xcrun simctl get_app_container {u} {b} data) && test -n \"$c\" && \
         dst=\"$c/\"{r} && mkdir -p \"$(dirname \"$dst\")\" && cp -f -- {l} \"$dst\""
    )
}

pub(crate) fn build_sim_file_push_ssh_script(
    udid: &str,
    b64: &str,
    bundle_id: &str,
    rel_path: &str,
) -> String {
    let u = shell_escape(udid);
    let b = shell_escape(bundle_id);
    let r = shell_escape(rel_path);
    let mut script = format!(
        "set -e\nc=$(xcrun simctl get_app_container {u} {b} data)\ntest -n \"$c\"\ndst=\"$c/\"{r}\nmkdir -p \"$(dirname \"$dst\")\"\nbase64 -d <<'__IOSMUX_PUSH_EOF__' > \"$dst\"\n"
    );
    for chunk in b64.as_bytes().chunks(76) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            script.push_str(line);
            script.push('\n');
        }
    }
    script.push_str("__IOSMUX_PUSH_EOF__\n");
    script
}

pub(crate) fn build_sim_file_pull_local_cmd(
    udid: &str,
    bundle_id: &str,
    rel_path: &str,
    local: &Path,
) -> String {
    let u = shell_escape(udid);
    let b = shell_escape(bundle_id);
    let r = shell_escape(rel_path);
    let l = shell_escape(&local.to_string_lossy());
    format!(
        "c=$(xcrun simctl get_app_container {u} {b} data) && test -n \"$c\" && \
         src=\"$c/\"{r} && test -f \"$src\" && cp -f -- \"$src\" {l}"
    )
}

pub(crate) fn build_sim_file_pull_ssh_cmd(udid: &str, bundle_id: &str, rel_path: &str) -> String {
    let u = shell_escape(udid);
    let b = shell_escape(bundle_id);
    let r = shell_escape(rel_path);
    format!(
        "c=$(xcrun simctl get_app_container {u} {b} data) && test -n \"$c\" && \
         src=\"$c/\"{r} && test -f \"$src\" && cat -- \"$src\""
    )
}

/// Build a CoreSimulator Darwin notification command for hardware events handled via `notifyutil`.
pub fn build_sim_hardware_notify_cmd(udid: &str, action: HardwareAction) -> Option<String> {
    let note = match action {
        HardwareAction::Shake => "com.apple.UIKit.SimulatorShake",
        HardwareAction::MemoryWarning => "UISimulatedMemoryWarningNotification",
        _ => return None,
    };
    Some(format!(
        "xcrun simctl spawn {} notifyutil -p {note}",
        shell_escape(udid)
    ))
}

const SIM_REC_DIR_PREAMBLE: &str = r#"rec_dir="${TMPDIR:-/tmp}/iosmux-rec-$(id -u)"; mkdir -p -m 0700 "$rec_dir" && [ -d "$rec_dir" ] && [ ! -L "$rec_dir" ] && [ -O "$rec_dir" ] || { echo "unsafe recording runtime directory" >&2; exit 1; }"#;

pub(crate) fn build_sim_record_video_start_cmd(
    udid: &str,
    rec_key: &str,
    out_path: &str,
    max_secs: Option<u32>,
) -> String {
    let u = shell_escape(udid);
    let key = shell_escape(rec_key);
    let out = shell_escape(out_path);
    let max_guard = match max_secs.map(|s| s.clamp(1, 3600)) {
        Some(secs) => format!(
            " (sleep {secs}; if ps -p \"$rec_pid\" -o command= 2>/dev/null | grep -q 'recordVideo'; then kill -INT \"$rec_pid\" 2>/dev/null || true; fi) >/dev/null 2>&1 </dev/null & echo \"$!\" > \"$wf\";"
        ),
        None => String::new(),
    };
    format!(
        "{SIM_REC_DIR_PREAMBLE}; \
         pf=\"$rec_dir/\"{key}\".pid\"; wf=\"$rec_dir/\"{key}\".wd.pid\"; \
         mkdir -p \"$(dirname {out})\"; \
         if [ -f \"$wf\" ]; then old_w=$(cat \"$wf\" 2>/dev/null || true); [ -n \"$old_w\" ] && kill -TERM \"$old_w\" 2>/dev/null || true; rm -f \"$wf\"; fi; \
         if [ -f \"$pf\" ]; then old=$(cat \"$pf\" 2>/dev/null || true); if [ -n \"$old\" ] && ps -p \"$old\" -o command= 2>/dev/null | grep -q 'recordVideo'; then kill -INT \"$old\" 2>/dev/null || true; fi; rm -f \"$pf\"; fi; \
         nohup xcrun simctl io {u} recordVideo --codec=h264 --force {out} >/dev/null 2>&1 </dev/null & \
         rec_pid=$!; sleep 0.25; \
         if ! kill -0 \"$rec_pid\" 2>/dev/null; then echo \"simctl recordVideo exited immediately\" >&2; exit 1; fi; \
         echo \"$rec_pid\" > \"$pf\";{max_guard} echo \"$rec_pid\""
    )
}

pub(crate) fn build_sim_record_video_stop_cmd(rec_key: &str, out_path: &str) -> String {
    let key = shell_escape(rec_key);
    let out = shell_escape(out_path);
    format!(
        "{SIM_REC_DIR_PREAMBLE}; \
         pf=\"$rec_dir/\"{key}\".pid\"; wf=\"$rec_dir/\"{key}\".wd.pid\"; \
         if [ -f \"$wf\" ]; then wd_pid=$(cat \"$wf\" 2>/dev/null || true); [ -n \"$wd_pid\" ] && kill -TERM \"$wd_pid\" 2>/dev/null || true; rm -f \"$wf\"; fi; \
         if [ -f \"$pf\" ]; then \
           rec_pid=$(cat \"$pf\" 2>/dev/null || true); \
           if [ -n \"$rec_pid\" ] && ps -p \"$rec_pid\" -o command= 2>/dev/null | grep -q 'recordVideo'; then \
             kill -INT \"$rec_pid\" 2>/dev/null || true; \
             i=0; while kill -0 \"$rec_pid\" 2>/dev/null && [ $i -lt 150 ]; do sleep 0.1; i=$((i+1)); done; \
             if ps -p \"$rec_pid\" -o command= 2>/dev/null | grep -q 'recordVideo'; then kill -TERM \"$rec_pid\" 2>/dev/null || true; fi; \
           fi; \
           rm -f \"$pf\"; \
         fi; \
         if [ -f {out} ]; then wc -c < {out} | tr -d ' '; else echo 0; fi"
    )
}

pub(crate) fn build_sim_record_video_status_cmd(rec_key: &str, out_path: &str) -> String {
    let key = shell_escape(rec_key);
    let out = shell_escape(out_path);
    format!(
        "{SIM_REC_DIR_PREAMBLE}; \
         pf=\"$rec_dir/\"{key}\".pid\"; \
         running=0; pid=''; \
         if [ -f \"$pf\" ]; then pid=$(cat \"$pf\" 2>/dev/null || true); if [ -n \"$pid\" ] && ps -p \"$pid\" -o command= 2>/dev/null | grep -q 'recordVideo'; then running=1; fi; fi; \
         bytes=0; if [ -f {out} ]; then bytes=$(wc -c < {out} | tr -d ' '); fi; \
         printf 'running=%s pid=%s bytes=%s\\n' \"$running\" \"$pid\" \"$bytes\""
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{UiOp, build_backend_command};
    use iosmux_core::{SimBackend, diagnose_disabled_daemon_logs, scrub_secret_in_error};

    #[test]
    fn defaults_commands_shell_escape_and_validate_types() {
        let rd = build_defaults_read_cmd("UDID-1", "com.example.App", None).unwrap();
        assert!(rd.contains("xcrun simctl get_app_container"));
        assert!(rd.contains("plutil -convert json"));

        let wr = build_defaults_write_cmd(
            "UDID-1",
            "com.example.App",
            "feature_flag",
            "true",
            Some("bool"),
        )
        .unwrap();
        assert!(wr.contains("-bool"));
        assert!(wr.contains("feature_flag"));

        let bad = build_defaults_write_cmd("UDID-1", "com.example.App", "k", "v", Some("binary"));
        assert!(bad.is_err());

        let del = build_defaults_delete_cmd("UDID-1", "com.example.App", "feature_flag").unwrap();
        assert!(del.contains("defaults delete"));
    }

    #[test]
    fn tolerant_json_strips_reims_rgfx_banner_and_parses_launchctl() {
        let noisy = "RGFX: feature profile 10002: the guest's Metal has the MTLArchitecture class (logged once a process)\n{\"com.apple.Preferences\":{\"CFBundleDisplayName\":\"Settings\",\"ApplicationType\":\"System\"}}";
        let apps = parse_listapps_json(noisy).expect("should ignore RGFX banner");
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].bundle_id, "com.apple.Preferences");
        assert_eq!(apps[0].name, "Settings");

        let lctl = "PID\tStatus\tLabel\n-\t0\tcom.apple.background\n4812\t0\tUIKitApplication:com.apple.Preferences[abc1][rb-legacy]\n";
        let st = parse_launchctl_app_state(lctl, Some("com.apple.Preferences"));
        assert_eq!(st["count"], 1);
        assert_eq!(st["processes"][0]["pid"], 4812);
        assert_eq!(st["processes"][0]["running"], true);
    }

    #[test]
    fn ssh_control_master_args_use_xdg_runtime_dir_and_fallback() {
        let xdg_dir = resolve_ssh_control_dir(Some("/run/user/1000"));
        assert_eq!(xdg_dir, PathBuf::from("/run/user/1000/iosmux"));

        let fallback_none = resolve_ssh_control_dir(None);
        assert_eq!(fallback_none, PathBuf::from("/tmp/iosmux"));

        let fallback_empty = resolve_ssh_control_dir(Some("   "));
        assert_eq!(fallback_empty, PathBuf::from("/tmp/iosmux"));

        let args = build_ssh_args(&xdg_dir, "macbox", "xcrun simctl list");
        assert_eq!(
            args,
            vec![
                "-o",
                "ControlMaster=auto",
                "-o",
                "ControlPath=/run/user/1000/iosmux/ssh-%C",
                "-o",
                "ControlPersist=120s",
                "-o",
                "ServerAliveInterval=15",
                "-o",
                "ServerAliveCountMax=3",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=15",
                "--",
                "macbox",
                "xcrun simctl list",
            ]
        );
    }

    #[test]
    fn simslim_cmd_v019_handles_booted_shutdown_profile_timeout_and_validation() {
        let udid = "11111111-2222-3333-4444-555555555555";
        let custom = vec![
            "pim".to_string(),
            "search".to_string(),
            "cloudkit".to_string(),
        ];

        // Already booted in Auto mode uses --udid <U> --no-reboot (never forces reboot)
        let auto_booted = build_simslim_cmd(
            udid,
            SimslimMode::Auto,
            &custom,
            Some("ci-lean.json"),
            180,
            true,
        )
        .unwrap();
        assert!(auto_booted.contains(
            "SIMSLIM_BOOT_TIMEOUT=180 simslim auto --udid 11111111-2222-3333-4444-555555555555 --no-reboot --profile ci-lean.json --except pim,search,cloudkit"
        ));
        assert!(auto_booted.contains(
            "SIMSLIM_BOOT_TIMEOUT=180 simslim on --udid 11111111-2222-3333-4444-555555555555 --no-reboot --profile ci-lean.json --except pim,search,cloudkit"
        ));

        // Already booted in Auto mode with empty except & no profile
        let auto_empty = build_simslim_cmd(udid, SimslimMode::Auto, &[], None, 0, true).unwrap();
        assert!(auto_empty.contains(
            "SIMSLIM_BOOT_TIMEOUT=180 simslim auto --udid 11111111-2222-3333-4444-555555555555 --no-reboot 2>/dev/null || "
        ));
        assert!(!auto_empty.contains("--except"));
        assert!(!auto_empty.contains("--profile"));

        // Already booted in Manual mode
        let manual_booted =
            build_simslim_cmd(udid, SimslimMode::Manual, &custom, None, 240, true).unwrap();
        assert_eq!(
            manual_booted,
            "SIMSLIM_BOOT_TIMEOUT=240 simslim on --udid 11111111-2222-3333-4444-555555555555 --no-reboot --except pim,search,cloudkit 2>/dev/null || true"
        );

        // Shutdown simulator uses `simslim on --udid <U> --no-boot` BEFORE boot
        let shutdown_cmd = build_simslim_cmd(
            udid,
            SimslimMode::Auto,
            &custom,
            Some("/Users/mini/.config/simslim/ci.json"),
            200,
            false,
        )
        .unwrap();
        assert_eq!(
            shutdown_cmd,
            "SIMSLIM_BOOT_TIMEOUT=200 simslim on --udid 11111111-2222-3333-4444-555555555555 --no-boot --profile /Users/mini/.config/simslim/ci.json --except pim,search,cloudkit 2>/dev/null || true"
        );

        // Prepare script places `simslim on --udid <U> --no-boot` BEFORE `xcrun simctl boot`
        let host = HostConfig {
            simslim_mode: SimslimMode::Auto,
            simslim_except: custom.clone(),
            simslim_profile: Some("ci-lean.json".into()),
            boot_timeout_secs: 210,
            ..Default::default()
        };
        let shutdown_prepare = build_prepare_boot_and_slim_script(udid, &host, false).unwrap();
        assert!(shutdown_prepare.starts_with("export SIMSLIM_BOOT_TIMEOUT=210;"));
        let slim_pos = shutdown_prepare
            .find("simslim on --udid 11111111-2222-3333-4444-555555555555 --no-boot")
            .expect("shutdown prepare must invoke simslim on --no-boot");
        let boot_pos = shutdown_prepare
            .find("xcrun simctl boot 11111111-2222-3333-4444-555555555555")
            .expect("shutdown prepare must invoke simctl boot");
        assert!(
            slim_pos < boot_pos,
            "simslim on --no-boot must run BEFORE xcrun simctl boot"
        );

        let booted_prepare = build_prepare_boot_and_slim_script(udid, &host, true).unwrap();
        assert!(booted_prepare.contains("export SIMSLIM_BOOT_TIMEOUT=210;"));
        assert!(booted_prepare.contains(
            "simslim auto --udid 11111111-2222-3333-4444-555555555555 --no-reboot --profile ci-lean.json"
        ));
        assert!(!booted_prepare.contains("--no-boot"));

        // Off mode returns "true"
        assert_eq!(
            build_simslim_cmd(udid, SimslimMode::Off, &custom, None, 180, true).unwrap(),
            "true"
        );

        // Profile validation rejects shell metacharacters, leading dashes, traversal, and empty strings
        for bad in [
            "",
            "   ",
            "--evil",
            "-p",
            "ci;rm -rf /",
            "ci$(whoami).json",
            "ci`id`.json",
            "ci|cat.json",
            "ci&bg.json",
            "ci space.json",
            "../escape.json",
        ] {
            assert!(
                validate_simslim_profile(bad).is_err(),
                "expected validate_simslim_profile to reject `{bad:?}`"
            );
            assert!(
                build_simslim_cmd(udid, SimslimMode::Auto, &[], Some(bad), 180, true).is_err(),
                "expected build_simslim_cmd to reject profile `{bad:?}`"
            );
        }
    }

    #[test]
    fn logs_script_and_secret_redaction_behave_safely() {
        let with_bundle = build_logs_script("UDID-123", Some("com.acme.DemoApp"), 150);
        assert!(with_bundle.contains(
            "xcrun simctl spawn UDID-123 log show --style compact --last 2m --predicate"
        ));
        assert!(with_bundle.contains("com.acme.DemoApp"));
        assert!(with_bundle.contains("DemoApp"));
        assert!(with_bundle.ends_with("| tail -n 150"));

        let without_bundle = build_logs_script("UDID-123", None, 0);
        assert!(without_bundle.contains(
            "xcrun simctl spawn UDID-123 log show --style compact --last 2m | tail -n 1"
        ));

        let leaked = IosmuxError::CommandFailed {
            cmd: "agent-device type topsecret123".into(),
            stderr: "failed typing topsecret123 on field".into(),
        };
        let sanitized = scrub_secret_in_error(leaked, "topsecret123");
        let rendered = sanitized.to_string();
        assert!(!rendered.contains("topsecret123"));
        assert!(rendered.contains("[REDACTED]"));
    }

    #[test]
    fn build_status_bar_cmd_handles_clear_and_overrides() {
        let clear = StatusBarSpec {
            clear: true,
            time: Some("9:41".into()),
            ..Default::default()
        };
        assert_eq!(
            build_status_bar_cmd("UDID-1", &clear),
            "xcrun simctl status_bar UDID-1 clear"
        );

        let override_spec = StatusBarSpec {
            clear: false,
            time: Some("9:41".into()),
            data_network: Some("5g".into()),
            wifi_bars: Some(3),
            cellular_bars: Some(4),
            battery_state: Some("charged".into()),
            battery_level: Some(100),
            operator_name: Some("Acme Wireless".into()),
        };
        assert_eq!(
            build_status_bar_cmd("UDID-1", &override_spec),
            "xcrun simctl status_bar UDID-1 override --time 9:41 --dataNetwork 5g --wifiBars 3 --cellularBars 4 --batteryState charged --batteryLevel 100 --operatorName 'Acme Wireless'"
        );

        let clear_operator = StatusBarSpec {
            operator_name: Some(String::new()),
            ..Default::default()
        };
        assert_eq!(
            build_status_bar_cmd("UDID-1", &clear_operator),
            "xcrun simctl status_bar UDID-1 override --operatorName ''"
        );
    }

    #[test]
    fn build_privacy_cmd_formats_actions_and_validates_service() {
        assert_eq!(
            build_privacy_cmd(
                "UDID-1",
                PrivacyAction::Grant,
                "photos",
                Some("com.acme.App")
            )
            .unwrap(),
            "xcrun simctl privacy UDID-1 grant photos com.acme.App"
        );
        assert_eq!(
            build_privacy_cmd(
                "UDID-1",
                PrivacyAction::Revoke,
                "camera",
                Some("com.acme.App")
            )
            .unwrap(),
            "xcrun simctl privacy UDID-1 revoke camera com.acme.App"
        );
        assert_eq!(
            build_privacy_cmd("UDID-1", PrivacyAction::Reset, "all", None).unwrap(),
            "xcrun simctl privacy UDID-1 reset all"
        );
        assert!(matches!(
            build_privacy_cmd("UDID-1", PrivacyAction::Grant, "  ", Some("com.acme.App")),
            Err(IosmuxError::Config(_))
        ));
        assert!(
            matches!(
                build_privacy_cmd("UDID-1", PrivacyAction::Reset, "all", Some("   ")),
                Err(IosmuxError::Config(_))
            ),
            "whitespace-only bundle_id must be rejected instead of wiping simulator-wide TCC"
        );
        assert!(
            matches!(
                build_privacy_cmd("UDID-1", PrivacyAction::Reset, "all", Some("")),
                Err(IosmuxError::Config(_))
            ),
            "empty Some(\"\") bundle_id must be rejected instead of wiping simulator-wide TCC"
        );
    }

    #[test]
    fn build_location_cmd_supports_point_clear_route_and_rejects_scenario() {
        assert_eq!(
            build_location_cmd(
                "sim1",
                "UDID-1",
                &LocationSpec::Point {
                    lat: 37.7749,
                    lon: -122.4194,
                }
            )
            .unwrap(),
            "xcrun simctl location UDID-1 set 37.7749,-122.4194"
        );

        assert_eq!(
            build_location_cmd("sim1", "UDID-1", &LocationSpec::Clear).unwrap(),
            "xcrun simctl location UDID-1 clear"
        );

        assert_eq!(
            build_location_cmd(
                "sim1",
                "UDID-1",
                &LocationSpec::Route {
                    waypoints: vec![(37.7749, -122.4194), (37.7849, -122.4094)],
                    speed_mps: Some(12.5),
                    interval_secs: Some(1.0),
                }
            )
            .unwrap(),
            "xcrun simctl location UDID-1 start --speed=12.5 --interval=1 37.7749,-122.4194 37.7849,-122.4094"
        );

        let scenario_err = build_location_cmd(
            "sim1",
            "UDID-1",
            &LocationSpec::Scenario {
                name: "City Run".into(),
            },
        )
        .unwrap_err();
        assert!(matches!(scenario_err, IosmuxError::Unsupported { .. }));

        let empty_route_err = build_location_cmd(
            "sim1",
            "UDID-1",
            &LocationSpec::Route {
                waypoints: vec![],
                speed_mps: None,
                interval_secs: None,
            },
        )
        .unwrap_err();
        assert!(matches!(empty_route_err, IosmuxError::Config(_)));
    }

    #[test]
    fn build_launch_cmd_exports_validated_env_and_args() {
        let mut opts = LaunchOptions {
            args: vec![
                "-AppleLanguages".into(),
                "(ko)".into(),
                "--greeting=hi there".into(),
            ],
            env: std::collections::BTreeMap::new(),
            terminate_running: true,
        };
        opts.env
            .insert("API_BASE".into(), "https://example.com".into());
        opts.env
            .insert("FEATURE_FLAG_1".into(), "hello world".into());

        let cmd = build_launch_cmd("UDID-1", "com.acme.Demo", &opts).unwrap();
        assert_eq!(
            cmd,
            "export SIMCTL_CHILD_API_BASE=https://example.com; \
             export SIMCTL_CHILD_FEATURE_FLAG_1='hello world'; \
             xcrun simctl launch --terminate-running-process UDID-1 com.acme.Demo -AppleLanguages '(ko)' '--greeting=hi there'"
        );

        let plain = build_launch_cmd("UDID-1", "com.acme.Demo", &LaunchOptions::default()).unwrap();
        assert_eq!(plain, "xcrun simctl launch UDID-1 com.acme.Demo");

        // Reject invalid env keys (shell injection / bad identifier)
        let mut bad_opts = LaunchOptions::default();
        bad_opts.env.insert("BAD;KEY".into(), "1".into());
        assert!(matches!(
            build_launch_cmd("UDID-1", "com.acme.Demo", &bad_opts),
            Err(IosmuxError::Config(_))
        ));

        let mut digit_key = LaunchOptions::default();
        digit_key.env.insert("1BAD".into(), "1".into());
        assert!(matches!(
            build_launch_cmd("UDID-1", "com.acme.Demo", &digit_key),
            Err(IosmuxError::Config(_))
        ));
    }

    #[test]
    fn parse_listapps_json_extracts_sorted_installed_apps() {
        let raw = r#"{
            "com.example.MyApp": {
                "ApplicationType": "User",
                "Bundle": "file:///Users/mini/Library/MyApp.app/",
                "CFBundleDisplayName": "My App",
                "CFBundleIdentifier": "com.example.MyApp",
                "CFBundleShortVersionString": "2.4.1",
                "CFBundleVersion": "241",
                "Path": "/Users/mini/Library/MyApp.app"
            },
            "com.apple.Preferences": {
                "ApplicationType": "System",
                "Bundle": "file:///Library/Preferences.app/",
                "CFBundleName": "Settings",
                "CFBundleVersion": "1.0"
            }
        }"#;

        let apps = parse_listapps_json(raw).unwrap();
        assert_eq!(apps.len(), 2);

        assert_eq!(apps[0].bundle_id, "com.apple.Preferences");
        assert_eq!(apps[0].name, "Settings");
        assert_eq!(apps[0].app_type, "System");
        assert_eq!(apps[0].version.as_deref(), Some("1.0"));
        assert_eq!(
            apps[0].bundle_path.as_deref(),
            Some("/Library/Preferences.app/")
        );

        assert_eq!(apps[1].bundle_id, "com.example.MyApp");
        assert_eq!(apps[1].name, "My App");
        assert_eq!(apps[1].app_type, "User");
        assert_eq!(apps[1].version.as_deref(), Some("2.4.1"));
        assert_eq!(
            apps[1].bundle_path.as_deref(),
            Some("/Users/mini/Library/MyApp.app")
        );

        assert!(parse_listapps_json("   ").unwrap().is_empty());
        assert!(matches!(
            parse_listapps_json("[]"),
            Err(IosmuxError::Parse { .. })
        ));
    }

    #[test]
    fn build_a11y_biometric_and_longpress_commands() {
        let a11y = A11ySettings {
            increase_contrast: Some(true),
            reduce_transparency: Some(false),
            reduce_motion: Some(true),
        };
        assert_eq!(
            build_a11y_settings_cmd("UDID-1", &a11y).as_deref(),
            Some(
                "xcrun simctl ui UDID-1 increase_contrast enabled && \
                 xcrun simctl ui UDID-1 reduce_transparency disabled && \
                 xcrun simctl ui UDID-1 reduce_motion enabled"
            )
        );
        assert!(build_a11y_settings_cmd("UDID-1", &A11ySettings::default()).is_none());

        assert_eq!(
            build_biometric_cmd(
                "sim1",
                "UDID-1",
                BiometricAction::Match,
                BiometricKind::Face
            )
            .unwrap(),
            "xcrun simctl spawn UDID-1 notifyutil -p com.apple.BiometricKit_Sim.pearl.match"
        );
        assert_eq!(
            build_biometric_cmd(
                "sim1",
                "UDID-1",
                BiometricAction::NoMatch,
                BiometricKind::Touch
            )
            .unwrap(),
            "xcrun simctl spawn UDID-1 notifyutil -p com.apple.BiometricKit_Sim.fingerTouch.nomatch"
        );
        assert_eq!(
            build_biometric_cmd(
                "sim1",
                "UDID-1",
                BiometricAction::Enroll,
                BiometricKind::Face
            )
            .unwrap(),
            "xcrun simctl spawn UDID-1 notifyutil -s com.apple.BiometricKit.enrollmentChanged 1 -p com.apple.BiometricKit.enrollmentChanged"
        );
        assert_eq!(
            build_biometric_cmd(
                "sim1",
                "UDID-1",
                BiometricAction::Unenroll,
                BiometricKind::Touch
            )
            .unwrap(),
            "xcrun simctl spawn UDID-1 notifyutil -s com.apple.BiometricKit.enrollmentChanged 0 -p com.apple.BiometricKit.enrollmentChanged"
        );
        assert!(matches!(
            build_biometric_cmd(
                "sim1",
                "UDID-1",
                BiometricAction::Match,
                BiometricKind::Optic
            ),
            Err(IosmuxError::Unsupported { .. })
        ));

        let (bin, args) = build_backend_command(
            SimBackend::AgentDevice,
            Some("agent-device"),
            Some("UDID-1"),
            HostTransport::Ssh,
            (402.0, 874.0),
            &UiOp::LongPressPoint {
                x: "120.0".into(),
                y: "240.0".into(),
                duration_ms: 800,
            },
        );
        assert_eq!(bin, "agent-device");
        assert_eq!(
            args,
            vec!["--udid", "UDID-1", "longpress", "120.0", "240.0", "800"]
        );
    }

    #[test]
    fn health_probe_parses_ram_headroom_and_dyld_shared_cache_warning() {
        let dcfg: DeviceConfig = serde_json::from_value(json!({
            "id": "sim-iphone",
            "driver": "sim",
            "kind": "iphone_sim",
            "udid": "UDID-1"
        }))
        .unwrap();
        let host = HostConfig {
            min_free_ram_pct: 15,
            ..Default::default()
        };

        // Case 1: Booted + healthy RAM (20%) + missing dyld_shared_cache -> Degraded with warning
        let raw_missing_dyld = "\
    iPhone 17 Pro (UDID-1) (Booted)
---IOSMUX_SEP---
simslim 0.18.0
---IOSMUX_SEP---
/dev/disk3s1 228Gi 110Gi 100Gi 53% /
---IOSMUX_SEP---
17179869184
Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free: 50000.
Pages inactive: 150000.
Pages speculative: 9715.
---IOSMUX_SEP---
DYLD_CACHE_FILES=missing
";
        let (status, summary, details) =
            parse_sim_health_probe(raw_missing_dyld, "UDID-1", &dcfg, &host);
        assert_eq!(status, HealthStatus::Degraded);
        assert!(summary.contains("dyld_shared_cache"));
        assert!(details.iter().any(|d| d.contains("ram_free=20.0%")));
        assert!(
            details
                .iter()
                .any(|d| d.contains("dyld_shared_cache update --all"))
        );

        // Case 2: Booted + healthy RAM + present dyld_shared_cache -> Ready
        let raw_ok =
            raw_missing_dyld.replace("DYLD_CACHE_FILES=missing", "DYLD_CACHE_FILES=present");
        let (status_ok, _, details_ok) = parse_sim_health_probe(&raw_ok, "UDID-1", &dcfg, &host);
        assert_eq!(status_ok, HealthStatus::Ready);
        assert!(details_ok.iter().any(|d| d == "dyld_shared_cache=present"));

        // Case 3: Multi-device full `xcrun simctl list devices` output distinguishes
        // overlapping prefixes (UDID-1 vs UDID-10), Booted vs Shutdown, and missing UDIDs.
        let raw_multi = "\
== Devices ==
-- iOS 26.2 --
    iPhone 17 Pro Max (UDID-10) (Shutdown)
    iPhone 17 Pro (UDID-1) (Booted)
    iPad Pro 13-inch (M5) (UDID-2) (Shutdown)
---IOSMUX_SEP---
simslim 0.18.0
---IOSMUX_SEP---
/dev/disk3s1 228Gi 110Gi 100Gi 53% /
---IOSMUX_SEP---
17179869184
Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free: 50000.
Pages inactive: 150000.
Pages speculative: 9715.
---IOSMUX_SEP---
DYLD_CACHE_FILES=present
";
        let (st1, sum1, _) = parse_sim_health_probe(raw_multi, "UDID-1", &dcfg, &host);
        assert_eq!(st1, HealthStatus::Ready);
        assert!(sum1.contains("iPhone 17 Pro (UDID-1) (Booted)"));

        let (st10, sum10, _) = parse_sim_health_probe(raw_multi, "UDID-10", &dcfg, &host);
        assert_eq!(st10, HealthStatus::Parked);
        assert!(sum10.contains("iPhone 17 Pro Max (UDID-10) (Shutdown)"));

        let (st2, sum2, _) = parse_sim_health_probe(raw_multi, "UDID-2", &dcfg, &host);
        assert_eq!(st2, HealthStatus::Parked);
        assert!(sum2.contains("iPad Pro 13-inch (M5) (UDID-2) (Shutdown)"));

        // Case 4: Low host disk headroom (POSIX `df -Pk` and macOS `df -h`) degrades Ready -> Degraded
        let raw_low_disk_pk = raw_ok.replace(
            "/dev/disk3s1 228Gi 110Gi 100Gi 53% /",
            "/dev/disk1s1 167772160 150000000 939008 100% /System/Volumes/Data",
        );
        let (st_disk, sum_disk, det_disk) =
            parse_sim_health_probe(&raw_low_disk_pk, "UDID-1", &dcfg, &host);
        assert_eq!(st_disk, HealthStatus::Degraded);
        assert!(sum_disk.contains("[low host disk]"));
        assert!(det_disk.iter().any(|d| d.starts_with("disk_free=0.90 GiB")));
        assert!(det_disk.iter().any(|d| d.contains("min_free_disk_gb")));

        let raw_low_disk_mac_h = raw_ok.replace(
            "/dev/disk3s1 228Gi 110Gi 100Gi 53% /",
            "/dev/disk1s1 160Gi 143Gi 917Mi 100% 1.3M 9.4M 12% /System/Volumes/Data",
        );
        let (st_disk_h, sum_disk_h, _) =
            parse_sim_health_probe(&raw_low_disk_mac_h, "UDID-1", &dcfg, &host);
        assert_eq!(st_disk_h, HealthStatus::Degraded);
        assert!(sum_disk_h.contains("[low host disk]"));

        // Disabling `min_free_disk_gb = 0` keeps low-disk host Ready (advisory telemetry only).
        let host_no_disk_gate = HostConfig {
            min_free_ram_pct: 15,
            min_free_disk_gb: 0,
            ..Default::default()
        };
        let (st_disabled, sum_disabled, _) =
            parse_sim_health_probe(&raw_low_disk_pk, "UDID-1", &dcfg, &host_no_disk_gate);
        assert_eq!(st_disabled, HealthStatus::Ready);
        assert!(!sum_disabled.contains("[low host disk]"));

        let (st_missing, sum_missing, _) =
            parse_sim_health_probe(raw_multi, "UDID-MISSING", &dcfg, &host);
        assert_eq!(st_missing, HealthStatus::Unavailable);
        assert!(sum_missing.contains("UDID-MISSING"));
    }

    #[test]
    fn enriches_errors_with_disabled_daemon_diagnosis() {
        let diag = diagnose_disabled_daemon_logs(
            "Error: XPC connection to com.apple.storekitd invalidated",
            &["pim".into()],
        );
        let enriched = append_daemon_diagnosis_to_error(
            IosmuxError::CommandFailed {
                cmd: "simctl launch".into(),
                stderr: "exit 1".into(),
            },
            &diag,
        );
        let msg = enriched.to_string();
        assert!(msg.contains("[simslim-log-diagnosis]"));
        assert!(msg.contains("store"));
    }

    #[test]
    fn defaults_commands_prevent_shell_injection_and_path_traversal() {
        // Regression test: `com.a$(id)` MUST be single-quoted outside double quotes.
        let rd_key = build_defaults_read_cmd("UDID-1", "com.a$(id)", Some("token")).unwrap();
        assert!(
            rd_key.contains("\"$c/Library/Preferences/\"'com.a$(id)'\".plist\""),
            "expected single-quoted bundle_id outside double quotes, got: {rd_key}"
        );
        assert!(
            !rd_key.contains("\"$c/Library/Preferences/com.a$(id).plist\""),
            "bundle_id must never be interpolated inside double quotes: {rd_key}"
        );

        let rd_all = build_defaults_read_cmd("UDID-1", "com.a$(id)", None).unwrap();
        assert!(
            rd_all.contains("\"$c/Library/Preferences/\"'com.a$(id)'\".plist\""),
            "got: {rd_all}"
        );

        for bad in ["", "  ", "a/b", "a\\b", "a..b", "a\0b", "a\nb", "a\rb"] {
            assert!(
                build_defaults_read_cmd("UDID-1", bad, Some("k")).is_err(),
                "defaults_read should reject `{bad:?}`"
            );
            assert!(
                build_defaults_write_cmd("UDID-1", bad, "k", "v", None).is_err(),
                "defaults_write should reject `{bad:?}`"
            );
            assert!(
                build_defaults_delete_cmd("UDID-1", bad, "k").is_err(),
                "defaults_delete should reject `{bad:?}`"
            );
        }
    }

    #[test]
    fn crashes_cmd_prevents_grep_flag_and_regex_injection() {
        let cmd = build_crashes_cmd(Some("-e.*"), 10);
        assert!(cmd.contains("| grep -i -F -- '-e.*'"), "got: {cmd}");
    }

    #[test]
    fn locale_clear_data_file_transfer_and_hardware_builders_validate_inputs() {
        let loc = build_set_locale_cmd("UDID-1", Some("ko-KR"), Some("ko_KR"), None).unwrap();
        assert!(loc.contains("defaults write -g AppleLanguages -array ko-KR"));
        assert!(loc.contains("defaults write -g AppleLocale -string ko_KR"));
        assert!(build_set_locale_cmd("UDID-1", None, None, None).is_err());
        assert!(matches!(
            build_set_locale_cmd("UDID-1", Some("en"), None, Some("Asia/Seoul")),
            Err(IosmuxError::Unsupported { .. })
        ));
        assert!(build_set_locale_cmd("UDID-1", Some("en;rm -rf /"), None, None).is_err());

        let clear = build_clear_app_data_cmd("UDID-1", "com.example.App").unwrap();
        assert!(clear.contains("xcrun simctl terminate UDID-1 com.example.App"));
        assert!(clear.contains(".com.apple.mobile_container_manager.metadata.plist"));
        assert!(build_clear_app_data_cmd("UDID-1", "com.a/../b").is_err());
        assert!(
            build_clear_app_data_cmd("UDID-1", "--all").is_err(),
            "leading dash bundle_id must be rejected"
        );

        let (bid, rel) =
            parse_sim_container_remote_path("com.example.App:Documents/a.json").unwrap();
        assert_eq!(bid, "com.example.App");
        assert_eq!(rel, "Documents/a.json");
        for bad in [
            "no-colon",
            ":Documents/a.json",
            "-flag:Documents/a.json",
            "com.app:",
            "com.app:/abs/path",
            "com.app:../escape",
            "com.app:a/../b",
            "com.app:a\\b",
        ] {
            assert!(
                parse_sim_container_remote_path(bad).is_err(),
                "expected remote path `{bad}` to be rejected"
            );
        }

        let push = build_sim_file_push_local_cmd(
            "UDID-1",
            Path::new("/tmp/in.json"),
            "com.example.App",
            "Documents/a$(id).json",
        );
        assert!(push.contains("dst=\"$c/\"'Documents/a$(id).json'"));

        let shake = build_sim_hardware_notify_cmd("UDID-1", HardwareAction::Shake).unwrap();
        assert!(shake.contains("com.apple.UIKit.SimulatorShake"));
        let mem = build_sim_hardware_notify_cmd("UDID-1", HardwareAction::MemoryWarning).unwrap();
        assert!(mem.contains("UISimulatedMemoryWarningNotification"));
        assert!(build_sim_hardware_notify_cmd("UDID-1", HardwareAction::Lock).is_none());

        let rec_start = build_sim_record_video_start_cmd("UDID-1", "sim-1", "/tmp/r.mp4", Some(30));
        assert!(
            rec_start
                .contains("xcrun simctl io UDID-1 recordVideo --codec=h264 --force /tmp/r.mp4")
        );
        assert!(rec_start.contains("mkdir -p -m 0700"));
        assert!(rec_start.contains("grep -q 'recordVideo'"));
        assert!(rec_start.contains("sleep 30"));
        let rec_stop = build_sim_record_video_stop_cmd("sim-1", "/tmp/r.mp4");
        assert!(rec_stop.contains("kill -INT"));
        assert!(rec_stop.contains("wd.pid"));
        assert!(rec_stop.contains("grep -q 'recordVideo'"));
    }
}
