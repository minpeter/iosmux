//! Out-of-process integration for [`simbox`](https://github.com/anshpay/simbox) (MIT).
//!
//! Bridges Simbox's deterministic verification engine (`snap`, `fork`, `chaos`, `diff`,
//! `verify`, `equiv`, `shrink`, `bisect`, `.simtrace` replay, `.simstate` fixtures, visual
//! sweeps, and multi-platform simulator orchestration) into `iosmux` over stdio CLI IPC.

use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::process::Command;

use crate::error::{IosmuxError, Result};

const DEFAULT_TIMEOUT_SECS: u64 = 120;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimboxCommandResult {
    pub ok: bool,
    pub command: String,
    pub exit_code: i32,
    pub elapsed_ms: u64,
    pub stdout: String,
    pub stderr: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub json: Option<Value>,
}

/// Resolve the `simbox` binary path (explicit override or `SIMBOX_BIN` or `"simbox"`).
pub fn resolve_simbox_bin(explicit: Option<&str>) -> String {
    if let Some(b) = explicit.filter(|s| !s.trim().is_empty()) {
        return b.to_string();
    }
    if let Ok(env_b) = std::env::var("SIMBOX_BIN")
        && !env_b.trim().is_empty()
    {
        return env_b;
    }
    "simbox".to_string()
}

/// Build environment overrides for `simbox` invocations.
pub fn build_simbox_env(ignore_load_limit: bool) -> Vec<(String, String)> {
    let mut env = vec![
        // Pre-merge guard for unpatched `x86sim` hosts (x86sim/x86sim#843): prevent concurrent
        // PID-namespace `.tmp.<getpid()>` cache corruption while keeping `.aot`/`.bin` reads fast.
        ("X86SIM_A64_JITCACHE_AUTOSAVE".to_string(), "0".to_string()),
        ("X86SIM_A64_AOT_LIVE".to_string(), "0".to_string()),
    ];
    if ignore_load_limit {
        env.push(("X86SIM_MAX_LOAD".to_string(), "0".to_string()));
    }
    // Preserve system CA certificates on Linux hosts that inject a custom local CA.
    if Path::new("/etc/ssl/certs/ca-certificates.crt").exists() {
        env.push((
            "SSL_CERT_FILE".to_string(),
            "/etc/ssl/certs/ca-certificates.crt".to_string(),
        ));
    }
    env
}

/// Execute an out-of-process `simbox` command with timeout and tolerant JSON extraction.
pub async fn simbox_exec(
    bin: Option<&str>,
    args: &[String],
    ignore_load_limit: bool,
    timeout_secs: Option<u64>,
) -> Result<SimboxCommandResult> {
    let program = resolve_simbox_bin(bin);
    let timeout = Duration::from_secs(timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS).max(5));
    let cmd_desc = format!("{} {}", program, args.join(" "));
    let started = Instant::now();

    let mut cmd = Command::new(&program);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(Stdio::null())
        .kill_on_drop(true);
    for (k, v) in build_simbox_env(ignore_load_limit) {
        if matches!(
            k.as_str(),
            "X86SIM_A64_JITCACHE_AUTOSAVE" | "X86SIM_A64_AOT_LIVE"
        ) && std::env::var_os(&k).is_some()
        {
            continue;
        }
        cmd.env(k, v);
    }

    let child = cmd
        .spawn()
        .map_err(|e| IosmuxError::spawn_failed(&program, e))?;

    let out = tokio::time::timeout(timeout, child.wait_with_output())
        .await
        .map_err(|_| IosmuxError::Timeout {
            cmd: cmd_desc.clone(),
            timeout_secs: timeout.as_secs(),
        })??;

    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    let json = extract_json_tolerant(&stdout);

    Ok(SimboxCommandResult {
        ok: out.status.success(),
        command: cmd_desc,
        exit_code: out.status.code().unwrap_or(-1),
        elapsed_ms: started.elapsed().as_millis() as u64,
        stdout,
        stderr,
        json,
    })
}

pub async fn simbox_status(bin: Option<&str>) -> Result<SimboxCommandResult> {
    simbox_exec(bin, &["status".into()], false, Some(30)).await
}

pub async fn simbox_doctor(
    bin: Option<&str>,
    profile: Option<&str>,
    json: bool,
) -> Result<SimboxCommandResult> {
    let mut args = vec!["doctor".to_string()];
    if json {
        args.push("--json".to_string());
    }
    if let Some(p) = profile.filter(|s| !s.trim().is_empty()) {
        args.push("--profile".to_string());
        args.push(p.to_string());
    }
    simbox_exec(bin, &args, false, Some(45)).await
}

pub async fn simbox_setup(
    bin: Option<&str>,
    device: &str,
    dry_run: bool,
    dev: bool,
    yes: bool,
) -> Result<SimboxCommandResult> {
    let args = build_setup_args(device, dry_run, dev, yes);
    let timeout = if dry_run { 45 } else { 3600 };
    simbox_exec(bin, &args, false, Some(timeout)).await
}

pub fn build_setup_args(device: &str, dry_run: bool, dev: bool, yes: bool) -> Vec<String> {
    let mut args = vec!["setup".to_string()];
    if !device.trim().is_empty() {
        args.push(device.trim().to_string());
    }
    if dry_run {
        args.push("--dry-run".to_string());
    }
    if dev {
        args.push("--dev".to_string());
    }
    if yes && !dry_run {
        args.push("-y".to_string());
    }
    args
}

pub async fn simbox_start(
    bin: Option<&str>,
    device: &str,
    timeout_secs: u64,
    ignore_load_limit: bool,
) -> Result<SimboxCommandResult> {
    let args = vec![
        "start".to_string(),
        device.to_string(),
        "--timeout".to_string(),
        timeout_secs.to_string(),
    ];
    simbox_exec(bin, &args, ignore_load_limit, Some(timeout_secs + 60)).await
}

pub async fn simbox_stop(bin: Option<&str>, device: &str) -> Result<SimboxCommandResult> {
    simbox_exec(bin, &["stop".into(), device.into()], false, Some(60)).await
}

pub async fn simbox_snap(
    bin: Option<&str>,
    dir: &str,
    out_world: &str,
) -> Result<SimboxCommandResult> {
    let args = vec![
        "snap".to_string(),
        dir.to_string(),
        "--out".to_string(),
        out_world.to_string(),
        "--json".to_string(),
    ];
    simbox_exec(bin, &args, false, Some(120)).await
}

pub async fn simbox_fork(
    bin: Option<&str>,
    world: &str,
    out_dir: &str,
) -> Result<SimboxCommandResult> {
    let args = vec![
        "fork".to_string(),
        world.to_string(),
        "--out".to_string(),
        out_dir.to_string(),
        "--json".to_string(),
    ];
    simbox_exec(bin, &args, false, Some(120)).await
}

pub async fn simbox_verify(
    bin: Option<&str>,
    spec: &str,
    world: &str,
) -> Result<SimboxCommandResult> {
    let args = vec![
        "verify".to_string(),
        "--spec".to_string(),
        spec.to_string(),
        "--world".to_string(),
        world.to_string(),
        "--json".to_string(),
    ];
    simbox_exec(bin, &args, false, Some(120)).await
}

pub async fn simbox_diff(
    bin: Option<&str>,
    world_a: &str,
    world_b: &str,
) -> Result<SimboxCommandResult> {
    let args = vec![
        "diff".to_string(),
        world_a.to_string(),
        world_b.to_string(),
        "--json".to_string(),
    ];
    simbox_exec(bin, &args, false, Some(120)).await
}

pub fn extract_json_tolerant(raw: &str) -> Option<Value> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        return Some(v);
    }
    let first_obj = trimmed.find('{');
    let first_arr = trimmed.find('[');
    let start = match (first_obj, first_arr) {
        (Some(a), Some(b)) => a.min(b),
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => return None,
    };
    serde_json::from_str::<Value>(&trimmed[start..]).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_args_cover_watch_and_vision() {
        assert_eq!(
            build_setup_args("watch", true, false, true),
            vec!["setup", "watch", "--dry-run"]
        );
        assert_eq!(
            build_setup_args("vision", false, true, true),
            vec!["setup", "vision", "--dev", "-y"]
        );
    }

    #[test]
    fn env_injects_load_override_when_requested() {
        let env = build_simbox_env(true);
        assert!(env.iter().any(|(k, v)| k == "X86SIM_MAX_LOAD" && v == "0"));
        assert!(
            env.iter()
                .any(|(k, v)| k == "X86SIM_A64_JITCACHE_AUTOSAVE" && v == "0")
        );
        assert!(
            env.iter()
                .any(|(k, v)| k == "X86SIM_A64_AOT_LIVE" && v == "0")
        );

        let env_default = build_simbox_env(false);
        assert!(!env_default.iter().any(|(k, _)| k == "X86SIM_MAX_LOAD"));
        assert!(
            env_default
                .iter()
                .any(|(k, v)| k == "X86SIM_A64_JITCACHE_AUTOSAVE" && v == "0")
        );
    }

    #[test]
    fn tolerant_json_skips_warning_banner() {
        let raw = "Warning: Apple restricts Xcode...\n{\"passed\": true, \"checks\": 2}\n";
        let v = extract_json_tolerant(raw).expect("should extract trailing JSON");
        assert_eq!(v["passed"], true);
        assert_eq!(v["checks"], 2);
    }
}
