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
use crate::x86sim_version::{
    X86SimVersion, detect_default_x86sim_version, should_disable_shared_jitcache_autosave,
};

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

/// Build environment overrides for `simbox` invocations for a known (or unknown) `x86sim` version.
///
/// Enforces `X86SIM_A64_JITCACHE_AUTOSAVE=0` + `X86SIM_A64_AOT_LIVE=0` on `x86sim < 0.19.1`
/// (or when the version cannot be parsed) to guard against `#843`, and allows live JIT/AOT
/// autosave on `x86sim >= 0.19.1` (fixed upstream in `#844` + `dynarmic#19` / `#851`).
///
/// On `x86sim >= 0.19.1`, also injects `SIMBOX_X86SIM_TAG=v<major>.<minor>.<patch>` so
/// `simbox v0.5.0` (which pins `x86Sim v0.18.0` by default) does not abort or downgrade
/// the host's `x86sim` binary.
pub fn build_simbox_env_for_version(
    ignore_load_limit: bool,
    x86sim_version: Option<&X86SimVersion>,
) -> Vec<(String, String)> {
    let mut env = Vec::new();
    if should_disable_shared_jitcache_autosave(None, x86sim_version) {
        env.push(("X86SIM_A64_JITCACHE_AUTOSAVE".to_string(), "0".to_string()));
        env.push(("X86SIM_A64_AOT_LIVE".to_string(), "0".to_string()));
    }
    if let Some(ver) = x86sim_version
        && ver.has_pidns_jitcache_tmp_fix()
    {
        env.push((
            "SIMBOX_X86SIM_TAG".to_string(),
            format!("v{}.{}.{}", ver.major, ver.minor, ver.patch),
        ));
    }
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

/// Build environment overrides for `simbox` invocations, auto-detecting the installed `x86sim` version.
pub fn build_simbox_env(ignore_load_limit: bool) -> Vec<(String, String)> {
    build_simbox_env_for_version(ignore_load_limit, detect_default_x86sim_version())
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
            "X86SIM_A64_JITCACHE_AUTOSAVE"
                | "X86SIM_A64_AOT_LIVE"
                | "SIMBOX_X86SIM_TAG"
                | "SSL_CERT_FILE"
        ) && std::env::var_os(&k).is_some_and(|val| !val.is_empty())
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

/// Build `simbox snap <dir> [--epoch-ms N] --json` arguments (`simbox v0.5.0` has no `--out` flag).
pub fn build_snap_args(dir: &str, epoch_ms: Option<u64>) -> Vec<String> {
    let mut args = vec!["snap".to_string(), dir.to_string()];
    if let Some(ms) = epoch_ms {
        args.push("--epoch-ms".to_string());
        args.push(ms.to_string());
    }
    args.push("--json".to_string());
    args
}

/// Snapshot a simulator state directory into a content-addressed `simbox` world digest.
pub async fn simbox_snap_world(
    bin: Option<&str>,
    dir: &str,
    epoch_ms: Option<u64>,
) -> Result<SimboxCommandResult> {
    let args = build_snap_args(dir, epoch_ms);
    simbox_exec(bin, &args, false, Some(120)).await
}

/// Backward-compatible wrapper around [`simbox_snap_world`].
///
/// Drops the invalid `--out` flag; if `out_world` parses as a decimal `u64` timestamp,
/// it is forwarded via `--epoch-ms`, otherwise omitted.
pub async fn simbox_snap(
    bin: Option<&str>,
    dir: &str,
    out_world: &str,
) -> Result<SimboxCommandResult> {
    let epoch_ms = out_world.trim().parse::<u64>().ok();
    simbox_snap_world(bin, dir, epoch_ms).await
}

/// Build `simbox fork <digest> [--label <label>] --json` arguments (`simbox v0.5.0` has no `--out` flag).
pub fn build_fork_args(digest: &str, label: Option<&str>) -> Vec<String> {
    let mut args = vec!["fork".to_string(), digest.to_string()];
    if let Some(lbl) = label.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("--label".to_string());
        args.push(lbl.to_string());
    }
    args.push("--json".to_string());
    args
}

/// Fork a `simbox` world digest under an optional human-readable label.
pub async fn simbox_fork_digest(
    bin: Option<&str>,
    digest: &str,
    label: Option<&str>,
) -> Result<SimboxCommandResult> {
    let args = build_fork_args(digest, label);
    simbox_exec(bin, &args, false, Some(120)).await
}

/// Backward-compatible wrapper around [`simbox_fork_digest`].
///
/// Treats the third argument (`out_dir`) as the `--label` passed to `simbox fork <digest>`.
pub async fn simbox_fork(
    bin: Option<&str>,
    world: &str,
    out_dir: &str,
) -> Result<SimboxCommandResult> {
    let trimmed = out_dir.trim();
    let label = (!trimmed.is_empty()).then_some(trimmed);
    simbox_fork_digest(bin, world, label).await
}

/// Build `simbox verify --spec <spec> --world <world> [--before <before>] [--spec-sha256 <hex>] --json`.
pub fn build_verify_args(
    spec: &str,
    world: &str,
    before: Option<&str>,
    spec_sha256: Option<&str>,
) -> Vec<String> {
    let mut args = vec![
        "verify".to_string(),
        "--spec".to_string(),
        spec.to_string(),
        "--world".to_string(),
        world.to_string(),
    ];
    if let Some(b) = before.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("--before".to_string());
        args.push(b.to_string());
    }
    if let Some(sha) = spec_sha256.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("--spec-sha256".to_string());
        args.push(sha.to_string());
    }
    args.push("--json".to_string());
    args
}

pub async fn simbox_verify_with_options(
    bin: Option<&str>,
    spec: &str,
    world: &str,
    before: Option<&str>,
    spec_sha256: Option<&str>,
) -> Result<SimboxCommandResult> {
    let args = build_verify_args(spec, world, before, spec_sha256);
    simbox_exec(bin, &args, false, Some(120)).await
}

pub async fn simbox_verify(
    bin: Option<&str>,
    spec: &str,
    world: &str,
) -> Result<SimboxCommandResult> {
    simbox_verify_with_options(bin, spec, world, None, None).await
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

/// Build `simbox chaos <world> [--profile <p>] ... --json` arguments (`simbox v0.3.0+`).
pub fn build_chaos_args(world: &str, profile: Option<&str>, extra_args: &[String]) -> Vec<String> {
    let mut args = vec!["chaos".to_string()];
    if !world.trim().is_empty() {
        args.push(world.trim().to_string());
    }
    if let Some(p) = profile.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("--profile".to_string());
        args.push(p.to_string());
    }
    args.extend(extra_args.iter().cloned());
    if !args.iter().any(|a| a == "--json") {
        args.push("--json".to_string());
    }
    args
}

pub async fn simbox_chaos(
    bin: Option<&str>,
    world: &str,
    profile: Option<&str>,
    extra_args: &[String],
) -> Result<SimboxCommandResult> {
    let args = build_chaos_args(world, profile, extra_args);
    simbox_exec(bin, &args, false, Some(180)).await
}

/// Build `simbox equiv <world_a> <world_b> [--spec <spec>] ... --json` arguments (`simbox v0.3.0+`).
pub fn build_equiv_args(
    world_a: &str,
    world_b: &str,
    spec: Option<&str>,
    extra_args: &[String],
) -> Vec<String> {
    let mut args = vec![
        "equiv".to_string(),
        world_a.to_string(),
        world_b.to_string(),
    ];
    if let Some(s) = spec.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("--spec".to_string());
        args.push(s.to_string());
    }
    args.extend(extra_args.iter().cloned());
    if !args.iter().any(|a| a == "--json") {
        args.push("--json".to_string());
    }
    args
}

pub async fn simbox_equiv(
    bin: Option<&str>,
    world_a: &str,
    world_b: &str,
    spec: Option<&str>,
    extra_args: &[String],
) -> Result<SimboxCommandResult> {
    let args = build_equiv_args(world_a, world_b, spec, extra_args);
    simbox_exec(bin, &args, false, Some(180)).await
}

/// Build `simbox shrink --spec <spec> --world <world> [--trace <trace>] ... --json` arguments (`simbox v0.3.0+`).
pub fn build_shrink_args(
    spec: &str,
    world: &str,
    trace: Option<&str>,
    extra_args: &[String],
) -> Vec<String> {
    let mut args = vec![
        "shrink".to_string(),
        "--spec".to_string(),
        spec.to_string(),
        "--world".to_string(),
        world.to_string(),
    ];
    if let Some(t) = trace.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("--trace".to_string());
        args.push(t.to_string());
    }
    args.extend(extra_args.iter().cloned());
    if !args.iter().any(|a| a == "--json") {
        args.push("--json".to_string());
    }
    args
}

pub async fn simbox_shrink(
    bin: Option<&str>,
    spec: &str,
    world: &str,
    trace: Option<&str>,
    extra_args: &[String],
) -> Result<SimboxCommandResult> {
    let args = build_shrink_args(spec, world, trace, extra_args);
    simbox_exec(bin, &args, false, Some(300)).await
}

/// Build `simbox bisect --spec <spec> --good <good> --bad <bad> ... --json` arguments (`simbox v0.3.0+`).
pub fn build_bisect_args(
    spec: &str,
    good_world: &str,
    bad_world: &str,
    extra_args: &[String],
) -> Vec<String> {
    let mut args = vec![
        "bisect".to_string(),
        "--spec".to_string(),
        spec.to_string(),
        "--good".to_string(),
        good_world.to_string(),
        "--bad".to_string(),
        bad_world.to_string(),
    ];
    args.extend(extra_args.iter().cloned());
    if !args.iter().any(|a| a == "--json") {
        args.push("--json".to_string());
    }
    args
}

pub async fn simbox_bisect(
    bin: Option<&str>,
    spec: &str,
    good_world: &str,
    bad_world: &str,
    extra_args: &[String],
) -> Result<SimboxCommandResult> {
    let args = build_bisect_args(spec, good_world, bad_world, extra_args);
    simbox_exec(bin, &args, false, Some(300)).await
}

/// Build `simbox recover-staging [--dry-run] ... --json` arguments (`simbox v0.5.0`).
pub fn build_recover_staging_args(dry_run: bool, extra_args: &[String]) -> Vec<String> {
    let mut args = vec!["recover-staging".to_string()];
    if dry_run {
        args.push("--dry-run".to_string());
    }
    args.extend(extra_args.iter().cloned());
    if !args.iter().any(|a| a == "--json") {
        args.push("--json".to_string());
    }
    args
}

pub async fn simbox_recover_staging(
    bin: Option<&str>,
    dry_run: bool,
    extra_args: &[String],
) -> Result<SimboxCommandResult> {
    let args = build_recover_staging_args(dry_run, extra_args);
    simbox_exec(bin, &args, false, Some(120)).await
}

/// Build `simbox play <trace_or_script> [--device <dev>] ... --json` for sensor/motion replay (`simbox v0.5.0`).
pub fn build_play_args(
    trace_or_script: &str,
    device: Option<&str>,
    extra_args: &[String],
) -> Vec<String> {
    let mut args = vec!["play".to_string(), trace_or_script.to_string()];
    if let Some(dev) = device.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("--device".to_string());
        args.push(dev.to_string());
    }
    args.extend(extra_args.iter().cloned());
    if !args.iter().any(|a| a == "--json") {
        args.push("--json".to_string());
    }
    args
}

pub async fn simbox_play(
    bin: Option<&str>,
    trace_or_script: &str,
    device: Option<&str>,
    extra_args: &[String],
) -> Result<SimboxCommandResult> {
    let args = build_play_args(trace_or_script, device, extra_args);
    simbox_exec(bin, &args, false, Some(180)).await
}

/// Build `simbox driver <probe|devices|capture|restore|reconcile> ... --json` arguments (`simbox v0.5.0`).
pub fn build_driver_args(action: &str, extra_args: &[String]) -> Result<Vec<String>> {
    let norm = action.trim().to_ascii_lowercase();
    if !matches!(
        norm.as_str(),
        "probe" | "devices" | "capture" | "restore" | "reconcile"
    ) {
        return Err(IosmuxError::Config(format!(
            "unsupported simbox driver action `{action}` (expected probe|devices|capture|restore|reconcile)"
        )));
    }
    let mut args = vec!["driver".to_string(), norm];
    args.extend(extra_args.iter().cloned());
    if !args.iter().any(|a| a == "--json") {
        args.push("--json".to_string());
    }
    Ok(args)
}

pub async fn simbox_driver(
    bin: Option<&str>,
    action: &str,
    extra_args: &[String],
) -> Result<SimboxCommandResult> {
    let args = build_driver_args(action, extra_args)?;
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
    for (idx, ch) in trimmed.char_indices() {
        if ch != '{' && ch != '[' {
            continue;
        }
        let mut de = serde_json::Deserializer::from_str(&trimmed[idx..]).into_iter::<Value>();
        if let Some(Ok(v)) = de.next()
            && (v.is_object() || v.is_array())
        {
            return Some(v);
        }
    }
    None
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
    fn env_injects_load_override_and_version_aware_jitcache_guard() {
        use crate::x86sim_version::parse_x86sim_version;

        let v18 = parse_x86sim_version("0.18.0").unwrap();
        let v19_0 = parse_x86sim_version("0.19.0").unwrap();
        let v19_1_rc = parse_x86sim_version("0.19.1-rc1").unwrap();
        let v19_1 = parse_x86sim_version("0.19.1").unwrap();
        let v20 = parse_x86sim_version("0.20.0").unwrap();

        for ver in [None, Some(&v18), Some(&v19_0), Some(&v19_1_rc)] {
            let env = build_simbox_env_for_version(true, ver);
            assert!(env.iter().any(|(k, v)| k == "X86SIM_MAX_LOAD" && v == "0"));
            assert!(
                env.iter()
                    .any(|(k, v)| k == "X86SIM_A64_JITCACHE_AUTOSAVE" && v == "0"),
                "expected guard ON for version {ver:?}"
            );
            assert!(
                env.iter()
                    .any(|(k, v)| k == "X86SIM_A64_AOT_LIVE" && v == "0"),
                "expected AOT_LIVE guard ON for version {ver:?}"
            );
            assert!(
                !env.iter().any(|(k, _)| k == "SIMBOX_X86SIM_TAG"),
                "must not inject SIMBOX_X86SIM_TAG for pre-0.19.1 version {ver:?}"
            );
        }

        for (ver, expected_tag) in [(&v19_1, "v0.19.1"), (&v20, "v0.20.0")] {
            let env = build_simbox_env_for_version(false, Some(ver));
            assert!(!env.iter().any(|(k, _)| k == "X86SIM_MAX_LOAD"));
            assert!(
                !env.iter()
                    .any(|(k, _)| k == "X86SIM_A64_JITCACHE_AUTOSAVE" || k == "X86SIM_A64_AOT_LIVE"),
                "expected live autosave allowed for version {ver:?}"
            );
            assert!(
                env.iter()
                    .any(|(k, v)| k == "SIMBOX_X86SIM_TAG" && v == expected_tag),
                "expected SIMBOX_X86SIM_TAG={expected_tag} for version {ver:?}"
            );
        }

        // Wrapper `build_simbox_env` matches the host's detected version policy.
        let expect_guard =
            should_disable_shared_jitcache_autosave(None, detect_default_x86sim_version());
        let env_default = build_simbox_env(false);
        assert_eq!(
            env_default
                .iter()
                .any(|(k, v)| k == "X86SIM_A64_JITCACHE_AUTOSAVE" && v == "0"),
            expect_guard
        );
    }

    #[test]
    fn tolerant_json_skips_warning_banner() {
        let raw = "Warning: Apple restricts Xcode...\n{\"passed\": true, \"checks\": 2}\n";
        let v = extract_json_tolerant(raw).expect("should extract trailing JSON");
        assert_eq!(v["passed"], true);
        assert_eq!(v["checks"], 2);

        let noisy = "[WARN] cache stale\n{\"passed\": true}\nDone in 0.2s\n";
        let v2 = extract_json_tolerant(noisy).expect("should skip [WARN] and trailing log");
        assert_eq!(v2["passed"], true);
    }

    #[test]
    fn v050_command_builders_emit_valid_flags_without_out() {
        assert_eq!(
            build_snap_args("/tmp/state", None),
            vec!["snap", "/tmp/state", "--json"]
        );
        assert_eq!(
            build_snap_args("/tmp/state", Some(1_700_000_000_000)),
            vec![
                "snap",
                "/tmp/state",
                "--epoch-ms",
                "1700000000000",
                "--json"
            ]
        );
        assert_eq!(
            build_fork_args("sha256:abcd", Some("branch-1")),
            vec!["fork", "sha256:abcd", "--label", "branch-1", "--json"]
        );
        assert_eq!(
            build_fork_args("sha256:abcd", None),
            vec!["fork", "sha256:abcd", "--json"]
        );
        assert_eq!(
            build_verify_args(
                "checks.simspec",
                "sha256:after",
                Some("sha256:before"),
                Some("deadbeef"),
            ),
            vec![
                "verify",
                "--spec",
                "checks.simspec",
                "--world",
                "sha256:after",
                "--before",
                "sha256:before",
                "--spec-sha256",
                "deadbeef",
                "--json",
            ]
        );
        assert_eq!(
            build_chaos_args(
                "sha256:w1",
                Some("flaky-net"),
                &["--seed".into(), "7".into()]
            ),
            vec![
                "chaos",
                "sha256:w1",
                "--profile",
                "flaky-net",
                "--seed",
                "7",
                "--json"
            ]
        );
        assert_eq!(
            build_equiv_args("sha256:a", "sha256:b", Some("eq.simspec"), &[]),
            vec![
                "equiv",
                "sha256:a",
                "sha256:b",
                "--spec",
                "eq.simspec",
                "--json"
            ]
        );
        assert_eq!(
            build_shrink_args("fail.simspec", "sha256:bad", Some("run.simtrace"), &[]),
            vec![
                "shrink",
                "--spec",
                "fail.simspec",
                "--world",
                "sha256:bad",
                "--trace",
                "run.simtrace",
                "--json"
            ]
        );
        assert_eq!(
            build_bisect_args("reg.simspec", "sha256:good", "sha256:bad", &[]),
            vec![
                "bisect",
                "--spec",
                "reg.simspec",
                "--good",
                "sha256:good",
                "--bad",
                "sha256:bad",
                "--json"
            ]
        );
        assert_eq!(
            build_recover_staging_args(true, &[]),
            vec!["recover-staging", "--dry-run", "--json"]
        );
        assert_eq!(
            build_play_args("motion.json", Some("iphone-1"), &[]),
            vec!["play", "motion.json", "--device", "iphone-1", "--json"]
        );
        assert_eq!(
            build_driver_args("reconcile", &["--all".into()]).unwrap(),
            vec!["driver", "reconcile", "--all", "--json"]
        );
        assert!(build_driver_args("bogus", &[]).is_err());
    }
}
