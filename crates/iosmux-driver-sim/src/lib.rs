use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use chrono::Utc;
use iosmux_core::{
    A11ySettings, AppArtifact, Appearance, AxNode, AxSnapshot, AxSource, BiometricAction,
    BiometricKind, DaemonLogDiagnosis, DeviceConfig, DeviceKind, DriverCapabilities,
    DyldCacheStatus, DynamicTypeSize, FrameMeta, HealthReport, HealthStatus, HostConfig,
    HostPhaseManager, HostTransport, InstalledApp, IosDriver, IosmuxError, KeyAction,
    LaunchOptions, LocationSpec, MACOS_DYLD_CACHE_PROBE_SHELL, MACOS_MEMORY_PROBE_SHELL,
    PrivacyAction, RecoverResult, RectF32, Result, RgbFrame, ScrollDir, SettleResult, SimBackend,
    SimslimMode, StatusBarSpec, TapTarget, analyze_dyld_shared_cache_probe,
    diagnose_disabled_daemon_logs, evaluate_memory_gate, parse_macos_memory_probe,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;

pub mod ephemeral;

pub use ephemeral::{
    EphemeralCheckoutSpec, EphemeralGcReport, EphemeralSimPool, EphemeralSimRecord,
    EphemeralSimRegistry, HostSimctlRunner, SimctlRunner,
};

pub const DEFAULT_HOST_SHELL_TIMEOUT_SECS: u64 = 90;
pub const DEFAULT_BUILD_SHELL_TIMEOUT_SECS: u64 = 600;
pub const DEFAULT_XCTEST_SHELL_TIMEOUT_SECS: u64 = 900;
const MIN_CMD_TIMEOUT_SECS: u64 = 15;
const WAIT_STILL_POLL_MS: u64 = 300;
const WAIT_STILL_REQUIRED_STABLE_POLLS: usize = 2;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
enum UiOp<'a> {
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

struct AxeServeChild {
    _child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

pub struct SimDriver {
    cfg: DeviceConfig,
    host: HostConfig,
    axe_serve: Arc<Mutex<Option<AxeServeChild>>>,
    resolved_backend: Arc<Mutex<Option<SimBackend>>>,
}

impl SimDriver {
    pub fn new(cfg: DeviceConfig, host: HostConfig) -> Self {
        Self {
            cfg,
            host,
            axe_serve: Arc::new(Mutex::new(None)),
            resolved_backend: Arc::new(Mutex::new(None)),
        }
    }

    async fn resolve_backend(&self) -> SimBackend {
        if self.cfg.sim_backend != SimBackend::Auto {
            return self.cfg.sim_backend;
        }
        {
            let guard = self.resolved_backend.lock().await;
            if let Some(b) = *guard {
                return b;
            }
        }
        let probe = "for b in axe sim-use agent-device baguette; do command -v \"$b\" >/dev/null 2>&1 && echo \"$b\" && break; done";
        let detected = match self.run_host_shell(probe).await {
            Ok(out) => parse_auto_backend_probe(&out).unwrap_or(SimBackend::AgentDevice),
            Err(_) => SimBackend::AgentDevice,
        };
        let mut guard = self.resolved_backend.lock().await;
        *guard = Some(detected);
        detected
    }

    fn default_point_size(&self) -> (f32, f32) {
        if self.cfg.kind.is_ipad() {
            (1032.0, 1376.0)
        } else {
            (402.0, 874.0)
        }
    }

    async fn close_axe_serve(&self) {
        let mut guard = self.axe_serve.lock().await;
        if let Some(mut child) = guard.take() {
            let _ = child.stdin.shutdown().await;
            let _ = child._child.start_kill();
        }
    }

    async fn spawn_axe_serve(&self, udid: &str) -> Result<AxeServeChild> {
        let timeout = self.cmd_timeout();
        let mut cmd = match self.host.transport {
            HostTransport::Local => {
                let mut c = Command::new("axe");
                c.args(["serve", "--udid", udid]);
                c
            }
            HostTransport::Ssh => {
                let target = self
                    .host
                    .ssh_target
                    .as_deref()
                    .ok_or_else(|| IosmuxError::Config("ssh host missing ssh_target".into()))?;
                let control_dir = ensure_ssh_control_dir();
                let remote_cmd = format!("axe serve --udid {}", shell_escape(udid));
                let ssh_args = build_ssh_args(&control_dir, target, &remote_cmd);
                let mut c = Command::new("ssh");
                c.args(&ssh_args);
                c
            }
        };
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let mut child = cmd
            .spawn()
            .map_err(|e| IosmuxError::spawn_failed("axe serve", e))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| IosmuxError::CommandFailed {
                cmd: "axe serve".into(),
                stderr: "failed to capture stdin pipe".into(),
            })?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| IosmuxError::CommandFailed {
                cmd: "axe serve".into(),
                stderr: "failed to capture stdout pipe".into(),
            })?;
        let mut reader = BufReader::new(stdout);
        let mut ready_line = String::new();
        let n = tokio::time::timeout(timeout, reader.read_line(&mut ready_line))
            .await
            .map_err(|_| IosmuxError::Timeout {
                cmd: "axe serve (ready)".into(),
                timeout_secs: timeout.as_secs(),
            })?
            .map_err(IosmuxError::Io)?;
        if n == 0 {
            return Err(IosmuxError::CommandFailed {
                cmd: "axe serve".into(),
                stderr: "axe serve exited before printing ready line".into(),
            });
        }
        let _ = parse_axe_serve_envelope(&ready_line, "axe serve (ready)")?;
        Ok(AxeServeChild {
            _child: child,
            stdin,
            stdout: reader,
        })
    }

    async fn run_axe_serve_once(&self, cmd_line: &str, display_cmd: &str) -> Result<String> {
        let udid = self.udid()?;
        let timeout = self.cmd_timeout();
        let mut guard = self.axe_serve.lock().await;
        for attempt in 0..2 {
            if guard.is_none() {
                *guard = Some(self.spawn_axe_serve(udid).await?);
            }
            let Some(proc) = guard.as_mut() else {
                continue;
            };
            let write_res = tokio::time::timeout(timeout, async {
                proc.stdin.write_all(cmd_line.as_bytes()).await?;
                proc.stdin.write_all(b"\n").await?;
                proc.stdin.flush().await
            })
            .await;

            let mut line = String::new();
            let read_res = match write_res {
                Ok(Ok(())) => tokio::time::timeout(timeout, proc.stdout.read_line(&mut line)).await,
                Ok(Err(e)) => Ok(Err(e)),
                Err(elapsed) => Err(elapsed),
            };

            match read_res {
                Ok(Ok(n)) if n > 0 => {
                    return parse_axe_serve_envelope(&line, display_cmd);
                }
                Ok(Ok(_)) => {
                    // EOF from axe serve -> drop and reconnect once
                    *guard = None;
                    if attempt == 1 {
                        return Err(IosmuxError::CommandFailed {
                            cmd: display_cmd.to_string(),
                            stderr: "axe serve closed stdout unexpectedly".into(),
                        });
                    }
                }
                Ok(Err(e)) => {
                    *guard = None;
                    if attempt == 1 {
                        return Err(IosmuxError::Io(e));
                    }
                }
                Err(_) => {
                    *guard = None;
                    return Err(IosmuxError::Timeout {
                        cmd: display_cmd.to_string(),
                        timeout_secs: timeout.as_secs(),
                    });
                }
            }
        }
        Err(IosmuxError::CommandFailed {
            cmd: display_cmd.to_string(),
            stderr: "axe serve failed after reconnect".into(),
        })
    }

    async fn run_axe_serve(
        &self,
        cmd_line: &str,
        display_cmd: &str,
        secret: Option<&str>,
        retry_on_ax_cold: bool,
    ) -> Result<String> {
        let mut res = self.run_axe_serve_once(cmd_line, display_cmd).await;
        if let Err(IosmuxError::CommandFailed { ref stderr, .. }) = res
            && ((retry_on_ax_cold && stderr.contains("No translation object"))
                || stderr.contains("The input was refused"))
        {
            tokio::time::sleep(Duration::from_millis(450)).await;
            res = self.run_axe_serve_once(cmd_line, display_cmd).await;
        }
        match secret {
            Some(sec) if !sec.is_empty() => res.map_err(|err| redact_secret_in_error(err, sec)),
            _ => res,
        }
    }

    fn udid(&self) -> Result<&str> {
        self.cfg
            .udid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                IosmuxError::Config(format!("sim device `{}` missing `udid`", self.cfg.id))
            })
    }

    fn cmd_timeout(&self) -> Duration {
        Duration::from_secs(self.cfg.timeout_secs.max(MIN_CMD_TIMEOUT_SECS))
    }

    fn ad_cmd(&self) -> &str {
        self.cfg
            .agent_device_cmd
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("agent-device")
    }

    fn ax_source(&self) -> AxSource {
        match self.cfg.sim_backend {
            SimBackend::Auto => AxSource::Axe,
            SimBackend::AgentDevice => AxSource::AgentDevice,
            SimBackend::Baguette => AxSource::Baguette,
            SimBackend::SimUse => AxSource::SimUse,
            SimBackend::Axe => AxSource::Axe,
        }
    }

    fn is_local_prebound_wrapper(&self) -> bool {
        if self.cfg.sim_backend != SimBackend::AgentDevice {
            return false;
        }
        let cmd = self.ad_cmd();
        is_prebound_wrapper(cmd, self.host.transport) && Path::new(cmd).exists()
    }

    /// Run a shell command on the simulator's host (local macOS or SSH `macbox`).
    pub async fn run_host_shell(&self, script: &str) -> Result<String> {
        run_host_shell_with_timeout(&self.host, script, self.cmd_timeout(), None).await
    }

    fn host_lock_key(&self) -> &str {
        self.cfg
            .host
            .as_deref()
            .or(self.host.ssh_target.as_deref())
            .unwrap_or("local")
    }

    /// Inspect recent simulator error/fault logs for disabled-daemon failure signatures
    /// (`SimPilot`-style post-failure diagnosis) and suggest `simslim_except` / `x86sim --needs` updates.
    pub async fn diagnose_disabled_daemons(
        &self,
        lookback_secs: u64,
    ) -> Result<DaemonLogDiagnosis> {
        let udid = self.udid()?;
        let secs = lookback_secs.clamp(10, 3600);
        let u = shell_escape(udid);
        let script = format!(
            "xcrun simctl spawn {u} log show --last {secs}s --style compact --predicate 'messageType >= 16' 2>/dev/null | tail -n 250 || true"
        );
        let raw = self.run_host_shell(&script).await?;
        Ok(diagnose_disabled_daemon_logs(
            &raw,
            &self.host.simslim_except,
        ))
    }

    async fn enrich_simslim_error(&self, err: IosmuxError, lookback_secs: u64) -> IosmuxError {
        if self.host.simslim_mode == SimslimMode::Off {
            return err;
        }
        match self.diagnose_disabled_daemons(lookback_secs).await {
            Ok(diag) if !diag.findings.is_empty() => append_daemon_diagnosis_to_error(err, &diag),
            _ => err,
        }
    }

    /// Run a shell command on the simulator's host with an explicit display string / secret redaction.
    async fn run_host_shell_redacted(
        &self,
        script: &str,
        display_cmd: &str,
        secret: Option<&str>,
    ) -> Result<String> {
        let res =
            run_host_shell_with_timeout(&self.host, script, self.cmd_timeout(), Some(display_cmd))
                .await;
        match secret {
            Some(sec) if !sec.is_empty() => res.map_err(|err| redact_secret_in_error(err, sec)),
            _ => res,
        }
    }

    /// Run the configured UI automation command (local T3-bound `agent-device` wrapper,
    /// or `axe` / `sim-use` / `agent-device` / `baguette` on the host).
    /// When `sim_backend = "auto"`, automatically resolves the best available backend
    /// and falls back down the chain if the primary backend is missing or fails to spawn.
    async fn run_ui_op(&self, op: UiOp<'_>, secret: Option<&str>) -> Result<String> {
        let primary = self.resolve_backend().await;
        let chain: Vec<SimBackend> = if self.cfg.sim_backend == SimBackend::Auto {
            let mut order = vec![primary];
            for b in SimBackend::AUTO_CHAIN {
                if !order.contains(&b) {
                    order.push(b);
                }
            }
            order
        } else {
            vec![primary]
        };

        let mut last_err = None;
        for (idx, backend) in chain.iter().copied().enumerate() {
            match self.run_ui_op_with_backend(backend, &op, secret).await {
                Ok(out) => {
                    if self.cfg.sim_backend == SimBackend::Auto && idx > 0 {
                        let mut guard = self.resolved_backend.lock().await;
                        *guard = Some(backend);
                    }
                    return Ok(out);
                }
                Err(err) => {
                    let retryable_fallback =
                        idx + 1 < chain.len() && is_missing_backend_error(&err);
                    last_err = Some(err);
                    if !retryable_fallback {
                        break;
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| IosmuxError::CommandFailed {
            cmd: "sim-ui".into(),
            stderr: "no simulator UI backend available".into(),
        }))
    }

    async fn run_ui_op_with_backend(
        &self,
        backend: SimBackend,
        op: &UiOp<'_>,
        secret: Option<&str>,
    ) -> Result<String> {
        if backend == SimBackend::Axe {
            let (dw, dh) = self.default_point_size();
            if let Some(cmd_line) = build_axe_serve_line(op, dw, dh) {
                let display_cmd = if secret.is_some() {
                    "axe serve: type [REDACTED]".to_string()
                } else {
                    format!("axe serve: {cmd_line}")
                };
                let retry_ax = matches!(op, UiOp::Snapshot);
                return self
                    .run_axe_serve(&cmd_line, &display_cmd, secret, retry_ax)
                    .await;
            }
        }

        let (bin, args) = build_backend_command(
            backend,
            self.cfg.agent_device_cmd.as_deref(),
            self.cfg.udid.as_deref(),
            self.host.transport,
            op,
        );

        let display_cmd = if secret.is_some() {
            format!("{bin} type [REDACTED]")
        } else {
            format!("{bin} {}", args.join(" "))
        };

        let run_local = self.host.transport == HostTransport::Local
            || (backend == SimBackend::AgentDevice && Path::new(&bin).exists());

        if run_local {
            let res = run_command_with_timeout(&bin, &args, &display_cmd, self.cmd_timeout()).await;
            return match secret {
                Some(sec) if !sec.is_empty() => res.map_err(|err| redact_secret_in_error(err, sec)),
                _ => res,
            };
        }

        let escaped_args = args
            .iter()
            .map(|a| shell_escape(a))
            .collect::<Vec<_>>()
            .join(" ");
        let script = if escaped_args.is_empty() {
            shell_escape(&bin)
        } else {
            format!("{} {escaped_args}", shell_escape(&bin))
        };
        self.run_host_shell_redacted(&script, &display_cmd, secret)
            .await
    }

    async fn install_local_app_over_ssh(&self, udid: &str, local_path: &Path) -> Result<String> {
        let target = self
            .host
            .ssh_target
            .as_deref()
            .ok_or_else(|| IosmuxError::Config("ssh host missing ssh_target".into()))?;
        let name = local_path.file_name().ok_or_else(|| {
            IosmuxError::Config(format!(
                "invalid app bundle path `{}` (missing file name)",
                local_path.display()
            ))
        })?;
        let parent = local_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));

        let stage = format!("/tmp/iosmux-app-{}", unique_nanos());
        let remote_unpack = format!(
            "mkdir -p {s} && tar -xzf - -C {s}",
            s = shell_escape(&stage)
        );
        let control_dir = ensure_ssh_control_dir();
        let ssh_args = build_ssh_args(&control_dir, target, &remote_unpack);
        let timeout = self.cmd_timeout();

        let mut tar_cmd = Command::new("tar");
        tar_cmd
            .args(["-czf", "-", "-C"])
            .arg(parent)
            .arg(name)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut tar_child = tar_cmd
            .spawn()
            .map_err(|e| IosmuxError::spawn_failed("tar", e))?;

        let mut ssh_cmd = Command::new("ssh");
        ssh_cmd
            .args(&ssh_args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut ssh_child = ssh_cmd
            .spawn()
            .map_err(|e| IosmuxError::spawn_failed("ssh", e))?;

        let mut tar_stdout = tar_child
            .stdout
            .take()
            .ok_or_else(|| IosmuxError::CommandFailed {
                cmd: "tar".into(),
                stderr: "failed to capture tar stdout pipe".into(),
            })?;
        let mut ssh_stdin = ssh_child
            .stdin
            .take()
            .ok_or_else(|| IosmuxError::CommandFailed {
                cmd: "ssh".into(),
                stderr: "failed to capture ssh stdin pipe".into(),
            })?;

        let transfer = async {
            let copy_fut = async move {
                let res = tokio::io::copy(&mut tar_stdout, &mut ssh_stdin).await;
                drop(ssh_stdin);
                res
            };
            let (copy_res, tar_res, ssh_res) = tokio::join!(
                copy_fut,
                tar_child.wait_with_output(),
                ssh_child.wait_with_output(),
            );
            Ok::<_, std::io::Error>((copy_res, tar_res?, ssh_res?))
        };

        let transfer_result =
            tokio::time::timeout(timeout, transfer)
                .await
                .map_err(|_| IosmuxError::Timeout {
                    cmd: format!("tar | ssh {target} {remote_unpack}"),
                    timeout_secs: timeout.as_secs(),
                });

        let (copy_res, tar_out, ssh_out) = match transfer_result {
            Ok(Ok(tuple)) => tuple,
            Ok(Err(io_err)) => {
                let _ = self
                    .run_host_shell(&format!("rm -rf {}", shell_escape(&stage)))
                    .await;
                return Err(IosmuxError::Io(io_err));
            }
            Err(timeout_err) => {
                let _ = self
                    .run_host_shell(&format!("rm -rf {}", shell_escape(&stage)))
                    .await;
                return Err(timeout_err);
            }
        };

        if !tar_out.status.success() {
            let _ = self
                .run_host_shell(&format!("rm -rf {}", shell_escape(&stage)))
                .await;
            return Err(IosmuxError::command_failed_with_output(
                format!(
                    "tar -czf - -C {} {}",
                    parent.display(),
                    name.to_string_lossy()
                ),
                tar_out.status,
                &String::from_utf8_lossy(&tar_out.stdout),
                &String::from_utf8_lossy(&tar_out.stderr),
            ));
        }

        if !ssh_out.status.success() {
            let _ = self
                .run_host_shell(&format!("rm -rf {}", shell_escape(&stage)))
                .await;
            return Err(IosmuxError::command_failed_with_output(
                format!("ssh {target} {remote_unpack}"),
                ssh_out.status,
                &String::from_utf8_lossy(&ssh_out.stdout),
                &String::from_utf8_lossy(&ssh_out.stderr),
            ));
        }

        if let Err(io_err) = copy_res {
            let _ = self
                .run_host_shell(&format!("rm -rf {}", shell_escape(&stage)))
                .await;
            return Err(IosmuxError::Io(io_err));
        }

        let name_str = name.to_string_lossy();
        let remote_entry = format!("{stage}/{name_str}");
        let is_zip = name_str.to_ascii_lowercase().ends_with(".zip");
        let install_script = if is_zip {
            format!(
                "trap 'rm -rf {s}' EXIT; \
                 unzip -q {e} -d {s} && \
                 APP=$(find {s} -maxdepth 3 -name '*.app' -type d | head -n 1) && \
                 test -n \"$APP\" && \
                 xcrun simctl install {u} \"$APP\" && \
                 /usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' \"$APP/Info.plist\"",
                s = shell_escape(&stage),
                e = shell_escape(&remote_entry),
                u = shell_escape(udid),
            )
        } else {
            format!(
                "trap 'rm -rf {s}' EXIT; \
                 xcrun simctl install {u} {p} && \
                 /usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' {p}/Info.plist",
                s = shell_escape(&stage),
                u = shell_escape(udid),
                p = shell_escape(&remote_entry),
            )
        };

        let out = self.run_host_shell(&install_script).await?;
        Ok(out.trim().to_string())
    }

    async fn add_media_over_ssh(&self, udid: &str, paths: &[PathBuf]) -> Result<()> {
        let target = self
            .host
            .ssh_target
            .as_deref()
            .ok_or_else(|| IosmuxError::Config("ssh host missing ssh_target".into()))?;

        let pid = std::process::id();
        let mut remote_tmp_files: Vec<String> = Vec::new();
        let mut remote_add_args: Vec<String> = Vec::new();
        let mut body = String::new();

        for (idx, path) in paths.iter().enumerate() {
            if path.exists() {
                let bytes = tokio::fs::read(path).await?;
                let ext = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(str::trim)
                    .filter(|e| !e.is_empty() && e.chars().all(|c| c.is_ascii_alphanumeric()))
                    .unwrap_or("bin");
                let remote_path = format!("/tmp/iosmux-media-{pid}-{idx}.{ext}");
                let b64 = iosmux_core::base64::encode(&bytes);
                body.push_str(&format!(
                    "base64 -d <<'__IOSMUX_MEDIA_EOF__' > {}\n",
                    shell_escape(&remote_path)
                ));
                for chunk in b64.as_bytes().chunks(76) {
                    let line = std::str::from_utf8(chunk).unwrap_or("");
                    body.push_str(line);
                    body.push('\n');
                }
                body.push_str("__IOSMUX_MEDIA_EOF__\n");
                remote_tmp_files.push(remote_path.clone());
                remote_add_args.push(shell_escape(&remote_path));
            } else {
                remote_add_args.push(shell_escape(&path.to_string_lossy()));
            }
        }

        let mut script = String::from("set -e\n");
        if !remote_tmp_files.is_empty() {
            let rm_list = remote_tmp_files
                .iter()
                .map(|p| shell_escape(p))
                .collect::<Vec<_>>()
                .join(" ");
            script.push_str(&format!("trap 'rm -f {rm_list}' EXIT\n"));
        }
        script.push_str(&body);
        script.push_str(&format!(
            "xcrun simctl addmedia {} {}\n",
            shell_escape(udid),
            remote_add_args.join(" ")
        ));

        let control_dir = ensure_ssh_control_dir();
        let ssh_args = build_ssh_args(&control_dir, target, "sh -s");
        let display = format!("xcrun simctl addmedia {udid} ({} file(s))", paths.len());
        run_command_with_stdin_timeout(
            "ssh",
            &ssh_args,
            script.as_bytes(),
            &display,
            self.cmd_timeout(),
        )
        .await?;
        Ok(())
    }
}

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

fn clamp_host_shell_timeout_secs(timeout_secs: u64) -> u64 {
    timeout_secs.clamp(1, 7200)
}

async fn run_host_shell_with_timeout(
    host: &HostConfig,
    script: &str,
    timeout: Duration,
    display_override: Option<&str>,
) -> Result<String> {
    let display_cmd = display_override.unwrap_or(script);
    match host.transport {
        HostTransport::Local => {
            let args = vec!["-lc".to_string(), script.to_string()];
            run_command_with_timeout("sh", &args, display_cmd, timeout).await
        }
        HostTransport::Ssh => {
            let target = host
                .ssh_target
                .as_deref()
                .ok_or_else(|| IosmuxError::Config("ssh host missing ssh_target".into()))?;
            let control_dir = ensure_ssh_control_dir();
            let args = build_ssh_args(&control_dir, target, script);
            run_command_with_timeout("ssh", &args, display_cmd, timeout).await
        }
    }
}

struct ProcessGroupGuard {
    pid: Option<u32>,
}

impl ProcessGroupGuard {
    fn new(pid: Option<u32>) -> Self {
        Self { pid }
    }

    fn kill_now(&mut self) {
        if let Some(pid) = self.pid.take() {
            iosmux_core::ecosystem::kill_process_group(pid);
        }
    }

    fn disarm(&mut self) {
        self.pid = None;
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        self.kill_now();
    }
}

async fn run_command_with_timeout(
    bin: &str,
    args: &[String],
    display_cmd: &str,
    timeout: Duration,
) -> Result<String> {
    use tokio::io::AsyncReadExt;

    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);
    let mut child = cmd.spawn().map_err(|e| IosmuxError::spawn_failed(bin, e))?;
    // Declare `pg_guard` AFTER `child` so on cancellation it drops BEFORE `child` is reaped.
    let mut pg_guard = ProcessGroupGuard::new(child.id());

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(mut s) = stdout_pipe {
            let _ = s.read_to_end(&mut buf).await;
        }
        buf
    });
    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(mut s) = stderr_pipe {
            let _ = s.read_to_end(&mut buf).await;
        }
        buf
    });

    let status = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) => {
            pg_guard.disarm();
            status
        }
        Ok(Err(e)) => {
            pg_guard.kill_now();
            let _ = child.kill().await;
            let _ = child.wait().await;
            stdout_task.abort();
            stderr_task.abort();
            return Err(IosmuxError::Io(e));
        }
        Err(_) => {
            pg_guard.kill_now();
            let _ = child.kill().await;
            let _ = child.wait().await;
            stdout_task.abort();
            stderr_task.abort();
            return Err(IosmuxError::Timeout {
                cmd: display_cmd.to_string(),
                timeout_secs: timeout.as_secs(),
            });
        }
    };

    let stdout_bytes = stdout_task.await.unwrap_or_default();
    let stderr_bytes = stderr_task.await.unwrap_or_default();
    let stdout = String::from_utf8_lossy(&stdout_bytes).to_string();
    let stderr = String::from_utf8_lossy(&stderr_bytes).to_string();
    if !status.success() {
        return Err(IosmuxError::command_failed_with_output(
            display_cmd,
            status,
            &stdout,
            &stderr,
        ));
    }
    Ok(stdout)
}

async fn run_command_with_stdin_timeout(
    bin: &str,
    args: &[String],
    stdin_bytes: &[u8],
    display_cmd: &str,
    timeout: Duration,
) -> Result<String> {
    use tokio::io::AsyncReadExt;

    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);
    let mut child = cmd.spawn().map_err(|e| IosmuxError::spawn_failed(bin, e))?;
    let mut pg_guard = ProcessGroupGuard::new(child.id());
    let mut child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| IosmuxError::CommandFailed {
            cmd: display_cmd.to_string(),
            stderr: format!("failed to capture {bin} stdin pipe"),
        })?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(mut s) = stdout_pipe {
            let _ = s.read_to_end(&mut buf).await;
        }
        buf
    });
    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(mut s) = stderr_pipe {
            let _ = s.read_to_end(&mut buf).await;
        }
        buf
    });

    let payload = stdin_bytes.to_vec();
    let write_task = tokio::spawn(async move {
        let res = child_stdin.write_all(&payload).await;
        let _ = child_stdin.shutdown().await;
        drop(child_stdin);
        res
    });

    let status = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) => {
            pg_guard.disarm();
            status
        }
        Ok(Err(e)) => {
            pg_guard.kill_now();
            let _ = child.kill().await;
            let _ = child.wait().await;
            write_task.abort();
            stdout_task.abort();
            stderr_task.abort();
            return Err(IosmuxError::Io(e));
        }
        Err(_) => {
            pg_guard.kill_now();
            let _ = child.kill().await;
            let _ = child.wait().await;
            write_task.abort();
            stdout_task.abort();
            stderr_task.abort();
            return Err(IosmuxError::Timeout {
                cmd: display_cmd.to_string(),
                timeout_secs: timeout.as_secs(),
            });
        }
    };

    let write_res = write_task.await.unwrap_or(Ok(()));
    let stdout_bytes = stdout_task.await.unwrap_or_default();
    let stderr_bytes = stderr_task.await.unwrap_or_default();
    let stdout = String::from_utf8_lossy(&stdout_bytes).to_string();
    let stderr = String::from_utf8_lossy(&stderr_bytes).to_string();
    if !status.success() {
        return Err(IosmuxError::command_failed_with_output(
            display_cmd,
            status,
            &stdout,
            &stderr,
        ));
    }
    write_res.map_err(IosmuxError::Io)?;
    Ok(stdout)
}

pub(crate) fn unique_nanos() -> u128 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    nanos.saturating_add(u128::from(TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)))
}

fn resolve_ssh_control_dir(xdg_runtime_dir: Option<&str>) -> PathBuf {
    match xdg_runtime_dir.map(str::trim).filter(|s| !s.is_empty()) {
        Some(base) => PathBuf::from(base).join("iosmux"),
        None => PathBuf::from("/tmp/iosmux"),
    }
}

fn ensure_ssh_control_dir() -> PathBuf {
    let xdg = std::env::var("XDG_RUNTIME_DIR").ok();
    let dir = resolve_ssh_control_dir(xdg.as_deref());
    if std::fs::create_dir_all(&dir).is_ok() {
        dir
    } else {
        let fallback = PathBuf::from("/tmp/iosmux");
        let _ = std::fs::create_dir_all(&fallback);
        fallback
    }
}

fn build_ssh_base_args(control_dir: &Path, target: &str) -> Vec<String> {
    let control_path = control_dir.join("ssh-%C");
    vec![
        "-o".into(),
        "ControlMaster=auto".into(),
        "-o".into(),
        format!("ControlPath={}", control_path.display()),
        "-o".into(),
        "ControlPersist=120s".into(),
        "-o".into(),
        "ServerAliveInterval=15".into(),
        "-o".into(),
        "BatchMode=yes".into(),
        "-o".into(),
        "ConnectTimeout=6".into(),
        target.to_string(),
    ]
}

fn build_ssh_args(control_dir: &Path, target: &str, script: &str) -> Vec<String> {
    let mut args = build_ssh_base_args(control_dir, target);
    args.push(script.to_string());
    args
}

fn is_prebound_wrapper(cmd: &str, transport: HostTransport) -> bool {
    let p = Path::new(cmd);
    let file_name = p.file_name().and_then(|s| s.to_str()).unwrap_or(cmd);
    if !file_name.eq_ignore_ascii_case("agent-device") {
        return true;
    }
    transport == HostTransport::Ssh && p.is_absolute() && p.exists()
}

fn clamp_scroll_ratio(distance_ratio: f32) -> f32 {
    if distance_ratio.is_finite() {
        distance_ratio.clamp(0.1, 1.0)
    } else {
        0.5
    }
}

fn canonical_key_name(key: &KeyAction) -> &str {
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

fn agent_device_key_args(key: &KeyAction) -> Vec<String> {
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

fn build_backend_command(
    backend: SimBackend,
    agent_device_cmd: Option<&str>,
    udid: Option<&str>,
    transport: HostTransport,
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
        SimBackend::SimUse => ("sim-use".to_string(), true),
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
        SimBackend::Baguette | SimBackend::SimUse => match op {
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
                    let (sx, sy, ex, ey) = axe_scroll_swipe_coords(dir, distance, 402.0, 874.0);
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

fn axe_scroll_swipe_coords(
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

fn axe_serve_quote(raw: &str) -> String {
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

fn build_axe_serve_line(op: &UiOp<'_>, dw: f32, dh: f32) -> Option<String> {
    match op {
        UiOp::Snapshot => Some("describe-ui --minimal-keys".to_string()),
        UiOp::Tap { x, y } => Some(format!("tap -x {x} -y {y}")),
        UiOp::PressRef(ref_id) => Some(format!("tap --label {}", axe_serve_quote(ref_id))),
        UiOp::LongPressPoint { x, y, duration_ms } => {
            let secs = ((*duration_ms).max(100) as f64) / 1000.0;
            Some(format!("tap -x {x} -y {y} --hold {secs:.2}"))
        }
        UiOp::LongPressRef {
            ref_id,
            duration_ms,
        } => {
            let secs = ((*duration_ms).max(100) as f64) / 1000.0;
            Some(format!(
                "tap --label {} --hold {secs:.2}",
                axe_serve_quote(ref_id)
            ))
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

fn parse_axe_serve_envelope(line: &str, display_cmd: &str) -> Result<String> {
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

fn build_simslim_cmd(udid: &str, mode: SimslimMode, except: &[String]) -> String {
    let u = shell_escape(udid);
    let except_csv = except
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(",");
    let except_flag = if except_csv.is_empty() {
        String::new()
    } else {
        format!(" --except {}", shell_escape(&except_csv))
    };
    match mode {
        // `simslim auto <udid>` (iOS 18.5+) starts services on demand & supports fast offline
        // disabled.plist patching; fall back to in-place `simslim on <udid> --no-reboot` on older runtimes.
        SimslimMode::Auto => format!(
            "simslim auto {u}{except_flag} 2>/dev/null || simslim on {u} --no-reboot{except_flag} 2>/dev/null || true"
        ),
        SimslimMode::Manual => {
            format!("simslim on {u} --no-reboot{except_flag} 2>/dev/null || true")
        }
        SimslimMode::Off => "true".to_string(),
    }
}

fn build_logs_script(udid: &str, bundle_id: Option<&str>, lines: usize) -> String {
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

fn redact_secret_in_error(err: IosmuxError, secret: &str) -> IosmuxError {
    if secret.is_empty() {
        return err;
    }
    match err {
        IosmuxError::CommandFailed { cmd, stderr } => IosmuxError::CommandFailed {
            cmd: cmd.replace(secret, "[REDACTED]"),
            stderr: stderr.replace(secret, "[REDACTED]"),
        },
        IosmuxError::Timeout { cmd, timeout_secs } => IosmuxError::Timeout {
            cmd: cmd.replace(secret, "[REDACTED]"),
            timeout_secs,
        },
        other => other,
    }
}

pub(crate) fn shell_escape(s: &str) -> String {
    if !s.is_empty()
        && s.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | ':' | '=' | ',')
        })
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

fn is_valid_env_key(key: &str) -> bool {
    let mut chars = key.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn build_a11y_settings_cmd(udid: &str, settings: &A11ySettings) -> Option<String> {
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

fn build_status_bar_cmd(udid: &str, spec: &StatusBarSpec) -> String {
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

fn build_privacy_cmd(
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
    if let Some(bid) = bundle_id.map(str::trim).filter(|s| !s.is_empty()) {
        cmd.push(' ');
        cmd.push_str(&shell_escape(bid));
    }
    Ok(cmd)
}

fn build_location_cmd(driver_id: &str, udid: &str, spec: &LocationSpec) -> Result<String> {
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

fn build_defaults_read_cmd(udid: &str, bundle_id: &str, key: Option<&str>) -> Result<String> {
    let bid = bundle_id.trim();
    if bid.is_empty() {
        return Err(IosmuxError::Config(
            "defaults_read bundle_id must not be empty".into(),
        ));
    }
    let u = shell_escape(udid);
    let b = shell_escape(bid);
    let plist_expr = format!("$c/Library/Preferences/{bid}.plist");
    if let Some(k) = key.map(str::trim).filter(|s| !s.is_empty()) {
        Ok(format!(
            "c=$(xcrun simctl get_app_container {u} {b} data) && defaults read {} {}",
            shell_escape(&plist_expr)
                .replace("'$c", "\"$c")
                .replace(".plist'", ".plist\""),
            shell_escape(k)
        ))
    } else {
        Ok(format!(
            "c=$(xcrun simctl get_app_container {u} {b} data) && p=\"$c/Library/Preferences/\"{b}\".plist\" && if [ -f \"$p\" ]; then plutil -convert json -o - \"$p\"; else echo '{{}}'; fi"
        ))
    }
}

fn build_defaults_write_cmd(
    udid: &str,
    bundle_id: &str,
    key: &str,
    value: &str,
    value_type: Option<&str>,
) -> Result<String> {
    let bid = bundle_id.trim();
    let k = key.trim();
    if bid.is_empty() || k.is_empty() {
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

fn build_defaults_delete_cmd(udid: &str, bundle_id: &str, key: &str) -> Result<String> {
    let bid = bundle_id.trim();
    let k = key.trim();
    if bid.is_empty() || k.is_empty() {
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

fn build_launch_cmd(udid: &str, bundle_id: &str, opts: &LaunchOptions) -> Result<String> {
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

fn build_biometric_cmd(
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

fn parse_launchctl_app_state(raw: &str, filter_bundle: Option<&str>) -> Value {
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

fn parse_listapps_json(raw: &str) -> Result<Vec<InstalledApp>> {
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

fn json_value_to_string(v: &Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn parse_frame(item: &Value) -> RectF32 {
    let Some(f) = item.get("rect").or_else(|| item.get("frame")) else {
        return RectF32::default();
    };
    if let Some(arr) = f.as_array()
        && arr.len() >= 4
    {
        return RectF32 {
            x: arr[0].as_f64().unwrap_or(0.0) as f32,
            y: arr[1].as_f64().unwrap_or(0.0) as f32,
            w: arr[2].as_f64().unwrap_or(0.0) as f32,
            h: arr[3].as_f64().unwrap_or(0.0) as f32,
        };
    }
    RectF32 {
        x: f.get("x").and_then(Value::as_f64).unwrap_or(0.0) as f32,
        y: f.get("y").and_then(Value::as_f64).unwrap_or(0.0) as f32,
        w: f.get("width")
            .or_else(|| f.get("w"))
            .and_then(Value::as_f64)
            .unwrap_or(0.0) as f32,
        h: f.get("height")
            .or_else(|| f.get("h"))
            .and_then(Value::as_f64)
            .unwrap_or(0.0) as f32,
    }
}

fn parse_activation_point(item: &Value) -> Option<(f32, f32)> {
    let ap = item
        .get("activationPoint")
        .or_else(|| item.get("activation_point"))?;
    if let Some(arr) = ap.as_array()
        && arr.len() >= 2
    {
        return Some((arr[0].as_f64()? as f32, arr[1].as_f64()? as f32));
    }
    let x = ap.get("x").and_then(Value::as_f64)? as f32;
    let y = ap.get("y").and_then(Value::as_f64)? as f32;
    Some((x, y))
}

fn parse_sim_ax(raw: &str, source: AxSource, default_w: f32, default_h: f32) -> Result<AxSnapshot> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(AxSnapshot {
            source,
            point_width: default_w,
            point_height: default_h,
            front_bundle_id: None,
            rev: String::new(),
            screen_identity: String::new(),
            nodes: Vec::new(),
        }
        .finalize());
    }

    let val = parse_sim_json_tolerant(trimmed, &format!("{source:?} AX snapshot"))?;

    if !val.is_object() && !val.is_array() {
        return Err(IosmuxError::Parse {
            context: format!("{source:?} AX snapshot"),
            detail: format!("expected JSON object or array, got `{trimmed}`"),
        });
    }

    if val.get("ok").and_then(Value::as_bool) == Some(false)
        || val.get("success").and_then(Value::as_bool) == Some(false)
    {
        let msg = val
            .get("error")
            .or_else(|| val.get("message"))
            .and_then(Value::as_str)
            .unwrap_or("backend reported snapshot failure");
        return Err(IosmuxError::Parse {
            context: format!("{source:?} AX snapshot"),
            detail: msg.to_string(),
        });
    }

    let mut pw = default_w;
    let mut ph = default_h;
    if let Some(w) = val
        .pointer("/viewport/width")
        .or_else(|| val.pointer("/data/viewport/width"))
        .or_else(|| val.pointer("/screen/width"))
        .or_else(|| val.get("point_width"))
        .or_else(|| val.get("width"))
        .and_then(Value::as_f64)
        && w > 0.0
    {
        pw = w as f32;
    }
    if let Some(h) = val
        .pointer("/viewport/height")
        .or_else(|| val.pointer("/data/viewport/height"))
        .or_else(|| val.pointer("/screen/height"))
        .or_else(|| val.get("point_height"))
        .or_else(|| val.get("height"))
        .and_then(Value::as_f64)
        && h > 0.0
    {
        ph = h as f32;
    }

    let front_bundle_id = val
        .get("front_bundle_id")
        .or_else(|| val.get("bundleId"))
        .or_else(|| val.get("bundle_id"))
        .or_else(|| val.pointer("/data/bundleId"))
        .or_else(|| val.pointer("/data/bundle_id"))
        .or_else(|| val.pointer("/app/bundleId"))
        .or_else(|| val.pointer("/data/app/bundleId"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let items = if let Some(arr) = val.as_array() {
        Some(arr)
    } else {
        val.get("nodes")
            .or_else(|| val.get("elements"))
            .or_else(|| val.pointer("/data/nodes"))
            .or_else(|| val.pointer("/data/elements"))
            .and_then(Value::as_array)
    };

    if items.is_none() && val.get("error").is_some() {
        let msg = val
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("unexpected error object in AX snapshot");
        return Err(IosmuxError::Parse {
            context: format!("{source:?} AX snapshot"),
            detail: msg.to_string(),
        });
    }

    let mut nodes = Vec::new();
    if let Some(items) = items {
        collect_sim_ax_nodes(items, &mut nodes);
    }

    Ok(AxSnapshot {
        source,
        point_width: pw,
        point_height: ph,
        front_bundle_id,
        rev: String::new(),
        screen_identity: String::new(),
        nodes,
    }
    .finalize())
}

fn collect_sim_ax_nodes(items: &[Value], nodes: &mut Vec<AxNode>) {
    for item in items {
        let idx = nodes.len();
        let ref_id = item
            .get("ref")
            .or_else(|| item.get("ref_id"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let id = item
            .get("id")
            .or_else(|| item.get("identifier"))
            .or_else(|| item.get("AXUniqueId"))
            .or_else(|| item.get("ref"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("e{idx}"));
        let role = item
            .get("role")
            .or_else(|| item.get("type"))
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let label = item
            .get("label")
            .or_else(|| item.get("AXLabel"))
            .or_else(|| item.get("name"))
            .or_else(|| item.get("title"))
            .or_else(|| item.get("AXTitle"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let value = item
            .get("value")
            .or_else(|| item.get("AXValue"))
            .and_then(json_value_to_string);
        let frame = parse_frame(item);
        let clickable = item
            .get("clickable")
            .or_else(|| item.get("hittable"))
            .or_else(|| item.get("actionable"))
            .or_else(|| item.get("enabled"))
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let hidden_content_below = item
            .get("hiddenContentBelow")
            .or_else(|| item.get("hidden_content_below"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let occluded = item
            .get("occluded")
            .or_else(|| item.get("covered"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let under = item
            .get("under")
            .or_else(|| item.get("coveredBy"))
            .or_else(|| item.get("covered_by"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let activation_point = parse_activation_point(item);
        let is_secure = item
            .get("isSecure")
            .or_else(|| item.get("is_secure"))
            .or_else(|| item.get("secure"))
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let is_container_noise = role.eq_ignore_ascii_case("Application")
            && label.is_empty()
            && item.get("children").is_some();
        if !is_container_noise {
            nodes.push(AxNode {
                id,
                ref_id,
                role,
                label,
                value,
                clickable,
                frame,
                hidden_content_below,
                occluded,
                under,
                activation_point,
                is_secure,
            });
        }
        if let Some(children) = item.get("children").and_then(Value::as_array) {
            collect_sim_ax_nodes(children, nodes);
        }
    }
}

#[async_trait]
impl IosDriver for SimDriver {
    fn id(&self) -> &str {
        &self.cfg.id
    }

    fn kind(&self) -> DeviceKind {
        self.cfg.kind
    }

    fn host_name(&self) -> Option<&str> {
        self.cfg.host.as_deref()
    }

    fn capabilities(&self) -> DriverCapabilities {
        DriverCapabilities {
            supports_source_build: true,
            supports_arm64_ipa: false,
            supports_simulator_app: true,
            native_ax_tree: true,
            instant_appearance: true,
            deterministic_status_bar: true,
            fast_resume: true,
            split_view: self.cfg.kind.is_ipad(),
            zero_wda: matches!(
                self.cfg.sim_backend,
                SimBackend::Auto | SimBackend::Baguette | SimBackend::SimUse | SimBackend::Axe
            ),
        }
    }

    async fn health_check(&self) -> Result<HealthReport> {
        let udid = match self.udid() {
            Ok(u) => u,
            Err(e) => {
                return Ok(HealthReport {
                    device_id: self.cfg.id.clone(),
                    kind: self.cfg.kind,
                    status: HealthStatus::Unavailable,
                    summary: e.to_string(),
                    details: vec![],
                    checked_at: Utc::now(),
                });
            }
        };

        let probe = format!(
            "xcrun simctl list devices | grep -F {u} || true; echo '---IOSMUX_SEP---'; \
             (which simslim >/dev/null 2>&1 && simslim --version 2>/dev/null || echo 'simslim:missing'); echo '---IOSMUX_SEP---'; \
             df -h / | tail -n 1; echo '---IOSMUX_SEP---'; \
             {mem_probe}; echo '---IOSMUX_SEP---'; \
             {dyld_probe}",
            u = shell_escape(udid),
            mem_probe = MACOS_MEMORY_PROBE_SHELL,
            dyld_probe = MACOS_DYLD_CACHE_PROBE_SHELL,
        );
        match self.run_host_shell(&probe).await {
            Ok(out) => {
                let (status, summary, mut details) =
                    parse_sim_health_probe(&out, udid, &self.cfg, &self.host);
                if self.cfg.kind.is_ipad() {
                    details.push(format!(
                        "split_view_x>={:.2}, min_diff={:.2}",
                        self.cfg.split_view_detail_x_ratio, self.cfg.split_view_min_diff
                    ));
                }

                Ok(HealthReport {
                    device_id: self.cfg.id.clone(),
                    kind: self.cfg.kind,
                    status,
                    summary,
                    details,
                    checked_at: Utc::now(),
                })
            }
            Err(e) => Ok(HealthReport {
                device_id: self.cfg.id.clone(),
                kind: self.cfg.kind,
                status: HealthStatus::Unavailable,
                summary: format!("host unreachable: {e}"),
                details: vec![],
                checked_at: Utc::now(),
            }),
        }
    }

    async fn prepare(&self) -> Result<()> {
        let udid = self.udid()?;
        let u = shell_escape(udid);

        // Detect whether this is a cold boot so we only serialize + apply the pre-boot RAM gate
        // when transitioning a shutdown simulator to Booted (never blocking already-booted sims).
        let state_check = format!("xcrun simctl list devices | grep -F {u} || true");
        let already_booted = self
            .run_host_shell(&state_check)
            .await
            .map(|out| out.contains("(Booted)"))
            .unwrap_or(false);

        let cold_boot_permit = if !already_booted && self.host.serialize_cold_boots {
            Some(
                HostPhaseManager::acquire_cold_boot_lock_for_host(self.host_lock_key(), &self.host)
                    .await?,
            )
        } else {
            None
        };

        let boot_result: Result<()> = async {
            if !already_booted
                && self.host.min_free_ram_pct > 0
                && let Ok(mem_out) = self.run_host_shell(MACOS_MEMORY_PROBE_SHELL).await
                && let Some(snap) = parse_macos_memory_probe(&mem_out)
            {
                let gate = evaluate_memory_gate(&snap, self.host.min_free_ram_pct);
                if !gate.allowed {
                    return Err(IosmuxError::CommandFailed {
                        cmd: format!("prepare({udid}): pre-boot RAM headroom gate"),
                        stderr: gate.reason,
                    });
                }
            }

            let simslim_cmd =
                build_simslim_cmd(udid, self.host.simslim_mode, &self.host.simslim_except);
            let boot_and_slim = match self.host.simslim_mode {
                // In `auto` mode, invoke `simslim auto <udid>` before `simctl boot` so shutdown
                // simulators get fast offline `disabled.plist` slimming without a double reboot.
                // If `simslim` is absent or the runtime lacks persistent overrides, boot normally
                // and fall back to in-place `--no-reboot` slimming.
                SimslimMode::Auto => format!(
                    "(command -v simslim >/dev/null 2>&1 && simslim auto {u}{except_flag} 2>/dev/null) || {{ xcrun simctl boot {u} 2>/dev/null || true; xcrun simctl bootstatus {u} -b; {simslim_cmd}; }}; \
                     xcrun simctl boot {u} 2>/dev/null || true; \
                     xcrun simctl bootstatus {u} -b",
                    except_flag = {
                        let csv = self
                            .host
                            .simslim_except
                            .iter()
                            .map(|s| s.trim())
                            .filter(|s| !s.is_empty())
                            .collect::<Vec<_>>()
                            .join(",");
                        if csv.is_empty() {
                            String::new()
                        } else {
                            format!(" --except {}", shell_escape(&csv))
                        }
                    }
                ),
                SimslimMode::Manual | SimslimMode::Off => format!(
                    "xcrun simctl boot {u} 2>/dev/null || true; \
                     xcrun simctl bootstatus {u} -b; \
                     {simslim_cmd}"
                ),
            };
            let script = format!(
                "{boot_and_slim}; \
                 defaults write com.apple.iphonesimulator UIAnimationDragCoefficient -float {drag}; \
                 xcrun simctl status_bar {u} override --time 9:41 --dataNetwork 5g --wifiMode active --wifiBars 3 --cellularMode active --cellularBars 4 --batteryState charged --batteryLevel 100",
                drag = self.host.animation_drag_coefficient,
            );
            if let Err(err) = self.run_host_shell(&script).await {
                return Err(self.enrich_simslim_error(err, 120).await);
            }
            Ok(())
        }
        .await;

        if let Some(permit) = cold_boot_permit {
            let _ = permit.release().await;
        }
        boot_result
    }

    async fn install(&self, artifact: &AppArtifact) -> Result<String> {
        let udid = self.udid()?;
        match artifact {
            AppArtifact::BundleId { id } => Ok(id.clone()),
            AppArtifact::AppBundle { path } => {
                if self.host.transport == HostTransport::Ssh && path.exists() {
                    return self.install_local_app_over_ssh(udid, path).await;
                }
                let p = path.to_string_lossy();
                let script = format!(
                    "xcrun simctl install {u} {p} && /usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' {p}/Info.plist",
                    u = shell_escape(udid),
                    p = shell_escape(&p),
                );
                let out = self.run_host_shell(&script).await?;
                Ok(out.trim().to_string())
            }
            _ => Err(IosmuxError::Unsupported {
                driver: self.cfg.id.clone(),
                op: format!("install({})", artifact.describe()),
            }),
        }
    }

    async fn open(&self, bundle_id: &str) -> Result<()> {
        if !self.is_local_prebound_wrapper()
            && let Ok(udid) = self.udid()
        {
            let script = format!(
                "xcrun simctl launch {} {}",
                shell_escape(udid),
                shell_escape(bundle_id)
            );
            if let Err(err) = self.run_host_shell(&script).await {
                return Err(self.enrich_simslim_error(err, 60).await);
            }
            return Ok(());
        }
        if let Err(err) = self.run_ui_op(UiOp::Open(bundle_id), None).await {
            return Err(self.enrich_simslim_error(err, 60).await);
        }
        Ok(())
    }

    async fn terminate(&self, bundle_id: &str) -> Result<()> {
        let udid = self.udid()?;
        let script = format!(
            "xcrun simctl terminate {} {} 2>/dev/null || true",
            shell_escape(udid),
            shell_escape(bundle_id)
        );
        self.run_host_shell(&script).await?;
        Ok(())
    }

    async fn snapshot_ax(&self) -> Result<AxSnapshot> {
        let raw = self.run_ui_op(UiOp::Snapshot, None).await?;
        let (dw, dh) = if self.cfg.kind.is_ipad() {
            (1032.0, 1376.0)
        } else {
            (402.0, 874.0)
        };
        parse_sim_ax(&raw, self.ax_source(), dw, dh)
    }

    async fn screenshot(&self, out_path: &Path) -> Result<FrameMeta> {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }

        if self.is_local_prebound_wrapper() {
            let out_str = out_path.to_string_lossy();
            self.run_ui_op(UiOp::Screenshot(&out_str), None).await?;
        } else {
            match self.host.transport {
                HostTransport::Local => {
                    if let Ok(udid) = self.udid() {
                        let out_str = out_path.to_string_lossy();
                        let script = format!(
                            "xcrun simctl io {} screenshot {}",
                            shell_escape(udid),
                            shell_escape(&out_str),
                        );
                        self.run_host_shell(&script).await?;
                    } else {
                        let out_str = out_path.to_string_lossy();
                        self.run_ui_op(UiOp::Screenshot(&out_str), None).await?;
                    }
                }
                HostTransport::Ssh => {
                    let udid = self.udid()?;
                    let remote_tmp = format!(
                        "/tmp/iosmux-shot-{}-{}.png",
                        std::process::id(),
                        unique_nanos()
                    );
                    let script = format!(
                        "trap 'rm -f {r}' EXIT; \
                         xcrun simctl io {u} screenshot {r} >/dev/null && base64 < {r}",
                        u = shell_escape(udid),
                        r = shell_escape(&remote_tmp),
                    );
                    let encoded = self.run_host_shell(&script).await?;
                    let png_bytes = iosmux_core::base64::decode(&encoded).map_err(|detail| {
                        IosmuxError::Parse {
                            context: "ssh screenshot base64".into(),
                            detail,
                        }
                    })?;
                    if png_bytes.is_empty() {
                        return Err(IosmuxError::CommandFailed {
                            cmd: format!("{}:screenshot", self.cfg.id),
                            stderr: "remote screenshot returned 0 bytes".into(),
                        });
                    }
                    std::fs::write(out_path, &png_bytes)?;
                }
            }
        }

        let (width, height) =
            image::image_dimensions(out_path).map_err(|e| IosmuxError::Parse {
                context: format!("screenshot dimensions ({})", out_path.display()),
                detail: e.to_string(),
            })?;
        let bytes = std::fs::metadata(out_path)?.len();
        Ok(FrameMeta {
            path: out_path.to_path_buf(),
            width,
            height,
            bytes,
            captured_at: Utc::now(),
        })
    }

    async fn screenshot_rgb(&self) -> Result<Option<RgbFrame>> {
        if self.is_local_prebound_wrapper() {
            return Ok(None);
        }
        let udid = self.udid()?;
        // Capture to a self-cleaning temp JPEG on the macOS host (`simctl io screenshot` treats `-`
        // as a literal filename on macOS 26), stream base64 over multiplexed SSH, and decode directly
        // in memory (~4x smaller transfer payload than PNG, zero local disk writes).
        let cmd = format!(
            "tmp=$(mktemp /tmp/iosmux-rgb-XXXXXX.jpg); trap 'rm -f \"$tmp\"' EXIT; xcrun simctl io {} screenshot --type=jpeg \"$tmp\" >/dev/null 2>&1 && base64 < \"$tmp\"",
            shell_escape(udid)
        );
        let b64 = self.run_host_shell(&cmd).await?;
        let jpeg_bytes = iosmux_core::base64::decode(&b64).map_err(|e| IosmuxError::Parse {
            context: "simctl rgb screenshot base64".into(),
            detail: e,
        })?;
        if jpeg_bytes.len() < 4 || jpeg_bytes[0] != 0xFF || jpeg_bytes[1] != 0xD8 {
            return Ok(None);
        }
        let frame =
            tokio::task::spawn_blocking(move || -> std::result::Result<RgbFrame, String> {
                let img =
                    image::load_from_memory_with_format(&jpeg_bytes, image::ImageFormat::Jpeg)
                        .map_err(|e| e.to_string())?
                        .to_rgb8();
                Ok(RgbFrame {
                    width: img.width(),
                    height: img.height(),
                    rgb: img.into_raw(),
                })
            })
            .await
            .map_err(|e| IosmuxError::Parse {
                context: "simctl rgb screenshot decode join".into(),
                detail: e.to_string(),
            })?
            .map_err(|e| IosmuxError::Parse {
                context: "simctl rgb screenshot decode".into(),
                detail: e,
            })?;
        Ok(Some(frame))
    }

    async fn tap(&self, x: f32, y: f32) -> Result<()> {
        let xs = format!("{x:.1}");
        let ys = format!("{y:.1}");
        self.run_ui_op(UiOp::Tap { x: xs, y: ys }, None).await?;
        Ok(())
    }

    async fn tap_target(&self, target: &TapTarget) -> Result<()> {
        match target {
            TapTarget::Point { x, y } => self.tap(*x, *y).await,
            TapTarget::Ref { ref_id } => {
                let snap = self.snapshot_ax().await?;
                let node =
                    snap.resolve_target(target)
                        .ok_or_else(|| IosmuxError::CommandFailed {
                            cmd: format!("{}:tap_target", self.cfg.id),
                            stderr: format!("target {target:?} not found in current AX tree"),
                        })?;
                if node.occluded {
                    return Err(IosmuxError::CommandFailed {
                        cmd: format!("{}:tap_target", self.cfg.id),
                        stderr: format!(
                            "target \"{}\" is occluded by {}",
                            node.label,
                            node.under.as_deref().unwrap_or("an overlapping overlay")
                        ),
                    });
                }
                if node.activation_point.is_some() || node.frame.w > 0.0 || node.frame.h > 0.0 {
                    let (x, y) = node.tap_point();
                    self.tap(x, y).await
                } else {
                    self.run_ui_op(UiOp::PressRef(ref_id), None).await?;
                    Ok(())
                }
            }
            TapTarget::Text { .. } => {
                let snap = self.snapshot_ax().await?;
                let node =
                    snap.resolve_target(target)
                        .ok_or_else(|| IosmuxError::CommandFailed {
                            cmd: format!("{}:tap_target", self.cfg.id),
                            stderr: format!("target {target:?} not found in current AX tree"),
                        })?;
                if node.occluded {
                    return Err(IosmuxError::CommandFailed {
                        cmd: format!("{}:tap_target", self.cfg.id),
                        stderr: format!(
                            "target \"{}\" is occluded by {}",
                            node.label,
                            node.under.as_deref().unwrap_or("an overlapping overlay")
                        ),
                    });
                }
                let (x, y) = node.tap_point();
                self.tap(x, y).await
            }
        }
    }

    async fn scroll(&self, dir: ScrollDir, distance_ratio: f32) -> Result<()> {
        let d = match dir {
            ScrollDir::Down => "down",
            ScrollDir::Up => "up",
            ScrollDir::Left => "left",
            ScrollDir::Right => "right",
        };
        let distance = format!("{:.2}", clamp_scroll_ratio(distance_ratio));
        self.run_ui_op(UiOp::Scroll { dir: d, distance }, None)
            .await?;
        Ok(())
    }

    async fn type_text(&self, text: &str, secret: bool) -> Result<()> {
        self.run_ui_op(UiOp::TypeText(text), secret.then_some(text))
            .await?;
        Ok(())
    }

    async fn press_key(&self, key: &KeyAction) -> Result<()> {
        self.run_ui_op(UiOp::PressKey(key), None).await?;
        Ok(())
    }

    async fn open_url(&self, url: &str) -> Result<()> {
        let udid = self.udid()?;
        let script = format!(
            "xcrun simctl openurl {} {}",
            shell_escape(udid),
            shell_escape(url)
        );
        self.run_host_shell(&script).await?;
        Ok(())
    }

    async fn wait_still(&self, timeout_secs: u32) -> Result<SettleResult> {
        let start = tokio::time::Instant::now();
        let budget = Duration::from_secs(u64::from(timeout_secs.max(1)));

        let initial = self.snapshot_ax().await?;
        let mut prev_rev = initial.rev;
        let mut moved = false;
        let mut stable_polls = 0usize;

        while start.elapsed() < budget {
            let remaining = budget.saturating_sub(start.elapsed());
            let step = Duration::from_millis(WAIT_STILL_POLL_MS).min(remaining);
            if step.is_zero() {
                break;
            }
            tokio::time::sleep(step).await;

            let cur = self.snapshot_ax().await?;
            if cur.rev != prev_rev {
                moved = true;
                prev_rev = cur.rev;
                stable_polls = 0;
            } else {
                stable_polls += 1;
                if stable_polls >= WAIT_STILL_REQUIRED_STABLE_POLLS {
                    return Ok(SettleResult {
                        moved,
                        settled: true,
                        elapsed_ms: start.elapsed().as_millis() as u64,
                        detail: format!(
                            "AX rev {prev_rev} stable across {} consecutive checks",
                            stable_polls + 1
                        ),
                    });
                }
            }
        }

        Ok(SettleResult {
            moved,
            settled: false,
            elapsed_ms: start.elapsed().as_millis() as u64,
            detail: format!(
                "UI did not settle within {}s (last rev {prev_rev})",
                timeout_secs.max(1)
            ),
        })
    }

    async fn logs(&self, bundle_id: Option<&str>, lines: usize) -> Result<String> {
        let udid = self.udid()?;
        let script = build_logs_script(udid, bundle_id, lines);
        self.run_host_shell(&script).await
    }

    async fn recover(&self) -> Result<RecoverResult> {
        let udid = self.udid()?;
        let start = tokio::time::Instant::now();
        let u = shell_escape(udid);

        // Tier 1: fast SpringBoard restart via launchctl kickstart.
        let kickstart_script =
            format!("xcrun simctl spawn {u} launchctl kickstart -k system/com.apple.SpringBoard");
        if self.run_host_shell(&kickstart_script).await.is_ok() {
            return Ok(RecoverResult {
                recovered: true,
                method: "launchctl-kickstart-springboard".into(),
                elapsed_ms: start.elapsed().as_millis() as u64,
                detail: "restarted SpringBoard via simctl spawn launchctl kickstart".into(),
            });
        }

        // Tier 2: full simulator shutdown + prepare (boot + bootstatus -b + simslim + status_bar).
        let _ = self
            .run_host_shell(&format!("xcrun simctl shutdown {u} 2>/dev/null || true"))
            .await;
        self.prepare().await?;
        Ok(RecoverResult {
            recovered: true,
            method: "simctl-shutdown-reboot".into(),
            elapsed_ms: start.elapsed().as_millis() as u64,
            detail: "shut down and rebooted simulator via simctl bootstatus -b".into(),
        })
    }

    async fn set_appearance(&self, mode: Appearance) -> Result<()> {
        let m = match mode {
            Appearance::Light => "light",
            Appearance::Dark => "dark",
        };
        if self.is_local_prebound_wrapper() {
            self.run_ui_op(UiOp::SetAppearance(m), None).await?;
            return Ok(());
        }
        let udid = self.udid()?;
        let script = format!("xcrun simctl ui {} appearance {m}", shell_escape(udid));
        self.run_host_shell(&script).await?;
        Ok(())
    }

    async fn park(&self) -> Result<()> {
        self.close_axe_serve().await;
        let udid = self.udid()?;
        let script = format!(
            "xcrun simctl shutdown {} 2>/dev/null || true",
            shell_escape(udid)
        );
        self.run_host_shell(&script).await?;
        Ok(())
    }

    async fn force_stop(&self) -> Result<()> {
        self.close_axe_serve().await;
        let udid = self.udid()?;
        let script = format!("xcrun simctl shutdown {}", shell_escape(udid));
        match self.run_host_shell(&script).await {
            Ok(_) => Ok(()),
            Err(IosmuxError::CommandFailed { stderr, .. })
                if stderr.contains("current state: Shutdown") =>
            {
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    async fn long_press(&self, target: &TapTarget, duration_ms: u64) -> Result<()> {
        if !matches!(
            self.cfg.sim_backend,
            SimBackend::Auto | SimBackend::AgentDevice | SimBackend::Axe
        ) {
            return Err(IosmuxError::Unsupported {
                driver: self.cfg.id.clone(),
                op: "long_press".into(),
            });
        }
        match target {
            TapTarget::Point { x, y } => {
                self.run_ui_op(
                    UiOp::LongPressPoint {
                        x: format!("{x:.1}"),
                        y: format!("{y:.1}"),
                        duration_ms,
                    },
                    None,
                )
                .await?;
                Ok(())
            }
            TapTarget::Ref { ref_id } => {
                let snap = self.snapshot_ax().await?;
                let node =
                    snap.resolve_target(target)
                        .ok_or_else(|| IosmuxError::CommandFailed {
                            cmd: format!("{}:long_press", self.cfg.id),
                            stderr: format!("target {target:?} not found in current AX tree"),
                        })?;
                if node.occluded {
                    return Err(IosmuxError::CommandFailed {
                        cmd: format!("{}:long_press", self.cfg.id),
                        stderr: format!(
                            "target \"{}\" is occluded by {}",
                            node.label,
                            node.under.as_deref().unwrap_or("an overlapping overlay")
                        ),
                    });
                }
                if node.activation_point.is_some() || node.frame.w > 0.0 || node.frame.h > 0.0 {
                    let (x, y) = node.tap_point();
                    self.run_ui_op(
                        UiOp::LongPressPoint {
                            x: format!("{x:.1}"),
                            y: format!("{y:.1}"),
                            duration_ms,
                        },
                        None,
                    )
                    .await?;
                } else {
                    self.run_ui_op(
                        UiOp::LongPressRef {
                            ref_id,
                            duration_ms,
                        },
                        None,
                    )
                    .await?;
                }
                Ok(())
            }
            TapTarget::Text { .. } => {
                let snap = self.snapshot_ax().await?;
                let node =
                    snap.resolve_target(target)
                        .ok_or_else(|| IosmuxError::CommandFailed {
                            cmd: format!("{}:long_press", self.cfg.id),
                            stderr: format!("target {target:?} not found in current AX tree"),
                        })?;
                if node.occluded {
                    return Err(IosmuxError::CommandFailed {
                        cmd: format!("{}:long_press", self.cfg.id),
                        stderr: format!(
                            "target \"{}\" is occluded by {}",
                            node.label,
                            node.under.as_deref().unwrap_or("an overlapping overlay")
                        ),
                    });
                }
                let (x, y) = node.tap_point();
                self.run_ui_op(
                    UiOp::LongPressPoint {
                        x: format!("{x:.1}"),
                        y: format!("{y:.1}"),
                        duration_ms,
                    },
                    None,
                )
                .await?;
                Ok(())
            }
        }
    }

    async fn set_content_size(&self, size: DynamicTypeSize) -> Result<()> {
        let udid = self.udid()?;
        let script = format!(
            "xcrun simctl ui {} content_size {}",
            shell_escape(udid),
            size.as_simctl_arg(),
        );
        self.run_host_shell(&script).await?;
        Ok(())
    }

    async fn set_a11y_settings(&self, settings: &A11ySettings) -> Result<()> {
        let udid = self.udid()?;
        if let Some(script) = build_a11y_settings_cmd(udid, settings) {
            self.run_host_shell(&script).await?;
        }
        Ok(())
    }

    async fn set_status_bar(&self, spec: &StatusBarSpec) -> Result<()> {
        let udid = self.udid()?;
        if !spec.clear
            && spec.time.is_none()
            && spec.data_network.is_none()
            && spec.wifi_bars.is_none()
            && spec.cellular_bars.is_none()
            && spec.battery_state.is_none()
            && spec.battery_level.is_none()
            && spec.operator_name.is_none()
        {
            return Ok(());
        }
        let script = build_status_bar_cmd(udid, spec);
        self.run_host_shell(&script).await?;
        Ok(())
    }

    async fn privacy(
        &self,
        action: PrivacyAction,
        service: &str,
        bundle_id: Option<&str>,
    ) -> Result<()> {
        let udid = self.udid()?;
        let script = build_privacy_cmd(udid, action, service, bundle_id)?;
        self.run_host_shell(&script).await?;
        Ok(())
    }

    async fn biometric(&self, action: BiometricAction, kind: BiometricKind) -> Result<()> {
        let udid = self.udid()?;
        let script = build_biometric_cmd(&self.cfg.id, udid, action, kind)?;
        self.run_host_shell(&script).await?;
        Ok(())
    }

    async fn push_notification(&self, bundle_id: &str, payload: &Value) -> Result<()> {
        let udid = self.udid()?;
        let bid = bundle_id.trim();
        if bid.is_empty() {
            return Err(IosmuxError::Config(
                "push_notification bundle_id must not be empty".into(),
            ));
        }
        let json_bytes = serde_json::to_vec(payload)?;
        let b64 = iosmux_core::base64::encode(&json_bytes);
        let script = format!(
            "printf '%s' {} | base64 -d | xcrun simctl push {} {} -",
            shell_escape(&b64),
            shell_escape(udid),
            shell_escape(bid),
        );
        let display = format!("xcrun simctl push {udid} {bid} -");
        self.run_host_shell_redacted(&script, &display, None)
            .await?;
        Ok(())
    }

    async fn keychain_reset(&self) -> Result<()> {
        let udid = self.udid()?;
        let script = format!("xcrun simctl keychain {} reset", shell_escape(udid));
        self.run_host_shell(&script).await?;
        Ok(())
    }

    async fn set_location(&self, spec: &LocationSpec) -> Result<()> {
        let udid = self.udid()?;
        let script = build_location_cmd(&self.cfg.id, udid, spec)?;
        self.run_host_shell(&script).await?;
        Ok(())
    }

    async fn clipboard_set(&self, text: &str) -> Result<()> {
        let udid = self.udid()?;
        let b64 = iosmux_core::base64::encode(text.as_bytes());
        let script = format!(
            "printf '%s' {} | base64 -d | xcrun simctl pbcopy {}",
            shell_escape(&b64),
            shell_escape(udid),
        );
        let display = format!("xcrun simctl pbcopy {udid}");
        self.run_host_shell_redacted(&script, &display, (!text.is_empty()).then_some(text))
            .await?;
        Ok(())
    }

    async fn clipboard_get(&self) -> Result<String> {
        let udid = self.udid()?;
        let script = format!("xcrun simctl pbpaste {}", shell_escape(udid));
        self.run_host_shell(&script).await
    }

    async fn add_media(&self, paths: &[PathBuf]) -> Result<()> {
        if paths.is_empty() {
            return Ok(());
        }
        let udid = self.udid()?;
        match self.host.transport {
            HostTransport::Local => {
                let escaped_paths = paths
                    .iter()
                    .map(|p| shell_escape(&p.to_string_lossy()))
                    .collect::<Vec<_>>()
                    .join(" ");
                let script = format!(
                    "xcrun simctl addmedia {} {escaped_paths}",
                    shell_escape(udid),
                );
                self.run_host_shell(&script).await?;
                Ok(())
            }
            HostTransport::Ssh => self.add_media_over_ssh(udid, paths).await,
        }
    }

    async fn uninstall(&self, bundle_id: &str) -> Result<()> {
        let udid = self.udid()?;
        let bid = bundle_id.trim();
        if bid.is_empty() {
            return Err(IosmuxError::Config(
                "uninstall bundle_id must not be empty".into(),
            ));
        }
        let script = format!(
            "xcrun simctl uninstall {} {}",
            shell_escape(udid),
            shell_escape(bid),
        );
        self.run_host_shell(&script).await?;
        Ok(())
    }

    async fn list_apps(&self) -> Result<Vec<InstalledApp>> {
        let udid = self.udid()?;
        let script = format!(
            "set -o pipefail 2>/dev/null || true; \
             xcrun simctl listapps {} | plutil -convert json -o - -",
            shell_escape(udid),
        );
        let raw = self.run_host_shell(&script).await?;
        parse_listapps_json(&raw)
    }

    async fn launch_app(&self, bundle_id: &str, opts: &LaunchOptions) -> Result<()> {
        let udid = self.udid()?;
        let script = build_launch_cmd(udid, bundle_id, opts)?;
        let display = format!("xcrun simctl launch {udid} {}", bundle_id.trim());
        self.run_host_shell_redacted(&script, &display, None)
            .await?;
        Ok(())
    }

    async fn clone_device(&self, new_name: &str) -> Result<String> {
        let udid = self.udid()?;
        let cmd = format!(
            "xcrun simctl clone {} {}",
            shell_escape(udid),
            shell_escape(new_name.trim())
        );
        let out = self.run_host_shell(&cmd).await?;
        Ok(out.trim().to_string())
    }

    async fn app_state(&self, bundle_id: Option<&str>) -> Result<Value> {
        let udid = self.udid()?;
        let cmd = format!(
            "xcrun simctl spawn {} launchctl list 2>/dev/null",
            shell_escape(udid)
        );
        let raw = self.run_host_shell(&cmd).await?;
        Ok(parse_launchctl_app_state(&raw, bundle_id))
    }

    async fn crashes(&self, process_or_bundle: Option<&str>, limit: usize) -> Result<Value> {
        let n = limit.clamp(1, 200);
        let filter = process_or_bundle
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!(" | grep -i {}", shell_escape(s)))
            .unwrap_or_default();
        let cmd = format!(
            "ls -1t ~/Library/Logs/DiagnosticReports/*.ips ~/Library/Logs/DiagnosticReports/*.crash 2>/dev/null{filter} | head -n {n}"
        );
        let raw = self.run_host_shell(&cmd).await.unwrap_or_default();
        let files: Vec<String> = raw
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        Ok(json!({
            "source": "macos_diagnostic_reports",
            "filter": process_or_bundle,
            "count": files.len(),
            "reports": files,
        }))
    }

    async fn erase_device(&self) -> Result<()> {
        let udid = self.udid()?;
        let q = shell_escape(udid);
        let cmd = format!("xcrun simctl shutdown {q} 2>/dev/null || true; xcrun simctl erase {q}");
        self.run_host_shell(&cmd).await?;
        Ok(())
    }

    async fn defaults_read(&self, bundle_id: &str, key: Option<&str>) -> Result<Value> {
        let udid = self.udid()?;
        let script = build_defaults_read_cmd(udid, bundle_id, key)?;
        let raw = self.run_host_shell(&script).await?;
        if key.is_some() {
            Ok(json!({
                "bundle_id": bundle_id,
                "key": key,
                "value": raw.trim(),
            }))
        } else {
            Ok(parse_sim_json_tolerant(&raw, "sim defaults_read")
                .unwrap_or_else(|_| json!({ "raw": raw.trim() })))
        }
    }

    async fn defaults_write(
        &self,
        bundle_id: &str,
        key: &str,
        value: &str,
        value_type: Option<&str>,
    ) -> Result<()> {
        let udid = self.udid()?;
        let script = build_defaults_write_cmd(udid, bundle_id, key, value, value_type)?;
        self.run_host_shell(&script).await?;
        Ok(())
    }

    async fn defaults_delete(&self, bundle_id: &str, key: &str) -> Result<()> {
        let udid = self.udid()?;
        let script = build_defaults_delete_cmd(udid, bundle_id, key)?;
        self.run_host_shell(&script).await?;
        Ok(())
    }

    async fn trust_cert(&self, cert_path: &Path) -> Result<()> {
        if !cert_path.is_file() {
            return Err(IosmuxError::Config(format!(
                "certificate file not found: {}",
                cert_path.display()
            )));
        }
        let udid = self.udid()?;
        let u = shell_escape(udid);
        match self.host.transport {
            HostTransport::Local => {
                let p = shell_escape(&cert_path.to_string_lossy());
                let cmd = format!("xcrun simctl keychain {u} add-root-cert {p}");
                self.run_host_shell(&cmd).await?;
                Ok(())
            }
            HostTransport::Ssh => {
                let bytes = tokio::fs::read(cert_path).await?;
                let b64 = iosmux_core::base64::encode(&bytes);
                let script = format!(
                    "f=$(mktemp /tmp/iosmux-cert-XXXXXX.pem) && trap 'rm -f \"$f\"' EXIT && \
                     printf '%s' {} | base64 -d > \"$f\" && \
                     xcrun simctl keychain {u} add-root-cert \"$f\"",
                    shell_escape(&b64)
                );
                let display = format!(
                    "xcrun simctl keychain {udid} add-root-cert {}",
                    cert_path.display()
                );
                self.run_host_shell_redacted(&script, &display, None)
                    .await?;
                Ok(())
            }
        }
    }

    async fn set_condition(&self, cond: iosmux_core::DeviceCondition) -> Result<()> {
        use iosmux_core::DeviceCondition;
        let spec = match cond {
            DeviceCondition::Reset => StatusBarSpec {
                clear: true,
                ..StatusBarSpec::default()
            },
            DeviceCondition::NetworkWifi => StatusBarSpec {
                data_network: Some("wifi".into()),
                wifi_bars: Some(3),
                ..StatusBarSpec::default()
            },
            DeviceCondition::NetworkLte => StatusBarSpec {
                data_network: Some("lte".into()),
                cellular_bars: Some(3),
                ..StatusBarSpec::default()
            },
            DeviceCondition::Network3G => StatusBarSpec {
                data_network: Some("3g".into()),
                cellular_bars: Some(2),
                ..StatusBarSpec::default()
            },
            DeviceCondition::NetworkVeryBad => StatusBarSpec {
                data_network: Some("3g".into()),
                cellular_bars: Some(1),
                ..StatusBarSpec::default()
            },
            DeviceCondition::NetworkLoss100 => StatusBarSpec {
                wifi_bars: Some(0),
                cellular_bars: Some(0),
                ..StatusBarSpec::default()
            },
            other => {
                return Err(IosmuxError::Unsupported {
                    driver: self.id().into(),
                    op: format!("set_condition({})", other.as_str()),
                });
            }
        };
        self.set_status_bar(&spec).await
    }
}

fn parse_auto_backend_probe(output: &str) -> Option<SimBackend> {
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

fn is_missing_backend_error(err: &IosmuxError) -> bool {
    match err {
        IosmuxError::CommandFailed { stderr, .. } => {
            let lower = stderr.to_ascii_lowercase();
            lower.contains("command not found")
                || lower.contains("not found")
                || lower.contains("no such file or directory")
                || lower.contains("failed to spawn")
                || lower.contains("exited before printing ready line")
        }
        _ => false,
    }
}

fn parse_sim_health_probe(
    raw: &str,
    udid: &str,
    cfg: &DeviceConfig,
    host: &HostConfig,
) -> (HealthStatus, String, Vec<String>) {
    let parts: Vec<&str> = raw.split("---IOSMUX_SEP---").map(str::trim).collect();
    let dev_line = parts.first().copied().unwrap_or("");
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

fn append_daemon_diagnosis_to_error(err: IosmuxError, diag: &DaemonLogDiagnosis) -> IosmuxError {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn axe_backend_builds_commands_and_parses_nested_describe_ui_tree() {
        let udid = Some("11111111-2222-3333-4444-555555555555");
        let (bin, args) = build_backend_command(
            SimBackend::Axe,
            None,
            udid,
            HostTransport::Ssh,
            &UiOp::Snapshot,
        );
        assert_eq!(bin, "axe");
        assert_eq!(
            args,
            vec![
                "describe-ui",
                "--minimal-keys",
                "--udid",
                "11111111-2222-3333-4444-555555555555"
            ]
        );

        let (_, tap_args) = build_backend_command(
            SimBackend::Axe,
            None,
            udid,
            HostTransport::Local,
            &UiOp::Tap {
                x: "120.0".into(),
                y: "240.0".into(),
            },
        );
        assert_eq!(
            tap_args,
            vec![
                "tap",
                "-x",
                "120.0",
                "-y",
                "240.0",
                "--udid",
                "11111111-2222-3333-4444-555555555555"
            ]
        );

        let axe_json = r#"[{
            "type": "Application",
            "frame": {"x": 0, "y": 0, "width": 393, "height": 852},
            "children": [
                {
                    "type": "Button",
                    "AXUniqueId": "gen_btn",
                    "AXLabel": "General",
                    "frame": {"x": 16, "y": 200, "width": 360, "height": 44},
                    "enabled": true
                }
            ]
        }]"#;
        let snap = parse_sim_ax(axe_json, AxSource::Axe, 393.0, 852.0).unwrap();
        assert_eq!(snap.source, AxSource::Axe);
        assert_eq!(snap.nodes.len(), 1);
        assert_eq!(snap.nodes[0].id, "gen_btn");
        assert_eq!(snap.nodes[0].label, "General");
    }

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
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=6",
                "macbox",
                "xcrun simctl list",
            ]
        );
    }

    #[test]
    fn simslim_cmd_interpolates_except_list_in_auto_and_manual() {
        let udid = "11111111-2222-3333-4444-555555555555";
        let custom = vec![
            "pim".to_string(),
            "search".to_string(),
            "cloudkit".to_string(),
        ];
        let auto_cmd = build_simslim_cmd(udid, SimslimMode::Auto, &custom);
        assert!(auto_cmd.starts_with(
            "simslim auto 11111111-2222-3333-4444-555555555555 --except pim,search,cloudkit 2>/dev/null || "
        ));
        assert!(auto_cmd.contains(
            "simslim on 11111111-2222-3333-4444-555555555555 --no-reboot --except pim,search,cloudkit"
        ));
        assert!(!auto_cmd.contains("simslim auto --no-reboot"));

        let auto_empty = build_simslim_cmd(udid, SimslimMode::Auto, &[]);
        assert!(
            auto_empty
                .starts_with("simslim auto 11111111-2222-3333-4444-555555555555 2>/dev/null || ")
        );
        assert!(auto_empty.contains(
            "simslim on 11111111-2222-3333-4444-555555555555 --no-reboot 2>/dev/null || true"
        ));
        assert!(!auto_empty.contains("--except"));

        let manual_cmd = build_simslim_cmd(udid, SimslimMode::Manual, &custom);
        assert_eq!(
            manual_cmd,
            "simslim on 11111111-2222-3333-4444-555555555555 --no-reboot --except pim,search,cloudkit 2>/dev/null || true"
        );

        assert_eq!(build_simslim_cmd(udid, SimslimMode::Off, &custom), "true");
    }

    #[test]
    fn parse_sim_ax_finalizes_rev_identity_and_redacts_secrets() {
        let raw = r#"{
            "bundleId": "com.example.App",
            "viewport": { "width": 402, "height": 874 },
            "nodes": [
                {
                    "role": "navigationBar",
                    "label": "Sign In",
                    "clickable": false,
                    "rect": { "x": 0, "y": 44, "width": 402, "height": 44 }
                },
                {
                    "id": "pw_field",
                    "role": "secureTextField",
                    "label": "Password",
                    "value": "hunter2-secret",
                    "clickable": true,
                    "rect": { "x": 20, "y": 140, "width": 362, "height": 44 }
                },
                {
                    "ref": "@e9",
                    "role": "button",
                    "label": "Continue",
                    "clickable": true,
                    "frame": [20, 220, 362, 50],
                    "activationPoint": { "x": 180, "y": 245 }
                },
                {
                    "role": "button",
                    "label": "BehindSheet",
                    "occluded": true,
                    "under": "AlertSheet",
                    "rect": { "x": 20, "y": 300, "width": 100, "height": 44 }
                }
            ]
        }"#;

        let snap = parse_sim_ax(raw, AxSource::AgentDevice, 390.0, 844.0).unwrap();
        assert_eq!(snap.source, AxSource::AgentDevice);
        assert_eq!(snap.point_width, 402.0);
        assert_eq!(snap.point_height, 874.0);
        assert_eq!(snap.front_bundle_id.as_deref(), Some("com.example.App"));
        assert_eq!(snap.rev.len(), 16);
        assert_eq!(snap.screen_identity, "com.example.App|Sign In");
        assert_eq!(snap.nodes.len(), 4);

        // Missing refs are auto-populated by finalize()
        assert_eq!(snap.nodes[0].ref_id.as_deref(), Some("@e1"));
        assert_eq!(snap.nodes[1].ref_id.as_deref(), Some("@e2"));
        // Explicit ref preserved
        assert_eq!(snap.nodes[2].ref_id.as_deref(), Some("@e9"));

        // Secret redaction performed by finalize()
        assert!(snap.nodes[1].is_secure);
        assert_eq!(snap.nodes[1].value.as_deref(), Some("[REDACTED]"));

        // Activation point overrides frame center
        assert_eq!(snap.nodes[2].tap_point(), (180.0, 245.0));

        // Occlusion metadata preserved
        assert!(snap.nodes[3].occluded);
        assert_eq!(snap.nodes[3].under.as_deref(), Some("AlertSheet"));
    }

    #[test]
    fn parse_sim_ax_rejects_unparseable_non_empty_stdout() {
        let err = parse_sim_ax(
            "Error: simulator is not booted",
            AxSource::AgentDevice,
            402.0,
            874.0,
        )
        .unwrap_err();
        assert!(matches!(err, IosmuxError::Parse { .. }));

        let scalar_err = parse_sim_ax("12345", AxSource::Baguette, 402.0, 874.0).unwrap_err();
        assert!(matches!(scalar_err, IosmuxError::Parse { .. }));

        let failed_obj = parse_sim_ax(
            r#"{"ok": false, "message": "runner disconnected"}"#,
            AxSource::SimUse,
            402.0,
            874.0,
        )
        .unwrap_err();
        assert!(matches!(failed_obj, IosmuxError::Parse { .. }));

        let empty = parse_sim_ax("   \n", AxSource::AgentDevice, 402.0, 874.0).unwrap();
        assert!(empty.nodes.is_empty());
        assert_eq!(empty.rev.len(), 16);
    }

    #[test]
    fn sim_backend_command_construction_and_udid_targeting() {
        let udid = Some("11111111-2222-3333-4444-555555555555");

        // Plain `agent-device` includes --udid
        let (bin, args) = build_backend_command(
            SimBackend::AgentDevice,
            Some("agent-device"),
            udid,
            HostTransport::Ssh,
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

        // SimUse backend dispatches to `sim-use` with --udid
        let (bin, args) = build_backend_command(
            SimBackend::SimUse,
            None,
            udid,
            HostTransport::Local,
            &UiOp::PressKey(&KeyAction::Escape),
        );
        assert_eq!(bin, "sim-use");
        assert_eq!(
            args,
            vec![
                "--udid",
                "11111111-2222-3333-4444-555555555555",
                "key",
                "escape"
            ]
        );

        // AgentDevice key mapping
        let (_, home_args) = build_backend_command(
            SimBackend::AgentDevice,
            None,
            None,
            HostTransport::Local,
            &UiOp::PressKey(&KeyAction::Home),
        );
        assert_eq!(home_args, vec!["home"]);

        let (_, enter_args) = build_backend_command(
            SimBackend::AgentDevice,
            None,
            None,
            HostTransport::Local,
            &UiOp::PressKey(&KeyAction::Enter),
        );
        assert_eq!(enter_args, vec!["keyboard", "enter"]);

        let (_, del_args) = build_backend_command(
            SimBackend::AgentDevice,
            None,
            None,
            HostTransport::Local,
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
        let sanitized = redact_secret_in_error(leaked, "topsecret123");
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

    #[cfg(unix)]
    #[tokio::test]
    async fn host_command_timeout_kills_process_group() {
        let pid_file = std::env::temp_dir().join(format!(
            "iosmux-driver-sim-pgkill-{}.pid",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&pid_file);
        let script = format!("sleep 60 & echo $! > '{}'; wait", pid_file.display());
        let args = vec!["-c".to_string(), script];

        let err =
            run_command_with_timeout("/bin/sh", &args, "pgkill-test", Duration::from_millis(350))
                .await
                .unwrap_err();
        assert!(matches!(err, IosmuxError::Timeout { .. }));

        let raw_pid = std::fs::read_to_string(&pid_file).expect("grandchild pid written");
        let pid_str = raw_pid.trim().to_string();
        let _ = std::fs::remove_file(&pid_file);

        let deadline = std::time::Instant::now() + Duration::from_millis(500);
        let mut dead = false;
        while std::time::Instant::now() < deadline {
            let alive = std::process::Command::new("kill")
                .args(["-0", &pid_str])
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !alive {
                dead = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        if !dead {
            let _ = std::process::Command::new("kill")
                .args(["-9", &pid_str])
                .status();
        }
        assert!(
            dead,
            "grandchild process {pid_str} survived host command timeout"
        );
    }
}
