use std::path::Path;
use std::process::{Output, Stdio};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::Utc;
use iosmux_core::{
    DEFAULT_SSH_CONNECT_TIMEOUT_SECS, HostConfig, HostProviderKind, HostTransport, IosmuxError,
    Result, build_ssh_multiplex_args, ensure_ssh_control_dir, shell_escape, validate_ssh_host,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::process::Command;

const CMD_TIMEOUT: Duration = Duration::from_secs(60);
const PROBE_TIMEOUT: Duration = Duration::from_secs(8);
const QMP_IO_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostState {
    Running,
    Paused,
    Stopped,
    Unknown,
}

impl std::fmt::Display for HostState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Running => write!(f, "running"),
            Self::Paused => write!(f, "paused"),
            Self::Stopped => write!(f, "stopped"),
            Self::Unknown => write!(f, "unknown"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostStatusReport {
    pub host_id: String,
    pub provider: HostProviderKind,
    pub state: HostState,
    pub ssh_ready: Option<bool>,
    pub detail: String,
    pub latency_ms: u64,
    pub checked_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostActionResult {
    pub host_id: String,
    pub provider: HostProviderKind,
    pub action: String,
    pub ok: bool,
    pub detail: String,
    pub elapsed_ms: u64,
}

#[async_trait]
pub trait HostProvider: Send + Sync {
    fn host_id(&self) -> &str;
    fn kind(&self) -> HostProviderKind;

    async fn status(&self) -> Result<HostStatusReport>;
    async fn up(&self, wait_ssh: bool) -> Result<HostActionResult>;
    async fn park(&self) -> Result<HostActionResult>;
    async fn stop(&self, force: bool) -> Result<HostActionResult>;
    async fn snapshot(&self, name: &str) -> Result<HostActionResult>;
    async fn rollback(&self, name: &str) -> Result<HostActionResult>;
    async fn clone_from_template(&self, new_id: &str) -> Result<HostActionResult>;
    async fn destroy(&self) -> Result<HostActionResult>;
}

/// Construct the concrete `HostProvider` for a configured `[hosts.<host_id>]` entry.
pub fn build_host_provider(host_id: &str, cfg: &HostConfig) -> Box<dyn HostProvider> {
    match cfg.provider {
        HostProviderKind::Static => Box::new(StaticHostProvider::new(host_id, cfg.clone())),
        HostProviderKind::Proxmox => Box::new(ProxmoxHostProvider::new(host_id, cfg.clone())),
        HostProviderKind::Macbox => Box::new(MacboxHostProvider::new(host_id, cfg.clone())),
        HostProviderKind::Tart => Box::new(TartHostProvider::new(host_id, cfg.clone())),
        HostProviderKind::Lume => Box::new(LumeHostProvider::new(host_id, cfg.clone())),
        HostProviderKind::AgentSim => Box::new(AgentSimHostProvider::new(host_id, cfg.clone())),
        HostProviderKind::Qemu => Box::new(QemuHostProvider::new(host_id, cfg.clone())),
        HostProviderKind::Custom => Box::new(CustomHostProvider::new(host_id, cfg.clone())),
    }
}

/// Validate snapshot / clone / VM identifiers against shell or monitor injection.
pub fn validate_safe_identifier(label: &str, value: &str) -> Result<()> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(IosmuxError::Config(format!(
            "{label} must be 1..=64 characters, got `{value}`"
        )));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(IosmuxError::Config(format!(
            "{label} contains unsafe characters (allowed: A-Z, a-z, 0-9, '-', '_', '.'): `{value}`"
        )));
    }
    Ok(())
}

pub fn shell_quote(s: &str) -> String {
    shell_escape(s)
}

async fn run_cmd(program: &str, args: &[String], timeout: Duration) -> Result<Output> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(Stdio::null())
        .kill_on_drop(true);
    let child = cmd
        .spawn()
        .map_err(|e| IosmuxError::spawn_failed(program, e))?;
    match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(Ok(out)) => Ok(out),
        Ok(Err(e)) => Err(IosmuxError::Io(e)),
        Err(_) => Err(IosmuxError::Timeout {
            cmd: format!("{program} {}", args.join(" ")),
            timeout_secs: timeout.as_secs(),
        }),
    }
}

async fn run_provider_shell(
    provider_ssh: Option<&str>,
    script: &str,
    timeout: Duration,
) -> Result<Output> {
    if let Some(raw_target) = provider_ssh.filter(|s| !s.trim().is_empty()) {
        let target = validate_ssh_host(raw_target)?;
        let control_dir = ensure_ssh_control_dir();
        let args = build_ssh_multiplex_args(
            &control_dir,
            target,
            script,
            DEFAULT_SSH_CONNECT_TIMEOUT_SECS,
        );
        run_cmd("ssh", &args, timeout).await
    } else {
        let args = vec!["-c".to_string(), script.to_string()];
        run_cmd("sh", &args, timeout).await
    }
}

async fn probe_ssh(ssh_target: &str) -> bool {
    let Ok(target) = validate_ssh_host(ssh_target) else {
        return false;
    };
    let control_dir = ensure_ssh_control_dir();
    let args = build_ssh_multiplex_args(&control_dir, target, "true", 5);
    matches!(
        run_cmd("ssh", &args, PROBE_TIMEOUT).await,
        Ok(out) if out.status.success()
    )
}

async fn wait_for_ssh(cfg: &HostConfig) -> Result<bool> {
    if cfg.transport != HostTransport::Ssh {
        return Ok(true);
    }
    let Some(ref target) = cfg.ssh_target else {
        return Ok(false);
    };
    let deadline = Instant::now() + Duration::from_secs(cfg.boot_timeout_secs.max(10));
    while Instant::now() < deadline {
        if probe_ssh(target).await {
            return Ok(true);
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    Err(IosmuxError::Timeout {
        cmd: format!("wait_for_ssh({target})"),
        timeout_secs: cfg.boot_timeout_secs.max(10),
    })
}

fn output_summary(out: &Output) -> String {
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    match (stdout.is_empty(), stderr.is_empty()) {
        (false, true) => stdout,
        (true, false) => stderr,
        (false, false) => format!("{stdout} | {stderr}"),
        (true, true) => format!("exit {}", out.status.code().unwrap_or(-1)),
    }
}

fn unsupported(driver: &str, op: &str) -> IosmuxError {
    IosmuxError::Unsupported {
        driver: driver.to_string(),
        op: op.to_string(),
    }
}

fn cmd_failed(cmd: impl Into<String>, out: &Output) -> IosmuxError {
    IosmuxError::CommandFailed {
        cmd: cmd.into(),
        stderr: output_summary(out),
    }
}

/// Async QEMU Machine Protocol (QMP) client over Unix domain socket.
pub struct QmpClient {
    socket_path: String,
    io_timeout: Duration,
}

impl QmpClient {
    pub fn new(socket_path: impl Into<String>) -> Self {
        Self {
            socket_path: socket_path.into(),
            io_timeout: QMP_IO_TIMEOUT,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.io_timeout = timeout;
        self
    }

    pub async fn execute(&self, command: &str, arguments: Option<Value>) -> Result<Value> {
        let timeout = self.io_timeout;
        let timeout_secs = timeout.as_secs();
        let stream = tokio::time::timeout(timeout, UnixStream::connect(&self.socket_path))
            .await
            .map_err(|_| IosmuxError::Timeout {
                cmd: format!("qmp:{command}:connect"),
                timeout_secs,
            })?
            .map_err(|e| IosmuxError::Qmp(format!("connect {}: {e}", self.socket_path)))?;

        let (read_half, mut write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let mut line = String::new();

        let n = tokio::time::timeout(timeout, reader.read_line(&mut line))
            .await
            .map_err(|_| IosmuxError::Timeout {
                cmd: format!("qmp:{command}:greeting"),
                timeout_secs,
            })?
            .map_err(|e| IosmuxError::Qmp(format!("read greeting: {e}")))?;
        if n == 0 {
            return Err(IosmuxError::Qmp("EOF reading QMP greeting".into()));
        }

        tokio::time::timeout(
            timeout,
            write_half.write_all(b"{\"execute\":\"qmp_capabilities\"}\r\n"),
        )
        .await
        .map_err(|_| IosmuxError::Timeout {
            cmd: format!("qmp:{command}:caps_write"),
            timeout_secs,
        })?
        .map_err(|e| IosmuxError::Qmp(format!("write qmp_capabilities: {e}")))?;
        let _ = read_qmp_response(&mut reader, timeout, "qmp_capabilities").await?;

        let req = match arguments {
            Some(args) => json!({ "execute": command, "arguments": args }),
            None => json!({ "execute": command }),
        };
        let payload = format!("{req}\r\n");
        tokio::time::timeout(timeout, write_half.write_all(payload.as_bytes()))
            .await
            .map_err(|_| IosmuxError::Timeout {
                cmd: format!("qmp:{command}:write"),
                timeout_secs,
            })?
            .map_err(|e| IosmuxError::Qmp(format!("write {command}: {e}")))?;

        let resp = read_qmp_response(&mut reader, timeout, command).await?;
        if let Some(err) = resp.get("error") {
            return Err(IosmuxError::Qmp(format!("QMP {command} error: {err}")));
        }
        Ok(resp.get("return").cloned().unwrap_or(Value::Null))
    }

    pub async fn query_state(&self) -> Result<(HostState, String)> {
        let val = self.execute("query-status", None).await?;
        let running = val.get("running").and_then(Value::as_bool).unwrap_or(false);
        let status = val
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let status_lc = status.to_ascii_lowercase();
        let state = if running {
            HostState::Running
        } else if matches!(status_lc.as_str(), "paused" | "suspended") {
            HostState::Paused
        } else if matches!(
            status_lc.as_str(),
            "prelaunch"
                | "inmigrate"
                | "finish-migrate"
                | "postmigrate"
                | "restore-vm"
                | "save-vm"
                | "shutdown"
        ) {
            // Transitional QEMU states: the VM process is still alive (or mid-migration/shutdown),
            // so never collapse into Stopped or allow duplicate cold-launch.
            HostState::Unknown
        } else {
            HostState::Unknown
        };
        let detail = if matches!(
            status_lc.as_str(),
            "prelaunch"
                | "inmigrate"
                | "finish-migrate"
                | "postmigrate"
                | "restore-vm"
                | "save-vm"
                | "shutdown"
        ) {
            format!("qmp transitioning status={status} running={running}")
        } else {
            format!("qmp status={status} running={running}")
        };
        Ok((state, detail))
    }

    pub async fn hmp(&self, command_line: &str) -> Result<String> {
        let val = self
            .execute(
                "human-monitor-command",
                Some(json!({ "command-line": command_line })),
            )
            .await?;
        Ok(val.as_str().unwrap_or("").trim().to_string())
    }
}

async fn read_qmp_response(
    reader: &mut BufReader<tokio::net::unix::OwnedReadHalf>,
    timeout: Duration,
    cmd: &str,
) -> Result<Value> {
    let deadline = Instant::now() + timeout;
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(IosmuxError::Timeout {
                cmd: format!("qmp:{cmd}:response"),
                timeout_secs: timeout.as_secs(),
            });
        }
        let mut line = String::new();
        let n = tokio::time::timeout(rem, reader.read_line(&mut line))
            .await
            .map_err(|_| IosmuxError::Timeout {
                cmd: format!("qmp:{cmd}:response"),
                timeout_secs: timeout.as_secs(),
            })?
            .map_err(|e| IosmuxError::Qmp(format!("read {cmd}: {e}")))?;
        if n == 0 {
            return Err(IosmuxError::Qmp(format!("EOF reading {cmd} response")));
        }
        let val: Value = serde_json::from_str(line.trim())
            .map_err(|e| IosmuxError::Qmp(format!("invalid QMP JSON `{}`: {e}", line.trim())))?;
        if val.get("event").is_some() {
            continue;
        }
        return Ok(val);
    }
}

// ============================================================================
// 1. StaticHostProvider (bare-metal / pre-provisioned SSH or local host)
// ============================================================================

pub struct StaticHostProvider {
    id: String,
    cfg: HostConfig,
}

impl StaticHostProvider {
    pub fn new(id: impl Into<String>, cfg: HostConfig) -> Self {
        Self { id: id.into(), cfg }
    }
}

#[async_trait]
impl HostProvider for StaticHostProvider {
    fn host_id(&self) -> &str {
        &self.id
    }

    fn kind(&self) -> HostProviderKind {
        HostProviderKind::Static
    }

    async fn status(&self) -> Result<HostStatusReport> {
        let started = Instant::now();
        let (state, ssh_ready, detail) = match self.cfg.transport {
            HostTransport::Local => (HostState::Running, None, "local static host".to_string()),
            HostTransport::Ssh => {
                let target = self.cfg.ssh_target.as_deref().unwrap_or(&self.id);
                let ok = probe_ssh(target).await;
                (
                    if ok {
                        HostState::Running
                    } else {
                        HostState::Stopped
                    },
                    Some(ok),
                    if ok {
                        format!("ssh `{target}` reachable")
                    } else {
                        format!("ssh `{target}` unreachable")
                    },
                )
            }
        };
        Ok(HostStatusReport {
            host_id: self.id.clone(),
            provider: HostProviderKind::Static,
            state,
            ssh_ready,
            detail,
            latency_ms: started.elapsed().as_millis() as u64,
            checked_at: Utc::now().to_rfc3339(),
        })
    }

    async fn up(&self, _wait_ssh: bool) -> Result<HostActionResult> {
        Err(unsupported(
            "static",
            "host up (configure provider = \"proxmox\" | \"macbox\" | \"tart\" | \"qemu\" | \"custom\")",
        ))
    }

    async fn park(&self) -> Result<HostActionResult> {
        Err(unsupported("static", "host park"))
    }

    async fn stop(&self, _force: bool) -> Result<HostActionResult> {
        Err(unsupported("static", "host stop"))
    }

    async fn snapshot(&self, _name: &str) -> Result<HostActionResult> {
        Err(unsupported("static", "host snapshot"))
    }

    async fn rollback(&self, _name: &str) -> Result<HostActionResult> {
        Err(unsupported("static", "host rollback"))
    }

    async fn clone_from_template(&self, _new_id: &str) -> Result<HostActionResult> {
        Err(unsupported("static", "host clone"))
    }

    async fn destroy(&self) -> Result<HostActionResult> {
        Err(unsupported("static", "host destroy"))
    }
}

// ============================================================================
// 2. ProxmoxHostProvider (Proxmox VE `qm` over SSH or local PVE node)
// ============================================================================

pub struct ProxmoxHostProvider {
    id: String,
    cfg: HostConfig,
}

impl ProxmoxHostProvider {
    pub fn new(id: impl Into<String>, cfg: HostConfig) -> Self {
        Self { id: id.into(), cfg }
    }

    fn require_vmid(&self) -> Result<u32> {
        self.cfg.vmid.ok_or_else(|| {
            IosmuxError::Config(format!("proxmox host `{}` requires `vmid`", self.id))
        })
    }

    async fn run_qm(&self, qm_args: &str) -> Result<Output> {
        let cmd = format!("qm {qm_args}");
        run_provider_shell(self.cfg.provider_ssh_target.as_deref(), &cmd, CMD_TIMEOUT).await
    }
}

pub fn parse_proxmox_qm_status(stdout: &str) -> HostState {
    let lower = stdout.to_ascii_lowercase();
    if lower.contains("status: running") {
        HostState::Running
    } else if lower.contains("status: paused") || lower.contains("status: suspended") {
        HostState::Paused
    } else if lower.contains("status: stopped") {
        HostState::Stopped
    } else {
        HostState::Unknown
    }
}

#[async_trait]
impl HostProvider for ProxmoxHostProvider {
    fn host_id(&self) -> &str {
        &self.id
    }

    fn kind(&self) -> HostProviderKind {
        HostProviderKind::Proxmox
    }

    async fn status(&self) -> Result<HostStatusReport> {
        let started = Instant::now();
        let vmid = self.require_vmid()?;
        let out = self.run_qm(&format!("status {vmid} --verbose")).await?;
        let summary = output_summary(&out);
        let state = if out.status.success() {
            parse_proxmox_qm_status(&String::from_utf8_lossy(&out.stdout))
        } else {
            HostState::Unknown
        };
        let ssh_ready = if self.cfg.transport == HostTransport::Ssh {
            if let Some(ref target) = self.cfg.ssh_target {
                Some(state == HostState::Running && probe_ssh(target).await)
            } else {
                None
            }
        } else {
            None
        };
        let node_tag = self
            .cfg
            .pve_node
            .as_deref()
            .map(|n| format!("node={n} "))
            .unwrap_or_default();
        Ok(HostStatusReport {
            host_id: self.id.clone(),
            provider: HostProviderKind::Proxmox,
            state,
            ssh_ready,
            detail: format!("{node_tag}vmid={vmid} ({})", first_line(&summary)),
            latency_ms: started.elapsed().as_millis() as u64,
            checked_at: Utc::now().to_rfc3339(),
        })
    }

    async fn up(&self, wait_ssh: bool) -> Result<HostActionResult> {
        let started = Instant::now();
        let vmid = self.require_vmid()?;
        let st = self.status().await?;
        let (ok, mut detail) = match st.state {
            HostState::Running => (true, format!("vmid={vmid} already running")),
            HostState::Paused => {
                let out = self.run_qm(&format!("resume {vmid}")).await?;
                (out.status.success(), output_summary(&out))
            }
            _ => {
                let out = self.run_qm(&format!("start {vmid}")).await?;
                (out.status.success(), output_summary(&out))
            }
        };
        if !ok {
            return Err(IosmuxError::CommandFailed {
                cmd: format!("qm start/resume {vmid}"),
                stderr: detail,
            });
        }
        if wait_ssh && self.cfg.transport == HostTransport::Ssh {
            wait_for_ssh(&self.cfg).await?;
            detail = format!("{detail}; ssh ready");
        }
        Ok(HostActionResult {
            host_id: self.id.clone(),
            provider: HostProviderKind::Proxmox,
            action: "up".to_string(),
            ok: true,
            detail,
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    async fn park(&self) -> Result<HostActionResult> {
        let started = Instant::now();
        let vmid = self.require_vmid()?;
        let args = if self.cfg.park_to_disk {
            format!("suspend {vmid} --todisk 1")
        } else {
            format!("suspend {vmid}")
        };
        let out = self.run_qm(&args).await?;
        if !out.status.success() {
            return Err(cmd_failed(format!("qm {args}"), &out));
        }
        Ok(HostActionResult {
            host_id: self.id.clone(),
            provider: HostProviderKind::Proxmox,
            action: "park".to_string(),
            ok: true,
            detail: output_summary(&out),
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    async fn stop(&self, force: bool) -> Result<HostActionResult> {
        let started = Instant::now();
        let vmid = self.require_vmid()?;
        let sub = if force { "stop" } else { "shutdown" };
        let out = self.run_qm(&format!("{sub} {vmid}")).await?;
        if !out.status.success() {
            return Err(cmd_failed(format!("qm {sub} {vmid}"), &out));
        }
        Ok(HostActionResult {
            host_id: self.id.clone(),
            provider: HostProviderKind::Proxmox,
            action: "stop".to_string(),
            ok: true,
            detail: output_summary(&out),
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    async fn snapshot(&self, name: &str) -> Result<HostActionResult> {
        let started = Instant::now();
        validate_safe_identifier("snapshot", name)?;
        let vmid = self.require_vmid()?;
        let out = self.run_qm(&format!("snapshot {vmid} {name}")).await?;
        if !out.status.success() {
            return Err(cmd_failed(format!("qm snapshot {vmid} {name}"), &out));
        }
        Ok(HostActionResult {
            host_id: self.id.clone(),
            provider: HostProviderKind::Proxmox,
            action: format!("snapshot:{name}"),
            ok: true,
            detail: output_summary(&out),
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    async fn rollback(&self, name: &str) -> Result<HostActionResult> {
        let started = Instant::now();
        validate_safe_identifier("snapshot", name)?;
        let vmid = self.require_vmid()?;
        let out = self.run_qm(&format!("rollback {vmid} {name}")).await?;
        if !out.status.success() {
            return Err(cmd_failed(format!("qm rollback {vmid} {name}"), &out));
        }
        Ok(HostActionResult {
            host_id: self.id.clone(),
            provider: HostProviderKind::Proxmox,
            action: format!("rollback:{name}"),
            ok: true,
            detail: output_summary(&out),
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    async fn clone_from_template(&self, new_id: &str) -> Result<HostActionResult> {
        let started = Instant::now();
        let new_vmid: u32 = new_id.trim().parse().map_err(|_| {
            IosmuxError::Config(format!(
                "proxmox clone target `{new_id}` must be a numeric VMID"
            ))
        })?;
        let template_vmid = self.cfg.template_vmid.or(self.cfg.vmid).ok_or_else(|| {
            IosmuxError::Config(format!(
                "proxmox host `{}` requires `template_vmid` or `vmid` to clone",
                self.id
            ))
        })?;
        let name_flag = format!("--name {}", shell_quote(&format!("{}-{new_vmid}", self.id)));
        let out = self
            .run_qm(&format!(
                "clone {template_vmid} {new_vmid} --full 0 {name_flag}"
            ))
            .await?;
        if !out.status.success() {
            return Err(cmd_failed(
                format!("qm clone {template_vmid} {new_vmid}"),
                &out,
            ));
        }
        Ok(HostActionResult {
            host_id: self.id.clone(),
            provider: HostProviderKind::Proxmox,
            action: format!("clone:{template_vmid}->{new_vmid}"),
            ok: true,
            detail: output_summary(&out),
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    async fn destroy(&self) -> Result<HostActionResult> {
        let started = Instant::now();
        let vmid = self.require_vmid()?;
        let out = self.run_qm(&format!("destroy {vmid} --purge")).await?;
        if !out.status.success() {
            return Err(cmd_failed(format!("qm destroy {vmid}"), &out));
        }
        Ok(HostActionResult {
            host_id: self.id.clone(),
            provider: HostProviderKind::Proxmox,
            action: "destroy".to_string(),
            ok: true,
            detail: output_summary(&out),
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }
}

// ============================================================================
// 3. MacboxHostProvider (local Docker + KVM `reims-ctl` macOS VM + QMP socket)
// ============================================================================

pub struct MacboxHostProvider {
    id: String,
    cfg: HostConfig,
}

impl MacboxHostProvider {
    pub fn new(id: impl Into<String>, cfg: HostConfig) -> Self {
        Self { id: id.into(), cfg }
    }

    fn container_name(&self) -> &str {
        self.cfg
            .container_name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("macbox")
    }

    fn qmp_socket(&self) -> Option<String> {
        if let Some(ref p) = self.cfg.qmp_socket
            && !p.trim().is_empty()
        {
            return Some(p.clone());
        }
        std::env::var("HOME").ok().map(|home| {
            format!("{home}/.local/share/macbox/home/.local/share/reims-ctl/vms/mac/qmp.sock")
        })
    }

    async fn docker_state(&self) -> Option<String> {
        let args = vec![
            "inspect".to_string(),
            "-f".to_string(),
            "{{.State.Status}}".to_string(),
            self.container_name().to_string(),
        ];
        match run_cmd("docker", &args, PROBE_TIMEOUT).await {
            Ok(out) if out.status.success() => {
                Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
            }
            _ => None,
        }
    }
}

#[async_trait]
impl HostProvider for MacboxHostProvider {
    fn host_id(&self) -> &str {
        &self.id
    }

    fn kind(&self) -> HostProviderKind {
        HostProviderKind::Macbox
    }

    async fn status(&self) -> Result<HostStatusReport> {
        let started = Instant::now();
        let mut details = Vec::new();
        let mut state = HostState::Unknown;

        if let Some(sock) = self.qmp_socket()
            && Path::new(&sock).exists()
        {
            match QmpClient::new(&sock).query_state().await {
                Ok((q_state, q_detail)) => {
                    state = q_state;
                    details.push(q_detail);
                }
                Err(e) if e.to_string().contains("Permission denied") => {
                    details.push("qmp=root-only".to_string());
                }
                Err(e) => {
                    details.push(format!("qmp={e}"));
                }
            }
        }

        if let Some(d_state) = self.docker_state().await {
            details.push(format!("docker({})={d_state}", self.container_name()));
            if state == HostState::Unknown {
                state = match d_state.as_str() {
                    "running" => HostState::Running,
                    "paused" => HostState::Paused,
                    "exited" | "created" | "dead" => HostState::Stopped,
                    _ => HostState::Unknown,
                };
            }
        }

        let ssh_ready = if self.cfg.transport == HostTransport::Ssh {
            if let Some(ref target) = self.cfg.ssh_target {
                let ok = probe_ssh(target).await;
                details.push(format!("ssh({target})={}", if ok { "ok" } else { "down" }));
                if state == HostState::Unknown && ok {
                    state = HostState::Running;
                }
                Some(ok)
            } else {
                None
            }
        } else {
            None
        };

        Ok(HostStatusReport {
            host_id: self.id.clone(),
            provider: HostProviderKind::Macbox,
            state,
            ssh_ready,
            detail: if details.is_empty() {
                "macbox container and qmp socket not detected".to_string()
            } else {
                details.join(" · ")
            },
            latency_ms: started.elapsed().as_millis() as u64,
            checked_at: Utc::now().to_rfc3339(),
        })
    }

    async fn up(&self, wait_ssh: bool) -> Result<HostActionResult> {
        let started = Instant::now();
        let mut steps = Vec::new();

        if let Some(d_state) = self.docker_state().await
            && d_state != "running"
        {
            let (subcmd, verb) = if d_state == "paused" {
                ("unpause", "unpaused")
            } else {
                ("start", "started")
            };
            let args = vec![subcmd.to_string(), self.container_name().to_string()];
            let out = run_cmd("docker", &args, CMD_TIMEOUT).await?;
            if !out.status.success() {
                return Err(cmd_failed(
                    format!("docker {subcmd} {}", self.container_name()),
                    &out,
                ));
            }
            steps.push(format!("docker {verb} `{}`", self.container_name()));
        }

        if let Some(sock) = self.qmp_socket()
            && Path::new(&sock).exists()
            && let Ok((HostState::Paused, _)) = QmpClient::new(&sock).query_state().await
        {
            QmpClient::new(&sock).execute("cont", None).await?;
            steps.push("qmp resumed (cont)".to_string());
        }

        if wait_ssh && self.cfg.transport == HostTransport::Ssh {
            wait_for_ssh(&self.cfg).await?;
            steps.push("ssh ready".to_string());
        }

        if steps.is_empty() {
            steps.push("macbox already running".to_string());
        }

        Ok(HostActionResult {
            host_id: self.id.clone(),
            provider: HostProviderKind::Macbox,
            action: "up".to_string(),
            ok: true,
            detail: steps.join("; "),
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    async fn park(&self) -> Result<HostActionResult> {
        let started = Instant::now();
        if let Some(sock) = self.qmp_socket()
            && Path::new(&sock).exists()
        {
            match QmpClient::new(&sock).execute("stop", None).await {
                Ok(_) => {
                    return Ok(HostActionResult {
                        host_id: self.id.clone(),
                        provider: HostProviderKind::Macbox,
                        action: "park".to_string(),
                        ok: true,
                        detail: format!("qmp VM paused via {sock}"),
                        elapsed_ms: started.elapsed().as_millis() as u64,
                    });
                }
                Err(e) if e.to_string().contains("Permission denied") => {
                    // Fall back to `docker pause` when the QMP socket is root-owned inside the container.
                }
                Err(e) => return Err(e),
            }
        }
        let args = vec!["pause".to_string(), self.container_name().to_string()];
        let out = run_cmd("docker", &args, CMD_TIMEOUT).await?;
        if !out.status.success() {
            return Err(cmd_failed(
                format!("docker pause {}", self.container_name()),
                &out,
            ));
        }
        Ok(HostActionResult {
            host_id: self.id.clone(),
            provider: HostProviderKind::Macbox,
            action: "park".to_string(),
            ok: true,
            detail: format!("docker paused `{}`", self.container_name()),
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    async fn stop(&self, force: bool) -> Result<HostActionResult> {
        let started = Instant::now();
        let sub = if force { "kill" } else { "stop" };
        let args = vec![sub.to_string(), self.container_name().to_string()];
        let out = run_cmd("docker", &args, CMD_TIMEOUT).await?;
        if !out.status.success() {
            return Err(cmd_failed(
                format!("docker {sub} {}", self.container_name()),
                &out,
            ));
        }
        Ok(HostActionResult {
            host_id: self.id.clone(),
            provider: HostProviderKind::Macbox,
            action: "stop".to_string(),
            ok: true,
            detail: format!("docker {sub} `{}`", self.container_name()),
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    async fn snapshot(&self, name: &str) -> Result<HostActionResult> {
        let started = Instant::now();
        validate_safe_identifier("snapshot", name)?;
        let sock = self
            .qmp_socket()
            .ok_or_else(|| IosmuxError::Qmp("macbox qmp_socket not configured".into()))?;
        let out = QmpClient::new(&sock).hmp(&format!("savevm {name}")).await?;
        Ok(HostActionResult {
            host_id: self.id.clone(),
            provider: HostProviderKind::Macbox,
            action: format!("snapshot:{name}"),
            ok: true,
            detail: if out.is_empty() {
                format!("savevm `{name}` complete")
            } else {
                out
            },
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    async fn rollback(&self, name: &str) -> Result<HostActionResult> {
        let started = Instant::now();
        validate_safe_identifier("snapshot", name)?;
        let sock = self
            .qmp_socket()
            .ok_or_else(|| IosmuxError::Qmp("macbox qmp_socket not configured".into()))?;
        let out = QmpClient::new(&sock).hmp(&format!("loadvm {name}")).await?;
        Ok(HostActionResult {
            host_id: self.id.clone(),
            provider: HostProviderKind::Macbox,
            action: format!("rollback:{name}"),
            ok: true,
            detail: if out.is_empty() {
                format!("loadvm `{name}` complete")
            } else {
                out
            },
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    async fn clone_from_template(&self, _new_id: &str) -> Result<HostActionResult> {
        Err(unsupported(
            "macbox",
            "host clone (use Proxmox or Tart for template clones)",
        ))
    }

    async fn destroy(&self) -> Result<HostActionResult> {
        Err(unsupported(
            "macbox",
            "host destroy (refusing to delete local macbox disk; remove manually)",
        ))
    }
}

// ============================================================================
// 4. TartHostProvider (Apple Silicon Virtualization.framework via `openai/tart` 2.43.0+)
// ============================================================================

/// Environment variable configuring `openai/tart 2.43.0` `--vsock-socket <spec>` for zero-DHCP
/// Unix socket host↔guest communication (paired with `openai/tart-guest-agent v0.16.0`).
pub const TART_VSOCK_SOCKET_ENV: &str = "IOSMUX_TART_VSOCK_SOCKET";
/// Secondary fallback environment variable for `--vsock-socket <spec>`.
pub const TART_VSOCK_SOCKET_FALLBACK_ENV: &str = "TART_VSOCK_SOCKET";

/// Validate an `openai/tart 2.43.0` `--vsock-socket <spec>` value.
///
/// In `openai/tart 2.43.0`, `--vsock-socket <port>` exposes guest virtio-vsock `<port>` as
/// `vsock-<port>.sock` (mode `0600`) inside the VM directory (requires macOS 14+). Port `0`,
/// `u32::MAX`, and `8080` (reserved by `openai/tart-guest-agent v0.16.0`'s control socket) are
/// rejected. Custom `<port>:<path>` or Unix socket specs with safe path characters are also
/// validated against shell/flag injection.
pub fn validate_tart_vsock_spec(spec: &str) -> Result<&str> {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.starts_with('-') {
        return Err(IosmuxError::Config(format!(
            "invalid tart --vsock-socket spec `{spec}`"
        )));
    }
    if trimmed
        .bytes()
        .any(|b| b == 0 || b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
    {
        return Err(IosmuxError::Config(format!(
            "tart --vsock-socket spec must not contain whitespace or control chars: `{spec}`"
        )));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_' | b':'))
    {
        return Err(IosmuxError::Config(format!(
            "tart --vsock-socket spec contains unsafe characters: `{spec}`"
        )));
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let port: u32 = trimmed.parse().map_err(|_| {
            IosmuxError::Config(format!("tart --vsock-socket port out of range: `{spec}`"))
        })?;
        if port == 0 || port == u32::MAX {
            return Err(IosmuxError::Config(format!(
                "tart --vsock-socket port `{port}` is not usable"
            )));
        }
        if port == 8080 {
            return Err(IosmuxError::Config(
                "tart --vsock-socket port 8080 is reserved for tart-guest-agent's control socket"
                    .to_string(),
            ));
        }
    }
    Ok(trimmed)
}

/// Build `tart run --no-graphics [--vsock-socket <spec>] <vm_name>` argv tokens.
pub fn tart_run_args(vm_name: &str, vsock_socket: Option<&str>) -> Result<Vec<String>> {
    validate_safe_identifier("vm_name", vm_name)?;
    let mut args = vec![
        "tart".to_string(),
        "run".to_string(),
        "--no-graphics".to_string(),
    ];
    if let Some(spec) = vsock_socket.filter(|s| !s.trim().is_empty()) {
        let valid = validate_tart_vsock_spec(spec)?;
        args.push("--vsock-socket".to_string());
        args.push(valid.to_string());
    }
    args.push(vm_name.trim().to_string());
    Ok(args)
}

/// Build the detached shell launch command for `openai/tart` (`tart run --no-graphics ...`).
pub fn tart_run_command(vm_name: &str, vsock_socket: Option<&str>) -> Result<String> {
    let args = tart_run_args(vm_name, vsock_socket)?;
    let quoted_cmd = args
        .iter()
        .map(|a| shell_quote(a))
        .collect::<Vec<_>>()
        .join(" ");
    let vm = vm_name.trim();
    Ok(format!(
        "nohup {quoted_cmd} </dev/null >/tmp/iosmux-tart-{vm}.log 2>&1 &"
    ))
}

fn resolve_tart_vsock_socket_from<F>(lookup: F) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    lookup(TART_VSOCK_SOCKET_ENV)
        .or_else(|| lookup(TART_VSOCK_SOCKET_FALLBACK_ENV))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub struct TartHostProvider {
    id: String,
    cfg: HostConfig,
    /// Optional `openai/tart 2.43.0` `--vsock-socket <spec>` for zero-DHCP Unix socket comms
    /// (`openai/tart-guest-agent v0.16.0`). Populated from `IOSMUX_TART_VSOCK_SOCKET` /
    /// `TART_VSOCK_SOCKET` or configured via [`TartHostProvider::with_vsock_socket`].
    vsock_socket: Option<String>,
}

impl TartHostProvider {
    pub fn new(id: impl Into<String>, cfg: HostConfig) -> Self {
        let vsock_socket = resolve_tart_vsock_socket_from(|k| std::env::var(k).ok());
        Self {
            id: id.into(),
            cfg,
            vsock_socket,
        }
    }

    /// Configure an explicit `--vsock-socket <spec>` for `openai/tart 2.43.0` (`tart run`).
    pub fn with_vsock_socket(mut self, spec: impl Into<String>) -> Self {
        let s = spec.into();
        let trimmed = s.trim();
        self.vsock_socket = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
        self
    }

    /// Return the configured `--vsock-socket` spec, if any.
    pub fn vsock_socket(&self) -> Option<&str> {
        self.vsock_socket.as_deref()
    }

    fn vm_name(&self) -> Result<&str> {
        self.cfg
            .vm_name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                IosmuxError::Config(format!("tart host `{}` requires `vm_name`", self.id))
            })
    }

    /// Render the shell command used by `up()` to launch this Tart VM.
    pub fn build_run_command(&self) -> Result<String> {
        let vm = self.vm_name()?;
        tart_run_command(vm, self.vsock_socket.as_deref())
    }

    async fn run_tart(&self, tart_args: &str) -> Result<Output> {
        let cmd = format!("tart {tart_args}");
        run_provider_shell(self.cfg.provider_ssh_target.as_deref(), &cmd, CMD_TIMEOUT).await
    }
}

pub fn parse_tart_list_state(json_stdout: &str, vm_name: &str) -> Option<HostState> {
    let items: Vec<Value> = serde_json::from_str(json_stdout).ok()?;
    for item in items {
        let name = item.get("Name").and_then(Value::as_str)?;
        if name == vm_name {
            let state = item
                .get("State")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            let running = item
                .get("Running")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            return Some(if running || state == "running" {
                HostState::Running
            } else if state == "suspended" || state == "paused" {
                HostState::Paused
            } else if state == "stopped" {
                HostState::Stopped
            } else {
                HostState::Unknown
            });
        }
    }
    None
}

#[async_trait]
impl HostProvider for TartHostProvider {
    fn host_id(&self) -> &str {
        &self.id
    }

    fn kind(&self) -> HostProviderKind {
        HostProviderKind::Tart
    }

    async fn status(&self) -> Result<HostStatusReport> {
        let started = Instant::now();
        let vm = self.vm_name()?;
        let out = self.run_tart("list --format json").await?;
        let state = if out.status.success() {
            parse_tart_list_state(&String::from_utf8_lossy(&out.stdout), vm)
                .unwrap_or(HostState::Stopped)
        } else {
            HostState::Unknown
        };
        let ssh_ready = if self.cfg.transport == HostTransport::Ssh {
            if let Some(ref target) = self.cfg.ssh_target {
                Some(state == HostState::Running && probe_ssh(target).await)
            } else {
                None
            }
        } else {
            None
        };
        Ok(HostStatusReport {
            host_id: self.id.clone(),
            provider: HostProviderKind::Tart,
            state,
            ssh_ready,
            detail: format!("tart vm `{vm}` state={state}"),
            latency_ms: started.elapsed().as_millis() as u64,
            checked_at: Utc::now().to_rfc3339(),
        })
    }

    async fn up(&self, wait_ssh: bool) -> Result<HostActionResult> {
        let started = Instant::now();
        let vm = self.vm_name()?;
        validate_safe_identifier("vm_name", vm)?;
        let st = self.status().await?;
        let mut detail = if st.state == HostState::Running {
            format!("tart vm `{vm}` already running")
        } else {
            let cmd = tart_run_command(vm, self.vsock_socket.as_deref())?;
            let out =
                run_provider_shell(self.cfg.provider_ssh_target.as_deref(), &cmd, CMD_TIMEOUT)
                    .await?;
            if !out.status.success() {
                return Err(cmd_failed(cmd, &out));
            }
            match self.vsock_socket.as_deref() {
                Some(spec) => format!("launched tart vm `{vm}` (vsock-socket={spec})"),
                None => format!("launched tart vm `{vm}`"),
            }
        };
        if wait_ssh && self.cfg.transport == HostTransport::Ssh {
            wait_for_ssh(&self.cfg).await?;
            detail = format!("{detail}; ssh ready");
        }
        Ok(HostActionResult {
            host_id: self.id.clone(),
            provider: HostProviderKind::Tart,
            action: "up".to_string(),
            ok: true,
            detail,
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    async fn park(&self) -> Result<HostActionResult> {
        let started = Instant::now();
        let vm = self.vm_name()?;
        validate_safe_identifier("vm_name", vm)?;
        let out = self
            .run_tart(&format!("suspend {}", shell_quote(vm)))
            .await?;
        if !out.status.success() {
            return Err(cmd_failed(format!("tart suspend {vm}"), &out));
        }
        Ok(HostActionResult {
            host_id: self.id.clone(),
            provider: HostProviderKind::Tart,
            action: "park".to_string(),
            ok: true,
            detail: output_summary(&out),
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    async fn stop(&self, _force: bool) -> Result<HostActionResult> {
        let started = Instant::now();
        let vm = self.vm_name()?;
        validate_safe_identifier("vm_name", vm)?;
        let out = self.run_tart(&format!("stop {}", shell_quote(vm))).await?;
        if !out.status.success() {
            return Err(cmd_failed(format!("tart stop {vm}"), &out));
        }
        Ok(HostActionResult {
            host_id: self.id.clone(),
            provider: HostProviderKind::Tart,
            action: "stop".to_string(),
            ok: true,
            detail: output_summary(&out),
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    async fn snapshot(&self, name: &str) -> Result<HostActionResult> {
        let started = Instant::now();
        let vm = self.vm_name()?;
        validate_safe_identifier("vm_name", vm)?;
        validate_safe_identifier("snapshot", name)?;
        let snap_vm = format!("{vm}-{name}");
        let out = self
            .run_tart(&format!(
                "clone {} {}",
                shell_quote(vm),
                shell_quote(&snap_vm)
            ))
            .await?;
        if !out.status.success() {
            return Err(cmd_failed(format!("tart clone {vm} {snap_vm}"), &out));
        }
        Ok(HostActionResult {
            host_id: self.id.clone(),
            provider: HostProviderKind::Tart,
            action: format!("snapshot:{snap_vm}"),
            ok: true,
            detail: format!("APFS CoW clone created: `{snap_vm}`"),
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    async fn rollback(&self, name: &str) -> Result<HostActionResult> {
        let started = Instant::now();
        let vm = self.vm_name()?;
        validate_safe_identifier("vm_name", vm)?;
        validate_safe_identifier("snapshot", name)?;
        let snap_vm = format!("{vm}-{name}");
        let script = format!(
            "tart stop {vm_q} >/dev/null 2>&1 || true; tart delete {vm_q} && tart clone {snap_q} {vm_q}",
            vm_q = shell_quote(vm),
            snap_q = shell_quote(&snap_vm),
        );
        let out = run_provider_shell(
            self.cfg.provider_ssh_target.as_deref(),
            &script,
            CMD_TIMEOUT,
        )
        .await?;
        if !out.status.success() {
            return Err(cmd_failed(script, &out));
        }
        Ok(HostActionResult {
            host_id: self.id.clone(),
            provider: HostProviderKind::Tart,
            action: format!("rollback:{snap_vm}"),
            ok: true,
            detail: format!("restored `{vm}` from `{snap_vm}`"),
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    async fn clone_from_template(&self, new_id: &str) -> Result<HostActionResult> {
        let started = Instant::now();
        validate_safe_identifier("new_id", new_id)?;
        let src = self
            .cfg
            .template_image
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| self.cfg.vm_name.as_deref())
            .ok_or_else(|| {
                IosmuxError::Config(format!(
                    "tart host `{}` requires `template_image` or `vm_name`",
                    self.id
                ))
            })?;
        let out = self
            .run_tart(&format!(
                "clone {} {}",
                shell_quote(src),
                shell_quote(new_id)
            ))
            .await?;
        if !out.status.success() {
            return Err(cmd_failed(format!("tart clone {src} {new_id}"), &out));
        }
        Ok(HostActionResult {
            host_id: self.id.clone(),
            provider: HostProviderKind::Tart,
            action: format!("clone:{src}->{new_id}"),
            ok: true,
            detail: output_summary(&out),
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    async fn destroy(&self) -> Result<HostActionResult> {
        let started = Instant::now();
        let vm = self.vm_name()?;
        validate_safe_identifier("vm_name", vm)?;
        let out = self
            .run_tart(&format!("delete {}", shell_quote(vm)))
            .await?;
        if !out.status.success() {
            return Err(cmd_failed(format!("tart delete {vm}"), &out));
        }
        Ok(HostActionResult {
            host_id: self.id.clone(),
            provider: HostProviderKind::Tart,
            action: "destroy".to_string(),
            ok: true,
            detail: output_summary(&out),
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }
}

// ============================================================================
// 5. QemuHostProvider (direct QMP socket + optional launch_cmd: vphone/quickemu)
// ============================================================================

pub struct QemuHostProvider {
    id: String,
    cfg: HostConfig,
    qmp_timeout: Duration,
}

impl QemuHostProvider {
    pub fn new(id: impl Into<String>, cfg: HostConfig) -> Self {
        Self {
            id: id.into(),
            cfg,
            qmp_timeout: QMP_IO_TIMEOUT,
        }
    }

    #[cfg(test)]
    fn with_qmp_timeout(mut self, timeout: Duration) -> Self {
        self.qmp_timeout = timeout;
        self
    }

    fn qmp_socket(&self) -> Result<&str> {
        self.cfg
            .qmp_socket
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                IosmuxError::Config(format!("qemu host `{}` requires `qmp_socket`", self.id))
            })
    }

    /// Return `true` when `cmdline` belongs to a QEMU or vphone hypervisor process.
    fn is_qemu_or_vphone_cmdline(cmdline: &str) -> bool {
        let lower = cmdline.to_ascii_lowercase();
        lower.contains("qemu") || lower.contains("vphone")
    }

    /// Verify that a live local PID is actually a QEMU/vphone process rather than an OS-recycled
    /// unrelated process.
    fn is_live_qemu_process(pid: u32) -> bool {
        if !iosmux_core::is_local_pid_alive(pid) {
            return false;
        }
        #[cfg(target_os = "linux")]
        {
            if let Ok(raw) = std::fs::read(format!("/proc/{pid}/cmdline"))
                && !raw.is_empty()
            {
                let cmdline = String::from_utf8_lossy(&raw).replace('\0', " ");
                return Self::is_qemu_or_vphone_cmdline(&cmdline);
            }
            if let Ok(comm) = std::fs::read_to_string(format!("/proc/{pid}/comm")) {
                return Self::is_qemu_or_vphone_cmdline(&comm);
            }
            false
        }
        #[cfg(target_os = "macos")]
        {
            if let Ok(out) = std::process::Command::new("ps")
                .args(["-p", &pid.to_string(), "-o", "comm=,args="])
                .output()
                && out.status.success()
            {
                let text = String::from_utf8_lossy(&out.stdout);
                return Self::is_qemu_or_vphone_cmdline(&text);
            }
            false
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = pid;
            false
        }
    }

    /// Inspect companion PID files adjacent to the QMP socket (`<sock>.pid`, `<stem>.pid`,
    /// `qemu.pid`) and return `Some(pid)` if a live local QEMU/vphone process is still running.
    /// Recycled non-QEMU PIDs are ignored so a stale `qemu.pid` cannot wedge `status()`/`up()`.
    fn detect_live_qemu_pid_sync(remote_provider: bool, sock: &str) -> Option<u32> {
        if remote_provider {
            return None;
        }
        let sock_path = Path::new(sock);
        let mut candidates = Vec::with_capacity(3);
        candidates.push(sock_path.with_extension("pid"));
        let mut appended = sock_path.as_os_str().to_os_string();
        appended.push(".pid");
        candidates.push(std::path::PathBuf::from(appended));
        if let Some(parent) = sock_path.parent() {
            candidates.push(parent.join("qemu.pid"));
        }
        for path in candidates {
            if let Ok(raw) = std::fs::read_to_string(&path)
                && let Ok(pid) = raw.trim().parse::<u32>()
                && pid > 0
                && Self::is_live_qemu_process(pid)
            {
                return Some(pid);
            }
        }
        None
    }

    #[cfg(test)]
    fn detect_live_qemu_pid(&self, sock: &str) -> Option<u32> {
        Self::detect_live_qemu_pid_sync(self.cfg.provider_ssh_target.is_some(), sock)
    }

    /// Offload synchronous PID-file, `/proc` (or macOS `ps`), and QMP socket existence checks
    /// onto Tokio's blocking pool so async `status()`/`up()` never stall worker threads.
    async fn probe_local_qemu_state(&self, sock: &str) -> (Option<u32>, bool) {
        let remote_provider = self.cfg.provider_ssh_target.is_some();
        let sock_owned = sock.to_string();
        tokio::task::spawn_blocking(move || {
            let live_pid = Self::detect_live_qemu_pid_sync(remote_provider, &sock_owned);
            let sock_exists = Path::new(&sock_owned).exists();
            (live_pid, sock_exists)
        })
        .await
        .unwrap_or((None, false))
    }

    /// Return `true` only when a QMP error definitively proves no listener is bound to the socket
    /// (`ConnectionRefused` or `NotFound`), NOT transient timeouts, EOFs, or busy sockets.
    fn is_definitive_dead_socket_error(err: &IosmuxError) -> bool {
        match err {
            IosmuxError::Qmp(msg) => {
                let low = msg.to_ascii_lowercase();
                low.contains("connection refused") || low.contains("no such file or directory")
            }
            _ => false,
        }
    }
}

#[async_trait]
impl HostProvider for QemuHostProvider {
    fn host_id(&self) -> &str {
        &self.id
    }

    fn kind(&self) -> HostProviderKind {
        HostProviderKind::Qemu
    }

    async fn status(&self) -> Result<HostStatusReport> {
        let started = Instant::now();
        let sock = self.qmp_socket()?;
        let (live_pid, sock_exists) = self.probe_local_qemu_state(sock).await;
        let (state, detail) = if sock_exists {
            match QmpClient::new(sock)
                .with_timeout(self.qmp_timeout)
                .query_state()
                .await
            {
                Ok(pair) => pair,
                Err(e) if live_pid.is_some() => (
                    HostState::Unknown,
                    format!(
                        "qmp unreachable while qemu pid={} is still alive: {e}",
                        live_pid.unwrap()
                    ),
                ),
                Err(e) if Self::is_definitive_dead_socket_error(&e) => {
                    (HostState::Stopped, format!("qmp stale socket: {e}"))
                }
                Err(e) => (
                    HostState::Unknown,
                    format!("qmp transient/busy error (refusing to treat as stopped): {e}"),
                ),
            }
        } else if let Some(pid) = live_pid {
            (
                HostState::Unknown,
                format!("qmp socket missing ({sock}) while qemu pid={pid} is still alive"),
            )
        } else {
            (HostState::Stopped, format!("qmp socket missing: {sock}"))
        };
        let ssh_ready = if self.cfg.transport == HostTransport::Ssh {
            if let Some(ref target) = self.cfg.ssh_target {
                Some(state == HostState::Running && probe_ssh(target).await)
            } else {
                None
            }
        } else {
            None
        };
        Ok(HostStatusReport {
            host_id: self.id.clone(),
            provider: HostProviderKind::Qemu,
            state,
            ssh_ready,
            detail,
            latency_ms: started.elapsed().as_millis() as u64,
            checked_at: Utc::now().to_rfc3339(),
        })
    }

    async fn up(&self, wait_ssh: bool) -> Result<HostActionResult> {
        let started = Instant::now();
        let sock = self.qmp_socket()?;
        let (live_pid, sock_exists) = self.probe_local_qemu_state(sock).await;
        let mut detail = if sock_exists {
            match QmpClient::new(sock)
                .with_timeout(self.qmp_timeout)
                .query_state()
                .await
            {
                Ok((HostState::Running, _)) => format!("qemu already running ({sock})"),
                Ok((HostState::Paused, _)) => {
                    QmpClient::new(sock)
                        .with_timeout(self.qmp_timeout)
                        .execute("cont", None)
                        .await?;
                    format!("qemu resumed via QMP cont ({sock})")
                }
                Ok((HostState::Unknown, detail)) => {
                    return Err(IosmuxError::PhaseViolation {
                        host: self.id.clone(),
                        detail: format!(
                            "refusing to cold-launch duplicate QEMU instance while VM is transitioning ({detail})"
                        ),
                    });
                }
                Ok((HostState::Stopped, detail)) => {
                    if let Some(pid) = live_pid {
                        return Err(IosmuxError::PhaseViolation {
                            host: self.id.clone(),
                            detail: format!(
                                "refusing to cold-launch duplicate QEMU instance while pid={pid} is still alive ({detail})"
                            ),
                        });
                    }
                    launch_qemu_cold(&self.cfg).await?
                }
                Err(e) => {
                    if let Some(pid) = live_pid {
                        return Err(IosmuxError::PhaseViolation {
                            host: self.id.clone(),
                            detail: format!(
                                "refusing to cold-launch duplicate QEMU instance: QMP probe failed ({e}) while pid={pid} is alive"
                            ),
                        });
                    }
                    if Self::is_definitive_dead_socket_error(&e) {
                        launch_qemu_cold(&self.cfg).await?
                    } else {
                        return Err(IosmuxError::PhaseViolation {
                            host: self.id.clone(),
                            detail: format!(
                                "refusing to cold-launch duplicate QEMU instance on transient/busy QMP error: {e}"
                            ),
                        });
                    }
                }
            }
        } else if let Some(pid) = live_pid {
            return Err(IosmuxError::PhaseViolation {
                host: self.id.clone(),
                detail: format!(
                    "refusing to cold-launch duplicate QEMU instance: qmp socket `{sock}` missing while pid={pid} is still alive"
                ),
            });
        } else {
            launch_qemu_cold(&self.cfg).await?
        };
        if wait_ssh && self.cfg.transport == HostTransport::Ssh {
            wait_for_ssh(&self.cfg).await?;
            detail = format!("{detail}; ssh ready");
        }
        Ok(HostActionResult {
            host_id: self.id.clone(),
            provider: HostProviderKind::Qemu,
            action: "up".to_string(),
            ok: true,
            detail,
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    async fn park(&self) -> Result<HostActionResult> {
        let started = Instant::now();
        let sock = self.qmp_socket()?;
        QmpClient::new(sock).execute("stop", None).await?;
        Ok(HostActionResult {
            host_id: self.id.clone(),
            provider: HostProviderKind::Qemu,
            action: "park".to_string(),
            ok: true,
            detail: format!("qemu paused via QMP stop ({sock})"),
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    async fn stop(&self, force: bool) -> Result<HostActionResult> {
        let started = Instant::now();
        let sock = self.qmp_socket()?;
        let cmd = if force { "quit" } else { "system_powerdown" };
        QmpClient::new(sock).execute(cmd, None).await?;
        Ok(HostActionResult {
            host_id: self.id.clone(),
            provider: HostProviderKind::Qemu,
            action: "stop".to_string(),
            ok: true,
            detail: format!("qemu `{cmd}` sent ({sock})"),
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    async fn snapshot(&self, name: &str) -> Result<HostActionResult> {
        let started = Instant::now();
        validate_safe_identifier("snapshot", name)?;
        let sock = self.qmp_socket()?;
        let out = QmpClient::new(sock).hmp(&format!("savevm {name}")).await?;
        Ok(HostActionResult {
            host_id: self.id.clone(),
            provider: HostProviderKind::Qemu,
            action: format!("snapshot:{name}"),
            ok: true,
            detail: if out.is_empty() {
                format!("savevm `{name}` complete")
            } else {
                out
            },
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    async fn rollback(&self, name: &str) -> Result<HostActionResult> {
        let started = Instant::now();
        validate_safe_identifier("snapshot", name)?;
        let sock = self.qmp_socket()?;
        let out = QmpClient::new(sock).hmp(&format!("loadvm {name}")).await?;
        Ok(HostActionResult {
            host_id: self.id.clone(),
            provider: HostProviderKind::Qemu,
            action: format!("rollback:{name}"),
            ok: true,
            detail: if out.is_empty() {
                format!("loadvm `{name}` complete")
            } else {
                out
            },
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    async fn clone_from_template(&self, _new_id: &str) -> Result<HostActionResult> {
        Err(unsupported(
            "qemu",
            "host clone (use qemu-img backing file or Proxmox/Tart)",
        ))
    }

    async fn destroy(&self) -> Result<HostActionResult> {
        self.stop(true).await
    }
}

async fn launch_qemu_cold(cfg: &HostConfig) -> Result<String> {
    let cmd = cfg
        .launch_cmd
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            IosmuxError::Config(
                "qemu VM is stopped and no `launch_cmd` is configured for cold start".into(),
            )
        })?;
    let out = run_provider_shell(cfg.provider_ssh_target.as_deref(), cmd, CMD_TIMEOUT).await?;
    if !out.status.success() {
        return Err(cmd_failed(cmd, &out));
    }
    Ok(format!(
        "cold-launched via launch_cmd ({})",
        output_summary(&out)
    ))
}

// ============================================================================
// 6. CustomHostProvider (EC2 Mac, Orka, Corellium, Lume, UTM, Scaleway hooks)
// ============================================================================

pub struct CustomHostProvider {
    id: String,
    cfg: HostConfig,
}

impl CustomHostProvider {
    pub fn new(id: impl Into<String>, cfg: HostConfig) -> Self {
        Self { id: id.into(), cfg }
    }

    fn render_hook(&self, template: &str, snapshot: Option<&str>, new_id: Option<&str>) -> String {
        let mut s = template.replace("{host}", &shell_quote(&self.id));
        if let Some(snap) = snapshot {
            s = s.replace("{snapshot}", &shell_quote(snap));
        }
        if let Some(nid) = new_id {
            s = s.replace("{new_id}", &shell_quote(nid));
        }
        s
    }

    async fn run_hook(
        &self,
        op: &'static str,
        template: Option<&str>,
        snapshot: Option<&str>,
        new_id: Option<&str>,
    ) -> Result<HostActionResult> {
        let started = Instant::now();
        let tmpl = template
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| unsupported("custom", op))?;
        let rendered = self.render_hook(tmpl, snapshot, new_id);
        let out = run_provider_shell(
            self.cfg.provider_ssh_target.as_deref(),
            &rendered,
            CMD_TIMEOUT,
        )
        .await?;
        if !out.status.success() {
            return Err(cmd_failed(rendered, &out));
        }
        Ok(HostActionResult {
            host_id: self.id.clone(),
            provider: HostProviderKind::Custom,
            action: op.to_string(),
            ok: true,
            detail: output_summary(&out),
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }
}

#[async_trait]
impl HostProvider for CustomHostProvider {
    fn host_id(&self) -> &str {
        &self.id
    }

    fn kind(&self) -> HostProviderKind {
        HostProviderKind::Custom
    }

    async fn status(&self) -> Result<HostStatusReport> {
        let started = Instant::now();
        let (state, detail) = if let Some(ref tmpl) = self.cfg.status_cmd {
            let rendered = self.render_hook(tmpl, None, None);
            let out = run_provider_shell(
                self.cfg.provider_ssh_target.as_deref(),
                &rendered,
                PROBE_TIMEOUT,
            )
            .await?;
            let text = output_summary(&out);
            let lower = text.to_ascii_lowercase();
            let st = if !out.status.success() {
                HostState::Stopped
            } else if lower.contains("paused") || lower.contains("suspended") {
                HostState::Paused
            } else if lower.contains("stopped") || lower.contains("terminated") {
                HostState::Stopped
            } else {
                HostState::Running
            };
            (st, text)
        } else {
            (HostState::Unknown, "no status_cmd configured".to_string())
        };
        let ssh_ready = if self.cfg.transport == HostTransport::Ssh {
            if let Some(ref target) = self.cfg.ssh_target {
                Some(probe_ssh(target).await)
            } else {
                None
            }
        } else {
            None
        };
        Ok(HostStatusReport {
            host_id: self.id.clone(),
            provider: HostProviderKind::Custom,
            state,
            ssh_ready,
            detail,
            latency_ms: started.elapsed().as_millis() as u64,
            checked_at: Utc::now().to_rfc3339(),
        })
    }

    async fn up(&self, wait_ssh: bool) -> Result<HostActionResult> {
        let mut res = self
            .run_hook("up", self.cfg.up_cmd.as_deref(), None, None)
            .await?;
        if wait_ssh && self.cfg.transport == HostTransport::Ssh {
            wait_for_ssh(&self.cfg).await?;
            res.detail = format!("{}; ssh ready", res.detail);
        }
        Ok(res)
    }

    async fn park(&self) -> Result<HostActionResult> {
        self.run_hook("park", self.cfg.park_cmd.as_deref(), None, None)
            .await
    }

    async fn stop(&self, _force: bool) -> Result<HostActionResult> {
        self.run_hook("stop", self.cfg.stop_cmd.as_deref(), None, None)
            .await
    }

    async fn snapshot(&self, name: &str) -> Result<HostActionResult> {
        validate_safe_identifier("snapshot", name)?;
        self.run_hook(
            "snapshot",
            self.cfg.snapshot_cmd.as_deref(),
            Some(name),
            None,
        )
        .await
    }

    async fn rollback(&self, name: &str) -> Result<HostActionResult> {
        validate_safe_identifier("snapshot", name)?;
        self.run_hook(
            "rollback",
            self.cfg.rollback_cmd.as_deref(),
            Some(name),
            None,
        )
        .await
    }

    async fn clone_from_template(&self, new_id: &str) -> Result<HostActionResult> {
        validate_safe_identifier("new_id", new_id)?;
        self.run_hook("clone", self.cfg.clone_cmd.as_deref(), None, Some(new_id))
            .await
    }

    async fn destroy(&self) -> Result<HostActionResult> {
        self.run_hook("destroy", self.cfg.destroy_cmd.as_deref(), None, None)
            .await
    }
}

fn first_line(s: &str) -> &str {
    s.lines().next().unwrap_or(s).trim()
}

// ============================================================================
// 7. LumeHostProvider (`trycua/cua` `libs/lume` `lume-v0.11.5+` Apple Silicon VM manager)
// ============================================================================

/// Environment prefix injected into every automated `lume` invocation (`lume-v0.11.5+`) so CI
/// and headless hosts do not emit telemetry.
pub const LUME_TELEMETRY_DISABLED_ENV: &str = "LUME_TELEMETRY_ENABLED=0";

/// Default unattended macOS preset for `lume create --unattended tahoe` (`lume-v0.11.5+`).
pub const LUME_DEFAULT_UNATTENDED_PRESET: &str = "tahoe";

/// Wrap a `lume <args>` invocation with `LUME_TELEMETRY_ENABLED=0`.
pub fn lume_shell_command(args: &str) -> String {
    format!("{LUME_TELEMETRY_DISABLED_ENV} lume {args}")
}

/// Build the detached headless `lume run` launch command with `LUME_TELEMETRY_ENABLED=0`.
pub fn lume_run_command(vm_name: &str) -> Result<String> {
    validate_safe_identifier("vm_name", vm_name)?;
    Ok(format!(
        "{LUME_TELEMETRY_DISABLED_ENV} nohup lume run {} --no-display </dev/null >/dev/null 2>&1 &",
        shell_quote(vm_name.trim())
    ))
}

/// Build the `lume` stop/shutdown shell command (`LUME_TELEMETRY_ENABLED=0` injected):
/// - `force == false`: graceful `lume shutdown <vm>` (added in `lume-v0.11.5` `GuestPower.swift`)
/// - `force == true`: hard `lume stop <vm>`
pub fn lume_stop_command(vm_name: &str, force: bool) -> Result<String> {
    validate_safe_identifier("vm_name", vm_name)?;
    let sub = if force { "stop" } else { "shutdown" };
    Ok(lume_shell_command(&format!(
        "{sub} {}",
        shell_quote(vm_name.trim())
    )))
}

/// Detect whether a failed `lume shutdown` output indicates an older `lume` CLI that does not
/// support the `shutdown` subcommand (added in `lume-v0.11.5`), triggering a fallback to `lume stop`.
pub fn is_lume_shutdown_unsupported(output: &str) -> bool {
    let low = output.to_ascii_lowercase();
    low.contains("unexpected argument 'shutdown'")
        || low.contains("unexpected argument \"shutdown\"")
        || low.contains("unexpected argument shutdown")
        || low.contains("unknown command")
        || low.contains("unknown subcommand")
        || low.contains("unrecognized command")
        || low.contains("unrecognized subcommand")
        || low.contains("invalid command")
        || low.contains("invalid subcommand")
        || low.contains("no such subcommand")
        || (low.contains("shutdown") && low.contains("usage: lume"))
}

/// Build an unattended macOS VM creation command (`trycua/cua` `libs/lume` `lume-v0.11.5+`), e.g.
/// `LUME_TELEMETRY_ENABLED=0 lume create 'macos-ci' --unattended 'tahoe'`.
///
/// Built-in presets in `lume-v0.11.5` (`Create.swift`): `tahoe`, `sequoia`, or a path to a custom
/// unattended YAML file. Passing an empty `preset` defaults to `"tahoe"`.
pub fn lume_create_unattended_command(name: &str, preset: &str) -> Result<String> {
    validate_safe_identifier("vm_name", name)?;
    let effective_preset = if preset.trim().is_empty() {
        LUME_DEFAULT_UNATTENDED_PRESET
    } else {
        preset.trim()
    };
    if effective_preset.len() > 256
        || effective_preset.starts_with('-')
        || !effective_preset
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
    {
        return Err(IosmuxError::Config(format!(
            "invalid lume --unattended preset or YAML path `{preset}`"
        )));
    }
    Ok(lume_shell_command(&format!(
        "create {} --unattended {}",
        shell_quote(name.trim()),
        shell_quote(effective_preset)
    )))
}

pub struct LumeHostProvider {
    id: String,
    cfg: HostConfig,
}

impl LumeHostProvider {
    pub fn new(id: impl Into<String>, cfg: HostConfig) -> Self {
        Self { id: id.into(), cfg }
    }

    fn vm_name(&self) -> Result<&str> {
        self.cfg
            .vm_name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                IosmuxError::Config(format!("lume host `{}` requires `vm_name`", self.id))
            })
    }

    async fn run_lume(&self, args: &str) -> Result<Output> {
        let cmdline = lume_shell_command(args);
        run_provider_shell(
            self.cfg.provider_ssh_target.as_deref(),
            &cmdline,
            CMD_TIMEOUT,
        )
        .await
    }
}

pub fn parse_lume_ls_state(raw: &str, vm_name: &str) -> Option<HostState> {
    if let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(raw) {
        for item in arr {
            let name = item.get("name").and_then(Value::as_str).unwrap_or("");
            if name == vm_name {
                let status = item
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                return Some(match status.as_str() {
                    "running" => HostState::Running,
                    "paused" | "suspended" => HostState::Paused,
                    "stopped" => HostState::Stopped,
                    _ => HostState::Unknown,
                });
            }
        }
    }
    None
}

#[async_trait]
impl HostProvider for LumeHostProvider {
    fn host_id(&self) -> &str {
        &self.id
    }

    fn kind(&self) -> HostProviderKind {
        HostProviderKind::Lume
    }

    async fn status(&self) -> Result<HostStatusReport> {
        let started = Instant::now();
        let vm = self.vm_name()?;
        let out = self.run_lume("ls --format json").await?;
        let raw = String::from_utf8_lossy(&out.stdout);
        let state = parse_lume_ls_state(&raw, vm).unwrap_or(HostState::Unknown);
        let ssh_ready = if self.cfg.transport == HostTransport::Ssh {
            if let Some(ref target) = self.cfg.ssh_target {
                Some(state == HostState::Running && probe_ssh(target).await)
            } else {
                None
            }
        } else {
            None
        };
        Ok(HostStatusReport {
            host_id: self.id.clone(),
            provider: HostProviderKind::Lume,
            state,
            ssh_ready,
            detail: format!("lume vm `{vm}` -> {state}"),
            latency_ms: started.elapsed().as_millis() as u64,
            checked_at: Utc::now().to_rfc3339(),
        })
    }

    async fn up(&self, wait_ssh: bool) -> Result<HostActionResult> {
        let started = Instant::now();
        let vm = self.vm_name()?;
        validate_safe_identifier("vm_name", vm)?;
        let st = self.status().await?;
        let mut detail = if st.state == HostState::Running {
            format!("lume vm `{vm}` already running")
        } else {
            let cmd = lume_run_command(vm)?;
            let out =
                run_provider_shell(self.cfg.provider_ssh_target.as_deref(), &cmd, CMD_TIMEOUT)
                    .await?;
            if !out.status.success() {
                return Err(cmd_failed(cmd, &out));
            }
            format!("launched lume vm `{vm}`")
        };
        if wait_ssh && self.cfg.transport == HostTransport::Ssh {
            wait_for_ssh(&self.cfg).await?;
            detail = format!("{detail}; ssh ready");
        }
        Ok(HostActionResult {
            host_id: self.id.clone(),
            provider: HostProviderKind::Lume,
            action: "up".into(),
            ok: true,
            detail,
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    async fn park(&self) -> Result<HostActionResult> {
        self.stop(false).await
    }

    async fn stop(&self, force: bool) -> Result<HostActionResult> {
        let started = Instant::now();
        let vm = self.vm_name()?;
        validate_safe_identifier("vm_name", vm)?;
        let vm_q = shell_quote(vm);
        if force {
            let out = self.run_lume(&format!("stop {vm_q}")).await?;
            if !out.status.success() {
                return Err(cmd_failed(format!("lume stop {vm}"), &out));
            }
            return Ok(HostActionResult {
                host_id: self.id.clone(),
                provider: HostProviderKind::Lume,
                action: "stop".into(),
                ok: true,
                detail: output_summary(&out),
                elapsed_ms: started.elapsed().as_millis() as u64,
            });
        }

        // Prefer graceful ACPI shutdown (`lume shutdown`, added in `lume-v0.11.5` `GuestPower.swift`),
        // falling back to `lume stop` only if an older `lume` binary lacks `shutdown`.
        let out = self.run_lume(&format!("shutdown {vm_q}")).await?;
        if out.status.success() {
            return Ok(HostActionResult {
                host_id: self.id.clone(),
                provider: HostProviderKind::Lume,
                action: "stop".into(),
                ok: true,
                detail: output_summary(&out),
                elapsed_ms: started.elapsed().as_millis() as u64,
            });
        }
        let summary = output_summary(&out);
        if is_lume_shutdown_unsupported(&summary) {
            let fallback = self.run_lume(&format!("stop {vm_q}")).await?;
            if !fallback.status.success() {
                return Err(cmd_failed(format!("lume stop {vm}"), &fallback));
            }
            return Ok(HostActionResult {
                host_id: self.id.clone(),
                provider: HostProviderKind::Lume,
                action: "stop".into(),
                ok: true,
                detail: format!("fallback to lume stop ({})", output_summary(&fallback)),
                elapsed_ms: started.elapsed().as_millis() as u64,
            });
        }
        Err(cmd_failed(format!("lume shutdown {vm}"), &out))
    }

    async fn snapshot(&self, name: &str) -> Result<HostActionResult> {
        let started = Instant::now();
        let vm = self.vm_name()?;
        validate_safe_identifier("vm_name", vm)?;
        validate_safe_identifier("snapshot", name)?;
        let out = self
            .run_lume(&format!("clone {} {}", shell_quote(vm), shell_quote(name)))
            .await?;
        if !out.status.success() {
            return Err(cmd_failed(format!("lume clone {vm} {name}"), &out));
        }
        Ok(HostActionResult {
            host_id: self.id.clone(),
            provider: HostProviderKind::Lume,
            action: format!("snapshot:{name}"),
            ok: true,
            detail: output_summary(&out),
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    async fn rollback(&self, name: &str) -> Result<HostActionResult> {
        Err(IosmuxError::Unsupported {
            driver: format!("lume:{}", self.id),
            op: format!("rollback({name}) - clone from saved Lume image instead"),
        })
    }

    async fn clone_from_template(&self, new_id: &str) -> Result<HostActionResult> {
        let started = Instant::now();
        validate_safe_identifier("new_id", new_id)?;
        let src = self
            .cfg
            .template_image
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| self.cfg.vm_name.as_deref())
            .ok_or_else(|| {
                IosmuxError::Config(format!("lume host `{}` requires `vm_name`", self.id))
            })?;
        let out = self
            .run_lume(&format!(
                "clone {} {}",
                shell_quote(src),
                shell_quote(new_id)
            ))
            .await?;
        if !out.status.success() {
            return Err(cmd_failed(format!("lume clone {src} {new_id}"), &out));
        }
        Ok(HostActionResult {
            host_id: self.id.clone(),
            provider: HostProviderKind::Lume,
            action: format!("clone:{src}->{new_id}"),
            ok: true,
            detail: output_summary(&out),
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    async fn destroy(&self) -> Result<HostActionResult> {
        let started = Instant::now();
        let vm = self.vm_name()?;
        validate_safe_identifier("vm_name", vm)?;
        let out = self
            .run_lume(&format!("delete {} --force", shell_quote(vm)))
            .await?;
        if !out.status.success() {
            return Err(cmd_failed(format!("lume delete {vm}"), &out));
        }
        Ok(HostActionResult {
            host_id: self.id.clone(),
            provider: HostProviderKind::Lume,
            action: "destroy".into(),
            ok: true,
            detail: output_summary(&out),
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }
}

// ============================================================================
// 8. AgentSimHostProvider (`Developing-Gamer/agent-sim` v0.4.1, Apache-2.0 —
//    `x86sim`-based VM-less Linux AI agent layer, NOT a macOS VM)
// ============================================================================

pub struct AgentSimHostProvider {
    id: String,
    cfg: HostConfig,
}

impl AgentSimHostProvider {
    pub fn new(id: impl Into<String>, cfg: HostConfig) -> Self {
        Self { id: id.into(), cfg }
    }

    async fn run_agent_sim(&self, args: &str) -> Result<Output> {
        let cmdline = format!("agent-sim {args}");
        run_provider_shell(
            self.cfg.provider_ssh_target.as_deref(),
            &cmdline,
            CMD_TIMEOUT,
        )
        .await
    }
}

#[async_trait]
impl HostProvider for AgentSimHostProvider {
    fn host_id(&self) -> &str {
        &self.id
    }

    fn kind(&self) -> HostProviderKind {
        HostProviderKind::AgentSim
    }

    async fn status(&self) -> Result<HostStatusReport> {
        let started = Instant::now();
        let out = self.run_agent_sim("status").await;
        let (state, detail) = match out {
            Ok(o) if o.status.success() => {
                let txt = String::from_utf8_lossy(&o.stdout).trim().to_string();
                let st = parse_agent_sim_status(&txt, self.cfg.vm_name.as_deref());
                (st, txt)
            }
            Ok(o) => (HostState::Stopped, output_summary(&o)),
            Err(e) => (HostState::Unknown, e.to_string()),
        };
        Ok(HostStatusReport {
            host_id: self.id.clone(),
            provider: HostProviderKind::AgentSim,
            state,
            ssh_ready: None,
            detail,
            latency_ms: started.elapsed().as_millis() as u64,
            checked_at: Utc::now().to_rfc3339(),
        })
    }

    async fn up(&self, wait_ssh: bool) -> Result<HostActionResult> {
        let started = Instant::now();
        let args = match self.cfg.vm_name.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(dev) => {
                validate_safe_identifier("vm_name", dev)?;
                format!("-d {} up", shell_quote(dev))
            }
            None => "up".to_string(),
        };
        let out = self.run_agent_sim(&args).await?;
        if !out.status.success() {
            return Err(cmd_failed(format!("agent-sim {args}"), &out));
        }
        let mut detail = output_summary(&out);
        if wait_ssh && self.cfg.transport == HostTransport::Ssh {
            wait_for_ssh(&self.cfg).await?;
            detail = format!("{detail}; ssh ready");
        }
        Ok(HostActionResult {
            host_id: self.id.clone(),
            provider: HostProviderKind::AgentSim,
            action: "up".into(),
            ok: true,
            detail,
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    async fn park(&self) -> Result<HostActionResult> {
        self.stop(false).await
    }

    async fn stop(&self, _force: bool) -> Result<HostActionResult> {
        let started = Instant::now();
        let args = match self.cfg.vm_name.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(dev) => {
                validate_safe_identifier("vm_name", dev)?;
                format!("-d {} down", shell_quote(dev))
            }
            None => "down".to_string(),
        };
        let out = self.run_agent_sim(&args).await?;
        if !out.status.success() {
            return Err(cmd_failed(format!("agent-sim {args}"), &out));
        }
        Ok(HostActionResult {
            host_id: self.id.clone(),
            provider: HostProviderKind::AgentSim,
            action: "stop".into(),
            ok: true,
            detail: output_summary(&out),
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    async fn snapshot(&self, name: &str) -> Result<HostActionResult> {
        let started = Instant::now();
        validate_safe_identifier("snapshot", name)?;
        let args = match self.cfg.vm_name.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(dev) => {
                validate_safe_identifier("vm_name", dev)?;
                format!(
                    "snapshot-phone -d {} save {}",
                    shell_quote(dev),
                    shell_quote(name)
                )
            }
            None => format!("snapshot-phone save {}", shell_quote(name)),
        };
        let out = self.run_agent_sim(&args).await?;
        if !out.status.success() {
            return Err(cmd_failed(format!("agent-sim {args}"), &out));
        }
        Ok(HostActionResult {
            host_id: self.id.clone(),
            provider: HostProviderKind::AgentSim,
            action: format!("snapshot:{name}"),
            ok: true,
            detail: output_summary(&out),
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    async fn rollback(&self, name: &str) -> Result<HostActionResult> {
        let started = Instant::now();
        validate_safe_identifier("snapshot", name)?;
        let args = match self.cfg.vm_name.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(dev) => {
                validate_safe_identifier("vm_name", dev)?;
                format!(
                    "snapshot-phone -d {} restore {}",
                    shell_quote(dev),
                    shell_quote(name)
                )
            }
            None => format!("snapshot-phone restore {}", shell_quote(name)),
        };
        let out = self.run_agent_sim(&args).await?;
        if !out.status.success() {
            return Err(cmd_failed(format!("agent-sim {args}"), &out));
        }
        Ok(HostActionResult {
            host_id: self.id.clone(),
            provider: HostProviderKind::AgentSim,
            action: format!("rollback:{name}"),
            ok: true,
            detail: output_summary(&out),
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }

    async fn clone_from_template(&self, new_id: &str) -> Result<HostActionResult> {
        Err(IosmuxError::Unsupported {
            driver: format!("agent-sim:{}", self.id),
            op: format!("clone({new_id}) - use agent-sim setup --device {new_id}"),
        })
    }

    async fn destroy(&self) -> Result<HostActionResult> {
        self.stop(true).await
    }
}

fn strip_ansi_csi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for ch in chars.by_ref() {
                if ('@'..='~').contains(&ch) {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn classify_agent_sim_state_text(raw_state: &str) -> HostState {
    let st = raw_state.trim().to_ascii_lowercase();
    if st.is_empty() {
        return HostState::Stopped;
    }
    // Check paused/frozen BEFORE `running`: in `agent-sim v0.4.x`, paused phones print
    // `"running (paused while nobody uses it; the next command wakes it)"`.
    if st.contains("paused") || st.contains("frozen") || st.contains("suspended") {
        return HostState::Paused;
    }
    // Check transitional/degraded states BEFORE `ready`/`running`: in `agent-sim v0.4.x`,
    // booting phones print `"starting (ready within half a minute or so; ...)"`.
    if st.starts_with("starting")
        || st.starts_with("booting")
        || st.starts_with("recovering")
        || st.starts_with("hung")
        || st.starts_with("touch input down")
    {
        return HostState::Unknown;
    }
    // Check explicit stopped/non-running states before positive matches so phrases like
    // `"not running"` or `"saved (snapshot-phone)"` never misclassify as `Running`.
    if st.contains("not running")
        || st.contains("not ready")
        || st.contains("no running")
        || st.contains("no phones")
        || st.starts_with("stopped")
        || st.starts_with("saved")
        || st.starts_with("crashed")
        || st == "off"
        || st == "down"
    {
        return HostState::Stopped;
    }
    if st == "running"
        || st.starts_with("running ")
        || st == "booted"
        || st.starts_with("booted ")
        || st == "ready"
        || st.starts_with("ready ")
        || st == "on"
    {
        return HostState::Running;
    }
    HostState::Unknown
}

fn parse_agent_sim_json_status(val: &Value, filter: Option<&str>) -> Option<HostState> {
    let items: Vec<&Value> = match val {
        Value::Array(arr) => arr.iter().collect(),
        Value::Object(map) => {
            if let Some(arr) = map
                .get("devices")
                .or_else(|| map.get("phones"))
                .and_then(Value::as_array)
            {
                arr.iter().collect()
            } else {
                vec![val]
            }
        }
        _ => return None,
    };

    let mut saw_running = false;
    let mut saw_paused = false;
    let mut saw_unknown = false;
    for item in items {
        let name = item
            .get("name")
            .or_else(|| item.get("device"))
            .or_else(|| item.get("id"))
            .and_then(Value::as_str);
        if let Some(target) = filter
            && name != Some(target)
        {
            continue;
        }
        let state = if let Some(s) = item
            .get("state")
            .or_else(|| item.get("status"))
            .and_then(Value::as_str)
        {
            classify_agent_sim_state_text(s)
        } else if let Some(b) = item.get("running").and_then(Value::as_bool) {
            if b {
                HostState::Running
            } else {
                HostState::Stopped
            }
        } else {
            HostState::Unknown
        };
        match state {
            HostState::Running => saw_running = true,
            HostState::Paused => saw_paused = true,
            HostState::Unknown => saw_unknown = true,
            HostState::Stopped => {}
        }
    }
    if saw_running {
        Some(HostState::Running)
    } else if saw_paused {
        Some(HostState::Paused)
    } else if saw_unknown {
        Some(HostState::Unknown)
    } else {
        Some(HostState::Stopped)
    }
}

/// Parse `agent-sim status` output (`Developing-Gamer/agent-sim v0.4.x`).
///
/// Handles:
/// - Tab-separated rows (`<name>\t<state>\t<model>`), including v0.4.x compound states such as
///   `"running (paused while nobody uses it; ...)"` (-> `Paused`),
///   `"starting (ready within half a minute or so; ...)"` (-> `Unknown`),
///   `"recovering (...)"` / `"hung (...)"` / `"touch input down (...)"` (-> `Unknown`),
///   `"saved (snapshot-phone)"` / `"crashed (...)"` / `"stopped"` (-> `Stopped`)
/// - Optional ANSI escape codes, header lines (`NAME\tSTATE\tMODEL`), and JSON payloads
/// - Strict `device_filter` isolation so unmatched filters never leak another phone's state
pub fn parse_agent_sim_status(output: &str, device_filter: Option<&str>) -> HostState {
    let cleaned = strip_ansi_csi(output);
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return HostState::Stopped;
    }
    let filter = device_filter.map(str::trim).filter(|s| !s.is_empty());

    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && let Ok(val) = serde_json::from_str::<Value>(trimmed)
        && let Some(st) = parse_agent_sim_json_status(&val, filter)
    {
        return st;
    }

    let mut saw_any = false;
    let mut saw_tabular = false;
    let mut saw_running = false;
    let mut saw_paused = false;
    let mut saw_unknown = false;
    for line in trimmed.lines() {
        let cols: Vec<&str> = line.split('\t').map(str::trim).collect();
        if cols.len() < 2 {
            continue;
        }
        // Skip optional TSV header row (`NAME\tSTATE\tMODEL` / `DEVICE\tSTATUS\t...`).
        let c0_low = cols[0].to_ascii_lowercase();
        let c1_low = cols[1].to_ascii_lowercase();
        if matches!(c0_low.as_str(), "name" | "device" | "id")
            && matches!(c1_low.as_str(), "state" | "status")
        {
            saw_tabular = true;
            continue;
        }
        saw_tabular = true;
        if let Some(target) = filter
            && cols[0] != target
        {
            continue;
        }
        saw_any = true;
        match classify_agent_sim_state_text(cols[1]) {
            HostState::Running => saw_running = true,
            HostState::Paused => saw_paused = true,
            HostState::Unknown => saw_unknown = true,
            HostState::Stopped => {}
        }
    }
    if saw_running {
        HostState::Running
    } else if saw_paused {
        HostState::Paused
    } else if saw_unknown {
        HostState::Unknown
    } else if saw_any {
        HostState::Stopped
    } else if filter.is_some() || saw_tabular {
        // Never fall back to scanning raw output when a specific device was requested
        // (or tabular output was already parsed), so another device's state cannot leak.
        HostState::Stopped
    } else {
        classify_agent_sim_state_text(trimmed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixListener;

    #[test]
    fn parses_proxmox_qm_status_variants() {
        assert_eq!(
            parse_proxmox_qm_status("status: running\n"),
            HostState::Running
        );
        assert_eq!(
            parse_proxmox_qm_status("status: paused\n"),
            HostState::Paused
        );
        assert_eq!(
            parse_agent_sim_status(
                "sim-main\tstopped\tiPhone18,1\nwatch\trunning\tWatch8,1\n",
                None
            ),
            HostState::Running
        );
        assert_eq!(
            parse_agent_sim_status(
                "sim-main\tstopped\tiPhone18,1\nwatch\trunning\tWatch8,1\n",
                Some("sim-main")
            ),
            HostState::Stopped
        );
        // Unmatched device filter must NOT leak another device's running state
        assert_eq!(
            parse_agent_sim_status("watch\trunning\tWatch8,1\n", Some("missing-device")),
            HostState::Stopped
        );
        assert_eq!(
            parse_proxmox_qm_status("status: stopped\n"),
            HostState::Stopped
        );
        assert_eq!(
            parse_proxmox_qm_status("error: no such VM"),
            HostState::Unknown
        );
    }

    #[test]
    fn parses_tart_list_json_variants() {
        let sample = r#"[
            {"Name": "sequoia-xcode", "State": "running", "Running": true},
            {"Name": "sonoma-clean", "State": "suspended", "Running": false},
            {"Name": "ventura-old", "State": "stopped", "Running": false}
        ]"#;
        assert_eq!(
            parse_tart_list_state(sample, "sequoia-xcode"),
            Some(HostState::Running)
        );
        assert_eq!(
            parse_tart_list_state(sample, "sonoma-clean"),
            Some(HostState::Paused)
        );
        assert_eq!(
            parse_tart_list_state(sample, "ventura-old"),
            Some(HostState::Stopped)
        );
        assert_eq!(parse_tart_list_state(sample, "missing"), None);

        let lume_sample = r#"[
            {"name": "macos-sequoia", "status": "running"},
            {"name": "macos-idle", "status": "stopped"}
        ]"#;
        assert_eq!(
            parse_lume_ls_state(lume_sample, "macos-sequoia"),
            Some(HostState::Running)
        );
        assert_eq!(
            parse_lume_ls_state(lume_sample, "macos-idle"),
            Some(HostState::Stopped)
        );
        assert_eq!(parse_lume_ls_state(lume_sample, "missing"), None);
    }

    #[test]
    fn tart_provider_vsock_socket_builder_env_and_validation() {
        assert_eq!(
            tart_run_args("tahoe-ci", None).unwrap(),
            vec!["tart", "run", "--no-graphics", "tahoe-ci"]
        );
        assert_eq!(
            tart_run_args("tahoe-ci", Some("4000")).unwrap(),
            vec![
                "tart",
                "run",
                "--no-graphics",
                "--vsock-socket",
                "4000",
                "tahoe-ci"
            ]
        );
        let cmd = tart_run_command("tahoe-ci", Some("4000")).unwrap();
        assert!(cmd.contains("nohup tart run --no-graphics --vsock-socket 4000 tahoe-ci"));
        assert!(cmd.contains(">/tmp/iosmux-tart-tahoe-ci.log 2>&1 &"));

        // Builder method sets vsock_socket and threads it into `build_run_command`
        let cfg = HostConfig {
            provider: HostProviderKind::Tart,
            vm_name: Some("macos-27".to_string()),
            ..Default::default()
        };
        let prov = TartHostProvider::new("mac-tart", cfg).with_vsock_socket("4242");
        assert_eq!(prov.vsock_socket(), Some("4242"));
        let built = prov.build_run_command().unwrap();
        assert!(built.contains("--vsock-socket 4242"));

        // Env lookup precedence: IOSMUX_TART_VSOCK_SOCKET > TART_VSOCK_SOCKET
        let from_primary = resolve_tart_vsock_socket_from(|k| match k {
            TART_VSOCK_SOCKET_ENV => Some("5001".to_string()),
            TART_VSOCK_SOCKET_FALLBACK_ENV => Some("5002".to_string()),
            _ => None,
        });
        assert_eq!(from_primary.as_deref(), Some("5001"));
        let from_fallback = resolve_tart_vsock_socket_from(|k| match k {
            TART_VSOCK_SOCKET_FALLBACK_ENV => Some("5002".to_string()),
            _ => None,
        });
        assert_eq!(from_fallback.as_deref(), Some("5002"));

        // Reject unusable/reserved/unsafe vsock specs
        assert!(validate_tart_vsock_spec("").is_err());
        assert!(validate_tart_vsock_spec("0").is_err());
        assert!(validate_tart_vsock_spec("8080").is_err());
        assert!(validate_tart_vsock_spec("4294967295").is_err());
        assert!(validate_tart_vsock_spec("--evil").is_err());
        assert!(validate_tart_vsock_spec("4000; rm -rf /").is_err());
        assert!(validate_tart_vsock_spec("4000:/tmp/tart.sock").is_ok());
    }

    #[test]
    fn lume_provider_telemetry_suppression_shutdown_fallback_and_unattended() {
        assert_eq!(
            lume_shell_command("ls --format json"),
            "LUME_TELEMETRY_ENABLED=0 lume ls --format json"
        );
        let run_cmd = lume_run_command("macos-tahoe").unwrap();
        assert!(
            run_cmd.starts_with("LUME_TELEMETRY_ENABLED=0 nohup lume run macos-tahoe --no-display")
        );

        // Graceful shutdown vs force stop
        assert_eq!(
            lume_stop_command("macos-tahoe", false).unwrap(),
            "LUME_TELEMETRY_ENABLED=0 lume shutdown macos-tahoe"
        );
        assert_eq!(
            lume_stop_command("macos-tahoe", true).unwrap(),
            "LUME_TELEMETRY_ENABLED=0 lume stop macos-tahoe"
        );

        // Older `lume` unsupported-shutdown detection
        assert!(is_lume_shutdown_unsupported(
            "Error: Unexpected argument 'shutdown'\nUsage: lume <subcommand>"
        ));
        assert!(is_lume_shutdown_unsupported(
            "Error: unknown subcommand 'shutdown'"
        ));
        assert!(!is_lume_shutdown_unsupported(
            "Error: VM 'macos-tahoe' not found"
        ));
        assert!(!is_lume_shutdown_unsupported(
            "Error: guest did not respond to ACPI"
        ));

        // Unattended Tahoe creation helper
        assert_eq!(
            lume_create_unattended_command("ci-tahoe", "tahoe").unwrap(),
            "LUME_TELEMETRY_ENABLED=0 lume create ci-tahoe --unattended tahoe"
        );
        assert_eq!(
            lume_create_unattended_command("ci-tahoe", "").unwrap(),
            "LUME_TELEMETRY_ENABLED=0 lume create ci-tahoe --unattended tahoe"
        );
        assert_eq!(
            lume_create_unattended_command("ci-custom", "./presets/tahoe.yml").unwrap(),
            "LUME_TELEMETRY_ENABLED=0 lume create ci-custom --unattended ./presets/tahoe.yml"
        );
        assert!(lume_create_unattended_command("ci;bad", "tahoe").is_err());
        assert!(lume_create_unattended_command("ci-tahoe", "--evil").is_err());
        assert!(lume_create_unattended_command("ci-tahoe", "tahoe; id").is_err());
    }

    #[test]
    fn parses_agent_sim_v0_4_status_variants_resiliently() {
        // v0.4.x exact PAUSED string starts with "running (paused ...)" — must classify as Paused
        assert_eq!(
            parse_agent_sim_status(
                "default\trunning (paused while nobody uses it; the next command wakes it)\tiPhone18,1\n",
                Some("default")
            ),
            HostState::Paused
        );
        // v0.4.x exact STARTING string mentions "ready within half a minute" — must NOT classify as Running
        assert_eq!(
            parse_agent_sim_status(
                "default\tstarting (ready within half a minute or so; `agent-sim up` would start it over)\tiPhone18,1\n",
                Some("default")
            ),
            HostState::Unknown
        );
        // Degraded / recovering / hung / crashed / saved-snapshot states
        assert_eq!(
            parse_agent_sim_status(
                "default\thung (SpringBoard does not answer; `agent-sim up` restarts it)\tiPhone18,1\n",
                Some("default")
            ),
            HostState::Unknown
        );
        assert_eq!(
            parse_agent_sim_status(
                "default\trecovering (its touch input stopped; the watchdog is bringing it back)\tiPhone18,1\n",
                Some("default")
            ),
            HostState::Unknown
        );
        assert_eq!(
            parse_agent_sim_status(
                "default\tcrashed (Darling's server exited; `agent-sim up` restarts it)\tiPhone18,1\n",
                Some("default")
            ),
            HostState::Stopped
        );
        assert_eq!(
            parse_agent_sim_status("snap-clean\tsaved (snapshot-phone)\tiPhone18,1\n", None),
            HostState::Stopped
        );
        // Empty / no phones yet / negative text must NOT match Running
        assert_eq!(
            parse_agent_sim_status("no phones yet: run scripts/setup-vm.sh\n", None),
            HostState::Stopped
        );
        assert_eq!(
            parse_agent_sim_status("simulator is not running\n", None),
            HostState::Stopped
        );
        assert_eq!(parse_agent_sim_status("", None), HostState::Stopped);
        // ANSI colored output + TSV header row
        assert_eq!(
            parse_agent_sim_status(
                "NAME\tSTATE\tMODEL\nsim-1\t\x1b[32mrunning\x1b[0m\tiPhone18,1\n",
                Some("sim-1")
            ),
            HostState::Running
        );
        // JSON payload with filter isolation
        let json_out =
            r#"{"devices":[{"name":"a","state":"running"},{"name":"b","state":"stopped"}]}"#;
        assert_eq!(
            parse_agent_sim_status(json_out, Some("a")),
            HostState::Running
        );
        assert_eq!(
            parse_agent_sim_status(json_out, Some("b")),
            HostState::Stopped
        );
        assert_eq!(
            parse_agent_sim_status(json_out, Some("missing")),
            HostState::Stopped
        );
    }

    #[test]
    fn rejects_unsafe_identifiers() {
        assert!(validate_safe_identifier("snapshot", "clean-xcode_26.5").is_ok());
        assert!(validate_safe_identifier("snapshot", "").is_err());
        assert!(validate_safe_identifier("snapshot", "foo; rm -rf /").is_err());
        assert!(validate_safe_identifier("snapshot", "../escape").is_err());
    }

    #[tokio::test]
    async fn qemu_provider_round_trips_qmp_lifecycle() {
        // Use `/tmp` on Unix so the socket path stays well below macOS `SUN_LEN` (104B).
        let base = if cfg!(unix) {
            std::path::PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        };
        let dir = base.join(format!("im-hq-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let sock_path = dir.join("test.qmp");
        let _ = std::fs::remove_file(&sock_path);

        let listener = UnixListener::bind(&sock_path).unwrap();
        let state = std::sync::Arc::new(std::sync::Mutex::new((true, "running".to_string())));
        let srv_state = state.clone();

        let server = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let _ = w.write_all(b"{\"QMP\":{\"version\":{}}}\r\n").await;
                let mut line = String::new();
                while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                    let v: Value = serde_json::from_str(line.trim()).unwrap_or(Value::Null);
                    let exec = v.get("execute").and_then(Value::as_str).unwrap_or("");
                    let resp = match exec {
                        "qmp_capabilities" => json!({"return": {}}),
                        "query-status" => {
                            let (run, st) = srv_state.lock().unwrap().clone();
                            json!({"return": {"running": run, "status": st}})
                        }
                        "stop" => {
                            *srv_state.lock().unwrap() = (false, "paused".to_string());
                            json!({"return": {}})
                        }
                        "cont" => {
                            *srv_state.lock().unwrap() = (true, "running".to_string());
                            json!({"return": {}})
                        }
                        "human-monitor-command" => {
                            let cmdline = v
                                .get("arguments")
                                .and_then(|a| a.get("command-line"))
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            json!({"return": format!("ok:{cmdline}")})
                        }
                        _ => json!({"return": {}}),
                    };
                    let _ = w.write_all(format!("{resp}\r\n").as_bytes()).await;
                    line.clear();
                }
            }
        });

        let cfg = HostConfig {
            transport: HostTransport::Local,
            provider: HostProviderKind::Qemu,
            qmp_socket: Some(sock_path.display().to_string()),
            ..Default::default()
        };
        let prov = build_host_provider("test-qemu", &cfg);

        let st1 = prov.status().await.unwrap();
        assert_eq!(st1.state, HostState::Running);

        let pk = prov.park().await.unwrap();
        assert!(pk.ok);

        let st2 = prov.status().await.unwrap();
        assert_eq!(st2.state, HostState::Paused);

        let up = prov.up(false).await.unwrap();
        assert!(up.ok);

        let snap = prov.snapshot("baseline-1").await.unwrap();
        assert!(snap.detail.contains("ok:savevm baseline-1"));

        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn custom_provider_executes_hooks_safely() {
        let cfg = HostConfig {
            transport: HostTransport::Local,
            provider: HostProviderKind::Custom,
            status_cmd: Some("echo running".to_string()),
            snapshot_cmd: Some("echo snap-{host}-{snapshot}".to_string()),
            ..Default::default()
        };
        let prov = build_host_provider("ec2-mac", &cfg);
        let st = prov.status().await.unwrap();
        assert_eq!(st.state, HostState::Running);
        let snap = prov.snapshot("pre_qa").await.unwrap();
        assert!(snap.detail.contains("snap-ec2-mac-pre_qa"));
    }

    #[tokio::test]
    async fn qemu_provider_fails_closed_on_qmp_timeout_transitional_states_and_live_pid() {
        let base = if cfg!(unix) {
            std::path::PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        };
        let dir = base.join(format!("im-hq-fence-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let launch_marker = dir.join("cold-launched.marker");

        // Case 1: Stalled/busy QMP socket (timeout) must NOT collapse into Stopped or cold-launch!
        let busy_sock = dir.join("busy.qmp");
        let busy_listener = UnixListener::bind(&busy_sock).unwrap();
        let busy_srv = tokio::spawn(async move {
            loop {
                let Ok((_stream, _)) = busy_listener.accept().await else {
                    break;
                };
                // Hold connection open without sending QMP greeting -> forces Timeout.
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
        let cfg_busy = HostConfig {
            transport: HostTransport::Local,
            provider: HostProviderKind::Qemu,
            qmp_socket: Some(busy_sock.display().to_string()),
            launch_cmd: Some(format!("touch {}", launch_marker.display())),
            ..Default::default()
        };
        let prov_busy = QemuHostProvider::new("qemu-busy", cfg_busy)
            .with_qmp_timeout(Duration::from_millis(120));
        let st_busy = prov_busy.status().await.unwrap();
        assert_eq!(
            st_busy.state,
            HostState::Unknown,
            "busy QMP timeout must report Unknown, not Stopped"
        );
        let up_err = prov_busy.up(false).await.unwrap_err();
        assert!(
            matches!(up_err, IosmuxError::PhaseViolation { .. }),
            "expected PhaseViolation on busy QMP timeout, got {up_err:?}"
        );
        assert!(
            !launch_marker.exists(),
            "launch_cmd must NOT execute when QMP times out"
        );
        busy_srv.abort();

        // Case 2: Transitional QMP states (`prelaunch`, `inmigrate`, `shutdown`, `finish-migrate`)
        // must report Unknown and fail closed on `up()`.
        for trans in ["prelaunch", "inmigrate", "shutdown", "finish-migrate"] {
            let trans_sock = dir.join(format!("{trans}.qmp"));
            let listener = UnixListener::bind(&trans_sock).unwrap();
            let trans_status = trans.to_string();
            let srv = tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    let (r, mut w) = stream.into_split();
                    let mut reader = BufReader::new(r);
                    let _ = w.write_all(b"{\"QMP\":{\"version\":{}}}\r\n").await;
                    let mut line = String::new();
                    while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                        let v: Value = serde_json::from_str(line.trim()).unwrap_or(Value::Null);
                        let exec = v.get("execute").and_then(Value::as_str).unwrap_or("");
                        let resp = if exec == "query-status" {
                            json!({"return": {"running": false, "status": trans_status}})
                        } else {
                            json!({"return": {}})
                        };
                        let _ = w.write_all(format!("{resp}\r\n").as_bytes()).await;
                        line.clear();
                    }
                }
            });
            let cfg_t = HostConfig {
                transport: HostTransport::Local,
                provider: HostProviderKind::Qemu,
                qmp_socket: Some(trans_sock.display().to_string()),
                launch_cmd: Some(format!("touch {}", launch_marker.display())),
                ..Default::default()
            };
            let prov_t =
                QemuHostProvider::new("qemu-trans", cfg_t).with_qmp_timeout(Duration::from_secs(2));
            let st_t = prov_t.status().await.unwrap();
            assert_eq!(
                st_t.state,
                HostState::Unknown,
                "transitional QMP state `{trans}` must report Unknown"
            );
            assert!(
                matches!(
                    prov_t.up(false).await,
                    Err(IosmuxError::PhaseViolation { .. })
                ),
                "transitional QMP state `{trans}` must fail closed on up()"
            );
            assert!(!launch_marker.exists());
            srv.abort();
        }

        // Case 3a: Stale companion PID file pointing to a recycled non-QEMU PID (this test
        // process) MUST be ignored so stale `qemu.pid` cannot permanently wedge `status()`/`up()`.
        let stale_pid_sock = dir.join("stalepid.qmp");
        let stale_pid_file = dir.join("stalepid.pid");
        std::fs::write(&stale_pid_file, std::process::id().to_string()).unwrap();
        let cfg_stale_pid = HostConfig {
            transport: HostTransport::Local,
            provider: HostProviderKind::Qemu,
            qmp_socket: Some(stale_pid_sock.display().to_string()),
            launch_cmd: Some(format!("touch {}", launch_marker.display())),
            ..Default::default()
        };
        let prov_stale_pid = QemuHostProvider::new("qemu-stale-pid", cfg_stale_pid);
        assert_eq!(
            prov_stale_pid.detect_live_qemu_pid(&stale_pid_sock.display().to_string()),
            None,
            "recycled non-QEMU PID must not be treated as a live QEMU process"
        );
        assert_eq!(
            prov_stale_pid.status().await.unwrap().state,
            HostState::Stopped
        );

        // Case 3b: Missing QMP socket with a genuine live QEMU/vphone companion PID MUST fail closed.
        // Use a compound command (`sleep 10; true`) so macOS `/bin/sh` (bash) does not tail-exec
        // `sleep` and drop the `qemu-system-aarch64` argv[0] before `status()` inspects `ps`.
        struct KillOnDrop(std::process::Child);
        impl Drop for KillOnDrop {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let pid_sock = dir.join("livepid.qmp");
        let pid_file = dir.join("livepid.pid");
        let fake_qemu = KillOnDrop(
            std::process::Command::new("sh")
                .args(["-c", "sleep 10; true", "qemu-system-aarch64"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn fake qemu child"),
        );
        std::fs::write(&pid_file, fake_qemu.0.id().to_string()).unwrap();
        let cfg_pid = HostConfig {
            transport: HostTransport::Local,
            provider: HostProviderKind::Qemu,
            qmp_socket: Some(pid_sock.display().to_string()),
            launch_cmd: Some(format!("touch {}", launch_marker.display())),
            ..Default::default()
        };
        let prov_pid = QemuHostProvider::new("qemu-pid", cfg_pid);
        assert_eq!(
            prov_pid.detect_live_qemu_pid(&pid_sock.display().to_string()),
            Some(fake_qemu.0.id())
        );
        assert_eq!(prov_pid.status().await.unwrap().state, HostState::Unknown);
        assert!(matches!(
            prov_pid.up(false).await,
            Err(IosmuxError::PhaseViolation { .. })
        ));
        assert!(!launch_marker.exists());
        drop(fake_qemu);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
