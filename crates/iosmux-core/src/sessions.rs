//! Unified managed background service & SSH tunnel registry for `iosmux`.
//!
//! Tracks long-running preview, streaming, debug-proxy, and mock servers
//! (`serve-sim`, `tapflow`, `peek`, `webkit`, `x86sim-hub`, `mitmproxy`) in a
//! single persistent JSON registry (`~/.cache/iosmux/services.json`), with:
//! - Automatic SSH `-L` local port forwarding when a service is launched on a
//!   remote macOS/`macbox` host (so Linux browsers & agents always connect to
//!   `http://127.0.0.1:<local_port>`).
//! - Clean lifecycle management (`start`, `list`, `stop`, `stop all`, `logs`,
//!   `probe`) and dead-PID detection across CLI and MCP invocations.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio::process::Command;

use crate::ecosystem::{
    build_peek_command, build_serve_sim_command, build_tapflow_command, build_webkit_proxy_command,
    probe_http_get_text,
};
use crate::error::{IosmuxError, Result};
use crate::shell::{shell_escape, validate_ssh_host};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ServiceBackend {
    ServeSim,
    Tapflow,
    Peek,
    Webkit,
    X86SimHub,
}

impl ServiceBackend {
    pub fn parse_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "serve-sim" | "servesim" => Some(Self::ServeSim),
            "tapflow" => Some(Self::Tapflow),
            "peek" => Some(Self::Peek),
            "webkit" | "iwdp" | "ios-webkit-debug-proxy" => Some(Self::Webkit),
            "x86sim-hub" | "hub" | "x86sim" => Some(Self::X86SimHub),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ServeSim => "serve-sim",
            Self::Tapflow => "tapflow",
            Self::Peek => "peek",
            Self::Webkit => "webkit",
            Self::X86SimHub => "x86sim-hub",
        }
    }

    pub fn default_port(&self) -> u16 {
        match self {
            Self::ServeSim => 3200,
            Self::Tapflow => 4000,
            Self::Peek => 8766,
            Self::Webkit => 9221,
            Self::X86SimHub => 7380,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceStartSpec {
    pub backend: ServiceBackend,
    /// Optional explicit service ID (defaults to `<backend>-<port>`).
    #[serde(default)]
    pub id: Option<String>,
    /// Local loopback port exposed on this machine (auto-forwarded via SSH `-L` when `ssh_host` is set).
    #[serde(default)]
    pub port: Option<u16>,
    /// Optional remote port on `ssh_host` (defaults to `port` or backend default).
    #[serde(default)]
    pub remote_port: Option<u16>,
    /// Optional target simulator/device UDID.
    #[serde(default)]
    pub udid: Option<String>,
    /// Optional project directory (used by `peek dev`).
    #[serde(default)]
    pub project_dir: Option<String>,
    /// Optional SSH host (e.g. `macbox`) to run the service on with automatic SSH `-L` forwarding.
    #[serde(default)]
    pub ssh_host: Option<String>,
    /// Extra CLI arguments appended to the backend command.
    #[serde(default)]
    pub extra_args: Vec<String>,
    /// Optional explicit log file path.
    #[serde(default)]
    pub log_path: Option<PathBuf>,
    /// Disable automatic SSH `-L` port forwarding when `ssh_host` is set.
    #[serde(default)]
    pub no_tunnel: bool,
}

fn is_false_bool(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedService {
    pub id: String,
    pub backend: ServiceBackend,
    /// Local process PID (or remote PID when `ssh_host` is set).
    pub pid: u32,
    /// Local SSH `-L` tunnel PID when forwarding from a remote `ssh_host`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnel_pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh_host: Option<String>,
    pub log_path: String,
    pub command: Vec<String>,
    pub started_at: String,
    #[serde(default)]
    pub alive: bool,
    /// Set to `true` if a `stop_managed_service` kill attempt failed and the service entry
    /// was preserved in the registry instead of being prematurely deleted.
    #[serde(default, skip_serializing_if = "is_false_bool")]
    pub stop_failed: bool,
    /// Last stop/kill failure diagnostic when `stop_failed` is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_error: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct ServiceRegistryFile {
    services: BTreeMap<String, ManagedService>,
}

pub fn default_service_registry_path() -> PathBuf {
    if let Ok(dir) = std::env::var("IOSMUX_STATE_DIR")
        && !dir.trim().is_empty()
    {
        return PathBuf::from(dir).join("services.json");
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home)
            .join(".cache")
            .join("iosmux")
            .join("services.json");
    }
    std::env::temp_dir().join("iosmux-services.json")
}

static SVC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn registry_lock_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

struct RegistryLockGuard {
    #[cfg(unix)]
    file: std::fs::File,
}

#[cfg(unix)]
impl Drop for RegistryLockGuard {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        // SAFETY: `self.file` is a valid open file descriptor held for the lifetime of this guard.
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn lock_registry(path: &Path) -> Result<RegistryLockGuard> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let lock_path = registry_lock_path(path);
        let file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;
        // SAFETY: `file` is a valid open file descriptor.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(IosmuxError::Io(std::io::Error::last_os_error()));
        }
        Ok(RegistryLockGuard { file })
    }
    #[cfg(not(unix))]
    {
        Ok(RegistryLockGuard {})
    }
}

fn load_registry(path: &Path) -> ServiceRegistryFile {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return ServiceRegistryFile::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

fn save_registry(path: &Path, reg: &ServiceRegistryFile) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let nanos = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let seq = SVC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("json.tmp.{}.{nanos}.{seq}", std::process::id()));
    let data = serde_json::to_string_pretty(reg)?;
    std::fs::write(&tmp, data)?;
    let _ = std::fs::File::open(&tmp).and_then(|f| f.sync_all());
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn validate_service_id(id: &str) -> Result<String> {
    let trimmed = id.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains('\0')
    {
        return Err(IosmuxError::Config(format!(
            "invalid managed service id `{id}` (must be non-empty and must not contain `/`, `\\`, or `..`)"
        )));
    }
    Ok(trimmed.to_string())
}

fn is_managed_service_alive(svc: &ManagedService) -> bool {
    if svc.ssh_host.is_some() {
        svc.tunnel_pid
            .map(is_local_pid_alive)
            .unwrap_or(svc.pid > 0)
    } else {
        is_local_pid_alive(svc.pid)
    }
}

/// Resolve the local host's name for scoping local PID liveness checks.
/// Checks `HOSTNAME`, then `/etc/hostname`, then `libc::gethostname`, falling back to `"localhost"`.
pub fn local_hostname() -> String {
    static CACHED: OnceLock<String> = OnceLock::new();
    CACHED
        .get_or_init(|| {
            if let Ok(h) = std::env::var("HOSTNAME") {
                let trimmed = h.trim();
                if !trimmed.is_empty() {
                    return trimmed.to_string();
                }
            }
            if let Ok(raw) = std::fs::read_to_string("/etc/hostname") {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    return trimmed.to_string();
                }
            }
            #[cfg(unix)]
            {
                let mut buf = [0u8; 256];
                let rc = unsafe {
                    libc::gethostname(buf.as_mut_ptr().cast::<libc::c_char>(), buf.len())
                };
                if rc == 0 {
                    buf[buf.len() - 1] = 0;
                    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
                    let s = String::from_utf8_lossy(&buf[..end]);
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        return trimmed.to_string();
                    }
                }
            }
            "localhost".to_string()
        })
        .clone()
}

/// Parse Linux `/proc/<pid>/stat` content into `(state, starttime_ticks)`.
///
/// Correctly handles process `comm` names containing spaces or parentheses by locating the
/// **last** `)` delimiter before parsing field 3 (`state`) and field 22 (`starttime`).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_proc_stat(contents: &str) -> Option<(char, u64)> {
    let open_paren = contents.find('(')?;
    let close_paren = contents.rfind(')')?;
    if close_paren <= open_paren {
        return None;
    }
    let after = contents.get(close_paren + 1..)?.trim_start();
    let fields: Vec<&str> = after.split_ascii_whitespace().collect();
    // After `)`, fields[0] is field 3 (state) and fields[19] is field 22 (starttime).
    let state_field = fields.first().copied()?;
    if state_field.len() != 1 {
        return None;
    }
    let state = state_field.chars().next()?;
    let start_ticks = fields.get(19)?.parse::<u64>().ok()?;
    Some((state, start_ticks))
}

#[cfg(any(target_os = "linux", test))]
#[inline]
fn is_proc_stat_dead_state(state: char) -> bool {
    matches!(state, 'Z' | 'X' | 'x')
}

#[cfg(unix)]
fn kill_zero_alive(pid: u32) -> bool {
    let Ok(pid_t) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if pid_t <= 0 {
        return false;
    }
    let rc = unsafe { libc::kill(pid_t, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LocalProcState {
    Dead,
    Alive { start_ticks: Option<u64> },
}

fn probe_local_process(pid: u32) -> LocalProcState {
    if pid == 0 {
        return LocalProcState::Dead;
    }
    #[cfg(target_os = "linux")]
    {
        match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(raw) => {
                if let Some((state, start_ticks)) = parse_proc_stat(&raw) {
                    if is_proc_stat_dead_state(state) {
                        LocalProcState::Dead
                    } else {
                        LocalProcState::Alive {
                            start_ticks: Some(start_ticks),
                        }
                    }
                } else if kill_zero_alive(pid) {
                    LocalProcState::Alive { start_ticks: None }
                } else {
                    LocalProcState::Dead
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if Path::new("/proc/self/stat").exists() {
                    LocalProcState::Dead
                } else if kill_zero_alive(pid) {
                    LocalProcState::Alive { start_ticks: None }
                } else {
                    LocalProcState::Dead
                }
            }
            Err(_) => {
                if kill_zero_alive(pid) {
                    LocalProcState::Alive { start_ticks: None }
                } else {
                    LocalProcState::Dead
                }
            }
        }
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        if kill_zero_alive(pid) {
            LocalProcState::Alive { start_ticks: None }
        } else {
            LocalProcState::Dead
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        LocalProcState::Dead
    }
}

/// Read a local process's start time in kernel clock ticks (`/proc/<pid>/stat` field 22 on Linux).
/// Returns `None` if the process is dead, zombie (`Z`/`X`), unreadable, or on non-Linux.
pub fn read_local_process_start_ticks(pid: u32) -> Option<u64> {
    if pid == 0 {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        let raw = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let (state, start_ticks) = parse_proc_stat(&raw)?;
        if is_proc_stat_dead_state(state) {
            return None;
        }
        Some(start_ticks)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        None
    }
}

/// Check if a local Unix PID is currently alive (rejecting Linux zombie `Z` and dead `X` states).
pub fn is_local_pid_alive(pid: u32) -> bool {
    matches!(probe_local_process(pid), LocalProcState::Alive { .. })
}

/// Strictly check if a local PID is alive and still represents the same process instance.
///
/// Returns `false` if the process is dead/zombie, OR if both `expected_start_ticks` and the
/// current process's `starttime` ticks are available and differ (detecting OS PID reuse).
pub fn is_local_pid_alive_strict(pid: u32, expected_start_ticks: Option<u64>) -> bool {
    match probe_local_process(pid) {
        LocalProcState::Dead => false,
        LocalProcState::Alive { start_ticks } => match (expected_start_ticks, start_ticks) {
            (Some(expected), Some(actual)) => expected == actual,
            _ => true,
        },
    }
}

type ServiceMutexMap = std::sync::Mutex<HashMap<(PathBuf, String), Arc<tokio::sync::Mutex<()>>>>;

fn per_service_mutex(reg_path: &Path, service_id: &str) -> Arc<tokio::sync::Mutex<()>> {
    static SERVICE_LOCKS: OnceLock<ServiceMutexMap> = OnceLock::new();
    let map = SERVICE_LOCKS.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .entry((reg_path.to_path_buf(), service_id.to_string()))
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

fn lock_per_service_file(reg_path: &Path, service_id: &str) -> Result<RegistryLockGuard> {
    let lock_dir = reg_path
        .parent()
        .map(|p| p.join(".service-locks"))
        .unwrap_or_else(|| std::env::temp_dir().join("iosmux-service-locks"));
    std::fs::create_dir_all(&lock_dir)?;
    let safe_id = crate::remote_lock::sanitize_lock_segment(service_id);
    let lock_target = lock_dir.join(format!("{safe_id}.lock"));
    lock_registry(&lock_target)
}

/// Spawn a lightweight detached reaper thread for a spawned background `Child` so exiting
/// managed services and SSH tunnels never accumulate as unreaped zombie (`Z`) processes.
fn spawn_child_reaper(mut child: std::process::Child) {
    let pid = child.id();
    let _ = std::thread::Builder::new()
        .name(format!("iosmux-reap-{pid}"))
        .spawn(move || {
            let _ = child.wait();
        });
}

async fn terminate_local_pid(pid: u32) -> std::result::Result<(), String> {
    if pid == 0 {
        return Ok(());
    }
    #[cfg(unix)]
    {
        let Ok(pid_t) = libc::pid_t::try_from(pid) else {
            return Err(format!("pid {pid} out of range for libc::pid_t"));
        };
        if pid_t <= 0 {
            return Ok(());
        }
        // SAFETY: positive `pid_t` targets a single local process with SIGTERM.
        let rc = unsafe { libc::kill(pid_t, libc::SIGTERM) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ESRCH) {
                return Ok(());
            }
            return Err(format!("kill(SIGTERM, {pid}) failed: {err}"));
        }
        // Give the process a brief grace window to exit cleanly before escalating to SIGKILL.
        for _ in 0..10 {
            if !is_local_pid_alive(pid) {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // SAFETY: positive `pid_t` targets a single local process with SIGKILL.
        let rc_kill = unsafe { libc::kill(pid_t, libc::SIGKILL) };
        if rc_kill != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ESRCH) {
                return Ok(());
            }
            return Err(format!("kill(SIGKILL, {pid}) failed: {err}"));
        }
        for _ in 0..10 {
            if !is_local_pid_alive(pid) {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        if is_local_pid_alive(pid) {
            return Err(format!("pid {pid} remained alive after SIGTERM/SIGKILL"));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        Ok(())
    }
}

/// Build the argv vector and canonical local URL for a `ServiceStartSpec`.
pub fn build_service_command_and_url(
    spec: &ServiceStartSpec,
) -> (Vec<String>, u16, u16, Option<String>) {
    let local_port = spec.port.unwrap_or_else(|| spec.backend.default_port());
    let remote_port = spec.remote_port.unwrap_or(local_port);
    let target_port = if spec.ssh_host.is_some() {
        remote_port
    } else {
        local_port
    };

    let (mut cmd, url) = match spec.backend {
        ServiceBackend::ServeSim => (
            build_serve_sim_command(target_port, spec.udid.as_deref()),
            Some(format!("http://127.0.0.1:{local_port}")),
        ),
        ServiceBackend::Tapflow => {
            let mut c = build_tapflow_command(target_port);
            if let Some(u) = spec.udid.as_deref().filter(|s| !s.trim().is_empty()) {
                c.push("--device".into());
                c.push(u.to_string());
            }
            (c, Some(format!("http://127.0.0.1:{local_port}")))
        }
        ServiceBackend::Peek => {
            let mut extra = vec!["--port".to_string(), target_port.to_string()];
            extra.extend(spec.extra_args.iter().cloned());
            (
                build_peek_command("dev", spec.project_dir.as_deref(), &extra),
                Some(format!("http://127.0.0.1:{local_port}")),
            )
        }
        ServiceBackend::Webkit => (
            build_webkit_proxy_command(
                target_port,
                target_port.saturating_add(1),
                target_port.saturating_add(100),
                spec.udid.as_deref(),
            ),
            Some(format!("http://127.0.0.1:{local_port}/json")),
        ),
        ServiceBackend::X86SimHub => (
            vec![
                "x86sim".into(),
                "serve".into(),
                "run".into(),
                "--listen".into(),
                format!("127.0.0.1:{target_port}"),
            ],
            Some(format!("http://127.0.0.1:{local_port}/")),
        ),
    };
    if !matches!(spec.backend, ServiceBackend::Peek) && !spec.extra_args.is_empty() {
        cmd.extend(spec.extra_args.iter().cloned());
    }
    (cmd, local_port, remote_port, url)
}

/// Start a managed background service (locally or over SSH with automatic `-L` forwarding)
/// and persist it in the service registry.
pub async fn start_managed_service(
    registry_path: Option<&Path>,
    spec: &ServiceStartSpec,
) -> Result<ManagedService> {
    let reg_path = registry_path
        .map(Path::to_path_buf)
        .unwrap_or_else(default_service_registry_path);
    let (cmd, local_port, remote_port, url) = build_service_command_and_url(spec);
    let service_id = match spec.id.as_deref() {
        Some(raw) => validate_service_id(raw)?,
        None => format!("{}-{local_port}", spec.backend.as_str()),
    };
    let validated_ssh_host = match spec.ssh_host.as_deref() {
        Some(raw) => Some(validate_ssh_host(raw)?.to_string()),
        None => None,
    };

    // Serialize per-service creation across both concurrent async tasks (in-process) and
    // concurrent OS processes (per-service flock) for the entire check -> spawn -> register cycle.
    let svc_mu = per_service_mutex(&reg_path, &service_id);
    let _inproc_guard = svc_mu.lock().await;
    let lock_reg_path = reg_path.clone();
    let lock_svc_id = service_id.clone();
    let _file_guard =
        tokio::task::spawn_blocking(move || lock_per_service_file(&lock_reg_path, &lock_svc_id))
            .await
            .map_err(|e| IosmuxError::CommandFailed {
                cmd: format!("start_managed_service({service_id})"),
                stderr: format!("failed acquiring per-service lock task: {e}"),
            })??;

    {
        let _lock = lock_registry(&reg_path)?;
        let reg = load_registry(&reg_path);
        // Replace stale entry with same ID cleanly.
        if let Some(existing) = reg.services.get(&service_id)
            && is_managed_service_alive(existing)
        {
            return Err(IosmuxError::Config(format!(
                "managed service `{service_id}` is already running (pid={}); stop it first or choose another --port/--id",
                existing.pid
            )));
        }
    }

    let (pid, tunnel_pid, log_path_str) = if let Some(host) = validated_ssh_host.as_deref() {
        let remote_log = spec
            .log_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| format!("/tmp/iosmux-svc-{service_id}.log"));
        let escaped_cmd: Vec<String> = cmd.iter().map(|a| shell_escape(a)).collect();
        let remote_script = format!(
            "export PATH=\"/usr/local/bin:$HOME/.local/bin:$HOME/go/bin:$PATH\"; \
             nohup {} >{} 2>&1 </dev/null & echo $!",
            escaped_cmd.join(" "),
            shell_escape(&remote_log)
        );
        let control_dir = crate::shell::ensure_ssh_control_dir();
        let ssh_args = crate::shell::build_ssh_multiplex_args(
            &control_dir,
            host,
            &remote_script,
            crate::shell::DEFAULT_SSH_CONNECT_TIMEOUT_SECS,
        );
        let out = tokio::time::timeout(
            Duration::from_secs(20),
            Command::new("ssh")
                .args(&ssh_args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .stdin(Stdio::null())
                .output(),
        )
        .await
        .map_err(|_| IosmuxError::Timeout {
            cmd: format!("ssh {host} start {service_id}"),
            timeout_secs: 20,
        })?
        .map_err(|e| IosmuxError::spawn_failed("ssh", e))?;

        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            return Err(IosmuxError::command_failed_with_output(
                format!("ssh {host} start {service_id}"),
                out.status,
                &stdout,
                &stderr,
            ));
        }
        let remote_pid = String::from_utf8_lossy(&out.stdout)
            .lines()
            .rev()
            .find_map(|l| l.trim().parse::<u32>().ok())
            .unwrap_or(0);

        let tun_pid = if !spec.no_tunnel {
            let tunnel_log = std::env::temp_dir().join(format!("iosmux-tunnel-{service_id}.log"));
            let tf = std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tunnel_log)?;
            let tf_err = tf.try_clone()?;
            let forward = format!("127.0.0.1:{local_port}:127.0.0.1:{remote_port}");
            let child = std::process::Command::new("ssh")
                .args([
                    "-N",
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "ExitOnForwardFailure=yes",
                    "-o",
                    "ServerAliveInterval=30",
                    "-L",
                    &forward,
                    "--",
                    host,
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::from(tf))
                .stderr(Stdio::from(tf_err))
                .spawn()
                .map_err(|e| IosmuxError::spawn_failed("ssh", e))?;
            let child_pid = child.id();
            spawn_child_reaper(child);
            Some(child_pid)
        } else {
            None
        };

        (remote_pid, tun_pid, format!("{host}:{remote_log}"))
    } else {
        let log_file_path = spec.log_path.clone().unwrap_or_else(|| {
            let base = reg_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(std::env::temp_dir);
            base.join("logs").join(format!("{service_id}.log"))
        });
        if let Some(parent) = log_file_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let f_out = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&log_file_path)?;
        let f_err = f_out.try_clone()?;
        let (prog, rest) = cmd
            .split_first()
            .ok_or_else(|| IosmuxError::Config("empty command for managed service".into()))?;
        let child = std::process::Command::new(prog)
            .args(rest)
            .stdin(Stdio::null())
            .stdout(Stdio::from(f_out))
            .stderr(Stdio::from(f_err))
            .spawn()
            .map_err(|e| IosmuxError::spawn_failed(prog, e))?;
        let child_pid = child.id();
        spawn_child_reaper(child);
        (child_pid, None, log_file_path.display().to_string())
    };

    let svc = ManagedService {
        id: service_id.clone(),
        backend: spec.backend,
        pid,
        tunnel_pid,
        local_port: Some(local_port),
        remote_port: Some(remote_port),
        url,
        ssh_host: validated_ssh_host,
        log_path: log_path_str,
        command: cmd,
        started_at: Utc::now().to_rfc3339(),
        alive: true,
        stop_failed: false,
        stop_error: None,
    };

    let _lock = lock_registry(&reg_path)?;
    let mut reg = load_registry(&reg_path);
    reg.services.insert(service_id, svc.clone());
    save_registry(&reg_path, &reg)?;
    Ok(svc)
}

/// List all registered managed services with refreshed liveness status.
pub fn list_managed_services(
    registry_path: Option<&Path>,
    prune_dead: bool,
) -> Result<Vec<ManagedService>> {
    let reg_path = registry_path
        .map(Path::to_path_buf)
        .unwrap_or_else(default_service_registry_path);
    let _lock = lock_registry(&reg_path)?;
    let mut reg = load_registry(&reg_path);
    let mut dirty = false;
    let mut out = Vec::new();
    let keys: Vec<String> = reg.services.keys().cloned().collect();
    for k in keys {
        if let Some(svc) = reg.services.get_mut(&k) {
            let alive = is_managed_service_alive(svc);
            svc.alive = alive;
            if prune_dead && !alive {
                reg.services.remove(&k);
                dirty = true;
            } else {
                out.push(svc.clone());
            }
        }
    }
    if dirty {
        save_registry(&reg_path, &reg)?;
    }
    Ok(out)
}

/// Commit a stop outcome to `services.json` only if the current registry entry still matches
/// `svc.pid` and `svc.started_at`, preventing a stale stop from deleting or clobbering a
/// concurrently restarted instance of the same service ID.
fn commit_service_stop_outcome(
    reg_path: &Path,
    svc: &ManagedService,
    kill_error: Option<&str>,
) -> Result<bool> {
    let _lock = lock_registry(reg_path)?;
    let mut reg = load_registry(reg_path);
    let matches_identity = reg
        .services
        .get(&svc.id)
        .is_some_and(|entry| entry.pid == svc.pid && entry.started_at == svc.started_at);
    if !matches_identity {
        return Ok(false);
    }
    if let Some(err_msg) = kill_error {
        if let Some(entry) = reg.services.get_mut(&svc.id) {
            entry.stop_failed = true;
            entry.stop_error = Some(err_msg.to_string());
            entry.alive = is_managed_service_alive(entry);
        }
    } else {
        reg.services.remove(&svc.id);
    }
    save_registry(reg_path, &reg)?;
    Ok(true)
}

/// Stop one managed service by ID (or `"all"` to stop every registered service) and tear down any SSH `-L` tunnel.
///
/// Acquires the per-service in-process mutex and file lock around each stop, and only removes
/// (or marks `stop_failed = true`) a registry entry AFTER verifying `entry.pid == svc.pid &&
/// entry.started_at == svc.started_at` so a concurrent restart is never deleted or corrupted.
pub async fn stop_managed_service(
    registry_path: Option<&Path>,
    id_or_all: &str,
) -> Result<Vec<String>> {
    let reg_path = registry_path
        .map(Path::to_path_buf)
        .unwrap_or_else(default_service_registry_path);
    let is_all = id_or_all.eq_ignore_ascii_case("all");
    // Snapshot target service IDs WITHOUT prematurely deleting them from the registry.
    let target_ids: Vec<String> = {
        let _lock = lock_registry(&reg_path)?;
        let reg = load_registry(&reg_path);
        if is_all {
            reg.services.keys().cloned().collect()
        } else if reg.services.contains_key(id_or_all) {
            vec![id_or_all.to_string()]
        } else {
            return Err(IosmuxError::Config(format!(
                "managed service `{id_or_all}` not found"
            )));
        }
    };

    let mut stopped = Vec::new();
    let mut failed: Vec<(String, String)> = Vec::new();

    for service_id in target_ids {
        // Serialize against concurrent start/stop for the same service ID across both tasks and processes.
        let svc_mu = per_service_mutex(&reg_path, &service_id);
        let _inproc_guard = svc_mu.lock().await;
        let lock_reg_path = reg_path.clone();
        let lock_svc_id = service_id.clone();
        let _file_guard = tokio::task::spawn_blocking(move || {
            lock_per_service_file(&lock_reg_path, &lock_svc_id)
        })
        .await
        .map_err(|e| IosmuxError::CommandFailed {
            cmd: format!("stop_managed_service({service_id})"),
            stderr: format!("failed acquiring per-service lock task: {e}"),
        })??;

        let svc = {
            let _lock = lock_registry(&reg_path)?;
            let reg = load_registry(&reg_path);
            reg.services.get(&service_id).cloned()
        };
        let Some(svc) = svc else {
            continue;
        };

        let mut kill_errors: Vec<String> = Vec::new();
        if let Some(tpid) = svc.tunnel_pid
            && let Err(e) = terminate_local_pid(tpid).await
        {
            kill_errors.push(format!("tunnel pid {tpid}: {e}"));
        }
        if let Some(host) = svc.ssh_host.as_deref() {
            if svc.pid > 0 {
                match validate_ssh_host(host) {
                    Ok(valid_host) => {
                        let control_dir = crate::shell::ensure_ssh_control_dir();
                        let ssh_args = crate::shell::build_ssh_multiplex_args(
                            &control_dir,
                            valid_host,
                            &format!(
                                "kill -TERM {} 2>/dev/null || ! kill -0 {} 2>/dev/null",
                                svc.pid, svc.pid
                            ),
                            5,
                        );
                        match tokio::time::timeout(
                            Duration::from_secs(8),
                            Command::new("ssh")
                                .args(&ssh_args)
                                .stdout(Stdio::null())
                                .stderr(Stdio::piped())
                                .kill_on_drop(true)
                                .output(),
                        )
                        .await
                        {
                            Ok(Ok(out)) if out.status.success() => {}
                            Ok(Ok(out)) => {
                                let err_msg =
                                    String::from_utf8_lossy(&out.stderr).trim().to_string();
                                kill_errors.push(format!(
                                    "remote kill on {valid_host} pid {} failed (exit {:?}): {}",
                                    svc.pid,
                                    out.status.code(),
                                    if err_msg.is_empty() {
                                        "unknown"
                                    } else {
                                        &err_msg
                                    }
                                ));
                            }
                            Ok(Err(e)) => {
                                kill_errors.push(format!("ssh spawn failed for {valid_host}: {e}"));
                            }
                            Err(_) => {
                                kill_errors.push(format!(
                                    "ssh kill timed out on {valid_host} for pid {}",
                                    svc.pid
                                ));
                            }
                        }
                    }
                    Err(e) => kill_errors.push(e.to_string()),
                }
            }
        } else if let Err(e) = terminate_local_pid(svc.pid).await {
            kill_errors.push(e);
        }

        if kill_errors.is_empty() {
            commit_service_stop_outcome(&reg_path, &svc, None)?;
            stopped.push(svc.id);
        } else {
            let joined = kill_errors.join("; ");
            commit_service_stop_outcome(&reg_path, &svc, Some(&joined))?;
            failed.push((svc.id, joined));
        }
    }

    if !failed.is_empty() {
        let summary = failed
            .iter()
            .map(|(id, e)| format!("{id}: {e}"))
            .collect::<Vec<_>>()
            .join(" | ");
        return Err(IosmuxError::CommandFailed {
            cmd: format!("stop_managed_service({id_or_all})"),
            stderr: format!(
                "failed to stop service(s) (preserved in registry with stop_failed=true): {summary}"
            ),
        });
    }

    Ok(stopped)
}

/// Read the last `lines` of a managed service's log file (local or remote over SSH).
pub async fn read_managed_service_logs(
    registry_path: Option<&Path>,
    id: &str,
    lines: usize,
) -> Result<String> {
    let reg_path = registry_path
        .map(Path::to_path_buf)
        .unwrap_or_else(default_service_registry_path);
    let svc = {
        let _lock = lock_registry(&reg_path)?;
        let reg = load_registry(&reg_path);
        reg.services
            .get(id)
            .cloned()
            .ok_or_else(|| IosmuxError::Config(format!("managed service `{id}` not found")))?
    };
    let max_lines = lines.clamp(1, 500);
    if let Some(host) = svc.ssh_host.as_deref() {
        let valid_host = validate_ssh_host(host)?;
        let remote_path = svc
            .log_path
            .strip_prefix(&format!("{valid_host}:"))
            .unwrap_or(&svc.log_path);
        let control_dir = crate::shell::ensure_ssh_control_dir();
        let ssh_args = crate::shell::build_ssh_multiplex_args(
            &control_dir,
            valid_host,
            &format!("tail -n {max_lines} {}", shell_escape(remote_path)),
            5,
        );
        let out = tokio::time::timeout(
            Duration::from_secs(10),
            Command::new("ssh")
                .args(&ssh_args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output(),
        )
        .await
        .map_err(|_| IosmuxError::Timeout {
            cmd: format!("ssh {valid_host} tail {remote_path}"),
            timeout_secs: 10,
        })?
        .map_err(|e| IosmuxError::spawn_failed("ssh", e))?;
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        let content = std::fs::read_to_string(&svc.log_path).unwrap_or_default();
        let all: Vec<&str> = content.lines().collect();
        let start = all.len().saturating_sub(max_lines);
        Ok(all[start..].join("\n"))
    }
}

/// Probe a managed service's loopback HTTP endpoint (e.g. `/json` for WebKit or `/` for `serve-sim`/`tapflow`).
pub async fn probe_managed_service(
    registry_path: Option<&Path>,
    id: &str,
    path_override: Option<&str>,
) -> Result<String> {
    let reg_path = registry_path
        .map(Path::to_path_buf)
        .unwrap_or_else(default_service_registry_path);
    let svc = {
        let _lock = lock_registry(&reg_path)?;
        let reg = load_registry(&reg_path);
        reg.services
            .get(id)
            .cloned()
            .ok_or_else(|| IosmuxError::Config(format!("managed service `{id}` not found")))?
    };
    let port = svc
        .local_port
        .ok_or_else(|| IosmuxError::Config(format!("service `{id}` has no local port")))?;
    let path = path_override.unwrap_or(match svc.backend {
        ServiceBackend::Webkit => "/json",
        _ => "/",
    });
    probe_http_get_text(port, path, 5).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_commands_for_all_managed_backends() {
        let s1 = ServiceStartSpec {
            backend: ServiceBackend::ServeSim,
            id: None,
            port: Some(13200),
            remote_port: Some(3200),
            udid: Some("UDID-1".into()),
            project_dir: None,
            ssh_host: Some("macbox".into()),
            extra_args: vec![],
            log_path: None,
            no_tunnel: false,
        };
        let (cmd, lp, rp, url) = build_service_command_and_url(&s1);
        assert_eq!(cmd, vec!["serve-sim", "--port", "3200", "UDID-1"]);
        assert_eq!(lp, 13200);
        assert_eq!(rp, 3200);
        assert_eq!(url.as_deref(), Some("http://127.0.0.1:13200"));

        let s2 = ServiceStartSpec {
            backend: ServiceBackend::Tapflow,
            id: None,
            port: Some(14000),
            remote_port: Some(4000),
            udid: Some("UDID-2".into()),
            project_dir: None,
            ssh_host: Some("macbox".into()),
            extra_args: vec![],
            log_path: None,
            no_tunnel: false,
        };
        let (cmd2, lp2, rp2, url2) = build_service_command_and_url(&s2);
        assert_eq!(
            cmd2,
            vec![
                "tapflow",
                "start",
                "--platform",
                "ios",
                "--device",
                "UDID-2"
            ]
        );
        assert_eq!(lp2, 14000);
        assert_eq!(rp2, 4000);
        assert_eq!(url2.as_deref(), Some("http://127.0.0.1:14000"));
    }

    #[tokio::test]
    async fn registry_round_trips_list_and_stop() {
        let dir = std::env::temp_dir().join(format!(
            "iosmux-svc-test-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let reg_path = dir.join("services.json");
        let reg = ServiceRegistryFile {
            services: BTreeMap::from([(
                "dead-test".to_string(),
                ManagedService {
                    id: "dead-test".into(),
                    backend: ServiceBackend::Webkit,
                    pid: 999_999,
                    tunnel_pid: None,
                    local_port: Some(19221),
                    remote_port: Some(19221),
                    url: Some("http://127.0.0.1:19221/json".into()),
                    ssh_host: None,
                    log_path: dir.join("dead.log").display().to_string(),
                    command: vec!["ios_webkit_debug_proxy".into()],
                    started_at: Utc::now().to_rfc3339(),
                    alive: true,
                    stop_failed: false,
                    stop_error: None,
                },
            )]),
        };
        save_registry(&reg_path, &reg).unwrap();
        let listed = list_managed_services(Some(&reg_path), false).unwrap();
        assert_eq!(listed.len(), 1);
        assert!(!listed[0].alive);

        let pruned = list_managed_services(Some(&reg_path), true).unwrap();
        assert!(pruned.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_proc_stat_handles_spaces_parens_and_states() {
        // Synthetic /proc/<pid>/stat with spaces and nested/extra ')' inside comm.
        // Fields after ')': 3=state(0), 4=ppid(1), ..., 22=starttime(19).
        let alive_line = "4242 (iosmux (worker) 1) S 1 4242 4242 0 -1 4194304 100 0 0 0 5 2 0 0 20 0 4 0 987654321 123456 42";
        assert_eq!(parse_proc_stat(alive_line), Some(('S', 987_654_321)));

        let zombie_line = "4243 (defunct ) child) Z 4242 4242 4242 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 11223344 0 0";
        let (z_state, z_ticks) = parse_proc_stat(zombie_line).unwrap();
        assert_eq!(z_state, 'Z');
        assert_eq!(z_ticks, 11_223_344);
        assert!(is_proc_stat_dead_state(z_state));

        let dead_line = "4244 (exiting proc) X 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 55667788 0 0";
        let (x_state, x_ticks) = parse_proc_stat(dead_line).unwrap();
        assert_eq!(x_state, 'X');
        assert_eq!(x_ticks, 55_667_788);
        assert!(is_proc_stat_dead_state(x_state));
        assert!(!is_proc_stat_dead_state('R'));
        assert!(!is_proc_stat_dead_state('S'));

        // Malformed inputs return None cleanly.
        assert_eq!(parse_proc_stat(""), None);
        assert_eq!(parse_proc_stat("1234 no_parens S 1 2 3"), None);
        assert_eq!(parse_proc_stat("1234 (short) S 1 2 3"), None);
        assert_eq!(parse_proc_stat("1234 )backwards( S 1 2 3"), None);
    }

    #[test]
    fn local_hostname_and_strict_pid_liveness_detect_pid_reuse() {
        assert!(!local_hostname().trim().is_empty());
        assert!(!is_local_pid_alive(0));
        assert!(!is_local_pid_alive(999_999_999));
        assert!(!is_local_pid_alive_strict(999_999_999, None));
        assert_eq!(read_local_process_start_ticks(999_999_999), None);

        let self_pid = std::process::id();
        assert!(is_local_pid_alive(self_pid));
        assert!(is_local_pid_alive_strict(self_pid, None));

        #[cfg(target_os = "linux")]
        {
            let actual_ticks =
                read_local_process_start_ticks(self_pid).expect("Linux self start ticks");
            assert!(is_local_pid_alive_strict(self_pid, Some(actual_ticks)));
            // Mismatched start ticks simulates PID reuse by a newer process.
            assert!(!is_local_pid_alive_strict(
                self_pid,
                Some(actual_ticks.wrapping_add(1))
            ));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_zombie_process_is_treated_as_dead() {
        // Spawn a short-lived child and leave it unreaped so it becomes a genuine zombie ('Z').
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn short-lived child");
        let child_pid = child.id();

        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        let mut became_zombie = false;
        while std::time::Instant::now() < deadline {
            if let Ok(raw) = std::fs::read_to_string(format!("/proc/{child_pid}/stat"))
                && let Some((state, _)) = parse_proc_stat(&raw)
                && state == 'Z'
            {
                became_zombie = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        if became_zombie {
            assert!(
                !is_local_pid_alive(child_pid),
                "zombie PID {child_pid} must report dead"
            );
            assert_eq!(read_local_process_start_ticks(child_pid), None);
            assert!(!is_local_pid_alive_strict(child_pid, None));
        }

        // Always reap child cleanly.
        let _ = child.wait();
        assert!(became_zombie, "child should have entered zombie state");
    }

    #[tokio::test]
    async fn validates_service_id_ssh_host_and_remote_no_tunnel_liveness() {
        let dir = std::env::temp_dir().join(format!(
            "iosmux-svc-val-test-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let reg_path = dir.join("services.json");

        // Reject unsafe service IDs (path traversal / separators / empty).
        for bad_id in ["", "   ", "../evil", "a/b", "a\\b"] {
            let spec = ServiceStartSpec {
                backend: ServiceBackend::ServeSim,
                id: Some(bad_id.into()),
                port: Some(13201),
                remote_port: None,
                udid: None,
                project_dir: None,
                ssh_host: None,
                extra_args: vec![],
                log_path: None,
                no_tunnel: false,
            };
            assert!(
                start_managed_service(Some(&reg_path), &spec).await.is_err(),
                "expected bad service id `{bad_id}` to fail"
            );
        }

        // Reject option-like or empty ssh_host.
        for bad_host in ["", "  ", "-oProxyCommand=evil"] {
            let spec = ServiceStartSpec {
                backend: ServiceBackend::ServeSim,
                id: Some("safe-id".into()),
                port: Some(13202),
                remote_port: None,
                udid: None,
                project_dir: None,
                ssh_host: Some(bad_host.into()),
                extra_args: vec![],
                log_path: None,
                no_tunnel: false,
            };
            assert!(
                start_managed_service(Some(&reg_path), &spec).await.is_err(),
                "expected bad ssh_host `{bad_host}` to fail"
            );
        }

        // Remote no_tunnel service with pid > 0 is consistently considered alive by both
        // `list_managed_services` and `start_managed_service`.
        let reg = ServiceRegistryFile {
            services: BTreeMap::from([(
                "remote-notunnel".to_string(),
                ManagedService {
                    id: "remote-notunnel".into(),
                    backend: ServiceBackend::ServeSim,
                    pid: 4242,
                    tunnel_pid: None,
                    local_port: Some(13203),
                    remote_port: Some(3200),
                    url: Some("http://127.0.0.1:13203".into()),
                    ssh_host: Some("macbox".into()),
                    log_path: "macbox:/tmp/iosmux-svc-remote-notunnel.log".into(),
                    command: vec!["serve-sim".into()],
                    started_at: Utc::now().to_rfc3339(),
                    alive: true,
                    stop_failed: false,
                    stop_error: None,
                },
            )]),
        };
        save_registry(&reg_path, &reg).unwrap();
        let listed = list_managed_services(Some(&reg_path), false).unwrap();
        assert_eq!(listed.len(), 1);
        assert!(listed[0].alive);

        let dup_spec = ServiceStartSpec {
            backend: ServiceBackend::ServeSim,
            id: Some("remote-notunnel".into()),
            port: Some(13203),
            remote_port: Some(3200),
            udid: None,
            project_dir: None,
            ssh_host: Some("macbox".into()),
            extra_args: vec![],
            log_path: None,
            no_tunnel: true,
        };
        let err = start_managed_service(Some(&reg_path), &dup_spec)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("already running"), "err={err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn stop_managed_service_preserves_entry_with_stop_failed_when_kill_fails() {
        let dir = std::env::temp_dir().join(format!(
            "iosmux-svc-stopfail-test-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let reg_path = dir.join("services.json");

        // Register a remote service whose `ssh_host` is invalid so remote kill deterministically fails.
        let reg = ServiceRegistryFile {
            services: BTreeMap::from([(
                "unstoppable-remote".to_string(),
                ManagedService {
                    id: "unstoppable-remote".into(),
                    backend: ServiceBackend::ServeSim,
                    pid: 4242,
                    tunnel_pid: None,
                    local_port: Some(13299),
                    remote_port: Some(3299),
                    url: Some("http://127.0.0.1:13299".into()),
                    ssh_host: Some("-oBadHost".into()),
                    log_path: "/tmp/unstoppable.log".into(),
                    command: vec!["serve-sim".into()],
                    started_at: Utc::now().to_rfc3339(),
                    alive: true,
                    stop_failed: false,
                    stop_error: None,
                },
            )]),
        };
        save_registry(&reg_path, &reg).unwrap();

        let err = stop_managed_service(Some(&reg_path), "unstoppable-remote")
            .await
            .expect_err("failed stop must return error");
        assert!(
            err.to_string().contains("stop_failed=true"),
            "unexpected error: {err}"
        );

        let after = load_registry(&reg_path);
        let svc = after
            .services
            .get("unstoppable-remote")
            .expect("service must remain in registry when kill fails");
        assert!(svc.stop_failed);
        assert!(svc.stop_error.is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn stop_commit_preserves_identity_mismatched_concurrent_restart() {
        let dir = std::env::temp_dir().join(format!(
            "iosmux-svc-identity-test-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let reg_path = dir.join("services.json");

        let old_svc = ManagedService {
            id: "serve-sim-3200".into(),
            backend: ServiceBackend::ServeSim,
            pid: 11_111,
            tunnel_pid: None,
            local_port: Some(3200),
            remote_port: Some(3200),
            url: Some("http://127.0.0.1:3200".into()),
            ssh_host: None,
            log_path: "/tmp/old.log".into(),
            command: vec!["serve-sim".into()],
            started_at: "2026-12-28T00:00:00Z".into(),
            alive: true,
            stop_failed: false,
            stop_error: None,
        };
        let restarted_svc = ManagedService {
            pid: 22_222,
            started_at: "2026-12-28T00:01:00Z".into(),
            ..old_svc.clone()
        };

        // Registry already contains the restarted instance when the older stop tries to commit.
        let reg = ServiceRegistryFile {
            services: BTreeMap::from([(restarted_svc.id.clone(), restarted_svc.clone())]),
        };
        save_registry(&reg_path, &reg).unwrap();

        // Neither a successful stop commit nor a failed stop commit for `old_svc` may delete or
        // taint `restarted_svc`.
        assert!(!commit_service_stop_outcome(&reg_path, &old_svc, None).unwrap());
        assert!(
            !commit_service_stop_outcome(&reg_path, &old_svc, Some("old kill failed")).unwrap()
        );
        let preserved = load_registry(&reg_path);
        let cur = preserved
            .services
            .get("serve-sim-3200")
            .expect("restarted service entry must be preserved");
        assert_eq!(cur.pid, 22_222);
        assert_eq!(cur.started_at, "2026-12-28T00:01:00Z");
        assert!(!cur.stop_failed);
        assert!(cur.stop_error.is_none());

        // Same PID with different started_at is also treated as a distinct instance.
        let same_pid_old_ts = ManagedService {
            pid: 22_222,
            started_at: "2026-12-27T23:59:59Z".into(),
            ..old_svc.clone()
        };
        assert!(!commit_service_stop_outcome(&reg_path, &same_pid_old_ts, None).unwrap());
        assert!(
            load_registry(&reg_path)
                .services
                .contains_key("serve-sim-3200")
        );

        // Matching (pid, started_at) removes cleanly.
        assert!(commit_service_stop_outcome(&reg_path, &restarted_svc, None).unwrap());
        assert!(
            !load_registry(&reg_path)
                .services
                .contains_key("serve-sim-3200")
        );

        // Also exercise end-to-end async `stop_managed_service` with a SIGTERM-ignoring child so
        // `terminate_local_pid` yields via `tokio::time::sleep` while a concurrent restart replaces
        // the registry entry mid-stop.
        #[cfg(unix)]
        {
            let child = std::process::Command::new("/bin/sh")
                .args(["-c", "trap '' TERM; while true; do sleep 1; done"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn sigterm-ignoring child");
            let child_pid = child.id();
            spawn_child_reaper(child);
            // Give sh a moment to install the SIGTERM trap.
            tokio::time::sleep(Duration::from_millis(40)).await;

            let live_old = ManagedService {
                id: "concurrent-restart-svc".into(),
                pid: child_pid,
                started_at: "2026-12-28T01:00:00Z".into(),
                ..old_svc.clone()
            };
            let live_new = ManagedService {
                id: "concurrent-restart-svc".into(),
                pid: 999_888,
                started_at: "2026-12-28T01:00:05Z".into(),
                ..old_svc.clone()
            };
            save_registry(
                &reg_path,
                &ServiceRegistryFile {
                    services: BTreeMap::from([(live_old.id.clone(), live_old.clone())]),
                },
            )
            .unwrap();

            let reg_path_bg = reg_path.clone();
            let live_new_bg = live_new.clone();
            let updater = tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(60)).await;
                let _lock = lock_registry(&reg_path_bg).unwrap();
                save_registry(
                    &reg_path_bg,
                    &ServiceRegistryFile {
                        services: BTreeMap::from([(live_new_bg.id.clone(), live_new_bg)]),
                    },
                )
                .unwrap();
            });

            let stopped = stop_managed_service(Some(&reg_path), "concurrent-restart-svc")
                .await
                .unwrap();
            assert_eq!(stopped, vec!["concurrent-restart-svc"]);
            updater.await.unwrap();

            let final_reg = load_registry(&reg_path);
            let surviving = final_reg
                .services
                .get("concurrent-restart-svc")
                .expect("concurrently restarted entry must survive stop of older PID");
            assert_eq!(surviving.pid, 999_888);
            assert_eq!(surviving.started_at, "2026-12-28T01:00:05Z");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn spawn_child_reaper_reaps_exited_child_without_zombie_leak() {
        let child = std::process::Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn child");
        let pid = child.id();
        spawn_child_reaper(child);

        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        let mut reaped = false;
        while std::time::Instant::now() < deadline {
            if !Path::new(&format!("/proc/{pid}")).exists() {
                reaped = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        assert!(reaped, "reaper thread must reap exited child pid {pid}");
    }
}
