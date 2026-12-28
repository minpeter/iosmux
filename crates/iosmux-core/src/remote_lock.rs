//! Authoritative remote macOS host lock over SSH for multi-client isolation.
//!
//! When multiple Linux workstations or CI runners share a single remote macOS host
//! (e.g. `macbox`), local `flock` files only synchronize processes on the same Linux
//! machine. `RemoteHostLock` places an authoritative lock directory on the remote
//! macOS host (`/tmp/iosmux-locks/host/` by default for SSH hosts, independent of
//! local `iosmux.toml` aliases) coordinated atomically via POSIX `fcntl.flock` +
//! lease JSON metadata:
//! - **Phase A (`build`)**: exclusive against other builds and all Phase B crawl slots.
//! - **Phase B (`crawl`)**: bounded by `max_concurrent_sims` remote slots (`0..N-1`),
//!   mutually exclusive with Phase A builds.
//! - **Upload (`upload`)**: exclusive TestFlight/App Store Connect upload slot that
//!   serializes uploads without shutting down or blocking Phase B simulators.
//! - **Cold Boot (`cold_boot`)**: exclusive cold-boot serialization across clients.
//!
//! Each remote lease has a bounded TTL reaped automatically by the remote host's own
//! clock when `now > expires_at`, is renewed via a background heartbeat while held,
//! and is released cleanly via [`RemoteLockLease::release`] (with best-effort async
//! release on `Drop`).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::ecosystem::run_command_vec;
use crate::error::{IosmuxError, Result};

pub const DEFAULT_REMOTE_LEASE_TTL_SECS: u64 = 90;
pub const DEFAULT_REMOTE_HEARTBEAT_INTERVAL_SECS: u64 = 30;
pub const DEFAULT_REMOTE_LOCK_BASE_DIR: &str = "/tmp/iosmux-locks";
/// Canonical remote lock directory segment on the macOS host so workstations using
/// different local `iosmux.toml` aliases (`macbox`, `studio`, etc.) share one lock dir.
pub const DEFAULT_REMOTE_LOCK_KEY: &str = "host";

static LOCK_ID_SEQ: AtomicU64 = AtomicU64::new(1);

/// Remote lock phases enforced on the macOS host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteLockPhase {
    /// Phase A: exclusive build / archive / codesign lock (blocks builds & all crawl slots).
    Build,
    /// Phase B: bounded simulator slot (`0..max_concurrent_sims-1`), blocked by Phase A.
    Crawl,
    /// Exclusive upload slot (e.g. `altool` TestFlight upload); does not block Phase B crawls.
    Upload,
    /// Exclusive simulator cold-boot serialization slot across clients.
    ColdBoot,
}

impl RemoteLockPhase {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Build => "build",
            Self::Crawl => "crawl",
            Self::Upload => "upload",
            Self::ColdBoot => "cold_boot",
        }
    }
}

impl fmt::Display for RemoteLockPhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Authoritative remote lease metadata persisted on the remote macOS host.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteLockMetadata {
    pub lock_id: String,
    pub client_host: String,
    pub pid: u32,
    pub op: String,
    pub phase: RemoteLockPhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<usize>,
    pub acquired_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    /// Monotonically increasing fencing epoch persisted in `state.json` on the lock host.
    #[serde(default)]
    pub fencing_epoch: u64,
}

impl RemoteLockMetadata {
    pub fn summary(&self) -> String {
        let slot_part = self.slot.map(|s| format!(" slot={s}")).unwrap_or_default();
        format!(
            "phase={}{} op={} client={} pid={} lock_id={} expires_at={}",
            self.phase,
            slot_part,
            self.op,
            self.client_host,
            self.pid,
            self.lock_id,
            self.expires_at.to_rfc3339()
        )
    }
}

/// Request payload sent to [`RemoteLockTransport::try_acquire`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteAcquireRequest {
    pub host_key: String,
    pub lock_id: String,
    pub client_host: String,
    pub pid: u32,
    pub op: String,
    pub phase: RemoteLockPhase,
    pub max_concurrent_sims: usize,
    pub ttl_secs: u64,
}

/// Outcome of a single non-blocking remote lock acquisition attempt.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RemoteAcquireOutcome {
    Acquired {
        lease: RemoteLockMetadata,
    },
    Busy {
        holders: Vec<RemoteLockMetadata>,
        reason: String,
    },
}

/// Injectable transport abstraction for remote host lock RPCs (real SSH or mock in-memory).
#[async_trait]
pub trait RemoteLockTransport: Send + Sync {
    async fn try_acquire(&self, req: &RemoteAcquireRequest) -> Result<RemoteAcquireOutcome>;
    async fn renew(
        &self,
        host_key: &str,
        lock_id: &str,
        ttl_secs: u64,
    ) -> Result<Option<RemoteLockMetadata>>;
    async fn release(&self, host_key: &str, lock_id: &str) -> Result<bool>;
    async fn inspect(&self, host_key: &str) -> Result<Vec<RemoteLockMetadata>>;
    async fn break_stale(&self, host_key: &str, force_all: bool) -> Result<usize>;
}

/// Sanitize a host key or identifier into a safe single path segment `[A-Za-z0-9_-]`.
pub fn sanitize_lock_segment(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        "default".to_string()
    } else {
        trimmed.chars().take(64).collect()
    }
}

/// Best-effort local hostname detection (shared with `crate::sessions::local_hostname`).
pub use crate::sessions::local_hostname;

fn generate_lock_id(client_host: &str, phase: RemoteLockPhase) -> String {
    let seq = LOCK_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let nanos = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let safe = sanitize_lock_segment(client_host);
    format!("rlk-{safe}-{}-{pid}-{nanos:x}-{seq}", phase.as_str())
}

/// Python 3.6+ compatible remote coordinator script executed atomically under `fcntl.flock`.
const REMOTE_LOCK_PY_SCRIPT: &str = r#"
import datetime, fcntl, json, os, subprocess, sys, time

op = sys.argv[1]
base_dir = sys.argv[2]
host_key = sys.argv[3]
payload = json.loads(sys.argv[4])

lock_dir = os.path.join(base_dir, host_key)
os.makedirs(lock_dir, mode=0o700, exist_ok=True)
coord_path = os.path.join(lock_dir, ".coord.lock")
state_path = os.path.join(lock_dir, "state.json")

def iso_utc(ts):
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

def host_boot_id():
    try:
        with open("/proc/sys/kernel/random/boot_id", "r", encoding="utf-8") as fh:
            bid = fh.read().strip()
            if bid:
                return bid
    except Exception:
        pass
    try:
        out = subprocess.check_output(
            ["sysctl", "-n", "kern.bootsessionuuid"],
            stderr=subprocess.DEVNULL,
            timeout=2,
        )
        bid = out.decode("utf-8", "replace").strip()
        if bid:
            return bid
    except Exception:
        pass
    return "unknown-boot"

def format_lease(item):
    return {
        "lock_id": item["lock_id"],
        "client_host": item["client_host"],
        "pid": int(item["pid"]),
        "op": item["op"],
        "phase": item["phase"],
        "slot": item.get("slot"),
        "acquired_at": item["acquired_at"],
        "expires_at": item["expires_at"],
        "fencing_epoch": int(item.get("fencing_epoch", 0)),
    }

def read_state():
    try:
        with open(state_path, "r", encoding="utf-8") as fh:
            raw = fh.read().strip()
    except FileNotFoundError:
        return [], 0
    if not raw:
        return [], 0
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("corrupt remote lock state: expected JSON object")
    leases = data.get("leases", [])
    if not isinstance(leases, list):
        raise ValueError("corrupt remote lock state: leases must be a list")
    epoch = int(data.get("fencing_epoch", 0))
    return leases, epoch

def write_state(leases, fencing_epoch, boot_id):
    tmp_path = "%s.tmp.%d" % (state_path, os.getpid())
    with open(tmp_path, "w", encoding="utf-8") as fh:
        json.dump(
            {
                "fencing_epoch": int(fencing_epoch),
                "boot_id": boot_id,
                "leases": leases,
            },
            fh,
        )
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp_path, state_path)

def is_lease_active(lease, now_wall, now_mono, cur_boot_id):
    lease_boot = lease.get("boot_id")
    if lease_boot not in (None, "unknown-boot") and cur_boot_id != "unknown-boot" and lease_boot != cur_boot_id:
        return False
    exp_mono = lease.get("expires_at_mono")
    if exp_mono is not None and cur_boot_id != "unknown-boot" and lease_boot == cur_boot_id:
        return float(exp_mono) > now_mono
    return float(lease.get("expires_at_epoch", 0.0)) > now_wall

fd = os.open(coord_path, os.O_CREAT | os.O_RDWR, 0o600)
try:
    fcntl.flock(fd, fcntl.LOCK_EX)
    now = time.time()
    mono_now = time.monotonic()
    boot_id = host_boot_id()
    raw_leases, fencing_epoch = read_state()
    active = [l for l in raw_leases if is_lease_active(l, now, mono_now, boot_id)]
    pruned = len(raw_leases) - len(active)

    if op == "try_acquire":
        lock_id = payload["lock_id"]
        phase = payload["phase"]
        max_sims = max(1, int(payload.get("max_concurrent_sims", 2)))
        ttl = max(1, int(payload.get("ttl_secs", 90)))

        for item in active:
            if item.get("lock_id") == lock_id:
                exp = now + ttl
                exp_mono = mono_now + ttl
                item["expires_at_epoch"] = exp
                item["expires_at_mono"] = exp_mono
                item["boot_id"] = boot_id
                item["expires_at"] = iso_utc(exp)
                if not item.get("fencing_epoch"):
                    fencing_epoch += 1
                    item["fencing_epoch"] = fencing_epoch
                write_state(active, fencing_epoch, boot_id)
                print(json.dumps({"status": "acquired", "lease": format_lease(item)}))
                sys.exit(0)

        if phase == "build":
            blockers = [l for l in active if l.get("phase") in ("build", "crawl")]
            if blockers:
                if pruned:
                    write_state(active, fencing_epoch, boot_id)
                print(json.dumps({
                    "status": "busy",
                    "holders": [format_lease(b) for b in blockers],
                    "reason": "remote host has active build or crawl lock(s)",
                }))
                sys.exit(0)
            slot = None
        elif phase == "crawl":
            build_blockers = [l for l in active if l.get("phase") == "build"]
            if build_blockers:
                if pruned:
                    write_state(active, fencing_epoch, boot_id)
                print(json.dumps({
                    "status": "busy",
                    "holders": [format_lease(b) for b in build_blockers],
                    "reason": "remote host is in Phase A (build)",
                }))
                sys.exit(0)
            crawl_leases = [l for l in active if l.get("phase") == "crawl"]
            used_slots = set(int(l["slot"]) for l in crawl_leases if l.get("slot") is not None)
            free_slot = None
            for candidate in range(max_sims):
                if candidate not in used_slots:
                    free_slot = candidate
                    break
            if free_slot is None:
                if pruned:
                    write_state(active, fencing_epoch, boot_id)
                print(json.dumps({
                    "status": "busy",
                    "holders": [format_lease(b) for b in crawl_leases],
                    "reason": "all %d remote simulator slot(s) are busy" % max_sims,
                }))
                sys.exit(0)
            slot = free_slot
        elif phase == "upload":
            blockers = [l for l in active if l.get("phase") == "upload"]
            if blockers:
                if pruned:
                    write_state(active, fencing_epoch, boot_id)
                print(json.dumps({
                    "status": "busy",
                    "holders": [format_lease(b) for b in blockers],
                    "reason": "remote host already has an active upload",
                }))
                sys.exit(0)
            slot = None
        elif phase == "cold_boot":
            blockers = [l for l in active if l.get("phase") == "cold_boot"]
            if blockers:
                if pruned:
                    write_state(active, fencing_epoch, boot_id)
                print(json.dumps({
                    "status": "busy",
                    "holders": [format_lease(b) for b in blockers],
                    "reason": "remote host already has an active cold boot",
                }))
                sys.exit(0)
            slot = None
        else:
            raise ValueError("unsupported phase: %s" % phase)

        fencing_epoch += 1
        exp = now + ttl
        exp_mono = mono_now + ttl
        new_lease = {
            "lock_id": lock_id,
            "client_host": payload["client_host"],
            "pid": int(payload["pid"]),
            "op": payload["op"],
            "phase": phase,
            "slot": slot,
            "acquired_at": iso_utc(now),
            "expires_at": iso_utc(exp),
            "acquired_at_epoch": now,
            "expires_at_epoch": exp,
            "acquired_at_mono": mono_now,
            "expires_at_mono": exp_mono,
            "boot_id": boot_id,
            "fencing_epoch": fencing_epoch,
        }
        active.append(new_lease)
        write_state(active, fencing_epoch, boot_id)
        print(json.dumps({"status": "acquired", "lease": format_lease(new_lease)}))

    elif op == "renew":
        lock_id = payload["lock_id"]
        ttl = max(1, int(payload.get("ttl_secs", 90)))
        found = None
        for item in active:
            if item.get("lock_id") == lock_id:
                exp = now + ttl
                exp_mono = mono_now + ttl
                item["expires_at_epoch"] = exp
                item["expires_at_mono"] = exp_mono
                item["boot_id"] = boot_id
                item["expires_at"] = iso_utc(exp)
                found = item
                break
        if found is not None:
            write_state(active, fencing_epoch, boot_id)
            print(json.dumps({"status": "renewed", "lease": format_lease(found)}))
        else:
            if pruned:
                write_state(active, fencing_epoch, boot_id)
            print(json.dumps({"status": "missing"}))

    elif op == "release":
        lock_id = payload["lock_id"]
        kept = [l for l in active if l.get("lock_id") != lock_id]
        removed = len(kept) != len(active)
        if removed or pruned:
            write_state(kept, fencing_epoch, boot_id)
        print(json.dumps({"status": "released", "removed": removed}))

    elif op == "inspect":
        if pruned:
            write_state(active, fencing_epoch, boot_id)
        print(json.dumps({"status": "ok", "leases": [format_lease(l) for l in active], "fencing_epoch": fencing_epoch}))

    elif op == "break_stale":
        force_all = bool(payload.get("force_all", False))
        if force_all:
            removed = len(raw_leases)
            write_state([], fencing_epoch, boot_id)
        else:
            removed = pruned
            if pruned:
                write_state(active, fencing_epoch, boot_id)
        print(json.dumps({"status": "ok", "removed": removed}))

    else:
        raise ValueError("unknown op: %s" % op)
finally:
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)
"#;

/// Real SSH transport executing atomic `python3 -c` POSIX `fcntl.flock` RPCs on a remote macOS host.
///
/// Setting `ssh_target: None` runs the exact same Python coordinator locally (useful for testing).
#[derive(Debug, Clone)]
pub struct SshRemoteLockTransport {
    pub ssh_target: Option<String>,
    pub remote_base_dir: String,
    pub command_timeout_secs: u64,
    pub max_ssh_retries: usize,
}

impl SshRemoteLockTransport {
    pub fn new(ssh_target: impl Into<String>) -> Self {
        Self {
            ssh_target: Some(ssh_target.into()),
            remote_base_dir: DEFAULT_REMOTE_LOCK_BASE_DIR.to_string(),
            command_timeout_secs: 30,
            max_ssh_retries: 3,
        }
    }

    pub fn local_with_base_dir(base_dir: impl Into<String>) -> Self {
        Self {
            ssh_target: None,
            remote_base_dir: base_dir.into(),
            command_timeout_secs: 30,
            max_ssh_retries: 0,
        }
    }

    pub fn with_base_dir(mut self, base_dir: impl Into<String>) -> Self {
        self.remote_base_dir = base_dir.into();
        self
    }

    pub fn with_command_timeout_secs(mut self, timeout_secs: u64) -> Self {
        self.command_timeout_secs = timeout_secs.max(5);
        self
    }

    pub fn with_max_ssh_retries(mut self, retries: usize) -> Self {
        self.max_ssh_retries = retries;
        self
    }

    async fn run_lock_ssh_command(
        target: &str,
        cmd: &[String],
        timeout_secs: u64,
    ) -> Result<(bool, String, String)> {
        use std::process::Stdio;
        let valid_target = crate::shell::validate_ssh_host(target)?;
        let remote_cmd = cmd
            .iter()
            .map(|a| crate::shell::shell_escape(a))
            .collect::<Vec<_>>()
            .join(" ");
        let control_dir = crate::shell::ensure_ssh_control_dir();
        let ssh_args = crate::shell::build_ssh_multiplex_args_for_lane(
            &control_dir,
            valid_target,
            &remote_cmd,
            crate::shell::DEFAULT_SSH_CONNECT_TIMEOUT_SECS,
            crate::shell::SshControlLane::Lock,
        );
        let timeout = Duration::from_secs(timeout_secs.max(1));
        let mut child_cmd = tokio::process::Command::new("ssh");
        child_cmd
            .args(&ssh_args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let child = child_cmd
            .spawn()
            .map_err(|e| IosmuxError::spawn_failed("ssh", e))?;
        match tokio::time::timeout(timeout, child.wait_with_output()).await {
            Ok(Ok(out)) => Ok((
                out.status.success(),
                String::from_utf8_lossy(&out.stdout).into_owned(),
                String::from_utf8_lossy(&out.stderr).into_owned(),
            )),
            Ok(Err(e)) => Err(IosmuxError::Io(e)),
            Err(_) => Err(IosmuxError::Timeout {
                cmd: format!("ssh({valid_target}) remote_lock"),
                timeout_secs: timeout_secs.max(1),
            }),
        }
    }

    async fn exec_rpc(&self, op: &str, host_key: &str, payload: &Value) -> Result<Value> {
        let safe_host = sanitize_lock_segment(host_key);
        let payload_json = serde_json::to_string(payload)?;
        let cmd = vec![
            "python3".to_string(),
            "-c".to_string(),
            REMOTE_LOCK_PY_SCRIPT.to_string(),
            op.to_string(),
            self.remote_base_dir.clone(),
            safe_host,
            payload_json,
        ];
        let max_attempts = if self.ssh_target.is_some() {
            self.max_ssh_retries.saturating_add(1)
        } else {
            1
        };

        for attempt in 0..max_attempts {
            let can_retry = attempt + 1 < max_attempts;
            let exec_res = if let Some(target) = self.ssh_target.as_deref() {
                Self::run_lock_ssh_command(target, &cmd, self.command_timeout_secs).await
            } else {
                run_command_vec(&cmd, None, None, self.command_timeout_secs)
                    .await
                    .map(|out| (out.ok, out.stdout, out.stderr))
            };
            match exec_res {
                Ok((true, stdout, _)) => {
                    return parse_last_json_object(&stdout).ok_or_else(|| IosmuxError::Parse {
                        context: format!("remote_lock({op})"),
                        detail: format!("unexpected output: {}", stdout.trim()),
                    });
                }
                Ok((false, stdout, stderr)) => {
                    let stderr_text = if stderr.trim().is_empty() {
                        stdout.trim().to_string()
                    } else {
                        stderr.trim().to_string()
                    };
                    if can_retry && crate::shell::is_transient_ssh_stderr(&stderr_text) {
                        if let Some(target) = self.ssh_target.as_deref()
                            && crate::shell::is_ssh_mux_error_stderr(&stderr_text)
                        {
                            // Reset ONLY the isolated lock-lane ControlMaster, leaving healthy
                            // sibling `axe serve`/`simctl`/`xcodebuild` channels untouched!
                            crate::shell::reset_ssh_control_master_for_lane(
                                target,
                                crate::shell::SshControlLane::Lock,
                            )
                            .await;
                        }
                        let backoff_ms = remote_lock_ssh_retry_delay_ms(attempt);
                        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                        continue;
                    }
                    return Err(IosmuxError::CommandFailed {
                        cmd: format!(
                            "remote_lock({op}) on {}",
                            self.ssh_target.as_deref().unwrap_or("local")
                        ),
                        stderr: stderr_text,
                    });
                }
                Err(err) => {
                    let retryable_timeout = matches!(err, IosmuxError::Timeout { .. });
                    if can_retry && retryable_timeout {
                        if let Some(target) = self.ssh_target.as_deref() {
                            crate::shell::reset_ssh_control_master_for_lane(
                                target,
                                crate::shell::SshControlLane::Lock,
                            )
                            .await;
                        }
                        let backoff_ms = remote_lock_ssh_retry_delay_ms(attempt);
                        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                        continue;
                    }
                    return Err(err);
                }
            }
        }
        Err(IosmuxError::CommandFailed {
            cmd: format!(
                "remote_lock({op}) on {}",
                self.ssh_target.as_deref().unwrap_or("local")
            ),
            stderr: "remote lock SSH RPC exhausted retries".into(),
        })
    }
}

fn remote_lock_ssh_retry_delay_ms(attempt: usize) -> u64 {
    let exp = 200u64.saturating_mul(1u64 << attempt.min(3));
    let jitter = u64::from(std::process::id() % 75);
    (exp + jitter).min(2000)
}

fn parse_last_json_object(stdout: &str) -> Option<Value> {
    for line in stdout.lines().rev() {
        let trimmed = line.trim();
        if trimmed.starts_with('{')
            && let Ok(val) = serde_json::from_str::<Value>(trimmed)
        {
            return Some(val);
        }
    }
    None
}

#[async_trait]
impl RemoteLockTransport for SshRemoteLockTransport {
    async fn try_acquire(&self, req: &RemoteAcquireRequest) -> Result<RemoteAcquireOutcome> {
        let payload = serde_json::json!({
            "lock_id": req.lock_id,
            "client_host": req.client_host,
            "pid": req.pid,
            "op": req.op,
            "phase": req.phase.as_str(),
            "max_concurrent_sims": req.max_concurrent_sims.max(1),
            "ttl_secs": req.ttl_secs.max(1),
        });
        let val = self
            .exec_rpc("try_acquire", &req.host_key, &payload)
            .await?;
        serde_json::from_value(val).map_err(|e| IosmuxError::Parse {
            context: "remote_lock(try_acquire)".into(),
            detail: e.to_string(),
        })
    }

    async fn renew(
        &self,
        host_key: &str,
        lock_id: &str,
        ttl_secs: u64,
    ) -> Result<Option<RemoteLockMetadata>> {
        let payload = serde_json::json!({
            "lock_id": lock_id,
            "ttl_secs": ttl_secs.max(1),
        });
        let val = self.exec_rpc("renew", host_key, &payload).await?;
        match val.get("status").and_then(Value::as_str) {
            Some("renewed") => {
                let lease_val = val
                    .get("lease")
                    .cloned()
                    .ok_or_else(|| IosmuxError::Parse {
                        context: "remote_lock(renew)".into(),
                        detail: "missing `lease` field".into(),
                    })?;
                let lease: RemoteLockMetadata =
                    serde_json::from_value(lease_val).map_err(|e| IosmuxError::Parse {
                        context: "remote_lock(renew)".into(),
                        detail: e.to_string(),
                    })?;
                Ok(Some(lease))
            }
            Some("missing") => Ok(None),
            other => Err(IosmuxError::Parse {
                context: "remote_lock(renew)".into(),
                detail: format!("unexpected status: {other:?}"),
            }),
        }
    }

    async fn release(&self, host_key: &str, lock_id: &str) -> Result<bool> {
        let payload = serde_json::json!({ "lock_id": lock_id });
        let val = self.exec_rpc("release", host_key, &payload).await?;
        Ok(val.get("removed").and_then(Value::as_bool).unwrap_or(false))
    }

    async fn inspect(&self, host_key: &str) -> Result<Vec<RemoteLockMetadata>> {
        let val = self
            .exec_rpc("inspect", host_key, &serde_json::json!({}))
            .await?;
        let leases_val = val
            .get("leases")
            .cloned()
            .unwrap_or_else(|| Value::Array(Vec::new()));
        serde_json::from_value(leases_val).map_err(|e| IosmuxError::Parse {
            context: "remote_lock(inspect)".into(),
            detail: e.to_string(),
        })
    }

    async fn break_stale(&self, host_key: &str, force_all: bool) -> Result<usize> {
        let payload = serde_json::json!({ "force_all": force_all });
        let val = self.exec_rpc("break_stale", host_key, &payload).await?;
        Ok(val.get("removed").and_then(Value::as_u64).unwrap_or(0) as usize)
    }
}

#[derive(Default)]
struct InMemoryState {
    hosts: HashMap<String, Vec<RemoteLockMetadata>>,
    fencing_epochs: HashMap<String, u64>,
    clock_offset_ms: i64,
    renew_count: usize,
    fail_error: Option<String>,
}

/// Deterministic in-memory [`RemoteLockTransport`] for unit tests (multi-client contention,
/// Phase A vs Phase B exclusion, slot cap, stale TTL expiry, heartbeats, and transport failures).
#[derive(Clone, Default)]
pub struct InMemoryRemoteLockTransport {
    state: Arc<Mutex<InMemoryState>>,
}

impl fmt::Debug for InMemoryRemoteLockTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryRemoteLockTransport").finish()
    }
}

impl InMemoryRemoteLockTransport {
    pub fn new() -> Self {
        Self::default()
    }

    /// Advance the virtual remote clock by `delta` (for deterministic stale TTL expiry tests).
    pub fn advance_clock(&self, delta: Duration) {
        let mut st = self.state.lock().expect("in-memory remote lock poisoned");
        st.clock_offset_ms = st
            .clock_offset_ms
            .saturating_add(delta.as_millis().min(i64::MAX as u128) as i64);
    }

    /// Inject a simulated transport error (or `None` to restore normal operation).
    pub fn set_transport_error(&self, err: Option<String>) {
        let mut st = self.state.lock().expect("in-memory remote lock poisoned");
        st.fail_error = err;
    }

    /// Total number of `renew` RPCs processed across all hosts (for heartbeat verification).
    pub fn renew_count(&self) -> usize {
        self.state
            .lock()
            .expect("in-memory remote lock poisoned")
            .renew_count
    }

    fn now_locked(st: &InMemoryState) -> DateTime<Utc> {
        Utc::now() + chrono::Duration::milliseconds(st.clock_offset_ms)
    }

    fn prune_locked(st: &mut InMemoryState, host_key: &str, now: DateTime<Utc>) -> usize {
        let key = sanitize_lock_segment(host_key);
        let Some(entries) = st.hosts.get_mut(&key) else {
            return 0;
        };
        let before = entries.len();
        entries.retain(|l| l.expires_at > now);
        before.saturating_sub(entries.len())
    }
}

#[async_trait]
impl RemoteLockTransport for InMemoryRemoteLockTransport {
    async fn try_acquire(&self, req: &RemoteAcquireRequest) -> Result<RemoteAcquireOutcome> {
        let mut st = self.state.lock().expect("in-memory remote lock poisoned");
        if let Some(ref err) = st.fail_error {
            return Err(IosmuxError::CommandFailed {
                cmd: "remote_lock(try_acquire)".into(),
                stderr: err.clone(),
            });
        }
        let now = Self::now_locked(&st);
        let key = sanitize_lock_segment(&req.host_key);
        Self::prune_locked(&mut st, &key, now);
        let active = st.hosts.entry(key.clone()).or_default();
        let ttl = chrono::Duration::seconds(req.ttl_secs.max(1) as i64);

        if let Some(existing) = active.iter_mut().find(|l| l.lock_id == req.lock_id) {
            existing.expires_at = now + ttl;
            return Ok(RemoteAcquireOutcome::Acquired {
                lease: existing.clone(),
            });
        }

        let slot = match req.phase {
            RemoteLockPhase::Build => {
                let blockers: Vec<RemoteLockMetadata> = active
                    .iter()
                    .filter(|l| matches!(l.phase, RemoteLockPhase::Build | RemoteLockPhase::Crawl))
                    .cloned()
                    .collect();
                if !blockers.is_empty() {
                    return Ok(RemoteAcquireOutcome::Busy {
                        holders: blockers,
                        reason: "remote host has active build or crawl lock(s)".into(),
                    });
                }
                None
            }
            RemoteLockPhase::Crawl => {
                let build_blockers: Vec<RemoteLockMetadata> = active
                    .iter()
                    .filter(|l| l.phase == RemoteLockPhase::Build)
                    .cloned()
                    .collect();
                if !build_blockers.is_empty() {
                    return Ok(RemoteAcquireOutcome::Busy {
                        holders: build_blockers,
                        reason: "remote host is in Phase A (build)".into(),
                    });
                }
                let max_sims = req.max_concurrent_sims.max(1);
                let crawl_leases: Vec<RemoteLockMetadata> = active
                    .iter()
                    .filter(|l| l.phase == RemoteLockPhase::Crawl)
                    .cloned()
                    .collect();
                let used: HashSet<usize> = crawl_leases.iter().filter_map(|l| l.slot).collect();
                let Some(free_slot) = (0..max_sims).find(|s| !used.contains(s)) else {
                    return Ok(RemoteAcquireOutcome::Busy {
                        holders: crawl_leases,
                        reason: format!("all {max_sims} remote simulator slot(s) are busy"),
                    });
                };
                Some(free_slot)
            }
            RemoteLockPhase::Upload => {
                let blockers: Vec<RemoteLockMetadata> = active
                    .iter()
                    .filter(|l| l.phase == RemoteLockPhase::Upload)
                    .cloned()
                    .collect();
                if !blockers.is_empty() {
                    return Ok(RemoteAcquireOutcome::Busy {
                        holders: blockers,
                        reason: "remote host already has an active upload".into(),
                    });
                }
                None
            }
            RemoteLockPhase::ColdBoot => {
                let blockers: Vec<RemoteLockMetadata> = active
                    .iter()
                    .filter(|l| l.phase == RemoteLockPhase::ColdBoot)
                    .cloned()
                    .collect();
                if !blockers.is_empty() {
                    return Ok(RemoteAcquireOutcome::Busy {
                        holders: blockers,
                        reason: "remote host already has an active cold boot".into(),
                    });
                }
                None
            }
        };

        let next_epoch = {
            let entry = st.fencing_epochs.entry(key.clone()).or_insert(0);
            *entry += 1;
            *entry
        };
        let active = st.hosts.entry(key).or_default();
        let lease = RemoteLockMetadata {
            lock_id: req.lock_id.clone(),
            client_host: req.client_host.clone(),
            pid: req.pid,
            op: req.op.clone(),
            phase: req.phase,
            slot,
            acquired_at: now,
            expires_at: now + ttl,
            fencing_epoch: next_epoch,
        };
        active.push(lease.clone());
        Ok(RemoteAcquireOutcome::Acquired { lease })
    }

    async fn renew(
        &self,
        host_key: &str,
        lock_id: &str,
        ttl_secs: u64,
    ) -> Result<Option<RemoteLockMetadata>> {
        let mut st = self.state.lock().expect("in-memory remote lock poisoned");
        if let Some(ref err) = st.fail_error {
            return Err(IosmuxError::CommandFailed {
                cmd: "remote_lock(renew)".into(),
                stderr: err.clone(),
            });
        }
        let now = Self::now_locked(&st);
        let key = sanitize_lock_segment(host_key);
        Self::prune_locked(&mut st, &key, now);
        st.renew_count += 1;
        let ttl = chrono::Duration::seconds(ttl_secs.max(1) as i64);
        let Some(entries) = st.hosts.get_mut(&key) else {
            return Ok(None);
        };
        if let Some(found) = entries.iter_mut().find(|l| l.lock_id == lock_id) {
            found.expires_at = now + ttl;
            return Ok(Some(found.clone()));
        }
        Ok(None)
    }

    async fn release(&self, host_key: &str, lock_id: &str) -> Result<bool> {
        let mut st = self.state.lock().expect("in-memory remote lock poisoned");
        if let Some(ref err) = st.fail_error {
            return Err(IosmuxError::CommandFailed {
                cmd: "remote_lock(release)".into(),
                stderr: err.clone(),
            });
        }
        let now = Self::now_locked(&st);
        let key = sanitize_lock_segment(host_key);
        Self::prune_locked(&mut st, &key, now);
        let Some(entries) = st.hosts.get_mut(&key) else {
            return Ok(false);
        };
        let before = entries.len();
        entries.retain(|l| l.lock_id != lock_id);
        Ok(entries.len() != before)
    }

    async fn inspect(&self, host_key: &str) -> Result<Vec<RemoteLockMetadata>> {
        let mut st = self.state.lock().expect("in-memory remote lock poisoned");
        if let Some(ref err) = st.fail_error {
            return Err(IosmuxError::CommandFailed {
                cmd: "remote_lock(inspect)".into(),
                stderr: err.clone(),
            });
        }
        let now = Self::now_locked(&st);
        let key = sanitize_lock_segment(host_key);
        Self::prune_locked(&mut st, &key, now);
        Ok(st.hosts.get(&key).cloned().unwrap_or_default())
    }

    async fn break_stale(&self, host_key: &str, force_all: bool) -> Result<usize> {
        let mut st = self.state.lock().expect("in-memory remote lock poisoned");
        if let Some(ref err) = st.fail_error {
            return Err(IosmuxError::CommandFailed {
                cmd: "remote_lock(break_stale)".into(),
                stderr: err.clone(),
            });
        }
        let now = Self::now_locked(&st);
        let key = sanitize_lock_segment(host_key);
        if force_all {
            let count = st.hosts.get(&key).map(Vec::len).unwrap_or(0);
            st.hosts.remove(&key);
            return Ok(count);
        }
        Ok(Self::prune_locked(&mut st, &key, now))
    }
}

/// Authoritative remote Mac host lock client supporting bounded waiting, stale expiry, and heartbeats.
#[derive(Clone)]
pub struct RemoteHostLock {
    host_label: String,
    host_key: String,
    transport: Arc<dyn RemoteLockTransport>,
    lease_ttl: Duration,
    heartbeat_interval: Duration,
    client_host: String,
    initial_backoff: Duration,
    max_backoff: Duration,
}

impl fmt::Debug for RemoteHostLock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteHostLock")
            .field("host_label", &self.host_label)
            .field("host_key", &self.host_key)
            .field("lease_ttl", &self.lease_ttl)
            .field("heartbeat_interval", &self.heartbeat_interval)
            .field("client_host", &self.client_host)
            .finish()
    }
}

impl RemoteHostLock {
    /// Construct a remote lock backed by SSH (`SshRemoteLockTransport`).
    ///
    /// Uses the canonical remote lock key [`DEFAULT_REMOTE_LOCK_KEY`] (`/tmp/iosmux-locks/host`)
    /// on the macOS machine so workstations naming the same Mac differently in their local
    /// `iosmux.toml` (`macbox` vs `studio`) coordinate on the exact same lock directory,
    /// while preserving `host_alias` as the local diagnostic label.
    pub fn for_ssh(host_alias: impl Into<String>, ssh_target: impl Into<String>) -> Self {
        Self::with_transport(
            DEFAULT_REMOTE_LOCK_KEY,
            Arc::new(SshRemoteLockTransport::new(ssh_target)),
        )
        .with_host_label(host_alias)
    }

    /// Construct a remote lock with a custom/mock [`RemoteLockTransport`].
    pub fn with_transport(
        host_key: impl Into<String>,
        transport: Arc<dyn RemoteLockTransport>,
    ) -> Self {
        let key = host_key.into();
        Self {
            host_label: key.clone(),
            host_key: key,
            transport,
            lease_ttl: Duration::from_secs(DEFAULT_REMOTE_LEASE_TTL_SECS),
            heartbeat_interval: Duration::from_secs(DEFAULT_REMOTE_HEARTBEAT_INTERVAL_SECS),
            client_host: local_hostname(),
            initial_backoff: Duration::from_millis(50),
            max_backoff: Duration::from_millis(500),
        }
    }

    pub fn host_key(&self) -> &str {
        &self.host_key
    }

    pub fn host_label(&self) -> &str {
        &self.host_label
    }

    pub fn with_host_label(mut self, label: impl Into<String>) -> Self {
        self.host_label = label.into();
        self
    }

    pub fn with_remote_lock_key(mut self, host_key: impl Into<String>) -> Self {
        self.host_key = host_key.into();
        self
    }

    pub fn with_lease_ttl(mut self, ttl: Duration) -> Self {
        self.lease_ttl = ttl.max(Duration::from_secs(1));
        self
    }

    pub fn with_heartbeat_interval(mut self, interval: Duration) -> Self {
        self.heartbeat_interval = interval.max(Duration::from_millis(10));
        self
    }

    pub fn with_client_host(mut self, client_host: impl Into<String>) -> Self {
        self.client_host = client_host.into();
        self
    }

    pub fn with_backoff(mut self, initial: Duration, max: Duration) -> Self {
        self.initial_backoff = initial.max(Duration::from_millis(5));
        self.max_backoff = max.max(self.initial_backoff);
        self
    }

    /// Single non-blocking attempt to acquire a remote lock lease.
    pub async fn try_acquire(
        &self,
        phase: RemoteLockPhase,
        max_concurrent_sims: usize,
        op: &str,
    ) -> Result<Option<RemoteLockLease>> {
        let req = RemoteAcquireRequest {
            host_key: self.host_key.clone(),
            lock_id: generate_lock_id(&self.client_host, phase),
            client_host: self.client_host.clone(),
            pid: std::process::id(),
            op: op.to_string(),
            phase,
            max_concurrent_sims: max_concurrent_sims.max(1),
            ttl_secs: self.lease_ttl.as_secs().max(1),
        };
        match self.transport.try_acquire(&req).await? {
            RemoteAcquireOutcome::Acquired { lease } => Ok(Some(self.start_lease(lease))),
            RemoteAcquireOutcome::Busy { .. } => Ok(None),
        }
    }

    /// Acquire a remote lock lease, polling with bounded backoff up to `timeout`.
    /// Fails closed with [`IosmuxError::PhaseViolation`] including active holder metadata on timeout.
    pub async fn acquire(
        &self,
        phase: RemoteLockPhase,
        max_concurrent_sims: usize,
        op: &str,
        timeout: Duration,
    ) -> Result<RemoteLockLease> {
        let deadline = Instant::now() + timeout;
        let lock_id = generate_lock_id(&self.client_host, phase);
        let req = RemoteAcquireRequest {
            host_key: self.host_key.clone(),
            lock_id,
            client_host: self.client_host.clone(),
            pid: std::process::id(),
            op: op.to_string(),
            phase,
            max_concurrent_sims: max_concurrent_sims.max(1),
            ttl_secs: self.lease_ttl.as_secs().max(1),
        };

        let mut backoff = self.initial_backoff;
        loop {
            match self.transport.try_acquire(&req).await? {
                RemoteAcquireOutcome::Acquired { lease } => {
                    return Ok(self.start_lease(lease));
                }
                RemoteAcquireOutcome::Busy { holders, reason } => {
                    let now = Instant::now();
                    if now >= deadline {
                        let holder_diag = if holders.is_empty() {
                            "no holder metadata reported".to_string()
                        } else {
                            holders
                                .iter()
                                .map(RemoteLockMetadata::summary)
                                .collect::<Vec<_>>()
                                .join("; ")
                        };
                        return Err(IosmuxError::PhaseViolation {
                            host: self.host_label.clone(),
                            detail: format!(
                                "timed out after {:.1}s acquiring remote `{phase}` lock (op={op}): {reason} | holders: [{holder_diag}]",
                                timeout.as_secs_f64()
                            ),
                        });
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    tokio::time::sleep(backoff.min(remaining)).await;
                    backoff = (backoff * 2).min(self.max_backoff);
                }
            }
        }
    }

    /// Inspect active (non-expired) remote leases on this host.
    pub async fn inspect(&self) -> Result<Vec<RemoteLockMetadata>> {
        self.transport.inspect(&self.host_key).await
    }

    /// Prune expired remote leases (or forcibly clear all leases when `force_all` is `true`).
    pub async fn break_stale(&self, force_all: bool) -> Result<usize> {
        self.transport.break_stale(&self.host_key, force_all).await
    }

    fn start_lease(&self, metadata: RemoteLockMetadata) -> RemoteLockLease {
        let released = Arc::new(AtomicBool::new(false));
        let lost = Arc::new(AtomicBool::new(false));
        let (lost_tx, lost_rx) = watch::channel(false);
        let heartbeat_handle = if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let transport = Arc::clone(&self.transport);
            let host_key = self.host_key.clone();
            let lock_id = metadata.lock_id.clone();
            let ttl_secs = self.lease_ttl.as_secs().max(1);
            let interval = self.heartbeat_interval;
            let released_bg = Arc::clone(&released);
            let lost_bg = Arc::clone(&lost);
            let initial_ttl = (metadata.expires_at - metadata.acquired_at)
                .to_std()
                .unwrap_or(Duration::from_secs(ttl_secs));
            let mut local_deadline = tokio::time::Instant::now() + initial_ttl;
            Some(handle.spawn(async move {
                let mut next_sleep = interval;
                loop {
                    tokio::time::sleep(next_sleep).await;
                    if released_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let attempt_started = tokio::time::Instant::now();
                    let renew_outcome = tokio::select! {
                        biased;
                        res = transport.renew(&host_key, &lock_id, ttl_secs) => Some(res),
                        _ = tokio::time::sleep_until(local_deadline) => None,
                    };
                    if released_bg.load(Ordering::Acquire) {
                        break;
                    }
                    match renew_outcome {
                        Some(Ok(Some(_))) => {
                            local_deadline = attempt_started + Duration::from_secs(ttl_secs);
                            next_sleep = interval;
                        }
                        Some(Ok(None)) | None => {
                            lost_bg.store(true, Ordering::Release);
                            let _ = lost_tx.send(true);
                            break;
                        }
                        Some(Err(_)) => {
                            let now_inst = tokio::time::Instant::now();
                            if now_inst >= local_deadline {
                                lost_bg.store(true, Ordering::Release);
                                let _ = lost_tx.send(true);
                                break;
                            }
                            // Transient SSH/network hiccup: retry before the monotonic local deadline expires.
                            let remaining = local_deadline.saturating_duration_since(now_inst);
                            next_sleep = interval.min(remaining);
                        }
                    }
                }
            }))
        } else {
            None
        };

        RemoteLockLease {
            metadata,
            host_key: self.host_key.clone(),
            transport: Arc::clone(&self.transport),
            released,
            lost,
            lost_rx,
            heartbeat_handle,
        }
    }
}

/// Active remote lease handle. Renews automatically in the background while held,
/// and releases cleanly via [`Self::release`] or best-effort on `Drop`.
pub struct RemoteLockLease {
    metadata: RemoteLockMetadata,
    host_key: String,
    transport: Arc<dyn RemoteLockTransport>,
    released: Arc<AtomicBool>,
    lost: Arc<AtomicBool>,
    lost_rx: watch::Receiver<bool>,
    heartbeat_handle: Option<JoinHandle<()>>,
}

impl fmt::Debug for RemoteLockLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteLockLease")
            .field("host_key", &self.host_key)
            .field("metadata", &self.metadata)
            .field("released", &self.is_released())
            .field("lost", &self.is_lost())
            .finish()
    }
}

impl RemoteLockLease {
    pub fn metadata(&self) -> &RemoteLockMetadata {
        &self.metadata
    }

    pub fn lock_id(&self) -> &str {
        &self.metadata.lock_id
    }

    pub fn slot(&self) -> Option<usize> {
        self.metadata.slot
    }

    pub fn is_released(&self) -> bool {
        self.released.load(Ordering::Acquire)
    }

    pub fn is_lost(&self) -> bool {
        self.lost.load(Ordering::Acquire)
    }

    /// Resolves as soon as the remote lease is confirmed lost (either evicted/missing
    /// on the remote coordinator or renewal errors persisted past `expires_at`).
    /// Pends forever while the lease remains healthy or is released normally.
    pub async fn wait_lost(&self) {
        if self.is_lost() {
            return;
        }
        let mut rx = self.lost_rx.clone();
        loop {
            if *rx.borrow_and_update() || self.is_lost() {
                return;
            }
            if rx.changed().await.is_err() {
                if self.is_lost() {
                    return;
                }
                std::future::pending::<()>().await;
            }
        }
    }

    /// Explicitly stop the heartbeat and release the remote lock lease synchronously with await.
    pub async fn release(mut self) -> Result<bool> {
        if let Some(handle) = self.heartbeat_handle.take() {
            handle.abort();
        }
        if !self.released.swap(true, Ordering::AcqRel) {
            self.transport
                .release(&self.host_key, &self.metadata.lock_id)
                .await
        } else {
            Ok(false)
        }
    }
}

impl Drop for RemoteLockLease {
    fn drop(&mut self) {
        if let Some(handle) = self.heartbeat_handle.take() {
            handle.abort();
        }
        if !self.released.swap(true, Ordering::AcqRel) {
            let transport = Arc::clone(&self.transport);
            let host_key = self.host_key.clone();
            let lock_id = self.metadata.lock_id.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = transport.release(&host_key, &lock_id).await;
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn multi_client_phase_a_and_phase_b_exclusion_and_slot_cap() {
        let transport = Arc::new(InMemoryRemoteLockTransport::new());
        let client_a = RemoteHostLock::with_transport("macbox", transport.clone())
            .with_client_host("linux-workstation-a")
            .with_backoff(Duration::from_millis(5), Duration::from_millis(20));
        let client_b = RemoteHostLock::with_transport("macbox", transport.clone())
            .with_client_host("linux-workstation-b")
            .with_backoff(Duration::from_millis(5), Duration::from_millis(20));

        // Client A and Client B each claim one Phase B slot under cap=2.
        let c1 = client_a
            .acquire(
                RemoteLockPhase::Crawl,
                2,
                "qa-a",
                Duration::from_millis(200),
            )
            .await
            .unwrap();
        let c2 = client_b
            .acquire(
                RemoteLockPhase::Crawl,
                2,
                "qa-b",
                Duration::from_millis(200),
            )
            .await
            .unwrap();
        assert_eq!(c1.slot(), Some(0));
        assert_eq!(c2.slot(), Some(1));

        // 3rd concurrent crawl slot is blocked and reports both holders on timeout.
        let cap_err = client_b
            .acquire(RemoteLockPhase::Crawl, 2, "qa-c", Duration::from_millis(40))
            .await
            .unwrap_err();
        match cap_err {
            IosmuxError::PhaseViolation { host, detail } => {
                assert_eq!(host, "macbox");
                assert!(detail.contains("linux-workstation-a"));
                assert!(detail.contains("linux-workstation-b"));
                assert!(detail.contains("slot=0"));
                assert!(detail.contains("slot=1"));
            }
            other => panic!("expected PhaseViolation, got {other:?}"),
        }

        // Phase A build is blocked while crawls are active.
        let build_err = client_a
            .acquire(
                RemoteLockPhase::Build,
                2,
                "xcodebuild",
                Duration::from_millis(40),
            )
            .await
            .unwrap_err();
        assert!(matches!(build_err, IosmuxError::PhaseViolation { .. }));

        // Upload does NOT block or get blocked by Phase B crawls!
        let up1 = client_a
            .acquire(
                RemoteLockPhase::Upload,
                2,
                "altool-1",
                Duration::from_millis(100),
            )
            .await
            .unwrap();
        // A second concurrent upload IS blocked by Upload 1.
        let up2_err = client_b
            .acquire(
                RemoteLockPhase::Upload,
                2,
                "altool-2",
                Duration::from_millis(40),
            )
            .await
            .unwrap_err();
        assert!(matches!(up2_err, IosmuxError::PhaseViolation { .. }));
        up1.release().await.unwrap();

        // Releasing slot 0 allows another crawl to take slot 0.
        c1.release().await.unwrap();
        let c3 = client_b
            .acquire(
                RemoteLockPhase::Crawl,
                2,
                "qa-c",
                Duration::from_millis(100),
            )
            .await
            .unwrap();
        assert_eq!(c3.slot(), Some(0));

        // Releasing all crawls lets Phase A build acquire exclusively.
        c2.release().await.unwrap();
        c3.release().await.unwrap();
        let build = client_a
            .acquire(
                RemoteLockPhase::Build,
                2,
                "xcodebuild",
                Duration::from_millis(100),
            )
            .await
            .unwrap();
        assert_eq!(build.slot(), None);
        assert!(
            client_b
                .try_acquire(RemoteLockPhase::Crawl, 2, "qa-blocked")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            client_b
                .try_acquire(RemoteLockPhase::Build, 2, "build-blocked")
                .await
                .unwrap()
                .is_none()
        );
        build.release().await.unwrap();
        assert!(client_a.inspect().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn stale_remote_lease_expires_and_reaps_automatically() {
        let transport = Arc::new(InMemoryRemoteLockTransport::new());
        let client_a = RemoteHostLock::with_transport("macbox", transport.clone())
            .with_client_host("crashed-client")
            .with_lease_ttl(Duration::from_secs(5))
            // Very long heartbeat so it simulates a crashed client that never renews.
            .with_heartbeat_interval(Duration::from_secs(3600));
        let client_b = RemoteHostLock::with_transport("macbox", transport.clone())
            .with_client_host("live-client")
            .with_backoff(Duration::from_millis(5), Duration::from_millis(15));

        let lease_a = client_a
            .acquire(
                RemoteLockPhase::Build,
                2,
                "stuck-build",
                Duration::from_millis(100),
            )
            .await
            .unwrap();
        // Simulate process hard-crash without Drop by forgetting the lease? No, avoid leaking task;
        // abort heartbeat handle directly so it stops renewing while leaving remote lease orphaned.
        let mut lease_a = lease_a;
        if let Some(h) = lease_a.heartbeat_handle.take() {
            h.abort();
        }
        lease_a.released.store(true, Ordering::Release);
        drop(lease_a);

        // Immediately blocked because TTL has not elapsed yet.
        assert!(
            client_b
                .try_acquire(RemoteLockPhase::Build, 2, "next-build")
                .await
                .unwrap()
                .is_none()
        );

        // Advance remote clock past the 5s TTL.
        transport.advance_clock(Duration::from_secs(6));

        // Client B automatically reaps the expired remote lease and acquires!
        let lease_b = client_b
            .acquire(
                RemoteLockPhase::Build,
                2,
                "next-build",
                Duration::from_millis(100),
            )
            .await
            .unwrap();
        assert_eq!(lease_b.metadata().client_host, "live-client");
        lease_b.release().await.unwrap();
    }

    #[tokio::test]
    async fn background_heartbeat_renews_active_lease_and_drop_releases() {
        let transport = Arc::new(InMemoryRemoteLockTransport::new());
        let client_a = RemoteHostLock::with_transport("macbox", transport.clone())
            .with_client_host("client-a")
            .with_lease_ttl(Duration::from_secs(2))
            .with_heartbeat_interval(Duration::from_millis(25));
        let client_b = RemoteHostLock::with_transport("macbox", transport.clone())
            .with_client_host("client-b")
            .with_backoff(Duration::from_millis(10), Duration::from_millis(25));

        let lease_a = client_a
            .acquire(
                RemoteLockPhase::Build,
                2,
                "long-build",
                Duration::from_millis(100),
            )
            .await
            .unwrap();

        // Wait for multiple background heartbeat renewals (bounded poll to avoid CI scheduling flakes).
        let renew_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while transport.renew_count() < 2 && tokio::time::Instant::now() < renew_deadline {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(
            transport.renew_count() >= 2,
            "expected >= 2 heartbeat renewals, got {}",
            transport.renew_count()
        );
        assert!(!lease_a.is_lost());

        // Drop without explicit release() should trigger best-effort background release.
        drop(lease_a);

        // Client B polling briefly should acquire as soon as Drop's spawned release runs.
        let lease_b = client_b
            .acquire(
                RemoteLockPhase::Build,
                2,
                "after-drop",
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(lease_b.metadata().client_host, "client-b");
        lease_b.release().await.unwrap();
    }

    #[tokio::test]
    async fn transport_failure_fails_closed() {
        let transport = Arc::new(InMemoryRemoteLockTransport::new());
        transport.set_transport_error(Some(
            "ssh: connect to host macbox port 22: Connection refused".into(),
        ));
        let client = RemoteHostLock::with_transport("macbox", transport);
        let err = client
            .acquire(
                RemoteLockPhase::Build,
                2,
                "xcodebuild",
                Duration::from_millis(50),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, IosmuxError::CommandFailed { .. }));
    }

    #[tokio::test]
    async fn python_fcntl_flock_coordinator_works_end_to_end_locally() {
        // Exercises the exact REMOTE_LOCK_PY_SCRIPT used by SshRemoteLockTransport on a local tempdir.
        let base_dir =
            std::env::temp_dir().join(format!("iosmux-remote-py-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base_dir);
        let transport = Arc::new(SshRemoteLockTransport::local_with_base_dir(
            base_dir.display().to_string(),
        ));
        let lock_a = RemoteHostLock::with_transport("macbox-py", transport.clone())
            .with_client_host("host-a")
            .with_lease_ttl(Duration::from_secs(30));
        let lock_b = RemoteHostLock::with_transport("macbox-py", transport)
            .with_client_host("host-b")
            .with_lease_ttl(Duration::from_secs(30));

        let b = lock_a
            .acquire(RemoteLockPhase::Build, 2, "archive", Duration::from_secs(2))
            .await
            .unwrap();
        assert!(
            lock_b
                .try_acquire(RemoteLockPhase::Crawl, 2, "sim-qa")
                .await
                .unwrap()
                .is_none()
        );
        let inspected = lock_a.inspect().await.unwrap();
        assert_eq!(inspected.len(), 1);
        assert_eq!(inspected[0].op, "archive");
        assert_eq!(inspected[0].client_host, "host-a");

        b.release().await.unwrap();

        let c1 = lock_a
            .acquire(RemoteLockPhase::Crawl, 2, "sim-1", Duration::from_secs(2))
            .await
            .unwrap();
        let c2 = lock_b
            .acquire(RemoteLockPhase::Crawl, 2, "sim-2", Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(c1.slot(), Some(0));
        assert_eq!(c2.slot(), Some(1));
        assert!(
            lock_b
                .try_acquire(RemoteLockPhase::Crawl, 2, "sim-3")
                .await
                .unwrap()
                .is_none()
        );
        c1.release().await.unwrap();
        c2.release().await.unwrap();
        assert!(lock_a.inspect().await.unwrap().is_empty());

        let _ = std::fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn remote_lock_loss_propagates_on_eviction_and_sustained_renewal_errors() {
        // Case 1: Remote eviction (`renew` returns `Ok(None)`) triggers `wait_lost()` + `is_lost()`.
        let transport = Arc::new(InMemoryRemoteLockTransport::new());
        let client = RemoteHostLock::with_transport("macbox", transport.clone())
            .with_client_host("linux-a")
            .with_lease_ttl(Duration::from_secs(5))
            .with_heartbeat_interval(Duration::from_millis(20));

        let lease = client
            .acquire(
                RemoteLockPhase::Build,
                2,
                "xcodebuild",
                Duration::from_secs(1),
            )
            .await
            .unwrap();
        assert!(!lease.is_lost());
        assert!(
            tokio::time::timeout(Duration::from_millis(40), lease.wait_lost())
                .await
                .is_err(),
            "healthy lease must not fire wait_lost()"
        );

        client.break_stale(true).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), lease.wait_lost())
            .await
            .expect("evicted lease must resolve wait_lost()");
        assert!(lease.is_lost());
        let _ = lease.release().await;

        // Case 2: Transient renewal error before `expires_at` recovers, while sustained errors
        // past `expires_at` mark the lease lost and resolve `wait_lost()`.
        let transport2 = Arc::new(InMemoryRemoteLockTransport::new());
        let client2 = RemoteHostLock::with_transport("macbox", transport2.clone())
            .with_client_host("linux-b")
            .with_lease_ttl(Duration::from_secs(1))
            .with_heartbeat_interval(Duration::from_millis(25));

        let lease2 = client2
            .acquire(RemoteLockPhase::Build, 2, "archive", Duration::from_secs(1))
            .await
            .unwrap();
        let renew2_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while transport2.renew_count() < 1 && tokio::time::Instant::now() < renew2_deadline {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(transport2.renew_count() >= 1);

        // Brief transient outage (< 1s TTL) must NOT mark the lease lost.
        transport2.set_transport_error(Some("ssh: temporary glitch".into()));
        tokio::time::sleep(Duration::from_millis(80)).await;
        transport2.set_transport_error(None);
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            !lease2.is_lost(),
            "transient renew error must recover before expiry"
        );

        // Sustained outage past the 1s TTL MUST mark the lease lost and resolve wait_lost().
        transport2.set_transport_error(Some("ssh: Broken pipe".into()));
        tokio::time::timeout(Duration::from_secs(3), lease2.wait_lost())
            .await
            .expect("sustained renew failure past expires_at must trigger wait_lost()");
        assert!(lease2.is_lost());
        let _ = lease2.release().await;

        // Case 3: Remote wall-clock behind local wall-clock (skew) must NOT cause false-positive
        // lock loss on a single transient renew error while monotonic `local_deadline` has headroom.
        let transport3 = Arc::new(InMemoryRemoteLockTransport::new());
        transport3.state.lock().unwrap().clock_offset_ms = -300_000;
        let client3 = RemoteHostLock::with_transport("macbox", transport3.clone())
            .with_client_host("linux-skew")
            .with_lease_ttl(Duration::from_secs(2))
            .with_heartbeat_interval(Duration::from_millis(25));
        let lease3 = client3
            .acquire(
                RemoteLockPhase::Build,
                2,
                "skew-build",
                Duration::from_secs(1),
            )
            .await
            .unwrap();
        assert!(Utc::now() >= lease3.metadata().expires_at);
        transport3.set_transport_error(Some("ssh: transient skew hiccup".into()));
        tokio::time::sleep(Duration::from_millis(80)).await;
        transport3.set_transport_error(None);
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            !lease3.is_lost(),
            "wall-clock skew must not trigger false-positive lock loss on transient renew error"
        );
        let _ = lease3.release().await;
    }

    #[tokio::test]
    async fn for_ssh_shares_canonical_remote_lock_dir_across_local_aliases() {
        let ssh_macbox = RemoteHostLock::for_ssh("macbox", "10.0.0.10");
        let ssh_studio = RemoteHostLock::for_ssh("studio", "10.0.0.10");
        assert_eq!(ssh_macbox.host_key(), DEFAULT_REMOTE_LOCK_KEY);
        assert_eq!(ssh_studio.host_key(), DEFAULT_REMOTE_LOCK_KEY);
        assert_eq!(ssh_macbox.host_label(), "macbox");
        assert_eq!(ssh_studio.host_label(), "studio");

        // End-to-end check on the Python flock coordinator: two aliases sharing DEFAULT_REMOTE_LOCK_KEY
        // coordinate in `<base_dir>/host` while reporting their respective local alias in diagnostics.
        let base_dir =
            std::env::temp_dir().join(format!("iosmux-remote-alias-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base_dir);
        let transport = Arc::new(SshRemoteLockTransport::local_with_base_dir(
            base_dir.display().to_string(),
        ));
        let lock_a = RemoteHostLock::with_transport(DEFAULT_REMOTE_LOCK_KEY, transport.clone())
            .with_host_label("macbox")
            .with_client_host("workstation-a")
            .with_backoff(Duration::from_millis(10), Duration::from_millis(25));
        let lock_b = RemoteHostLock::with_transport(DEFAULT_REMOTE_LOCK_KEY, transport)
            .with_host_label("studio")
            .with_client_host("workstation-b")
            .with_backoff(Duration::from_millis(10), Duration::from_millis(25));

        let build = lock_a
            .acquire(
                RemoteLockPhase::Build,
                2,
                "xcodebuild",
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert!(base_dir.join(DEFAULT_REMOTE_LOCK_KEY).is_dir());

        let err = lock_b
            .acquire(
                RemoteLockPhase::Crawl,
                2,
                "sim-qa",
                Duration::from_millis(80),
            )
            .await
            .unwrap_err();
        match err {
            IosmuxError::PhaseViolation { host, detail } => {
                assert_eq!(host, "studio");
                assert!(detail.contains("workstation-a"), "detail={detail}");
            }
            other => panic!("expected PhaseViolation across aliases, got {other:?}"),
        }

        build.release().await.unwrap();
        let _ = std::fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn python_coordinator_fails_closed_on_corrupt_state_json() {
        let base_dir = std::env::temp_dir().join(format!(
            "iosmux-remote-py-corrupt-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base_dir);
        let lock_dir = base_dir.join("macbox-corrupt");
        std::fs::create_dir_all(&lock_dir).unwrap();
        let state_path = lock_dir.join("state.json");
        std::fs::write(&state_path, "{corrupt json").unwrap();

        let transport = Arc::new(SshRemoteLockTransport::local_with_base_dir(
            base_dir.display().to_string(),
        ));
        let lock =
            RemoteHostLock::with_transport("macbox-corrupt", transport).with_client_host("host-a");

        // Must fail closed rather than silently returning [] and wiping state.json.
        assert!(lock.inspect().await.is_err());
        assert!(
            lock.try_acquire(RemoteLockPhase::Build, 2, "archive")
                .await
                .is_err()
        );
        assert_eq!(
            std::fs::read_to_string(&state_path).unwrap(),
            "{corrupt json"
        );

        let _ = std::fs::remove_dir_all(&base_dir);
    }

    #[test]
    fn ssh_remote_lock_transport_defaults_and_retry_backoff_are_bounded() {
        let ssh_t = SshRemoteLockTransport::new("macbox");
        assert_eq!(ssh_t.max_ssh_retries, 3);
        let local_t = SshRemoteLockTransport::local_with_base_dir("/tmp/test-locks");
        assert_eq!(local_t.max_ssh_retries, 0);

        let d0 = remote_lock_ssh_retry_delay_ms(0);
        let d1 = remote_lock_ssh_retry_delay_ms(1);
        let d2 = remote_lock_ssh_retry_delay_ms(2);
        let d9 = remote_lock_ssh_retry_delay_ms(9);
        assert!((200..=275).contains(&d0));
        assert!((400..=475).contains(&d1));
        assert!((800..=875).contains(&d2));
        assert!(d9 <= 2000);
    }

    #[tokio::test]
    async fn python_coordinator_persists_monotonic_fencing_epoch_and_monotonic_lease_expiry() {
        let base_dir = std::env::temp_dir().join(format!(
            "iosmux-remote-py-fence-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base_dir);
        let transport = Arc::new(SshRemoteLockTransport::local_with_base_dir(
            base_dir.display().to_string(),
        ));
        let lock = RemoteHostLock::with_transport("macbox-fence", transport.clone())
            .with_client_host("workstation-a")
            .with_lease_ttl(Duration::from_secs(60));

        // 1. First acquire gets fencing_epoch = 1.
        let lease1 = lock
            .acquire(RemoteLockPhase::Build, 2, "build-1", Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(lease1.metadata().fencing_epoch, 1);

        // Inspect state.json to verify expires_at_mono, boot_id, and fencing_epoch are persisted.
        let state_path = base_dir.join("macbox-fence").join("state.json");
        let state_json: Value =
            serde_json::from_str(&std::fs::read_to_string(&state_path).unwrap()).unwrap();
        assert_eq!(state_json["fencing_epoch"].as_u64(), Some(1));
        assert!(
            state_json["leases"][0]["expires_at_mono"]
                .as_f64()
                .is_some()
        );
        assert!(state_json["leases"][0]["boot_id"].as_str().is_some());

        // Simulate backward/forward wall-clock NTP jump by corrupting `expires_at_epoch` to 0
        // while keeping `expires_at_mono` in the future -> lease MUST stay active!
        let mut tampered = state_json.clone();
        tampered["leases"][0]["expires_at_epoch"] = serde_json::json!(0.0);
        std::fs::write(&state_path, serde_json::to_string(&tampered).unwrap()).unwrap();

        let renewed = transport
            .renew("macbox-fence", &lease1.metadata().lock_id, 60)
            .await
            .unwrap()
            .expect("lease with valid monotonic deadline must survive wall-clock jump");
        assert_eq!(renewed.fencing_epoch, 1);

        // Release and re-acquire -> fencing_epoch MUST strictly increment to 2.
        lease1.release().await.unwrap();
        let lease2 = lock
            .acquire(RemoteLockPhase::Build, 2, "build-2", Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(lease2.metadata().fencing_epoch, 2);

        // Simulate host reboot (mismatched boot_id) -> stale lease is automatically pruned!
        let mut rebooted: Value =
            serde_json::from_str(&std::fs::read_to_string(&state_path).unwrap()).unwrap();
        rebooted["leases"][0]["boot_id"] = serde_json::json!("previous-boot-uuid");
        std::fs::write(&state_path, serde_json::to_string(&rebooted).unwrap()).unwrap();
        let active_after_reboot = lock.inspect().await.unwrap();
        assert!(
            active_after_reboot.is_empty(),
            "lease from previous boot_id must be pruned"
        );

        let _ = lease2.release().await;
        let _ = std::fs::remove_dir_all(&base_dir);
    }

    #[tokio::test]
    async fn python_coordinator_falls_back_to_wall_clock_on_unknown_or_missing_boot_id() {
        let base_dir = std::env::temp_dir().join(format!(
            "iosmux-remote-py-unknown-boot-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base_dir);
        let transport = Arc::new(SshRemoteLockTransport::local_with_base_dir(
            base_dir.display().to_string(),
        ));
        let lock = RemoteHostLock::with_transport("macbox-boot-fb", transport.clone())
            .with_client_host("workstation-a")
            .with_lease_ttl(Duration::from_secs(60));

        let lease = lock
            .acquire(
                RemoteLockPhase::Build,
                2,
                "build-fb",
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        let state_path = base_dir.join("macbox-boot-fb").join("state.json");
        let base_state: Value =
            serde_json::from_str(&std::fs::read_to_string(&state_path).unwrap()).unwrap();

        // 1. lease_boot = None (legacy lease) with stale huge expires_at_mono and expired wall clock
        //    MUST be pruned via wall-clock fallback rather than wedging on stale monotonic time.
        let mut missing_boot_expired = base_state.clone();
        missing_boot_expired["leases"][0]
            .as_object_mut()
            .unwrap()
            .remove("boot_id");
        missing_boot_expired["leases"][0]["expires_at_mono"] = serde_json::json!(9e12);
        missing_boot_expired["leases"][0]["expires_at_epoch"] = serde_json::json!(1.0);
        std::fs::write(
            &state_path,
            serde_json::to_string(&missing_boot_expired).unwrap(),
        )
        .unwrap();
        assert!(
            lock.inspect().await.unwrap().is_empty(),
            "missing boot_id must fall back to wall-clock and prune expired lease"
        );

        // 2. lease_boot = None with future wall-clock and expired monotonic timestamp stays active via wall-clock.
        let mut missing_boot_live = base_state.clone();
        missing_boot_live["leases"][0]
            .as_object_mut()
            .unwrap()
            .remove("boot_id");
        missing_boot_live["leases"][0]["expires_at_mono"] = serde_json::json!(0.0);
        missing_boot_live["leases"][0]["expires_at_epoch"] =
            serde_json::json!((Utc::now().timestamp() + 120) as f64);
        std::fs::write(
            &state_path,
            serde_json::to_string(&missing_boot_live).unwrap(),
        )
        .unwrap();
        assert_eq!(
            lock.inspect().await.unwrap().len(),
            1,
            "missing boot_id with valid wall-clock deadline must stay active"
        );

        // 3. lease_boot = "unknown-boot" with stale huge expires_at_mono and expired wall-clock
        //    MUST be pruned via wall-clock fallback (never wedge post-reboot).
        let mut unknown_boot_expired = base_state.clone();
        unknown_boot_expired["leases"][0]["boot_id"] = serde_json::json!("unknown-boot");
        unknown_boot_expired["leases"][0]["expires_at_mono"] = serde_json::json!(9e12);
        unknown_boot_expired["leases"][0]["expires_at_epoch"] = serde_json::json!(1.0);
        std::fs::write(
            &state_path,
            serde_json::to_string(&unknown_boot_expired).unwrap(),
        )
        .unwrap();
        assert!(
            lock.inspect().await.unwrap().is_empty(),
            "unknown-boot lease must fall back to wall-clock and prune expired lease"
        );

        // 4. Direct check of `is_lease_active` when cur_boot_id == "unknown-boot" AND
        //    lease_boot == "unknown-boot": must NOT trust stale monotonic deadline.
        let py_probe = format!(
            r#"
src = {script:?}
fn_src = "def is_lease_active" + src.split("def is_lease_active", 1)[1].split("fd = os.open", 1)[0]
ns = {{}}
exec(fn_src, ns)
fn = ns["is_lease_active"]
assert fn({{"boot_id": "unknown-boot", "expires_at_mono": 9e12, "expires_at_epoch": 1.0}}, 100.0, 10.0, "unknown-boot") is False
assert fn({{"boot_id": "unknown-boot", "expires_at_mono": 0.0, "expires_at_epoch": 200.0}}, 100.0, 10.0, "unknown-boot") is True
assert fn({{"expires_at_mono": 9e12, "expires_at_epoch": 1.0}}, 100.0, 10.0, "boot-a") is False
assert fn({{"boot_id": "boot-a", "expires_at_mono": 50.0, "expires_at_epoch": 1.0}}, 100.0, 10.0, "boot-a") is True
assert fn({{"boot_id": "boot-a", "expires_at_mono": 9e12, "expires_at_epoch": 200.0}}, 100.0, 10.0, "boot-b") is False
print("ok")
"#,
            script = REMOTE_LOCK_PY_SCRIPT
        );
        let out = run_command_vec(&["python3".into(), "-c".into(), py_probe], None, None, 10)
            .await
            .unwrap();
        assert!(out.ok, "python probe failed: {}", out.stderr);

        let _ = lease.release().await;
        let _ = std::fs::remove_dir_all(&base_dir);
    }
}
