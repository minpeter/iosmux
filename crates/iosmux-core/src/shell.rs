//! Shared POSIX shell escaping, SSH host validation, SSH ControlMaster multiplexing,
//! and secret-scrubbing utilities.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::process::Command;

use crate::error::{IosmuxError, Result};

/// Default SSH `ConnectTimeout` in seconds for multiplexed host RPCs.
pub const DEFAULT_SSH_CONNECT_TIMEOUT_SECS: u64 = 15;

/// Default SSH `ControlPersist` lifetime for shared ControlMaster sockets.
pub const DEFAULT_SSH_CONTROL_PERSIST: &str = "120s";

/// Resolve the local directory for SSH `ControlMaster` sockets (`$XDG_RUNTIME_DIR/iosmux`
/// or `/tmp/iosmux` fallback).
pub fn resolve_ssh_control_dir(xdg_runtime_dir: Option<&str>) -> PathBuf {
    match xdg_runtime_dir.map(str::trim).filter(|s| !s.is_empty()) {
        Some(base) => PathBuf::from(base).join("iosmux"),
        None => PathBuf::from("/tmp/iosmux"),
    }
}

fn create_private_ssh_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// Ensure the local private (`0700`) SSH ControlMaster socket directory exists.
pub fn ensure_ssh_control_dir() -> PathBuf {
    let xdg = std::env::var("XDG_RUNTIME_DIR").ok();
    let dir = resolve_ssh_control_dir(xdg.as_deref());
    if create_private_ssh_dir(&dir).is_ok() {
        dir
    } else {
        let fallback = PathBuf::from("/tmp/iosmux");
        let _ = create_private_ssh_dir(&fallback);
        fallback
    }
}

/// Workload lane separating OpenSSH `ControlMaster` sockets so resetting a wedged
/// lock-RPC control socket never tears down healthy sibling `axe serve`/`simctl`/`xcodebuild` channels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshControlLane {
    /// Default shared lane for commands and streaming (`ssh-%C`).
    Default,
    /// Isolated lane dedicated to remote lock coordinator RPCs (`ssh-lock-%C`).
    Lock,
}

impl SshControlLane {
    fn socket_prefix(self) -> &'static str {
        match self {
            Self::Default => "ssh",
            Self::Lock => "ssh-lock",
        }
    }
}

/// Return the canonical OpenSSH `%C` `ControlPath` inside `control_dir` for a specific lane.
pub fn ssh_control_path_for_lane(control_dir: &Path, lane: SshControlLane) -> PathBuf {
    control_dir.join(format!("{}-%C", lane.socket_prefix()))
}

/// Return the canonical OpenSSH `%C` `ControlPath` inside `control_dir`.
pub fn ssh_control_path(control_dir: &Path) -> PathBuf {
    ssh_control_path_for_lane(control_dir, SshControlLane::Default)
}

/// Build base OpenSSH CLI arguments for a specific workload lane enabling `ControlMaster=auto`
/// multiplexing, keepalives, non-interactive `BatchMode=yes`, and `-- <target>` option-injection safety.
pub fn build_ssh_multiplex_base_args_for_lane(
    control_dir: &Path,
    target: &str,
    connect_timeout_secs: u64,
    lane: SshControlLane,
) -> Vec<String> {
    let control_path = ssh_control_path_for_lane(control_dir, lane);
    vec![
        "-o".into(),
        "ControlMaster=auto".into(),
        "-o".into(),
        format!("ControlPath={}", control_path.display()),
        "-o".into(),
        format!("ControlPersist={DEFAULT_SSH_CONTROL_PERSIST}"),
        "-o".into(),
        "ServerAliveInterval=15".into(),
        "-o".into(),
        "ServerAliveCountMax=3".into(),
        "-o".into(),
        "BatchMode=yes".into(),
        "-o".into(),
        format!("ConnectTimeout={}", connect_timeout_secs.max(1)),
        "--".into(),
        target.to_string(),
    ]
}

/// Build base OpenSSH CLI arguments enabling `ControlMaster=auto` multiplexing,
/// keepalives, non-interactive `BatchMode=yes`, and `-- <target>` option-injection safety.
pub fn build_ssh_multiplex_base_args(
    control_dir: &Path,
    target: &str,
    connect_timeout_secs: u64,
) -> Vec<String> {
    build_ssh_multiplex_base_args_for_lane(
        control_dir,
        target,
        connect_timeout_secs,
        SshControlLane::Default,
    )
}

/// Build OpenSSH CLI arguments for running `remote_cmd` over a lane-isolated ControlMaster socket.
pub fn build_ssh_multiplex_args_for_lane(
    control_dir: &Path,
    target: &str,
    remote_cmd: &str,
    connect_timeout_secs: u64,
    lane: SshControlLane,
) -> Vec<String> {
    let mut args =
        build_ssh_multiplex_base_args_for_lane(control_dir, target, connect_timeout_secs, lane);
    args.push(remote_cmd.to_string());
    args
}

/// Build OpenSSH CLI arguments for running `remote_cmd` over a shared ControlMaster socket.
pub fn build_ssh_multiplex_args(
    control_dir: &Path,
    target: &str,
    remote_cmd: &str,
    connect_timeout_secs: u64,
) -> Vec<String> {
    build_ssh_multiplex_args_for_lane(
        control_dir,
        target,
        remote_cmd,
        connect_timeout_secs,
        SshControlLane::Default,
    )
}

/// Return `true` if `stderr` indicates a transient SSH transport or multiplexing failure
/// (e.g. banner exchange timeout, kex reset, broken mux socket, connection reset/refused).
pub fn is_transient_ssh_stderr(stderr: &str) -> bool {
    let s = stderr.to_ascii_lowercase();
    s.contains("banner exchange")
        || s.contains("timed out")
        || s.contains("timeout")
        || s.contains("connection reset")
        || s.contains("connection refused")
        || s.contains("connection closed")
        || s.contains("broken pipe")
        || s.contains("kex_exchange_identification")
        || s.contains("control socket")
        || s.contains("mux_client")
        || s.contains("muxserver")
        || s.contains("shared connection")
        || s.contains("unexpected eof")
        || s.contains("temporarily unavailable")
}

/// Return `true` if `stderr` suggests a wedged or stale OpenSSH ControlMaster socket
/// that should be exited before retrying.
pub fn is_ssh_mux_error_stderr(stderr: &str) -> bool {
    let s = stderr.to_ascii_lowercase();
    s.contains("control socket")
        || s.contains("mux_client")
        || s.contains("muxserver")
        || s.contains("shared connection")
        || s.contains("broken pipe")
        || s.contains("connection closed")
        || s.contains("connection reset")
}

/// Best-effort teardown of a potentially stale SSH ControlMaster connection for `target`
/// scoped strictly to the specified `lane`.
pub async fn reset_ssh_control_master_for_lane(target: &str, lane: SshControlLane) {
    let Ok(valid_target) = validate_ssh_host(target) else {
        return;
    };
    let control_dir = ensure_ssh_control_dir();
    let control_path = ssh_control_path_for_lane(&control_dir, lane);
    let _ = tokio::time::timeout(
        Duration::from_secs(2),
        Command::new("ssh")
            .args([
                "-O",
                "exit",
                "-o",
                &format!("ControlPath={}", control_path.display()),
                "--",
                valid_target,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .status(),
    )
    .await;
}

/// Best-effort teardown of a potentially stale SSH ControlMaster connection for `target`.
pub async fn reset_ssh_control_master(target: &str) {
    reset_ssh_control_master_for_lane(target, SshControlLane::Default).await;
}

/// POSIX-safe single-argument shell escaping.
///
/// Unquoted passthrough is allowed only for non-empty strings made solely of
/// conservative safe ASCII characters (`[A-Za-z0-9/._-:=,]`). All other inputs
/// (including empty strings, spaces, shell metacharacters, `$()`, backticks,
/// quotes, newlines) are wrapped in single quotes with embedded `'` escaped as `'\''`.
pub fn shell_escape(s: &str) -> String {
    if !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_' | b':' | b'=' | b',')
        })
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

/// Validate an SSH host destination against empty values, option injection (`-`),
/// and control/whitespace characters.
pub fn validate_ssh_host(host: &str) -> Result<&str> {
    let trimmed = host.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(IosmuxError::Config(format!(
            "invalid ssh_host `{host}` (must be non-empty, must not start with `-`, and must not contain whitespace/control chars)"
        )));
    }
    Ok(trimmed)
}

/// Replace all occurrences of `secret` inside `text` with `[REDACTED]`.
pub fn scrub_secret(text: &str, secret: &str) -> String {
    if secret.is_empty() {
        text.to_string()
    } else {
        text.replace(secret, "[REDACTED]")
    }
}

/// Scrub `secret` from all string-bearing [`IosmuxError`] variants so caller logs
/// and MCP tool responses never leak typed credentials or bearer tokens.
pub fn scrub_secret_in_error(err: IosmuxError, secret: &str) -> IosmuxError {
    if secret.is_empty() {
        return err;
    }
    match err {
        IosmuxError::Config(msg) => IosmuxError::Config(scrub_secret(&msg, secret)),
        IosmuxError::DeviceNotFound(msg) => IosmuxError::DeviceNotFound(scrub_secret(&msg, secret)),
        IosmuxError::NoEligibleDriver { target, reason } => IosmuxError::NoEligibleDriver {
            target: scrub_secret(&target, secret),
            reason: scrub_secret(&reason, secret),
        },
        IosmuxError::Unsupported { driver, op } => IosmuxError::Unsupported {
            driver: scrub_secret(&driver, secret),
            op: scrub_secret(&op, secret),
        },
        IosmuxError::CommandFailed { cmd, stderr } => IosmuxError::CommandFailed {
            cmd: scrub_secret(&cmd, secret),
            stderr: scrub_secret(&stderr, secret),
        },
        IosmuxError::Timeout { cmd, timeout_secs } => IosmuxError::Timeout {
            cmd: scrub_secret(&cmd, secret),
            timeout_secs,
        },
        IosmuxError::PhaseViolation { host, detail } => IosmuxError::PhaseViolation {
            host: scrub_secret(&host, secret),
            detail: scrub_secret(&detail, secret),
        },
        IosmuxError::Qmp(msg) => IosmuxError::Qmp(scrub_secret(&msg, secret)),
        IosmuxError::Parse { context, detail } => IosmuxError::Parse {
            context: scrub_secret(&context, secret),
            detail: scrub_secret(&detail, secret),
        },
        IosmuxError::Io(io_err) => {
            let raw = io_err.to_string();
            if raw.contains(secret) {
                IosmuxError::Io(std::io::Error::new(
                    io_err.kind(),
                    scrub_secret(&raw, secret),
                ))
            } else {
                IosmuxError::Io(io_err)
            }
        }
        IosmuxError::Json(json_err) => {
            let raw = json_err.to_string();
            if raw.contains(secret) {
                IosmuxError::Parse {
                    context: "json".into(),
                    detail: scrub_secret(&raw, secret),
                }
            } else {
                IosmuxError::Json(json_err)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_escape_preserves_safe_tokens_and_quotes_metacharacters() {
        assert_eq!(
            shell_escape("com.apple.Preferences"),
            "com.apple.Preferences"
        );
        assert_eq!(shell_escape("/tmp/iosmux_1.png"), "/tmp/iosmux_1.png");
        assert_eq!(shell_escape(""), "''");
        assert_eq!(shell_escape("hello world"), "'hello world'");
        assert_eq!(shell_escape("com.a$(id)"), "'com.a$(id)'");
        assert_eq!(shell_escape("it's"), "'it'\\''s'");
    }

    #[test]
    fn validate_ssh_host_rejects_option_injection_and_whitespace() {
        assert_eq!(validate_ssh_host("macbox").unwrap(), "macbox");
        assert_eq!(validate_ssh_host("user@10.0.0.5").unwrap(), "user@10.0.0.5");
        assert!(validate_ssh_host("").is_err());
        assert!(validate_ssh_host("-oProxyCommand=id").is_err());
        assert!(validate_ssh_host("host\nid").is_err());
    }

    #[test]
    fn scrub_secret_in_error_redacts_all_error_variants() {
        let secret = "superSecret!";
        let cases: Vec<IosmuxError> = vec![
            IosmuxError::Config(format!("bad config {secret}")),
            IosmuxError::DeviceNotFound(format!("dev {secret}")),
            IosmuxError::NoEligibleDriver {
                target: format!("t-{secret}"),
                reason: format!("r-{secret}"),
            },
            IosmuxError::Unsupported {
                driver: format!("d-{secret}"),
                op: format!("op-{secret}"),
            },
            IosmuxError::CommandFailed {
                cmd: format!("type {secret}"),
                stderr: format!("failed with {secret} in payload"),
            },
            IosmuxError::Timeout {
                cmd: format!("type {secret}"),
                timeout_secs: 5,
            },
            IosmuxError::PhaseViolation {
                host: format!("host-{secret}"),
                detail: format!("locked {secret}"),
            },
            IosmuxError::Qmp(format!("qmp {secret}")),
            IosmuxError::Parse {
                context: format!("ctx-{secret}"),
                detail: format!("bad {secret}"),
            },
            IosmuxError::Io(std::io::Error::other(format!("io failed {secret}"))),
        ];
        for err in cases {
            let scrubbed = scrub_secret_in_error(err, secret);
            let msg = scrubbed.to_string();
            assert!(!msg.contains(secret), "secret leaked in: {msg}");
            assert!(msg.contains("[REDACTED]"), "missing redaction in: {msg}");
        }
    }

    #[test]
    fn ssh_multiplex_args_and_transient_classification_work() {
        let dir = resolve_ssh_control_dir(Some("/run/user/1000"));
        assert_eq!(dir, PathBuf::from("/run/user/1000/iosmux"));
        assert_eq!(resolve_ssh_control_dir(None), PathBuf::from("/tmp/iosmux"));
        assert_eq!(
            resolve_ssh_control_dir(Some("  ")),
            PathBuf::from("/tmp/iosmux")
        );

        let args = build_ssh_multiplex_args(&dir, "macbox", "echo ok", 15);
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
                "echo ok",
            ]
        );

        assert!(is_transient_ssh_stderr(
            "Connection timed out during banner exchange\nConnection to 127.0.0.1 port 2226 timed out"
        ));
        assert!(is_transient_ssh_stderr(
            "mux_client_request_session: read from master failed: Broken pipe"
        ));
        assert!(is_ssh_mux_error_stderr(
            "Control socket connect(/run/user/1000/iosmux/ssh-abc): Connection refused"
        ));
        assert!(!is_transient_ssh_stderr(
            "Permission denied (publickey,keyboard-interactive)."
        ));

        // Lock lane uses an isolated ControlPath so lock resets never kill sibling channels.
        let lock_path = ssh_control_path_for_lane(&dir, SshControlLane::Lock);
        let default_path = ssh_control_path_for_lane(&dir, SshControlLane::Default);
        assert_ne!(lock_path, default_path);
        assert_eq!(
            lock_path,
            PathBuf::from("/run/user/1000/iosmux/ssh-lock-%C")
        );
        let lock_args = build_ssh_multiplex_args_for_lane(
            &dir,
            "macbox",
            "python3 -c ...",
            15,
            SshControlLane::Lock,
        );
        assert!(
            lock_args
                .iter()
                .any(|a| a == "ControlPath=/run/user/1000/iosmux/ssh-lock-%C")
        );
    }
}
