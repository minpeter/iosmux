use thiserror::Error;

#[derive(Debug, Error)]
pub enum IosmuxError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("device not found: {0}")]
    DeviceNotFound(String),

    #[error("no eligible driver for target `{target}`: {reason}")]
    NoEligibleDriver { target: String, reason: String },

    #[error("unsupported operation `{op}` on driver `{driver}`")]
    Unsupported { driver: String, op: String },

    #[error("command failed ({cmd}): {stderr}")]
    CommandFailed { cmd: String, stderr: String },

    #[error("command timed out ({cmd}) after {timeout_secs}s")]
    Timeout { cmd: String, timeout_secs: u64 },

    #[error("host phase lock violation on `{host}`: {detail}")]
    PhaseViolation { host: String, detail: String },

    #[error("qmp protocol error: {0}")]
    Qmp(String),

    #[error("parse error ({context}): {detail}")]
    Parse { context: String, detail: String },

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

impl IosmuxError {
    /// Produce an actionable error when spawning an external binary fails.
    pub fn spawn_failed(bin: &str, err: std::io::Error) -> Self {
        if err.kind() == std::io::ErrorKind::NotFound {
            Self::CommandFailed {
                cmd: bin.to_string(),
                stderr: format!(
                    "executable `{bin}` not found on PATH; install it or set the explicit binary path in your iosmux config"
                ),
            }
        } else {
            Self::CommandFailed {
                cmd: bin.to_string(),
                stderr: format!("failed to spawn `{bin}`: {err}"),
            }
        }
    }

    /// Combine stderr and stdout diagnostics when an external command exits non-zero.
    pub fn command_failed_with_output(
        cmd: impl Into<String>,
        status: impl std::fmt::Display,
        stdout: &str,
        stderr: &str,
    ) -> Self {
        let stderr_t = stderr.trim();
        let stdout_t = stdout.trim();
        let detail = match (stderr_t.is_empty(), stdout_t.is_empty()) {
            (false, true) => stderr_t.to_string(),
            (true, false) => {
                // Prefer structured JSON `.message` or `.error` if present and non-empty.
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(stdout_t)
                    && let Some(msg) = ["message", "error"]
                        .into_iter()
                        .filter_map(|k| v.get(k).and_then(|m| m.as_str()))
                        .map(str::trim)
                        .find(|s| !s.is_empty())
                {
                    msg.to_string()
                } else {
                    stdout_t.chars().take(400).collect()
                }
            }
            (false, false) => format!(
                "{stderr_t} | stdout: {}",
                stdout_t.chars().take(240).collect::<String>()
            ),
            (true, true) => format!("exited with {status} (no output)"),
        };
        Self::CommandFailed {
            cmd: cmd.into(),
            stderr: detail,
        }
    }
}

pub type Result<T> = std::result::Result<T, IosmuxError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_failed_with_output_never_returns_empty_detail() {
        let err = IosmuxError::command_failed_with_output("simctl", 1, r#"{"error":"   "}"#, "");
        let msg = err.to_string();
        assert!(msg.contains("simctl"));
        assert!(
            msg.contains(r#"{"error":"   "}"#),
            "unexpected empty detail: {msg}"
        );

        let err2 = IosmuxError::command_failed_with_output("simctl", 2, "   ", "   ");
        assert!(err2.to_string().contains("no output"));

        let err3 = IosmuxError::command_failed_with_output(
            "simctl",
            1,
            r#"{"message":"","error":"boot failed"}"#,
            "",
        );
        assert!(err3.to_string().contains("boot failed"));
    }
}
