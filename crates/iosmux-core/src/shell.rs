//! Shared POSIX shell escaping, SSH host validation, and secret-scrubbing utilities.

use crate::error::{IosmuxError, Result};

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

/// Scrub `secret` from `CommandFailed` and `Timeout` error payloads so caller logs
/// and MCP tool responses never leak typed credentials or bearer tokens.
pub fn scrub_secret_in_error(err: IosmuxError, secret: &str) -> IosmuxError {
    if secret.is_empty() {
        return err;
    }
    match err {
        IosmuxError::CommandFailed { cmd, stderr } => IosmuxError::CommandFailed {
            cmd: scrub_secret(&cmd, secret),
            stderr: scrub_secret(&stderr, secret),
        },
        IosmuxError::Timeout { cmd, timeout_secs } => IosmuxError::Timeout {
            cmd: scrub_secret(&cmd, secret),
            timeout_secs,
        },
        other => other,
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
    fn scrub_secret_in_error_redacts_command_and_stderr() {
        let err = IosmuxError::CommandFailed {
            cmd: "type superSecret!".into(),
            stderr: "failed with superSecret! in payload".into(),
        };
        let scrubbed = scrub_secret_in_error(err, "superSecret!");
        let msg = scrubbed.to_string();
        assert!(!msg.contains("superSecret!"));
        assert!(msg.contains("[REDACTED]"));
    }
}
