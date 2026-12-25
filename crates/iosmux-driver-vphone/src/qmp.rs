use std::time::Duration;

use iosmux_core::{IosmuxError, Result, RgbFrame};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

/// Maximum time allowed for any single QMP socket operation (connect, handshake, command I/O).
pub(crate) const QMP_IO_TIMEOUT: Duration = Duration::from_secs(10);

/// QEMU Machine Protocol (QMP) client over Unix domain socket for the Linux
/// `YahiaAngelo/vphone-linux` (`-M vresearch101`) lane (`stop`/`cont`/`quit`/`screendump`).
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

    pub fn socket_path(&self) -> &str {
        &self.socket_path
    }

    #[cfg(test)]
    pub(crate) fn with_timeout(socket_path: impl Into<String>, io_timeout: Duration) -> Self {
        Self {
            socket_path: socket_path.into(),
            io_timeout,
        }
    }

    pub async fn execute(&self, command: &str) -> Result<Value> {
        self.execute_with_args(command, None).await
    }

    pub async fn execute_with_args(
        &self,
        command: &str,
        arguments: Option<Value>,
    ) -> Result<Value> {
        let timeout = self.io_timeout;
        let timeout_secs = timeout.as_secs().max(1);
        let cmd_label = format!("qmp:{command}");

        let stream = tokio::time::timeout(timeout, UnixStream::connect(&self.socket_path))
            .await
            .map_err(|_| IosmuxError::Timeout {
                cmd: format!("{cmd_label}:connect"),
                timeout_secs,
            })?
            .map_err(|e| IosmuxError::Qmp(format!("connect {}: {e}", self.socket_path)))?;

        let (read_half, mut write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let mut line = String::new();

        // 1. Read QMP greeting
        let n = tokio::time::timeout(timeout, reader.read_line(&mut line))
            .await
            .map_err(|_| IosmuxError::Timeout {
                cmd: format!("{cmd_label}:greeting"),
                timeout_secs,
            })?
            .map_err(|e| IosmuxError::Qmp(format!("read greeting: {e}")))?;
        if n == 0 {
            return Err(IosmuxError::Qmp("EOF while reading QMP greeting".into()));
        }

        // 2. Negotiate capabilities
        tokio::time::timeout(
            timeout,
            write_half.write_all(b"{\"execute\":\"qmp_capabilities\"}\r\n"),
        )
        .await
        .map_err(|_| IosmuxError::Timeout {
            cmd: format!("{cmd_label}:write_caps"),
            timeout_secs,
        })?
        .map_err(|e| IosmuxError::Qmp(format!("write qmp_capabilities: {e}")))?;

        line.clear();
        let n = tokio::time::timeout(timeout, reader.read_line(&mut line))
            .await
            .map_err(|_| IosmuxError::Timeout {
                cmd: format!("{cmd_label}:read_caps"),
                timeout_secs,
            })?
            .map_err(|e| IosmuxError::Qmp(format!("read caps reply: {e}")))?;
        if n == 0 {
            return Err(IosmuxError::Qmp(
                "EOF while reading QMP capabilities reply".into(),
            ));
        }
        let caps_val: Value = serde_json::from_str(&line)
            .map_err(|e| IosmuxError::Qmp(format!("invalid QMP capabilities reply JSON: {e}")))?;
        if let Some(err) = caps_val.get("error") {
            return Err(IosmuxError::Qmp(format!("qmp_capabilities failed: {err}")));
        }

        // 3. Execute requested command
        let req = match arguments {
            Some(args) => json!({ "execute": command, "arguments": args }),
            None => json!({ "execute": command }),
        };
        let mut payload = serde_json::to_string(&req)?;
        payload.push_str("\r\n");
        tokio::time::timeout(timeout, write_half.write_all(payload.as_bytes()))
            .await
            .map_err(|_| IosmuxError::Timeout {
                cmd: format!("{cmd_label}:write"),
                timeout_secs,
            })?
            .map_err(|e| IosmuxError::Qmp(format!("write {command}: {e}")))?;

        // Read until a non-event JSON response arrives
        tokio::time::timeout(timeout, async {
            for _ in 0..64 {
                line.clear();
                let n = reader
                    .read_line(&mut line)
                    .await
                    .map_err(|e| IosmuxError::Qmp(format!("read reply: {e}")))?;
                if n == 0 {
                    break;
                }
                if let Ok(v) = serde_json::from_str::<Value>(&line) {
                    if v.get("event").is_some() {
                        continue;
                    }
                    if let Some(err) = v.get("error") {
                        return Err(IosmuxError::Qmp(format!("{command} failed: {err}")));
                    }
                    return Ok(v);
                }
            }
            Err(IosmuxError::Qmp(format!(
                "no valid response for QMP command `{command}`"
            )))
        })
        .await
        .map_err(|_| IosmuxError::Timeout {
            cmd: cmd_label,
            timeout_secs,
        })?
    }
}

/// Parse a binary PPM (`P6`) framebuffer image produced by QEMU QMP `screendump` into [`RgbFrame`].
pub fn parse_ppm_p6_to_rgb(data: &[u8]) -> Result<RgbFrame> {
    let mut pos = 0usize;
    let next_token = |pos: &mut usize| -> Option<&[u8]> {
        while *pos < data.len() {
            let b = data[*pos];
            if b.is_ascii_whitespace() {
                *pos += 1;
            } else if b == b'#' {
                while *pos < data.len() && data[*pos] != b'\n' {
                    *pos += 1;
                }
            } else {
                break;
            }
        }
        if *pos >= data.len() {
            return None;
        }
        let start = *pos;
        while *pos < data.len() && !data[*pos].is_ascii_whitespace() && data[*pos] != b'#' {
            *pos += 1;
        }
        Some(&data[start..*pos])
    };

    let magic = next_token(&mut pos).ok_or_else(|| IosmuxError::Parse {
        context: "vphone ppm".into(),
        detail: "missing PPM magic header".into(),
    })?;
    if magic != b"P6" {
        return Err(IosmuxError::Parse {
            context: "vphone ppm".into(),
            detail: format!(
                "unsupported PPM magic `{}` (expected P6)",
                String::from_utf8_lossy(magic)
            ),
        });
    }
    let parse_u32 = |tok: Option<&[u8]>, field: &str| -> Result<u32> {
        let raw = tok.ok_or_else(|| IosmuxError::Parse {
            context: "vphone ppm".into(),
            detail: format!("missing PPM {field}"),
        })?;
        let s = std::str::from_utf8(raw).map_err(|e| IosmuxError::Parse {
            context: "vphone ppm".into(),
            detail: format!("invalid UTF-8 in PPM {field}: {e}"),
        })?;
        s.parse::<u32>().map_err(|e| IosmuxError::Parse {
            context: "vphone ppm".into(),
            detail: format!("invalid PPM {field} `{s}`: {e}"),
        })
    };

    let width = parse_u32(next_token(&mut pos), "width")?;
    let height = parse_u32(next_token(&mut pos), "height")?;
    let maxval = parse_u32(next_token(&mut pos), "maxval")?;
    if width == 0 || height == 0 || maxval != 255 {
        return Err(IosmuxError::Parse {
            context: "vphone ppm".into(),
            detail: format!(
                "unsupported PPM dimensions/maxval ({width}x{height}, maxval={maxval})"
            ),
        });
    }
    if pos >= data.len() || !data[pos].is_ascii_whitespace() {
        return Err(IosmuxError::Parse {
            context: "vphone ppm".into(),
            detail: "missing single whitespace separator after PPM maxval".into(),
        });
    }
    pos += 1;

    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(3))
        .ok_or_else(|| IosmuxError::Parse {
            context: "vphone ppm".into(),
            detail: "PPM pixel buffer size overflow".into(),
        })?;
    if data.len().saturating_sub(pos) < expected {
        return Err(IosmuxError::Parse {
            context: "vphone ppm".into(),
            detail: format!(
                "truncated PPM pixel data: got {} bytes, expected {expected}",
                data.len().saturating_sub(pos)
            ),
        });
    }

    Ok(RgbFrame {
        width,
        height,
        rgb: data[pos..pos + expected].to_vec(),
    })
}
