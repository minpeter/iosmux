use std::path::Path;
use std::time::Duration;

use iosmux_core::{IosmuxError, Result, base64, scrub_secret};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

/// Maximum time allowed for any single `vphone.sock` JSON-line request/reply exchange.
pub(crate) const VPHONE_SOCK_TIMEOUT: Duration = Duration::from_secs(10);

/// Fallback viewport dimensions used only when live `display.geometry` is unavailable.
pub const DEFAULT_VIEWPORT_WIDTH: f32 = 448.0;
pub const DEFAULT_VIEWPORT_HEIGHT: f32 = 932.0;

/// Live display geometry returned by `Lakr233/vphone-cli` `{"t":"display.geometry"}`.
///
/// Eliminates hardcoded `448x932` assumptions on iPhone Duo, iPad, Apple Watch, and Vision Pro.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DisplayGeometry {
    pub point_width: f32,
    pub point_height: f32,
    pub coordinate_scale: f32,
}

impl Default for DisplayGeometry {
    fn default() -> Self {
        Self {
            point_width: DEFAULT_VIEWPORT_WIDTH,
            point_height: DEFAULT_VIEWPORT_HEIGHT,
            coordinate_scale: 1.0,
        }
    }
}

impl DisplayGeometry {
    /// Convert logical iOS point coordinates into the coordinate space expected by `vphone.sock`.
    pub fn scale_point(self, x: f32, y: f32) -> (f32, f32) {
        let scale = if self.coordinate_scale.is_finite() && self.coordinate_scale > 0.0 {
            self.coordinate_scale
        } else {
            1.0
        };
        (x * scale, y * scale)
    }
}

/// Parse a `{"t":"display.geometry"}` JSON reply into [`DisplayGeometry`].
pub fn parse_display_geometry(val: &Value) -> Option<DisplayGeometry> {
    let obj = val
        .get("geometry")
        .or_else(|| val.get("display"))
        .or_else(|| val.get("result"))
        .or_else(|| val.get("data"))
        .filter(|v| v.is_object())
        .unwrap_or(val);

    let scale = obj
        .get("coordinate_scale")
        .or_else(|| obj.get("coordinateScale"))
        .or_else(|| obj.get("scale"))
        .or_else(|| obj.get("backingScaleFactor"))
        .and_then(Value::as_f64)
        .map(|s| s as f32)
        .filter(|s| s.is_finite() && *s > 0.0)
        .unwrap_or(1.0);

    let mut point_width = obj
        .get("point_width")
        .or_else(|| obj.get("pointWidth"))
        .or_else(|| obj.get("logical_width"))
        .or_else(|| obj.get("width"))
        .and_then(Value::as_f64)
        .map(|w| w as f32)
        .filter(|w| w.is_finite() && *w > 0.0);

    let mut point_height = obj
        .get("point_height")
        .or_else(|| obj.get("pointHeight"))
        .or_else(|| obj.get("logical_height"))
        .or_else(|| obj.get("height"))
        .and_then(Value::as_f64)
        .map(|h| h as f32)
        .filter(|h| h.is_finite() && *h > 0.0);

    if (point_width.is_none() || point_height.is_none())
        && let (Some(pw), Some(ph)) = (
            obj.get("pixel_width")
                .or_else(|| obj.get("pixelWidth"))
                .and_then(Value::as_f64)
                .filter(|w| w.is_finite() && *w > 0.0),
            obj.get("pixel_height")
                .or_else(|| obj.get("pixelHeight"))
                .and_then(Value::as_f64)
                .filter(|h| h.is_finite() && *h > 0.0),
        )
    {
        let div = f64::from(scale);
        point_width.get_or_insert((pw / div) as f32);
        point_height.get_or_insert((ph / div) as f32);
    }

    Some(DisplayGeometry {
        point_width: point_width?,
        point_height: point_height?,
        coordinate_scale: scale,
    })
}

/// Unwrap the payload body from a `vphone.sock` / `vphone-launchpad-cli` JSON response.
pub fn extract_rpc_payload(reply: &Value) -> &Value {
    reply
        .get("result")
        .or_else(|| reply.get("data"))
        .filter(|v| !v.is_null())
        .unwrap_or(reply)
}

/// Extract raw image bytes from a `{"t":"screenshot"}` JSON reply (supports base64 inline
/// payloads as well as on-disk `path`/`file` pointers).
pub async fn extract_screenshot_bytes(reply: &Value) -> Result<Vec<u8>> {
    let payload = extract_rpc_payload(reply);
    for container in [payload, reply] {
        for key in ["data", "png", "image", "base64", "bytes"] {
            if let Some(raw) = container.get(key).and_then(Value::as_str) {
                let b64 = raw
                    .trim()
                    .strip_prefix("data:image/png;base64,")
                    .or_else(|| raw.trim().strip_prefix("data:image/jpeg;base64,"))
                    .or_else(|| raw.trim().strip_prefix("data:image/webp;base64,"))
                    .unwrap_or(raw.trim());
                if !b64.is_empty() {
                    return base64::decode(b64).map_err(|e| IosmuxError::Parse {
                        context: "vphone.sock screenshot".into(),
                        detail: format!("invalid base64 image payload: {e}"),
                    });
                }
            }
        }
        for key in ["path", "file", "filename"] {
            if let Some(p) = container.get(key).and_then(Value::as_str) {
                let trimmed = p.trim();
                if !trimmed.is_empty() && Path::new(trimmed).is_file() {
                    return tokio::fs::read(trimmed).await.map_err(Into::into);
                }
            }
        }
    }
    Err(IosmuxError::Parse {
        context: "vphone.sock screenshot".into(),
        detail: "screenshot reply contained neither base64 image data nor readable file path"
            .into(),
    })
}

/// Check a `vphone.sock` JSON reply for an application-level error envelope (`ok: false` or `error`).
pub(crate) fn check_sock_reply_error(
    reply: &Value,
    cmd_label: &str,
    secret: Option<&str>,
) -> Result<()> {
    let ok_false = reply.get("ok").and_then(Value::as_bool) == Some(false);
    let err_field = reply.get("error").filter(|v| !v.is_null());
    if ok_false || err_field.is_some() {
        let mut detail = match err_field {
            Some(Value::String(s)) if !s.trim().is_empty() => s.clone(),
            Some(other) => other.to_string(),
            None => reply
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("request returned ok=false")
                .to_string(),
        };
        if let Some(sec) = secret {
            detail = scrub_secret(&detail, sec);
        }
        return Err(IosmuxError::CommandFailed {
            cmd: cmd_label.to_string(),
            stderr: detail,
        });
    }
    Ok(())
}

/// Async Unix domain socket JSON-line client for macOS Apple Silicon `Lakr233/vphone-cli` (v3.4.x).
///
/// Protocol: **one JSON object per connection → one JSON line reply**.
pub struct VphoneSockClient {
    socket_path: String,
    io_timeout: Duration,
}

impl VphoneSockClient {
    pub fn new(socket_path: impl Into<String>) -> Self {
        Self {
            socket_path: socket_path.into(),
            io_timeout: VPHONE_SOCK_TIMEOUT,
        }
    }

    pub fn with_timeout(socket_path: impl Into<String>, io_timeout: Duration) -> Self {
        Self {
            socket_path: socket_path.into(),
            io_timeout,
        }
    }

    pub fn socket_path(&self) -> &str {
        &self.socket_path
    }

    /// Send a single JSON control message on a fresh Unix socket connection and read one JSON line reply.
    pub async fn send(&self, request: Value) -> Result<Value> {
        self.send_with_secret(request, None).await
    }

    /// Send a single JSON control message, scrubbing `secret` from any error message on failure.
    pub async fn send_with_secret(&self, request: Value, secret: Option<&str>) -> Result<Value> {
        let timeout = self.io_timeout;
        let timeout_secs = timeout.as_secs().max(1);
        let msg_type = request
            .get("t")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let cmd_label = if msg_type == "rpc" {
            let method = request
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            format!("vphone.sock:rpc:{method}")
        } else {
            format!("vphone.sock:{msg_type}")
        };

        let stream = tokio::time::timeout(timeout, UnixStream::connect(&self.socket_path))
            .await
            .map_err(|_| IosmuxError::Timeout {
                cmd: format!("{cmd_label}:connect"),
                timeout_secs,
            })?
            .map_err(|e| IosmuxError::CommandFailed {
                cmd: cmd_label.clone(),
                stderr: format!("connect {}: {e}", self.socket_path),
            })?;

        let (read_half, mut write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);

        let mut wire = serde_json::to_string(&request)?;
        wire.push('\n');

        tokio::time::timeout(timeout, async {
            write_half.write_all(wire.as_bytes()).await?;
            write_half.flush().await
        })
        .await
        .map_err(|_| IosmuxError::Timeout {
            cmd: format!("{cmd_label}:write"),
            timeout_secs,
        })?
        .map_err(|e| IosmuxError::CommandFailed {
            cmd: cmd_label.clone(),
            stderr: format!("write failed: {e}"),
        })?;

        let mut line = String::new();
        let n = tokio::time::timeout(timeout, reader.read_line(&mut line))
            .await
            .map_err(|_| IosmuxError::Timeout {
                cmd: format!("{cmd_label}:read"),
                timeout_secs,
            })?
            .map_err(|e| IosmuxError::CommandFailed {
                cmd: cmd_label.clone(),
                stderr: format!("read reply failed: {e}"),
            })?;

        if n == 0 {
            return Err(IosmuxError::CommandFailed {
                cmd: cmd_label,
                stderr: "EOF while waiting for vphone.sock JSON line reply".into(),
            });
        }

        let trimmed = line.trim();
        let reply: Value = serde_json::from_str(trimmed).map_err(|e| {
            let raw_preview = match secret {
                Some(sec) => scrub_secret(trimmed, sec),
                None => trimmed.to_string(),
            };
            IosmuxError::Parse {
                context: cmd_label.clone(),
                detail: format!(
                    "invalid JSON reply ({e}): {}",
                    raw_preview.chars().take(200).collect::<String>()
                ),
            }
        })?;

        check_sock_reply_error(&reply, &cmd_label, secret)?;
        Ok(reply)
    }

    /// Health-check `vphone-cli` control daemon (`{"t":"ping"}`).
    pub async fn ping(&self) -> Result<Value> {
        self.send(json!({ "t": "ping" })).await
    }

    /// Query live guest display geometry (`{"t":"display.geometry"}`).
    pub async fn display_geometry(&self) -> Result<DisplayGeometry> {
        let reply = self.send(json!({ "t": "display.geometry" })).await?;
        parse_display_geometry(&reply).ok_or_else(|| IosmuxError::Parse {
            context: "vphone.sock:display.geometry".into(),
            detail: format!("missing point_width/point_height in reply: {reply}"),
        })
    }

    /// Capture a screenshot via `{"t":"screenshot"}`.
    pub async fn screenshot(&self) -> Result<Value> {
        self.send(json!({ "t": "screenshot" })).await
    }

    /// Send a touch tap (`{"t":"tap","x":...,"y":...}`).
    pub async fn tap(&self, x: f32, y: f32) -> Result<Value> {
        self.send(json!({ "t": "tap", "x": x, "y": y })).await
    }

    /// Send a touch swipe (`{"t":"swipe","x1":...,"y1":...,"x2":...,"y2":...}`).
    pub async fn swipe(
        &self,
        x1: f32,
        y1: f32,
        x2: f32,
        y2: f32,
        duration_ms: Option<u64>,
    ) -> Result<Value> {
        let mut msg = json!({
            "t": "swipe",
            "x1": x1,
            "y1": y1,
            "x2": x2,
            "y2": y2,
        });
        if let Some(dur) = duration_ms {
            msg["duration_ms"] = json!(dur);
        }
        self.send(msg).await
    }

    /// Send a hardware/HID key event (`{"t":"key","key":...}`).
    pub async fn key(&self, key: &str) -> Result<Value> {
        self.send(json!({ "t": "key", "key": key })).await
    }

    /// Set guest clipboard text via `{"t":"type","text":...}`.
    ///
    /// NOTE: In `Lakr233/vphone-cli` v3.x, `{"t":"type"}` ONLY writes to the guest clipboard;
    /// actual keyboard typing MUST use `rpc("input.type", {"text": ...})`.
    pub async fn set_clipboard(&self, text: &str) -> Result<Value> {
        self.send(json!({ "t": "type", "text": text })).await
    }

    /// Pause the Apple Silicon `Hypervisor.framework` VM (`{"t":"pause"}`).
    pub async fn pause(&self) -> Result<Value> {
        self.send(json!({ "t": "pause" })).await
    }

    /// Resume the Apple Silicon `Hypervisor.framework` VM (`{"t":"resume"}`).
    pub async fn resume(&self) -> Result<Value> {
        self.send(json!({ "t": "resume" })).await
    }

    /// Invoke a `vphoned` dot-RPC (`{"t":"rpc","method":"...","params":{...}}`).
    pub async fn rpc(&self, method: &str, params: Value) -> Result<Value> {
        self.rpc_with_secret(method, params, None).await
    }

    /// Invoke a `vphoned` dot-RPC with secret redaction on error paths.
    pub async fn rpc_with_secret(
        &self,
        method: &str,
        params: Value,
        secret: Option<&str>,
    ) -> Result<Value> {
        self.send_with_secret(
            json!({
                "t": "rpc",
                "method": method,
                "params": params,
            }),
            secret,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::net::UnixListener;

    static SOCK_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_sock(_label: &str) -> std::path::PathBuf {
        let n = SOCK_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        // Use `/tmp` on Unix with a short filename so macOS `SUN_LEN` (104B) is never exceeded.
        let base = if cfg!(unix) {
            std::path::PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        };
        base.join(format!("im-vs-{}-{n}.sock", std::process::id()))
    }

    #[test]
    fn parses_display_geometry_for_ipad_duo_watch_and_pixel_fallback() {
        let ipad = parse_display_geometry(&json!({
            "ok": true,
            "point_width": 1024,
            "point_height": 1366,
            "coordinate_scale": 2.0
        }))
        .expect("iPad geometry");
        assert_eq!(ipad.point_width, 1024.0);
        assert_eq!(ipad.point_height, 1366.0);
        assert_eq!(ipad.coordinate_scale, 2.0);
        assert_eq!(ipad.scale_point(100.0, 200.0), (200.0, 400.0));

        let duo = parse_display_geometry(&json!({
            "result": {
                "pointWidth": 768.0,
                "pointHeight": 932.0,
                "coordinateScale": 1.0
            }
        }))
        .expect("iPhone Duo geometry");
        assert_eq!(duo.point_width, 768.0);
        assert_eq!(duo.point_height, 932.0);
        assert_eq!(duo.coordinate_scale, 1.0);

        let watch = parse_display_geometry(&json!({
            "display": {
                "pixel_width": 410,
                "pixel_height": 502,
                "scale": 2.0
            }
        }))
        .expect("Watch pixel fallback geometry");
        assert_eq!(watch.point_width, 205.0);
        assert_eq!(watch.point_height, 251.0);
        assert_eq!(watch.coordinate_scale, 2.0);

        assert!(parse_display_geometry(&json!({"ok": true})).is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sock_client_roundtrips_all_json_line_protocol_messages() {
        let sock = temp_sock("protocol");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).expect("bind test vphone.sock");

        let server = tokio::spawn(async move {
            let mut received = Vec::new();
            for _ in 0..10 {
                let (stream, _) = listener.accept().await.expect("accept");
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                reader.read_line(&mut line).await.expect("read req");
                let req: Value = serde_json::from_str(line.trim()).expect("valid JSON req");
                let t = req["t"].as_str().unwrap_or("").to_string();
                let reply = match t.as_str() {
                    "ping" => json!({"ok": true, "pong": true}),
                    "display.geometry" => json!({
                        "ok": true,
                        "point_width": 834,
                        "point_height": 1194,
                        "coordinate_scale": 2.0
                    }),
                    "screenshot" => json!({
                        "ok": true,
                        "data": base64::encode(b"fake-png-bytes")
                    }),
                    "tap" | "swipe" | "key" | "type" | "pause" | "resume" => json!({"ok": true}),
                    "rpc" => {
                        let method = req["method"].as_str().unwrap_or("");
                        json!({"ok": true, "method": method, "result": {"handled": true}})
                    }
                    _ => json!({"ok": false, "error": "unknown message"}),
                };
                received.push(req);
                let mut out = serde_json::to_string(&reply).unwrap();
                out.push('\n');
                w.write_all(out.as_bytes()).await.unwrap();
                w.flush().await.unwrap();
            }
            received
        });

        let client = VphoneSockClient::new(sock.to_string_lossy().to_string());
        assert_eq!(client.ping().await.unwrap()["pong"], true);
        let geom = client.display_geometry().await.unwrap();
        assert_eq!(geom.point_width, 834.0);
        assert_eq!(geom.point_height, 1194.0);
        assert_eq!(geom.coordinate_scale, 2.0);

        let shot = client.screenshot().await.unwrap();
        assert_eq!(
            extract_screenshot_bytes(&shot).await.unwrap(),
            b"fake-png-bytes"
        );

        client.tap(120.0, 240.0).await.unwrap();
        client
            .swipe(10.0, 20.0, 30.0, 40.0, Some(350))
            .await
            .unwrap();
        client.key("home").await.unwrap();
        client.set_clipboard("copied-text").await.unwrap();
        client.pause().await.unwrap();
        client.resume().await.unwrap();
        let rpc_res = client
            .rpc("input.type", json!({"text": "hello world"}))
            .await
            .unwrap();
        assert_eq!(rpc_res["result"]["handled"], true);

        let received = server.await.unwrap();
        assert_eq!(received.len(), 10);
        assert_eq!(received[0], json!({"t": "ping"}));
        assert_eq!(received[1], json!({"t": "display.geometry"}));
        assert_eq!(received[2], json!({"t": "screenshot"}));
        assert_eq!(received[3], json!({"t": "tap", "x": 120.0, "y": 240.0}));
        assert_eq!(
            received[4],
            json!({"t": "swipe", "x1": 10.0, "y1": 20.0, "x2": 30.0, "y2": 40.0, "duration_ms": 350})
        );
        assert_eq!(received[5], json!({"t": "key", "key": "home"}));
        assert_eq!(received[6], json!({"t": "type", "text": "copied-text"}));
        assert_eq!(received[7], json!({"t": "pause"}));
        assert_eq!(received[8], json!({"t": "resume"}));
        assert_eq!(
            received[9],
            json!({"t": "rpc", "method": "input.type", "params": {"text": "hello world"}})
        );

        let _ = std::fs::remove_file(&sock);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sock_client_handles_errors_secret_scrubbing_and_timeout() {
        let sock = temp_sock("err-timeout");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).expect("bind test socket");

        let server = tokio::spawn(async move {
            // 1. Reply with ok=false echoing secret
            let (stream, _) = listener.accept().await.unwrap();
            let (r, mut w) = stream.into_split();
            let mut reader = BufReader::new(r);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            w.write_all(b"{\"ok\":false,\"error\":\"failed typing super-secret-pw\"}\n")
                .await
                .unwrap();
            w.flush().await.unwrap();

            // 2. Stall until client times out
            let (_stream2, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let client = VphoneSockClient::with_timeout(
            sock.to_string_lossy().to_string(),
            Duration::from_millis(80),
        );
        let err = client
            .rpc_with_secret(
                "input.type",
                json!({"text": "super-secret-pw"}),
                Some("super-secret-pw"),
            )
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(!msg.contains("super-secret-pw"), "secret leaked: {msg}");
        assert!(msg.contains("[REDACTED]"), "expected redacted error: {msg}");

        let timeout_err = client.ping().await.unwrap_err();
        assert!(
            matches!(timeout_err, IosmuxError::Timeout { .. }),
            "expected Timeout, got {timeout_err:?}"
        );

        server.abort();
        let _ = std::fs::remove_file(&sock);
    }
}
