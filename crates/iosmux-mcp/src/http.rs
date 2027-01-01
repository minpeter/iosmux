//! Zero-dependency Streamable HTTP MCP transport over `tokio::net::TcpListener`.
//!
//! Implements the MCP Streamable HTTP session lifecycle with fail-closed security defaults:
//! - `GET  /health` -> `200 OK` JSON `{ "ok": true, "transport": "streamable-http", "active_sessions": N }`
//! - `POST /mcp` -> `initialize` allocates a fresh 128-bit `Mcp-Session-Id`; subsequent JSON-RPC
//!   requests require a valid `Mcp-Session-Id` header and run with isolated
//!   per-session state and lease ownership; notifications return `202 Accepted`.
//! - `DELETE /mcp` -> requires `Mcp-Session-Id`, immediately releases all leases held by the
//!   session, removes its state, and returns `204 No Content`.
//!
//! Security:
//! - Non-loopback bind addresses fail closed unless a non-empty `bearer_token` is configured OR
//!   `allow_insecure_remote` is explicitly `true`.
//! - `Authorization: Bearer <token>` is validated using constant-time byte comparison.
//! - `Origin` (and `Host` on loopback binds) are validated to block cross-site browser requests
//!   and DNS-rebinding attacks against localhost.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use iosmux_core::http_util::check_bearer_auth;
pub use iosmux_core::http_util::{constant_time_eq, is_allowed_host_header, is_allowed_origin};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, oneshot};
use tokio::task::{JoinHandle, JoinSet};

use crate::McpServer;
use crate::server::{JsonRpcResponse, MCP_PROTOCOL_VERSION_2026_07_28};
use crate::session::MAX_SESSIONS;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_HEADERS: usize = 128;
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_CONCURRENT_HTTP_CONNECTIONS: usize = 256;
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(30);
const RESPONSE_WRITE_TIMEOUT: Duration = Duration::from_secs(15);

/// Configuration options for the Streamable HTTP MCP transport (`McpServer::run_http`).
#[derive(Debug, Clone)]
pub struct HttpMcpOptions {
    pub bind: String,
    pub bearer_token: Option<String>,
    pub allow_insecure_remote: bool,
    pub session_idle_timeout_secs: u64,
}

impl Default for HttpMcpOptions {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1:8931".to_string(),
            bearer_token: None,
            allow_insecure_remote: false,
            session_idle_timeout_secs: 1800,
        }
    }
}

/// Handle returned by [`McpServer::bind_http`] for clean lifecycle management and test teardown.
pub struct HttpMcpHandle {
    local_addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    accept_task: Option<JoinHandle<io::Result<()>>>,
    reaper_task: Option<JoinHandle<()>>,
}

impl HttpMcpHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Run until the accept loop terminates.
    pub async fn wait(mut self) -> io::Result<()> {
        let res = match self.accept_task.take() {
            Some(h) => h
                .await
                .map_err(|e| io::Error::other(format!("http mcp server task join error: {e}")))?,
            None => Ok(()),
        };
        if let Some(reaper) = self.reaper_task.take() {
            reaper.abort();
        }
        let _ = self.shutdown_tx.take();
        res
    }

    /// Run until the accept loop terminates or an OS shutdown signal arrives, releasing all
    /// sessions and finalizing active trajectory manifests cleanly before returning.
    async fn wait_or_signal(mut self) -> io::Result<()> {
        let Some(mut accept) = self.accept_task.take() else {
            if let Some(reaper) = self.reaper_task.take() {
                reaper.abort();
            }
            let _ = self.shutdown_tx.take();
            return Ok(());
        };
        let res = tokio::select! {
            biased;
            _ = crate::server::wait_for_shutdown_signal() => {
                if let Some(tx) = self.shutdown_tx.take() {
                    let _ = tx.send(());
                }
                if let Some(reaper) = self.reaper_task.take() {
                    reaper.abort();
                }
                accept
                    .await
                    .map_err(|e| io::Error::other(format!("http mcp server task join error: {e}")))?
            }
            join_res = &mut accept => {
                if let Some(reaper) = self.reaper_task.take() {
                    reaper.abort();
                }
                let _ = self.shutdown_tx.take();
                join_res
                    .map_err(|e| io::Error::other(format!("http mcp server task join error: {e}")))?
            }
        };
        res
    }

    /// Gracefully stop the HTTP listener and background idle session reaper.
    pub async fn shutdown(mut self) -> io::Result<()> {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(reaper) = self.reaper_task.take() {
            reaper.abort();
        }
        if let Some(accept) = self.accept_task.take() {
            accept
                .await
                .map_err(|e| io::Error::other(format!("http mcp server task join error: {e}")))??;
        }
        Ok(())
    }
}

impl Drop for HttpMcpHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(reaper) = self.reaper_task.take() {
            reaper.abort();
        }
        if let Some(accept) = self.accept_task.take() {
            accept.abort();
        }
    }
}

#[derive(Debug)]
struct HttpRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

#[derive(Debug)]
enum ReadHttpError {
    Eof,
    Timeout,
    BadRequest(&'static str),
    HeadersTooLarge,
    PayloadTooLarge,
}

#[derive(Clone)]
struct HttpRuntimeConfig {
    bearer_token: Option<String>,
    loopback_bind: bool,
}

async fn resolve_and_validate_bind(opts: &HttpMcpOptions) -> io::Result<(SocketAddr, bool)> {
    let bind_trimmed = opts.bind.trim();
    if bind_trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "HTTP MCP bind address must not be empty",
        ));
    }

    let resolved: Vec<SocketAddr> = match bind_trimmed.parse::<SocketAddr>() {
        Ok(addr) => vec![addr],
        Err(_) => tokio::net::lookup_host(bind_trimmed)
            .await
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("failed to resolve HTTP MCP bind address `{bind_trimmed}`: {e}"),
                )
            })?
            .collect(),
    };

    if resolved.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("HTTP MCP bind address `{bind_trimmed}` resolved to no socket addresses"),
        ));
    }

    let has_bearer = opts
        .bearer_token
        .as_deref()
        .map(str::trim)
        .is_some_and(|t| !t.is_empty());

    // Pick first loopback addr when available (e.g. `localhost` resolving to ::1 and 127.0.0.1),
    // otherwise first resolved addr.
    let target_addr = resolved
        .iter()
        .copied()
        .find(|a| a.ip().is_loopback())
        .unwrap_or(resolved[0]);

    let is_loopback = target_addr.ip().is_loopback();
    if !is_loopback && !has_bearer && !opts.allow_insecure_remote {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing to bind HTTP MCP server on non-loopback address `{target_addr}` without a bearer token; configure `bearer_token` (or pass `--allow-insecure-remote` explicitly)"
            ),
        ));
    }

    Ok((target_addr, is_loopback))
}

fn build_http_response(
    status: u16,
    reason: &str,
    content_type: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> Vec<u8> {
    let mut head = format!("HTTP/1.1 {status} {reason}\r\n");
    if let Some(ct) = content_type {
        head.push_str("Content-Type: ");
        head.push_str(ct);
        head.push_str("\r\n");
    }
    head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    head.push_str("Cache-Control: no-store\r\n");
    head.push_str("Connection: close\r\n");
    for (k, v) in extra_headers {
        // Strip CR/LF defensively against header injection.
        let safe_v = v.replace(['\r', '\n'], "");
        head.push_str(k);
        head.push_str(": ");
        head.push_str(&safe_v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");

    let mut out = Vec::with_capacity(head.len() + body.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(body);
    out
}

fn json_http_response(
    status: u16,
    reason: &str,
    extra_headers: &[(&str, &str)],
    val: &Value,
) -> Vec<u8> {
    let body = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    build_http_response(
        status,
        reason,
        Some("application/json"),
        extra_headers,
        &body,
    )
}

fn jsonrpc_http_response(
    status: u16,
    reason: &str,
    extra_headers: &[(&str, &str)],
    resp: JsonRpcResponse,
) -> Vec<u8> {
    match resp {
        JsonRpcResponse::PreSerialized(raw) => build_http_response(
            status,
            reason,
            Some("application/json"),
            extra_headers,
            raw.as_bytes(),
        ),
        JsonRpcResponse::Value(val) | JsonRpcResponse::ValueWithToolsChanged(val) => {
            json_http_response(status, reason, extra_headers, &val)
        }
    }
}

async fn read_chunked_body(
    stream: &mut TcpStream,
    initial: &[u8],
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>, ReadHttpError> {
    let mut raw = initial.to_vec();
    let mut out = Vec::new();
    let mut cursor = 0usize;
    let mut chunk_buf = [0u8; 4096];

    loop {
        // Ensure we have the chunk-size line terminated by `\r\n`.
        let line_end = loop {
            if let Some(rel) = raw[cursor..].windows(2).position(|w| w == b"\r\n") {
                break cursor + rel;
            }
            if raw.len().saturating_sub(cursor) > 1024 {
                return Err(ReadHttpError::BadRequest("chunk header line too long"));
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(ReadHttpError::Timeout);
            }
            let n = match tokio::time::timeout(remaining, stream.read(&mut chunk_buf)).await {
                Ok(Ok(0)) => return Err(ReadHttpError::BadRequest("truncated chunked body")),
                Ok(Ok(n)) => n,
                Ok(Err(_)) => return Err(ReadHttpError::BadRequest("stream read error")),
                Err(_) => return Err(ReadHttpError::Timeout),
            };
            raw.extend_from_slice(&chunk_buf[..n]);
        };

        let size_line = std::str::from_utf8(&raw[cursor..line_end])
            .map_err(|_| ReadHttpError::BadRequest("invalid UTF-8 in chunk size"))?;
        let size_hex = size_line
            .split(';')
            .next()
            .unwrap_or("")
            .trim_end_matches([' ', '\t']);
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ReadHttpError::BadRequest("invalid chunk size"));
        }
        let chunk_size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| ReadHttpError::BadRequest("invalid chunk size"))?;
        cursor = line_end + 2;

        if chunk_size == 0 {
            let mut trailer_bytes = 0usize;
            let mut trailer_count = 0usize;
            loop {
                let trailer_end = loop {
                    if let Some(rel) = raw[cursor..].windows(2).position(|w| w == b"\r\n") {
                        break cursor + rel;
                    }
                    if raw
                        .len()
                        .saturating_sub(cursor)
                        .saturating_add(trailer_bytes)
                        > MAX_HEADER_BYTES
                    {
                        return Err(ReadHttpError::HeadersTooLarge);
                    }
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        return Err(ReadHttpError::Timeout);
                    }
                    let n = match tokio::time::timeout(remaining, stream.read(&mut chunk_buf)).await
                    {
                        Ok(Ok(0)) => {
                            return Err(ReadHttpError::BadRequest("truncated chunked trailer"));
                        }
                        Ok(Ok(n)) => n,
                        Ok(Err(_)) => return Err(ReadHttpError::BadRequest("stream read error")),
                        Err(_) => return Err(ReadHttpError::Timeout),
                    };
                    raw.extend_from_slice(&chunk_buf[..n]);
                };

                let line_len = trailer_end - cursor;
                trailer_bytes = trailer_bytes.saturating_add(line_len + 2);
                if trailer_bytes > MAX_HEADER_BYTES {
                    return Err(ReadHttpError::HeadersTooLarge);
                }
                if line_len == 0 {
                    return Ok(out);
                }
                trailer_count += 1;
                if trailer_count > MAX_HEADERS {
                    return Err(ReadHttpError::HeadersTooLarge);
                }
                let trailer_line = std::str::from_utf8(&raw[cursor..trailer_end])
                    .map_err(|_| ReadHttpError::BadRequest("invalid UTF-8 in chunk trailer"))?;
                let (k, _) = trailer_line
                    .split_once(':')
                    .ok_or(ReadHttpError::BadRequest("malformed chunk trailer header"))?;
                if k.is_empty()
                    || k.bytes()
                        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
                {
                    return Err(ReadHttpError::BadRequest(
                        "invalid chunk trailer header name",
                    ));
                }
                cursor = trailer_end + 2;
                if cursor > 8192 {
                    raw.drain(..cursor);
                    cursor = 0;
                }
            }
        }

        if out.len().saturating_add(chunk_size) > MAX_BODY_BYTES {
            return Err(ReadHttpError::PayloadTooLarge);
        }

        let needed = cursor.saturating_add(chunk_size).saturating_add(2);
        while raw.len() < needed {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(ReadHttpError::Timeout);
            }
            let n = match tokio::time::timeout(remaining, stream.read(&mut chunk_buf)).await {
                Ok(Ok(0)) => return Err(ReadHttpError::BadRequest("truncated chunk payload")),
                Ok(Ok(n)) => n,
                Ok(Err(_)) => return Err(ReadHttpError::BadRequest("stream read error")),
                Err(_) => return Err(ReadHttpError::Timeout),
            };
            raw.extend_from_slice(&chunk_buf[..n]);
        }

        if &raw[cursor + chunk_size..cursor + chunk_size + 2] != b"\r\n" {
            return Err(ReadHttpError::BadRequest(
                "missing CRLF after chunk payload",
            ));
        }
        out.extend_from_slice(&raw[cursor..cursor + chunk_size]);
        cursor += chunk_size + 2;

        if cursor > 8192 {
            raw.drain(..cursor);
            cursor = 0;
        }
    }
}

async fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest, ReadHttpError> {
    let deadline = tokio::time::Instant::now() + REQUEST_READ_TIMEOUT;
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(ReadHttpError::HeadersTooLarge);
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(ReadHttpError::Timeout);
        }
        let n = match tokio::time::timeout(remaining, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => {
                if buf.is_empty() {
                    return Err(ReadHttpError::Eof);
                }
                return Err(ReadHttpError::BadRequest("incomplete HTTP headers"));
            }
            Ok(Ok(n)) => n,
            Ok(Err(_)) => return Err(ReadHttpError::BadRequest("stream read error")),
            Err(_) => return Err(ReadHttpError::Timeout),
        };
        buf.extend_from_slice(&chunk[..n]);
    };

    if header_end > MAX_HEADER_BYTES {
        return Err(ReadHttpError::HeadersTooLarge);
    }

    let head = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| ReadHttpError::BadRequest("invalid UTF-8 in HTTP headers"))?;
    let mut lines = head.split("\r\n");
    let req_line = lines
        .next()
        .ok_or(ReadHttpError::BadRequest("missing request line"))?;
    let mut req_parts = req_line.split(' ');
    let method = req_parts
        .next()
        .filter(|s| {
            !s.is_empty()
                && !s
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        })
        .ok_or(ReadHttpError::BadRequest("missing HTTP method"))?
        .to_string();
    let target = req_parts
        .next()
        .filter(|s| {
            !s.is_empty()
                && !s
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        })
        .ok_or(ReadHttpError::BadRequest("missing HTTP request target"))?;
    let version = req_parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or(ReadHttpError::BadRequest("missing HTTP version"))?;
    if req_parts.next().is_some() {
        return Err(ReadHttpError::BadRequest(
            "unexpected trailing tokens in HTTP request line",
        ));
    }
    let is_http11 = match version {
        "HTTP/1.1" => true,
        "HTTP/1.0" => false,
        _ => return Err(ReadHttpError::BadRequest("unsupported HTTP version")),
    };
    let path = target
        .split_once('?')
        .map(|(p, _)| p)
        .unwrap_or(target)
        .to_string();

    let mut headers: HashMap<String, String> = HashMap::new();
    let mut header_count = 0usize;
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        header_count += 1;
        if header_count > MAX_HEADERS {
            return Err(ReadHttpError::HeadersTooLarge);
        }
        let (k, v) = line
            .split_once(':')
            .ok_or(ReadHttpError::BadRequest("malformed HTTP header"))?;
        if k.is_empty()
            || k.bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(ReadHttpError::BadRequest("invalid HTTP header name"));
        }
        let key = k.to_ascii_lowercase();
        let val = v.trim().to_string();
        if matches!(
            key.as_str(),
            "host"
                | "origin"
                | "authorization"
                | "transfer-encoding"
                | "mcp-session-id"
                | "mcp-protocol-version"
                | "content-length"
        ) && headers.contains_key(&key)
        {
            return Err(ReadHttpError::BadRequest(
                "duplicate security-sensitive or framing header",
            ));
        }
        if key == "content-length" {
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ReadHttpError::BadRequest("invalid Content-Length"));
            }
            let parsed = val
                .parse::<usize>()
                .map_err(|_| ReadHttpError::BadRequest("invalid Content-Length"))?;
            content_length = Some(parsed);
        } else if key == "transfer-encoding" {
            if val.eq_ignore_ascii_case("chunked") {
                is_chunked = true;
            } else {
                return Err(ReadHttpError::BadRequest("unsupported Transfer-Encoding"));
            }
        }
        headers.insert(key, val);
    }

    if is_chunked && !is_http11 {
        return Err(ReadHttpError::BadRequest(
            "Transfer-Encoding: chunked is not permitted in HTTP/1.0",
        ));
    }
    if is_chunked && content_length.is_some() {
        return Err(ReadHttpError::BadRequest(
            "both Transfer-Encoding and Content-Length headers are forbidden",
        ));
    }
    if is_http11 && headers.get("host").is_none_or(|h| h.is_empty()) {
        return Err(ReadHttpError::BadRequest("missing required Host header"));
    }

    let body_start = header_end + 4;
    let body = if is_chunked {
        read_chunked_body(stream, &buf[body_start..], deadline).await?
    } else if let Some(len) = content_length {
        if len > MAX_BODY_BYTES {
            return Err(ReadHttpError::PayloadTooLarge);
        }
        let needed = body_start + len;
        while buf.len() < needed {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(ReadHttpError::Timeout);
            }
            let n = match tokio::time::timeout(remaining, stream.read(&mut chunk)).await {
                Ok(Ok(0)) => return Err(ReadHttpError::BadRequest("truncated request body")),
                Ok(Ok(n)) => n,
                Ok(Err(_)) => return Err(ReadHttpError::BadRequest("stream read error")),
                Err(_) => return Err(ReadHttpError::Timeout),
            };
            buf.extend_from_slice(&chunk[..n]);
            if buf.len() > body_start + MAX_BODY_BYTES + 4096 {
                return Err(ReadHttpError::PayloadTooLarge);
            }
        }
        buf[body_start..needed].to_vec()
    } else {
        Vec::new()
    };

    Ok(HttpRequest {
        method,
        path,
        headers,
        body,
    })
}

async fn handle_http_request(
    server: &McpServer,
    cfg: &HttpRuntimeConfig,
    req: HttpRequest,
) -> Vec<u8> {
    // 1. Require and validate `Host` header on loopback binds to stop DNS rebinding.
    if cfg.loopback_bind {
        match req.headers.get("host") {
            Some(host_hdr) if is_allowed_host_header(host_hdr, true) => {}
            Some(_) => {
                return json_http_response(
                    403,
                    "Forbidden",
                    &[],
                    &json!({ "error": "forbidden Host header" }),
                );
            }
            None => {
                return json_http_response(
                    400,
                    "Bad Request",
                    &[],
                    &json!({ "error": "missing required Host header" }),
                );
            }
        }
    }

    // 2. Validate `Origin` header whenever present to block cross-site browser CSRF.
    if let Some(origin) = req.headers.get("origin")
        && !is_allowed_origin(
            origin,
            req.headers.get("host").map(String::as_str),
            cfg.loopback_bind,
        )
    {
        return json_http_response(
            403,
            "Forbidden",
            &[],
            &json!({ "error": "forbidden Origin header" }),
        );
    }

    // 3. Route endpoints.
    match req.path.as_str() {
        "/health" => {
            if req.method != "GET" {
                return json_http_response(
                    405,
                    "Method Not Allowed",
                    &[("Allow", "GET")],
                    &json!({ "error": "method not allowed" }),
                );
            }
            json_http_response(
                200,
                "OK",
                &[],
                &json!({
                    "ok": true,
                    "transport": "streamable-http",
                    "active_sessions": server.active_session_count(),
                }),
            )
        }
        "/mcp" => {
            // Enforce bearer token authentication on `/mcp` when configured.
            if let Some(ref expected) = cfg.bearer_token
                && !check_bearer_auth(&req.headers, expected)
            {
                return json_http_response(
                    401,
                    "Unauthorized",
                    &[("WWW-Authenticate", "Bearer")],
                    &json!({ "error": "unauthorized" }),
                );
            }

            match req.method.as_str() {
                "POST" => handle_mcp_post(server, req).await,
                "DELETE" => handle_mcp_delete(server, req).await,
                _ => json_http_response(
                    405,
                    "Method Not Allowed",
                    &[("Allow", "POST, DELETE")],
                    &json!({ "error": "method not allowed; use POST or DELETE on /mcp" }),
                ),
            }
        }
        _ => json_http_response(404, "Not Found", &[], &json!({ "error": "not found" })),
    }
}

async fn handle_mcp_post(server: &McpServer, req: HttpRequest) -> Vec<u8> {
    let payload: Value = match serde_json::from_slice(&req.body) {
        Ok(v) => v,
        Err(e) => {
            return json_http_response(
                400,
                "Bad Request",
                &[],
                &json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("parse error: {e}") }
                }),
            );
        }
    };

    if !payload.is_object() {
        return json_http_response(
            400,
            "Bad Request",
            &[],
            &json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32600, "message": "invalid request: expected JSON-RPC object" }
            }),
        );
    }

    let method = payload.get("method").and_then(Value::as_str).unwrap_or("");
    let req_id = payload.get("id").cloned().unwrap_or(Value::Null);
    let header_proto = req
        .headers
        .get("mcp-protocol-version")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());

    if method == "server/discover" {
        let (ok, resp) = server.handle_discover_request(&payload, false);
        return if ok {
            json_http_response(200, "OK", &[], &resp)
        } else {
            json_http_response(400, "Bad Request", &[], &resp)
        };
    }

    if method == "initialize" {
        if payload.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return json_http_response(
                400,
                "Bad Request",
                &[],
                &json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": { "code": -32600, "message": "invalid request: jsonrpc must be \"2.0\"" }
                }),
            );
        }
        let has_valid_id = payload
            .get("id")
            .is_some_and(|v| v.is_string() || v.is_number());
        if !has_valid_id {
            return json_http_response(
                400,
                "Bad Request",
                &[],
                &json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32600, "message": "invalid request: initialize requires a non-null string or number id" }
                }),
            );
        }
        if req
            .headers
            .get("mcp-session-id")
            .map(|s| s.trim())
            .is_some_and(|s| !s.is_empty())
        {
            return json_http_response(
                400,
                "Bad Request",
                &[],
                &json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": { "code": -32600, "message": "invalid request: initialize must not include an existing Mcp-Session-Id header" }
                }),
            );
        }
        let Some((session_id, _)) = server.sessions.try_create_http_session(MAX_SESSIONS) else {
            return json_http_response(
                503,
                "Service Unavailable",
                &[],
                &json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": { "code": -32000, "message": format!("maximum active MCP sessions ({MAX_SESSIONS}) reached") }
                }),
            );
        };
        let Some(req_guard) = server
            .sessions
            .try_enter_existing_session(&session_id)
            .await
        else {
            return json_http_response(
                500,
                "Internal Server Error",
                &[],
                &json!({ "error": "failed to initialize session" }),
            );
        };
        return match server
            .handle_http_jsonrpc_with_guard(&session_id, payload, req_guard)
            .await
        {
            Some(resp) => {
                jsonrpc_http_response(200, "OK", &[("Mcp-Session-Id", &session_id)], resp)
            }
            None => build_http_response(
                202,
                "Accepted",
                None,
                &[("Mcp-Session-Id", &session_id)],
                b"",
            ),
        };
    }

    let Some(session_id) = req
        .headers
        .get("mcp-session-id")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    else {
        // MCP 2026-07-28 stateless per-request execution without Mcp-Session-Id:
        // permitted ONLY when `_meta["io.modelcontextprotocol/protocolVersion"] == "2026-07-28"`
        // OR header `Mcp-Protocol-Version: 2026-07-28` is set (and not overridden downward by `_meta`).
        let meta_proto = payload
            .get("params")
            .and_then(|p| p.get("_meta"))
            .and_then(|m| m.get("io.modelcontextprotocol/protocolVersion"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let effective_hint = meta_proto.or(header_proto);
        if effective_hint == Some(MCP_PROTOCOL_VERSION_2026_07_28) {
            let Some((ephemeral_sid, state_arc)) =
                server.sessions.try_create_http_session(MAX_SESSIONS)
            else {
                return json_http_response(
                    503,
                    "Service Unavailable",
                    &[],
                    &json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": { "code": -32000, "message": format!("maximum active MCP sessions ({MAX_SESSIONS}) reached") }
                    }),
                );
            };
            {
                let mut st = state_arc.lock().await;
                st.protocol_version = MCP_PROTOCOL_VERSION_2026_07_28.to_string();
                st.ephemeral_stateless = true;
            }
            let Some(req_guard) = server
                .sessions
                .try_enter_existing_session(&ephemeral_sid)
                .await
            else {
                let _ = server.release_session(&ephemeral_sid).await;
                return json_http_response(
                    500,
                    "Internal Server Error",
                    &[],
                    &json!({ "error": "failed to initialize ephemeral stateless session" }),
                );
            };
            let resp = server
                .handle_http_jsonrpc_with_guard_and_protocol(
                    &ephemeral_sid,
                    payload,
                    req_guard,
                    Some(MCP_PROTOCOL_VERSION_2026_07_28),
                )
                .await;
            let spawned_async_task = resp.as_ref().is_some_and(JsonRpcResponse::has_spawned_task);
            if !spawned_async_task {
                let _ = server.release_session(&ephemeral_sid).await;
            }
            return match resp {
                Some(r) => jsonrpc_http_response(
                    200,
                    "OK",
                    &[("Mcp-Protocol-Version", MCP_PROTOCOL_VERSION_2026_07_28)],
                    r,
                ),
                None => build_http_response(
                    202,
                    "Accepted",
                    None,
                    &[("Mcp-Protocol-Version", MCP_PROTOCOL_VERSION_2026_07_28)],
                    b"",
                ),
            };
        }

        return json_http_response(
            400,
            "Bad Request",
            &[],
            &json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": { "code": -32600, "message": "missing required Mcp-Session-Id header" }
            }),
        );
    };

    let Some(req_guard) = server.sessions.try_enter_existing_session(session_id).await else {
        return json_http_response(
            404,
            "Not Found",
            &[],
            &json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": { "code": -32001, "message": "unknown or expired Mcp-Session-Id" }
            }),
        );
    };

    match server
        .handle_http_jsonrpc_with_guard_and_protocol(session_id, payload, req_guard, header_proto)
        .await
    {
        Some(resp) => jsonrpc_http_response(200, "OK", &[("Mcp-Session-Id", session_id)], resp),
        None => build_http_response(
            202,
            "Accepted",
            None,
            &[("Mcp-Session-Id", session_id)],
            b"",
        ),
    }
}

async fn handle_mcp_delete(server: &McpServer, req: HttpRequest) -> Vec<u8> {
    let Some(session_id) = req
        .headers
        .get("mcp-session-id")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    else {
        return json_http_response(
            400,
            "Bad Request",
            &[],
            &json!({ "error": "missing required Mcp-Session-Id header" }),
        );
    };

    if !server.sessions.has_active_session(session_id).await {
        return json_http_response(
            404,
            "Not Found",
            &[],
            &json!({ "error": "unknown or expired Mcp-Session-Id" }),
        );
    }

    let _ = server.release_session(session_id).await;
    build_http_response(204, "No Content", None, &[], b"")
}

async fn write_http_response_with_timeout(
    stream: &mut TcpStream,
    response: &[u8],
    timeout: Duration,
) -> bool {
    let write_fut = async {
        stream.write_all(response).await?;
        stream.flush().await?;
        stream.shutdown().await
    };
    matches!(tokio::time::timeout(timeout, write_fut).await, Ok(Ok(())))
}

async fn handle_connection(server: McpServer, cfg: HttpRuntimeConfig, mut stream: TcpStream) {
    let response = match read_http_request(&mut stream).await {
        Ok(req) => handle_http_request(&server, &cfg, req).await,
        Err(ReadHttpError::Eof) => return,
        Err(ReadHttpError::Timeout) => json_http_response(
            408,
            "Request Timeout",
            &[],
            &json!({ "error": "request read timed out" }),
        ),
        Err(ReadHttpError::HeadersTooLarge) => json_http_response(
            431,
            "Request Header Fields Too Large",
            &[],
            &json!({ "error": "HTTP headers exceed size or count limit" }),
        ),
        Err(ReadHttpError::PayloadTooLarge) => json_http_response(
            413,
            "Payload Too Large",
            &[],
            &json!({ "error": "HTTP request body exceeds 4 MiB limit" }),
        ),
        Err(ReadHttpError::BadRequest(msg)) => {
            json_http_response(400, "Bad Request", &[], &json!({ "error": msg }))
        }
    };

    let _ = write_http_response_with_timeout(&mut stream, &response, RESPONSE_WRITE_TIMEOUT).await;
}

impl McpServer {
    /// Bind the Streamable HTTP MCP transport and return `(bound_addr, HttpMcpHandle)`.
    ///
    /// Supports binding to port `0` (`127.0.0.1:0`) for hermetic tests and clean shutdown.
    pub async fn bind_http(&self, opts: HttpMcpOptions) -> io::Result<(SocketAddr, HttpMcpHandle)> {
        let (target_addr, _) = resolve_and_validate_bind(&opts).await?;
        let listener = TcpListener::bind(target_addr).await?;
        let local_addr = listener.local_addr()?;

        let bearer_token = opts
            .bearer_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let loopback_bind = local_addr.ip().is_loopback();

        if !loopback_bind && bearer_token.is_none() && !opts.allow_insecure_remote {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to serve HTTP MCP on non-loopback address `{local_addr}` without bearer_token"
                ),
            ));
        }

        let cfg = HttpRuntimeConfig {
            bearer_token,
            loopback_bind,
        };

        let idle_timeout_secs = opts.session_idle_timeout_secs.max(1);
        let idle_timeout = Duration::from_secs(idle_timeout_secs);
        let lease_idle_timeout = self.idle_lease_timeout;
        let session_reaper_interval = if idle_timeout_secs <= 2 {
            Duration::from_millis(250)
        } else {
            Duration::from_secs((idle_timeout_secs / 2).clamp(1, 30))
        };
        let reaper_interval = match lease_idle_timeout {
            Some(lt) if lt <= Duration::from_secs(2) => Duration::from_millis(250),
            Some(lt) => {
                session_reaper_interval.min(Duration::from_secs((lt.as_secs() / 4).clamp(1, 15)))
            }
            None => session_reaper_interval,
        };

        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        // Background idle-session + idle-lease reaper: releases idle device leases while keeping
        // live sessions intact, and evicts expired HTTP sessions when `idle_timeout` elapses.
        let reaper_srv = self.clone();
        let reaper_task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(reaper_interval);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                reaper_srv.sweep_expired_tasks().await;
                if let Some(lt) = lease_idle_timeout {
                    let _ = reaper_srv.release_idle_leases(lt).await;
                }
                let _ = reaper_srv.evict_idle_sessions(idle_timeout).await;
            }
        });

        let conn_semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_HTTP_CONNECTIONS));
        let accept_srv = self.clone();
        let accept_task = tokio::spawn(async move {
            let mut inflight = JoinSet::new();
            loop {
                let permit = tokio::select! {
                    biased;
                    _ = &mut shutdown_rx => break,
                    res = Arc::clone(&conn_semaphore).acquire_owned() => match res {
                        Ok(p) => p,
                        Err(_) => break,
                    },
                };
                tokio::select! {
                    biased;
                    _ = &mut shutdown_rx => {
                        drop(permit);
                        break;
                    }
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((stream, _peer)) => {
                                let srv = accept_srv.clone();
                                let c = cfg.clone();
                                inflight.spawn(async move {
                                    let _conn_permit = permit;
                                    handle_connection(srv, c, stream).await;
                                });
                                while inflight.try_join_next().is_some() {}
                            }
                            Err(_) => {
                                drop(permit);
                                tokio::select! {
                                    biased;
                                    _ = &mut shutdown_rx => break,
                                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                                }
                                continue;
                            }
                        }
                    }
                }
            }
            while inflight.join_next().await.is_some() {}
            accept_srv.release_all_sessions().await;
            accept_srv.sessions.default_trajectory().finish("shutdown");
            Ok(())
        });

        Ok((
            local_addr,
            HttpMcpHandle {
                local_addr,
                shutdown_tx: Some(shutdown_tx),
                accept_task: Some(accept_task),
                reaper_task: Some(reaper_task),
            },
        ))
    }

    /// Run the Streamable HTTP MCP transport until shutdown signal or fatal listener error.
    pub async fn run_http(&self, opts: HttpMcpOptions) -> io::Result<()> {
        let (_addr, handle) = self.bind_http(opts).await?;
        handle.wait_or_signal().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn write_http_response_with_timeout_drops_stalled_reader() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Connect a slow-loris peer that never reads from the TCP socket.
        let _stalled_peer = TcpStream::connect(addr).await.unwrap();
        let (mut server_stream, _) = listener.accept().await.unwrap();

        // Deterministically fill kernel TCP send+recv buffers regardless of host tcp_rmem/tcp_wmem
        // tuning until non-blocking writes report WouldBlock.
        let chunk = vec![b'X'; 64 * 1024];
        for _ in 0..4096 {
            match server_stream.try_write(&chunk) {
                Ok(0) => break,
                Ok(_) => continue,
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("unexpected socket write error while filling buffer: {e}"),
            }
        }

        let started = tokio::time::Instant::now();
        let ok =
            write_http_response_with_timeout(&mut server_stream, &chunk, Duration::from_millis(80))
                .await;
        assert!(
            !ok,
            "stalled HTTP response reader must time out instead of blocking forever"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "write timeout took too long: {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn read_http_request_rejects_http10_chunked_and_consumes_chunk_trailers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // 1. HTTP/1.0 + Transfer-Encoding: chunked must be rejected with 400 Bad Request.
        let c1 = tokio::spawn(async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(
                b"POST /mcp HTTP/1.0\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            )
            .await
            .unwrap();
        });
        let (mut srv1, _) = listener.accept().await.unwrap();
        let err1 = read_http_request(&mut srv1)
            .await
            .expect_err("HTTP/1.0 chunked must be rejected");
        assert!(
            matches!(err1, ReadHttpError::BadRequest(msg) if msg.contains("HTTP/1.0")),
            "unexpected error: {err1:?}"
        );
        c1.await.unwrap();

        // 2. HTTP/1.1 chunked with trailing headers + terminating CRLF succeeds and consumes trailers.
        let c2 = tokio::spawn(async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(
                b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Trailer-One: abc\r\nX-Trailer-Two: def\r\n\r\n",
            )
            .await
            .unwrap();
        });
        let (mut srv2, _) = listener.accept().await.unwrap();
        let req2 = read_http_request(&mut srv2)
            .await
            .expect("HTTP/1.1 chunked with valid trailers must succeed");
        assert_eq!(req2.body, b"hello");
        c2.await.unwrap();

        // 3. HTTP/1.1 chunked missing terminating CRLF after 0\r\n (EOF right after 0\r\n) fails.
        let c3 = tokio::spawn(async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(
                b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n",
            )
            .await
            .unwrap();
            s.shutdown().await.unwrap();
        });
        let (mut srv3, _) = listener.accept().await.unwrap();
        let err3 = read_http_request(&mut srv3)
            .await
            .expect_err("chunked body missing terminating CRLF must fail");
        assert!(
            matches!(err3, ReadHttpError::BadRequest(msg) if msg.contains("trailer")),
            "unexpected error: {err3:?}"
        );
        c3.await.unwrap();
    }
}
