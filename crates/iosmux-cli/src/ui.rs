//! Built-in zero-dependency single-binary local Web Mission Control UI (`iosmux ui`).
//!
//! Serves a self-contained light/dark SPA and JSON/JPEG control API over `tokio::net::TcpListener`:
//! - `GET  /`                         -> Interactive Mission Control HTML dashboard
//! - `GET  /api/overview`             -> Devices, live health, host 2-phase locks, TTL leases, services & ecosystem
//! - `GET  /api/devices/:id/screen`       -> Live JPEG/PNG device frame (click-to-tap enabled in UI)
//! - `GET  /api/devices/:id/stream.mjpeg` -> Native multipart/x-mixed-replace MJPEG live stream
//! - `GET  /api/devices/:id/ax`           -> Live compact Accessibility tree
//! - `POST /api/devices/:id/tap`      -> Interactive remote tap `{ "x": ..., "y": ... }`
//! - `POST /api/leases/release`       -> Force-release a device TTL lease
//! - `POST /api/services/start`       -> Start a managed background service + auto SSH `-L` tunnel
//! - `POST /api/services/stop`        -> Stop a managed background service (`id` or `"all"`)

use std::collections::HashMap;
use std::io::{Cursor, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use flate2::Compression;
use flate2::write::GzEncoder;
use image::codecs::jpeg::JpegEncoder;
use image::{ExtendedColorType, ImageEncoder};
pub use iosmux_core::http_util::is_loopback_host;
use iosmux_core::http_util::{
    check_bearer_auth, is_allowed_host_header_with_allowlist, is_allowed_origin_with_allowlist,
    normalize_allowed_hosts, percent_decode,
};
use iosmux_core::{
    DeviceConfig, DeviceKind, EcosystemReport, HealthReport, HealthStatus, HostConfig,
    HostPhaseManager, HostProviderKind, HostTransport, IosDriver, IosmuxConfig, IosmuxError,
    LeaseManager, ServiceBackend, ServiceStartSpec, downscale_rgb, list_managed_services,
    probe_ecosystem_multi_host, start_managed_service, stop_managed_service,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore, watch};

const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_HEADERS: usize = 64;
const MAX_CONCURRENT_CONNS: usize = 256;
pub const MAX_CONCURRENT_MJPEG_STREAMS: usize = 8;
const MJPEG_DEFAULT_FPS: u8 = 6;
const MJPEG_DEFAULT_QUALITY: u8 = 72;
const MJPEG_DEFAULT_MAX_WIDTH: u32 = 720;
const MJPEG_MAX_CONSECUTIVE_ERRORS: usize = 5;
const MJPEG_FRAME_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const REQUEST_TOTAL_TIMEOUT: Duration = Duration::from_secs(10);
const HEALTH_CACHE_FRESH_TTL: Duration = Duration::from_secs(12);
/// Number of consecutive transient timeout/unreachable probe failures required before
/// replacing a recently-known healthy (`Ready`/`Degraded`/`Parked`) status with `Unavailable`.
const HEALTH_TRANSIENT_FAILURE_GRACE: u8 = 2;
/// Maximum age of a prior healthy report that may be preserved across a single transient blip.
const HEALTH_TRANSIENT_PRESERVE_MAX_AGE: Duration = Duration::from_secs(1200);
const ECOSYSTEM_CACHE_FRESH_TTL: Duration = Duration::from_secs(300);
const POINT_DIMS_WARMUP_COOLDOWN: Duration = Duration::from_secs(60);
const SLOW_REQUEST_LOG_THRESHOLD: Duration = Duration::from_secs(1);

static SCREEN_INFLIGHT_SEQ: AtomicU64 = AtomicU64::new(1);
static AX_INFLIGHT_SEQ: AtomicU64 = AtomicU64::new(1);
static MJPEG_BROADCASTER_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MjpegBroadcasterKey {
    pub device_id: String,
    pub max_width: u32,
    pub quality: u8,
    pub fps: u8,
}

#[derive(Clone)]
pub enum MjpegBroadcastMsg {
    Frame { seq: u64, jpeg: Arc<Vec<u8>> },
    PreflightError(Arc<Vec<u8>>),
    Closed,
}

pub struct MjpegBroadcasterEntry {
    pub id: u64,
    pub tx: Arc<watch::Sender<Option<MjpegBroadcastMsg>>>,
}

pub enum ScreenCaptureOutcome {
    Image {
        content_type: &'static str,
        bytes: Vec<u8>,
        point_width: f32,
        point_height: f32,
    },
    ErrorResponse(Vec<u8>),
}

type ScreenInflightSlot = (u64, watch::Receiver<Option<Arc<ScreenCaptureOutcome>>>);

pub enum AxCaptureOutcome {
    Json(Vec<u8>),
    ErrorResponse(Vec<u8>),
}

type AxInflightSlot = (u64, watch::Receiver<Option<Arc<AxCaptureOutcome>>>);

#[derive(Debug, Clone, Default)]
pub struct UiServerOptions {
    pub allow_insecure_remote: bool,
    pub bearer_token: Option<String>,
    pub allowed_hosts: Vec<String>,
}

pub struct UiServerState {
    pub config: IosmuxConfig,
    pub drivers: Vec<Arc<dyn IosDriver>>,
    pub phase_manager: HostPhaseManager,
    pub loopback_bind: bool,
    pub bearer_token: Option<String>,
    pub allowed_hosts: Vec<String>,
    pub ecosystem_cache: Mutex<Option<(Instant, EcosystemReport)>>,
    pub ecosystem_refresh_lock: Mutex<()>,
    pub ecosystem_refresh_pending: AtomicBool,
    pub health_cache: Mutex<Option<(Instant, Vec<HealthReport>)>>,
    pub health_transient_failures: Mutex<HashMap<String, u8>>,
    pub health_refresh_lock: Mutex<()>,
    pub point_dims_cache: Mutex<HashMap<String, (f32, f32)>>,
    pub point_dims_warmup_attempts: Mutex<HashMap<String, Instant>>,
    pub screen_inflight: Mutex<HashMap<String, ScreenInflightSlot>>,
    pub ax_inflight: Mutex<HashMap<String, AxInflightSlot>>,
    pub mjpeg_stream_slots: Arc<Semaphore>,
    pub mjpeg_broadcasters: Mutex<HashMap<MjpegBroadcasterKey, MjpegBroadcasterEntry>>,
}

/// Clamped query parameters for `GET /api/devices/:id/stream.mjpeg`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MjpegStreamParams {
    pub fps: u8,
    pub quality: u8,
    pub max_width: u32,
}

/// Parse and clamp `fps` (`1..=15`, default `6`), `quality` (`30..=90`, default `72`),
/// and `max_width` (`240..=1440`, default `720`) from MJPEG query parameters.
pub fn parse_mjpeg_stream_params(query: &HashMap<String, String>) -> MjpegStreamParams {
    let fps = query
        .get("fps")
        .and_then(|v| v.trim().parse::<i64>().ok())
        .map(|n| n.clamp(1, 15) as u8)
        .unwrap_or(MJPEG_DEFAULT_FPS);
    let quality = query
        .get("quality")
        .and_then(|v| v.trim().parse::<i64>().ok())
        .map(|n| n.clamp(30, 90) as u8)
        .unwrap_or(MJPEG_DEFAULT_QUALITY);
    let max_width = query
        .get("max_width")
        .and_then(|v| v.trim().parse::<i64>().ok())
        .map(|n| n.clamp(240, 1440) as u32)
        .unwrap_or(MJPEG_DEFAULT_MAX_WIDTH);
    MjpegStreamParams {
        fps,
        quality,
        max_width,
    }
}

fn percent_encode_path_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Returns `true` only when `EvanBacon/serve-sim` (Apple Silicon `arm64` macOS-only) can safely
/// target `dev`. Blocks blind launch on Linux, `x86sim`, `usb`, `vphone`, and x86_64 `macbox`.
pub fn is_serve_sim_supported(dev: &DeviceConfig, cfg: &IosmuxConfig) -> bool {
    if dev.driver != "sim" {
        return false;
    }
    match dev.host.as_deref().and_then(|h| cfg.hosts.get(h)) {
        Some(hc) => match hc.transport {
            HostTransport::Local => cfg!(all(target_os = "macos", target_arch = "aarch64")),
            HostTransport::Ssh => {
                !matches!(
                    hc.provider,
                    HostProviderKind::Macbox
                        | HostProviderKind::Proxmox
                        | HostProviderKind::AgentSim
                        | HostProviderKind::Qemu
                ) && !dev
                    .host
                    .as_deref()
                    .is_some_and(|h| h.to_ascii_lowercase().contains("macbox"))
            }
        },
        None => cfg!(all(target_os = "macos", target_arch = "aarch64")),
    }
}

/// Build detailed JSON lock snapshots (Phase A, Phase B crawl slots, Upload, ColdBoot, holder info)
/// for all configured hosts in deterministic host-name order.
pub fn build_host_locks_json(
    config: &IosmuxConfig,
    phase_manager: &HostPhaseManager,
) -> Vec<Value> {
    let mut host_names: Vec<&String> = config.hosts.keys().collect();
    host_names.sort();
    host_names
        .into_iter()
        .filter_map(|name| config.hosts.get(name).map(|hc| (name, hc)))
        .map(|(name, hc)| {
            let inspection = phase_manager.inspect_host_locks(name).ok();
            let phase_state = inspection
                .as_ref()
                .map(|i| i.phase_state.clone())
                .unwrap_or_else(|| phase_manager.probe_host_lock_local(name).state.to_string());
            let cold_boot_state = inspection
                .as_ref()
                .map(|i| i.cold_boot_state.clone())
                .unwrap_or_else(|| {
                    HostPhaseManager::probe_cold_boot_lock(name)
                        .state
                        .to_string()
                });
            let upload_state = inspection
                .as_ref()
                .map(|i| i.upload_state.clone())
                .unwrap_or_else(|| {
                    phase_manager
                        .probe_upload_lock_local(name)
                        .state
                        .to_string()
                });
            let active_crawl_slots = inspection
                .as_ref()
                .map(|i| i.active_crawl_slots.clone())
                .unwrap_or_default();
            let locks = inspection.map(|i| i.locks).unwrap_or_default();
            let holders: Vec<Value> = locks
                .iter()
                .filter_map(|lf| {
                    lf.holder.as_ref().map(|h| {
                        json!({
                            "lock_name": lf.lock_name,
                            "active_flock": lf.active_flock,
                            "stale": lf.stale,
                            "pid": h.pid,
                            "host": h.host,
                            "op": h.op,
                            "phase": h.phase,
                            "slot": h.slot,
                            "acquired_at": h.acquired_at,
                            "expires_at": h.expires_at,
                        })
                    })
                })
                .collect();
            json!({
                "host": name,
                "transport": hc.transport,
                "ssh_target": hc.ssh_target,
                "memory_budget_gb": hc.memory_budget_gb,
                "min_free_ram_pct": hc.min_free_ram_pct,
                "min_free_disk_gb": hc.min_free_disk_gb,
                "enforce_two_phase": hc.enforce_two_phase,
                "max_concurrent_sims": hc.max_concurrent_sims,
                "remote_lock": HostConfig::uses_remote_lock(hc),
                "lock_state": phase_state,
                "phase_state": phase_state,
                "cold_boot_state": cold_boot_state,
                "upload_state": upload_state,
                "active_crawl_slots": active_crawl_slots,
                "locks": locks,
                "holders": holders,
            })
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpRequest {
    pub method: String,
    pub path: String,
    pub query: HashMap<String, String>,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

fn default_point_size_for_kind(kind: DeviceKind) -> (f32, f32) {
    match kind {
        DeviceKind::IpadSim | DeviceKind::PhysicalIpad => (1032.0, 1376.0),
        DeviceKind::X86SimWatch => (205.0, 251.0),
        DeviceKind::X86SimVision => (1280.0, 720.0),
        DeviceKind::X86SimTv => (1920.0, 1080.0),
        _ => (402.0, 874.0),
    }
}

/// Minimal HTTP/1.1 request parser supporting GET/POST + Content-Length JSON payloads.
pub fn parse_http_request(raw: &[u8]) -> Option<ParsedHttpRequest> {
    let header_end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..header_end]).ok()?;
    let mut lines = head.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let full_target = parts.next()?;
    let (path, query_str) = match full_target.split_once('?') {
        Some((p, q)) => (p.to_string(), q),
        None => (full_target.to_string(), ""),
    };
    let mut query = HashMap::new();
    for pair in query_str.split('&').filter(|s| !s.is_empty()) {
        if let Some((k, v)) = pair.split_once('=') {
            query.insert(percent_decode(k), percent_decode(v));
        } else {
            query.insert(percent_decode(pair), "1".to_string());
        }
    }
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let body = raw[header_end + 4..].to_vec();
    Some(ParsedHttpRequest {
        method,
        path,
        query,
        headers,
        body,
    })
}

pub fn build_http_response_with_headers(
    status: u16,
    reason: &str,
    content_type: &str,
    extra_headers: &[(&str, String)],
    body: &[u8],
) -> Vec<u8> {
    let has_custom_cache_control = extra_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("cache-control"));
    let mut header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n",
        body.len()
    );
    if !has_custom_cache_control {
        header.push_str("Cache-Control: no-store\r\n");
    }
    header.push_str("X-Content-Type-Options: nosniff\r\nConnection: close\r\n");
    for (k, v) in extra_headers {
        header.push_str(k);
        header.push_str(": ");
        header.push_str(v);
        header.push_str("\r\n");
    }
    header.push_str("\r\n");
    let mut out = Vec::with_capacity(header.len() + body.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(body);
    out
}

fn not_modified_response(etag: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 304 Not Modified\r\nETag: {etag}\r\nCache-Control: no-cache\r\nVary: Accept-Encoding\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n"
    )
    .into_bytes()
}

fn if_none_match_matches(header: &str, etag: &str) -> bool {
    let target = etag.trim().strip_prefix("W/").unwrap_or(etag.trim());
    header.split(',').any(|token| {
        let t = token.trim();
        t == "*" || t.strip_prefix("W/").unwrap_or(t) == target
    })
}

fn driver_error_response(err: &IosmuxError) -> Vec<u8> {
    match err {
        IosmuxError::PhaseViolation { detail, .. } => {
            let code = if detail.contains("DEVICE_PARKED") {
                "device_parked"
            } else {
                "phase_violation"
            };
            json_response(
                409,
                "Conflict",
                &json!({"error": err.to_string(), "code": code}),
            )
        }
        IosmuxError::Unsupported { .. } => json_response(
            501,
            "Not Implemented",
            &json!({"error": err.to_string(), "code": "unsupported"}),
        ),
        IosmuxError::Timeout { .. } => json_response(
            504,
            "Gateway Timeout",
            &json!({"error": err.to_string(), "code": "timeout"}),
        ),
        _ => json_response(502, "Bad Gateway", &json!({"error": err.to_string()})),
    }
}

async fn cached_parked_conflict_response(state: &UiServerState, dev_id: &str) -> Option<Vec<u8>> {
    let guard = state.health_cache.lock().await;
    let (ts, reports) = guard.as_ref()?;
    if ts.elapsed() >= HEALTH_CACHE_FRESH_TTL {
        return None;
    }
    let is_parked = reports
        .iter()
        .any(|r| r.device_id == dev_id && r.status == HealthStatus::Parked);
    if is_parked {
        Some(json_response(
            409,
            "Conflict",
            &json!({
                "error": format!("device `{dev_id}` is parked; boot or acquire it before live capture or interaction"),
                "code": "device_parked",
            }),
        ))
    } else {
        None
    }
}

async fn maybe_spawn_point_dims_warmup(
    state: &Arc<UiServerState>,
    drv: Arc<dyn IosDriver>,
    dev_id: String,
) {
    if state.point_dims_cache.lock().await.contains_key(&dev_id) {
        return;
    }
    {
        let mut attempts = state.point_dims_warmup_attempts.lock().await;
        if let Some(last) = attempts.get(&dev_id)
            && last.elapsed() < POINT_DIMS_WARMUP_COOLDOWN
        {
            return;
        }
        attempts.insert(dev_id.clone(), Instant::now());
    }
    let st = Arc::clone(state);
    tokio::spawn(async move {
        let _ = capture_ax_singleflight_outcome(&st, drv, dev_id).await;
    });
}

pub fn build_http_response(status: u16, reason: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
    build_http_response_with_headers(status, reason, content_type, &[], body)
}

const JSON_GZIP_MIN_BYTES: usize = 1024;

fn json_response(status: u16, reason: &str, val: &Value) -> Vec<u8> {
    let body = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    build_http_response(status, reason, "application/json; charset=utf-8", &body)
}

fn json_bytes_response_for_request(
    req: &ParsedHttpRequest,
    status: u16,
    reason: &str,
    body: &[u8],
) -> Vec<u8> {
    if body.len() >= JSON_GZIP_MIN_BYTES {
        if accepts_gzip(&req.headers) {
            let mut enc = GzEncoder::new(Vec::with_capacity(body.len() / 3), Compression::fast());
            if enc.write_all(body).is_ok()
                && let Ok(compressed) = enc.finish()
                && compressed.len() < body.len()
            {
                return build_http_response_with_headers(
                    status,
                    reason,
                    "application/json; charset=utf-8",
                    &[
                        ("Content-Encoding", "gzip".to_string()),
                        ("Vary", "Accept-Encoding".to_string()),
                    ],
                    &compressed,
                );
            }
        }
        return build_http_response_with_headers(
            status,
            reason,
            "application/json; charset=utf-8",
            &[("Vary", "Accept-Encoding".to_string())],
            body,
        );
    }
    build_http_response(status, reason, "application/json; charset=utf-8", body)
}

fn json_response_for_request(
    req: &ParsedHttpRequest,
    status: u16,
    reason: &str,
    val: &Value,
) -> Vec<u8> {
    let body = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    json_bytes_response_for_request(req, status, reason, &body)
}

async fn read_full_http_request(
    stream: &mut TcpStream,
) -> std::result::Result<ParsedHttpRequest, Option<(u16, &'static str, &'static str)>> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut content_len: usize = 0;
    let deadline = tokio::time::Instant::now() + REQUEST_TOTAL_TIMEOUT;

    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(if buf.is_empty() {
                None
            } else {
                Some((408, "Request Timeout", "request timed out"))
            });
        }
        let n = match tokio::time::timeout(deadline - now, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => n,
            Ok(Err(_)) => return Err(None),
            Err(_) => {
                return Err(if buf.is_empty() {
                    None
                } else {
                    Some((408, "Request Timeout", "request timed out"))
                });
            }
        };
        buf.extend_from_slice(&chunk[..n]);
        if header_end.is_none() && buf.len() > MAX_HEADER_BYTES {
            return Err(Some((
                431,
                "Request Header Fields Too Large",
                "request headers exceed limit",
            )));
        }
        if buf.len() > MAX_HEADER_BYTES + MAX_BODY_BYTES {
            return Err(Some((413, "Payload Too Large", "request body too large")));
        }
        if header_end.is_none()
            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            if pos > MAX_HEADER_BYTES {
                return Err(Some((
                    431,
                    "Request Header Fields Too Large",
                    "request headers exceed limit",
                )));
            }
            header_end = Some(pos);
            let head = std::str::from_utf8(&buf[..pos])
                .map_err(|_| Some((400, "Bad Request", "invalid UTF-8 in headers")))?;
            let mut seen_cl: Option<usize> = None;
            let mut header_count = 0usize;
            for line in head.lines().skip(1) {
                header_count += 1;
                if header_count > MAX_HEADERS {
                    return Err(Some((
                        431,
                        "Request Header Fields Too Large",
                        "too many request headers",
                    )));
                }
                let Some((k, v)) = line.split_once(':') else {
                    return Err(Some((400, "Bad Request", "malformed HTTP header")));
                };
                if k.trim().eq_ignore_ascii_case("transfer-encoding") {
                    return Err(Some((
                        501,
                        "Not Implemented",
                        "Transfer-Encoding is not supported",
                    )));
                }
                if k.trim().eq_ignore_ascii_case("content-length") {
                    let parsed = v
                        .trim()
                        .parse::<usize>()
                        .map_err(|_| Some((400, "Bad Request", "invalid Content-Length")))?;
                    if let Some(prev) = seen_cl
                        && prev != parsed
                    {
                        return Err(Some((
                            400,
                            "Bad Request",
                            "conflicting Content-Length headers",
                        )));
                    }
                    if parsed > MAX_BODY_BYTES {
                        return Err(Some((413, "Payload Too Large", "request body too large")));
                    }
                    seen_cl = Some(parsed);
                    content_len = parsed;
                }
            }
        }
        if let Some(pos) = header_end {
            let expected_total = pos
                .checked_add(4)
                .and_then(|v| v.checked_add(content_len))
                .ok_or(Some((413, "Payload Too Large", "request body too large")))?;
            if buf.len() >= expected_total {
                buf.truncate(expected_total);
                break;
            }
        }
    }
    if buf.is_empty() {
        return Err(None);
    }
    let Some(pos) = header_end else {
        return Err(Some((
            400,
            "Bad Request",
            "incomplete HTTP request headers",
        )));
    };
    let expected_total = pos
        .checked_add(4)
        .and_then(|v| v.checked_add(content_len))
        .ok_or(Some((413, "Payload Too Large", "request body too large")))?;
    if buf.len() < expected_total {
        return Err(Some((400, "Bad Request", "incomplete HTTP request body")));
    }
    parse_http_request(&buf).ok_or(Some((400, "Bad Request", "malformed HTTP request")))
}

fn check_request_security(state: &UiServerState, req: &ParsedHttpRequest) -> Option<Vec<u8>> {
    if let Some(host) = req.headers.get("host")
        && !is_allowed_host_header_with_allowlist(host, state.loopback_bind, &state.allowed_hosts)
    {
        return Some(json_response(
            403,
            "Forbidden",
            &json!({"error": "forbidden Host header for loopback UI server"}),
        ));
    }
    if let Some(origin) = req.headers.get("origin")
        && !is_allowed_origin_with_allowlist(
            origin,
            req.headers.get("host").map(String::as_str),
            state.loopback_bind,
            &state.allowed_hosts,
        )
    {
        return Some(json_response(
            403,
            "Forbidden",
            &json!({"error": "cross-origin request rejected"}),
        ));
    }
    if req.method == "POST" && req.path.starts_with("/api/") && !req.body.is_empty() {
        let is_json = req.headers.get("content-type").is_some_and(|ct| {
            ct.split(';')
                .next()
                .map(str::trim)
                .is_some_and(|mime| mime.eq_ignore_ascii_case("application/json"))
        });
        if !is_json {
            return Some(json_response(
                415,
                "Unsupported Media Type",
                &json!({"error": "POST API endpoints require Content-Type: application/json"}),
            ));
        }
    }
    if let Some(ref expected) = state.bearer_token
        && req.path.starts_with("/api/")
        && !check_bearer_auth(&req.headers, expected)
    {
        return Some(build_http_response_with_headers(
            401,
            "Unauthorized",
            "application/json; charset=utf-8",
            &[("WWW-Authenticate", "Bearer".to_string())],
            br#"{"error":"missing or invalid Bearer token"}"#,
        ));
    }
    None
}

fn extract_http_status(resp: &[u8]) -> u16 {
    let line_end = resp
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(resp.len().min(64));
    std::str::from_utf8(&resp[..line_end])
        .ok()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0)
}

async fn probe_all_health_reports(drivers: &[Arc<dyn IosDriver>]) -> Vec<HealthReport> {
    let mut futs = Vec::with_capacity(drivers.len());
    for drv in drivers {
        let d = Arc::clone(drv);
        let dev_id = d.id().to_string();
        let dev_kind = d.kind();
        futs.push(tokio::spawn(async move {
            match d.health_check().await {
                Ok(rep) => rep,
                Err(e) => {
                    HealthReport::unavailable(dev_id, dev_kind, format!("health check error: {e}"))
                }
            }
        }));
    }
    let mut out = Vec::with_capacity(futs.len());
    for f in futs {
        if let Ok(rep) = f.await {
            out.push(rep);
        }
    }
    out
}

fn is_transient_health_unavailable(rep: &HealthReport) -> bool {
    if rep.status != HealthStatus::Unavailable {
        return false;
    }
    let lower = rep.summary.to_ascii_lowercase();
    lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("host unreachable")
        || lower.contains("connection refused")
        || lower.contains("broken pipe")
}

fn merge_health_reports_with_grace(
    prev: Option<&[HealthReport]>,
    fresh: Vec<HealthReport>,
    failure_counts: &mut HashMap<String, u8>,
    force: bool,
) -> Vec<HealthReport> {
    let prev_map: HashMap<&str, &HealthReport> = prev
        .into_iter()
        .flat_map(|slice| slice.iter())
        .map(|r| (r.device_id.as_str(), r))
        .collect();

    fresh
        .into_iter()
        .map(|rep| {
            if rep.status != HealthStatus::Unavailable {
                failure_counts.remove(&rep.device_id);
                return rep;
            }
            if !is_transient_health_unavailable(&rep) {
                failure_counts.remove(&rep.device_id);
                return rep;
            }
            let count = failure_counts.entry(rep.device_id.clone()).or_insert(0);
            *count = count.saturating_add(1);
            if !force
                && *count < HEALTH_TRANSIENT_FAILURE_GRACE
                && let Some(prior) = prev_map.get(rep.device_id.as_str())
                && prior.status != HealthStatus::Unavailable
            {
                let mut preserved = (*prior).clone();
                let note = format!(
                    "transient_probe_retry={}/{}: {}",
                    *count, HEALTH_TRANSIENT_FAILURE_GRACE, rep.summary
                );
                preserved
                    .details
                    .retain(|d| !d.starts_with("transient_probe_retry="));
                preserved.details.push(note);
                return preserved;
            }
            rep
        })
        .collect()
}

async fn store_health_reports_with_grace(
    state: &UiServerState,
    fresh: Vec<HealthReport>,
    force: bool,
) -> Vec<HealthReport> {
    let mut cache = state.health_cache.lock().await;
    let mut failures = state.health_transient_failures.lock().await;
    let prev = cache.as_ref().and_then(|(ts, reps)| {
        if ts.elapsed() < HEALTH_TRANSIENT_PRESERVE_MAX_AGE {
            Some(reps.as_slice())
        } else {
            None
        }
    });
    let merged = merge_health_reports_with_grace(prev, fresh, &mut failures, force);
    *cache = Some((Instant::now(), merged.clone()));
    merged
}

async fn refresh_health_reports_locked(state: &UiServerState, force: bool) -> Vec<HealthReport> {
    let _refresh_guard = state.health_refresh_lock.lock().await;
    if !force {
        let guard = state.health_cache.lock().await;
        if let Some((ts, ref reports)) = *guard
            && ts.elapsed() < HEALTH_CACHE_FRESH_TTL
        {
            return reports.clone();
        }
    }
    let out = probe_all_health_reports(&state.drivers).await;
    store_health_reports_with_grace(state, out, force).await
}

enum CachedHealth {
    Fresh(Vec<HealthReport>),
    Stale(Vec<HealthReport>),
    Miss,
}

async fn peek_health_cache(state: &UiServerState, force: bool) -> CachedHealth {
    if force {
        return CachedHealth::Miss;
    }
    let guard = state.health_cache.lock().await;
    let Some((ts, ref reports)) = *guard else {
        return CachedHealth::Miss;
    };
    if ts.elapsed() < HEALTH_CACHE_FRESH_TTL {
        CachedHealth::Fresh(reports.clone())
    } else {
        CachedHealth::Stale(reports.clone())
    }
}

fn spawn_health_background_refresh(state: &Arc<UiServerState>, chain_ecosystem: bool) {
    if chain_ecosystem {
        state
            .ecosystem_refresh_pending
            .store(true, Ordering::Release);
    }
    let st = Arc::clone(state);
    tokio::spawn(async move {
        let Ok(health_guard) = st.health_refresh_lock.try_lock() else {
            // Another task already owns the health refresh; it will observe
            // `ecosystem_refresh_pending` and run the ecosystem refresh sequentially
            // once health probes finish, preventing concurrent cold SSH races.
            return;
        };
        let still_stale = {
            let cache = st.health_cache.lock().await;
            cache
                .as_ref()
                .is_none_or(|(ts, _)| ts.elapsed() >= HEALTH_CACHE_FRESH_TTL)
        };
        if still_stale {
            let out = probe_all_health_reports(&st.drivers).await;
            let _ = store_health_reports_with_grace(&st, out, false).await;
        }
        let run_ecosystem =
            st.ecosystem_refresh_pending.swap(false, Ordering::AcqRel) || chain_ecosystem;
        drop(health_guard);

        // Run ecosystem refresh *after* health probes finish so both share the warm SSH
        // ControlMaster sequentially instead of racing cold handshakes after idle periods.
        if run_ecosystem && let Ok(_eco_guard) = st.ecosystem_refresh_lock.try_lock() {
            let still_stale = {
                let cache = st.ecosystem_cache.lock().await;
                cache
                    .as_ref()
                    .is_none_or(|(ts, _)| ts.elapsed() >= ECOSYSTEM_CACHE_FRESH_TTL)
            };
            if still_stale {
                let fresh = probe_ecosystem_multi_host(&st.config.hosts).await;
                let mut cache = st.ecosystem_cache.lock().await;
                *cache = Some((Instant::now(), fresh));
            }
        }
    });
}

async fn get_health_reports(state: &Arc<UiServerState>, force: bool) -> Vec<HealthReport> {
    match peek_health_cache(state, force).await {
        CachedHealth::Fresh(reports) => reports,
        CachedHealth::Stale(reports) => {
            // Stale-while-revalidate: once warmed, serve the previous snapshot immediately
            // regardless of idle duration and trigger at most one background refresh.
            spawn_health_background_refresh(state, false);
            reports
        }
        CachedHealth::Miss => refresh_health_reports_locked(state, force).await,
    }
}

async fn refresh_ecosystem_report_locked(state: &UiServerState, force: bool) -> EcosystemReport {
    let _refresh_guard = state.ecosystem_refresh_lock.lock().await;
    if !force {
        let guard = state.ecosystem_cache.lock().await;
        if let Some((ts, ref rep)) = *guard
            && ts.elapsed() < ECOSYSTEM_CACHE_FRESH_TTL
        {
            return rep.clone();
        }
    }
    let rep = probe_ecosystem_multi_host(&state.config.hosts).await;
    let mut guard = state.ecosystem_cache.lock().await;
    *guard = Some((Instant::now(), rep.clone()));
    rep
}

enum CachedEcosystem {
    Fresh(EcosystemReport),
    Stale(EcosystemReport),
    Miss,
}

async fn peek_ecosystem_cache(state: &UiServerState, force: bool) -> CachedEcosystem {
    if force {
        return CachedEcosystem::Miss;
    }
    let guard = state.ecosystem_cache.lock().await;
    let Some((ts, ref rep)) = *guard else {
        return CachedEcosystem::Miss;
    };
    if ts.elapsed() < ECOSYSTEM_CACHE_FRESH_TTL {
        CachedEcosystem::Fresh(rep.clone())
    } else {
        CachedEcosystem::Stale(rep.clone())
    }
}

fn spawn_ecosystem_background_refresh(state: &Arc<UiServerState>) {
    let st = Arc::clone(state);
    tokio::spawn(async move {
        if let Ok(_guard) = st.ecosystem_refresh_lock.try_lock() {
            let still_stale = {
                let cache = st.ecosystem_cache.lock().await;
                cache
                    .as_ref()
                    .is_none_or(|(ts, _)| ts.elapsed() >= ECOSYSTEM_CACHE_FRESH_TTL)
            };
            if still_stale {
                let fresh = probe_ecosystem_multi_host(&st.config.hosts).await;
                let mut cache = st.ecosystem_cache.lock().await;
                *cache = Some((Instant::now(), fresh));
            }
        }
    });
}

async fn get_overview_health_and_ecosystem(
    state: &Arc<UiServerState>,
    force: bool,
    with_eco: bool,
) -> (Vec<HealthReport>, Option<EcosystemReport>) {
    if !with_eco {
        return (get_health_reports(state, force).await, None);
    }

    // Avoid firing SSH health probes and SSH ecosystem probes simultaneously against the
    // same remote host (e.g. cold ControlMaster after idle timeout). Serve warm/SWR
    // snapshots immediately and chain ecosystem refresh *after* health_check finishes so it
    // reuses the warm ControlMaster without causing 12s health timeouts.
    let health_state = peek_health_cache(state, force).await;
    let eco_state = peek_ecosystem_cache(state, force).await;
    match (health_state, eco_state) {
        (CachedHealth::Fresh(h), CachedEcosystem::Fresh(e)) => (h, Some(e)),
        (CachedHealth::Fresh(h), CachedEcosystem::Stale(e)) => {
            spawn_ecosystem_background_refresh(state);
            (h, Some(e))
        }
        (CachedHealth::Stale(h), CachedEcosystem::Fresh(e)) => {
            spawn_health_background_refresh(state, false);
            (h, Some(e))
        }
        (CachedHealth::Stale(h), CachedEcosystem::Stale(e)) => {
            spawn_health_background_refresh(state, true);
            (h, Some(e))
        }
        (CachedHealth::Miss, CachedEcosystem::Fresh(e)) => {
            (refresh_health_reports_locked(state, force).await, Some(e))
        }
        (CachedHealth::Miss, CachedEcosystem::Stale(e)) => {
            let h = refresh_health_reports_locked(state, force).await;
            spawn_ecosystem_background_refresh(state);
            (h, Some(e))
        }
        (CachedHealth::Fresh(h), CachedEcosystem::Miss) => {
            let e = refresh_ecosystem_report_locked(state, force).await;
            (h, Some(e))
        }
        (CachedHealth::Stale(_), CachedEcosystem::Miss)
        | (CachedHealth::Miss, CachedEcosystem::Miss) => {
            let h = refresh_health_reports_locked(state, force).await;
            let e = refresh_ecosystem_report_locked(state, force).await;
            (h, Some(e))
        }
    }
}

fn accepts_gzip(headers: &HashMap<String, String>) -> bool {
    headers.get("accept-encoding").is_some_and(|ae| {
        ae.split(',').any(|part| {
            let mut segs = part.split(';');
            let encoding = segs.next().map(str::trim).unwrap_or("");
            if !encoding.eq_ignore_ascii_case("gzip") {
                return false;
            }
            !segs.any(|param| {
                param
                    .trim()
                    .strip_prefix("q=")
                    .or_else(|| param.trim().strip_prefix("Q="))
                    .and_then(|q| q.trim().parse::<f32>().ok())
                    .is_some_and(|q| q <= 0.0)
            })
        })
    })
}

async fn handle_request(state: Arc<UiServerState>, req: ParsedHttpRequest) -> Vec<u8> {
    if let Some(err_resp) = check_request_security(&state, &req) {
        return err_resp;
    }
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") | ("GET", "/index.html") => {
            let etag = INDEX_HTML_ETAG.as_str();
            if req
                .headers
                .get("if-none-match")
                .is_some_and(|hdr| if_none_match_matches(hdr, etag))
            {
                return not_modified_response(etag);
            }
            if accepts_gzip(&req.headers) && !INDEX_HTML_GZIP.is_empty() {
                build_http_response_with_headers(
                    200,
                    "OK",
                    "text/html; charset=utf-8",
                    &[
                        ("Content-Encoding", "gzip".to_string()),
                        ("Vary", "Accept-Encoding".to_string()),
                        ("ETag", etag.to_string()),
                        ("Cache-Control", "no-cache".to_string()),
                    ],
                    &INDEX_HTML_GZIP,
                )
            } else {
                build_http_response_with_headers(
                    200,
                    "OK",
                    "text/html; charset=utf-8",
                    &[
                        ("Vary", "Accept-Encoding".to_string()),
                        ("ETag", etag.to_string()),
                        ("Cache-Control", "no-cache".to_string()),
                    ],
                    INDEX_HTML.as_bytes(),
                )
            }
        }
        ("GET", "/favicon.ico") => build_http_response(204, "No Content", "image/x-icon", b""),
        ("GET", "/healthz") | ("GET", "/health") => json_response(
            200,
            "OK",
            &json!({
                "status": "ok",
                "service": "iosmux-ui",
                "version": env!("CARGO_PKG_VERSION"),
            }),
        ),
        ("GET", "/api/overview") => {
            let force = req.query.get("refresh").map(|v| v == "1").unwrap_or(false);
            let with_eco = req.query.get("ecosystem").map(|v| v == "1").unwrap_or(true);

            let (health, ecosystem) =
                get_overview_health_and_ecosystem(&state, force, with_eco).await;
            let health_map: HashMap<String, &HealthReport> =
                health.iter().map(|h| (h.device_id.clone(), h)).collect();
            let cached_dims = state.point_dims_cache.lock().await.clone();

            let devices: Vec<Value> = state
                .config
                .devices
                .iter()
                .map(|d| {
                    let h = health_map.get(&d.id);
                    let (pw, ph) = cached_dims
                        .get(&d.id)
                        .copied()
                        .unwrap_or_else(|| default_point_size_for_kind(d.kind));
                    let mjpeg_url = format!(
                        "/api/devices/{}/stream.mjpeg",
                        percent_encode_path_segment(&d.id)
                    );
                    json!({
                        "id": d.id,
                        "driver": d.driver,
                        "kind": d.kind,
                        "enabled": d.enabled,
                        "host": d.host,
                        "udid": d.udid,
                        "sim_backend": d.sim_backend,
                        "point_width": pw,
                        "point_height": ph,
                        "mjpeg_url": mjpeg_url,
                        "serve_sim_supported": is_serve_sim_supported(d, &state.config),
                        "status": h.map(|r| format!("{:?}", r.status)).unwrap_or_else(|| "Unknown".into()),
                        "summary": h.map(|r| r.summary.clone()).unwrap_or_default(),
                        "details": h.map(|r| r.details.clone()).unwrap_or_default(),
                    })
                })
                .collect();

            let st_bg = Arc::clone(&state);
            let (host_locks, leases, services) = tokio::task::spawn_blocking(move || {
                let host_locks = build_host_locks_json(&st_bg.config, &st_bg.phase_manager);
                let leases = LeaseManager::default_store().list().unwrap_or_default();
                let services = list_managed_services(None, true).unwrap_or_default();
                (host_locks, leases, services)
            })
            .await
            .unwrap_or_else(|_| (vec![], vec![], vec![]));

            json_response_for_request(
                &req,
                200,
                "OK",
                &json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "devices": devices,
                    "host_locks": host_locks,
                    "leases": leases,
                    "services": services,
                    "ecosystem": ecosystem,
                }),
            )
        }
        ("POST", "/api/leases/release") => {
            let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            let Some(dev_id) = body
                .get("device_id")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
            else {
                return json_response(400, "Bad Request", &json!({"error": "missing device_id"}));
            };
            let dev_id_bg = dev_id.clone();
            let res = tokio::task::spawn_blocking(move || {
                LeaseManager::default_store().release(&dev_id_bg, None, true)
            })
            .await;
            match res {
                Ok(Ok(lease)) => json_response(
                    200,
                    "OK",
                    &json!({"ok": true, "released": true, "lease": lease}),
                ),
                Ok(Err(iosmux_core::IosmuxError::DeviceNotFound(msg))) => {
                    json_response(404, "Not Found", &json!({"error": msg}))
                }
                Ok(Err(e)) => json_response(
                    500,
                    "Internal Server Error",
                    &json!({"error": e.to_string()}),
                ),
                Err(e) => json_response(
                    500,
                    "Internal Server Error",
                    &json!({"error": e.to_string()}),
                ),
            }
        }
        ("POST", "/api/services/start") => {
            let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            let backend_str = body
                .get("backend")
                .and_then(Value::as_str)
                .unwrap_or("serve-sim");
            let Some(backend) = ServiceBackend::parse_str(backend_str) else {
                return json_response(
                    400,
                    "Bad Request",
                    &json!({"error": format!("unknown service backend `{backend_str}`")}),
                );
            };
            let device_id = body.get("device_id").and_then(Value::as_str);
            let dcfg = if let Some(id) = device_id {
                match state.config.devices.iter().find(|d| d.id == id) {
                    Some(d) => Some(d),
                    None => {
                        return json_response(
                            404,
                            "Not Found",
                            &json!({"error": format!("device `{id}` not found")}),
                        );
                    }
                }
            } else {
                None
            };
            if backend == ServiceBackend::ServeSim
                && dcfg.is_some_and(|d| !is_serve_sim_supported(d, &state.config))
            {
                return json_response(
                    400,
                    "Bad Request",
                    &json!({
                        "error": "serve-sim requires Apple Silicon (arm64) macOS and is unsupported on x86_64 macbox or Linux; use native Live MJPEG (/api/devices/:id/stream.mjpeg) instead"
                    }),
                );
            }
            let port = match body.get("port") {
                Some(v) if !v.is_null() => match v.as_u64().and_then(|p| u16::try_from(p).ok()) {
                    Some(p) if p > 0 => Some(p),
                    _ => {
                        return json_response(
                            400,
                            "Bad Request",
                            &json!({"error": "port must be an integer in 1..=65535"}),
                        );
                    }
                },
                _ => dcfg.and_then(|d| d.stream_port),
            };
            let ssh_host = body
                .get("ssh_host")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .or_else(|| {
                    dcfg.and_then(|d| d.host.as_ref())
                        .and_then(|h| state.config.hosts.get(h))
                        .filter(|h| h.transport == HostTransport::Ssh)
                        .and_then(|h| h.ssh_target.clone())
                });
            let udid = body
                .get("udid")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .or_else(|| dcfg.and_then(|d| d.udid.clone()));

            let spec = ServiceStartSpec {
                backend,
                id: body
                    .get("id")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                port,
                remote_port: None,
                udid,
                project_dir: body
                    .get("project_dir")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                ssh_host,
                extra_args: vec![],
                log_path: None,
                no_tunnel: false,
            };
            match start_managed_service(None, &spec).await {
                Ok(svc) => json_response(200, "OK", &json!({"ok": true, "service": svc})),
                Err(e) => json_response(
                    500,
                    "Internal Server Error",
                    &json!({"error": e.to_string()}),
                ),
            }
        }
        ("POST", "/api/services/stop") => {
            let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            let id = body.get("id").and_then(Value::as_str).unwrap_or("all");
            match stop_managed_service(None, id).await {
                Ok(stopped) => json_response(200, "OK", &json!({"ok": true, "stopped": stopped})),
                Err(e) => json_response(
                    500,
                    "Internal Server Error",
                    &json!({"error": e.to_string()}),
                ),
            }
        }
        _ => {
            // Dynamic `/api/devices/:id/{screen,screen.jpg,ax,tap}` routes
            if let Some(rest) = req.path.strip_prefix("/api/devices/")
                && let Some((raw_dev_id, action)) = rest.split_once('/')
            {
                let dev_id = percent_decode(raw_dev_id);
                let Some(drv) = state.drivers.iter().find(|d| d.id() == dev_id) else {
                    return json_response(
                        404,
                        "Not Found",
                        &json!({"error": format!("device `{dev_id}` not found")}),
                    );
                };
                match (req.method.as_str(), action) {
                    ("GET", "screen") | ("GET", "screen.jpg") => {
                        if let Some(resp) = cached_parked_conflict_response(&state, &dev_id).await {
                            return resp;
                        }
                        capture_screen_singleflight(&state, Arc::clone(drv), dev_id).await
                    }
                    ("GET", "ax") => {
                        if let Some(resp) = cached_parked_conflict_response(&state, &dev_id).await {
                            return resp;
                        }
                        capture_ax_singleflight(&state, &req, Arc::clone(drv), dev_id).await
                    }
                    ("POST", "tap") => {
                        let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
                        let x = body.get("x").and_then(Value::as_f64).unwrap_or(-1.0) as f32;
                        let y = body.get("y").and_then(Value::as_f64).unwrap_or(-1.0) as f32;
                        if !x.is_finite() || !y.is_finite() || x < 0.0 || y < 0.0 {
                            return json_response(
                                400,
                                "Bad Request",
                                &json!({"error": "tap requires finite non-negative x and y"}),
                            );
                        }
                        if let Some(resp) = cached_parked_conflict_response(&state, &dev_id).await {
                            return resp;
                        }
                        match drv.tap(x, y).await {
                            Ok(()) => {
                                json_response(200, "OK", &json!({"ok": true, "x": x, "y": y}))
                            }
                            Err(e) => driver_error_response(&e),
                        }
                    }
                    _ => json_response(404, "Not Found", &json!({"error": "unknown device route"})),
                }
            } else {
                json_response(404, "Not Found", &json!({"error": "not found"}))
            }
        }
    }
}

fn render_screen_outcome(outcome: &ScreenCaptureOutcome) -> Vec<u8> {
    match outcome {
        ScreenCaptureOutcome::Image {
            content_type,
            bytes,
            point_width,
            point_height,
        } => {
            let extra_headers = [
                ("X-Screen-Point-Width", format!("{point_width:.1}")),
                ("X-Screen-Point-Height", format!("{point_height:.1}")),
            ];
            build_http_response_with_headers(200, "OK", content_type, &extra_headers, bytes)
        }
        ScreenCaptureOutcome::ErrorResponse(resp) => resp.clone(),
    }
}

async fn capture_screen_once(
    state: &Arc<UiServerState>,
    drv: Arc<dyn IosDriver>,
    dev_id: String,
) -> ScreenCaptureOutcome {
    let cached_dims = state.point_dims_cache.lock().await.get(&dev_id).copied();
    let (point_width, point_height) =
        cached_dims.unwrap_or_else(|| default_point_size_for_kind(drv.kind()));

    // Zero-reencode fast-path for drivers whose backend already returns a sized hardware JPEG
    // (e.g. `UsbDriver` via `agent-iphone observe --max-dim 720 --image-format jpeg`).
    match drv.screenshot_jpeg(720, 78).await {
        Ok(Some(bytes)) => {
            if cached_dims.is_none() {
                maybe_spawn_point_dims_warmup(state, Arc::clone(&drv), dev_id).await;
            }
            return ScreenCaptureOutcome::Image {
                content_type: "image/jpeg",
                bytes,
                point_width,
                point_height,
            };
        }
        Ok(None) => {}
        Err(
            e @ (IosmuxError::PhaseViolation { .. }
            | IosmuxError::Unsupported { .. }
            | IosmuxError::Timeout { .. }),
        ) => {
            return ScreenCaptureOutcome::ErrorResponse(driver_error_response(&e));
        }
        Err(_) => {}
    }

    match drv.screenshot_rgb().await {
        Ok(Some(frame)) => {
            let jpeg = tokio::task::spawn_blocking(move || {
                let (dw, dh, scaled) = downscale_rgb(frame.width, frame.height, &frame.rgb, 720);
                let mut buf = Cursor::new(Vec::new());
                JpegEncoder::new_with_quality(&mut buf, 78)
                    .write_image(&scaled, dw, dh, ExtendedColorType::Rgb8)
                    .ok()
                    .map(|()| buf.into_inner())
            })
            .await
            .ok()
            .flatten();
            if let Some(bytes) = jpeg {
                if cached_dims.is_none() {
                    maybe_spawn_point_dims_warmup(state, Arc::clone(&drv), dev_id).await;
                }
                return ScreenCaptureOutcome::Image {
                    content_type: "image/jpeg",
                    bytes,
                    point_width,
                    point_height,
                };
            }
        }
        Ok(None) => {}
        Err(
            e @ (IosmuxError::PhaseViolation { .. }
            | IosmuxError::Unsupported { .. }
            | IosmuxError::Timeout { .. }),
        ) => {
            return ScreenCaptureOutcome::ErrorResponse(driver_error_response(&e));
        }
        Err(_) => {}
    }

    let tmp_png = std::env::temp_dir().join(format!(
        "iosmux-ui-shot-{}-{}.png",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    match drv.screenshot(&tmp_png).await {
        Ok(_) => {
            let p = tmp_png.clone();
            let bytes = tokio::task::spawn_blocking(move || {
                let res = std::fs::read(&p);
                let _ = std::fs::remove_file(&p);
                res
            })
            .await;
            match bytes {
                Ok(Ok(png)) => {
                    if cached_dims.is_none() {
                        maybe_spawn_point_dims_warmup(state, Arc::clone(&drv), dev_id).await;
                    }
                    ScreenCaptureOutcome::Image {
                        content_type: "image/png",
                        bytes: png,
                        point_width,
                        point_height,
                    }
                }
                Ok(Err(e)) => ScreenCaptureOutcome::ErrorResponse(json_response(
                    500,
                    "Internal Server Error",
                    &json!({"error": e.to_string()}),
                )),
                Err(e) => ScreenCaptureOutcome::ErrorResponse(json_response(
                    500,
                    "Internal Server Error",
                    &json!({"error": e.to_string()}),
                )),
            }
        }
        Err(e) => {
            let _ = tokio::fs::remove_file(&tmp_png).await;
            ScreenCaptureOutcome::ErrorResponse(driver_error_response(&e))
        }
    }
}

/// Coalesce concurrent in-flight `GET /api/devices/:id/screen[.jpg]` requests for the same
/// device into a single capture without caching across sequential requests (so post-tap retakes
/// always read a fresh frame while concurrent tabs/polls never fan out duplicate SSH captures).
async fn capture_screen_singleflight(
    state: &Arc<UiServerState>,
    drv: Arc<dyn IosDriver>,
    dev_id: String,
) -> Vec<u8> {
    let mut rx = {
        let mut inflight = state.screen_inflight.lock().await;
        if let Some((_, existing_rx)) = inflight.get(&dev_id) {
            existing_rx.clone()
        } else {
            let gen_id = SCREEN_INFLIGHT_SEQ.fetch_add(1, Ordering::Relaxed);
            let (tx, rx) = watch::channel(None);
            inflight.insert(dev_id.clone(), (gen_id, rx.clone()));
            drop(inflight);

            let st_bg = Arc::clone(state);
            let drv_bg = Arc::clone(&drv);
            let dev_bg = dev_id.clone();
            tokio::spawn(async move {
                let outcome = Arc::new(capture_screen_once(&st_bg, drv_bg, dev_bg.clone()).await);
                {
                    let mut map = st_bg.screen_inflight.lock().await;
                    if map.get(&dev_bg).is_some_and(|(id, _)| *id == gen_id) {
                        map.remove(&dev_bg);
                    }
                }
                let _ = tx.send(Some(outcome));
            });
            rx
        }
    };

    if let Ok(guard) = rx.wait_for(|v| v.is_some()).await
        && let Some(outcome) = guard.as_ref()
    {
        return render_screen_outcome(outcome);
    }

    let fallback = capture_screen_once(state, drv, dev_id).await;
    render_screen_outcome(&fallback)
}

fn render_ax_outcome(req: &ParsedHttpRequest, outcome: &AxCaptureOutcome) -> Vec<u8> {
    match outcome {
        AxCaptureOutcome::Json(body) => json_bytes_response_for_request(req, 200, "OK", body),
        AxCaptureOutcome::ErrorResponse(resp) => resp.clone(),
    }
}

async fn capture_ax_once(
    state: &Arc<UiServerState>,
    drv: Arc<dyn IosDriver>,
    dev_id: String,
) -> AxCaptureOutcome {
    match drv.snapshot_ax().await {
        Ok(snap) => {
            if snap.point_width > 0.0 && snap.point_height > 0.0 {
                state
                    .point_dims_cache
                    .lock()
                    .await
                    .insert(dev_id.clone(), (snap.point_width, snap.point_height));
            }
            let payload = json!({
                "device_id": dev_id,
                "point_width": snap.point_width,
                "point_height": snap.point_height,
                "node_count": snap.nodes.len(),
                "compact": snap.to_compact_text(false, Some(80)),
            });
            let body = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
            AxCaptureOutcome::Json(body)
        }
        Err(e) => AxCaptureOutcome::ErrorResponse(driver_error_response(&e)),
    }
}

/// Coalesce concurrent in-flight `snapshot_ax()` requests (both `GET /api/devices/:id/ax` and
/// background `point_dims_cache` warmup) for the same device into a single RPC without caching
/// across sequential requests (so post-tap AX reads always inspect fresh UI state).
async fn capture_ax_singleflight_outcome(
    state: &Arc<UiServerState>,
    drv: Arc<dyn IosDriver>,
    dev_id: String,
) -> Arc<AxCaptureOutcome> {
    let mut rx = {
        let mut inflight = state.ax_inflight.lock().await;
        if let Some((_, existing_rx)) = inflight.get(&dev_id) {
            existing_rx.clone()
        } else {
            let gen_id = AX_INFLIGHT_SEQ.fetch_add(1, Ordering::Relaxed);
            let (tx, rx) = watch::channel(None);
            inflight.insert(dev_id.clone(), (gen_id, rx.clone()));
            drop(inflight);

            let st_bg = Arc::clone(state);
            let drv_bg = Arc::clone(&drv);
            let dev_bg = dev_id.clone();
            tokio::spawn(async move {
                let outcome = Arc::new(capture_ax_once(&st_bg, drv_bg, dev_bg.clone()).await);
                {
                    let mut map = st_bg.ax_inflight.lock().await;
                    if map.get(&dev_bg).is_some_and(|(id, _)| *id == gen_id) {
                        map.remove(&dev_bg);
                    }
                }
                let _ = tx.send(Some(outcome));
            });
            rx
        }
    };

    if let Ok(guard) = rx.wait_for(|v| v.is_some()).await
        && let Some(outcome) = guard.as_ref()
    {
        return Arc::clone(outcome);
    }

    Arc::new(capture_ax_once(state, drv, dev_id).await)
}

async fn capture_ax_singleflight(
    state: &Arc<UiServerState>,
    req: &ParsedHttpRequest,
    drv: Arc<dyn IosDriver>,
    dev_id: String,
) -> Vec<u8> {
    let outcome = capture_ax_singleflight_outcome(state, drv, dev_id).await;
    render_ax_outcome(req, &outcome)
}

/// Capture one frame from `drv`, downscale to `max_width`, and encode as JPEG.
/// Returns `Err((fatal, err))` where `fatal == true` signals a non-retryable lock/parked/support error.
async fn capture_jpeg_frame(
    drv: &Arc<dyn IosDriver>,
    max_width: u32,
    quality: u8,
) -> std::result::Result<Vec<u8>, (bool, IosmuxError)> {
    let encode_err = |msg: String| {
        (
            false,
            IosmuxError::CommandFailed {
                cmd: format!("{}:mjpeg_encode", drv.id()),
                stderr: msg,
            },
        )
    };
    match drv.screenshot_jpeg(max_width, quality).await {
        Ok(Some(bytes)) => return Ok(bytes),
        Ok(None) => {}
        Err(e) => {
            let fatal = matches!(
                e,
                IosmuxError::PhaseViolation { .. } | IosmuxError::Unsupported { .. }
            );
            return Err((fatal, e));
        }
    }
    match drv.screenshot_rgb().await {
        Ok(Some(frame)) => {
            let encoded = tokio::task::spawn_blocking(move || {
                let (dw, dh, scaled) =
                    downscale_rgb(frame.width, frame.height, &frame.rgb, max_width);
                let mut buf = Cursor::new(Vec::new());
                JpegEncoder::new_with_quality(&mut buf, quality)
                    .write_image(&scaled, dw, dh, ExtendedColorType::Rgb8)
                    .map(|()| buf.into_inner())
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| encode_err(e.to_string()))?
            .map_err(encode_err)?;
            Ok(encoded)
        }
        Ok(None) => {
            let tmp_png = std::env::temp_dir().join(format!(
                "iosmux-ui-mjpeg-{}-{}.png",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos()
            ));
            if let Err(e) = drv.screenshot(&tmp_png).await {
                let _ = tokio::fs::remove_file(&tmp_png).await;
                let fatal = matches!(
                    e,
                    IosmuxError::PhaseViolation { .. } | IosmuxError::Unsupported { .. }
                );
                return Err((fatal, e));
            }
            let p = tmp_png.clone();
            tokio::task::spawn_blocking(move || {
                let raw = std::fs::read(&p).map_err(|e| e.to_string());
                let _ = std::fs::remove_file(&p);
                let img = image::load_from_memory(&raw?)
                    .map_err(|e| e.to_string())?
                    .to_rgb8();
                let (w, h) = img.dimensions();
                let (dw, dh, scaled) = downscale_rgb(w, h, img.as_raw(), max_width);
                let mut buf = Cursor::new(Vec::new());
                JpegEncoder::new_with_quality(&mut buf, quality)
                    .write_image(&scaled, dw, dh, ExtendedColorType::Rgb8)
                    .map(|()| buf.into_inner())
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| encode_err(e.to_string()))?
            .map_err(encode_err)
        }
        Err(e) => {
            let fatal = matches!(
                e,
                IosmuxError::PhaseViolation { .. } | IosmuxError::Unsupported { .. }
            );
            Err((fatal, e))
        }
    }
}

async fn write_mjpeg_frame_with_timeout(
    stream: &mut TcpStream,
    jpeg: &[u8],
    timeout: Duration,
) -> bool {
    let part_head = format!(
        "--iosmuxframe\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\n\r\n",
        jpeg.len()
    );
    let write_fut = async {
        stream.write_all(part_head.as_bytes()).await?;
        stream.write_all(jpeg).await?;
        stream.write_all(b"\r\n").await?;
        stream.flush().await
    };
    matches!(tokio::time::timeout(timeout, write_fut).await, Ok(Ok(())))
}

async fn write_mjpeg_frame(stream: &mut TcpStream, jpeg: &[u8]) -> bool {
    write_mjpeg_frame_with_timeout(stream, jpeg, MJPEG_FRAME_WRITE_TIMEOUT).await
}

/// Subscribe to (or start) the shared per-`(device_id, max_width, quality, fps)` MJPEG producer
/// so N concurrent viewers of the same device share ONE capture + JPEG encode loop instead of
/// running N duplicate captures.
async fn subscribe_mjpeg_broadcaster(
    state: &Arc<UiServerState>,
    drv: Arc<dyn IosDriver>,
    key: MjpegBroadcasterKey,
) -> watch::Receiver<Option<MjpegBroadcastMsg>> {
    let mut broadcasters = state.mjpeg_broadcasters.lock().await;
    if let Some(existing) = broadcasters.get(&key) {
        let reusable = !existing.tx.is_closed()
            && !matches!(
                existing.tx.borrow().as_ref(),
                Some(MjpegBroadcastMsg::Closed | MjpegBroadcastMsg::PreflightError(_))
            );
        if reusable {
            return existing.tx.subscribe();
        }
    }

    let id = MJPEG_BROADCASTER_SEQ.fetch_add(1, Ordering::Relaxed);
    let (tx, rx) = watch::channel::<Option<MjpegBroadcastMsg>>(None);
    let tx = Arc::new(tx);
    broadcasters.insert(
        key.clone(),
        MjpegBroadcasterEntry {
            id,
            tx: Arc::clone(&tx),
        },
    );
    drop(broadcasters);

    let producer_state = Arc::clone(state);
    let producer_key = key.clone();
    tokio::spawn(async move {
        let cleanup_entry = |map: &mut HashMap<MjpegBroadcasterKey, MjpegBroadcasterEntry>| {
            if map.get(&producer_key).is_some_and(|e| e.id == id) {
                map.remove(&producer_key);
            }
        };

        let first_tick = Instant::now();
        match capture_jpeg_frame(&drv, producer_key.max_width, producer_key.quality).await {
            Ok(first_jpeg) => {
                let _ = tx.send(Some(MjpegBroadcastMsg::Frame {
                    seq: 1,
                    jpeg: Arc::new(first_jpeg),
                }));
            }
            Err((_, err)) => {
                let resp = Arc::new(driver_error_response(&err));
                let mut map = producer_state.mjpeg_broadcasters.lock().await;
                cleanup_entry(&mut map);
                let _ = tx.send(Some(MjpegBroadcastMsg::PreflightError(resp)));
                return;
            }
        }

        let frame_interval = Duration::from_millis(1000 / u64::from(producer_key.fps));
        let mut seq = 1u64;
        let mut consecutive_errors = 0usize;

        let first_remaining = frame_interval.saturating_sub(first_tick.elapsed());
        if !first_remaining.is_zero() {
            tokio::select! {
                biased;
                _ = tx.closed() => {}
                _ = tokio::time::sleep(first_remaining) => {}
            }
        }

        loop {
            // Race-free idle check under the broadcasters mutex before issuing the next capture.
            {
                let mut map = producer_state.mjpeg_broadcasters.lock().await;
                if tx.receiver_count() == 0 {
                    cleanup_entry(&mut map);
                    let _ = tx.send(Some(MjpegBroadcastMsg::Closed));
                    break;
                }
            }

            let tick_start = Instant::now();
            match capture_jpeg_frame(&drv, producer_key.max_width, producer_key.quality).await {
                Ok(jpeg) => {
                    consecutive_errors = 0;
                    seq = seq.wrapping_add(1);
                    let _ = tx.send(Some(MjpegBroadcastMsg::Frame {
                        seq,
                        jpeg: Arc::new(jpeg),
                    }));
                }
                Err((fatal, _)) => {
                    consecutive_errors += 1;
                    if fatal || consecutive_errors >= MJPEG_MAX_CONSECUTIVE_ERRORS {
                        let mut map = producer_state.mjpeg_broadcasters.lock().await;
                        cleanup_entry(&mut map);
                        let _ = tx.send(Some(MjpegBroadcastMsg::Closed));
                        break;
                    }
                }
            }

            let remaining = frame_interval.saturating_sub(tick_start.elapsed());
            if !remaining.is_zero() {
                tokio::select! {
                    biased;
                    _ = tx.closed() => {}
                    _ = tokio::time::sleep(remaining) => {}
                }
            }
        }
    });

    rx
}

/// Extract `<device_id>` when `req` targets `GET /api/devices/:id/stream.mjpeg`.
fn match_mjpeg_stream_route(req: &ParsedHttpRequest) -> Option<String> {
    if req.method != "GET" {
        return None;
    }
    let rest = req.path.strip_prefix("/api/devices/")?;
    let (raw_dev_id, action) = rest.split_once('/')?;
    if action == "stream.mjpeg" && !raw_dev_id.is_empty() {
        Some(percent_decode(raw_dev_id))
    } else {
        None
    }
}

/// Stream `multipart/x-mixed-replace; boundary=iosmuxframe` JPEG frames until client disconnect
/// or `MJPEG_MAX_CONSECUTIVE_ERRORS` consecutive capture failures.
async fn handle_mjpeg_stream(
    state: Arc<UiServerState>,
    req: &ParsedHttpRequest,
    dev_id: &str,
    stream: &mut TcpStream,
) -> u16 {
    if let Some(err_resp) = check_request_security(&state, req) {
        let status = extract_http_status(&err_resp);
        let _ = tokio::time::timeout(MJPEG_FRAME_WRITE_TIMEOUT, stream.write_all(&err_resp)).await;
        return status;
    }
    let Some(drv) = state.drivers.iter().find(|d| d.id() == dev_id).cloned() else {
        let resp = json_response(
            404,
            "Not Found",
            &json!({"error": format!("device `{dev_id}` not found")}),
        );
        let _ = tokio::time::timeout(MJPEG_FRAME_WRITE_TIMEOUT, stream.write_all(&resp)).await;
        return 404;
    };
    if let Some(resp) = cached_parked_conflict_response(&state, dev_id).await {
        let _ = tokio::time::timeout(MJPEG_FRAME_WRITE_TIMEOUT, stream.write_all(&resp)).await;
        return 409;
    }
    let Ok(_stream_permit) = Arc::clone(&state.mjpeg_stream_slots).try_acquire_owned() else {
        let resp = json_response(
            503,
            "Service Unavailable",
            &json!({"error": format!("too many concurrent MJPEG streams (limit {MAX_CONCURRENT_MJPEG_STREAMS})")}),
        );
        let _ = tokio::time::timeout(MJPEG_FRAME_WRITE_TIMEOUT, stream.write_all(&resp)).await;
        return 503;
    };

    let params = parse_mjpeg_stream_params(&req.query);
    let key = MjpegBroadcasterKey {
        device_id: dev_id.to_string(),
        max_width: params.max_width,
        quality: params.quality,
        fps: params.fps,
    };

    let mut rx = subscribe_mjpeg_broadcaster(&state, drv, key).await;

    // Preflight the first frame before committing `200 OK` multipart headers so parked,
    // locked, unsupported, or timed-out devices return a proper 409/501/504/502 JSON error
    // instead of an empty 200 OK stream.
    let (mut last_seq, first_jpeg) = loop {
        let current = rx.borrow_and_update().clone();
        match current {
            Some(MjpegBroadcastMsg::Frame { seq, jpeg }) => break (seq, jpeg),
            Some(MjpegBroadcastMsg::PreflightError(resp)) => {
                let status = extract_http_status(&resp);
                let _ =
                    tokio::time::timeout(MJPEG_FRAME_WRITE_TIMEOUT, stream.write_all(&resp)).await;
                return status;
            }
            Some(MjpegBroadcastMsg::Closed) => {
                let resp = json_response(
                    502,
                    "Bad Gateway",
                    &json!({"error": "MJPEG stream closed before delivering first frame"}),
                );
                let _ =
                    tokio::time::timeout(MJPEG_FRAME_WRITE_TIMEOUT, stream.write_all(&resp)).await;
                return 502;
            }
            None => {
                if rx.changed().await.is_err() {
                    let resp = json_response(
                        502,
                        "Bad Gateway",
                        &json!({"error": "MJPEG broadcaster exited unexpectedly"}),
                    );
                    let _ =
                        tokio::time::timeout(MJPEG_FRAME_WRITE_TIMEOUT, stream.write_all(&resp))
                            .await;
                    return 502;
                }
            }
        }
    };

    let headers = concat!(
        "HTTP/1.1 200 OK\r\n",
        "Content-Type: multipart/x-mixed-replace; boundary=iosmuxframe\r\n",
        "Cache-Control: no-store, no-cache, must-revalidate\r\n",
        "Pragma: no-cache\r\n",
        "X-Content-Type-Options: nosniff\r\n",
        "Connection: close\r\n",
        "\r\n"
    );
    let hdr_ok = matches!(
        tokio::time::timeout(
            MJPEG_FRAME_WRITE_TIMEOUT,
            stream.write_all(headers.as_bytes())
        )
        .await,
        Ok(Ok(()))
    );
    if !hdr_ok || !write_mjpeg_frame(stream, &first_jpeg).await {
        return 200;
    }

    let mut drain_buf = [0u8; 64];
    loop {
        tokio::select! {
            read_res = stream.read(&mut drain_buf) => {
                // GET MJPEG is strictly server-push: EOF, socket error, or any unexpected client
                // payload closes the viewer stream immediately so clients cannot starve frame sends.
                let _ = read_res;
                break;
            }
            changed = rx.changed() => {
                if changed.is_err() {
                    break;
                }
                let next_msg = rx.borrow_and_update().clone();
                match next_msg {
                    Some(MjpegBroadcastMsg::Frame { seq, jpeg }) if seq != last_seq => {
                        last_seq = seq;
                        if !write_mjpeg_frame(stream, &jpeg).await {
                            break;
                        }
                    }
                    Some(MjpegBroadcastMsg::Closed | MjpegBroadcastMsg::PreflightError(_)) => {
                        break;
                    }
                    _ => {}
                }
            }
        }
    }

    200
}

async fn serve_connection(state: Arc<UiServerState>, mut stream: TcpStream) {
    let started = Instant::now();
    match read_full_http_request(&mut stream).await {
        Ok(req) => {
            let method = req.method.clone();
            let path = req.path.clone();
            if let Some(dev_id) = match_mjpeg_stream_route(&req) {
                let status = handle_mjpeg_stream(state, &req, &dev_id, &mut stream).await;
                if status >= 500 {
                    eprintln!(
                        "[iosmux-ui] {method} {path} -> {status} ({}ms)",
                        started.elapsed().as_millis()
                    );
                }
            } else {
                let resp = handle_request(state, req).await;
                let status = extract_http_status(&resp);
                let elapsed = started.elapsed();
                if status >= 500 || elapsed >= SLOW_REQUEST_LOG_THRESHOLD {
                    eprintln!(
                        "[iosmux-ui] {method} {path} -> {status} ({}ms)",
                        elapsed.as_millis()
                    );
                }
                let _ = stream.write_all(&resp).await;
            }
        }
        Err(Some((status, reason, msg))) => {
            eprintln!(
                "[iosmux-ui] request error -> {status} ({msg}, {}ms)",
                started.elapsed().as_millis()
            );
            let resp = json_response(status, reason, &json!({"error": msg}));
            let _ = stream.write_all(&resp).await;
        }
        Err(None) => {}
    }
    let _ = stream.shutdown().await;
}

/// Start the embedded HTTP/1.1 Mission Control server until Ctrl-C.
pub async fn serve_mission_control_ui(
    bind: &str,
    port: u16,
    config: IosmuxConfig,
    drivers: Vec<Arc<dyn IosDriver>>,
    opts: UiServerOptions,
) -> Result<()> {
    let loopback_bind = is_loopback_host(bind);
    if !loopback_bind && opts.bearer_token.is_none() && !opts.allow_insecure_remote {
        bail!(
            "refusing to bind Mission Control UI on non-loopback address `{bind}` without authentication; pass `--bearer-token-env <ENV>` or `--allow-insecure-remote`"
        );
    }
    let listener = TcpListener::bind((bind, port)).await?;
    let local_addr = listener.local_addr()?;
    let phase_manager = HostPhaseManager::from_config(&config);
    let state = Arc::new(UiServerState {
        config,
        drivers,
        phase_manager,
        loopback_bind,
        bearer_token: opts.bearer_token,
        allowed_hosts: normalize_allowed_hosts(&opts.allowed_hosts),
        ecosystem_cache: Mutex::new(None),
        ecosystem_refresh_lock: Mutex::new(()),
        ecosystem_refresh_pending: AtomicBool::new(false),
        health_cache: Mutex::new(None),
        health_transient_failures: Mutex::new(HashMap::new()),
        health_refresh_lock: Mutex::new(()),
        point_dims_cache: Mutex::new(HashMap::new()),
        point_dims_warmup_attempts: Mutex::new(HashMap::new()),
        screen_inflight: Mutex::new(HashMap::new()),
        ax_inflight: Mutex::new(HashMap::new()),
        mjpeg_stream_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_MJPEG_STREAMS)),
        mjpeg_broadcasters: Mutex::new(HashMap::new()),
    });
    let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));

    // Pre-warm health and ecosystem caches in the background so the first `/api/overview`
    // request after service start does not pay full cold probe latency.
    {
        let warmup = Arc::clone(&state);
        tokio::spawn(async move {
            let started = Instant::now();
            let _ = get_overview_health_and_ecosystem(&warmup, false, true).await;
            eprintln!(
                "[iosmux-ui] initial cache warmup complete ({}ms)",
                started.elapsed().as_millis()
            );
        });
    }

    eprintln!(
        "iosmux Mission Control UI listening on http://{local_addr}/  (Press Ctrl-C to stop)"
    );

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                eprintln!("\niosmux ui stopped.");
                break;
            }
            accepted = listener.accept() => {
                let (mut stream, _peer) = match accepted {
                    Ok(pair) => pair,
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                    eprintln!("[iosmux-ui] rejected connection -> 503 (concurrent limit {MAX_CONCURRENT_CONNS})");
                    let resp = json_response(503, "Service Unavailable", &json!({"error": "too many concurrent UI connections"}));
                    let _ = stream.write_all(&resp).await;
                    let _ = stream.shutdown().await;
                    continue;
                };
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    let _permit = permit;
                    serve_connection(st, stream).await;
                });
            }
        }
    }
    Ok(())
}

/// Self-contained single-file React/TypeScript Mission Control bundle built from `web/`.
const INDEX_HTML: &str = include_str!("../assets/index.html");

static INDEX_HTML_ETAG: LazyLock<String> = LazyLock::new(|| {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in INDEX_HTML.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("W/\"iosmux-ui-{hash:016x}-{}\"", INDEX_HTML.len())
});

static INDEX_HTML_GZIP: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let mut enc = GzEncoder::new(
        Vec::with_capacity(INDEX_HTML.len() / 3),
        Compression::default(),
    );
    let _ = enc.write_all(INDEX_HTML.as_bytes());
    enc.finish().unwrap_or_default()
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_get_and_post_http_requests_accurately() {
        let get_raw =
            b"GET /api/overview?refresh=1&ecosystem=0 HTTP/1.1\r\nHost: 127.0.0.1:7777\r\n\r\n";
        let req = parse_http_request(get_raw).unwrap();
        assert_eq!(req.method, "GET");
        assert_eq!(req.path, "/api/overview");
        assert_eq!(req.query.get("refresh").map(String::as_str), Some("1"));
        assert_eq!(req.query.get("ecosystem").map(String::as_str), Some("0"));

        let post_raw = b"POST /api/leases/release HTTP/1.1\r\nContent-Length: 23\r\n\r\n{\"device_id\":\"sim-123\"}";
        let req2 = parse_http_request(post_raw).unwrap();
        assert_eq!(req2.method, "POST");
        assert_eq!(req2.path, "/api/leases/release");
        assert_eq!(req2.body, br#"{"device_id":"sim-123"}"#);
    }

    #[test]
    fn builds_valid_http_response_with_content_length() {
        let resp = build_http_response(200, "OK", "text/plain", b"hello");
        let text = String::from_utf8(resp).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(text.contains("Content-Length: 5\r\n"));
        assert!(text.ends_with("\r\n\r\nhello"));
    }

    #[tokio::test]
    async fn host_locks_json_surfaces_phase_slots_upload_coldboot_and_holders() {
        let dir = std::env::temp_dir().join(format!("iosmux-ui-locks-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let mut cfg = IosmuxConfig::default();
        let host_cfg = HostConfig {
            transport: HostTransport::Local,
            max_concurrent_sims: 3,
            enforce_two_phase: true,
            ..Default::default()
        };
        cfg.hosts.insert("macbox".into(), host_cfg.clone());

        let mgr = HostPhaseManager::with_lock_dir(&dir);
        mgr.configure_host("macbox", &host_cfg);

        let crawl = mgr
            .guard_for("macbox")
            .acquire_crawl_for_op("xctest", Duration::from_secs(5))
            .await
            .unwrap();
        let upload = mgr
            .guard_for("macbox")
            .acquire_upload_for_op("altool-upload", Duration::from_secs(5))
            .await
            .unwrap();

        let rows = build_host_locks_json(&cfg, &mgr);
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row["host"], "macbox");
        assert_eq!(row["phase_state"], "phase_b_crawl");
        assert_eq!(row["lock_state"], "phase_b_crawl");
        assert_eq!(row["upload_state"], "uploading");
        assert_eq!(row["cold_boot_state"], "idle");
        assert_eq!(row["max_concurrent_sims"], 3);
        assert_eq!(row["active_crawl_slots"], json!([0]));
        let holders = row["holders"].as_array().unwrap();
        assert!(
            holders
                .iter()
                .any(|h| h["op"] == "xctest" && h["slot"] == 0)
        );
        assert!(
            holders
                .iter()
                .any(|h| h["op"] == "altool-upload" && h["phase"] == "upload")
        );

        let _ = upload.release().await;
        let _ = crawl.release().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_cross_origin_csrf_and_dns_rebinding_host() {
        let cfg = IosmuxConfig::default();
        let state = UiServerState {
            phase_manager: HostPhaseManager::from_config(&cfg),
            config: cfg,
            drivers: vec![],
            loopback_bind: true,
            bearer_token: None,
            allowed_hosts: vec![],
            ecosystem_cache: Mutex::new(None),
            ecosystem_refresh_lock: Mutex::new(()),
            ecosystem_refresh_pending: AtomicBool::new(false),
            health_cache: Mutex::new(None),
            health_transient_failures: Mutex::new(HashMap::new()),
            health_refresh_lock: Mutex::new(()),
            point_dims_cache: Mutex::new(HashMap::new()),
            point_dims_warmup_attempts: Mutex::new(HashMap::new()),
            screen_inflight: Mutex::new(HashMap::new()),
            ax_inflight: Mutex::new(HashMap::new()),
            mjpeg_stream_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_MJPEG_STREAMS)),
            mjpeg_broadcasters: Mutex::new(HashMap::new()),
        };

        let evil_origin = parse_http_request(
            b"POST /api/leases/release HTTP/1.1\r\nHost: 127.0.0.1:7777\r\nOrigin: https://evil.example\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
        )
        .unwrap();
        let resp =
            String::from_utf8(check_request_security(&state, &evil_origin).unwrap()).unwrap();
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"));

        let dns_rebind =
            parse_http_request(b"GET /api/overview HTTP/1.1\r\nHost: attacker.evil:7777\r\n\r\n")
                .unwrap();
        let resp2 =
            String::from_utf8(check_request_security(&state, &dns_rebind).unwrap()).unwrap();
        assert!(resp2.starts_with("HTTP/1.1 403 Forbidden"));

        let text_plain_csrf = parse_http_request(
            b"POST /api/devices/x86sim-local/tap HTTP/1.1\r\nHost: 127.0.0.1:7777\r\nContent-Type: text/plain\r\nContent-Length: 14\r\n\r\n{\"x\":10,\"y\":5}",
        )
        .unwrap();
        let resp3 =
            String::from_utf8(check_request_security(&state, &text_plain_csrf).unwrap()).unwrap();
        assert!(resp3.starts_with("HTTP/1.1 415 Unsupported Media Type"));

        let ok_req = parse_http_request(
            b"POST /api/leases/release HTTP/1.1\r\nHost: 127.0.0.1:7777\r\nOrigin: http://127.0.0.1:7777\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
        )
        .unwrap();
        assert!(check_request_security(&state, &ok_req).is_none());
    }

    #[tokio::test]
    async fn allows_reverse_proxy_allowlisted_host_origin_and_healthz() {
        let cfg = IosmuxConfig::default();
        let state = Arc::new(UiServerState {
            phase_manager: HostPhaseManager::from_config(&cfg),
            config: cfg,
            drivers: vec![],
            loopback_bind: true,
            bearer_token: None,
            allowed_hosts: normalize_allowed_hosts(&[
                "https://iosmux.minpeter.internal:443/".into(),
                "http://localhost:5173".into(),
            ]),
            ecosystem_cache: Mutex::new(None),
            ecosystem_refresh_lock: Mutex::new(()),
            ecosystem_refresh_pending: AtomicBool::new(false),
            health_cache: Mutex::new(None),
            health_transient_failures: Mutex::new(HashMap::new()),
            health_refresh_lock: Mutex::new(()),
            point_dims_cache: Mutex::new(HashMap::new()),
            point_dims_warmup_attempts: Mutex::new(HashMap::new()),
            screen_inflight: Mutex::new(HashMap::new()),
            ax_inflight: Mutex::new(HashMap::new()),
            mjpeg_stream_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_MJPEG_STREAMS)),
            mjpeg_broadcasters: Mutex::new(HashMap::new()),
        });

        let proxied_get =
            parse_http_request(b"GET /healthz HTTP/1.1\r\nHost: iosmux.minpeter.internal\r\n\r\n")
                .unwrap();
        let resp =
            String::from_utf8(handle_request(Arc::clone(&state), proxied_get).await).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(resp.contains(r#""status":"ok""#));

        let proxied_post = parse_http_request(
            b"POST /api/leases/release HTTP/1.1\r\nHost: iosmux.minpeter.internal\r\nOrigin: https://iosmux.minpeter.internal\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
        )
        .unwrap();
        assert!(check_request_security(&state, &proxied_post).is_none());

        let cross_origin_post = parse_http_request(
            b"POST /api/leases/release HTTP/1.1\r\nHost: iosmux.minpeter.internal\r\nOrigin: https://evil.example\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
        )
        .unwrap();
        let resp_err =
            String::from_utf8(check_request_security(&state, &cross_origin_post).unwrap()).unwrap();
        assert!(resp_err.starts_with("HTTP/1.1 403 Forbidden"));

        let dev_origin_post = parse_http_request(
            b"POST /api/leases/release HTTP/1.1\r\nHost: 127.0.0.1:7777\r\nOrigin: http://localhost:5173\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
        )
        .unwrap();
        assert!(check_request_security(&state, &dev_origin_post).is_none());

        let other_dev_origin_post = parse_http_request(
            b"POST /api/leases/release HTTP/1.1\r\nHost: 127.0.0.1:7777\r\nOrigin: http://localhost:3000\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
        )
        .unwrap();
        let resp_dev_err =
            String::from_utf8(check_request_security(&state, &other_dev_origin_post).unwrap())
                .unwrap();
        assert!(resp_dev_err.starts_with("HTTP/1.1 403 Forbidden"));
    }

    #[test]
    fn percent_decodes_paths_and_loopback_hosts() {
        assert_eq!(percent_decode("sim%20iphone%3A1"), "sim iphone:1");
        assert!(is_loopback_host("127.0.0.1:7777"));
        assert!(is_loopback_host("127.0.0.2:7777"));
        assert!(is_loopback_host("[::1]:7777"));
        assert!(is_loopback_host("localhost:7777"));
        assert!(!is_loopback_host("0.0.0.0:7777"));
        assert!(!is_loopback_host("evil.example:7777"));
    }

    #[tokio::test]
    async fn refuses_unauthenticated_non_loopback_bind_by_default() {
        let err = serve_mission_control_ui(
            "0.0.0.0",
            0,
            IosmuxConfig::default(),
            vec![],
            UiServerOptions::default(),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("non-loopback"));
    }

    #[test]
    fn extract_http_status_parses_standard_and_edge_responses() {
        assert_eq!(
            extract_http_status(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
            200
        );
        assert_eq!(
            extract_http_status(b"HTTP/1.1 502 Bad Gateway\r\n\r\n"),
            502
        );
        assert_eq!(extract_http_status(b"malformed"), 0);
    }

    #[tokio::test]
    async fn health_reports_coalesce_concurrent_probes_and_serve_stale_while_revalidating() {
        use std::future::Future;
        use std::path::Path;
        use std::pin::Pin;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use iosmux_core::{
            AppArtifact, Appearance, AxSnapshot, DriverCapabilities, FrameMeta, HealthStatus,
            IosmuxError, Result as CoreResult, ScrollDir,
        };

        type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

        struct CountingHealthDriver {
            calls: Arc<AtomicUsize>,
        }

        impl IosDriver for CountingHealthDriver {
            fn id(&self) -> &str {
                "mock-1"
            }
            fn kind(&self) -> DeviceKind {
                DeviceKind::X86Sim
            }
            fn capabilities(&self) -> DriverCapabilities {
                DriverCapabilities::default()
            }
            fn health_check<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, CoreResult<HealthReport>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    let mut rep = HealthReport::unavailable(
                        "mock-1",
                        DeviceKind::X86Sim,
                        format!("probe #{n}"),
                    );
                    rep.status = HealthStatus::Ready;
                    Ok(rep)
                })
            }
            fn prepare<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, CoreResult<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn install<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 AppArtifact,
            ) -> BoxFuture<'async_trait, CoreResult<String>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async {
                    Err(IosmuxError::Unsupported {
                        driver: "mock-1".into(),
                        op: "install".into(),
                    })
                })
            }
            fn open<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 str,
            ) -> BoxFuture<'async_trait, CoreResult<()>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn terminate<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 str,
            ) -> BoxFuture<'async_trait, CoreResult<()>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn snapshot_ax<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, CoreResult<AxSnapshot>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async {
                    Err(IosmuxError::Unsupported {
                        driver: "mock-1".into(),
                        op: "snapshot_ax".into(),
                    })
                })
            }
            fn screenshot<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 Path,
            ) -> BoxFuture<'async_trait, CoreResult<FrameMeta>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async {
                    Err(IosmuxError::Unsupported {
                        driver: "mock-1".into(),
                        op: "screenshot".into(),
                    })
                })
            }
            fn tap<'life0, 'async_trait>(
                &'life0 self,
                _: f32,
                _: f32,
            ) -> BoxFuture<'async_trait, CoreResult<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn scroll<'life0, 'async_trait>(
                &'life0 self,
                _: ScrollDir,
                _: f32,
            ) -> BoxFuture<'async_trait, CoreResult<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn set_appearance<'life0, 'async_trait>(
                &'life0 self,
                _: Appearance,
            ) -> BoxFuture<'async_trait, CoreResult<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn park<'life0, 'async_trait>(&'life0 self) -> BoxFuture<'async_trait, CoreResult<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
        }

        let calls = Arc::new(AtomicUsize::new(0));
        let cfg = IosmuxConfig::default();
        let state = Arc::new(UiServerState {
            phase_manager: HostPhaseManager::from_config(&cfg),
            config: cfg,
            drivers: vec![Arc::new(CountingHealthDriver {
                calls: Arc::clone(&calls),
            })],
            loopback_bind: true,
            bearer_token: None,
            allowed_hosts: vec![],
            ecosystem_cache: Mutex::new(None),
            ecosystem_refresh_lock: Mutex::new(()),
            ecosystem_refresh_pending: AtomicBool::new(false),
            health_cache: Mutex::new(None),
            health_transient_failures: Mutex::new(HashMap::new()),
            health_refresh_lock: Mutex::new(()),
            point_dims_cache: Mutex::new(HashMap::new()),
            point_dims_warmup_attempts: Mutex::new(HashMap::new()),
            screen_inflight: Mutex::new(HashMap::new()),
            ax_inflight: Mutex::new(HashMap::new()),
            mjpeg_stream_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_MJPEG_STREAMS)),
            mjpeg_broadcasters: Mutex::new(HashMap::new()),
        });

        // 1. Concurrent cold requests must coalesce into a single probe.
        let (r1, r2, r3) = tokio::join!(
            get_health_reports(&state, false),
            get_health_reports(&state, false),
            get_health_reports(&state, false),
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(r1[0].summary, "probe #1");
        assert_eq!(r2[0].summary, "probe #1");
        assert_eq!(r3[0].summary, "probe #1");

        // 2. Stale-while-revalidate: backdate cache timestamp into stale window (20s ago).
        {
            let mut guard = state.health_cache.lock().await;
            let (_, reports) = guard.take().unwrap();
            *guard = Some((Instant::now() - Duration::from_secs(20), reports));
        }
        let swr_started = Instant::now();
        let stale_resp = get_health_reports(&state, false).await;
        assert!(
            swr_started.elapsed() < Duration::from_millis(40),
            "stale-while-revalidate should return cached snapshot without blocking on probe"
        );
        assert_eq!(stale_resp[0].summary, "probe #1");

        // Wait for background refresh to finish updating the cache (bounded poll so heavy host
        // CPU load never races between `calls` increment and `health_cache` writeback).
        let deadline = Instant::now() + Duration::from_secs(2);
        let refreshed = loop {
            let cur = get_health_reports(&state, false).await;
            if cur[0].summary == "probe #2" || Instant::now() >= deadline {
                break cur;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(refreshed[0].summary, "probe #2");

        // 3. Explicit force=true bypasses fresh cache and probes synchronously.
        let forced = get_health_reports(&state, true).await;
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(forced[0].summary, "probe #3");

        // 4. Ecosystem cache uses long SWR window (300s fresh / 3600s stale) so a 15-minute
        //    idle gap serves the stale snapshot immediately and refreshes in the background
        //    after health probes complete rather than contending synchronously.
        let seeded_eco = EcosystemReport {
            total: 1,
            installed_count: 1,
            available_anywhere_count: 1,
            probed_hosts: vec!["local".into(), "seeded".into()],
            tools: vec![],
        };
        {
            let mut eco_guard = state.ecosystem_cache.lock().await;
            *eco_guard = Some((Instant::now() - Duration::from_secs(900), seeded_eco));
        }
        let swr_eco_started = Instant::now();
        let (_, eco_opt) = get_overview_health_and_ecosystem(&state, false, true).await;
        assert!(
            swr_eco_started.elapsed() < Duration::from_millis(200),
            "15-minute stale ecosystem snapshot must be served via SWR without blocking overview"
        );
        let eco = eco_opt.expect("ecosystem report should be included");
        assert!(
            eco.probed_hosts.iter().any(|h| h == "seeded"),
            "expected seeded stale ecosystem snapshot immediately, got: {:?}",
            eco.probed_hosts
        );
        let eco_deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let refreshed_hosts = {
                let guard = state.ecosystem_cache.lock().await;
                guard.as_ref().map(|(_, r)| r.probed_hosts.clone())
            };
            if refreshed_hosts
                .as_ref()
                .is_some_and(|hosts| !hosts.iter().any(|h| h == "seeded"))
                || Instant::now() >= eco_deadline
            {
                assert!(
                    refreshed_hosts
                        .as_ref()
                        .is_some_and(|hosts| hosts.iter().any(|h| h == "local")
                            && !hosts.iter().any(|h| h == "seeded")),
                    "background SWR refresh should replace seeded ecosystem cache, got: {refreshed_hosts:?}"
                );
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[test]
    fn parses_and_clamps_mjpeg_stream_params() {
        let defaults = parse_mjpeg_stream_params(&HashMap::new());
        assert_eq!(defaults.fps, 6);
        assert_eq!(defaults.quality, 72);
        assert_eq!(defaults.max_width, 720);

        let low = HashMap::from([
            ("fps".into(), "0".into()),
            ("quality".into(), "5".into()),
            ("max_width".into(), "80".into()),
        ]);
        let clamped_low = parse_mjpeg_stream_params(&low);
        assert_eq!(clamped_low.fps, 1);
        assert_eq!(clamped_low.quality, 30);
        assert_eq!(clamped_low.max_width, 240);

        let high = HashMap::from([
            ("fps".into(), "120".into()),
            ("quality".into(), "100".into()),
            ("max_width".into(), "4096".into()),
        ]);
        let clamped_high = parse_mjpeg_stream_params(&high);
        assert_eq!(clamped_high.fps, 15);
        assert_eq!(clamped_high.quality, 90);
        assert_eq!(clamped_high.max_width, 1440);
    }

    #[test]
    fn serve_sim_guard_blocks_macbox_x86_and_non_sim_drivers() {
        let mut cfg = IosmuxConfig::default();
        cfg.hosts.insert(
            "macbox".into(),
            HostConfig {
                transport: HostTransport::Ssh,
                ssh_target: Some("macbox".into()),
                provider: iosmux_core::HostProviderKind::Macbox,
                ..Default::default()
            },
        );
        cfg.hosts.insert(
            "m4mini".into(),
            HostConfig {
                transport: HostTransport::Ssh,
                ssh_target: Some("m4mini".into()),
                provider: iosmux_core::HostProviderKind::Tart,
                ..Default::default()
            },
        );

        let macbox_sim: iosmux_core::DeviceConfig = serde_json::from_value(json!({
            "id": "sim-macbox",
            "driver": "sim",
            "kind": "iphone_sim",
            "host": "macbox",
        }))
        .unwrap();
        assert!(!is_serve_sim_supported(&macbox_sim, &cfg));

        let arm64_sim: iosmux_core::DeviceConfig = serde_json::from_value(json!({
            "id": "sim-m4",
            "driver": "sim",
            "kind": "iphone_sim",
            "host": "m4mini",
        }))
        .unwrap();
        assert!(is_serve_sim_supported(&arm64_sim, &cfg));

        let x86_dev: iosmux_core::DeviceConfig = serde_json::from_value(json!({
            "id": "x86sim-1",
            "driver": "x86sim",
            "kind": "x86sim",
        }))
        .unwrap();
        assert!(!is_serve_sim_supported(&x86_dev, &cfg));
    }

    #[tokio::test]
    async fn mjpeg_stream_endpoint_streams_valid_jpegs_enforces_security_and_caps_concurrency() {
        use std::future::Future;
        use std::path::Path;
        use std::pin::Pin;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use iosmux_core::{
            AppArtifact, Appearance, AxSnapshot, DriverCapabilities, FrameMeta, HealthStatus,
            IosmuxError, Result as CoreResult, RgbFrame, ScrollDir,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

        struct MockRgbDriver {
            id: String,
            frames_captured: Arc<AtomicUsize>,
        }

        impl IosDriver for MockRgbDriver {
            fn id(&self) -> &str {
                &self.id
            }
            fn kind(&self) -> DeviceKind {
                DeviceKind::X86Sim
            }
            fn capabilities(&self) -> DriverCapabilities {
                DriverCapabilities::default()
            }
            fn health_check<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, CoreResult<HealthReport>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async {
                    let mut rep = HealthReport::unavailable(&self.id, DeviceKind::X86Sim, "ready");
                    rep.status = HealthStatus::Ready;
                    Ok(rep)
                })
            }
            fn prepare<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, CoreResult<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn install<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 AppArtifact,
            ) -> BoxFuture<'async_trait, CoreResult<String>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async {
                    Err(IosmuxError::Unsupported {
                        driver: self.id.clone(),
                        op: "install".into(),
                    })
                })
            }
            fn open<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 str,
            ) -> BoxFuture<'async_trait, CoreResult<()>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn terminate<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 str,
            ) -> BoxFuture<'async_trait, CoreResult<()>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn snapshot_ax<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, CoreResult<AxSnapshot>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async {
                    Err(IosmuxError::Unsupported {
                        driver: self.id.clone(),
                        op: "snapshot_ax".into(),
                    })
                })
            }
            fn screenshot<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 Path,
            ) -> BoxFuture<'async_trait, CoreResult<FrameMeta>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async {
                    Err(IosmuxError::Unsupported {
                        driver: self.id.clone(),
                        op: "screenshot".into(),
                    })
                })
            }
            fn screenshot_rgb<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, CoreResult<Option<RgbFrame>>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    let n = self.frames_captured.fetch_add(1, Ordering::SeqCst) as u8;
                    let w = 16u32;
                    let h = 16u32;
                    let mut rgb = vec![0u8; (w * h * 3) as usize];
                    for chunk in rgb.as_chunks_mut::<3>().0 {
                        chunk[0] = n.wrapping_mul(37);
                        chunk[1] = 120;
                        chunk[2] = 200;
                    }
                    Ok(Some(RgbFrame {
                        width: w,
                        height: h,
                        rgb,
                    }))
                })
            }
            fn tap<'life0, 'async_trait>(
                &'life0 self,
                _: f32,
                _: f32,
            ) -> BoxFuture<'async_trait, CoreResult<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn scroll<'life0, 'async_trait>(
                &'life0 self,
                _: ScrollDir,
                _: f32,
            ) -> BoxFuture<'async_trait, CoreResult<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn set_appearance<'life0, 'async_trait>(
                &'life0 self,
                _: Appearance,
            ) -> BoxFuture<'async_trait, CoreResult<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn park<'life0, 'async_trait>(&'life0 self) -> BoxFuture<'async_trait, CoreResult<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
        }

        let frames_captured = Arc::new(AtomicUsize::new(0));
        let cfg = IosmuxConfig::default();
        let state = Arc::new(UiServerState {
            phase_manager: HostPhaseManager::from_config(&cfg),
            config: cfg,
            drivers: vec![Arc::new(MockRgbDriver {
                id: "mock-stream".into(),
                frames_captured: Arc::clone(&frames_captured),
            })],
            loopback_bind: true,
            bearer_token: None,
            allowed_hosts: vec![],
            ecosystem_cache: Mutex::new(None),
            ecosystem_refresh_lock: Mutex::new(()),
            ecosystem_refresh_pending: AtomicBool::new(false),
            health_cache: Mutex::new(None),
            health_transient_failures: Mutex::new(HashMap::new()),
            health_refresh_lock: Mutex::new(()),
            point_dims_cache: Mutex::new(HashMap::new()),
            point_dims_warmup_attempts: Mutex::new(HashMap::new()),
            screen_inflight: Mutex::new(HashMap::new()),
            ax_inflight: Mutex::new(HashMap::new()),
            mjpeg_stream_slots: Arc::new(Semaphore::new(1)),
            mjpeg_broadcasters: Mutex::new(HashMap::new()),
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_state = Arc::clone(&state);
        let server_task = tokio::spawn(async move {
            for _ in 0..3 {
                if let Ok((stream, _)) = listener.accept().await {
                    let st = Arc::clone(&accept_state);
                    tokio::spawn(async move {
                        serve_connection(st, stream).await;
                    });
                }
            }
        });

        // 1. Rejects DNS-rebinding Host header on MJPEG stream endpoint.
        {
            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
            client
                .write_all(
                    b"GET /api/devices/mock-stream/stream.mjpeg HTTP/1.1\r\nHost: evil.example\r\n\r\n",
                )
                .await
                .unwrap();
            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.unwrap();
            let text = String::from_utf8_lossy(&resp);
            assert!(
                text.starts_with("HTTP/1.1 403 Forbidden"),
                "expected 403, got: {text}"
            );
        }

        // 2. Streams valid multipart MJPEG frames (SOI 0xFF 0xD8 .. EOI 0xFF 0xD9)
        //    and returns 503 when semaphore concurrency cap is saturated.
        {
            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
            let req = format!(
                "GET /api/devices/mock-stream/stream.mjpeg?fps=15&quality=65&max_width=320 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                addr.port()
            );
            client.write_all(req.as_bytes()).await.unwrap();

            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut found_valid_jpeg = false;
            while Instant::now() < deadline {
                let n = tokio::time::timeout(Duration::from_millis(500), client.read(&mut tmp))
                    .await
                    .unwrap()
                    .unwrap();
                assert!(n > 0, "stream closed unexpectedly before first frame");
                buf.extend_from_slice(&tmp[..n]);
                if let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&buf[..hdr_end]);
                    assert!(headers.starts_with("HTTP/1.1 200 OK\r\n"));
                    assert!(headers.contains(
                        "Content-Type: multipart/x-mixed-replace; boundary=iosmuxframe\r\n"
                    ));
                    assert!(headers.contains("Cache-Control: no-store, no-cache"));
                    let body = &buf[hdr_end + 4..];
                    if let Some(cl_pos) = body
                        .windows(b"Content-Length: ".len())
                        .position(|w| w == b"Content-Length: ")
                    {
                        let after_cl = &body[cl_pos + b"Content-Length: ".len()..];
                        if let Some(part_hdr_end) =
                            after_cl.windows(4).position(|w| w == b"\r\n\r\n")
                        {
                            let len_str = String::from_utf8_lossy(&after_cl[..part_hdr_end]);
                            let jpeg_len: usize = len_str.trim().parse().unwrap();
                            let jpeg_start = &after_cl[part_hdr_end + 4..];
                            if jpeg_start.len() >= jpeg_len {
                                let jpeg = &jpeg_start[..jpeg_len];
                                assert_eq!(&jpeg[..2], &[0xFF, 0xD8], "missing JPEG SOI marker");
                                assert_eq!(
                                    &jpeg[jpeg.len() - 2..],
                                    &[0xFF, 0xD9],
                                    "missing JPEG EOI marker"
                                );
                                found_valid_jpeg = true;
                                break;
                            }
                        }
                    }
                }
            }
            assert!(found_valid_jpeg, "did not receive a complete JPEG frame");

            // While client #1 holds the single stream slot, client #2 must receive 503.
            let mut client2 = tokio::net::TcpStream::connect(addr).await.unwrap();
            let req2 = format!(
                "GET /api/devices/mock-stream/stream.mjpeg HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                addr.port()
            );
            client2.write_all(req2.as_bytes()).await.unwrap();
            let mut resp2 = Vec::new();
            client2.read_to_end(&mut resp2).await.unwrap();
            let text2 = String::from_utf8_lossy(&resp2);
            assert!(
                text2.starts_with("HTTP/1.1 503 Service Unavailable"),
                "expected 503 when saturated, got: {text2}"
            );

            // Drop client #1 and ensure the server terminates the stream cleanly and releases the semaphore slot.
            drop(client);
            let release_deadline = Instant::now() + Duration::from_secs(2);
            while state.mjpeg_stream_slots.available_permits() == 0
                && Instant::now() < release_deadline
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert_eq!(
                state.mjpeg_stream_slots.available_permits(),
                1,
                "MJPEG stream semaphore slot was not released on client disconnect"
            );
        }

        let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
    }

    #[test]
    fn embedded_ui_wires_live_mjpeg_and_serve_sim_guard() {
        assert!(INDEX_HTML.contains("stream.mjpeg"));
        assert!(INDEX_HTML.contains("mjpeg_url"));
        assert!(INDEX_HTML.contains("toggle-live"));
        assert!(INDEX_HTML.contains("mjpeg-fps"));
        assert!(INDEX_HTML.contains("serve_sim_supported"));
        assert!(INDEX_HTML.contains("visibilitychange"));
        assert!(INDEX_HTML.contains("beforeunload"));
    }

    #[tokio::test]
    async fn serves_embedded_ui_plain_and_gzip() {
        use std::io::Read;

        use flate2::read::GzDecoder;

        let cfg = IosmuxConfig::default();
        let state = Arc::new(UiServerState {
            phase_manager: HostPhaseManager::from_config(&cfg),
            config: cfg,
            drivers: vec![],
            loopback_bind: true,
            bearer_token: None,
            allowed_hosts: vec![],
            ecosystem_cache: Mutex::new(None),
            ecosystem_refresh_lock: Mutex::new(()),
            ecosystem_refresh_pending: AtomicBool::new(false),
            health_cache: Mutex::new(None),
            health_transient_failures: Mutex::new(HashMap::new()),
            health_refresh_lock: Mutex::new(()),
            point_dims_cache: Mutex::new(HashMap::new()),
            point_dims_warmup_attempts: Mutex::new(HashMap::new()),
            screen_inflight: Mutex::new(HashMap::new()),
            ax_inflight: Mutex::new(HashMap::new()),
            mjpeg_stream_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_MJPEG_STREAMS)),
            mjpeg_broadcasters: Mutex::new(HashMap::new()),
        });

        let plain_req =
            parse_http_request(b"GET / HTTP/1.1\r\nHost: 127.0.0.1:7777\r\n\r\n").unwrap();
        let plain_resp = handle_request(Arc::clone(&state), plain_req).await;
        let split = plain_resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .unwrap();
        let plain_head = std::str::from_utf8(&plain_resp[..split]).unwrap();
        assert!(plain_head.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(plain_head.lines().any(|l| l == "Vary: Accept-Encoding"));
        assert!(plain_head.lines().any(|l| l == "Cache-Control: no-cache"));
        assert!(
            plain_head
                .lines()
                .any(|l| l == format!("ETag: {}", *INDEX_HTML_ETAG))
        );
        assert!(!plain_head.contains("Cache-Control: no-store"));
        assert!(!plain_head.contains("Content-Encoding: gzip"));
        assert_eq!(&plain_resp[split + 4..], INDEX_HTML.as_bytes());

        let not_mod_raw = format!(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:7777\r\nIf-None-Match: {}\r\n\r\n",
            *INDEX_HTML_ETAG
        );
        let not_mod_req = parse_http_request(not_mod_raw.as_bytes()).unwrap();
        let not_mod_resp = handle_request(Arc::clone(&state), not_mod_req).await;
        let not_mod_text = String::from_utf8(not_mod_resp).unwrap();
        assert!(not_mod_text.starts_with("HTTP/1.1 304 Not Modified\r\n"));
        assert!(not_mod_text.ends_with("\r\n\r\n"));

        let mismatch_req = parse_http_request(
            b"GET / HTTP/1.1\r\nHost: 127.0.0.1:7777\r\nIf-None-Match: \"stale-etag\"\r\n\r\n",
        )
        .unwrap();
        let mismatch_resp = handle_request(Arc::clone(&state), mismatch_req).await;
        assert!(mismatch_resp.starts_with(b"HTTP/1.1 200 OK\r\n"));

        let gzip_req = parse_http_request(
            b"GET / HTTP/1.1\r\nHost: 127.0.0.1:7777\r\nAccept-Encoding: gzip, deflate, br\r\n\r\n",
        )
        .unwrap();
        let gzip_resp = handle_request(Arc::clone(&state), gzip_req).await;
        let gsplit = gzip_resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let gzip_head = std::str::from_utf8(&gzip_resp[..gsplit]).unwrap();
        assert!(gzip_head.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(gzip_head.lines().any(|l| l == "Content-Encoding: gzip"));
        assert!(gzip_head.lines().any(|l| l == "Vary: Accept-Encoding"));
        let compressed = &gzip_resp[gsplit + 4..];
        assert!(compressed.len() < INDEX_HTML.len());
        let mut decoded = String::new();
        GzDecoder::new(compressed)
            .read_to_string(&mut decoded)
            .unwrap();
        assert_eq!(decoded, INDEX_HTML);

        let no_gzip_req = parse_http_request(
            b"GET / HTTP/1.1\r\nHost: 127.0.0.1:7777\r\nAccept-Encoding: gzip;q=0\r\n\r\n",
        )
        .unwrap();
        let no_gzip_resp = handle_request(Arc::clone(&state), no_gzip_req).await;
        let nsplit = no_gzip_resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .unwrap();
        let no_gzip_head = std::str::from_utf8(&no_gzip_resp[..nsplit]).unwrap();
        assert!(!no_gzip_head.contains("Content-Encoding: gzip"));

        let favicon_req =
            parse_http_request(b"GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1:7777\r\n\r\n")
                .unwrap();
        let favicon_resp = handle_request(Arc::clone(&state), favicon_req).await;
        assert!(favicon_resp.starts_with(b"HTTP/1.1 204 No Content\r\n"));
    }

    #[test]
    fn transient_health_timeout_preserves_prior_ready_until_threshold() {
        let mut ready = HealthReport::unavailable("sim-iphone", DeviceKind::IphoneSim, "Booted");
        ready.status = HealthStatus::Ready;
        let transient_err = HealthReport::unavailable(
            "sim-iphone",
            DeviceKind::IphoneSim,
            "host unreachable: command timed out (simctl health probe) after 12s",
        );
        let hard_err = HealthReport::unavailable(
            "sim-iphone",
            DeviceKind::IphoneSim,
            "UDID 21168BCA not found on host",
        );

        let mut counts = HashMap::new();

        // 1st transient timeout preserves prior Ready status and records retry diagnostic.
        let after_first = merge_health_reports_with_grace(
            Some(std::slice::from_ref(&ready)),
            vec![transient_err.clone()],
            &mut counts,
            false,
        );
        assert_eq!(after_first[0].status, HealthStatus::Ready);
        assert!(
            after_first[0]
                .details
                .iter()
                .any(|d| d.starts_with("transient_probe_retry=1/2:"))
        );

        // 2nd consecutive transient timeout reaches threshold and flips to Unavailable.
        let after_second = merge_health_reports_with_grace(
            Some(&after_first),
            vec![transient_err.clone()],
            &mut counts,
            false,
        );
        assert_eq!(after_second[0].status, HealthStatus::Unavailable);

        // Recovery clears failure counter immediately.
        let recovered = merge_health_reports_with_grace(
            Some(&after_second),
            vec![ready.clone()],
            &mut counts,
            false,
        );
        assert_eq!(recovered[0].status, HealthStatus::Ready);
        assert!(counts.is_empty());

        // Non-transient Unavailable (e.g. missing UDID) bypasses grace immediately.
        let hard = merge_health_reports_with_grace(
            Some(std::slice::from_ref(&ready)),
            vec![hard_err],
            &mut counts,
            false,
        );
        assert_eq!(hard[0].status, HealthStatus::Unavailable);

        // Explicit force (?refresh=1) surfaces live Unavailable immediately without grace.
        let forced = merge_health_reports_with_grace(
            Some(std::slice::from_ref(&ready)),
            vec![transient_err],
            &mut counts,
            true,
        );
        assert_eq!(forced[0].status, HealthStatus::Unavailable);
    }

    #[tokio::test]
    async fn screen_jpg_does_not_block_on_slow_ax_and_warms_dims_in_background() {
        use std::future::Future;
        use std::path::Path;
        use std::pin::Pin;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use iosmux_core::{
            AppArtifact, Appearance, AxSnapshot, AxSource, DriverCapabilities, FrameMeta,
            HealthReport, RgbFrame, ScrollDir,
        };

        type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

        struct SlowAxDriver {
            ax_calls: Arc<AtomicUsize>,
        }

        impl IosDriver for SlowAxDriver {
            fn id(&self) -> &str {
                "sim-fast"
            }
            fn kind(&self) -> DeviceKind {
                DeviceKind::IphoneSim
            }
            fn capabilities(&self) -> DriverCapabilities {
                DriverCapabilities::default()
            }
            fn prepare<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn health_check<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<HealthReport>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async {
                    let mut h = HealthReport::unavailable("sim-fast", DeviceKind::IphoneSim, "ok");
                    h.status = HealthStatus::Ready;
                    Ok(h)
                })
            }
            fn install<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 AppArtifact,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<String>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async {
                    Err(IosmuxError::Unsupported {
                        driver: "sim".into(),
                        op: "install".into(),
                    })
                })
            }
            fn open<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 str,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn terminate<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 str,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn snapshot_ax<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<AxSnapshot>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                let ax_calls = Arc::clone(&self.ax_calls);
                Box::pin(async move {
                    ax_calls.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    Ok(AxSnapshot {
                        source: AxSource::Axe,
                        point_width: 393.0,
                        point_height: 852.0,
                        front_bundle_id: None,
                        rev: String::new(),
                        screen_identity: String::new(),
                        nodes: vec![],
                    })
                })
            }
            fn screenshot<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 Path,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<FrameMeta>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async {
                    Err(IosmuxError::Unsupported {
                        driver: "sim".into(),
                        op: "screenshot".into(),
                    })
                })
            }
            fn screenshot_rgb<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<Option<RgbFrame>>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async {
                    Ok(Some(RgbFrame {
                        width: 4,
                        height: 4,
                        rgb: vec![120; 4 * 4 * 3],
                    }))
                })
            }
            fn tap<'life0, 'async_trait>(
                &'life0 self,
                _: f32,
                _: f32,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn scroll<'life0, 'async_trait>(
                &'life0 self,
                _: ScrollDir,
                _: f32,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn set_appearance<'life0, 'async_trait>(
                &'life0 self,
                _: Appearance,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn park<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
        }

        let ax_calls = Arc::new(AtomicUsize::new(0));
        let cfg = IosmuxConfig::default();
        let state = Arc::new(UiServerState {
            phase_manager: HostPhaseManager::from_config(&cfg),
            config: cfg,
            drivers: vec![Arc::new(SlowAxDriver {
                ax_calls: Arc::clone(&ax_calls),
            })],
            loopback_bind: true,
            bearer_token: None,
            allowed_hosts: vec![],
            ecosystem_cache: Mutex::new(None),
            ecosystem_refresh_lock: Mutex::new(()),
            ecosystem_refresh_pending: AtomicBool::new(false),
            health_cache: Mutex::new(None),
            health_transient_failures: Mutex::new(HashMap::new()),
            health_refresh_lock: Mutex::new(()),
            point_dims_cache: Mutex::new(HashMap::new()),
            point_dims_warmup_attempts: Mutex::new(HashMap::new()),
            screen_inflight: Mutex::new(HashMap::new()),
            ax_inflight: Mutex::new(HashMap::new()),
            mjpeg_stream_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_MJPEG_STREAMS)),
            mjpeg_broadcasters: Mutex::new(HashMap::new()),
        });

        let req = parse_http_request(
            b"GET /api/devices/sim-fast/screen.jpg HTTP/1.1\r\nHost: 127.0.0.1:7777\r\n\r\n",
        )
        .unwrap();
        let started = Instant::now();
        let resp = handle_request(Arc::clone(&state), req.clone()).await;
        let elapsed = started.elapsed();
        let head =
            std::str::from_utf8(&resp[..resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap()])
                .unwrap();
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(
            elapsed < Duration::from_millis(180),
            "cold screen.jpg blocked on snapshot_ax ({elapsed:?})"
        );
        assert!(head.contains("X-Screen-Point-Width: 402.0"));

        // Immediate second request should not spawn a duplicate background AX warmup.
        let _ = handle_request(Arc::clone(&state), req.clone()).await;

        let deadline = Instant::now() + Duration::from_secs(2);
        while state
            .point_dims_cache
            .lock()
            .await
            .get("sim-fast")
            .is_none()
            && Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            state.point_dims_cache.lock().await.get("sim-fast").copied(),
            Some((393.0, 852.0))
        );
        assert_eq!(ax_calls.load(Ordering::SeqCst), 1);

        let warm_resp = handle_request(Arc::clone(&state), req).await;
        let warm_head = std::str::from_utf8(
            &warm_resp[..warm_resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap()],
        )
        .unwrap();
        assert!(warm_head.contains("X-Screen-Point-Width: 393.0"));
        assert!(warm_head.contains("X-Screen-Point-Height: 852.0"));
    }

    #[tokio::test]
    async fn screen_and_device_routes_return_409_without_retry_on_lock_or_parked() {
        use std::future::Future;
        use std::path::Path;
        use std::pin::Pin;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use iosmux_core::{
            AppArtifact, Appearance, AxSnapshot, DriverCapabilities, FrameMeta, HealthReport,
            RgbFrame, ScrollDir,
        };

        type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

        struct GuardedDriver {
            id: String,
            kind: DeviceKind,
            rgb_calls: Arc<AtomicUsize>,
            fallback_calls: Arc<AtomicUsize>,
            ax_calls: Arc<AtomicUsize>,
            tap_calls: Arc<AtomicUsize>,
        }

        impl IosDriver for GuardedDriver {
            fn id(&self) -> &str {
                &self.id
            }
            fn kind(&self) -> DeviceKind {
                self.kind
            }
            fn capabilities(&self) -> DriverCapabilities {
                DriverCapabilities::default()
            }
            fn prepare<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn health_check<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<HealthReport>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                let id = self.id.clone();
                let kind = self.kind;
                Box::pin(async move { Ok(HealthReport::unavailable(id, kind, "stub")) })
            }
            fn install<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 AppArtifact,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<String>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async {
                    Err(IosmuxError::Unsupported {
                        driver: "usb".into(),
                        op: "install".into(),
                    })
                })
            }
            fn open<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 str,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn terminate<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 str,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn snapshot_ax<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<AxSnapshot>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                let calls = Arc::clone(&self.ax_calls);
                let id = self.id.clone();
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Err(IosmuxError::PhaseViolation {
                        host: id,
                        detail: "CONTROL_LOCK_NOT_HELD".into(),
                    })
                })
            }
            fn screenshot<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 Path,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<FrameMeta>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                let calls = Arc::clone(&self.fallback_calls);
                let id = self.id.clone();
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Err(IosmuxError::PhaseViolation {
                        host: id,
                        detail: "CONTROL_LOCK_NOT_HELD".into(),
                    })
                })
            }
            fn screenshot_rgb<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<Option<RgbFrame>>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                let calls = Arc::clone(&self.rgb_calls);
                let id = self.id.clone();
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Err(IosmuxError::PhaseViolation {
                        host: id,
                        detail: "CONTROL_LOCK_NOT_HELD".into(),
                    })
                })
            }
            fn tap<'life0, 'async_trait>(
                &'life0 self,
                _: f32,
                _: f32,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                let calls = Arc::clone(&self.tap_calls);
                let id = self.id.clone();
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Err(IosmuxError::PhaseViolation {
                        host: id,
                        detail: "CONTROL_LOCK_NOT_HELD".into(),
                    })
                })
            }
            fn scroll<'life0, 'async_trait>(
                &'life0 self,
                _: ScrollDir,
                _: f32,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn set_appearance<'life0, 'async_trait>(
                &'life0 self,
                _: Appearance,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn park<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
        }

        let usb_rgb = Arc::new(AtomicUsize::new(0));
        let usb_fallback = Arc::new(AtomicUsize::new(0));
        let usb_ax = Arc::new(AtomicUsize::new(0));
        let usb_tap = Arc::new(AtomicUsize::new(0));
        let parked_rgb = Arc::new(AtomicUsize::new(0));
        let parked_fallback = Arc::new(AtomicUsize::new(0));
        let parked_ax = Arc::new(AtomicUsize::new(0));
        let parked_tap = Arc::new(AtomicUsize::new(0));

        let mut parked_report =
            HealthReport::unavailable("x86sim-parked", DeviceKind::X86Sim, "Parked");
        parked_report.status = HealthStatus::Parked;

        let cfg = IosmuxConfig::default();
        let state = Arc::new(UiServerState {
            phase_manager: HostPhaseManager::from_config(&cfg),
            config: cfg,
            drivers: vec![
                Arc::new(GuardedDriver {
                    id: "usb-locked".into(),
                    kind: DeviceKind::PhysicalIphone,
                    rgb_calls: Arc::clone(&usb_rgb),
                    fallback_calls: Arc::clone(&usb_fallback),
                    ax_calls: Arc::clone(&usb_ax),
                    tap_calls: Arc::clone(&usb_tap),
                }),
                Arc::new(GuardedDriver {
                    id: "x86sim-parked".into(),
                    kind: DeviceKind::X86Sim,
                    rgb_calls: Arc::clone(&parked_rgb),
                    fallback_calls: Arc::clone(&parked_fallback),
                    ax_calls: Arc::clone(&parked_ax),
                    tap_calls: Arc::clone(&parked_tap),
                }),
            ],
            loopback_bind: true,
            bearer_token: None,
            allowed_hosts: vec![],
            ecosystem_cache: Mutex::new(None),
            ecosystem_refresh_lock: Mutex::new(()),
            ecosystem_refresh_pending: AtomicBool::new(false),
            health_cache: Mutex::new(Some((Instant::now(), vec![parked_report]))),
            health_transient_failures: Mutex::new(HashMap::new()),
            health_refresh_lock: Mutex::new(()),
            point_dims_cache: Mutex::new(HashMap::new()),
            point_dims_warmup_attempts: Mutex::new(HashMap::new()),
            screen_inflight: Mutex::new(HashMap::new()),
            ax_inflight: Mutex::new(HashMap::new()),
            mjpeg_stream_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_MJPEG_STREAMS)),
            mjpeg_broadcasters: Mutex::new(HashMap::new()),
        });

        // 1. USB PhaseViolation -> 409 Conflict immediately, no fallback screenshot() retry and no AX call.
        let usb_req = parse_http_request(
            b"GET /api/devices/usb-locked/screen.jpg HTTP/1.1\r\nHost: 127.0.0.1:7777\r\n\r\n",
        )
        .unwrap();
        let usb_resp =
            String::from_utf8(handle_request(Arc::clone(&state), usb_req).await).unwrap();
        assert!(
            usb_resp.starts_with("HTTP/1.1 409 Conflict\r\n"),
            "expected 409, got: {usb_resp}"
        );
        assert!(usb_resp.contains(r#""code":"phase_violation""#));
        assert_eq!(usb_rgb.load(Ordering::SeqCst), 1);
        assert_eq!(usb_fallback.load(Ordering::SeqCst), 0);
        assert_eq!(usb_ax.load(Ordering::SeqCst), 0);

        // 2. Freshly cached Parked device -> 409 Conflict on screen, ax, and tap with 0 driver calls.
        for raw_req in [
            &b"GET /api/devices/x86sim-parked/screen.jpg HTTP/1.1\r\nHost: 127.0.0.1:7777\r\n\r\n"[..],
            &b"GET /api/devices/x86sim-parked/ax HTTP/1.1\r\nHost: 127.0.0.1:7777\r\n\r\n"[..],
            &b"POST /api/devices/x86sim-parked/tap HTTP/1.1\r\nHost: 127.0.0.1:7777\r\nContent-Type: application/json\r\nContent-Length: 14\r\n\r\n{\"x\":10,\"y\":5}"[..],
        ] {
            let req = parse_http_request(raw_req).unwrap();
            let resp = String::from_utf8(handle_request(Arc::clone(&state), req).await).unwrap();
            assert!(
                resp.starts_with("HTTP/1.1 409 Conflict\r\n"),
                "expected 409 for parked device, got: {resp}"
            );
            assert!(resp.contains(r#""code":"device_parked""#));
        }
        assert_eq!(parked_rgb.load(Ordering::SeqCst), 0);
        assert_eq!(parked_fallback.load(Ordering::SeqCst), 0);
        assert_eq!(parked_ax.load(Ordering::SeqCst), 0);
        assert_eq!(parked_tap.load(Ordering::SeqCst), 0);

        // 3. Stale/cold cache on parked/locked devices: driver-level PhaseViolation still returns
        //    409 Conflict on screen.jpg AND preflights stream.mjpeg to 409 instead of an empty 200 OK.
        {
            *state.health_cache.lock().await = None;
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st_srv = Arc::clone(&state);
        let srv = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                serve_connection(st_srv, stream).await;
            }
        });
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "GET /api/devices/usb-locked/stream.mjpeg HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            addr.port()
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut raw_resp = Vec::new();
        client.read_to_end(&mut raw_resp).await.unwrap();
        let stream_resp = String::from_utf8(raw_resp).unwrap();
        assert!(
            stream_resp.starts_with("HTTP/1.1 409 Conflict\r\n"),
            "expected 409 Conflict on locked stream.mjpeg preflight, got: {stream_resp}"
        );
        assert!(stream_resp.contains(r#""code":"phase_violation""#));
        let _ = srv.await;

        // 4. Driver-level DEVICE_PARKED PhaseViolation maps to 409 with `code: "device_parked"`.
        let parked_err = IosmuxError::PhaseViolation {
            host: "x86sim-local".into(),
            detail: "DEVICE_PARKED: x86sim device `bench-ocr` is off/parked".into(),
        };
        let parked_resp = String::from_utf8(driver_error_response(&parked_err)).unwrap();
        assert!(parked_resp.starts_with("HTTP/1.1 409 Conflict\r\n"));
        assert!(parked_resp.contains(r#""code":"device_parked""#));
    }

    #[tokio::test]
    async fn overview_serves_swr_after_long_idle_and_chains_ecosystem_refresh() {
        use std::future::Future;
        use std::path::Path;
        use std::pin::Pin;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use iosmux_core::{
            AppArtifact, Appearance, AxSnapshot, AxSource, DriverCapabilities, FrameMeta,
            HealthReport, ScrollDir,
        };

        type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

        struct SlowHealthDriver {
            calls: Arc<AtomicUsize>,
        }

        impl IosDriver for SlowHealthDriver {
            fn id(&self) -> &str {
                "sim-idle"
            }
            fn kind(&self) -> DeviceKind {
                DeviceKind::IphoneSim
            }
            fn capabilities(&self) -> DriverCapabilities {
                DriverCapabilities::default()
            }
            fn prepare<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn health_check<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<HealthReport>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                let calls = Arc::clone(&self.calls);
                Box::pin(async move {
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
                    let mut h = HealthReport::unavailable(
                        "sim-idle",
                        DeviceKind::IphoneSim,
                        format!("fresh #{n}"),
                    );
                    h.status = HealthStatus::Ready;
                    Ok(h)
                })
            }
            fn install<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 AppArtifact,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<String>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok("ok".into()) })
            }
            fn open<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 str,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn terminate<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 str,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn snapshot_ax<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<AxSnapshot>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async {
                    Ok(AxSnapshot {
                        source: AxSource::Axe,
                        point_width: 402.0,
                        point_height: 874.0,
                        front_bundle_id: None,
                        rev: String::new(),
                        screen_identity: String::new(),
                        nodes: vec![],
                    })
                })
            }
            fn screenshot<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 Path,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<FrameMeta>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async {
                    Err(IosmuxError::Unsupported {
                        driver: "sim".into(),
                        op: "screenshot".into(),
                    })
                })
            }
            fn tap<'life0, 'async_trait>(
                &'life0 self,
                _: f32,
                _: f32,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn scroll<'life0, 'async_trait>(
                &'life0 self,
                _: ScrollDir,
                _: f32,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn set_appearance<'life0, 'async_trait>(
                &'life0 self,
                _: Appearance,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn park<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
        }

        let calls = Arc::new(AtomicUsize::new(0));
        let cfg = IosmuxConfig::default();
        let long_ago = Instant::now() - Duration::from_secs(7200);
        let seeded_eco = EcosystemReport {
            total: 1,
            installed_count: 1,
            available_anywhere_count: 1,
            probed_hosts: vec!["seeded-old".into()],
            tools: vec![],
        };
        let mut stale_h = HealthReport::unavailable("sim-idle", DeviceKind::IphoneSim, "stale 2h");
        stale_h.status = HealthStatus::Ready;
        let state = Arc::new(UiServerState {
            phase_manager: HostPhaseManager::from_config(&cfg),
            config: cfg,
            drivers: vec![Arc::new(SlowHealthDriver {
                calls: Arc::clone(&calls),
            })],
            loopback_bind: true,
            bearer_token: None,
            allowed_hosts: vec![],
            ecosystem_cache: Mutex::new(Some((long_ago, seeded_eco))),
            ecosystem_refresh_lock: Mutex::new(()),
            ecosystem_refresh_pending: AtomicBool::new(false),
            health_cache: Mutex::new(Some((long_ago, vec![stale_h]))),
            health_transient_failures: Mutex::new(HashMap::new()),
            health_refresh_lock: Mutex::new(()),
            point_dims_cache: Mutex::new(HashMap::new()),
            point_dims_warmup_attempts: Mutex::new(HashMap::new()),
            screen_inflight: Mutex::new(HashMap::new()),
            ax_inflight: Mutex::new(HashMap::new()),
            mjpeg_stream_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_MJPEG_STREAMS)),
            mjpeg_broadcasters: Mutex::new(HashMap::new()),
        });

        let started = Instant::now();
        let (health, eco) = get_overview_health_and_ecosystem(&state, false, true).await;
        assert!(
            started.elapsed() < Duration::from_millis(40),
            "2h-stale overview must serve SWR without blocking ({:?})",
            started.elapsed()
        );
        assert_eq!(health[0].summary, "stale 2h");
        assert_eq!(eco.unwrap().probed_hosts, vec!["seeded-old"]);

        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let h_fresh = state
                .health_cache
                .lock()
                .await
                .as_ref()
                .is_some_and(|(_, r)| r[0].summary == "fresh #1");
            let e_fresh = state
                .ecosystem_cache
                .lock()
                .await
                .as_ref()
                .is_some_and(|(_, r)| !r.probed_hosts.iter().any(|h| h == "seeded-old"));
            if h_fresh && e_fresh {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "chained background SWR refresh did not update health ({h_fresh}) & ecosystem ({e_fresh})"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn screen_jpg_coalesces_concurrent_requests_without_caching_sequential_captures() {
        use std::future::Future;
        use std::path::Path;
        use std::pin::Pin;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use iosmux_core::{
            AppArtifact, Appearance, AxSnapshot, AxSource, DriverCapabilities, FrameMeta,
            HealthReport, RgbFrame, ScrollDir,
        };

        type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

        struct CountingRgbDriver {
            rgb_calls: Arc<AtomicUsize>,
        }

        impl IosDriver for CountingRgbDriver {
            fn id(&self) -> &str {
                "sim-sf"
            }
            fn kind(&self) -> DeviceKind {
                DeviceKind::IphoneSim
            }
            fn capabilities(&self) -> DriverCapabilities {
                DriverCapabilities::default()
            }
            fn prepare<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn health_check<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<HealthReport>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async {
                    let mut h = HealthReport::unavailable("sim-sf", DeviceKind::IphoneSim, "ok");
                    h.status = HealthStatus::Ready;
                    Ok(h)
                })
            }
            fn install<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 AppArtifact,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<String>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok("ok".into()) })
            }
            fn open<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 str,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn terminate<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 str,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn snapshot_ax<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<AxSnapshot>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async {
                    Ok(AxSnapshot {
                        source: AxSource::Axe,
                        point_width: 393.0,
                        point_height: 852.0,
                        front_bundle_id: None,
                        rev: String::new(),
                        screen_identity: String::new(),
                        nodes: vec![],
                    })
                })
            }
            fn screenshot<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 Path,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<FrameMeta>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async {
                    Err(IosmuxError::Unsupported {
                        driver: "sim".into(),
                        op: "screenshot".into(),
                    })
                })
            }
            fn screenshot_rgb<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<Option<RgbFrame>>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                let calls = Arc::clone(&self.rgb_calls);
                Box::pin(async move {
                    let n = calls.fetch_add(1, Ordering::SeqCst) as u8;
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    Ok(Some(RgbFrame {
                        width: 4,
                        height: 4,
                        rgb: vec![n.wrapping_mul(40); 4 * 4 * 3],
                    }))
                })
            }
            fn tap<'life0, 'async_trait>(
                &'life0 self,
                _: f32,
                _: f32,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn scroll<'life0, 'async_trait>(
                &'life0 self,
                _: ScrollDir,
                _: f32,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn set_appearance<'life0, 'async_trait>(
                &'life0 self,
                _: Appearance,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn park<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
        }

        let rgb_calls = Arc::new(AtomicUsize::new(0));
        let cfg = IosmuxConfig::default();
        let state = Arc::new(UiServerState {
            phase_manager: HostPhaseManager::from_config(&cfg),
            config: cfg,
            drivers: vec![Arc::new(CountingRgbDriver {
                rgb_calls: Arc::clone(&rgb_calls),
            })],
            loopback_bind: true,
            bearer_token: None,
            allowed_hosts: vec![],
            ecosystem_cache: Mutex::new(None),
            ecosystem_refresh_lock: Mutex::new(()),
            ecosystem_refresh_pending: AtomicBool::new(false),
            health_cache: Mutex::new(None),
            health_transient_failures: Mutex::new(HashMap::new()),
            health_refresh_lock: Mutex::new(()),
            point_dims_cache: Mutex::new(HashMap::from([("sim-sf".into(), (393.0, 852.0))])),
            point_dims_warmup_attempts: Mutex::new(HashMap::new()),
            screen_inflight: Mutex::new(HashMap::new()),
            ax_inflight: Mutex::new(HashMap::new()),
            mjpeg_stream_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_MJPEG_STREAMS)),
            mjpeg_broadcasters: Mutex::new(HashMap::new()),
        });

        let req = parse_http_request(
            b"GET /api/devices/sim-sf/screen.jpg HTTP/1.1\r\nHost: 127.0.0.1:7777\r\n\r\n",
        )
        .unwrap();

        // 1. Three concurrent requests share a single capture.
        let (r1, r2, r3) = tokio::join!(
            handle_request(Arc::clone(&state), req.clone()),
            handle_request(Arc::clone(&state), req.clone()),
            handle_request(Arc::clone(&state), req.clone()),
        );
        assert_eq!(rgb_calls.load(Ordering::SeqCst), 1);
        assert_eq!(r1, r2);
        assert_eq!(r2, r3);
        assert!(r1.starts_with(b"HTTP/1.1 200 OK\r\n"));
        assert!(state.screen_inflight.lock().await.is_empty());

        // 2. Subsequent sequential request performs a fresh capture (no stale frame caching).
        let r4 = handle_request(Arc::clone(&state), req).await;
        assert_eq!(rgb_calls.load(Ordering::SeqCst), 2);
        assert!(r4.starts_with(b"HTTP/1.1 200 OK\r\n"));
        assert_ne!(r1, r4);
    }

    #[tokio::test]
    async fn concurrent_stale_overview_refreshes_never_race_ecosystem_ahead_of_health() {
        use std::future::Future;
        use std::path::Path;
        use std::pin::Pin;
        use std::sync::atomic::AtomicUsize;

        use iosmux_core::{
            AppArtifact, Appearance, AxSnapshot, AxSource, DriverCapabilities, FrameMeta, ScrollDir,
        };
        use tokio::sync::Notify;

        type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

        struct GateHealthDriver {
            entered: Arc<Notify>,
            release: Arc<Notify>,
            calls: Arc<AtomicUsize>,
        }

        impl IosDriver for GateHealthDriver {
            fn id(&self) -> &str {
                "sim-gate"
            }
            fn kind(&self) -> DeviceKind {
                DeviceKind::IphoneSim
            }
            fn capabilities(&self) -> DriverCapabilities {
                DriverCapabilities::default()
            }
            fn prepare<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn health_check<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<HealthReport>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                let entered = Arc::clone(&self.entered);
                let release = Arc::clone(&self.release);
                let calls = Arc::clone(&self.calls);
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    entered.notify_one();
                    release.notified().await;
                    let mut h = HealthReport::unavailable("sim-gate", DeviceKind::IphoneSim, "ok");
                    h.status = HealthStatus::Ready;
                    Ok(h)
                })
            }
            fn install<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 AppArtifact,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<String>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok("ok".into()) })
            }
            fn open<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 str,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn terminate<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 str,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn snapshot_ax<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<AxSnapshot>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async {
                    Ok(AxSnapshot {
                        source: AxSource::Axe,
                        point_width: 393.0,
                        point_height: 852.0,
                        front_bundle_id: None,
                        rev: String::new(),
                        screen_identity: String::new(),
                        nodes: vec![],
                    })
                })
            }
            fn screenshot<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 Path,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<FrameMeta>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async {
                    Err(IosmuxError::Unsupported {
                        driver: "sim".into(),
                        op: "screenshot".into(),
                    })
                })
            }
            fn tap<'life0, 'async_trait>(
                &'life0 self,
                _: f32,
                _: f32,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn scroll<'life0, 'async_trait>(
                &'life0 self,
                _: ScrollDir,
                _: f32,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn set_appearance<'life0, 'async_trait>(
                &'life0 self,
                _: Appearance,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn park<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
        }

        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let calls = Arc::new(AtomicUsize::new(0));
        let cfg = IosmuxConfig::default();
        let stale_ts = Instant::now() - ECOSYSTEM_CACHE_FRESH_TTL - Duration::from_secs(10);
        let stale_health = HealthReport::unavailable("sim-gate", DeviceKind::IphoneSim, "stale");
        let stale_eco = EcosystemReport {
            total: 0,
            installed_count: 0,
            available_anywhere_count: 0,
            probed_hosts: vec!["stale-marker".into()],
            tools: vec![],
        };
        let state = Arc::new(UiServerState {
            phase_manager: HostPhaseManager::from_config(&cfg),
            config: cfg,
            drivers: vec![Arc::new(GateHealthDriver {
                entered: Arc::clone(&entered),
                release: Arc::clone(&release),
                calls: Arc::clone(&calls),
            })],
            loopback_bind: true,
            bearer_token: None,
            allowed_hosts: vec![],
            ecosystem_cache: Mutex::new(Some((stale_ts, stale_eco))),
            ecosystem_refresh_lock: Mutex::new(()),
            ecosystem_refresh_pending: AtomicBool::new(false),
            health_cache: Mutex::new(Some((stale_ts, vec![stale_health]))),
            health_transient_failures: Mutex::new(HashMap::new()),
            health_refresh_lock: Mutex::new(()),
            point_dims_cache: Mutex::new(HashMap::new()),
            point_dims_warmup_attempts: Mutex::new(HashMap::new()),
            screen_inflight: Mutex::new(HashMap::new()),
            ax_inflight: Mutex::new(HashMap::new()),
            mjpeg_stream_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_MJPEG_STREAMS)),
            mjpeg_broadcasters: Mutex::new(HashMap::new()),
        });

        // 1st stale request starts health refresh (without ecosystem chaining yet) and blocks inside health_check.
        let _ = get_overview_health_and_ecosystem(&state, false, false).await;
        entered.notified().await;

        // 2nd & 3rd concurrent stale requests with ecosystem=1 must NOT run ecosystem probe
        // while health_check is still in flight; they only mark `ecosystem_refresh_pending`.
        let _ = get_overview_health_and_ecosystem(&state, false, true).await;
        let _ = get_overview_health_and_ecosystem(&state, false, true).await;
        tokio::time::sleep(Duration::from_millis(60)).await;

        {
            let eco_guard = state.ecosystem_cache.lock().await;
            let (_, rep) = eco_guard.as_ref().unwrap();
            assert_eq!(
                rep.probed_hosts,
                vec!["stale-marker".to_string()],
                "ecosystem refresh must not run concurrently before in-flight health refresh completes"
            );
        }

        // Release health_check; the owning task must now chain the pending ecosystem refresh sequentially.
        release.notify_one();
        let mut refreshed = false;
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(25)).await;
            let eco_guard = state.ecosystem_cache.lock().await;
            if let Some((_, rep)) = eco_guard.as_ref()
                && rep.probed_hosts != vec!["stale-marker".to_string()]
            {
                refreshed = true;
                break;
            }
        }
        assert!(
            refreshed,
            "chained ecosystem refresh should run sequentially right after health_check completes"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn ui_screen_and_mjpeg_use_screenshot_jpeg_fast_path_without_reencode() {
        use std::future::Future;
        use std::path::Path;
        use std::pin::Pin;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use iosmux_core::{
            AppArtifact, Appearance, AxSnapshot, AxSource, DriverCapabilities, FrameMeta,
            HealthReport, RgbFrame, ScrollDir,
        };

        type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

        struct JpegPassthroughDriver {
            jpeg_bytes: Vec<u8>,
            jpeg_calls: Arc<AtomicUsize>,
            rgb_calls: Arc<AtomicUsize>,
            last_params: Arc<Mutex<Option<(u32, u8)>>>,
        }

        impl IosDriver for JpegPassthroughDriver {
            fn id(&self) -> &str {
                "usb-fast-jpeg"
            }
            fn kind(&self) -> DeviceKind {
                DeviceKind::PhysicalIphone
            }
            fn capabilities(&self) -> DriverCapabilities {
                DriverCapabilities::default()
            }
            fn health_check<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<HealthReport>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async {
                    let mut h = HealthReport::unavailable(
                        "usb-fast-jpeg",
                        DeviceKind::PhysicalIphone,
                        "ok",
                    );
                    h.status = HealthStatus::Ready;
                    Ok(h)
                })
            }
            fn prepare<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn install<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 AppArtifact,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<String>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok("com.example.app".into()) })
            }
            fn open<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 str,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn terminate<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 str,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn snapshot_ax<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<AxSnapshot>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async {
                    Ok(AxSnapshot {
                        source: AxSource::CoreDeviceZeroWda,
                        point_width: 393.0,
                        point_height: 852.0,
                        front_bundle_id: None,
                        rev: String::new(),
                        screen_identity: String::new(),
                        nodes: vec![],
                    })
                })
            }
            fn screenshot<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 Path,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<FrameMeta>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async {
                    unreachable!(
                        "screenshot fallback must not be called when screenshot_jpeg succeeds"
                    )
                })
            }
            fn screenshot_rgb<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<Option<RgbFrame>>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                let rgb_calls = Arc::clone(&self.rgb_calls);
                Box::pin(async move {
                    rgb_calls.fetch_add(1, Ordering::SeqCst);
                    Ok(None)
                })
            }
            fn screenshot_jpeg<'life0, 'async_trait>(
                &'life0 self,
                max_dim: u32,
                quality: u8,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<Option<Vec<u8>>>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                let jpeg_calls = Arc::clone(&self.jpeg_calls);
                let last_params = Arc::clone(&self.last_params);
                let bytes = self.jpeg_bytes.clone();
                Box::pin(async move {
                    jpeg_calls.fetch_add(1, Ordering::SeqCst);
                    *last_params.lock().await = Some((max_dim, quality));
                    Ok(Some(bytes))
                })
            }
            fn tap<'life0, 'async_trait>(
                &'life0 self,
                _: f32,
                _: f32,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn scroll<'life0, 'async_trait>(
                &'life0 self,
                _: ScrollDir,
                _: f32,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn set_appearance<'life0, 'async_trait>(
                &'life0 self,
                _: Appearance,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn park<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
        }

        let sentinel_jpeg = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0xFF, 0xD9];
        let jpeg_calls = Arc::new(AtomicUsize::new(0));
        let rgb_calls = Arc::new(AtomicUsize::new(0));
        let last_params = Arc::new(Mutex::new(None));
        let drv: Arc<dyn IosDriver> = Arc::new(JpegPassthroughDriver {
            jpeg_bytes: sentinel_jpeg.clone(),
            jpeg_calls: Arc::clone(&jpeg_calls),
            rgb_calls: Arc::clone(&rgb_calls),
            last_params: Arc::clone(&last_params),
        });

        let cfg = IosmuxConfig::default();
        let state = Arc::new(UiServerState {
            phase_manager: HostPhaseManager::from_config(&cfg),
            config: cfg,
            drivers: vec![Arc::clone(&drv)],
            loopback_bind: true,
            bearer_token: None,
            allowed_hosts: vec![],
            ecosystem_cache: Mutex::new(None),
            ecosystem_refresh_lock: Mutex::new(()),
            ecosystem_refresh_pending: AtomicBool::new(false),
            health_cache: Mutex::new(None),
            health_transient_failures: Mutex::new(HashMap::new()),
            health_refresh_lock: Mutex::new(()),
            point_dims_cache: Mutex::new(HashMap::from([(
                "usb-fast-jpeg".to_string(),
                (393.0, 852.0),
            )])),
            point_dims_warmup_attempts: Mutex::new(HashMap::new()),
            screen_inflight: Mutex::new(HashMap::new()),
            ax_inflight: Mutex::new(HashMap::new()),
            mjpeg_stream_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_MJPEG_STREAMS)),
            mjpeg_broadcasters: Mutex::new(HashMap::new()),
        });

        let screen_out =
            capture_screen_once(&state, Arc::clone(&drv), "usb-fast-jpeg".into()).await;
        match screen_out {
            ScreenCaptureOutcome::Image {
                content_type,
                bytes,
                ..
            } => {
                assert_eq!(content_type, "image/jpeg");
                assert_eq!(bytes, sentinel_jpeg);
            }
            ScreenCaptureOutcome::ErrorResponse(_) => panic!("expected passthrough JPEG image"),
        }
        assert_eq!(*last_params.lock().await, Some((720, 78)));

        let mjpeg_out = capture_jpeg_frame(&drv, 540, 65)
            .await
            .expect("capture_jpeg_frame succeeds via passthrough");
        assert_eq!(mjpeg_out, sentinel_jpeg);
        assert_eq!(*last_params.lock().await, Some((540, 65)));
        assert_eq!(jpeg_calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            rgb_calls.load(Ordering::SeqCst),
            0,
            "screenshot_rgb must not be invoked when screenshot_jpeg succeeds"
        );
    }

    #[test]
    fn large_json_responses_gzip_compress_with_vary_header_and_small_payloads_skip_gzip() {
        use flate2::read::GzDecoder;
        use std::io::Read as _;

        let large_payload = json!({
            "version": "0.1.0",
            "devices": (0..12).map(|i| json!({
                "id": format!("sim-device-{i}"),
                "status": "Ready",
                "summary": "Booted simulator device with full runtime telemetry and ecosystem metadata",
                "details": ["transport=ssh", "runtime=iOS-26.2", "control_master=warm"]
            })).collect::<Vec<_>>()
        });
        let raw_len = serde_json::to_vec(&large_payload).unwrap().len();
        assert!(raw_len >= JSON_GZIP_MIN_BYTES);

        let gzip_req = parse_http_request(
            b"GET /api/overview HTTP/1.1\r\nHost: 127.0.0.1:7777\r\nAccept-Encoding: gzip, br\r\n\r\n",
        )
        .unwrap();
        let gzip_resp = json_response_for_request(&gzip_req, 200, "OK", &large_payload);
        let split = gzip_resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = std::str::from_utf8(&gzip_resp[..split]).unwrap();
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(head.lines().any(|l| l == "Content-Encoding: gzip"));
        assert!(head.lines().any(|l| l == "Vary: Accept-Encoding"));
        let body = &gzip_resp[split + 4..];
        assert!(
            body.len() < raw_len / 2,
            "expected >50% gzip compression on large JSON ({} -> {})",
            raw_len,
            body.len()
        );
        let mut decoded = String::new();
        GzDecoder::new(body).read_to_string(&mut decoded).unwrap();
        let parsed: Value = serde_json::from_str(&decoded).unwrap();
        assert_eq!(parsed, large_payload);

        // Plain request without Accept-Encoding returns raw JSON with Vary: Accept-Encoding.
        let plain_req =
            parse_http_request(b"GET /api/overview HTTP/1.1\r\nHost: 127.0.0.1:7777\r\n\r\n")
                .unwrap();
        let plain_resp = json_response_for_request(&plain_req, 200, "OK", &large_payload);
        let psplit = plain_resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .unwrap();
        let phead = std::str::from_utf8(&plain_resp[..psplit]).unwrap();
        assert!(!phead.contains("Content-Encoding: gzip"));
        assert!(phead.lines().any(|l| l == "Vary: Accept-Encoding"));
        assert_eq!(plain_resp[psplit + 4..].len(), raw_len);

        // Explicit gzip;q=0 opts out of compression.
        let optout_req = parse_http_request(
            b"GET /api/overview HTTP/1.1\r\nHost: 127.0.0.1:7777\r\nAccept-Encoding: gzip;q=0\r\n\r\n",
        )
        .unwrap();
        let optout_resp = json_response_for_request(&optout_req, 200, "OK", &large_payload);
        let osplit = optout_resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .unwrap();
        let ohead = std::str::from_utf8(&optout_resp[..osplit]).unwrap();
        assert!(!ohead.contains("Content-Encoding: gzip"));
        assert!(ohead.lines().any(|l| l == "Vary: Accept-Encoding"));

        // Small JSON below threshold skips compression overhead even when gzip is accepted.
        let small_payload = json!({"ok": true});
        let small_resp = json_response_for_request(&gzip_req, 200, "OK", &small_payload);
        let ssplit = small_resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .unwrap();
        let shead = std::str::from_utf8(&small_resp[..ssplit]).unwrap();
        assert!(!shead.contains("Content-Encoding: gzip"));
        assert!(!shead.contains("Vary: Accept-Encoding"));
    }

    #[tokio::test]
    async fn ax_singleflight_coalesces_concurrent_requests_and_warmup_while_preserving_fresh_sequential_and_gzip()
     {
        use std::future::Future;
        use std::path::Path;
        use std::pin::Pin;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use flate2::read::GzDecoder;
        use iosmux_core::{
            AppArtifact, Appearance, AxNode, AxSnapshot, AxSource, DriverCapabilities, FrameMeta,
            HealthReport, RectF32, ScrollDir,
        };
        use std::io::Read as _;
        use tokio::sync::Notify;

        type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

        struct GatedAxDriver {
            calls: Arc<AtomicUsize>,
            entered: Arc<Notify>,
            release: Arc<Notify>,
        }

        impl IosDriver for GatedAxDriver {
            fn id(&self) -> &str {
                "sim-ax-sf"
            }
            fn kind(&self) -> DeviceKind {
                DeviceKind::IpadSim
            }
            fn capabilities(&self) -> DriverCapabilities {
                DriverCapabilities::default()
            }
            fn health_check<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<HealthReport>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async {
                    let mut h =
                        HealthReport::unavailable("sim-ax-sf", DeviceKind::IpadSim, "ready");
                    h.status = HealthStatus::Ready;
                    Ok(h)
                })
            }
            fn prepare<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn install<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 AppArtifact,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<String>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok("com.example.app".into()) })
            }
            fn open<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 str,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn terminate<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 str,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn snapshot_ax<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<AxSnapshot>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                let calls = Arc::clone(&self.calls);
                let entered = Arc::clone(&self.entered);
                let release = Arc::clone(&self.release);
                Box::pin(async move {
                    let seq = calls.fetch_add(1, Ordering::SeqCst) + 1;
                    entered.notify_one();
                    release.notified().await;
                    let nodes: Vec<AxNode> = (0..32)
                        .map(|i| AxNode {
                            ref_id: Some(format!("@e{}", i + 1)),
                            id: format!("btn_{seq}_{i}"),
                            role: "AXButton".into(),
                            label: format!("Action Button {seq}-{i} with descriptive text"),
                            value: None,
                            clickable: true,
                            hittable: None,
                            frame: RectF32 {
                                x: 10.0,
                                y: (i as f32) * 32.0,
                                w: 200.0,
                                h: 30.0,
                            },
                            hidden_content_below: false,
                            activation_point: None,
                            occluded: false,
                            under: None,
                            is_secure: false,
                        })
                        .collect();
                    Ok(AxSnapshot {
                        source: AxSource::Axe,
                        point_width: 1032.0,
                        point_height: 1376.0,
                        front_bundle_id: Some(format!("com.example.seq{seq}")),
                        rev: String::new(),
                        screen_identity: String::new(),
                        nodes,
                    }
                    .finalize())
                })
            }
            fn screenshot<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 Path,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<FrameMeta>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { unreachable!() })
            }
            fn tap<'life0, 'async_trait>(
                &'life0 self,
                _: f32,
                _: f32,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn scroll<'life0, 'async_trait>(
                &'life0 self,
                _: ScrollDir,
                _: f32,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn set_appearance<'life0, 'async_trait>(
                &'life0 self,
                _: Appearance,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn park<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, iosmux_core::Result<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
        }

        let calls = Arc::new(AtomicUsize::new(0));
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let drv: Arc<dyn IosDriver> = Arc::new(GatedAxDriver {
            calls: Arc::clone(&calls),
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
        });
        let cfg = IosmuxConfig::default();
        let state = Arc::new(UiServerState {
            phase_manager: HostPhaseManager::from_config(&cfg),
            config: cfg,
            drivers: vec![Arc::clone(&drv)],
            loopback_bind: true,
            bearer_token: None,
            allowed_hosts: vec![],
            ecosystem_cache: Mutex::new(None),
            ecosystem_refresh_lock: Mutex::new(()),
            ecosystem_refresh_pending: AtomicBool::new(false),
            health_cache: Mutex::new(None),
            health_transient_failures: Mutex::new(HashMap::new()),
            health_refresh_lock: Mutex::new(()),
            point_dims_cache: Mutex::new(HashMap::new()),
            point_dims_warmup_attempts: Mutex::new(HashMap::new()),
            screen_inflight: Mutex::new(HashMap::new()),
            ax_inflight: Mutex::new(HashMap::new()),
            mjpeg_stream_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_MJPEG_STREAMS)),
            mjpeg_broadcasters: Mutex::new(HashMap::new()),
        });

        // 1. Trigger background point_dims warmup first, then fire concurrent gzip + plain `/ax` requests.
        maybe_spawn_point_dims_warmup(&state, Arc::clone(&drv), "sim-ax-sf".into()).await;
        entered.notified().await;

        let req_gzip = parse_http_request(
            b"GET /api/devices/sim-ax-sf/ax HTTP/1.1\r\nHost: 127.0.0.1:7777\r\nAccept-Encoding: gzip\r\n\r\n",
        )
        .unwrap();
        let req_plain = parse_http_request(
            b"GET /api/devices/sim-ax-sf/ax HTTP/1.1\r\nHost: 127.0.0.1:7777\r\n\r\n",
        )
        .unwrap();

        let h1 = tokio::spawn(handle_request(Arc::clone(&state), req_gzip));
        let h2 = tokio::spawn(handle_request(Arc::clone(&state), req_plain));
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "warmup + concurrent /ax requests must coalesce into 1 snapshot_ax() call"
        );
        release.notify_one();

        let (r1, r2) = tokio::join!(h1, h2);
        let r1 = r1.unwrap();
        let r2 = r2.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            state.point_dims_cache.lock().await.get("sim-ax-sf"),
            Some(&(1032.0, 1376.0))
        );

        let s1 = r1.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let h1_str = std::str::from_utf8(&r1[..s1]).unwrap();
        assert!(h1_str.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(h1_str.lines().any(|l| l == "Content-Encoding: gzip"));
        let mut decoded = String::new();
        GzDecoder::new(&r1[s1 + 4..])
            .read_to_string(&mut decoded)
            .unwrap();
        let j1: Value = serde_json::from_str(&decoded).unwrap();

        let s2 = r2.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let h2_str = std::str::from_utf8(&r2[..s2]).unwrap();
        assert!(h2_str.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(!h2_str.contains("Content-Encoding: gzip"));
        let j2: Value = serde_json::from_slice(&r2[s2 + 4..]).unwrap();

        assert_eq!(j1, j2);
        assert_eq!(j1["node_count"], 32);
        assert!(j1["compact"].as_str().unwrap().contains("com.example.seq1"));

        // 2. Sequential request after completion must NOT be served stale; it must invoke snapshot_ax again.
        let req_seq = parse_http_request(
            b"GET /api/devices/sim-ax-sf/ax HTTP/1.1\r\nHost: 127.0.0.1:7777\r\n\r\n",
        )
        .unwrap();
        let h3 = tokio::spawn(handle_request(Arc::clone(&state), req_seq));
        entered.notified().await;
        release.notify_one();
        let r3 = h3.await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        let s3 = r3.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let j3: Value = serde_json::from_slice(&r3[s3 + 4..]).unwrap();
        assert!(j3["compact"].as_str().unwrap().contains("com.example.seq2"));
    }

    #[tokio::test]
    async fn read_full_http_request_rejects_truncated_body_on_premature_eof() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // 1. Content-Length declares 50 bytes, peer sends 10 bytes and half-closes (EOF).
        let client_task = tokio::spawn(async move {
            let mut client = TcpStream::connect(addr).await.unwrap();
            client
                .write_all(
                    b"POST /api/devices/dev1/tap HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 50\r\n\r\n{\"x\":10,\"y",
                )
                .await
                .unwrap();
            client.shutdown().await.unwrap();
        });
        let (mut server_stream, _) = listener.accept().await.unwrap();
        let err = read_full_http_request(&mut server_stream)
            .await
            .expect_err("truncated POST body must fail with 400 Bad Request");
        assert_eq!(
            err,
            Some((400, "Bad Request", "incomplete HTTP request body"))
        );
        client_task.await.unwrap();

        // 2. Incomplete headers before EOF also return 400 Bad Request.
        let client_task2 = tokio::spawn(async move {
            let mut client = TcpStream::connect(addr).await.unwrap();
            client
                .write_all(b"GET /api/overview HTTP/1.1\r\nHost: 127.0.0.1")
                .await
                .unwrap();
            client.shutdown().await.unwrap();
        });
        let (mut server_stream2, _) = listener.accept().await.unwrap();
        let err2 = read_full_http_request(&mut server_stream2)
            .await
            .expect_err("incomplete HTTP headers must fail with 400 Bad Request");
        assert_eq!(
            err2,
            Some((400, "Bad Request", "incomplete HTTP request headers"))
        );
        client_task2.await.unwrap();
    }

    #[tokio::test]
    async fn write_mjpeg_frame_times_out_stalled_reader() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Connect a peer that intentionally NEVER reads from its TCP receive buffer.
        let _stalled_peer = TcpStream::connect(addr).await.unwrap();
        let (mut server_stream, _) = listener.accept().await.unwrap();

        // Deterministically fill kernel send+recv buffers regardless of host tcp_rmem/tcp_wmem
        // tuning until non-blocking writes report WouldBlock, then verify write_mjpeg_frame times out.
        let payload = vec![0xABu8; 64 * 1024];
        for _ in 0..4096 {
            match server_stream.try_write(&payload) {
                Ok(0) => break,
                Ok(_) => continue,
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("unexpected socket write error while filling buffer: {e}"),
            }
        }
        let started = Instant::now();
        let ok =
            write_mjpeg_frame_with_timeout(&mut server_stream, &payload, Duration::from_millis(80))
                .await;
        assert!(
            !ok,
            "stalled MJPEG TCP reader should time out once kernel buffers saturate"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "write timeout took too long: {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn mjpeg_broadcaster_coalesces_concurrent_viewers_and_stops_when_all_disconnect() {
        use std::path::Path;
        use std::sync::atomic::AtomicUsize;

        use iosmux_core::{
            AppArtifact, Appearance, AxSnapshot, DeviceKind, DriverCapabilities, FrameMeta,
            HealthReport, HealthStatus, Result as CoreResult, RgbFrame, ScrollDir,
        };

        type BoxFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

        struct CountingRgbDriver {
            id: String,
            captures: Arc<AtomicUsize>,
        }

        impl IosDriver for CountingRgbDriver {
            fn id(&self) -> &str {
                &self.id
            }
            fn kind(&self) -> DeviceKind {
                DeviceKind::IphoneSim
            }
            fn capabilities(&self) -> DriverCapabilities {
                DriverCapabilities::default()
            }
            fn health_check<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, CoreResult<HealthReport>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                let id = self.id.clone();
                Box::pin(async move {
                    let mut rep = HealthReport::unavailable(&id, DeviceKind::IphoneSim, "ready");
                    rep.status = HealthStatus::Ready;
                    Ok(rep)
                })
            }
            fn prepare<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, CoreResult<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn install<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 AppArtifact,
            ) -> BoxFuture<'async_trait, CoreResult<String>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                let id = self.id.clone();
                Box::pin(async move {
                    Err(IosmuxError::Unsupported {
                        driver: id,
                        op: "install".into(),
                    })
                })
            }
            fn open<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 str,
            ) -> BoxFuture<'async_trait, CoreResult<()>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn terminate<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 str,
            ) -> BoxFuture<'async_trait, CoreResult<()>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn snapshot_ax<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, CoreResult<AxSnapshot>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                let id = self.id.clone();
                Box::pin(async move {
                    Err(IosmuxError::Unsupported {
                        driver: id,
                        op: "snapshot_ax".into(),
                    })
                })
            }
            fn screenshot<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 Path,
            ) -> BoxFuture<'async_trait, CoreResult<FrameMeta>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                let id = self.id.clone();
                Box::pin(async move {
                    Err(IosmuxError::Unsupported {
                        driver: id,
                        op: "screenshot".into(),
                    })
                })
            }
            fn screenshot_rgb<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, CoreResult<Option<RgbFrame>>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                let captures = Arc::clone(&self.captures);
                Box::pin(async move {
                    let seq = captures.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    let w = 64u32;
                    let h = 64u32;
                    let mut rgb = vec![0u8; (w * h * 3) as usize];
                    for chunk in rgb.as_chunks_mut::<3>().0 {
                        chunk[0] = ((seq * 41) % 255) as u8;
                        chunk[1] = 120;
                        chunk[2] = 210;
                    }
                    Ok(Some(RgbFrame {
                        width: w,
                        height: h,
                        rgb,
                    }))
                })
            }
            fn tap<'life0, 'async_trait>(
                &'life0 self,
                _: f32,
                _: f32,
            ) -> BoxFuture<'async_trait, CoreResult<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn scroll<'life0, 'async_trait>(
                &'life0 self,
                _: ScrollDir,
                _: f32,
            ) -> BoxFuture<'async_trait, CoreResult<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn set_appearance<'life0, 'async_trait>(
                &'life0 self,
                _: Appearance,
            ) -> BoxFuture<'async_trait, CoreResult<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn park<'life0, 'async_trait>(&'life0 self) -> BoxFuture<'async_trait, CoreResult<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
        }

        let captures = Arc::new(AtomicUsize::new(0));
        let cfg = IosmuxConfig::default();
        let state = Arc::new(UiServerState {
            phase_manager: HostPhaseManager::from_config(&cfg),
            config: cfg,
            drivers: vec![Arc::new(CountingRgbDriver {
                id: "coalesce-dev".into(),
                captures: Arc::clone(&captures),
            })],
            loopback_bind: true,
            bearer_token: None,
            allowed_hosts: vec![],
            ecosystem_cache: Mutex::new(None),
            ecosystem_refresh_lock: Mutex::new(()),
            ecosystem_refresh_pending: AtomicBool::new(false),
            health_cache: Mutex::new(None),
            health_transient_failures: Mutex::new(HashMap::new()),
            health_refresh_lock: Mutex::new(()),
            point_dims_cache: Mutex::new(HashMap::new()),
            point_dims_warmup_attempts: Mutex::new(HashMap::new()),
            screen_inflight: Mutex::new(HashMap::new()),
            ax_inflight: Mutex::new(HashMap::new()),
            mjpeg_stream_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_MJPEG_STREAMS)),
            mjpeg_broadcasters: Mutex::new(HashMap::new()),
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_state = Arc::clone(&state);
        let server_task = tokio::spawn(async move {
            for _ in 0..4 {
                if let Ok((stream, _)) = listener.accept().await {
                    let st = Arc::clone(&accept_state);
                    tokio::spawn(async move {
                        serve_connection(st, stream).await;
                    });
                }
            }
        });

        // Launch 4 concurrent MJPEG viewers targeting identical (device, max_width, quality, fps).
        let mut viewer_tasks = Vec::new();
        for _ in 0..4 {
            viewer_tasks.push(tokio::spawn(async move {
                let mut client = TcpStream::connect(addr).await.unwrap();
                let req = format!(
                    "GET /api/devices/coalesce-dev/stream.mjpeg?fps=10&quality=65&max_width=320 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                    addr.port()
                );
                client.write_all(req.as_bytes()).await.unwrap();

                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let deadline = Instant::now() + Duration::from_secs(3);
                let mut frames_seen = 0usize;
                while Instant::now() < deadline && frames_seen < 2 {
                    let n = tokio::time::timeout(Duration::from_millis(800), client.read(&mut tmp))
                        .await
                        .unwrap()
                        .unwrap();
                    assert!(n > 0, "viewer stream closed prematurely");
                    buf.extend_from_slice(&tmp[..n]);
                    frames_seen = buf
                        .windows(b"--iosmuxframe\r\n".len())
                        .filter(|w| *w == b"--iosmuxframe\r\n")
                        .count();
                }
                assert!(
                    frames_seen >= 2,
                    "viewer expected >=2 frames, got {frames_seen}"
                );
                frames_seen
            }));
        }

        let mut total_delivered = 0usize;
        for h in viewer_tasks {
            total_delivered += h.await.unwrap();
        }
        let total_captures = captures.load(Ordering::SeqCst);
        // 4 viewers each received >=2 frames (>=8 delivered frames), but shared 1 producer task.
        assert!(
            total_delivered >= 8,
            "expected >=8 total delivered frames, got {total_delivered}"
        );
        assert!(
            total_captures < total_delivered,
            "expected coalesced captures ({total_captures}) < total delivered frames ({total_delivered})"
        );

        // After all viewers disconnect, broadcaster map must drain and producer must stop capturing.
        let drain_deadline = Instant::now() + Duration::from_secs(2);
        while !state.mjpeg_broadcasters.lock().await.is_empty() && Instant::now() < drain_deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            state.mjpeg_broadcasters.lock().await.is_empty(),
            "MJPEG broadcaster entry should be cleaned up once all viewers disconnect"
        );
        let settled_captures = captures.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(
            captures.load(Ordering::SeqCst),
            settled_captures,
            "producer task must stop capturing after all viewers disconnect"
        );

        let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
    }

    #[tokio::test]
    async fn mjpeg_stream_closes_immediately_on_unexpected_client_payload() {
        use std::path::Path;

        use iosmux_core::{
            AppArtifact, Appearance, AxSnapshot, DeviceKind, DriverCapabilities, FrameMeta,
            HealthReport, HealthStatus, Result as CoreResult, RgbFrame, ScrollDir,
        };

        type BoxFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

        struct SimpleRgbDriver {
            id: String,
        }

        impl IosDriver for SimpleRgbDriver {
            fn id(&self) -> &str {
                &self.id
            }
            fn kind(&self) -> DeviceKind {
                DeviceKind::IphoneSim
            }
            fn capabilities(&self) -> DriverCapabilities {
                DriverCapabilities::default()
            }
            fn health_check<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, CoreResult<HealthReport>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                let id = self.id.clone();
                Box::pin(async move {
                    let mut rep = HealthReport::unavailable(&id, DeviceKind::IphoneSim, "ready");
                    rep.status = HealthStatus::Ready;
                    Ok(rep)
                })
            }
            fn prepare<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, CoreResult<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn install<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 AppArtifact,
            ) -> BoxFuture<'async_trait, CoreResult<String>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                let id = self.id.clone();
                Box::pin(async move {
                    Err(IosmuxError::Unsupported {
                        driver: id,
                        op: "install".into(),
                    })
                })
            }
            fn open<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 str,
            ) -> BoxFuture<'async_trait, CoreResult<()>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn terminate<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 str,
            ) -> BoxFuture<'async_trait, CoreResult<()>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn snapshot_ax<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, CoreResult<AxSnapshot>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                let id = self.id.clone();
                Box::pin(async move {
                    Err(IosmuxError::Unsupported {
                        driver: id,
                        op: "snapshot_ax".into(),
                    })
                })
            }
            fn screenshot<'life0, 'life1, 'async_trait>(
                &'life0 self,
                _: &'life1 Path,
            ) -> BoxFuture<'async_trait, CoreResult<FrameMeta>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                let id = self.id.clone();
                Box::pin(async move {
                    Err(IosmuxError::Unsupported {
                        driver: id,
                        op: "screenshot".into(),
                    })
                })
            }
            fn screenshot_rgb<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, CoreResult<Option<RgbFrame>>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async {
                    Ok(Some(RgbFrame {
                        width: 32,
                        height: 32,
                        rgb: vec![90u8; 32 * 32 * 3],
                    }))
                })
            }
            fn tap<'life0, 'async_trait>(
                &'life0 self,
                _: f32,
                _: f32,
            ) -> BoxFuture<'async_trait, CoreResult<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn scroll<'life0, 'async_trait>(
                &'life0 self,
                _: ScrollDir,
                _: f32,
            ) -> BoxFuture<'async_trait, CoreResult<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn set_appearance<'life0, 'async_trait>(
                &'life0 self,
                _: Appearance,
            ) -> BoxFuture<'async_trait, CoreResult<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
            fn park<'life0, 'async_trait>(&'life0 self) -> BoxFuture<'async_trait, CoreResult<()>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async { Ok(()) })
            }
        }

        let cfg = IosmuxConfig::default();
        let state = Arc::new(UiServerState {
            phase_manager: HostPhaseManager::from_config(&cfg),
            config: cfg,
            drivers: vec![Arc::new(SimpleRgbDriver {
                id: "payload-dev".into(),
            })],
            loopback_bind: true,
            bearer_token: None,
            allowed_hosts: vec![],
            ecosystem_cache: Mutex::new(None),
            ecosystem_refresh_lock: Mutex::new(()),
            ecosystem_refresh_pending: AtomicBool::new(false),
            health_cache: Mutex::new(None),
            health_transient_failures: Mutex::new(HashMap::new()),
            health_refresh_lock: Mutex::new(()),
            point_dims_cache: Mutex::new(HashMap::new()),
            point_dims_warmup_attempts: Mutex::new(HashMap::new()),
            screen_inflight: Mutex::new(HashMap::new()),
            ax_inflight: Mutex::new(HashMap::new()),
            mjpeg_stream_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_MJPEG_STREAMS)),
            mjpeg_broadcasters: Mutex::new(HashMap::new()),
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_state = Arc::clone(&state);
        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            serve_connection(server_state, stream).await;
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "GET /api/devices/payload-dev/stream.mjpeg?fps=6 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            addr.port()
        );
        client.write_all(req.as_bytes()).await.unwrap();

        // Read until the first MJPEG frame arrives.
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline
            && !buf
                .windows(b"--iosmuxframe\r\n".len())
                .any(|w| w == b"--iosmuxframe\r\n")
        {
            let n = tokio::time::timeout(Duration::from_millis(800), client.read(&mut tmp))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0);
            buf.extend_from_slice(&tmp[..n]);
        }

        // Send unexpected client payload on the server-push GET MJPEG stream.
        client
            .write_all(b"unexpected-client-payload-spam")
            .await
            .unwrap();

        // Server must close the connection promptly rather than spinning/starving.
        let close_deadline = Instant::now() + Duration::from_secs(2);
        let mut saw_eof = false;
        while Instant::now() < close_deadline {
            match tokio::time::timeout(Duration::from_millis(500), client.read(&mut tmp)).await {
                Ok(Ok(0)) | Ok(Err(_)) => {
                    saw_eof = true;
                    break;
                }
                Ok(Ok(_)) => continue,
                Err(_) => break,
            }
        }
        assert!(
            saw_eof,
            "MJPEG server must close stream on unexpected client payload"
        );
        tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            state.mjpeg_stream_slots.available_permits(),
            MAX_CONCURRENT_MJPEG_STREAMS,
            "stream permit must be released after closing on unexpected client payload"
        );
    }
}
