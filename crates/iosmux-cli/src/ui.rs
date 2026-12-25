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
use std::io::Cursor;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use image::codecs::jpeg::JpegEncoder;
use image::{ExtendedColorType, ImageEncoder};
pub use iosmux_core::http_util::is_loopback_host;
use iosmux_core::http_util::{
    check_bearer_auth, is_allowed_host_header_with_allowlist, is_allowed_origin_with_allowlist,
    normalize_allowed_hosts, percent_decode,
};
use iosmux_core::{
    DeviceConfig, DeviceKind, EcosystemReport, HealthReport, HostConfig, HostPhaseManager,
    HostProviderKind, HostTransport, IosDriver, IosmuxConfig, LeaseManager, ServiceBackend,
    ServiceStartSpec, downscale_rgb, list_managed_services, probe_ecosystem_multi_host,
    start_managed_service, stop_managed_service,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore};

const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_HEADERS: usize = 64;
const MAX_CONCURRENT_CONNS: usize = 256;
pub const MAX_CONCURRENT_MJPEG_STREAMS: usize = 8;
const MJPEG_DEFAULT_FPS: u8 = 6;
const MJPEG_DEFAULT_QUALITY: u8 = 72;
const MJPEG_DEFAULT_MAX_WIDTH: u32 = 720;
const MJPEG_MAX_CONSECUTIVE_ERRORS: usize = 5;
const REQUEST_TOTAL_TIMEOUT: Duration = Duration::from_secs(10);
const HEALTH_CACHE_FRESH_TTL: Duration = Duration::from_secs(12);
const HEALTH_CACHE_STALE_TTL: Duration = Duration::from_secs(60);
const ECOSYSTEM_CACHE_FRESH_TTL: Duration = Duration::from_secs(300);
const ECOSYSTEM_CACHE_STALE_TTL: Duration = Duration::from_secs(3600);
const SLOW_REQUEST_LOG_THRESHOLD: Duration = Duration::from_secs(1);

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
    pub health_cache: Mutex<Option<(Instant, Vec<HealthReport>)>>,
    pub health_refresh_lock: Mutex<()>,
    pub point_dims_cache: Mutex<HashMap<String, (f32, f32)>>,
    pub mjpeg_stream_slots: Arc<Semaphore>,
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
    let mut header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n",
        body.len()
    );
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

pub fn build_http_response(status: u16, reason: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
    build_http_response_with_headers(status, reason, content_type, &[], body)
}

fn json_response(status: u16, reason: &str, val: &Value) -> Vec<u8> {
    let body = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    build_http_response(status, reason, "application/json; charset=utf-8", &body)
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
        if let Some(pos) = header_end
            && buf.len() >= pos + 4 + content_len
        {
            buf.truncate(pos + 4 + content_len);
            break;
        }
    }
    if buf.is_empty() {
        return Err(None);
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
    let mut guard = state.health_cache.lock().await;
    *guard = Some((Instant::now(), out.clone()));
    out
}

async fn get_health_reports(state: &Arc<UiServerState>, force: bool) -> Vec<HealthReport> {
    if !force {
        let cached = {
            let guard = state.health_cache.lock().await;
            guard
                .as_ref()
                .map(|(ts, reports)| (ts.elapsed(), reports.clone()))
        };
        if let Some((age, reports)) = cached {
            if age < HEALTH_CACHE_FRESH_TTL {
                return reports;
            }
            if age < HEALTH_CACHE_STALE_TTL {
                // Stale-while-revalidate: serve cached snapshot immediately and trigger at most
                // one singleflight background refresh so periodic UI polls never block for seconds.
                let st = Arc::clone(state);
                tokio::spawn(async move {
                    if let Ok(_guard) = st.health_refresh_lock.try_lock() {
                        let still_stale = {
                            let cache = st.health_cache.lock().await;
                            cache
                                .as_ref()
                                .is_none_or(|(ts, _)| ts.elapsed() >= HEALTH_CACHE_FRESH_TTL)
                        };
                        if still_stale {
                            let out = probe_all_health_reports(&st.drivers).await;
                            let mut cache = st.health_cache.lock().await;
                            *cache = Some((Instant::now(), out));
                        }
                    }
                });
                return reports;
            }
        }
    }
    refresh_health_reports_locked(state, force).await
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
    let age = ts.elapsed();
    if age < ECOSYSTEM_CACHE_FRESH_TTL {
        CachedEcosystem::Fresh(rep.clone())
    } else if age < ECOSYSTEM_CACHE_STALE_TTL {
        CachedEcosystem::Stale(rep.clone())
    } else {
        CachedEcosystem::Miss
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
    // ecosystem snapshots immediately and run any ecosystem refresh *after* health_check
    // finishes so it reuses the warm ControlMaster without causing 12s health timeouts.
    match peek_ecosystem_cache(state, force).await {
        CachedEcosystem::Fresh(rep) => (get_health_reports(state, force).await, Some(rep)),
        CachedEcosystem::Stale(rep) => {
            let health = get_health_reports(state, force).await;
            spawn_ecosystem_background_refresh(state);
            (health, Some(rep))
        }
        CachedEcosystem::Miss => {
            let health = get_health_reports(state, force).await;
            let eco = refresh_ecosystem_report_locked(state, force).await;
            (health, Some(eco))
        }
    }
}

async fn handle_request(state: Arc<UiServerState>, req: ParsedHttpRequest) -> Vec<u8> {
    if let Some(err_resp) = check_request_security(&state, &req) {
        return err_resp;
    }
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") | ("GET", "/index.html") => {
            build_http_response(200, "OK", "text/html; charset=utf-8", INDEX_HTML.as_bytes())
        }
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

            json_response(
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
                        let cached_dims = state.point_dims_cache.lock().await.get(&dev_id).copied();
                        let (rgb_res, (pw, ph)) = if let Some(dims) = cached_dims {
                            (drv.screenshot_rgb().await, dims)
                        } else {
                            let (rgb, ax) = tokio::join!(drv.screenshot_rgb(), drv.snapshot_ax());
                            let dims = match ax {
                                Ok(snap) if snap.point_width > 0.0 && snap.point_height > 0.0 => {
                                    let d = (snap.point_width, snap.point_height);
                                    state
                                        .point_dims_cache
                                        .lock()
                                        .await
                                        .insert(dev_id.clone(), d);
                                    d
                                }
                                _ => default_point_size_for_kind(drv.kind()),
                            };
                            (rgb, dims)
                        };
                        let extra_headers = [
                            ("X-Screen-Point-Width", format!("{pw:.1}")),
                            ("X-Screen-Point-Height", format!("{ph:.1}")),
                        ];
                        if let Ok(Some(frame)) = rgb_res {
                            let jpeg = tokio::task::spawn_blocking(move || {
                                let (dw, dh, scaled) =
                                    downscale_rgb(frame.width, frame.height, &frame.rgb, 720);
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
                                return build_http_response_with_headers(
                                    200,
                                    "OK",
                                    "image/jpeg",
                                    &extra_headers,
                                    &bytes,
                                );
                            }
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
                                    Ok(Ok(png)) => build_http_response_with_headers(
                                        200,
                                        "OK",
                                        "image/png",
                                        &extra_headers,
                                        &png,
                                    ),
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
                            Err(e) => {
                                let _ = tokio::fs::remove_file(&tmp_png).await;
                                json_response(502, "Bad Gateway", &json!({"error": e.to_string()}))
                            }
                        }
                    }
                    ("GET", "ax") => match drv.snapshot_ax().await {
                        Ok(snap) => {
                            if snap.point_width > 0.0 && snap.point_height > 0.0 {
                                state
                                    .point_dims_cache
                                    .lock()
                                    .await
                                    .insert(dev_id.clone(), (snap.point_width, snap.point_height));
                            }
                            json_response(
                                200,
                                "OK",
                                &json!({
                                    "device_id": dev_id,
                                    "point_width": snap.point_width,
                                    "point_height": snap.point_height,
                                    "node_count": snap.nodes.len(),
                                    "compact": snap.to_compact_text(false, Some(80)),
                                }),
                            )
                        }
                        Err(e) => {
                            json_response(502, "Bad Gateway", &json!({"error": e.to_string()}))
                        }
                    },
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
                        match drv.tap(x, y).await {
                            Ok(()) => {
                                json_response(200, "OK", &json!({"ok": true, "x": x, "y": y}))
                            }
                            Err(e) => {
                                json_response(502, "Bad Gateway", &json!({"error": e.to_string()}))
                            }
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

/// Capture one frame from `drv`, downscale to `max_width`, and encode as JPEG.
async fn capture_jpeg_frame(
    drv: &Arc<dyn IosDriver>,
    max_width: u32,
    quality: u8,
) -> std::result::Result<Vec<u8>, String> {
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
            .map_err(|e| e.to_string())??;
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
            drv.screenshot(&tmp_png).await.map_err(|e| e.to_string())?;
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
            .map_err(|e| e.to_string())?
        }
        Err(e) => Err(e.to_string()),
    }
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
        let _ = stream.write_all(&err_resp).await;
        return status;
    }
    let Some(drv) = state.drivers.iter().find(|d| d.id() == dev_id).cloned() else {
        let resp = json_response(
            404,
            "Not Found",
            &json!({"error": format!("device `{dev_id}` not found")}),
        );
        let _ = stream.write_all(&resp).await;
        return 404;
    };
    let Ok(_stream_permit) = Arc::clone(&state.mjpeg_stream_slots).try_acquire_owned() else {
        let resp = json_response(
            503,
            "Service Unavailable",
            &json!({"error": format!("too many concurrent MJPEG streams (limit {MAX_CONCURRENT_MJPEG_STREAMS})")}),
        );
        let _ = stream.write_all(&resp).await;
        return 503;
    };

    let params = parse_mjpeg_stream_params(&req.query);
    let headers = concat!(
        "HTTP/1.1 200 OK\r\n",
        "Content-Type: multipart/x-mixed-replace; boundary=iosmuxframe\r\n",
        "Cache-Control: no-store, no-cache, must-revalidate\r\n",
        "Pragma: no-cache\r\n",
        "X-Content-Type-Options: nosniff\r\n",
        "Connection: close\r\n",
        "\r\n"
    );
    if stream.write_all(headers.as_bytes()).await.is_err() || stream.flush().await.is_err() {
        return 200;
    }

    let frame_interval = Duration::from_millis(1000 / u64::from(params.fps));
    let mut consecutive_errors = 0usize;
    let mut drain_buf = [0u8; 64];

    loop {
        let tick_start = Instant::now();
        match capture_jpeg_frame(&drv, params.max_width, params.quality).await {
            Ok(jpeg) => {
                consecutive_errors = 0;
                let part_head = format!(
                    "--iosmuxframe\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\n\r\n",
                    jpeg.len()
                );
                if stream.write_all(part_head.as_bytes()).await.is_err()
                    || stream.write_all(&jpeg).await.is_err()
                    || stream.write_all(b"\r\n").await.is_err()
                    || stream.flush().await.is_err()
                {
                    break;
                }
            }
            Err(_) => {
                consecutive_errors += 1;
                if consecutive_errors >= MJPEG_MAX_CONSECUTIVE_ERRORS {
                    break;
                }
            }
        }

        let remaining = frame_interval.saturating_sub(tick_start.elapsed());
        if !remaining.is_zero() {
            tokio::select! {
                biased;
                read_res = stream.read(&mut drain_buf) => {
                    match read_res {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
                _ = tokio::time::sleep(remaining) => {}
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
        health_cache: Mutex::new(None),
        health_refresh_lock: Mutex::new(()),
        point_dims_cache: Mutex::new(HashMap::new()),
        mjpeg_stream_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_MJPEG_STREAMS)),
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

const INDEX_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="color-scheme" content="light dark" />
<title>iosmux</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 30 30'%3E%3Cg fill='none' stroke='%23808080' stroke-width='2.4'%3E%3Crect x='8.2' y='1.2' width='13.6' height='27.6' rx='4'/%3E%3Crect x='1.2' y='8.2' width='27.6' height='13.6' rx='4'/%3E%3C/g%3E%3Crect x='10.6' y='10.6' width='8.8' height='8.8' rx='1.2' fill='%23e6007a'/%3E%3C/svg%3E" />
<style>
  :root {
    color-scheme: light dark;
    --band: light-dark(#f3f3f3, #111316);
    --panel: light-dark(#fcfcfc, #15171a);
    --booth: light-dark(#d3d3d3, #1c1e22);   /* top of the stage; the selected cell runs into it */
    --floor: light-dark(#d3d3d3, #0a0b0d);
    --glow: light-dark(transparent, rgb(206 212 224 / .1));
    --grain: light-dark(transparent, rgb(255 255 255 / .022)); /* dithers the falloff; too fine to read as texture */
    --well: light-dark(#ededed, #0e0f12);
    --key: light-dark(#ffffff, #24272c);
    --key-hover: light-dark(#f0f0f0, #2e3238);
    --hover: light-dark(#ededed, rgb(255 255 255 / .035));
    --ink: light-dark(#141414, #eceef1);
    --ink-2: light-dark(#474747, #b4b9c1);
    --ink-3: light-dark(#666666, #8d939d);
    --rule: light-dark(#dedede, rgb(255 255 255 / .08));
    --edge: light-dark(#b9b9b9, rgb(255 255 255 / .13));
    --line: light-dark(#b9b9b9, rgb(255 255 255 / .3));       /* link underlines */
    --hair: light-dark(transparent, rgb(255 255 255 / .08));  /* framing only the dark theme needs */
    --lift: light-dark(transparent, rgb(255 255 255 / .07));  /* light caught by a raised top edge */
    --press: light-dark(rgb(0 0 0 / .16), rgb(0 0 0 / .5));
    --cta: light-dark(#141414, #bdc2ca);
    --cta-hover: light-dark(#474747, #d2d6dc);
    --cta-ink: light-dark(#fcfcfc, #101215);
    --touch: light-dark(#d1006b, #ff69ae);
    --ok: light-dark(#0b5c30, #5fd59a);
    --warn: light-dark(#7a4700, #efb655);
    --bad: light-dark(#a11c15, #ff958b);
    /* hardware: every body is lit from above by the same soft light */
    --m-hi: light-dark(#a6a7aa, #d6d5d2);
    --m-soft: light-dark(#999a9d, #b0afad);
    --m: light-dark(#8a8c8f, #8a8987);
    --m-lo: light-dark(#696b6e, #4c4b4b);
    --rim-hi: light-dark(#828487, #f3f2ef);
    --rim: light-dark(#6f7174, #969593);
    --rim-lo: light-dark(#595b5e, #5e5d5d);
    --strap: light-dark(#a9a9a9, #303338);
    --strap-lo: light-dark(#8f8f8f, #191a1d);
    --sans: system-ui, -apple-system, "SF Pro Text", "Segoe UI Variable Text", "Segoe UI", Roboto, "Noto Sans", sans-serif;
    --mono: ui-monospace, "SF Mono", SFMono-Regular, Menlo, "Cascadia Code", "JetBrains Mono", "Noto Sans Mono", "DejaVu Sans Mono", monospace;
  }
  :root[data-theme="light"] { color-scheme: light; }
  :root[data-theme="dark"] { color-scheme: dark; }

  *, *::before, *::after { box-sizing: border-box; }
  html { height: 100%; -webkit-text-size-adjust: 100%; }
  body {
    margin: 0;
    height: 100dvh;
    display: grid;
    grid-template-columns: auto minmax(0, 1fr) clamp(364px, 30vw, 460px);
    grid-template-rows: 48px auto minmax(380px, 1fr);
    grid-template-areas: "brand lineup util" "brand lineup panel" "stage stage panel";
    background: var(--band);
    color: var(--ink);
    font: 400 13px/1.45 var(--sans);
    font-variant-numeric: tabular-nums;
    -webkit-font-smoothing: antialiased;
  }
  h1, h2, h3, h4, p, ul, dl, dd { margin: 0; padding: 0; }
  ul { list-style: none; }
  button, input, select { font: inherit; color: inherit; }
  button, select { cursor: pointer; }
  a { color: inherit; text-underline-offset: 3px; text-decoration-color: var(--line); }
  a:hover { text-decoration-color: currentColor; }
  [hidden] { display: none !important; }
  :focus-visible { outline: 2px solid var(--ink); outline-offset: 2px; }
  svg.ic { width: 16px; height: 16px; flex: none; fill: none; stroke: currentColor; stroke-width: 1.6; stroke-linecap: round; stroke-linejoin: round; }
  .mono { font-family: var(--mono); font-size: 12px; }
  .sr { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
  .scroll { overflow: auto; scrollbar-width: thin; scrollbar-color: var(--edge) transparent; overscroll-behavior: contain; }

  /* ---- keys (buttons) */
  .btn {
    display: inline-flex; align-items: center; justify-content: center; gap: 7px;
    height: 32px; padding: 0 12px;
    border: 1px solid var(--edge); border-radius: 7px;
    background: var(--key);
    box-shadow: 0 1px 0 var(--press), inset 0 1px 0 var(--lift);
    font-weight: 500; line-height: 1; white-space: nowrap; text-decoration: none;
    transition: background-color .12s;
  }
  .btn:hover { background: var(--key-hover); }
  .btn:active { transform: translateY(1px); box-shadow: none; }
  .btn.primary { background: var(--cta) linear-gradient(light-dark(transparent, rgb(255 255 255 / .24)), transparent) border-box; border-color: light-dark(#141414, transparent); color: var(--cta-ink); }
  .btn.primary:hover { background-color: var(--cta-hover); border-color: light-dark(#474747, transparent); }
  .btn.small { height: 26px; padding: 0 9px; font-size: 12px; border-radius: 6px; }
  .btn.square { width: 32px; padding: 0; }
  .btn.armed { background: var(--bad); border-color: var(--bad); color: var(--panel); }
  .btn[aria-disabled="true"] { opacity: .6; cursor: default; }
  .btn kbd { font: 500 11px/1 var(--mono); opacity: .75; }
  .btn.live[aria-pressed="true"] {
    background: light-dark(#e6f5ec, rgb(95 213 154 / .13));
    border-color: light-dark(#0b5c30, rgb(95 213 154 / .42));
    box-shadow: 0 1px 0 var(--press), inset 0 1px 0 light-dark(transparent, rgb(95 213 154 / .16));
    color: var(--ok);
  }
  .btn.live[aria-pressed="true"]:hover {
    background: light-dark(#d8efe1, rgb(95 213 154 / .2));
    border-color: light-dark(#0b5c30, rgb(95 213 154 / .58));
  }
  .live-dot {
    width: 7px; height: 7px; border-radius: 50%; flex: none;
    background: var(--ink-3);
  }
  .btn.live[aria-pressed="true"] .live-dot {
    background: currentColor;
    box-shadow: 0 0 0 2px color-mix(in srgb, currentColor 28%, transparent);
    animation: live-pulse 1.6s ease-in-out infinite;
  }
  @keyframes live-pulse { 0%, 100% { opacity: 1; } 50% { opacity: .45; } }
  select.fps { padding: 0 8px; font-variant-numeric: tabular-nums; }
  select.fps option { background: var(--panel); color: var(--ink); }
  .spin { animation: spin .8s linear infinite; }
  @keyframes spin { to { transform: rotate(360deg); } }

  /* ---- brand + sync */
  .brand { grid-area: brand; box-shadow: inset 0 -1px 0 var(--hair); padding: 14px 26px 14px 20px; display: flex; flex-direction: column; }
  .brand svg { width: 30px; height: 30px; margin-bottom: 8px; }
  .brand h1 { font-size: 21px; line-height: 1; font-weight: 750; letter-spacing: -.035em; }
  .brand p { margin-top: 6px; color: var(--ink-3); font-size: 12px; }
  .util {
    grid-area: util; display: flex; align-items: center; gap: 6px;
    padding: 0 12px 0 18px; background: var(--panel); border-left: 1px solid var(--rule);
  }
  .util p { flex: 1; min-width: 0; color: var(--ink-3); font-size: 12px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .util p.bad { color: var(--bad); }
  .util .btn { border-color: transparent; background: none; box-shadow: none; }
  .util .btn:hover { background: light-dark(#ededed, rgb(255 255 255 / .07)); }

  /* ---- lineup: one shelf per host, devices standing on it */
  .lineup { grid-area: lineup; display: flex; align-items: stretch; min-width: 0; box-shadow: inset 0 -1px 0 var(--hair); }
  .lineup > .blank { align-self: center; padding: 24px; color: var(--ink-2); max-width: 60ch; }
  .rack { flex: var(--n) 1 calc(var(--n) * 90px); min-width: 0; display: flex; flex-direction: column; border-left: 1px solid var(--rule); }
  .rack > header { display: flex; align-items: center; gap: 8px; height: 30px; padding: 4px 10px 0; font-size: 12px; color: var(--ink-3); white-space: nowrap; overflow: hidden; }
  .rack > header b { flex: none; max-width: 100%; color: var(--ink-2); font-weight: 600; overflow: hidden; text-overflow: ellipsis; }
  .rack > header .pips { flex: none; }
  .rack > header > span:last-child { min-width: 0; overflow: hidden; text-overflow: ellipsis; }
  .rack > header .busy { color: var(--warn); }
  .pips { display: inline-flex; gap: 3px; }
  .pips i { width: 11px; height: 7px; border: 1px solid var(--ink-3); border-radius: 2px; }
  .pips i.on { background: var(--warn); border-color: var(--warn); }
  .cells { flex: 1; display: grid; grid-template-columns: repeat(auto-fit, minmax(88px, 1fr)); }
  .cell { display: flex; flex-direction: column; justify-content: flex-start; min-width: 0; padding: 8px 0 11px; border: 0; border-radius: 6px 6px 0 0; background: none; text-align: center; }
  .cell:hover { background: light-dark(rgb(0 0 0 / .045), rgb(255 255 255 / .05)); }
  .cell[aria-pressed="true"] { background: linear-gradient(light-dark(#d3d3d3, #17191d), var(--booth) 70%); box-shadow: inset 0 1px 0 light-dark(transparent, rgb(255 255 255 / .1)); }
  .cell:focus-visible { outline-offset: -3px; }
  .sil { display: flex; align-items: flex-end; justify-content: center; border-bottom: 1px solid var(--edge); }
  .sil svg { display: block; overflow: visible; }
  .cell .nm { margin: 7px 5px 0; font-weight: 600; font-size: 12.5px; line-height: 1.3; overflow-wrap: anywhere; display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden; }
  .cell .st { display: flex; align-items: center; justify-content: center; gap: 4px; font-size: 12px; line-height: 1.35; color: var(--ink-3); }
  .cell[aria-pressed="true"] .st { color: var(--ink-2); }
  .cell .st svg { width: 11px; height: 11px; stroke-width: 2; }
  /* paint-order puts the stroke outside the body: a crisp 1px machined rim in the dark theme */
  .g-body { fill: light-dark(#a2a2a2, #1a1c20); stroke: light-dark(transparent, #4d525b); stroke-width: 2; paint-order: stroke; vector-effect: non-scaling-stroke; }
  .g-scr { fill: light-dark(#8e8e8e, #2b2e33); }
  .g-strap { fill: light-dark(#c2c2c2, #2b2e34); }
  .cell[aria-pressed="true"] .g-body { fill: light-dark(#5b5b5b, #1a1c20); stroke: light-dark(transparent, #8f959f); }
  .cell[aria-pressed="true"] .g-scr { fill: light-dark(#474747, #444952); }
  .cell[aria-pressed="true"] .g-strap { fill: light-dark(#a0a0a0, #41454d); }
  .cell.is-ready .g-body, .cell.is-degraded .g-body, .cell.is-unavailable .g-body { fill: light-dark(#1c1c1c, #0c0d0f); stroke: light-dark(transparent, #737983); }
  .cell.is-ready .g-scr { fill: url(#s-ok); }
  .cell.is-degraded .g-scr { fill: url(#s-warn); }
  .cell.is-unavailable .g-scr { fill: url(#s-bad); }
  .cell.is-ready .st, .is-ready.tone { color: var(--ok) !important; }
  .cell.is-degraded .st, .is-degraded.tone { color: var(--warn) !important; }
  .cell.is-unavailable .st, .is-unavailable.tone { color: var(--bad) !important; }

  /* ---- stage: neutral viewing booth. Dark theme: overhead softbox, lit at the top, falling off to the floor */
  .stage { grid-area: stage; position: relative; overflow: clip; display: flex; flex-direction: column; min-width: 0; min-height: 0;
    background: radial-gradient(ellipse 58% 47% at 50% 49%, var(--glow), transparent), linear-gradient(var(--booth) 40px, var(--floor)); }
  .stage-bar { display: flex; align-items: center; flex-wrap: wrap; gap: 10px 16px; padding: 10px 16px 6px 20px; min-height: 54px; }
  .ident { flex: 1; min-width: 0; }
  .ident h2 { font-size: 17px; line-height: 1.25; font-weight: 650; letter-spacing: -.012em; }
  .ident p { color: var(--ink-2); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .acts { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
  .canvas { flex: 1; min-height: 0; position: relative; margin: 6px 16px 4px; }
  .canvas::before { content: ""; position: absolute; inset: -6px -16px -38px; pointer-events: none; background: linear-gradient(transparent, var(--grain) 90px); mask: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='160' height='160'%3E%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='.9' numOctaves='2' stitchTiles='stitch'/%3E%3C/filter%3E%3Crect width='160' height='160' filter='url(%23n)'/%3E%3C/svg%3E"); }
  .device { position: absolute; left: 50%; top: 50%; transform: translate(-50%, -50%); }
  .device > svg { position: absolute; inset: 0; width: 100%; height: 100%; filter: drop-shadow(0 1px 1.5px light-dark(rgb(0 0 0 / .22), rgb(0 0 0 / .7))) drop-shadow(0 16px 20px light-dark(rgb(0 0 0 / .22), rgb(0 0 0 / .55))); }
  .screen { position: absolute; overflow: hidden; background: #000; color: #f2f2f2; cursor: pointer; touch-action: manipulation; user-select: none; -webkit-user-select: none; }
  .screen:focus-visible { outline: 3px solid var(--touch); outline-offset: 3px; }
  .screen[data-live="1"] { cursor: crosshair; }
  .screen img { position: absolute; inset: 0; width: 100%; height: 100%; object-fit: contain; display: block; pointer-events: none; /* a recapture mid-press must not swallow the click */ }
  .off { position: absolute; inset: 0; pointer-events: none; display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 5px; padding: 10%; text-align: center; color: #a6abb3; border-radius: inherit;
    background: radial-gradient(120% 46% at 50% -8%, rgb(206 216 236 / .13), transparent), radial-gradient(90% 40% at 50% 108%, rgb(206 216 236 / .035), transparent), #08090a;
    box-shadow: inset 0 0 0 1px rgb(255 255 255 / .035), inset 0 1px 0 rgb(255 255 255 / .05); }
  .off svg { width: 34px; height: 34px; stroke-width: 1.2; margin-bottom: 7px; color: #f2f2f2; }
  .off b { color: #f2f2f2; font-weight: 600; font-size: 14px; }
  .off span { max-width: 34ch; overflow-wrap: anywhere; display: -webkit-box; -webkit-line-clamp: 4; -webkit-box-orient: vertical; overflow: hidden; }
  .screen:hover .off svg { transform: scale(1.08); }
  .off svg { transition: transform .16s; }
  .island { position: absolute; background: radial-gradient(circle at 84% 50%, #1a2030 0 3%, #0b0d12 8%, transparent 9%), #000; border-radius: 99px; }
  .scan { position: absolute; left: 0; right: 0; top: 0; height: 3px; overflow: hidden; z-index: 3; }
  .scan::after { content: ""; position: absolute; inset: 0; width: 35%; background: var(--touch); animation: scan 1.1s ease-in-out infinite alternate; }
  @keyframes scan { from { left: 0; } to { left: 65%; } }
  .cross { position: absolute; inset: 0; pointer-events: none; z-index: 2; }
  .cross i { position: absolute; background: #ff1f8b; box-shadow: 0 0 0 .5px rgb(255 255 255 / .2); }
  .cross .cx { top: 0; bottom: 0; width: 1px; left: 0; }
  .cross .cy { left: 0; right: 0; height: 1px; top: 0; }
  .cross output { position: absolute; left: 0; top: 0; padding: 3px 6px; border-radius: 4px; background: #c80068; color: #fff; font: 500 12px/1.2 var(--mono); white-space: nowrap; }
  .spot { position: absolute; width: 26px; height: 26px; margin: -13px 0 0 -13px; border: 2px solid #ff1f8b; border-radius: 50%; background: rgb(255 31 139 / .16); box-shadow: 0 0 0 1px rgb(255 255 255 / .4), 0 1px 5px rgb(0 0 0 / .4); pointer-events: none; z-index: 2; }
  .spot::after { content: ""; position: absolute; left: 50%; top: 50%; width: 4px; height: 4px; margin: -2px; border-radius: 50%; background: #ff1f8b; }
  .ping { position: absolute; width: 44px; height: 44px; margin: -22px 0 0 -22px; border-radius: 50%; border: 3px solid #ff1f8b; background: rgb(255 31 139 / .22); pointer-events: none; z-index: 2; animation: ping .55s cubic-bezier(.2, .7, .3, 1) forwards; }
  @keyframes ping { from { transform: scale(.2); opacity: 1; } to { transform: scale(1.25); opacity: 0; } }
  .strip { display: flex; align-items: center; justify-content: space-between; gap: 16px; min-height: 34px; padding: 2px 20px 8px; color: var(--ink-2); font-size: 12px; }
  .strip p { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .strip .on { color: var(--ink); font-family: var(--mono); font-weight: 600; }
  .toast { position: absolute; left: 16px; bottom: 42px; z-index: 5; width: max-content; max-width: min(320px, calc(100% - 32px)); display: flex; align-items: flex-start; gap: 10px; padding: 10px 8px 10px 13px; border-radius: 9px; background: light-dark(#141414, #2b2f35); color: light-dark(#fcfcfc, #eceef1); box-shadow: 0 6px 20px light-dark(rgb(0 0 0 / .25), rgb(0 0 0 / .5)), inset 0 0 0 1px var(--hair); animation: rise .18s ease-out; }
  .toast[data-tone="bad"] { background: light-dark(#8d1710, #46191a); color: light-dark(#fff, #ffd5d0); box-shadow: 0 6px 20px light-dark(rgb(0 0 0 / .25), rgb(0 0 0 / .5)), inset 0 0 0 1px light-dark(transparent, rgb(255 130 118 / .28)); }
  .toast p { padding: 1px 0; overflow-wrap: anywhere; max-height: 9em; overflow: auto; scrollbar-width: thin; }
  .toast a { font-weight: 600; white-space: nowrap; }
  .toast button { flex: none; display: grid; place-items: center; width: 22px; height: 22px; padding: 0; border: 0; border-radius: 5px; background: none; }
  .toast button:hover { background: rgb(128 128 128 / .3); }
  .toast button svg { width: 13px; height: 13px; }
  .toast :focus-visible { outline-color: currentColor; outline-offset: 0; }
  @keyframes rise { from { transform: translateY(8px); opacity: 0; } }

  /* ---- inspector */
  .panel { grid-area: panel; display: flex; flex-direction: column; min-width: 0; min-height: 0; background: var(--panel); border-left: 1px solid var(--rule); }
  .tabs { display: flex; gap: 2px; padding: 0 10px; border-bottom: 1px solid var(--rule); }
  .tabs button { position: relative; height: 38px; padding: 0 9px; border: 0; background: none; color: var(--ink-2); font-weight: 500; }
  .tabs button:hover { color: var(--ink); }
  .tabs button[aria-selected="true"] { color: var(--ink); font-weight: 650; }
  .tabs button[aria-selected="true"]::after { content: ""; position: absolute; left: 9px; right: 9px; bottom: -1px; height: 2px; background: var(--ink); }
  .tabs button:focus-visible { outline-offset: -4px; }
  .tabs span { margin-left: 4px; color: var(--ink-3); font-weight: 400; }
  .pane { flex: 1; min-height: 0; display: flex; flex-direction: column; }
  .body { flex: 1; min-height: 0; padding: 4px 18px 28px; }
  .sec { padding: 16px 0 18px; }
  .sec + .sec { border-top: 1px solid var(--rule); }
  .sec-h { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px; min-height: 26px; margin-bottom: 8px; }
  .sec-h h3 { font-size: 14px; font-weight: 650; }
  .sec-h div { display: flex; flex-wrap: wrap; gap: 6px; }
  .none { color: var(--ink-3); }
  .kv { display: grid; grid-template-columns: clamp(160px, 42%, 188px) minmax(0, 1fr); }
  .kv > div { display: grid; grid-template-columns: subgrid; grid-column: 1 / -1; gap: 12px; padding: 5px 0; align-items: baseline; }
  .kv dt { color: var(--ink-3); overflow-wrap: anywhere; }
  .kv dd { min-width: 0; overflow-wrap: anywhere; }
  .kv .sub dt { padding-left: 12px; }
  .kv .copyable { display: flex; align-items: baseline; justify-content: space-between; gap: 8px; }
  .link { flex: none; white-space: nowrap; padding: 0; border: 0; background: none; color: var(--ink-2); font-size: 12px; text-decoration: underline; text-decoration-color: var(--line); text-underline-offset: 3px; }
  .link:hover { color: var(--ink); text-decoration-color: currentColor; }
  .fault { margin: 14px 0 2px; padding: 10px 12px; border-radius: 8px; background: light-dark(#fbeae8, rgb(255 66 70 / .095)); box-shadow: inset 0 0 0 1px light-dark(transparent, rgb(255 118 106 / .24)); color: light-dark(#7e140d, #e6c3c0); overflow-wrap: anywhere; }
  .fault b { display: block; color: light-dark(#7e140d, #ff9f96); }
  .meter { padding: 6px 0 10px; }
  .meter p { display: flex; justify-content: space-between; gap: 12px; }
  .meter p span { color: var(--ink-2); text-align: right; }
  .bar { position: relative; height: 8px; margin-top: 6px; border-radius: 2px; background: light-dark(#dcdcdc, #0b0c0e); box-shadow: inset 0 0 0 1px var(--hair); }
  .bar i { position: absolute; left: 0; top: 0; bottom: 0; border-radius: 2px; background: light-dark(#474747, #a9afb8); box-shadow: inset 0 1px 0 light-dark(transparent, rgb(255 255 255 / .28)); }
  .bar i.hot { background: var(--bad); }
  .bar u { position: absolute; top: -3px; bottom: -3px; width: 2px; margin-left: -1px; background: var(--ink); box-shadow: 0 0 0 2px light-dark(transparent, #15171a); }
  .meter small { display: block; margin-top: 5px; font-size: 12px; color: var(--ink-3); }

  .tools-bar { padding: 12px 18px 10px; border-bottom: 1px solid var(--rule); display: grid; grid-template-columns: minmax(0, 1fr); gap: 9px; }
  .tools-bar > .row { flex-wrap: wrap; }
  .row { display: flex; align-items: center; gap: 8px; }
  .find { flex: 1 1 170px; min-width: 0; height: 32px; padding: 0 10px; border: 1px solid var(--edge); border-radius: 7px; background: var(--well); box-shadow: inset 0 1px 2px light-dark(transparent, rgb(0 0 0 / .4)); }
  .find::placeholder { color: var(--ink-3); opacity: 1; }
  .find:focus-visible { outline-offset: -1px; }
  .cap { color: var(--ink-3); font-size: 12px; overflow-wrap: anywhere; }
  .cap .warn { color: var(--warn); }
  .seg { display: flex; padding: 2px; border-radius: 8px; background: var(--well); box-shadow: inset 0 0 0 1px var(--hair); }
  .seg button { flex: 1; height: 26px; padding: 0 6px; border: 0; border-radius: 6px; background: none; color: var(--ink-2); font-size: 12px; font-weight: 500; white-space: nowrap; }
  .seg button:hover { color: var(--ink); }
  .seg button[aria-pressed="true"] { background: var(--key); color: var(--ink); box-shadow: 0 0 0 1px var(--edge), inset 0 1px 0 var(--lift); }

  .empty { display: grid; justify-items: start; gap: 12px; padding: 22px 0; color: var(--ink-2); max-width: 44ch; }
  .ax { margin: 0 -18px; font: 400 12px/1.5 var(--mono); }
  .ax li { display: grid; grid-template-columns: 38px minmax(0, 1fr) auto; gap: 8px; align-items: baseline; padding: 4px 18px; }
  .ax li:hover, .ax li:focus-within { background: var(--hover); }
  .ax .ref { color: var(--ink-3); overflow: hidden; text-overflow: ellipsis; }
  .ax .txt { overflow-wrap: anywhere; white-space: pre-wrap; }
  .ax .txt em { font-style: normal; color: var(--ink-3); }
  .ax .txt b { font-weight: 600; }
  .ax .flag { color: var(--warn); }
  .ax .at { position: relative; min-width: 66px; text-align: right; color: var(--ink-3); white-space: nowrap; }
  .ax .at button { position: absolute; left: 0; right: -4px; top: 50%; translate: 0 -50%; height: 22px; padding: 0 8px; border: 0; border-radius: 5px; background: light-dark(#d1006b, #432637); box-shadow: inset 0 0 0 1px light-dark(transparent, rgb(255 105 174 / .38)); color: light-dark(#fcfcfc, #ff69ae); font: 600 12px/1 var(--sans); opacity: 0; }
  .ax .at button:hover, .ax .at button:active { background: var(--touch); color: var(--panel); }
  .ax li:hover .at button, .ax .at button:focus-visible { opacity: 1; }
  .ax .raw { display: block; color: var(--ink-3); white-space: pre-wrap; overflow-wrap: anywhere; }

  .item { padding: 11px 0; }
  .item + .item { border-top: 1px solid var(--rule); }
  .item-h { display: flex; align-items: center; justify-content: space-between; gap: 10px; min-height: 26px; }
  .item-h b { font-weight: 600; overflow-wrap: anywhere; }
  .item p { color: var(--ink-2); overflow-wrap: anywhere; }
  .item .mono { color: var(--ink-2); }
  .lanes { display: grid; gap: 1px; margin: 9px 0 8px; border-radius: 7px; overflow: hidden; background: light-dark(#fcfcfc, #212327); box-shadow: 0 0 0 1px light-dark(transparent, #212327); }
  .lanes div { display: flex; align-items: center; justify-content: space-between; padding: 6px 10px; background: var(--well); }
  .lanes dt { color: var(--ink-2); }
  .lanes dd { display: flex; align-items: center; gap: 8px; }
  .lanes .on dd { color: var(--warn); font-weight: 600; }
  .holder { margin-top: 8px; padding-left: 10px; border-left: 2px solid var(--warn); }
  .holder p + p { color: var(--ink-3); }
  .holder b { color: var(--ink); }
  .holder.stale { border-color: var(--bad); }
  details > summary { cursor: pointer; color: var(--ink-2); }
  details > summary:hover { color: var(--ink); }
  .item > details { margin-top: 10px; }
  .files { margin-top: 6px; display: grid; gap: 6px; }

  .mx { --cols: 1; margin: 0 -18px; }
  .mx-row { display: grid; grid-template-columns: minmax(0, 1fr) repeat(var(--cols), 54px); align-items: center; padding: 0 12px 0 18px; }
  .mx-top { position: sticky; top: -4px; z-index: 1; height: 30px; background: var(--panel); border-bottom: 1px solid var(--rule); color: var(--ink-3); font-size: 12px; }
  .mx-top span + span { text-align: center; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .mx h3 { padding: 16px 18px 5px; font-size: 13px; font-weight: 650; }
  .mx h3 span { color: var(--ink-3); font-weight: 400; }
  .mx summary { list-style: none; padding-top: 6px; padding-bottom: 6px; color: var(--ink); }
  .mx summary::-webkit-details-marker { display: none; }
  .mx summary:hover { background: var(--hover); }
  .mx details[open] { box-shadow: 0 -1px 0 var(--hair), 0 1px 0 var(--hair); }
  .mx details[open] > summary { background: var(--well); }
  .mx summary:focus-visible { outline-offset: -2px; }
  .mx summary > span:first-child { min-width: 0; }
  .mx summary b { display: block; font: 600 12.5px/1.4 var(--mono); }
  .mx summary small { display: block; font-size: 12px; color: var(--ink-3); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .mx details[open] > summary small { white-space: normal; color: var(--ink-2); }
  .dot { justify-self: center; width: 8px; height: 8px; border-radius: 50%; background: light-dark(#141414, #a9afb8); }
  .dot.no { height: 1px; border-radius: 0; background: light-dark(#666666, #5b606a); }
  .mx details > .kv { padding: 4px 18px 12px; background: var(--well); }

  /* ---- narrower screens: one column, page scrolls */
  @media (max-width: 1060px) {
    body { height: auto; min-height: 100dvh; grid-template-columns: auto minmax(0, 1fr); grid-template-rows: auto; grid-template-areas: "brand util" "lineup lineup" "stage stage" "panel panel"; }
    .brand { box-shadow: none; flex-direction: row; align-items: center; gap: 9px; padding: 10px 16px; }
    .brand svg { width: 24px; height: 24px; margin: 0; }
    .brand h1 { font-size: 18px; }
    .brand p { margin: 0; }
    .util { background: none; border: 0; }
    .util p { text-align: right; }
    .lineup { flex-wrap: wrap; border-top: 1px solid var(--rule); }
    .rack:first-child { border-left: 0; }
    .canvas { flex: none; height: clamp(360px, 66dvh, 860px); }
    .panel { border-left: 0; }
    .tabs { position: sticky; top: 0; z-index: 2; background: var(--panel); }
    .body.scroll { overflow: visible; }
    .mx-top { top: 39px; }
    .toast { position: fixed; bottom: 14px; }
  }
  @media (max-width: 640px) {
    .rack { flex-basis: 100%; border-left: 0; }
    .rack + .rack { border-top: 1px solid var(--rule); }
    .brand p { display: none; }
    .stage-bar { flex-wrap: wrap; }
    .ident { flex-basis: 100%; }
    .ident p { white-space: normal; }
    .acts { flex-wrap: wrap; width: 100%; }
    .acts .btn { flex: 1 0 auto; }
    .acts select.fps { flex: 0 0 auto; }
    .acts .primary { flex-basis: 100%; order: -1; }
    .btn kbd { display: none; }
    .tabs button { flex: 1; padding: 0 4px; }
  }
  @media (max-height: 760px) and (min-width: 1061px) {
    .brand svg { display: none; }
  }
  @media (hover: none), (pointer: coarse) {
    .ax li { align-items: center; }
    .ax .at { display: flex; align-items: center; gap: 8px; }
    .ax .at button { position: static; translate: none; opacity: 1; background: light-dark(transparent, rgb(255 105 174 / .08)); box-shadow: none; color: var(--touch); border: 1px solid color-mix(in srgb, var(--touch) 36%, transparent); font-weight: 500; }
    .ax .at button:hover, .ax .at button:active, .ax .at button:focus-visible { background: var(--touch); color: var(--panel); border-color: var(--touch); }
  }
  @media (pointer: coarse) {
    .btn { height: 40px; }
    .btn.small { height: 36px; }
    .btn.square { width: 40px; }
    .seg button { height: 34px; }
    .find { height: 40px; font-size: 16px; }
    .tabs button { height: 44px; }
    .ax li { padding-top: 7px; padding-bottom: 7px; }
    .ax .at button { height: 30px; padding: 0 10px; }
  }
  @media (prefers-reduced-motion: reduce) {
    *, *::before, *::after { transition: none !important; animation-duration: .01ms !important; animation-iteration-count: 1 !important; }
    .scan::after { width: 100%; }
  }
</style>
</head>
<body>
<svg width="0" height="0" style="position:absolute" aria-hidden="true" focusable="false">
  <defs>
    <linearGradient id="m-face" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="var(--m-hi)" /><stop offset=".07" stop-color="var(--m)" /><stop offset=".24" stop-color="var(--m-soft)" /><stop offset=".46" stop-color="var(--m)" /><stop offset=".6" stop-color="var(--m-lo)" /><stop offset=".8" stop-color="var(--m)" /><stop offset=".95" stop-color="var(--m-lo)" /><stop offset="1" stop-color="var(--m)" /></linearGradient>
    <linearGradient id="m-face-r" href="#m-face" x1="1" y1="0" x2="0" y2="0" />
    <linearGradient id="m-rim" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="var(--rim-hi)" /><stop offset=".12" stop-color="var(--rim)" /><stop offset=".28" stop-color="var(--m-hi)" /><stop offset=".55" stop-color="var(--rim-lo)" /><stop offset=".82" stop-color="var(--rim)" /><stop offset="1" stop-color="var(--rim-lo)" /></linearGradient>
    <linearGradient id="m-rim-r" href="#m-rim" x1="1" y1="0" x2="0" y2="0" />
    <linearGradient id="m-key" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="var(--m-lo)" /><stop offset=".1" stop-color="var(--m-hi)" /><stop offset=".3" stop-color="var(--m)" /><stop offset=".85" stop-color="var(--m)" /><stop offset="1" stop-color="var(--m-lo)" /></linearGradient>
    <linearGradient id="m-key-r" href="#m-key" x1="1" y1="0" x2="0" y2="0" />
    <linearGradient id="m-glass" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#15171a" /><stop offset=".1" stop-color="#08090a" /><stop offset="1" stop-color="#030304" /></linearGradient>
    <linearGradient id="m-glass-r" href="#m-glass" x1="1" y1="0" x2="0" y2="0" />
    <linearGradient id="m-sheen" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#fff" stop-opacity=".26" /><stop offset=".08" stop-color="#fff" stop-opacity=".07" /><stop offset=".5" stop-color="#fff" stop-opacity=".03" /><stop offset=".94" stop-color="#fff" stop-opacity=".05" /><stop offset="1" stop-color="#fff" stop-opacity=".12" /></linearGradient>
    <linearGradient id="m-sheen-r" href="#m-sheen" x1="1" y1="0" x2="0" y2="0" />
    <linearGradient id="m-strap" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="var(--strap-lo)" /><stop offset=".3" stop-color="var(--strap)" /><stop offset=".7" stop-color="var(--strap)" /><stop offset="1" stop-color="var(--strap-lo)" /></linearGradient>
    <linearGradient id="m-tuck" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#000" stop-opacity="0" /><stop offset=".42" stop-color="light-dark(rgb(0 0 0 / .26), rgb(0 0 0 / .5))" /></linearGradient>
    <linearGradient id="m-tuck-up" href="#m-tuck" x1="0" y1="1" x2="0" y2="0" />
    <linearGradient id="m-pod-l" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="var(--strap-lo)" /><stop offset="1" stop-color="var(--strap)" /></linearGradient>
    <linearGradient id="m-pod-r" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="var(--strap)" /><stop offset="1" stop-color="var(--strap-lo)" /></linearGradient>
    <linearGradient id="m-visor" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#dfe7f5" stop-opacity=".2" /><stop offset=".05" stop-color="#dfe7f5" stop-opacity=".085" /><stop offset=".2" stop-color="#dfe7f5" stop-opacity=".02" /><stop offset=".34" stop-color="#dfe7f5" stop-opacity="0" /></linearGradient>
    <linearGradient id="m-wrap" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#dfe7f5" stop-opacity=".13" /><stop offset=".07" stop-color="#dfe7f5" stop-opacity=".03" /><stop offset=".16" stop-color="#dfe7f5" stop-opacity="0" /><stop offset=".84" stop-color="#dfe7f5" stop-opacity="0" /><stop offset=".93" stop-color="#dfe7f5" stop-opacity=".03" /><stop offset="1" stop-color="#dfe7f5" stop-opacity=".13" /></linearGradient>
    <linearGradient id="s-ok" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="light-dark(#8fe3b1, #62d79d)" /><stop offset="1" stop-color="light-dark(#8fe3b1, #229a63)" /></linearGradient>
    <linearGradient id="s-warn" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="light-dark(#f0bd62, #f7c263)" /><stop offset="1" stop-color="light-dark(#f0bd62, #c17f1a)" /></linearGradient>
    <linearGradient id="s-bad" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="light-dark(#f08d84, #e9796f)" /><stop offset="1" stop-color="light-dark(#f08d84, #a5372f)" /></linearGradient>
  </defs>
  <symbol id="i-sync" viewBox="0 0 16 16"><path d="M13.5 8a5.5 5.5 0 1 1-1.7-4M13.5 1.8v2.9h-2.9" /></symbol>
  <symbol id="i-auto" viewBox="0 0 16 16"><circle cx="8" cy="8" r="5.5" /><path d="M8 2.5v11a5.5 5.5 0 0 0 0-11z" fill="currentColor" /></symbol>
  <symbol id="i-light" viewBox="0 0 16 16"><circle cx="8" cy="8" r="2.8" /><path d="M8 1.5v1.3M8 13.2v1.3M1.5 8h1.3M13.2 8h1.3M3.4 3.4l.9.9M11.7 11.7l.9.9M3.4 12.6l.9-.9M11.7 4.3l.9-.9" /></symbol>
  <symbol id="i-dark" viewBox="0 0 16 16"><path d="M13.2 9.7A5.6 5.6 0 0 1 6.3 2.8a5.6 5.6 0 1 0 6.9 6.9z" /></symbol>
  <symbol id="i-lock" viewBox="0 0 16 16"><rect x="3" y="7" width="10" height="6.5" rx="1.5" /><path d="M5.2 7V5a2.8 2.8 0 0 1 5.6 0v2" /></symbol>
  <symbol id="i-x" viewBox="0 0 16 16"><path d="M3.5 3.5l9 9M12.5 3.5l-9 9" /></symbol>
  <symbol id="i-frame" viewBox="0 0 16 16"><path d="M2 5V3.2A1.2 1.2 0 0 1 3.2 2H5M11 2h1.8A1.2 1.2 0 0 1 14 3.2V5M14 11v1.8a1.2 1.2 0 0 1-1.2 1.2H11M5 14H3.2A1.2 1.2 0 0 1 2 12.8V11" /><circle cx="8" cy="8" r="2" /></symbol>
</svg>

<header class="brand">
  <svg viewBox="0 0 30 30" aria-hidden="true" focusable="false"><g fill="none" stroke="currentColor" stroke-width="2.4"><rect x="8.2" y="1.2" width="13.6" height="27.6" rx="4" /><rect x="1.2" y="8.2" width="27.6" height="13.6" rx="4" /></g><rect x="10.6" y="10.6" width="8.8" height="8.8" rx="1.2" fill="var(--touch)" /></svg>
  <h1>iosmux</h1>
  <p id="version"></p>
</header>

<nav class="lineup" id="lineup" aria-label="Devices"><p class="blank">Reading devices…</p></nav>

<div class="util">
  <p id="sync" role="status">Connecting…</p>
  <button type="button" class="btn square" id="refresh" data-act="refresh" aria-label="Probe all devices again" title="Probe all devices again"><svg class="ic" aria-hidden="true"><use href="#i-sync" /></svg></button>
  <button type="button" class="btn square" id="theme" data-act="theme"><svg class="ic" aria-hidden="true"><use href="#i-auto" /></svg></button>
</div>

<main class="stage" aria-label="Device stage">
  <div class="stage-bar">
    <div class="ident"><h2 id="st-name">No device selected</h2><p id="st-sub"></p></div>
    <div class="acts" id="acts"></div>
  </div>
  <div class="canvas" id="canvas">
    <div class="device" id="device" hidden>
      <svg id="shell" aria-hidden="true" focusable="false"></svg>
      <div class="screen" id="screen" tabindex="0" role="button">
        <div class="off" id="off"></div>
        <div class="cross" id="cross" hidden><i class="cx"></i><i class="cy"></i><output></output></div>
        <div class="spot" id="spot" hidden></div>
        <div class="scan" id="scan" hidden></div>
      </div>
    </div>
  </div>
  <div class="strip"><p id="readout"></p><p id="frame-info"></p></div>
  <div id="toasts" aria-live="polite"></div>
</main>

<aside class="panel" aria-label="Inspector">
  <div class="tabs" role="tablist" aria-label="Inspector sections">
    <button type="button" role="tab" id="t-device" data-act="tab" data-tab="device" aria-controls="p-device">Device</button>
    <button type="button" role="tab" id="t-elements" data-act="tab" data-tab="elements" aria-controls="p-elements">Elements<span id="n-elements"></span></button>
    <button type="button" role="tab" id="t-sessions" data-act="tab" data-tab="sessions" aria-controls="p-sessions">Sessions<span id="n-sessions"></span></button>
    <button type="button" role="tab" id="t-tools" data-act="tab" data-tab="tools" aria-controls="p-tools">Toolchain</button>
  </div>
  <section class="pane" id="p-device" role="tabpanel" aria-labelledby="t-device"><div class="body scroll" id="device-body"></div></section>
  <section class="pane" id="p-elements" role="tabpanel" aria-labelledby="t-elements" hidden>
    <div class="tools-bar" id="ax-bar" hidden>
      <div class="row"><input class="find" id="ax-find" type="search" placeholder="Filter by role, label or id" aria-label="Filter accessibility elements" autocomplete="off" spellcheck="false" /><span class="row" id="ax-acts"></span></div>
      <p class="cap" id="ax-cap"></p>
    </div>
    <div class="body scroll" id="ax-body"></div>
  </section>
  <section class="pane" id="p-sessions" role="tabpanel" aria-labelledby="t-sessions" hidden><div class="body scroll" id="sessions-body"></div></section>
  <section class="pane" id="p-tools" role="tabpanel" aria-labelledby="t-tools" hidden>
    <div class="tools-bar">
      <input class="find" id="tool-find" type="search" placeholder="Search tools" aria-label="Search tools" autocomplete="off" spellcheck="false" />
      <div class="seg" id="tool-seg" role="group" aria-label="Show tools"></div>
    </div>
    <div class="body scroll" id="tools-body"></div>
  </section>
</aside>

<script>
(function () {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const POLL_MS = 15000, RETAKE_MS = 380;

  /* ---------------------------------------------------------------- templates
     h`` escapes every interpolated value; only nested h`` output passes through. */
  class Safe { constructor(s) { this.s = s; } }
  const esc = (v) => String(v).replace(/[&<>"'`]/g, (c) => '&#' + c.charCodeAt(0) + ';');
  const put = (v) => (v instanceof Safe ? v.s : Array.isArray(v) ? v.map(put).join('') : v == null || v === false ? '' : esc(v));
  const h = (parts, ...vals) => new Safe(parts.reduce((out, p, i) => out + put(vals[i - 1]) + p));
  const icon = (name, cls) => h`<svg class="ic ${cls || ''}" aria-hidden="true"><use href="#i-${name}" /></svg>`;

  /* Minimal keyed DOM patch, so polling never drops focus, scroll or open rows. */
  const keyOf = (n) => (n.nodeType === 1 && n.dataset && n.dataset.k) || '';
  const same = (a, b) => a.nodeType === b.nodeType && a.nodeName === b.nodeName && keyOf(a) === keyOf(b);
  function paint(el, tpl) {
    const next = put(tpl);
    if (el.paintedHtml === next) return;
    el.paintedHtml = next;
    const t = document.createElement('template');
    t.innerHTML = next;
    patchKids(el, t.content);
  }
  function patchKids(from, to) {
    const wants = [...to.childNodes];
    const keys = new Set(wants.map(keyOf).filter(Boolean));
    let cur = from.firstChild;
    const skipGone = () => {
      while (cur && keyOf(cur) && !keys.has(keyOf(cur))) { const n = cur.nextSibling; cur.remove(); cur = n; }
    };
    for (const want of wants) {
      skipGone();
      let hit = cur;
      if (hit && !same(hit, want)) {
        hit = null;
        if (keyOf(want)) for (let n = cur; n; n = n.nextSibling) if (same(n, want)) { hit = n; break; }
      }
      if (!hit) { from.insertBefore(want, cur); continue; }
      if (hit === cur) cur = cur.nextSibling; else from.insertBefore(hit, cur);
      patchNode(hit, want);
    }
    while (cur) { const n = cur.nextSibling; cur.remove(); cur = n; }
  }
  function patchNode(from, to) {
    if (from.nodeType !== 1) { if (from.nodeValue !== to.nodeValue) from.nodeValue = to.nodeValue; return; }
    for (const a of [...to.attributes]) if (from.getAttribute(a.name) !== a.value) from.setAttribute(a.name, a.value);
    for (const a of [...from.attributes]) {
      if (!to.hasAttribute(a.name) && !(from.nodeName === 'DETAILS' && a.name === 'open')) from.removeAttribute(a.name);
    }
    patchKids(from, to);
  }

  /* ---------------------------------------------------------------- state */
  const recall = (store, k) => { try { return window[store].getItem('iosmux.' + k); } catch (_) { return null; } };
  const keep = (store, k, v) => { try { window[store].setItem('iosmux.' + k, v); } catch (_) { /* storage blocked */ } };
  const FPS_CHOICES = [3, 6, 10, 15];
  const savedFps = Number(recall('sessionStorage', 'fps'));
  const S = {
    data: null, syncedAt: null, syncErr: null, polling: false, again: null, refreshing: false,
    sel: recall('sessionStorage', 'sel'), tab: 'device', theme: 'auto',
    dims: {}, frame: null, shotErr: null, capturing: false, captureSeq: 0, abort: null, retake: 0,
    live: false, liveConnecting: false, liveSeq: 0, liveImg: null, livePaused: false,
    mjpegFps: FPS_CHOICES.includes(savedFps) ? savedFps : 6,
    cursor: null, ax: {}, axFind: '', toolFind: '', toolSet: 'all',
    busy: new Set(), armed: null, armTimer: 0, toastTimer: 0, noteTimer: 0
  };
  const devices = () => (S.data && S.data.devices) || [];
  const device = () => devices().find((d) => d.id === S.sel) || null;
  const leaseOf = (id) => ((S.data && S.data.leases) || []).find((l) => l.device_id === id) || null;

  /* ---------------------------------------------------------------- formatting */
  const num = (v) => String(Math.round(v * 10) / 10);
  const clock = (d) => d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
  const when = (iso) => { const d = new Date(iso); return iso && !isNaN(d) ? clock(d) : String(iso || ''); };
  const mono = (v) => h`<span class="mono">${v}</span>`;
  const plural = (n, one, many) => `${n} ${n === 1 ? one : many || one + 's'}`;
  const statusOf = (d) => (d.enabled === false ? 'Disabled' : d.status || 'Unknown');
  const toneOf = (d) => { const s = String(statusOf(d)).toLowerCase(); return ['ready', 'parked', 'degraded', 'unavailable'].includes(s) ? s : 'unknown'; };
  const STATES = { idle: 'Idle', phase_a_build: 'Building (phase A)', phase_b_crawl: 'Crawling (phase B)', uploading: 'Uploading' };
  const stateName = (s) => STATES[s || 'idle'] || String(s).replace(/_/g, ' ').replace(/^./, (c) => c.toUpperCase());
  const isIdle = (s) => !s || s === 'idle';
  function tidySummary(s) {
    return String(s || '')
      .replace(/\s*\([0-9A-F]{8}-[0-9A-F-]{12,}\)/gi, '')
      .replace(/[0-9A-F]{8}-[0-9A-F-]{12,},?\s*/gi, '')
      .replace(/\s*\((Booted|Shutdown)\)/g, '')
      .replace(/\s+\)/g, ')').trim();
  }
  function webUrl(u) {
    try { const x = new URL(String(u)); return x.protocol === 'http:' || x.protocol === 'https:' ? x.href : null; } catch (_) { return null; }
  }
  const linkTo = (u, text) => { const href = webUrl(u); return href ? h`<a href="${href}" target="_blank" rel="noopener noreferrer">${text || u}</a>` : h`${text || u || ''}`; };

  /* ---------------------------------------------------------------- form factors
     Geometry is in logical points around the real screen size. pad = [top, right, bottom, left]. */
  function formOf(kind, w, ht) {
    const k = String(kind || ''), long = Math.max(w, ht), short = Math.min(w, ht), slim = short / long < 0.62;
    if (/watch/.test(k) && long / short < 1.6) return 'watch';
    if (/vision/.test(k) && w > ht) return 'vision';
    if (/tv/.test(k) && w > ht) return 'tv';
    if (/catalyst/.test(k)) return 'window';
    if (/duo/.test(k) && !slim) return 'duo';
    return slim ? 'phone' : 'tablet';
  }
  const VISOR = 'M760 0H1240C1420 0 1520 110 1520 300V560C1520 780 1400 900 1200 900C1060 900 985 888 920 852C870 824 820 812 760 812C700 812 650 824 600 852C535 888 460 900 320 900C120 900 0 780 0 560V300C0 110 100 0 280 0Z';
  /* Bodies are drawn as nested layers: outer rim, machined face, dark seam, glass, light on the glass edge.
     A turned device swaps in the "-r" gradients, so the light still falls from above. */
  function shellOf(form, w, ht, turned) {
    if (w > ht && ['phone', 'tablet', 'duo', 'watch'].includes(form)) {
      const p = shellOf(form, ht, w, true), [t, r, b, l] = p.pad, tw = ht + l + r;
      return { pad: [r, b, l, t], radius: p.radius, art: h`<g transform="translate(0 ${tw}) rotate(-90)">${p.art}</g>` };
    }
    const box = (x, y, bw, bh, r, fill) => h`<rect x="${x}" y="${y}" width="${bw}" height="${bh}" rx="${r}" fill="${fill}" />`;
    const paintOf = (id) => `url(#${id}${turned ? '-r' : ''})`, FACE = paintOf('m-face'), KEY = paintOf('m-key'), SEAM = '#0a0b0c';
    const inset = (x, y, bw, bh, r, by, fill) => box(x + by, y + by, bw - 2 * by, bh - 2 * by, Math.max(0, r - by), fill);
    const body = (x, y, bw, bh, r, band) => h`${box(x, y, bw, bh, r, paintOf('m-rim'))}${inset(x, y, bw, bh, r, band * 0.24, FACE)}${inset(x, y, bw, bh, r, band * 0.78, SEAM)}${inset(x, y, bw, bh, r, band, paintOf('m-glass'))}
      <rect x="${x + band * 1.14}" y="${y + band * 1.14}" width="${bw - band * 2.28}" height="${bh - band * 2.28}" rx="${Math.max(0, r - band * 1.14)}" fill="none" stroke="${paintOf('m-sheen')}" stroke-width="${band * 0.28}" />`;
    if (form === 'watch') {
      const k = w / 205, c = 19 * k, s = 40 * k, side = 13 * k, R = 52 * k, bw = w + 2 * c, bh = ht + 2 * c;
      const strap = (y, tuck) => ['m-strap', tuck].map((id) => box(side + bw * 0.13, y, bw * 0.74, s + 60 * k, 16 * k, `url(#${id})`));
      return {
        pad: [s + c, c + side, s + c, c + side], radius: R,
        art: h`${strap(0, 'm-tuck')}${strap(s + bh - 60 * k, 'm-tuck-up')}
          ${box(side + bw - 6 * k, s + bh * 0.24, 13 * k, bh * 0.5, 6 * k, FACE)}${box(side + bw, s + bh * 0.28, 13 * k, bh * 0.19, 4 * k, KEY)}
          ${box(side + bw + 3 * k, s + bh * 0.54, 6 * k, bh * 0.15, 3 * k, KEY)}${box(side - 5 * k, s + bh * 0.38, 10 * k, bh * 0.24, 4 * k, KEY)}
          ${body(side, s, bw, bh, R + c, 6 * k)}`
      };
    }
    if (form === 'vision') {
      const kx = w / 1280, ky = ht / 720;
      const visor = (by, fill) => h`<path d="${VISOR}" transform="translate(${by} ${by}) scale(${1 - by / 760} ${1 - by / 450})" fill="${fill}" />`;
      return {
        pad: [84 * ky, 156 * kx, 110 * ky, 156 * kx], radius: 44 * Math.min(kx, ky),
        art: h`<g transform="scale(${kx} ${ky})">${box(0, 300, 90, 250, 26, 'url(#m-pod-l)')}${box(1502, 300, 90, 250, 26, 'url(#m-pod-r)')}
          ${box(1250, 0, 96, 40, 12, KEY)}${box(250, 4, 120, 36, 12, KEY)}
          <g transform="translate(36 14)">${visor(0, paintOf('m-rim'))}${visor(2, FACE)}${visor(9, SEAM)}${visor(11, paintOf('m-glass'))}${visor(11, 'url(#m-wrap)')}${visor(11, 'url(#m-visor)')}</g></g>`
      };
    }
    if (form === 'tv') {
      const b = 0.011 * w, foot = 0.05 * w, tw = w + 2 * b;
      return {
        pad: [b, b, b + foot, b], radius: 0.004 * w,
        art: h`${box(tw * 0.46, ht, tw * 0.08, 2 * b + foot * 0.9, 0, 'var(--m)')}${box(tw * 0.46, ht, tw * 0.08, 2 * b + foot * 0.9, 0, 'url(#m-tuck-up)')}${box(tw * 0.36, ht + 2 * b + foot * 0.78, tw * 0.28, foot * 0.22, foot * 0.08, KEY)}
          ${body(0, 0, tw, ht + 2 * b, 0.012 * w, b * 0.3)}`
      };
    }
    if (form === 'window') {
      const b = 0.034 * w, e = 2, dot = (i) => h`<circle cx="${b * (0.7 + i * 0.75)}" cy="${b / 2}" r="${b * 0.2}" fill="var(--m)" />`;
      return { pad: [b, e, e, e], radius: 6, art: h`${box(0, 0, w + 2 * e, ht + b + e, 14, 'var(--strap)')}${[0, 1, 2].map(dot)}` };
    }
    if (form === 'tablet' || form === 'duo') {
      const duo = form === 'duo', k = w / (duo ? 720 : 1032), band = 7 * k, bez = (duo ? 13 : 33) * k, n = 6 * k, c = band + bez, R = (duo ? 48 : 30) * k;
      const bw = w + 2 * c, bh = ht + 2 * c;
      return {
        pad: [c + n, c + n, c + n, c + n], radius: R,
        art: h`${box(n + bw * 0.83, 0, bw * 0.08, n * 2, n / 2, KEY)}${box(n + bw - n, n + bh * 0.07, n * 2, bh * 0.045, n / 2, KEY)}${box(n + bw - n, n + bh * 0.125, n * 2, bh * 0.045, n / 2, KEY)}
          ${body(n, n, bw, bh, R + c, band)}
          ${duo ? h`${box(n + bw / 2 - 2 * k, n, 4 * k, band, 0, SEAM)}${box(n + bw / 2 - 2 * k, n + bh - band, 4 * k, band, 0, SEAM)}` : h`<circle cx="${n + bw - band - bez / 2}" cy="${n + bh / 2}" r="${6 * k}" fill="#1b1e24" /><circle cx="${n + bw - band - bez / 2}" cy="${n + bh / 2}" r="${2.5 * k}" fill="#05060a" />`}`
      };
    }
    const k = w / 402, band = 5 * k, bez = 11 * k, n = 4 * k, c = band + bez, R = 55 * k, bw = w + 2 * c, bh = ht + 2 * c;
    const key = (x, y, len) => box(x, bh * y, n * 2.5, bh * len, n / 2, KEY);
    const line = (x, y, lw, lh) => box(x, y, lw, lh, 0, 'rgb(0 0 0 / .34)'); /* antenna breaks */
    return {
      pad: [c, c + n, c, c + n], radius: R, island: true,
      art: h`${key(0, 0.155, 0.038)}${key(0, 0.225, 0.068)}${key(0, 0.31, 0.068)}${key(bw - n * 0.5, 0.245, 0.11)}
        ${body(n, 0, bw, bh, R + c, band)}
        ${[0.115, 0.88].map((y) => h`${line(n, bh * y, band * 0.78, 3 * k)}${line(n + bw - band * 0.78, bh * y, band * 0.78, 3 * k)}`)}`
    };
  }
  /* Lineup silhouettes: true proportions, sizes compressed so a watch still reads next to an iPad. */
  function silhouette(d, room, tallest) {
    const [w, ht] = sizeOf(d), form = formOf(d.kind, w, ht);
    let gh = room * Math.pow(ht / tallest, 0.55), gw = gh * w / ht;
    if (gw > 84) { gh *= 84 / gw; gw = 84; }
    gw = Math.round(gw); gh = Math.round(gh);
    const r = (x, y, bw, bh, rx, cls) => h`<rect x="${x}" y="${y}" width="${bw}" height="${bh}" rx="${rx}" class="${cls}" />`;
    const wrap = (vw, vh, art) => h`<svg width="${vw}" height="${vh}" viewBox="0 0 ${vw} ${vh}" aria-hidden="true">${art}</svg>`;
    if (form === 'watch') return wrap(gw + 6, gh + 14, h`${r(6, 0, gw - 6, gh + 14, 3, 'g-strap')}${r(gw + 2, 7 + gh * 0.28, 4, gh * 0.24, 1.5, 'g-body')}${r(3, 7, gw, gh, 7, 'g-body')}${r(6, 10, gw - 6, gh - 6, 4.5, 'g-scr')}`);
    if (form === 'vision') return wrap(gw, gh, h`<g transform="scale(${gw / 1520} ${gh / 900})"><path d="${VISOR}" class="g-body" /><path d="${VISOR}" transform="translate(76 63) scale(.9 .86)" class="g-scr" /></g>`);
    if (form === 'tv') return wrap(gw, gh + 7, h`${r(gw / 2 - 2, gh - 1, 4, 7, 0, 'g-body')}${r(gw * 0.32, gh + 5, gw * 0.36, 2, 1, 'g-body')}${r(0, 0, gw, gh, 2.5, 'g-body')}${r(2, 2, gw - 4, gh - 4, 1, 'g-scr')}`);
    const rx = form === 'phone' ? 5.5 : form === 'window' ? 3 : 4.5, inset = form === 'tablet' ? 3 : 2;
    return wrap(gw, gh, h`${r(0, 0, gw, gh, rx, 'g-body')}${r(inset, inset, gw - 2 * inset, gh - 2 * inset, rx - inset + 0.5, 'g-scr')}`);
  }

  /* Point size: whatever the device last reported, falling back to the overview. */
  function sizeOf(d) {
    const seen = d && S.dims[d.id];
    if (seen) return seen;
    return d && d.point_width > 0 && d.point_height > 0 ? [d.point_width, d.point_height] : [402, 874];
  }
  const pointSize = () => (S.frame ? [S.frame.pw, S.frame.ph] : sizeOf(device()));

  function layoutDevice() {
    const d = device(), box = $('device');
    box.hidden = !d;
    if (!d) return;
    let [w, ht] = pointSize();
    if (S.frame) {
      /* If the image does not match the reported point size, draw the body around the image itself. */
      const ar = S.frame.nw / S.frame.nh;
      if (Math.abs(ar / (w / ht) - 1) > 0.08) { const long = Math.max(w, ht); [w, ht] = ar > 1 ? [long, long / ar] : [long * ar, long]; }
    }
    const form = formOf(d.kind, w, ht), shell = shellOf(form, w, ht), [t, r, b, l] = shell.pad;
    const tw = w + l + r, th = ht + t + b, room = $('canvas').getBoundingClientRect();
    if (!room.width || !room.height) return;
    const k = Math.min(room.width / tw, room.height / th, form === 'watch' ? 2 : 1.25);
    box.style.width = tw * k + 'px';
    box.style.height = th * k + 'px';
    const svg = $('shell');
    svg.setAttribute('viewBox', `0 0 ${tw} ${th}`);
    paint(svg, h`<svg>${shell.art}</svg>`);
    const s = $('screen').style;
    s.left = l * k + 'px'; s.top = t * k + 'px'; s.width = w * k + 'px'; s.height = ht * k + 'px';
    s.borderRadius = shell.radius * k + 'px';
    S.island = Boolean(shell.island) && ht > w;
    renderScreen();
  }

  /* ---------------------------------------------------------------- screen geometry
     The image is drawn with object-fit: contain, so letterbox bars are excluded here. */
  function imageRect() {
    const r = $('screen').getBoundingClientRect(), f = S.frame;
    if (!f) return { left: r.left, top: r.top, x: 0, y: 0, w: r.width, h: r.height };
    const k = Math.min(r.width / f.nw, r.height / f.nh), w = f.nw * k, ht = f.nh * k;
    return { left: r.left, top: r.top, x: (r.width - w) / 2, y: (r.height - ht) / 2, w, h: ht };
  }
  function pointAt(clientX, clientY) {
    const r = imageRect(), [pw, ph] = pointSize();
    const u = (clientX - r.left - r.x) / r.w, v = (clientY - r.top - r.y) / r.h;
    if (!(u >= 0 && v >= 0 && u <= 1 && v <= 1)) return null;
    return { x: Math.round(u * pw * 10) / 10, y: Math.round(v * ph * 10) / 10 };
  }
  function place(el, p) {
    const r = imageRect(), [pw, ph] = pointSize();
    const at = { left: r.x + (p.x / pw) * r.w, top: r.y + (p.y / ph) * r.h };
    if (el) { el.style.left = at.left + 'px'; el.style.top = at.top + 'px'; }
    return at;
  }
  function setCursor(p) {
    S.cursor = p;
    const c = $('cross');
    c.hidden = !p;
    if (p) {
      const at = place(null, p), [pw, ph] = pointSize(), out = c.querySelector('output');
      c.querySelector('.cx').style.left = at.left + 'px';
      c.querySelector('.cy').style.top = at.top + 'px';
      out.style.left = at.left + 'px'; out.style.top = at.top + 'px';
      out.style.transform = `translate(${p.x > pw / 2 ? 'calc(-100% - 9px)' : '9px'}, ${p.y > ph / 2 ? 'calc(-100% - 9px)' : '9px'})`;
      out.textContent = `${num(p.x)}, ${num(p.y)}`;
    }
    renderReadout();
  }

  /* ---------------------------------------------------------------- render: lineup */
  function renderLineup() {
    const devs = devices(), nav = $('lineup');
    if (!S.data) {
      paint(nav, S.syncErr ? h`<p class="blank">Can’t reach iosmux: ${S.syncErr}. It will keep trying.</p>` : h`<p class="blank">Reading devices…</p>`);
      return;
    }
    if (!devs.length) { paint(nav, h`<p class="blank">No devices configured. Run ${mono('iosmux init')} to create a config, then restart ${mono('iosmux ui')}.</p>`); return; }
    const racks = new Map();
    devs.forEach((d) => { const k = d.host || ''; if (!racks.has(k)) racks.set(k, []); racks.get(k).push(d); });
    const room = devs.length > 12 ? 38 : window.innerHeight < 760 || devs.length > 8 ? 50 : 70;
    const tallest = Math.max(...devs.map((d) => sizeOf(d)[1]));
    let n = 0;
    paint(nav, [...racks].map(([host, list]) => {
      const lock = ((S.data.host_locks) || []).find((l) => l.host === host);
      return h`<section class="rack" data-k="r:${host}" style="--n:${list.length}" aria-label="${host || 'This machine'}">
        <header><b>${host || 'This machine'}</b>${lock ? h`${pips(lock)}<span class="${hostBusy(lock) ? 'busy' : ''}">${hostBusy(lock) || 'Idle'}</span>` : ''}</header>
        <div class="cells">${list.map((d) => {
          n += 1;
          const lease = leaseOf(d.id);
          return h`<button type="button" class="cell is-${toneOf(d)}" data-k="d:${d.id}" data-act="select" data-id="${d.id}" data-n="${n}" aria-pressed="${String(d.id === S.sel)}" title="${d.id}${n < 10 ? ` (press ${n})` : ''}">
            <span class="sil" style="height:${room + 15}px">${silhouette(d, room, tallest)}</span>
            <span class="nm">${d.id}</span>
            <span class="st">${lease ? h`${icon('lock')}<span class="sr">Leased,</span>` : ''}${statusOf(d)}</span></button>`;
        })}</div></section>`;
    }));
  }
  function slotsOf(l) { const on = Array.isArray(l.active_crawl_slots) ? l.active_crawl_slots : []; return { on, max: Math.max(Number(l.max_concurrent_sims) || 0, ...on.map((s) => s + 1), 0) }; }
  function pips(l) {
    const { on, max } = slotsOf(l);
    return max ? h`<span class="pips" role="img" aria-label="${on.length} of ${max} simulator slots in use" title="${on.length} of ${max} simulator slots in use">${Array.from({ length: Math.min(max, 12) }, (_, i) => h`<i class="${on.includes(i) ? 'on' : ''}"></i>`)}</span>` : '';
  }
  function hostBusy(l) {
    const s = [l.phase_state || l.lock_state, l.upload_state].find((x) => !isIdle(x));
    return s ? stateName(s) : isIdle(l.cold_boot_state) ? '' : 'Cold boot';
  }

  /* ---------------------------------------------------------------- render: stage */
  const STREAMS = { sim: ['serve-sim', 'Start stream'], x86sim: ['x86sim-hub', 'Start hub stream'] };
  function key(label, act, opts) {
    const o = opts || {}, id = `${act}:${o.id || o.backend || ''}${o.dev ? '@' + o.dev : ''}`;
    const busy = S.busy.has(id), armed = S.armed === id;
    return h`<button type="button" class="btn ${o.cls || ''} ${armed ? 'armed' : ''}" data-k="${id}" data-act="${act}" data-key="${id}" data-id="${o.id}" data-backend="${o.backend}" data-dev="${o.dev}" title="${o.title}" aria-disabled="${String(busy)}">${busy ? h`${icon('sync', 'spin')}${o.doing || label}` : armed ? o.confirm : label}${o.kbd ? h`<kbd aria-hidden="true">${o.kbd}</kbd>` : ''}</button>`;
  }
  function renderStage() {
    const d = device();
    $('st-name').textContent = d ? d.id : 'No device selected';
    if (d) {
      const lease = leaseOf(d.id);
      $('st-sub').title = d.summary || '';
      paint($('st-sub'), h`<span class="tone is-${toneOf(d)}">${statusOf(d)}</span> on ${d.host || 'this machine'}${d.summary ? h`. ${tidySummary(d.summary)}` : ''}${lease ? h`. Leased by ${lease.owner}` : ''}`);
    } else paint($('st-sub'), '');
    document.title = d ? `${d.id} · iosmux` : 'iosmux';
    const stream = d && (d.driver === 'sim' ? (d.serve_sim_supported === true ? STREAMS.sim : null) : STREAMS[d.driver]);
    paint($('acts'), d ? h`${!S.live && (S.frame || S.capturing) ? key(S.frame ? 'Clear' : 'Cancel', 'clear', { title: 'Clear the frame (Esc)' }) : ''}
      ${key('Read elements', 'read-ax', { title: 'Read the accessibility tree (E)', dev: d.id, doing: 'Reading…' })}
      ${stream ? key(stream[1], 'start', { backend: stream[0], dev: d.id, doing: 'Starting…', title: `Start ${stream[0]} for ${d.id}` }) : ''}
      <button type="button" class="btn live" data-k="live" data-act="toggle-live" aria-pressed="${String(S.live)}" title="${S.live ? 'Stop live MJPEG stream (L)' : 'Start live MJPEG stream (L)'}"><i class="live-dot" aria-hidden="true"></i>Live<kbd aria-hidden="true">L</kbd></button>
      ${S.live ? h`<select class="btn fps" id="mjpeg-fps" data-k="mjpeg-fps" aria-label="Live stream frame rate" title="Live stream frame rate">${FPS_CHOICES.map((f) => h`<option value="${f}" data-k="fps:${f}">${f} fps</option>`)}</select>` : ''}
      <button type="button" class="btn primary" data-k="capture" data-act="capture" title="Capture a frame (R)" aria-disabled="${String(S.capturing)}">${S.capturing ? h`${icon('sync', 'spin')}Capturing…` : S.frame && !S.live ? 'Recapture' : 'Capture frame'}<kbd aria-hidden="true">R</kbd></button>` : '');
    const fpsSel = $('mjpeg-fps');
    if (fpsSel && document.activeElement !== fpsSel) fpsSel.value = String(S.mjpegFps);
    renderReadout();
  }
  function renderScreen() {
    const d = device(), f = S.frame, el = $('screen');
    if (!d) return;
    el.dataset.live = f ? '1' : '0';
    el.setAttribute('role', f ? 'application' : 'button');
    el.setAttribute('aria-label', f ? (S.live ? `Live MJPEG stream of ${d.id} at ${S.mjpegFps} fps. Click to tap. Arrow keys move the crosshair, Enter taps.` : `Live frame of ${d.id}. Click to tap. Arrow keys move the crosshair, Enter taps.`) : `Capture a frame from ${d.id}`);
    $('scan').hidden = !(S.capturing || S.liveConnecting);
    $('off').hidden = Boolean(f);
    if (!f) {
      paint($('off'), h`${S.island ? h`<i class="island" style="left:34.5%;top:1.6%;width:31%;height:4.2%"></i>` : ''}${icon('frame')}${
        S.liveConnecting ? h`<b>Connecting live stream…</b><span>${S.mjpegFps} fps MJPEG</span>` : S.capturing ? h`<b>Capturing…</b>` : S.shotErr ? h`<b>Capture failed</b><span>${S.shotErr}</span><span>Click to try again</span>` : h`<b>Click to capture</b><span>${sizeOf(d).map(num).join(' × ')} pt</span>`}`);
    }
  }
  function renderReadout() {
    const out = $('readout'), f = S.frame;
    out.className = S.cursor && !S.note ? 'on' : '';
    out.textContent = S.note || (S.cursor ? `x ${num(S.cursor.x)}  y ${num(S.cursor.y)} pt` : f ? 'Click the frame to tap that point' : '');
    $('frame-info').textContent = S.live
      ? (S.liveConnecting
          ? `Connecting live MJPEG (${S.mjpegFps} fps)…`
          : f
            ? `Live MJPEG · ${S.mjpegFps} fps · ${num(f.pw)} × ${num(f.ph)} pt · ${f.nw} × ${f.nh} px`
            : `Live MJPEG · ${S.mjpegFps} fps`)
      : (f ? `Captured ${clock(f.at)}, ${num(f.pw)} × ${num(f.ph)} pt, ${f.nw} × ${f.nh} px` : '');
  }
  function note(msg) {
    clearTimeout(S.noteTimer);
    S.note = msg;
    S.noteTimer = setTimeout(() => { S.note = null; renderReadout(); }, 1800);
    renderReadout();
  }
  function toast(msg, opts) {
    const o = opts || {};
    clearTimeout(S.toastTimer);
    const box = $('toasts');
    box.paintedHtml = null;
    box.replaceChildren();
    if (!msg) return;
    paint(box, h`<div class="toast" data-tone="${o.bad ? 'bad' : ''}"><p>${msg}${o.url && webUrl(o.url) ? h` ${linkTo(o.url, 'Open')}` : ''}</p><button type="button" data-act="dismiss" aria-label="Dismiss message">${icon('x')}</button></div>`);
    S.toastTimer = setTimeout(() => toast(null), o.bad ? 12000 : o.url ? 9000 : 4000);
  }

  /* ---------------------------------------------------------------- render: device tab */
  function splitTop(s) {
    const out = []; let depth = 0, buf = '';
    for (const c of s) {
      if ('([{'.includes(c)) depth += 1; else if (')]}'.includes(c)) depth = Math.max(0, depth - 1);
      if (c === ',' && !depth) { out.push(buf.trim()); buf = ''; } else buf += c;
    }
    out.push(buf.trim());
    return out.filter(Boolean);
  }
  /* Driver details arrive as "key=value" lines, sometimes several to a line or nested ("tuning=a:1, b:2"). */
  function parseDetail(line) {
    const KV = /^([A-Za-z][^=<>:,]*?)\s*(>=|<=|=)\s*([\s\S]*)$/;
    const pair = (s) => { const m = KV.exec(s); return m ? { k: m[1], v: (m[2] === '=' ? '' : m[2] === '>=' ? '≥ ' : '≤ ') + m[3] } : null; };
    const text = String(line), parts = splitTop(text), first = pair(parts[0] || '');
    if (!first) return [{ k: '', v: text }];
    const rest = parts.slice(1);
    if (!rest.length) return [first];
    if (/^\w+[:=]\S/.test(first.v) && rest.every((p) => /^\w+[:=]/.test(p))) {
      const sub = [first.v, ...rest].map((p) => { const m = /^(\w+)[:=]([\s\S]*)$/.exec(p); return { k: m[1], v: m[2], sub: true }; });
      return [{ k: first.k, v: '' }, ...sub];
    }
    const more = rest.map(pair);
    return more.every(Boolean) ? [first, ...more] : [pair(text)];
  }
  function meterOf(e) {
    let m;
    if (e.k === 'ram_free' && (m = /^([\d.]+)%\s*\((\d+)\/(\d+) MiB(?:, gate>=([\d.]+)%)?/.exec(e.v))) {
      const free = Number(m[1]), gate = m[4] == null ? null : Number(m[4]);
      return { name: 'Memory', text: `${Number(m[2]).toLocaleString('en-US')} of ${Number(m[3]).toLocaleString('en-US')} MiB free`, used: 100 - free, mark: gate ? 100 - gate : null, hot: gate != null && free < gate, foot: gate ? `${num(free)}% free. Simulators boot only with at least ${num(gate)}% free.` : '' };
    }
    if (e.k === 'disk' && (m = /^(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+)%/.exec(e.v))) {
      return { name: 'Disk', text: `${m[4]} of ${m[2]} free`, used: Number(m[5]), mark: null, hot: Number(m[5]) >= 90, foot: `${m[5]}% capacity used on ${m[1]}` };
    }
    return null;
  }
  const row = (k, v, cls) => h`<div class="${cls || ''}"><dt>${k}</dt><dd>${v}</dd></div>`;
  function leaseItem(l) {
    return h`<div class="item" data-k="l:${l.device_id}"><div class="item-h"><b>${l.device_id}</b>${key('Release', 'release', { id: l.device_id, cls: 'small', confirm: 'Confirm release', doing: 'Releasing…', title: 'Force-release this lease' })}</div>
      <p class="mono">${l.owner}</p>
      <p>${[l.pid ? `pid ${l.pid}` : '', l.fencing_token ? `token ${l.fencing_token}` : '', l.acquired_at ? `since ${when(l.acquired_at)}` : '', l.expires_at ? `expires ${when(l.expires_at)}` : ''].filter(Boolean).join(', ')}</p>
      ${[l.note, l.purpose].filter(Boolean).map((t) => h`<p>${t}</p>`)}</div>`;
  }
  function renderDevice() {
    const d = device(), el = $('device-body');
    if (!d) { paint(el, h`<p class="empty">${S.data ? 'Select a device to see its details.' : 'Waiting for the first sync.'}</p>`); return; }
    const all = (d.details || []).flatMap(parseDetail), meters = [], faults = [], rows = [];
    all.forEach((e) => { const m = meterOf(e); if (m) meters.push(m); else if (/error/i.test(e.k) && e.v) faults.push(e); else rows.push(e); });
    const lease = leaseOf(d.id), size = sizeOf(d);
    paint(el, h`<div data-k="dev:${d.id}">
      ${faults.map((f) => h`<div class="fault"><b>${f.k.replace(/_/g, ' ').replace(/^./, (c) => c.toUpperCase())}</b>${f.v}</div>`)}
      ${lease ? h`<section class="sec"><div class="sec-h"><h3>Lease</h3></div>${leaseItem(lease)}</section>` : ''}
      <section class="sec"><div class="sec-h"><h3>Target</h3></div><dl class="kv">
        ${row('Status', h`<span class="tone is-${toneOf(d)}">${statusOf(d)}</span>`)}
        ${d.summary ? row('Summary', tidySummary(d.summary)) : ''}
        ${row('Driver', d.driver === d.kind ? d.driver : `${d.driver}, ${d.kind}`)}
        ${row('Host', d.host || 'This machine')}
        ${row('Screen', `${num(size[0])} × ${num(size[1])} pt`)}
        ${d.sim_backend ? row('Backend', d.sim_backend) : ''}
        ${d.udid ? row('UDID', h`<span class="copyable">${mono(d.udid)}<button type="button" class="link" data-act="copy" data-copy="udid">Copy</button></span>`) : ''}
      </dl></section>
      ${meters.length ? h`<section class="sec"><div class="sec-h"><h3>Host capacity</h3></div>${meters.map((m) => h`<div class="meter"><p><b>${m.name}</b><span>${m.text}</span></p>
        <div class="bar"><i class="${m.hot ? 'hot' : ''}" style="width:${Math.max(0, Math.min(100, m.used))}%"></i>${m.mark == null ? '' : h`<u style="left:${m.mark}%"></u>`}</div>${m.foot ? h`<small>${m.foot}</small>` : ''}</div>`)}</section>` : ''}
      <section class="sec"><div class="sec-h"><h3>Diagnostics</h3>${all.length ? h`<button type="button" class="link" data-act="copy" data-copy="details">Copy all</button>` : ''}</div>
        ${rows.length ? h`<dl class="kv">${rows.map((e) => (e.k ? row(mono(e.k), e.v, e.sub ? 'sub' : '') : h`<div><dd style="grid-column:1/-1">${e.v}</dd></div>`))}</dl>` : h`<p class="none">${all.length ? 'Nothing else reported.' : 'This driver reported no diagnostics.'}</p>`}</section></div>`);
  }

  /* ---------------------------------------------------------------- render: elements tab */
  function parseAx(text) {
    const NODE = /^(\S+) (\S+) "([\s\S]*?)"(?: val="([\s\S]*?)")?(?: id=("[^"]*"|\S+))?((?: \[[^\]]*\])*) \((-?\d+),(-?\d+)\)$/;
    const lines = String(text || '').split('\n'), rows = [];
    let head = '', buf = [];
    const flush = () => { buf.forEach((l) => l.trim() && rows.push({ raw: l })); buf = []; };
    lines.forEach((l, i) => {
      if (i === 0 && /^screen \d/.test(l)) { head = l; return; }
      if (/^\.\.\. \(\d+ more/.test(l)) { flush(); rows.push({ raw: l }); return; }
      buf.push(l);
      if (!/\(-?\d+,-?\d+\)$/.test(l)) return; /* labels can contain line breaks */
      const joined = buf.join('\n'), m = NODE.exec(joined);
      if (m) { rows.push({ raw: joined, ref: m[1], role: m[2], label: m[3], val: m[4], id: m[5] && m[5].replace(/^"|"$/g, ''), flags: m[6].trim(), x: Number(m[7]), y: Number(m[8]) }); buf = []; } else flush();
    });
    flush();
    const front = /· front (\S+)/.exec(head);
    return { head, rows, front: front && front[1] !== '-' ? front[1] : '' };
  }
  const axMatches = (ax) => { const q = S.axFind.trim().toLowerCase(); return q ? ax.tree.rows.filter((r) => r.raw.toLowerCase().includes(q)) : ax.tree.rows; };
  function renderElements() {
    const d = device(), ax = d && S.ax[d.id], el = $('ax-body');
    $('n-elements').textContent = ax && ax.tree ? ax.count : '';
    $('ax-bar').hidden = !(ax && ax.tree);
    if (!d) { paint(el, h`<p class="empty">Select a device to read its elements.</p>`); return; }
    const read = key(ax && (ax.tree || ax.err) ? 'Read again' : 'Read elements', 'read-ax', { dev: d.id, doing: 'Reading…' });
    const fault = ax && ax.err ? h`<div class="fault"><b>Couldn’t read elements</b>${ax.err}</div>` : '';
    if (!ax || !ax.tree) {
      paint(el, h`${fault}<div class="empty"><p>The accessibility tree lists what is on screen on ${d.id}, with the point each element would be tapped at.</p>${read}</div>`);
      return;
    }
    const hits = axMatches(ax), [pw, ph] = sizeOf(d);
    paint($('ax-acts'), h`${key(S.axFind.trim() ? 'Copy matches' : 'Copy', 'copy-ax', {})}${read}`);
    paint($('ax-cap'), h`${S.axFind.trim() ? `${hits.length} of ${plural(ax.tree.rows.length, 'line')} match. ` : ''}${plural(ax.count, 'element')}${ax.tree.front ? ` in ${ax.tree.front}` : ''}, read ${clock(ax.at)}.${ax.stale ? h` <span class="warn">You have tapped since, so this may be out of date.</span>` : ''}`);
    paint(el, h`${fault}${hits.length ? h`<ul class="ax" data-k="ax:${d.id}">${hits.map((r) => {
      if (r.ref == null) return h`<li><span></span><span class="raw">${r.raw}</span><span></span></li>`;
      const reach = r.x >= 0 && r.y >= 0 && r.x <= pw && r.y <= ph;
      return h`<li data-x="${r.x}" data-y="${r.y}"><span class="ref" title="${r.ref}">${r.ref}</span><span class="txt"><em>${r.role}</em> ${r.label ? h`<b>${r.label}</b>` : ''}${r.val != null ? h` <em>value</em> ${r.val}` : ''}${r.id ? h` <em>#${r.id}</em>` : ''}${r.flags ? h` <span class="flag">${r.flags}</span>` : ''}</span><span class="at">${r.x}, ${r.y}${reach ? h`<button type="button" data-act="tap-ax" data-x="${r.x}" data-y="${r.y}" aria-label="Tap ${r.label || r.role} at ${r.x}, ${r.y}">Tap</button>` : ''}</span></li>`;
    })}</ul>` : h`<div class="empty"><p>${S.axFind.trim() ? h`No elements match “${S.axFind.trim()}”.` : 'The tree came back empty.'}</p>${S.axFind.trim() ? h`<button type="button" class="btn" data-act="clear-find" data-find="ax-find">Clear filter</button>` : ''}</div>`}`);
  }

  /* ---------------------------------------------------------------- render: sessions tab */
  function renderSessions() {
    const d = S.data || {}, locks = d.host_locks || [], leases = d.leases || [], svcs = d.services || [];
    const active = leases.length + svcs.filter((s) => s.alive).length + locks.filter(hostBusy).length;
    $('n-sessions').textContent = active || '';
    if (!S.data) { paint($('sessions-body'), h`<p class="empty">Waiting for the first sync.</p>`); return; }
    const lane = (name, on, val) => h`<div class="${on ? 'on' : ''}"><dt>${name}</dt><dd>${val}</dd></div>`;
    paint($('sessions-body'), h`
      <section class="sec"><div class="sec-h"><h3>Services</h3><div>${key('+ WebKit CDP', 'start', { backend: 'webkit', cls: 'small', doing: 'Starting…', title: 'Start a WebKit CDP proxy' })}${key('+ x86sim Hub', 'start', { backend: 'x86sim-hub', cls: 'small', doing: 'Starting…', title: 'Start the x86sim Hub' })}${svcs.length ? key('Stop all', 'stop', { id: 'all', cls: 'small', confirm: 'Confirm stop all', doing: 'Stopping…' }) : ''}</div></div>
        ${svcs.length ? svcs.map((s) => h`<div class="item" data-k="s:${s.id}"><div class="item-h"><b>${s.id}</b>${key('Stop', 'stop', { id: s.id, cls: 'small', doing: 'Stopping…' })}</div>
          <p>${s.backend} on ${s.ssh_host || 'this machine'}, <span class="tone ${s.alive ? 'is-ready' : 'is-unavailable'}">${s.alive ? 'running' : 'not running'}</span>${s.started_at ? ` since ${when(s.started_at)}` : ''}</p>${s.url ? h`<p class="mono">${linkTo(s.url)}</p>` : ''}</div>`) : h`<p class="none">No services running.</p>`}</section>
      <section class="sec"><div class="sec-h"><h3>Leases</h3></div>${leases.length ? leases.map(leaseItem) : h`<p class="none">No device is leased.</p>`}</section>
      <section class="sec"><div class="sec-h"><h3>Host locks</h3></div>${locks.length ? locks.map((l) => {
        const { on, max } = slotsOf(l), phase = l.phase_state || l.lock_state;
        return h`<div class="item" data-k="h:${l.host}"><div class="item-h"><b>${l.host}</b></div>
          <p>${[l.transport === 'ssh' ? `SSH to ${l.ssh_target || l.host}` : l.transport, l.memory_budget_gb ? `${l.memory_budget_gb} GB budget` : '', l.enforce_two_phase ? 'two-phase enforced' : 'two-phase off', l.remote_lock ? 'locked remotely' : 'locked locally'].filter(Boolean).join(', ')}</p>
          <dl class="lanes">${lane('Phase', !isIdle(phase), stateName(phase))}${lane('Simulator slots', on.length > 0, h`${on.length} of ${max}${pips(l)}`)}${lane('Upload', !isIdle(l.upload_state), stateName(l.upload_state))}${lane('Cold boot', !isIdle(l.cold_boot_state), stateName(l.cold_boot_state))}</dl>
          ${(l.holders || []).map((x) => h`<div class="holder ${x.stale ? 'stale' : ''}"><p><b>${x.op}</b> holds ${x.lock_name}${x.phase ? `, phase ${x.phase}` : ''}${x.slot != null ? `, slot ${x.slot}` : ''}${x.stale ? ' (stale)' : x.active_flock ? '' : ' (not locked)'}</p><p>pid ${x.pid} on ${x.host}, ${when(x.acquired_at)} to ${when(x.expires_at)}</p></div>`)}
          ${(l.locks || []).length ? h`<details><summary>${plural(l.locks.length, 'lock file')}</summary><div class="files">${l.locks.map((f) => h`<div><p>${f.lock_name}, ${f.stale ? 'stale' : f.active_flock ? 'held' : 'free'}</p><p class="mono">${f.path}</p></div>`)}</div></details>` : ''}</div>`;
      }) : h`<p class="none">No remote hosts configured.</p>`}</section>`);
  }

  /* ---------------------------------------------------------------- render: toolchain tab */
  function renderTools() {
    const eco = S.data && S.data.ecosystem, el = $('tools-body');
    if (!eco) { paint($('tool-seg'), ''); paint(el, h`<p class="empty">${S.data ? 'No toolchain report in the last sync.' : 'Waiting for the first sync.'}</p>`); return; }
    const tools = eco.tools || [], paths = (t) => t.remote_paths || {};
    const setOf = (t) => (t.installed ? 'local' : Object.keys(paths(t)).length ? 'remote' : 'missing');
    const hosts = eco.probed_hosts && eco.probed_hosts.length ? eco.probed_hosts : ['local'];
    const count = (s) => tools.filter((t) => setOf(t) === s).length, q = S.toolFind.trim().toLowerCase();
    paint($('tool-seg'), [['all', 'All', tools.length], ['local', 'Local', count('local')], ['remote', 'Remote', count('remote')], ['missing', 'Missing', count('missing')]].map(([id, name, n]) => h`<button type="button" data-k="${id}" data-act="tool-set" data-id="${id}" aria-pressed="${String(S.toolSet === id)}">${name} ${n}</button>`));
    const hits = tools.filter((t) => (S.toolSet === 'all' || setOf(t) === S.toolSet) && (!q || [t.id, t.binary, t.category, t.summary, t.iosmux_surface].join(' ').toLowerCase().includes(q)));
    if (!hits.length) { paint(el, h`<div class="empty"><p>${q ? h`No tools match “${S.toolFind.trim()}”${S.toolSet === 'all' ? '' : ' in this group'}.` : 'No tools in this group.'}</p>${q ? h`<button type="button" class="btn" data-act="clear-find" data-find="tool-find">Clear search</button>` : ''}</div>`); return; }
    const group = (id, title) => {
      const list = hits.filter((t) => setOf(t) === id);
      return list.length ? h`<section data-k="g:${id}"><h3>${title} <span>${list.length}</span></h3>${list.map((t) => h`<details data-k="t:${t.id}"><summary class="mx-row"><span><b>${t.id}</b><small>${t.summary}</small></span>${hosts.map((x) => { const on = x === 'local' ? t.installed : Boolean(paths(t)[x]); return h`<span class="dot ${on ? '' : 'no'}"><span class="sr">${on ? 'on' : 'not on'} ${x}</span></span>`; })}</summary>
        <dl class="kv">${row('Category', String(t.category || '').replace(/_/g, ' '))}${t.binary && t.binary !== t.id ? row('Binary', mono(t.binary)) : ''}${t.iosmux_surface ? row('Used by', t.iosmux_surface) : ''}${t.resolved_path ? row('local', mono(t.resolved_path)) : ''}${Object.entries(paths(t)).map(([x, p]) => row(x, mono(p)))}${t.install_hint ? row('Install', t.install_hint) : ''}${t.platforms && t.platforms.length ? row('Platforms', t.platforms.join(', ')) : ''}${t.license ? row('License', t.license) : ''}${t.upstream ? row('Upstream', linkTo(t.upstream)) : ''}</dl></details>`)}</section>` : '';
    };
    paint(el, h`<div class="mx" style="--cols:${hosts.length}"><div class="mx-row mx-top"><span>${eco.available_anywhere_count ?? '?'} of ${eco.total ?? tools.length} available</span>${hosts.map((x) => h`<span title="${x}">${x}</span>`)}</div>${group('local', 'On this machine')}${group('remote', 'Only on a remote host')}${group('missing', 'Not installed')}</div>`);
  }

  function renderSync() {
    const p = $('sync');
    p.className = S.syncErr ? 'bad' : '';
    p.title = S.syncErr || '';
    p.textContent = S.refreshing ? 'Probing devices…' : S.syncErr ? (S.syncedAt ? `Sync failed, showing ${clock(S.syncedAt)}` : 'Can’t reach iosmux') : S.syncedAt ? `Synced ${clock(S.syncedAt)}` : 'Connecting…';
    $('refresh').firstElementChild.classList.toggle('spin', S.refreshing);
    $('refresh').setAttribute('aria-disabled', String(S.refreshing));
  }
  function renderTabs() {
    document.querySelectorAll('[role="tab"]').forEach((t) => {
      const on = t.dataset.tab === S.tab;
      t.setAttribute('aria-selected', String(on));
      t.tabIndex = on ? 0 : -1;
      $('p-' + t.dataset.tab).hidden = !on;
    });
  }
  function renderAll() {
    renderSync(); renderLineup(); renderStage(); renderDevice(); renderElements(); renderSessions(); renderTools();
    layoutDevice();
  }

  /* ---------------------------------------------------------------- network */
  async function errorText(r) {
    try { const j = await r.json(); if (j && j.error) return String(j.error); } catch (_) { /* not JSON */ }
    return `HTTP ${r.status}`;
  }
  const reason = (e) => (e instanceof TypeError ? 'no response from the server' : (e && e.message) || 'unknown error');

  /* One overview request at a time. Calls made meanwhile collapse into a single follow-up. */
  async function sync(force, fresh) {
    if (S.polling) { if (force || fresh) S.again = { force: Boolean(force || (S.again && S.again.force)) }; if (force) { S.refreshing = true; renderSync(); } return; }
    S.polling = true;
    if (force) { S.refreshing = true; renderSync(); }
    try {
      const r = await fetch('/api/overview' + (force ? '?refresh=1' : ''));
      if (!r.ok) throw new Error(await errorText(r));
      const d = await r.json();
      S.data = d; S.syncErr = null; S.syncedAt = new Date();
      const devs = devices();
      if (!devs.some((x) => x.id === S.sel)) {
        const first = devs.find((x) => toneOf(x) === 'ready') || devs[0];
        clearFrame();
        S.sel = first ? first.id : null;
      }
      $('version').textContent = d.version ? `Version ${d.version}` : '';
    } catch (e) {
      S.syncErr = reason(e);
    }
    S.polling = false;
    const next = S.again;
    S.again = null;
    if (force && !(next && next.force)) S.refreshing = false;
    renderAll();
    if (next) sync(next.force, true);
  }

  async function post(path, body) {
    const r = await fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    if (!r.ok) throw new Error(await errorText(r));
    return r.json().catch(() => ({}));
  }
  /* Runs one button's request: shows it as busy, reports the outcome, then resyncs. */
  async function run(btnKey, path, body, done, failed) {
    if (S.busy.has(btnKey)) return;
    S.busy.add(btnKey);
    renderStage(); renderDevice(); renderSessions();
    try {
      const res = await post(path, body), svc = res && res.service;
      toast(done, { url: svc && svc.url });
    } catch (e) {
      toast(`${failed}: ${reason(e)}`, { bad: true });
    }
    S.busy.delete(btnKey);
    renderStage(); renderDevice(); renderSessions();
    sync(false, true);
  }

  /* ---------------------------------------------------------------- frames and taps */
  const BLANK_GIF = 'data:image/gif;base64,R0lGODlhAQABAAAAACw=';
  function teardownImg(img) {
    if (!img) return;
    img.onload = null;
    img.onerror = null;
    img.src = BLANK_GIF;
    img.remove();
  }
  function dropFrame() {
    if (!S.frame) return;
    if (S.frame.live) {
      if (S.liveImg === S.frame.img) S.liveImg = null;
      teardownImg(S.frame.img);
    } else {
      S.frame.img.remove();
      if (S.frame.url) URL.revokeObjectURL(S.frame.url);
    }
    S.frame = null;
  }
  function stopLive(keepState) {
    S.liveSeq += 1;
    if (!keepState) { S.live = false; S.livePaused = false; }
    S.liveConnecting = false;
    if (S.liveImg) {
      const img = S.liveImg;
      S.liveImg = null;
      if (S.frame && S.frame.img === img) S.frame = null;
      teardownImg(img);
    } else if (S.frame && S.frame.live) {
      dropFrame();
    }
    if (!S.frame) {
      $('spot').hidden = true;
      setCursor(null);
    }
  }
  function startLive() {
    const d = device();
    if (!d) return;
    S.captureSeq += 1;
    clearTimeout(S.retake);
    if (S.abort) S.abort.abort();
    S.abort = null; S.capturing = false; S.shotErr = null;
    stopLive(false);
    const id = d.id, seq = ++S.liveSeq;
    S.live = true; S.liveConnecting = true; S.livePaused = false;
    const base = d.mjpeg_url || `/api/devices/${encodeURIComponent(id)}/stream.mjpeg`;
    const sep = base.includes('?') ? '&' : '?';
    const src = `${base}${sep}fps=${S.mjpegFps}&quality=72&max_width=720&t=${Date.now()}`;
    const img = new Image();
    img.alt = ''; img.draggable = false;
    img.style.visibility = 'hidden';
    S.liveImg = img;
    let mounted = false;
    img.onload = () => {
      if (S.liveSeq !== seq || !S.live || S.sel !== id) { teardownImg(img); return; }
      const curDev = device();
      const [pw, ph] = sizeOf(curDev);
      if (!mounted) {
        mounted = true;
        dropFrame();
        img.style.visibility = '';
        S.liveConnecting = false;
        S.frame = { img, url: null, live: true, pw, ph, nw: img.naturalWidth, nh: img.naturalHeight, at: new Date() };
        renderStage(); layoutDevice(); renderScreen(); renderReadout();
        if (S.cursor) setCursor(S.cursor);
      } else if (S.frame && S.frame.img === img && (S.frame.nw !== img.naturalWidth || S.frame.nh !== img.naturalHeight)) {
        S.frame.nw = img.naturalWidth; S.frame.nh = img.naturalHeight;
        layoutDevice(); renderReadout();
        if (S.cursor) setCursor(S.cursor);
      }
    };
    img.onerror = () => {
      if (S.liveSeq !== seq) return;
      stopLive(false);
      S.shotErr = 'Live MJPEG stream disconnected or unavailable';
      toast(`Live stream stopped on ${id}`, { bad: true });
      renderStage(); layoutDevice(); renderScreen(); renderReadout();
    };
    $('screen').prepend(img);
    img.src = src;
    renderStage(); renderScreen(); renderReadout();
  }
  function toggleLive() {
    if (S.live) {
      stopLive(false);
      renderStage(); layoutDevice(); renderScreen(); renderReadout();
    } else {
      startLive();
    }
  }
  function clearFrame() {
    stopLive(false);
    S.captureSeq += 1;
    clearTimeout(S.retake);
    if (S.abort) S.abort.abort();
    S.abort = null; S.capturing = false; S.shotErr = null;
    dropFrame();
    $('spot').hidden = true;
    setCursor(null);
  }
  async function capture(replace) {
    const d = device();
    if (!d || (S.capturing && !replace)) return;
    if (S.live) stopLive(false);
    const id = d.id, seq = ++S.captureSeq, ctl = new AbortController();
    const current = () => S.captureSeq === seq && S.sel === id;
    clearTimeout(S.retake);
    if (S.abort) S.abort.abort();
    S.abort = ctl; S.capturing = true; S.shotErr = null;
    renderStage(); renderScreen();
    let url = null;
    try {
      const r = await fetch(`/api/devices/${encodeURIComponent(id)}/screen.jpg?t=${Date.now()}`, { signal: ctl.signal });
      if (!r.ok) throw new Error(await errorText(r));
      const hw = parseFloat(r.headers.get('X-Screen-Point-Width')), hh = parseFloat(r.headers.get('X-Screen-Point-Height'));
      const blob = await r.blob();
      if (!current()) return;
      url = URL.createObjectURL(blob);
      const img = new Image();
      img.alt = ''; img.draggable = false;
      await new Promise((ok, no) => { img.onload = ok; img.onerror = () => no(new Error('the image could not be decoded')); img.src = url; });
      if (!current()) return;
      const [pw, ph] = hw > 0 && hh > 0 ? [hw, hh] : sizeOf(d);
      dropFrame();
      S.dims[id] = [pw, ph];
      S.frame = { img, url, pw, ph, nw: img.naturalWidth, nh: img.naturalHeight, at: new Date() };
      url = null;
      $('screen').prepend(img);
    } catch (e) {
      if (current()) { S.shotErr = reason(e); if (S.frame) toast(`Capture failed: ${S.shotErr}`, { bad: true }); }
    } finally {
      if (url) URL.revokeObjectURL(url);
      if (current()) {
        S.capturing = false; S.abort = null;
        renderStage(); layoutDevice(); renderScreen(); renderDevice();
        if (S.cursor) setCursor(S.cursor);
      }
    }
  }
  async function tapAt(p) {
    const id = S.sel;
    if (!id || !p) return;
    const ping = document.createElement('span');
    ping.className = 'ping';
    place(ping, p);
    $('screen').append(ping);
    setTimeout(() => ping.remove(), 600);
    note(`Tapping ${num(p.x)}, ${num(p.y)}`);
    const seq = S.captureSeq;
    try {
      await post(`/api/devices/${encodeURIComponent(id)}/tap`, { x: p.x, y: p.y });
      if (S.ax[id]) { S.ax[id].stale = true; renderElements(); }
      if (S.sel !== id) return;
      note(`Tapped ${num(p.x)}, ${num(p.y)}`);
      if (S.live) return; /* live MJPEG already streams updates; skip single-frame retake */
      if (S.captureSeq !== seq && !S.frame && !S.capturing) return; /* frame was cleared meanwhile */
      clearTimeout(S.retake);
      S.retake = setTimeout(() => { if (S.sel === id) capture(true); }, RETAKE_MS);
    } catch (e) {
      note(null);
      toast(`Tap on ${id} failed: ${reason(e)}`, { bad: true });
    }
  }
  async function readAx() {
    const d = device();
    if (!d) return;
    const id = d.id, btn = `read-ax:@${id}`;
    showTab('elements');
    if (S.busy.has(btn)) return;
    S.busy.add(btn);
    renderStage(); renderElements();
    const ax = S.ax[id] || (S.ax[id] = {});
    try {
      const r = await fetch(`/api/devices/${encodeURIComponent(id)}/ax`);
      if (!r.ok) throw new Error(await errorText(r));
      const j = await r.json();
      if (j.error) throw new Error(j.error);
      ax.text = String(j.compact || ''); ax.tree = parseAx(ax.text); ax.at = new Date(); ax.err = null; ax.stale = false;
      ax.count = j.node_count == null ? ax.tree.rows.length : j.node_count;
      if (j.point_width > 0 && j.point_height > 0) {
        S.dims[id] = [j.point_width, j.point_height];
        if (S.frame && S.sel === id) { S.frame.pw = j.point_width; S.frame.ph = j.point_height; }
      }
    } catch (e) {
      ax.err = reason(e);
    }
    S.busy.delete(btn);
    renderStage(); renderElements(); renderDevice();
    if (S.sel === id) layoutDevice();
  }

  /* ---------------------------------------------------------------- actions */
  function select(id) {
    if (!id || id === S.sel || !devices().some((d) => d.id === id)) return;
    clearFrame();
    S.sel = id;
    keep('sessionStorage', 'sel', id);
    $('device-body').scrollTop = 0; $('ax-body').scrollTop = 0;
    renderAll();
  }
  function showTab(tab, focus) {
    S.tab = $('p-' + tab) ? tab : 'device';
    keep('sessionStorage', 'tab', S.tab);
    $('spot').hidden = true;
    const inTabs = document.activeElement && document.activeElement.getAttribute('role') === 'tab';
    renderTabs();
    if (focus || inTabs) $('t-' + S.tab).focus();
  }
  function setTheme(t) {
    S.theme = ['light', 'dark'].includes(t) ? t : 'auto';
    if (S.theme === 'auto') delete document.documentElement.dataset.theme; else document.documentElement.dataset.theme = S.theme;
    $('theme').querySelector('use').setAttribute('href', '#i-' + S.theme);
    const label = `Theme: ${S.theme === 'auto' ? 'match system' : S.theme}`;
    $('theme').title = label; $('theme').setAttribute('aria-label', label);
  }
  async function copy(text, what) {
    let ok = false;
    try { await navigator.clipboard.writeText(text); ok = true; } catch (_) {
      const t = document.createElement('textarea'), back = document.activeElement;
      t.value = text; t.style.cssText = 'position:fixed;opacity:0';
      document.body.append(t); t.select();
      try { ok = document.execCommand('copy'); } catch (_e) { ok = false; }
      t.remove(); if (back) back.focus({ preventScroll: true });
    }
    toast(ok ? `Copied ${what}` : `Couldn’t copy ${what}: the browser blocked clipboard access`, { bad: !ok });
  }
  /* Releasing someone's lease or stopping everything needs a second press within 4 s. */
  function confirmed(btnKey) {
    clearTimeout(S.armTimer);
    const ok = S.armed === btnKey;
    S.armed = ok ? null : btnKey;
    if (!ok) S.armTimer = setTimeout(() => { S.armed = null; renderDevice(); renderSessions(); }, 4000);
    renderDevice(); renderSessions();
    return ok;
  }

  const ACTIONS = {
    select: (b) => select(b.id),
    refresh: () => { if (!S.refreshing) sync(true); },
    theme: () => { setTheme({ auto: 'light', light: 'dark', dark: 'auto' }[S.theme]); keep('localStorage', 'theme', S.theme); },
    tab: (b) => showTab(b.tab),
    capture: () => capture(),
    'toggle-live': () => toggleLive(),
    clear: () => { clearFrame(); renderStage(); layoutDevice(); },
    dismiss: () => toast(null),
    'read-ax': () => readAx(),
    'tap-ax': (b) => tapAt({ x: Number(b.x), y: Number(b.y) }),
    'copy-ax': () => {
      const ax = S.ax[S.sel];
      if (!ax || !ax.tree) return;
      const q = S.axFind.trim(), hits = axMatches(ax);
      copy(q ? hits.map((r) => r.raw).join('\n') : ax.text, q ? plural(hits.length, 'matching line') : 'the element tree');
    },
    copy: (b) => { const d = device(); if (d) { if (b.copy === 'udid') copy(d.udid, 'the UDID'); else copy((d.details || []).join('\n'), 'diagnostics'); } },
    'tool-set': (b) => { S.toolSet = b.id; $('tools-body').scrollTop = 0; renderTools(); },
    'clear-find': (b) => { const f = $(b.find); f.value = ''; f.dispatchEvent(new Event('input')); f.focus(); },
    start: (b) => run(b.key, '/api/services/start', { backend: b.backend, device_id: b.dev || null }, `${b.backend} started.`, `Couldn’t start ${b.backend}`),
    stop: (b) => { if (b.id === 'all' ? confirmed(b.key) : true) run(b.key, '/api/services/stop', { id: b.id }, b.id === 'all' ? 'All services stopped.' : `${b.id} stopped.`, `Couldn’t stop ${b.id === 'all' ? 'services' : b.id}`); },
    release: (b) => { if (confirmed(b.key)) run(b.key, '/api/leases/release', { device_id: b.id }, `Lease on ${b.id} released.`, `Couldn’t release ${b.id}`); }
  };
  document.addEventListener('click', (ev) => {
    const b = ev.target.closest('[data-act]');
    if (b && b.getAttribute('aria-disabled') !== 'true' && ACTIONS[b.dataset.act]) ACTIONS[b.dataset.act](b.dataset);
  });
  document.addEventListener('change', (ev) => {
    if (ev.target && ev.target.id === 'mjpeg-fps') {
      const next = Number(ev.target.value);
      if (FPS_CHOICES.includes(next) && next !== S.mjpegFps) {
        S.mjpegFps = next;
        keep('sessionStorage', 'fps', String(next));
        if (S.live) startLive();
      }
    }
  });

  const screen = $('screen');
  /* click events carry whole pixels; the pointerup before them keeps the fraction the crosshair used */
  let up = null;
  screen.addEventListener('pointerup', (ev) => { up = ev; });
  screen.addEventListener('click', (ev) => {
    const at = up && Math.abs(up.clientX - ev.clientX) <= 1 && Math.abs(up.clientY - ev.clientY) <= 1 ? up : ev;
    up = null;
    if (!S.frame) { if (!S.liveConnecting) capture(); return; }
    const p = pointAt(at.clientX, at.clientY);
    if (p) tapAt(p);
  });
  screen.addEventListener('pointermove', (ev) => { if (S.frame) setCursor(pointAt(ev.clientX, ev.clientY)); });
  screen.addEventListener('pointerleave', () => setCursor(null));
  screen.addEventListener('blur', () => setCursor(null));
  screen.addEventListener('keydown', (ev) => {
    if (ev.ctrlKey || ev.metaKey || ev.altKey) return;
    const go = ev.key === 'Enter' || ev.key === ' ', step = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] }[ev.key];
    if (!go && !(step && S.frame)) return;
    ev.preventDefault();
    if (!S.frame) { if (!S.liveConnecting) capture(); return; }
    const [pw, ph] = pointSize(), at = S.cursor || { x: Math.round(pw / 2), y: Math.round(ph / 2) }, by = ev.shiftKey ? 1 : 10;
    if (go) { if (S.cursor) tapAt(at); else setCursor(at); return; }
    setCursor(S.cursor ? { x: Math.min(pw, Math.max(0, at.x + step[0] * by)), y: Math.min(ph, Math.max(0, at.y + step[1] * by)) } : at);
  });

  /* Point at a row in the element list to see where it sits on the device. */
  const spot = (ev) => {
    const li = ev.target.closest('li[data-x]'), el = $('spot');
    el.hidden = !li;
    if (li) place(el, { x: Number(li.dataset.x), y: Number(li.dataset.y) });
  };
  $('ax-body').addEventListener('pointerover', spot);
  $('ax-body').addEventListener('focusin', spot);
  $('ax-body').addEventListener('pointerleave', () => { $('spot').hidden = true; });
  $('ax-body').addEventListener('focusout', () => { $('spot').hidden = true; });
  $('ax-find').addEventListener('input', (ev) => { S.axFind = ev.target.value; renderElements(); });
  $('tool-find').addEventListener('input', (ev) => { S.toolFind = ev.target.value; renderTools(); });

  document.querySelector('[role="tablist"]').addEventListener('keydown', (ev) => {
    const tabs = [...document.querySelectorAll('[role="tab"]')], i = tabs.findIndex((t) => t.dataset.tab === S.tab);
    const to = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 }[ev.key];
    if (to == null) return;
    ev.preventDefault();
    showTab(tabs[(to + tabs.length) % tabs.length].dataset.tab, true);
  });
  document.addEventListener('keydown', (ev) => {
    if (ev.defaultPrevented || ev.ctrlKey || ev.metaKey || ev.altKey || ev.repeat) return;
    const inField = /^(INPUT|TEXTAREA|SELECT)$/.test(ev.target.nodeName) || ev.target.isContentEditable;
    if (ev.key === 'Escape') {
      if (inField) { if (ev.target.value) { ev.preventDefault(); ev.target.value = ''; ev.target.dispatchEvent(new Event('input')); } else ev.target.blur(); return; }
      if ($('toasts').firstElementChild) toast(null); else if (S.frame || S.capturing || S.live) ACTIONS.clear();
      return;
    }
    if (inField) return;
    const k = ev.key.toLowerCase();
    if (k === 'r') capture();
    else if (k === 'l') toggleLive();
    else if (k === 'e') readAx();
    else if (k === '/') { const f = $({ elements: 'ax-find', tools: 'tool-find' }[S.tab]); if (f && f.offsetParent) { ev.preventDefault(); f.focus(); f.select(); } }
    else if (/^[1-9]$/.test(k)) { const c = document.querySelector(`.cell[data-n="${k}"]`); if (c) select(c.dataset.id); }
  });

  /* ---------------------------------------------------------------- start */
  new ResizeObserver(() => { layoutDevice(); if (S.cursor) setCursor(null); }).observe($('canvas'));
  window.addEventListener('beforeunload', () => stopLive(false));
  window.addEventListener('pagehide', (ev) => { stopLive(false); if (!ev.persisted) dropFrame(); });
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
      if (S.live && S.liveImg) { stopLive(true); S.livePaused = true; renderStage(); renderScreen(); renderReadout(); }
    } else {
      if (S.live && S.livePaused) startLive();
      if (!S.syncedAt || Date.now() - S.syncedAt > POLL_MS) sync(false);
    }
  });
  setInterval(() => { if (!document.hidden) sync(false); }, POLL_MS);
  setTheme(recall('localStorage', 'theme'));
  showTab(recall('sessionStorage', 'tab') || 'device');
  renderAll();
  sync(false);
})();
</script>
</body>
</html>
"##;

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
            health_cache: Mutex::new(None),
            health_refresh_lock: Mutex::new(()),
            point_dims_cache: Mutex::new(HashMap::new()),
            mjpeg_stream_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_MJPEG_STREAMS)),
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
                "https://iosmux.minpeter.internal:443/".into()
            ]),
            ecosystem_cache: Mutex::new(None),
            ecosystem_refresh_lock: Mutex::new(()),
            health_cache: Mutex::new(None),
            health_refresh_lock: Mutex::new(()),
            point_dims_cache: Mutex::new(HashMap::new()),
            mjpeg_stream_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_MJPEG_STREAMS)),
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
            health_cache: Mutex::new(None),
            health_refresh_lock: Mutex::new(()),
            point_dims_cache: Mutex::new(HashMap::new()),
            mjpeg_stream_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_MJPEG_STREAMS)),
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
            health_cache: Mutex::new(None),
            health_refresh_lock: Mutex::new(()),
            point_dims_cache: Mutex::new(HashMap::new()),
            mjpeg_stream_slots: Arc::new(Semaphore::new(1)),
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
        assert!(INDEX_HTML.contains("d.mjpeg_url"));
        assert!(INDEX_HTML.contains("toggle-live"));
        assert!(INDEX_HTML.contains("mjpeg-fps"));
        assert!(INDEX_HTML.contains("d.serve_sim_supported === true"));
        assert!(INDEX_HTML.contains("visibilitychange"));
        assert!(INDEX_HTML.contains("beforeunload"));
    }
}
