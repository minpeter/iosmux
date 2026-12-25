//! Built-in zero-dependency single-binary local Web Mission Control UI (`iosmux ui`).
//!
//! Serves a self-contained dark-mode SPA and JSON/JPEG control API over `tokio::net::TcpListener`:
//! - `GET  /`                         -> Interactive Mission Control HTML dashboard
//! - `GET  /api/overview`             -> Devices, live health, host 2-phase locks, TTL leases, services & ecosystem
//! - `GET  /api/devices/:id/screen`   -> Live JPEG/PNG device frame (click-to-tap enabled in UI)
//! - `GET  /api/devices/:id/ax`       -> Live compact Accessibility tree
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
    DeviceKind, EcosystemReport, HealthReport, HostConfig, HostPhaseManager, HostTransport,
    IosDriver, IosmuxConfig, LeaseManager, ServiceBackend, ServiceStartSpec, downscale_rgb,
    list_managed_services, probe_ecosystem_multi_host, start_managed_service, stop_managed_service,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore};

const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_HEADERS: usize = 64;
const MAX_CONCURRENT_CONNS: usize = 256;
const REQUEST_TOTAL_TIMEOUT: Duration = Duration::from_secs(10);
const HEALTH_CACHE_FRESH_TTL: Duration = Duration::from_secs(12);
const HEALTH_CACHE_STALE_TTL: Duration = Duration::from_secs(60);
const ECOSYSTEM_CACHE_FRESH_TTL: Duration = Duration::from_secs(60);
const ECOSYSTEM_CACHE_STALE_TTL: Duration = Duration::from_secs(300);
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

async fn get_ecosystem_report(state: &Arc<UiServerState>, force: bool) -> EcosystemReport {
    if !force {
        let cached = {
            let guard = state.ecosystem_cache.lock().await;
            guard.as_ref().map(|(ts, rep)| (ts.elapsed(), rep.clone()))
        };
        if let Some((age, rep)) = cached {
            if age < ECOSYSTEM_CACHE_FRESH_TTL {
                return rep;
            }
            if age < ECOSYSTEM_CACHE_STALE_TTL {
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
                return rep;
            }
        }
    }
    refresh_ecosystem_report_locked(state, force).await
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

            let (health, ecosystem) = if with_eco {
                let (h, e) = tokio::join!(
                    get_health_reports(&state, force),
                    get_ecosystem_report(&state, force)
                );
                (h, Some(e))
            } else {
                (get_health_reports(&state, force).await, None)
            };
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
    });
    let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));

    // Pre-warm health and ecosystem caches in the background so the first `/api/overview`
    // request after service start does not pay full cold probe latency.
    {
        let warmup = Arc::clone(&state);
        tokio::spawn(async move {
            let started = Instant::now();
            let _ = tokio::join!(
                get_health_reports(&warmup, false),
                get_ecosystem_report(&warmup, false)
            );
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
                    let started = Instant::now();
                    match read_full_http_request(&mut stream).await {
                        Ok(req) => {
                            let method = req.method.clone();
                            let path = req.path.clone();
                            let resp = handle_request(st, req).await;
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
<meta name="color-scheme" content="dark" />
<title>iosmux · Mission Control</title>
<style>
  :root {
    --obsidian: #05080f;
    --navy: #121e2f;
    --seam: rgba(164, 198, 232, 0.18);
    --hair: rgba(164, 198, 232, 0.10);
    --hair-strong: rgba(164, 198, 232, 0.22);
    --ink: #f4f9ff;
    --text: #d9e6f3;
    --quiet: #9fb6cf;
    --faint: #85a0bd;
    --ice: #9cc3ea;
    --ready: #a4d0fa;
    --parked: #e2b66d;
    --frame: #e6f0fc;
    --serif: 'DejaVu Serif', Georgia, serif;
    --sans: 'Geist', 'Inter', system-ui, -apple-system, 'Segoe UI', sans-serif;
    --mono: 'Geist Mono', ui-monospace, 'SFMono-Regular', Menlo, Consolas, monospace;
  }
  * { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; }
  body {
    min-height: 100vh;
    background: var(--obsidian);
    color: var(--text);
    font-family: var(--sans);
    font-size: 15px;
    line-height: 1.45;
    -webkit-font-smoothing: antialiased;
    overflow-x: hidden;
  }
  button { font: inherit; color: inherit; }
  :focus { outline: none; }
  :focus-visible { outline: 2px solid var(--ice); outline-offset: 2px; }

  /* ---------------------------------------------------------------- 43 / 57 split */
  .shell {
    display: grid;
    grid-template-columns: 43fr 57fr;
    min-height: 100vh;
  }

  /* ---------------------------------------------------------------- left · obsidian editorial column */
  .control {
    position: relative;
    isolation: isolate;
    overflow: hidden;
    background: var(--obsidian);
    display: flex;
    flex-direction: column;
    padding: clamp(22px, 3.4vh, 46px) clamp(24px, 3.6vw, 52px) clamp(18px, 2.6vh, 30px);
    min-width: 0;
  }
  /* sapphire fluted-glass light — explicit multi-stop beams, no repeating pattern, no grain */
  .beams {
    position: absolute;
    left: 0;
    top: 0;
    width: 100%;
    height: min(78vh, 720px);
    z-index: -1;
    pointer-events: none;
    background:
      linear-gradient(82deg,
        rgba(10, 22, 42, 0) 0%,
        rgba(30, 62, 108, 0.200) 2.1%,
        rgba(150, 196, 240, 0.300) 3.0%,
        rgba(10, 22, 42, 0) 3.7%,
        rgba(10, 22, 42, 0) 5.3%,
        rgba(30, 62, 108, 0.182) 9.6%,
        rgba(150, 196, 240, 0.273) 10.5%,
        rgba(10, 22, 42, 0) 11.2%,
        rgba(10, 22, 42, 0) 12.8%,
        rgba(30, 62, 108, 0.164) 17.1%,
        rgba(150, 196, 240, 0.246) 18.0%,
        rgba(10, 22, 42, 0) 18.7%,
        rgba(10, 22, 42, 0) 20.3%,
        rgba(30, 62, 108, 0.146) 24.6%,
        rgba(150, 196, 240, 0.219) 25.5%,
        rgba(10, 22, 42, 0) 26.2%,
        rgba(10, 22, 42, 0) 27.8%,
        rgba(30, 62, 108, 0.128) 32.1%,
        rgba(150, 196, 240, 0.192) 33.0%,
        rgba(10, 22, 42, 0) 33.7%,
        rgba(10, 22, 42, 0) 35.8%,
        rgba(30, 62, 108, 0.110) 40.1%,
        rgba(150, 196, 240, 0.165) 41.0%,
        rgba(10, 22, 42, 0) 41.7%,
        rgba(10, 22, 42, 0) 43.8%,
        rgba(30, 62, 108, 0.092) 48.1%,
        rgba(150, 196, 240, 0.138) 49.0%,
        rgba(10, 22, 42, 0) 49.7%,
        rgba(10, 22, 42, 0) 52.3%,
        rgba(30, 62, 108, 0.074) 56.6%,
        rgba(150, 196, 240, 0.111) 57.5%,
        rgba(10, 22, 42, 0) 58.2%,
        rgba(10, 22, 42, 0) 60.8%,
        rgba(30, 62, 108, 0.056) 65.1%,
        rgba(150, 196, 240, 0.084) 66.0%,
        rgba(10, 22, 42, 0) 66.7%,
        rgba(10, 22, 42, 0) 100%),
      radial-gradient(ellipse 80% 60% at 6% 0%, rgba(40, 84, 146, 0.30) 0%, rgba(18, 42, 82, 0.10) 46%, rgba(5, 8, 15, 0) 74%);
    -webkit-mask-image: linear-gradient(180deg, #000 0%, rgba(0, 0, 0, 0.78) 26%, rgba(0, 0, 0, 0.28) 52%, rgba(0, 0, 0, 0) 76%);
            mask-image: linear-gradient(180deg, #000 0%, rgba(0, 0, 0, 0.78) 26%, rgba(0, 0, 0, 0.28) 52%, rgba(0, 0, 0, 0) 76%);
  }
  .kicker {
    margin: 0;
    font-family: var(--mono);
    font-size: 13px;
    letter-spacing: 0.14em;
    color: #a9cdf0;
    line-height: 1.2;
  }
  .wordmark {
    margin: 12px 0 0;
    font-family: var(--serif);
    font-weight: 400;
    font-size: clamp(32px, 4.4vh, 42px);
    letter-spacing: -0.035em;
    line-height: 1;
    color: var(--ink);
  }
  .summary {
    margin: 10px 0 0;
    font-size: 14.5px;
    letter-spacing: -0.011em;
    color: #c9dbee;
  }
  .sec-title {
    margin: 0 0 8px;
    font-family: var(--mono);
    font-weight: 400;
    font-size: 12.5px;
    letter-spacing: 0.14em;
    text-transform: uppercase;
    color: var(--faint);
  }
  .targets-sec { margin-top: clamp(18px, 2.8vh, 32px); }

  /* targets — flush hairline list */
  .targets { list-style: none; margin: 0; padding: 0; border-top: 1px solid var(--hair); max-height: min(36vh, 330px); overflow-y: auto; }
  .targets li { border-bottom: 1px solid var(--hair); }
  .target {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto;
    column-gap: 16px;
    row-gap: 2px;
    width: 100%;
    min-height: 50px;
    padding: 8px 4px 8px 16px;
    background: transparent;
    border: 0;
    border-radius: 0;
    text-align: left;
    cursor: pointer;
    position: relative;
    color: var(--text);
    transition: background-color 160ms ease, color 160ms ease;
  }
  .target::before {
    content: '';
    position: absolute;
    left: 0;
    top: 10px;
    bottom: 10px;
    width: 2px;
    background: transparent;
    transition: background-color 160ms ease;
  }
  .target:hover { background: rgba(156, 195, 234, 0.035); }
  .target[aria-pressed="true"] { color: var(--ink); background: linear-gradient(90deg, rgba(156, 195, 234, 0.07) 0%, rgba(156, 195, 234, 0) 70%); }
  .target[aria-pressed="true"]::before { background: var(--ice); box-shadow: 0 0 10px rgba(156, 195, 234, 0.45); }
  .t-id { font-family: var(--mono); font-size: 14px; letter-spacing: 0.01em; color: inherit; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .t-state { grid-row: 1 / span 2; grid-column: 2; align-self: center; font-family: var(--mono); font-weight: 400; font-size: 13px; letter-spacing: 0.14em; color: var(--quiet); }
  .t-state.is-ready { color: var(--ready); }
  .t-state.is-parked { color: var(--parked); }
  .t-spec { font-size: 13.5px; color: var(--quiet); min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .target[aria-pressed="true"] .t-spec { color: #c3d6ea; }

  /* runtime ledger */
  .ledger-sec { margin-top: clamp(16px, 2.4vh, 26px); }
  .ledger { margin: 0; border-top: 1px solid var(--hair); }
  .lrow {
    display: grid;
    grid-template-columns: 104px minmax(0, 1fr) auto;
    align-items: center;
    column-gap: 14px;
    min-height: 46px;
    padding: 6px 0 6px 16px;
    border-bottom: 1px solid var(--hair);
  }
  .lrow dt { font-family: var(--mono); font-size: 13px; letter-spacing: 0.14em; color: var(--faint); }
  .lrow dd { margin: 0; min-width: 0; font-family: var(--mono); font-size: 13.5px; color: var(--text); overflow-wrap: anywhere; }
  .lrow dd .sub { display: block; margin-top: 2px; font-size: 13px; color: var(--quiet); }
  .lrow .act { justify-self: end; }

  /* square architectural buttons */
  .btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 8px;
    min-height: 44px;
    padding: 0 14px;
    font-family: var(--mono);
    font-size: 13px;
    letter-spacing: 0.04em;
    color: var(--text);
    background: transparent;
    border: 1px solid var(--hair-strong);
    border-radius: 2px;
    cursor: pointer;
    white-space: nowrap;
    transition: border-color 160ms ease, color 160ms ease, background-color 160ms ease;
  }
  .btn:hover { border-color: var(--ice); color: var(--ink); background: rgba(156, 195, 234, 0.06); }
  .btn[disabled] { opacity: 0.45; cursor: not-allowed; }
  .btn[hidden] { display: none; }
  .btn-primary {
    min-height: 44px;
    padding: 0 22px;
    color: var(--ink);
    border-color: var(--ice);
    background: rgba(156, 195, 234, 0.14);
    box-shadow: inset 0 0 0 1px rgba(156, 195, 234, 0.10), 0 0 18px rgba(156, 195, 234, 0.10);
  }
  .btn-primary:hover { background: rgba(156, 195, 234, 0.24); }
  .btn-hair { min-height: 44px; padding: 0 18px; }

  .strip {
    margin-top: auto;
    padding-top: 18px;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px 10px;
  }
  .sync { font-family: var(--mono); font-size: 12.5px; letter-spacing: 0.02em; color: var(--quiet); min-height: 36px; display: inline-flex; align-items: center; margin-left: 4px; max-width: 100%; overflow-wrap: anywhere; }

  /* ---------------------------------------------------------------- right · blueprint drafting stage */
  .stage {
    position: relative;
    background: var(--navy);
    background-image: radial-gradient(ellipse 60% 52% at 50% 46%, rgba(156, 195, 234, 0.055) 0%, rgba(18, 30, 47, 0) 70%);
    border-left: 1px solid var(--seam);
    display: grid;
    grid-template-rows: auto 1fr auto auto;
    min-width: 0;
    padding: 20px clamp(24px, 3vw, 44px) 18px;
  }
  .reg { position: absolute; width: 16px; height: 16px; border: 0 solid rgba(164, 198, 232, 0.5); pointer-events: none; }
  .reg.tl { left: 14px; top: 14px; border-top-width: 1px; border-left-width: 1px; }
  .reg.tr { right: 14px; top: 14px; border-top-width: 1px; border-right-width: 1px; }
  .reg.bl { left: 14px; bottom: 14px; border-bottom-width: 1px; border-left-width: 1px; }
  .reg.br { right: 14px; bottom: 14px; border-bottom-width: 1px; border-right-width: 1px; }
  .stage-bar {
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    gap: 8px 24px;
    flex-wrap: wrap;
    font-family: var(--mono);
    font-size: 13px;
    letter-spacing: 0.12em;
    color: var(--faint);
    min-height: 20px;
  }
  .stage-bar .hi { color: #c8dcf0; font-weight: 400; }
  .figure {
    display: flex;
    align-items: center;
    justify-content: center;
    min-height: 0;
    padding: 14px 0 4px;
  }
  .elev-wrap { position: relative; padding: 24px 64px 0 64px; }
  .elev {
    position: relative;
    height: min(56vh, 560px);
    aspect-ratio: 490 / 924;
    cursor: pointer;
    border-radius: 4px;
  }
  .elev svg { position: absolute; left: 0; top: 0; width: 100%; height: 100%; display: block; overflow: visible; }
  .ruler {
    position: absolute;
    font-family: var(--mono);
    font-size: 13px;
    letter-spacing: 0.04em;
    color: var(--faint);
    white-space: nowrap;
    pointer-events: none;
    line-height: 1;
  }
  .ruler.top { transform: translate(-50%, calc(-100% - 7px)); }
  .ruler.side { transform: translate(9px, -50%); }
  /* screen slot sits exactly on the SVG display rect (x 0..393, y 0..852 inside a -40/-44 490×924 viewBox) */
  .slot {
    position: absolute;
    left: 8.1633%;
    top: 4.7619%;
    width: 80.2041%;
    height: 92.2078%;
    border-radius: 13.99% / 6.455%;
    overflow: hidden;
  }
  .slot img { position: absolute; left: 0; top: 0; width: 100%; height: 100%; object-fit: contain; display: block; background: var(--obsidian); cursor: crosshair; user-select: none; -webkit-user-drag: none; }
  .callout {
    position: absolute;
    left: 7%;
    right: 7%;
    top: 66%;
    text-align: center;
    font-family: var(--mono);
    font-size: 12.5px;
    line-height: 1.5;
    letter-spacing: 0.02em;
    color: var(--ice);
    pointer-events: none;
  }
  .callout i { display: block; font-style: normal; max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .callout .cid { display: block; color: var(--ink); letter-spacing: 0.05em; margin-bottom: 2px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .callout .hint { display: block; margin-top: 10px; color: var(--faint); white-space: nowrap; }
  .stage[data-mode="live"] .callout { display: none; }
  .reticle { position: absolute; left: 0; top: 0; width: 100%; height: 100%; pointer-events: none; opacity: 0; transition: opacity 120ms ease; }
  .slot.tracking .reticle { opacity: 1; }
  .reticle .rx, .reticle .ry { position: absolute; background: rgba(164, 208, 250, 0.55); }
  .reticle .rx { left: 0; right: 0; height: 1px; }
  .reticle .ry { top: 0; bottom: 0; width: 1px; }
  .reticle .rc { position: absolute; width: 22px; height: 22px; margin: -11px 0 0 -11px; border: 1px solid var(--ready); border-radius: 50%; }
  .reticle .rt { position: absolute; margin: 12px 0 0 12px; padding: 3px 6px; font-family: var(--mono); font-size: 13px; color: var(--ink); background: rgba(5, 8, 15, 0.82); border: 1px solid var(--hair-strong); border-radius: 2px; white-space: nowrap; }
  .ping { position: absolute; width: 28px; height: 28px; margin: -14px 0 0 -14px; border: 1.5px solid var(--ready); border-radius: 50%; pointer-events: none; animation: ping 520ms ease-out forwards; }
  @keyframes ping { from { transform: scale(0.5); opacity: 1; } to { transform: scale(2.2); opacity: 0; } }

  .actions { display: flex; flex-wrap: wrap; justify-content: center; gap: 10px; padding: 12px 0 2px; }
  .stage-foot { margin-top: 10px; }

  /* ---------------------------------------------------------------- dialogs */
  dialog {
    width: min(92vw, 880px);
    max-height: 88vh;
    padding: 0;
    color: var(--text);
    background: #0a111c;
    border: 1px solid var(--seam);
    border-radius: 2px;
    box-shadow: 0 40px 120px rgba(0, 0, 0, 0.6);
  }
  dialog::backdrop { background: rgba(3, 6, 12, 0.72); }
  .dlg-head {
    position: sticky;
    top: 0;
    z-index: 2;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    padding: 16px 28px;
    background: #0a111c;
    border-bottom: 1px solid var(--hair);
  }
  .dlg-title { margin: 0; font-family: var(--serif); font-weight: 400; font-size: 26px; letter-spacing: -0.03em; color: var(--ink); }
  .dlg-body { padding: 4px 28px 28px; }
  .dlg-sec { padding-top: 18px; scroll-margin-top: 80px; }
  .dlg-sec-head { display: flex; align-items: center; justify-content: space-between; gap: 10px 16px; flex-wrap: wrap; margin-bottom: 10px; }
  .dlg-sec-head .sec-title { margin: 0; }
  .btns { display: flex; flex-wrap: wrap; gap: 8px; }
  .hl { list-style: none; margin: 0; padding: 0; border-top: 1px solid var(--hair); }
  .hl li {
    display: grid;
    grid-template-columns: 180px minmax(0, 1fr) 96px;
    align-items: center;
    gap: 6px 16px;
    min-height: 52px;
    padding: 8px 0;
    border-bottom: 1px solid var(--hair);
    font-size: 13.5px;
  }
  .hl li > :last-child:not(.empty) { justify-self: end; }
  .hl .k { font-family: var(--mono); color: var(--ink); overflow-wrap: anywhere; }
  .hl .m { font-family: var(--mono); font-size: 13px; color: var(--quiet); overflow-wrap: anywhere; }
  .hl .m a { display: inline-flex; align-items: center; min-height: 44px; color: var(--ready); text-decoration: none; }
  .hl .m a:hover { text-decoration: underline; text-underline-offset: 3px; }
  .hl .empty { grid-column: 1 / -1; color: var(--faint); font-family: var(--mono); font-size: 13px; }
  .tag { font-family: var(--mono); font-size: 13px; letter-spacing: 0.12em; }
  .tag.ok { color: var(--ready); }
  .tag.warn { color: var(--parked); }
  .eco-sum { margin: 0 0 14px; font-family: var(--mono); font-size: 13px; color: var(--quiet); }
  .eco { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 0 28px; }
  .eco h4 { margin: 0 0 8px; font-family: var(--mono); font-weight: 400; font-size: 13px; letter-spacing: 0.14em; color: var(--faint); }
  .eco ul { list-style: none; margin: 0; padding: 0; border-top: 1px solid var(--hair); }
  .eco li { padding: 10px 0; border-bottom: 1px solid var(--hair); }
  .eco .k { display: block; font-family: var(--mono); font-size: 13.5px; color: var(--ink); }
  .eco .m { display: block; margin-top: 2px; font-size: 13px; color: var(--quiet); }
  .eco .w { display: block; margin-top: 2px; font-family: var(--mono); font-size: 13px; color: var(--ice); overflow-wrap: anywhere; }
  .eco .miss .k { color: var(--quiet); }
  pre.ax {
    margin: 0;
    padding: 20px 28px 28px;
    font-family: var(--mono);
    font-size: 13px;
    line-height: 1.6;
    color: #cfe0f1;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }

  /* ---------------------------------------------------------------- responsive */
  @media (max-width: 959.98px) {
    .shell { grid-template-columns: minmax(0, 1fr); min-height: 0; }
    .strip-sep { display: none; }
    .strip { padding-top: 32px; }
    .control { padding: 40px 22px 32px; }
    .beams { height: 520px; }
    .stage { border-left: 0; border-top: 1px solid var(--seam); padding: 32px 18px 34px; }
    .elev-wrap { padding: 26px 58px 0 6px; }
    .elev { height: auto; width: min(60vw, 320px); }
    .lrow { grid-template-columns: minmax(0, 1fr) auto; padding-left: 14px; row-gap: 4px; }
    .lrow dt { grid-column: 1 / -1; }
    .target { padding-left: 14px; }
    .hl li { grid-template-columns: minmax(0, 1fr) auto; }
    .hl li .m { grid-column: 1 / 2; }
    .eco { grid-template-columns: minmax(0, 1fr); gap: 20px; }
    .dlg-head, .dlg-body { padding-left: 18px; padding-right: 18px; }
    pre.ax { padding: 18px; }
  }
  @media (prefers-reduced-motion: reduce) {
    *, *::before, *::after { transition: none !important; animation: none !important; scroll-behavior: auto !important; }
  }
</style>
</head>
<body>
<main class="shell">
  <section class="control" aria-label="Mission control">
    <div class="beams" aria-hidden="true"></div>
    <header>
      <p class="kicker" id="ver">MISSION CONTROL</p>
      <h1 class="wordmark">iosmux</h1>
      <p class="summary" id="summary">Reading targets…</p>
    </header>

    <section class="targets-sec" aria-labelledby="targets-h">
      <h2 class="sec-title" id="targets-h">Targets</h2>
      <ul class="targets" id="targets" aria-label="Device targets"></ul>
    </section>

    <section class="ledger-sec" aria-labelledby="ledger-h">
      <h2 class="sec-title" id="ledger-h">Active runtime</h2>
      <dl class="ledger" id="ledger">
        <div class="lrow"><dt>HOST LOCK</dt><dd>—</dd></div>
        <div class="lrow"><dt>LEASE</dt><dd>—</dd></div>
        <div class="lrow"><dt>SERVICES</dt><dd>—</dd></div>
      </dl>
    </section>

    <div class="strip">
      <button type="button" class="btn" data-act="refresh">Refresh</button>
      <button type="button" class="btn" data-act="tools" id="tools-btn" aria-haspopup="dialog">Tools (–/–)</button>
      <span class="sync" id="sync" role="status" aria-live="polite">Syncing…</span>
    </div>
  </section>

  <section class="stage" id="stage" data-mode="idle" aria-label="Device stage">
    <i class="reg tl" aria-hidden="true"></i><i class="reg tr" aria-hidden="true"></i><i class="reg bl" aria-hidden="true"></i><i class="reg br" aria-hidden="true"></i>

    <div class="stage-bar">
      <div>FRONT ELEVATION · <b class="hi" id="elev-id">—</b></div>
      <div id="elev-driver">—</div>
    </div>

    <div class="figure">
      <div class="elev-wrap">
        <div class="elev" id="elev" role="button" tabindex="0" aria-label="Capture frame from selected target">
          <svg data-gestalt-domain-medium="true" viewBox="-40 -44 490 924" xmlns="http://www.w3.org/2000/svg" aria-hidden="true" focusable="false">
            <g fill="none" stroke-linejoin="round" stroke-linecap="round">
              <!-- dimension lines -->
              <g stroke="#9cc3ea" stroke-width="0.9" opacity="0.75">
                <line x1="0" y1="-30" x2="393" y2="-30" />
                <line x1="0" y1="-38" x2="0" y2="-18" stroke-dasharray="2 3" />
                <line x1="393" y1="-38" x2="393" y2="-18" stroke-dasharray="2 3" />
                <line x1="196.5" y1="-34" x2="196.5" y2="-26" />
                <line x1="428" y1="0" x2="428" y2="852" />
                <line x1="414" y1="0" x2="436" y2="0" stroke-dasharray="2 3" />
                <line x1="414" y1="852" x2="436" y2="852" stroke-dasharray="2 3" />
                <line x1="424" y1="426" x2="432" y2="426" />
              </g>
              <!-- side buttons: action + volume (left) · side button (right) -->
              <g stroke="#e6f0fc" stroke-width="1.4" fill="#121e2f">
                <rect x="-16.5" y="112" width="5" height="34" rx="2.2" />
                <rect x="-16.5" y="176" width="5" height="62" rx="2.2" />
                <rect x="-16.5" y="252" width="5" height="62" rx="2.2" />
                <rect x="404.5" y="198" width="5" height="100" rx="2.2" />
              </g>
              <!-- camera control (sapphire, flush) -->
              <rect x="400.5" y="520" width="7" height="62" rx="3.5" stroke="#9cc3ea" stroke-width="1.1" fill="#16263c" />
              <!-- titanium frame -->
              <rect x="-12" y="-12" width="417" height="876" rx="66" stroke="#e6f0fc" stroke-width="2" fill="#132136" />
              <rect x="-7" y="-7" width="407" height="866" rx="61" stroke="#9cc3ea" stroke-width="0.8" opacity="0.65" />
              <!-- display -->
              <rect x="0" y="0" width="393" height="852" rx="55" stroke="#c5dff6" stroke-width="1.1" fill="#0d1828" />
              <!-- corner-radius centres -->
              <path d="M51 55h8M55 51v8M334 55h8M338 51v8M51 797h8M55 793v8M334 797h8M338 793v8" stroke="#9cc3ea" stroke-width="0.7" opacity="0.6" />
              <!-- architectural crosshairs -->
              <g stroke="#9cc3ea" stroke-width="0.7" opacity="0.42" stroke-dasharray="3 7">
                <line x1="196.5" y1="72" x2="196.5" y2="820" />
                <line x1="18" y1="426" x2="375" y2="426" />
              </g>
              <!-- MagSafe calibration rings (hidden line, rear) -->
              <g stroke="#9cc3ea">
                <circle cx="196.5" cy="426" r="92" stroke-width="0.9" stroke-dasharray="7 5" opacity="0.7" />
                <circle cx="196.5" cy="426" r="78" stroke-width="0.7" opacity="0.4" />
                <circle cx="196.5" cy="426" r="46" stroke-width="0.7" opacity="0.32" />
                <path d="M196.5 334v-10M196.5 518v10M104.5 426h-10M288.5 426h10M131.4 360.9l-6.4-6.4M261.6 360.9l6.4-6.4M131.4 491.1l-6.4 6.4M261.6 491.1l6.4 6.4" stroke-width="0.9" opacity="0.7" />
                <rect x="190" y="536" width="13" height="40" rx="6.5" stroke-width="0.8" stroke-dasharray="3 3" opacity="0.6" />
              </g>
              <!-- dynamic island -->
              <rect x="133.5" y="11" width="126" height="37" rx="18.5" stroke="#e6f0fc" stroke-width="1.3" fill="#05080f" />
              <circle cx="238" cy="29.5" r="7.5" stroke="#9cc3ea" stroke-width="0.9" />
              <circle cx="238" cy="29.5" r="3" stroke="#9cc3ea" stroke-width="0.7" opacity="0.7" />
              <!-- home indicator -->
              <rect x="131.5" y="831" width="130" height="5" rx="2.5" stroke="#9cc3ea" stroke-width="0.8" opacity="0.6" />
            </g>
          </svg>
          <i class="ruler top" style="left:8.1633%;top:1.5152%">0</i>
          <i class="ruler top" id="ruler-mid-x" style="left:48.2653%;top:1.5152%">201</i>
          <i class="ruler top" id="ruler-max-x" style="left:88.3673%;top:1.5152%">402 pt</i>
          <i class="ruler side" style="left:97.1429%;top:4.7619%">0</i>
          <i class="ruler side" id="ruler-max-y" style="left:97.1429%;top:96.9697%">874 pt</i>
          <div class="slot" id="slot">
            <div class="callout" id="callout"><b class="cid">—</b></div>
            <div class="reticle" aria-hidden="true"><div class="rx"></div><div class="ry"></div><div class="rc"></div><div class="rt"></div></div>
          </div>
        </div>
      </div>
    </div>

    <div class="actions">
      <button type="button" class="btn btn-primary" data-act="capture">Capture Frame</button>
      <button type="button" class="btn btn-hair" data-act="ax" aria-haspopup="dialog">AX Tree</button>
      <button type="button" class="btn btn-hair" data-act="stream" id="stream-btn" hidden>Stream</button>
    </div>

    <div class="stage-bar stage-foot">
      <div id="pointer">POINTER — · —</div>
      <div id="frame-state">IDLE ELEVATION</div>
    </div>
  </section>
</main>

<dialog id="tools-modal" aria-labelledby="tools-title">
  <div class="dlg-head">
    <h2 class="dlg-title" id="tools-title">Sessions &amp; Tools</h2>
    <button type="button" class="btn" data-act="close">Close</button>
  </div>
  <div class="dlg-body">
    <section class="dlg-sec" id="sec-services" aria-labelledby="svc-h">
      <div class="dlg-sec-head">
        <h3 class="sec-title" id="svc-h">Managed services</h3>
        <div class="btns">
          <button type="button" class="btn" data-act="start" data-backend="webkit">+ WebKit CDP</button>
          <button type="button" class="btn" data-act="start" data-backend="x86sim-hub">+ x86sim Hub</button>
          <button type="button" class="btn" data-act="stop" data-id="all">Stop All</button>
        </div>
      </div>
      <ul class="hl" id="svc-list"></ul>
    </section>
    <section class="dlg-sec" aria-labelledby="lock-h">
      <div class="dlg-sec-head"><h3 class="sec-title" id="lock-h">Host locks</h3></div>
      <ul class="hl" id="lock-list"></ul>
    </section>
    <section class="dlg-sec" aria-labelledby="lease-h">
      <div class="dlg-sec-head"><h3 class="sec-title" id="lease-h">Leases</h3></div>
      <ul class="hl" id="lease-list"></ul>
    </section>
    <section class="dlg-sec" id="sec-eco" aria-labelledby="eco-h">
      <div class="dlg-sec-head"><h3 class="sec-title" id="eco-h">Ecosystem matrix</h3></div>
      <p class="eco-sum" id="eco-sum"></p>
      <div class="eco" id="eco"></div>
    </section>
  </div>
</dialog>

<dialog id="ax-modal" aria-labelledby="ax-title">
  <div class="dlg-head">
    <h2 class="dlg-title" id="ax-title">Accessibility tree</h2>
    <button type="button" class="btn" data-act="close">Close</button>
  </div>
  <pre class="ax" id="ax-body">Loading…</pre>
</dialog>

<script>
(function () {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const state = {
    data: null,
    sel: null,
    live: false,
    img: null,
    imgUrl: null,
    pointW: 402,
    pointH: 874,
    captureSeq: 0,
    overviewInFlight: false,
    lastTargetsJson: null,
    lastLedgerJson: null,
    lastToolsJson: null,
    statusHoldUntil: 0
  };

  function esc(v) {
    return String(v == null ? '' : v).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }
  function safeHref(u) {
    try {
      const x = new URL(String(u), window.location.href);
      return (x.protocol === 'http:' || x.protocol === 'https:') ? x.href : '#';
    } catch (e) { return '#'; }
  }
  function port(u) { try { const x = new URL(String(u)); return x.port || (x.protocol === 'https:' ? '443' : '80'); } catch (e) { return ''; } }
  function clock() { return new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }); }
  function say(msg, holdMs) {
    if (holdMs) state.statusHoldUntil = Date.now() + holdMs;
    $('sync').textContent = msg;
  }
  function formatOwner(raw) {
    return String(raw || '').replace(/\s*\((pid\s+\d+)\)/i, ' · $1').trim();
  }
  function stateClass(s) { const k = String(s || '').toLowerCase(); return k === 'ready' ? 'is-ready' : (k === 'parked' ? 'is-parked' : ''); }
  function device() { return ((state.data && state.data.devices) || []).find((d) => d.id === state.sel) || null; }
  function formatPt(v) { return Number.isInteger(v) ? String(v) : String(Math.round(v * 10) / 10); }
  function updateRulers(pw, ph) {
    if (!(pw > 0 && ph > 0)) return;
    state.pointW = pw;
    state.pointH = ph;
    $('ruler-mid-x').textContent = formatPt(pw / 2);
    $('ruler-max-x').textContent = `${formatPt(pw)} pt`;
    $('ruler-max-y').textContent = `${formatPt(ph)} pt`;
  }

  async function post(path, body, label) {
    say(label + '…', 6000);
    try {
      const r = await fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
      if (!r.ok) {
        let detail = 'HTTP ' + r.status;
        try {
          const errJson = await r.json();
          if (errJson && errJson.error) detail = errJson.error;
        } catch (_) {}
        throw new Error(detail);
      }
      state.statusHoldUntil = 0;
      return true;
    } catch (e) {
      say(label + ' failed · ' + (e && e.message ? e.message : 'offline'), 6000);
      return false;
    }
  }

  /* ------------------------------------------------------------ render */
  function renderTargets(d) {
    const devs = d.devices || [];
    $('targets').innerHTML = devs.length ? devs.map((dev) => `
      <li><button type="button" class="target" data-act="select" data-id="${esc(dev.id)}" aria-pressed="${dev.id === state.sel}">
        <span class="t-id">${esc(dev.id)}</span>
        <b class="t-state ${stateClass(dev.status)}">${esc(String(dev.status || 'unknown').toUpperCase())}</b>
        <span class="t-spec">${esc(dev.driver)} · ${esc(dev.kind)}</span>
      </button></li>`).join('') : '<li><p class="t-spec" style="padding:16px 18px;margin:0">No targets discovered yet.</p></li>';
  }

  function formatLockDetail(h) {
    const slots = Array.isArray(h.active_crawl_slots) ? h.active_crawl_slots.length : 0;
    const maxSims = h.max_concurrent_sims || 2;
    const parts = [`slots ${slots}/${maxSims}`];
    if (h.upload_state && h.upload_state !== 'idle') parts.push(`upload:${h.upload_state}`);
    if (h.cold_boot_state && h.cold_boot_state !== 'idle') parts.push(`boot:${h.cold_boot_state}`);
    if (h.remote_lock) parts.push('remote-ssh');
    const activeHolders = (h.holders || []).filter((x) => x.active_flock || x.stale);
    if (activeHolders.length) {
      const h0 = activeHolders[0];
      parts.push(`${h0.op} pid ${h0.pid}${h0.slot != null ? ` #${h0.slot}` : ''}${h0.stale ? ' [stale]' : ''}`);
    }
    return parts.join(' · ');
  }

  function renderLedger(d) {
    const locks = d.host_locks || [], leases = d.leases || [], svcs = (d.services || []).filter((s) => s.alive);
    const lk = locks[0], ls = leases[0];
    const lockSub = lk ? formatLockDetail(lk) : '';
    const lockTxt = lk ? `${esc(lk.host)} · ${esc(lk.memory_budget_gb)} GB · ${esc(lk.phase_state || lk.lock_state)}${locks.length > 1 ? ` · +${locks.length - 1}` : ''}${lockSub ? `<span class="sub">${esc(lockSub)}</span>` : ''}` : 'no remote hosts';
    const leaseSub = ls ? `${formatOwner(ls.owner)}${ls.pid ? ` · pid ${ls.pid}` : ''}${ls.fencing_token ? ` · #${ls.fencing_token}` : ''}` : '';
    const leaseTxt = ls ? `${esc(ls.device_id)}${leases.length > 1 ? ` · +${leases.length - 1}` : ''}${leaseSub ? `<span class="sub">${esc(leaseSub)}</span>` : ''}` : 'none held';
    const svcSub = svcs.map((s) => `${esc(s.backend)} :${esc(port(s.url))}`).join(' · ');
    $('ledger').innerHTML = `
      <div class="lrow"><dt>HOST LOCK</dt><dd>${lockTxt}</dd></div>
      <div class="lrow"><dt>LEASE</dt><dd>${leaseTxt}</dd>${ls ? `<button type="button" class="btn act" data-act="release" data-id="${esc(ls.device_id)}">Release</button>` : ''}</div>
      <div class="lrow"><dt>SERVICES</dt><dd>${svcs.length} alive${svcSub ? `<span class="sub">${svcSub}</span>` : ''}</dd><button type="button" class="btn act" data-act="manage" aria-haspopup="dialog">Manage</button></div>`;
  }

  function renderStage() {
    const dev = device();
    $('elev-id').textContent = dev ? dev.id : '—';
    $('elev-driver').textContent = dev ? `${dev.driver} · ${dev.host || 'local'}`.toUpperCase() : '—';
    const pw = dev && dev.point_width > 0 ? dev.point_width : state.pointW;
    const ph = dev && dev.point_height > 0 ? dev.point_height : state.pointH;
    updateRulers(pw, ph);
    const rawSummary = dev ? String(dev.summary || '').split(' · ')[0] : '';
    const perf = rawSummary.replace(/\s*\([0-9A-Fa-f-]{12,}\)/g, '').trim();
    $('callout').innerHTML = dev
      ? `<b class="cid">${esc(dev.id)}</b><i>${formatPt(pw)} × ${formatPt(ph)} pt</i>${perf ? `<i title="${esc(rawSummary)}">${esc(perf)}</i>` : ''}<em class="hint">click to capture</em>`
      : '<b class="cid">no target</b>';
    const canStream = Boolean(dev && (dev.driver === 'sim' || dev.driver === 'x86sim'));
    $('stream-btn').hidden = !canStream;
    $('stream-btn').textContent = dev && dev.driver === 'x86sim' ? 'Hub Stream' : 'Stream';
    $('elev').setAttribute('aria-label', dev ? `Capture frame from ${dev.id}` : 'No target selected');
  }

  function renderTools(d) {
    const svcs = d.services || [], locks = d.host_locks || [], leases = d.leases || [];
    $('svc-list').innerHTML = svcs.length ? svcs.map((s) => {
      const href = safeHref(s.url);
      const link = href !== '#' ? `<a href="${esc(href)}" target="_blank" rel="noopener noreferrer">${esc(s.url)}</a>` : esc(s.url || '—');
      return `<li><span class="k">${esc(s.id)}</span><span class="m">${esc(s.backend)} · <b class="tag ${s.alive ? 'ok' : 'warn'}">${s.alive ? 'ALIVE' : 'STOPPED'}</b> · ${link} · ${esc(s.ssh_host || 'local')}</span><button type="button" class="btn" data-act="stop" data-id="${esc(s.id)}">Stop</button></li>`;
    }).join('') : '<li><span class="empty">No managed services running.</span></li>';
    $('lock-list').innerHTML = locks.length ? locks.map((h) => {
      const state = h.phase_state || h.lock_state || 'idle';
      const busy = state !== 'idle' || (h.upload_state && h.upload_state !== 'idle') || (h.cold_boot_state && h.cold_boot_state !== 'idle');
      const badge = state !== 'idle' ? state : (h.upload_state && h.upload_state !== 'idle' ? h.upload_state : (h.cold_boot_state && h.cold_boot_state !== 'idle' ? h.cold_boot_state : 'idle'));
      return `<li><span class="k">${esc(h.host)}</span><span class="m">${esc(h.ssh_target || h.transport)} · ${esc(h.memory_budget_gb)} GB · ${esc(formatLockDetail(h))}</span><b class="tag ${busy ? 'warn' : 'ok'}">${esc(String(badge).toUpperCase())}</b></li>`;
    }).join('') : '<li><span class="empty">No remote hosts configured.</span></li>';
    $('lease-list').innerHTML = leases.length ? leases.map((l) => `<li><span class="k">${esc(l.device_id)}</span><span class="m">${esc(formatOwner(l.owner))}${l.pid ? ` · pid ${esc(l.pid)}` : ''}${l.fencing_token ? ` · token #${esc(l.fencing_token)}` : ''}${(l.note || l.purpose) ? ` · ${esc(l.note || l.purpose)}` : ''}</span><button type="button" class="btn" data-act="release" data-id="${esc(l.device_id)}">Release</button></li>`).join('') : '<li><span class="empty">No active device leases.</span></li>';
    const eco = d.ecosystem || { tools: [], probed_hosts: [] };
    const tools = eco.tools || [];
    const hasRemote = (t) => Object.keys(t.remote_paths || {}).length > 0;
    const local = tools.filter((t) => t.installed);
    const remote = tools.filter((t) => !t.installed && hasRemote(t));
    const missing = tools.filter((t) => !t.installed && !hasRemote(t));
    $('eco-sum').textContent = `${eco.available_anywhere_count ?? '–'} of ${eco.total ?? '–'} reachable · ${eco.installed_count ?? '–'} local · probed ${(eco.probed_hosts || []).join(', ') || '—'}`;
    const col = (title, list, kind) => `<div><h4>${title} · ${list.length}</h4><ul>${list.length ? list.map((t) => {
      const where = kind === 'remote' ? Object.entries(t.remote_paths || {}).map(([h, p]) => `${h}:${p}`).join(' · ') : '';
      return `<li class="${kind === 'miss' ? 'miss' : ''}"><span class="k">${esc(t.id)}</span><span class="m">${esc(t.summary)}</span>${where ? `<span class="w">${esc(where)}</span>` : ''}</li>`;
    }).join('') : '<li><span class="m">—</span></li>'}</ul></div>`;
    $('eco').innerHTML = col('Local', local, 'local') + col('Remote', remote, 'remote') + col('Not installed', missing, 'miss');
    $('tools-btn').textContent = `Tools (${eco.available_anywhere_count ?? '–'}/${eco.total ?? '–'})`;
  }

  function focusKey(el) {
    if (!el || !el.dataset || !el.dataset.act) return null;
    return [el.dataset.act, el.dataset.id || '', el.dataset.backend || ''];
  }
  function restoreFocus(key) {
    if (!key) return;
    const [act, id, backend] = key;
    const sel = `[data-act="${CSS.escape(act)}"]${id ? `[data-id="${CSS.escape(id)}"]` : ''}${backend ? `[data-backend="${CSS.escape(backend)}"]` : ''}`;
    const el = document.querySelector(sel);
    if (el) el.focus({ preventScroll: true });
  }

  async function loadOverview(force) {
    if (state.overviewInFlight && !force) return;
    state.overviewInFlight = true;
    if (force) {
      state.statusHoldUntil = 0;
      say('Refreshing…');
    } else if (!state.data) {
      say('Syncing…');
    }
    try {
      const r = await fetch(`/api/overview${force ? '?refresh=1' : ''}`);
      if (!r.ok) {
        let detail = `HTTP ${r.status}`;
        try {
          const errJson = await r.json();
          if (errJson && errJson.error) detail = errJson.error;
        } catch (_) {}
        throw new Error(detail);
      }
      const d = await r.json();
      state.data = d;
      const activeKey = focusKey(document.activeElement);
      const devs = d.devices || [];
      const prevSel = state.sel;
      if (!devs.some((x) => x.id === state.sel)) state.sel = devs.length ? devs[0].id : null;
      const ready = devs.filter((x) => String(x.status).toLowerCase() === 'ready').length;
      const nl = (d.leases || []).length;
      $('ver').textContent = `MISSION CONTROL · V${String(d.version || '').toUpperCase()}`;
      $('summary').textContent = `${ready} of ${devs.length} targets ready · ${nl} ${nl === 1 ? 'lease' : 'leases'} held`;

      const targetsJson = JSON.stringify({ sel: state.sel, devs: devs.map((x) => [x.id, x.status, x.driver, x.kind]) });
      if (targetsJson !== state.lastTargetsJson) {
        state.lastTargetsJson = targetsJson;
        renderTargets(d);
      }
      const ledgerJson = JSON.stringify({ locks: d.host_locks, leases: d.leases, svcs: (d.services || []).filter((s) => s.alive) });
      if (ledgerJson !== state.lastLedgerJson) {
        state.lastLedgerJson = ledgerJson;
        renderLedger(d);
      }
      const toolsJson = JSON.stringify({ locks: d.host_locks, leases: d.leases, svcs: d.services, eco: d.ecosystem });
      if (toolsJson !== state.lastToolsJson) {
        state.lastToolsJson = toolsJson;
        renderTools(d);
      }
      if (!state.live || prevSel !== state.sel) renderStage();
      if (activeKey && document.activeElement === document.body) restoreFocus(activeKey);
      if (force || Date.now() >= state.statusHoldUntil) say(`Synced ${clock()}`);
    } catch (e) {
      if (force || Date.now() >= state.statusHoldUntil) say(`Sync failed · ${e && e.message ? e.message : e}`);
    } finally {
      state.overviewInFlight = false;
    }
  }

  /* ------------------------------------------------------------ live frame + click-to-tap */
  function toIdle() {
    state.live = false;
    state.captureSeq += 1;
    if (state.img) { state.img.remove(); state.img = null; }
    if (state.imgUrl) { URL.revokeObjectURL(state.imgUrl); state.imgUrl = null; }
    $('stage').dataset.mode = 'idle';
    $('slot').classList.remove('tracking');
    $('frame-state').textContent = 'IDLE ELEVATION';
    $('pointer').textContent = 'POINTER — · —';
    renderStage();
  }

  async function capture() {
    const id = state.sel;
    if (!id) return;
    const seq = ++state.captureSeq;
    say(`Capturing ${id}…`, 6000);
    try {
      const r = await fetch(`/api/devices/${encodeURIComponent(id)}/screen.jpg?t=${Date.now()}`);
      if (!r.ok) {
        let detail = `HTTP ${r.status}`;
        try {
          const errJson = await r.json();
          if (errJson && errJson.error) detail = errJson.error;
        } catch (_) {}
        throw new Error(detail);
      }
      const hdrW = parseFloat(r.headers.get('X-Screen-Point-Width') || '');
      const hdrH = parseFloat(r.headers.get('X-Screen-Point-Height') || '');
      const blob = await r.blob();
      if (state.sel !== id || state.captureSeq !== seq) return;
      const objUrl = URL.createObjectURL(blob);
      const img = new Image();
      img.alt = `Live frame · ${id}`;
      img.draggable = false;
      img.onload = () => {
        if (state.sel !== id || state.captureSeq !== seq) {
          URL.revokeObjectURL(objUrl);
          return;
        }
        if (hdrW > 0 && hdrH > 0) updateRulers(hdrW, hdrH);
        if (state.img && state.img !== img) state.img.remove();
        if (state.imgUrl) URL.revokeObjectURL(state.imgUrl);
        state.img = img;
        state.imgUrl = objUrl;
        state.live = true;
        $('slot').insertBefore(img, $('slot').firstChild);
        $('stage').dataset.mode = 'live';
        $('frame-state').textContent = `FRAME ${clock()} · ${formatPt(state.pointW)}×${formatPt(state.pointH)} pt (${img.naturalWidth}×${img.naturalHeight} px)`;
        say(`Frame ${id} · ${clock()}`, 6000);
      };
      img.onerror = () => {
        URL.revokeObjectURL(objUrl);
        if (state.sel === id && state.captureSeq === seq) say(`Frame decode failed · ${id}`, 6000);
      };
      img.src = objUrl;
    } catch (e) {
      if (state.sel === id && state.captureSeq === seq) {
        say(`Frame unavailable · ${id} (${e && e.message ? e.message : 'offline'})`, 6000);
      }
    }
  }

  function pointFromEvent(ev) {
    const img = state.img;
    if (!img || !img.naturalWidth || !img.naturalHeight) return null;
    const r = $('slot').getBoundingClientRect();
    const s = Math.min(r.width / img.naturalWidth, r.height / img.naturalHeight);
    const dispW = img.naturalWidth * s, dispH = img.naturalHeight * s;
    const ox = (r.width - dispW) / 2, oy = (r.height - dispH) / 2;
    const px = ev.clientX - r.left, py = ev.clientY - r.top;
    const u = (px - ox) / dispW, v = (py - oy) / dispH;
    if (u < 0 || v < 0 || u > 1 || v > 1) return null;
    const x = Math.round(u * state.pointW * 10) / 10;
    const y = Math.round(v * state.pointH * 10) / 10;
    return { x, y, px, py, u, v };
  }

  function track(ev) {
    if (!state.live) return;
    const p = pointFromEvent(ev);
    const slot = $('slot');
    if (!p) { slot.classList.remove('tracking'); return; }
    slot.classList.add('tracking');
    const ret = slot.querySelector('.reticle');
    ret.querySelector('.rx').style.top = p.py + 'px';
    ret.querySelector('.ry').style.left = p.px + 'px';
    const rc = ret.querySelector('.rc'); rc.style.left = p.px + 'px'; rc.style.top = p.py + 'px';
    const rt = ret.querySelector('.rt');
    rt.style.left = p.px + 'px';
    rt.style.top = p.py + 'px';
    rt.style.transform = `translate(${p.u > 0.5 ? 'calc(-100% - 10px)' : '10px'}, ${p.v > 0.85 ? 'calc(-100% - 10px)' : '10px'})`;
    rt.textContent = `${formatPt(p.x)}, ${formatPt(p.y)} pt`;
    $('pointer').textContent = `POINTER X ${formatPt(p.x)} · Y ${formatPt(p.y)} pt`;
  }

  async function tap(ev) {
    const p = pointFromEvent(ev);
    const id = state.sel;
    if (!p || !id) return;
    const ping = document.createElement('span');
    ping.className = 'ping';
    ping.style.left = p.px + 'px';
    ping.style.top = p.py + 'px';
    $('slot').appendChild(ping);
    setTimeout(() => ping.remove(), 600);
    const ok = await post(`/api/devices/${encodeURIComponent(id)}/tap`, { x: p.x, y: p.y }, `Tap ${formatPt(p.x)}, ${formatPt(p.y)} pt`);
    if (ok) { say(`Tapped ${formatPt(p.x)}, ${formatPt(p.y)} pt · ${clock()}`, 6000); setTimeout(capture, 380); }
  }

  async function inspectAx() {
    const id = state.sel;
    if (!id) return;
    $('ax-title').textContent = `Accessibility tree · ${id}`;
    $('ax-body').textContent = 'Fetching accessibility hierarchy…';
    $('ax-modal').showModal();
    try {
      const r = await fetch(`/api/devices/${encodeURIComponent(id)}/ax`);
      const d = await r.json().catch(() => ({ error: `HTTP ${r.status}` }));
      if (!r.ok) {
        $('ax-body').textContent = `AX tree unavailable · ${d.error || `HTTP ${r.status}`}`;
        return;
      }
      if (d.point_width > 0 && d.point_height > 0 && state.sel === id) {
        updateRulers(d.point_width, d.point_height);
      }
      $('ax-body').textContent = d.compact || d.error || JSON.stringify(d, null, 2);
    } catch (e) {
      $('ax-body').textContent = `AX tree unavailable · ${e && e.message ? e.message : e}`;
    }
  }

  function openTools() {
    const dlg = $('tools-modal');
    if (!dlg.open) dlg.showModal();
    dlg.scrollTop = 0;
  }

  /* ------------------------------------------------------------ events */
  document.addEventListener('click', async (ev) => {
    const el = ev.target.closest('[data-act]');
    if (!el) return;
    const act = el.dataset.act, id = el.dataset.id;
    switch (act) {
      case 'select':
        if (id !== state.sel) { state.sel = id; toIdle(); renderTargets(state.data || {}); }
        break;
      case 'refresh': loadOverview(true); break;
      case 'tools': openTools(); break;
      case 'manage': openTools(); break;
      case 'capture': capture(); break;
      case 'ax': inspectAx(); break;
      case 'stream': {
        const cur = device();
        const streamBackend = cur && cur.driver === 'x86sim' ? 'x86sim-hub' : 'serve-sim';
        if (await post('/api/services/start', { backend: streamBackend, device_id: state.sel }, `Starting ${streamBackend}`)) loadOverview(false);
        break;
      }
      case 'start':
        if (await post('/api/services/start', { backend: el.dataset.backend, device_id: null }, `Starting ${el.dataset.backend}`)) loadOverview(false);
        break;
      case 'stop':
        if (await post('/api/services/stop', { id }, id === 'all' ? 'Stopping all services' : `Stopping ${id}`)) loadOverview(false);
        break;
      case 'release':
        if (await post('/api/leases/release', { device_id: id }, `Releasing ${id}`)) loadOverview(false);
        break;
      case 'close': el.closest('dialog').close(); break;
    }
  });

  const elev = $('elev');
  elev.addEventListener('click', (ev) => {
    if (ev.target.closest('[data-act]')) return;
    if (state.live) tap(ev); else capture();
  });
  elev.addEventListener('keydown', (ev) => {
    if ((ev.key === 'Enter' || ev.key === ' ') && !state.live) { ev.preventDefault(); capture(); }
  });
  $('slot').addEventListener('pointermove', track);
  $('slot').addEventListener('pointerleave', () => { $('slot').classList.remove('tracking'); if (state.live) $('pointer').textContent = 'POINTER — · —'; });
  document.querySelectorAll('dialog').forEach((dlg) => dlg.addEventListener('click', (ev) => { if (ev.target === dlg) dlg.close(); }));

  loadOverview(false);
  setInterval(() => { if (!document.hidden) loadOverview(false); }, 15000);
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
                    let mut rep =
                        HealthReport::unavailable("mock-1", DeviceKind::X86Sim, format!("probe #{n}"));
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
            fn park<'life0, 'async_trait>(
                &'life0 self,
            ) -> BoxFuture<'async_trait, CoreResult<()>>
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

        // Wait briefly for background refresh to complete and verify cache updated to probe #2.
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        let refreshed = get_health_reports(&state, false).await;
        assert_eq!(refreshed[0].summary, "probe #2");

        // 3. Explicit force=true bypasses fresh cache and probes synchronously.
        let forced = get_health_reports(&state, true).await;
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(forced[0].summary, "probe #3");
    }
}
