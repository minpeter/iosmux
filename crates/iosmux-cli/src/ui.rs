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

use anyhow::Result;
use image::codecs::jpeg::JpegEncoder;
use image::{ExtendedColorType, ImageEncoder};
use iosmux_core::{
    EcosystemReport, HealthReport, HostPhaseManager, HostTransport, IosDriver, IosmuxConfig,
    LeaseManager, ServiceBackend, ServiceStartSpec, downscale_rgb, list_managed_services,
    probe_ecosystem_multi_host, start_managed_service, stop_managed_service,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

pub struct UiServerState {
    pub config: IosmuxConfig,
    pub drivers: Vec<Arc<dyn IosDriver>>,
    pub ecosystem_cache: Mutex<Option<(Instant, EcosystemReport)>>,
    pub health_cache: Mutex<Option<(Instant, Vec<HealthReport>)>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpRequest {
    pub method: String,
    pub path: String,
    pub query: HashMap<String, String>,
    pub body: Vec<u8>,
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
            query.insert(k.to_string(), v.to_string());
        } else {
            query.insert(pair.to_string(), "1".to_string());
        }
    }
    let body = raw[header_end + 4..].to_vec();
    Some(ParsedHttpRequest {
        method,
        path,
        query,
        body,
    })
}

pub fn build_http_response(status: u16, reason: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut out = Vec::with_capacity(header.len() + body.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(body);
    out
}

fn json_response(status: u16, reason: &str, val: &Value) -> Vec<u8> {
    let body = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    build_http_response(status, reason, "application/json; charset=utf-8", &body)
}

async fn read_full_http_request(stream: &mut TcpStream) -> Option<ParsedHttpRequest> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut content_len: usize = 0;

    loop {
        let n = match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => n,
            _ => return None,
        };
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > 2 * 1024 * 1024 {
            return None;
        }
        if header_end.is_none()
            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            header_end = Some(pos);
            if let Ok(head) = std::str::from_utf8(&buf[..pos]) {
                for line in head.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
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
    parse_http_request(&buf)
}

async fn get_health_reports(state: &UiServerState, force: bool) -> Vec<HealthReport> {
    if !force {
        let guard = state.health_cache.lock().await;
        if let Some((ts, ref reports)) = *guard
            && ts.elapsed() < Duration::from_secs(8)
        {
            return reports.clone();
        }
    }
    let mut futs = Vec::with_capacity(state.drivers.len());
    for drv in &state.drivers {
        let d = Arc::clone(drv);
        futs.push(tokio::spawn(async move { d.health_check().await }));
    }
    let mut out = Vec::new();
    for f in futs {
        if let Ok(Ok(rep)) = f.await {
            out.push(rep);
        }
    }
    let mut guard = state.health_cache.lock().await;
    *guard = Some((Instant::now(), out.clone()));
    out
}

async fn get_ecosystem_report(state: &UiServerState, force: bool) -> EcosystemReport {
    if !force {
        let guard = state.ecosystem_cache.lock().await;
        if let Some((ts, ref rep)) = *guard
            && ts.elapsed() < Duration::from_secs(60)
        {
            return rep.clone();
        }
    }
    let rep = probe_ecosystem_multi_host(&state.config.hosts).await;
    let mut guard = state.ecosystem_cache.lock().await;
    *guard = Some((Instant::now(), rep.clone()));
    rep
}

async fn handle_request(state: Arc<UiServerState>, req: ParsedHttpRequest) -> Vec<u8> {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") | ("GET", "/index.html") => {
            build_http_response(200, "OK", "text/html; charset=utf-8", INDEX_HTML.as_bytes())
        }
        ("GET", "/api/overview") => {
            let force = req.query.get("refresh").map(|v| v == "1").unwrap_or(false);
            let with_eco = req.query.get("ecosystem").map(|v| v == "1").unwrap_or(true);

            let health = get_health_reports(&state, force).await;
            let health_map: HashMap<String, &HealthReport> =
                health.iter().map(|h| (h.device_id.clone(), h)).collect();

            let devices: Vec<Value> = state
                .config
                .devices
                .iter()
                .map(|d| {
                    let h = health_map.get(&d.id);
                    json!({
                        "id": d.id,
                        "driver": d.driver,
                        "kind": d.kind,
                        "enabled": d.enabled,
                        "host": d.host,
                        "udid": d.udid,
                        "sim_backend": d.sim_backend,
                        "status": h.map(|r| format!("{:?}", r.status)).unwrap_or_else(|| "Unknown".into()),
                        "summary": h.map(|r| r.summary.clone()).unwrap_or_default(),
                        "details": h.map(|r| r.details.clone()).unwrap_or_default(),
                    })
                })
                .collect();

            let host_locks: Vec<Value> = state
                .config
                .hosts
                .iter()
                .map(|(name, hc)| {
                    let probe = HostPhaseManager::probe_host_lock(name);
                    json!({
                        "host": name,
                        "transport": hc.transport,
                        "ssh_target": hc.ssh_target,
                        "memory_budget_gb": hc.memory_budget_gb,
                        "enforce_two_phase": hc.enforce_two_phase,
                        "lock_state": probe.state,
                    })
                })
                .collect();

            let leases = LeaseManager::default_store().list().unwrap_or_default();
            let services = list_managed_services(None, true).unwrap_or_default();
            let ecosystem = if with_eco {
                Some(get_ecosystem_report(&state, force).await)
            } else {
                None
            };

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
            let Some(dev_id) = body.get("device_id").and_then(Value::as_str) else {
                return json_response(400, "Bad Request", &json!({"error": "missing device_id"}));
            };
            match LeaseManager::default_store().release(dev_id, None, true) {
                Ok(released) => {
                    json_response(200, "OK", &json!({"ok": true, "released": released}))
                }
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
            let dcfg = device_id.and_then(|id| state.config.devices.iter().find(|d| d.id == id));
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
            let port = body
                .get("port")
                .and_then(Value::as_u64)
                .map(|p| p as u16)
                .or_else(|| dcfg.and_then(|d| d.stream_port));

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
                && let Some((dev_id, action)) = rest.split_once('/')
            {
                let Some(drv) = state.drivers.iter().find(|d| d.id() == dev_id) else {
                    return json_response(
                        404,
                        "Not Found",
                        &json!({"error": format!("device `{dev_id}` not found")}),
                    );
                };
                match (req.method.as_str(), action) {
                    ("GET", "screen") | ("GET", "screen.jpg") => {
                        if let Ok(Some(frame)) = drv.screenshot_rgb().await {
                            let (dw, dh, scaled) =
                                downscale_rgb(frame.width, frame.height, &frame.rgb, 720);
                            let mut buf = Cursor::new(Vec::new());
                            if JpegEncoder::new_with_quality(&mut buf, 78)
                                .write_image(&scaled, dw, dh, ExtendedColorType::Rgb8)
                                .is_ok()
                            {
                                return build_http_response(
                                    200,
                                    "OK",
                                    "image/jpeg",
                                    &buf.into_inner(),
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
                                let bytes = std::fs::read(&tmp_png);
                                let _ = std::fs::remove_file(&tmp_png);
                                match bytes {
                                    Ok(png) => build_http_response(200, "OK", "image/png", &png),
                                    Err(e) => json_response(
                                        500,
                                        "Internal Server Error",
                                        &json!({"error": e.to_string()}),
                                    ),
                                }
                            }
                            Err(e) => {
                                let _ = std::fs::remove_file(&tmp_png);
                                json_response(502, "Bad Gateway", &json!({"error": e.to_string()}))
                            }
                        }
                    }
                    ("GET", "ax") => match drv.snapshot_ax().await {
                        Ok(snap) => json_response(
                            200,
                            "OK",
                            &json!({
                                "device_id": dev_id,
                                "node_count": snap.nodes.len(),
                                "compact": snap.to_compact_text(false, Some(80)),
                            }),
                        ),
                        Err(e) => {
                            json_response(502, "Bad Gateway", &json!({"error": e.to_string()}))
                        }
                    },
                    ("POST", "tap") => {
                        let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
                        let x = body.get("x").and_then(Value::as_f64).unwrap_or(-1.0) as f32;
                        let y = body.get("y").and_then(Value::as_f64).unwrap_or(-1.0) as f32;
                        if x < 0.0 || y < 0.0 {
                            return json_response(
                                400,
                                "Bad Request",
                                &json!({"error": "tap requires positive x and y"}),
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
) -> Result<()> {
    let addr = format!("{bind}:{port}");
    let listener = TcpListener::bind(&addr).await?;
    let state = Arc::new(UiServerState {
        config,
        drivers,
        ecosystem_cache: Mutex::new(None),
        health_cache: Mutex::new(None),
    });

    eprintln!("iosmux Mission Control UI listening on http://{addr}/  (Press Ctrl-C to stop)");

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                eprintln!("\niosmux ui stopped.");
                break;
            }
            accepted = listener.accept() => {
                let Ok((mut stream, _peer)) = accepted else { continue };
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    if let Some(req) = read_full_http_request(&mut stream).await {
                        let resp = handle_request(st, req).await;
                        let _ = stream.write_all(&resp).await;
                        let _ = stream.shutdown().await;
                    }
                });
            }
        }
    }
    Ok(())
}

const INDEX_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>iosmux Mission Control</title>
<style>
  :root {
    --bg: #0c1421;
    --surface: #121d2e;
    --surface-alt: #17253a;
    --stage: #080e19;
    --border: rgba(176, 206, 238, 0.20);
    --border-strong: rgba(176, 206, 238, 0.36);
    --text: #f1f6fc;
    --muted: #9eb7d4;
    --accent: #7cb6f2;
    --accent-bg: rgba(45, 96, 158, 0.28);
    --ok: #46d9a3;
    --warn: #f0b84c;
    --err: #f27474;
    --mono: ui-monospace, 'SFMono-Regular', Menlo, Consolas, monospace;
    --sans: ui-sans-serif, system-ui, -apple-system, 'Segoe UI', sans-serif;
    --serif: Georgia, 'DejaVu Serif', serif;
  }
  * { box-sizing: border-box; }
  html, body {
    margin: 0;
    padding: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    font-size: 14px;
    line-height: 1.45;
    -webkit-font-smoothing: antialiased;
  }
  a { color: var(--accent); text-decoration: none; }
  a:hover { text-decoration: underline; }
  :focus-visible {
    outline: 2px solid var(--accent);
    outline-offset: 2px;
  }

  /* Header */
  header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px 20px;
    padding: 14px 24px;
    border-bottom: 1px solid var(--border);
    background: var(--surface);
    position: sticky;
    top: 0;
    z-index: 20;
  }
  .brand {
    display: flex;
    align-items: baseline;
    gap: 14px;
    min-width: 0;
  }
  .brand h1 {
    margin: 0;
    font-family: var(--serif);
    font-size: 28px;
    font-weight: 400;
    letter-spacing: -0.03em;
    line-height: 1;
    color: #f6faff;
  }
  .brand-meta {
    font-family: var(--mono);
    font-size: 13px;
    color: var(--muted);
    white-space: nowrap;
  }
  .header-actions {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 10px;
  }
  .status-line {
    font-family: var(--mono);
    font-size: 13px;
    color: var(--muted);
    margin-right: 4px;
  }

  /* Buttons (40px touch target) */
  button {
    min-height: 40px;
    padding: 8px 14px;
    border-radius: 6px;
    border: 1px solid var(--border-strong);
    background: var(--surface-alt);
    color: var(--text);
    font-family: var(--sans);
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
    transition: border-color 140ms ease, background-color 140ms ease;
  }
  button:hover {
    border-color: var(--accent);
    background: #1d2f48;
  }
  button.primary {
    background: var(--accent-bg);
    border-color: var(--accent);
    color: #e6f2ff;
  }
  button.primary:hover {
    background: rgba(58, 118, 190, 0.42);
  }
  button.danger {
    background: rgba(140, 36, 48, 0.28);
    border-color: rgba(242, 116, 116, 0.56);
    color: #ffd0d0;
  }
  button.danger:hover {
    background: rgba(168, 42, 56, 0.42);
  }

  /* Main layout */
  main {
    max-width: 1440px;
    margin: 0 auto;
    padding: 20px 24px 40px;
    display: flex;
    flex-direction: column;
    gap: 24px;
  }

  /* Single hairline-divided KPI ledger (asymmetric primary Devices Ready focal anchor) */
  .kpi-ledger {
    display: grid;
    grid-template-columns: 1.45fr 0.82fr 0.95fr 1.08fr;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 6px;
    overflow: hidden;
  }
  .kpi-cell {
    padding: 14px 18px;
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
  }
  .kpi-cell:first-child {
    background: linear-gradient(135deg, rgba(35, 74, 128, 0.24) 0%, transparent 100%);
    border-top: 2px solid var(--accent);
  }
  .kpi-cell:first-child .kpi-val {
    font-size: 26px;
  }
  .kpi-cell + .kpi-cell {
    border-left: 1px solid var(--border);
  }
  .kpi-label {
    font-size: 13px;
    color: var(--muted);
  }
  .kpi-val {
    font-family: var(--mono);
    font-size: 22px;
    font-weight: 600;
    font-variant-numeric: tabular-nums;
    color: #f6faff;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .kpi-sub {
    font-family: var(--mono);
    font-size: 12.5px;
    color: var(--muted);
  }

  /* Section chrome */
  .sec-head {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin-bottom: 12px;
  }
  .sec-head h2 {
    margin: 0;
    font-size: 16px;
    font-weight: 600;
    letter-spacing: -0.01em;
    color: #eef5fd;
  }
  .sec-note {
    font-size: 13px;
    color: var(--muted);
  }

  /* Asymmetric 2-column primary workbench: Devices dominant on left, Locks & Leases on right */
  .workbench {
    display: grid;
    grid-template-columns: minmax(0, 1.22fr) minmax(380px, 1.0fr);
    gap: 24px;
    align-items: start;
  }
  .rail {
    display: flex;
    flex-direction: column;
    gap: 24px;
    min-width: 0;
  }

  /* Device workbench list (flat hairline rows — no nested card-in-card inception) */
  .device-list {
    display: flex;
    flex-direction: column;
    border: 1px solid var(--border);
    border-radius: 6px;
    background: var(--surface);
    overflow: hidden;
  }
  .device-row {
    padding: 16px 18px;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  .device-row + .device-row {
    border-top: 1px solid var(--border);
  }
  .dev-top {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-start;
    justify-content: space-between;
    gap: 10px 16px;
  }
  .dev-ident {
    display: flex;
    flex-direction: column;
    gap: 3px;
    min-width: 0;
  }
  .dev-id {
    font-family: var(--mono);
    font-size: 15px;
    font-weight: 600;
    color: #f6faff;
    word-break: break-word;
  }
  .dev-kind {
    font-size: 13px;
    color: var(--muted);
  }
  .dev-actions {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
  }

  /* Inline status indicator (replaces pill-soup badges) */
  .status {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    font-family: var(--mono);
    font-size: 13px;
    font-weight: 600;
    white-space: nowrap;
  }
  .dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    flex-shrink: 0;
  }
  .s-ready { color: var(--ok); }
  .s-ready .dot { background: var(--ok); }
  .s-parked { color: var(--warn); }
  .s-parked .dot { background: var(--warn); }
  .s-err { color: var(--err); }
  .s-err .dot { background: var(--err); }
  .s-muted { color: var(--muted); }
  .s-muted .dot { background: var(--muted); }

  /* Interactive Framebuffer Stage (flat surface, zero nested border box when idle) */
  .stage-bar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding-top: 4px;
  }
  .stage-viewport {
    position: relative;
    background: var(--stage);
    border-top: 1px solid var(--border);
    margin: 4px -18px -16px;
    padding: 14px 18px;
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 8px;
  }
  .stage-viewport.hidden { display: none; }
  .stage-frame-box {
    position: relative;
    display: inline-block;
    max-width: 100%;
  }
  .stage-viewport img {
    max-width: 100%;
    max-height: 400px;
    display: block;
    cursor: crosshair;
    border: 1px solid var(--border);
  }
  .tap-reticle {
    position: absolute;
    width: 24px;
    height: 24px;
    margin: -12px 0 0 -12px;
    border-radius: 50%;
    border: 2px solid var(--accent);
    background: rgba(124, 182, 242, 0.24);
    pointer-events: none;
    animation: tap-fade 650ms ease-out forwards;
  }
  @keyframes tap-fade {
    0% { transform: scale(0.6); opacity: 1; }
    100% { transform: scale(1.45); opacity: 0; }
  }
  .stage-hint {
    font-family: var(--mono);
    font-size: 12.5px;
    color: var(--muted);
  }

  /* Responsive Tables */
  .table-wrap {
    width: 100%;
    overflow-x: auto;
    -webkit-overflow-scrolling: touch;
    border: 1px solid var(--border);
    border-radius: 6px;
    background: var(--surface);
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
  }
  th, td {
    padding: 10px 14px;
    text-align: left;
    border-bottom: 1px solid var(--border);
    vertical-align: middle;
  }
  tbody tr:last-child td { border-bottom: none; }
  th {
    font-weight: 600;
    color: var(--muted);
    background: var(--surface-alt);
    white-space: nowrap;
  }
  td.mono, code {
    font-family: var(--mono);
    font-size: 13px;
    font-variant-numeric: tabular-nums;
  }
  td.mono-nowrap {
    font-family: var(--mono);
    font-size: 13px;
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
  }
  td a {
    display: inline-flex;
    align-items: center;
    min-height: 40px;
    padding: 4px 0;
  }

  /* Grouped Ecosystem Ledger (replaces 27-chip pill soup) */
  .eco-ledger {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    border: 1px solid var(--border);
    border-radius: 6px;
    background: var(--surface);
    overflow: hidden;
  }
  .eco-col {
    padding: 14px 16px;
    display: flex;
    flex-direction: column;
    gap: 10px;
    min-width: 0;
  }
  .eco-col + .eco-col {
    border-left: 1px solid var(--border);
  }
  .eco-col-head {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    padding-bottom: 8px;
    border-bottom: 1px solid var(--border);
    font-weight: 600;
    font-size: 13.5px;
  }
  .eco-col-count {
    font-family: var(--mono);
    font-size: 13px;
    color: var(--muted);
    font-variant-numeric: tabular-nums;
  }
  .eco-items {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .eco-items li {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 10px;
    font-size: 13px;
  }
  .eco-name {
    font-family: var(--mono);
    color: var(--text);
  }
  .eco-loc {
    font-family: var(--mono);
    font-size: 12.5px;
    color: var(--muted);
    text-align: right;
  }
  .eco-miss .eco-name { color: var(--muted); }

  /* Dialog */
  dialog {
    background: var(--surface);
    color: var(--text);
    border: 1px solid var(--border-strong);
    border-radius: 8px;
    max-width: 860px;
    width: calc(100vw - 32px);
    padding: 18px 20px;
  }
  dialog::backdrop { background: rgba(4, 9, 16, 0.74); }
  .dialog-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin-bottom: 12px;
  }
  .dialog-head h3 {
    margin: 0;
    font-size: 16px;
    font-weight: 600;
  }
  pre {
    margin: 0;
    background: var(--stage);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 14px;
    font-family: var(--mono);
    font-size: 13px;
    line-height: 1.5;
    overflow: auto;
    max-height: 60vh;
    color: #d6e5f7;
  }

  .empty-state {
    padding: 16px;
    color: var(--muted);
    font-size: 13.5px;
  }
  .row-actions {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
  }

  /* Responsive breakpoints */
  @media (max-width: 1040px) {
    .workbench { grid-template-columns: 1fr; }
    .eco-ledger { grid-template-columns: 1fr; }
    .eco-col + .eco-col { border-left: none; border-top: 1px solid var(--border); }
  }
  @media (max-width: 720px) {
    header { padding: 12px 16px; }
    main { padding: 16px 14px 32px; gap: 20px; }
    .kpi-ledger { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .kpi-cell:nth-child(3) { border-left: none; }
    .kpi-cell:nth-child(n+3) { border-top: 1px solid var(--border); }
  }
  @media (prefers-reduced-motion: reduce) {
    button { transition: none; }
    .tap-reticle { animation: none; }
  }
</style>
</head>
<body>
<header>
  <div class="brand">
    <h1>iosmux</h1>
    <span class="brand-meta" id="ver">Mission Control</span>
  </div>
  <div class="header-actions">
    <span id="status-msg" class="status-line" role="status" aria-live="polite">Loading…</span>
    <button class="primary" type="button" onclick="loadOverview(true)">Refresh Now</button>
    <button class="danger" type="button" onclick="stopService('all')">Stop All Services</button>
  </div>
</header>

<main>
  <section aria-label="Overview telemetry">
    <div class="kpi-ledger" id="stats"></div>
  </section>

  <div class="workbench">
    <section aria-label="Devices and live interactive preview">
      <div class="sec-head">
        <h2>Devices &amp; Live Stage</h2>
        <span class="sec-note">Capture a live frame, then click anywhere on screen to send a tap</span>
      </div>
      <div class="device-list" id="devices"></div>
    </section>

    <div class="rail">
      <section aria-label="Host two-phase locks">
        <div class="sec-head">
          <h2>Host 2-Phase Locks</h2>
          <span class="sec-note">Build / simulator memory guard</span>
        </div>
        <div class="table-wrap" id="hosts"></div>
      </section>

      <section aria-label="Active device leases">
        <div class="sec-head">
          <h2>Active TTL Leases</h2>
          <span class="sec-note">Cross-driver exclusive ownership</span>
        </div>
        <div class="table-wrap" id="leases"></div>
      </section>
    </div>
  </div>

  <section aria-label="Managed background services">
    <div class="sec-head">
      <h2>Managed Services &amp; SSH Tunnels</h2>
      <div class="row-actions">
        <button type="button" onclick="startService('webkit')">+ WebKit CDP</button>
        <button type="button" onclick="startService('x86sim-hub')">+ x86sim Hub</button>
      </div>
    </div>
    <div class="table-wrap" id="services"></div>
  </section>

  <section aria-label="Multi-host ecosystem matrix">
    <div class="sec-head">
      <h2>Multi-Host Ecosystem Matrix</h2>
      <span class="sec-note" id="eco-summary"></span>
    </div>
    <div class="eco-ledger" id="ecosystem"></div>
  </section>
</main>

<dialog id="ax-modal" aria-labelledby="ax-title">
  <div class="dialog-head">
    <h3 id="ax-title">Accessibility Tree</h3>
    <button type="button" onclick="document.getElementById('ax-modal').close()">Close</button>
  </div>
  <pre id="ax-body">Loading…</pre>
</dialog>

<script>
const $ = (id) => document.getElementById(id);

function esc(val) {
  return String(val ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function safeHref(url) {
  const s = String(url || '').trim();
  return /^https?:\/\//i.test(s) ? s : '';
}

function statusClass(s) {
  const k = String(s || '').toLowerCase();
  if (k === 'ready' || k === 'idle' || k === 'alive') return 's-ready';
  if (k === 'parked' || k === 'building' || k === 'simulating') return 's-parked';
  if (k === 'unavailable' || k === 'degraded' || k === 'stopped') return 's-err';
  return 's-muted';
}

function renderStatus(label) {
  return `<span class="status ${statusClass(label)}"><span class="dot" aria-hidden="true"></span>${esc(label)}</span>`;
}

async function loadOverview(force = false) {
  $('status-msg').textContent = force ? 'Refreshing…' : 'Syncing…';
  try {
    const r = await fetch(`/api/overview${force ? '?refresh=1' : ''}`);
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const d = await r.json();
    $('ver').textContent = `v${d.version} · Mission Control`;

    const devices = d.devices || [];
    const ready = devices.filter(x => x.status === 'Ready').length;
    const leases = d.leases || [];
    const services = d.services || [];
    const aliveSvc = services.filter(s => s.alive).length;
    const eco = d.ecosystem || { available_anywhere_count: 0, installed_count: 0, total: 0, tools: [], probed_hosts: [] };

    $('stats').innerHTML = [
      ['Devices Ready', `${ready} / ${devices.length}`, devices.length ? 'configured targets' : 'no devices'],
      ['Active Leases', `${leases.length}`, 'TTL exclusive locks'],
      ['Managed Services', `${aliveSvc} / ${services.length}`, 'alive background daemons'],
      ['Ecosystem Tools', `${eco.available_anywhere_count} / ${eco.total}`, `${eco.installed_count} local installed`],
    ].map(([k, v, sub]) => `
      <div class="kpi-cell">
        <span class="kpi-label">${esc(k)}</span>
        <span class="kpi-val">${esc(v)}</span>
        <span class="kpi-sub">${esc(sub)}</span>
      </div>`).join('');

    if (!devices.length) {
      $('devices').innerHTML = `<div class="empty-state">No devices configured in iosmux.toml yet.</div>`;
    } else {
      $('devices').innerHTML = devices.map((dev, idx) => `
        <article class="device-row" data-device-id="${esc(dev.id)}">
          <div class="dev-top">
            <div class="dev-ident">
              <div class="dev-id">${esc(dev.id)}</div>
              <div class="dev-kind">${esc(dev.driver)} · ${esc(dev.kind)}${dev.host ? ` · host ${esc(dev.host)}` : ''}</div>
            </div>
            ${renderStatus(dev.status)}
          </div>
          <div class="stage-bar">
            <span class="sec-note">${esc(dev.summary || 'No status details')}</span>
            <div class="dev-actions">
              <button class="primary" type="button" data-action="snap" data-idx="${idx}">Snapshot</button>
              <button type="button" data-action="ax" data-idx="${idx}">AX Tree</button>
              ${dev.driver === 'sim' ? `<button type="button" data-action="stream" data-idx="${idx}">Stream</button>` : ''}
            </div>
          </div>
          <div class="stage-viewport hidden" id="stage-${idx}"></div>
        </article>`).join('');

      $('devices').querySelectorAll('button[data-action]').forEach((btn) => {
        const dev = devices[Number(btn.dataset.idx)];
        if (!dev) return;
        const action = btn.dataset.action;
        if (action === 'snap') btn.addEventListener('click', () => captureScreen(dev.id, Number(btn.dataset.idx)));
        if (action === 'ax') btn.addEventListener('click', () => inspectAx(dev.id));
        if (action === 'stream') btn.addEventListener('click', () => startService('serve-sim', dev.id));
      });
    }

    const hosts = d.host_locks || [];
    $('hosts').innerHTML = `<table><thead><tr><th>Host</th><th>Transport</th><th>Lock State</th><th>RAM</th></tr></thead><tbody>` +
      (hosts.length
        ? hosts.map(h => `<tr>
            <td class="mono-nowrap"><strong>${esc(h.host)}</strong></td>
            <td class="mono">${esc(h.ssh_target || h.transport)}</td>
            <td>${renderStatus(h.lock_state)}</td>
            <td class="mono-nowrap">${esc(h.memory_budget_gb)} GB</td>
          </tr>`).join('')
        : `<tr><td colspan="4" class="sec-note">No remote hosts configured</td></tr>`) +
      `</tbody></table>`;

    $('leases').innerHTML = `<table><thead><tr><th>Device</th><th>Owner</th><th>Purpose</th><th>Action</th></tr></thead><tbody>` +
      (leases.length
        ? leases.map((l, idx) => `<tr>
            <td class="mono-nowrap"><strong>${esc(l.device_id)}</strong></td>
            <td class="mono">${esc(l.owner)}</td>
            <td>${esc(l.purpose || '—')}</td>
            <td><button class="danger" type="button" data-release-idx="${idx}">Release</button></td>
          </tr>`).join('')
        : `<tr><td colspan="4" class="sec-note">No active device leases</td></tr>`) +
      `</tbody></table>`;
    $('leases').querySelectorAll('button[data-release-idx]').forEach((btn) => {
      const lease = leases[Number(btn.dataset.releaseIdx)];
      if (lease) btn.addEventListener('click', () => releaseLease(lease.device_id));
    });

    $('services').innerHTML = `<table><thead><tr><th>ID</th><th>Backend</th><th>Status</th><th>Endpoint</th><th>Host</th><th>Action</th></tr></thead><tbody>` +
      (services.length
        ? services.map((s, idx) => {
            const href = safeHref(s.url);
            const urlCell = href ? `<a href="${esc(href)}" target="_blank" rel="noopener noreferrer">${esc(href)}</a>` : '—';
            return `<tr>
              <td class="mono">${esc(s.id)}</td>
              <td class="mono">${esc(s.backend)}</td>
              <td>${renderStatus(s.alive ? 'Alive' : 'Stopped')}</td>
              <td class="mono">${urlCell}</td>
              <td class="mono">${esc(s.ssh_host || 'local')}</td>
              <td><button class="danger" type="button" data-stop-idx="${idx}">Stop</button></td>
            </tr>`;
          }).join('')
        : `<tr><td colspan="6" class="sec-note">No active managed services</td></tr>`) +
      `</tbody></table>`;
    $('services').querySelectorAll('button[data-stop-idx]').forEach((btn) => {
      const svc = services[Number(btn.dataset.stopIdx)];
      if (svc) btn.addEventListener('click', () => stopService(svc.id));
    });

    $('eco-summary').textContent = (eco.probed_hosts || []).length
      ? `Probed hosts: ${eco.probed_hosts.join(', ')}`
      : 'Local host only';

    const localTools = [];
    const remoteTools = [];
    const missingTools = [];
    for (const t of (eco.tools || [])) {
      const rem = Object.keys(t.remote_paths || {});
      if (t.installed) localTools.push({ id: t.id, loc: 'local', summary: t.summary });
      else if (rem.length) remoteTools.push({ id: t.id, loc: rem.join(', '), summary: t.summary });
      else missingTools.push({ id: t.id, loc: 'not found', summary: t.summary });
    }
    const renderEcoCol = (title, items, extraClass = '') => `
      <div class="eco-col ${extraClass}">
        <div class="eco-col-head"><span>${esc(title)}</span><span class="eco-col-count">${items.length}</span></div>
        <ul class="eco-items">
          ${items.length
            ? items.map(it => `<li title="${esc(it.summary)}"><span class="eco-name">${esc(it.id)}</span><span class="eco-loc">${esc(it.loc)}</span></li>`).join('')
            : `<li class="sec-note">None</li>`}
        </ul>
      </div>`;
    $('ecosystem').innerHTML =
      renderEcoCol('Local Available', localTools) +
      renderEcoCol('Remote Host Available', remoteTools) +
      renderEcoCol('Not Installed', missingTools, 'eco-miss');

    $('status-msg').textContent = `Updated ${new Date().toLocaleTimeString()}`;
  } catch (e) {
    $('status-msg').textContent = `Error: ${e.message || e}`;
  }
}

function captureScreen(id, idx) {
  const stage = $(`stage-${idx}`);
  if (!stage) return;
  stage.classList.remove('hidden');
  stage.innerHTML = `<span class="stage-hint">Capturing live frame from ${esc(id)}…</span>`;

  const img = new Image();
  img.alt = `Live screen of ${id}`;
  img.onload = () => {
    const box = document.createElement('div');
    box.className = 'stage-frame-box';
    box.appendChild(img);

    const hint = document.createElement('span');
    hint.className = 'stage-hint';
    hint.textContent = `Click anywhere on screen to tap (${img.naturalWidth}×${img.naturalHeight})`;

    img.addEventListener('click', async (ev) => {
      const rect = img.getBoundingClientRect();
      if (!rect.width || !rect.height) return;
      const rx = ev.clientX - rect.left;
      const ry = ev.clientY - rect.top;
      const devX = Math.round((rx / rect.width) * img.naturalWidth);
      const devY = Math.round((ry / rect.height) * img.naturalHeight);

      const reticle = document.createElement('span');
      reticle.className = 'tap-reticle';
      reticle.style.left = `${rx}px`;
      reticle.style.top = `${ry}px`;
      box.appendChild(reticle);
      setTimeout(() => reticle.remove(), 700);

      $('status-msg').textContent = `Tapping ${id} at (${devX}, ${devY})…`;
      try {
        const resp = await fetch(`/api/devices/${encodeURIComponent(id)}/tap`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ x: devX, y: devY }),
        });
        const res = await resp.json();
        if (!resp.ok || !res.ok) throw new Error(res.error || `HTTP ${resp.status}`);
        hint.textContent = `Tapped (${devX}, ${devY}) — refreshing frame…`;
        $('status-msg').textContent = `Tapped ${id} at (${devX}, ${devY})`;
        setTimeout(() => captureScreen(id, idx), 350);
      } catch (err) {
        hint.textContent = `Tap failed: ${err.message || err}`;
        $('status-msg').textContent = `Tap failed on ${id}`;
      }
    });

    stage.innerHTML = '';
    stage.appendChild(box);
    stage.appendChild(hint);
  };
  img.onerror = () => {
    stage.innerHTML = `<span class="stage-hint" style="color:var(--err)">Failed to capture frame (device parked or offline?)</span>`;
  };
  img.src = `/api/devices/${encodeURIComponent(id)}/screen.jpg?t=${Date.now()}`;
}

async function inspectAx(id) {
  $('ax-title').textContent = `Accessibility Tree · ${id}`;
  $('ax-body').textContent = 'Fetching accessibility hierarchy…';
  $('ax-modal').showModal();
  try {
    const r = await fetch(`/api/devices/${encodeURIComponent(id)}/ax`);
    const d = await r.json();
    $('ax-body').textContent = d.compact || d.error || JSON.stringify(d, null, 2);
  } catch (e) {
    $('ax-body').textContent = `Error: ${e.message || e}`;
  }
}

async function releaseLease(deviceId) {
  await fetch('/api/leases/release', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ device_id: deviceId }),
  });
  loadOverview(false);
}

async function startService(backend, deviceId = null) {
  $('status-msg').textContent = `Starting ${backend}…`;
  await fetch('/api/services/start', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ backend, device_id: deviceId }),
  });
  loadOverview(false);
}

async function stopService(id) {
  await fetch('/api/services/stop', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ id }),
  });
  loadOverview(false);
}

loadOverview(false);
</script>
</body>
</html>
"#;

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
}
