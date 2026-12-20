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
    --bg: #0b0e14; --panel: #121722; --panel2: #171e2d; --border: #253047;
    --text: #e6edf7; --muted: #8ea0bd; --accent: #38bdf8; --ok: #34d399;
    --warn: #fbbf24; --err: #f87171; --violet: #a78bfa;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); }
  header { display:flex; align-items:center; justify-content:space-between; padding:14px 22px; border-bottom:1px solid var(--border); background:var(--panel); position:sticky; top:0; z-index:10; }
  .brand { display:flex; align-items:center; gap:10px; font-weight:700; letter-spacing:-0.01em; }
  .pill { font-size:11px; padding:2px 8px; border-radius:999px; background:#1d2a42; color:var(--accent); border:1px solid #2b3e61; }
  .actions { display:flex; gap:8px; align-items:center; }
  button { background:var(--panel2); color:var(--text); border:1px solid var(--border); border-radius:8px; padding:6px 12px; cursor:pointer; font-size:12px; font-weight:600; }
  button:hover { border-color:var(--accent); color:var(--accent); }
  button.primary { background:#13324a; border-color:var(--accent); color:#bfeaff; }
  button.danger { background:#3b1820; border-color:#7f2a37; color:#fca5a5; }
  main { max-width:1440px; margin:0 auto; padding:20px; display:grid; gap:18px; }
  .stats { display:grid; grid-template-columns:repeat(auto-fit, minmax(190px, 1fr)); gap:12px; }
  .stat { background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:14px 16px; }
  .stat .k { font-size:11px; text-transform:uppercase; letter-spacing:0.06em; color:var(--muted); }
  .stat .v { font-size:24px; font-weight:700; margin-top:4px; }
  .grid { display:grid; grid-template-columns:repeat(auto-fill, minmax(300px, 1fr)); gap:14px; }
  .card { background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:14px; display:flex; flex-direction:column; gap:10px; }
  .card-head { display:flex; justify-content:space-between; align-items:center; gap:8px; }
  .badge { font-size:11px; font-weight:700; padding:2px 8px; border-radius:999px; }
  .b-ready { background:#10392c; color:var(--ok); }
  .b-parked { background:#3b2f12; color:var(--warn); }
  .b-err { background:#3d1820; color:var(--err); }
  .b-muted { background:#1e2636; color:var(--muted); }
  .meta { font-size:12px; color:var(--muted); line-height:1.45; }
  .screen-wrap { background:#06080d; border:1px solid var(--border); border-radius:8px; min-height:160px; display:flex; align-items:center; justify-content:center; overflow:hidden; position:relative; }
  .screen-wrap img { max-width:100%; max-height:360px; display:block; cursor:crosshair; }
  .row { display:flex; gap:6px; flex-wrap:wrap; }
  section h2 { margin:0 0 10px 0; font-size:14px; text-transform:uppercase; letter-spacing:0.07em; color:var(--muted); display:flex; align-items:center; justify-content:space-between; }
  table { width:100%; border-collapse:collapse; font-size:12px; background:var(--panel); border:1px solid var(--border); border-radius:10px; overflow:hidden; }
  th, td { padding:9px 12px; text-align:left; border-bottom:1px solid var(--border); }
  th { color:var(--muted); font-weight:600; background:var(--panel2); }
  pre { background:#070a10; border:1px solid var(--border); border-radius:8px; padding:12px; font-size:11px; overflow:auto; max-height:340px; color:#cbd5e1; }
  .eco-grid { display:flex; flex-wrap:wrap; gap:6px; }
  .eco-chip { font-size:11px; padding:4px 9px; border-radius:8px; border:1px solid var(--border); background:var(--panel); }
  .eco-local { border-color:#1f6f54; color:var(--ok); }
  .eco-remote { border-color:#3a4b82; color:var(--accent); }
  .eco-miss { opacity:0.45; }
  dialog { background:var(--panel); color:var(--text); border:1px solid var(--border); border-radius:12px; max-width:820px; width:92vw; }
  dialog::backdrop { background:rgba(0,0,0,0.68); }
</style>
</head>
<body>
<header>
  <div class="brand">
    <span>iosmux</span>
    <span class="pill" id="ver">Mission Control</span>
  </div>
  <div class="actions">
    <span id="status-msg" style="font-size:12px;color:var(--muted)">Loading…</span>
    <button class="primary" onclick="loadOverview(true)">Refresh Now</button>
    <button onclick="stopService('all')" class="danger">Stop All Services</button>
  </div>
</header>
<main>
  <div class="stats" id="stats"></div>
  <section>
    <h2><span>Devices & Live Preview</span><span style="font-size:11px;text-transform:none">Click screen preview to capture or inspect AX</span></h2>
    <div class="grid" id="devices"></div>
  </section>
  <section>
    <h2><span>Host 2-Phase Locks & TTL Leases</span></h2>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:14px">
      <div id="hosts"></div>
      <div id="leases"></div>
    </div>
  </section>
  <section>
    <h2>
      <span>Managed Services & SSH Tunnels</span>
      <span class="row">
        <button onclick="startService('webkit')">+ WebKit CDP</button>
        <button onclick="startService('x86sim-hub')">+ x86sim Hub</button>
      </span>
    </h2>
    <div id="services"></div>
  </section>
  <section>
    <h2><span>Multi-Host Ecosystem Matrix</span><span id="eco-summary" style="font-size:11px;text-transform:none"></span></h2>
    <div class="eco-grid" id="ecosystem"></div>
  </section>
</main>
<dialog id="ax-modal">
  <div class="card-head" style="margin-bottom:10px">
    <strong id="ax-title">Accessibility Tree</strong>
    <button onclick="document.getElementById('ax-modal').close()">Close</button>
  </div>
  <pre id="ax-body">Loading…</pre>
</dialog>
<script>
const $ = (id) => document.getElementById(id);
function badgeClass(s) {
  const k = (s || '').toLowerCase();
  if (k === 'ready') return 'b-ready';
  if (k === 'parked') return 'b-parked';
  if (k === 'unavailable' || k === 'degraded') return 'b-err';
  return 'b-muted';
}
async function loadOverview(force = false) {
  $('status-msg').textContent = force ? 'Refreshing…' : 'Syncing…';
  try {
    const r = await fetch(`/api/overview${force ? '?refresh=1' : ''}`);
    const d = await r.json();
    $('ver').textContent = `v${d.version} · Mission Control`;
    const ready = (d.devices || []).filter(x => x.status === 'Ready').length;
    const eco = d.ecosystem || { available_anywhere_count: 0, installed_count: 0, total: 0, tools: [] };
    $('stats').innerHTML = [
      ['Devices Ready', `${ready} / ${(d.devices || []).length}`],
      ['Active Leases', `${(d.leases || []).length}`],
      ['Managed Services', `${(d.services || []).filter(s => s.alive).length} alive`],
      ['Ecosystem Tools', `${eco.available_anywhere_count}/${eco.total} (${eco.installed_count} local)`],
    ].map(([k, v]) => `<div class="stat"><div class="k">${k}</div><div class="v">${v}</div></div>`).join('');

    $('devices').innerHTML = (d.devices || []).map(dev => `
      <div class="card">
        <div class="card-head">
          <div><strong>${dev.id}</strong> <span class="meta">(${dev.driver} · ${dev.kind})</span></div>
          <span class="badge ${badgeClass(dev.status)}">${dev.status}</span>
        </div>
        <div class="meta">${dev.summary || 'No status details'}${dev.host ? ` · host=${dev.host}` : ''}</div>
        <div class="screen-wrap" id="wrap-${dev.id}">
          <span class="meta">Click "Snapshot" to fetch live frame</span>
        </div>
        <div class="row">
          <button class="primary" onclick="captureScreen('${dev.id}')">Snapshot</button>
          <button onclick="inspectAx('${dev.id}')">AX Tree</button>
          ${dev.driver === 'sim' ? `<button onclick="startService('serve-sim', '${dev.id}')">Stream (serve-sim)</button>` : ''}
        </div>
      </div>`).join('');

    $('hosts').innerHTML = `<table><thead><tr><th>Host</th><th>Transport</th><th>2-Phase Lock</th><th>RAM</th></tr></thead><tbody>` +
      ((d.host_locks || []).length ? d.host_locks.map(h => `<tr><td><strong>${h.host}</strong></td><td>${h.ssh_target || h.transport}</td><td><span class="badge ${h.lock_state === 'idle' ? 'b-ready' : 'b-parked'}">${h.lock_state}</span></td><td>${h.memory_budget_gb} GB</td></tr>`).join('') : `<tr><td colspan="4" class="meta">No remote hosts configured</td></tr>`) +
      `</tbody></table>`;

    $('leases').innerHTML = `<table><thead><tr><th>Device</th><th>Owner</th><th>Purpose</th><th></th></tr></thead><tbody>` +
      ((d.leases || []).length ? d.leases.map(l => `<tr><td><strong>${l.device_id}</strong></td><td>${l.owner}</td><td>${l.purpose || '-'}</td><td><button class="danger" onclick="releaseLease('${l.device_id}')">Release</button></td></tr>`).join('') : `<tr><td colspan="4" class="meta">No active device leases</td></tr>`) +
      `</tbody></table>`;

    $('services').innerHTML = `<table><thead><tr><th>ID</th><th>Backend</th><th>Status</th><th>URL</th><th>SSH</th><th></th></tr></thead><tbody>` +
      ((d.services || []).length ? d.services.map(s => `<tr><td><code>${s.id}</code></td><td>${s.backend}</td><td><span class="badge ${s.alive ? 'b-ready' : 'b-err'}">${s.alive ? 'ALIVE' : 'STOPPED'}</span></td><td>${s.url ? `<a href="${s.url}" target="_blank" style="color:var(--accent)">${s.url}</a>` : '-'}</td><td>${s.ssh_host || 'local'}</td><td><button class="danger" onclick="stopService('${s.id}')">Stop</button></td></tr>`).join('') : `<tr><td colspan="6" class="meta">No active managed services</td></tr>`) +
      `</tbody></table>`;

    $('eco-summary').textContent = `Probed hosts: ${(eco.probed_hosts || []).join(', ')}`;
    $('ecosystem').innerHTML = (eco.tools || []).map(t => {
      const rem = Object.keys(t.remote_paths || {});
      const cls = t.installed ? 'eco-local' : (rem.length ? 'eco-remote' : 'eco-miss');
      const tag = t.installed ? 'local' : (rem.length ? rem.join(',') : 'missing');
      return `<div class="eco-chip ${cls}" title="${t.summary}"><strong>${t.id}</strong> · ${tag}</div>`;
    }).join('');

    $('status-msg').textContent = `Updated ${new Date().toLocaleTimeString()}`;
  } catch (e) {
    $('status-msg').textContent = `Error: ${e}`;
  }
}
function captureScreen(id) {
  const wrap = $(`wrap-${id}`);
  wrap.innerHTML = `<span class="meta">Capturing ${id}…</span>`;
  const img = new Image();
  img.onload = () => { wrap.innerHTML = ''; wrap.appendChild(img); };
  img.onerror = () => { wrap.innerHTML = `<span class="meta" style="color:var(--err)">Failed to capture frame (device parked/offline?)</span>`; };
  img.src = `/api/devices/${encodeURIComponent(id)}/screen.jpg?t=${Date.now()}`;
}
async function inspectAx(id) {
  $('ax-title').textContent = `AX Tree · ${id}`;
  $('ax-body').textContent = 'Fetching accessibility hierarchy…';
  $('ax-modal').showModal();
  const r = await fetch(`/api/devices/${encodeURIComponent(id)}/ax`);
  const d = await r.json();
  $('ax-body').textContent = d.compact || d.error || JSON.stringify(d, null, 2);
}
async function releaseLease(deviceId) {
  await fetch('/api/leases/release', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({ device_id: deviceId }) });
  loadOverview(false);
}
async function startService(backend, deviceId = null) {
  $('status-msg').textContent = `Starting ${backend}…`;
  await fetch('/api/services/start', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({ backend, device_id: deviceId }) });
  loadOverview(false);
}
async function stopService(id) {
  await fetch('/api/services/stop', { method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({ id }) });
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
