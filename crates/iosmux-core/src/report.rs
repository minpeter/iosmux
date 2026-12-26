//! Self-contained, zero-CDN interactive dark-mode HTML QA dashboard generator
//! for `iosmux matrix` and `iosmux crawl` reports.

use std::io::Cursor;
use std::path::Path;

use image::codecs::jpeg::JpegEncoder;
use image::{ExtendedColorType, ImageEncoder};
use serde_json::Value;

use crate::base64;
use crate::crawler::CrawlReport;
use crate::error::{IosmuxError, Result};
use crate::flow::FlowRunReport;
use crate::som::downscale_rgb;

/// Escape HTML special characters to prevent XSS in generated reports.
pub fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Read an image from `path`, downscale to `max_dim`, and return an inline `data:image/jpeg;base64,...` URI.
///
/// Fast-path: if the input file is already a JPEG whose dimensions are within `max_dim`, passes the
/// original JPEG bytes straight through to base64 without decode/downscale/re-encode loss or CPU cost.
pub fn inline_jpeg_data_uri(path: &Path, max_dim: u32) -> Option<String> {
    let raw = std::fs::read(path).ok()?;
    if max_dim > 0
        && raw.len() >= 4
        && raw[0] == 0xFF
        && raw[1] == 0xD8
        && let Ok((w, h)) =
            image::ImageReader::with_format(Cursor::new(&raw), image::ImageFormat::Jpeg)
                .into_dimensions()
        && w > 0
        && h > 0
        && w.max(h) <= max_dim
    {
        return Some(format!("data:image/jpeg;base64,{}", base64::encode(&raw)));
    }

    let img = image::load_from_memory(&raw).ok()?.to_rgb8();
    let (dw, dh, scaled) = downscale_rgb(img.width(), img.height(), &img.into_raw(), max_dim);
    let mut buf = Cursor::new(Vec::with_capacity((dw as usize * dh as usize) / 5));
    JpegEncoder::new_with_quality(&mut buf, 76)
        .write_image(&scaled, dw, dh, ExtendedColorType::Rgb8)
        .ok()?;
    Some(format!(
        "data:image/jpeg;base64,{}",
        base64::encode(&buf.into_inner())
    ))
}

const REPORT_CSS: &str = r#"
:root { --bg:#0d1117; --card:#161b22; --border:#30363d; --fg:#e6edf3; --muted:#8b949e; --ok:#3fb950; --warn:#d29922; --err:#f85149; --accent:#58a6ff; }
* { box-sizing:border-box; }
body { margin:0; padding:24px; background:var(--bg); color:var(--fg); font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif; line-height:1.45; }
h1,h2,h3 { margin:0 0 12px; font-weight:600; }
.meta { color:var(--muted); font-size:13px; margin-bottom:20px; }
.kpi-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-bottom:24px; }
.kpi { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px 16px; }
.kpi .label { font-size:12px; color:var(--muted); text-transform:uppercase; letter-spacing:.04em; }
.kpi .val { font-size:24px; font-weight:700; margin-top:4px; }
.ok { color:var(--ok); } .warn { color:var(--warn); } .err { color:var(--err); }
.cards { display:grid; grid-template-columns:repeat(auto-fill,minmax(310px,1fr)); gap:16px; margin-bottom:28px; }
.card { background:var(--card); border:1px solid var(--border); border-radius:12px; overflow:hidden; display:flex; flex-direction:column; }
.card-head { padding:12px 14px; border-bottom:1px solid var(--border); display:flex; justify-content:space-between; align-items:center; gap:8px; }
.badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:600; border:1px solid var(--border); }
.badge.ok { background:rgba(63,185,80,.15); border-color:var(--ok); }
.badge.warn { background:rgba(210,153,34,.15); border-color:var(--warn); }
.badge.err { background:rgba(248,81,73,.15); border-color:var(--err); }
.img-wrap { background:#010409; display:flex; justify-content:center; align-items:center; padding:10px; cursor:pointer; position:relative; }
.img-wrap img { max-height:420px; max-width:100%; border-radius:8px; display:block; }
.img-hint { position:absolute; bottom:14px; right:14px; background:rgba(13,17,23,.85); color:var(--fg); font-size:11px; padding:3px 8px; border-radius:6px; border:1px solid var(--border); }
.card-body { padding:12px 14px; font-size:13px; }
.issue-list { margin:8px 0 0; padding-left:18px; }
.issue-list li { margin:4px 0; }
table { width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--border); border-radius:10px; overflow:hidden; margin-bottom:24px; font-size:13px; }
th,td { padding:10px 12px; border-bottom:1px solid var(--border); text-align:left; }
th { background:#1c2128; color:var(--muted); font-weight:600; }
pre { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px; overflow-x:auto; font-size:12px; color:#c9d1d9; }
"#;

const TOGGLE_JS: &str = r#"
<script>
document.querySelectorAll('.img-wrap[data-alt-src]').forEach(el => {
  el.addEventListener('click', () => {
    const img = el.querySelector('img');
    const hint = el.querySelector('.img-hint');
    const cur = img.getAttribute('src');
    const alt = el.getAttribute('data-alt-src');
    img.setAttribute('src', alt);
    el.setAttribute('data-alt-src', cur);
    if (hint) hint.textContent = hint.textContent === 'SoM Overlay' ? 'Raw Frame' : 'SoM Overlay';
  });
});
</script>
"#;

/// Render a self-contained HTML dashboard for a `CrawlReport`.
pub fn render_crawl_html(report: &CrawlReport) -> String {
    let mut html = String::with_capacity(32 * 1024);
    html.push_str("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">");
    html.push_str("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">");
    html.push_str(&format!(
        "<title>iosmux Crawl Report — {}</title><style>{REPORT_CSS}</style></head><body>",
        escape_html(&report.bundle_id)
    ));
    html.push_str(&format!(
        "<h1>iosmux Exploratory Crawl Report</h1><div class=\"meta\">Device: <b>{}</b> · App: <b>{}</b> · Elapsed: {:.1}s</div>",
        escape_html(&report.device_id),
        escape_html(&report.bundle_id),
        report.elapsed_ms as f64 / 1000.0
    ));

    // KPI Grid
    html.push_str("<div class=\"kpi-grid\">");
    kpi(
        &mut html,
        "Unique Screens",
        &report.unique_screens.to_string(),
        "ok",
    );
    kpi(
        &mut html,
        "Steps Executed",
        &report.steps_executed.to_string(),
        "",
    );
    kpi(
        &mut html,
        "HIG Errors",
        &report.total_a11y_errors.to_string(),
        if report.total_a11y_errors > 0 {
            "err"
        } else {
            "ok"
        },
    );
    kpi(
        &mut html,
        "WCAG Contrast Fails",
        &report.total_contrast_failures.to_string(),
        if report.total_contrast_failures > 0 {
            "warn"
        } else {
            "ok"
        },
    );
    kpi(
        &mut html,
        "Blank / Spinner",
        &report.blank_or_spinner_screens.to_string(),
        if report.blank_or_spinner_screens > 0 {
            "warn"
        } else {
            "ok"
        },
    );
    kpi(
        &mut html,
        "Unexpected Exits",
        &report.unexpected_exits.to_string(),
        if report.unexpected_exits > 0 {
            "err"
        } else {
            "ok"
        },
    );
    html.push_str("</div>");

    // Screen Cards
    html.push_str(
        "<h2>Discovered Screens (click thumbnail to toggle SoM / Raw)</h2><div class=\"cards\">",
    );
    for s in &report.screens {
        let raw_uri = inline_jpeg_data_uri(&s.raw_png, 380);
        let som_uri = s
            .som_png
            .as_deref()
            .and_then(|p| inline_jpeg_data_uri(p, 380));
        let badge_cls = if s.a11y_errors > 0 {
            "err"
        } else if s.a11y_warnings > 0 || s.contrast_failures > 0 {
            "warn"
        } else {
            "ok"
        };
        html.push_str("<div class=\"card\"><div class=\"card-head\">");
        html.push_str(&format!(
            "<div><b>{}</b> · <span style=\"color:var(--muted)\">{}</span></div>",
            escape_html(&s.screen_id),
            escape_html(&s.screen_identity)
        ));
        html.push_str(&format!(
            "<span class=\"badge {badge_cls}\">{} err / {} warn</span></div>",
            s.a11y_errors, s.a11y_warnings
        ));

        if let Some(primary) = som_uri.as_ref().or(raw_uri.as_ref()) {
            let alt_attr = match (&som_uri, &raw_uri) {
                (Some(_), Some(raw)) => format!(" data-alt-src=\"{raw}\""),
                _ => String::new(),
            };
            let hint = if som_uri.is_some() {
                "SoM Overlay"
            } else {
                "Raw Frame"
            };
            html.push_str(&format!(
                "<div class=\"img-wrap\"{alt_attr}><img src=\"{primary}\" alt=\"{}\"><span class=\"img-hint\">{hint}</span></div>",
                escape_html(&s.screen_id)
            ));
        }

        html.push_str("<div class=\"card-body\">");
        html.push_str(&format!(
            "<div>dHash: <code>{}</code> · Interactive: <b>{}</b> · Contrast fails: <b>{}</b> · Luma σ: {:.1}</div>",
            escape_html(&s.dhash_hex),
            s.interactive_nodes,
            s.contrast_failures,
            s.health.body_luma_std
        ));
        if !s.audit.issues.is_empty() {
            html.push_str("<ul class=\"issue-list\">");
            for iss in s.audit.issues.iter().take(6) {
                html.push_str(&format!(
                    "<li><b>[{}]</b> {}: {}</li>",
                    escape_html(&format!("{:?}", iss.severity)),
                    escape_html(&iss.rule),
                    escape_html(&iss.message)
                ));
            }
            html.push_str("</ul>");
        }
        html.push_str("</div></div>");
    }
    html.push_str("</div>");

    // Transitions Table
    if !report.transitions.is_empty() {
        html.push_str("<h2>Navigation Transitions</h2><table><thead><tr><th>Step</th><th>From</th><th>Action</th><th>Target</th><th>To</th><th>Status</th><th>Time</th></tr></thead><tbody>");
        for tr in &report.transitions {
            html.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{} ms</td></tr>",
                tr.step,
                escape_html(&tr.from_screen),
                escape_html(&tr.action),
                escape_html(&tr.target_label),
                escape_html(&tr.to_screen),
                escape_html(&tr.status),
                tr.elapsed_ms
            ));
        }
        html.push_str("</tbody></table>");
    }

    // Mermaid Graph
    html.push_str("<h2>State Graph (Mermaid)</h2><pre>");
    html.push_str(&escape_html(&report.mermaid_graph));
    html.push_str("</pre>");
    html.push_str(TOGGLE_JS);
    html.push_str("</body></html>");
    html
}

/// Render a self-contained HTML dashboard for an `iosmux matrix` JSON report.
pub fn render_matrix_html(matrix: &Value) -> String {
    let device_id = matrix
        .get("device_id")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let bundle_id = matrix
        .get("bundle_id")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let elapsed_ms = matrix
        .get("elapsed_ms")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let cells = matrix
        .get("cells")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let dm_checks = matrix
        .get("dark_mode_checks")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let total_errors: u64 = cells
        .iter()
        .filter_map(|c| c.get("a11y_errors").and_then(Value::as_u64))
        .sum();
    let total_warnings: u64 = cells
        .iter()
        .filter_map(|c| c.get("a11y_warnings").and_then(Value::as_u64))
        .sum();
    let dm_pass = !dm_checks.is_empty()
        && dm_checks
            .iter()
            .all(|d| d.get("dark_mode_adapted").and_then(Value::as_bool) == Some(true));

    let mut html = String::with_capacity(32 * 1024);
    html.push_str("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">");
    html.push_str("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">");
    html.push_str(&format!(
        "<title>iosmux QA Matrix — {}</title><style>{REPORT_CSS}</style></head><body>",
        escape_html(bundle_id)
    ));
    html.push_str(&format!(
        "<h1>iosmux QA Matrix Report</h1><div class=\"meta\">Device: <b>{}</b> · App: <b>{}</b> · Elapsed: {:.1}s</div>",
        escape_html(device_id),
        escape_html(bundle_id),
        elapsed_ms as f64 / 1000.0
    ));

    html.push_str("<div class=\"kpi-grid\">");
    kpi(&mut html, "Matrix Cells", &cells.len().to_string(), "ok");
    kpi(
        &mut html,
        "Dark Mode Adaptation",
        if dm_checks.is_empty() {
            "N/A"
        } else if dm_pass {
            "PASS"
        } else {
            "FAIL"
        },
        if dm_checks.is_empty() {
            ""
        } else if dm_pass {
            "ok"
        } else {
            "err"
        },
    );
    kpi(
        &mut html,
        "Total HIG Errors",
        &total_errors.to_string(),
        if total_errors > 0 { "err" } else { "ok" },
    );
    kpi(
        &mut html,
        "Total HIG Warnings",
        &total_warnings.to_string(),
        if total_warnings > 0 { "warn" } else { "ok" },
    );
    html.push_str("</div>");

    if !dm_checks.is_empty() {
        html.push_str("<h2>Dark Mode Visual Adaptation Checks</h2><table><thead><tr><th>Orientation</th><th>Dynamic Type</th><th>Changed Pixels</th><th>Mean L1</th><th>Result</th></tr></thead><tbody>");
        for dm in &dm_checks {
            let adapted = dm
                .get("dark_mode_adapted")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            html.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{:.2}%</td><td>{:.2}</td><td><span class=\"badge {}\">{}</span></td></tr>",
                escape_html(dm.get("orientation").and_then(Value::as_str).unwrap_or("-")),
                escape_html(dm.get("content_size").and_then(Value::as_str).unwrap_or("-")),
                dm.get("changed_pct").and_then(Value::as_f64).unwrap_or(0.0),
                dm.get("mean_l1").and_then(Value::as_f64).unwrap_or(0.0),
                if adapted { "ok" } else { "err" },
                if adapted { "ADAPTED" } else { "UNADAPTED" }
            ));
        }
        html.push_str("</tbody></table>");
    }

    html.push_str(
        "<h2>Captured Matrix Cells (click thumbnail to toggle SoM / Raw)</h2><div class=\"cards\">",
    );
    for cell in &cells {
        let name = cell.get("cell").and_then(Value::as_str).unwrap_or("cell");
        let errs = cell.get("a11y_errors").and_then(Value::as_u64).unwrap_or(0);
        let warns = cell
            .get("a11y_warnings")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let raw_uri = cell
            .get("raw_png")
            .and_then(Value::as_str)
            .and_then(|p| inline_jpeg_data_uri(Path::new(p), 380));
        let som_uri = cell
            .get("som_png")
            .and_then(Value::as_str)
            .and_then(|p| inline_jpeg_data_uri(Path::new(p), 380));
        let badge_cls = if errs > 0 {
            "err"
        } else if warns > 0 {
            "warn"
        } else {
            "ok"
        };

        html.push_str("<div class=\"card\"><div class=\"card-head\">");
        html.push_str(&format!("<b>{}</b>", escape_html(name)));
        html.push_str(&format!(
            "<span class=\"badge {badge_cls}\">{errs} err / {warns} warn</span></div>"
        ));

        if let Some(primary) = som_uri.as_ref().or(raw_uri.as_ref()) {
            let alt_attr = match (&som_uri, &raw_uri) {
                (Some(_), Some(raw)) => format!(" data-alt-src=\"{raw}\""),
                _ => String::new(),
            };
            let hint = if som_uri.is_some() {
                "SoM Overlay"
            } else {
                "Raw Frame"
            };
            html.push_str(&format!(
                "<div class=\"img-wrap\"{alt_attr}><img src=\"{primary}\" alt=\"{}\"><span class=\"img-hint\">{hint}</span></div>",
                escape_html(name)
            ));
        }

        html.push_str("<div class=\"card-body\">");
        if let Some(issues) = cell.get("a11y_issues").and_then(Value::as_array)
            && !issues.is_empty()
        {
            html.push_str("<ul class=\"issue-list\">");
            for iss in issues.iter().take(6) {
                let sev = iss
                    .get("severity")
                    .and_then(Value::as_str)
                    .unwrap_or("info");
                let rule = iss.get("rule").and_then(Value::as_str).unwrap_or("");
                let msg = iss.get("message").and_then(Value::as_str).unwrap_or("");
                html.push_str(&format!(
                    "<li><b>[{}]</b> {}: {}</li>",
                    escape_html(sev),
                    escape_html(rule),
                    escape_html(msg)
                ));
            }
            html.push_str("</ul>");
        } else {
            html.push_str("<span class=\"ok\">No HIG accessibility issues detected.</span>");
        }
        html.push_str("</div></div>");
    }
    html.push_str("</div>");
    html.push_str(TOGGLE_JS);
    html.push_str("</body></html>");
    html
}

/// Render a self-contained, zero-CDN Playwright/Midscene-inspired interactive timeline replay HTML
/// for a `FlowRunReport` (with clickable step filmstrip, latency bars, Before/After frame toggle,
/// and red tap-point crosshair overlay).
pub fn render_flow_trace_html(report: &FlowRunReport) -> String {
    let pw = if report.point_width > 0.0 {
        report.point_width
    } else {
        393.0
    };
    let ph = if report.point_height > 0.0 {
        report.point_height
    } else {
        852.0
    };
    let max_step_ms = report
        .steps
        .iter()
        .map(|s| s.elapsed_ms)
        .max()
        .unwrap_or(1)
        .max(1);
    let skipped_steps = report.steps.iter().filter(|s| s.skipped).count();

    let mut html = String::with_capacity(32 * 1024);
    html.push_str("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">");
    html.push_str("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">");
    html.push_str(&format!(
        "<title>iosmux Flow Trace — {}</title><style>{REPORT_CSS}",
        escape_html(&report.flow_name)
    ));
    html.push_str(
        r#"
.trace-layout { display:grid; grid-template-columns:minmax(300px,420px) 1fr; gap:18px; align-items:start; }
@media (max-width: 900px) { .trace-layout { grid-template-columns:1fr; } }
.step-list { background:var(--card); border:1px solid var(--border); border-radius:12px; overflow:hidden; }
.step-row { padding:10px 12px; border-bottom:1px solid var(--border); cursor:pointer; display:flex; flex-direction:column; gap:4px; }
.step-row:hover { background:#1c2128; }
.step-row.active { background:#1f2a3a; border-left:3px solid var(--accent); }
.step-top { display:flex; justify-content:space-between; align-items:center; gap:8px; font-size:13px; }
.lat-bar { height:4px; background:#21262d; border-radius:2px; overflow:hidden; }
.lat-fill { height:100%; background:var(--accent); }
.stage { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:16px; position:sticky; top:16px; }
.stage-bar { display:flex; justify-content:space-between; align-items:center; gap:8px; margin-bottom:12px; flex-wrap:wrap; }
.btn { background:#21262d; color:var(--fg); border:1px solid var(--border); border-radius:8px; padding:6px 12px; font-size:12px; cursor:pointer; }
.btn:hover { background:#30363d; }
.frame-box { position:relative; display:inline-block; background:#010409; border-radius:10px; overflow:hidden; max-width:100%; }
.frame-box img { max-height:600px; max-width:100%; display:block; }
.tap-dot { position:absolute; width:26px; height:26px; margin-left:-13px; margin-top:-13px; border:3px solid #f85149; border-radius:50%; background:rgba(248,81,73,.28); box-shadow:0 0 0 4px rgba(248,81,73,.22); pointer-events:none; }
.tap-dot::after { content:''; position:absolute; left:50%; top:50%; width:4px; height:4px; margin:-2px 0 0 -2px; border-radius:50%; background:#fff; }
.stage-center { display:flex; justify-content:center; align-items:center; min-height:240px; background:#010409; border-radius:10px; padding:12px; }
.step-detail { margin-top:12px; font-size:13px; color:var(--muted); }
"#,
    );
    html.push_str("</style></head><body>");
    html.push_str(&format!(
        "<h1>iosmux Flow Trace Replay — {}</h1><div class=\"meta\">Device: <b>{}</b> · Screen: {:.0}×{:.0} pt · Elapsed: {:.2}s</div>",
        escape_html(&report.flow_name),
        escape_html(&report.device_id),
        pw,
        ph,
        report.elapsed_ms as f64 / 1000.0
    ));

    html.push_str("<div class=\"kpi-grid\">");
    kpi(
        &mut html,
        "Status",
        if report.passed { "PASS" } else { "FAIL" },
        if report.passed { "ok" } else { "err" },
    );
    kpi(
        &mut html,
        "Steps Passed",
        &format!("{} / {}", report.passed_steps, report.total_steps),
        if report.failed_steps == 0 {
            "ok"
        } else {
            "err"
        },
    );
    kpi(&mut html, "Skipped", &skipped_steps.to_string(), "");
    kpi(
        &mut html,
        "Total Duration",
        &format!("{} ms", report.elapsed_ms),
        "",
    );
    html.push_str("</div>");

    // Pre-encode frames for each step into JSON array for instant client-side scrubbing
    let mut step_payloads = Vec::with_capacity(report.steps.len());
    html.push_str("<div class=\"trace-layout\"><div class=\"step-list\" id=\"step-list\">");
    for (i, s) in report.steps.iter().enumerate() {
        let (badge_cls, badge_txt) = if s.skipped {
            ("warn", "SKIP")
        } else if s.passed {
            ("ok", "PASS")
        } else {
            ("err", "FAIL")
        };
        let lat_pct = ((s.elapsed_ms as f64 / max_step_ms as f64) * 100.0).clamp(2.0, 100.0);
        let after_uri = s
            .after_screenshot
            .as_deref()
            .or(s.failure_screenshot.as_deref())
            .and_then(|p| inline_jpeg_data_uri(p, 520));
        let before_uri = s
            .before_screenshot
            .as_deref()
            .and_then(|p| inline_jpeg_data_uri(p, 520));
        let tap_pct = s.tap_point.map(|(x, y)| {
            (
                (x / pw * 100.0).clamp(0.0, 100.0),
                (y / ph * 100.0).clamp(0.0, 100.0),
                x,
                y,
            )
        });
        step_payloads.push(serde_json::json!({
            "index": s.index,
            "name": s.name,
            "op": s.op,
            "passed": s.passed,
            "skipped": s.skipped,
            "attempts": s.attempts,
            "elapsed_ms": s.elapsed_ms,
            "error": s.error,
            "screen_identity": s.screen_identity,
            "before_uri": before_uri,
            "after_uri": after_uri,
            "tap_pct": tap_pct,
        }));

        let active_cls = if i == 0 { " active" } else { "" };
        html.push_str(&format!(
            "<div class=\"step-row{active_cls}\" data-idx=\"{i}\"><div class=\"step-top\"><div><b>#{idx}</b> {name} <code style=\"color:var(--muted)\">{op}</code></div><div><span style=\"color:var(--muted);margin-right:6px\">{ms} ms</span><span class=\"badge {badge_cls}\">{badge_txt}</span></div></div><div class=\"lat-bar\"><div class=\"lat-fill\" style=\"width:{lat_pct:.1}%\"></div></div></div>",
            idx = s.index,
            name = escape_html(&s.name),
            op = escape_html(&s.op),
            ms = s.elapsed_ms,
        ));
    }
    html.push_str("</div>");

    html.push_str(
        r#"<div class="stage">
  <div class="stage-bar">
    <div id="stage-title" style="font-weight:600">Select a step</div>
    <div style="display:flex;gap:6px">
      <button class="btn" id="btn-prev">← Prev</button>
      <button class="btn" id="btn-play">▶ Replay</button>
      <button class="btn" id="btn-next">Next →</button>
      <button class="btn" id="btn-toggle" style="display:none">Show Before</button>
    </div>
  </div>
  <div class="stage-center" id="stage-center"><span style="color:var(--muted)">No screenshot captured for this step.</span></div>
  <div class="step-detail" id="stage-detail"></div>
</div></div>"#,
    );

    let steps_json = serde_json::to_string(&step_payloads)
        .unwrap_or_else(|_| "[]".into())
        .replace("</", "<\\/")
        .replace("<!--", "<\\!--")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029");
    html.push_str(&format!(
        r#"<script>
const STEPS = {steps_json};
let cur = 0, showBefore = false, timer = null;
const rows = Array.from(document.querySelectorAll('.step-row'));
const titleEl = document.getElementById('stage-title');
const centerEl = document.getElementById('stage-center');
const detailEl = document.getElementById('stage-detail');
const toggleBtn = document.getElementById('btn-toggle');
const playBtn = document.getElementById('btn-play');
function esc(s){{return String(s??'').replace(/[&<>"]/g,c=>({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}}[c]));}}
function selectStep(i){{
  if(!STEPS.length) return;
  const clamped = Math.max(0, Math.min(STEPS.length-1, i));
  const s = STEPS[clamped];
  showBefore = Boolean(s.tap_pct && s.before_uri);
  render(clamped);
}}
function render(i){{
  if(!STEPS.length) return;
  cur = Math.max(0, Math.min(STEPS.length-1, i));
  const s = STEPS[cur];
  rows.forEach((r,idx)=>r.classList.toggle('active', idx===cur));
  titleEl.textContent = '#' + s.index + ' ' + s.name + ' (' + s.op + ')';
  const hasBoth = Boolean(s.before_uri && s.after_uri);
  toggleBtn.style.display = hasBoth ? 'inline-block' : 'none';
  toggleBtn.textContent = showBefore ? 'Show After' : 'Show Before';
  const uri = (showBefore && s.before_uri) ? s.before_uri : (s.after_uri || s.before_uri);
  if(uri){{
    let dot = '';
    if(s.tap_pct && (showBefore || !s.before_uri)){{
      dot = '<div class="tap-dot" title="Tap ('+s.tap_pct[2].toFixed(0)+','+s.tap_pct[3].toFixed(0)+' pt)" style="left:'+s.tap_pct[0].toFixed(2)+'%;top:'+s.tap_pct[1].toFixed(2)+'%"></div>';
    }}
    centerEl.innerHTML = '<div class="frame-box"><img src="'+uri+'">'+dot+'</div>';
  }} else {{
    centerEl.innerHTML = '<span style="color:var(--muted)">No screenshot captured for this step.</span>';
  }}
  let info = 'Elapsed: <b>'+s.elapsed_ms+' ms</b> · Attempts: <b>'+s.attempts+'</b>';
  if(s.screen_identity) info += ' · Screen: <code>'+esc(s.screen_identity)+'</code>';
  if(s.tap_pct) info += ' · Tap: <code>('+s.tap_pct[2].toFixed(1)+', '+s.tap_pct[3].toFixed(1)+' pt)</code>';
  if(s.error) info += '<div style="color:var(--err);margin-top:6px">Error: '+esc(s.error)+'</div>';
  detailEl.innerHTML = info;
}}
rows.forEach((r,idx)=>r.addEventListener('click',()=>selectStep(idx)));
document.getElementById('btn-prev').addEventListener('click',()=>selectStep(cur-1));
document.getElementById('btn-next').addEventListener('click',()=>selectStep(cur+1));
toggleBtn.addEventListener('click',()=>{{showBefore=!showBefore;render(cur);}});
playBtn.addEventListener('click',()=>{{
  if(timer){{clearInterval(timer);timer=null;playBtn.textContent='▶ Replay';return;}}
  playBtn.textContent='⏸ Pause';
  let idx = cur >= STEPS.length-1 ? 0 : cur;
  selectStep(idx);
  timer = setInterval(()=>{{if(cur>=STEPS.length-1){{clearInterval(timer);timer=null;playBtn.textContent='▶ Replay';return;}} selectStep(cur+1);}}, 900);
}});
document.addEventListener('keydown',e=>{{if(e.key==='ArrowLeft')selectStep(cur-1);if(e.key==='ArrowRight')selectStep(cur+1);}});
selectStep(0);
</script></body></html>"#
    ));
    html
}

/// Auto-detect report JSON kind (`flow`, `flow-multi`, `crawl`, or `matrix`) and render a
/// self-contained HTML dashboard. Returns an explicit error for unrecognized JSON structures
/// instead of silently emitting an empty matrix dashboard.
pub fn render_report_auto(val: &Value) -> Result<(String, &'static str)> {
    if val.get("flow_name").is_some() && val.get("steps").and_then(Value::as_array).is_some() {
        let trace: FlowRunReport = serde_json::from_value(val.clone())?;
        return Ok((render_flow_trace_html(&trace), "flow"));
    }
    if let Some(reports_arr) = val.get("reports").and_then(Value::as_array) {
        if reports_arr.is_empty() {
            return Err(IosmuxError::Parse {
                context: "report".into(),
                detail: "multi-device flow report contains an empty `reports` array".into(),
            });
        }
        let reports: Vec<FlowRunReport> =
            serde_json::from_value(Value::Array(reports_arr.clone()))?;
        if reports.len() == 1 {
            return Ok((render_flow_trace_html(&reports[0]), "flow"));
        }
        return Ok((render_multi_flow_html(&reports), "flow-multi"));
    }
    if val.get("screens").and_then(Value::as_array).is_some()
        && val.get("transitions").and_then(Value::as_array).is_some()
    {
        let crawl: CrawlReport = serde_json::from_value(val.clone())?;
        return Ok((render_crawl_html(&crawl), "crawl"));
    }
    if val.get("cells").and_then(Value::as_array).is_some() {
        return Ok((render_matrix_html(val), "matrix"));
    }
    Err(IosmuxError::Parse {
        context: "report".into(),
        detail: "unrecognized report JSON: expected a FlowRunReport (`flow_name` + `steps`), \
         multi-device `iosmux run --json` output (`reports`), CrawlReport (`screens` + `transitions`), \
         or MatrixReport (`cells`)"
            .into(),
    })
}

/// Render a self-contained HTML summary dashboard for multi-device `iosmux run --json` reports.
pub fn render_multi_flow_html(reports: &[FlowRunReport]) -> String {
    let flow_name = reports
        .first()
        .map(|r| r.flow_name.as_str())
        .unwrap_or("flow");
    let total_devices = reports.len();
    let passed_devices = reports.iter().filter(|r| r.passed).count();
    let failed_devices = total_devices.saturating_sub(passed_devices);
    let total_elapsed_ms: u64 = reports.iter().map(|r| r.elapsed_ms).sum();

    let mut html = String::with_capacity(24 * 1024);
    html.push_str("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">");
    html.push_str("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">");
    html.push_str(&format!(
        "<title>iosmux Multi-Device Flow Report — {}</title><style>{REPORT_CSS}</style></head><body>",
        escape_html(flow_name)
    ));
    html.push_str(&format!(
        "<h1>iosmux Multi-Device Flow Report — {}</h1><div class=\"meta\">Devices: <b>{}</b> · Passed: <b>{}</b> · Failed: <b>{}</b> · Combined Time: {:.1}s</div>",
        escape_html(flow_name),
        total_devices,
        passed_devices,
        failed_devices,
        total_elapsed_ms as f64 / 1000.0
    ));
    html.push_str("<div class=\"kpi-grid\">");
    kpi(&mut html, "Devices", &total_devices.to_string(), "");
    kpi(
        &mut html,
        "Passed",
        &passed_devices.to_string(),
        if passed_devices == total_devices {
            "ok"
        } else {
            "warn"
        },
    );
    kpi(
        &mut html,
        "Failed",
        &failed_devices.to_string(),
        if failed_devices == 0 { "ok" } else { "err" },
    );
    kpi(
        &mut html,
        "Combined Time",
        &format!("{:.1}s", total_elapsed_ms as f64 / 1000.0),
        "",
    );
    html.push_str("</div>");

    html.push_str("<h2>Per-Device Results</h2><table><thead><tr><th>Device</th><th>Status</th><th>Steps</th><th>Elapsed</th><th>First Error</th></tr></thead><tbody>");
    for rep in reports {
        let badge = if rep.passed {
            "<span class=\"badge ok\">PASS</span>"
        } else {
            "<span class=\"badge err\">FAIL</span>"
        };
        let first_err = rep
            .steps
            .iter()
            .find_map(|s| s.error.as_deref())
            .unwrap_or("—");
        html.push_str(&format!(
            "<tr><td><b>{}</b></td><td>{badge}</td><td>{}/{}</td><td>{:.2}s</td><td>{}</td></tr>",
            escape_html(&rep.device_id),
            rep.passed_steps,
            rep.total_steps,
            rep.elapsed_ms as f64 / 1000.0,
            escape_html(first_err)
        ));
    }
    html.push_str("</tbody></table>");

    for rep in reports {
        html.push_str(&format!(
            "<h2>{} — Step Breakdown</h2><table><thead><tr><th>#</th><th>Step</th><th>Op</th><th>Status</th><th>Elapsed</th><th>Error</th></tr></thead><tbody>",
            escape_html(&rep.device_id)
        ));
        for step in &rep.steps {
            let badge = if step.skipped {
                "<span class=\"badge warn\">SKIP</span>"
            } else if step.passed {
                "<span class=\"badge ok\">PASS</span>"
            } else {
                "<span class=\"badge err\">FAIL</span>"
            };
            html.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td><code>{}</code></td><td>{badge}</td><td>{} ms</td><td>{}</td></tr>",
                step.index,
                escape_html(&step.name),
                escape_html(&step.op),
                step.elapsed_ms,
                escape_html(step.error.as_deref().unwrap_or("—"))
            ));
        }
        html.push_str("</tbody></table>");
    }

    html.push_str("</body></html>");
    html
}

fn kpi(html: &mut String, label: &str, val: &str, cls: &str) {
    html.push_str(&format!(
        "<div class=\"kpi\"><div class=\"label\">{}</div><div class=\"val {cls}\">{}</div></div>",
        escape_html(label),
        escape_html(val)
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn html_escapes_untrusted_labels_and_renders_matrix_dashboard() {
        assert_eq!(
            escape_html("<script>alert(\"x\")</script>"),
            "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;"
        );
        let matrix = json!({
            "device_id": "x86sim-local",
            "bundle_id": "com.example.<evil>",
            "elapsed_ms": 4200,
            "cells": [
                {
                    "cell": "portrait_large_light",
                    "a11y_errors": 1,
                    "a11y_warnings": 0,
                    "a11y_issues": [
                        { "severity": "error", "rule": "touch_target_small", "message": "<b>tiny</b>" }
                    ]
                }
            ],
            "dark_mode_checks": [
                { "orientation": "portrait", "content_size": "large", "changed_pct": 95.2, "mean_l1": 210.0, "dark_mode_adapted": true }
            ]
        });
        let html = render_matrix_html(&matrix);
        assert!(html.contains("iosmux QA Matrix Report"));
        assert!(html.contains("com.example.&lt;evil&gt;"));
        assert!(!html.contains("<b>tiny</b>"));
        assert!(html.contains("&lt;b&gt;tiny&lt;/b&gt;"));
        assert!(html.contains("ADAPTED"));

        // Empty dark_mode_checks should render neutral N/A (not bright red `err`)
        let matrix_no_dm = json!({
            "device_id": "x86sim-local",
            "bundle_id": "com.example.app",
            "elapsed_ms": 1000,
            "cells": [],
            "dark_mode_checks": []
        });
        let html_no_dm = render_matrix_html(&matrix_no_dm);
        assert!(html_no_dm.contains("<div class=\"val \">N/A</div>"));
        assert!(!html_no_dm.contains("<div class=\"val err\">N/A</div>"));
    }

    #[test]
    fn flow_trace_html_escapes_script_hazards_and_defaults_before_view_for_taps() {
        let rep = FlowRunReport {
            flow_name: "trace".into(),
            device_id: "sim-1".into(),
            passed: false,
            total_steps: 1,
            passed_steps: 0,
            failed_steps: 1,
            elapsed_ms: 50,
            point_width: 393.0,
            point_height: 852.0,
            steps: vec![crate::flow::FlowStepResult {
                index: 1,
                name: "<!--</script>\u{2028}\u{2029}".into(),
                op: "tap".into(),
                passed: false,
                skipped: false,
                attempts: 1,
                elapsed_ms: 50,
                error: Some("bad <!--</script>".into()),
                failure_screenshot: None,
                before_screenshot: None,
                after_screenshot: None,
                tap_point: Some((100.0, 200.0)),
                screen_identity: None,
            }],
        };
        let html = render_flow_trace_html(&rep);
        assert!(!html.contains("<!--</script>"));
        assert!(html.contains("<\\!--<\\/script>"));
        assert!(html.contains("\\u2028\\u2029"));
        assert!(html.contains("showBefore = Boolean(s.tap_pct && s.before_uri)"));
    }

    #[test]
    fn render_report_auto_dispatches_all_kinds_and_rejects_unknown_json() {
        let single_wrap = json!({
            "devices": 1,
            "reports": [{
                "flow_name": "smoke",
                "device_id": "sim-iphone",
                "passed": true,
                "total_steps": 1,
                "passed_steps": 1,
                "failed_steps": 0,
                "elapsed_ms": 120,
                "point_width": 393.0,
                "point_height": 852.0,
                "steps": [{
                    "index": 1,
                    "name": "open",
                    "op": "open",
                    "passed": true,
                    "skipped": false,
                    "attempts": 1,
                    "elapsed_ms": 120
                }]
            }]
        });
        let (html, kind) = render_report_auto(&single_wrap).unwrap();
        assert_eq!(kind, "flow");
        assert!(html.contains("smoke"));
        assert!(!html.contains("iosmux QA Matrix"));

        let multi_wrap = json!({
            "devices": 2,
            "reports": [
                single_wrap["reports"][0].clone(),
                {
                    "flow_name": "smoke",
                    "device_id": "x86sim-local",
                    "passed": false,
                    "total_steps": 1,
                    "passed_steps": 0,
                    "failed_steps": 1,
                    "elapsed_ms": 200,
                    "point_width": 393.0,
                    "point_height": 852.0,
                    "steps": [{
                        "index": 1,
                        "name": "open",
                        "op": "open",
                        "passed": false,
                        "skipped": false,
                        "attempts": 1,
                        "elapsed_ms": 200,
                        "error": "<boom>"
                    }]
                }
            ]
        });
        let (html_m, kind_m) = render_report_auto(&multi_wrap).unwrap();
        assert_eq!(kind_m, "flow-multi");
        assert!(html_m.contains("Multi-Device Flow Report"));
        assert!(html_m.contains("&lt;boom&gt;"));

        let err = render_report_auto(&json!({"hello": "world"})).unwrap_err();
        assert!(err.to_string().contains("unrecognized report JSON"));
    }

    #[test]
    fn inline_jpeg_data_uri_passes_through_small_jpeg_and_downscales_large_jpeg() {
        let dir =
            std::env::temp_dir().join(format!("iosmux-report-jpeg-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);

        // 1) Already <= max_dim JPEG should pass through byte-for-byte without re-encoding.
        let small_path = dir.join("small.jpg");
        let small_rgb = vec![180u8; 64 * 48 * 3];
        let mut small_buf = Cursor::new(Vec::new());
        JpegEncoder::new_with_quality(&mut small_buf, 82)
            .write_image(&small_rgb, 64, 48, ExtendedColorType::Rgb8)
            .unwrap();
        let small_bytes = small_buf.into_inner();
        std::fs::write(&small_path, &small_bytes).unwrap();

        let uri = inline_jpeg_data_uri(&small_path, 380).expect("small JPEG URI");
        assert_eq!(
            uri,
            format!("data:image/jpeg;base64,{}", base64::encode(&small_bytes)),
            "JPEG within max_dim should pass through untouched"
        );

        // 2) Larger JPEG (> max_dim) must be downscaled to <= max_dim.
        let large_path = dir.join("large.jpg");
        let large_rgb = vec![90u8; 400 * 200 * 3];
        let mut large_buf = Cursor::new(Vec::new());
        JpegEncoder::new_with_quality(&mut large_buf, 80)
            .write_image(&large_rgb, 400, 200, ExtendedColorType::Rgb8)
            .unwrap();
        std::fs::write(&large_path, large_buf.into_inner()).unwrap();

        let large_uri = inline_jpeg_data_uri(&large_path, 160).expect("large JPEG URI");
        let b64 = large_uri
            .strip_prefix("data:image/jpeg;base64,")
            .expect("jpeg data uri prefix");
        let decoded_bytes = base64::decode(b64).expect("valid base64");
        let dims =
            image::ImageReader::with_format(Cursor::new(&decoded_bytes), image::ImageFormat::Jpeg)
                .into_dimensions()
                .expect("valid output JPEG");
        assert!(dims.0.max(dims.1) <= 160, "expected <=160px, got {dims:?}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
