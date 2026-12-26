//! Full-stack iOS telemetry correlator combining process state, crash reports,
//! zero-copy FPS/jank metrics, URLSession HTTP 4xx/5xx errors, HIG audit,
//! WCAG 2.1 contrast, and blank/spinner vision health in one unified snapshot.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::audit::{AxAuditReport, audit_ax_snapshot};
use crate::driver::IosDriver;
use crate::types::{FpsProfileReport, NetworkAction};
use crate::vision::{
    ContrastFinding, ScreenHealthHeuristic, analyze_screen_health, estimate_ax_contrast,
};

/// Unified full-stack health & telemetry snapshot for a running iOS device/app.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetrySnapshot {
    pub captured_at: DateTime<Utc>,
    pub device_id: String,
    pub bundle_id: Option<String>,
    pub app_state: Option<Value>,
    pub crashes: Option<Value>,
    pub fps: Option<FpsProfileReport>,
    pub network_http_errors: usize,
    pub network_raw: Option<Value>,
    pub screen_health: Option<ScreenHealthHeuristic>,
    pub a11y_audit: Option<AxAuditReport>,
    pub contrast_findings: Vec<ContrastFinding>,
    pub alerts: Vec<String>,
}

fn parse_http_status_code(raw: &str) -> Option<u16> {
    let trimmed = raw.trim_matches(|c: char| matches!(c, ',' | ';' | ')' | ']' | '}' | '"' | '\''));
    if trimmed.len() == 3 && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let code = trimmed.parse::<u16>().ok()?;
        if (100..=599).contains(&code) {
            return Some(code);
        }
    }
    None
}

fn is_http_method(raw: &str) -> bool {
    matches!(
        raw.trim_matches('"'),
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS" | "CONNECT" | "TRACE"
    )
}

fn extract_raw_line_http_status(line: &str) -> Option<u16> {
    let tokens: Vec<&str> = line.split_whitespace().collect();

    // 1. Explicit key-value status fields: `status=503`, `status: 404`, `status_code=500`, `statusCode: 401`
    for (i, &tok) in tokens.iter().enumerate() {
        if let Some((k, v)) = tok.split_once('=') {
            let key = k.trim_matches(|c: char| matches!(c, '(' | '[' | '{' | '"' | '\''));
            if (key.eq_ignore_ascii_case("status")
                || key.eq_ignore_ascii_case("status_code")
                || key.eq_ignore_ascii_case("statuscode")
                || key.eq_ignore_ascii_case("http_status"))
                && let Some(code) = parse_http_status_code(v)
            {
                return Some(code);
            }
        }
        let cleaned = tok.trim_matches(|c: char| matches!(c, '(' | '[' | '{' | '"' | '\''));
        if let Some(key) = cleaned.strip_suffix(':')
            && (key.eq_ignore_ascii_case("status")
                || key.eq_ignore_ascii_case("status_code")
                || key.eq_ignore_ascii_case("statuscode")
                || key.eq_ignore_ascii_case("http_status"))
            && let Some(next) = tokens.get(i + 1)
            && let Some(code) = parse_http_status_code(next)
        {
            return Some(code);
        }
    }

    // 2. Explicit HTTP protocol prefix: `HTTP/1.1 500`, `"GET /x HTTP/1.1" 502`
    for (i, &tok) in tokens.iter().enumerate() {
        let cleaned = tok.trim_matches('"');
        if cleaned.len() >= 5
            && cleaned[..5].eq_ignore_ascii_case("http/")
            && let Some(next) = tokens.get(i + 1)
            && let Some(code) = parse_http_status_code(next)
        {
            return Some(code);
        }
    }

    // 3. Access-log style `<METHOD> <path/url> <status> ...` (e.g. `GET /health 200 12ms`)
    for (i, &tok) in tokens.iter().enumerate() {
        if is_http_method(tok)
            && let Some(status_tok) = tokens.get(i + 2)
            && let Some(code) = parse_http_status_code(status_tok)
        {
            return Some(code);
        }
    }

    None
}

/// Count HTTP 4xx / 5xx error entries inside a `network_ctl(Log)` JSON or raw text payload.
pub fn extract_http_error_count(val: &Value) -> usize {
    let mut errs = 0usize;
    if let Some(arr) = val
        .as_array()
        .or_else(|| val.get("entries").and_then(Value::as_array))
        .or_else(|| val.get("requests").and_then(Value::as_array))
    {
        for item in arr {
            if let Some(st) = item
                .get("status")
                .or_else(|| item.get("statusCode"))
                .or_else(|| item.get("status_code"))
                .and_then(Value::as_u64)
                && (400..=599).contains(&st)
            {
                errs += 1;
            }
        }
        return errs;
    }
    if let Some(raw) = val.get("raw").and_then(Value::as_str) {
        for line in raw.lines() {
            if let Some(code) = extract_raw_line_http_status(line)
                && (400..=599).contains(&code)
            {
                errs += 1;
            }
        }
    }
    errs
}

/// Capture a best-effort full-stack correlated telemetry snapshot across all available
/// driver subsystems (gracefully skipping unsupported ops on drivers that lack them).
pub async fn capture_telemetry_snapshot(
    drv: &dyn IosDriver,
    bundle_id: Option<&str>,
    fps_secs: f64,
) -> TelemetrySnapshot {
    let mut alerts = Vec::new();

    let net_act = NetworkAction::Log {
        bundle_id: bundle_id.map(ToOwned::to_owned),
        filter: None,
    };
    let (app_state_res, crashes_res, net_res, ax_res, rgb_res) = tokio::join!(
        drv.app_state(bundle_id),
        drv.crashes(bundle_id, 10),
        drv.network_ctl(&net_act),
        drv.snapshot_ax(),
        drv.screenshot_rgb(),
    );

    let app_state = app_state_res.ok();
    let crashes = crashes_res.ok();
    let network_raw = net_res.ok();
    let network_http_errors = network_raw
        .as_ref()
        .map(extract_http_error_count)
        .unwrap_or(0);
    if network_http_errors > 0 {
        alerts.push(format!(
            "Detected {network_http_errors} HTTP 4xx/5xx network error(s)"
        ));
    }

    let fps = if fps_secs > 0.05 {
        drv.profile_fps(fps_secs).await.ok()
    } else {
        None
    };
    if let Some(ref f) = fps
        && f.jank_frames_over_33ms >= 5
    {
        alerts.push(format!(
            "High frame jank: {} frames >33ms (p90 gap {:.1}ms)",
            f.jank_frames_over_33ms, f.gap_p90_ms
        ));
    }

    let snap = ax_res.ok();
    let rgb = rgb_res.ok().flatten();
    let (a11y_audit, screen_health, contrast_findings) = if snap.is_some() || rgb.is_some() {
        tokio::task::spawn_blocking(move || {
            let a11y_audit = snap.as_ref().map(audit_ax_snapshot);
            let screen_health = rgb
                .as_ref()
                .map(|f| analyze_screen_health(f.width, f.height, &f.rgb));
            let contrast_findings = match (rgb.as_ref(), snap.as_ref()) {
                (Some(f), Some(s)) => estimate_ax_contrast(f.width, f.height, &f.rgb, s, 4.5),
                _ => Vec::new(),
            };
            (a11y_audit, screen_health, contrast_findings)
        })
        .await
        .unwrap_or((None, None, Vec::new()))
    } else {
        (None, None, Vec::new())
    };
    if let Some(ref a) = a11y_audit
        && a.error_count > 0
    {
        alerts.push(format!(
            "Apple HIG audit found {} error(s) on {}",
            a.error_count, a.screen_identity
        ));
    }
    if let Some(ref h) = screen_health {
        if h.likely_blank {
            alerts.push(format!(
                "Screen looks blank/solid (body luma std {:.2})",
                h.body_luma_std
            ));
        } else if h.likely_loading_spinner {
            alerts.push("Screen appears stuck on a centered loading spinner".into());
        }
    }
    if !contrast_findings.is_empty() {
        alerts.push(format!(
            "WCAG 2.1 contrast check flagged {} low-contrast element(s)",
            contrast_findings.len()
        ));
    }

    TelemetrySnapshot {
        captured_at: Utc::now(),
        device_id: drv.id().to_string(),
        bundle_id: bundle_id.map(ToOwned::to_owned),
        app_state,
        crashes,
        fps,
        network_http_errors,
        network_raw,
        screen_health,
        a11y_audit,
        contrast_findings,
        alerts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn counts_http_errors_from_structured_and_raw_network_logs() {
        let structured = json!({
            "entries": [
                { "url": "https://api.example.com/ok", "status": 200 },
                { "url": "https://api.example.com/notfound", "status": 404 },
                { "url": "https://api.example.com/boom", "statusCode": 502 }
            ]
        });
        assert_eq!(extract_http_error_count(&structured), 2);

        let raw = json!({
            "raw": "GET /health 200 12ms\nPOST /login 401 35ms\nGET /feed 503 120ms\n"
        });
        assert_eq!(extract_http_error_count(&raw), 2);

        // Numbers like 450 ms or 512 bytes after a 200 OK must NOT be miscounted as 4xx/5xx.
        let false_positives = json!({
            "raw": concat!(
                "GET /health 200 450 ms 512 bytes\n",
                "HTTP/1.1 200 OK 512 bytes 450ms\n",
                "request completed status=200 bytes=512 latency=450\n",
                "metrics: 500 bytes in 450 ms\n",
                "HTTP/1.1 500 Internal Server Error\n",
                "request failed status=503 duration=450ms\n",
                "api error status: 404\n"
            )
        });
        assert_eq!(extract_http_error_count(&false_positives), 3);
    }
}
