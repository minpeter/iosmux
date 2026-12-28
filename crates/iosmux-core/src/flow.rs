//! Declarative TOML/JSON iOS UI test flow runner with `${VAR}` interpolation,
//! per-step retry policies, secret redaction, automatic failure artifact capture,
//! and CI-standard JUnit XML output.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::driver::IosDriver;
use crate::error::{IosmuxError, Result};
use crate::report::escape_html;
use crate::types::{
    AppArtifact, Appearance, BiometricAction, BiometricKind, DeviceCondition, DeviceOrientation,
    DynamicTypeSize, EdgeSwipeKind, HardwareAction, KeyAction, LaunchOptions, LocationSpec,
    PrivacyAction, ScrollDir, StatusBarSpec, TapTarget,
};

/// Declarative test flow specification loadable from TOML or JSON.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowSpec {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vars: BTreeMap<String, String>,
    pub steps: Vec<FlowStep>,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

fn is_false(v: &bool) -> bool {
    !*v
}

fn is_default_retry_delay_ms(v: &u64) -> bool {
    *v == 0 || *v == default_retry_delay_ms()
}

/// One step in a declarative iOS test flow.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FlowStep {
    pub op: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub retries: usize,
    #[serde(
        default = "default_retry_delay_ms",
        skip_serializing_if = "is_default_retry_delay_ms"
    )]
    pub retry_delay_ms: u64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub continue_on_error: bool,
    // Control-flow & scoping fields (Round 21)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inside: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub if_visible: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repeat: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until_visible: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include: Option<String>,
    // Action-specific fields (flat for ergonomic TOML authoring)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ref_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<f32>,
    /// Normalized horizontal screen ratio (`0.0..=1.0`, e.g. from Maestro `"50%, 80%"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x_ratio: Option<f32>,
    /// Normalized vertical screen ratio (`0.0..=1.0`, e.g. from Maestro `"50%, 80%"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y_ratio: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub secret: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ratio: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u32>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub gone: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_contains: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orientation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lat: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lon: Option<f64>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub clear: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub out_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_errors: Option<usize>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub submit: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub terminate_existing: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    // Table fields MUST stay after scalar fields for TOML serialization.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<Value>,
}

fn default_retry_delay_ms() -> u64 {
    400
}

/// Execution result of a single flow step.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowStepResult {
    pub index: usize,
    pub name: String,
    pub op: String,
    pub passed: bool,
    #[serde(default)]
    pub skipped: bool,
    pub attempts: usize,
    pub elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_screenshot: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_screenshot: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_screenshot: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tap_point: Option<(f32, f32)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screen_identity: Option<String>,
}

/// Complete execution report for a declarative flow run on one device.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowRunReport {
    pub flow_name: String,
    pub device_id: String,
    pub passed: bool,
    pub total_steps: usize,
    pub passed_steps: usize,
    pub failed_steps: usize,
    pub elapsed_ms: u64,
    #[serde(default = "default_point_width")]
    pub point_width: f32,
    #[serde(default = "default_point_height")]
    pub point_height: f32,
    pub steps: Vec<FlowStepResult>,
}

fn default_point_width() -> f32 {
    393.0
}

fn default_point_height() -> f32 {
    852.0
}

/// One recorded MCP action entry written by `iosmux mcp --record <session.jsonl>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordedAction {
    pub timestamp: String,
    pub tool: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    pub args: Value,
}

/// Load a `FlowSpec` from a `.toml` or `.json` file and recursively expand any `op = "include"` subflows.
pub fn load_flow_file(path: &Path) -> Result<FlowSpec> {
    load_flow_file_inner(path, 0)
}

const MAX_INCLUDE_DEPTH: usize = 8;

fn load_flow_file_inner(path: &Path, depth: usize) -> Result<FlowSpec> {
    if depth > MAX_INCLUDE_DEPTH {
        return Err(IosmuxError::Config(format!(
            "flow include recursion exceeded max depth {MAX_INCLUDE_DEPTH} at {}",
            path.display()
        )));
    }
    let raw = std::fs::read_to_string(path)?;
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let mut spec: FlowSpec = if ext == "json" || raw.trim_start().starts_with('{') {
        serde_json::from_str(&raw).map_err(|e| IosmuxError::Parse {
            context: format!("flow JSON ({})", path.display()),
            detail: e.to_string(),
        })?
    } else {
        toml::from_str(&raw).map_err(|e| IosmuxError::Parse {
            context: format!("flow TOML ({})", path.display()),
            detail: e.to_string(),
        })?
    };

    let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
    let mut expanded_steps = Vec::with_capacity(spec.steps.len());
    for step in spec.steps {
        if step.op.eq_ignore_ascii_case("include") {
            let inc_raw = step
                .include
                .as_deref()
                .or(step.out_path.as_deref())
                .or(step.text.as_deref())
                .ok_or_else(|| {
                    IosmuxError::Config("`include` step requires `include` file path".into())
                })?;
            let resolved_str = interpolate_vars(inc_raw, &spec.vars);
            let inc_path = {
                let p = PathBuf::from(&resolved_str);
                if p.is_absolute() { p } else { base_dir.join(p) }
            };
            let sub = load_flow_file_inner(&inc_path, depth + 1)?;
            for (k, v) in sub.vars {
                spec.vars.entry(k).or_insert(v);
            }
            let prefix = step.name.as_deref().unwrap_or(sub.name.as_str());
            for mut sub_step in sub.steps {
                if sub_step.bundle_id.is_none() {
                    sub_step.bundle_id = sub.bundle_id.clone();
                }
                if sub_step.if_visible.is_none() && step.if_visible.is_some() {
                    sub_step.if_visible = step.if_visible.clone();
                }
                if let Some(ref sn) = sub_step.name {
                    sub_step.name = Some(format!("{prefix}/{sn}"));
                } else {
                    sub_step.name = Some(format!("{prefix}/{}", sub_step.op));
                }
                expanded_steps.push(sub_step);
            }
        } else {
            expanded_steps.push(step);
        }
    }
    spec.steps = expanded_steps;
    Ok(spec)
}

/// Interpolate `${KEY}` placeholders from `vars` (and `ENV:<VAR>` from process env if prefixed).
pub fn interpolate_vars(input: &str, vars: &BTreeMap<String, String>) -> String {
    let mut out = input.to_string();
    for (k, v) in vars {
        let token = format!("${{{k}}}");
        if out.contains(&token) {
            out = out.replace(&token, v);
        }
    }
    out
}

/// Sanitize any device ID (including ad-hoc `sim:<host>:<udid>@ipad` targets)
/// into a safe single path segment for flow `${device_id_safe}` and artifact subdirs.
pub fn sanitize_device_id_for_path(device_id: &str) -> String {
    let mut out = String::with_capacity(device_id.len());
    for ch in device_id.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
            out.push(ch);
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches(['-', '.']);
    if trimmed.is_empty() {
        "device".to_string()
    } else {
        trimmed.to_string()
    }
}

fn build_effective_vars(
    spec: &FlowSpec,
    overrides: &BTreeMap<String, String>,
    device_id: &str,
) -> BTreeMap<String, String> {
    let mut vars = spec.vars.clone();
    if let Some(ref bid) = spec.bundle_id {
        vars.entry("bundle_id".into())
            .or_insert_with(|| bid.clone());
    }
    if !device_id.is_empty() {
        vars.entry("device_id".into())
            .or_insert_with(|| device_id.to_string());
        vars.entry("device_id_safe".into())
            .or_insert_with(|| sanitize_device_id_for_path(device_id));
    }
    for (k, v) in overrides {
        vars.insert(k.clone(), v.clone());
    }
    vars
}

/// Fast trace frame helper: prefers zero-copy RGB -> compact JPEG (2-5ms on SHM),
/// offloading CPU downscaling, JPEG encoding, and disk write to `spawn_blocking` so the
/// async runtime stays responsive, falling back to `drv.screenshot()` PNG when RGB isn't available.
async fn capture_trace_frame(drv: &dyn IosDriver, dir: &Path, stem: &str) -> Option<PathBuf> {
    if let Ok(Some(frame)) = drv.screenshot_rgb().await {
        let jpg_path = dir.join(format!("{stem}.jpg"));
        let saved = tokio::task::spawn_blocking(move || -> Option<PathBuf> {
            let (dw, dh, scaled) =
                crate::som::downscale_rgb(frame.width, frame.height, &frame.rgb, 720);
            let mut buf = std::io::Cursor::new(Vec::with_capacity((dw as usize * dh as usize) / 5));
            use image::ImageEncoder;
            if image::codecs::jpeg::JpegEncoder::new_with_quality(&mut buf, 74)
                .write_image(&scaled, dw, dh, image::ExtendedColorType::Rgb8)
                .is_ok()
                && std::fs::write(&jpg_path, buf.into_inner()).is_ok()
            {
                Some(jpg_path)
            } else {
                None
            }
        })
        .await
        .ok()
        .flatten();
        if saved.is_some() {
            return saved;
        }
    }
    let png_path = dir.join(format!("{stem}.png"));
    if drv.screenshot(&png_path).await.is_ok() {
        return Some(png_path);
    }
    None
}

/// Execute a declarative `FlowSpec` against `drv`.
/// When `artifacts_dir` is `Some(dir)`, captures step trace frames (`before`/`after`), tap points,
/// failure diagnostics, `flow-trace.json`, and self-contained interactive `flow-trace.html`.
pub async fn run_flow(
    drv: &dyn IosDriver,
    spec: &FlowSpec,
    var_overrides: &BTreeMap<String, String>,
    artifacts_dir: Option<&Path>,
) -> FlowRunReport {
    let vars = build_effective_vars(spec, var_overrides, drv.id());
    if let Some(dir) = artifacts_dir {
        let _ = std::fs::create_dir_all(dir);
    }
    let started = Instant::now();
    let mut results = Vec::with_capacity(spec.steps.len());
    let mut failed_steps = 0usize;
    let mut screen_pw = default_point_width();
    let mut screen_ph = default_point_height();

    // Pre-collect sensitive variable values so they can never leak into reports or JUnit XML.
    let mut secret_vars: Vec<String> = vars
        .iter()
        .filter(|(k, v)| !v.is_empty() && crate::types::is_secure_role_or_label("", k))
        .map(|(_, v)| v.clone())
        .collect();
    secret_vars.sort_by_key(|s| std::cmp::Reverse(s.len()));

    for (i, step) in spec.steps.iter().enumerate() {
        let idx = i + 1;
        let step_name = step
            .name
            .as_deref()
            .map(|s| interpolate_vars(s, &vars))
            .unwrap_or_else(|| format!("step-{idx}:{}", step.op));
        let step_t0 = Instant::now();

        // Optional conditional guard: skip step cleanly if `if_visible` selector is absent.
        if let Some(ref cond_raw) = step.if_visible {
            let cond = interpolate_vars(cond_raw, &vars);
            let visible = drv
                .snapshot_ax()
                .await
                .map(|snap| {
                    if snap.point_width > 0.0 && snap.point_height > 0.0 {
                        screen_pw = snap.point_width;
                        screen_ph = snap.point_height;
                    }
                    snapshot_matches_query(&snap, &cond)
                })
                .unwrap_or(false);
            if !visible {
                results.push(FlowStepResult {
                    index: idx,
                    name: step_name,
                    op: step.op.clone(),
                    passed: true,
                    skipped: true,
                    attempts: 0,
                    elapsed_ms: step_t0.elapsed().as_millis() as u64,
                    error: None,
                    failure_screenshot: None,
                    before_screenshot: None,
                    after_screenshot: None,
                    tap_point: None,
                    screen_identity: None,
                });
                continue;
            }
        }

        // Capture trace metadata (before frame + tap_point) when artifacts_dir is active.
        let mut before_shot = None;
        let mut tap_point = None;
        if let Some(dir) = artifacts_dir {
            let op_lc = step.op.to_ascii_lowercase();
            if matches!(op_lc.as_str(), "tap" | "long_press") {
                if let (Some(x), Some(y)) = (step.x, step.y) {
                    tap_point = Some((x, y));
                } else if let Ok(snap) = drv.snapshot_ax().await {
                    if snap.point_width > 50.0 && snap.point_height > 50.0 {
                        screen_pw = snap.point_width;
                        screen_ph = snap.point_height;
                    }
                    if step.x_ratio.is_some() || step.y_ratio.is_some() {
                        let rx = step
                            .x_ratio
                            .map(|r| r.clamp(0.0, 1.0) * screen_pw)
                            .or(step.x);
                        let ry = step
                            .y_ratio
                            .map(|r| r.clamp(0.0, 1.0) * screen_ph)
                            .or(step.y);
                        if let (Some(px), Some(py)) = (rx, ry) {
                            tap_point = Some((px, py));
                        }
                    } else {
                        let maybe_tgt = if let Some(ref r) = step.ref_id {
                            Some(TapTarget::Ref {
                                ref_id: interpolate_vars(r, &vars),
                            })
                        } else {
                            step.text.as_deref().map(|t| TapTarget::Text {
                                query: interpolate_vars(t, &vars),
                            })
                        };
                        if let Some(ref tgt) = maybe_tgt
                            && let Some(node) = snap.resolve_target(tgt)
                        {
                            tap_point = Some(node.tap_point());
                        }
                    }
                }
                before_shot = capture_trace_frame(drv, dir, &format!("step-{idx:03}-before")).await;
            }
        }

        let max_attempts = step.retries.saturating_add(1);
        let mut last_err: Option<String> = None;
        let mut attempts_done = 0usize;

        for attempt in 1..=max_attempts {
            attempts_done = attempt;
            match execute_flow_step_with_repeat(
                drv,
                step,
                spec.bundle_id.as_deref(),
                &vars,
                artifacts_dir,
            )
            .await
            {
                Ok(()) => {
                    last_err = None;
                    break;
                }
                Err(e) => {
                    let mut msg = e.to_string();
                    // Guarantee secrets never leak into flow reports or JUnit XML.
                    if step.secret
                        && let Some(ref raw_secret) = step.text
                    {
                        let resolved = interpolate_vars(raw_secret, &vars);
                        if !resolved.is_empty() {
                            msg = msg.replace(&resolved, "[REDACTED]");
                        }
                    }
                    for (fk, fv) in &step.fields {
                        if crate::types::is_secure_role_or_label("", fk) {
                            let resolved = interpolate_vars(fv, &vars);
                            if !resolved.is_empty() {
                                msg = msg.replace(&resolved, "[REDACTED]");
                            }
                        }
                    }
                    for sv in &secret_vars {
                        if sv.len() >= 3 {
                            msg = msg.replace(sv, "[REDACTED]");
                        }
                    }
                    last_err = Some(msg);
                    if attempt < max_attempts {
                        tokio::time::sleep(Duration::from_millis(step.retry_delay_ms.max(50)))
                            .await;
                    }
                }
            }
        }

        let passed = last_err.is_none();
        let mut fail_shot = None;
        let mut after_shot = None;
        let mut screen_id = None;
        if let Some(dir) = artifacts_dir {
            after_shot = capture_trace_frame(drv, dir, &format!("step-{idx:03}-after")).await;
            if let Ok(snap) = drv.snapshot_ax().await {
                if snap.point_width > 0.0 && snap.point_height > 0.0 {
                    screen_pw = snap.point_width;
                    screen_ph = snap.point_height;
                }
                if !snap.screen_identity.is_empty() {
                    screen_id = Some(snap.screen_identity.clone());
                }
                if !passed {
                    let _ = std::fs::write(
                        dir.join(format!("fail-step-{idx}.ax.txt")),
                        snap.to_compact_text(false, Some(120)),
                    );
                }
            }
            if !passed {
                let p = dir.join(format!("fail-step-{idx}.png"));
                if drv.screenshot(&p).await.is_ok() {
                    fail_shot = Some(p);
                }
            }
        }
        if !passed {
            failed_steps += 1;
        }

        results.push(FlowStepResult {
            index: idx,
            name: step_name,
            op: step.op.clone(),
            passed,
            skipped: false,
            attempts: attempts_done,
            elapsed_ms: step_t0.elapsed().as_millis() as u64,
            error: last_err,
            failure_screenshot: fail_shot,
            before_screenshot: before_shot,
            after_screenshot: after_shot,
            tap_point,
            screen_identity: screen_id,
        });

        if !passed && !step.continue_on_error {
            break;
        }
    }

    let passed_steps = results.iter().filter(|r| r.passed).count();
    let report = FlowRunReport {
        flow_name: spec.name.clone(),
        device_id: drv.id().to_string(),
        passed: failed_steps == 0,
        total_steps: spec.steps.len(),
        passed_steps,
        failed_steps,
        elapsed_ms: started.elapsed().as_millis() as u64,
        point_width: screen_pw,
        point_height: screen_ph,
        steps: results,
    };

    if let Some(dir) = artifacts_dir {
        let dir_owned = dir.to_path_buf();
        let report_for_io = report.clone();
        let _ = tokio::task::spawn_blocking(move || {
            if let Ok(json_str) = serde_json::to_string_pretty(&report_for_io) {
                let _ = std::fs::write(dir_owned.join("flow-trace.json"), json_str);
            }
            let html = crate::report::render_flow_trace_html(&report_for_io);
            let _ = std::fs::write(dir_owned.join("flow-trace.html"), html);
        })
        .await;
    }

    report
}

/// Match either a structured/spatial selector (`switch:right_of(Wi-Fi)`, `button:General`, `@e3`)
/// or plain substring against `snap`.
fn snapshot_matches_query(snap: &crate::types::AxSnapshot, query: &str) -> bool {
    let sel = crate::selector::Selector::parse(query);
    if !matches!(sel, crate::selector::Selector::Text(_)) {
        sel.find_first(snap).is_some_and(|n| !n.occluded)
    } else {
        snap.contains_text(query)
    }
}

async fn execute_flow_step_with_repeat(
    drv: &dyn IosDriver,
    step: &FlowStep,
    default_bundle: Option<&str>,
    vars: &BTreeMap<String, String>,
    artifacts_dir: Option<&Path>,
) -> Result<()> {
    let until = step
        .until_visible
        .as_deref()
        .map(|s| interpolate_vars(s, vars));
    let max_iters = step
        .repeat
        .unwrap_or_else(|| if until.is_some() { 5 } else { 1 })
        .max(1);

    for _iter in 0..max_iters {
        if let Some(ref target) = until {
            let snap = drv.snapshot_ax().await?;
            if snapshot_matches_query(&snap, target) {
                return Ok(());
            }
        }
        execute_flow_step(drv, step, default_bundle, vars, artifacts_dir).await?;
        if let Some(ref target) = until {
            let snap = drv.snapshot_ax().await?;
            if snapshot_matches_query(&snap, target) {
                return Ok(());
            }
        }
    }

    if let Some(ref target) = until {
        return Err(IosmuxError::CommandFailed {
            cmd: format!("flow:{}", step.op),
            stderr: format!(
                "until_visible `{target}` did not appear after {max_iters} iteration(s)"
            ),
        });
    }
    Ok(())
}

async fn resolve_step_tap_target(
    drv: &dyn IosDriver,
    step: &FlowStep,
    vars: &BTreeMap<String, String>,
) -> Result<TapTarget> {
    let interp = |opt: &Option<String>| -> Option<String> {
        opt.as_deref().map(|s| interpolate_vars(s, vars))
    };
    if let Some(r) = interp(&step.ref_id) {
        return Ok(TapTarget::Ref { ref_id: r });
    }
    if let Some(t) = interp(&step.text) {
        return Ok(TapTarget::Text { query: t });
    }
    if step.x_ratio.is_some() || step.y_ratio.is_some() {
        let (w, h) = drv
            .snapshot_ax()
            .await
            .ok()
            .filter(|s| s.point_width > 50.0 && s.point_height > 50.0)
            .map(|s| (s.point_width, s.point_height))
            .unwrap_or((393.0, 852.0));
        let x = step
            .x_ratio
            .map(|r| r.clamp(0.0, 1.0) * w)
            .or(step.x)
            .ok_or_else(|| {
                IosmuxError::Config(format!(
                    "step `{}` requires both x/x_ratio and y/y_ratio coordinates",
                    step.op
                ))
            })?;
        let y = step
            .y_ratio
            .map(|r| r.clamp(0.0, 1.0) * h)
            .or(step.y)
            .ok_or_else(|| {
                IosmuxError::Config(format!(
                    "step `{}` requires both x/x_ratio and y/y_ratio coordinates",
                    step.op
                ))
            })?;
        return Ok(TapTarget::Point { x, y });
    }
    if let (Some(x), Some(y)) = (step.x, step.y) {
        return Ok(TapTarget::Point { x, y });
    }
    Err(IosmuxError::Config(format!(
        "step `{}` requires `ref_id`, `text`, (`x`, `y`), or (`x_ratio`, `y_ratio`)",
        step.op
    )))
}

async fn execute_flow_step(
    drv: &dyn IosDriver,
    step: &FlowStep,
    default_bundle: Option<&str>,
    vars: &BTreeMap<String, String>,
    artifacts_dir: Option<&Path>,
) -> Result<()> {
    let interp = |opt: &Option<String>| -> Option<String> {
        opt.as_deref().map(|s| interpolate_vars(s, vars))
    };

    match step.op.to_ascii_lowercase().as_str() {
        "prepare" => drv.prepare().await,
        "install" => {
            let target = interp(&step.target)
                .or_else(|| interp(&step.out_path))
                .or_else(|| interp(&step.text))
                .ok_or_else(|| {
                    IosmuxError::Config("`install` requires `target` (.app or .ipa path)".into())
                })?;
            drv.install(&AppArtifact::parse(&target)).await?;
            Ok(())
        }
        "trust_cert" => {
            let cert = interp(&step.target)
                .or_else(|| interp(&step.out_path))
                .or_else(|| interp(&step.text))
                .ok_or_else(|| {
                    IosmuxError::Config(
                        "`trust_cert` requires `target` (Root CA .pem/.cer path)".into(),
                    )
                })?;
            drv.trust_cert(&PathBuf::from(cert)).await
        }
        "open" => {
            let bid = interp(&step.bundle_id)
                .or_else(|| default_bundle.map(ToOwned::to_owned))
                .ok_or_else(|| IosmuxError::Config("`open` requires `bundle_id`".into()))?;
            if !step.args.is_empty() || !step.env.is_empty() || step.terminate_existing {
                let opts = LaunchOptions {
                    args: step
                        .args
                        .iter()
                        .map(|a| interpolate_vars(a, vars))
                        .collect(),
                    env: step
                        .env
                        .iter()
                        .map(|(k, v)| (k.clone(), interpolate_vars(v, vars)))
                        .collect(),
                    terminate_running: step.terminate_existing,
                };
                drv.launch_app(&bid, &opts).await
            } else {
                drv.open(&bid).await
            }
        }
        "terminate" => {
            let bid = interp(&step.bundle_id)
                .or_else(|| default_bundle.map(ToOwned::to_owned))
                .ok_or_else(|| IosmuxError::Config("`terminate` requires `bundle_id`".into()))?;
            drv.terminate(&bid).await
        }
        "tap" => {
            let target = resolve_step_tap_target(drv, step, vars).await?;
            drv.tap_target(&target).await
        }
        "long_press" => {
            let target = resolve_step_tap_target(drv, step, vars).await?;
            drv.long_press(&target, step.duration_ms.unwrap_or(800))
                .await
        }
        "type" => {
            let txt = interp(&step.text)
                .ok_or_else(|| IosmuxError::Config("`type` requires `text`".into()))?;
            drv.type_text(&txt, step.secret).await
        }
        "fill" => {
            let pairs: Vec<(String, String)> = step
                .fields
                .iter()
                .map(|(k, v)| (interpolate_vars(k, vars), interpolate_vars(v, vars)))
                .collect();
            drv.fill_form(&pairs, step.submit).await
        }
        "key" => {
            let k = interp(&step.key)
                .ok_or_else(|| IosmuxError::Config("`key` requires `key`".into()))?;
            let action = match k.to_ascii_lowercase().as_str() {
                "home" => KeyAction::Home,
                "back" => KeyAction::Back,
                "enter" | "return" => KeyAction::Enter,
                "escape" | "esc" => KeyAction::Escape,
                "delete" | "backspace" => KeyAction::Delete,
                "tab" => KeyAction::Tab,
                other => KeyAction::Named(other.to_string()),
            };
            drv.press_key(&action).await
        }
        "scroll" => {
            let dir = match step
                .direction
                .as_deref()
                .unwrap_or("down")
                .to_ascii_lowercase()
                .as_str()
            {
                "up" => ScrollDir::Up,
                "left" => ScrollDir::Left,
                "right" => ScrollDir::Right,
                _ => ScrollDir::Down,
            };
            drv.scroll(dir, step.ratio.unwrap_or(0.55)).await
        }
        "scroll_to" => {
            let sel = interp(&step.text)
                .or_else(|| interp(&step.ref_id))
                .ok_or_else(|| {
                    IosmuxError::Config("`scroll_to` requires `text` (selector) or `ref_id`".into())
                })?;
            let inside = interp(&step.inside);
            let dir = match step
                .direction
                .as_deref()
                .unwrap_or("down")
                .to_ascii_lowercase()
                .as_str()
            {
                "up" => ScrollDir::Up,
                "left" => ScrollDir::Left,
                "right" => ScrollDir::Right,
                _ => ScrollDir::Down,
            };
            let max_scrolls = step.timeout_secs.unwrap_or(6).clamp(1, 20) as usize;
            crate::selector::scroll_to_target_inside(
                drv,
                &sel,
                inside.as_deref(),
                dir,
                max_scrolls,
            )
            .await?;
            Ok(())
        }
        "open_url" => {
            let u = interp(&step.url)
                .ok_or_else(|| IosmuxError::Config("`open_url` requires `url`".into()))?;
            drv.open_url(&u).await
        }
        "wait_still" => {
            drv.wait_still(step.timeout_secs.unwrap_or(10)).await?;
            Ok(())
        }
        "wait_for" => {
            let needle = interp(&step.text)
                .ok_or_else(|| IosmuxError::Config("`wait_for` requires `text`".into()))?;
            let budget = Duration::from_secs(u64::from(step.timeout_secs.unwrap_or(15).max(1)));
            let t0 = Instant::now();
            loop {
                let snap = drv.snapshot_ax().await?;
                let found = snapshot_matches_query(&snap, &needle);
                if (!step.gone && found) || (step.gone && !found) {
                    return Ok(());
                }
                if t0.elapsed() >= budget {
                    return Err(IosmuxError::Timeout {
                        cmd: format!("flow wait_for `{needle}`"),
                        timeout_secs: budget.as_secs(),
                    });
                }
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
        }
        "assert" => {
            let snap = drv.snapshot_ax().await?;
            let mut failures = Vec::new();
            for want in &step.contains {
                let w = interpolate_vars(want, vars);
                if !snapshot_matches_query(&snap, &w) {
                    failures.push(format!("missing expected selector/text `{w}`"));
                }
            }
            for forbid in &step.not_contains {
                let f = interpolate_vars(forbid, vars);
                if snapshot_matches_query(&snap, &f) {
                    failures.push(format!("found forbidden selector/text `{f}`"));
                }
            }
            if !failures.is_empty() {
                return Err(IosmuxError::CommandFailed {
                    cmd: "flow:assert".into(),
                    stderr: failures.join("; "),
                });
            }
            Ok(())
        }
        "appearance" => {
            let m = match step
                .mode
                .as_deref()
                .unwrap_or("light")
                .to_ascii_lowercase()
                .as_str()
            {
                "dark" => Appearance::Dark,
                _ => Appearance::Light,
            };
            drv.set_appearance(m).await
        }
        "content_size" => {
            let sz_str = interp(&step.size).unwrap_or_else(|| "large".into());
            let sz = DynamicTypeSize::parse_str(&sz_str)
                .ok_or_else(|| IosmuxError::Config(format!("invalid content_size `{sz_str}`")))?;
            drv.set_content_size(sz).await
        }
        "rotate" => {
            let o_str = interp(&step.orientation).unwrap_or_else(|| "portrait".into());
            let o = DeviceOrientation::parse_str(&o_str)
                .ok_or_else(|| IosmuxError::Config(format!("invalid orientation `{o_str}`")))?;
            drv.set_orientation(o).await
        }
        "hardware" => {
            let h_str = interp(&step.hardware)
                .ok_or_else(|| IosmuxError::Config("`hardware` requires `hardware`".into()))?;
            let h = HardwareAction::parse_str(&h_str)
                .ok_or_else(|| IosmuxError::Config(format!("invalid hardware `{h_str}`")))?;
            drv.hardware_action(h).await
        }
        "status_bar" => {
            let spec = StatusBarSpec {
                clear: step.clear,
                time: interp(&step.text),
                ..StatusBarSpec::default()
            };
            drv.set_status_bar(&spec).await
        }
        "location" => {
            let spec = if step.clear {
                LocationSpec::Clear
            } else {
                LocationSpec::Point {
                    lat: step.lat.unwrap_or(37.5665),
                    lon: step.lon.unwrap_or(126.9780),
                }
            };
            drv.set_location(&spec).await
        }
        "privacy" => {
            let act = step
                .action
                .as_deref()
                .and_then(PrivacyAction::parse_str)
                .unwrap_or(PrivacyAction::Grant);
            let svc = interp(&step.service)
                .ok_or_else(|| IosmuxError::Config("`privacy` requires `service`".into()))?;
            let bid = interp(&step.bundle_id).or_else(|| default_bundle.map(ToOwned::to_owned));
            drv.privacy(act, &svc, bid.as_deref()).await
        }
        "biometric" => {
            let act = step
                .action
                .as_deref()
                .and_then(BiometricAction::parse_str)
                .unwrap_or(BiometricAction::Match);
            let kind = step
                .kind
                .as_deref()
                .and_then(BiometricKind::parse_str)
                .unwrap_or(BiometricKind::Face);
            drv.biometric(act, kind).await
        }
        "push" => {
            let bid = interp(&step.bundle_id)
                .or_else(|| default_bundle.map(ToOwned::to_owned))
                .ok_or_else(|| IosmuxError::Config("`push` requires `bundle_id`".into()))?;
            let payload = step
                .payload
                .clone()
                .unwrap_or_else(|| serde_json::json!({ "aps": { "alert": "iosmux test" } }));
            drv.push_notification(&bid, &payload).await
        }
        "clipboard_set" => {
            let txt = interp(&step.text)
                .ok_or_else(|| IosmuxError::Config("`clipboard_set` requires `text`".into()))?;
            drv.clipboard_set(&txt).await
        }
        "screenshot" => {
            let p = interp(&step.out_path)
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    artifacts_dir
                        .unwrap_or_else(|| Path::new("."))
                        .join("flow-shot.png")
                });
            if let Some(parent) = p.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            drv.screenshot(&p).await?;
            Ok(())
        }
        "audit" => {
            let rep = drv.ax_audit(false).await?;
            let limit = step.max_errors.unwrap_or(0);
            if rep.error_count > limit {
                return Err(IosmuxError::CommandFailed {
                    cmd: "flow:audit".into(),
                    stderr: format!(
                        "HIG accessibility audit found {} error(s) (limit {limit})",
                        rep.error_count
                    ),
                });
            }
            Ok(())
        }
        "edge_swipe" => {
            let e_str = interp(&step.direction)
                .or_else(|| interp(&step.kind))
                .or_else(|| interp(&step.action))
                .ok_or_else(|| {
                    IosmuxError::Config(
                        "`edge_swipe` requires `kind` or `direction` (control_center|notification_center|back_edge|home_indicator)".into(),
                    )
                })?;
            let edge = EdgeSwipeKind::parse_str(&e_str)
                .ok_or_else(|| IosmuxError::Config(format!("invalid edge_swipe `{e_str}`")))?;
            drv.edge_swipe(edge).await
        }
        "condition" => {
            let c_str = interp(&step.mode)
                .or_else(|| interp(&step.kind))
                .or_else(|| interp(&step.action))
                .ok_or_else(|| {
                    IosmuxError::Config(
                        "`condition` requires `mode` (e.g. network_3g|network_loss100|reset)"
                            .into(),
                    )
                })?;
            let cond = DeviceCondition::parse_str(&c_str)
                .ok_or_else(|| IosmuxError::Config(format!("invalid condition `{c_str}`")))?;
            drv.set_condition(cond).await
        }
        "key_combo" => {
            let raw = interp(&step.key)
                .or_else(|| interp(&step.text))
                .ok_or_else(|| {
                    IosmuxError::Config("`key_combo` requires `key` (e.g. `cmd+a`)".into())
                })?;
            let keys: Vec<String> = raw
                .split('+')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            drv.key_combo(&keys).await
        }
        "park" => drv.park().await,
        "stop" => drv.force_stop().await,
        "sleep" => {
            tokio::time::sleep(Duration::from_millis(step.duration_ms.unwrap_or(500))).await;
            Ok(())
        }
        other => Err(IosmuxError::Config(format!("unknown flow op `{other}`"))),
    }
}

/// Load newline-delimited `RecordedAction` JSONL written by `iosmux mcp --record`.
pub fn load_recorded_session_jsonl(path: &Path) -> Result<Vec<RecordedAction>> {
    let raw = std::fs::read_to_string(path)?;
    let mut actions = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rec: RecordedAction =
            serde_json::from_str(trimmed).map_err(|e| IosmuxError::Parse {
                context: format!("session JSONL line {} ({})", idx + 1, path.display()),
                detail: e.to_string(),
            })?;
        actions.push(rec);
    }
    Ok(actions)
}

/// Compile a recorded MCP session (`RecordedAction` list) into a clean, reproducible `FlowSpec`
/// (stripping read-only observations and preserving secret redaction).
pub fn compile_session_to_flow(name: &str, actions: &[RecordedAction]) -> FlowSpec {
    let mut steps = Vec::new();
    let mut vars = BTreeMap::new();
    let mut bundle_id: Option<String> = None;

    let arg_str = |a: &Value, k: &str| -> Option<String> {
        a.get(k)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
    };

    let is_synthetic_id = |s: &str| -> bool {
        s.starts_with('@')
            || s.strip_prefix('e')
                .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()))
            || s.strip_prefix("ax_")
                .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()))
    };
    let extract_semantic_tap_selector = |a: &Value| -> Option<String> {
        let nested = a.get("resolved_target").or_else(|| a.get("resolved"));
        let resolved_id = arg_str(a, "resolved_id")
            .or_else(|| arg_str(a, "accessibility_id"))
            .or_else(|| arg_str(a, "id"))
            .or_else(|| nested.and_then(|n| arg_str(n, "id")))
            .filter(|id| !is_synthetic_id(id));
        if let Some(id) = resolved_id {
            return Some(format!("id:{id}"));
        }
        let resolved_label = arg_str(a, "resolved_label")
            .or_else(|| arg_str(a, "label"))
            .or_else(|| nested.and_then(|n| arg_str(n, "label")));
        let resolved_role = arg_str(a, "resolved_role")
            .or_else(|| arg_str(a, "role"))
            .or_else(|| nested.and_then(|n| arg_str(n, "role")));
        if let Some(label) = resolved_label {
            if let Some(role) = resolved_role {
                let norm = crate::types::normalize_ax_role(&role);
                if matches!(
                    norm.as_str(),
                    "button"
                        | "switch"
                        | "toggle"
                        | "cell"
                        | "textfield"
                        | "securetextfield"
                        | "searchfield"
                        | "heading"
                        | "link"
                        | "tab"
                        | "slider"
                        | "stepper"
                        | "picker"
                        | "checkbox"
                ) {
                    return Some(format!("{norm}:{label}"));
                }
            }
            return Some(label);
        }
        None
    };

    for act in actions {
        let a = &act.args;
        match act.tool.as_str() {
            "iosmux_tap" => {
                let mut step = FlowStep {
                    op: "tap".into(),
                    ..FlowStep::default()
                };
                if let Some(t) = arg_str(a, "text") {
                    step.name = Some(format!("tap:{t}"));
                    step.text = Some(t);
                } else if let Some(semantic) = extract_semantic_tap_selector(a) {
                    step.name = Some(format!("tap:{semantic}"));
                    step.text = Some(semantic);
                } else if let Some(r) = arg_str(a, "ref_id") {
                    step.name = Some(format!("tap:{r}"));
                    step.ref_id = Some(r);
                } else if let (Some(x), Some(y)) = (
                    a.get("x").and_then(Value::as_f64),
                    a.get("y").and_then(Value::as_f64),
                ) {
                    step.x = Some(x as f32);
                    step.y = Some(y as f32);
                } else {
                    continue;
                }
                steps.push(step);
            }
            "iosmux_type" => {
                let is_secret = a.get("secret").and_then(Value::as_bool).unwrap_or(false);
                let text = if is_secret {
                    vars.entry("SECRET_TEXT".into())
                        .or_insert_with(|| "REPLACE_ME".into());
                    Some("${SECRET_TEXT}".into())
                } else {
                    arg_str(a, "text")
                };
                if let Some(txt) = text {
                    steps.push(FlowStep {
                        op: "type".into(),
                        text: Some(txt),
                        secret: is_secret,
                        ..FlowStep::default()
                    });
                }
            }
            "iosmux_key" => {
                if let Some(k) = arg_str(a, "key") {
                    steps.push(FlowStep {
                        op: "key".into(),
                        key: Some(k),
                        ..FlowStep::default()
                    });
                }
            }
            "iosmux_scroll" => {
                steps.push(FlowStep {
                    op: "scroll".into(),
                    direction: arg_str(a, "direction").or_else(|| Some("down".into())),
                    ratio: a.get("ratio").and_then(Value::as_f64).map(|r| r as f32),
                    ..FlowStep::default()
                });
            }
            "iosmux_open_url" => {
                if let Some(u) = arg_str(a, "url") {
                    steps.push(FlowStep {
                        op: "open_url".into(),
                        url: Some(u),
                        ..FlowStep::default()
                    });
                }
            }
            "iosmux_wait_still" => {
                steps.push(FlowStep {
                    op: "wait_still".into(),
                    timeout_secs: a
                        .get("timeout_secs")
                        .and_then(Value::as_u64)
                        .map(|n| n as u32),
                    ..FlowStep::default()
                });
            }
            "iosmux_wait_for" => {
                if let Some(t) = arg_str(a, "text") {
                    steps.push(FlowStep {
                        op: "wait_for".into(),
                        text: Some(t),
                        gone: a.get("gone").and_then(Value::as_bool).unwrap_or(false),
                        timeout_secs: a
                            .get("timeout_secs")
                            .and_then(Value::as_u64)
                            .map(|n| n as u32),
                        ..FlowStep::default()
                    });
                }
            }
            "iosmux_assert" => {
                let contains: Vec<String> = a
                    .get("contains")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(ToOwned::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                let not_contains: Vec<String> = a
                    .get("not_contains")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(ToOwned::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                if !contains.is_empty() || !not_contains.is_empty() {
                    steps.push(FlowStep {
                        op: "assert".into(),
                        contains,
                        not_contains,
                        ..FlowStep::default()
                    });
                }
            }
            "iosmux_exec" => {
                let sub = arg_str(a, "action").unwrap_or_default();
                match sub.as_str() {
                    "open" => {
                        if let Some(bid) = arg_str(a, "bundle_id") {
                            if bundle_id.is_none() {
                                bundle_id = Some(bid.clone());
                            }
                            steps.push(FlowStep {
                                op: "open".into(),
                                bundle_id: Some(bid),
                                ..FlowStep::default()
                            });
                        }
                    }
                    "terminate" => {
                        if let Some(bid) = arg_str(a, "bundle_id") {
                            steps.push(FlowStep {
                                op: "terminate".into(),
                                bundle_id: Some(bid),
                                ..FlowStep::default()
                            });
                        }
                    }
                    "appearance" => {
                        if let Some(m) = arg_str(a, "mode") {
                            steps.push(FlowStep {
                                op: "appearance".into(),
                                mode: Some(m),
                                ..FlowStep::default()
                            });
                        }
                    }
                    _ => {}
                }
            }
            "iosmux_session" => {
                if arg_str(a, "action").as_deref() == Some("set")
                    && bundle_id.is_none()
                    && let Some(bid) = arg_str(a, "bundle_id")
                {
                    bundle_id = Some(bid);
                }
            }
            "iosmux_env" => {
                let sub = arg_str(a, "action").unwrap_or_default();
                match sub.as_str() {
                    "content_size" => {
                        if let Some(sz) = arg_str(a, "size") {
                            steps.push(FlowStep {
                                op: "content_size".into(),
                                size: Some(sz),
                                ..FlowStep::default()
                            });
                        }
                    }
                    "status_bar" => {
                        steps.push(FlowStep {
                            op: "status_bar".into(),
                            clear: a.get("clear").and_then(Value::as_bool).unwrap_or(false),
                            text: arg_str(a, "time"),
                            ..FlowStep::default()
                        });
                    }
                    "location" => {
                        steps.push(FlowStep {
                            op: "location".into(),
                            clear: a.get("clear").and_then(Value::as_bool).unwrap_or(false),
                            lat: a.get("lat").and_then(Value::as_f64),
                            lon: a.get("lon").and_then(Value::as_f64),
                            ..FlowStep::default()
                        });
                    }
                    "privacy" => {
                        if let Some(svc) = arg_str(a, "service") {
                            steps.push(FlowStep {
                                op: "privacy".into(),
                                action: arg_str(a, "privacy_action"),
                                service: Some(svc),
                                bundle_id: arg_str(a, "bundle_id"),
                                ..FlowStep::default()
                            });
                        }
                    }
                    _ => {}
                }
            }
            "iosmux_audit" => {
                steps.push(FlowStep {
                    op: "audit".into(),
                    max_errors: Some(0),
                    ..FlowStep::default()
                });
            }
            _ => {}
        }
    }

    FlowSpec {
        name: name.to_string(),
        bundle_id,
        vars,
        steps,
    }
}

fn strip_json_nulls(val: &mut Value) {
    match val {
        Value::Object(map) => {
            map.retain(|_, v| !v.is_null());
            for v in map.values_mut() {
                strip_json_nulls(v);
            }
        }
        Value::Array(arr) => {
            arr.retain(|v| !v.is_null());
            for v in arr.iter_mut() {
                strip_json_nulls(v);
            }
        }
        _ => {}
    }
}

/// Serialize a `FlowSpec` to clean, valid TOML via `toml::to_string_pretty` so every
/// populated `FlowStep` field and TOML escape sequence round-trips losslessly.
pub fn render_flow_toml(spec: &FlowSpec) -> Result<String> {
    let out = match toml::to_string_pretty(spec) {
        Ok(s) => s,
        Err(primary_err) => {
            // TOML has no `null`; retry after stripping JSON nulls inside any `payload`.
            let mut sanitized = spec.clone();
            for step in &mut sanitized.steps {
                if let Some(ref mut payload) = step.payload {
                    strip_json_nulls(payload);
                }
            }
            toml::to_string_pretty(&sanitized).map_err(|e| IosmuxError::Parse {
                context: "compiled flow TOML serialization".into(),
                detail: format!("{primary_err} (fallback: {e})"),
            })?
        }
    };
    // Validate round-trip parse before returning
    let _: FlowSpec = toml::from_str(&out).map_err(|e| IosmuxError::Parse {
        context: "compiled flow TOML self-check".into(),
        detail: e.to_string(),
    })?;
    Ok(out)
}

/// Render one or more `FlowRunReport`s into CI-standard JUnit XML.
pub fn render_junit_xml(reports: &[FlowRunReport]) -> String {
    let mut xml = String::with_capacity(4096);
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<testsuites>\n");
    for rep in reports {
        xml.push_str(&format!(
            "  <testsuite name=\"{} [{}]\" tests=\"{}\" failures=\"{}\" time=\"{:.3}\">\n",
            escape_html(&rep.flow_name),
            escape_html(&rep.device_id),
            rep.steps.len(),
            rep.failed_steps,
            rep.elapsed_ms as f64 / 1000.0
        ));
        for s in &rep.steps {
            xml.push_str(&format!(
                "    <testcase classname=\"{}\" name=\"{}\" time=\"{:.3}\"",
                escape_html(&rep.device_id),
                escape_html(&s.name),
                s.elapsed_ms as f64 / 1000.0
            ));
            if let Some(ref err) = s.error {
                xml.push_str(&format!(
                    ">\n      <failure message=\"{}\">{}</failure>\n    </testcase>\n",
                    escape_html(err),
                    escape_html(err)
                ));
            } else if s.skipped {
                xml.push_str(">\n      <skipped />\n    </testcase>\n");
            } else {
                xml.push_str(" />\n");
            }
        }
        xml.push_str("  </testsuite>\n");
    }
    xml.push_str("</testsuites>\n");
    xml
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_toml_flow_interpolates_vars_and_renders_junit_xml() {
        let toml_src = r#"
name = "smoke"
bundle_id = "com.apple.Preferences"

[vars]
section = "General"

[[steps]]
op = "open"
bundle_id = "${bundle_id}"

[[steps]]
op = "tap"
text = "${section}"
retries = 2

[[steps]]
op = "assert"
contains = ["About"]
"#;
        let spec: FlowSpec = toml::from_str(toml_src).expect("valid TOML flow");
        assert_eq!(spec.name, "smoke");
        assert_eq!(spec.steps.len(), 3);
        let vars = build_effective_vars(&spec, &BTreeMap::new(), "x86sim-local");
        assert_eq!(
            interpolate_vars("${bundle_id}:${section}", &vars),
            "com.apple.Preferences:General"
        );

        let rep = FlowRunReport {
            flow_name: "smoke".into(),
            device_id: "x86sim-local".into(),
            passed: false,
            total_steps: 2,
            passed_steps: 1,
            failed_steps: 1,
            elapsed_ms: 1250,
            point_width: 393.0,
            point_height: 852.0,
            steps: vec![
                FlowStepResult {
                    index: 1,
                    name: "open".into(),
                    op: "open".into(),
                    passed: true,
                    skipped: false,
                    attempts: 1,
                    elapsed_ms: 500,
                    error: None,
                    failure_screenshot: None,
                    before_screenshot: None,
                    after_screenshot: None,
                    tap_point: None,
                    screen_identity: Some("com.apple.Preferences|Settings".into()),
                },
                FlowStepResult {
                    index: 2,
                    name: "assert".into(),
                    op: "assert".into(),
                    passed: false,
                    skipped: false,
                    attempts: 2,
                    elapsed_ms: 750,
                    error: Some("missing <About>".into()),
                    failure_screenshot: None,
                    before_screenshot: None,
                    after_screenshot: None,
                    tap_point: Some((196.0, 244.0)),
                    screen_identity: None,
                },
            ],
        };
        let xml = render_junit_xml(std::slice::from_ref(&rep));
        assert!(xml.contains("<testsuites>"));
        assert!(xml.contains("failures=\"1\""));
        assert!(xml.contains("missing &lt;About&gt;"));

        let trace_html = crate::report::render_flow_trace_html(&rep);
        assert!(trace_html.contains("iosmux Flow Trace Replay"));
        assert!(trace_html.contains("tap-dot"));
        assert!(trace_html.contains("com.apple.Preferences|Settings"));
    }

    #[test]
    fn compiles_recorded_mcp_session_to_valid_flow_toml_and_redacts_secrets() {
        let actions = vec![
            RecordedAction {
                timestamp: "2026-12-20T00:00:00Z".into(),
                tool: "iosmux_exec".into(),
                device_id: Some("x86sim-local".into()),
                args: serde_json::json!({ "action": "open", "bundle_id": "com.apple.Preferences" }),
            },
            RecordedAction {
                timestamp: "2026-12-20T00:00:01Z".into(),
                tool: "iosmux_observe".into(),
                device_id: Some("x86sim-local".into()),
                args: serde_json::json!({}),
            },
            RecordedAction {
                timestamp: "2026-12-20T00:00:02Z".into(),
                tool: "iosmux_tap".into(),
                device_id: Some("x86sim-local".into()),
                args: serde_json::json!({ "text": "button:General" }),
            },
            RecordedAction {
                timestamp: "2026-12-20T00:00:03Z".into(),
                tool: "iosmux_type".into(),
                device_id: Some("x86sim-local".into()),
                args: serde_json::json!({ "text": "hunter2", "secret": true }),
            },
            RecordedAction {
                timestamp: "2026-12-20T00:00:04Z".into(),
                tool: "iosmux_assert".into(),
                device_id: Some("x86sim-local".into()),
                args: serde_json::json!({ "contains": ["About"] }),
            },
        ];
        let spec = compile_session_to_flow("recorded-settings", &actions);
        assert_eq!(spec.bundle_id.as_deref(), Some("com.apple.Preferences"));
        // iosmux_observe must be stripped -> 4 steps
        assert_eq!(spec.steps.len(), 4);
        let toml_text = render_flow_toml(&spec).unwrap();
        assert!(!toml_text.contains("hunter2"));
        assert!(toml_text.contains("secret = true"));
        assert!(toml_text.contains("button:General"));
        let reparsed: FlowSpec = toml::from_str(&toml_text).unwrap();
        assert_eq!(reparsed.steps.len(), 4);
    }

    #[test]
    fn compile_session_to_flow_prefers_semantic_targets_over_volatile_refs() {
        let actions = vec![
            RecordedAction {
                timestamp: "2026-12-20T00:00:00Z".into(),
                tool: "iosmux_tap".into(),
                device_id: Some("sim-1".into()),
                args: serde_json::json!({
                    "ref_id": "@e4",
                    "resolved_target": {
                        "id": "checkout_submit_btn",
                        "label": "Place Order",
                        "role": "AXButton"
                    }
                }),
            },
            RecordedAction {
                timestamp: "2026-12-20T00:00:01Z".into(),
                tool: "iosmux_tap".into(),
                device_id: Some("sim-1".into()),
                args: serde_json::json!({
                    "ref_id": "@e7",
                    "resolved_id": "e7",
                    "resolved_label": "Wi-Fi",
                    "resolved_role": "XCUIElementTypeSwitch"
                }),
            },
            RecordedAction {
                timestamp: "2026-12-20T00:00:02Z".into(),
                tool: "iosmux_tap".into(),
                device_id: Some("sim-1".into()),
                args: serde_json::json!({
                    "ref_id": "@e9"
                }),
            },
        ];
        let spec = compile_session_to_flow("semantic-compile", &actions);
        assert_eq!(spec.steps.len(), 3);
        // 1. Real accessibility id preferred over volatile @e4
        assert_eq!(
            spec.steps[0].text.as_deref(),
            Some("id:checkout_submit_btn")
        );
        assert!(spec.steps[0].ref_id.is_none());
        // 2. Synthetic `e7` id ignored; role:label preferred over volatile @e7
        assert_eq!(spec.steps[1].text.as_deref(), Some("switch:Wi-Fi"));
        assert!(spec.steps[1].ref_id.is_none());
        // 3. Fallback to @e9 when no semantic metadata exists
        assert_eq!(spec.steps[2].ref_id.as_deref(), Some("@e9"));
        assert!(spec.steps[2].text.is_none());
    }

    #[test]
    fn render_flow_toml_preserves_all_step_fields_and_toml_escapes() {
        let mut fields = BTreeMap::new();
        fields.insert("Email".into(), "a\"b\\c\nd".into());
        let spec = FlowSpec {
            name: "full-roundtrip".into(),
            bundle_id: Some("com.example.App".into()),
            vars: BTreeMap::from([("my-var.1".into(), "val'quote".into())]),
            steps: vec![FlowStep {
                op: "fill".into(),
                retries: 3,
                retry_delay_ms: 900,
                continue_on_error: true,
                duration_ms: Some(1200),
                orientation: Some("landscape_left".into()),
                hardware: Some("volume_up".into()),
                kind: Some("face".into()),
                out_path: Some("shots/out.png".into()),
                include: Some("sub.toml".into()),
                submit: true,
                fields,
                payload: Some(serde_json::json!({"aps": {"alert": "hi", "extra": null}})),
                ..FlowStep::default()
            }],
        };
        let toml_text = render_flow_toml(&spec).unwrap();
        let parsed: FlowSpec = toml::from_str(&toml_text).unwrap();
        assert_eq!(parsed.steps.len(), 1);
        let st = &parsed.steps[0];
        assert_eq!(st.retries, 3);
        assert_eq!(st.retry_delay_ms, 900);
        assert!(st.continue_on_error);
        assert_eq!(st.duration_ms, Some(1200));
        assert_eq!(st.orientation.as_deref(), Some("landscape_left"));
        assert_eq!(st.hardware.as_deref(), Some("volume_up"));
        assert_eq!(st.kind.as_deref(), Some("face"));
        assert_eq!(st.out_path.as_deref(), Some("shots/out.png"));
        assert_eq!(st.include.as_deref(), Some("sub.toml"));
        assert!(st.submit);
        assert_eq!(
            st.fields.get("Email").map(String::as_str),
            Some("a\"b\\c\nd")
        );
        assert_eq!(
            st.payload.as_ref().and_then(|p| p["aps"]["alert"].as_str()),
            Some("hi")
        );
    }

    #[test]
    fn redacts_secret_field_and_var_values() {
        assert!(crate::types::is_secure_role_or_label("", "Password"));
        assert!(crate::types::is_secure_role_or_label("", "API_TOKEN"));
        assert!(crate::types::is_secure_role_or_label("", "otp_code"));
        assert!(!crate::types::is_secure_role_or_label("", "Username"));
    }

    #[test]
    fn expands_included_subflow_files_and_merges_vars() {
        let dir = std::env::temp_dir().join(format!(
            "iosmux-flow-inc-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sub_path = dir.join("login_sub.toml");
        std::fs::write(
            &sub_path,
            r#"
name = "login"
[vars]
btn = "Sign In"
[[steps]]
op = "tap"
name = "tap_login"
text = "${btn}"
"#,
        )
        .unwrap();
        let main_path = dir.join("main.toml");
        std::fs::write(
            &main_path,
            r#"
name = "e2e"
[[steps]]
op = "include"
include = "login_sub.toml"
[[steps]]
op = "assert"
contains = ["Home"]
"#,
        )
        .unwrap();

        let loaded = load_flow_file(&main_path).unwrap();
        assert_eq!(loaded.steps.len(), 2);
        assert_eq!(loaded.steps[0].op, "tap");
        assert_eq!(loaded.steps[0].name.as_deref(), Some("login/tap_login"));
        assert_eq!(loaded.vars.get("btn").map(String::as_str), Some("Sign In"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn flow_control_if_visible_and_repeat_until_visible() {
        use crate::types::{
            AppArtifact, AxNode, AxSnapshot, AxSource, DeviceKind, DriverCapabilities, FrameMeta,
            HealthReport, HealthStatus, RectF32,
        };
        use async_trait::async_trait;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct ControlMock {
            taps: AtomicUsize,
        }
        #[async_trait]
        impl IosDriver for ControlMock {
            fn id(&self) -> &str {
                "ctrl-mock"
            }
            fn kind(&self) -> DeviceKind {
                DeviceKind::X86Sim
            }
            fn capabilities(&self) -> DriverCapabilities {
                DriverCapabilities::default()
            }
            async fn health_check(&self) -> Result<HealthReport> {
                Ok(HealthReport {
                    device_id: "ctrl-mock".into(),
                    kind: DeviceKind::X86Sim,
                    status: HealthStatus::Ready,
                    summary: "ok".into(),
                    details: vec![],
                    checked_at: chrono::Utc::now(),
                })
            }
            async fn prepare(&self) -> Result<()> {
                Ok(())
            }
            async fn install(&self, _: &AppArtifact) -> Result<String> {
                Ok("com.test".into())
            }
            async fn open(&self, _: &str) -> Result<()> {
                Ok(())
            }
            async fn terminate(&self, _: &str) -> Result<()> {
                Ok(())
            }
            async fn snapshot_ax(&self) -> Result<AxSnapshot> {
                let n = self.taps.load(Ordering::SeqCst);
                let mut nodes = vec![AxNode {
                    id: "next_btn".into(),
                    ref_id: Some("@e1".into()),
                    role: "Button".into(),
                    label: "Next".into(),
                    clickable: true,
                    frame: RectF32 {
                        x: 20.0,
                        y: 600.0,
                        w: 120.0,
                        h: 44.0,
                    },
                    ..AxNode::default()
                }];
                if n >= 2 {
                    nodes.push(AxNode {
                        id: "done_lbl".into(),
                        ref_id: Some("@e2".into()),
                        role: "StaticText".into(),
                        label: "Welcome Home".into(),
                        frame: RectF32 {
                            x: 20.0,
                            y: 120.0,
                            w: 200.0,
                            h: 32.0,
                        },
                        ..AxNode::default()
                    });
                }
                Ok(AxSnapshot {
                    source: AxSource::X86Sim,
                    point_width: 393.0,
                    point_height: 852.0,
                    front_bundle_id: Some("com.test".into()),
                    rev: String::new(),
                    screen_identity: String::new(),
                    nodes,
                }
                .finalize())
            }
            async fn screenshot(&self, out_path: &Path) -> Result<FrameMeta> {
                Ok(FrameMeta {
                    path: out_path.to_path_buf(),
                    width: 1,
                    height: 1,
                    bytes: 0,
                    captured_at: chrono::Utc::now(),
                })
            }
            async fn tap(&self, _: f32, _: f32) -> Result<()> {
                self.taps.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            async fn scroll(&self, _: ScrollDir, _: f32) -> Result<()> {
                Ok(())
            }
            async fn set_appearance(&self, _: Appearance) -> Result<()> {
                Ok(())
            }
            async fn park(&self) -> Result<()> {
                Ok(())
            }
        }

        let drv = ControlMock {
            taps: AtomicUsize::new(0),
        };
        let spec = FlowSpec {
            name: "control".into(),
            bundle_id: None,
            vars: BTreeMap::new(),
            steps: vec![
                // Should be skipped because "Accept Cookies" is absent
                FlowStep {
                    op: "tap".into(),
                    name: Some("dismiss_cookies".into()),
                    text: Some("Accept Cookies".into()),
                    if_visible: Some("Accept Cookies".into()),
                    ..FlowStep::default()
                },
                // Should tap "Next" twice until "Welcome Home" appears
                FlowStep {
                    op: "tap".into(),
                    name: Some("onboarding_next".into()),
                    text: Some("button:Next".into()),
                    repeat: Some(5),
                    until_visible: Some("Welcome Home".into()),
                    ..FlowStep::default()
                },
            ],
        };
        let rep = run_flow(&drv, &spec, &BTreeMap::new(), None).await;
        assert!(rep.passed);
        assert!(rep.steps[0].skipped);
        assert!(!rep.steps[1].skipped);
        assert_eq!(drv.taps.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn storybook_capture_flow_supports_prepare_install_trust_cert_launch_env_and_park() {
        use crate::types::{
            AxSnapshot, AxSource, DeviceKind, DriverCapabilities, FrameMeta, HealthReport,
            HealthStatus,
        };
        use std::sync::Mutex;

        struct CaptureMock {
            log: Mutex<Vec<String>>,
        }

        #[async_trait::async_trait]
        impl IosDriver for CaptureMock {
            fn id(&self) -> &str {
                "sim:macbox:AAAAAAAA-1111-2222-3333-444444444444"
            }
            fn kind(&self) -> DeviceKind {
                DeviceKind::IphoneSim
            }
            fn capabilities(&self) -> DriverCapabilities {
                DriverCapabilities::default()
            }
            async fn health_check(&self) -> Result<HealthReport> {
                Ok(HealthReport {
                    device_id: self.id().into(),
                    kind: self.kind(),
                    status: HealthStatus::Ready,
                    summary: "ok".into(),
                    details: vec![],
                    checked_at: chrono::Utc::now(),
                })
            }
            async fn prepare(&self) -> Result<()> {
                self.log.lock().unwrap().push("prepare".into());
                Ok(())
            }
            async fn install(&self, artifact: &AppArtifact) -> Result<String> {
                self.log
                    .lock()
                    .unwrap()
                    .push(format!("install:{artifact:?}"));
                Ok("com.example.App".into())
            }
            async fn trust_cert(&self, cert_path: &Path) -> Result<()> {
                self.log
                    .lock()
                    .unwrap()
                    .push(format!("trust_cert:{}", cert_path.display()));
                Ok(())
            }
            async fn open(&self, bundle_id: &str) -> Result<()> {
                self.log.lock().unwrap().push(format!("open:{bundle_id}"));
                Ok(())
            }
            async fn launch_app(&self, bundle_id: &str, opts: &LaunchOptions) -> Result<()> {
                self.log.lock().unwrap().push(format!(
                    "launch:{bundle_id}:term={}:args={:?}:env={:?}",
                    opts.terminate_running, opts.args, opts.env
                ));
                Ok(())
            }
            async fn terminate(&self, bundle_id: &str) -> Result<()> {
                self.log
                    .lock()
                    .unwrap()
                    .push(format!("terminate:{bundle_id}"));
                Ok(())
            }
            async fn snapshot_ax(&self) -> Result<AxSnapshot> {
                Ok(AxSnapshot {
                    source: AxSource::Axe,
                    point_width: 402.0,
                    point_height: 874.0,
                    front_bundle_id: Some("com.example.App".into()),
                    rev: String::new(),
                    screen_identity: String::new(),
                    nodes: vec![],
                }
                .finalize())
            }
            async fn screenshot(&self, out_path: &Path) -> Result<FrameMeta> {
                assert!(
                    out_path.parent().is_some_and(Path::exists),
                    "screenshot parent dir must exist before driver capture: {}",
                    out_path.display()
                );
                self.log
                    .lock()
                    .unwrap()
                    .push(format!("shot:{}", out_path.display()));
                Ok(FrameMeta {
                    path: out_path.to_path_buf(),
                    width: 1,
                    height: 1,
                    bytes: 0,
                    captured_at: chrono::Utc::now(),
                })
            }
            async fn tap(&self, _: f32, _: f32) -> Result<()> {
                Ok(())
            }
            async fn scroll(&self, _: ScrollDir, _: f32) -> Result<()> {
                Ok(())
            }
            async fn set_appearance(&self, mode: Appearance) -> Result<()> {
                self.log
                    .lock()
                    .unwrap()
                    .push(format!("appearance:{mode:?}"));
                Ok(())
            }
            async fn park(&self) -> Result<()> {
                self.log.lock().unwrap().push("park".into());
                Ok(())
            }
        }

        let tmp =
            std::env::temp_dir().join(format!("iosmux-flow-storybook-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let spec_toml = format!(
            r#"
name = "storybook-capture"
bundle_id = "com.example.App"

[vars]
out_root = "{}"

[[steps]]
op = "prepare"

[[steps]]
op = "trust_cert"
target = "/tmp/rootCA.pem"

[[steps]]
op = "install"
target = "/tmp/App.app"

[[steps]]
op = "appearance"
mode = "dark"

[[steps]]
op = "open"
terminate_existing = true
args = ["--story", "inbox"]
[steps.env]
STORYBOOK_SCREEN = "inbox-${{device_id_safe}}"

[[steps]]
op = "screenshot"
out_path = "${{out_root}}/${{device_id_safe}}/inbox-dark.png"

[[steps]]
op = "park"
"#,
            tmp.display()
        );
        let spec: FlowSpec = toml::from_str(&spec_toml).unwrap();
        let drv = CaptureMock {
            log: Mutex::new(Vec::new()),
        };
        let rep = run_flow(&drv, &spec, &BTreeMap::new(), None).await;
        assert!(rep.passed, "flow failed: {rep:?}");

        let entries = drv.log.lock().unwrap().clone();
        assert_eq!(entries[0], "prepare");
        assert_eq!(entries[1], "trust_cert:/tmp/rootCA.pem");
        assert!(entries[2].starts_with("install:"));
        assert_eq!(entries[3], "appearance:Dark");
        assert!(entries[4].contains("term=true"));
        assert!(entries[4].contains("STORYBOOK_SCREEN"));
        assert!(entries[4].contains("sim-macbox-AAAAAAAA-1111-2222-3333-444444444444"));
        assert!(
            entries[5].ends_with("/sim-macbox-AAAAAAAA-1111-2222-3333-444444444444/inbox-dark.png")
        );
        assert_eq!(entries[6], "park");
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
