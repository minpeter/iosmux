//! Strictly opt-in, fail-closed `agent-trajectory/v1` session collector and
//! `iosmux usage` cross-session telemetry/token-savings analytics.
//!
//! # Privacy & Safety Contract
//! - **Disabled by default**: Zero filesystem writes, zero directory creation, and near-zero
//!   overhead unless explicitly enabled via `--trajectory-dir <DIR>` OR **both**
//!   `IOSMUX_TRAJECTORY_CAPTURE=1` (strict `"1"` or `"true"`) **and**
//!   `IOSMUX_TRAJECTORY_DIR=<DIR>`.
//! - **Fail-open on disk I/O**: Trajectory write errors never fail or interrupt device operations.
//! - **Private & redacted**: Directories use `0700`, files use `0600` (on Unix), symlinks are
//!   refused, secrets/credentials/typed secret text/raw base64 blobs are scrubbed before writing.
//! - **Cross-tool schema parity**: Emits `schema_version = "agent-trajectory/v1"` (`manifest.json`,
//!   `events.jsonl`, `artifacts/`) matching `agent-iphone` and `agent-android`.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::error::{IosmuxError, Result};
use crate::types::ResolvedTapTarget;

pub const TRAJECTORY_SCHEMA_VERSION: &str = "agent-trajectory/v1";
pub const TRAJECTORY_CAPTURE_ENV: &str = "IOSMUX_TRAJECTORY_CAPTURE";
pub const TRAJECTORY_DIR_ENV: &str = "IOSMUX_TRAJECTORY_DIR";
pub const TRAJECTORY_TRACE_ID_ENV: &str = "IOSMUX_TRAJECTORY_TRACE_ID";

const MAX_INLINE_BASE64_LEN: usize = 2048;
const MAX_SESSION_ARTIFACT_BYTES: u64 = 256 * 1024 * 1024;
const MAX_SESSION_ARTIFACT_COUNT: u64 = 2000;
const MAX_BUFFERED_DISCOVERY_STEPS: usize = 64;

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn is_false(v: &bool) -> bool {
    !*v
}

pub fn is_strict_true(raw: &str) -> bool {
    matches!(raw.trim().to_ascii_lowercase().as_str(), "1" | "true")
}

/// How trajectory capture was explicitly enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrajectoryEnableSource {
    CliFlag,
    EnvVars,
}

/// Resolved strictly opt-in configuration for trajectory collection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrajectoryConfig {
    pub root_dir: PathBuf,
    pub source: TrajectoryEnableSource,
}

impl TrajectoryConfig {
    /// Fail-closed resolution:
    /// 1. Explicit CLI `--trajectory-dir <PATH>` (non-empty) enables capture.
    /// 2. Otherwise **both** `IOSMUX_TRAJECTORY_CAPTURE` (`"1"` or `"true"`) AND
    ///    non-empty `IOSMUX_TRAJECTORY_DIR` must be set.
    /// 3. In every other case returns `None` (strictly disabled).
    pub fn resolve(cli_dir: Option<&Path>) -> Option<Self> {
        Self::resolve_with_env(cli_dir, |k| std::env::var(k).ok())
    }

    pub fn from_env() -> Option<Self> {
        Self::resolve(None)
    }

    pub fn resolve_with_env<F>(cli_dir: Option<&Path>, env_get: F) -> Option<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        if let Some(dir) = cli_dir {
            return normalize_dir_path(dir).map(|root_dir| Self {
                root_dir,
                source: TrajectoryEnableSource::CliFlag,
            });
        }
        let flag = env_get(TRAJECTORY_CAPTURE_ENV)?;
        if !is_strict_true(&flag) {
            return None;
        }
        let dir_raw = env_get(TRAJECTORY_DIR_ENV)?;
        let root_dir = normalize_dir_path(Path::new(&dir_raw))?;
        Some(Self {
            root_dir,
            source: TrajectoryEnableSource::EnvVars,
        })
    }
}

fn normalize_dir_path(dir: &Path) -> Option<PathBuf> {
    if dir.as_os_str().is_empty() {
        return None;
    }
    let trimmed = if let Some(s) = dir.to_str() {
        let t = s.trim();
        if t.is_empty() {
            return None;
        }
        PathBuf::from(t)
    } else {
        dir.to_path_buf()
    };
    let base = if trimmed.is_absolute() {
        trimmed
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(trimmed)
    } else {
        trimmed
    };
    let mut normalized = PathBuf::new();
    for comp in base.components() {
        match comp {
            Component::CurDir => {}
            other => normalized.push(other.as_os_str()),
        }
    }
    if normalized.as_os_str().is_empty() {
        None
    } else {
        Some(normalized)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrajectoryLockInfo {
    pub owner: String,
    pub owner_hash: String,
    pub reason: String,
    pub control_epoch: u64,
    pub acquired_at_ms: u64,
    pub acquired_at_utc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ended_at_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ended_at_utc: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_reason: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrajectoryEnvironment {
    pub runtime_mode: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub correlation_hints: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrajectorySummary {
    pub step_count: u64,
    pub error_count: u64,
    pub artifact_count: u64,
    pub screenshot_count: u64,
    pub ax_snapshot_count: u64,
    pub total_duration_ms: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub unchanged_short_circuit_count: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub deduplicated_screenshot_count: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub deduplicated_ax_count: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub estimated_tokens_saved: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub write_error_count: u64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub budget_exceeded: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrajectoryArtifactRef {
    pub kind: String,
    pub path: String,
    pub mime_type: String,
    pub sha256: String,
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub deduplicated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrajectoryManifest {
    pub schema_version: String,
    pub session_id: String,
    pub tool: String,
    pub tool_version: String,
    pub platform: String,
    pub host_os: String,
    pub host_arch: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    pub mode: String,
    pub status: String,
    pub lock: TrajectoryLockInfo,
    pub environment: TrajectoryEnvironment,
    pub summary: TrajectorySummary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrajectoryStep {
    pub seq: u64,
    pub ts_ms: u64,
    pub ts_utc: String,
    pub duration_ms: u64,
    pub source: String,
    pub method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub driver: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_meta: Option<Value>,
    pub request: Value,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_observation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rev_before: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rev_after: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screen_changed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub foreground_app: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_target: Option<ResolvedTapTarget>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub short_circuited: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response: Option<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<TrajectoryArtifactRef>,
}

#[derive(Debug, Clone, Default)]
pub struct TrajectoryRecordInput {
    pub source: String,
    pub method: String,
    pub device_id: Option<String>,
    pub driver: Option<String>,
    pub duration_ms: u64,
    pub mcp_meta: Option<Value>,
    pub request: Value,
    pub ok: bool,
    pub error_message: Option<String>,
    pub response_bytes: Option<u64>,
    pub short_circuited: bool,
    pub response: Option<Value>,
    pub inline_image: Option<(Vec<u8>, String)>,
    pub extra_images: Vec<(Vec<u8>, String)>,
    pub clean_images: Vec<(Vec<u8>, String)>,
    pub deduplicated_screenshot_sha256: Option<String>,
    pub ax_snapshot_json: Option<Value>,
    pub observation_id: Option<String>,
    pub pre_observation_id: Option<String>,
    pub rev_before: Option<String>,
    pub rev_after: Option<String>,
    pub screen_changed: Option<bool>,
    pub foreground_app: Option<String>,
    pub resolved_target: Option<ResolvedTapTarget>,
    pub runtime_secrets: Vec<String>,
}

/// Return `true` if a tool invocation represents a substantive device/session interaction that
/// justifies materializing a trajectory directory on disk.
///
/// Pure read-only discovery queries (such as `iosmux_devices`, `iosmux_doctor`, `iosmux_route`,
/// `iosmux_session(action="get"|"lease_list"|"release")`, and `iosmux_lease(action="list")`)
/// return `false` so discovery-only sessions do not create empty trajectory directories on disk.
pub fn is_substantive_trajectory_step(method: &str, request: &Value) -> bool {
    let action = request
        .get("action")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase());
    match method {
        "iosmux_devices" | "iosmux_doctor" | "iosmux_host_status" | "iosmux_ecosystem"
        | "iosmux_route" => false,
        "iosmux_lease" => !matches!(action.as_deref(), None | Some("list")),
        "iosmux_session" => matches!(action.as_deref(), Some("lease_acquire" | "lease_release")),
        "iosmux_pool" => match action.as_deref() {
            None | Some("status" | "ephemeral_list") => false,
            Some("ksm") => {
                let mode = request
                    .get("mode")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_ascii_lowercase());
                !matches!(mode.as_deref(), None | Some("status"))
            }
            _ => true,
        },
        "iosmux_host_lifecycle" => !matches!(action.as_deref(), Some("lock_status")),
        "iosmux_proxy" | "iosmux_xtool" => !matches!(action.as_deref(), None | Some("status")),
        "iosmux_runtime" => !matches!(action.as_deref(), None | Some("list")),
        "iosmux_saved" => !matches!(action.as_deref(), None | Some("list" | "device_list")),
        "iosmux_simbox" => !matches!(action.as_deref(), None | Some("status" | "doctor")),
        "iosmux_farm" => !matches!(
            action.as_deref(),
            Some(
                "usbip_list"
                    | "usbip_ports"
                    | "pmd3_list"
                    | "uhubctl_list"
                    | "devicectl_list"
                    | "wda_status"
                    | "go_ios_list"
            )
        ),
        _ => true,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrajectoryStatus {
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<TrajectoryEnableSource>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_dir: Option<String>,
    pub step_count: u64,
    pub error_count: u64,
    pub artifact_count: u64,
}

struct CollectorInner {
    config: TrajectoryConfig,
    session_dir: PathBuf,
    manifest: TrajectoryManifest,
    next_seq: u64,
    next_artifact_seq: u64,
    total_artifact_bytes: u64,
    screenshot_artifacts_by_sha256: HashMap<String, TrajectoryArtifactRef>,
    ax_artifacts_by_sha256: HashMap<String, TrajectoryArtifactRef>,
    buffered_steps: VecDeque<(TrajectoryRecordInput, DateTime<Utc>)>,
    known_secrets: Vec<String>,
    initialized_on_disk: bool,
    finished: bool,
}

impl CollectorInner {
    fn write_manifest(&mut self) -> Result<()> {
        let manifest_path = self.session_dir.join("manifest.json");
        let manifest_json = serde_json::to_string_pretty(&self.manifest)?;
        if let Err(err) = write_private_file_atomic(&manifest_path, manifest_json.as_bytes()) {
            self.manifest.summary.write_error_count += 1;
            eprintln!(
                "iosmux trajectory: failed to atomically write {}: {err}",
                manifest_path.display()
            );
            return Err(err);
        }
        Ok(())
    }

    fn record_image_artifact(
        &mut self,
        seq: u64,
        kind: &str,
        img_bytes: Vec<u8>,
        mime: String,
        artifacts: &mut Vec<TrajectoryArtifactRef>,
    ) -> (u64, u64) {
        let is_primary = kind == "screenshot";
        let digest = sha256_hex(&img_bytes);
        if let Some(existing) = self.screenshot_artifacts_by_sha256.get(&digest).cloned() {
            let mut dup_ref = existing;
            dup_ref.kind = kind.to_string();
            dup_ref.deduplicated = true;
            artifacts.push(dup_ref);
            return (0, u64::from(is_primary));
        }
        let sz = img_bytes.len() as u64;
        if self.manifest.summary.artifact_count >= MAX_SESSION_ARTIFACT_COUNT
            || self.total_artifact_bytes.saturating_add(sz) > MAX_SESSION_ARTIFACT_BYTES
        {
            self.manifest.summary.budget_exceeded = true;
            return (0, 0);
        }
        let ext = if mime.contains("png") {
            "png"
        } else if mime.contains("webp") {
            "webp"
        } else {
            "jpg"
        };
        let a_seq = self.next_artifact_seq;
        self.next_artifact_seq += 1;
        let prefix = if kind == "screenshot_clean" {
            "clean"
        } else {
            "img"
        };
        let rel = format!("artifacts/step-{seq:05}-{prefix}-{a_seq:04}.{ext}");
        let abs = self.session_dir.join(&rel);
        if write_private_file(&abs, &img_bytes).is_ok() {
            self.total_artifact_bytes = self.total_artifact_bytes.saturating_add(sz);
            self.manifest.summary.artifact_count += 1;
            let art_ref = TrajectoryArtifactRef {
                kind: kind.to_string(),
                path: rel,
                mime_type: mime,
                sha256: digest.clone(),
                bytes: sz,
                deduplicated: false,
            };
            self.screenshot_artifacts_by_sha256
                .insert(digest, art_ref.clone());
            artifacts.push(art_ref);
            return (u64::from(is_primary), 0);
        }
        (0, 0)
    }

    fn write_step_locked(&mut self, input: TrajectoryRecordInput, now: DateTime<Utc>) -> bool {
        if self.manifest.device_id.is_none()
            && let Some(ref did) = input.device_id
        {
            self.manifest.device_id = Some(did.clone());
        }

        let seq = self.next_seq;
        let ts_ms = now.timestamp_millis().max(0) as u64;

        let mut active_secrets = self.known_secrets.clone();
        for s in &input.runtime_secrets {
            if !s.is_empty() && !active_secrets.contains(s) {
                active_secrets.push(s.clone());
                if self.known_secrets.len() < 128 && !self.known_secrets.contains(s) {
                    self.known_secrets.push(s.clone());
                }
            }
        }
        collect_sensitive_strings(&input.request, false, &mut active_secrets);
        for s in &active_secrets {
            if !s.is_empty() && self.known_secrets.len() < 128 && !self.known_secrets.contains(s) {
                self.known_secrets.push(s.clone());
            }
        }

        let mut delta_screenshots = 0u64;
        let mut delta_dedup_screenshots = 0u64;
        let mut delta_ax_snapshots = 0u64;
        let mut delta_dedup_ax = 0u64;

        let mut artifacts = Vec::new();
        let mut had_image_bytes = false;
        if let Some((img_bytes, mime)) = input.inline_image {
            had_image_bytes = true;
            let (ds, dd) =
                self.record_image_artifact(seq, "screenshot", img_bytes, mime, &mut artifacts);
            delta_screenshots += ds;
            delta_dedup_screenshots += dd;
        }
        for (img_bytes, mime) in input.extra_images {
            had_image_bytes = true;
            let (ds, dd) =
                self.record_image_artifact(seq, "screenshot", img_bytes, mime, &mut artifacts);
            delta_screenshots += ds;
            delta_dedup_screenshots += dd;
        }
        for (clean_bytes, clean_mime) in input.clean_images {
            let (ds, dd) = self.record_image_artifact(
                seq,
                "screenshot_clean",
                clean_bytes,
                clean_mime,
                &mut artifacts,
            );
            delta_screenshots += ds;
            delta_dedup_screenshots += dd;
        }
        if !had_image_bytes
            && let Some(ref dup_sha) = input.deduplicated_screenshot_sha256
            && let Some(existing) = self.screenshot_artifacts_by_sha256.get(dup_sha).cloned()
        {
            delta_dedup_screenshots += 1;
            let mut dup_ref = existing;
            dup_ref.kind = "screenshot".to_string();
            dup_ref.deduplicated = true;
            artifacts.push(dup_ref);
        }

        // Only count/store AX snapshots on successful calls (never on failed observe/ax calls).
        if input.ok {
            if let Some(ax_val) = input.ax_snapshot_json {
                let sanitized_ax =
                    sanitize_json_value_with_secrets(&ax_val, false, &active_secrets);
                if let Ok(ax_bytes) = serde_json::to_vec(&sanitized_ax) {
                    let digest = sha256_hex(&ax_bytes);
                    delta_ax_snapshots += 1;
                    if let Some(existing) = self.ax_artifacts_by_sha256.get(&digest).cloned() {
                        delta_dedup_ax += 1;
                        let mut dup_ref = existing;
                        dup_ref.deduplicated = true;
                        artifacts.push(dup_ref);
                    } else {
                        let sz = ax_bytes.len() as u64;
                        if self.manifest.summary.artifact_count >= MAX_SESSION_ARTIFACT_COUNT
                            || self.total_artifact_bytes.saturating_add(sz)
                                > MAX_SESSION_ARTIFACT_BYTES
                        {
                            self.manifest.summary.budget_exceeded = true;
                        } else {
                            let rel = format!("artifacts/step-{seq:05}-ax.json");
                            let abs = self.session_dir.join(&rel);
                            if write_private_file(&abs, &ax_bytes).is_ok() {
                                self.total_artifact_bytes =
                                    self.total_artifact_bytes.saturating_add(sz);
                                self.manifest.summary.artifact_count += 1;
                                let art_ref = TrajectoryArtifactRef {
                                    kind: "ax_tree".into(),
                                    path: rel,
                                    mime_type: "application/json".into(),
                                    sha256: digest.clone(),
                                    bytes: sz,
                                    deduplicated: false,
                                };
                                self.ax_artifacts_by_sha256.insert(digest, art_ref.clone());
                                artifacts.push(art_ref);
                            }
                        }
                    }
                }
            } else if input.method.contains("observe")
                || input.method == "ax"
                || (input.method == "iosmux_exec"
                    && input.request.get("action").and_then(Value::as_str) == Some("ax"))
            {
                delta_ax_snapshots += 1;
            }
        }

        let sanitized_resolved_target = input.resolved_target.map(|mut rt| {
            rt.ref_id = rt.ref_id.map(|s| scrub_text_secrets(&s, &active_secrets));
            rt.selector = rt.selector.map(|s| scrub_text_secrets(&s, &active_secrets));
            rt.node_id = rt.node_id.map(|s| scrub_text_secrets(&s, &active_secrets));
            rt.label = rt.label.map(|s| scrub_text_secrets(&s, &active_secrets));
            rt
        });

        let step = TrajectoryStep {
            seq,
            ts_ms,
            ts_utc: now.to_rfc3339(),
            duration_ms: input.duration_ms,
            source: input.source,
            method: input.method,
            device_id: input.device_id,
            driver: input.driver,
            mcp_meta: input
                .mcp_meta
                .map(|v| sanitize_json_value_with_secrets(&v, false, &active_secrets)),
            request: sanitize_json_value_with_secrets(&input.request, false, &active_secrets),
            ok: input.ok,
            error_message: input
                .error_message
                .map(|m| scrub_text_secrets(&m, &active_secrets)),
            observation_id: input.observation_id,
            pre_observation_id: input.pre_observation_id,
            rev_before: input.rev_before,
            rev_after: input.rev_after,
            screen_changed: input.screen_changed,
            foreground_app: input
                .foreground_app
                .map(|f| scrub_text_secrets(&f, &active_secrets)),
            resolved_target: sanitized_resolved_target,
            response_bytes: input.response_bytes,
            short_circuited: input.short_circuited,
            response: input
                .response
                .map(|v| sanitize_json_value_with_secrets(&v, false, &active_secrets)),
            artifacts,
        };

        let events_path = self.session_dir.join("events.jsonl");
        let write_result = serde_json::to_string(&step)
            .map_err(IosmuxError::Json)
            .and_then(|line| append_private_line(&events_path, &line));

        if let Err(err) = write_result {
            self.manifest.summary.write_error_count += 1;
            eprintln!(
                "iosmux trajectory: failed to append step seq={seq} to {}: {err}",
                events_path.display()
            );
            return false;
        }

        // Only advance sequence & summary counters after `events.jsonl` commit succeeds.
        self.next_seq += 1;
        self.manifest.summary.step_count += 1;
        if !step.ok {
            self.manifest.summary.error_count += 1;
        }
        self.manifest.summary.total_duration_ms = self
            .manifest
            .summary
            .total_duration_ms
            .saturating_add(step.duration_ms);
        if step.short_circuited {
            self.manifest.summary.unchanged_short_circuit_count += 1;
            // Unchanged screen short-circuit avoids ~650 AX + ~1200 image tokens on average.
            self.manifest.summary.estimated_tokens_saved += 1_850;
        }
        self.manifest.summary.screenshot_count += delta_screenshots;
        self.manifest.summary.deduplicated_screenshot_count += delta_dedup_screenshots;
        self.manifest.summary.ax_snapshot_count += delta_ax_snapshots;
        self.manifest.summary.deduplicated_ax_count += delta_dedup_ax;
        true
    }

    fn finish_inner(&mut self, end_reason: &str, now: DateTime<Utc>) {
        if self.finished {
            return;
        }
        self.finished = true;
        self.buffered_steps.clear();
        if !self.initialized_on_disk {
            return;
        }
        self.manifest.status = if self.manifest.summary.write_error_count > 0 {
            "completed_with_errors".to_string()
        } else {
            "completed".to_string()
        };
        self.manifest.lock.ended_at_ms = Some(now.timestamp_millis().max(0) as u64);
        self.manifest.lock.ended_at_utc = Some(now.to_rfc3339());
        let scrubbed_reason = scrub_text_secrets(end_reason, &self.known_secrets);
        self.manifest.lock.end_reason = Some(scrubbed_reason);
        let _ = self.write_manifest();
    }
}

impl Drop for CollectorInner {
    fn drop(&mut self) {
        self.finish_inner("drop", Utc::now());
    }
}

/// Thread-safe, cheaply cloneable opt-in trajectory collector.
/// When disabled (`inner == None`), all methods are zero-I/O no-ops.
#[derive(Clone, Default)]
pub struct TrajectoryCollector {
    inner: Option<Arc<Mutex<CollectorInner>>>,
}

impl std::fmt::Debug for TrajectoryCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrajectoryCollector")
            .field("enabled", &self.inner.is_some())
            .finish()
    }
}

impl TrajectoryCollector {
    pub fn disabled() -> Self {
        Self { inner: None }
    }

    pub fn new(config: Option<TrajectoryConfig>, runtime_mode: &str, owner: &str) -> Self {
        let Some(cfg) = config else {
            return Self::disabled();
        };
        let now = Utc::now();
        let now_ms = now.timestamp_millis().max(0) as u64;
        let pid = std::process::id();
        static NEXT_TRAJECTORY_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = NEXT_TRAJECTORY_SEQ.fetch_add(1, Ordering::Relaxed);
        let owner_hash = sha256_hex(owner.as_bytes())[..16].to_string();
        let session_id = format!(
            "{}-{}-{:06x}",
            now.format("%Y%m%dT%H%M%SZ"),
            pid,
            (now_ms ^ u64::from(pid) ^ seq.wrapping_mul(0x9e37_79b9)) & 0x00ff_ffff
        );
        let session_dir = cfg.root_dir.join(&session_id);

        let mut correlation_hints = BTreeMap::new();
        if let Ok(trace_id) = std::env::var(TRAJECTORY_TRACE_ID_ENV) {
            let trimmed = trace_id.trim();
            if !trimmed.is_empty() {
                correlation_hints.insert("trace_id".into(), trimmed.to_string());
            }
        }

        let manifest = TrajectoryManifest {
            schema_version: TRAJECTORY_SCHEMA_VERSION.to_string(),
            session_id,
            tool: "iosmux".to_string(),
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            platform: "ios".to_string(),
            host_os: std::env::consts::OS.to_string(),
            host_arch: std::env::consts::ARCH.to_string(),
            device_id: None,
            mode: "opt_in_session".to_string(),
            status: "active".to_string(),
            lock: TrajectoryLockInfo {
                owner: owner.to_string(),
                owner_hash,
                reason: format!("iosmux {runtime_mode}"),
                control_epoch: 1,
                acquired_at_ms: now_ms,
                acquired_at_utc: now.to_rfc3339(),
                ended_at_ms: None,
                ended_at_utc: None,
                end_reason: None,
            },
            environment: TrajectoryEnvironment {
                runtime_mode: runtime_mode.to_string(),
                correlation_hints,
            },
            summary: TrajectorySummary::default(),
        };

        Self {
            inner: Some(Arc::new(Mutex::new(CollectorInner {
                config: cfg,
                session_dir,
                manifest,
                next_seq: 1,
                next_artifact_seq: 1,
                total_artifact_bytes: 0,
                screenshot_artifacts_by_sha256: HashMap::new(),
                ax_artifacts_by_sha256: HashMap::new(),
                buffered_steps: VecDeque::new(),
                known_secrets: Vec::new(),
                initialized_on_disk: false,
                finished: false,
            }))),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.inner.is_some()
    }

    pub fn is_finished(&self) -> bool {
        let Some(ref inner) = self.inner else {
            return false;
        };
        inner.lock().unwrap_or_else(|e| e.into_inner()).finished
    }

    pub fn status(&self) -> TrajectoryStatus {
        let Some(ref inner) = self.inner else {
            return TrajectoryStatus {
                enabled: false,
                source: None,
                root_dir: None,
                session_id: None,
                session_dir: None,
                step_count: 0,
                error_count: 0,
                artifact_count: 0,
            };
        };
        let guard = inner.lock().unwrap_or_else(|e| e.into_inner());
        TrajectoryStatus {
            enabled: true,
            source: Some(guard.config.source),
            root_dir: Some(guard.config.root_dir.display().to_string()),
            session_id: Some(guard.manifest.session_id.clone()),
            session_dir: Some(guard.session_dir.display().to_string()),
            step_count: guard.manifest.summary.step_count,
            error_count: guard.manifest.summary.error_count,
            artifact_count: guard.manifest.summary.artifact_count,
        }
    }

    /// Record a completed MCP/CLI tool step. Fail-open on disk I/O errors so recording
    /// can never break a device command.
    ///
    /// Pure discovery-only steps (`iosmux_devices`, `iosmux_session(lease_list)`, etc.) are
    /// buffered in memory until a substantive device/session interaction occurs, avoiding empty
    /// session directories on disk when a session only queries discovery endpoints.
    pub fn record_step(&self, input: TrajectoryRecordInput) {
        let Some(ref inner) = self.inner else {
            return;
        };
        // Sample event timestamp BEFORE acquiring the collector mutex so earlier disk I/O
        // does not skew the recorded timestamp of subsequent events.
        let now = Utc::now();
        let mut guard = inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.finished {
            return;
        }
        if !guard.initialized_on_disk {
            if !is_substantive_trajectory_step(&input.method, &input.request) {
                if guard.buffered_steps.len() >= MAX_BUFFERED_DISCOVERY_STEPS {
                    guard.buffered_steps.pop_front();
                }
                guard.buffered_steps.push_back((input, now));
                return;
            }
            if ensure_private_dir(&guard.config.root_dir, false).is_err()
                || ensure_private_dir(&guard.session_dir, true).is_err()
                || ensure_private_dir(&guard.session_dir.join("artifacts"), true).is_err()
            {
                return;
            }
            guard.initialized_on_disk = true;
            while let Some((buf_input, buf_now)) = guard.buffered_steps.pop_front() {
                let _ = guard.write_step_locked(buf_input, buf_now);
            }
        }

        let _ = guard.write_step_locked(input, now);
        let _ = guard.write_manifest();
    }

    /// Mark the active trajectory session cleanly finalized (`completed` / `shutdown`).
    pub fn finish(&self, end_reason: &str) {
        let Some(ref inner) = self.inner else {
            return;
        };
        let now = Utc::now();
        let mut guard = inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.finish_inner(end_reason, now);
    }
}

/// Return `true` if a JSON key or form field label names a sensitive credential/secret.
pub fn is_sensitive_key(key: &str) -> bool {
    let kl = key.to_ascii_lowercase();
    if kl.contains("password")
        || kl.contains("secret")
        || kl.contains("token")
        || kl.contains("passcode")
        || kl.contains("api_key")
        || kl == "session_key"
        || kl == "authorization"
        || key.contains("비밀번호")
        || key.contains("암호")
        || key.contains("인증번호")
    {
        return true;
    }
    kl.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| matches!(tok, "pin" | "cvv" | "cvc" | "otp" | "2fa" | "totp" | "mfa"))
}

fn find_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> Option<usize> {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return None;
    }
    haystack
        .windows(needle_lower.len())
        .position(|w| w.eq_ignore_ascii_case(needle_lower))
}

/// Scrub runtime-collected secret strings and inline `Bearer <token>` credentials from text.
pub fn scrub_text_secrets(text: &str, extra_secrets: &[String]) -> String {
    let mut sorted_secrets: Vec<&str> = extra_secrets
        .iter()
        .map(String::as_str)
        .filter(|s| s.chars().count() >= 2 && *s != "[REDACTED]")
        .collect();
    sorted_secrets.sort_unstable_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    sorted_secrets.dedup();

    let mut out = text.to_string();
    for sec in sorted_secrets {
        if out.contains(sec) {
            out = out.replace(sec, "[REDACTED]");
        }
    }

    // Redact inline `Bearer<hws>+<token>` segments case-insensitively, advancing past all
    // ASCII horizontal whitespace (`' '` and `'\t'`) so `Bearer  <tok>` and `Bearer\t<tok>`
    // are scrubbed cleanly.
    let bytes = out.as_bytes();
    let mut result = String::with_capacity(out.len());
    let mut cursor = 0usize;
    while cursor < bytes.len() {
        let Some(rel) = find_ascii_ci(&bytes[cursor..], b"bearer") else {
            result.push_str(&out[cursor..]);
            break;
        };
        let pos = cursor + rel;
        let after_kw = pos + 6;
        let prev_ok = pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric();
        let mut ws_end = after_kw;
        while ws_end < bytes.len() && matches!(bytes[ws_end], b' ' | b'\t') {
            ws_end += 1;
        }
        if !prev_ok || ws_end == after_kw {
            result.push_str(&out[cursor..after_kw]);
            cursor = after_kw;
            continue;
        }
        result.push_str(&out[cursor..ws_end]);
        let after = &out[ws_end..];
        let tok_len = after
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '}' | ']' | ')' | ';')
            })
            .unwrap_or(after.len());
        if tok_len > 0 && &after[..tok_len] != "[REDACTED]" {
            result.push_str("[REDACTED]");
        } else {
            result.push_str(&after[..tok_len]);
        }
        cursor = ws_end + tok_len;
    }
    result
}

fn collect_sensitive_strings(val: &Value, parent_is_secret: bool, out: &mut Vec<String>) {
    match val {
        Value::Object(map) => {
            let obj_secret =
                parent_is_secret || map.get("secret").and_then(Value::as_bool).unwrap_or(false);
            for (k, v) in map {
                let kl = k.to_ascii_lowercase();
                let key_is_sensitive =
                    is_sensitive_key(k) || (obj_secret && (kl == "text" || kl == "value"));
                if key_is_sensitive {
                    if let Some(s) = v.as_str()
                        && !s.is_empty()
                        && s != "[REDACTED]"
                        && out.len() < 128
                        && !out.iter().any(|existing| existing == s)
                    {
                        out.push(s.to_string());
                    }
                } else if matches!(v, Value::Object(_) | Value::Array(_)) {
                    collect_sensitive_strings(v, obj_secret, out);
                }
            }
        }
        Value::Array(arr) => {
            for v in arr {
                if matches!(v, Value::Object(_) | Value::Array(_)) {
                    collect_sensitive_strings(v, parent_is_secret, out);
                }
            }
        }
        _ => {}
    }
}

/// Scrub sensitive fields (`secret`, `password`, `token`, `passcode`, `api_key`, `session_key`,
/// `pin`, `cvv`, `cvc`, `otp`, `2fa`, `totp`, `mfa`, Korean secret labels) and oversized
/// base64/data-URI blobs from recorded trajectory JSON.
pub fn sanitize_json_value(val: &Value, parent_is_secret: bool) -> Value {
    sanitize_json_value_with_secrets(val, parent_is_secret, &[])
}

/// Like [`sanitize_json_value`], additionally scrubbing any occurrences of `extra_secrets`
/// (e.g. runtime-discovered secure `@eN` field values) across all string leaves.
pub fn sanitize_json_value_with_secrets(
    val: &Value,
    parent_is_secret: bool,
    extra_secrets: &[String],
) -> Value {
    match val {
        Value::Object(map) => {
            let obj_secret =
                parent_is_secret || map.get("secret").and_then(Value::as_bool).unwrap_or(false);
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                let kl = k.to_ascii_lowercase();
                let key_is_sensitive =
                    is_sensitive_key(k) || (obj_secret && (kl == "text" || kl == "value"));
                if obj_secret
                    && kl == "fields"
                    && let Value::Object(field_map) = v
                {
                    let mut redacted_fields = Map::with_capacity(field_map.len());
                    for (fk, fv) in field_map {
                        if matches!(fv, Value::Bool(_)) {
                            redacted_fields.insert(fk.clone(), fv.clone());
                        } else {
                            redacted_fields.insert(fk.clone(), Value::String("[REDACTED]".into()));
                        }
                    }
                    out.insert(k.clone(), Value::Object(redacted_fields));
                } else if key_is_sensitive && !matches!(v, Value::Bool(_)) {
                    out.insert(k.clone(), Value::String("[REDACTED]".into()));
                } else if matches!(v, Value::Object(_) | Value::Array(_)) {
                    out.insert(
                        k.clone(),
                        sanitize_json_value_with_secrets(v, obj_secret, extra_secrets),
                    );
                } else {
                    out.insert(
                        k.clone(),
                        sanitize_json_value_with_secrets(v, false, extra_secrets),
                    );
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|v| match v {
                    Value::Object(_) | Value::Array(_) => {
                        sanitize_json_value_with_secrets(v, parent_is_secret, extra_secrets)
                    }
                    _ => sanitize_json_value_with_secrets(v, false, extra_secrets),
                })
                .collect(),
        ),
        Value::String(s) => {
            if parent_is_secret {
                return Value::String("[REDACTED]".into());
            }
            if s.starts_with("data:image/") && s.len() > 256 {
                return Value::String(format!("[IMAGE_DATA_URI_OMITTED len={}]", s.len()));
            }
            if s.len() > MAX_INLINE_BASE64_LEN
                && s.bytes()
                    .take(256)
                    .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
            {
                return Value::String(format!("[BASE64_OMITTED len={}]", s.len()));
            }
            Value::String(scrub_text_secrets(s, extra_secrets))
        }
        other => other.clone(),
    }
}

#[cfg(unix)]
fn enforce_private_path_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|err| {
        eprintln!(
            "iosmux trajectory: failed to chmod {:o} on {}: {err}",
            mode,
            path.display()
        );
        IosmuxError::Io(err)
    })
}

#[cfg(unix)]
fn enforce_private_file_mode(file: &fs::File, path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(mode))
        .map_err(|err| {
            eprintln!(
                "iosmux trajectory: failed to fchmod {:o} on {}: {err}",
                mode,
                path.display()
            );
            IosmuxError::Io(err)
        })
}

struct TempFileCleanupGuard {
    path: PathBuf,
    armed: bool,
}

impl Drop for TempFileCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn ensure_private_dir(path: &Path, strict_existing: bool) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(IosmuxError::Config(format!(
                "refusing symlink trajectory path: {}",
                path.display()
            )));
        }
        if !meta.is_dir() {
            return Err(IosmuxError::Config(format!(
                "trajectory path is not a directory: {}",
                path.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if (meta.permissions().mode() & 0o077) != 0 {
                if strict_existing {
                    enforce_private_path_mode(path, 0o700)?;
                } else if let Err(err) =
                    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                {
                    eprintln!(
                        "iosmux trajectory: warning: could not tighten permissions on existing root dir {}: {err}",
                        path.display()
                    );
                }
            }
        }
        return Ok(());
    }
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    enforce_private_path_mode(path, 0o700)?;
    Ok(())
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(IosmuxError::Config(format!(
            "refusing symlink trajectory file: {}",
            path.display()
        )));
    }
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    #[cfg(unix)]
    enforce_private_file_mode(&f, path, 0o600)?;
    f.write_all(bytes)?;
    Ok(())
}

fn write_private_file_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(IosmuxError::Config(format!(
            "refusing symlink trajectory file: {}",
            path.display()
        )));
    }
    let parent = path.parent().ok_or_else(|| {
        IosmuxError::Config(format!(
            "trajectory file has no parent directory: {}",
            path.display()
        ))
    })?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("trajectory");
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    if let Ok(meta) = fs::symlink_metadata(&tmp_path)
        && meta.file_type().is_symlink()
    {
        return Err(IosmuxError::Config(format!(
            "refusing symlink trajectory temp file: {}",
            tmp_path.display()
        )));
    }

    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp_path)?;
    let mut cleanup = TempFileCleanupGuard {
        path: tmp_path.clone(),
        armed: true,
    };
    #[cfg(unix)]
    enforce_private_file_mode(&f, &tmp_path, 0o600)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);

    fs::rename(&tmp_path, path)?;
    cleanup.armed = false;

    #[cfg(unix)]
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn append_private_line(path: &Path, line: &str) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(IosmuxError::Config(format!(
                "refusing symlink trajectory file: {}",
                path.display()
            )));
        }
        if meta.is_dir() {
            return Err(IosmuxError::Config(format!(
                "trajectory file path is a directory: {}",
                path.display()
            )));
        }
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = f.metadata()
            && (meta.permissions().mode() & 0o077) != 0
        {
            enforce_private_file_mode(&f, path, 0o600)?;
        }
    }
    let mut buf = Vec::with_capacity(line.len() + 1);
    buf.extend_from_slice(line.as_bytes());
    buf.push(b'\n');
    f.write_all(&buf)?;
    Ok(())
}

/// Pure-Rust FIPS 180-4 SHA-256 hex digest (zero external crate dependencies).
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write as _;
        let _ = write!(out, "{word:08x}");
    }
    out
}

// =============================================================================
// Usage Analytics (`iosmux usage`)
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolUsageStats {
    pub tool: String,
    pub calls: u64,
    pub errors: u64,
    pub avg_ms: f64,
    pub p95_ms: u64,
    pub total_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceUsageStats {
    pub device_id: String,
    pub driver: Option<String>,
    pub calls: u64,
    pub errors: u64,
    pub total_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageReport {
    pub scanned_roots: Vec<String>,
    pub days: u32,
    pub sessions: u64,
    pub total_calls: u64,
    pub total_errors: u64,
    pub error_rate_pct: f64,
    pub total_duration_ms: u64,
    pub avg_duration_ms: f64,
    pub p95_duration_ms: u64,
    pub screenshots_captured: u64,
    pub unchanged_short_circuits: u64,
    pub deduplicated_screenshots: u64,
    pub estimated_tokens_saved: u64,
    pub by_tool: Vec<ToolUsageStats>,
    pub by_device: Vec<DeviceUsageStats>,
}

/// Discover default trajectory roots (`IOSMUX_TRAJECTORY_DIR`, `AGENT_IPHONE_TRAJECTORY_DIR`,
/// `~/.local/share/iosmux/trajectories`, `~/.local/share/agent-iphone/trajectories`).
pub fn default_usage_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for env_key in [TRAJECTORY_DIR_ENV, "AGENT_IPHONE_TRAJECTORY_DIR"] {
        if let Ok(raw) = std::env::var(env_key) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let p = PathBuf::from(trimmed);
                if p.is_dir() && !roots.contains(&p) {
                    roots.push(p);
                }
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let base = PathBuf::from(home).join(".local/share");
        for sub in ["iosmux/trajectories", "agent-iphone/trajectories"] {
            let p = base.join(sub);
            if p.is_dir() && !roots.contains(&p) {
                roots.push(p);
            }
        }
    }
    roots
}

/// Aggregate `agent-trajectory/v1` sessions across one or more trajectory directories over the
/// last `days` days (`days == 0` includes all timestamps).
pub fn aggregate_usage(roots: &[PathBuf], days: u32) -> UsageReport {
    let cutoff_ms = if days == 0 {
        0u64
    } else {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        now_ms.saturating_sub(u64::from(days) * 86_400 * 1000)
    };

    let mut sessions = 0u64;
    let mut total_calls = 0u64;
    let mut total_errors = 0u64;
    let mut total_duration_ms = 0u64;
    let mut screenshots_captured = 0u64;
    let mut unchanged_short_circuits = 0u64;
    let mut deduplicated_screenshots = 0u64;
    let mut estimated_tokens_saved = 0u64;
    let mut all_durations: Vec<u64> = Vec::new();

    #[derive(Default)]
    struct ToolAcc {
        calls: u64,
        errors: u64,
        total_ms: u64,
        durations: Vec<u64>,
    }
    #[derive(Default)]
    struct DevAcc {
        driver: Option<String>,
        calls: u64,
        errors: u64,
        total_ms: u64,
    }

    let mut tool_map: HashMap<String, ToolAcc> = HashMap::new();
    let mut dev_map: HashMap<String, DevAcc> = HashMap::new();

    for root in roots {
        let Ok(rd) = fs::read_dir(root) else {
            continue;
        };
        for ent in rd.flatten() {
            let sess_dir = ent.path();
            if !sess_dir.is_dir() {
                continue;
            }
            let manifest_path = sess_dir.join("manifest.json");
            let events_path = sess_dir.join("events.jsonl");
            if !manifest_path.is_file() && !events_path.is_file() {
                continue;
            }

            let manifest_val: Option<Value> = fs::read_to_string(&manifest_path)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok());

            let session_ts_ms = manifest_val
                .as_ref()
                .and_then(|m| {
                    m.pointer("/lock/acquired_at_ms")
                        .and_then(Value::as_u64)
                        .or_else(|| {
                            m.pointer("/lock/acquired_at_utc")
                                .and_then(Value::as_str)
                                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                                .map(|dt| dt.timestamp_millis().max(0) as u64)
                        })
                })
                .unwrap_or(0);

            if cutoff_ms > 0 && session_ts_ms > 0 && session_ts_ms < cutoff_ms {
                continue;
            }

            let default_dev = manifest_val
                .as_ref()
                .and_then(|m| m.get("device_id").and_then(Value::as_str))
                .map(ToOwned::to_owned);
            let default_tool_prefix = manifest_val
                .as_ref()
                .and_then(|m| m.get("tool").and_then(Value::as_str))
                .map(ToOwned::to_owned);

            let mut session_events_counted = 0u64;
            if let Ok(file) = fs::File::open(&events_path) {
                for line in BufReader::new(file)
                    .lines()
                    .map_while(std::result::Result::ok)
                {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let Ok(ev) = serde_json::from_str::<Value>(trimmed) else {
                        continue;
                    };
                    let ev_ts = ev.get("ts_ms").and_then(Value::as_u64).or_else(|| {
                        ev.get("ts_utc")
                            .and_then(Value::as_str)
                            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                            .map(|dt| dt.timestamp_millis().max(0) as u64)
                    });
                    if let Some(ev_ts) = ev_ts
                        && cutoff_ms > 0
                        && ev_ts < cutoff_ms
                    {
                        continue;
                    }
                    let method = ev
                        .get("method")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                        .to_string();
                    let dur = ev.get("duration_ms").and_then(Value::as_u64).unwrap_or(0);
                    let ok = ev.get("ok").and_then(Value::as_bool).unwrap_or(true);
                    let dev = ev
                        .get("device_id")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned)
                        .or_else(|| default_dev.clone())
                        .unwrap_or_else(|| "unknown".into());
                    let drv = ev
                        .get("driver")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned)
                        .or_else(|| default_tool_prefix.clone());

                    session_events_counted += 1;
                    total_calls += 1;
                    if !ok {
                        total_errors += 1;
                    }
                    total_duration_ms = total_duration_ms.saturating_add(dur);
                    all_durations.push(dur);

                    let t_acc = tool_map.entry(method).or_default();
                    t_acc.calls += 1;
                    if !ok {
                        t_acc.errors += 1;
                    }
                    t_acc.total_ms = t_acc.total_ms.saturating_add(dur);
                    t_acc.durations.push(dur);

                    let d_acc = dev_map.entry(dev).or_default();
                    if d_acc.driver.is_none() {
                        d_acc.driver = drv;
                    }
                    d_acc.calls += 1;
                    if !ok {
                        d_acc.errors += 1;
                    }
                    d_acc.total_ms = d_acc.total_ms.saturating_add(dur);
                }
            }

            // When a day filter is active and manifest had no timestamp, only count the session
            // if at least one event fell within the requested window.
            if cutoff_ms > 0 && session_ts_ms == 0 && session_events_counted == 0 {
                continue;
            }

            sessions += 1;
            if let Some(ref m) = manifest_val {
                screenshots_captured += m
                    .pointer("/summary/screenshot_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                unchanged_short_circuits += m
                    .pointer("/summary/unchanged_short_circuit_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                deduplicated_screenshots += m
                    .pointer("/summary/deduplicated_screenshot_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                estimated_tokens_saved += m
                    .pointer("/summary/estimated_tokens_saved")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
            }
        }
    }

    let mut by_tool: Vec<ToolUsageStats> = tool_map
        .into_iter()
        .map(|(tool, mut acc)| {
            acc.durations.sort_unstable();
            let p95_ms = percentile_u64(&acc.durations, 95);
            let avg_ms = if acc.calls > 0 {
                (acc.total_ms as f64) / (acc.calls as f64)
            } else {
                0.0
            };
            ToolUsageStats {
                tool,
                calls: acc.calls,
                errors: acc.errors,
                avg_ms: (avg_ms * 10.0).round() / 10.0,
                p95_ms,
                total_ms: acc.total_ms,
            }
        })
        .collect();
    by_tool.sort_by(|a, b| b.calls.cmp(&a.calls).then_with(|| a.tool.cmp(&b.tool)));

    let mut by_device: Vec<DeviceUsageStats> = dev_map
        .into_iter()
        .map(|(device_id, acc)| DeviceUsageStats {
            device_id,
            driver: acc.driver,
            calls: acc.calls,
            errors: acc.errors,
            total_ms: acc.total_ms,
        })
        .collect();
    by_device.sort_by(|a, b| {
        b.calls
            .cmp(&a.calls)
            .then_with(|| a.device_id.cmp(&b.device_id))
    });

    all_durations.sort_unstable();
    let p95_duration_ms = percentile_u64(&all_durations, 95);
    let avg_duration_ms = if total_calls > 0 {
        ((total_duration_ms as f64 / total_calls as f64) * 10.0).round() / 10.0
    } else {
        0.0
    };
    let error_rate_pct = if total_calls > 0 {
        ((total_errors as f64 * 100.0 / total_calls as f64) * 100.0).round() / 100.0
    } else {
        0.0
    };

    UsageReport {
        scanned_roots: roots.iter().map(|r| r.display().to_string()).collect(),
        days,
        sessions,
        total_calls,
        total_errors,
        error_rate_pct,
        total_duration_ms,
        avg_duration_ms,
        p95_duration_ms,
        screenshots_captured,
        unchanged_short_circuits,
        deduplicated_screenshots,
        estimated_tokens_saved,
        by_tool,
        by_device,
    }
}

fn percentile_u64(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len().saturating_sub(1)) * pct).div_ceil(100);
    sorted[idx.min(sorted.len() - 1)]
}

/// Helper to build a lightweight JSON summary of a `UsageReport` for human or MCP formatting.
pub fn usage_summary_json(report: &UsageReport) -> Value {
    json!(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_standard_fips_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn trajectory_config_is_strictly_fail_closed() {
        // Missing both -> None
        assert!(TrajectoryConfig::resolve_with_env(None, |_| None).is_none());

        // Capture=1 without dir -> None
        assert!(
            TrajectoryConfig::resolve_with_env(None, |k| match k {
                TRAJECTORY_CAPTURE_ENV => Some("1".into()),
                _ => None,
            })
            .is_none()
        );

        // Dir set without capture=1 -> None
        assert!(
            TrajectoryConfig::resolve_with_env(None, |k| match k {
                TRAJECTORY_DIR_ENV => Some("/tmp/traj".into()),
                _ => None,
            })
            .is_none()
        );

        // Capture="yes" (non-strict) -> None
        assert!(
            TrajectoryConfig::resolve_with_env(None, |k| match k {
                TRAJECTORY_CAPTURE_ENV => Some("yes".into()),
                TRAJECTORY_DIR_ENV => Some("/tmp/traj".into()),
                _ => None,
            })
            .is_none()
        );

        // Both strict env vars -> enabled
        let cfg = TrajectoryConfig::resolve_with_env(None, |k| match k {
            TRAJECTORY_CAPTURE_ENV => Some("true".into()),
            TRAJECTORY_DIR_ENV => Some("/tmp/iosmux-traj".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(cfg.source, TrajectoryEnableSource::EnvVars);
        assert_eq!(cfg.root_dir, PathBuf::from("/tmp/iosmux-traj"));

        // Explicit CLI flag enables directly
        let cli_cfg =
            TrajectoryConfig::resolve_with_env(Some(Path::new("/tmp/cli-traj")), |_| None).unwrap();
        assert_eq!(cli_cfg.source, TrajectoryEnableSource::CliFlag);
        assert_eq!(cli_cfg.root_dir, PathBuf::from("/tmp/cli-traj"));
    }

    #[test]
    fn trajectory_collector_records_redacts_deduplicates_and_aggregates_usage() {
        let root = std::env::temp_dir().join(format!(
            "iosmux-traj-test-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let cfg = TrajectoryConfig::resolve_with_env(Some(&root), |_| None);
        let collector = TrajectoryCollector::new(cfg, "mcp", "test-agent");
        assert!(collector.is_enabled());

        // 1. Observe step with screenshot
        let img = vec![0xffu8, 0xd8, 0xff, 0xe0, 1, 2, 3, 4];
        collector.record_step(TrajectoryRecordInput {
            source: "mcp".into(),
            method: "iosmux_observe".into(),
            device_id: Some("usb-iphone".into()),
            driver: Some("usb".into()),
            duration_ms: 120,
            mcp_meta: Some(json!({"progressToken": "p1"})),
            request: json!({"device_id": "usb-iphone", "include_image": true}),
            ok: true,
            error_message: None,
            response_bytes: Some(420),
            short_circuited: false,
            response: Some(json!({"rev": "abc123"})),
            inline_image: Some((img.clone(), "image/jpeg".into())),
            runtime_secrets: vec![],
            ..Default::default()
        });

        // 2. Second observe with identical image (deduplicated) + short-circuit
        collector.record_step(TrajectoryRecordInput {
            source: "mcp".into(),
            method: "iosmux_observe".into(),
            device_id: Some("usb-iphone".into()),
            driver: Some("usb".into()),
            duration_ms: 15,
            mcp_meta: None,
            request: json!({"device_id": "usb-iphone"}),
            ok: true,
            error_message: None,
            response_bytes: Some(42),
            short_circuited: true,
            response: None,
            inline_image: Some((img, "image/jpeg".into())),
            runtime_secrets: vec![],
            ..Default::default()
        });

        // 3. Secret type call -> text must be redacted
        collector.record_step(TrajectoryRecordInput {
            source: "mcp".into(),
            method: "iosmux_type".into(),
            device_id: Some("usb-iphone".into()),
            driver: Some("usb".into()),
            duration_ms: 85,
            mcp_meta: None,
            request: json!({
                "device_id": "usb-iphone",
                "text": "my-super-secret-pw",
                "secret": true,
                "api_key": "sk-12345"
            }),
            ok: false,
            error_message: Some("keyboard not focused".into()),
            response_bytes: Some(25),
            short_circuited: false,
            response: None,
            inline_image: None,
            runtime_secrets: vec![],
            ..Default::default()
        });

        collector.finish("shutdown");

        // Cloned collector MUST ignore steps after `finish(...)`.
        let cloned_after_finish = collector.clone();
        cloned_after_finish.record_step(TrajectoryRecordInput {
            source: "mcp".into(),
            method: "iosmux_tap".into(),
            device_id: Some("usb-iphone".into()),
            driver: Some("usb".into()),
            duration_ms: 5,
            mcp_meta: None,
            request: json!({ "label": "LateOrphanStep" }),
            ok: true,
            error_message: None,
            response_bytes: Some(10),
            short_circuited: false,
            response: None,
            inline_image: None,
            runtime_secrets: vec![],
            ..Default::default()
        });

        let st = collector.status();
        assert_eq!(st.step_count, 3);
        assert_eq!(st.error_count, 1);
        assert_eq!(st.artifact_count, 1);

        // Even a collector finished before ever touching disk MUST stay sealed and never init disk.
        let uninit_root = root.join("uninit-finished");
        let uninit_cfg = TrajectoryConfig {
            root_dir: uninit_root.clone(),
            source: TrajectoryEnableSource::CliFlag,
        };
        let uninit_collector = TrajectoryCollector::new(Some(uninit_cfg), "mcp", "uninit-owner");
        uninit_collector.finish("session_released");
        uninit_collector.record_step(TrajectoryRecordInput {
            source: "mcp".into(),
            method: "iosmux_tap".into(),
            device_id: None,
            driver: None,
            duration_ms: 1,
            mcp_meta: None,
            request: json!({}),
            ok: true,
            error_message: None,
            response_bytes: None,
            short_circuited: false,
            response: None,
            inline_image: None,
            runtime_secrets: vec![],
            ..Default::default()
        });
        assert!(!uninit_root.exists());
        assert_eq!(uninit_collector.status().step_count, 0);

        let sess_dir = PathBuf::from(st.session_dir.unwrap());
        let manifest_raw = fs::read_to_string(sess_dir.join("manifest.json")).unwrap();
        let manifest: TrajectoryManifest = serde_json::from_str(&manifest_raw).unwrap();
        assert_eq!(manifest.schema_version, TRAJECTORY_SCHEMA_VERSION);
        assert_eq!(manifest.status, "completed");
        assert_eq!(manifest.summary.deduplicated_screenshot_count, 1);
        assert_eq!(manifest.summary.unchanged_short_circuit_count, 1);
        assert_eq!(manifest.summary.estimated_tokens_saved, 1_850);

        let events_raw = fs::read_to_string(sess_dir.join("events.jsonl")).unwrap();
        assert!(!events_raw.contains("my-super-secret-pw"));
        assert!(!events_raw.contains("sk-12345"));
        assert!(events_raw.contains("[REDACTED]"));

        // Verify `aggregate_usage` reads the session accurately
        let usage = aggregate_usage(std::slice::from_ref(&root), 7);
        assert_eq!(usage.sessions, 1);
        assert_eq!(usage.total_calls, 3);
        assert_eq!(usage.total_errors, 1);
        assert_eq!(usage.screenshots_captured, 1);
        assert_eq!(usage.unchanged_short_circuits, 1);
        assert_eq!(usage.deduplicated_screenshots, 1);
        assert_eq!(usage.estimated_tokens_saved, 1_850);
        assert_eq!(usage.by_tool[0].tool, "iosmux_observe");
        assert_eq!(usage.by_tool[0].calls, 2);
        assert_eq!(usage.by_device[0].device_id, "usb-iphone");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sanitize_json_value_redacts_nested_secret_objects_and_arrays() {
        let payload = json!({
            "steps": [
                { "op": "type", "secret": true, "text": "hunter2", "value": "pin99" },
                { "op": "type", "secret": false, "text": "public-user" }
            ],
            "outer": {
                "secret": true,
                "label": "Passcode",
                "nested": {
                    "text": "nested-secret",
                    "value": "nested-val",
                    "op": "type"
                }
            }
        });
        let sanitized = sanitize_json_value(&payload, false);
        assert_eq!(sanitized["steps"][0]["op"], "type");
        assert_eq!(sanitized["steps"][0]["secret"], true);
        assert_eq!(sanitized["steps"][0]["text"], "[REDACTED]");
        assert_eq!(sanitized["steps"][0]["value"], "[REDACTED]");
        assert_eq!(sanitized["steps"][1]["text"], "public-user");
        assert_eq!(sanitized["outer"]["label"], "Passcode");
        assert_eq!(sanitized["outer"]["nested"]["op"], "type");
        assert_eq!(sanitized["outer"]["nested"]["text"], "[REDACTED]");
        assert_eq!(sanitized["outer"]["nested"]["value"], "[REDACTED]");
    }

    #[test]
    fn aggregate_usage_filters_old_events_without_manifest_timestamp() {
        let root = std::env::temp_dir().join(format!(
            "iosmux-traj-days-test-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let old_sess = root.join("old-session");
        fs::create_dir_all(&old_sess).unwrap();
        let old_ts_utc = "2020-01-01T00:00:00Z";
        fs::write(
            old_sess.join("events.jsonl"),
            format!(
                "{}\n",
                json!({"ts_utc": old_ts_utc, "method": "iosmux_tap", "duration_ms": 10, "ok": true})
            ),
        )
        .unwrap();

        let filtered = aggregate_usage(std::slice::from_ref(&root), 7);
        assert_eq!(filtered.sessions, 0);
        assert_eq!(filtered.total_calls, 0);

        let unfiltered = aggregate_usage(std::slice::from_ref(&root), 0);
        assert_eq!(unfiltered.sessions, 1);
        assert_eq!(unfiltered.total_calls, 1);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn trajectory_redacts_pin_cvv_otp_korean_runtime_secrets_error_and_end_reason() {
        let payload = json!({
            "fields": {
                "PIN": "849201",
                "card_cvv": "731",
                "cvc": "998",
                "otp_code": "123456",
                "2fa": "654321",
                "totp": "111222",
                "mfa": "333444",
                "비밀번호": "KorPass!26",
                "암호": "KorSecret!99",
                "인증번호": "778899",
                "@e4": "AtRefSecret!42",
                "pinch": "keep-non-secret-gesture"
            }
        });
        let runtime_secrets = vec!["AtRefSecret!42".to_string()];
        let sanitized = sanitize_json_value_with_secrets(&payload, false, &runtime_secrets);
        let fields = sanitized["fields"].as_object().unwrap();
        for k in [
            "PIN",
            "card_cvv",
            "cvc",
            "otp_code",
            "2fa",
            "totp",
            "mfa",
            "비밀번호",
            "암호",
            "인증번호",
            "@e4",
        ] {
            assert_eq!(fields[k], "[REDACTED]", "key `{k}` must be redacted");
        }
        assert_eq!(fields["pinch"], "keep-non-secret-gesture");

        // Verify error_message and end_reason are also sanitized on disk.
        let root = std::env::temp_dir().join(format!(
            "iosmux-traj-secret-scrub-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let cfg = TrajectoryConfig::resolve_with_env(Some(&root), |_| None);
        let collector = TrajectoryCollector::new(cfg, "mcp", "test-agent");
        collector.record_step(TrajectoryRecordInput {
            source: "mcp".into(),
            method: "iosmux_gesture".into(),
            device_id: Some("sim-1".into()),
            driver: Some("sim".into()),
            duration_ms: 10,
            mcp_meta: None,
            request: json!({"action": "set_value", "ref_id": "@e4", "value": "AtRefSecret!42"}),
            ok: false,
            error_message: Some(
                "failed typing AtRefSecret!42 with Bearer TokLeak!88 in auth header".into(),
            ),
            response_bytes: Some(40),
            short_circuited: false,
            response: Some(json!({"preview": "echo AtRefSecret!42"})),
            inline_image: None,
            runtime_secrets: vec!["AtRefSecret!42".into()],
            ..Default::default()
        });
        collector.finish("aborted after AtRefSecret!42 with Bearer EndTok!99");

        let sess_dir = PathBuf::from(collector.status().session_dir.unwrap());
        let events = fs::read_to_string(sess_dir.join("events.jsonl")).unwrap();
        assert!(!events.contains("AtRefSecret!42"));
        assert!(!events.contains("TokLeak!88"));
        assert!(events.contains("[REDACTED]"));

        let manifest = fs::read_to_string(sess_dir.join("manifest.json")).unwrap();
        assert!(!manifest.contains("AtRefSecret!42"));
        assert!(!manifest.contains("EndTok!99"));
        assert!(manifest.contains("[REDACTED]"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn scrub_text_secrets_handles_bearer_multi_space_tab_and_descending_secret_length() {
        // Multi-space, tab, and mixed horizontal whitespace after `Bearer` must be redacted.
        let s = scrub_text_secrets(
            "hdr1: Bearer  DoubleSpaceTok!1; hdr2: Bearer\tTabTok!2; hdr3: bearer \t MixedTok!3",
            &[],
        );
        assert!(
            !s.contains("DoubleSpaceTok!1"),
            "leaked multi-space token: {s}"
        );
        assert!(!s.contains("TabTok!2"), "leaked tab token: {s}");
        assert!(!s.contains("MixedTok!3"), "leaked mixed-ws token: {s}");
        assert_eq!(
            s,
            "hdr1: Bearer  [REDACTED]; hdr2: Bearer\t[REDACTED]; hdr3: bearer \t [REDACTED]"
        );

        // Shorter secret sharing a prefix must not prevent redaction of a longer secret,
        // and trivial 1-char secrets must be ignored so normal prose is not corrupted.
        let secrets = vec![
            "a".to_string(),
            "pass".to_string(),
            "password12345".to_string(),
            "pass".to_string(),
        ];
        let scrubbed = scrub_text_secrets("alpha entered password12345 and pass", &secrets);
        assert_eq!(scrubbed, "alpha entered [REDACTED] and [REDACTED]");
    }

    #[test]
    fn drop_finalizes_active_manifest_idempotently_and_clones_do_not_prematurely_close() {
        let root = std::env::temp_dir().join(format!(
            "iosmux-traj-drop-test-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let cfg = TrajectoryConfig::resolve_with_env(Some(&root), |_| None);
        let sess_dir: PathBuf;
        {
            let collector = TrajectoryCollector::new(cfg, "mcp", "drop-agent");
            sess_dir = PathBuf::from(collector.status().session_dir.unwrap());

            // Dropping a temporary clone must NOT finalize the live collector.
            {
                let temp_clone = collector.clone();
                temp_clone.record_step(TrajectoryRecordInput {
                    source: "mcp".into(),
                    method: "iosmux_tap".into(),
                    device_id: Some("sim-1".into()),
                    request: json!({"text": "Continue"}),
                    ok: true,
                    ..Default::default()
                });
            }

            assert!(!collector.is_finished());
            let active_manifest: TrajectoryManifest =
                serde_json::from_str(&fs::read_to_string(sess_dir.join("manifest.json")).unwrap())
                    .unwrap();
            assert_eq!(active_manifest.status, "active");
            assert!(active_manifest.lock.ended_at_utc.is_none());

            // Second step after clone drop must still record cleanly.
            collector.record_step(TrajectoryRecordInput {
                source: "mcp".into(),
                method: "iosmux_tap".into(),
                device_id: Some("sim-1".into()),
                request: json!({"text": "Done"}),
                ok: true,
                ..Default::default()
            });
            // Drop `collector` without explicit `finish(...)`.
        }

        let dropped_manifest: TrajectoryManifest =
            serde_json::from_str(&fs::read_to_string(sess_dir.join("manifest.json")).unwrap())
                .unwrap();
        assert_eq!(dropped_manifest.status, "completed");
        assert!(dropped_manifest.lock.ended_at_ms.is_some());
        assert!(dropped_manifest.lock.ended_at_utc.is_some());
        assert_eq!(dropped_manifest.lock.end_reason.as_deref(), Some("drop"));
        assert_eq!(dropped_manifest.summary.step_count, 2);

        // Explicit finish followed by Drop must preserve original end_reason (idempotent).
        let explicit_root = root.join("explicit");
        let explicit_dir: PathBuf;
        {
            let explicit_cfg = TrajectoryConfig::resolve_with_env(Some(&explicit_root), |_| None);
            let collector = TrajectoryCollector::new(explicit_cfg, "mcp", "explicit-agent");
            explicit_dir = PathBuf::from(collector.status().session_dir.unwrap());
            collector.record_step(TrajectoryRecordInput {
                source: "mcp".into(),
                method: "iosmux_tap".into(),
                request: json!({"text": "Ok"}),
                ok: true,
                ..Default::default()
            });
            collector.finish("shutdown");
        }
        let explicit_manifest: TrajectoryManifest =
            serde_json::from_str(&fs::read_to_string(explicit_dir.join("manifest.json")).unwrap())
                .unwrap();
        assert_eq!(explicit_manifest.status, "completed");
        assert_eq!(
            explicit_manifest.lock.end_reason.as_deref(),
            Some("shutdown")
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn deduplicated_screenshots_ax_json_artifacts_and_failed_observe_count_accuracy() {
        let root = std::env::temp_dir().join(format!(
            "iosmux-traj-artifacts-test-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let cfg = TrajectoryConfig::resolve_with_env(Some(&root), |_| None);
        let collector = TrajectoryCollector::new(cfg, "mcp", "test-agent");
        let sess_dir = PathBuf::from(collector.status().session_dir.unwrap());

        let img_a = vec![0x89, b'P', b'N', b'G', 1, 2, 3, 4];
        let img_b = vec![0xff, 0xd8, 0xff, 0xe0, 9, 8, 7, 6];
        let ax_a = json!({"rev": "rev-aaa", "front_bundle_id": "com.example.App", "nodes": [{"ref_id": "@e1", "label": "Login"}]});

        // 1. Failed observe MUST NOT increment ax_snapshot_count or write AX artifact (#052).
        collector.record_step(TrajectoryRecordInput {
            source: "mcp".into(),
            method: "iosmux_observe".into(),
            device_id: Some("sim-1".into()),
            request: json!({"device_id": "sim-1"}),
            ok: false,
            error_message: Some("simulator offline".into()),
            ax_snapshot_json: Some(ax_a.clone()),
            ..Default::default()
        });

        // 2. Successful observe writes both screenshot AND full AX JSON artifact.
        collector.record_step(TrajectoryRecordInput {
            source: "mcp".into(),
            method: "iosmux_observe".into(),
            device_id: Some("sim-1".into()),
            request: json!({"device_id": "sim-1", "include_image": true}),
            ok: true,
            inline_image: Some((img_a.clone(), "image/png".into())),
            ax_snapshot_json: Some(ax_a.clone()),
            observation_id: Some("obs_1_rev-aaa".into()),
            rev_after: Some("rev-aaa".into()),
            foreground_app: Some("com.example.App".into()),
            ..Default::default()
        });

        // 3. Different screenshot in between (step 3).
        collector.record_step(TrajectoryRecordInput {
            source: "mcp".into(),
            method: "iosmux_exec".into(),
            device_id: Some("sim-1".into()),
            request: json!({"action": "screenshot", "out_path": "/tmp/shot.png", "include_image": false}),
            ok: true,
            extra_images: vec![(img_b.clone(), "image/jpeg".into())],
            ..Default::default()
        });

        // 4. Returning to img_a + ax_a deduplicates against step 2 AND records artifact refs with `deduplicated: true`!
        collector.record_step(TrajectoryRecordInput {
            source: "mcp".into(),
            method: "iosmux_observe".into(),
            device_id: Some("sim-1".into()),
            request: json!({"device_id": "sim-1", "include_image": true}),
            ok: true,
            extra_images: vec![(img_a.clone(), "image/png".into())],
            ax_snapshot_json: Some(ax_a.clone()),
            pre_observation_id: Some("obs_1_rev-aaa".into()),
            observation_id: Some("obs_2_rev-aaa".into()),
            rev_before: Some("rev-aaa".into()),
            rev_after: Some("rev-aaa".into()),
            screen_changed: Some(false),
            ..Default::default()
        });

        collector.finish("shutdown");

        let manifest: TrajectoryManifest =
            serde_json::from_str(&fs::read_to_string(sess_dir.join("manifest.json")).unwrap())
                .unwrap();
        assert_eq!(manifest.summary.step_count, 4);
        assert_eq!(manifest.summary.error_count, 1);
        assert_eq!(
            manifest.summary.ax_snapshot_count, 2,
            "failed observe must not increment ax_snapshot_count"
        );
        assert_eq!(manifest.summary.screenshot_count, 2);
        assert_eq!(manifest.summary.deduplicated_screenshot_count, 1);
        assert_eq!(manifest.summary.deduplicated_ax_count, 1);
        assert_eq!(manifest.summary.artifact_count, 3); // img_a + ax_a + img_b

        let lines: Vec<TrajectoryStep> = fs::read_to_string(sess_dir.join("events.jsonl"))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 4);
        assert!(lines[0].artifacts.is_empty());

        // Step 2 has screenshot + ax_tree (both non-deduplicated), and files exist on disk.
        let step2_img = lines[1]
            .artifacts
            .iter()
            .find(|a| a.kind == "screenshot")
            .unwrap();
        let step2_ax = lines[1]
            .artifacts
            .iter()
            .find(|a| a.kind == "ax_tree")
            .unwrap();
        assert!(!step2_img.deduplicated);
        assert!(!step2_ax.deduplicated);
        assert!(sess_dir.join(&step2_img.path).is_file());
        assert!(sess_dir.join(&step2_ax.path).is_file());
        let saved_ax: Value =
            serde_json::from_str(&fs::read_to_string(sess_dir.join(&step2_ax.path)).unwrap())
                .unwrap();
        assert_eq!(saved_ax["rev"], "rev-aaa");

        // Step 4 reuses exact path & sha256 from step 2 with `deduplicated: true`.
        let step4_img = lines[3]
            .artifacts
            .iter()
            .find(|a| a.kind == "screenshot")
            .unwrap();
        let step4_ax = lines[3]
            .artifacts
            .iter()
            .find(|a| a.kind == "ax_tree")
            .unwrap();
        assert!(step4_img.deduplicated);
        assert_eq!(step4_img.path, step2_img.path);
        assert_eq!(step4_img.sha256, step2_img.sha256);
        assert!(step4_ax.deduplicated);
        assert_eq!(step4_ax.path, step2_ax.path);
        assert_eq!(step4_ax.sha256, step2_ax.sha256);
        assert_eq!(lines[3].screen_changed, Some(false));
        assert_eq!(
            lines[3].pre_observation_id.as_deref(),
            Some("obs_1_rev-aaa")
        );
        assert_eq!(lines[3].observation_id.as_deref(), Some("obs_2_rev-aaa"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn discovery_only_session_leaves_no_directory_while_substantive_flushes_buffered_steps() {
        let root = std::env::temp_dir().join(format!(
            "iosmux-traj-discovery-test-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));

        // 1. Discovery-only session creates ZERO directory on disk, even after finish + Drop.
        let disc_root = root.join("discovery-only");
        {
            let cfg = TrajectoryConfig::resolve_with_env(Some(&disc_root), |_| None);
            let collector = TrajectoryCollector::new(cfg, "mcp", "disc-agent");
            collector.record_step(TrajectoryRecordInput {
                source: "mcp".into(),
                method: "iosmux_devices".into(),
                request: json!({"action": "devices"}),
                ok: true,
                ..Default::default()
            });
            collector.record_step(TrajectoryRecordInput {
                source: "mcp".into(),
                method: "iosmux_session".into(),
                request: json!({"action": "lease_list"}),
                ok: true,
                ..Default::default()
            });
            collector.record_step(TrajectoryRecordInput {
                source: "mcp".into(),
                method: "iosmux_doctor".into(),
                request: json!({}),
                ok: true,
                ..Default::default()
            });
            collector.finish("shutdown");
        }
        assert!(
            !disc_root.exists(),
            "discovery-only session must not create any trajectory directory on disk"
        );

        // 2. Discovery calls followed by a substantive call materialize and flush in order.
        let sub_root = root.join("substantive");
        let cfg = TrajectoryConfig::resolve_with_env(Some(&sub_root), |_| None);
        let collector = TrajectoryCollector::new(cfg, "mcp", "sub-agent");
        let sess_dir = PathBuf::from(collector.status().session_dir.unwrap());

        collector.record_step(TrajectoryRecordInput {
            source: "mcp".into(),
            method: "iosmux_devices".into(),
            request: json!({"action": "devices"}),
            ok: true,
            ..Default::default()
        });
        collector.record_step(TrajectoryRecordInput {
            source: "mcp".into(),
            method: "iosmux_session".into(),
            request: json!({"action": "lease_list"}),
            ok: true,
            ..Default::default()
        });
        assert!(
            !sess_dir.exists(),
            "directory must stay unmaterialized before substantive interaction"
        );

        collector.record_step(TrajectoryRecordInput {
            source: "mcp".into(),
            method: "iosmux_observe".into(),
            device_id: Some("sim-1".into()),
            request: json!({"device_id": "sim-1"}),
            ok: true,
            ..Default::default()
        });
        assert!(sess_dir.exists());
        collector.finish("shutdown");

        let steps: Vec<TrajectoryStep> = fs::read_to_string(sess_dir.join("events.jsonl"))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(steps.len(), 3);
        assert_eq!(steps[0].seq, 1);
        assert_eq!(steps[0].method, "iosmux_devices");
        assert_eq!(steps[1].seq, 2);
        assert_eq!(steps[1].method, "iosmux_session");
        assert_eq!(steps[2].seq, 3);
        assert_eq!(steps[2].method, "iosmux_observe");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn atomic_manifest_updates_never_expose_truncated_json_and_leave_no_tmp_files() {
        let root = std::env::temp_dir().join(format!(
            "iosmux-traj-atomic-manifest-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let cfg = TrajectoryConfig::resolve_with_env(Some(&root), |_| None);
        let collector = TrajectoryCollector::new(cfg, "mcp", "atomic-agent");
        let sess_dir = PathBuf::from(collector.status().session_dir.unwrap());

        // Materialize initial manifest before launching the concurrent reader thread.
        collector.record_step(TrajectoryRecordInput {
            source: "mcp".into(),
            method: "iosmux_tap".into(),
            device_id: Some("sim-atomic".into()),
            request: json!({"x": 10, "y": 20}),
            ok: true,
            ..Default::default()
        });

        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_reader = Arc::clone(&stop);
        let manifest_path = sess_dir.join("manifest.json");
        let reader = std::thread::spawn(move || {
            let mut reads = 0u64;
            while !stop_reader.load(Ordering::Relaxed) {
                if let Ok(raw) = fs::read_to_string(&manifest_path) {
                    assert!(
                        !raw.is_empty(),
                        "concurrent reader observed 0-byte manifest.json!"
                    );
                    let parsed: TrajectoryManifest =
                        serde_json::from_str(&raw).unwrap_or_else(|e| {
                            panic!("concurrent reader observed invalid manifest.json: {e}: {raw}")
                        });
                    assert_eq!(parsed.schema_version, TRAJECTORY_SCHEMA_VERSION);
                    reads += 1;
                }
            }
            reads
        });

        for i in 0..30u64 {
            collector.record_step(TrajectoryRecordInput {
                source: "mcp".into(),
                method: "iosmux_tap".into(),
                device_id: Some("sim-atomic".into()),
                duration_ms: i,
                request: json!({"x": i, "y": i}),
                ok: true,
                ..Default::default()
            });
        }
        collector.finish("shutdown");
        stop.store(true, Ordering::Relaxed);
        let observed_reads = reader.join().expect("reader thread must not panic");
        assert!(
            observed_reads > 0,
            "reader should have observed manifest updates"
        );

        // Zero leftover `.tmp` files in session_dir.
        for ent in fs::read_dir(&sess_dir).unwrap().flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            assert!(
                !name.contains(".tmp."),
                "leftover temp file found in session dir: {name}"
            );
        }

        // Verify final manifest and strict Unix permissions.
        let final_manifest: TrajectoryManifest =
            serde_json::from_str(&fs::read_to_string(sess_dir.join("manifest.json")).unwrap())
                .unwrap();
        assert_eq!(final_manifest.status, "completed");
        assert_eq!(final_manifest.summary.step_count, 31);
        assert_eq!(final_manifest.summary.write_error_count, 0);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&sess_dir).unwrap().permissions().mode() & 0o777;
            let art_mode = fs::metadata(sess_dir.join("artifacts"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let man_mode = fs::metadata(sess_dir.join("manifest.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let ev_mode = fs::metadata(sess_dir.join("events.jsonl"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(art_mode, 0o700);
            assert_eq!(man_mode, 0o600);
            assert_eq!(ev_mode, 0o600);
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn events_append_failure_does_not_increment_step_count_or_claim_clean_completed() {
        let root = std::env::temp_dir().join(format!(
            "iosmux-traj-append-fail-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let cfg = TrajectoryConfig::resolve_with_env(Some(&root), |_| None);
        let collector = TrajectoryCollector::new(cfg, "mcp", "fail-agent");
        let sess_dir = PathBuf::from(collector.status().session_dir.unwrap());

        // Step 1 succeeds normally.
        collector.record_step(TrajectoryRecordInput {
            source: "mcp".into(),
            method: "iosmux_tap".into(),
            device_id: Some("sim-fail".into()),
            duration_ms: 10,
            request: json!({"x": 1, "y": 2}),
            ok: true,
            ..Default::default()
        });
        assert_eq!(collector.status().step_count, 1);

        // Induce a deterministic, portable events.jsonl append failure (replace file with a directory).
        let events_path = sess_dir.join("events.jsonl");
        let saved_events = fs::read(&events_path).unwrap();
        fs::remove_file(&events_path).unwrap();
        fs::create_dir(&events_path).unwrap();

        // Step 2 MUST fail to append and MUST NOT increment step_count or consume seq=2.
        collector.record_step(TrajectoryRecordInput {
            source: "mcp".into(),
            method: "iosmux_tap".into(),
            device_id: Some("sim-fail".into()),
            duration_ms: 25,
            request: json!({"x": 3, "y": 4}),
            ok: true,
            ..Default::default()
        });
        assert_eq!(
            collector.status().step_count,
            1,
            "failed events.jsonl append must NOT increment step_count"
        );
        let mid_manifest: TrajectoryManifest =
            serde_json::from_str(&fs::read_to_string(sess_dir.join("manifest.json")).unwrap())
                .unwrap();
        assert_eq!(mid_manifest.summary.step_count, 1);
        assert_eq!(mid_manifest.summary.write_error_count, 1);
        assert_eq!(mid_manifest.summary.total_duration_ms, 10);

        // Restore events.jsonl and verify the next step commits with seq=2 (no phantom gap).
        fs::remove_dir(&events_path).unwrap();
        fs::write(&events_path, &saved_events).unwrap();

        collector.record_step(TrajectoryRecordInput {
            source: "mcp".into(),
            method: "iosmux_tap".into(),
            device_id: Some("sim-fail".into()),
            duration_ms: 15,
            request: json!({"x": 5, "y": 6}),
            ok: true,
            ..Default::default()
        });
        collector.finish("shutdown");

        let final_manifest: TrajectoryManifest =
            serde_json::from_str(&fs::read_to_string(sess_dir.join("manifest.json")).unwrap())
                .unwrap();
        assert_eq!(final_manifest.summary.step_count, 2);
        assert_eq!(final_manifest.summary.write_error_count, 1);
        assert_eq!(
            final_manifest.status, "completed_with_errors",
            "manifest with write errors must not claim clean completed"
        );

        let lines: Vec<TrajectoryStep> = fs::read_to_string(&events_path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].seq, 1);
        assert_eq!(lines[1].seq, 2);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn record_step_samples_timestamp_before_acquiring_collector_mutex() {
        let root = std::env::temp_dir().join(format!(
            "iosmux-traj-ts-prelock-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let cfg = TrajectoryConfig::resolve_with_env(Some(&root), |_| None);
        let collector = TrajectoryCollector::new(cfg, "mcp", "ts-agent");
        let sess_dir = PathBuf::from(collector.status().session_dir.unwrap());

        // Hold the internal collector mutex to simulate slow disk I/O by an earlier caller.
        let inner = collector.inner.as_ref().unwrap().clone();
        let guard = inner.lock().unwrap();

        let worker_collector = collector.clone();
        let handle = std::thread::spawn(move || {
            worker_collector.record_step(TrajectoryRecordInput {
                source: "mcp".into(),
                method: "iosmux_tap".into(),
                device_id: Some("sim-ts".into()),
                request: json!({"x": 10, "y": 20}),
                ok: true,
                ..Default::default()
            });
        });

        // Give worker thread time to sample `Utc::now()` and block on `inner.lock()`.
        std::thread::sleep(std::time::Duration::from_millis(80));
        let lock_release_ms = Utc::now().timestamp_millis().max(0) as u64;
        drop(guard);
        handle.join().unwrap();
        collector.finish("shutdown");

        let steps: Vec<TrajectoryStep> = fs::read_to_string(sess_dir.join("events.jsonl"))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(steps.len(), 1);
        assert!(
            steps[0].ts_ms <= lock_release_ms.saturating_sub(10),
            "expected pre-lock ts_ms ({}) to precede lock_release_ms ({}) by >=10ms",
            steps[0].ts_ms,
            lock_release_ms
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn clean_pixel_companion_and_resolved_target_are_archived_and_scrubbed() {
        let root = std::env::temp_dir().join(format!(
            "iosmux-traj-clean-resolved-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let cfg = TrajectoryConfig::resolve_with_env(Some(&root), |_| None);
        let collector = TrajectoryCollector::new(cfg, "mcp", "clean-agent");
        let sess_dir = PathBuf::from(collector.status().session_dir.unwrap());

        let annotated_bytes = vec![0xff, 0xd8, 0xff, 0xe0, 10, 20, 30, 40];
        let clean_bytes = vec![0x89, b'P', b'N', b'G', 50, 60, 70, 80];
        collector.record_step(TrajectoryRecordInput {
            source: "mcp".into(),
            method: "iosmux_observe".into(),
            device_id: Some("sim-clean".into()),
            request: json!({"include_image": true, "annotate": true}),
            ok: true,
            inline_image: Some((annotated_bytes, "image/jpeg".into())),
            clean_images: vec![(clean_bytes, "image/png".into())],
            ..Default::default()
        });

        collector.record_step(TrajectoryRecordInput {
            source: "mcp".into(),
            method: "iosmux_tap".into(),
            device_id: Some("sim-clean".into()),
            request: json!({"ref_id": "@e1"}),
            ok: true,
            resolved_target: Some(ResolvedTapTarget {
                x: Some(120.5),
                y: Some(240.0),
                bounds: Some(crate::types::RectF32 {
                    x: 20.0,
                    y: 220.0,
                    w: 201.0,
                    h: 40.0,
                }),
                ref_id: Some("@e1".into()),
                selector: None,
                node_id: Some("confirm_btn".into()),
                role: Some("button".into()),
                label: Some("Confirm example-test-placeholder".into()),
                source: "ax_frame_center".into(),
            }),
            runtime_secrets: vec!["example-test-placeholder".into()],
            ..Default::default()
        });
        collector.finish("shutdown");

        let steps: Vec<TrajectoryStep> = fs::read_to_string(sess_dir.join("events.jsonl"))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(steps.len(), 2);

        let shot = steps[0]
            .artifacts
            .iter()
            .find(|a| a.kind == "screenshot")
            .expect("annotated screenshot artifact must exist");
        let clean = steps[0]
            .artifacts
            .iter()
            .find(|a| a.kind == "screenshot_clean")
            .expect("clean companion artifact must exist");
        assert_ne!(shot.sha256, clean.sha256);
        assert_ne!(shot.path, clean.path);
        assert!(sess_dir.join(&shot.path).is_file());
        assert!(sess_dir.join(&clean.path).is_file());

        let rt = steps[1]
            .resolved_target
            .as_ref()
            .expect("resolved_target receipt must be persisted");
        assert_eq!(rt.x, Some(120.5));
        assert_eq!(rt.y, Some(240.0));
        assert_eq!(rt.ref_id.as_deref(), Some("@e1"));
        assert_eq!(rt.source, "ax_frame_center");
        assert_eq!(rt.label.as_deref(), Some("Confirm [REDACTED]"));

        let _ = fs::remove_dir_all(&root);
    }
}
