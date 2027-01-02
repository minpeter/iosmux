// MIT License — Copyright (c) 2026 minpeter
//
// Remote Hybrid Cloudflare Durable Objects + Bare-Metal Linux `x86sim` + CF Containers Burst
// driver (`driver = "fleet"`) for `iosmux`.
//
// Communicates strictly over HTTPS/HTTP JSON & binary streams with `FleetCoordinatorDO`
// (`infra/cf-do-fleet/worker/src/index.ts`), which proxies slot-scoped data-plane actions
// (`ALL /proxy/:leaseId/slot/:slotId/*`) to the leased bare-metal `node-agent` or
// `BurstSimulatorContainer` without linking any GPL code.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use chrono::Utc;
use iosmux_core::config::validate_fleet_coordinator_url;
use iosmux_core::{
    AppArtifact, Appearance, AxSnapshot, DeviceConfig, DeviceKind, DriverCapabilities, FrameMeta,
    HealthReport, HealthStatus, IosDriver, IosmuxError, KeyAction, RecoverResult,
    ResolvedTapTarget, Result, ScrollDir, Selector, SettleResult, TapTarget, X86SimFidelity,
    pack_app_to_ipa, scrub_secret,
};
use iosmux_driver_x86sim::{extract_bundle_id, parse_wait_still_output, parse_x86sim_snapshot};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Method, Response, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Mutex;

/// Maximum artifact size uploaded via `POST /proxy/:leaseId/slot/:slotId/install` (100 MiB, matching CF Workers cap).
const MAX_INSTALL_UPLOAD_BYTES: u64 = 100 * 1024 * 1024;
/// Maximum JSON response body size accepted from coordinator/node-agent (8 MiB).
const MAX_JSON_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
/// Maximum PNG screenshot response body size accepted from node-agent (32 MiB).
const MAX_SCREENSHOT_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
/// Default coordinator fleet namespace when `fleet_id` is omitted.
const DEFAULT_FLEET_ID: &str = "global-fleet";
/// Minimum lease TTL requested from `FleetCoordinatorDO` (seconds).
const MIN_FLEET_TTL_SECS: u64 = 30;
/// Maximum lease TTL requested from `FleetCoordinatorDO` (seconds).
const MAX_FLEET_TTL_SECS: u64 = 3600;
/// Minimum client acquire timeout (seconds), matching the DO burst wake budget.
const CLIENT_ACQUIRE_TIMEOUT_SECS: u64 = 360;
/// Header name carrying the coordinator fleet namespace.
const HEADER_FLEET_ID: &str = "x-fleet-id";
/// Optional response headers from `/slot/:id/screenshot` carrying device point geometry and scale.
const HEADER_SCREEN_POINT_WIDTH: &str = "x-screen-point-width";
const HEADER_SCREEN_POINT_HEIGHT: &str = "x-screen-point-height";
const HEADER_SCREEN_SCALE: &str = "x-screen-scale";
/// Default maximum pixel scale used for `X86SimFidelity::Fast`.
const FIDELITY_FAST_MAX_SCALE: u8 = 2;
/// Lease-invalid error codes from `FleetCoordinatorDO` / `node-agent` / `BurstSimulatorContainer`
/// that clear cached local lease state.
const STALE_LEASE_CODES: [&str; 9] = [
    "LEASE_NOT_FOUND",
    "LEASE_EXPIRED",
    "LEASE_MISMATCH",
    "LEASE_NOT_ACTIVE",
    "LEASE_BACKEND_LOST",
    "STALE_FENCE_TOKEN",
    "CONTAINER_NOT_RUNNING",
    "SLOT_NOT_FOUND",
    "SLOT_MISMATCH",
];

static IDEMPOTENCY_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Active remote lease metadata cached in memory and persisted across short-lived CLI processes.
/// Never stores secret bearer tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveFleetLease {
    pub lease_id: String,
    pub node_id: String,
    pub slot_id: String,
    pub tier: String,
    pub expires_at_ms: u64,
    pub acquired_at_ms: u64,
    pub bundle_id: Option<String>,
    pub fleet_url: String,
    pub fleet_id: String,
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

enum RequestBody<'a> {
    None,
    Json(&'a Value),
    Bytes(Vec<u8>),
}

struct FleetRequest<'a> {
    method: Method,
    url: &'a str,
    timeout: Duration,
    extra_headers: Option<HeaderMap>,
    body: RequestBody<'a>,
    redact_secret: Option<&'a str>,
    cmd_desc: &'a str,
}

/// Remote `IosDriver` client backed by `infra/cf-do-fleet` (`FleetCoordinatorDO`).
pub struct FleetDriver {
    cfg: DeviceConfig,
    client: Client,
    lease: Arc<Mutex<Option<ActiveFleetLease>>>,
    lease_state_dir: Option<PathBuf>,
    /// Cached `(point_width, point_height, scale)` reported by `/screenshot` headers or `/status`.
    screen_geometry: Arc<Mutex<Option<(f32, f32, f32)>>>,
}

impl fmt::Debug for FleetDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FleetDriver")
            .field("id", &self.cfg.id)
            .field("kind", &self.cfg.kind)
            .field("fleet_url", &self.cfg.fleet_url)
            .field("fleet_id", &self.fleet_id())
            .field("token", &"[REDACTED]")
            .finish()
    }
}

impl FleetDriver {
    pub fn new(cfg: DeviceConfig) -> Self {
        let client = build_http_client();
        Self {
            cfg,
            client,
            lease: Arc::new(Mutex::new(None)),
            lease_state_dir: None,
            screen_geometry: Arc::new(Mutex::new(None)),
        }
    }

    /// Override the directory used to persist active lease metadata across CLI invocations.
    pub fn with_lease_state_dir(mut self, dir: PathBuf) -> Self {
        self.lease_state_dir = Some(dir);
        self
    }

    fn fleet_id(&self) -> String {
        self.cfg
            .fleet_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_FLEET_ID)
            .to_string()
    }

    fn base_url(&self) -> Result<String> {
        let raw = self
            .cfg
            .fleet_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                IosmuxError::Config(format!(
                    "fleet device `{}` missing `fleet_url`",
                    self.cfg.id
                ))
            })?;
        validate_fleet_coordinator_url(&self.cfg.id, raw, self.cfg.fleet_allow_insecure_http)?;
        Ok(raw.trim_end_matches('/').to_string())
    }

    fn resolve_token(&self) -> Result<String> {
        if let Some(tok) = self
            .cfg
            .fleet_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Ok(tok.to_string());
        }
        if let Some(env_name) = self
            .cfg
            .fleet_token_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && let Ok(val) = std::env::var(env_name)
        {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.to_string());
            }
        }
        for fallback in ["IOSMUX_FLEET_TOKEN", "FLEET_API_TOKEN"] {
            if let Ok(val) = std::env::var(fallback) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    return Ok(trimmed.to_string());
                }
            }
        }
        let hint = self
            .cfg
            .fleet_token_env
            .as_deref()
            .unwrap_or("IOSMUX_FLEET_TOKEN or FLEET_API_TOKEN");
        Err(IosmuxError::Config(format!(
            "fleet device `{}` missing API bearer token (set `{hint}` or `fleet_token`)",
            self.cfg.id
        )))
    }

    fn owner_label(&self) -> String {
        if let Some(owner) = self
            .cfg
            .fleet_owner
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return owner.to_string();
        }
        let host = std::env::var("HOSTNAME")
            .ok()
            .map(|h| h.trim().to_string())
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| "local".to_string());
        format!("iosmux:{host}:{}", self.cfg.id)
    }

    fn ttl_secs(&self) -> u64 {
        self.cfg
            .fleet_ttl_secs
            .clamp(MIN_FLEET_TTL_SECS, MAX_FLEET_TTL_SECS)
    }

    fn command_timeout(&self) -> Duration {
        Duration::from_secs(self.cfg.timeout_secs.max(15))
    }

    fn acquire_timeout(&self) -> Duration {
        // Cold boots (180s), warm burst snapshots (240s), and cold R2 hydration wakes (360s)
        // need a client acquire timeout that stays >= the DO burst wake dispatch budget.
        self.command_timeout()
            .max(Duration::from_secs(CLIENT_ACQUIRE_TIMEOUT_SECS))
    }

    fn default_fidelity_scale(&self) -> f32 {
        default_scale_for_fidelity(self.cfg.fidelity, self.cfg.pixel_density)
    }

    async fn effective_scale(&self) -> f32 {
        if let Some((_, _, scale)) = *self.screen_geometry.lock().await
            && scale.is_finite()
            && scale > 0.0
        {
            return scale;
        }
        self.default_fidelity_scale()
    }

    async fn update_screen_geometry(
        &self,
        point_width: Option<f32>,
        point_height: Option<f32>,
        scale: Option<f32>,
    ) {
        if point_width.is_none() && point_height.is_none() && scale.is_none() {
            return;
        }
        let mut guard = self.screen_geometry.lock().await;
        let (cur_w, cur_h, cur_s) = guard.unwrap_or((0.0, 0.0, 0.0));
        let next_w = point_width.unwrap_or(cur_w);
        let next_h = point_height.unwrap_or(cur_h);
        let next_s = scale.unwrap_or(cur_s);
        if next_s > 0.0 || (next_w > 0.0 && next_h > 0.0) {
            *guard = Some((next_w, next_h, next_s));
        }
    }

    async fn update_screen_geometry_from_headers(&self, headers: &HeaderMap) {
        let pw = parse_positive_f32_header(headers, HEADER_SCREEN_POINT_WIDTH);
        let ph = parse_positive_f32_header(headers, HEADER_SCREEN_POINT_HEIGHT);
        let scale = parse_positive_f32_header(headers, HEADER_SCREEN_SCALE);
        self.update_screen_geometry(pw, ph, scale).await;
    }

    async fn update_screen_geometry_from_json(&self, payload: &Value) {
        if let Some((pw, ph, scale)) = extract_screen_geometry_from_json(payload) {
            self.update_screen_geometry(pw, ph, scale).await;
        }
    }

    fn state_dir_path(&self) -> PathBuf {
        self.lease_state_dir.clone().unwrap_or_else(|| {
            if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR")
                && !runtime_dir.trim().is_empty()
            {
                return PathBuf::from(runtime_dir)
                    .join("iosmux")
                    .join("fleet-leases");
            }
            std::env::temp_dir().join(format!("iosmux-fleet-leases-{}", current_uid()))
        })
    }

    fn state_file_path(&self) -> PathBuf {
        self.state_dir_path()
            .join(format!("{}.json", sanitize_state_filename(&self.cfg.id)))
    }

    fn lock_file_path(&self) -> PathBuf {
        self.state_dir_path()
            .join(format!("{}.lock", sanitize_state_filename(&self.cfg.id)))
    }

    /// Acquire cross-process exclusive advisory lock (`flock`) on a sibling `.lock` file
    /// without blocking the Tokio runtime worker threads.
    async fn acquire_lease_file_lock(&self) -> Option<LeaseFileLock> {
        let dir = self.state_dir_path();
        let lock_path = self.lock_file_path();
        tokio::task::spawn_blocking(move || {
            ensure_safe_state_dir_sync(&dir)?;
            LeaseFileLock::lock(&lock_path)
        })
        .await
        .ok()
        .flatten()
    }

    async fn load_persisted_lease(
        &self,
        base_url: &str,
        fleet_id: &str,
    ) -> Option<ActiveFleetLease> {
        let dir = self.state_dir_path();
        let path = self.state_file_path();
        let base_url = base_url.to_owned();
        let fleet_id = fleet_id.to_owned();
        tokio::task::spawn_blocking(move || {
            load_persisted_lease_sync(&dir, &path, &base_url, &fleet_id)
        })
        .await
        .ok()
        .flatten()
    }

    async fn persist_lease(&self, lease: &ActiveFleetLease) {
        let dir = self.state_dir_path();
        let path = self.state_file_path();
        let device_id = self.cfg.id.clone();
        let lease = lease.clone();
        let _ = tokio::task::spawn_blocking(move || {
            persist_lease_sync(&dir, &path, &device_id, &lease);
        })
        .await;
    }

    async fn clear_persisted_lease_if_matches(&self, expected_lease_id: Option<&str>) {
        let dir = self.state_dir_path();
        let path = self.state_file_path();
        let expected = expected_lease_id.map(ToOwned::to_owned);
        let _ = tokio::task::spawn_blocking(move || {
            clear_persisted_lease_if_matches_sync(&dir, &path, expected.as_deref());
        })
        .await;
    }

    async fn clear_cached_lease(&self, expected_lease_id: Option<&str>) {
        let _file_lock = self.acquire_lease_file_lock().await;
        let mut guard = self.lease.lock().await;
        let should_clear_mem = match (expected_lease_id, guard.as_ref()) {
            (Some(target), Some(current)) => current.lease_id == target,
            (Some(_), None) => false,
            (None, _) => true,
        };
        if should_clear_mem {
            *guard = None;
            *self.screen_geometry.lock().await = None;
        }
        self.clear_persisted_lease_if_matches(expected_lease_id)
            .await;
    }

    fn auth_headers(&self, token: &str) -> Result<HeaderMap> {
        let mut headers = HeaderMap::new();
        let auth_val = HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| {
            IosmuxError::Config(format!(
                "fleet device `{}` has invalid characters in API bearer token",
                self.cfg.id
            ))
        })?;
        let fleet_val = HeaderValue::from_str(&self.fleet_id()).map_err(|_| {
            IosmuxError::Config(format!(
                "fleet device `{}` has invalid characters in `fleet_id`",
                self.cfg.id
            ))
        })?;
        headers.insert(AUTHORIZATION, auth_val);
        headers.insert(HeaderName::from_static(HEADER_FLEET_ID), fleet_val);
        Ok(headers)
    }

    async fn send_request(&self, spec: FleetRequest<'_>) -> Result<Response> {
        let token = self.resolve_token()?;
        let mut headers = self.auth_headers(&token)?;
        if let Some(extra) = spec.extra_headers {
            for (k, v) in extra {
                if let Some(name) = k {
                    headers.insert(name, v);
                }
            }
        }
        let mut req = self
            .client
            .request(spec.method, spec.url)
            .headers(headers)
            .timeout(spec.timeout);
        match spec.body {
            RequestBody::None => {}
            RequestBody::Json(body) => {
                req = req.json(body);
            }
            RequestBody::Bytes(bytes) => {
                req = req.body(bytes);
            }
        }
        let resp = req.send().await.map_err(|e| {
            if e.is_timeout() {
                return IosmuxError::Timeout {
                    cmd: spec.cmd_desc.to_string(),
                    timeout_secs: spec.timeout.as_secs().max(1),
                };
            }
            let detail = sanitize_secret_text(&e.to_string(), &token, spec.redact_secret);
            IosmuxError::CommandFailed {
                cmd: spec.cmd_desc.to_string(),
                stderr: detail,
            }
        })?;

        if resp.status().is_redirection() {
            return Err(IosmuxError::CommandFailed {
                cmd: spec.cmd_desc.to_string(),
                stderr: format!(
                    "coordinator returned unexpected redirect HTTP {} (redirects are blocked for token safety)",
                    resp.status().as_u16()
                ),
            });
        }
        Ok(resp)
    }

    async fn read_bounded_body(
        &self,
        mut resp: Response,
        max_bytes: usize,
        token: &str,
        redact_secret: Option<&str>,
        cmd_desc: &str,
    ) -> Result<Vec<u8>> {
        if let Some(declared) = resp.content_length()
            && declared > max_bytes as u64
        {
            return Err(IosmuxError::CommandFailed {
                cmd: cmd_desc.to_string(),
                stderr: format!(
                    "response body ({declared} bytes) exceeds {max_bytes}-byte safety cap"
                ),
            });
        }
        let mut buf = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| IosmuxError::CommandFailed {
            cmd: cmd_desc.to_string(),
            stderr: sanitize_secret_text(&e.to_string(), token, redact_secret),
        })? {
            if buf.len().saturating_add(chunk.len()) > max_bytes {
                return Err(IosmuxError::CommandFailed {
                    cmd: cmd_desc.to_string(),
                    stderr: format!("response body exceeds {max_bytes}-byte safety cap"),
                });
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(buf)
    }

    async fn decode_json_response(
        &self,
        resp: Response,
        token: &str,
        redact_secret: Option<&str>,
        cmd_desc: &str,
    ) -> Result<(StatusCode, Value)> {
        let status = resp.status();
        let bytes = self
            .read_bounded_body(
                resp,
                MAX_JSON_RESPONSE_BYTES,
                token,
                redact_secret,
                cmd_desc,
            )
            .await?;
        let body_text = String::from_utf8_lossy(&bytes);
        let safe_body = sanitize_secret_text(&body_text, token, redact_secret);
        let parsed = serde_json::from_str::<Value>(&safe_body).unwrap_or_else(|_| {
            json!({
                "ok": status.is_success(),
                "raw": safe_body,
            })
        });
        Ok((status, parsed))
    }

    /// Return the currently cached active lease (checking persisted CLI state if not loaded).
    pub async fn active_lease(&self) -> Option<ActiveFleetLease> {
        let base_url = self.base_url().ok()?;
        let fleet_id = self.fleet_id();
        let mut guard = self.lease.lock().await;
        if let Some(current) = guard.as_ref()
            && current.expires_at_ms > now_epoch_ms().saturating_add(5_000)
        {
            return Some(current.clone());
        }
        if let Some(loaded) = self.load_persisted_lease(&base_url, &fleet_id).await {
            *guard = Some(loaded.clone());
            return Some(loaded);
        }
        None
    }

    /// Query `GET /fleet/status` on the configured coordinator.
    pub async fn fleet_status(&self) -> Result<Value> {
        let base_url = self.base_url()?;
        let token = self.resolve_token()?;
        let url = format!("{base_url}/fleet/status");
        let resp = self
            .send_request(FleetRequest {
                method: Method::GET,
                url: &url,
                timeout: Duration::from_secs(15),
                extra_headers: None,
                body: RequestBody::None,
                redact_secret: None,
                cmd_desc: "fleet:status",
            })
            .await?;
        let (status, payload) = self
            .decode_json_response(resp, &token, None, "fleet:status")
            .await?;
        if !status.is_success() {
            return Err(format_http_error(
                "fleet:status",
                status,
                &payload,
                &token,
                None,
            ));
        }
        Ok(payload)
    }

    /// Query `GET /proxy/:leaseId/slot/:slotId/status` for the active leased slot and refresh
    /// cached screen geometry (`pointWidth`, `pointHeight`, `scale`) if reported.
    pub async fn slot_status(&self) -> Result<Value> {
        let payload = self
            .proxy_json(
                Method::GET,
                "status",
                Duration::from_secs(15),
                None,
                None,
                "fleet:slot_status",
            )
            .await?;
        self.update_screen_geometry_from_json(&payload).await;
        Ok(payload)
    }

    /// Explicitly renew the active lease (or acquire one if none is held).
    pub async fn renew_lease(&self, ttl_secs_override: Option<u64>) -> Result<ActiveFleetLease> {
        let base_url = self.base_url()?;
        let fleet_id = self.fleet_id();
        let token = self.resolve_token()?;
        let ttl_secs = ttl_secs_override
            .unwrap_or_else(|| self.ttl_secs())
            .clamp(MIN_FLEET_TTL_SECS, MAX_FLEET_TTL_SECS);
        let _file_lock = self.acquire_lease_file_lock().await;
        let mut guard = self.lease.lock().await;
        if let Some(loaded) = self.load_persisted_lease(&base_url, &fleet_id).await {
            *guard = Some(loaded);
        }
        let Some(current) = guard.clone() else {
            drop(guard);
            drop(_file_lock);
            return self.ensure_active_lease(None).await;
        };
        let url = format!("{base_url}/leases/{}/renew", current.lease_id);
        let body = json!({ "ttlMs": ttl_secs * 1000 });
        let resp = self
            .send_request(FleetRequest {
                method: Method::POST,
                url: &url,
                timeout: Duration::from_secs(20),
                extra_headers: None,
                body: RequestBody::Json(&body),
                redact_secret: None,
                cmd_desc: "fleet:renew",
            })
            .await?;
        let (status, payload) = self
            .decode_json_response(resp, &token, None, "fleet:renew")
            .await?;
        if status.is_success() {
            let new_expires = payload
                .get("lease")
                .and_then(|l| l.get("expiresAtMs"))
                .and_then(Value::as_u64)
                .unwrap_or_else(|| now_epoch_ms().saturating_add(ttl_secs * 1000));
            let mut updated = current;
            updated.expires_at_ms = new_expires;
            *guard = Some(updated.clone());
            self.persist_lease(&updated).await;
            return Ok(updated);
        }
        if matches!(
            status,
            StatusCode::NOT_FOUND | StatusCode::CONFLICT | StatusCode::GONE
        ) {
            let stale_id = current.lease_id.clone();
            *guard = None;
            self.clear_persisted_lease_if_matches(Some(&stale_id)).await;
        }
        Err(format_http_error(
            "fleet:renew",
            status,
            &payload,
            &token,
            None,
        ))
    }

    /// Ensure an active, non-expired lease is held, renewing near expiry or acquiring a fresh one.
    async fn ensure_active_lease(&self, bundle_hint: Option<&str>) -> Result<ActiveFleetLease> {
        let base_url = self.base_url()?;
        let fleet_id = self.fleet_id();
        let token = self.resolve_token()?;
        let ttl_secs = self.ttl_secs();
        let ttl_ms = ttl_secs * 1000;
        let renew_margin_ms = ((ttl_ms * 2) / 5).clamp(15_000, 60_000);

        let _file_lock = self.acquire_lease_file_lock().await;
        let mut guard = self.lease.lock().await;
        if let Some(loaded) = self.load_persisted_lease(&base_url, &fleet_id).await {
            *guard = Some(loaded);
        }

        if let Some(current) = guard.clone() {
            let now_ms = now_epoch_ms();
            if current.expires_at_ms > now_ms.saturating_add(renew_margin_ms) {
                return Ok(current);
            }
            // Attempt renewal before expiry; fall through to fresh acquire on 404/409/410.
            let renew_url = format!("{base_url}/leases/{}/renew", current.lease_id);
            let renew_body = json!({ "ttlMs": ttl_ms });
            let renew_resp = self
                .send_request(FleetRequest {
                    method: Method::POST,
                    url: &renew_url,
                    timeout: Duration::from_secs(20),
                    extra_headers: None,
                    body: RequestBody::Json(&renew_body),
                    redact_secret: None,
                    cmd_desc: "fleet:renew",
                })
                .await;
            match renew_resp {
                Ok(resp) => {
                    let (status, payload) = self
                        .decode_json_response(resp, &token, None, "fleet:renew")
                        .await?;
                    if status.is_success() {
                        let mut updated = current;
                        updated.expires_at_ms = payload
                            .get("lease")
                            .and_then(|l| l.get("expiresAtMs"))
                            .and_then(Value::as_u64)
                            .unwrap_or_else(|| now_epoch_ms().saturating_add(ttl_ms));
                        *guard = Some(updated.clone());
                        self.persist_lease(&updated).await;
                        return Ok(updated);
                    }
                    if matches!(
                        status,
                        StatusCode::NOT_FOUND | StatusCode::CONFLICT | StatusCode::GONE
                    ) {
                        let stale_id = current.lease_id.clone();
                        *guard = None;
                        self.clear_persisted_lease_if_matches(Some(&stale_id)).await;
                    } else {
                        return Err(format_http_error(
                            "fleet:renew",
                            status,
                            &payload,
                            &token,
                            None,
                        ));
                    }
                }
                Err(err) => return Err(err),
            }
        }

        // Acquire a fresh remote simulator slot lease.
        let idemp_key = format!(
            "iosmux-{}-{}-{}",
            sanitize_state_filename(&self.cfg.id),
            now_epoch_ms(),
            IDEMPOTENCY_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let mut extra = HeaderMap::new();
        if let Ok(val) = HeaderValue::from_str(&idemp_key) {
            extra.insert(HeaderName::from_static("idempotency-key"), val);
        }

        let effective_bundle = bundle_hint
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                self.cfg
                    .fleet_bundle_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            });
        let mut req_obj = serde_json::Map::new();
        req_obj.insert("owner".into(), json!(self.owner_label()));
        req_obj.insert("ttlMs".into(), json!(ttl_ms));
        if let Some(bid) = effective_bundle {
            req_obj.insert("bundleId".into(), json!(bid));
        }
        if let Some(tier) = self
            .cfg
            .fleet_prefer_tier
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            req_obj.insert("preferredTier".into(), json!(tier));
        }

        let acquire_url = format!("{base_url}/leases/acquire");
        let acquire_body = Value::Object(req_obj);
        let resp = self
            .send_request(FleetRequest {
                method: Method::POST,
                url: &acquire_url,
                timeout: self.acquire_timeout(),
                extra_headers: Some(extra),
                body: RequestBody::Json(&acquire_body),
                redact_secret: None,
                cmd_desc: "fleet:acquire",
            })
            .await?;
        let (status, payload) = self
            .decode_json_response(resp, &token, None, "fleet:acquire")
            .await?;
        if !status.is_success() {
            return Err(format_http_error(
                "fleet:acquire",
                status,
                &payload,
                &token,
                None,
            ));
        }

        let lease_obj = payload.get("lease").ok_or_else(|| IosmuxError::Parse {
            context: "fleet:acquire".into(),
            detail: "response missing `lease` object".into(),
        })?;
        let lease_id = lease_obj
            .get("leaseId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| is_safe_id(s))
            .ok_or_else(|| IosmuxError::Parse {
                context: "fleet:acquire".into(),
                detail: "response missing valid `lease.leaseId`".into(),
            })?
            .to_string();
        let slot_id = lease_obj
            .get("slotId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| is_safe_id(s))
            .ok_or_else(|| IosmuxError::Parse {
                context: "fleet:acquire".into(),
                detail: "response missing valid `lease.slotId`".into(),
            })?
            .to_string();
        let node_id = lease_obj
            .get("nodeId")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let tier = lease_obj
            .get("tier")
            .and_then(Value::as_str)
            .unwrap_or("bare-metal")
            .to_string();
        let expires_at_ms = lease_obj
            .get("expiresAtMs")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| now_epoch_ms().saturating_add(ttl_ms));
        let acquired_at_ms = lease_obj
            .get("acquiredAtMs")
            .and_then(Value::as_u64)
            .unwrap_or_else(now_epoch_ms);

        let active = ActiveFleetLease {
            lease_id,
            node_id,
            slot_id,
            tier,
            expires_at_ms,
            acquired_at_ms,
            bundle_id: effective_bundle.map(ToOwned::to_owned),
            fleet_url: base_url,
            fleet_id,
        };
        *guard = Some(active.clone());
        *self.screen_geometry.lock().await = None;
        self.update_screen_geometry_from_json(&payload).await;
        self.persist_lease(&active).await;
        Ok(active)
    }

    async fn proxy_json(
        &self,
        method: Method,
        action_subpath: &str,
        timeout: Duration,
        json_body: Option<&Value>,
        redact_secret: Option<&str>,
        cmd_desc: &str,
    ) -> Result<Value> {
        self.proxy_json_with_bundle_hint(
            None,
            method,
            action_subpath,
            timeout,
            json_body,
            redact_secret,
            cmd_desc,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn proxy_json_with_bundle_hint(
        &self,
        bundle_hint: Option<&str>,
        method: Method,
        action_subpath: &str,
        timeout: Duration,
        json_body: Option<&Value>,
        redact_secret: Option<&str>,
        cmd_desc: &str,
    ) -> Result<Value> {
        let lease = self.ensure_active_lease(bundle_hint).await?;
        let base_url = self.base_url()?;
        let token = self.resolve_token()?;
        let url = build_slot_proxy_url(&base_url, &lease, action_subpath)?;
        let resp = self
            .send_request(FleetRequest {
                method,
                url: &url,
                timeout,
                extra_headers: None,
                body: match json_body {
                    Some(v) => RequestBody::Json(v),
                    None => RequestBody::None,
                },
                redact_secret,
                cmd_desc,
            })
            .await?;
        let (status, payload) = self
            .decode_json_response(resp, &token, redact_secret, cmd_desc)
            .await?;
        if !status.is_success() {
            if is_stale_lease_response(status, &payload) {
                self.clear_cached_lease(Some(&lease.lease_id)).await;
            }
            return Err(format_http_error(
                cmd_desc,
                status,
                &payload,
                &token,
                redact_secret,
            ));
        }
        if action_subpath == "status" {
            self.update_screen_geometry_from_json(&payload).await;
        }
        Ok(payload)
    }

    async fn release_active_lease(&self, reason: &str, clear_on_error: bool) -> Result<()> {
        let base_url = self.base_url()?;
        let fleet_id = self.fleet_id();
        let token = self.resolve_token()?;
        let _file_lock = self.acquire_lease_file_lock().await;
        let mut guard = self.lease.lock().await;
        if let Some(loaded) = self.load_persisted_lease(&base_url, &fleet_id).await {
            *guard = Some(loaded);
        }
        let Some(current) = guard.clone() else {
            return Ok(());
        };
        let url = format!("{base_url}/leases/{}/release", current.lease_id);
        let body = json!({ "reason": reason });
        let resp = self
            .send_request(FleetRequest {
                method: Method::POST,
                url: &url,
                timeout: Duration::from_secs(30),
                extra_headers: None,
                body: RequestBody::Json(&body),
                redact_secret: None,
                cmd_desc: "fleet:release",
            })
            .await;
        match resp {
            Ok(r) => {
                let (status, payload) = self
                    .decode_json_response(r, &token, None, "fleet:release")
                    .await?;
                if status.is_success() || matches!(status, StatusCode::NOT_FOUND | StatusCode::GONE)
                {
                    let released_id = current.lease_id.clone();
                    *guard = None;
                    *self.screen_geometry.lock().await = None;
                    self.clear_persisted_lease_if_matches(Some(&released_id))
                        .await;
                    return Ok(());
                }
                if clear_on_error {
                    let released_id = current.lease_id.clone();
                    *guard = None;
                    *self.screen_geometry.lock().await = None;
                    self.clear_persisted_lease_if_matches(Some(&released_id))
                        .await;
                }
                Err(format_http_error(
                    "fleet:release",
                    status,
                    &payload,
                    &token,
                    None,
                ))
            }
            Err(err) => {
                if clear_on_error {
                    let released_id = current.lease_id.clone();
                    *guard = None;
                    *self.screen_geometry.lock().await = None;
                    self.clear_persisted_lease_if_matches(Some(&released_id))
                        .await;
                }
                Err(err)
            }
        }
    }
}

#[async_trait]
impl IosDriver for FleetDriver {
    fn id(&self) -> &str {
        &self.cfg.id
    }

    fn kind(&self) -> DeviceKind {
        self.cfg.kind
    }

    fn host_name(&self) -> Option<&str> {
        self.cfg.host.as_deref()
    }

    fn capabilities(&self) -> DriverCapabilities {
        DriverCapabilities {
            supports_source_build: false,
            supports_arm64_ipa: true,
            supports_simulator_app: true,
            native_ax_tree: true,
            instant_appearance: true,
            deterministic_status_bar: false,
            fast_resume: true,
            split_view: false,
            zero_wda: true,
        }
    }

    async fn health_check(&self) -> Result<HealthReport> {
        let now = Utc::now();
        let fleet_id = self.fleet_id();
        let base_url = match self.base_url() {
            Ok(u) => u,
            Err(e) => {
                return Ok(HealthReport {
                    device_id: self.cfg.id.clone(),
                    kind: self.cfg.kind,
                    status: HealthStatus::Unavailable,
                    summary: format!("invalid fleet config: {e}"),
                    details: vec![format!("fleet_id={fleet_id}")],
                    checked_at: now,
                });
            }
        };

        let status_json = match self.fleet_status().await {
            Ok(v) => v,
            Err(e) => {
                return Ok(HealthReport {
                    device_id: self.cfg.id.clone(),
                    kind: self.cfg.kind,
                    status: HealthStatus::Unavailable,
                    summary: format!("fleet coordinator unreachable: {e}"),
                    details: vec![
                        format!("fleet_url={base_url}"),
                        format!("fleet_id={fleet_id}"),
                    ],
                    checked_at: now,
                });
            }
        };
        self.update_screen_geometry_from_json(&status_json).await;

        let totals = status_json.get("totals");
        let active_leases = totals
            .and_then(|t| t.get("activeLeases"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let nodes = status_json
            .get("nodes")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let total_nodes = nodes.len();
        let now_ms = now_epoch_ms();
        let healthy_nodes = nodes
            .iter()
            .filter(|n| {
                let healthy = n.get("healthy").and_then(Value::as_bool).unwrap_or(false);
                let admission_allowed = n
                    .get("admissionAllowed")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let cordoned = n.get("cordoned").and_then(Value::as_bool).unwrap_or(false);
                let circuit_open = n
                    .get("circuitOpenUntilMs")
                    .and_then(Value::as_u64)
                    .is_some_and(|until| until > now_ms);
                healthy && admission_allowed && !cordoned && !circuit_open
            })
            .count();

        let active = self.active_lease().await;
        let (health_status, summary) = if healthy_nodes > 0 {
            if let Some(ref l) = active {
                (
                    HealthStatus::Ready,
                    format!(
                        "fleet ready ({healthy_nodes}/{total_nodes} nodes healthy, active lease {} on {}/{})",
                        l.lease_id, l.node_id, l.slot_id
                    ),
                )
            } else {
                (
                    HealthStatus::Parked,
                    format!(
                        "fleet online ({healthy_nodes}/{total_nodes} nodes healthy, {active_leases} active leases; will acquire slot on prepare)"
                    ),
                )
            }
        } else if total_nodes > 0 {
            (
                HealthStatus::Degraded,
                format!("fleet degraded (0/{total_nodes} healthy nodes; circuit open or stale)"),
            )
        } else {
            (
                HealthStatus::Unavailable,
                "fleet coordinator online but 0 nodes registered".to_string(),
            )
        };

        let mut details = vec![
            format!("fleet_url={base_url}"),
            format!("fleet_id={fleet_id}"),
            format!("nodes={healthy_nodes}/{total_nodes}"),
            format!("active_leases={active_leases}"),
        ];
        if let Some(l) = active {
            details.push(format!(
                "held_lease={} slot={} node={} tier={}",
                l.lease_id, l.slot_id, l.node_id, l.tier
            ));
        }

        Ok(HealthReport {
            device_id: self.cfg.id.clone(),
            kind: self.cfg.kind,
            status: health_status,
            summary,
            details,
            checked_at: now,
        })
    }

    async fn prepare(&self) -> Result<()> {
        let _ = self.ensure_active_lease(None).await?;
        Ok(())
    }

    async fn install(&self, artifact: &AppArtifact) -> Result<String> {
        match artifact {
            AppArtifact::BundleId { id } => Ok(id.clone()),
            AppArtifact::IpaFile { path } | AppArtifact::AppBundle { path } => {
                let lease = self.ensure_active_lease(None).await?;
                let base_url = self.base_url()?;
                let token = self.resolve_token()?;

                // If given an uncompressed `.app` directory, pack to a private temp `.ipa` before upload.
                // Guarded by RAII `TempDirGuard` so cancellation or errors always clean up the temp dir.
                let mut _temp_pack_guard: Option<TempDirGuard> = None;
                let (upload_path, upload_filename) = if path.is_dir() {
                    let raw_stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("app");
                    let out_name = sanitize_upload_filename(&format!("{raw_stem}.ipa"), ".ipa");
                    let tmp_dir = create_private_temp_dir("iosmux-fleet-pack")?;
                    let tmp_file = tmp_dir.join(&out_name);
                    _temp_pack_guard = Some(TempDirGuard(tmp_dir));
                    pack_app_to_ipa(path, &tmp_file).await?;
                    (tmp_file, out_name)
                } else {
                    let raw_name = path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("app.ipa");
                    let lower = raw_name.to_ascii_lowercase();
                    let ext = if lower.ends_with(".app.zip") {
                        ".app.zip"
                    } else if lower.ends_with(".ipa") {
                        ".ipa"
                    } else {
                        return Err(IosmuxError::Unsupported {
                            driver: self.cfg.id.clone(),
                            op: format!(
                                "install({}): expected .ipa, .app.zip, or .app dir",
                                path.display()
                            ),
                        });
                    };
                    (path.clone(), sanitize_upload_filename(raw_name, ext))
                };

                let meta = tokio::fs::metadata(&upload_path).await;
                let upload_res: Result<String> = async {
                    let meta = meta?;
                    if meta.len() == 0 {
                        return Err(IosmuxError::Config(format!(
                            "install artifact `{}` is empty",
                            upload_path.display()
                        )));
                    }
                    if meta.len() > MAX_INSTALL_UPLOAD_BYTES {
                        return Err(IosmuxError::Config(format!(
                            "install artifact `{}` ({} bytes) exceeds 100 MiB limit",
                            upload_path.display(),
                            meta.len()
                        )));
                    }
                    let bytes = tokio::fs::read(&upload_path).await?;
                    let mut extra = HeaderMap::new();
                    extra.insert(
                        CONTENT_TYPE,
                        HeaderValue::from_static("application/octet-stream"),
                    );
                    let fname_val = HeaderValue::from_str(&upload_filename).map_err(|_| {
                        IosmuxError::Config("invalid artifact filename header".into())
                    })?;
                    extra.insert(HeaderName::from_static("x-iosmux-filename"), fname_val);

                    let url = build_slot_proxy_url(&base_url, &lease, "install")?;
                    let resp = self
                        .send_request(FleetRequest {
                            method: Method::POST,
                            url: &url,
                            timeout: self.command_timeout().max(Duration::from_secs(150)),
                            extra_headers: Some(extra),
                            body: RequestBody::Bytes(bytes),
                            redact_secret: None,
                            cmd_desc: "fleet:install",
                        })
                        .await?;
                    let (status, payload) = self
                        .decode_json_response(resp, &token, None, "fleet:install")
                        .await?;
                    if !status.is_success() {
                        if is_stale_lease_response(status, &payload) {
                            self.clear_cached_lease(Some(&lease.lease_id)).await;
                        }
                        return Err(format_http_error(
                            "fleet:install",
                            status,
                            &payload,
                            &token,
                            None,
                        ));
                    }
                    if let Some(bid) = payload
                        .get("bundleId")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        return Ok(bid.to_string());
                    }
                    let stdout = payload.get("stdout").and_then(Value::as_str).unwrap_or("");
                    Ok(extract_bundle_id(stdout, path))
                }
                .await;

                upload_res
            }
            _ => Err(IosmuxError::Unsupported {
                driver: self.cfg.id.clone(),
                op: format!("install({})", artifact.describe()),
            }),
        }
    }

    async fn open(&self, bundle_id: &str) -> Result<()> {
        let body = json!({
            "bundleId": bundle_id,
            "terminateRunning": true,
        });
        self.proxy_json_with_bundle_hint(
            Some(bundle_id),
            Method::POST,
            "open",
            self.command_timeout().min(Duration::from_secs(45)),
            Some(&body),
            None,
            "fleet:open",
        )
        .await?;
        Ok(())
    }

    async fn terminate(&self, bundle_id: &str) -> Result<()> {
        // Never cold-acquire or wake a remote simulator just to terminate an app.
        let Some(lease) = self.active_lease().await else {
            return Ok(());
        };
        let base_url = self.base_url()?;
        let token = self.resolve_token()?;
        let url = build_slot_proxy_url(&base_url, &lease, "terminate")?;
        let body = json!({ "bundleId": bundle_id });
        let resp = self
            .send_request(FleetRequest {
                method: Method::POST,
                url: &url,
                timeout: Duration::from_secs(20),
                extra_headers: None,
                body: RequestBody::Json(&body),
                redact_secret: None,
                cmd_desc: "fleet:terminate",
            })
            .await?;
        let (status, payload) = self
            .decode_json_response(resp, &token, None, "fleet:terminate")
            .await?;
        if !status.is_success() {
            if is_stale_lease_response(status, &payload) {
                self.clear_cached_lease(Some(&lease.lease_id)).await;
                // Backing lease/slot is already gone, so the app is not running.
                return Ok(());
            }
            return Err(format_http_error(
                "fleet:terminate",
                status,
                &payload,
                &token,
                None,
            ));
        }
        Ok(())
    }

    async fn snapshot_ax(&self) -> Result<AxSnapshot> {
        let payload = self
            .proxy_json(
                Method::GET,
                "ax",
                Duration::from_secs(30),
                None,
                None,
                "fleet:snapshot_ax",
            )
            .await?;
        let raw = payload.get("raw").and_then(Value::as_str).unwrap_or("");
        parse_x86sim_snapshot(raw)
    }

    async fn screenshot(&self, out_path: &Path) -> Result<FrameMeta> {
        let lease = self.ensure_active_lease(None).await?;
        let base_url = self.base_url()?;
        let token = self.resolve_token()?;
        let url = build_slot_proxy_url(&base_url, &lease, "screenshot")?;
        let resp = self
            .send_request(FleetRequest {
                method: Method::GET,
                url: &url,
                timeout: Duration::from_secs(30),
                extra_headers: None,
                body: RequestBody::None,
                redact_secret: None,
                cmd_desc: "fleet:screenshot",
            })
            .await?;
        let status = resp.status();
        let resp_headers = resp.headers().clone();
        if !status.is_success() {
            let (_, payload) = self
                .decode_json_response(resp, &token, None, "fleet:screenshot")
                .await?;
            if is_stale_lease_response(status, &payload) {
                self.clear_cached_lease(Some(&lease.lease_id)).await;
            }
            return Err(format_http_error(
                "fleet:screenshot",
                status,
                &payload,
                &token,
                None,
            ));
        }
        let png_bytes = self
            .read_bounded_body(
                resp,
                MAX_SCREENSHOT_RESPONSE_BYTES,
                &token,
                None,
                "fleet:screenshot",
            )
            .await?;
        let (width, height) = validate_png_bytes(&png_bytes)?;
        self.update_screen_geometry_from_headers(&resp_headers)
            .await;
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(parent).await?;
        }
        tokio::fs::write(out_path, &png_bytes).await?;
        Ok(FrameMeta {
            path: out_path.to_path_buf(),
            width,
            height,
            bytes: png_bytes.len() as u64,
            captured_at: Utc::now(),
        })
    }

    async fn tap(&self, x: f32, y: f32) -> Result<()> {
        let scale = self.effective_scale().await;
        let px = (x * scale).round();
        let py = (y * scale).round();
        let body = json!({ "x": px, "y": py });
        self.proxy_json(
            Method::POST,
            "tap",
            Duration::from_secs(20),
            Some(&body),
            None,
            "fleet:tap",
        )
        .await?;
        Ok(())
    }

    async fn tap_target(&self, target: &TapTarget) -> Result<()> {
        self.tap_target_resolved(target).await.map(|_| ())
    }

    async fn tap_target_resolved(&self, target: &TapTarget) -> Result<Option<ResolvedTapTarget>> {
        match target {
            TapTarget::Point { x, y } => {
                self.tap(*x, *y).await?;
                Ok(Some(ResolvedTapTarget::from_point(*x, *y)))
            }
            TapTarget::Ref { ref_id } => {
                let trimmed = ref_id.trim();
                let normalized = if trimmed.len() > 1
                    && trimmed.starts_with('e')
                    && trimmed[1..].bytes().all(|b| b.is_ascii_digit())
                {
                    format!("@{trimmed}")
                } else {
                    trimmed.to_string()
                };
                if normalized.is_empty()
                    || normalized.starts_with('-')
                    || normalized.len() > 512
                    || normalized.contains(['\r', '\n', '\0'])
                {
                    return self.tap_via_ax_resolution(target).await.map(Some);
                }
                let body = json!({ "target": normalized });
                self.proxy_json(
                    Method::POST,
                    "tap",
                    Duration::from_secs(20),
                    Some(&body),
                    None,
                    "fleet:tap_target",
                )
                .await?;
                Ok(None)
            }
            TapTarget::Text { query } => {
                let trimmed = query.trim();
                // Structured CSS selectors, leading-'-' queries, multi-line labels, or long queries
                // (blocked by node-agent against CLI flag/format injection) resolve locally via AX tree.
                if trimmed.is_empty()
                    || trimmed.starts_with('-')
                    || trimmed.len() > 512
                    || trimmed.contains(['\r', '\n', '\0'])
                    || !matches!(Selector::parse(trimmed), Selector::Text(_))
                {
                    return self.tap_via_ax_resolution(target).await.map(Some);
                }
                let body = json!({ "target": trimmed });
                self.proxy_json(
                    Method::POST,
                    "tap",
                    Duration::from_secs(20),
                    Some(&body),
                    None,
                    "fleet:tap_target",
                )
                .await?;
                Ok(None)
            }
        }
    }

    async fn type_text(&self, text: &str, secret: bool) -> Result<()> {
        let body = json!({
            "text": text,
            "secret": secret,
        });
        let redact = if secret { Some(text) } else { None };
        self.proxy_json(
            Method::POST,
            "type",
            Duration::from_secs(20),
            Some(&body),
            redact,
            "fleet:type_text",
        )
        .await?;
        Ok(())
    }

    async fn press_key(&self, key: &KeyAction) -> Result<()> {
        let key_str = match key {
            KeyAction::Home => "home",
            KeyAction::Back | KeyAction::Escape => "escape",
            KeyAction::Enter => "return",
            KeyAction::Delete => "delete",
            KeyAction::Tab => "tab",
            KeyAction::Named(k) => k.as_str(),
        };
        let body = json!({ "key": key_str });
        self.proxy_json(
            Method::POST,
            "key",
            Duration::from_secs(20),
            Some(&body),
            None,
            "fleet:press_key",
        )
        .await?;
        Ok(())
    }

    async fn open_url(&self, url: &str) -> Result<()> {
        let body = json!({ "url": url });
        self.proxy_json(
            Method::POST,
            "open-url",
            Duration::from_secs(20),
            Some(&body),
            None,
            "fleet:open_url",
        )
        .await?;
        Ok(())
    }

    async fn wait_still(&self, timeout_secs: u32) -> Result<SettleResult> {
        let secs = timeout_secs.clamp(1, 30);
        let start = Instant::now();
        let body = json!({ "timeoutSecs": secs });
        let payload = self
            .proxy_json(
                Method::POST,
                "wait-still",
                Duration::from_secs(u64::from(secs) + 20),
                Some(&body),
                None,
                "fleet:wait_still",
            )
            .await?;
        let raw = payload.get("raw").and_then(Value::as_str).unwrap_or("");
        let wall_ms = start.elapsed().as_millis() as u64;
        Ok(parse_wait_still_output(raw, wall_ms))
    }

    async fn logs(&self, bundle_id: Option<&str>, lines: usize) -> Result<String> {
        let clamped_lines = lines.clamp(1, 2000);
        let subpath = match bundle_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(bid) => format!(
                "logs?bundleId={}&lines={clamped_lines}",
                percent_encode_query(bid)
            ),
            None => format!("logs?lines={clamped_lines}"),
        };
        let payload = self
            .proxy_json(
                Method::GET,
                &subpath,
                Duration::from_secs(25),
                None,
                None,
                "fleet:logs",
            )
            .await?;
        Ok(payload
            .get("logs")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string())
    }

    async fn recover(&self) -> Result<RecoverResult> {
        let start = Instant::now();
        let body = json!({});
        let payload = self
            .proxy_json(
                Method::POST,
                "recover",
                self.command_timeout().max(Duration::from_secs(145)),
                Some(&body),
                None,
                "fleet:recover",
            )
            .await?;
        Ok(RecoverResult {
            recovered: true,
            method: "fleet-x86sim-recover".into(),
            elapsed_ms: start.elapsed().as_millis() as u64,
            detail: payload
                .get("detail")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        })
    }

    async fn scroll(&self, dir: ScrollDir, distance_ratio: f32) -> Result<()> {
        let direction = match dir {
            ScrollDir::Up => "up",
            ScrollDir::Down => "down",
            ScrollDir::Left => "left",
            ScrollDir::Right => "right",
        };
        let ratio = if distance_ratio.is_finite() && distance_ratio > 0.0 {
            distance_ratio.min(5.0)
        } else {
            0.7
        };
        let body = json!({
            "direction": direction,
            "distanceRatio": ratio,
        });
        self.proxy_json(
            Method::POST,
            "scroll",
            Duration::from_secs(20),
            Some(&body),
            None,
            "fleet:scroll",
        )
        .await?;
        Ok(())
    }

    async fn set_appearance(&self, mode: Appearance) -> Result<()> {
        let mode_str = match mode {
            Appearance::Light => "light",
            Appearance::Dark => "dark",
        };
        let body = json!({ "mode": mode_str });
        self.proxy_json(
            Method::POST,
            "appearance",
            Duration::from_secs(20),
            Some(&body),
            None,
            "fleet:set_appearance",
        )
        .await?;
        Ok(())
    }

    async fn park(&self) -> Result<()> {
        self.release_active_lease("park", false).await
    }

    async fn force_stop(&self) -> Result<()> {
        self.release_active_lease("force_stop", true).await
    }
}

impl FleetDriver {
    async fn tap_via_ax_resolution(&self, target: &TapTarget) -> Result<ResolvedTapTarget> {
        let snap = self.snapshot_ax().await?;
        let node = match target {
            TapTarget::Text { query } => snap.find_first_selector(query),
            _ => snap.resolve_target(target),
        }
        .ok_or_else(|| IosmuxError::CommandFailed {
            cmd: format!("{}:tap_target", self.cfg.id),
            stderr: format!("target {target:?} not found in current AX tree"),
        })?;
        if node.occluded {
            return Err(IosmuxError::CommandFailed {
                cmd: format!("{}:tap_target", self.cfg.id),
                stderr: format!(
                    "target \"{}\" is occluded by {}",
                    node.label,
                    node.under.as_deref().unwrap_or("an overlapping overlay")
                ),
            });
        }
        let (x, y) = node.tap_point();
        let receipt = ResolvedTapTarget::from_ax_node(node, target, None);
        self.tap(x, y).await?;
        Ok(receipt)
    }
}

fn build_http_client() -> Client {
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .user_agent(concat!("iosmux-driver-fleet/", env!("CARGO_PKG_VERSION")))
        .build()
        .expect("reqwest rustls HTTP client should initialize")
}

fn build_slot_proxy_url(
    base_url: &str,
    lease: &ActiveFleetLease,
    action_subpath: &str,
) -> Result<String> {
    if !is_safe_id(&lease.lease_id) || !is_safe_id(&lease.slot_id) {
        return Err(IosmuxError::Config(
            "active fleet lease contains unsafe leaseId or slotId".into(),
        ));
    }
    let clean_subpath = action_subpath.trim_start_matches('/');
    Ok(format!(
        "{base_url}/proxy/{}/slot/{}/{clean_subpath}",
        lease.lease_id, lease.slot_id
    ))
}

fn is_safe_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && !value.contains("..")
        && value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn sanitize_state_filename(raw: &str) -> String {
    let out: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    let trimmed = out.trim_start_matches(['.', '-']).replace("..", "_");
    if trimmed.is_empty() {
        "fleet".to_string()
    } else {
        trimmed
    }
}

/// Sanitize an install artifact filename so it always satisfies `node-agent`'s strict
/// `x-iosmux-filename` header policy (no leading `.` or `-`, no `..`, `<= 128` chars,
/// preserving valid `.ipa` / `.app.zip` suffix case-insensitively).
fn sanitize_upload_filename(raw_name: &str, expected_ext: &str) -> String {
    let raw_stem = if raw_name.len() > expected_ext.len()
        && raw_name[raw_name.len() - expected_ext.len()..].eq_ignore_ascii_case(expected_ext)
    {
        &raw_name[..raw_name.len() - expected_ext.len()]
    } else {
        raw_name
    };
    let mut cleaned: String = raw_stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    cleaned = cleaned.trim_start_matches(['.', '-']).to_string();
    while cleaned.contains("..") {
        cleaned = cleaned.replace("..", "_");
    }
    let max_stem = 128usize.saturating_sub(expected_ext.len()).max(1);
    let truncated: String = cleaned
        .trim_start_matches(['.', '-'])
        .chars()
        .take(max_stem)
        .collect();
    let trimmed = truncated.trim_end_matches('.');
    let stem = if trimmed.is_empty() { "app" } else { trimmed };
    format!("{stem}{expected_ext}")
}

fn create_private_temp_dir(prefix: &str) -> Result<PathBuf> {
    let base = std::env::temp_dir();
    let pid = std::process::id();
    for _ in 0..64 {
        let seq = IDEMPOTENCY_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = base.join(format!("{prefix}-{pid}-{}-{seq}", now_epoch_ms()));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(IosmuxError::Config(format!(
        "failed to create unique private temp directory for `{prefix}`"
    )))
}

/// Validate PNG magic bytes (`\x89PNG\r\n\x1a\n`) and decode header-only dimensions from memory.
fn validate_png_bytes(bytes: &[u8]) -> Result<(u32, u32)> {
    const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if bytes.len() < 24 || &bytes[..8] != PNG_SIG || &bytes[12..16] != b"IHDR" {
        return Err(IosmuxError::Parse {
            context: "fleet:screenshot".into(),
            detail: format!(
                "upstream did not return a valid PNG image ({} bytes)",
                bytes.len()
            ),
        });
    }
    let reader = image::ImageReader::new(std::io::Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|e| IosmuxError::Parse {
            context: "fleet:screenshot".into(),
            detail: format!("invalid PNG header: {e}"),
        })?;
    if reader.format() != Some(image::ImageFormat::Png) {
        return Err(IosmuxError::Parse {
            context: "fleet:screenshot".into(),
            detail: "upstream payload did not match PNG format".into(),
        });
    }
    let (width, height) = reader.into_dimensions().map_err(|e| IosmuxError::Parse {
        context: "fleet:screenshot".into(),
        detail: format!("invalid PNG dimensions: {e}"),
    })?;
    if width == 0 || height == 0 {
        return Err(IosmuxError::Parse {
            context: "fleet:screenshot".into(),
            detail: "PNG header reported zero image dimensions".into(),
        });
    }
    Ok((width, height))
}

/// Ensure the lease state directory exists, is NOT a symlink, is owned by the current UID,
/// and has `0o700` permissions on Unix. Returns `None` if an unsafe directory is detected.
fn ensure_safe_state_dir_sync(dir: &Path) -> Option<()> {
    if let Ok(meta) = std::fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return None;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            if meta.uid() != current_uid() {
                return None;
            }
            if (meta.mode() & 0o077) != 0 {
                let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
            }
        }
        return Some(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt};
        if let Some(parent) = dir.parent()
            && std::fs::create_dir_all(parent).is_err()
        {
            return None;
        }
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return None,
        }
        let Ok(meta) = std::fs::symlink_metadata(dir) else {
            return None;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != current_uid() {
            return None;
        }
        Some(())
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir).ok()?;
        Some(())
    }
}

fn load_persisted_lease_sync(
    dir: &Path,
    path: &Path,
    base_url: &str,
    fleet_id: &str,
) -> Option<ActiveFleetLease> {
    ensure_safe_state_dir_sync(dir)?;
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != current_uid() {
            return None;
        }
    }
    let raw = std::fs::read_to_string(path).ok()?;
    let lease: ActiveFleetLease = serde_json::from_str(&raw).ok()?;
    if lease.fleet_url != base_url || lease.fleet_id != fleet_id {
        return None;
    }
    if !is_safe_id(&lease.lease_id) || !is_safe_id(&lease.slot_id) {
        return None;
    }
    if lease.expires_at_ms <= now_epoch_ms().saturating_add(5_000) {
        // Strictly read-only: never unlink without holding `LeaseFileLock`, so an unlocked
        // reader (`active_lease()` / `health_check()`) can never delete a concurrent process's
        // newly acquired lease file.
        return None;
    }
    Some(lease)
}

fn persist_lease_sync(dir: &Path, path: &Path, device_id: &str, lease: &ActiveFleetLease) {
    if ensure_safe_state_dir_sync(dir).is_none() {
        return;
    }
    let Ok(payload) = serde_json::to_vec_pretty(lease) else {
        return;
    };
    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        sanitize_state_filename(device_id),
        std::process::id(),
        IDEMPOTENCY_COUNTER.fetch_add(1, Ordering::Relaxed)
    );
    let tmp_path = path.with_file_name(tmp_name);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    if let Ok(mut file) = opts.open(&tmp_path) {
        use std::io::Write;
        if file.write_all(&payload).is_ok() && file.sync_all().is_ok() {
            let _ = std::fs::rename(&tmp_path, path);
        } else {
            let _ = std::fs::remove_file(&tmp_path);
        }
    }
}

fn clear_persisted_lease_if_matches_sync(dir: &Path, path: &Path, expected_lease_id: Option<&str>) {
    if ensure_safe_state_dir_sync(dir).is_none() {
        return;
    }
    if let Some(expected) = expected_lease_id {
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return;
        }
        if let Ok(raw) = std::fs::read_to_string(path)
            && let Ok(disk_lease) = serde_json::from_str::<ActiveFleetLease>(&raw)
            && disk_lease.lease_id != expected
        {
            // Another process already refreshed the on-disk lease with a newer leaseId; do NOT clobber it.
            return;
        }
    }
    let _ = std::fs::remove_file(path);
}

struct LeaseFileLock {
    #[cfg(unix)]
    _file: std::fs::File,
}

impl LeaseFileLock {
    fn lock(lock_path: &Path) -> Option<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            use std::os::unix::io::AsRawFd;
            if let Ok(meta) = std::fs::symlink_metadata(lock_path)
                && meta.file_type().is_symlink()
            {
                return None;
            }
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(lock_path)
                .ok()?;
            // SAFETY: `file.as_raw_fd()` is a valid open descriptor; `LOCK_EX` releases when closed on Drop.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc != 0 {
                return None;
            }
            Some(Self { _file: file })
        }
        #[cfg(not(unix))]
        {
            let _ = lock_path;
            Some(Self {})
        }
    }
}

fn percent_encode_query(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn sanitize_secret_text(raw: &str, token: &str, secret: Option<&str>) -> String {
    let mut out = scrub_secret(raw, token);
    if let Some(s) = secret {
        out = scrub_secret(&out, s);
    }
    out
}

fn is_stale_lease_response(status: StatusCode, payload: &Value) -> bool {
    if matches!(status, StatusCode::GONE) {
        return true;
    }
    if matches!(
        status,
        StatusCode::FORBIDDEN
            | StatusCode::NOT_FOUND
            | StatusCode::CONFLICT
            | StatusCode::SERVICE_UNAVAILABLE
    ) && let Some(code) = payload.get("code").and_then(Value::as_str)
    {
        return STALE_LEASE_CODES.contains(&code);
    }
    false
}

fn format_http_error(
    cmd: &str,
    status: StatusCode,
    payload: &Value,
    token: &str,
    redact_secret: Option<&str>,
) -> IosmuxError {
    let code = payload
        .get("code")
        .and_then(Value::as_str)
        .unwrap_or("HTTP_ERROR");
    let raw_message = payload
        .get("message")
        .or_else(|| payload.get("error"))
        .or_else(|| payload.get("raw"))
        .and_then(Value::as_str)
        .unwrap_or("request failed");
    let message = sanitize_secret_text(raw_message, token, redact_secret);
    IosmuxError::CommandFailed {
        cmd: cmd.to_string(),
        stderr: format!("HTTP {} ({code}): {message}", status.as_u16()),
    }
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn default_scale_for_fidelity(fidelity: X86SimFidelity, pixel_density: u8) -> f32 {
    match fidelity {
        X86SimFidelity::Fast => pixel_density.clamp(1, FIDELITY_FAST_MAX_SCALE) as f32,
        X86SimFidelity::High => pixel_density.max(1) as f32,
    }
}

fn parse_positive_f32_header(headers: &HeaderMap, name: &str) -> Option<f32> {
    let val = headers.get(name)?.to_str().ok()?.trim();
    let parsed: f32 = val.parse().ok()?;
    (parsed.is_finite() && parsed > 0.0).then_some(parsed)
}

fn parse_positive_f32_field(obj: &Value, key: &str) -> Option<f32> {
    let v = obj.get(key)?;
    let parsed = v
        .as_f64()
        .map(|n| n as f32)
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<f32>().ok()))?;
    (parsed.is_finite() && parsed > 0.0).then_some(parsed)
}

fn extract_screen_geometry_from_json(
    payload: &Value,
) -> Option<(Option<f32>, Option<f32>, Option<f32>)> {
    let candidates = [
        Some(payload),
        payload.get("slot"),
        payload.get("screen"),
        payload.get("lease"),
    ];
    for candidate in candidates.into_iter().flatten() {
        let pw = parse_positive_f32_field(candidate, "pointWidth");
        let ph = parse_positive_f32_field(candidate, "pointHeight");
        let scale = parse_positive_f32_field(candidate, "scale");
        if pw.is_some() || ph.is_some() || scale.is_some() {
            return Some((pw, ph, scale));
        }
    }
    None
}

fn current_uid() -> u32 {
    #[cfg(unix)]
    {
        // SAFETY: `getuid()` is an always-safe POSIX syscall with no preconditions.
        unsafe { libc::getuid() }
    }
    #[cfg(not(unix))]
    {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const PNG_1X1: &[u8] = &[
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F,
        0x15, 0xC4, 0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0x00,
        0x01, 0x00, 0x00, 0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00, 0x00, 0x00, 0x00, 0x49,
        0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
    ];

    fn make_fleet_config(url: &str, token: Option<&str>) -> DeviceConfig {
        let raw = format!(
            r#"
[[devices]]
id = "fleet-test-1"
driver = "fleet"
kind = "x86sim"
fleet_url = "{url}"
fleet_id = "test-fleet"
{}
fleet_owner = "unit-test"
fleet_ttl_secs = 120
pixel_density = 2
fidelity = "fast"
"#,
            token
                .map(|t| format!("fleet_token = \"{t}\""))
                .unwrap_or_default()
        );
        let cfg: iosmux_core::IosmuxConfig = toml::from_str(&raw).unwrap();
        cfg.devices.into_iter().next().unwrap()
    }

    type RecordedRequest = (String, String, HashMap<String, String>, Vec<u8>);

    #[derive(Debug, Default)]
    struct MockCoordState {
        requests: Vec<RecordedRequest>,
        next_lease_seq: u64,
        active_lease_id: Option<String>,
        node_healthy: bool,
        node_cordoned: bool,
        node_circuit_open_until_ms: Option<u64>,
        expire_next_data_plane: Option<(u16, &'static str)>,
        invalid_png_next: bool,
        force_redirect: bool,
        fail_secret_type: bool,
        screenshot_headers: Vec<(String, String)>,
        slot_status_geometry: Option<(u32, u32, u32)>,
    }

    async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Option<RecordedRequest> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let header_end;
        loop {
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = pos + 4;
                break;
            }
        }
        let header_str = String::from_utf8_lossy(&buf[..header_end - 4]);
        let mut lines = header_str.lines();
        let req_line = lines.next()?;
        let mut parts = req_line.split_whitespace();
        let method = parts.next()?.to_string();
        let path = parts.next()?.to_string();
        let mut headers = HashMap::new();
        let mut content_length = 0usize;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let vt = v.trim().to_string();
                if kl == "content-length" {
                    content_length = vt.parse().unwrap_or(0);
                }
                headers.insert(kl, vt);
            }
        }
        let mut body = buf[header_end..].to_vec();
        while body.len() < content_length {
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
        body.truncate(content_length);
        Some((method, path, headers, body))
    }

    async fn spawn_mock_coordinator(
        expected_token: &'static str,
    ) -> (
        String,
        Arc<Mutex<MockCoordState>>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(MockCoordState {
            node_healthy: true,
            ..Default::default()
        }));
        let state_bg = Arc::clone(&state);

        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let state_conn = Arc::clone(&state_bg);
                tokio::spawn(async move {
                    let Some((method, path, headers, body)) = read_http_request(&mut stream).await
                    else {
                        return;
                    };
                    let mut st = state_conn.lock().await;
                    st.requests
                        .push((method.clone(), path.clone(), headers.clone(), body.clone()));

                    if st.force_redirect {
                        let resp = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(resp.as_bytes()).await;
                        return;
                    }

                    let expected_auth = format!("Bearer {expected_token}");
                    if headers.get("authorization").map(String::as_str) != Some(&expected_auth) {
                        let payload = r#"{"ok":false,"code":"UNAUTHORIZED","message":"bad token"}"#;
                        let resp = format!(
                            "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                            payload.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        return;
                    }

                    let mut extra_resp_headers: Vec<(String, String)> = Vec::new();
                    let (status_line, content_type, resp_bytes): (&str, &str, Vec<u8>) = match (
                        method.as_str(),
                        path.as_str(),
                    ) {
                        ("GET", "/fleet/status") => {
                            let healthy_count = if st.node_healthy
                                && !st.node_cordoned
                                && st.node_circuit_open_until_ms.is_none()
                            {
                                1
                            } else {
                                0
                            };
                            let payload = json!({
                                    "ok": true,
                                    "totals": {
                                        "activeLeases": if st.active_lease_id.is_some() { 1 } else { 0 },
                                        "healthyNodes": healthy_count
                                    },
                                    "nodes": [{
                                        "nodeId": "bm-1",
                                        "tier": "bare-metal",
                                        "healthy": st.node_healthy,
                                        "admissionAllowed": st.node_healthy && !st.node_cordoned,
                                        "cordoned": st.node_cordoned,
                                        "circuitOpenUntilMs": st.node_circuit_open_until_ms,
                                        "lastHeartbeatAgeMs": 500
                                    }]
                                })
                                .to_string();
                            ("200 OK", "application/json", payload.into_bytes())
                        }
                        ("POST", "/leases/acquire") => {
                            st.next_lease_seq += 1;
                            let lid = format!("lease-{}", st.next_lease_seq);
                            st.active_lease_id = Some(lid.clone());
                            let now = now_epoch_ms();
                            let payload = json!({
                                "ok": true,
                                "proxyUrl": format!("/proxy/{lid}"),
                                "lease": {
                                    "leaseId": lid,
                                    "nodeId": "bm-1",
                                    "slotId": "slot-1",
                                    "tier": "bare-metal",
                                    "acquiredAtMs": now,
                                    "expiresAtMs": now + 120_000,
                                }
                            })
                            .to_string();
                            ("201 Created", "application/json", payload.into_bytes())
                        }
                        ("POST", p) if p.starts_with("/leases/") && p.ends_with("/renew") => {
                            let now = now_epoch_ms();
                            let payload = json!({
                                "ok": true,
                                "lease": { "expiresAtMs": now + 180_000 }
                            })
                            .to_string();
                            ("200 OK", "application/json", payload.into_bytes())
                        }
                        ("POST", p) if p.starts_with("/leases/") && p.ends_with("/release") => {
                            st.active_lease_id = None;
                            let payload = json!({ "ok": true }).to_string();
                            ("200 OK", "application/json", payload.into_bytes())
                        }
                        ("GET", p) if p.ends_with("/slot/slot-1/screenshot") => {
                            if let Some((code_num, err_code)) = st.expire_next_data_plane.take() {
                                let status_line = match code_num {
                                    403 => "403 Forbidden",
                                    404 => "404 Not Found",
                                    410 => "410 Gone",
                                    503 => "503 Service Unavailable",
                                    _ => "409 Conflict",
                                };
                                let payload = json!({
                                    "ok": false,
                                    "code": err_code,
                                    "message": format!("stale lease: {err_code}")
                                })
                                .to_string();
                                (status_line, "application/json", payload.into_bytes())
                            } else if st.invalid_png_next {
                                st.invalid_png_next = false;
                                (
                                    "200 OK",
                                    "text/html",
                                    b"<html><body>proxy login</body></html>".to_vec(),
                                )
                            } else {
                                extra_resp_headers = st.screenshot_headers.clone();
                                ("200 OK", "image/png", PNG_1X1.to_vec())
                            }
                        }
                        ("GET", p) if p.ends_with("/slot/slot-1/status") => {
                            let payload = if let Some((pw, ph, scale)) = st.slot_status_geometry {
                                json!({
                                    "ok": true,
                                    "slotId": "slot-1",
                                    "pointWidth": pw,
                                    "pointHeight": ph,
                                    "scale": scale
                                })
                            } else {
                                json!({ "ok": true, "slotId": "slot-1" })
                            }
                            .to_string();
                            ("200 OK", "application/json", payload.into_bytes())
                        }
                        ("GET", p) if p.ends_with("/slot/slot-1/ax") => {
                            let payload = json!({
                                    "ok": true,
                                    "raw": "screen 393x852\n@e1 [button] \"-50% Sale\" (20,100,200,44)\n@e2 [button] \"Continue\" (20,700,350,52)\n"
                                })
                                .to_string();
                            ("200 OK", "application/json", payload.into_bytes())
                        }
                        ("POST", p) if p.ends_with("/slot/slot-1/type") => {
                            if st.fail_secret_type {
                                st.fail_secret_type = false;
                                // Include JSON-escaped quotes and backslashes to verify post-parse redaction (M1).
                                let payload = json!({
                                    "ok": false,
                                    "code": "INTERNAL_ERROR",
                                    "message": "failed typing SUPER_\"SECRET\"\\PW_99"
                                })
                                .to_string();
                                (
                                    "500 Internal Server Error",
                                    "application/json",
                                    payload.into_bytes(),
                                )
                            } else {
                                let payload = json!({ "ok": true }).to_string();
                                ("200 OK", "application/json", payload.into_bytes())
                            }
                        }
                        ("POST", p) if p.ends_with("/slot/slot-1/wait-still") => {
                            let payload = json!({ "ok": true, "raw": "settled" }).to_string();
                            ("200 OK", "application/json", payload.into_bytes())
                        }
                        ("GET", p) if p.contains("/slot/slot-1/logs") => {
                            let payload =
                                json!({ "ok": true, "logs": "app-log-line-1\napp-log-line-2" })
                                    .to_string();
                            ("200 OK", "application/json", payload.into_bytes())
                        }
                        ("POST", p) if p.ends_with("/slot/slot-1/install") => {
                            let payload = json!({
                                "ok": true,
                                "bundleId": "com.example.uploaded"
                            })
                            .to_string();
                            ("200 OK", "application/json", payload.into_bytes())
                        }
                        ("POST", p) if p.ends_with("/slot/slot-1/recover") => {
                            let payload = json!({ "ok": true, "detail": "springboard recovered" })
                                .to_string();
                            ("200 OK", "application/json", payload.into_bytes())
                        }
                        ("POST", p) if p.starts_with("/proxy/") && p.contains("/slot/slot-1/") => {
                            let payload = json!({ "ok": true }).to_string();
                            ("200 OK", "application/json", payload.into_bytes())
                        }
                        _ => {
                            let payload =
                                json!({ "ok": false, "code": "NOT_FOUND", "message": path })
                                    .to_string();
                            ("404 Not Found", "application/json", payload.into_bytes())
                        }
                    };

                    let mut extra_hdr_block = String::new();
                    for (k, v) in extra_resp_headers {
                        extra_hdr_block.push_str(&format!("{k}: {v}\r\n"));
                    }
                    let header = format!(
                        "HTTP/1.1 {status_line}\r\nContent-Type: {content_type}\r\n{extra_hdr_block}Content-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_bytes.len()
                    );
                    let _ = stream.write_all(header.as_bytes()).await;
                    let _ = stream.write_all(&resp_bytes).await;
                });
            }
        });

        (format!("http://127.0.0.1:{}", addr.port()), state, handle)
    }

    #[tokio::test]
    async fn full_lifecycle_proxy_actions_persistence_and_security() {
        let token = "fleet-api-test-secret-xyz";
        let (url, state, server_handle) = spawn_mock_coordinator(token).await;
        let state_dir = std::env::temp_dir().join(format!(
            "iosmux-fleet-test-{}-{}",
            std::process::id(),
            now_epoch_ms()
        ));
        let _ = std::fs::create_dir_all(&state_dir);

        let mut cfg = make_fleet_config(&url, Some(token));
        cfg.fleet_prefer_tier = Some("bare-metal".into());
        let drv = FleetDriver::new(cfg.clone()).with_lease_state_dir(state_dir.clone());

        // Debug representation MUST redact bearer token.
        let dbg = format!("{drv:?}");
        assert!(!dbg.contains(token));
        assert!(dbg.contains("[REDACTED]"));

        // 0. terminate() with NO active lease MUST be a no-op and MUST NOT acquire a lease (M6).
        drv.terminate("com.example.demo").await.unwrap();
        assert!(drv.active_lease().await.is_none());
        assert!(state.lock().await.requests.is_empty());

        // 1. Health check before prepare -> Parked with 1/1 healthy nodes; unhealthy node -> Degraded (H3).
        let rep0 = drv.health_check().await.unwrap();
        assert_eq!(rep0.status, HealthStatus::Parked);

        state.lock().await.node_healthy = false;
        let rep_bad = drv.health_check().await.unwrap();
        assert_eq!(rep_bad.status, HealthStatus::Degraded);
        state.lock().await.node_healthy = true;

        // 2. prepare() acquires lease and sends `"preferredTier"` (H2) + persists 0600 file (M4).
        drv.prepare().await.unwrap();
        let active = drv.active_lease().await.expect("lease should be active");
        assert_eq!(active.lease_id, "lease-1");
        assert_eq!(active.slot_id, "slot-1");
        {
            let st = state.lock().await;
            let acq = st
                .requests
                .iter()
                .find(|(m, p, _, _)| m == "POST" && p == "/leases/acquire")
                .expect("acquire request should exist");
            let acq_json: Value = serde_json::from_slice(&acq.3).unwrap();
            assert_eq!(acq_json["preferredTier"], "bare-metal");
            assert!(acq_json.get("preferTier").is_none());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(drv.state_file_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // 3. A second FleetDriver instance (simulating separate CLI invocation) reuses persisted lease!
        let drv2 = FleetDriver::new(cfg).with_lease_state_dir(state_dir.clone());
        let reused = drv2
            .active_lease()
            .await
            .expect("persisted lease should load");
        assert_eq!(reused.lease_id, "lease-1");

        // Clearing an unrelated/older leaseId MUST NOT clobber the newer on-disk lease (M4).
        drv2.clear_cached_lease(Some("lease-0-old")).await;
        assert_eq!(drv2.active_lease().await.unwrap().lease_id, "lease-1");

        // 4. Data-plane actions over `/proxy/lease-1/slot/slot-1/*`.
        drv2.open("com.example.demo").await.unwrap();
        let ax = drv2.snapshot_ax().await.unwrap();
        assert_eq!(ax.nodes.len(), 2);

        // Leading-'-' label MUST resolve locally via AX tree -> coordinate tap (avoiding flag injection).
        drv2.tap_target(&TapTarget::Text {
            query: "-50% Sale".into(),
        })
        .await
        .unwrap();

        // Screenshot writes valid 1x1 PNG with dimensions, and rejects non-PNG HTML 200 (M7).
        let shot_path = state_dir.join("shot.png");
        let meta = drv2.screenshot(&shot_path).await.unwrap();
        assert_eq!(meta.width, 1);
        assert_eq!(meta.height, 1);
        assert_eq!(meta.bytes, PNG_1X1.len() as u64);

        let bad_shot_path = state_dir.join("bad-shot.png");
        state.lock().await.invalid_png_next = true;
        let bad_err = drv2.screenshot(&bad_shot_path).await.unwrap_err();
        assert!(matches!(bad_err, IosmuxError::Parse { .. }));
        assert!(!bad_shot_path.exists());

        // Secret type_text error MUST redact JSON-escaped secrets (quotes/backslashes) too (M1)!
        state.lock().await.fail_secret_type = true;
        let tricky_secret = "SUPER_\"SECRET\"\\PW_99";
        let err = drv2.type_text(tricky_secret, true).await.unwrap_err();
        let err_str = err.to_string();
        assert!(!err_str.contains(tricky_secret));
        assert!(err_str.contains("[REDACTED]"));

        drv2.type_text("normal-text", false).await.unwrap();
        drv2.press_key(&KeyAction::Home).await.unwrap();
        drv2.open_url("myapp://home").await.unwrap();
        drv2.scroll(ScrollDir::Down, 0.75).await.unwrap();
        drv2.set_appearance(Appearance::Dark).await.unwrap();
        let settled = drv2.wait_still(3).await.unwrap();
        assert!(settled.settled);
        let logs = drv2.logs(Some("com.example.demo"), 50).await.unwrap();
        assert!(logs.contains("app-log-line-1"));
        let rec = drv2.recover().await.unwrap();
        assert!(rec.recovered);

        // Binary `.ipa` install upload with uppercase extension & tricky filename (M5).
        let fake_ipa = state_dir.join("MyApp.IPA");
        std::fs::write(&fake_ipa, b"PK\x03\x04fake-ipa").unwrap();
        let installed_bid = drv2
            .install(&AppArtifact::IpaFile { path: fake_ipa })
            .await
            .unwrap();
        assert_eq!(installed_bid, "com.example.uploaded");
        {
            let st = state.lock().await;
            let inst = st
                .requests
                .iter()
                .rev()
                .find(|(m, p, _, _)| m == "POST" && p.ends_with("/install"))
                .unwrap();
            assert_eq!(
                inst.2.get("x-iosmux-filename").map(String::as_str),
                Some("MyApp.ipa")
            );
        }

        // Renew explicitly.
        let renewed = drv2.renew_lease(Some(180)).await.unwrap();
        assert!(renewed.expires_at_ms > active.expires_at_ms);

        // 410 LEASE_EXPIRED, 503 CONTAINER_NOT_RUNNING, 403 SLOT_MISMATCH, 404 SLOT_NOT_FOUND
        // MUST all evict the stale lease cleanly (H4).
        for (status_num, code) in [
            (410u16, "LEASE_EXPIRED"),
            (503u16, "CONTAINER_NOT_RUNNING"),
            (403u16, "SLOT_MISMATCH"),
            (404u16, "SLOT_NOT_FOUND"),
        ] {
            if drv2.active_lease().await.is_none() {
                drv2.prepare().await.unwrap();
            }
            state.lock().await.expire_next_data_plane = Some((status_num, code));
            assert!(
                drv2.screenshot(&shot_path).await.is_err(),
                "expected {status_num} {code} to fail"
            );
            assert!(
                drv2.active_lease().await.is_none(),
                "expected {status_num} {code} to evict stale lease"
            );
        }

        // Re-prepare acquires a fresh lease, then park() releases it.
        drv2.prepare().await.unwrap();
        assert!(drv2.active_lease().await.is_some());
        drv2.park().await.unwrap();
        assert!(drv2.active_lease().await.is_none());

        // 302 redirect MUST fail closed without following!
        state.lock().await.force_redirect = true;
        let redir_err = drv2.fleet_status().await.unwrap_err().to_string();
        assert!(redir_err.contains("redirect"));

        server_handle.abort();
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    #[test]
    fn sanitizes_upload_filenames_and_safe_ids() {
        assert_eq!(sanitize_upload_filename("MyApp.IPA", ".ipa"), "MyApp.ipa");
        assert_eq!(
            sanitize_upload_filename("-evil..v2.ipa", ".ipa"),
            "evil_v2.ipa"
        );
        assert_eq!(
            sanitize_upload_filename("..hidden.app.zip", ".app.zip"),
            "hidden.app.zip"
        );
        assert_eq!(sanitize_upload_filename("----.ipa", ".ipa"), "app.ipa");

        assert!(is_safe_id("slot-1"));
        assert!(is_safe_id("lease_abc.1"));
        assert!(!is_safe_id("."));
        assert!(!is_safe_id(".."));
        assert!(!is_safe_id("-leading"));
        assert!(!is_safe_id("a..b"));
        assert!(!is_safe_id(&"a".repeat(65)));
    }

    #[tokio::test]
    async fn fails_closed_on_missing_token_or_insecure_remote_http() {
        let insecure = FleetDriver::new(make_fleet_config(
            "http://fleet.remote.example:8787",
            Some("tok"),
        ));
        let err = insecure.prepare().await.unwrap_err().to_string();
        assert!(err.contains("non-loopback plain `http://`"));

        let rep = insecure.health_check().await.unwrap();
        assert_eq!(rep.status, HealthStatus::Unavailable);
    }

    #[test]
    fn stale_lease_response_requires_explicit_code_on_404_and_legacy_lease_deserializes() {
        // Generic reverse-proxy 404 without a lease error code must NOT wipe active lease
        assert!(!is_stale_lease_response(
            StatusCode::NOT_FOUND,
            &json!({"ok": false, "raw": "<html>404 Not Found</html>"})
        ));
        assert!(!is_stale_lease_response(
            StatusCode::NOT_FOUND,
            &json!({"ok": false, "code": "NOT_FOUND"})
        ));
        // Explicit lease/slot 404 codes still evict
        assert!(is_stale_lease_response(
            StatusCode::NOT_FOUND,
            &json!({"ok": false, "code": "LEASE_NOT_FOUND"})
        ));
        assert!(is_stale_lease_response(
            StatusCode::NOT_FOUND,
            &json!({"ok": false, "code": "SLOT_NOT_FOUND"})
        ));

        // Legacy persisted lease JSON containing removed `proxy_url` field still loads cleanly
        let legacy_json = json!({
            "lease_id": "lease-legacy",
            "node_id": "bm-1",
            "slot_id": "slot-1",
            "tier": "bare-metal",
            "proxy_url": "/proxy/lease-legacy",
            "expires_at_ms": 9_999_999_999_999u64,
            "acquired_at_ms": 1_000_000u64,
            "bundle_id": null,
            "fleet_url": "https://fleet.example",
            "fleet_id": "default"
        });
        let parsed: ActiveFleetLease = serde_json::from_value(legacy_json).unwrap();
        assert_eq!(parsed.lease_id, "lease-legacy");
    }

    #[tokio::test]
    async fn health_check_treats_expired_circuit_open_timestamp_as_healthy() {
        let token = "fleet-circuit-test-tok";
        let (url, state, server_handle) = spawn_mock_coordinator(token).await;
        let drv = FleetDriver::new(make_fleet_config(&url, Some(token)));

        // Expired circuitOpenUntilMs (in the past) -> node is healthy (Parked)
        state.lock().await.node_circuit_open_until_ms = Some(now_epoch_ms().saturating_sub(60_000));
        let rep_past = drv.health_check().await.unwrap();
        assert_eq!(rep_past.status, HealthStatus::Parked);

        // Future circuitOpenUntilMs -> circuit open -> Degraded
        state.lock().await.node_circuit_open_until_ms = Some(now_epoch_ms().saturating_add(60_000));
        let rep_future = drv.health_check().await.unwrap();
        assert_eq!(rep_future.status, HealthStatus::Degraded);

        server_handle.abort();
    }

    #[test]
    fn contract_fixtures_match_rust_constants() {
        use std::collections::BTreeSet;

        let raw = include_str!("../../../infra/cf-do-fleet/contract-fixtures.json");
        let fixtures: Value = serde_json::from_str(raw).expect("valid contract-fixtures.json");

        assert_eq!(
            fixtures["defaultFleetId"].as_str(),
            Some(DEFAULT_FLEET_ID),
            "defaultFleetId mismatch"
        );

        let limits = &fixtures["limits"];
        assert_eq!(limits["minLeaseTtlSecs"].as_u64(), Some(MIN_FLEET_TTL_SECS));
        assert_eq!(limits["maxLeaseTtlSecs"].as_u64(), Some(MAX_FLEET_TTL_SECS));
        assert_eq!(
            limits["maxInstallUploadBytes"].as_u64(),
            Some(MAX_INSTALL_UPLOAD_BYTES)
        );
        let client_acquire_ms = limits["clientAcquireTimeoutMs"]
            .as_u64()
            .expect("clientAcquireTimeoutMs");
        let max_cold_wake_ms = limits["maxColdBurstWakeMs"]
            .as_u64()
            .expect("maxColdBurstWakeMs");
        assert!(
            client_acquire_ms >= max_cold_wake_ms,
            "clientAcquireTimeoutMs ({client_acquire_ms}) must be >= maxColdBurstWakeMs ({max_cold_wake_ms})"
        );
        let drv = FleetDriver::new(make_fleet_config("http://127.0.0.1:8787", Some("tok")));
        assert_eq!(
            drv.acquire_timeout().as_millis() as u64,
            client_acquire_ms,
            "acquire_timeout() must match clientAcquireTimeoutMs"
        );

        let fixture_codes: BTreeSet<&str> = fixtures["staleLeaseCodes"]
            .as_array()
            .expect("staleLeaseCodes array")
            .iter()
            .map(|v| v.as_str().expect("string stale lease code"))
            .collect();
        let rust_codes: BTreeSet<&str> = STALE_LEASE_CODES.into_iter().collect();
        assert_eq!(
            fixture_codes, rust_codes,
            "STALE_LEASE_CODES must match contract-fixtures.json exactly"
        );

        let fidelity = &fixtures["fidelityDefaultScale"];
        let fast_scale = fidelity["fast"].as_u64().expect("fast scale");
        let high_scale = fidelity["high"].as_u64().expect("high scale");
        assert_eq!(fast_scale, 2);
        assert_eq!(high_scale, 3);
        assert_eq!(u64::from(FIDELITY_FAST_MAX_SCALE), fast_scale);
        assert_eq!(
            default_scale_for_fidelity(X86SimFidelity::Fast, 3),
            fast_scale as f32
        );
        assert_eq!(
            default_scale_for_fidelity(X86SimFidelity::High, 3),
            high_scale as f32
        );

        let headers = &fixtures["headers"];
        assert_eq!(headers["fleetId"].as_str(), Some(HEADER_FLEET_ID));
        assert_eq!(
            headers["screenPointWidth"].as_str(),
            Some(HEADER_SCREEN_POINT_WIDTH)
        );
        assert_eq!(
            headers["screenPointHeight"].as_str(),
            Some(HEADER_SCREEN_POINT_HEIGHT)
        );
        assert_eq!(headers["screenScale"].as_str(), Some(HEADER_SCREEN_SCALE));
    }

    #[tokio::test]
    async fn screenshot_scale_header_and_slot_status_align_tap_coordinates() {
        let token = "fleet-scale-test-tok";
        let (url, state, server_handle) = spawn_mock_coordinator(token).await;
        let state_dir = std::env::temp_dir().join(format!(
            "iosmux-fleet-scale-test-{}-{}",
            std::process::id(),
            now_epoch_ms()
        ));
        let _ = std::fs::create_dir_all(&state_dir);

        // Configure fidelity=high and pixel_density=3 (default scale would be 3.0)
        let mut cfg = make_fleet_config(&url, Some(token));
        cfg.fidelity = X86SimFidelity::High;
        cfg.pixel_density = 3;
        let drv = FleetDriver::new(cfg).with_lease_state_dir(state_dir.clone());

        // Server reports scale=2 on /screenshot response headers
        state.lock().await.screenshot_headers = vec![
            (HEADER_SCREEN_POINT_WIDTH.to_string(), "393".to_string()),
            (HEADER_SCREEN_POINT_HEIGHT.to_string(), "852".to_string()),
            (HEADER_SCREEN_SCALE.to_string(), "2".to_string()),
        ];

        let shot_path = state_dir.join("scaled-shot.png");
        drv.screenshot(&shot_path).await.unwrap();

        // Tap (100, 200) must honor cached x-screen-scale: 2 -> (200, 400), NOT 3x (300, 600)
        drv.tap(100.0, 200.0).await.unwrap();
        {
            let st = state.lock().await;
            let tap_req = st
                .requests
                .iter()
                .rev()
                .find(|(m, p, _, _)| m == "POST" && p.ends_with("/tap"))
                .expect("tap request should be recorded");
            let tap_body: Value = serde_json::from_slice(&tap_req.3).unwrap();
            assert_eq!(tap_body["x"].as_f64(), Some(200.0));
            assert_eq!(tap_body["y"].as_f64(), Some(400.0));
        }

        // GET /slot/:id/status returning pointWidth/pointHeight/scale=3 updates cached scale
        state.lock().await.slot_status_geometry = Some((402, 874, 3));
        drv.slot_status().await.unwrap();
        drv.tap(100.0, 200.0).await.unwrap();
        {
            let st = state.lock().await;
            let tap_req = st
                .requests
                .iter()
                .rev()
                .find(|(m, p, _, _)| m == "POST" && p.ends_with("/tap"))
                .expect("second tap request should be recorded");
            let tap_body: Value = serde_json::from_slice(&tap_req.3).unwrap();
            assert_eq!(tap_body["x"].as_f64(), Some(300.0));
            assert_eq!(tap_body["y"].as_f64(), Some(600.0));
        }

        server_handle.abort();
        let _ = std::fs::remove_dir_all(&state_dir);
    }
}
