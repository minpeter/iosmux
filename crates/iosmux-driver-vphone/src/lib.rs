pub mod qmp;
pub mod sock;

use std::path::Path;
use std::process::Stdio;
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use chrono::Utc;
use iosmux_core::{
    AppArtifact, Appearance, AxNode, AxSnapshot, AxSource, DeviceConfig, DeviceKind,
    DeviceOrientation, DriverCapabilities, EdgeSwipeKind, FrameMeta, HardwareAction, HealthReport,
    HealthStatus, InstalledApp, IosDriver, IosmuxError, KeyAction, LocationSpec, PrivacyAction,
    RecoverResult, RectF32, ResolvedTapTarget, Result, RgbFrame, ScrollDir, SettleResult,
    TapTarget, scrub_secret,
};
use serde_json::{Value, json};
use tokio::process::Command;

pub use qmp::{QmpClient, parse_ppm_p6_to_rgb};
pub use sock::{
    DEFAULT_VIEWPORT_HEIGHT, DEFAULT_VIEWPORT_WIDTH, DisplayGeometry, VphoneSockClient,
    extract_rpc_payload, extract_screenshot_bytes, parse_display_geometry,
};

/// File extensions that should never be accepted as bundle ID suffixes when scanning stdout.
const ALWAYS_DISALLOWED_SUFFIXES: &[&str] = &[
    "ipa",
    "zip",
    "plist",
    "sqlite",
    "sqlite3",
    "png",
    "jpg",
    "jpeg",
    "webp",
    "json",
    "toml",
    "yaml",
    "yml",
    "dylib",
    "framework",
    "xcarchive",
    "mobileprovision",
    "pem",
    "crt",
    "tar",
    "gz",
    "dmg",
    "pkg",
];

/// Common 2-segment filename extensions rejected only when the token has exactly 2 segments
/// (e.g. rejects `MyApp.app` / `TCC.db` / `install.log`, while allowing `com.example.app`).
const TWO_SEGMENT_DISALLOWED_SUFFIXES: &[&str] = &["app", "db", "log", "txt", "sh", "key"];

/// Concrete execution transport for [`VphoneDriver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VphoneTransport {
    /// Transport A: macOS Apple Silicon `Lakr233/vphone-cli` (v3.4.x, `Hypervisor.framework`),
    /// driven via `vphone.sock` JSON-line control socket or `vphone-launchpad-cli`
    /// (`guest send` / `guest rpc`) CLI fallback.
    MacosVphoneCli,
    /// Transport B: Linux `YahiaAngelo/vphone-linux` (v0.9.1+, QEMU `-M vresearch101`),
    /// driven via `vphone` CLI subcommands (`start`, `stop`, `save`, `resume`, `run`, `shot`,
    /// `ui`, `tap`, `wait`, `shell`, `clone`, `reset`) + [`QmpClient`].
    LinuxVphoneQemu,
}

impl VphoneTransport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MacosVphoneCli => "macos-vphone-cli",
            Self::LinuxVphoneQemu => "linux-vphone-qemu",
        }
    }
}

fn parse_socket_spec(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(stripped) = trimmed.strip_prefix("unix://") {
        let p = stripped.trim();
        return (!p.is_empty()).then(|| p.to_string());
    }
    if trimmed.ends_with(".sock") {
        return Some(trimmed.to_string());
    }
    None
}

/// Resolve an explicit or environment-configured `vphone.sock` Unix socket path from
/// [`DeviceConfig`] (`vphone_socket`, `udid`, `vphone_cli`, `binary`) or
/// `IOSMUX_VPHONE_SOCK` / `VPHONE_SOCK`.
pub fn resolve_vphone_sock_path(cfg: &DeviceConfig) -> Option<String> {
    if let Some(raw) = cfg.vphone_socket.as_deref() {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Some(
                trimmed
                    .strip_prefix("unix://")
                    .unwrap_or(trimmed)
                    .to_string(),
            );
        }
    }
    if cfg.qmp_socket.is_some() {
        return None;
    }
    for candidate in [
        cfg.udid.as_deref(),
        cfg.vphone_cli.as_deref(),
        cfg.binary.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(sock) = parse_socket_spec(candidate) {
            return Some(sock);
        }
    }
    for env_key in ["IOSMUX_VPHONE_SOCK", "VPHONE_SOCK"] {
        if let Ok(val) = std::env::var(env_key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(
                    trimmed
                        .strip_prefix("unix://")
                        .unwrap_or(trimmed)
                        .to_string(),
                );
            }
        }
    }
    None
}

/// Pure, testable transport selector choosing between macOS `Lakr233/vphone-cli` and
/// Linux `YahiaAngelo/vphone-linux` (QEMU).
pub fn detect_vphone_transport(
    cfg: &DeviceConfig,
    sock_path: Option<&str>,
    is_macos: bool,
) -> VphoneTransport {
    // 0. Explicit `vphone_transport` override in DeviceConfig takes highest precedence.
    if let Some(explicit) = cfg.vphone_transport.as_deref().map(str::trim) {
        match explicit.to_ascii_lowercase().as_str() {
            "macos-vphone-cli" | "macos" | "vphone-cli" | "sock" | "launchpad" => {
                return VphoneTransport::MacosVphoneCli;
            }
            "linux-vphone-qemu" | "linux" | "qemu" | "vphone-linux" | "qmp" => {
                return VphoneTransport::LinuxVphoneQemu;
            }
            _ => {}
        }
    }
    // 1. Explicit/detected `vphone.sock` without QMP always selects macOS `vphone-cli` JSON-line lane.
    if sock_path.is_some() && cfg.qmp_socket.is_none() {
        return VphoneTransport::MacosVphoneCli;
    }
    // 2. Configured QMP socket always selects Linux QEMU `vphone-linux`.
    if cfg.qmp_socket.is_some() {
        return VphoneTransport::LinuxVphoneQemu;
    }
    // 3. Binary name inspection (`vphone_cli` takes precedence over `binary`).
    let configured_bin = cfg
        .vphone_cli
        .as_deref()
        .or(cfg.binary.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty() && parse_socket_spec(s).is_none());

    if let Some(bin) = configured_bin {
        let base = Path::new(bin)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(bin)
            .to_ascii_lowercase();

        if base.contains("vphone-launchpad") {
            return VphoneTransport::MacosVphoneCli;
        }
        if base == "vphone" {
            return VphoneTransport::LinuxVphoneQemu;
        }
        if base.contains("vphone-cli") {
            return if is_macos {
                VphoneTransport::MacosVphoneCli
            } else {
                VphoneTransport::LinuxVphoneQemu
            };
        }
    }

    if is_macos {
        VphoneTransport::MacosVphoneCli
    } else {
        VphoneTransport::LinuxVphoneQemu
    }
}

pub struct VphoneDriver {
    cfg: DeviceConfig,
    sock_path_override: Option<String>,
    geometry_cache: RwLock<Option<DisplayGeometry>>,
}

impl VphoneDriver {
    pub fn new(cfg: DeviceConfig) -> Self {
        Self {
            cfg,
            sock_path_override: None,
            geometry_cache: RwLock::new(None),
        }
    }

    /// Construct a [`VphoneDriver`] pinned to a specific `vphone.sock` Unix socket path
    /// (Transport A — macOS `Lakr233/vphone-cli` v3.4.x).
    pub fn with_sock_path(cfg: DeviceConfig, sock_path: impl Into<String>) -> Self {
        Self {
            cfg,
            sock_path_override: Some(sock_path.into()),
            geometry_cache: RwLock::new(None),
        }
    }

    fn effective_sock_path(&self) -> Option<String> {
        self.sock_path_override
            .clone()
            .or_else(|| resolve_vphone_sock_path(&self.cfg))
    }

    /// Return the resolved transport (`MacosVphoneCli` or `LinuxVphoneQemu`).
    pub fn transport(&self) -> VphoneTransport {
        let sock = self.effective_sock_path();
        detect_vphone_transport(&self.cfg, sock.as_deref(), cfg!(target_os = "macos"))
    }

    /// Return the currently cached live display geometry, if fetched.
    pub fn cached_geometry(&self) -> Option<DisplayGeometry> {
        *self
            .geometry_cache
            .read()
            .unwrap_or_else(|e| e.into_inner())
    }

    fn store_geometry(&self, geom: DisplayGeometry) {
        let mut guard = self
            .geometry_cache
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *guard = Some(geom);
    }

    fn sock_client(&self) -> Option<VphoneSockClient> {
        let path = self.effective_sock_path()?;
        Some(VphoneSockClient::with_timeout(
            path,
            Duration::from_secs(self.cli_timeout_secs()),
        ))
    }

    fn vm_name(&self) -> &str {
        self.cfg
            .udid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && parse_socket_spec(s).is_none())
            .unwrap_or(self.cfg.id.as_str())
    }

    fn cli(&self) -> &str {
        if let Some(bin) = self
            .cfg
            .vphone_cli
            .as_deref()
            .or(self.cfg.binary.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty() && parse_socket_spec(s).is_none())
        {
            return bin;
        }
        match self.transport() {
            VphoneTransport::MacosVphoneCli => "vphone-launchpad-cli",
            VphoneTransport::LinuxVphoneQemu => "vphone",
        }
    }

    fn cli_timeout_secs(&self) -> u64 {
        self.cfg.timeout_secs.max(15)
    }

    fn qmp(&self) -> Option<QmpClient> {
        if self.transport() != VphoneTransport::LinuxVphoneQemu {
            return None;
        }
        self.cfg.qmp_socket.as_deref().map(QmpClient::new)
    }

    async fn run_vphone_cli(&self, args: &[&str]) -> Result<String> {
        self.run_vphone_cli_inner(args, None).await
    }

    async fn run_vphone_cli_inner(&self, args: &[&str], secret: Option<&str>) -> Result<String> {
        let bin = self.cli();
        let timeout_secs = self.cli_timeout_secs();
        let cmd_label = match secret {
            Some(sec) => {
                let redacted_args: Vec<String> =
                    args.iter().map(|&a| scrub_secret(a, sec)).collect();
                format!("{bin} {}", redacted_args.join(" "))
            }
            None => format!("{bin} {}", args.join(" ")),
        };

        let mut attempt = 0u8;
        let child = loop {
            let mut cmd = Command::new(bin);
            cmd.args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true);

            match cmd.spawn() {
                Ok(c) => break c,
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && attempt < 3 => {
                    attempt += 1;
                    tokio::time::sleep(Duration::from_millis(25 * u64::from(attempt))).await;
                }
                Err(e) => return Err(IosmuxError::spawn_failed(bin, e)),
            }
        };

        let out =
            match tokio::time::timeout(Duration::from_secs(timeout_secs), child.wait_with_output())
                .await
            {
                Ok(res) => res.map_err(|e| IosmuxError::spawn_failed(bin, e))?,
                Err(_) => {
                    return Err(IosmuxError::Timeout {
                        cmd: cmd_label,
                        timeout_secs,
                    });
                }
            };

        let mut stdout = String::from_utf8_lossy(&out.stdout).to_string();
        if !out.status.success() {
            let mut stderr = String::from_utf8_lossy(&out.stderr).to_string();
            if let Some(sec) = secret {
                stdout = scrub_secret(&stdout, sec);
                stderr = scrub_secret(&stderr, sec);
            }
            return Err(IosmuxError::command_failed_with_output(
                cmd_label, out.status, &stdout, &stderr,
            ));
        }
        Ok(stdout)
    }

    async fn run_cli_with_fallback(&self, primary: &[&str], fallback: &[&str]) -> Result<String> {
        match self.run_vphone_cli(primary).await {
            Ok(out) => Ok(out),
            Err(err @ IosmuxError::Timeout { .. }) => Err(err),
            Err(err) => {
                if matches!(
                    &err,
                    IosmuxError::CommandFailed { stderr, .. }
                        if stderr.contains("not found on PATH")
                            || stderr.contains("failed to spawn")
                ) {
                    return Err(err);
                }
                self.run_vphone_cli(fallback).await
            }
        }
    }

    async fn run_key_with_fallback(&self, primary: &[&str], fallback: &[&str]) -> Result<()> {
        self.run_cli_with_fallback(primary, fallback)
            .await
            .map(|_| ())
    }

    // -------------------------------------------------------------------------
    // Transport A helpers (macOS `Lakr233/vphone-cli` `vphone.sock` & `vphone-launchpad-cli`)
    // -------------------------------------------------------------------------

    async fn macos_send(&self, request: Value, secret: Option<&str>) -> Result<Value> {
        if let Some(client) = self.sock_client() {
            return client.send_with_secret(request, secret).await;
        }
        let vm = self.vm_name();
        let payload = serde_json::to_string(&request)?;
        let out = self
            .run_vphone_cli_inner(&["guest", "send", vm, &payload], secret)
            .await?;
        parse_cli_json_or_ok(&out, "vphone-launchpad-cli guest send", secret)
    }

    async fn macos_rpc(&self, method: &str, params: Value, secret: Option<&str>) -> Result<Value> {
        if let Some(client) = self.sock_client() {
            return client.rpc_with_secret(method, params, secret).await;
        }
        let vm = self.vm_name();
        let payload = serde_json::to_string(&params)?;
        let out = self
            .run_vphone_cli_inner(&["guest", "rpc", vm, method, &payload], secret)
            .await?;
        parse_cli_json_or_ok(
            &out,
            &format!("vphone-launchpad-cli guest rpc {method}"),
            secret,
        )
    }

    /// Fetch and cache live display geometry on macOS `vphone-cli`, falling back to `448x932`
    /// only if `display.geometry` is unavailable.
    async fn refresh_geometry_macos(&self) -> DisplayGeometry {
        if let Ok(reply) = self
            .macos_send(json!({ "t": "display.geometry" }), None)
            .await
            && let Some(geom) = parse_display_geometry(&reply)
        {
            self.store_geometry(geom);
            return geom;
        }
        self.cached_geometry().unwrap_or_default()
    }

    async fn current_geometry(&self) -> DisplayGeometry {
        if let Some(geom) = self.cached_geometry() {
            return geom;
        }
        if self.transport() == VphoneTransport::MacosVphoneCli {
            return self.refresh_geometry_macos().await;
        }
        DisplayGeometry::default()
    }

    /// Generate SQL to pre-grant common TCC permissions in the research iOS guest so OS dialogs never pop up.
    ///
    /// Returns an empty string if `bundle_id` is not a strictly valid reverse-DNS bundle identifier,
    /// protecting both SQLite queries and shell quoting from injection.
    pub fn tcc_pregrant_sql(bundle_id: &str) -> String {
        let trimmed = bundle_id.trim();
        if !is_valid_bundle_id(trimmed) {
            return String::new();
        }
        let services = [
            "kTCCServicePhotos",
            "kTCCServicePhotosAdd",
            "kTCCServiceCamera",
            "kTCCServiceMicrophone",
            "kTCCServiceLocation",
            "kTCCServiceLocalNetwork",
            "kTCCServiceBluetoothAlways",
            "kTCCServiceContactsFull",
            "kTCCServiceCalendar",
            "kTCCServiceReminders",
        ];
        let mut stmts = Vec::with_capacity(services.len());
        for svc in services {
            stmts.push(format!(
                "INSERT OR REPLACE INTO access(service,client,client_type,auth_value,auth_reason,auth_version,flags) \
                 VALUES('{svc}','{trimmed}',0,2,4,1,0);"
            ));
        }
        stmts.join(" ")
    }
}

fn parse_cli_json_or_ok(raw: &str, context: &str, secret: Option<&str>) -> Result<Value> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(json!({ "ok": true }));
    }
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        sock::check_sock_reply_error(&v, context, secret)?;
        return Ok(v);
    }
    for line in trimmed.lines().rev() {
        let l = line.trim();
        if (l.starts_with('{') || l.starts_with('['))
            && let Ok(v) = serde_json::from_str::<Value>(l)
        {
            sock::check_sock_reply_error(&v, context, secret)?;
            return Ok(v);
        }
    }
    Ok(json!({ "ok": true, "raw": trimmed }))
}

/// Map a high-level iOS privacy service name (e.g. `camera`, `location-always`, `all`)
/// to its corresponding Apple `TCC.db` `kTCCService*` key(s).
pub fn map_tcc_services(service: &str) -> Result<&'static [&'static str]> {
    let norm = service.trim().to_ascii_lowercase().replace('_', "-");
    match norm.as_str() {
        "location" | "location-always" => Ok(&["kTCCServiceLocation"]),
        "camera" => Ok(&["kTCCServiceCamera"]),
        "photos" => Ok(&["kTCCServicePhotos", "kTCCServicePhotosAdd"]),
        "photos-add" => Ok(&["kTCCServicePhotosAdd"]),
        "microphone" => Ok(&["kTCCServiceMicrophone"]),
        "contacts" => Ok(&["kTCCServiceAddressBook", "kTCCServiceContactsFull"]),
        "contacts-limited" => Ok(&["kTCCServiceContactsLimited"]),
        "calendar" => Ok(&["kTCCServiceCalendar"]),
        "reminders" => Ok(&["kTCCServiceReminders"]),
        "motion" => Ok(&["kTCCServiceMotion"]),
        "siri" => Ok(&["kTCCServiceSiri"]),
        "local-network" => Ok(&["kTCCServiceLocalNetwork"]),
        "bluetooth" | "bluetooth-always" => Ok(&["kTCCServiceBluetoothAlways"]),
        "media-library" => Ok(&["kTCCServiceMediaLibrary"]),
        "speech" | "speech-recognition" => Ok(&["kTCCServiceSpeechRecognition"]),
        "faceid" | "face-id" => Ok(&["kTCCServiceFaceID"]),
        "user-tracking" | "tracking" => Ok(&["kTCCServiceUserTracking"]),
        "all" => Ok(&[
            "kTCCServiceLocation",
            "kTCCServiceCamera",
            "kTCCServicePhotos",
            "kTCCServicePhotosAdd",
            "kTCCServiceMicrophone",
            "kTCCServiceAddressBook",
            "kTCCServiceContactsFull",
            "kTCCServiceCalendar",
            "kTCCServiceReminders",
            "kTCCServiceMotion",
            "kTCCServiceSiri",
            "kTCCServiceLocalNetwork",
            "kTCCServiceBluetoothAlways",
        ]),
        _ => Err(IosmuxError::Config(format!(
            "unknown iOS TCC privacy service `{service}`"
        ))),
    }
}

/// Build safe `TCC.db` SQL for granting, revoking, or resetting iOS privacy permissions.
///
/// Strictly validates `service` against the known `kTCCService*` whitelist and `bundle_id`
/// via [`is_valid_bundle_id`] to prevent SQL injection.
pub fn build_tcc_privacy_sql(
    action: PrivacyAction,
    service: &str,
    bundle_id: Option<&str>,
) -> Result<String> {
    let services = map_tcc_services(service)?;
    let validated_bundle = match bundle_id {
        Some(raw) => {
            let trimmed = raw.trim();
            if !is_valid_bundle_id(trimmed) {
                return Err(IosmuxError::Config(format!(
                    "invalid bundle_id `{raw}` for TCC privacy operation"
                )));
            }
            Some(trimmed)
        }
        None => None,
    };

    match action {
        PrivacyAction::Grant | PrivacyAction::Revoke => {
            let bid = validated_bundle.ok_or_else(|| {
                IosmuxError::Config(format!(
                    "privacy `{}` requires a valid bundle_id",
                    action.as_str()
                ))
            })?;
            let auth_value = match action {
                PrivacyAction::Grant => 2,
                PrivacyAction::Revoke => 0,
                PrivacyAction::Reset => unreachable!(),
            };
            let stmts: Vec<String> = services
                .iter()
                .map(|svc| {
                    format!(
                        "INSERT OR REPLACE INTO access(service,client,client_type,auth_value,auth_reason,auth_version,flags) \
                         VALUES('{svc}','{bid}',0,{auth_value},4,1,0);"
                    )
                })
                .collect();
            Ok(stmts.join(" "))
        }
        PrivacyAction::Reset => {
            let is_all = service.trim().eq_ignore_ascii_case("all");
            if is_all && let Some(bid) = validated_bundle {
                return Ok(format!("DELETE FROM access WHERE client='{bid}';"));
            }
            let stmts: Vec<String> = services
                .iter()
                .map(|svc| match validated_bundle {
                    Some(bid) => {
                        format!("DELETE FROM access WHERE service='{svc}' AND client='{bid}';")
                    }
                    None => format!("DELETE FROM access WHERE service='{svc}';"),
                })
                .collect();
            Ok(stmts.join(" "))
        }
    }
}

fn parse_vphone_apps_value(v: &Value) -> Result<Vec<InstalledApp>> {
    let payload = extract_rpc_payload(v);
    let arr = payload
        .as_array()
        .or_else(|| payload.get("apps").and_then(Value::as_array))
        .or_else(|| payload.get("data").and_then(Value::as_array))
        .or_else(|| v.as_array())
        .or_else(|| v.get("apps").and_then(Value::as_array))
        .ok_or_else(|| IosmuxError::Parse {
            context: "vphone list_apps".into(),
            detail: "expected JSON array from vphone apps output".into(),
        })?;

    let mut apps = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let bundle_id = obj
            .get("bundle_id")
            .or_else(|| obj.get("bundleId"))
            .or_else(|| obj.get("CFBundleIdentifier"))
            .or_else(|| obj.get("bundleIdentifier"))
            .or_else(|| obj.get("identifier"))
            .or_else(|| obj.get("id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let Some(bundle_id) = bundle_id else {
            continue;
        };
        let name = obj
            .get("name")
            .or_else(|| obj.get("displayName"))
            .or_else(|| obj.get("display_name"))
            .or_else(|| obj.get("CFBundleDisplayName"))
            .or_else(|| obj.get("CFBundleName"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let app_type = obj
            .get("app_type")
            .or_else(|| obj.get("appType"))
            .or_else(|| obj.get("type"))
            .or_else(|| obj.get("applicationType"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let version = obj
            .get("version")
            .or_else(|| obj.get("CFBundleShortVersionString"))
            .or_else(|| obj.get("bundleVersion"))
            .or_else(|| obj.get("CFBundleVersion"))
            .and_then(json_value_to_string)
            .filter(|s| !s.is_empty());
        let bundle_path = obj
            .get("bundle_path")
            .or_else(|| obj.get("bundlePath"))
            .or_else(|| obj.get("path"))
            .or_else(|| obj.get("Path"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        apps.push(InstalledApp {
            bundle_id,
            name,
            app_type,
            version,
            bundle_path,
        });
    }
    Ok(apps)
}

/// Parse `apps --json` or `apps.list` RPC output into a list of [`InstalledApp`] entries.
pub fn parse_vphone_apps_json(raw: &str) -> Result<Vec<InstalledApp>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    let v: Value = serde_json::from_str(trimmed).map_err(|e| IosmuxError::Parse {
        context: "vphone list_apps".into(),
        detail: format!("invalid JSON from `vphone apps --json`: {e}"),
    })?;

    parse_vphone_apps_value(&v)
}

/// Validate a reverse-DNS bundle identifier (e.g. `com.example.App`).
/// Rejects whitespace, SQL/shell metacharacters, file paths, version strings, and filenames.
pub fn is_valid_bundle_id(candidate: &str) -> bool {
    if candidate.is_empty() || candidate.len() > 255 {
        return false;
    }
    if !candidate
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return false;
    }
    let segments: Vec<&str> = candidate.split('.').collect();
    if segments.len() < 2 || segments.iter().any(|s| s.is_empty()) {
        return false;
    }
    // First segment must begin with an ASCII letter (rejects `1.2.3`, `127.0.0.1`).
    if !segments[0]
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic())
    {
        return false;
    }
    // At least one subsequent segment must contain an ASCII letter (rejects `v1.2.3`, `iOS18.4`).
    if !segments[1..]
        .iter()
        .any(|seg| seg.bytes().any(|b| b.is_ascii_alphabetic()))
    {
        return false;
    }
    if let Some(last) = segments.last() {
        if ALWAYS_DISALLOWED_SUFFIXES
            .iter()
            .any(|ext| last.eq_ignore_ascii_case(ext))
        {
            return false;
        }
        if segments.len() == 2
            && TWO_SEGMENT_DISALLOWED_SUFFIXES
                .iter()
                .any(|ext| last.eq_ignore_ascii_case(ext))
        {
            return false;
        }
    }
    true
}

fn extract_bundle_id_from_json(v: &Value) -> Option<String> {
    const KEYS: &[&str] = &[
        "bundle_id",
        "bundleId",
        "CFBundleIdentifier",
        "bundleIdentifier",
        "identifier",
        "id",
    ];
    for key in KEYS {
        if let Some(s) = v.get(*key).and_then(Value::as_str) {
            let trimmed = s.trim();
            if is_valid_bundle_id(trimmed) {
                return Some(trimmed.to_string());
            }
        }
    }
    for container in ["app", "data", "result"] {
        if let Some(sub) = v.get(container)
            && let Some(found) = extract_bundle_id_from_json(sub)
        {
            return Some(found);
        }
    }
    None
}

fn trim_token_punctuation(tok: &str) -> &str {
    tok.trim_matches(|c: char| {
        matches!(
            c,
            '(' | ')' | '[' | ']' | '{' | '}' | '"' | '\'' | ',' | ';' | ':' | '.'
        )
    })
}

fn token_bundle_candidate(raw_tok: &str) -> Option<&str> {
    let cleaned = trim_token_punctuation(raw_tok);
    if is_valid_bundle_id(cleaned) {
        return Some(cleaned);
    }
    if let Some((_, rhs)) = raw_tok.split_once('=') {
        let rhs_clean = trim_token_punctuation(rhs);
        if is_valid_bundle_id(rhs_clean) {
            return Some(rhs_clean);
        }
    }
    if !raw_tok.contains("://")
        && let Some((_, rhs)) = raw_tok.split_once(':')
    {
        let rhs_clean = trim_token_punctuation(rhs);
        if is_valid_bundle_id(rhs_clean) {
            return Some(rhs_clean);
        }
    }
    None
}

/// Extract a clean reverse-DNS bundle ID from `vphone install` / `apps.install` JSON or stdout.
pub fn extract_bundle_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Ok(v) = serde_json::from_str::<Value>(trimmed)
        && let Some(bid) = extract_bundle_id_from_json(&v)
    {
        return Some(bid);
    }
    for line in trimmed.lines().rev() {
        let l = line.trim();
        if l.starts_with('{')
            && let Ok(v) = serde_json::from_str::<Value>(l)
            && let Some(bid) = extract_bundle_id_from_json(&v)
        {
            return Some(bid);
        }
    }
    if let (Some(start), Some(end)) = (trimmed.find('{'), trimmed.rfind('}'))
        && start < end
        && let Ok(v) = serde_json::from_str::<Value>(&trimmed[start..=end])
        && let Some(bid) = extract_bundle_id_from_json(&v)
    {
        return Some(bid);
    }

    for min_dots in [2usize, 1usize] {
        for line in trimmed.lines().rev() {
            for tok in line.split_whitespace() {
                if let Some(cand) = token_bundle_candidate(tok)
                    && cand.matches('.').count() >= min_dots
                {
                    return Some(cand.to_string());
                }
            }
        }
    }

    None
}

fn unique_vphone_temp_path(ext: &str) -> std::path::PathBuf {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!(
        "iosmux-vphone-{}-{nanos}-{seq}.{ext}",
        std::process::id()
    ))
}

/// Compute `(x1, y1, x2, y2)` coordinates for an iOS edge gesture scaled to any live `(width, height)`
/// viewport (e.g. iPhone, iPhone Duo, iPad, Apple Watch, Vision Pro).
pub fn edge_swipe_coords_for_viewport(
    edge: EdgeSwipeKind,
    width: f32,
    height: f32,
) -> (i32, i32, i32, i32) {
    let w = if width.is_finite() && width > 0.0 {
        width
    } else {
        DEFAULT_VIEWPORT_WIDTH
    };
    let h = if height.is_finite() && height > 0.0 {
        height
    } else {
        DEFAULT_VIEWPORT_HEIGHT
    };
    match edge {
        EdgeSwipeKind::BackEdge => (
            (w * (6.0 / DEFAULT_VIEWPORT_WIDTH)).round().max(1.0) as i32,
            (h * 0.5).round() as i32,
            (w * 0.75).round() as i32,
            (h * 0.5).round() as i32,
        ),
        EdgeSwipeKind::HomeIndicator => (
            (w * 0.5).round() as i32,
            (h - 10.0).max(0.0).round() as i32,
            (w * 0.5).round() as i32,
            (h * (520.0 / DEFAULT_VIEWPORT_HEIGHT)).round() as i32,
        ),
        EdgeSwipeKind::ControlCenter => (
            (w * (395.0 / DEFAULT_VIEWPORT_WIDTH)).round() as i32,
            12,
            (w * (395.0 / DEFAULT_VIEWPORT_WIDTH)).round() as i32,
            (h * (420.0 / DEFAULT_VIEWPORT_HEIGHT)).round() as i32,
        ),
        EdgeSwipeKind::NotificationCenter => (
            (w * 0.5).round() as i32,
            12,
            (w * 0.5).round() as i32,
            (h * (512.0 / DEFAULT_VIEWPORT_HEIGHT)).round() as i32,
        ),
    }
}

/// Compute `(x1, y1, x2, y2)` coordinates for an iOS edge gesture on the fallback `448x932` viewport.
pub fn edge_swipe_coords(edge: EdgeSwipeKind) -> (i32, i32, i32, i32) {
    edge_swipe_coords_for_viewport(edge, DEFAULT_VIEWPORT_WIDTH, DEFAULT_VIEWPORT_HEIGHT)
}

/// Compute `(x1, y1, x2, y2)` swipe coordinates for a dynamic `(width, height)` viewport,
/// scaling travel distance symmetrically around screen center by `distance_ratio.clamp(0.1, 1.0)`.
pub fn scroll_swipe_coords_for_viewport(
    dir: ScrollDir,
    distance_ratio: f32,
    width: f32,
    height: f32,
) -> (i32, i32, i32, i32) {
    let ratio = if distance_ratio.is_finite() {
        distance_ratio.clamp(0.1, 1.0)
    } else {
        0.5
    };
    let w = if width.is_finite() && width > 0.0 {
        width
    } else {
        DEFAULT_VIEWPORT_WIDTH
    };
    let h = if height.is_finite() && height > 0.0 {
        height
    } else {
        DEFAULT_VIEWPORT_HEIGHT
    };
    let cx = w * 0.5;
    let cy_v = h * (470.0 / DEFAULT_VIEWPORT_HEIGHT);
    let cy_h = h * 0.5;
    let max_half_y = h * (230.0 / DEFAULT_VIEWPORT_HEIGHT);
    let max_half_x = w * (136.0 / DEFAULT_VIEWPORT_WIDTH);

    match dir {
        ScrollDir::Down => {
            let half = max_half_y * ratio;
            (
                cx.round() as i32,
                (cy_v + half).round() as i32,
                cx.round() as i32,
                (cy_v - half).round() as i32,
            )
        }
        ScrollDir::Up => {
            let half = max_half_y * ratio;
            (
                cx.round() as i32,
                (cy_v - half).round() as i32,
                cx.round() as i32,
                (cy_v + half).round() as i32,
            )
        }
        // Natural iOS scroll semantics (matching SimDriver):
        // Scroll Left reveals content to the left -> finger swipes left-to-right (x1 < x2).
        // Scroll Right reveals content to the right -> finger swipes right-to-left (x1 > x2).
        ScrollDir::Left => {
            let half = max_half_x * ratio;
            (
                (cx - half).round() as i32,
                cy_h.round() as i32,
                (cx + half).round() as i32,
                cy_h.round() as i32,
            )
        }
        ScrollDir::Right => {
            let half = max_half_x * ratio;
            (
                (cx + half).round() as i32,
                cy_h.round() as i32,
                (cx - half).round() as i32,
                cy_h.round() as i32,
            )
        }
    }
}

/// Compute `(x1, y1, x2, y2)` swipe coordinates for the fallback `448x932` vphone viewport,
/// scaling travel distance symmetrically around screen center by `distance_ratio.clamp(0.1, 1.0)`.
pub fn scroll_swipe_coords(dir: ScrollDir, distance_ratio: f32) -> (i32, i32, i32, i32) {
    scroll_swipe_coords_for_viewport(
        dir,
        distance_ratio,
        DEFAULT_VIEWPORT_WIDTH,
        DEFAULT_VIEWPORT_HEIGHT,
    )
}

fn json_value_to_string(v: &Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn parse_activation_point(obj: &serde_json::Map<String, Value>) -> Option<(f32, f32)> {
    let ap = obj
        .get("activation_point")
        .or_else(|| obj.get("activationPoint"))?;
    if let Some(arr) = ap.as_array()
        && arr.len() >= 2
    {
        return Some((arr[0].as_f64()? as f32, arr[1].as_f64()? as f32));
    }
    if let Some(o) = ap.as_object() {
        return Some((
            o.get("x").and_then(Value::as_f64)? as f32,
            o.get("y").and_then(Value::as_f64)? as f32,
        ));
    }
    None
}

fn flatten_ui_tree(val: &Value, out: &mut Vec<AxNode>) {
    if let Some(arr) = val.as_array() {
        for item in arr {
            flatten_ui_tree(item, out);
        }
        return;
    }
    if let Some(obj) = val.as_object() {
        let label = obj
            .get("label")
            .or_else(|| obj.get("title"))
            .or_else(|| obj.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let role = obj
            .get("role")
            .or_else(|| obj.get("type"))
            .and_then(Value::as_str)
            .unwrap_or("element")
            .to_string();
        let frame_v = obj.get("frame").or_else(|| obj.get("rect"));
        let frame = RectF32 {
            x: frame_v
                .and_then(|r| r.get("x"))
                .and_then(Value::as_f64)
                .unwrap_or(0.0) as f32,
            y: frame_v
                .and_then(|r| r.get("y"))
                .and_then(Value::as_f64)
                .unwrap_or(0.0) as f32,
            w: frame_v
                .and_then(|r| r.get("width").or_else(|| r.get("w")))
                .and_then(Value::as_f64)
                .unwrap_or(0.0) as f32,
            h: frame_v
                .and_then(|r| r.get("height").or_else(|| r.get("h")))
                .and_then(Value::as_f64)
                .unwrap_or(0.0) as f32,
        };
        if !label.is_empty() || frame.w > 0.0 {
            let hittable = obj.get("hittable").and_then(Value::as_bool);
            let clickable = if hittable == Some(false) {
                false
            } else {
                obj.get("enabled")
                    .or_else(|| obj.get("clickable"))
                    .and_then(Value::as_bool)
                    .unwrap_or(true)
            };
            out.push(AxNode {
                id: obj
                    .get("path")
                    .or_else(|| obj.get("id"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| format!("v{}", out.len())),
                ref_id: obj
                    .get("ref_id")
                    .or_else(|| obj.get("ref"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                role,
                label,
                value: obj.get("value").and_then(json_value_to_string),
                clickable,
                hittable,
                frame,
                hidden_content_below: obj
                    .get("hidden_content_below")
                    .or_else(|| obj.get("hiddenContentBelow"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                occluded: obj
                    .get("occluded")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                under: obj
                    .get("under")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                activation_point: parse_activation_point(obj),
                is_secure: obj
                    .get("is_secure")
                    .or_else(|| obj.get("secure"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            });
        }
        for key in ["children", "nodes", "elements", "tree"] {
            if let Some(sub) = obj.get(key) {
                flatten_ui_tree(sub, out);
            }
        }
    }
}

fn parse_vphone_ax_snapshot_value(
    v: &Value,
    default_width: f32,
    default_height: f32,
) -> AxSnapshot {
    let payload = extract_rpc_payload(v);
    let front_bundle_id = payload
        .get("front_bundle_id")
        .or_else(|| payload.get("bundle_id"))
        .or_else(|| payload.get("bundleId"))
        .or_else(|| payload.get("bundle"))
        .or_else(|| payload.pointer("/application/bundle_id"))
        .or_else(|| payload.pointer("/application/bundleId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let point_width = payload
        .get("point_width")
        .or_else(|| payload.get("pointWidth"))
        .or_else(|| payload.get("width"))
        .or_else(|| payload.pointer("/screen/width"))
        .or_else(|| payload.pointer("/frame/width"))
        .and_then(Value::as_f64)
        .filter(|&w| w > 0.0)
        .map(|w| w as f32)
        .unwrap_or(default_width);

    let point_height = payload
        .get("point_height")
        .or_else(|| payload.get("pointHeight"))
        .or_else(|| payload.get("height"))
        .or_else(|| payload.pointer("/screen/height"))
        .or_else(|| payload.pointer("/frame/height"))
        .and_then(Value::as_f64)
        .filter(|&h| h > 0.0)
        .map(|h| h as f32)
        .unwrap_or(default_height);

    let mut nodes = Vec::new();
    flatten_ui_tree(payload, &mut nodes);

    AxSnapshot {
        source: AxSource::VphoneUiTree,
        point_width,
        point_height,
        front_bundle_id,
        rev: String::new(),
        screen_identity: String::new(),
        nodes,
    }
    .finalize()
}

/// Parse vphone UI tree JSON output into a finalized [`AxSnapshot`] using explicit fallback
/// viewport dimensions when the snapshot payload omits screen bounds.
pub fn parse_vphone_ax_snapshot_with_viewport(
    raw: &str,
    default_width: f32,
    default_height: f32,
) -> Result<AxSnapshot> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(AxSnapshot {
            source: AxSource::VphoneUiTree,
            point_width: default_width,
            point_height: default_height,
            front_bundle_id: None,
            rev: String::new(),
            screen_identity: String::new(),
            nodes: Vec::new(),
        }
        .finalize());
    }

    let v: Value = serde_json::from_str(trimmed).map_err(|e| IosmuxError::Parse {
        context: "vphone ui tree".into(),
        detail: format!("invalid JSON from vphone UI tree output: {e}"),
    })?;

    Ok(parse_vphone_ax_snapshot_value(
        &v,
        default_width,
        default_height,
    ))
}

/// Parse vphone UI tree JSON output into a finalized [`AxSnapshot`].
///
/// Returns `Err(IosmuxError::Parse)` if non-empty stdout is not valid JSON.
pub fn parse_vphone_ax_snapshot(raw: &str) -> Result<AxSnapshot> {
    parse_vphone_ax_snapshot_with_viewport(raw, DEFAULT_VIEWPORT_WIDTH, DEFAULT_VIEWPORT_HEIGHT)
}

#[async_trait]
impl IosDriver for VphoneDriver {
    fn id(&self) -> &str {
        &self.cfg.id
    }

    fn kind(&self) -> DeviceKind {
        DeviceKind::Vphone
    }

    fn capabilities(&self) -> DriverCapabilities {
        let fast_resume = match self.transport() {
            VphoneTransport::MacosVphoneCli => true, // Hypervisor.framework pause/resume
            VphoneTransport::LinuxVphoneQemu => self.qmp().is_some(),
        };
        DriverCapabilities {
            supports_source_build: false,
            supports_arm64_ipa: true,
            supports_simulator_app: false,
            native_ax_tree: true,
            instant_appearance: false,
            deterministic_status_bar: false,
            fast_resume,
            split_view: false,
            zero_wda: true,
        }
    }

    async fn health_check(&self) -> Result<HealthReport> {
        match self.transport() {
            VphoneTransport::MacosVphoneCli => {
                let mut details = vec![format!("transport={}", self.transport().as_str())];
                if let Some(client) = self.sock_client() {
                    let sock_path = client.socket_path().to_string();
                    if !Path::new(&sock_path).exists() {
                        details.push(format!("vphone_sock={sock_path} (not running)"));
                        return Ok(HealthReport {
                            device_id: self.cfg.id.clone(),
                            kind: DeviceKind::Vphone,
                            status: HealthStatus::Parked,
                            summary: "vphone-cli Hypervisor VM offline (vphone.sock absent)".into(),
                            details,
                            checked_at: Utc::now(),
                        });
                    }
                    match client.ping().await {
                        Ok(_) => {
                            details.push(format!("vphone_sock={sock_path} (pong)"));
                            if let Ok(geom) = client.display_geometry().await {
                                self.store_geometry(geom);
                                details.push(format!(
                                    "display_geometry={}x{}pt (scale={})",
                                    geom.point_width, geom.point_height, geom.coordinate_scale
                                ));
                            }
                            return Ok(HealthReport {
                                device_id: self.cfg.id.clone(),
                                kind: DeviceKind::Vphone,
                                status: HealthStatus::Ready,
                                summary: "vphone-cli Hypervisor VM ready (vphone.sock connected)"
                                    .into(),
                                details,
                                checked_at: Utc::now(),
                            });
                        }
                        Err(e) => {
                            details.push(format!("vphone_sock_error={e}"));
                            return Ok(HealthReport {
                                device_id: self.cfg.id.clone(),
                                kind: DeviceKind::Vphone,
                                status: HealthStatus::Degraded,
                                summary: "vphone-cli control socket ping failed".into(),
                                details,
                                checked_at: Utc::now(),
                            });
                        }
                    }
                }

                // `vphone-launchpad-cli` fallback mode
                let cli_ok = self.run_vphone_cli(&["--version"]).await.is_ok();
                details.push(format!(
                    "vphone_launchpad_cli({})={}",
                    self.cli(),
                    if cli_ok { "ok" } else { "missing" }
                ));
                if !cli_ok {
                    return Ok(HealthReport {
                        device_id: self.cfg.id.clone(),
                        kind: DeviceKind::Vphone,
                        status: HealthStatus::Unavailable,
                        summary: format!("`{}` not found on PATH", self.cli()),
                        details,
                        checked_at: Utc::now(),
                    });
                }
                match self.macos_send(json!({ "t": "ping" }), None).await {
                    Ok(_) => {
                        let geom = self.refresh_geometry_macos().await;
                        details.push(format!(
                            "display_geometry={}x{}pt (scale={})",
                            geom.point_width, geom.point_height, geom.coordinate_scale
                        ));
                        Ok(HealthReport {
                            device_id: self.cfg.id.clone(),
                            kind: DeviceKind::Vphone,
                            status: HealthStatus::Ready,
                            summary: format!(
                                "vphone-cli Hypervisor VM ready (via {} guest send)",
                                self.cli()
                            ),
                            details,
                            checked_at: Utc::now(),
                        })
                    }
                    Err(e) => {
                        details.push(format!("guest_ping_error={e}"));
                        Ok(HealthReport {
                            device_id: self.cfg.id.clone(),
                            kind: DeviceKind::Vphone,
                            status: HealthStatus::Parked,
                            summary: "vphone-cli Hypervisor VM offline or paused".into(),
                            details,
                            checked_at: Utc::now(),
                        })
                    }
                }
            }
            VphoneTransport::LinuxVphoneQemu => {
                let mut details = vec![format!("transport={}", self.transport().as_str())];
                let cli_ok = self.run_vphone_cli(&["--version"]).await.is_ok();
                details.push(format!(
                    "vphone_linux_cli({})={}",
                    self.cli(),
                    if cli_ok { "ok" } else { "missing" }
                ));

                if let Some(qmp) = self.qmp() {
                    if Path::new(qmp.socket_path()).exists() {
                        match qmp.execute("query-status").await {
                            Ok(v) => {
                                let running = v
                                    .pointer("/return/running")
                                    .and_then(Value::as_bool)
                                    .unwrap_or(false);
                                let state = v
                                    .pointer("/return/status")
                                    .and_then(Value::as_str)
                                    .unwrap_or("unknown");
                                details.push(format!("qmp_status={state}"));
                                return Ok(HealthReport {
                                    device_id: self.cfg.id.clone(),
                                    kind: DeviceKind::Vphone,
                                    status: if running {
                                        HealthStatus::Ready
                                    } else {
                                        HealthStatus::Parked
                                    },
                                    summary: format!(
                                        "vphone-linux QEMU VM {state} (QMP connected)"
                                    ),
                                    details,
                                    checked_at: Utc::now(),
                                });
                            }
                            Err(e) => {
                                details.push(format!("qmp_error={e}"));
                            }
                        }
                    } else {
                        details.push(format!("qmp_socket={} (not running)", qmp.socket_path()));
                    }
                }

                Ok(HealthReport {
                    device_id: self.cfg.id.clone(),
                    kind: DeviceKind::Vphone,
                    status: HealthStatus::Parked,
                    summary: "vphone-linux QEMU VM offline (idle)".into(),
                    details,
                    checked_at: Utc::now(),
                })
            }
        }
    }

    async fn prepare(&self) -> Result<()> {
        match self.transport() {
            VphoneTransport::MacosVphoneCli => {
                let _ = self.macos_send(json!({ "t": "resume" }), None).await;
                let _ = self.refresh_geometry_macos().await;
                let _ = self
                    .macos_rpc("accessibility.set", json!({ "enabled": true }), None)
                    .await;
                Ok(())
            }
            VphoneTransport::LinuxVphoneQemu => {
                if let Some(qmp) = self.qmp()
                    && Path::new(qmp.socket_path()).exists()
                {
                    let _ = qmp.execute("cont").await;
                } else if self.run_vphone_cli(&["resume"]).await.is_err() {
                    let _ = self.run_vphone_cli(&["start"]).await;
                }
                Ok(())
            }
        }
    }

    async fn install(&self, artifact: &AppArtifact) -> Result<String> {
        match artifact {
            AppArtifact::BundleId { id } => Ok(id.clone()),
            AppArtifact::IpaFile { path } => {
                let p = path.to_string_lossy();
                match self.transport() {
                    VphoneTransport::MacosVphoneCli => {
                        let reply = self
                            .macos_rpc("apps.install", json!({ "path": p.as_ref() }), None)
                            .await?;
                        let bid = extract_bundle_id_from_json(&reply)
                            .or_else(|| {
                                reply
                                    .get("raw")
                                    .and_then(Value::as_str)
                                    .and_then(extract_bundle_id)
                            })
                            .ok_or_else(|| IosmuxError::Parse {
                                context: "vphone apps.install".into(),
                                detail: format!(
                                    "could not extract valid bundle ID from `apps.install` reply: {reply}"
                                ),
                            })?;
                        if self.cfg.pregrant_tcc {
                            let sql = Self::tcc_pregrant_sql(&bid);
                            if !sql.is_empty() {
                                let _ = self
                                    .macos_rpc(
                                        "shell.exec",
                                        json!({
                                            "argv": [
                                                "sqlite3",
                                                "/private/var/mobile/Library/TCC/TCC.db",
                                                sql,
                                            ]
                                        }),
                                        None,
                                    )
                                    .await;
                            }
                        }
                        Ok(bid)
                    }
                    VphoneTransport::LinuxVphoneQemu => {
                        let out = self.run_vphone_cli(&["install", &p]).await?;
                        let bid = extract_bundle_id(&out).ok_or_else(|| IosmuxError::Parse {
                            context: "vphone install".into(),
                            detail: format!(
                                "could not extract a valid bundle ID from `vphone install` output: {}",
                                out.trim().chars().take(200).collect::<String>()
                            ),
                        })?;
                        if self.cfg.pregrant_tcc {
                            let sql = Self::tcc_pregrant_sql(&bid);
                            if !sql.is_empty() {
                                let _ = self
                                    .run_vphone_cli(&[
                                        "shell",
                                        "sqlite3",
                                        "/private/var/mobile/Library/TCC/TCC.db",
                                        &sql,
                                    ])
                                    .await;
                            }
                        }
                        Ok(bid)
                    }
                }
            }
            _ => Err(IosmuxError::Unsupported {
                driver: self.cfg.id.clone(),
                op: format!("install({})", artifact.describe()),
            }),
        }
    }

    async fn open(&self, bundle_id: &str) -> Result<()> {
        match self.transport() {
            VphoneTransport::MacosVphoneCli => {
                self.macos_rpc("apps.launch", json!({ "bundle_id": bundle_id }), None)
                    .await?;
                Ok(())
            }
            VphoneTransport::LinuxVphoneQemu => {
                self.run_vphone_cli(&["run", bundle_id]).await?;
                Ok(())
            }
        }
    }

    async fn terminate(&self, bundle_id: &str) -> Result<()> {
        match self.transport() {
            VphoneTransport::MacosVphoneCli => {
                let _ = self
                    .macos_rpc("apps.terminate", json!({ "bundle_id": bundle_id }), None)
                    .await;
                Ok(())
            }
            VphoneTransport::LinuxVphoneQemu => {
                let _ = self.run_vphone_cli(&["terminate", bundle_id]).await;
                Ok(())
            }
        }
    }

    async fn snapshot_ax(&self) -> Result<AxSnapshot> {
        match self.transport() {
            VphoneTransport::MacosVphoneCli => {
                let geom = self.current_geometry().await;
                let reply = match self.macos_rpc("ui.tree", json!({}), None).await {
                    Ok(v) => v,
                    Err(err @ IosmuxError::Timeout { .. }) => return Err(err),
                    Err(_) => self.macos_rpc("ui.describe", json!({}), None).await?,
                };
                Ok(parse_vphone_ax_snapshot_value(
                    &reply,
                    geom.point_width,
                    geom.point_height,
                ))
            }
            VphoneTransport::LinuxVphoneQemu => {
                let raw = self
                    .run_cli_with_fallback(&["ui", "--json"], &["ui"])
                    .await?;
                parse_vphone_ax_snapshot(&raw)
            }
        }
    }

    async fn screenshot(&self, out_path: &Path) -> Result<FrameMeta> {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(parent).await?;
        }
        match self.transport() {
            VphoneTransport::MacosVphoneCli => {
                let reply = self.macos_send(json!({ "t": "screenshot" }), None).await?;
                let bytes = extract_screenshot_bytes(&reply).await?;
                if bytes.is_empty() {
                    return Err(IosmuxError::CommandFailed {
                        cmd: format!("{}:screenshot", self.cfg.id),
                        stderr: "vphone.sock screenshot returned 0 bytes".into(),
                    });
                }
                tokio::fs::write(out_path, &bytes).await?;
                let byte_len = bytes.len() as u64;
                let dim_path = out_path.to_path_buf();
                let (width, height) =
                    tokio::task::spawn_blocking(move || image::image_dimensions(&dim_path))
                        .await
                        .ok()
                        .and_then(|res| res.ok())
                        .unwrap_or((0, 0));
                Ok(FrameMeta {
                    path: out_path.to_path_buf(),
                    width,
                    height,
                    bytes: byte_len,
                    captured_at: Utc::now(),
                })
            }
            VphoneTransport::LinuxVphoneQemu => {
                let p = out_path.to_string_lossy();
                self.run_vphone_cli(&["shot", &p]).await?;
                let bytes = tokio::fs::metadata(out_path)
                    .await
                    .map_err(|err| IosmuxError::CommandFailed {
                        cmd: format!("{}:screenshot", self.cfg.id),
                        stderr: format!(
                            "screenshot output `{}` was not created: {err}",
                            out_path.display()
                        ),
                    })?
                    .len();
                if bytes == 0 {
                    return Err(IosmuxError::CommandFailed {
                        cmd: format!("{}:screenshot", self.cfg.id),
                        stderr: format!(
                            "screenshot output `{}` is empty (0 bytes)",
                            out_path.display()
                        ),
                    });
                }
                let dim_path = out_path.to_path_buf();
                let (width, height) =
                    tokio::task::spawn_blocking(move || image::image_dimensions(&dim_path))
                        .await
                        .ok()
                        .and_then(|res| res.ok())
                        .unwrap_or((0, 0));
                Ok(FrameMeta {
                    path: out_path.to_path_buf(),
                    width,
                    height,
                    bytes,
                    captured_at: Utc::now(),
                })
            }
        }
    }

    async fn screenshot_rgb(&self) -> Result<Option<RgbFrame>> {
        match self.transport() {
            VphoneTransport::MacosVphoneCli => {
                let Ok(reply) = self.macos_send(json!({ "t": "screenshot" }), None).await else {
                    return Ok(None);
                };
                let Ok(bytes) = extract_screenshot_bytes(&reply).await else {
                    return Ok(None);
                };
                let frame = tokio::task::spawn_blocking(move || -> Result<RgbFrame> {
                    let img = image::load_from_memory(&bytes)
                        .map_err(|e| IosmuxError::Parse {
                            context: "vphone screenshot_rgb decode".into(),
                            detail: e.to_string(),
                        })?
                        .to_rgb8();
                    Ok(RgbFrame {
                        width: img.width(),
                        height: img.height(),
                        rgb: img.into_raw(),
                    })
                })
                .await
                .map_err(|e| IosmuxError::CommandFailed {
                    cmd: format!("{}:screenshot_rgb", self.cfg.id),
                    stderr: format!("decode task join error: {e}"),
                })??;
                Ok(Some(frame))
            }
            VphoneTransport::LinuxVphoneQemu => {
                // Fast path: QEMU QMP `screendump` outputs raw uncompressed PPM P6 directly from
                // the guest framebuffer (~15-40ms), avoiding PNG compression + CLI spawn.
                if let Some(qmp) = self.qmp()
                    && Path::new(qmp.socket_path()).exists()
                {
                    let ppm_path = unique_vphone_temp_path("ppm");
                    let ppm_str = ppm_path.to_string_lossy().into_owned();
                    if qmp
                        .execute_with_args(
                            "screendump",
                            Some(json!({ "filename": ppm_str, "format": "ppm" })),
                        )
                        .await
                        .is_ok()
                        && tokio::fs::try_exists(&ppm_path).await.unwrap_or(false)
                    {
                        let read_res = tokio::fs::read(&ppm_path).await;
                        let _ = tokio::fs::remove_file(&ppm_path).await;
                        if let Ok(raw_ppm) = read_res
                            && let Ok(frame) = parse_ppm_p6_to_rgb(&raw_ppm)
                        {
                            return Ok(Some(frame));
                        }
                    } else {
                        let _ = tokio::fs::remove_file(&ppm_path).await;
                    }
                }

                // Fallback: capture via `vphone shot` and decode in-memory.
                let tmp_png = unique_vphone_temp_path("png");
                let p = tmp_png.to_string_lossy().into_owned();
                if self.run_vphone_cli(&["shot", &p]).await.is_err() {
                    let _ = tokio::fs::remove_file(&tmp_png).await;
                    return Ok(None);
                }
                let bytes = tokio::fs::read(&tmp_png).await?;
                let _ = tokio::fs::remove_file(&tmp_png).await;
                let frame = tokio::task::spawn_blocking(move || -> Result<RgbFrame> {
                    let img = image::load_from_memory(&bytes)
                        .map_err(|e| IosmuxError::Parse {
                            context: "vphone screenshot_rgb decode".into(),
                            detail: e.to_string(),
                        })?
                        .to_rgb8();
                    Ok(RgbFrame {
                        width: img.width(),
                        height: img.height(),
                        rgb: img.into_raw(),
                    })
                })
                .await
                .map_err(|e| IosmuxError::CommandFailed {
                    cmd: format!("{}:screenshot_rgb", self.cfg.id),
                    stderr: format!("decode task join error: {e}"),
                })??;
                Ok(Some(frame))
            }
        }
    }

    async fn tap(&self, x: f32, y: f32) -> Result<()> {
        match self.transport() {
            VphoneTransport::MacosVphoneCli => {
                let geom = self.current_geometry().await;
                let (sx, sy) = geom.scale_point(x, y);
                self.macos_send(json!({ "t": "tap", "x": sx, "y": sy }), None)
                    .await?;
                Ok(())
            }
            VphoneTransport::LinuxVphoneQemu => {
                self.run_vphone_cli(&["tap", &format!("{x:.1}"), &format!("{y:.1}")])
                    .await?;
                Ok(())
            }
        }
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
                if self.transport() == VphoneTransport::MacosVphoneCli
                    && self
                        .macos_rpc(
                            "ui.tap_element",
                            json!({ "ref": ref_id, "id": ref_id }),
                            None,
                        )
                        .await
                        .is_ok()
                {
                    return Ok(None);
                }
                let snap = self.snapshot_ax().await?;
                let node =
                    snap.resolve_target(target)
                        .ok_or_else(|| IosmuxError::CommandFailed {
                            cmd: format!("{}:tap_target", self.cfg.id),
                            stderr: format!("target {target:?} not found in vphone AX tree"),
                        })?;
                let (x, y) = node.tap_point();
                let receipt = ResolvedTapTarget::from_ax_node(node, target, None);
                self.tap(x, y).await?;
                Ok(Some(receipt))
            }
            TapTarget::Text { query } => {
                if self.transport() == VphoneTransport::MacosVphoneCli
                    && matches!(
                        iosmux_core::Selector::parse(query),
                        iosmux_core::Selector::Text(_)
                    )
                    && self
                        .macos_rpc(
                            "ui.tap_element",
                            json!({ "label": query, "text": query }),
                            None,
                        )
                        .await
                        .is_ok()
                {
                    return Ok(None);
                }
                let snap = self.snapshot_ax().await?;
                let node =
                    snap.resolve_target(target)
                        .ok_or_else(|| IosmuxError::CommandFailed {
                            cmd: format!("{}:tap_target", self.cfg.id),
                            stderr: format!("target {target:?} not found in vphone AX tree"),
                        })?;
                let (x, y) = node.tap_point();
                let receipt = ResolvedTapTarget::from_ax_node(node, target, None);
                self.tap(x, y).await?;
                Ok(Some(receipt))
            }
        }
    }

    async fn scroll(&self, dir: ScrollDir, distance_ratio: f32) -> Result<()> {
        let geom = self.current_geometry().await;
        let (x1, y1, x2, y2) = scroll_swipe_coords_for_viewport(
            dir,
            distance_ratio,
            geom.point_width,
            geom.point_height,
        );
        match self.transport() {
            VphoneTransport::MacosVphoneCli => {
                let (sx1, sy1) = geom.scale_point(x1 as f32, y1 as f32);
                let (sx2, sy2) = geom.scale_point(x2 as f32, y2 as f32);
                self.macos_send(
                    json!({
                        "t": "swipe",
                        "x1": sx1,
                        "y1": sy1,
                        "x2": sx2,
                        "y2": sy2,
                    }),
                    None,
                )
                .await?;
                Ok(())
            }
            VphoneTransport::LinuxVphoneQemu => {
                self.run_vphone_cli(&[
                    "swipe",
                    &x1.to_string(),
                    &y1.to_string(),
                    &x2.to_string(),
                    &y2.to_string(),
                ])
                .await?;
                Ok(())
            }
        }
    }

    async fn set_appearance(&self, mode: Appearance) -> Result<()> {
        let m = match mode {
            Appearance::Light => "light",
            Appearance::Dark => "dark",
        };
        match self.transport() {
            VphoneTransport::MacosVphoneCli => {
                self.macos_rpc("appearance.set", json!({ "mode": m }), None)
                    .await?;
                Ok(())
            }
            VphoneTransport::LinuxVphoneQemu => {
                self.run_vphone_cli(&["appearance", m]).await?;
                Ok(())
            }
        }
    }

    async fn park(&self) -> Result<()> {
        match self.transport() {
            VphoneTransport::MacosVphoneCli => {
                self.macos_send(json!({ "t": "pause" }), None).await?;
                Ok(())
            }
            VphoneTransport::LinuxVphoneQemu => {
                if self.cfg.park_with_qmp_stop
                    && let Some(qmp) = self.qmp()
                    && Path::new(qmp.socket_path()).exists()
                {
                    qmp.execute("stop").await?;
                } else {
                    self.run_vphone_cli(&["save"]).await?;
                }
                Ok(())
            }
        }
    }

    async fn force_stop(&self) -> Result<()> {
        match self.transport() {
            VphoneTransport::MacosVphoneCli => {
                self.macos_send(json!({ "t": "pause" }), None).await?;
                Ok(())
            }
            VphoneTransport::LinuxVphoneQemu => {
                if let Some(qmp) = self.qmp()
                    && Path::new(qmp.socket_path()).exists()
                {
                    qmp.execute("quit").await?;
                } else {
                    self.run_vphone_cli(&["stop"]).await?;
                }
                Ok(())
            }
        }
    }

    async fn type_text(&self, text: &str, secret: bool) -> Result<()> {
        match self.transport() {
            VphoneTransport::MacosVphoneCli => {
                // CRITICAL: In `Lakr233/vphone-cli` v3.x, `{"t":"type"}` only writes to the guest
                // clipboard! Real keyboard input MUST go through `vphoned` `input.type` RPC.
                self.macos_rpc(
                    "input.type",
                    json!({ "text": text }),
                    secret.then_some(text),
                )
                .await?;
                Ok(())
            }
            VphoneTransport::LinuxVphoneQemu => {
                self.run_vphone_cli_inner(&["type", "--", text], secret.then_some(text))
                    .await?;
                Ok(())
            }
        }
    }

    async fn press_key(&self, key: &KeyAction) -> Result<()> {
        match self.transport() {
            VphoneTransport::MacosVphoneCli => match key {
                KeyAction::Home => {
                    self.macos_send(json!({ "t": "key", "key": "home" }), None)
                        .await?;
                    Ok(())
                }
                KeyAction::Enter => {
                    self.macos_send(json!({ "t": "key", "key": "enter" }), None)
                        .await?;
                    Ok(())
                }
                KeyAction::Escape => {
                    self.macos_send(json!({ "t": "key", "key": "escape" }), None)
                        .await?;
                    Ok(())
                }
                KeyAction::Delete => {
                    self.macos_send(json!({ "t": "key", "key": "delete" }), None)
                        .await?;
                    Ok(())
                }
                KeyAction::Tab => {
                    self.macos_send(json!({ "t": "key", "key": "tab" }), None)
                        .await?;
                    Ok(())
                }
                KeyAction::Back => self.edge_swipe(EdgeSwipeKind::BackEdge).await,
                KeyAction::Named(name) => Err(IosmuxError::Unsupported {
                    driver: self.cfg.id.clone(),
                    op: format!("press_key({name})"),
                }),
            },
            VphoneTransport::LinuxVphoneQemu => match key {
                KeyAction::Home => {
                    self.run_key_with_fallback(&["home"], &["key", "home"])
                        .await
                }
                KeyAction::Enter => {
                    self.run_key_with_fallback(&["key", "enter"], &["input", "key", "enter"])
                        .await
                }
                KeyAction::Escape => {
                    self.run_key_with_fallback(&["key", "escape"], &["input", "key", "escape"])
                        .await
                }
                KeyAction::Delete => {
                    self.run_key_with_fallback(&["key", "delete"], &["input", "key", "delete"])
                        .await
                }
                KeyAction::Tab => {
                    self.run_key_with_fallback(&["key", "tab"], &["input", "key", "tab"])
                        .await
                }
                KeyAction::Back => self.edge_swipe(EdgeSwipeKind::BackEdge).await,
                KeyAction::Named(name) => Err(IosmuxError::Unsupported {
                    driver: self.cfg.id.clone(),
                    op: format!("press_key({name})"),
                }),
            },
        }
    }

    async fn wait_still(&self, timeout_secs: u32) -> Result<SettleResult> {
        let budget = u64::from(timeout_secs.max(1));
        let started = Instant::now();

        if self.transport() == VphoneTransport::LinuxVphoneQemu {
            let secs_str = budget.to_string();
            if let Ok(raw) = self.run_vphone_cli(&["wait", &secs_str]).await {
                return Ok(SettleResult {
                    moved: true,
                    settled: true,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    detail: if raw.trim().is_empty() {
                        format!("vphone wait {secs_str}s completed")
                    } else {
                        raw.trim().to_string()
                    },
                });
            }
        }

        let deadline = started + Duration::from_secs(budget);
        let mut last_rev: Option<String> = None;
        let mut stable_count = 0usize;
        let mut moved = false;

        while Instant::now() < deadline {
            let snap = self.snapshot_ax().await?;
            if last_rev.as_deref() == Some(snap.rev.as_str()) {
                stable_count += 1;
            } else {
                if last_rev.is_some() {
                    moved = true;
                }
                last_rev = Some(snap.rev);
                stable_count = 1;
            }
            if stable_count >= 3 {
                return Ok(SettleResult {
                    moved,
                    settled: true,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    detail: format!(
                        "AX rev {} stable for {stable_count} consecutive polls",
                        last_rev.unwrap_or_default()
                    ),
                });
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            tokio::time::sleep(remaining.min(Duration::from_millis(250))).await;
        }

        Ok(SettleResult {
            moved,
            settled: false,
            elapsed_ms: started.elapsed().as_millis() as u64,
            detail: format!("timed out after {budget}s waiting for vphone UI to settle"),
        })
    }

    async fn logs(&self, bundle_id: Option<&str>, lines: usize) -> Result<String> {
        match self.transport() {
            VphoneTransport::MacosVphoneCli => {
                let mut params = json!({ "lines": lines.max(1) });
                if let Some(proc_filter) = bundle_id.map(str::trim).filter(|s| !s.is_empty()) {
                    params["process"] = Value::String(proc_filter.to_string());
                }
                let reply = self.macos_rpc("logs.syslog", params, None).await?;
                let payload = extract_rpc_payload(&reply);
                if let Some(text) = payload
                    .as_str()
                    .or_else(|| payload.get("logs").and_then(Value::as_str))
                    .or_else(|| payload.get("raw").and_then(Value::as_str))
                {
                    return Ok(text.trim_end().to_string());
                }
                if let Some(arr) = payload
                    .as_array()
                    .or_else(|| payload.get("lines").and_then(Value::as_array))
                {
                    let joined: Vec<&str> = arr.iter().filter_map(Value::as_str).collect();
                    return Ok(joined.join("\n"));
                }
                Ok(payload.to_string())
            }
            VphoneTransport::LinuxVphoneQemu => {
                let limit_s = lines.max(1).to_string();
                let mut args = vec!["syslog", "--lines", &limit_s];
                let trimmed = bundle_id.map(str::trim).filter(|s| !s.is_empty());
                if let Some(proc_filter) = trimmed {
                    args.extend(["--process", proc_filter]);
                }
                let out = self.run_vphone_cli(&args).await?;
                Ok(out.trim_end().to_string())
            }
        }
    }

    async fn drag(
        &self,
        from: &TapTarget,
        to: &TapTarget,
        _hold_ms: u64,
        duration_ms: u64,
    ) -> Result<()> {
        let needs_ax =
            !matches!(from, TapTarget::Point { .. }) || !matches!(to, TapTarget::Point { .. });
        let snap = if needs_ax {
            Some(self.snapshot_ax().await?)
        } else {
            None
        };
        let resolve = |t: &TapTarget| -> Result<(f32, f32)> {
            match t {
                TapTarget::Point { x, y } => Ok((*x, *y)),
                _ => snap
                    .as_ref()
                    .and_then(|s| s.resolve_target(t))
                    .map(|n| n.tap_point())
                    .ok_or_else(|| IosmuxError::CommandFailed {
                        cmd: format!("{}:drag", self.cfg.id),
                        stderr: format!("target {t:?} not found in vphone AX tree"),
                    }),
            }
        };
        let (x1, y1) = resolve(from)?;
        let (x2, y2) = resolve(to)?;
        let dur_ms = duration_ms.max(50);

        match self.transport() {
            VphoneTransport::MacosVphoneCli => {
                let geom = self.current_geometry().await;
                let (sx1, sy1) = geom.scale_point(x1, y1);
                let (sx2, sy2) = geom.scale_point(x2, y2);
                self.macos_send(
                    json!({
                        "t": "swipe",
                        "x1": sx1,
                        "y1": sy1,
                        "x2": sx2,
                        "y2": sy2,
                        "duration_ms": dur_ms,
                    }),
                    None,
                )
                .await?;
                Ok(())
            }
            VphoneTransport::LinuxVphoneQemu => {
                let dur_s = dur_ms.to_string();
                self.run_vphone_cli(&[
                    "swipe",
                    &format!("{x1:.1}"),
                    &format!("{y1:.1}"),
                    &format!("{x2:.1}"),
                    &format!("{y2:.1}"),
                    "--duration",
                    &dur_s,
                ])
                .await?;
                Ok(())
            }
        }
    }

    async fn long_press(&self, target: &TapTarget, duration_ms: u64) -> Result<()> {
        let (x, y) = match target {
            TapTarget::Point { x, y } => (*x, *y),
            _ => {
                let snap = self.snapshot_ax().await?;
                let node =
                    snap.resolve_target(target)
                        .ok_or_else(|| IosmuxError::CommandFailed {
                            cmd: format!("{}:long_press", self.cfg.id),
                            stderr: format!("target {target:?} not found in vphone AX tree"),
                        })?;
                node.tap_point()
            }
        };
        let dur_ms = duration_ms.max(100);
        match self.transport() {
            VphoneTransport::MacosVphoneCli => {
                let geom = self.current_geometry().await;
                let (sx, sy) = geom.scale_point(x, y);
                self.macos_send(
                    json!({
                        "t": "swipe",
                        "x1": sx,
                        "y1": sy,
                        "x2": sx,
                        "y2": sy,
                        "duration_ms": dur_ms,
                    }),
                    None,
                )
                .await?;
                Ok(())
            }
            VphoneTransport::LinuxVphoneQemu => {
                let xs = format!("{x:.1}");
                let ys = format!("{y:.1}");
                let dur_s = dur_ms.to_string();
                self.run_key_with_fallback(
                    &["long-press", &xs, &ys, &dur_s],
                    &["swipe", &xs, &ys, &xs, &ys, "--duration", &dur_s],
                )
                .await
            }
        }
    }

    async fn edge_swipe(&self, edge: EdgeSwipeKind) -> Result<()> {
        let geom = self.current_geometry().await;
        let (x1, y1, x2, y2) =
            edge_swipe_coords_for_viewport(edge, geom.point_width, geom.point_height);
        match self.transport() {
            VphoneTransport::MacosVphoneCli => {
                let (sx1, sy1) = geom.scale_point(x1 as f32, y1 as f32);
                let (sx2, sy2) = geom.scale_point(x2 as f32, y2 as f32);
                self.macos_send(
                    json!({
                        "t": "swipe",
                        "x1": sx1,
                        "y1": sy1,
                        "x2": sx2,
                        "y2": sy2,
                    }),
                    None,
                )
                .await?;
                Ok(())
            }
            VphoneTransport::LinuxVphoneQemu => {
                self.run_vphone_cli(&[
                    "swipe",
                    &x1.to_string(),
                    &y1.to_string(),
                    &x2.to_string(),
                    &y2.to_string(),
                ])
                .await?;
                Ok(())
            }
        }
    }

    async fn app_state(&self, bundle_id: Option<&str>) -> Result<Value> {
        let mut running = None;
        let mut qmp_status = None;
        match self.transport() {
            VphoneTransport::MacosVphoneCli => {
                running = Some(self.macos_send(json!({ "t": "ping" }), None).await.is_ok());
            }
            VphoneTransport::LinuxVphoneQemu => {
                if let Some(qmp) = self.qmp()
                    && Path::new(qmp.socket_path()).exists()
                    && let Ok(v) = qmp.execute("query-status").await
                {
                    running = v.pointer("/return/running").and_then(Value::as_bool);
                    qmp_status = v
                        .pointer("/return/status")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned);
                }
            }
        }
        let front = self
            .snapshot_ax()
            .await
            .ok()
            .and_then(|snap| snap.front_bundle_id);
        let mut obj = serde_json::Map::new();
        obj.insert(
            "transport".into(),
            Value::String(self.transport().as_str().into()),
        );
        obj.insert("running".into(), json!(running));
        obj.insert("qmp_status".into(), json!(qmp_status));
        obj.insert("foreground_bundle_id".into(), json!(front));
        if let Some(bid) = bundle_id.map(str::trim).filter(|s| !s.is_empty()) {
            obj.insert("queried_bundle_id".into(), Value::String(bid.to_string()));
            obj.insert(
                "is_foreground".into(),
                Value::Bool(front.as_deref() == Some(bid)),
            );
        }
        Ok(Value::Object(obj))
    }

    async fn file_push(&self, local: &Path, remote: &str) -> Result<()> {
        let local_s = local.to_string_lossy();
        let remote_s = remote.trim();
        if local_s.trim().is_empty() || remote_s.is_empty() {
            return Err(IosmuxError::Config(
                "file_push requires non-empty local and remote paths".into(),
            ));
        }
        match self.transport() {
            VphoneTransport::MacosVphoneCli => {
                self.macos_rpc(
                    "file.push",
                    json!({ "local": local_s.as_ref(), "remote": remote_s }),
                    None,
                )
                .await?;
                Ok(())
            }
            VphoneTransport::LinuxVphoneQemu => {
                self.run_vphone_cli(&["push", "--", &local_s, remote_s])
                    .await?;
                Ok(())
            }
        }
    }

    async fn file_pull(&self, remote: &str, local: &Path) -> Result<()> {
        let remote_s = remote.trim();
        let local_s = local.to_string_lossy();
        if remote_s.is_empty() || local_s.trim().is_empty() {
            return Err(IosmuxError::Config(
                "file_pull requires non-empty remote and local paths".into(),
            ));
        }
        if let Some(parent) = local.parent()
            && !parent.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(parent).await?;
        }
        match self.transport() {
            VphoneTransport::MacosVphoneCli => {
                self.macos_rpc(
                    "file.pull",
                    json!({ "remote": remote_s, "local": local_s.as_ref() }),
                    None,
                )
                .await?;
                Ok(())
            }
            VphoneTransport::LinuxVphoneQemu => {
                self.run_vphone_cli(&["pull", "--", remote_s, &local_s])
                    .await?;
                Ok(())
            }
        }
    }

    async fn crashes(&self, process_or_bundle: Option<&str>, limit: usize) -> Result<Value> {
        let needle = process_or_bundle
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let max_items = limit.max(1);

        match self.transport() {
            VphoneTransport::MacosVphoneCli => {
                let mut params = json!({ "limit": max_items });
                if let Some(filter) = process_or_bundle.map(str::trim).filter(|s| !s.is_empty()) {
                    params["filter"] = Value::String(filter.to_string());
                }
                let reply = self.macos_rpc("logs.crashes", params, None).await?;
                let payload = extract_rpc_payload(&reply);
                let entries: Vec<Value> = payload
                    .as_array()
                    .or_else(|| payload.get("crashes").and_then(Value::as_array))
                    .map(|arr| {
                        arr.iter()
                            .filter(|item| {
                                needle.as_deref().is_none_or(|n| {
                                    item.as_str()
                                        .map(|s| s.to_ascii_lowercase().contains(n))
                                        .unwrap_or_else(|| {
                                            item.to_string().to_ascii_lowercase().contains(n)
                                        })
                                })
                            })
                            .take(max_items)
                            .cloned()
                            .collect()
                    })
                    .unwrap_or_default();
                Ok(json!({
                    "ok": true,
                    "count": entries.len(),
                    "crashes": entries,
                }))
            }
            VphoneTransport::LinuxVphoneQemu => {
                let raw = self
                    .run_vphone_cli(&[
                        "shell",
                        "ls",
                        "-1t",
                        "/private/var/mobile/Library/Logs/CrashReporter",
                    ])
                    .await?;
                let entries: Vec<String> = raw
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .filter(|l| {
                        needle
                            .as_deref()
                            .is_none_or(|n| l.to_ascii_lowercase().contains(n))
                    })
                    .take(max_items)
                    .map(ToOwned::to_owned)
                    .collect();
                Ok(json!({
                    "ok": true,
                    "count": entries.len(),
                    "crashes": entries,
                }))
            }
        }
    }

    async fn set_orientation(&self, orientation: DeviceOrientation) -> Result<()> {
        let label = match orientation {
            DeviceOrientation::Portrait => "portrait",
            DeviceOrientation::PortraitUpsideDown => "portrait-upside-down",
            DeviceOrientation::LandscapeLeft => "landscape-left",
            DeviceOrientation::LandscapeRight => "landscape-right",
        };
        match self.transport() {
            VphoneTransport::MacosVphoneCli => {
                self.macos_rpc("orientation.set", json!({ "orientation": label }), None)
                    .await?;
                // Clear cached geometry so the next op refreshes rotated dimensions.
                let mut guard = self
                    .geometry_cache
                    .write()
                    .unwrap_or_else(|e| e.into_inner());
                *guard = None;
                Ok(())
            }
            VphoneTransport::LinuxVphoneQemu => {
                self.run_vphone_cli(&["orientation", label]).await?;
                Ok(())
            }
        }
    }

    async fn open_url(&self, url: &str) -> Result<()> {
        match self.transport() {
            VphoneTransport::MacosVphoneCli => {
                self.macos_rpc("url.open", json!({ "url": url }), None)
                    .await?;
                Ok(())
            }
            VphoneTransport::LinuxVphoneQemu => {
                self.run_vphone_cli(&["open-url", "--", url]).await?;
                Ok(())
            }
        }
    }

    async fn recover(&self) -> Result<RecoverResult> {
        let start = Instant::now();
        match self.transport() {
            VphoneTransport::MacosVphoneCli => {
                let method_prefix = if self.sock_client().is_some() {
                    "vphone.sock"
                } else {
                    "vphone-launchpad-cli"
                };
                self.macos_send(json!({ "t": "resume" }), None).await?;
                let _ = self.refresh_geometry_macos().await;
                Ok(RecoverResult {
                    recovered: true,
                    method: format!("{method_prefix}:resume"),
                    elapsed_ms: start.elapsed().as_millis() as u64,
                    detail: "resumed macOS vphone-cli Hypervisor VM".into(),
                })
            }
            VphoneTransport::LinuxVphoneQemu => {
                if let Some(qmp) = self.qmp() {
                    if !Path::new(qmp.socket_path()).exists() {
                        return Ok(RecoverResult {
                            recovered: false,
                            method: "qmp".into(),
                            elapsed_ms: start.elapsed().as_millis() as u64,
                            detail: format!(
                                "qmp socket {} does not exist (VM offline)",
                                qmp.socket_path()
                            ),
                        });
                    }

                    let status_val = qmp.execute("query-status").await?;
                    let running = status_val
                        .pointer("/return/running")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let state = status_val
                        .pointer("/return/status")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown");

                    if running {
                        return Ok(RecoverResult {
                            recovered: true,
                            method: "qmp:query-status".into(),
                            elapsed_ms: start.elapsed().as_millis() as u64,
                            detail: format!("vphone VM already running (status={state})"),
                        });
                    }

                    qmp.execute("cont").await?;
                    return Ok(RecoverResult {
                        recovered: true,
                        method: "qmp:cont".into(),
                        elapsed_ms: start.elapsed().as_millis() as u64,
                        detail: format!(
                            "resumed paused vphone VM from status={state} via QMP cont"
                        ),
                    });
                }

                // CLI-only Linux vphone-linux fallback via `vphone resume`
                match self.run_vphone_cli(&["resume"]).await {
                    Ok(out) => Ok(RecoverResult {
                        recovered: true,
                        method: "vphone:resume".into(),
                        elapsed_ms: start.elapsed().as_millis() as u64,
                        detail: if out.trim().is_empty() {
                            "resumed vphone-linux VM via `vphone resume`".into()
                        } else {
                            out.trim().to_string()
                        },
                    }),
                    Err(e) => Ok(RecoverResult {
                        recovered: false,
                        method: "vphone:resume".into(),
                        elapsed_ms: start.elapsed().as_millis() as u64,
                        detail: format!("`vphone resume` failed: {e}"),
                    }),
                }
            }
        }
    }

    async fn privacy(
        &self,
        action: PrivacyAction,
        service: &str,
        bundle_id: Option<&str>,
    ) -> Result<()> {
        let sql = build_tcc_privacy_sql(action, service, bundle_id)?;
        match self.transport() {
            VphoneTransport::MacosVphoneCli => {
                self.macos_rpc(
                    "shell.exec",
                    json!({
                        "argv": [
                            "sqlite3",
                            "/private/var/mobile/Library/TCC/TCC.db",
                            sql,
                        ]
                    }),
                    None,
                )
                .await?;
                Ok(())
            }
            VphoneTransport::LinuxVphoneQemu => {
                self.run_vphone_cli(&[
                    "shell",
                    "sqlite3",
                    "/private/var/mobile/Library/TCC/TCC.db",
                    &sql,
                ])
                .await?;
                Ok(())
            }
        }
    }

    async fn list_apps(&self) -> Result<Vec<InstalledApp>> {
        match self.transport() {
            VphoneTransport::MacosVphoneCli => {
                let reply = self.macos_rpc("apps.list", json!({}), None).await?;
                parse_vphone_apps_value(&reply)
            }
            VphoneTransport::LinuxVphoneQemu => {
                let raw = self.run_vphone_cli(&["apps", "--json"]).await?;
                parse_vphone_apps_json(&raw)
            }
        }
    }

    async fn uninstall(&self, bundle_id: &str) -> Result<()> {
        let trimmed = bundle_id.trim();
        if !is_valid_bundle_id(trimmed) {
            return Err(IosmuxError::Config(format!(
                "invalid bundle_id `{bundle_id}` for uninstall"
            )));
        }
        match self.transport() {
            VphoneTransport::MacosVphoneCli => {
                self.macos_rpc("apps.uninstall", json!({ "bundle_id": trimmed }), None)
                    .await?;
                Ok(())
            }
            VphoneTransport::LinuxVphoneQemu => {
                self.run_vphone_cli(&["uninstall", trimmed]).await?;
                Ok(())
            }
        }
    }

    async fn clipboard_set(&self, text: &str) -> Result<()> {
        match self.transport() {
            VphoneTransport::MacosVphoneCli => {
                // In `Lakr233/vphone-cli` v3.x, `{"t":"type"}` sets the guest clipboard.
                self.macos_send(json!({ "t": "type", "text": text }), None)
                    .await?;
                Ok(())
            }
            VphoneTransport::LinuxVphoneQemu => {
                self.run_vphone_cli(&["clipboard", "set", "--", text])
                    .await?;
                Ok(())
            }
        }
    }

    async fn clipboard_get(&self) -> Result<String> {
        match self.transport() {
            VphoneTransport::MacosVphoneCli => {
                let reply = self.macos_rpc("clipboard.get", json!({}), None).await?;
                let payload = extract_rpc_payload(&reply);
                let text = payload
                    .as_str()
                    .or_else(|| payload.get("text").and_then(Value::as_str))
                    .or_else(|| payload.get("value").and_then(Value::as_str))
                    .or_else(|| payload.get("raw").and_then(Value::as_str))
                    .unwrap_or("");
                Ok(text.to_string())
            }
            VphoneTransport::LinuxVphoneQemu => {
                let out = self.run_vphone_cli(&["clipboard", "get"]).await?;
                let trimmed = out
                    .strip_suffix("\r\n")
                    .or_else(|| out.strip_suffix('\n'))
                    .unwrap_or(&out);
                Ok(trimmed.to_string())
            }
        }
    }

    async fn hardware_action(&self, action: HardwareAction) -> Result<()> {
        let button = match action {
            HardwareAction::Lock | HardwareAction::Side => "lock",
            HardwareAction::VolumeUp => "volume-up",
            HardwareAction::VolumeDown => "volume-down",
            HardwareAction::Mute => "mute",
            HardwareAction::Siri => "siri",
            HardwareAction::AppSwitcher => "app-switcher",
            other => {
                return Err(IosmuxError::Unsupported {
                    driver: self.cfg.id.clone(),
                    op: format!("hardware_action({other:?})"),
                });
            }
        };
        match self.transport() {
            VphoneTransport::MacosVphoneCli => {
                self.macos_send(json!({ "t": "key", "key": button }), None)
                    .await?;
                Ok(())
            }
            VphoneTransport::LinuxVphoneQemu => {
                self.run_vphone_cli(&["button", button]).await?;
                Ok(())
            }
        }
    }

    async fn set_location(&self, spec: &LocationSpec) -> Result<()> {
        match spec {
            LocationSpec::Point { lat, lon } => {
                if !lat.is_finite()
                    || !lon.is_finite()
                    || !(-90.0..=90.0).contains(lat)
                    || !(-180.0..=180.0).contains(lon)
                {
                    return Err(IosmuxError::Config(format!(
                        "invalid GPS coordinates ({lat}, {lon})"
                    )));
                }
                match self.transport() {
                    VphoneTransport::MacosVphoneCli => {
                        self.macos_rpc("location.set", json!({ "lat": lat, "lon": lon }), None)
                            .await?;
                        Ok(())
                    }
                    VphoneTransport::LinuxVphoneQemu => {
                        let lat_s = lat.to_string();
                        let lon_s = lon.to_string();
                        self.run_vphone_cli(&["location", "set", &lat_s, &lon_s])
                            .await?;
                        Ok(())
                    }
                }
            }
            LocationSpec::Clear => match self.transport() {
                VphoneTransport::MacosVphoneCli => {
                    self.macos_rpc("location.clear", json!({}), None).await?;
                    Ok(())
                }
                VphoneTransport::LinuxVphoneQemu => {
                    self.run_vphone_cli(&["location", "clear"]).await?;
                    Ok(())
                }
            },
            LocationSpec::Scenario { name } => Err(IosmuxError::Unsupported {
                driver: self.cfg.id.clone(),
                op: format!("set_location(scenario:{name})"),
            }),
            LocationSpec::Route { .. } => Err(IosmuxError::Unsupported {
                driver: self.cfg.id.clone(),
                op: "set_location(route)".into(),
            }),
        }
    }

    async fn clone_device(&self, new_name: &str) -> Result<String> {
        let trimmed = new_name.trim();
        if trimmed.is_empty() {
            return Err(IosmuxError::Config(
                "clone_device requires a non-empty target name".into(),
            ));
        }
        match self.transport() {
            VphoneTransport::MacosVphoneCli => Err(IosmuxError::Unsupported {
                driver: self.cfg.id.clone(),
                op: "clone_device (macOS vphone-cli)".into(),
            }),
            VphoneTransport::LinuxVphoneQemu => {
                let out = self.run_vphone_cli(&["clone", trimmed]).await?;
                let out_trim = out.trim();
                Ok(if out_trim.is_empty() {
                    trimmed.to_string()
                } else {
                    out_trim.to_string()
                })
            }
        }
    }

    async fn erase_device(&self) -> Result<()> {
        match self.transport() {
            VphoneTransport::MacosVphoneCli => Err(IosmuxError::Unsupported {
                driver: self.cfg.id.clone(),
                op: "erase_device (macOS vphone-cli)".into(),
            }),
            VphoneTransport::LinuxVphoneQemu => {
                self.run_vphone_cli(&["reset"]).await?;
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_sock_path(_label: &str) -> std::path::PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        // Use `/tmp` on Unix with a short filename so macOS `SUN_LEN` (104B) is never exceeded.
        let base = if cfg!(unix) {
            std::path::PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        };
        base.join(format!("im-vp-{}-{id}.sock", std::process::id()))
    }

    fn test_device_cfg(qmp_socket: Option<String>, vphone_cli: Option<String>) -> DeviceConfig {
        let mut cfg: DeviceConfig = serde_json::from_value(json!({
            "id": "vphone-test",
            "driver": "vphone",
            "kind": "vphone"
        }))
        .expect("valid test DeviceConfig");
        cfg.qmp_socket = qmp_socket;
        cfg.vphone_cli = vphone_cli;
        cfg
    }

    #[test]
    fn transport_auto_detection_selects_macos_vs_linux_cleanly() {
        // Explicit vphone.sock without QMP -> macOS vphone-cli regardless of host OS
        let cfg_default = test_device_cfg(None, None);
        assert_eq!(
            detect_vphone_transport(&cfg_default, Some("/tmp/vphone.sock"), false),
            VphoneTransport::MacosVphoneCli
        );

        // Configured qmp_socket -> always Linux QEMU even on macOS
        let cfg_qmp = test_device_cfg(Some("/tmp/qmp.sock".into()), Some("vphone-cli".into()));
        assert_eq!(
            detect_vphone_transport(&cfg_qmp, None, true),
            VphoneTransport::LinuxVphoneQemu
        );

        // Binary `vphone-launchpad-cli` without QMP -> macOS vphone-cli
        let cfg_launchpad =
            test_device_cfg(None, Some("/opt/homebrew/bin/vphone-launchpad-cli".into()));
        assert_eq!(
            detect_vphone_transport(&cfg_launchpad, None, false),
            VphoneTransport::MacosVphoneCli
        );

        // Binary `vphone` -> Linux QEMU even on macOS
        let cfg_linux_bin = test_device_cfg(None, Some("/usr/local/bin/vphone".into()));
        assert_eq!(
            detect_vphone_transport(&cfg_linux_bin, None, true),
            VphoneTransport::LinuxVphoneQemu
        );

        // Binary `vphone-cli` -> macOS on Darwin, Linux QEMU on Linux
        let cfg_vphone_cli = test_device_cfg(None, Some("vphone-cli".into()));
        assert_eq!(
            detect_vphone_transport(&cfg_vphone_cli, None, true),
            VphoneTransport::MacosVphoneCli
        );
        assert_eq!(
            detect_vphone_transport(&cfg_vphone_cli, None, false),
            VphoneTransport::LinuxVphoneQemu
        );

        // Unconfigured defaults: macOS -> MacosVphoneCli, Linux -> LinuxVphoneQemu
        assert_eq!(
            detect_vphone_transport(&cfg_default, None, true),
            VphoneTransport::MacosVphoneCli
        );
        assert_eq!(
            detect_vphone_transport(&cfg_default, None, false),
            VphoneTransport::LinuxVphoneQemu
        );

        // `udid` ending in `.sock` auto-detected as `vphone.sock`
        let mut cfg_udid_sock = test_device_cfg(None, None);
        cfg_udid_sock.udid = Some("/tmp/vm1/vphone.sock".into());
        assert_eq!(
            resolve_vphone_sock_path(&cfg_udid_sock).as_deref(),
            Some("/tmp/vm1/vphone.sock")
        );
        assert_eq!(
            VphoneDriver::new(cfg_udid_sock).transport(),
            VphoneTransport::MacosVphoneCli
        );

        // Explicit DeviceConfig `vphone_socket` + `vphone_transport` overrides take precedence
        let mut cfg_explicit_sock = test_device_cfg(Some("/tmp/qmp.sock".into()), None);
        cfg_explicit_sock.vphone_socket = Some("unix:///tmp/custom-vphone.sock".into());
        cfg_explicit_sock.vphone_transport = Some("macos-vphone-cli".into());
        assert_eq!(
            resolve_vphone_sock_path(&cfg_explicit_sock).as_deref(),
            Some("/tmp/custom-vphone.sock")
        );
        assert_eq!(
            VphoneDriver::new(cfg_explicit_sock).transport(),
            VphoneTransport::MacosVphoneCli
        );

        let mut cfg_explicit_linux = test_device_cfg(None, Some("vphone-launchpad-cli".into()));
        cfg_explicit_linux.vphone_transport = Some("linux-vphone-qemu".into());
        assert_eq!(
            detect_vphone_transport(&cfg_explicit_linux, Some("/tmp/vphone.sock"), true),
            VphoneTransport::LinuxVphoneQemu
        );
    }

    #[test]
    fn dynamic_viewport_scaling_eliminates_hardcoded_448x932_for_duo_and_ipad() {
        // Fallback 448x932 remains exact
        assert_eq!(
            edge_swipe_coords(EdgeSwipeKind::BackEdge),
            (6, 466, 336, 466)
        );
        assert_eq!(
            scroll_swipe_coords(ScrollDir::Down, 1.0),
            (224, 700, 224, 240)
        );

        // iPad Pro 1024x1366 scales proportionally
        let (bx1, by1, bx2, by2) =
            edge_swipe_coords_for_viewport(EdgeSwipeKind::BackEdge, 1024.0, 1366.0);
        assert_eq!(by1, 683);
        assert_eq!(by2, 683);
        assert!(bx1 < 20 && bx2 == 768);

        let (sx1, sy1, sx2, sy2) =
            scroll_swipe_coords_for_viewport(ScrollDir::Down, 1.0, 1024.0, 1366.0);
        assert_eq!(sx1, 512);
        assert_eq!(sx2, 512);
        assert!(sy1 > 1000 && sy2 < 400);

        // iPhone Duo 768x932 scales horizontal center to 384
        let (dx1, _, dx2, _) = scroll_swipe_coords_for_viewport(ScrollDir::Down, 0.5, 768.0, 932.0);
        assert_eq!((dx1, dx2), (384, 384));
    }

    #[test]
    fn tcc_sql_sanitizes_and_rejects_injection() {
        let sql = VphoneDriver::tcc_pregrant_sql("com.example.app");
        assert!(sql.contains("kTCCServiceLocalNetwork"));
        assert!(sql.contains("'com.example.app'"));

        let trimmed_sql = VphoneDriver::tcc_pregrant_sql("  io.github.minpeter.demo-app_1  ");
        assert!(trimmed_sql.contains("'io.github.minpeter.demo-app_1'"));

        for bad in [
            "com.example.app'; DROP TABLE access;--",
            "com.example.app$(id)",
            "com.example.app\" && rm -rf /",
            "com.example.app\ncom.evil.app",
            "MyApp.ipa",
            "1.2.3",
            "",
        ] {
            assert!(
                VphoneDriver::tcc_pregrant_sql(bad).is_empty(),
                "expected empty SQL for invalid bundle id `{bad}`"
            );
        }
    }

    #[test]
    fn extract_bundle_id_handles_json_and_multiline_stdout() {
        assert_eq!(
            extract_bundle_id(r#"{"ok":true,"bundle_id":"com.example.Demo"}"#).as_deref(),
            Some("com.example.Demo")
        );
        assert_eq!(
            extract_bundle_id("debug: uploading\n{\"bundleId\":\"org.acme.Wallet\"}\n").as_deref(),
            Some("org.acme.Wallet")
        );
        assert_eq!(
            extract_bundle_id(r#"{"app":{"CFBundleIdentifier":"io.example.Reader"}}"#).as_deref(),
            Some("io.example.Reader")
        );
        assert_eq!(
            extract_bundle_id(
                "Uploading /tmp/MyApp.ipa...\nInstalling...\nInstalled com.example.MyApp (1.2.3)\n"
            )
            .as_deref(),
            Some("com.example.MyApp")
        );
        assert_eq!(
            extract_bundle_id("Installed com.example.App.").as_deref(),
            Some("com.example.App")
        );
        assert_eq!(
            extract_bundle_id("bundle_id=com.example.demo-app_2\n").as_deref(),
            Some("com.example.demo-app_2")
        );
        assert_eq!(
            extract_bundle_id("com.example.app\n").as_deref(),
            Some("com.example.app")
        );

        assert_eq!(
            extract_bundle_id("Done installing /tmp/MyApp.ipa v1.2.3"),
            None
        );
        assert_eq!(extract_bundle_id("1.2.3"), None);
        assert_eq!(extract_bundle_id("   "), None);
    }

    #[test]
    fn scroll_distance_scaling_clamps_and_scales_symmetrically() {
        assert_eq!(
            scroll_swipe_coords(ScrollDir::Down, 1.0),
            (224, 700, 224, 240)
        );
        assert_eq!(
            scroll_swipe_coords(ScrollDir::Up, 1.0),
            (224, 240, 224, 700)
        );
        assert_eq!(
            scroll_swipe_coords(ScrollDir::Left, 1.0),
            (88, 466, 360, 466)
        );
        assert_eq!(
            scroll_swipe_coords(ScrollDir::Right, 1.0),
            (360, 466, 88, 466)
        );

        let (x1, y1, x2, y2) = scroll_swipe_coords(ScrollDir::Down, 0.5);
        assert_eq!((x1, x2), (224, 224));
        assert_eq!(y1 - y2, 230);

        let (_, y1_min, _, y2_min) = scroll_swipe_coords(ScrollDir::Down, 0.0);
        assert_eq!(y1_min - y2_min, 46);
        assert_eq!(
            scroll_swipe_coords(ScrollDir::Down, -3.0),
            scroll_swipe_coords(ScrollDir::Down, 0.1)
        );

        assert_eq!(
            scroll_swipe_coords(ScrollDir::Left, 4.0),
            scroll_swipe_coords(ScrollDir::Left, 1.0)
        );

        let (_, y1_nan, _, y2_nan) = scroll_swipe_coords(ScrollDir::Down, f32::NAN);
        assert_eq!(y1_nan - y2_nan, 230);
    }

    #[test]
    fn parse_vphone_ax_snapshot_finalizes_and_rejects_bad_json() {
        let valid_json = r#"{
            "bundle_id": "com.example.Vault",
            "point_width": 448,
            "point_height": 932,
            "children": [
                {
                    "path": "0/0",
                    "role": "heading",
                    "label": "Sign In",
                    "frame": {"x": 20, "y": 60, "width": 408, "height": 34},
                    "enabled": false
                },
                {
                    "path": "0/1",
                    "role": "secureTextField",
                    "label": "Password",
                    "value": "super-secret-token",
                    "frame": {"x": 20, "y": 140, "width": 408, "height": 44},
                    "enabled": true
                },
                {
                    "path": "0/2",
                    "role": "button",
                    "label": "Continue",
                    "frame": {"x": 20, "y": 210, "width": 408, "height": 48},
                    "enabled": true
                }
            ]
        }"#;

        let snap = parse_vphone_ax_snapshot(valid_json).expect("valid AX JSON");
        assert_eq!(snap.source, AxSource::VphoneUiTree);
        assert_eq!(snap.front_bundle_id.as_deref(), Some("com.example.Vault"));
        assert_eq!(snap.rev.len(), 16);
        assert_eq!(snap.screen_identity, "com.example.Vault|Sign In");
        assert_eq!(snap.nodes.len(), 3);
        assert_eq!(snap.nodes[0].ref_id.as_deref(), Some("@e1"));
        assert_eq!(snap.nodes[1].ref_id.as_deref(), Some("@e2"));
        assert!(snap.nodes[1].is_secure);
        assert_eq!(snap.nodes[1].value.as_deref(), Some("[REDACTED]"));
        assert_eq!(snap.nodes[2].label, "Continue");

        let empty = parse_vphone_ax_snapshot("  \n ").expect("empty stdout");
        assert!(empty.nodes.is_empty());
        assert_eq!(empty.rev.len(), 16);

        let err = parse_vphone_ax_snapshot("daemon error: not json").unwrap_err();
        assert!(matches!(err, IosmuxError::Parse { .. }), "got {err:?}");
    }

    #[tokio::test]
    async fn qmp_client_times_out_on_hung_socket() {
        let sock = temp_sock_path("timeout");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).expect("bind test unix socket");

        let server = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.expect("accept");
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let client = QmpClient::with_timeout(
            sock.to_string_lossy().to_string(),
            Duration::from_millis(80),
        );
        let err = client.execute("query-status").await.unwrap_err();
        assert!(matches!(err, IosmuxError::Timeout { .. }), "got {err:?}");

        server.abort();
        let _ = std::fs::remove_file(&sock);
    }

    #[tokio::test]
    async fn recover_and_force_stop_drive_qmp_protocol() {
        let sock = temp_sock_path("recover");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).expect("bind mock QMP socket");

        let server = tokio::spawn(async move {
            let mut seen = Vec::new();
            for _ in 0..3 {
                let (stream, _) = listener.accept().await.expect("accept");
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                w.write_all(b"{\"QMP\":{\"version\":{}}}\r\n")
                    .await
                    .unwrap();
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                w.write_all(b"{\"return\":{}}\r\n").await.unwrap();

                line.clear();
                reader.read_line(&mut line).await.unwrap();
                let req: Value = serde_json::from_str(&line).unwrap();
                let exec = req["execute"].as_str().unwrap().to_string();
                seen.push(exec.clone());
                let reply = match exec.as_str() {
                    "query-status" => "{\"return\":{\"running\":false,\"status\":\"paused\"}}\r\n",
                    _ => "{\"return\":{}}\r\n",
                };
                w.write_all(reply.as_bytes()).await.unwrap();
            }
            seen
        });

        let drv = VphoneDriver::new(test_device_cfg(
            Some(sock.to_string_lossy().to_string()),
            None,
        ));
        assert_eq!(drv.transport(), VphoneTransport::LinuxVphoneQemu);
        let rec = drv.recover().await.expect("recover succeeds");
        assert!(rec.recovered);
        assert_eq!(rec.method, "qmp:cont");

        drv.force_stop().await.expect("force_stop succeeds");

        let commands = server.await.expect("mock server done");
        assert_eq!(commands, vec!["query-status", "cont", "quit"]);
        let _ = std::fs::remove_file(&sock);
    }

    #[tokio::test]
    async fn type_text_secret_never_leaks_in_errors() {
        let drv = VphoneDriver::new(test_device_cfg(None, Some("false".into())));
        let secret = "ultra-secret-password-999";
        let err = drv.type_text(secret, true).await.unwrap_err();
        let msg = err.to_string();
        assert!(!msg.contains(secret), "secret leaked into error: {msg}");
        assert!(msg.contains("[REDACTED]"), "expected redacted cmd: {msg}");
    }

    #[test]
    fn map_tcc_services_covers_all_standard_services_and_rejects_unknown() {
        assert_eq!(
            map_tcc_services("location").unwrap(),
            &["kTCCServiceLocation"]
        );
        assert_eq!(
            map_tcc_services("location-always").unwrap(),
            &["kTCCServiceLocation"]
        );
        assert_eq!(
            map_tcc_services("location_always").unwrap(),
            &["kTCCServiceLocation"]
        );
        assert_eq!(map_tcc_services("Camera").unwrap(), &["kTCCServiceCamera"]);
        assert_eq!(
            map_tcc_services("photos").unwrap(),
            &["kTCCServicePhotos", "kTCCServicePhotosAdd"]
        );
        assert_eq!(
            map_tcc_services("microphone").unwrap(),
            &["kTCCServiceMicrophone"]
        );
        assert_eq!(
            map_tcc_services("contacts").unwrap(),
            &["kTCCServiceAddressBook", "kTCCServiceContactsFull"]
        );
        assert_eq!(
            map_tcc_services("calendar").unwrap(),
            &["kTCCServiceCalendar"]
        );
        assert_eq!(
            map_tcc_services("reminders").unwrap(),
            &["kTCCServiceReminders"]
        );
        assert_eq!(map_tcc_services("motion").unwrap(), &["kTCCServiceMotion"]);
        assert_eq!(map_tcc_services("siri").unwrap(), &["kTCCServiceSiri"]);

        let all = map_tcc_services("all").unwrap();
        for key in [
            "kTCCServiceLocation",
            "kTCCServiceCamera",
            "kTCCServicePhotos",
            "kTCCServiceMicrophone",
            "kTCCServiceContactsFull",
            "kTCCServiceCalendar",
            "kTCCServiceReminders",
            "kTCCServiceMotion",
            "kTCCServiceSiri",
        ] {
            assert!(all.contains(&key), "`all` missing {key}");
        }

        for bad in ["", "unknown", "camera'; DROP TABLE access;--", "root"] {
            let err = map_tcc_services(bad).unwrap_err();
            assert!(
                matches!(err, IosmuxError::Config(_)),
                "expected Config error for service `{bad}`, got {err:?}"
            );
        }
    }

    #[test]
    fn build_tcc_privacy_sql_generates_safe_sql_and_rejects_injection() {
        let grant = build_tcc_privacy_sql(PrivacyAction::Grant, "camera", Some("com.example.App"))
            .expect("valid grant SQL");
        assert_eq!(
            grant,
            "INSERT OR REPLACE INTO access(service,client,client_type,auth_value,auth_reason,auth_version,flags) \
             VALUES('kTCCServiceCamera','com.example.App',0,2,4,1,0);"
        );

        let revoke = build_tcc_privacy_sql(
            PrivacyAction::Revoke,
            "microphone",
            Some(" com.example.App "),
        )
        .expect("valid revoke SQL");
        assert_eq!(
            revoke,
            "INSERT OR REPLACE INTO access(service,client,client_type,auth_value,auth_reason,auth_version,flags) \
             VALUES('kTCCServiceMicrophone','com.example.App',0,0,4,1,0);"
        );

        let reset_one =
            build_tcc_privacy_sql(PrivacyAction::Reset, "camera", Some("com.example.App"))
                .expect("valid reset SQL for one service");
        assert_eq!(
            reset_one,
            "DELETE FROM access WHERE service='kTCCServiceCamera' AND client='com.example.App';"
        );

        let reset_all_for_app =
            build_tcc_privacy_sql(PrivacyAction::Reset, "all", Some("com.example.App"))
                .expect("valid reset all SQL for bundle");
        assert_eq!(
            reset_all_for_app,
            "DELETE FROM access WHERE client='com.example.App';"
        );

        let reset_service_global = build_tcc_privacy_sql(PrivacyAction::Reset, "siri", None)
            .expect("valid global reset SQL");
        assert_eq!(
            reset_service_global,
            "DELETE FROM access WHERE service='kTCCServiceSiri';"
        );

        let reset_all_global = build_tcc_privacy_sql(PrivacyAction::Reset, "all", None)
            .expect("valid global reset all SQL");
        assert!(reset_all_global.contains("DELETE FROM access WHERE service='kTCCServiceCamera';"));
        assert!(reset_all_global.contains("DELETE FROM access WHERE service='kTCCServiceSiri';"));

        assert!(build_tcc_privacy_sql(PrivacyAction::Grant, "camera", None).is_err());
        assert!(build_tcc_privacy_sql(PrivacyAction::Revoke, "camera", None).is_err());

        for bad in [
            "com.example.app'; DROP TABLE access;--",
            "com.example.app' OR '1'='1",
            "com.example.app$(id)",
            "com.example.app\" && rm -rf /",
            "com.example.app\ncom.evil.app",
            "MyApp.ipa",
            "1.2.3",
            "",
        ] {
            for action in [
                PrivacyAction::Grant,
                PrivacyAction::Revoke,
                PrivacyAction::Reset,
            ] {
                let err = build_tcc_privacy_sql(action, "camera", Some(bad)).unwrap_err();
                assert!(
                    matches!(err, IosmuxError::Config(_)),
                    "expected Config error for {action:?} with bad bundle `{bad}`, got {err:?}"
                );
            }
        }
    }

    #[test]
    fn parse_vphone_apps_json_parses_standard_and_alias_fields() {
        let raw = r#"[
            {
                "bundle_id": "com.example.Alpha",
                "name": "Alpha",
                "app_type": "user",
                "version": "1.2.0",
                "bundle_path": "/var/containers/Bundle/Application/1/Alpha.app"
            },
            {
                "bundleId": "com.apple.Preferences",
                "displayName": "Settings",
                "type": "system",
                "CFBundleShortVersionString": "18.0",
                "path": "/Applications/Preferences.app"
            }
        ]"#;
        let apps = parse_vphone_apps_json(raw).expect("valid apps JSON");
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[0].bundle_id, "com.example.Alpha");
        assert_eq!(apps[0].name, "Alpha");
        assert_eq!(apps[0].app_type, "user");
        assert_eq!(apps[0].version.as_deref(), Some("1.2.0"));
        assert_eq!(
            apps[0].bundle_path.as_deref(),
            Some("/var/containers/Bundle/Application/1/Alpha.app")
        );
        assert_eq!(apps[1].bundle_id, "com.apple.Preferences");
        assert_eq!(apps[1].name, "Settings");
        assert_eq!(apps[1].app_type, "system");
        assert_eq!(apps[1].version.as_deref(), Some("18.0"));
        assert_eq!(
            apps[1].bundle_path.as_deref(),
            Some("/Applications/Preferences.app")
        );

        assert!(parse_vphone_apps_json("   ").unwrap().is_empty());
        assert!(matches!(
            parse_vphone_apps_json("not json"),
            Err(IosmuxError::Parse { .. })
        ));
    }

    #[tokio::test]
    async fn driver_validates_uninstall_location_and_hardware_action() {
        let drv = VphoneDriver::new(test_device_cfg(None, Some("false".into())));

        assert!(matches!(
            drv.uninstall("bad; rm -rf /").await,
            Err(IosmuxError::Config(_))
        ));
        assert!(matches!(
            drv.set_location(&LocationSpec::Scenario {
                name: "City Run".into()
            })
            .await,
            Err(IosmuxError::Unsupported { .. })
        ));
        assert!(matches!(
            drv.set_location(&LocationSpec::Route {
                waypoints: vec![(37.7749, -122.4194)],
                speed_mps: None,
                interval_secs: None,
            })
            .await,
            Err(IosmuxError::Unsupported { .. })
        ));
        assert!(matches!(
            drv.set_location(&LocationSpec::Point {
                lat: 95.0,
                lon: 0.0
            })
            .await,
            Err(IosmuxError::Config(_))
        ));
        assert!(matches!(
            drv.hardware_action(HardwareAction::Shake).await,
            Err(IosmuxError::Unsupported { .. })
        ));
    }

    #[test]
    fn parse_ppm_p6_decodes_valid_frames_with_comments_and_rejects_corrupt() {
        let mut ppm = b"P6\n# qemu screendump comment\n2 2\n255\n".to_vec();
        ppm.extend_from_slice(&[255, 0, 0, 0, 255, 0, 0, 0, 255, 10, 20, 30]);
        let frame = parse_ppm_p6_to_rgb(&ppm).expect("valid P6 PPM");
        assert_eq!(frame.width, 2);
        assert_eq!(frame.height, 2);
        assert_eq!(frame.rgb.len(), 12);
        assert_eq!(&frame.rgb[0..3], &[255, 0, 0]);
        assert_eq!(&frame.rgb[9..12], &[10, 20, 30]);

        assert!(matches!(
            parse_ppm_p6_to_rgb(b"P3\n1 1\n255\n0 0 0"),
            Err(IosmuxError::Parse { .. })
        ));
        assert!(matches!(
            parse_ppm_p6_to_rgb(b"P6\n2 2\n255\n123"),
            Err(IosmuxError::Parse { .. })
        ));
    }

    #[test]
    fn edge_swipe_coords_cover_all_four_edges() {
        assert_eq!(
            edge_swipe_coords(EdgeSwipeKind::BackEdge),
            (6, 466, 336, 466)
        );
        assert_eq!(
            edge_swipe_coords(EdgeSwipeKind::HomeIndicator),
            (224, 922, 224, 520)
        );
        assert_eq!(
            edge_swipe_coords(EdgeSwipeKind::ControlCenter),
            (395, 12, 395, 420)
        );
        assert_eq!(
            edge_swipe_coords(EdgeSwipeKind::NotificationCenter),
            (224, 12, 224, 512)
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn screenshot_rgb_uses_qmp_screendump_ppm_fast_path() {
        let sock = temp_sock_path("screendump");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).expect("bind mock QMP socket");

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let (r, mut w) = stream.into_split();
            let mut reader = BufReader::new(r);
            w.write_all(b"{\"QMP\":{\"version\":{}}}\r\n")
                .await
                .unwrap();
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            w.write_all(b"{\"return\":{}}\r\n").await.unwrap();

            line.clear();
            reader.read_line(&mut line).await.unwrap();
            let req: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(req["execute"], "screendump");
            let filename = req["arguments"]["filename"].as_str().unwrap();
            let mut ppm = b"P6\n2 1\n255\n".to_vec();
            ppm.extend_from_slice(&[11, 22, 33, 44, 55, 66]);
            std::fs::write(filename, ppm).unwrap();
            w.write_all(b"{\"return\":{}}\r\n").await.unwrap();
        });

        let drv = VphoneDriver::new(test_device_cfg(
            Some(sock.to_string_lossy().to_string()),
            Some("false".into()),
        ));
        let frame = drv
            .screenshot_rgb()
            .await
            .expect("screenshot_rgb succeeds")
            .expect("returns Some(RgbFrame)");
        assert_eq!(frame.width, 2);
        assert_eq!(frame.height, 1);
        assert_eq!(frame.rgb, vec![11, 22, 33, 44, 55, 66]);

        server.await.unwrap();
        let _ = std::fs::remove_file(&sock);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn macos_vphone_sock_driver_uses_dynamic_geometry_input_type_rpc_and_pause_resume() {
        let sock = temp_sock_path("macos-driver");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).expect("bind mock vphone.sock");

        // Build a valid 2x2 PNG in memory for screenshot/screenshot_rgb assertions
        let mut png_bytes = Vec::new();
        {
            let img = image::RgbImage::from_pixel(2, 2, image::Rgb([12, 34, 56]));
            img.write_to(
                &mut std::io::Cursor::new(&mut png_bytes),
                image::ImageFormat::Png,
            )
            .unwrap();
        }
        let png_b64 = iosmux_core::base64::encode(&png_bytes);
        let png_b64_srv = png_b64.clone();

        let server = tokio::spawn(async move {
            let mut log: Vec<Value> = Vec::new();
            // Handle requests until client drops (16 requests expected)
            for _ in 0..16 {
                let (stream, _) = listener.accept().await.expect("accept");
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                reader.read_line(&mut line).await.expect("read req");
                let req: Value = serde_json::from_str(line.trim()).expect("valid JSON");
                let reply = match req["t"].as_str().unwrap_or("") {
                    "ping" => json!({"ok": true}),
                    "display.geometry" => json!({
                        "ok": true,
                        "point_width": 1024,
                        "point_height": 1366,
                        "coordinate_scale": 2.0
                    }),
                    "screenshot" => json!({"ok": true, "data": png_b64_srv}),
                    "tap" | "swipe" | "key" | "type" | "pause" | "resume" => json!({"ok": true}),
                    "rpc" => match req["method"].as_str().unwrap_or("") {
                        "ui.tree" => json!({
                            "ok": true,
                            "result": {
                                "bundle_id": "com.example.IpadApp",
                                "children": [
                                    {"path": "0/0", "role": "button", "label": "Submit", "frame": {"x": 100, "y": 200, "width": 120, "height": 44}}
                                ]
                            }
                        }),
                        "apps.list" => json!({
                            "ok": true,
                            "result": [{"bundle_id": "com.example.IpadApp", "name": "iPad App", "app_type": "user"}]
                        }),
                        "apps.install" => {
                            json!({"ok": true, "result": {"bundle_id": "com.example.IpadApp"}})
                        }
                        "logs.crashes" => {
                            json!({"ok": true, "result": ["IpadApp-2026-12-25.ips", "Other.ips"]})
                        }
                        _ => json!({"ok": true}),
                    },
                    _ => json!({"ok": false, "error": "unexpected"}),
                };
                log.push(req);
                let mut out = serde_json::to_string(&reply).unwrap();
                out.push('\n');
                w.write_all(out.as_bytes()).await.unwrap();
                w.flush().await.unwrap();
            }
            log
        });

        let drv = VphoneDriver::with_sock_path(
            test_device_cfg(None, None),
            sock.to_string_lossy().to_string(),
        );
        assert_eq!(drv.transport(), VphoneTransport::MacosVphoneCli);
        assert!(drv.capabilities().fast_resume);

        // 1-2. health_check -> ping + display.geometry (caches 1024x1366 @ scale 2.0)
        let rep = drv.health_check().await.unwrap();
        assert_eq!(rep.status, HealthStatus::Ready);
        assert_eq!(
            drv.cached_geometry(),
            Some(DisplayGeometry {
                point_width: 1024.0,
                point_height: 1366.0,
                coordinate_scale: 2.0,
            })
        );

        // 3. snapshot_ax -> uses cached 1024x1366 (NOT hardcoded 448x932!)
        let snap = drv.snapshot_ax().await.unwrap();
        assert_eq!(snap.point_width, 1024.0);
        assert_eq!(snap.point_height, 1366.0);
        assert_eq!(snap.front_bundle_id.as_deref(), Some("com.example.IpadApp"));

        // 4. tap -> scales by coordinate_scale=2.0
        drv.tap(100.0, 200.0).await.unwrap();

        // 5. scroll -> uses cached 1024x1366 viewport & coordinate_scale=2.0
        drv.scroll(ScrollDir::Down, 1.0).await.unwrap();

        // 6. type_text -> MUST use `rpc` `input.type` (NEVER `{"t":"type"}`!)
        drv.type_text("hello world", false).await.unwrap();

        // 7. clipboard_set -> uses `{"t":"type","text":...}`
        drv.clipboard_set("clip-payload").await.unwrap();

        // 8. tap_target -> invokes `ui.tap_element` RPC
        drv.tap_target(&TapTarget::Text {
            query: "Submit".into(),
        })
        .await
        .unwrap();

        // 9. apps.list
        let apps = drv.list_apps().await.unwrap();
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].bundle_id, "com.example.IpadApp");

        // 10. apps.launch
        drv.open("com.example.IpadApp").await.unwrap();

        // 11. location.set
        drv.set_location(&LocationSpec::Point {
            lat: 37.7749,
            lon: -122.4194,
        })
        .await
        .unwrap();

        // 12. logs.crashes
        let crashes = drv.crashes(Some("ipadapp"), 5).await.unwrap();
        assert_eq!(crashes["count"], 1);

        // 13. screenshot_rgb -> decodes in-memory base64 PNG
        let rgb = drv.screenshot_rgb().await.unwrap().unwrap();
        assert_eq!((rgb.width, rgb.height), (2, 2));
        assert_eq!(&rgb.rgb[0..3], &[12, 34, 56]);

        // 14. park -> `{"t":"pause"}`
        drv.park().await.unwrap();

        // 15-16. recover -> `{"t":"resume"}` + `display.geometry`
        let rec = drv.recover().await.unwrap();
        assert!(rec.recovered);
        assert_eq!(rec.method, "vphone.sock:resume");

        let log = server.await.unwrap();
        assert_eq!(log[0], json!({"t": "ping"}));
        assert_eq!(log[1], json!({"t": "display.geometry"}));
        assert_eq!(
            log[2],
            json!({"t": "rpc", "method": "ui.tree", "params": {}})
        );
        assert_eq!(log[3], json!({"t": "tap", "x": 200.0, "y": 400.0}));
        // Scroll on 1024x1366 scaled x2 -> x1 == x2 == 1024.0 (512 * 2)
        assert_eq!(log[4]["t"], "swipe");
        assert_eq!(log[4]["x1"], 1024.0);
        assert_eq!(log[4]["x2"], 1024.0);
        // Typing MUST be `rpc` `input.type`!
        assert_eq!(
            log[5],
            json!({"t": "rpc", "method": "input.type", "params": {"text": "hello world"}})
        );
        // Clipboard uses `{"t":"type"}`
        assert_eq!(log[6], json!({"t": "type", "text": "clip-payload"}));
        assert_eq!(log[7]["t"], "rpc");
        assert_eq!(log[7]["method"], "ui.tap_element");
        assert_eq!(
            log[8],
            json!({"t": "rpc", "method": "apps.list", "params": {}})
        );
        assert_eq!(
            log[9],
            json!({"t": "rpc", "method": "apps.launch", "params": {"bundle_id": "com.example.IpadApp"}})
        );
        assert_eq!(
            log[10],
            json!({"t": "rpc", "method": "location.set", "params": {"lat": 37.7749, "lon": -122.4194}})
        );
        assert_eq!(log[11]["method"], "logs.crashes");
        assert_eq!(log[12], json!({"t": "screenshot"}));
        assert_eq!(log[13], json!({"t": "pause"}));
        assert_eq!(log[14], json!({"t": "resume"}));
        assert_eq!(log[15], json!({"t": "display.geometry"}));

        let _ = std::fs::remove_file(&sock);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn macos_vphone_launchpad_cli_fallback_dispatches_guest_send_and_guest_rpc() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "iosmux-vphone-launchpad-{}-{}",
            std::process::id(),
            TEST_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("vphone-launchpad-cli");
        std::fs::write(
            &script,
            r#"#!/bin/sh
printf '%s\n' "$*" >> "$0.log"
if [ "$1" = "--version" ]; then
  echo "vphone-launchpad-cli 3.4.2"
  exit 0
fi
if [ "$1" = "guest" ] && [ "$2" = "send" ]; then
  case "$4" in
    *display.geometry*) echo '{"ok":true,"point_width":768,"point_height":932,"coordinate_scale":1.0}' ;;
    *) echo '{"ok":true}' ;;
  esac
  exit 0
fi
if [ "$1" = "guest" ] && [ "$2" = "rpc" ]; then
  case "$4" in
    ui.tree) echo '{"ok":false,"error":"ui.tree unsupported"}' ; exit 1 ;;
    ui.describe) echo '{"ok":true,"result":{"bundle_id":"com.example.Duo","children":[]}}' ;;
    *) echo '{"ok":true}' ;;
  esac
  exit 0
fi
exit 0
"#,
        )
        .unwrap();
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();

        let mut cfg = test_device_cfg(None, Some(script.to_string_lossy().to_string()));
        cfg.udid = Some("ios27-duo".into());
        let drv = VphoneDriver::new(cfg);
        assert_eq!(drv.transport(), VphoneTransport::MacosVphoneCli);

        let rep = drv.health_check().await.unwrap();
        assert_eq!(rep.status, HealthStatus::Ready);

        // ui.tree fails -> falls back to ui.describe, uses cached 768x932 Duo viewport!
        let snap = drv.snapshot_ax().await.unwrap();
        assert_eq!(snap.point_width, 768.0);
        assert_eq!(snap.point_height, 932.0);
        assert_eq!(snap.front_bundle_id.as_deref(), Some("com.example.Duo"));

        drv.type_text("secret-pass-42", true).await.unwrap();
        drv.open("com.example.Duo").await.unwrap();
        drv.park().await.unwrap();

        let log = std::fs::read_to_string(format!("{}.log", script.display())).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(log.contains(r#"guest send ios27-duo {"t":"ping"}"#));
        assert!(log.contains(r#"guest send ios27-duo {"t":"display.geometry"}"#));
        assert!(log.contains("guest rpc ios27-duo ui.tree {}"));
        assert!(log.contains("guest rpc ios27-duo ui.describe {}"));
        assert!(log.contains(r#"guest rpc ios27-duo input.type {"text":"secret-pass-42"}"#));
        assert!(log.contains(r#"guest rpc ios27-duo apps.launch {"bundle_id":"com.example.Duo"}"#));
        assert!(log.contains(r#"guest send ios27-duo {"t":"pause"}"#));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn linux_vphone_cli_dispatches_real_vphone_linux_subcommands() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "iosmux-vphone-linux-{}-{}",
            std::process::id(),
            TEST_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("vphone");
        std::fs::write(
            &script,
            r#"#!/bin/sh
printf '%s\n' "$*" >> "$0.log"
if [ "$1" = "ui" ]; then
  echo '{"bundle_id":"com.example.App","children":[{"path":"0/0","role":"button","label":"Card","frame":{"x":10,"y":100,"width":100,"height":40}},{"path":"0/1","role":"button","label":"Target","frame":{"x":200,"y":300,"width":80,"height":40}}]}'
  exit 0
fi
if [ "$1" = "shot" ]; then
  printf 'fake-png-bytes' > "$2"
  exit 0
fi
if [ "$1" = "wait" ]; then
  echo "settled"
  exit 0
fi
if [ "$1" = "syslog" ]; then
  echo "line1"
  echo "line2"
  exit 0
fi
if [ "$1" = "shell" ] && [ "$2" = "ls" ]; then
  echo "DemoApp-2026-12-20.ips"
  echo "OtherApp-2026-12-19.ips"
  exit 0
fi
if [ "$1" = "clone" ]; then
  echo "$2"
  exit 0
fi
exit 0
"#,
        )
        .unwrap();
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();

        let drv = VphoneDriver::new(test_device_cfg(
            None,
            Some(script.to_string_lossy().to_string()),
        ));
        assert_eq!(drv.transport(), VphoneTransport::LinuxVphoneQemu);

        drv.prepare().await.unwrap();
        drv.open("com.example.App").await.unwrap();
        drv.tap(120.0, 340.0).await.unwrap();
        drv.screenshot(&dir.join("out.png")).await.unwrap();
        drv.drag(
            &TapTarget::Text {
                query: "Card".into(),
            },
            &TapTarget::Text {
                query: "Target".into(),
            },
            0,
            400,
        )
        .await
        .unwrap();
        drv.long_press(&TapTarget::Point { x: 50.0, y: 60.0 }, 700)
            .await
            .unwrap();
        drv.press_key(&KeyAction::Back).await.unwrap();
        drv.edge_swipe(EdgeSwipeKind::ControlCenter).await.unwrap();
        drv.set_orientation(DeviceOrientation::LandscapeLeft)
            .await
            .unwrap();
        drv.file_push(Path::new("/tmp/a.txt"), "/var/mobile/a.txt")
            .await
            .unwrap();
        drv.file_pull("/var/mobile/b.txt", &dir.join("pulled/b.txt"))
            .await
            .unwrap();

        let logs = drv.logs(Some("com.example.App"), 25).await.unwrap();
        assert_eq!(logs, "line1\nline2");

        let crashes = drv.crashes(Some("demoapp"), 5).await.unwrap();
        assert_eq!(crashes["count"], 1);
        assert_eq!(crashes["crashes"][0], "DemoApp-2026-12-20.ips");

        let state = drv.app_state(Some("com.example.App")).await.unwrap();
        assert_eq!(state["is_foreground"], true);

        let settle = drv.wait_still(2).await.unwrap();
        assert!(settle.settled);

        let cloned = drv.clone_device("vphone-worker-2").await.unwrap();
        assert_eq!(cloned, "vphone-worker-2");
        drv.erase_device().await.unwrap();
        drv.park().await.unwrap();
        drv.force_stop().await.unwrap();

        let log = std::fs::read_to_string(format!("{}.log", script.display())).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(log.contains("resume"));
        assert!(log.contains("run com.example.App"));
        assert!(log.contains("tap 120.0 340.0"));
        assert!(log.contains("shot "));
        assert!(log.contains("ui --json"));
        assert!(log.contains("swipe 60.0 120.0 240.0 320.0 --duration 400"));
        assert!(log.contains("long-press 50.0 60.0 700"));
        assert!(log.contains("swipe 6 466 336 466"));
        assert!(log.contains("swipe 395 12 395 420"));
        assert!(log.contains("orientation landscape-left"));
        assert!(log.contains("push -- /tmp/a.txt /var/mobile/a.txt"));
        assert!(log.contains("pull -- /var/mobile/b.txt "));
        assert!(log.contains("syslog --lines 25 --process com.example.App"));
        assert!(log.contains("wait 2"));
        assert!(log.contains("clone vphone-worker-2"));
        assert!(log.contains("reset"));
        assert!(log.contains("save"));
        assert!(log.contains("stop"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn qmp_client_checks_capabilities_error_and_handles_burst_events() {
        let sock_err = temp_sock_path("caps-err");
        let _ = std::fs::remove_file(&sock_err);
        let listener_err = UnixListener::bind(&sock_err).unwrap();
        let srv_err = tokio::spawn(async move {
            let (stream, _) = listener_err.accept().await.unwrap();
            let (r, mut w) = stream.into_split();
            let mut reader = BufReader::new(r);
            w.write_all(b"{\"QMP\":{\"version\":{}}}\r\n")
                .await
                .unwrap();
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            w.write_all(b"{\"error\":{\"class\":\"CommandNotFound\",\"desc\":\"bad caps\"}}\r\n")
                .await
                .unwrap();
        });
        let client_err = QmpClient::new(sock_err.to_string_lossy().to_string());
        let err = client_err.execute("query-status").await.unwrap_err();
        assert!(err.to_string().contains("qmp_capabilities failed"));
        srv_err.await.unwrap();
        let _ = std::fs::remove_file(&sock_err);

        let sock_ev = temp_sock_path("burst-ev");
        let _ = std::fs::remove_file(&sock_ev);
        let listener_ev = UnixListener::bind(&sock_ev).unwrap();
        let srv_ev = tokio::spawn(async move {
            let (stream, _) = listener_ev.accept().await.unwrap();
            let (r, mut w) = stream.into_split();
            let mut reader = BufReader::new(r);
            w.write_all(b"{\"QMP\":{\"version\":{}}}\r\n")
                .await
                .unwrap();
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            w.write_all(b"{\"return\":{}}\r\n").await.unwrap();
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            for _ in 0..12 {
                w.write_all(b"{\"event\":\"VSERPORT_CHANGE\"}\r\n")
                    .await
                    .unwrap();
            }
            w.write_all(b"{\"return\":{\"running\":true,\"status\":\"running\"}}\r\n")
                .await
                .unwrap();
        });
        let client_ev = QmpClient::new(sock_ev.to_string_lossy().to_string());
        let val = client_ev.execute("query-status").await.unwrap();
        assert_eq!(val["return"]["running"], true);
        srv_ev.await.unwrap();
        let _ = std::fs::remove_file(&sock_ev);
    }

    #[tokio::test]
    async fn set_appearance_propagates_errors_and_screenshot_rejects_empty_file() {
        let drv = VphoneDriver::new(test_device_cfg(None, Some("false".into())));
        assert!(drv.set_appearance(Appearance::Dark).await.is_err());

        let dir = std::env::temp_dir().join(format!(
            "iosmux-vphone-shot-err-{}-{}",
            std::process::id(),
            TEST_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let nested_out = dir.join("nested").join("shot.png");
        let drv_noop = VphoneDriver::new(test_device_cfg(None, Some("true".into())));
        assert!(drv_noop.screenshot(&nested_out).await.is_err());
        assert!(nested_out.parent().unwrap().is_dir());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
