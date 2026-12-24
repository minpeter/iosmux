use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use chrono::Utc;
use iosmux_core::{
    AppArtifact, Appearance, AxNode, AxSnapshot, AxSource, DeviceConfig, DeviceKind,
    DeviceOrientation, DriverCapabilities, EdgeSwipeKind, FrameMeta, HardwareAction, HealthReport,
    HealthStatus, InstalledApp, IosDriver, IosmuxError, KeyAction, LocationSpec, PrivacyAction,
    RecoverResult, RectF32, Result, RgbFrame, ScrollDir, SettleResult, TapTarget, scrub_secret,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::process::Command;

/// Maximum time allowed for any single QMP socket operation (connect, handshake, command I/O).
const QMP_IO_TIMEOUT: Duration = Duration::from_secs(10);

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

/// QEMU Machine Protocol (QMP) client over Unix domain socket for fast `stop`/`cont` parking (~14s resume).
pub struct QmpClient {
    socket_path: String,
    io_timeout: Duration,
}

impl QmpClient {
    pub fn new(socket_path: impl Into<String>) -> Self {
        Self {
            socket_path: socket_path.into(),
            io_timeout: QMP_IO_TIMEOUT,
        }
    }

    #[cfg(test)]
    fn with_timeout(socket_path: impl Into<String>, io_timeout: Duration) -> Self {
        Self {
            socket_path: socket_path.into(),
            io_timeout,
        }
    }

    pub async fn execute(&self, command: &str) -> Result<Value> {
        self.execute_with_args(command, None).await
    }

    pub async fn execute_with_args(
        &self,
        command: &str,
        arguments: Option<Value>,
    ) -> Result<Value> {
        let timeout = self.io_timeout;
        let timeout_secs = timeout.as_secs().max(1);
        let cmd_label = format!("qmp:{command}");

        let stream = tokio::time::timeout(timeout, UnixStream::connect(&self.socket_path))
            .await
            .map_err(|_| IosmuxError::Timeout {
                cmd: format!("{cmd_label}:connect"),
                timeout_secs,
            })?
            .map_err(|e| IosmuxError::Qmp(format!("connect {}: {e}", self.socket_path)))?;

        let (read_half, mut write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let mut line = String::new();

        // 1. Read QMP greeting
        let n = tokio::time::timeout(timeout, reader.read_line(&mut line))
            .await
            .map_err(|_| IosmuxError::Timeout {
                cmd: format!("{cmd_label}:greeting"),
                timeout_secs,
            })?
            .map_err(|e| IosmuxError::Qmp(format!("read greeting: {e}")))?;
        if n == 0 {
            return Err(IosmuxError::Qmp("EOF while reading QMP greeting".into()));
        }

        // 2. Negotiate capabilities
        tokio::time::timeout(
            timeout,
            write_half.write_all(b"{\"execute\":\"qmp_capabilities\"}\r\n"),
        )
        .await
        .map_err(|_| IosmuxError::Timeout {
            cmd: format!("{cmd_label}:write_caps"),
            timeout_secs,
        })?
        .map_err(|e| IosmuxError::Qmp(format!("write qmp_capabilities: {e}")))?;

        line.clear();
        let n = tokio::time::timeout(timeout, reader.read_line(&mut line))
            .await
            .map_err(|_| IosmuxError::Timeout {
                cmd: format!("{cmd_label}:read_caps"),
                timeout_secs,
            })?
            .map_err(|e| IosmuxError::Qmp(format!("read caps reply: {e}")))?;
        if n == 0 {
            return Err(IosmuxError::Qmp(
                "EOF while reading QMP capabilities reply".into(),
            ));
        }
        let caps_val: Value = serde_json::from_str(&line)
            .map_err(|e| IosmuxError::Qmp(format!("invalid QMP capabilities reply JSON: {e}")))?;
        if let Some(err) = caps_val.get("error") {
            return Err(IosmuxError::Qmp(format!("qmp_capabilities failed: {err}")));
        }

        // 3. Execute requested command
        let req = match arguments {
            Some(args) => json!({ "execute": command, "arguments": args }),
            None => json!({ "execute": command }),
        };
        let mut payload = serde_json::to_string(&req)?;
        payload.push_str("\r\n");
        tokio::time::timeout(timeout, write_half.write_all(payload.as_bytes()))
            .await
            .map_err(|_| IosmuxError::Timeout {
                cmd: format!("{cmd_label}:write"),
                timeout_secs,
            })?
            .map_err(|e| IosmuxError::Qmp(format!("write {command}: {e}")))?;

        // Read until a non-event JSON response arrives
        tokio::time::timeout(timeout, async {
            for _ in 0..64 {
                line.clear();
                let n = reader
                    .read_line(&mut line)
                    .await
                    .map_err(|e| IosmuxError::Qmp(format!("read reply: {e}")))?;
                if n == 0 {
                    break;
                }
                if let Ok(v) = serde_json::from_str::<Value>(&line) {
                    if v.get("event").is_some() {
                        continue;
                    }
                    if let Some(err) = v.get("error") {
                        return Err(IosmuxError::Qmp(format!("{command} failed: {err}")));
                    }
                    return Ok(v);
                }
            }
            Err(IosmuxError::Qmp(format!(
                "no valid response for QMP command `{command}`"
            )))
        })
        .await
        .map_err(|_| IosmuxError::Timeout {
            cmd: cmd_label,
            timeout_secs,
        })?
    }
}

pub struct VphoneDriver {
    cfg: DeviceConfig,
}

impl VphoneDriver {
    pub fn new(cfg: DeviceConfig) -> Self {
        Self { cfg }
    }

    fn cli(&self) -> &str {
        self.cfg.vphone_cli.as_deref().unwrap_or("vphone-cli")
    }

    fn cli_timeout_secs(&self) -> u64 {
        self.cfg.timeout_secs.max(15)
    }

    fn qmp(&self) -> Option<QmpClient> {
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
                let redacted_args: Vec<&str> = args
                    .iter()
                    .map(|&a| if a == sec { "[REDACTED]" } else { a })
                    .collect();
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

    async fn run_key_with_fallback(&self, primary: &[&str], fallback: &[&str]) -> Result<()> {
        match self.run_vphone_cli(primary).await {
            Ok(_) => Ok(()),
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
                self.run_vphone_cli(fallback).await.map(|_| ())
            }
        }
    }

    /// Generate SQL to pre-grant common TCC permissions in the research iOS guest so OS dialogs never pop up.
    ///
    /// Returns an empty string if `bundle_id` is not a strictly valid reverse-DNS bundle identifier,
    /// protecting both SQLite queries and `vphone-cli exec` shell quoting from injection.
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

/// Parse `vphone-cli apps --json` output into a list of [`InstalledApp`] entries.
pub fn parse_vphone_apps_json(raw: &str) -> Result<Vec<InstalledApp>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    let v: Value = serde_json::from_str(trimmed).map_err(|e| IosmuxError::Parse {
        context: "vphone list_apps".into(),
        detail: format!("invalid JSON from `vphone-cli apps --json`: {e}"),
    })?;

    let arr = v
        .as_array()
        .or_else(|| v.get("apps").and_then(Value::as_array))
        .or_else(|| v.get("data").and_then(Value::as_array))
        .ok_or_else(|| IosmuxError::Parse {
            context: "vphone list_apps".into(),
            detail: "expected JSON array from `vphone-cli apps --json`".into(),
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

/// Extract a clean reverse-DNS bundle ID from `vphone-cli install` JSON or multi-line stdout.
pub fn extract_bundle_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    // 1. Structured JSON payload (full stdout, last JSON line, or embedded JSON object).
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

    // 2. Multi-line stdout scan: prefer 3+ segment reverse-DNS tokens (e.g. `com.example.App`),
    //    scanning from the bottom where install summaries appear.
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

/// Parse a binary PPM (`P6`) framebuffer image produced by QEMU QMP `screendump` into [`RgbFrame`].
pub fn parse_ppm_p6_to_rgb(data: &[u8]) -> Result<RgbFrame> {
    let mut pos = 0usize;
    let next_token = |pos: &mut usize| -> Option<&[u8]> {
        while *pos < data.len() {
            let b = data[*pos];
            if b.is_ascii_whitespace() {
                *pos += 1;
            } else if b == b'#' {
                while *pos < data.len() && data[*pos] != b'\n' {
                    *pos += 1;
                }
            } else {
                break;
            }
        }
        if *pos >= data.len() {
            return None;
        }
        let start = *pos;
        while *pos < data.len() && !data[*pos].is_ascii_whitespace() && data[*pos] != b'#' {
            *pos += 1;
        }
        Some(&data[start..*pos])
    };

    let magic = next_token(&mut pos).ok_or_else(|| IosmuxError::Parse {
        context: "vphone ppm".into(),
        detail: "missing PPM magic header".into(),
    })?;
    if magic != b"P6" {
        return Err(IosmuxError::Parse {
            context: "vphone ppm".into(),
            detail: format!(
                "unsupported PPM magic `{}` (expected P6)",
                String::from_utf8_lossy(magic)
            ),
        });
    }
    let parse_u32 = |tok: Option<&[u8]>, field: &str| -> Result<u32> {
        let raw = tok.ok_or_else(|| IosmuxError::Parse {
            context: "vphone ppm".into(),
            detail: format!("missing PPM {field}"),
        })?;
        let s = std::str::from_utf8(raw).map_err(|e| IosmuxError::Parse {
            context: "vphone ppm".into(),
            detail: format!("invalid UTF-8 in PPM {field}: {e}"),
        })?;
        s.parse::<u32>().map_err(|e| IosmuxError::Parse {
            context: "vphone ppm".into(),
            detail: format!("invalid PPM {field} `{s}`: {e}"),
        })
    };

    let width = parse_u32(next_token(&mut pos), "width")?;
    let height = parse_u32(next_token(&mut pos), "height")?;
    let maxval = parse_u32(next_token(&mut pos), "maxval")?;
    if width == 0 || height == 0 || maxval != 255 {
        return Err(IosmuxError::Parse {
            context: "vphone ppm".into(),
            detail: format!(
                "unsupported PPM dimensions/maxval ({width}x{height}, maxval={maxval})"
            ),
        });
    }
    if pos >= data.len() || !data[pos].is_ascii_whitespace() {
        return Err(IosmuxError::Parse {
            context: "vphone ppm".into(),
            detail: "missing single whitespace separator after PPM maxval".into(),
        });
    }
    pos += 1;

    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(3))
        .ok_or_else(|| IosmuxError::Parse {
            context: "vphone ppm".into(),
            detail: "PPM pixel buffer size overflow".into(),
        })?;
    if data.len().saturating_sub(pos) < expected {
        return Err(IosmuxError::Parse {
            context: "vphone ppm".into(),
            detail: format!(
                "truncated PPM pixel data: got {} bytes, expected {expected}",
                data.len().saturating_sub(pos)
            ),
        });
    }

    Ok(RgbFrame {
        width,
        height,
        rgb: data[pos..pos + expected].to_vec(),
    })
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

/// Compute `(x1, y1, x2, y2)` coordinates for an iOS edge gesture on the `448x932` vphone viewport.
pub fn edge_swipe_coords(edge: EdgeSwipeKind) -> (i32, i32, i32, i32) {
    match edge {
        EdgeSwipeKind::BackEdge => (6, 466, 336, 466),
        EdgeSwipeKind::HomeIndicator => (224, 922, 224, 520),
        EdgeSwipeKind::ControlCenter => (395, 12, 395, 420),
        EdgeSwipeKind::NotificationCenter => (224, 12, 224, 512),
    }
}

/// Compute `(x1, y1, x2, y2)` swipe coordinates for a `448x932` vphone viewport,
/// scaling travel distance symmetrically around screen center by `distance_ratio.clamp(0.1, 1.0)`.
pub fn scroll_swipe_coords(dir: ScrollDir, distance_ratio: f32) -> (i32, i32, i32, i32) {
    let ratio = if distance_ratio.is_finite() {
        distance_ratio.clamp(0.1, 1.0)
    } else {
        0.5
    };
    const CX: f32 = 224.0;
    const CY_V: f32 = 470.0;
    const CY_H: f32 = 466.0;
    const MAX_HALF_Y: f32 = 230.0; // full ratio 1.0 => 700 <-> 240 (460pt travel)
    const MAX_HALF_X: f32 = 136.0; // full ratio 1.0 => 360 <-> 88  (272pt travel)

    match dir {
        ScrollDir::Down => {
            let half = MAX_HALF_Y * ratio;
            (
                CX as i32,
                (CY_V + half).round() as i32,
                CX as i32,
                (CY_V - half).round() as i32,
            )
        }
        ScrollDir::Up => {
            let half = MAX_HALF_Y * ratio;
            (
                CX as i32,
                (CY_V - half).round() as i32,
                CX as i32,
                (CY_V + half).round() as i32,
            )
        }
        // Natural iOS scroll semantics (matching SimDriver):
        // Scroll Left reveals content to the left -> finger swipes left-to-right (x1 < x2).
        // Scroll Right reveals content to the right -> finger swipes right-to-left (x1 > x2).
        ScrollDir::Left => {
            let half = MAX_HALF_X * ratio;
            (
                (CX - half).round() as i32,
                CY_H as i32,
                (CX + half).round() as i32,
                CY_H as i32,
            )
        }
        ScrollDir::Right => {
            let half = MAX_HALF_X * ratio;
            (
                (CX + half).round() as i32,
                CY_H as i32,
                (CX - half).round() as i32,
                CY_H as i32,
            )
        }
    }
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
                clickable: obj
                    .get("enabled")
                    .or_else(|| obj.get("clickable"))
                    .and_then(Value::as_bool)
                    .unwrap_or(true),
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

/// Parse `vphone-cli ui tree --json` output into a finalized [`AxSnapshot`].
///
/// Returns `Err(IosmuxError::Parse)` if non-empty stdout is not valid JSON.
pub fn parse_vphone_ax_snapshot(raw: &str) -> Result<AxSnapshot> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(AxSnapshot {
            source: AxSource::VphoneUiTree,
            point_width: 448.0,
            point_height: 932.0,
            front_bundle_id: None,
            rev: String::new(),
            screen_identity: String::new(),
            nodes: Vec::new(),
        }
        .finalize());
    }

    let v: Value = serde_json::from_str(trimmed).map_err(|e| IosmuxError::Parse {
        context: "vphone ui tree".into(),
        detail: format!("invalid JSON from `vphone-cli ui tree --json`: {e}"),
    })?;

    let front_bundle_id = v
        .get("front_bundle_id")
        .or_else(|| v.get("bundle_id"))
        .or_else(|| v.get("bundleId"))
        .or_else(|| v.get("bundle"))
        .or_else(|| v.pointer("/application/bundle_id"))
        .or_else(|| v.pointer("/application/bundleId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let point_width = v
        .get("point_width")
        .or_else(|| v.get("width"))
        .or_else(|| v.pointer("/screen/width"))
        .or_else(|| v.pointer("/frame/width"))
        .and_then(Value::as_f64)
        .filter(|&w| w > 0.0)
        .unwrap_or(448.0) as f32;

    let point_height = v
        .get("point_height")
        .or_else(|| v.get("height"))
        .or_else(|| v.pointer("/screen/height"))
        .or_else(|| v.pointer("/frame/height"))
        .and_then(Value::as_f64)
        .filter(|&h| h > 0.0)
        .unwrap_or(932.0) as f32;

    let mut nodes = Vec::new();
    flatten_ui_tree(&v, &mut nodes);

    Ok(AxSnapshot {
        source: AxSource::VphoneUiTree,
        point_width,
        point_height,
        front_bundle_id,
        rev: String::new(),
        screen_identity: String::new(),
        nodes,
    }
    .finalize())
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
        DriverCapabilities {
            supports_source_build: false,
            supports_arm64_ipa: true,
            supports_simulator_app: false,
            native_ax_tree: true, // vphoned PR #997 ui.tree
            instant_appearance: false,
            deterministic_status_bar: false,
            fast_resume: self.cfg.qmp_socket.is_some(),
            split_view: false,
            zero_wda: true,
        }
    }

    async fn health_check(&self) -> Result<HealthReport> {
        let mut details = vec![];
        let cli_ok = self.run_vphone_cli(&["--version"]).await.is_ok();
        details.push(format!(
            "vphone_cli({})={}",
            self.cli(),
            if cli_ok { "ok" } else { "missing" }
        ));

        if let Some(qmp) = self.qmp() {
            if Path::new(&qmp.socket_path).exists() {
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
                            summary: format!("vphone QEMU VM {state} (QMP connected)"),
                            details,
                            checked_at: Utc::now(),
                        });
                    }
                    Err(e) => {
                        details.push(format!("qmp_error={e}"));
                    }
                }
            } else {
                details.push(format!("qmp_socket={} (not running)", qmp.socket_path));
            }
        }

        Ok(HealthReport {
            device_id: self.cfg.id.clone(),
            kind: DeviceKind::Vphone,
            status: HealthStatus::Parked,
            summary: "vphone QEMU VM offline (idle)".into(),
            details,
            checked_at: Utc::now(),
        })
    }

    async fn prepare(&self) -> Result<()> {
        if let Some(qmp) = self.qmp()
            && Path::new(&qmp.socket_path).exists()
        {
            let _ = qmp.execute("cont").await;
        }
        // Suppress first-use accessibility alert via vphoned PR #997 `accessibility.set` if available
        let _ = self
            .run_vphone_cli(&["accessibility", "set", "--enabled", "true"])
            .await;
        Ok(())
    }

    async fn install(&self, artifact: &AppArtifact) -> Result<String> {
        match artifact {
            AppArtifact::BundleId { id } => Ok(id.clone()),
            AppArtifact::IpaFile { path } => {
                let p = path.to_string_lossy();
                let out = self.run_vphone_cli(&["install", &p]).await?;
                let bid = extract_bundle_id(&out).ok_or_else(|| IosmuxError::Parse {
                    context: "vphone install".into(),
                    detail: format!(
                        "could not extract a valid bundle ID from `vphone-cli install` output: {}",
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
            _ => Err(IosmuxError::Unsupported {
                driver: self.cfg.id.clone(),
                op: format!("install({})", artifact.describe()),
            }),
        }
    }

    async fn open(&self, bundle_id: &str) -> Result<()> {
        self.run_vphone_cli(&["launch", bundle_id]).await?;
        Ok(())
    }

    async fn terminate(&self, bundle_id: &str) -> Result<()> {
        let _ = self.run_vphone_cli(&["terminate", bundle_id]).await;
        Ok(())
    }

    async fn snapshot_ax(&self) -> Result<AxSnapshot> {
        let raw = self.run_vphone_cli(&["ui", "tree", "--json"]).await?;
        parse_vphone_ax_snapshot(&raw)
    }

    async fn screenshot(&self, out_path: &Path) -> Result<FrameMeta> {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(parent).await?;
        }
        let p = out_path.to_string_lossy();
        self.run_vphone_cli(&["screenshot", &p]).await?;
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

    async fn screenshot_rgb(&self) -> Result<Option<RgbFrame>> {
        // Fast path: QEMU QMP `screendump` outputs raw uncompressed PPM P6 directly from
        // the guest framebuffer (~15-40ms), avoiding PNG compression + vphone-cli spawn.
        if let Some(qmp) = self.qmp()
            && Path::new(&qmp.socket_path).exists()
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

        // Fallback: capture via `vphone-cli screenshot` and decode in-memory.
        let tmp_png = unique_vphone_temp_path("png");
        let p = tmp_png.to_string_lossy().into_owned();
        if self.run_vphone_cli(&["screenshot", &p]).await.is_err() {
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

    async fn tap(&self, x: f32, y: f32) -> Result<()> {
        self.run_vphone_cli(&["input", "tap", &format!("{x:.1}"), &format!("{y:.1}")])
            .await?;
        Ok(())
    }

    async fn scroll(&self, dir: ScrollDir, distance_ratio: f32) -> Result<()> {
        let (x1, y1, x2, y2) = scroll_swipe_coords(dir, distance_ratio);
        self.run_vphone_cli(&[
            "input",
            "swipe",
            &x1.to_string(),
            &y1.to_string(),
            &x2.to_string(),
            &y2.to_string(),
        ])
        .await?;
        Ok(())
    }

    async fn set_appearance(&self, mode: Appearance) -> Result<()> {
        let m = match mode {
            Appearance::Light => "light",
            Appearance::Dark => "dark",
        };
        self.run_vphone_cli(&["appearance", m]).await?;
        Ok(())
    }

    async fn park(&self) -> Result<()> {
        if self.cfg.park_with_qmp_stop
            && let Some(qmp) = self.qmp()
            && Path::new(&qmp.socket_path).exists()
        {
            qmp.execute("stop").await?;
        }
        Ok(())
    }

    async fn force_stop(&self) -> Result<()> {
        if let Some(qmp) = self.qmp()
            && Path::new(&qmp.socket_path).exists()
        {
            qmp.execute("quit").await?;
        }
        Ok(())
    }

    async fn type_text(&self, text: &str, secret: bool) -> Result<()> {
        self.run_vphone_cli_inner(&["type", "--", text], secret.then_some(text))
            .await?;
        Ok(())
    }

    async fn press_key(&self, key: &KeyAction) -> Result<()> {
        match key {
            KeyAction::Home => {
                self.run_key_with_fallback(&["home"], &["hid", "home"])
                    .await
            }
            KeyAction::Enter => {
                self.run_key_with_fallback(&["input", "key", "enter"], &["hid", "key", "enter"])
                    .await
            }
            KeyAction::Escape => {
                self.run_key_with_fallback(&["input", "key", "escape"], &["hid", "key", "escape"])
                    .await
            }
            KeyAction::Delete => {
                self.run_key_with_fallback(&["input", "key", "delete"], &["hid", "key", "delete"])
                    .await
            }
            KeyAction::Tab => {
                self.run_key_with_fallback(&["input", "key", "tab"], &["hid", "key", "tab"])
                    .await
            }
            KeyAction::Back => self.edge_swipe(EdgeSwipeKind::BackEdge).await,
            KeyAction::Named(name) => Err(IosmuxError::Unsupported {
                driver: self.cfg.id.clone(),
                op: format!("press_key({name})"),
            }),
        }
    }

    async fn wait_still(&self, timeout_secs: u32) -> Result<SettleResult> {
        let budget = u64::from(timeout_secs.max(1));
        let started = Instant::now();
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
        let limit_s = lines.max(1).to_string();
        let mut args = vec!["syslog", "--lines", &limit_s];
        let trimmed = bundle_id.map(str::trim).filter(|s| !s.is_empty());
        if let Some(proc_filter) = trimmed {
            args.extend(["--process", proc_filter]);
        }
        let out = self.run_vphone_cli(&args).await?;
        Ok(out.trim_end().to_string())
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
        let dur_s = duration_ms.max(50).to_string();
        self.run_vphone_cli(&[
            "input",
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
        let xs = format!("{x:.1}");
        let ys = format!("{y:.1}");
        let dur_s = duration_ms.max(100).to_string();
        self.run_key_with_fallback(
            &["input", "long-press", &xs, &ys, &dur_s],
            &["input", "swipe", &xs, &ys, &xs, &ys, "--duration", &dur_s],
        )
        .await
    }

    async fn edge_swipe(&self, edge: EdgeSwipeKind) -> Result<()> {
        let (x1, y1, x2, y2) = edge_swipe_coords(edge);
        self.run_vphone_cli(&[
            "input",
            "swipe",
            &x1.to_string(),
            &y1.to_string(),
            &x2.to_string(),
            &y2.to_string(),
        ])
        .await?;
        Ok(())
    }

    async fn app_state(&self, bundle_id: Option<&str>) -> Result<Value> {
        let mut qmp_running = None;
        let mut qmp_status = None;
        if let Some(qmp) = self.qmp()
            && Path::new(&qmp.socket_path).exists()
            && let Ok(v) = qmp.execute("query-status").await
        {
            qmp_running = v.pointer("/return/running").and_then(Value::as_bool);
            qmp_status = v
                .pointer("/return/status")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
        }
        let front = self
            .snapshot_ax()
            .await
            .ok()
            .and_then(|snap| snap.front_bundle_id);
        let mut obj = serde_json::Map::new();
        obj.insert("running".into(), json!(qmp_running));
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
        self.run_vphone_cli(&["push", "--", &local_s, remote_s])
            .await?;
        Ok(())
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
        self.run_vphone_cli(&["pull", "--", remote_s, &local_s])
            .await?;
        Ok(())
    }

    async fn crashes(&self, process_or_bundle: Option<&str>, limit: usize) -> Result<Value> {
        let raw = self
            .run_vphone_cli(&[
                "shell",
                "ls",
                "-1t",
                "/private/var/mobile/Library/Logs/CrashReporter",
            ])
            .await?;
        let needle = process_or_bundle
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let entries: Vec<String> = raw
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .filter(|l| {
                needle
                    .as_deref()
                    .is_none_or(|n| l.to_ascii_lowercase().contains(n))
            })
            .take(limit.max(1))
            .map(ToOwned::to_owned)
            .collect();
        Ok(json!({
            "ok": true,
            "count": entries.len(),
            "crashes": entries,
        }))
    }

    async fn set_orientation(&self, orientation: DeviceOrientation) -> Result<()> {
        let label = match orientation {
            DeviceOrientation::Portrait => "portrait",
            DeviceOrientation::PortraitUpsideDown => "portrait-upside-down",
            DeviceOrientation::LandscapeLeft => "landscape-left",
            DeviceOrientation::LandscapeRight => "landscape-right",
        };
        self.run_vphone_cli(&["orientation", label]).await?;
        Ok(())
    }

    async fn open_url(&self, url: &str) -> Result<()> {
        self.run_vphone_cli(&["open-url", "--", url]).await?;
        Ok(())
    }

    async fn recover(&self) -> Result<RecoverResult> {
        let start = Instant::now();
        let Some(qmp) = self.qmp() else {
            return Ok(RecoverResult {
                recovered: false,
                method: "qmp".into(),
                elapsed_ms: start.elapsed().as_millis() as u64,
                detail: "no qmp_socket configured for vphone device".into(),
            });
        };
        if !Path::new(&qmp.socket_path).exists() {
            return Ok(RecoverResult {
                recovered: false,
                method: "qmp".into(),
                elapsed_ms: start.elapsed().as_millis() as u64,
                detail: format!("qmp socket {} does not exist (VM offline)", qmp.socket_path),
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
        Ok(RecoverResult {
            recovered: true,
            method: "qmp:cont".into(),
            elapsed_ms: start.elapsed().as_millis() as u64,
            detail: format!("resumed paused vphone VM from status={state} via QMP cont"),
        })
    }

    async fn privacy(
        &self,
        action: PrivacyAction,
        service: &str,
        bundle_id: Option<&str>,
    ) -> Result<()> {
        let sql = build_tcc_privacy_sql(action, service, bundle_id)?;
        self.run_vphone_cli(&[
            "shell",
            "sqlite3",
            "/private/var/mobile/Library/TCC/TCC.db",
            &sql,
        ])
        .await?;
        Ok(())
    }

    async fn list_apps(&self) -> Result<Vec<InstalledApp>> {
        let raw = self.run_vphone_cli(&["apps", "--json"]).await?;
        parse_vphone_apps_json(&raw)
    }

    async fn uninstall(&self, bundle_id: &str) -> Result<()> {
        let trimmed = bundle_id.trim();
        if !is_valid_bundle_id(trimmed) {
            return Err(IosmuxError::Config(format!(
                "invalid bundle_id `{bundle_id}` for uninstall"
            )));
        }
        self.run_vphone_cli(&["uninstall", trimmed]).await?;
        Ok(())
    }

    async fn clipboard_set(&self, text: &str) -> Result<()> {
        self.run_vphone_cli(&["clipboard", "set", "--", text])
            .await?;
        Ok(())
    }

    async fn clipboard_get(&self) -> Result<String> {
        let out = self.run_vphone_cli(&["clipboard", "get"]).await?;
        let trimmed = out
            .strip_suffix("\r\n")
            .or_else(|| out.strip_suffix('\n'))
            .unwrap_or(&out);
        Ok(trimmed.to_string())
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
        self.run_vphone_cli(&["button", button]).await?;
        Ok(())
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
                let lat_s = lat.to_string();
                let lon_s = lon.to_string();
                self.run_vphone_cli(&["location", "set", &lat_s, &lon_s])
                    .await?;
                Ok(())
            }
            LocationSpec::Clear => {
                self.run_vphone_cli(&["location", "clear"]).await?;
                Ok(())
            }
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::net::UnixListener;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_sock_path(label: &str) -> std::path::PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "iosmux-vphone-test-{label}-{}-{id}.sock",
            std::process::id()
        ))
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
    fn tcc_sql_sanitizes_and_rejects_injection() {
        let sql = VphoneDriver::tcc_pregrant_sql("com.example.app");
        assert!(sql.contains("kTCCServiceLocalNetwork"));
        assert!(sql.contains("'com.example.app'"));

        let trimmed_sql = VphoneDriver::tcc_pregrant_sql("  io.github.minpeter.demo-app_1  ");
        assert!(trimmed_sql.contains("'io.github.minpeter.demo-app_1'"));

        // Reject SQL injection, shell injection, multiline garbage, and filenames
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

        // Must reject non-bundle outputs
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

        // 0.5 scales travel distance cleanly to half
        let (x1, y1, x2, y2) = scroll_swipe_coords(ScrollDir::Down, 0.5);
        assert_eq!((x1, x2), (224, 224));
        assert_eq!(y1 - y2, 230);

        // Values below 0.1 clamp to 0.1 (46pt vertical travel)
        let (_, y1_min, _, y2_min) = scroll_swipe_coords(ScrollDir::Down, 0.0);
        assert_eq!(y1_min - y2_min, 46);
        assert_eq!(
            scroll_swipe_coords(ScrollDir::Down, -3.0),
            scroll_swipe_coords(ScrollDir::Down, 0.1)
        );

        // Values above 1.0 clamp to 1.0
        assert_eq!(
            scroll_swipe_coords(ScrollDir::Left, 4.0),
            scroll_swipe_coords(ScrollDir::Left, 1.0)
        );

        // Non-finite input falls back safely without panicking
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

        // Empty stdout yields a finalized empty snapshot
        let empty = parse_vphone_ax_snapshot("  \n ").expect("empty stdout");
        assert!(empty.nodes.is_empty());
        assert_eq!(empty.rev.len(), 16);

        // Non-empty malformed JSON must fail with IosmuxError::Parse
        let err = parse_vphone_ax_snapshot("daemon error: not json").unwrap_err();
        assert!(matches!(err, IosmuxError::Parse { .. }), "got {err:?}");
    }

    #[tokio::test]
    async fn qmp_client_times_out_on_hung_socket() {
        let sock = temp_sock_path("timeout");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).expect("bind test unix socket");

        // Accept connection and stall forever without writing greeting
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
                reader.read_line(&mut line).await.unwrap(); // qmp_capabilities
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

        // Grant and Revoke require a bundle_id
        assert!(build_tcc_privacy_sql(PrivacyAction::Grant, "camera", None).is_err());
        assert!(build_tcc_privacy_sql(PrivacyAction::Revoke, "camera", None).is_err());

        // Reject SQL injection and invalid bundle IDs across all actions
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
    async fn parity_ops_dispatch_expected_vphone_cli_invocations() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "iosmux-vphone-parity-{}-{}",
            std::process::id(),
            TEST_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("mock-vphone-cli");
        std::fs::write(
            &script,
            r#"#!/bin/sh
printf '%s\n' "$*" >> "$0.log"
if [ "$1" = "ui" ] && [ "$2" = "tree" ]; then
  echo '{"bundle_id":"com.example.App","children":[{"path":"0/0","role":"button","label":"Card","frame":{"x":10,"y":100,"width":100,"height":40}},{"path":"0/1","role":"button","label":"Target","frame":{"x":200,"y":300,"width":80,"height":40}}]}'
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

        let log = std::fs::read_to_string(format!("{}.log", script.display())).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(log.contains("input swipe 60.0 120.0 240.0 320.0 --duration 400"));
        assert!(log.contains("input long-press 50.0 60.0 700"));
        assert!(log.contains("input swipe 6 466 336 466"));
        assert!(log.contains("input swipe 395 12 395 420"));
        assert!(log.contains("orientation landscape-left"));
        assert!(log.contains("push -- /tmp/a.txt /var/mobile/a.txt"));
        assert!(log.contains("pull -- /var/mobile/b.txt "));
        assert!(log.contains("syslog --lines 25 --process com.example.App"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn qmp_client_checks_capabilities_error_and_handles_burst_events() {
        // 1. qmp_capabilities error must fail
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

        // 2. Skip >8 async events (e.g. 12) before command response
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
