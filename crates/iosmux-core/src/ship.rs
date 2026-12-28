//! Linux-first end-to-end iOS archiving, signing & distribution pipeline (`iosmux ship`).
//!
//! Chains together:
//! 1. **Archive (`run_archive_pipeline`)**: First-class `xcodebuild archive` (and optional
//!    `-exportArchive`) running under Phase A (`BuildPermit`) with isolated remote staging.
//! 2. **Inspect**: Mach-O slice, FairPlay encryption, `_CodeSignature`, and `embedded.mobileprovision` verification
//! 3. **Pack**: `.app` -> `Payload/<Name>.app` `.ipa` archive (if input is a `.app`)
//! 4. **Re-sign**: cross-platform `zsign` on Linux/macOS or Apple `codesign` on macOS (acquires
//!    Phase A build lock on macOS hosts; reads `.p12` password from env, never logs secrets)
//! 5. **Distribute**:
//!    - `local`: leave verified signed `.ipa` on disk
//!    - `usb`: verify/acquire device auto-lease via `LeaseManager` when `device_id` is set, then
//!      install onto physical iOS device via `xtool` / `ios` (`go-ios`) / `agent-iphone`
//!    - `testflight`: serialize upload under `UploadPermit` (`<host>.upload.lock`, without shutting
//!      down running simulators) or `BuildPermit` when `ShipLockPhase::Build` is chosen, then
//!      validate/upload via `xcrun altool` — **plan/dry-run by default** unless `--execute` is explicitly passed!

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::artifact::{
    ArtifactPipelineReport, ResignOptions, inspect_artifact_for_lanes, pack_app_to_ipa,
    resign_artifact,
};
use crate::config::{
    DEFAULT_BUILD_TIMEOUT_SECS, DEFAULT_LOCK_TIMEOUT_SECS, HostConfig, HostTransport,
};
use crate::devloop::{
    build_rsync_push_command, extract_default_scheme_from_list_json, project_build_slug,
    remote_build_slug, resolve_xcode_project_layout, rewrite_remote_build_paths,
    summarize_xcodebuild_errors,
};
use crate::ecosystem::{find_binary_in_path, run_command_vec};
use crate::error::{IosmuxError, Result};
use crate::lease::{DeviceLease, LeaseManager};
use crate::phase_lock::{BuildPermit, HostPhaseManager, UploadPermit};
use crate::remote_lock::{local_hostname, sanitize_lock_segment};

/// Host phase lock strategy for [`run_ship_pipeline`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShipLockPhase {
    /// Automatically pick the minimal safe lock:
    /// - Phase A (`BuildPermit`) for macOS `codesign` / archive work
    /// - `UploadPermit` for TestFlight `altool` uploads (does not disturb running simulators)
    #[default]
    Auto,
    /// Explicitly hold Phase A (`BuildPermit`) across the signing/distribution pipeline.
    Build,
    /// Explicitly hold `UploadPermit` (`<host>.upload.lock`) across the ship operation.
    Upload,
    /// Skip host phase/upload locking (caller already holds lock or isolated local operation).
    None,
}

impl ShipLockPhase {
    pub fn parse_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "build" | "phase_a" | "phase-a" => Some(Self::Build),
            "upload" | "testflight" => Some(Self::Upload),
            "none" | "off" => Some(Self::None),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Build => "build",
            Self::Upload => "upload",
            Self::None => "none",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ShipDestination {
    LocalIpa,
    Usb {
        #[serde(skip_serializing_if = "Option::is_none")]
        udid: Option<String>,
    },
    TestFlight {
        #[serde(skip_serializing_if = "Option::is_none")]
        ssh_host: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        api_key_id: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        api_issuer: Option<String>,
    },
}

#[derive(Debug, Clone)]
pub struct ShipOptions {
    pub input: PathBuf,
    pub output_ipa: Option<PathBuf>,
    pub p12_path: Option<PathBuf>,
    /// Name of the environment variable holding the `.p12` password (never written to logs/JSON).
    pub p12_password_env: Option<String>,
    pub mobileprovision_path: Option<PathBuf>,
    pub bundle_id_override: Option<String>,
    pub codesign_identity: Option<String>,
    pub destination: ShipDestination,
    /// When `false` (default safe mode), builds the full verified plan without running destructive uploads/installs.
    pub execute: bool,
    /// Host phase lock strategy (`Auto`, `Build`, `Upload`, `None`).
    pub lock_phase: ShipLockPhase,
    /// Optional logical host name for phase/upload locking (inferred from TestFlight `ssh_host` or `"local"`).
    pub host_name: Option<String>,
    /// Optional [`HostConfig`] configuring remote SSH locks and deadlines.
    pub host_config: Option<HostConfig>,
    /// Optional shared [`HostPhaseManager`].
    pub phase_manager: Option<HostPhaseManager>,
    /// Optional override for lock acquisition deadline in seconds.
    pub lock_timeout_secs: Option<u64>,
    /// Optional configured `iosmux` device ID for USB destination auto-lease enforcement.
    pub device_id: Option<String>,
    /// Optional explicit lease owner for USB destination auto-lease enforcement.
    pub lease_owner: Option<String>,
    /// Whether to enforce device auto-lease before USB installation (defaults to `true`).
    pub enforce_device_lease: bool,
    /// Optional fencing token for a device lease already held by the caller (e.g. MCP session).
    /// When set, USB distribution extends and verifies the existing fenced lease via
    /// [`LeaseManager::renew_fenced`] (300s extend-only) instead of calling `ensure_auto_lease`,
    /// guaranteeing install TTL coverage while ensuring a torn-down session can never reacquire
    /// an orphan lease or proceed with USB installation.
    pub lease_fencing_token: Option<u64>,
}

impl Default for ShipOptions {
    fn default() -> Self {
        Self {
            input: PathBuf::new(),
            output_ipa: None,
            p12_path: None,
            p12_password_env: None,
            mobileprovision_path: None,
            bundle_id_override: None,
            codesign_identity: None,
            destination: ShipDestination::LocalIpa,
            execute: false,
            lock_phase: ShipLockPhase::Auto,
            host_name: None,
            host_config: None,
            phase_manager: None,
            lock_timeout_secs: None,
            device_id: None,
            lease_owner: None,
            enforce_device_lease: true,
            lease_fencing_token: None,
        }
    }
}

/// Summary of the host phase/upload lock acquired (or planned) by [`run_ship_pipeline`] / [`run_archive_pipeline`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShipHostLockInfo {
    pub host: String,
    pub phase: String,
    pub acquired: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_lock_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShipStageResult {
    pub stage: String,
    pub ok: bool,
    pub executed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShipReport {
    pub ok: bool,
    pub dry_run: bool,
    pub input: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub final_artifact: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifact_report: Option<ArtifactPipelineReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_lock: Option<ShipHostLockInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_lease: Option<DeviceLease>,
    pub stages: Vec<ShipStageResult>,
    pub next_steps: Vec<String>,
}

/// Options for first-class `xcodebuild archive` (and optional `-exportArchive`) under Phase A lock.
#[derive(Debug, Clone)]
pub struct ArchiveOptions {
    /// Local path to `.xcodeproj`, `.xcworkspace`, or project directory.
    pub project_path: PathBuf,
    /// Optional Xcode scheme name (auto-discovered via `xcodebuild -list -json` when omitted).
    pub scheme: Option<String>,
    /// Build configuration (`Release` by default for archives).
    pub configuration: String,
    /// Apple SDK (`iphoneos` by default for archives).
    pub sdk: String,
    /// Optional explicit `-destination` (defaults to `generic/platform=iOS` for `iphoneos`).
    pub destination: Option<String>,
    /// Local output `.xcarchive` path (for remote SSH builds, archive is pulled back to this path).
    pub archive_path: PathBuf,
    /// Optional `ExportOptions.plist` path; when provided, also runs `xcodebuild -exportArchive`.
    pub export_options_plist: Option<PathBuf>,
    /// Optional output directory for `-exportArchive` `.ipa` output.
    pub export_path: Option<PathBuf>,
    /// Logical host name for Phase A locking (`"local"` or configured SSH host such as `"macbox"`).
    pub host_name: String,
    /// Optional SSH destination (`None` runs locally on macOS).
    pub ssh_target: Option<String>,
    /// Optional [`HostConfig`] configuring remote SSH locks, `enforce_two_phase`, and timeouts.
    pub host_config: Option<HostConfig>,
    /// Optional shared [`HostPhaseManager`].
    pub phase_manager: Option<HostPhaseManager>,
    /// Optional override for Phase A lock acquisition deadline in seconds.
    pub lock_timeout_secs: Option<u64>,
    /// Optional override for `xcodebuild archive` timeout in seconds.
    pub build_timeout_secs: Option<u64>,
    /// Optional session/agent differentiator isolating remote staging & DerivedData directories.
    pub session_id: Option<String>,
    /// Parallel build jobs (`-jobs N`, respects host RAM budget).
    pub build_jobs: u32,
    /// Enforce 2-Phase Isolation (`xcrun simctl shutdown all` inside Phase A lock before archiving).
    pub enforce_two_phase: bool,
    /// Extra raw `xcodebuild` arguments.
    pub extra_args: Vec<String>,
    /// Safe by default (`false` = dry-run plan; `true` = execute under Phase A lock).
    pub execute: bool,
}

impl Default for ArchiveOptions {
    fn default() -> Self {
        Self {
            project_path: PathBuf::new(),
            scheme: None,
            configuration: "Release".to_string(),
            sdk: "iphoneos".to_string(),
            destination: Some("generic/platform=iOS".to_string()),
            archive_path: PathBuf::from("build/App.xcarchive"),
            export_options_plist: None,
            export_path: None,
            host_name: "local".to_string(),
            ssh_target: None,
            host_config: None,
            phase_manager: None,
            lock_timeout_secs: None,
            build_timeout_secs: None,
            session_id: None,
            build_jobs: 2,
            enforce_two_phase: true,
            extra_args: Vec::new(),
            execute: false,
        }
    }
}

impl ArchiveOptions {
    pub fn from_host_config(
        project_path: PathBuf,
        archive_path: PathBuf,
        host_name: impl Into<String>,
        host: &HostConfig,
    ) -> Self {
        let ssh_target = match host.transport {
            HostTransport::Ssh => host.ssh_target.clone(),
            HostTransport::Local => None,
        };
        Self {
            project_path,
            archive_path,
            host_name: host_name.into(),
            ssh_target,
            host_config: Some(host.clone()),
            lock_timeout_secs: host.lock_timeout_secs,
            build_timeout_secs: host.build_timeout_secs,
            build_jobs: host.build_jobs.max(1),
            enforce_two_phase: host.enforce_two_phase,
            ..Default::default()
        }
    }

    fn effective_lock_timeout(&self) -> Duration {
        let secs = self
            .lock_timeout_secs
            .or_else(|| self.host_config.as_ref().and_then(|h| h.lock_timeout_secs))
            .unwrap_or(DEFAULT_LOCK_TIMEOUT_SECS)
            .max(1);
        Duration::from_secs(secs)
    }

    fn effective_build_timeout_secs(&self) -> u64 {
        self.build_timeout_secs
            .or_else(|| self.host_config.as_ref().and_then(|h| h.build_timeout_secs))
            .unwrap_or(DEFAULT_BUILD_TIMEOUT_SECS)
            .max(1)
    }

    fn effective_host_config(&self) -> HostConfig {
        if let Some(ref cfg) = self.host_config {
            let mut merged = cfg.clone();
            if self.lock_timeout_secs.is_some() {
                merged.lock_timeout_secs = self.lock_timeout_secs;
            }
            if self.build_timeout_secs.is_some() {
                merged.build_timeout_secs = self.build_timeout_secs;
            }
            merged
        } else {
            HostConfig {
                transport: if self.ssh_target.is_some() {
                    HostTransport::Ssh
                } else {
                    HostTransport::Local
                },
                ssh_target: self.ssh_target.clone(),
                enforce_two_phase: self.enforce_two_phase,
                build_jobs: self.build_jobs.max(1),
                lock_timeout_secs: self.lock_timeout_secs,
                build_timeout_secs: self.build_timeout_secs,
                ..Default::default()
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveReport {
    pub ok: bool,
    pub dry_run: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    pub archive_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub export_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_lock: Option<ShipHostLockInfo>,
    pub stages: Vec<ShipStageResult>,
    pub elapsed_ms: u64,
}

/// Build the `xcodebuild archive` command vector cleanly (first-class archive vs test).
#[allow(clippy::too_many_arguments)]
pub fn build_archive_command(
    project_flag: &str,
    project_path: &str,
    scheme: &str,
    configuration: &str,
    sdk: &str,
    archive_path: &str,
    destination: Option<&str>,
    derived_data_path: Option<&str>,
    build_jobs: u32,
    extra_args: &[String],
) -> Vec<String> {
    let mut cmd = vec![
        "xcodebuild".into(),
        project_flag.into(),
        project_path.into(),
        "-scheme".into(),
        scheme.into(),
        "-configuration".into(),
        configuration.into(),
        "-sdk".into(),
        sdk.into(),
        "-archivePath".into(),
        archive_path.into(),
        "-jobs".into(),
        build_jobs.max(1).to_string(),
    ];
    if let Some(dest) = destination.filter(|s| !s.trim().is_empty()) {
        cmd.push("-destination".into());
        cmd.push(dest.to_string());
    }
    if let Some(dd) = derived_data_path.filter(|s| !s.trim().is_empty()) {
        cmd.push("-derivedDataPath".into());
        cmd.push(dd.to_string());
    }
    for extra in extra_args {
        cmd.push(extra.clone());
    }
    cmd.push("archive".into());
    cmd
}

/// Build the `xcodebuild -exportArchive` command vector for exporting an `.xcarchive` to an `.ipa`.
pub fn build_export_archive_command(
    archive_path: &str,
    export_path: &str,
    export_options_plist: &str,
) -> Vec<String> {
    vec![
        "xcodebuild".into(),
        "-exportArchive".into(),
        "-archivePath".into(),
        archive_path.into(),
        "-exportPath".into(),
        export_path.into(),
        "-exportOptionsPlist".into(),
        export_options_plist.into(),
    ]
}

/// Build the `xcrun altool` upload command vector for App Store Connect / TestFlight.
pub fn build_testflight_upload_command(
    ipa_path: &Path,
    api_key_id: Option<&str>,
    api_issuer: Option<&str>,
) -> Vec<String> {
    let mut cmd = vec![
        "xcrun".into(),
        "altool".into(),
        "--upload-app".into(),
        "-f".into(),
        ipa_path.display().to_string(),
        "-t".into(),
        "ios".into(),
    ];
    if let Some(k) = api_key_id.filter(|s| !s.trim().is_empty()) {
        cmd.push("--apiKey".into());
        cmd.push(k.to_string());
    }
    if let Some(i) = api_issuer.filter(|s| !s.trim().is_empty()) {
        cmd.push("--apiIssuer".into());
        cmd.push(i.to_string());
    }
    cmd
}

/// Build the best available Linux/macOS physical USB `.ipa` install command
/// (`xtool` -> `rxc devicectl` -> `ios` (`go-ios`) -> `agent-iphone`) using a custom binary lookup.
pub fn build_usb_install_command_with_lookup<F>(
    ipa_path: &Path,
    udid: Option<&str>,
    mut find_bin: F,
) -> Option<(String, Vec<String>)>
where
    F: FnMut(&str) -> Option<String>,
{
    if find_bin("xtool").is_some() {
        let mut cmd = vec![
            "xtool".into(),
            "install".into(),
            ipa_path.display().to_string(),
        ];
        if let Some(u) = udid.filter(|s| !s.trim().is_empty()) {
            cmd.push("--udid".into());
            cmd.push(u.to_string());
        }
        return Some(("xtool".into(), cmd));
    }
    if find_bin("rxc").is_some() {
        let mut cmd = vec![
            "rxc".into(),
            "devicectl".into(),
            "device".into(),
            "install".into(),
            "app".into(),
        ];
        if let Some(u) = udid.filter(|s| !s.trim().is_empty()) {
            cmd.push("--device".into());
            cmd.push(u.to_string());
        }
        cmd.push(ipa_path.display().to_string());
        return Some(("rxc".into(), cmd));
    }
    if find_bin("ios").is_some() {
        let mut cmd = vec![
            "ios".into(),
            "install".into(),
            format!("--path={}", ipa_path.display()),
        ];
        if let Some(u) = udid.filter(|s| !s.trim().is_empty()) {
            cmd.push(format!("--udid={u}"));
        }
        return Some(("go-ios".into(), cmd));
    }
    if find_bin("agent-iphone").is_some() {
        let mut cmd = vec!["agent-iphone".into()];
        if let Some(u) = udid.filter(|s| !s.trim().is_empty()) {
            cmd.push("--udid".into());
            cmd.push(u.to_string());
        }
        cmd.push("install".into());
        cmd.push(ipa_path.display().to_string());
        return Some(("agent-iphone".into(), cmd));
    }
    None
}

/// Build the best available Linux/macOS physical USB `.ipa` install command
/// (`xtool` -> `rxc devicectl` -> `ios` (`go-ios`) -> `agent-iphone`).
pub fn build_usb_install_command(
    ipa_path: &Path,
    udid: Option<&str>,
) -> Option<(String, Vec<String>)> {
    build_usb_install_command_with_lookup(ipa_path, udid, find_binary_in_path)
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Sanitize a filename component before interpolating into remote `/tmp/...` paths.
///
/// Strips directory prefixes, path traversal (`..`), whitespace, and shell metacharacters,
/// leaving only `[A-Za-z0-9._-]` while preserving a safe extension when present.
pub(crate) fn sanitize_remote_filename(raw: &str, fallback: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(raw);
    let mut cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    while cleaned.contains("..") {
        cleaned = cleaned.replace("..", "_");
    }
    let trimmed = cleaned.trim_matches(|c| c == '.' || c == '_');
    if trimmed.is_empty() {
        return fallback.to_string();
    }
    if trimmed.len() <= 128 {
        return trimmed.to_string();
    }
    if let Some((stem, ext)) = trimmed.rsplit_once('.')
        && !ext.is_empty()
        && ext.len() <= 16
    {
        let max_stem = 128usize.saturating_sub(ext.len() + 1);
        let prefix: String = stem.chars().take(max_stem).collect();
        return format!("{prefix}.{ext}");
    }
    trimmed.chars().take(128).collect()
}

fn resolve_ship_host_name(opts: &ShipOptions) -> Option<String> {
    if let Some(h) = opts
        .host_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(h.to_string());
    }
    if let ShipDestination::TestFlight {
        ssh_host: Some(ssh),
        ..
    } = &opts.destination
    {
        let trimmed = ssh.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if opts.codesign_identity.is_some()
        || matches!(
            opts.lock_phase,
            ShipLockPhase::Build | ShipLockPhase::Upload
        )
    {
        return Some("local".to_string());
    }
    None
}

fn resolve_ship_host_config(opts: &ShipOptions) -> HostConfig {
    if let Some(ref cfg) = opts.host_config {
        let mut merged = cfg.clone();
        if opts.lock_timeout_secs.is_some() {
            merged.lock_timeout_secs = opts.lock_timeout_secs;
        }
        merged
    } else if let ShipDestination::TestFlight {
        ssh_host: Some(ssh),
        ..
    } = &opts.destination
    {
        HostConfig {
            transport: HostTransport::Ssh,
            ssh_target: Some(ssh.clone()),
            lock_timeout_secs: opts.lock_timeout_secs,
            ..Default::default()
        }
    } else {
        HostConfig {
            transport: HostTransport::Local,
            lock_timeout_secs: opts.lock_timeout_secs,
            ..Default::default()
        }
    }
}

fn resolve_ship_lock_timeout(opts: &ShipOptions) -> Duration {
    let secs = opts
        .lock_timeout_secs
        .or_else(|| opts.host_config.as_ref().and_then(|h| h.lock_timeout_secs))
        .unwrap_or(DEFAULT_LOCK_TIMEOUT_SECS)
        .max(1);
    Duration::from_secs(secs)
}

fn configure_ship_phase_manager(opts: &ShipOptions, host: &str) -> (HostPhaseManager, HostConfig) {
    let cfg = resolve_ship_host_config(opts);
    match opts.phase_manager {
        Some(ref existing) => {
            existing.ensure_host_configured(host, &cfg);
            (existing.clone(), cfg)
        }
        None => {
            let mgr = HostPhaseManager::new();
            mgr.configure_host(host, &cfg);
            (mgr, cfg)
        }
    }
}

async fn wait_optional_remote_lock_lost(
    build: Option<&BuildPermit>,
    upload: Option<&UploadPermit>,
) {
    match (build, upload) {
        (Some(b), Some(u)) => {
            tokio::select! {
                _ = b.wait_remote_lock_lost() => {}
                _ = u.wait_remote_lock_lost() => {}
            }
        }
        (Some(b), None) => b.wait_remote_lock_lost().await,
        (None, Some(u)) => u.wait_remote_lock_lost().await,
        (None, None) => std::future::pending().await,
    }
}

fn any_remote_lock_lost(build: Option<&BuildPermit>, upload: Option<&UploadPermit>) -> bool {
    build.is_some_and(BuildPermit::is_remote_lock_lost)
        || upload.is_some_and(UploadPermit::is_remote_lock_lost)
}

/// Execute (or dry-run plan) the full `iosmux ship` pipeline.
/// Enforce (or extend via fenced renewal) the USB destination device lease right before install.
fn enforce_usb_ship_device_lease(
    opts: &ShipOptions,
    lease_mgr: &LeaseManager,
) -> Result<Option<DeviceLease>> {
    if !opts.execute || !opts.enforce_device_lease {
        return Ok(None);
    }
    let Some(dev_id) = opts
        .device_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    let owner = opts
        .lease_owner
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| LeaseManager::default_owner("iosmux-ship"));
    if let Some(expected_token) = opts.lease_fencing_token {
        Ok(Some(lease_mgr.renew_fenced(
            dev_id,
            &owner,
            expected_token,
            300,
        )?))
    } else {
        lease_mgr.ensure_auto_lease(dev_id, &owner, 300, Some("ship:usb".into()))
    }
}

pub async fn run_ship_pipeline(opts: &ShipOptions) -> Result<ShipReport> {
    let lease_mgr = LeaseManager::default_store();
    run_ship_pipeline_with_lease_manager(opts, &lease_mgr).await
}

/// Testable entry point for [`run_ship_pipeline`] accepting an explicit [`LeaseManager`].
pub async fn run_ship_pipeline_with_lease_manager(
    opts: &ShipOptions,
    lease_mgr: &LeaseManager,
) -> Result<ShipReport> {
    let mut stages: Vec<ShipStageResult> = Vec::new();
    let mut next_steps: Vec<String> = Vec::new();
    let mut host_lock_info: Option<ShipHostLockInfo> = None;
    let mut device_lease: Option<DeviceLease> = None;

    if !opts.input.exists() {
        return Err(IosmuxError::Config(format!(
            "ship artifact `{}` does not exist",
            opts.input.display()
        )));
    }

    let resolved_host = resolve_ship_host_name(opts);
    let lock_timeout = resolve_ship_lock_timeout(opts);

    // If caller explicitly selected `ShipLockPhase::Build` or `ShipLockPhase::Upload`,
    // acquire the requested host lock up front when executing (or record planned lock on dry-run).
    let mut global_build_permit: Option<BuildPermit> = None;
    let mut global_upload_permit: Option<UploadPermit> = None;

    match opts.lock_phase {
        ShipLockPhase::Build => {
            let host = resolved_host.clone().unwrap_or_else(|| "local".to_string());
            if opts.execute {
                let (mgr, _) = configure_ship_phase_manager(opts, &host);
                let permit = mgr
                    .guard_for(&host)
                    .acquire_build_for_op("ship", lock_timeout)
                    .await?;
                host_lock_info = Some(ShipHostLockInfo {
                    host: host.clone(),
                    phase: "build".to_string(),
                    acquired: true,
                    remote_lock_id: permit.remote_lease().map(|r| r.lock_id().to_string()),
                });
                global_build_permit = Some(permit);
            } else {
                host_lock_info = Some(ShipHostLockInfo {
                    host,
                    phase: "build".to_string(),
                    acquired: false,
                    remote_lock_id: None,
                });
            }
        }
        ShipLockPhase::Upload => {
            let host = resolved_host.clone().unwrap_or_else(|| "local".to_string());
            if opts.execute {
                let (mgr, _) = configure_ship_phase_manager(opts, &host);
                let permit = mgr
                    .guard_for(&host)
                    .acquire_upload_for_op("ship-upload", lock_timeout)
                    .await?;
                host_lock_info = Some(ShipHostLockInfo {
                    host: host.clone(),
                    phase: "upload".to_string(),
                    acquired: true,
                    remote_lock_id: permit.remote_lease().map(|r| r.lock_id().to_string()),
                });
                global_upload_permit = Some(permit);
            } else {
                host_lock_info = Some(ShipHostLockInfo {
                    host,
                    phase: "upload".to_string(),
                    acquired: false,
                    remote_lock_id: None,
                });
            }
        }
        ShipLockPhase::Auto | ShipLockPhase::None => {}
    }

    // Wrap the pipeline body so EVERY `?` error path releases any acquired global permit cleanly,
    // and race execution against remote SSH lock loss when holding a global permit.
    let global_lock_host = resolved_host.clone().unwrap_or_else(|| "local".to_string());
    let pipeline_fut = async {
        // Stage 1: Inspect input artifact
        let initial_report = inspect_artifact_for_lanes(&opts.input)?;
        let has_sim_binary = initial_report
            .macho
            .as_ref()
            .is_some_and(|m| m.has_platform("ios-simulator"));
        let has_dev_binary = initial_report
            .macho
            .as_ref()
            .is_some_and(|m| m.has_platform("ios-device"));
        let has_known_platform = initial_report
            .macho
            .as_ref()
            .is_some_and(|m| m.has_any_platform());
        let platform_display = initial_report
            .macho
            .as_ref()
            .map(|m| {
                if !m.platforms.is_empty() {
                    m.platforms.join(",")
                } else {
                    m.platform.clone().unwrap_or_else(|| "unknown".into())
                }
            })
            .unwrap_or_else(|| "unknown".into());
        let prov_summary = match initial_report.provisioning.as_ref() {
            Some(p) if p.expired => "expired".to_string(),
            Some(p) if p.short_lived_7day => {
                format!("7d-short({}d-left)", p.days_until_expiry.unwrap_or(0))
            }
            Some(p) => format!("ok({}d-left)", p.days_until_expiry.unwrap_or(0)),
            None if initial_report.has_embedded_mobileprovision => "present".to_string(),
            None => "none".to_string(),
        };
        stages.push(ShipStageResult {
            stage: "inspect".into(),
            ok: true,
            executed: true,
            command: None,
            detail: format!(
                "format={} bundle_id={} signed={} provision={} fairplay_sinf={} archs={:?} platform={}",
                initial_report.format,
                initial_report.bundle_id.as_deref().unwrap_or("-"),
                initial_report.has_code_signature,
                prov_summary,
                initial_report.has_sc_info_sinf,
                initial_report
                    .macho
                    .as_ref()
                    .map(|m| m.architectures.clone())
                    .unwrap_or_default(),
                platform_display,
            ),
        });

        if initial_report.has_sc_info_sinf {
            next_steps.push(
                "Artifact contains App Store FairPlay `SC_Info/*.sinf` metadata; it can only run on devices authorized for the purchasing Apple ID unless decrypted.".into(),
            );
        }
        if let Some(ref prov) = initial_report.provisioning {
            if prov.expired {
                next_steps.push(format!(
                    "Embedded provisioning profile expired ({}); re-sign with a fresh `.mobileprovision` before USB install.",
                    prov.expiration_date.as_deref().unwrap_or("unknown date")
                ));
            } else if prov.short_lived_7day {
                next_steps.push(format!(
                    "Embedded provisioning profile is a short-lived 7-day profile (~{}d remaining, team: {}); refresh or use a paid developer/LiveContainer workflow before expiry.",
                    prov.days_until_expiry.unwrap_or(0),
                    prov.team_name.as_deref().unwrap_or("unknown")
                ));
            }
        }

        if !matches!(opts.destination, ShipDestination::LocalIpa) {
            if has_sim_binary && !has_dev_binary {
                next_steps.push(
                    "Input binary is an `ios-simulator` slice; rebuild with `iosmux dev <proj> --sdk iphoneos --configuration Release` before shipping to USB/TestFlight.".into(),
                );
            } else if has_known_platform && !has_dev_binary {
                next_steps.push(format!(
                    "Input binary targets `{platform_display}` (not `ios-device`); rebuild with `-sdk iphoneos` before shipping to physical iPhone/iPad or TestFlight."
                ));
            }
        }

        // Stage 2: Pack `.app` -> `.ipa` if needed.
        // When Apple `codesign` is requested on a `.app`, keep the `.app` unpacked so Stage 3
        // signs the `.app` bundle FIRST and then packs the signed `.app` into the output `.ipa`.
        let mut current_ipa = opts.input.clone();
        let defer_pack_for_codesign =
            initial_report.format == "app" && opts.codesign_identity.is_some();
        if initial_report.format == "app" && !defer_pack_for_codesign {
            let out_ipa = opts.output_ipa.clone().unwrap_or_else(|| {
                let stem = opts
                    .input
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("App");
                opts.input
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .join(format!("{stem}.ipa"))
            });
            if opts.execute {
                let packed = pack_app_to_ipa(&opts.input, &out_ipa).await?;
                current_ipa = packed.clone();
                stages.push(ShipStageResult {
                    stage: "pack_ipa".into(),
                    ok: true,
                    executed: true,
                    command: Some(format!(
                        "iosmux artifact pack {} --out {}",
                        opts.input.display(),
                        packed.display()
                    )),
                    detail: format!("packed `.app` -> `{}`", packed.display()),
                });
            } else {
                current_ipa = out_ipa.clone();
                stages.push(ShipStageResult {
                    stage: "pack_ipa".into(),
                    ok: true,
                    executed: false,
                    command: Some(format!(
                        "iosmux artifact pack {} --out {}",
                        opts.input.display(),
                        out_ipa.display()
                    )),
                    detail: format!("dry-run: would pack `.app` -> `{}`", out_ipa.display()),
                });
            }
        }

        // Stage 3: Re-sign if credentials or codesign identity supplied
        let wants_resign = opts.p12_path.is_some()
            || opts.mobileprovision_path.is_some()
            || opts.codesign_identity.is_some();
        if wants_resign {
            let signer = if opts.codesign_identity.is_some() {
                "codesign"
            } else if find_binary_in_path("zsign").is_some() {
                "zsign"
            } else if find_binary_in_path("rxc").is_some() {
                "rxc"
            } else {
                "zsign/rxc (not installed)"
            };
            let signed_out = opts.output_ipa.clone().unwrap_or_else(|| {
                let stem = current_ipa
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("App");
                current_ipa
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .join(format!("{stem}-signed.ipa"))
            });
            if opts.execute {
                // In `Auto` mode, Apple `codesign` acquires Phase A build lock for the signing stage.
                let auto_sign_permit =
                    if opts.lock_phase == ShipLockPhase::Auto && opts.codesign_identity.is_some() {
                        let host = resolved_host.clone().unwrap_or_else(|| "local".to_string());
                        let (mgr, _) = configure_ship_phase_manager(opts, &host);
                        let permit = mgr
                            .guard_for(&host)
                            .acquire_build_for_op("codesign", lock_timeout)
                            .await?;
                        host_lock_info = Some(ShipHostLockInfo {
                            host,
                            phase: "build".to_string(),
                            acquired: true,
                            remote_lock_id: permit.remote_lease().map(|r| r.lock_id().to_string()),
                        });
                        Some(permit)
                    } else {
                        None
                    };

                let p12_password = match opts.p12_password_env.as_deref() {
                    Some(var) => std::env::var(var).ok(),
                    None => None,
                };
                let resign_opts = ResignOptions {
                    input_path: current_ipa.clone(),
                    output_path: signed_out.clone(),
                    p12_path: opts.p12_path.clone(),
                    p12_password,
                    mobileprovision_path: opts.mobileprovision_path.clone(),
                    bundle_id_override: opts.bundle_id_override.clone(),
                    bundle_name_override: None,
                    codesign_identity: opts.codesign_identity.clone(),
                    zsign_bin: None,
                };
                let resign_res = tokio::select! {
                    biased;
                    _ = wait_optional_remote_lock_lost(auto_sign_permit.as_ref(), None) => {
                        Err(IosmuxError::PhaseViolation {
                            host: resolved_host.clone().unwrap_or_else(|| "local".to_string()),
                            detail: "remote Phase A build lock was lost during codesign".into(),
                        })
                    }
                    res = resign_artifact(&resign_opts) => {
                        if any_remote_lock_lost(auto_sign_permit.as_ref(), None) {
                            Err(IosmuxError::PhaseViolation {
                                host: resolved_host.clone().unwrap_or_else(|| "local".to_string()),
                                detail: "remote Phase A build lock was lost during codesign".into(),
                            })
                        } else {
                            res
                        }
                    }
                };
                if let Some(permit) = auto_sign_permit {
                    let _ = permit.release().await;
                }
                let res = resign_res?;
                current_ipa = PathBuf::from(&res.output_path);
                stages.push(ShipStageResult {
                    stage: "resign".into(),
                    ok: true,
                    executed: true,
                    command: Some(format!("{} -> {}", res.tool, res.output_path)),
                    detail: if res.detail.is_empty() {
                        format!("re-signed with `{}` -> `{}`", res.tool, res.output_path)
                    } else {
                        res.detail
                    },
                });
            } else {
                if opts.lock_phase == ShipLockPhase::Auto && opts.codesign_identity.is_some() {
                    host_lock_info = Some(ShipHostLockInfo {
                        host: resolved_host.clone().unwrap_or_else(|| "local".to_string()),
                        phase: "build".to_string(),
                        acquired: false,
                        remote_lock_id: None,
                    });
                }
                stages.push(ShipStageResult {
                    stage: "resign".into(),
                    ok: signer != "zsign/rxc (not installed)",
                    executed: false,
                    command: Some(format!("{signer} -> {}", signed_out.display())),
                    detail: if signer == "zsign/rxc (not installed)" {
                        "dry-run: neither `zsign` nor `rxc` binary found in PATH (install zsign/rxctools or run on macOS with --codesign-identity)".into()
                    } else {
                        format!(
                            "dry-run: would re-sign `{}` -> `{}` via `{signer}`",
                            current_ipa.display(),
                            signed_out.display()
                        )
                    },
                });
                current_ipa = signed_out;
            }
        } else {
            stages.push(ShipStageResult {
                stage: "resign".into(),
                ok: true,
                executed: false,
                command: None,
                detail: "skipped (no --p12 / --profile / --codesign-identity supplied)".into(),
            });
        }

        // Stage 4: Distribution
        match &opts.destination {
            ShipDestination::LocalIpa => {
                stages.push(ShipStageResult {
                    stage: "distribute".into(),
                    ok: true,
                    executed: opts.execute,
                    command: None,
                    detail: format!("local artifact ready at `{}`", current_ipa.display()),
                });
            }
            ShipDestination::Usb { udid } => {
                // Enforce device auto-lease before installing to a configured USB device.
                if let Some(dev_id) = opts
                    .device_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if opts.execute {
                        device_lease = enforce_usb_ship_device_lease(opts, lease_mgr)?;
                    } else {
                        let owner = opts
                            .lease_owner
                            .clone()
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or_else(|| LeaseManager::default_owner("iosmux-ship"));
                        next_steps.push(format!(
                            "USB install will acquire/verify device auto-lease for `{dev_id}` (owner `{owner}`) on `--execute`."
                        ));
                    }
                }

                if let Some((tool, cmd)) = build_usb_install_command(&current_ipa, udid.as_deref())
                {
                    let cmd_str = cmd.join(" ");
                    if opts.execute {
                        let out = run_command_vec(&cmd, None, None, 240).await?;
                        stages.push(ShipStageResult {
                            stage: "distribute_usb".into(),
                            ok: out.ok,
                            executed: true,
                            command: Some(cmd_str),
                            detail: if out.ok {
                                format!("installed via `{tool}` ({}ms)", out.elapsed_ms)
                            } else {
                                format!("`{tool}` install failed: {}", out.stderr.trim())
                            },
                        });
                    } else {
                        stages.push(ShipStageResult {
                            stage: "distribute_usb".into(),
                            ok: true,
                            executed: false,
                            command: Some(cmd_str),
                            detail: format!(
                                "dry-run: would install `{}` onto physical iOS via `{tool}`",
                                current_ipa.display()
                            ),
                        });
                    }
                } else {
                    stages.push(ShipStageResult {
                        stage: "distribute_usb".into(),
                        ok: false,
                        executed: false,
                        command: None,
                        detail:
                            "no USB installer found in PATH (`xtool`, `rxc`, `ios`, or `agent-iphone`)"
                                .into(),
                    });
                }
            }
            ShipDestination::TestFlight {
                ssh_host,
                api_key_id,
                api_issuer,
            } => {
                let cmd = build_testflight_upload_command(
                    &current_ipa,
                    api_key_id.as_deref(),
                    api_issuer.as_deref(),
                );
                let cmd_str = cmd.join(" ");
                let tf_host = resolved_host
                    .clone()
                    .or_else(|| ssh_host.clone())
                    .unwrap_or_else(|| "local".to_string());

                if opts.execute {
                    // In `Auto` mode, serialize TestFlight uploads under UploadPermit without killing simulators.
                    let auto_upload_permit = if opts.lock_phase == ShipLockPhase::Auto {
                        let (mgr, _) = configure_ship_phase_manager(opts, &tf_host);
                        let permit = mgr
                            .guard_for(&tf_host)
                            .acquire_upload_for_op("altool-upload", lock_timeout)
                            .await?;
                        host_lock_info = Some(ShipHostLockInfo {
                            host: tf_host.clone(),
                            phase: "upload".to_string(),
                            acquired: true,
                            remote_lock_id: permit.remote_lease().map(|r| r.lock_id().to_string()),
                        });
                        Some(permit)
                    } else {
                        None
                    };

                    let mut remote_ipa_to_clean: Option<String> = None;
                    let upload_res: Result<ShipStageResult> = {
                        let remote_ipa_slot = &mut remote_ipa_to_clean;
                        let upload_fut = async {
                            // If uploading through a remote SSH Mac host, first rsync the .ipa to a sanitized isolated path in /tmp on the Mac.
                            let upload_cmd = if let Some(ref ssh) = *ssh_host {
                                let raw_fname = current_ipa
                                    .file_name()
                                    .and_then(|s| s.to_str())
                                    .unwrap_or("App.ipa");
                                let safe_fname = sanitize_remote_filename(raw_fname, "App.ipa");
                                let safe_client = sanitize_lock_segment(&local_hostname());
                                let remote_ipa = format!(
                                    "/tmp/iosmux-ship-{safe_client}-{}-{safe_fname}",
                                    std::process::id()
                                );
                                let sync = vec![
                                    "rsync".into(),
                                    "-az".into(),
                                    "--".into(),
                                    current_ipa.display().to_string(),
                                    format!("{ssh}:{remote_ipa}"),
                                ];
                                let s_out = run_command_vec(&sync, None, None, 180).await?;
                                if !s_out.ok {
                                    return Err(IosmuxError::CommandFailed {
                                        cmd: "rsync .ipa to macOS host".into(),
                                        stderr: s_out.stderr,
                                    });
                                }
                                *remote_ipa_slot = Some(remote_ipa.clone());
                                build_testflight_upload_command(
                                    Path::new(&remote_ipa),
                                    api_key_id.as_deref(),
                                    api_issuer.as_deref(),
                                )
                            } else {
                                cmd
                            };
                            let out = run_command_vec(&upload_cmd, None, ssh_host.as_deref(), 600)
                                .await?;
                            Ok(ShipStageResult {
                                stage: "distribute_testflight".into(),
                                ok: out.ok,
                                executed: true,
                                command: Some(upload_cmd.join(" ")),
                                detail: if out.ok {
                                    format!(
                                        "uploaded to App Store Connect / TestFlight ({}ms)",
                                        out.elapsed_ms
                                    )
                                } else {
                                    format!("altool upload failed: {}", out.stderr.trim())
                                },
                            })
                        };

                        tokio::select! {
                            biased;
                            _ = wait_optional_remote_lock_lost(None, auto_upload_permit.as_ref()) => {
                                Err(IosmuxError::PhaseViolation {
                                    host: tf_host.clone(),
                                    detail: "remote upload lock was lost during TestFlight upload".into(),
                                })
                            }
                            res = upload_fut => {
                                if any_remote_lock_lost(None, auto_upload_permit.as_ref()) {
                                    Err(IosmuxError::PhaseViolation {
                                        host: tf_host.clone(),
                                        detail: "remote upload lock was lost during TestFlight upload".into(),
                                    })
                                } else {
                                    res
                                }
                            }
                        }
                    };

                    if let (Some(ssh), Some(rem_ipa)) =
                        (ssh_host.as_deref(), remote_ipa_to_clean.as_deref())
                    {
                        let rm_cmd =
                            vec!["rm".into(), "-f".into(), "--".into(), rem_ipa.to_string()];
                        let _ = run_command_vec(&rm_cmd, None, Some(ssh), 30).await;
                    }

                    if let Some(permit) = auto_upload_permit {
                        let _ = permit.release().await;
                    }
                    stages.push(upload_res?);
                } else {
                    if opts.lock_phase == ShipLockPhase::Auto {
                        host_lock_info = Some(ShipHostLockInfo {
                            host: tf_host,
                            phase: "upload".to_string(),
                            acquired: false,
                            remote_lock_id: None,
                        });
                    }
                    stages.push(ShipStageResult {
                        stage: "distribute_testflight".into(),
                        ok: true,
                        executed: false,
                        command: Some(cmd_str),
                        detail: format!(
                            "dry-run: pass `--execute` (with App Store Connect `--api-key` & `--api-issuer`) to upload `{}`{}",
                            current_ipa.display(),
                            ssh_host
                                .as_deref()
                                .map(|h| format!(" via `{h}`"))
                                .unwrap_or_default()
                        ),
                    });
                }
            }
        }

        if !opts.execute {
            next_steps.push(
                "Re-run with `--execute` to perform the planned pack/re-sign/distribution actions."
                    .into(),
            );
        }

        let ok = stages.iter().all(|s| s.ok);
        Ok(ShipReport {
            ok,
            dry_run: !opts.execute,
            input: opts.input.display().to_string(),
            final_artifact: Some(current_ipa.display().to_string()),
            artifact_report: Some(initial_report),
            host_lock: host_lock_info,
            device_lease,
            stages,
            next_steps,
        })
    };

    let pipeline_res: Result<ShipReport> = tokio::select! {
        biased;
        _ = wait_optional_remote_lock_lost(global_build_permit.as_ref(), global_upload_permit.as_ref()) => {
            Err(IosmuxError::PhaseViolation {
                host: global_lock_host,
                detail: "remote host lock was lost during ship pipeline execution".into(),
            })
        }
        res = pipeline_fut => {
            if any_remote_lock_lost(global_build_permit.as_ref(), global_upload_permit.as_ref()) {
                Err(IosmuxError::PhaseViolation {
                    host: global_lock_host,
                    detail: "remote host lock was lost during ship pipeline execution".into(),
                })
            } else {
                res
            }
        }
    };

    if let Some(permit) = global_build_permit {
        let _ = permit.release().await;
    }
    if let Some(permit) = global_upload_permit {
        let _ = permit.release().await;
    }

    pipeline_res
}

/// Execute (or dry-run plan) a first-class `xcodebuild archive` (and optional `-exportArchive`)
/// strictly serialized under a Phase A [`BuildPermit`] on the target macOS host.
pub async fn run_archive_pipeline(opts: &ArchiveOptions) -> Result<ArchiveReport> {
    let started = Instant::now();
    let mut stages: Vec<ShipStageResult> = Vec::new();
    let (local_root, proj_rel, is_workspace) =
        resolve_xcode_project_layout(&opts.project_path.display().to_string())?;
    let proj_flag = if is_workspace {
        "-workspace"
    } else {
        "-project"
    };

    let base_slug = project_build_slug(&local_root);
    let client_host_owned = if opts.ssh_target.is_some() {
        Some(local_hostname())
    } else {
        None
    };
    let slug = remote_build_slug(&local_root, client_host_owned.as_deref(), None);
    let remote_src = format!("/tmp/iosmux-archive-src/{slug}");
    let remote_dd = format!("/tmp/iosmux-archive-dd/{base_slug}");
    let raw_archive_name = opts
        .archive_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("App.xcarchive");
    let archive_name = sanitize_remote_filename(raw_archive_name, "App.xcarchive");
    let remote_archive = format!("/tmp/iosmux-archive-out/{slug}/{archive_name}");
    let remote_export = format!("/tmp/iosmux-archive-out/{slug}/export");
    let remote_plist = format!("/tmp/iosmux-archive-out/{slug}/ExportOptions.plist");

    if !opts.execute {
        let scheme_preview = opts.scheme.as_deref().unwrap_or("<auto-scheme>");
        let (build_root, target_archive, target_dd) = if opts.ssh_target.is_some() {
            (
                remote_src.as_str(),
                remote_archive.as_str(),
                Some(remote_dd.as_str()),
            )
        } else {
            (
                local_root.to_str().unwrap_or("."),
                opts.archive_path.to_str().unwrap_or("App.xcarchive"),
                None,
            )
        };
        let proj_path_str = format!("{build_root}/{proj_rel}");
        let archive_cmd = build_archive_command(
            proj_flag,
            &proj_path_str,
            scheme_preview,
            &opts.configuration,
            &opts.sdk,
            target_archive,
            opts.destination.as_deref(),
            target_dd,
            opts.build_jobs,
            &opts.extra_args,
        );
        stages.push(ShipStageResult {
            stage: "archive".into(),
            ok: true,
            executed: false,
            command: Some(archive_cmd.join(" ")),
            detail: format!(
                "dry-run: would acquire Phase A build lock on `{}` and archive `{}` -> `{}`",
                opts.host_name,
                proj_rel,
                opts.archive_path.display()
            ),
        });
        if let Some(ref plist) = opts.export_options_plist {
            let exp_dir = opts
                .export_path
                .clone()
                .unwrap_or_else(|| opts.archive_path.with_extension("export"));
            let exp_cmd = build_export_archive_command(
                &opts.archive_path.display().to_string(),
                &exp_dir.display().to_string(),
                &plist.display().to_string(),
            );
            stages.push(ShipStageResult {
                stage: "export_archive".into(),
                ok: true,
                executed: false,
                command: Some(exp_cmd.join(" ")),
                detail: format!(
                    "dry-run: would export `.xcarchive` using `{}` -> `{}`",
                    plist.display(),
                    exp_dir.display()
                ),
            });
        }
        return Ok(ArchiveReport {
            ok: true,
            dry_run: true,
            scheme: opts.scheme.clone(),
            archive_path: opts.archive_path.display().to_string(),
            export_path: opts.export_path.as_ref().map(|p| p.display().to_string()),
            host_lock: Some(ShipHostLockInfo {
                host: opts.host_name.clone(),
                phase: "build".to_string(),
                acquired: false,
                remote_lock_id: None,
            }),
            stages,
            elapsed_ms: started.elapsed().as_millis() as u64,
        });
    }

    // Acquire Phase A exclusive build lock FIRST before any remote rsync / simctl / xcodebuild!
    let host_cfg = opts.effective_host_config();
    let owned_mgr;
    let mgr = match opts.phase_manager {
        Some(ref existing) => {
            existing.ensure_host_configured(&opts.host_name, &host_cfg);
            existing
        }
        None => {
            owned_mgr = HostPhaseManager::new();
            owned_mgr.configure_host(&opts.host_name, &host_cfg);
            &owned_mgr
        }
    };
    let permit = mgr
        .guard_for(&opts.host_name)
        .acquire_build_for_op("archive", opts.effective_lock_timeout())
        .await?;
    let host_lock = Some(ShipHostLockInfo {
        host: opts.host_name.clone(),
        phase: "build".to_string(),
        acquired: true,
        remote_lock_id: permit.remote_lease().map(|r| r.lock_id().to_string()),
    });

    let run_host = |script: String, timeout_secs: u64| {
        let ssh = opts.ssh_target.clone();
        async move {
            let cmd = if let Some(target_ssh) = ssh {
                let valid = crate::shell::validate_ssh_host(&target_ssh)?;
                let control_dir = crate::shell::ensure_ssh_control_dir();
                let mut v = vec!["ssh".into()];
                v.extend(crate::shell::build_ssh_multiplex_args(
                    &control_dir,
                    valid,
                    &script,
                    crate::shell::DEFAULT_SSH_CONNECT_TIMEOUT_SECS,
                ));
                v
            } else {
                vec!["/bin/sh".into(), "-lc".into(), script]
            };
            run_command_vec(&cmd, None, None, timeout_secs).await
        }
    };

    // Wrap the entire locked archive execution so EVERY `?` / early return awaits `permit.release().await`,
    // and race execution against remote SSH lock loss so archives abort if the remote lock drops.
    let archive_fut = async {
        // 0. Pre-archive host disk headroom gate (`min_free_disk_gb` > 0) before staging or archiving.
        if host_cfg.min_free_disk_gb > 0
            && let Ok(disk_out) =
                run_host(crate::sim_guard::POSIX_DISK_PROBE_SHELL.to_string(), 15).await
            && disk_out.ok
            && let Some(snap) = crate::sim_guard::parse_df_disk_probe(&disk_out.stdout)
        {
            let gate = crate::sim_guard::evaluate_disk_gate(&snap, host_cfg.min_free_disk_gb);
            if !gate.allowed {
                return Err(IosmuxError::CommandFailed {
                    cmd: format!("archive({}): pre-build disk headroom gate", opts.host_name),
                    stderr: gate.reason,
                });
            }
        }

        // 1. Stage source onto remote Mac INSIDE Phase A lock if SSH host.
        let (build_root, target_archive, target_dd) = if let Some(ref ssh) = opts.ssh_target {
            let out_parent = format!("/tmp/iosmux-archive-out/{slug}");
            let mk = run_host(
                format!(
                    "mkdir -p {} {} {}",
                    sh_quote(&remote_src),
                    sh_quote(&remote_dd),
                    sh_quote(&out_parent)
                ),
                30,
            )
            .await?;
            if !mk.ok {
                return Err(IosmuxError::CommandFailed {
                    cmd: format!("prepare remote archive staging dir on `{ssh}`"),
                    stderr: mk.stderr.trim().to_string(),
                });
            }
            let rsync_cmd = build_rsync_push_command(&local_root, ssh, &remote_src);
            let sync_out = run_command_vec(&rsync_cmd, None, None, 180).await?;
            if !sync_out.ok {
                return Err(IosmuxError::CommandFailed {
                    cmd: "rsync source for archive".into(),
                    stderr: sync_out.stderr.trim().to_string(),
                });
            }
            stages.push(ShipStageResult {
                stage: "sync_source".into(),
                ok: true,
                executed: true,
                command: Some(rsync_cmd.join(" ")),
                detail: format!("synced `{}` -> `{ssh}:{remote_src}`", local_root.display()),
            });
            (
                remote_src.clone(),
                remote_archive.clone(),
                Some(remote_dd.clone()),
            )
        } else {
            if let Some(parent) = opts.archive_path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            (
                local_root.display().to_string(),
                opts.archive_path.display().to_string(),
                None,
            )
        };

        if opts.enforce_two_phase {
            let _ = run_host(
                "xcrun simctl shutdown all >/dev/null 2>&1 || true".into(),
                60,
            )
            .await;
        }

        let proj_path_on_host = format!("{build_root}/{proj_rel}");

        // 2. Auto-discover scheme if omitted.
        let scheme = if let Some(ref s) = opts.scheme {
            s.clone()
        } else {
            let list_cmd = format!(
                "cd {} && xcodebuild {} {} -list -json",
                sh_quote(&build_root),
                proj_flag,
                sh_quote(&proj_path_on_host)
            );
            let list_out = run_host(list_cmd, 60).await?;
            if !list_out.ok {
                return Err(IosmuxError::CommandFailed {
                    cmd: "xcodebuild -list -json".into(),
                    stderr: summarize_xcodebuild_errors(&list_out.stdout, &list_out.stderr),
                });
            }
            extract_default_scheme_from_list_json(&list_out.stdout).ok_or_else(|| {
                IosmuxError::Parse {
                    context: "xcodebuild -list -json".into(),
                    detail: "no schemes found in project; pass --scheme <NAME>".into(),
                }
            })?
        };

        // 3. Run `xcodebuild archive`.
        let archive_vec = build_archive_command(
            proj_flag,
            &proj_path_on_host,
            &scheme,
            &opts.configuration,
            &opts.sdk,
            &target_archive,
            opts.destination.as_deref(),
            target_dd.as_deref(),
            opts.build_jobs,
            &opts.extra_args,
        );
        let archive_script = format!(
            "cd {} && {}",
            sh_quote(&build_root),
            archive_vec
                .iter()
                .map(|a| sh_quote(a))
                .collect::<Vec<_>>()
                .join(" ")
        );
        let archive_out = run_host(archive_script, opts.effective_build_timeout_secs()).await?;
        if !archive_out.ok {
            let raw_err = summarize_xcodebuild_errors(&archive_out.stdout, &archive_out.stderr);
            let rewritten = rewrite_remote_build_paths(&raw_err, &build_root, &local_root);
            stages.push(ShipStageResult {
                stage: "archive".into(),
                ok: false,
                executed: true,
                command: Some(archive_vec.join(" ")),
                detail: rewritten,
            });
            return Ok(ArchiveReport {
                ok: false,
                dry_run: false,
                scheme: Some(scheme),
                archive_path: opts.archive_path.display().to_string(),
                export_path: None,
                host_lock: host_lock.clone(),
                stages,
                elapsed_ms: started.elapsed().as_millis() as u64,
            });
        }
        stages.push(ShipStageResult {
            stage: "archive".into(),
            ok: true,
            executed: true,
            command: Some(archive_vec.join(" ")),
            detail: format!(
                "archived `{scheme}` ({}/{}) ({}ms)",
                opts.configuration, opts.sdk, archive_out.elapsed_ms
            ),
        });

        // 4. Optional `-exportArchive`.
        let mut final_export_path: Option<String> = None;
        if let Some(ref plist) = opts.export_options_plist {
            let local_exp_dir = opts
                .export_path
                .clone()
                .unwrap_or_else(|| opts.archive_path.with_extension("export"));
            let (host_plist, host_exp_dir) = if let Some(ref ssh) = opts.ssh_target {
                let sync_plist = vec![
                    "rsync".into(),
                    "-az".into(),
                    "--".into(),
                    plist.display().to_string(),
                    format!("{ssh}:{remote_plist}"),
                ];
                let p_out = run_command_vec(&sync_plist, None, None, 60).await?;
                if !p_out.ok {
                    return Err(IosmuxError::CommandFailed {
                        cmd: "rsync ExportOptions.plist".into(),
                        stderr: p_out.stderr.trim().to_string(),
                    });
                }
                (remote_plist.clone(), remote_export.clone())
            } else {
                std::fs::create_dir_all(&local_exp_dir)?;
                (
                    plist.display().to_string(),
                    local_exp_dir.display().to_string(),
                )
            };
            let exp_vec = build_export_archive_command(&target_archive, &host_exp_dir, &host_plist);
            let exp_script = exp_vec
                .iter()
                .map(|a| sh_quote(a))
                .collect::<Vec<_>>()
                .join(" ");
            let exp_out = run_host(exp_script, opts.effective_build_timeout_secs()).await?;
            stages.push(ShipStageResult {
                stage: "export_archive".into(),
                ok: exp_out.ok,
                executed: true,
                command: Some(exp_vec.join(" ")),
                detail: if exp_out.ok {
                    format!("exported archive ({}ms)", exp_out.elapsed_ms)
                } else {
                    summarize_xcodebuild_errors(&exp_out.stdout, &exp_out.stderr)
                },
            });
            if exp_out.ok {
                if let Some(ref ssh) = opts.ssh_target {
                    std::fs::create_dir_all(&local_exp_dir)?;
                    let pull_exp = vec![
                        "rsync".into(),
                        "-az".into(),
                        "--delete".into(),
                        "--".into(),
                        format!("{ssh}:{remote_export}/"),
                        format!("{}/", local_exp_dir.display()),
                    ];
                    let pe_out = run_command_vec(&pull_exp, None, None, 180).await?;
                    if !pe_out.ok {
                        return Err(IosmuxError::CommandFailed {
                            cmd: "rsync pull exported archive".into(),
                            stderr: pe_out.stderr.trim().to_string(),
                        });
                    }
                }
                final_export_path = Some(local_exp_dir.display().to_string());
            }
        }

        // 5. Pull `.xcarchive` back to local destination when archiving over SSH.
        if let Some(ref ssh) = opts.ssh_target {
            if let Some(parent) = opts.archive_path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            let pull_arch = vec![
                "rsync".into(),
                "-az".into(),
                "--delete".into(),
                "--".into(),
                format!("{ssh}:{remote_archive}/"),
                format!("{}/", opts.archive_path.display()),
            ];
            let pull_out = run_command_vec(&pull_arch, None, None, 240).await?;
            stages.push(ShipStageResult {
                stage: "pull_archive".into(),
                ok: pull_out.ok,
                executed: true,
                command: Some(pull_arch.join(" ")),
                detail: if pull_out.ok {
                    format!(
                        "pulled `{ssh}:{remote_archive}` -> `{}`",
                        opts.archive_path.display()
                    )
                } else {
                    format!("rsync pull failed: {}", pull_out.stderr.trim())
                },
            });
        }

        let ok = stages.iter().all(|s| s.ok);
        Ok(ArchiveReport {
            ok,
            dry_run: false,
            scheme: Some(scheme),
            archive_path: opts.archive_path.display().to_string(),
            export_path: final_export_path,
            host_lock,
            stages,
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    };

    let archive_res: Result<ArchiveReport> = tokio::select! {
        biased;
        _ = permit.wait_remote_lock_lost() => {
            Err(IosmuxError::PhaseViolation {
                host: opts.host_name.clone(),
                detail: "remote Phase A build lock was lost during archive execution".into(),
            })
        }
        res = archive_fut => {
            if permit.is_remote_lock_lost() {
                Err(IosmuxError::PhaseViolation {
                    host: opts.host_name.clone(),
                    detail: "remote Phase A build lock was lost during archive execution".into(),
                })
            } else {
                res
            }
        }
    };

    let _ = permit.release().await;
    archive_res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_testflight_altool_command_cleanly() {
        let cmd = build_testflight_upload_command(
            Path::new("/tmp/MyApp.ipa"),
            Some("KEY123"),
            Some("ISSUER-UUID"),
        );
        assert_eq!(cmd[0], "xcrun");
        assert_eq!(cmd[1], "altool");
        assert!(cmd.contains(&"--upload-app".to_string()));
        assert!(cmd.contains(&"KEY123".to_string()));
        assert!(cmd.contains(&"ISSUER-UUID".to_string()));
    }

    #[test]
    fn builds_archive_and_export_commands_cleanly() {
        let cmd = build_archive_command(
            "-workspace",
            "/tmp/Demo/Demo.xcworkspace",
            "Demo",
            "Release",
            "iphoneos",
            "/tmp/Demo.xcarchive",
            Some("generic/platform=iOS"),
            Some("/tmp/dd"),
            4,
            &["DEVELOPMENT_TEAM=ABC123".into()],
        );
        assert_eq!(cmd[0], "xcodebuild");
        assert!(cmd.contains(&"-workspace".to_string()));
        assert!(cmd.contains(&"-archivePath".to_string()));
        assert!(cmd.contains(&"/tmp/Demo.xcarchive".to_string()));
        assert!(cmd.contains(&"DEVELOPMENT_TEAM=ABC123".to_string()));
        assert_eq!(cmd.last().map(String::as_str), Some("archive"));

        let exp = build_export_archive_command(
            "/tmp/Demo.xcarchive",
            "/tmp/export",
            "/tmp/ExportOptions.plist",
        );
        assert_eq!(exp[0], "xcodebuild");
        assert_eq!(exp[1], "-exportArchive");
        assert!(exp.contains(&"-exportOptionsPlist".to_string()));
    }

    #[tokio::test]
    async fn dry_run_ship_pipeline_inspects_and_plans_without_mutating() {
        let dir = std::env::temp_dir().join(format!("iosmux-ship-test-{}.app", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("Info.plist"),
            "<plist><dict><key>CFBundleIdentifier</key><string>com.demo.ship</string></dict></plist>",
        )
        .unwrap();

        let opts = ShipOptions {
            input: dir.clone(),
            output_ipa: Some(dir.with_extension("ipa")),
            destination: ShipDestination::TestFlight {
                ssh_host: Some("macbox".into()),
                api_key_id: Some("ABC123".into()),
                api_issuer: Some("UUID-1".into()),
            },
            execute: false,
            ..Default::default()
        };
        let rep = run_ship_pipeline(&opts).await.unwrap();
        assert!(rep.ok);
        assert!(rep.dry_run);
        let lock = rep.host_lock.expect("TestFlight dry-run plans upload lock");
        assert_eq!(lock.host, "macbox");
        assert_eq!(lock.phase, "upload");
        assert!(!lock.acquired);
        assert!(
            rep.stages
                .iter()
                .any(|s| s.stage == "inspect" && s.executed)
        );
        assert!(
            rep.stages
                .iter()
                .any(|s| s.stage == "pack_ipa" && !s.executed)
        );
        assert!(
            rep.stages
                .iter()
                .any(|s| s.stage == "distribute_testflight" && !s.executed)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn ship_testflight_upload_phase_contends_on_upload_lock_but_not_crawl() {
        let app_dir =
            std::env::temp_dir().join(format!("iosmux-ship-lock-{}.app", std::process::id()));
        let lock_dir =
            std::env::temp_dir().join(format!("iosmux-ship-lockdir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&app_dir);
        let _ = std::fs::remove_dir_all(&lock_dir);
        std::fs::create_dir_all(&app_dir).unwrap();
        std::fs::write(
            app_dir.join("Info.plist"),
            "<plist><dict><key>CFBundleIdentifier</key><string>com.demo.ship</string></dict></plist>",
        )
        .unwrap();

        let mgr = HostPhaseManager::with_lock_dir(&lock_dir);
        mgr.register_host("macbox-tf", 2);

        // Hold UploadPermit -> TestFlight ship with execute=true MUST fail closed with PhaseViolation
        // before attempting rsync/altool!
        let held_upload = mgr
            .guard_for("macbox-tf")
            .acquire_upload_for_op("other-upload", Duration::from_secs(1))
            .await
            .unwrap();

        let opts = ShipOptions {
            input: app_dir.clone(),
            output_ipa: Some(app_dir.with_extension("ipa")),
            destination: ShipDestination::TestFlight {
                ssh_host: Some("nonexistent-tf-host".into()),
                api_key_id: Some("KEY".into()),
                api_issuer: Some("ISSUER".into()),
            },
            execute: true,
            lock_phase: ShipLockPhase::Upload,
            host_name: Some("macbox-tf".into()),
            phase_manager: Some(mgr.clone()),
            lock_timeout_secs: Some(1),
            ..Default::default()
        };
        let err = run_ship_pipeline(&opts).await.unwrap_err();
        match err {
            IosmuxError::PhaseViolation { host, detail } => {
                assert_eq!(host, "macbox-tf");
                assert!(detail.contains("other-upload"));
            }
            other => panic!("expected PhaseViolation on upload lock, got {other:?}"),
        }

        drop(held_upload);
        let _ = std::fs::remove_dir_all(&app_dir);
        let _ = std::fs::remove_dir_all(&lock_dir);
    }

    #[tokio::test]
    async fn ship_usb_destination_enforces_device_auto_lease_before_install() {
        let app_dir =
            std::env::temp_dir().join(format!("iosmux-ship-usb-{}.app", std::process::id()));
        let lease_dir =
            std::env::temp_dir().join(format!("iosmux-ship-leasedir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&app_dir);
        let _ = std::fs::remove_dir_all(&lease_dir);
        std::fs::create_dir_all(&app_dir).unwrap();
        std::fs::write(
            app_dir.join("Info.plist"),
            "<plist><dict><key>CFBundleIdentifier</key><string>com.demo.usb</string></dict></plist>",
        )
        .unwrap();

        let lease_mgr = LeaseManager::at_dir(&lease_dir);
        lease_mgr
            .acquire("usb-iphone-1", "other-agent", 300, Some("qa".into()))
            .unwrap();

        let opts = ShipOptions {
            input: app_dir.clone(),
            output_ipa: Some(app_dir.with_extension("ipa")),
            destination: ShipDestination::Usb { udid: None },
            execute: true,
            device_id: Some("usb-iphone-1".into()),
            lease_owner: Some("ship-agent".into()),
            ..Default::default()
        };
        // Blocked by other-agent's active lease BEFORE attempting any USB install command!
        let err = run_ship_pipeline_with_lease_manager(&opts, &lease_mgr)
            .await
            .unwrap_err();
        match err {
            IosmuxError::PhaseViolation { host, detail } => {
                assert_eq!(host, "usb-iphone-1");
                assert!(detail.contains("other-agent"));
            }
            other => panic!("expected PhaseViolation on leased USB device, got {other:?}"),
        }

        // When a caller provides `lease_fencing_token` (MCP session path) and that lease was
        // released by forced teardown before Stage 4, USB distribution MUST fail closed with
        // PhaseViolation and MUST NOT reacquire an orphan 300s lease.
        lease_mgr
            .release("usb-iphone-1", Some("other-agent"), false)
            .unwrap();
        let stale = lease_mgr
            .acquire("usb-iphone-1", "ship-agent", 60, None)
            .unwrap();
        lease_mgr
            .release("usb-iphone-1", Some("ship-agent"), false)
            .unwrap();
        let fenced_opts = ShipOptions {
            input: app_dir.clone(),
            output_ipa: Some(app_dir.with_extension("ipa")),
            destination: ShipDestination::Usb { udid: None },
            execute: true,
            device_id: Some("usb-iphone-1".into()),
            lease_owner: Some("ship-agent".into()),
            enforce_device_lease: true,
            lease_fencing_token: Some(stale.fencing_token),
            ..Default::default()
        };
        assert!(matches!(
            run_ship_pipeline_with_lease_manager(&fenced_opts, &lease_mgr).await,
            Err(IosmuxError::PhaseViolation { .. })
        ));
        assert!(
            lease_mgr.list().unwrap().is_empty(),
            "fenced USB ship after teardown must not reacquire an orphan lease"
        );

        // Conversely, an active short-TTL fenced lease MUST be extended to >= 300s by Stage 4
        // `renew_fenced` to cover the USB install window without shortening or reacquiring.
        let short_active = lease_mgr
            .acquire("usb-iphone-1", "ship-agent", 5, None)
            .unwrap();
        let active_opts = ShipOptions {
            input: app_dir.clone(),
            output_ipa: Some(app_dir.with_extension("ipa")),
            destination: ShipDestination::Usb {
                udid: Some("00000000-0000000000000000".into()),
            },
            execute: true,
            device_id: Some("usb-iphone-1".into()),
            lease_owner: Some("ship-agent".into()),
            enforce_device_lease: true,
            lease_fencing_token: Some(short_active.fencing_token),
            ..Default::default()
        };
        let extended = enforce_usb_ship_device_lease(&active_opts, &lease_mgr)
            .unwrap()
            .expect("Stage 4 must return extended device lease");
        assert_eq!(extended.fencing_token, short_active.fencing_token);
        let remaining_secs = chrono::DateTime::parse_from_rfc3339(&extended.expires_at)
            .unwrap()
            .signed_duration_since(chrono::Utc::now())
            .num_seconds();
        assert!(
            remaining_secs >= 250,
            "expected Stage 4 renew_fenced to extend short TTL to ~300s, got {remaining_secs}s"
        );

        let _ = std::fs::remove_dir_all(&app_dir);
        let _ = std::fs::remove_dir_all(&lease_dir);
    }

    #[tokio::test]
    async fn archive_pipeline_dry_run_and_phase_a_lock_enforcement() {
        let proj_dir =
            std::env::temp_dir().join(format!("iosmux-archive-proj-{}", std::process::id()));
        let lock_dir =
            std::env::temp_dir().join(format!("iosmux-archive-lockdir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&proj_dir);
        let _ = std::fs::remove_dir_all(&lock_dir);
        std::fs::create_dir_all(proj_dir.join("Demo.xcodeproj")).unwrap();

        // 1. Dry-run produces clean plan without mutating or acquiring lock.
        let dry_opts = ArchiveOptions {
            project_path: proj_dir.clone(),
            scheme: Some("Demo".into()),
            archive_path: proj_dir.join("Demo.xcarchive"),
            host_name: "macbox-arch".into(),
            ssh_target: Some("macbox".into()),
            execute: false,
            ..Default::default()
        };
        let dry = run_archive_pipeline(&dry_opts).await.unwrap();
        assert!(dry.ok);
        assert!(dry.dry_run);
        assert_eq!(
            dry.host_lock.as_ref().map(|l| l.phase.as_str()),
            Some("build")
        );
        assert_eq!(dry.host_lock.as_ref().map(|l| l.acquired), Some(false));
        assert!(
            dry.stages[0]
                .command
                .as_deref()
                .unwrap()
                .contains("archive")
        );

        // 2. Execute while Phase B crawl is held -> MUST fail closed with PhaseViolation BEFORE SSH/rsync!
        let mgr = HostPhaseManager::with_lock_dir(&lock_dir);
        mgr.register_host("macbox-arch", 2);
        let crawl = mgr
            .guard_for("macbox-arch")
            .acquire_crawl_for_op("running-sim-qa", Duration::from_secs(1))
            .await
            .unwrap();

        let exec_opts = ArchiveOptions {
            project_path: proj_dir.clone(),
            scheme: Some("Demo".into()),
            archive_path: proj_dir.join("Demo.xcarchive"),
            host_name: "macbox-arch".into(),
            ssh_target: Some("nonexistent-invalid-host".into()),
            phase_manager: Some(mgr.clone()),
            lock_timeout_secs: Some(1),
            execute: true,
            ..Default::default()
        };
        let err = run_archive_pipeline(&exec_opts).await.unwrap_err();
        match err {
            IosmuxError::PhaseViolation { host, detail } => {
                assert_eq!(host, "macbox-arch");
                assert!(detail.contains("running-sim-qa"));
            }
            other => panic!("expected PhaseViolation before ssh/xcodebuild, got {other:?}"),
        }

        drop(crawl);
        let _ = std::fs::remove_dir_all(&proj_dir);
        let _ = std::fs::remove_dir_all(&lock_dir);
    }

    #[test]
    fn sanitize_remote_filename_blocks_spaces_metacharacters_and_traversal() {
        assert_eq!(
            sanitize_remote_filename("MyApp.ipa", "App.ipa"),
            "MyApp.ipa"
        );
        assert_eq!(
            sanitize_remote_filename("My App (1); rm -rf /.ipa", "App.ipa"),
            "ipa"
        );
        let injected =
            sanitize_remote_filename("My App $(whoami);id`ls`.xcarchive", "App.xcarchive");
        assert!(!injected.contains(' '));
        assert!(!injected.contains('$'));
        assert!(!injected.contains(';'));
        assert!(!injected.contains('`'));
        assert!(!injected.contains('/'));
        assert!(injected.ends_with(".xcarchive"));

        assert_eq!(
            sanitize_remote_filename("../../..evil.ipa", "App.ipa"),
            "evil.ipa"
        );
        assert_eq!(sanitize_remote_filename("...", "App.ipa"), "App.ipa");
    }

    #[tokio::test]
    async fn archive_and_ship_release_remote_locks_synchronously_on_error_paths() {
        use crate::remote_lock::{
            InMemoryRemoteLockTransport, RemoteHostLock, RemoteLockTransport,
        };
        use std::sync::Arc;

        let proj_dir =
            std::env::temp_dir().join(format!("iosmux-arch-rel-proj-{}", std::process::id()));
        let app_dir =
            std::env::temp_dir().join(format!("iosmux-ship-rel-app-{}.app", std::process::id()));
        let lock_dir =
            std::env::temp_dir().join(format!("iosmux-arch-rel-lock-{}", std::process::id()));
        let lease_dir =
            std::env::temp_dir().join(format!("iosmux-ship-rel-lease-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&proj_dir);
        let _ = std::fs::remove_dir_all(&app_dir);
        let _ = std::fs::remove_file(app_dir.with_extension("ipa"));
        let _ = std::fs::remove_dir_all(&lock_dir);
        let _ = std::fs::remove_dir_all(&lease_dir);
        std::fs::create_dir_all(proj_dir.join("Demo.xcodeproj")).unwrap();
        std::fs::create_dir_all(&app_dir).unwrap();
        std::fs::write(
            app_dir.join("Info.plist"),
            "<plist><dict><key>CFBundleIdentifier</key><string>com.demo.rel</string></dict></plist>",
        )
        .unwrap();

        let transport = Arc::new(InMemoryRemoteLockTransport::new());
        let mgr = HostPhaseManager::with_lock_dir(&lock_dir);
        mgr.configure_host_with_remote_lock(
            "macbox-rel",
            2,
            Duration::from_secs(2),
            Some(RemoteHostLock::with_transport(
                "macbox-rel",
                transport.clone(),
            )),
        );

        // 1. Archive failing early at xcodebuild -list releases remote lock synchronously.
        let arch_opts = ArchiveOptions {
            project_path: proj_dir.clone(),
            scheme: None,
            archive_path: proj_dir.join("Demo.xcarchive"),
            host_name: "macbox-rel".into(),
            ssh_target: None,
            phase_manager: Some(mgr.clone()),
            enforce_two_phase: false,
            lock_timeout_secs: Some(2),
            execute: true,
            ..Default::default()
        };
        let _ = run_archive_pipeline(&arch_opts).await;
        assert!(
            transport.inspect("macbox-rel").await.unwrap().is_empty(),
            "archive pipeline must release remote lock synchronously on error"
        );

        // 2. Ship holding global Build lock failing early at USB lease conflict releases remote lock synchronously.
        let lease_mgr = LeaseManager::at_dir(&lease_dir);
        lease_mgr
            .acquire("usb-locked", "other-owner", 300, None)
            .unwrap();
        let ship_opts = ShipOptions {
            input: app_dir.clone(),
            output_ipa: Some(app_dir.with_extension("ipa")),
            destination: ShipDestination::Usb { udid: None },
            execute: true,
            lock_phase: ShipLockPhase::Build,
            host_name: Some("macbox-rel".into()),
            phase_manager: Some(mgr.clone()),
            lock_timeout_secs: Some(2),
            device_id: Some("usb-locked".into()),
            lease_owner: Some("ship-owner".into()),
            ..Default::default()
        };
        assert!(
            run_ship_pipeline_with_lease_manager(&ship_opts, &lease_mgr)
                .await
                .is_err()
        );
        assert!(
            transport.inspect("macbox-rel").await.unwrap().is_empty(),
            "ship pipeline must release global remote lock synchronously on ? error"
        );

        let _ = std::fs::remove_dir_all(&proj_dir);
        let _ = std::fs::remove_dir_all(&app_dir);
        let _ = std::fs::remove_file(app_dir.with_extension("ipa"));
        let _ = std::fs::remove_dir_all(&lock_dir);
        let _ = std::fs::remove_dir_all(&lease_dir);
    }

    #[test]
    fn usb_install_command_follows_xtool_rxc_go_ios_agent_iphone_chain() {
        let ipa = Path::new("/tmp/Demo.ipa");
        let udid = Some("00008140-TEST");

        // 1. xtool wins when present
        let (tool, cmd) =
            build_usb_install_command_with_lookup(ipa, udid, |b| Some(format!("/usr/bin/{b}")))
                .unwrap();
        assert_eq!(tool, "xtool");
        assert_eq!(
            cmd,
            vec![
                "xtool",
                "install",
                "/tmp/Demo.ipa",
                "--udid",
                "00008140-TEST"
            ]
        );

        // 2. rxc devicectl next when xtool absent
        let (tool, cmd) = build_usb_install_command_with_lookup(ipa, udid, |b| {
            (b != "xtool").then(|| format!("/usr/bin/{b}"))
        })
        .unwrap();
        assert_eq!(tool, "rxc");
        assert_eq!(
            cmd,
            vec![
                "rxc",
                "devicectl",
                "device",
                "install",
                "app",
                "--device",
                "00008140-TEST",
                "/tmp/Demo.ipa",
            ]
        );

        // 3. go-ios (`ios`) next when xtool & rxc absent
        let (tool, cmd) = build_usb_install_command_with_lookup(ipa, udid, |b| {
            matches!(b, "ios" | "agent-iphone").then(|| format!("/usr/bin/{b}"))
        })
        .unwrap();
        assert_eq!(tool, "go-ios");
        assert_eq!(
            cmd,
            vec![
                "ios",
                "install",
                "--path=/tmp/Demo.ipa",
                "--udid=00008140-TEST"
            ]
        );

        // 4. agent-iphone fallback
        let (tool, cmd) = build_usb_install_command_with_lookup(ipa, udid, |b| {
            (b == "agent-iphone").then(|| format!("/usr/bin/{b}"))
        })
        .unwrap();
        assert_eq!(tool, "agent-iphone");
        assert_eq!(
            cmd,
            vec![
                "agent-iphone",
                "--udid",
                "00008140-TEST",
                "install",
                "/tmp/Demo.ipa"
            ]
        );

        // 5. None when none installed
        assert!(build_usb_install_command_with_lookup(ipa, udid, |_| None).is_none());
    }
}
