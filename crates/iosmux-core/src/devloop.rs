//! One-shot organic iOS/watchOS/visionOS/tvOS development loop orchestrator (`iosmux dev`).
//!
//! Unifies the full inner dev loop behind a single entry point:
//! 1. Target classification (SwiftPM/`xtool` project dir, `.xcodeproj`/`.xcworkspace`, `.app`, `.ipa`, or `bundle_id`)
//! 2. Optional build / preview compile:
//!    - `peek build` (fast Linux SwiftUI `#Preview` dylib compile)
//!    - `xtool dev build` (Linux SwiftPM iOS app build)
//!    - **Transparent Remote Mac Incremental `xcodebuild` Bridge**: incremental `rsync` ->
//!      cross-process 2-Phase Lock (`HostPhaseManager` + `simctl shutdown all`) ->
//!      auto-scheme `xcodebuild -jobs N` -> compact compiler error extraction ->
//!      pull built `.app` back to local cache `~/.cache/iosmux/builds/<slug>/`
//! 3. Optimal device routing (form-factor & live health aware)
//! 4. Cross-driver lease acquisition (`LeaseManager`)
//! 5. Driver `prepare` -> `install` -> `open` -> `wait_still` -> `snapshot_ax`
//! 6. Optional managed preview/stream service startup (`serve-sim`, `tapflow`, `peek`, `x86sim-hub`)

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::artifact::{ArtifactPipelineReport, inspect_artifact_for_lanes};
use crate::config::{
    DEFAULT_BUILD_TIMEOUT_SECS, DEFAULT_LOCK_TIMEOUT_SECS, DeviceConfig, HostConfig, HostTransport,
    IosmuxConfig,
};
use crate::ecosystem::{ExternalToolOutput, build_peek_command, run_command_vec, run_xtool};
use crate::error::{IosmuxError, Result};
use crate::lease::DeviceLease;
use crate::phase_lock::HostPhaseManager;
use crate::preflight::{ParonReadiness, detect_paron_local_readiness};
use crate::remote_lock::{local_hostname, sanitize_lock_segment};
use crate::sessions::ManagedService;
use crate::types::{AppArtifact, DeviceKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DevLoopMode {
    /// Build (if source dir) / inspect (if `.app`/`.ipa`) -> install -> open -> observe.
    #[default]
    Run,
    /// Cross-compile SwiftUI `#Preview` on Linux via `peek build` (fast 1-3s cycle) and optionally launch `peek dev`.
    Preview,
    /// Inspect & dry-run route without mutating device state.
    Plan,
}

impl DevLoopMode {
    pub fn parse_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "run" | "build_and_run" | "deploy" => Some(Self::Run),
            "preview" | "peek" => Some(Self::Preview),
            "plan" | "dry_run" | "dry-run" => Some(Self::Plan),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DevTargetKind {
    SwiftPackageDir,
    XtoolProjectDir,
    XcodeProject,
    AppBundle,
    IpaArchive,
    BundleId,
}

/// Build backend selector for `.xcodeproj` / `.xcworkspace` targets in `iosmux dev`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BuildBackend {
    /// Prefer local Linux `paron` when ready and device-compatible, falling back to `xcodebuild` (e.g. `macbox`).
    #[default]
    Auto,
    /// Require local `paron xcodebuild` (never fall back to remote `xcodebuild`).
    Paron,
    /// Bypass `paron` and use `xcodebuild` (remote macOS bridge or local macOS).
    Xcodebuild,
}

impl BuildBackend {
    pub fn parse_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "paron" => Some(Self::Paron),
            "xcodebuild" | "xcode" | "macbox" => Some(Self::Xcodebuild),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Paron => "paron",
            Self::Xcodebuild => "xcodebuild",
        }
    }
}

/// Configuration for local Linux-native `.xcodeproj`/`.xcworkspace` builds via `paron xcodebuild`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParonBuildOptions {
    /// `paron` executable name or absolute path (default `"paron"`).
    pub paron_bin: String,
    /// Optional Xcode scheme name (auto-discovered via `paron xcodebuild -list` when omitted).
    pub scheme: Option<String>,
    /// Build configuration (`Debug` or `Release`, default `Debug`).
    pub configuration: String,
    /// Apple SDK (`iphonesimulator` or `iphoneos`, default `iphonesimulator`).
    pub sdk: String,
    /// Optional explicit `-destination` string.
    pub destination: Option<String>,
    /// Optional explicit `--sdk-root` override.
    pub sdk_root: Option<String>,
    /// Extra raw arguments forwarded to `paron xcodebuild`.
    pub extra_args: Vec<String>,
    /// Build command timeout in seconds (default `DEFAULT_BUILD_TIMEOUT_SECS`).
    pub build_timeout_secs: u64,
    /// Optional session differentiator for diagnostics.
    #[serde(default)]
    pub session_id: Option<String>,
}

impl Default for ParonBuildOptions {
    fn default() -> Self {
        Self {
            paron_bin: "paron".to_string(),
            scheme: None,
            configuration: "Debug".to_string(),
            sdk: "iphonesimulator".to_string(),
            destination: None,
            sdk_root: None,
            extra_args: Vec::new(),
            build_timeout_secs: DEFAULT_BUILD_TIMEOUT_SECS,
            session_id: None,
        }
    }
}

impl ParonBuildOptions {
    pub fn from_dev_args(
        scheme: Option<String>,
        configuration: Option<String>,
        sdk: Option<String>,
        destination: Option<String>,
        session_id: Option<String>,
    ) -> Self {
        Self {
            scheme,
            configuration: configuration.unwrap_or_else(|| "Debug".to_string()),
            sdk: sdk.unwrap_or_else(|| "iphonesimulator".to_string()),
            destination,
            session_id,
            ..Self::default()
        }
    }
}

/// Concrete backend execution plan produced by [`decide_xcode_build_backend`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectedXcodeBackend {
    ParonOnly,
    ParonWithXcodebuildFallback,
    XcodebuildOnly,
}

/// Pure backend selection decision + human-readable explanation for `.xcodeproj` builds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XcodeBuildDecision {
    pub backend: SelectedXcodeBackend,
    pub reason: String,
}

/// Rich outcome of [`run_dev_build_stage_with_backend`].
#[derive(Debug, Clone)]
pub struct DevBuildOutcome {
    pub build_stage: Option<DevBuildStage>,
    pub artifact_report: Option<ArtifactPipelineReport>,
    pub artifact: Option<AppArtifact>,
    pub used_paron: bool,
    pub notes: Vec<String>,
}

/// True if `sdk` is an iOS SDK supported by `paron xcodebuild`.
pub fn is_paron_supported_sdk(sdk: &str) -> bool {
    matches!(
        sdk.trim().to_ascii_lowercase().as_str(),
        "iphonesimulator" | "iphoneos"
    )
}

fn destination_targets_non_ios(dest: &str) -> bool {
    let low = dest.to_ascii_lowercase();
    [
        "watchos",
        "watch simulator",
        "visionos",
        "xros",
        "tvos",
        "apple tv",
        "macos",
        "catalyst",
    ]
    .iter()
    .any(|needle| low.contains(needle))
}

fn device_matches_form_factors(kind: DeviceKind, form_factors: &[String]) -> bool {
    if form_factors.is_empty() {
        return true;
    }
    form_factors
        .iter()
        .any(|ff| match ff.trim().to_ascii_lowercase().as_str() {
            "ipad" | "ipados" => kind.is_ipad(),
            "watch" | "watchos" => kind.is_watch(),
            "vision" | "visionos" | "xros" => kind.is_vision(),
            "tv" | "tvos" => kind.is_tv(),
            "duo" | "foldable" => kind.is_duo(),
            "iphone" | "ios" => matches!(
                kind,
                DeviceKind::IphoneSim
                    | DeviceKind::X86Sim
                    | DeviceKind::Vphone
                    | DeviceKind::PhysicalIphone
            ),
            _ => false,
        })
}

fn device_accepts_paron_simulator_app(dev: &DeviceConfig) -> bool {
    dev.driver == "x86sim" && matches!(dev.kind, DeviceKind::X86Sim | DeviceKind::X86SimDuo)
}

/// Enabled device IDs compatible with an ARM64 `.app` built locally by `paron`.
///
/// Prevents `TaskRouter` from picking an Intel `macbox` `IphoneSim` (score 100) over Linux
/// `x86sim` (score 95) when routing an ARM64 `iphonesimulator` `.app` produced by `paron`.
pub fn preferred_driver_override_for_paron_artifact(
    cfg: &IosmuxConfig,
    sdk: &str,
    form_factors: &[String],
) -> Vec<String> {
    if !sdk.trim().eq_ignore_ascii_case("iphonesimulator") {
        return Vec::new();
    }
    cfg.devices
        .iter()
        .filter(|d| {
            d.enabled
                && device_accepts_paron_simulator_app(d)
                && device_matches_form_factors(d.kind, form_factors)
        })
        .map(|d| d.id.clone())
        .collect()
}

/// Pure selector choosing between Linux-native `paron`, `paron` with remote `xcodebuild`
/// fallback, and direct `xcodebuild` for `.xcodeproj`/`.xcworkspace` targets.
#[allow(clippy::too_many_arguments)]
pub fn decide_xcode_build_backend(
    requested: BuildBackend,
    host_os: &str,
    paron_readiness: &ParonReadiness,
    cfg: &IosmuxConfig,
    explicit_build_host: Option<&str>,
    ephemeral_host: Option<&str>,
    explicit_device: Option<&str>,
    form_factors: &[String],
    sdk: &str,
    destination: Option<&str>,
    has_remote_build: bool,
) -> XcodeBuildDecision {
    match requested {
        BuildBackend::Xcodebuild => XcodeBuildDecision {
            backend: SelectedXcodeBackend::XcodebuildOnly,
            reason: "explicit `--build-backend xcodebuild` requested".into(),
        },
        BuildBackend::Paron => XcodeBuildDecision {
            backend: SelectedXcodeBackend::ParonOnly,
            reason: "explicit `--build-backend paron` requested".into(),
        },
        BuildBackend::Auto => {
            if !host_os.eq_ignore_ascii_case("linux") {
                return XcodeBuildDecision {
                    backend: SelectedXcodeBackend::XcodebuildOnly,
                    reason: format!("host OS `{host_os}` uses native xcodebuild"),
                };
            }
            if let Some(host) = explicit_build_host {
                return XcodeBuildDecision {
                    backend: SelectedXcodeBackend::XcodebuildOnly,
                    reason: format!("explicit `--build-host {host}` selects xcodebuild bridge"),
                };
            }
            if let Some(eph) = ephemeral_host {
                return XcodeBuildDecision {
                    backend: SelectedXcodeBackend::XcodebuildOnly,
                    reason: format!("`--ephemeral-host {eph}` targets a macOS CoreSimulator clone"),
                };
            }
            if !sdk.trim().eq_ignore_ascii_case("iphonesimulator") {
                return XcodeBuildDecision {
                    backend: SelectedXcodeBackend::XcodebuildOnly,
                    reason: format!(
                        "auto Paron fast path targets `iphonesimulator` x86sim lanes (SDK `{sdk}` uses xcodebuild; pass `--build-backend paron` to force Paron)"
                    ),
                };
            }
            if let Some(dest) = destination
                && destination_targets_non_ios(dest)
            {
                return XcodeBuildDecision {
                    backend: SelectedXcodeBackend::XcodebuildOnly,
                    reason: format!("`-destination {dest}` targets a non-iOS platform"),
                };
            }
            if let Some(dev_id) = explicit_device {
                let compat = cfg
                    .devices
                    .iter()
                    .find(|d| d.id == dev_id)
                    .is_some_and(|d| d.enabled && device_accepts_paron_simulator_app(d));
                if !compat {
                    return XcodeBuildDecision {
                        backend: SelectedXcodeBackend::XcodebuildOnly,
                        reason: format!(
                            "explicit device `{dev_id}` is not an ARM64 Linux `x86sim` iOS lane (avoiding ARM64 `.app` mismatch on Intel Simulator)"
                        ),
                    };
                }
            } else {
                let matching_arm64 =
                    preferred_driver_override_for_paron_artifact(cfg, sdk, form_factors);
                if matching_arm64.is_empty() && (!cfg.devices.is_empty() || has_remote_build) {
                    return XcodeBuildDecision {
                        backend: SelectedXcodeBackend::XcodebuildOnly,
                        reason: "no enabled ARM64 `x86sim` iOS lane matches requested form factors; keeping xcodebuild".into(),
                    };
                }
            }
            if !paron_readiness.ready_for_sdk(sdk) {
                let detail = if paron_readiness.binary_path.is_none() {
                    "`paron` not found in PATH"
                } else if !paron_readiness.has_swift_build {
                    "`paron` bundled `swift-build/swbuild` not found"
                } else {
                    "prepared `iPhoneSimulator.sdk` not found for `paron`"
                };
                return XcodeBuildDecision {
                    backend: SelectedXcodeBackend::XcodebuildOnly,
                    reason: format!("{detail}; using xcodebuild"),
                };
            }
            if has_remote_build {
                XcodeBuildDecision {
                    backend: SelectedXcodeBackend::ParonWithXcodebuildFallback,
                    reason: "Linux-first `paron` fast path ready (auto-fallback to remote xcodebuild on failure)".into(),
                }
            } else {
                XcodeBuildDecision {
                    backend: SelectedXcodeBackend::ParonOnly,
                    reason: "Linux-first `paron` fast path ready (no remote build host configured)"
                        .into(),
                }
            }
        }
    }
}

/// Convenience wrapper around [`decide_xcode_build_backend`] probing the local host OS and `paron`.
#[allow(clippy::too_many_arguments)]
pub fn decide_xcode_build_backend_local(
    requested: BuildBackend,
    cfg: &IosmuxConfig,
    explicit_build_host: Option<&str>,
    ephemeral_host: Option<&str>,
    explicit_device: Option<&str>,
    form_factors: &[String],
    sdk: &str,
    destination: Option<&str>,
    has_remote_build: bool,
) -> XcodeBuildDecision {
    let readiness = if matches!(requested, BuildBackend::Auto) && cfg!(target_os = "linux") {
        detect_paron_local_readiness(None)
    } else {
        ParonReadiness::default()
    };
    decide_xcode_build_backend(
        requested,
        std::env::consts::OS,
        &readiness,
        cfg,
        explicit_build_host,
        ephemeral_host,
        explicit_device,
        form_factors,
        sdk,
        destination,
        has_remote_build,
    )
}

/// Configuration for the transparent local/remote macOS incremental `xcodebuild` bridge.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteBuildOptions {
    /// Logical host name from `[hosts.*]` (used for cross-process 2-Phase Lock).
    pub host_name: String,
    /// SSH destination (e.g. `macbox`). `None` runs `xcodebuild` on the local macOS machine.
    pub ssh_target: Option<String>,
    /// Optional Xcode scheme name (auto-discovered via `xcodebuild -list -json` when omitted).
    pub scheme: Option<String>,
    /// Build configuration (`Debug` or `Release`, default `Debug`).
    pub configuration: String,
    /// Apple SDK (`iphonesimulator`, `iphoneos`, `watchsimulator`, `xrsimulator`, `appletvsimulator`).
    pub sdk: String,
    /// Parallel build jobs (`-jobs N`, respects host RAM budget).
    pub build_jobs: u32,
    /// Enforce 2-Phase Isolation (`xcrun simctl shutdown all` inside exclusive flock before building).
    pub enforce_two_phase: bool,
    /// Optional explicit `-destination` string (e.g. `generic/platform=iOS Simulator`).
    pub destination: Option<String>,
    /// Extra raw `xcodebuild` arguments.
    pub extra_args: Vec<String>,
    /// Optional session/agent differentiator isolating remote staging & DerivedData directories.
    #[serde(default)]
    pub session_id: Option<String>,
    /// Optional full [`HostConfig`] propagating remote lock and timeout settings to [`HostPhaseManager`].
    #[serde(default)]
    pub host_config: Option<HostConfig>,
    /// Optional override for `xcodebuild` timeout in seconds (defaults to host config or 600s).
    #[serde(default)]
    pub build_timeout_secs: Option<u64>,
    /// Optional override for Phase A lock acquisition deadline in seconds (defaults to host config or 300s).
    #[serde(default)]
    pub lock_timeout_secs: Option<u64>,
}

impl Default for RemoteBuildOptions {
    fn default() -> Self {
        Self {
            host_name: "local".to_string(),
            ssh_target: None,
            scheme: None,
            configuration: "Debug".to_string(),
            sdk: "iphonesimulator".to_string(),
            build_jobs: 2,
            enforce_two_phase: true,
            destination: None,
            extra_args: Vec::new(),
            session_id: None,
            host_config: None,
            build_timeout_secs: None,
            lock_timeout_secs: None,
        }
    }
}

impl RemoteBuildOptions {
    pub fn from_host_config(host_name: impl Into<String>, host: &HostConfig) -> Self {
        let ssh_target = match host.transport {
            HostTransport::Ssh => host.ssh_target.clone(),
            HostTransport::Local => None,
        };
        Self {
            host_name: host_name.into(),
            ssh_target,
            scheme: None,
            configuration: "Debug".to_string(),
            sdk: "iphonesimulator".to_string(),
            build_jobs: host.build_jobs.max(1),
            enforce_two_phase: host.enforce_two_phase,
            destination: None,
            extra_args: Vec::new(),
            session_id: None,
            host_config: Some(host.clone()),
            build_timeout_secs: host.build_timeout_secs,
            lock_timeout_secs: host.lock_timeout_secs,
        }
    }

    pub fn effective_lock_timeout(&self) -> Duration {
        let secs = self
            .lock_timeout_secs
            .or_else(|| self.host_config.as_ref().and_then(|h| h.lock_timeout_secs))
            .unwrap_or(DEFAULT_LOCK_TIMEOUT_SECS)
            .max(1);
        Duration::from_secs(secs)
    }

    pub fn effective_build_timeout_secs(&self) -> u64 {
        self.build_timeout_secs
            .or_else(|| self.host_config.as_ref().and_then(|h| h.build_timeout_secs))
            .unwrap_or(DEFAULT_BUILD_TIMEOUT_SECS)
            .max(1)
    }

    /// Derive a [`HostConfig`] suitable for registering this build host with [`HostPhaseManager`].
    pub fn effective_host_config(&self) -> HostConfig {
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

/// Resolve the default macOS build host from `IosmuxConfig`.
/// If `explicit_host` is provided, look it up directly; otherwise pick the first SSH host
/// (preferring one named `macbox` if present) or a local macOS host.
pub fn resolve_remote_build_options(
    cfg: &IosmuxConfig,
    explicit_host: Option<&str>,
    scheme: Option<String>,
    configuration: Option<String>,
    sdk: Option<String>,
    destination: Option<String>,
) -> Result<Option<RemoteBuildOptions>> {
    let picked: Option<(String, &HostConfig)> = if let Some(name) = explicit_host {
        let h = cfg.hosts.get(name).ok_or_else(|| {
            IosmuxError::Config(format!("build host `{name}` not found in [hosts.*]"))
        })?;
        Some((name.to_string(), h))
    } else if let Some(h) = cfg.hosts.get("macbox") {
        Some(("macbox".to_string(), h))
    } else {
        let mut names: Vec<&String> = cfg.hosts.keys().collect();
        names.sort();
        names
            .into_iter()
            .find_map(|n| {
                cfg.hosts
                    .get(n)
                    .filter(|h| h.transport == HostTransport::Ssh && h.ssh_target.is_some())
                    .map(|h| (n.clone(), h))
            })
            .or_else(|| {
                if cfg!(target_os = "macos") {
                    cfg.hosts.iter().next().map(|(n, h)| (n.clone(), h))
                } else {
                    None
                }
            })
    };

    let Some((host_name, host_cfg)) = picked else {
        return Ok(None);
    };
    let mut opts = RemoteBuildOptions::from_host_config(host_name, host_cfg);
    if scheme.is_some() {
        opts.scheme = scheme;
    }
    if let Some(c) = configuration {
        opts.configuration = c;
    }
    if let Some(s) = sdk {
        opts.sdk = s;
    }
    if destination.is_some() {
        opts.destination = destination;
    }
    Ok(Some(opts))
}

/// Classify a user-supplied target string into a concrete `DevTargetKind`.
pub fn classify_dev_target(target: &str) -> DevTargetKind {
    let trimmed = target.trim();
    let p = Path::new(trimmed);
    if trimmed.ends_with(".ipa") {
        return DevTargetKind::IpaArchive;
    }
    if trimmed.ends_with(".app") {
        return DevTargetKind::AppBundle;
    }
    if trimmed.ends_with(".xcodeproj") || trimmed.ends_with(".xcworkspace") {
        return DevTargetKind::XcodeProject;
    }
    if trimmed.ends_with(".swift") {
        return DevTargetKind::SwiftPackageDir;
    }
    if p.is_dir() {
        if p.join("xtool.yml").is_file() {
            return DevTargetKind::XtoolProjectDir;
        }
        let mut has_xcode = false;
        let mut has_swift_file = false;
        if let Ok(entries) = std::fs::read_dir(p) {
            for e in entries.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if name.ends_with(".xcodeproj") || name.ends_with(".xcworkspace") {
                    has_xcode = true;
                }
                if name.ends_with(".swift") {
                    has_swift_file = true;
                }
            }
        }
        if has_xcode {
            return DevTargetKind::XcodeProject;
        }
        if p.join("Package.swift").is_file() || has_swift_file {
            return DevTargetKind::SwiftPackageDir;
        }
    }
    DevTargetKind::BundleId
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevBuildStage {
    pub tool: String,
    pub ok: bool,
    pub elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub produced_artifact: Option<String>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevLoopReport {
    pub ok: bool,
    pub mode: DevLoopMode,
    pub target: String,
    pub target_kind: DevTargetKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lane: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease: Option<DeviceLease>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_stage: Option<DevBuildStage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifact_report: Option<ArtifactPipelineReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ax_compact: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview_service: Option<ManagedService>,
    pub elapsed_ms: u64,
    pub notes: Vec<String>,
}

/// Run the build / inspection stage with optional Linux-first `paron` selection and
/// automatic fallback to remote macOS `xcodebuild` when configured.
pub async fn run_dev_build_stage_with_backend(
    target: &str,
    kind: &DevTargetKind,
    mode: DevLoopMode,
    decision: Option<&XcodeBuildDecision>,
    paron_build: Option<&ParonBuildOptions>,
    remote_build: Option<&RemoteBuildOptions>,
    phase_mgr: Option<&HostPhaseManager>,
) -> Result<DevBuildOutcome> {
    if *kind != DevTargetKind::XcodeProject {
        let (build_stage, artifact_report, artifact) =
            run_dev_build_stage_with_options(target, kind, mode, remote_build, phase_mgr).await?;
        return Ok(DevBuildOutcome {
            build_stage,
            artifact_report,
            artifact,
            used_paron: false,
            notes: Vec::new(),
        });
    }

    let sel = decision
        .map(|d| d.backend)
        .unwrap_or(SelectedXcodeBackend::XcodebuildOnly);
    let mut notes = Vec::new();
    let default_paron = ParonBuildOptions::default();
    let po = paron_build.unwrap_or(&default_paron);

    if mode == DevLoopMode::Plan {
        match sel {
            SelectedXcodeBackend::ParonOnly | SelectedXcodeBackend::ParonWithXcodebuildFallback => {
                if !is_paron_supported_sdk(&po.sdk) {
                    return Err(IosmuxError::Config(format!(
                        "paron only supports `iphonesimulator` and `iphoneos` SDKs (got `{}`)",
                        po.sdk
                    )));
                }
                if let Some(d) = decision {
                    notes.push(d.reason.clone());
                }
                let (tool, fallback_suffix) = match (sel, remote_build) {
                    (SelectedXcodeBackend::ParonWithXcodebuildFallback, Some(ro)) => (
                        format!("paron xcodebuild (auto-fallback: {})", ro.host_name),
                        format!("; auto-fallback to `{}` on failure", ro.host_name),
                    ),
                    _ => ("paron xcodebuild".to_string(), String::new()),
                };
                return Ok(DevBuildOutcome {
                    build_stage: Some(DevBuildStage {
                        tool,
                        ok: true,
                        elapsed_ms: 0,
                        produced_artifact: None,
                        summary: format!(
                            "plan-only: local Linux paron xcodebuild `{target}` -sdk {} -configuration {}{fallback_suffix}",
                            po.sdk, po.configuration
                        ),
                    }),
                    artifact_report: None,
                    artifact: None,
                    used_paron: true,
                    notes,
                });
            }
            SelectedXcodeBackend::XcodebuildOnly => {
                let (build_stage, artifact_report, artifact) =
                    run_dev_build_stage_with_options(target, kind, mode, remote_build, phase_mgr)
                        .await?;
                if let Some(d) = decision {
                    notes.push(d.reason.clone());
                }
                return Ok(DevBuildOutcome {
                    build_stage,
                    artifact_report,
                    artifact,
                    used_paron: false,
                    notes,
                });
            }
        }
    }

    match sel {
        SelectedXcodeBackend::XcodebuildOnly => {
            let (build_stage, artifact_report, artifact) =
                run_dev_build_stage_with_options(target, kind, mode, remote_build, phase_mgr)
                    .await?;
            if let Some(d) = decision {
                notes.push(d.reason.clone());
            }
            Ok(DevBuildOutcome {
                build_stage,
                artifact_report,
                artifact,
                used_paron: false,
                notes,
            })
        }
        SelectedXcodeBackend::ParonOnly => {
            let (build_stage, artifact_report, artifact) =
                run_paron_xcodebuild_bridge(target, po).await?;
            Ok(DevBuildOutcome {
                build_stage,
                artifact_report,
                artifact,
                used_paron: true,
                notes,
            })
        }
        SelectedXcodeBackend::ParonWithXcodebuildFallback => {
            match run_paron_xcodebuild_bridge(target, po).await {
                Ok((Some(stage), rep, Some(art))) if stage.ok => Ok(DevBuildOutcome {
                    build_stage: Some(stage),
                    artifact_report: rep,
                    artifact: Some(art),
                    used_paron: true,
                    notes,
                }),
                Ok((stage_opt, _, _)) => {
                    let raw_reason = stage_opt
                        .as_ref()
                        .and_then(|s| s.summary.lines().next())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("no artifact produced");
                    let reason: String = raw_reason.chars().take(180).collect();
                    if let Some(ro) = remote_build {
                        notes.push(format!(
                            "paron local build failed ({reason}); falling back to xcodebuild on `{}`",
                            ro.host_name
                        ));
                        let (build_stage, artifact_report, artifact) =
                            run_remote_xcodebuild_bridge(target, ro, phase_mgr).await?;
                        Ok(DevBuildOutcome {
                            build_stage,
                            artifact_report,
                            artifact,
                            used_paron: false,
                            notes,
                        })
                    } else {
                        Ok(DevBuildOutcome {
                            build_stage: stage_opt,
                            artifact_report: None,
                            artifact: None,
                            used_paron: true,
                            notes,
                        })
                    }
                }
                Err(err) => {
                    if let Some(ro) = remote_build {
                        notes.push(format!(
                            "paron local build errored ({err}); falling back to xcodebuild on `{}`",
                            ro.host_name
                        ));
                        let (build_stage, artifact_report, artifact) =
                            run_remote_xcodebuild_bridge(target, ro, phase_mgr).await?;
                        Ok(DevBuildOutcome {
                            build_stage,
                            artifact_report,
                            artifact,
                            used_paron: false,
                            notes,
                        })
                    } else {
                        Err(err)
                    }
                }
            }
        }
    }
}

/// Backward-compatible wrapper around [`run_dev_build_stage_with_options`] without a remote Mac bridge.
pub async fn run_dev_build_stage(
    target: &str,
    kind: &DevTargetKind,
    mode: DevLoopMode,
) -> Result<(
    Option<DevBuildStage>,
    Option<ArtifactPipelineReport>,
    Option<AppArtifact>,
)> {
    run_dev_build_stage_with_options(target, kind, mode, None, None).await
}

/// Run the appropriate build / inspection stage for a `DevTargetKind` and return
/// the optional `AppArtifact` ready for `IosDriver::install`.
pub async fn run_dev_build_stage_with_options(
    target: &str,
    kind: &DevTargetKind,
    mode: DevLoopMode,
    remote_build: Option<&RemoteBuildOptions>,
    phase_mgr: Option<&HostPhaseManager>,
) -> Result<(
    Option<DevBuildStage>,
    Option<ArtifactPipelineReport>,
    Option<AppArtifact>,
)> {
    match kind {
        DevTargetKind::BundleId => Ok((
            None,
            None,
            Some(AppArtifact::BundleId {
                id: target.to_string(),
            }),
        )),
        DevTargetKind::AppBundle => {
            let path = PathBuf::from(target);
            let rep = inspect_artifact_for_lanes(&path).ok();
            Ok((None, rep, Some(AppArtifact::AppBundle { path })))
        }
        DevTargetKind::IpaArchive => {
            let path = PathBuf::from(target);
            let rep = inspect_artifact_for_lanes(&path).ok();
            Ok((None, rep, Some(AppArtifact::IpaFile { path })))
        }
        DevTargetKind::SwiftPackageDir | DevTargetKind::XtoolProjectDir => {
            if mode == DevLoopMode::Plan {
                return Ok((
                    Some(DevBuildStage {
                        tool: if *kind == DevTargetKind::XtoolProjectDir {
                            "xtool".into()
                        } else {
                            "peek".into()
                        },
                        ok: true,
                        elapsed_ms: 0,
                        produced_artifact: None,
                        summary: format!("plan-only: would build `{target}`"),
                    }),
                    None,
                    None,
                ));
            }
            if mode == DevLoopMode::Preview || *kind == DevTargetKind::SwiftPackageDir {
                let cmd = build_peek_command("build", Some(target), &[]);
                let out: ExternalToolOutput = run_command_vec(&cmd, None, None, 240).await?;
                let produced = out
                    .stdout
                    .lines()
                    .find_map(|l| l.split_once(": ").map(|(_, rhs)| rhs.trim().to_string()))
                    .filter(|s| {
                        s.ends_with(".dylib") || s.ends_with(".app") || s.ends_with(".ipa")
                    });
                let summary = if out.ok {
                    out.stdout.trim().to_string()
                } else {
                    format!(
                        "peek build failed (exit {}): {}",
                        out.exit_code,
                        out.stderr.trim()
                    )
                };
                return Ok((
                    Some(DevBuildStage {
                        tool: "peek build".into(),
                        ok: out.ok,
                        elapsed_ms: out.elapsed_ms,
                        produced_artifact: produced,
                        summary,
                    }),
                    None,
                    None,
                ));
            }
            // `xtool.yml` full iOS build via `xtool dev build`
            let args = vec!["dev".to_string(), "build".to_string()];
            let out = run_xtool(None, &args, Some(Path::new(target)), Some(300)).await?;
            let found_app = find_built_app_or_ipa(Path::new(target));
            let art = found_app.as_ref().map(|p| {
                if p.extension().and_then(|e| e.to_str()) == Some("ipa") {
                    AppArtifact::IpaFile { path: p.clone() }
                } else {
                    AppArtifact::AppBundle { path: p.clone() }
                }
            });
            let rep = found_app
                .as_ref()
                .and_then(|p| inspect_artifact_for_lanes(p).ok());
            Ok((
                Some(DevBuildStage {
                    tool: "xtool dev build".into(),
                    ok: out.ok,
                    elapsed_ms: out.elapsed_ms,
                    produced_artifact: found_app.map(|p| p.display().to_string()),
                    summary: if out.ok {
                        out.stdout
                            .lines()
                            .last()
                            .unwrap_or("xtool build ok")
                            .to_string()
                    } else {
                        format!(
                            "xtool build failed (exit {}): {}",
                            out.exit_code,
                            out.stderr.trim()
                        )
                    },
                }),
                rep,
                art,
            ))
        }
        DevTargetKind::XcodeProject => {
            let Some(opts) = remote_build else {
                return Err(IosmuxError::Config(format!(
                    "Xcode project `{target}` requires a macOS build host (configure `[hosts.macbox]` or pass `--build-host <host>`)"
                )));
            };
            if mode == DevLoopMode::Plan {
                let target_desc = opts.ssh_target.as_deref().unwrap_or("local-macos");
                return Ok((
                    Some(DevBuildStage {
                        tool: format!("xcodebuild-bridge ({})", opts.host_name),
                        ok: true,
                        elapsed_ms: 0,
                        produced_artifact: None,
                        summary: format!(
                            "plan-only: incremental rsync `{target}` -> {target_desc}, acquire 2-phase lock, xcodebuild -sdk {} -configuration {} -jobs {}, pull .app",
                            opts.sdk, opts.configuration, opts.build_jobs
                        ),
                    }),
                    None,
                    None,
                ));
            }
            run_remote_xcodebuild_bridge(target, opts, phase_mgr).await
        }
    }
}

/// Resolve `(project_root_dir, workspace_or_project_rel_name, is_workspace)` from a target path.
pub fn resolve_xcode_project_layout(target: &str) -> Result<(PathBuf, String, bool)> {
    let p = PathBuf::from(target.trim());
    if !p.exists() {
        return Err(IosmuxError::Config(format!(
            "Xcode project path `{target}` does not exist"
        )));
    }
    let abs = std::fs::canonicalize(&p).unwrap_or(p);
    let name = abs
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_string();

    if name.ends_with(".xcworkspace") {
        let root = abs.parent().unwrap_or(&abs).to_path_buf();
        return Ok((root, name, true));
    }
    if name.ends_with(".xcodeproj") {
        let root = abs.parent().unwrap_or(&abs).to_path_buf();
        return Ok((root, name, false));
    }

    if abs.is_dir() {
        let mut workspace: Option<String> = None;
        let mut project: Option<String> = None;
        if let Ok(entries) = std::fs::read_dir(&abs) {
            for entry in entries.flatten() {
                let n = entry.file_name().to_string_lossy().to_string();
                if n.ends_with(".xcworkspace") {
                    workspace = Some(n);
                } else if n.ends_with(".xcodeproj") {
                    project = Some(n);
                }
            }
        }
        if let Some(ws) = workspace {
            return Ok((abs, ws, true));
        }
        if let Some(pr) = project {
            return Ok((abs, pr, false));
        }
    }

    Err(IosmuxError::Config(format!(
        "no `.xcworkspace` or `.xcodeproj` found at `{target}`"
    )))
}

/// Compute a deterministic filesystem-safe slug for staging and DerivedData caches.
pub fn project_build_slug(project_root: &Path) -> String {
    let base = project_root
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("app");
    let clean: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in project_root.to_string_lossy().as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!(
        "{}-{:08x}",
        clean.trim_matches('-'),
        (hash & 0xffff_ffff) as u32
    )
}

/// Compute a filesystem-safe build staging slug isolated by optional client host and session ID.
///
/// Preserves the exact [`project_build_slug`] default when both `client_host` and `session_id`
/// are `None` (or empty), while isolating staging directories when multiple hosts or sessions
/// target the same remote macOS build machine.
pub fn remote_build_slug(
    project_root: &Path,
    client_host: Option<&str>,
    session_id: Option<&str>,
) -> String {
    let base = project_build_slug(project_root);
    let host_part = client_host
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(sanitize_lock_segment);
    let session_part = session_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(sanitize_lock_segment);

    match (host_part, session_part) {
        (None, None) => base,
        (Some(h), None) => format!("{base}-{h}"),
        (None, Some(s)) => format!("{base}-{s}"),
        (Some(h), Some(s)) => format!("{base}-{h}-{s}"),
    }
}

/// Resolve `(slug, remote_src_dir, remote_derived_data_dir)` for a build target.
///
/// `remote_dd` is keyed strictly by [`project_build_slug`] (serialized safely under the
/// Phase A build lock) so incremental Xcode builds stay warm instead of fragmenting cold
/// DerivedData directories per random session ID. `remote_src` is bounded per workstation
/// (never per random `session_id`) and synced safely inside the Phase A lock.
pub fn resolve_remote_staging_paths(
    project_root: &Path,
    opts: &RemoteBuildOptions,
) -> (String, String, String) {
    let base_slug = project_build_slug(project_root);
    let client_host_owned = if opts.ssh_target.is_some() {
        Some(local_hostname())
    } else {
        None
    };
    let src_slug = remote_build_slug(project_root, client_host_owned.as_deref(), None);
    let remote_src = format!("/tmp/iosmux-build/{src_slug}");
    let remote_dd = format!("/tmp/iosmux-dd/{base_slug}");
    (base_slug, remote_src, remote_dd)
}

fn is_safe_unquoted_remote_rsync_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('-')
        && !path.contains("..")
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_'))
}

/// Build the incremental `rsync` command vector to push local source to a remote macOS host.
/// Omits `-s` (`--secluded-args`) for stock macOS `/usr/bin/rsync` (2.6.9 / openrsync) compatibility;
/// callers pass a sanitized `remote_dir` (`[A-Za-z0-9._-/]`).
pub fn build_rsync_push_command(
    local_root: &Path,
    ssh_target: &str,
    remote_dir: &str,
) -> Vec<String> {
    let mut src = local_root.display().to_string();
    if !src.ends_with('/') {
        src.push('/');
    }
    let mut dst = format!("{ssh_target}:{remote_dir}");
    if !dst.ends_with('/') {
        dst.push('/');
    }
    vec![
        "rsync".into(),
        "-az".into(),
        "--delete".into(),
        "--exclude".into(),
        ".git".into(),
        "--exclude".into(),
        ".build".into(),
        "--exclude".into(),
        "DerivedData".into(),
        "--exclude".into(),
        "node_modules".into(),
        "--exclude".into(),
        "Pods/.git".into(),
        src,
        dst,
    ]
}

fn build_rsync_pull_command(ssh_target: &str, remote_dir: &str, local_dir: &Path) -> Vec<String> {
    let remote = remote_dir.trim_end_matches('/');
    let local = local_dir.display().to_string();
    let local_trimmed = local.trim_end_matches('/');
    vec![
        "rsync".into(),
        "-az".into(),
        "--delete".into(),
        format!("{ssh_target}:{remote}/"),
        format!("{local_trimmed}/"),
    ]
}

/// Parse the first usable scheme name from `xcodebuild -list -json` stdout.
pub fn extract_default_scheme_from_list_json(raw: &str) -> Option<String> {
    // Tolerate leading Xcode warnings before the JSON object.
    let start = raw.find('{')?;
    let val: Value = serde_json::from_str(&raw[start..]).ok()?;
    for key in ["workspace", "project"] {
        if let Some(schemes) = val
            .get(key)
            .and_then(|o| o.get("schemes"))
            .and_then(Value::as_array)
        {
            // Prefer non-test scheme first
            if let Some(s) = schemes
                .iter()
                .filter_map(Value::as_str)
                .find(|s| !s.ends_with("Tests") && !s.ends_with("UITests"))
            {
                return Some(s.to_string());
            }
            if let Some(s) = schemes.iter().filter_map(Value::as_str).next() {
                return Some(s.to_string());
            }
        }
    }
    None
}

/// Parse the first usable scheme (or fallback target) from plain-text `paron xcodebuild -list` output.
///
/// `paron xcodebuild` does not accept `-json` (exit 64); it emits classic Xcode plain-text sections
/// (`Targets:`, `Build Configurations:`, `Schemes:`). Non-`Tests`/`UITests` schemes are preferred,
/// falling back to `Targets:` when a project defines no shared `.xcscheme` entries.
pub fn extract_default_scheme_from_list_text(raw: &str) -> Option<String> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        None,
        Targets,
        Schemes,
        Other,
    }

    let mut section = Section::None;
    let mut schemes = Vec::new();
    let mut targets = Vec::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            section = Section::None;
            continue;
        }
        if trimmed.eq_ignore_ascii_case("Schemes:") {
            section = Section::Schemes;
            continue;
        }
        if trimmed.eq_ignore_ascii_case("Targets:") {
            section = Section::Targets;
            continue;
        }
        if trimmed.eq_ignore_ascii_case("Build Configurations:")
            || trimmed.ends_with(':')
            || !line.starts_with(char::is_whitespace)
        {
            section = Section::Other;
            continue;
        }
        match section {
            Section::Schemes => schemes.push(trimmed.to_string()),
            Section::Targets => targets.push(trimmed.to_string()),
            Section::None | Section::Other => {}
        }
    }

    for list in [&schemes, &targets] {
        if let Some(s) = list
            .iter()
            .find(|s| !s.ends_with("Tests") && !s.ends_with("UITests"))
        {
            return Some(s.clone());
        }
        if let Some(s) = list.first() {
            return Some(s.clone());
        }
    }
    None
}

/// Local DerivedData cache path for `paron xcodebuild` (shared per project/configuration/SDK
/// so incremental builds stay warm and Paron's own build lock coordinates concurrent runs).
pub fn default_local_paron_derived_data_dir(
    base_slug: &str,
    configuration: &str,
    sdk: &str,
) -> PathBuf {
    let base = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
        .unwrap_or_else(std::env::temp_dir);
    let cache_slug = local_build_cache_slug(base_slug, None, configuration, sdk);
    base.join("iosmux").join("paron-dd").join(cache_slug)
}

/// Construct the argv vector for `paron xcodebuild ... build`.
///
/// Defensively strips `-jobs <N>` and `-json` because `paron xcodebuild` rejects those Apple
/// `xcodebuild` flags with exit code 64.
pub fn build_paron_xcodebuild_command(
    paron_bin: &str,
    proj_rel: &str,
    is_workspace: bool,
    scheme: &str,
    opts: &ParonBuildOptions,
    derived_data_dir: &Path,
) -> Vec<String> {
    let proj_flag = if is_workspace {
        "-workspace"
    } else {
        "-project"
    };
    let mut cmd = vec![
        paron_bin.to_string(),
        "xcodebuild".to_string(),
        proj_flag.to_string(),
        proj_rel.to_string(),
        "-scheme".to_string(),
        scheme.to_string(),
        "-configuration".to_string(),
        opts.configuration.clone(),
        "-sdk".to_string(),
        opts.sdk.clone(),
        "-derivedDataPath".to_string(),
        derived_data_dir.display().to_string(),
    ];
    if let Some(ref dest) = opts.destination {
        cmd.push("-destination".to_string());
        cmd.push(dest.clone());
    }
    if let Some(ref sdk_root) = opts.sdk_root {
        cmd.push("--sdk-root".to_string());
        cmd.push(sdk_root.clone());
    }
    let mut skip_next = false;
    for extra in &opts.extra_args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if extra == "-jobs" {
            skip_next = true;
            continue;
        }
        if extra == "-json" || extra.starts_with("-jobs=") {
            continue;
        }
        cmd.push(extra.clone());
    }
    cmd.push("build".to_string());
    cmd
}

fn find_paron_built_app(products_dir: &Path, scheme: &str) -> Option<PathBuf> {
    let entries = std::fs::read_dir(products_dir).ok()?;
    let mut apps: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_dir()
                && p.file_name().and_then(|s| s.to_str()).is_some_and(|name| {
                    name.ends_with(".app")
                        && !name.ends_with("-Runner.app")
                        && !name.ends_with("Tests.app")
                })
        })
        .collect();
    apps.sort();
    let preferred = format!("{scheme}.app");
    if let Some(exact) = apps.iter().find(|p| {
        p.file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case(&preferred))
    }) {
        return Some(exact.clone());
    }
    apps.into_iter().next()
}

/// Execute a local Linux-native `.xcodeproj` / `.xcworkspace` build via `paron xcodebuild`.
pub async fn run_paron_xcodebuild_bridge(
    target: &str,
    opts: &ParonBuildOptions,
) -> Result<(
    Option<DevBuildStage>,
    Option<ArtifactPipelineReport>,
    Option<AppArtifact>,
)> {
    if !is_paron_supported_sdk(&opts.sdk) {
        return Err(IosmuxError::Config(format!(
            "paron only supports `iphonesimulator` and `iphoneos` SDKs (got `{}`)",
            opts.sdk
        )));
    }
    let started = Instant::now();
    let (local_root, proj_rel, is_workspace) = resolve_xcode_project_layout(target)?;
    let readiness = detect_paron_local_readiness(Some(&opts.paron_bin));
    let Some(paron_bin) = readiness.binary_path.as_deref() else {
        return Err(IosmuxError::Config(format!(
            "paron binary `{}` not found in PATH (install from https://github.com/matinzd/paron/releases)",
            opts.paron_bin
        )));
    };
    if !readiness.has_swift_build {
        return Err(IosmuxError::Config(
            "paron bundled `swift-build/swbuild` not found; run `paron doctor`".into(),
        ));
    }
    if opts.sdk_root.is_none() && !readiness.ready_for_sdk(&opts.sdk) {
        return Err(IosmuxError::Config(format!(
            "paron prepared SDK for `{}` not found; run `paron sdk prepare --sdk <path> --out ~/.local/share/paron/sdks/<Name>.sdk`",
            opts.sdk
        )));
    }

    let proj_flag = if is_workspace {
        "-workspace"
    } else {
        "-project"
    };

    // 1. Auto-discover scheme via plain-text `paron xcodebuild -list` when omitted.
    let scheme = if let Some(ref s) = opts.scheme {
        s.clone()
    } else {
        let list_cmd = vec![
            paron_bin.to_string(),
            "xcodebuild".to_string(),
            proj_flag.to_string(),
            proj_rel.clone(),
            "-list".to_string(),
        ];
        let list_out = run_command_vec(&list_cmd, Some(&local_root), None, 60).await?;
        if !list_out.ok {
            return Ok((
                Some(DevBuildStage {
                    tool: "paron xcodebuild".into(),
                    ok: false,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    produced_artifact: None,
                    summary: format!(
                        "paron xcodebuild -list failed: {}",
                        summarize_xcodebuild_errors(&list_out.stdout, &list_out.stderr)
                    ),
                }),
                None,
                None,
            ));
        }
        match extract_default_scheme_from_list_text(&list_out.stdout) {
            Some(found) => found,
            None => {
                return Ok((
                    Some(DevBuildStage {
                        tool: "paron xcodebuild".into(),
                        ok: false,
                        elapsed_ms: started.elapsed().as_millis() as u64,
                        produced_artifact: None,
                        summary: "paron xcodebuild -list found no schemes or targets; pass --scheme <NAME>".into(),
                    }),
                    None,
                    None,
                ));
            }
        }
    };

    // 2. Build locally into a deterministic DerivedData cache directory.
    let base_slug = project_build_slug(&local_root);
    let derived_data =
        default_local_paron_derived_data_dir(&base_slug, &opts.configuration, &opts.sdk);
    std::fs::create_dir_all(&derived_data)?;

    let build_cmd = build_paron_xcodebuild_command(
        paron_bin,
        &proj_rel,
        is_workspace,
        &scheme,
        opts,
        &derived_data,
    );
    let xb_out = run_command_vec(
        &build_cmd,
        Some(&local_root),
        None,
        opts.build_timeout_secs.max(1),
    )
    .await?;
    if !xb_out.ok {
        let summary = summarize_xcodebuild_errors(&xb_out.stdout, &xb_out.stderr);
        return Ok((
            Some(DevBuildStage {
                tool: format!("paron xcodebuild ({scheme})"),
                ok: false,
                elapsed_ms: started.elapsed().as_millis() as u64,
                produced_artifact: None,
                summary,
            }),
            None,
            None,
        ));
    }

    // 3. Locate built `.app` bundle and inspect Mach-O slices.
    let products_dir = derived_data
        .join("Build/Products")
        .join(format!("{}-{}", opts.configuration, opts.sdk));
    let Some(local_app) = find_paron_built_app(&products_dir, &scheme) else {
        return Ok((
            Some(DevBuildStage {
                tool: format!("paron xcodebuild ({scheme})"),
                ok: false,
                elapsed_ms: started.elapsed().as_millis() as u64,
                produced_artifact: None,
                summary: format!(
                    "paron xcodebuild succeeded but no `.app` found in `{}`",
                    products_dir.display()
                ),
            }),
            None,
            None,
        ));
    };

    let rep = inspect_artifact_for_lanes(&local_app).ok();
    let elapsed_ms = started.elapsed().as_millis() as u64;
    Ok((
        Some(DevBuildStage {
            tool: format!("paron xcodebuild ({scheme})"),
            ok: true,
            elapsed_ms,
            produced_artifact: Some(local_app.display().to_string()),
            summary: format!(
                "built `{scheme}` ({}/{}) locally via paron -> {}",
                opts.configuration,
                opts.sdk,
                local_app.display()
            ),
        }),
        rep,
        Some(AppArtifact::AppBundle { path: local_app }),
    ))
}

/// Extract concise Swift/Clang/Xcode compiler errors from verbose `xcodebuild` output.
pub fn summarize_xcodebuild_errors(stdout: &str, stderr: &str) -> String {
    let mut lines: Vec<String> = Vec::new();
    for src in [stderr, stdout] {
        for raw in src.lines() {
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            if line.contains(": error:")
                || line.starts_with("error:")
                || line.starts_with("xcodebuild: error:")
                || line.contains("BUILD FAILED")
                || line.starts_with("ld: ")
                || line.contains(" ld: ")
            {
                if !lines.iter().any(|existing| existing == line) {
                    lines.push(line.to_string());
                }
                if lines.len() >= 12 {
                    break;
                }
            }
        }
        if lines.len() >= 12 {
            break;
        }
    }
    if lines.is_empty() {
        let tail: Vec<&str> = stderr
            .lines()
            .chain(stdout.lines())
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .rev()
            .take(8)
            .collect();
        tail.into_iter().rev().collect::<Vec<_>>().join(" | ")
    } else {
        lines.join("\n")
    }
}

/// Rewrite remote staging paths (e.g. `/tmp/iosmux-build/<slug>/Foo.swift` as well as
/// macOS canonicalized `/private/tmp/iosmux-build/<slug>/Foo.swift`) back to local paths
/// so compiler errors point directly to the developer's local files.
pub fn rewrite_remote_build_paths(text: &str, remote_root: &str, local_root: &Path) -> String {
    if remote_root.is_empty() {
        return text.to_string();
    }
    let local_str = local_root.display().to_string();
    let mut out = if remote_root.starts_with('/') && !remote_root.starts_with("/private/") {
        let private_root = format!("/private{remote_root}");
        text.replace(&private_root, &local_str)
    } else {
        text.to_string()
    };
    out = out.replace(remote_root, &local_str);
    out
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Compute a deterministic, filesystem-safe local build cache key incorporating the project
/// `base_slug`, build `configuration`, target `sdk`, and an optional hashed `session_id`.
///
/// Isolates locally pulled `.app` bundles so parallel sessions or distinct `(configuration, sdk)`
/// builds never overwrite each other via `rsync --delete` while remote `DerivedData` stays shared.
pub fn local_build_cache_slug(
    base_slug: &str,
    session_id: Option<&str>,
    configuration: &str,
    sdk: &str,
) -> String {
    let safe_base_owned: String = base_slug
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let safe_base = safe_base_owned.trim_matches('_');
    let safe_base = if safe_base.is_empty() {
        "app"
    } else {
        safe_base
    };
    let safe_cfg = sanitize_lock_segment(configuration.trim());
    let safe_sdk = sanitize_lock_segment(sdk.trim());
    match session_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(sid) => {
            let digest = crate::trajectory::sha256_hex(sid.as_bytes());
            format!("{safe_base}-{safe_cfg}-{safe_sdk}-s-{}", &digest[..12])
        }
        None => format!("{safe_base}-{safe_cfg}-{safe_sdk}"),
    }
}

fn default_local_build_cache_dir(
    base_slug: &str,
    session_id: Option<&str>,
    configuration: &str,
    sdk: &str,
) -> PathBuf {
    let base = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
        .unwrap_or_else(std::env::temp_dir);
    let cache_slug = local_build_cache_slug(base_slug, session_id, configuration, sdk);
    base.join("iosmux").join("builds").join(cache_slug)
}

/// Run the full transparent incremental `xcodebuild` bridge:
/// 1. Acquire Phase A exclusive host lock (local + cross-process + optional remote SSH lock)
/// 2. Incremental `rsync` source -> isolated remote macOS staging dir (INSIDE the Phase A lock!)
/// 3. Enforce 2-Phase Isolation (`xcrun simctl shutdown all`) when configured
/// 4. Auto-discover scheme via `xcodebuild -list -json` (if omitted)
/// 5. Execute `xcodebuild -jobs N -sdk <sdk> -configuration <cfg> -derivedDataPath <dd> build`
/// 6. Pull built `.app` back to Linux local cache `~/.cache/iosmux/builds/<cache_slug>/<App>.app`
/// 7. Release Phase A lock cleanly, inspect Mach-O slices, and return `AppArtifact::AppBundle`
pub async fn run_remote_xcodebuild_bridge(
    target: &str,
    opts: &RemoteBuildOptions,
    phase_mgr: Option<&HostPhaseManager>,
) -> Result<(
    Option<DevBuildStage>,
    Option<ArtifactPipelineReport>,
    Option<AppArtifact>,
)> {
    let started = Instant::now();
    let (local_root, proj_rel, is_workspace) = resolve_xcode_project_layout(target)?;
    let (slug, remote_src, remote_dd) = resolve_remote_staging_paths(&local_root, opts);

    // Helper to execute a shell command on the build host (SSH or local).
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

    // 1. Configure HostPhaseManager with host_config / remote_lock settings and acquire Phase A
    //    BEFORE touching the remote staging dir (fixes mid-build `rsync --delete` clobber race!).
    let owned_mgr;
    let host_cfg = opts.effective_host_config();
    let mgr = match phase_mgr {
        Some(m) => {
            m.ensure_host_configured(&opts.host_name, &host_cfg);
            m
        }
        None => {
            owned_mgr = HostPhaseManager::new();
            owned_mgr.configure_host(&opts.host_name, &host_cfg);
            &owned_mgr
        }
    };
    let guard = mgr.guard_for(&opts.host_name);
    let permit = guard
        .acquire_build_for_op("xcodebuild", opts.effective_lock_timeout())
        .await?;

    // Wrap the entire locked body so EVERY early return and `?` error path explicitly awaits
    // `permit.release().await` instead of stranding remote SSH locks until TTL expiry, and race
    // execution against remote SSH lock loss so builds abort immediately if the remote lock drops.
    let locked_fut = async {
        // 1b. Pre-build disk headroom admission gate (`min_free_disk_gb` > 0) so we fail fast
        //     before burning rsync/xcodebuild on a nearly-full macOS APFS volume.
        if host_cfg.min_free_disk_gb > 0
            && let Ok(disk_out) =
                run_host(crate::sim_guard::POSIX_DISK_PROBE_SHELL.to_string(), 15).await
            && disk_out.ok
            && let Some(snap) = crate::sim_guard::parse_df_disk_probe(&disk_out.stdout)
        {
            let gate = crate::sim_guard::evaluate_disk_gate(&snap, host_cfg.min_free_disk_gb);
            if !gate.allowed {
                return Ok((
                    Some(DevBuildStage {
                        tool: format!("xcodebuild-bridge ({})", opts.host_name),
                        ok: false,
                        elapsed_ms: started.elapsed().as_millis() as u64,
                        produced_artifact: None,
                        summary: gate.reason,
                    }),
                    None,
                    None,
                ));
            }
        }

        // 2. Incremental rsync push inside the Phase A build lock so no second agent can clobber files mid-build.
        let build_root = if let Some(ref ssh) = opts.ssh_target {
            let mk = run_host(
                format!(
                    "mkdir -p {} {}",
                    sh_quote(&remote_src),
                    sh_quote(&remote_dd)
                ),
                30,
            )
            .await?;
            if !mk.ok {
                return Ok((
                    Some(DevBuildStage {
                        tool: format!("xcodebuild-bridge ({})", opts.host_name),
                        ok: false,
                        elapsed_ms: started.elapsed().as_millis() as u64,
                        produced_artifact: None,
                        summary: format!(
                            "failed to prepare remote staging dir on `{ssh}`: {}",
                            mk.stderr.trim()
                        ),
                    }),
                    None,
                    None,
                ));
            }

            let rsync_cmd = build_rsync_push_command(&local_root, ssh, &remote_src);
            let sync_out = run_command_vec(&rsync_cmd, None, None, 180).await?;
            if !sync_out.ok {
                return Ok((
                    Some(DevBuildStage {
                        tool: format!("xcodebuild-bridge ({})", opts.host_name),
                        ok: false,
                        elapsed_ms: started.elapsed().as_millis() as u64,
                        produced_artifact: None,
                        summary: format!("rsync push failed: {}", sync_out.stderr.trim()),
                    }),
                    None,
                    None,
                ));
            }
            remote_src.clone()
        } else {
            local_root.display().to_string()
        };

        if opts.enforce_two_phase {
            let _ = run_host(
                "xcrun simctl shutdown all >/dev/null 2>&1 || true".into(),
                60,
            )
            .await;
        }

        let proj_flag = if is_workspace {
            "-workspace"
        } else {
            "-project"
        };
        let proj_path_on_host = format!("{build_root}/{proj_rel}");

        // 3. Auto-discover scheme if not explicitly specified.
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
                return Ok((
                    Some(DevBuildStage {
                        tool: format!("xcodebuild-bridge ({})", opts.host_name),
                        ok: false,
                        elapsed_ms: started.elapsed().as_millis() as u64,
                        produced_artifact: None,
                        summary: format!(
                            "xcodebuild -list failed: {}",
                            summarize_xcodebuild_errors(&list_out.stdout, &list_out.stderr)
                        ),
                    }),
                    None,
                    None,
                ));
            }
            extract_default_scheme_from_list_json(&list_out.stdout).ok_or_else(|| {
                IosmuxError::Parse {
                    context: "xcodebuild -list -json".into(),
                    detail: "no schemes found in project; pass --scheme <NAME>".into(),
                }
            })?
        };

        // 4. Execute xcodebuild with bounded `-jobs` and deterministic DerivedData path.
        let mut xb_parts: Vec<String> = vec![
            format!("cd {}", sh_quote(&build_root)),
            "&&".into(),
            "xcodebuild".into(),
            proj_flag.into(),
            sh_quote(&proj_path_on_host),
            "-scheme".into(),
            sh_quote(&scheme),
            "-configuration".into(),
            sh_quote(&opts.configuration),
            "-sdk".into(),
            sh_quote(&opts.sdk),
            "-derivedDataPath".into(),
            sh_quote(&remote_dd),
            "-jobs".into(),
            opts.build_jobs.max(1).to_string(),
        ];
        if let Some(ref dest) = opts.destination {
            xb_parts.push("-destination".into());
            xb_parts.push(sh_quote(dest));
        }
        if opts.sdk.contains("simulator") {
            xb_parts.push("CODE_SIGNING_ALLOWED=NO".into());
            xb_parts.push("CODE_SIGNING_REQUIRED=NO".into());
        }
        for extra in &opts.extra_args {
            xb_parts.push(sh_quote(extra));
        }
        xb_parts.push("build".into());

        let xb_out = run_host(xb_parts.join(" "), opts.effective_build_timeout_secs()).await?;
        if !xb_out.ok {
            let raw_summary = summarize_xcodebuild_errors(&xb_out.stdout, &xb_out.stderr);
            let summary = rewrite_remote_build_paths(&raw_summary, &build_root, &local_root);
            return Ok((
                Some(DevBuildStage {
                    tool: format!("xcodebuild ({}:{})", opts.host_name, scheme),
                    ok: false,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    produced_artifact: None,
                    summary,
                }),
                None,
                None,
            ));
        }

        // 5. Locate built `.app` bundle inside DerivedData.
        let products_dir = format!(
            "{remote_dd}/Build/Products/{}-{}",
            opts.configuration, opts.sdk
        );
        let find_cmd = format!(
            "ls -1d {}/*.app 2>/dev/null | grep -vE '(-Runner|Tests)\\.app$' | head -n 1",
            sh_quote(&products_dir)
        );
        let find_out = run_host(find_cmd, 30).await?;
        let remote_app = find_out.stdout.trim().to_string();
        if remote_app.is_empty() {
            return Ok((
                Some(DevBuildStage {
                    tool: format!("xcodebuild ({}:{})", opts.host_name, scheme),
                    ok: false,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    produced_artifact: None,
                    summary: format!(
                        "xcodebuild succeeded but no `.app` found in `{products_dir}`"
                    ),
                }),
                None,
                None,
            ));
        }

        // 6. Pull `.app` back to local Linux cache (or keep direct path if local macOS).
        let local_app = if let Some(ref ssh) = opts.ssh_target {
            let raw_app_name = Path::new(&remote_app)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("App.app");
            let app_name = crate::ship::sanitize_remote_filename(raw_app_name, "App.app");
            let cache_dir = default_local_build_cache_dir(
                &slug,
                opts.session_id.as_deref(),
                &opts.configuration,
                &opts.sdk,
            );
            std::fs::create_dir_all(&cache_dir)?;
            let dst_app = cache_dir.join(&app_name);
            // Stock macOS `/usr/bin/rsync` rejects `-s` (`--secluded-args`). If `remote_app`
            // contains spaces or shell metacharacters, stage a sanitized symlink under the
            // locked DerivedData dir so the remote rsync path stays strictly `[A-Za-z0-9._-/]`.
            let remote_pull_src = if is_safe_unquoted_remote_rsync_path(&remote_app) {
                remote_app.clone()
            } else {
                let stage_dir = format!("{remote_dd}/_iosmux_pull");
                let staged_link = format!("{stage_dir}/{app_name}");
                let stage_script = format!(
                    "mkdir -p {d} && rm -rf {l} && ln -s {src} {l}",
                    d = sh_quote(&stage_dir),
                    l = sh_quote(&staged_link),
                    src = sh_quote(&remote_app),
                );
                let stage_out = run_host(stage_script, 30).await?;
                if !stage_out.ok {
                    return Ok((
                        Some(DevBuildStage {
                            tool: format!("xcodebuild ({}:{})", opts.host_name, scheme),
                            ok: false,
                            elapsed_ms: started.elapsed().as_millis() as u64,
                            produced_artifact: None,
                            summary: format!(
                                "failed to stage `{remote_app}` for rsync pull: {}",
                                stage_out.stderr.trim()
                            ),
                        }),
                        None,
                        None,
                    ));
                }
                staged_link
            };
            let pull_cmd = build_rsync_pull_command(ssh, &remote_pull_src, &dst_app);
            let pull_out = run_command_vec(&pull_cmd, None, None, 180).await?;
            if !pull_out.ok {
                return Ok((
                    Some(DevBuildStage {
                        tool: format!("xcodebuild ({}:{})", opts.host_name, scheme),
                        ok: false,
                        elapsed_ms: started.elapsed().as_millis() as u64,
                        produced_artifact: None,
                        summary: format!(
                            "rsync pull of `{remote_app}` failed: {}",
                            pull_out.stderr.trim()
                        ),
                    }),
                    None,
                    None,
                ));
            }
            dst_app
        } else {
            PathBuf::from(&remote_app)
        };

        let rep = inspect_artifact_for_lanes(&local_app).ok();
        let elapsed_ms = started.elapsed().as_millis() as u64;
        Ok((
            Some(DevBuildStage {
                tool: format!("xcodebuild ({}:{})", opts.host_name, scheme),
                ok: true,
                elapsed_ms,
                produced_artifact: Some(local_app.display().to_string()),
                summary: format!(
                    "built `{scheme}` ({}/{}) on `{}` -> {}",
                    opts.configuration,
                    opts.sdk,
                    opts.host_name,
                    local_app.display()
                ),
            }),
            rep,
            Some(AppArtifact::AppBundle { path: local_app }),
        ))
    };

    let locked_res: Result<(
        Option<DevBuildStage>,
        Option<ArtifactPipelineReport>,
        Option<AppArtifact>,
    )> = tokio::select! {
        biased;
        _ = permit.wait_remote_lock_lost() => {
            Err(IosmuxError::PhaseViolation {
                host: opts.host_name.clone(),
                detail: "remote Phase A build lock was lost during xcodebuild execution".into(),
            })
        }
        res = locked_fut => {
            if permit.is_remote_lock_lost() {
                Err(IosmuxError::PhaseViolation {
                    host: opts.host_name.clone(),
                    detail: "remote Phase A build lock was lost during xcodebuild execution".into(),
                })
            } else {
                res
            }
        }
    };

    let _ = permit.release().await;
    locked_res
}

fn find_built_app_or_ipa(project_dir: &Path) -> Option<PathBuf> {
    for sub in ["xtool", ".build", "build"] {
        let dir = project_dir.join(sub);
        if !dir.is_dir() {
            continue;
        }
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for e in entries.flatten() {
                let p = e.path();
                let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
                if matches!(ext, "app" | "ipa") {
                    return Some(p);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_dev_targets_accurately() {
        assert_eq!(
            classify_dev_target("com.apple.Preferences"),
            DevTargetKind::BundleId
        );
        assert_eq!(
            classify_dev_target("/tmp/MyApp.app"),
            DevTargetKind::AppBundle
        );
        assert_eq!(
            classify_dev_target("/tmp/MyApp.ipa"),
            DevTargetKind::IpaArchive
        );
        assert_eq!(
            classify_dev_target("/tmp/App.xcodeproj"),
            DevTargetKind::XcodeProject
        );

        let dir = std::env::temp_dir().join(format!("iosmux-devloop-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        std::fs::write(dir.join("Package.swift"), "// swift-tools-version: 6.0\n").unwrap();
        assert_eq!(
            classify_dev_target(&dir.display().to_string()),
            DevTargetKind::SwiftPackageDir
        );
        std::fs::write(dir.join("xtool.yml"), "version: 1\n").unwrap();
        assert_eq!(
            classify_dev_target(&dir.display().to_string()),
            DevTargetKind::XtoolProjectDir
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn extracts_default_non_test_scheme_from_xcodebuild_list_json() {
        let raw = r#"2026-12-21 03:00:00 xcodebuild[123:456] warning: noisy header
{
  "project" : {
    "configurations" : ["Debug", "Release"],
    "name" : "DemoApp",
    "schemes" : ["DemoAppTests", "DemoApp", "DemoAppUITests"]
  }
}"#;
        assert_eq!(
            extract_default_scheme_from_list_json(raw).as_deref(),
            Some("DemoApp")
        );
    }

    #[test]
    fn builds_clean_incremental_rsync_push_command() {
        let cmd = build_rsync_push_command(
            Path::new("/home/dev/MyApp"),
            "macbox",
            "/tmp/iosmux-build/MyApp-1234",
        );
        assert_eq!(cmd[0], "rsync");
        // Stock macOS `/usr/bin/rsync` rejects `-s` / `--secluded-args`.
        assert!(!cmd.contains(&"-s".to_string()));
        assert!(!cmd.contains(&"--secluded-args".to_string()));
        assert!(cmd.contains(&"--delete".to_string()));
        assert!(cmd.contains(&"DerivedData".to_string()));
        assert_eq!(cmd[cmd.len() - 2], "/home/dev/MyApp/");
        assert_eq!(cmd[cmd.len() - 1], "macbox:/tmp/iosmux-build/MyApp-1234/");

        let pull = build_rsync_pull_command(
            "macbox",
            "/tmp/iosmux-dd/MyApp-1234/_iosmux_pull/My_App.app",
            Path::new("/home/dev/.cache/iosmux/builds/MyApp-1234/My_App.app"),
        );
        assert_eq!(pull[0], "rsync");
        assert!(!pull.contains(&"-s".to_string()));
        assert!(!pull.contains(&"--secluded-args".to_string()));
        assert!(is_safe_unquoted_remote_rsync_path(
            "/tmp/iosmux-dd/MyApp-1234/Build/Products/Debug-iphonesimulator/MyApp.app"
        ));
        assert!(!is_safe_unquoted_remote_rsync_path(
            "/tmp/iosmux-dd/MyApp-1234/Build/Products/Debug-iphonesimulator/My App (Beta).app"
        ));
        assert!(!is_safe_unquoted_remote_rsync_path(
            "/tmp/iosmux-dd/MyApp-1234/MyApp$(whoami).app"
        ));
    }

    #[test]
    fn summarizes_xcodebuild_compiler_errors_compactly() {
        let stdout = r#"--- xcodebuild: WARNING: Using the first of multiple matching destinations:
CompileSwift normal x86_64 ContentView.swift
/tmp/iosmux-build/myapp-123/ContentView.swift:12:15: error: cannot find 'foo' in scope
** BUILD FAILED **
"#;
        let summary = summarize_xcodebuild_errors(stdout, "");
        assert!(!summary.contains("WARNING: Using the first"));
        assert!(summary.contains("ContentView.swift:12:15: error: cannot find 'foo' in scope"));
        assert!(summary.contains("BUILD FAILED"));
        let local = rewrite_remote_build_paths(
            &summary,
            "/tmp/iosmux-build/myapp-123",
            Path::new("/home/dev/myapp"),
        );
        assert!(local.contains("/home/dev/myapp/ContentView.swift:12:15: error:"));

        // macOS canonicalized `/private/tmp/...` paths must rewrite cleanly without leaving `/private` prefix.
        let mac_private =
            "/private/tmp/iosmux-build/myapp-123/App.swift:42:9: error: type mismatch";
        let rewritten_private = rewrite_remote_build_paths(
            mac_private,
            "/tmp/iosmux-build/myapp-123",
            Path::new("/home/dev/myapp"),
        );
        assert_eq!(
            rewritten_private,
            "/home/dev/myapp/App.swift:42:9: error: type mismatch"
        );
        assert!(!rewritten_private.contains("/private/"));
    }

    #[test]
    fn isolated_remote_staging_preserves_default_and_separates_hosts_and_sessions() {
        let root = Path::new("/home/dev/MyApp");
        let base = project_build_slug(root);
        // Preserves deterministic project_build_slug when both differentiators are None.
        assert_eq!(remote_build_slug(root, None, None), base);

        let host_a = remote_build_slug(root, Some("linux-a"), None);
        let host_b = remote_build_slug(root, Some("linux-b"), None);
        assert_ne!(host_a, host_b);
        assert!(host_a.starts_with(&base));
        assert!(host_b.starts_with(&base));

        let sess_1 = remote_build_slug(root, Some("linux-a"), Some("agent/1"));
        let sess_2 = remote_build_slug(root, Some("linux-a"), Some("agent/2"));
        assert_ne!(sess_1, sess_2);
        assert!(!sess_1.contains('/'));

        let mut opts_1 = RemoteBuildOptions {
            host_name: "macbox".into(),
            ssh_target: Some("macbox".into()),
            session_id: Some("sess-1".into()),
            ..Default::default()
        };
        let mut opts_2 = opts_1.clone();
        opts_2.session_id = Some("sess-2".into());
        let (s1, src1, dd1) = resolve_remote_staging_paths(root, &opts_1);
        let (s2, src2, dd2) = resolve_remote_staging_paths(root, &opts_2);
        // DerivedData stays warm & strictly keyed by project_build_slug (never fragmented by random session_id).
        assert_eq!(s1, base);
        assert_eq!(s2, base);
        assert_eq!(dd1, format!("/tmp/iosmux-dd/{base}"));
        assert_eq!(dd1, dd2);
        // Remote source staging is bounded per workstation (not leaked per random session_id).
        assert_eq!(src1, src2);
        assert!(src1.starts_with("/tmp/iosmux-build/"));
        assert!(!src1.contains("sess-1"));
        assert!(!dd1.contains("sess-1"));

        // Local build with no session_id keeps exact default project_build_slug.
        opts_1.ssh_target = None;
        opts_1.session_id = None;
        let (local_slug, _, _) = resolve_remote_staging_paths(root, &opts_1);
        assert_eq!(local_slug, base);
    }

    #[test]
    fn local_build_cache_isolates_session_configuration_and_sdk_while_sharing_remote_dd() {
        let root = Path::new("/home/dev/MyApp");
        let base = project_build_slug(root);

        let opts_a = RemoteBuildOptions {
            host_name: "macbox".into(),
            ssh_target: Some("macbox".into()),
            session_id: Some("session/alpha".into()),
            configuration: "Debug".into(),
            sdk: "iphonesimulator".into(),
            ..Default::default()
        };
        let opts_b = RemoteBuildOptions {
            session_id: Some("session/beta".into()),
            ..opts_a.clone()
        };
        let opts_release = RemoteBuildOptions {
            configuration: "Release".into(),
            ..opts_a.clone()
        };
        let opts_device = RemoteBuildOptions {
            sdk: "iphoneos".into(),
            ..opts_a.clone()
        };
        let opts_no_session = RemoteBuildOptions {
            session_id: None,
            ..opts_a.clone()
        };

        // Remote DerivedData remains shared by `base_slug` across all variants.
        for opts in [
            &opts_a,
            &opts_b,
            &opts_release,
            &opts_device,
            &opts_no_session,
        ] {
            let (slug, _, remote_dd) = resolve_remote_staging_paths(root, opts);
            assert_eq!(slug, base);
            assert_eq!(remote_dd, format!("/tmp/iosmux-dd/{base}"));
        }

        let dir_a = default_local_build_cache_dir(
            &base,
            opts_a.session_id.as_deref(),
            &opts_a.configuration,
            &opts_a.sdk,
        );
        let dir_b = default_local_build_cache_dir(
            &base,
            opts_b.session_id.as_deref(),
            &opts_b.configuration,
            &opts_b.sdk,
        );
        let dir_release = default_local_build_cache_dir(
            &base,
            opts_release.session_id.as_deref(),
            &opts_release.configuration,
            &opts_release.sdk,
        );
        let dir_device = default_local_build_cache_dir(
            &base,
            opts_device.session_id.as_deref(),
            &opts_device.configuration,
            &opts_device.sdk,
        );
        let dir_no_session = default_local_build_cache_dir(
            &base,
            opts_no_session.session_id.as_deref(),
            &opts_no_session.configuration,
            &opts_no_session.sdk,
        );

        let all = [&dir_a, &dir_b, &dir_release, &dir_device, &dir_no_session];
        let unique: std::collections::HashSet<&PathBuf> = all.iter().copied().collect();
        assert_eq!(
            unique.len(),
            all.len(),
            "expected distinct local cache dirs: {all:?}"
        );

        let name_a = dir_a.file_name().unwrap().to_str().unwrap();
        assert!(name_a.starts_with(&format!("{base}-Debug-iphonesimulator-s-")));
        assert!(!name_a.contains('/'));
        let name_no_sess = dir_no_session.file_name().unwrap().to_str().unwrap();
        assert_eq!(name_no_sess, format!("{base}-Debug-iphonesimulator"));
    }

    #[tokio::test]
    async fn remote_xcodebuild_acquires_phase_a_lock_before_remote_mkdir_and_rsync() {
        let proj_dir =
            std::env::temp_dir().join(format!("iosmux-devloop-lockorder-{}", std::process::id()));
        let lock_dir =
            std::env::temp_dir().join(format!("iosmux-devloop-lockdir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&proj_dir);
        let _ = std::fs::remove_dir_all(&lock_dir);
        std::fs::create_dir_all(proj_dir.join("Demo.xcodeproj")).unwrap();

        let mgr = HostPhaseManager::with_lock_dir(&lock_dir);
        mgr.register_host("macbox-locktest", 2);
        // Hold Phase A build permit on this host before calling run_remote_xcodebuild_bridge.
        let held = mgr
            .guard_for("macbox-locktest")
            .acquire_build_for_op("active-build", Duration::from_secs(1))
            .await
            .unwrap();

        let opts = RemoteBuildOptions {
            host_name: "macbox-locktest".into(),
            // Invalid SSH target: if mkdir/rsync ran BEFORE lock acquisition, this would fail
            // with an SSH command error instead of PhaseViolation!
            ssh_target: Some("nonexistent-invalid-ssh-host-must-not-run".into()),
            lock_timeout_secs: Some(1),
            ..Default::default()
        };
        let err = run_remote_xcodebuild_bridge(&proj_dir.display().to_string(), &opts, Some(&mgr))
            .await
            .unwrap_err();
        match err {
            IosmuxError::PhaseViolation { host, detail } => {
                assert_eq!(host, "macbox-locktest");
                assert!(detail.contains("active-build"));
            }
            other => panic!("expected PhaseViolation before rsync/ssh, got {other:?}"),
        }

        drop(held);
        let _ = std::fs::remove_dir_all(&proj_dir);
        let _ = std::fs::remove_dir_all(&lock_dir);
    }

    #[tokio::test]
    async fn remote_xcodebuild_releases_remote_lock_synchronously_on_early_exit() {
        use crate::remote_lock::{
            InMemoryRemoteLockTransport, RemoteHostLock, RemoteLockTransport,
        };
        use std::sync::Arc;

        let proj_dir =
            std::env::temp_dir().join(format!("iosmux-devloop-reltest-{}", std::process::id()));
        let lock_dir =
            std::env::temp_dir().join(format!("iosmux-devloop-rellock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&proj_dir);
        let _ = std::fs::remove_dir_all(&lock_dir);
        std::fs::create_dir_all(proj_dir.join("Demo.xcodeproj")).unwrap();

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

        // Local execution with scheme=None fails early at `xcodebuild -list -json` (no Xcode on Linux / invalid proj).
        let opts = RemoteBuildOptions {
            host_name: "macbox-rel".into(),
            ssh_target: None,
            scheme: None,
            enforce_two_phase: false,
            lock_timeout_secs: Some(2),
            ..Default::default()
        };
        let _ =
            run_remote_xcodebuild_bridge(&proj_dir.display().to_string(), &opts, Some(&mgr)).await;

        // Remote lock MUST already be released synchronously without waiting for Drop/TTL.
        assert!(
            transport.inspect("macbox-rel").await.unwrap().is_empty(),
            "remote lock must be explicitly released on early return/error paths"
        );

        let _ = std::fs::remove_dir_all(&proj_dir);
        let _ = std::fs::remove_dir_all(&lock_dir);
    }

    #[test]
    fn parses_build_backend_and_paron_list_text() {
        assert_eq!(BuildBackend::parse_str("auto"), Some(BuildBackend::Auto));
        assert_eq!(BuildBackend::parse_str("PARON"), Some(BuildBackend::Paron));
        assert_eq!(
            BuildBackend::parse_str("xcodebuild"),
            Some(BuildBackend::Xcodebuild)
        );
        assert_eq!(
            BuildBackend::parse_str("macbox"),
            Some(BuildBackend::Xcodebuild)
        );
        assert_eq!(BuildBackend::parse_str("invalid"), None);

        let project_list = r#"Information about project "HelloSwiftUI":
    Targets:
        HelloSwiftUITests
        HelloSwiftUI

    Build Configurations:
        Debug
        Release

    Schemes:
        HelloSwiftUITests
        HelloSwiftUI
        HelloSwiftUIUITests
"#;
        assert_eq!(
            extract_default_scheme_from_list_text(project_list).as_deref(),
            Some("HelloSwiftUI")
        );

        let workspace_list = r#"Information about workspace "Demo":
    Schemes:
        DemoUITests
        DemoApp
"#;
        assert_eq!(
            extract_default_scheme_from_list_text(workspace_list).as_deref(),
            Some("DemoApp")
        );

        let target_fallback = r#"Information about project "Bare":
    Targets:
        BareApp

    Build Configurations:
        Debug

    Schemes:
"#;
        assert_eq!(
            extract_default_scheme_from_list_text(target_fallback).as_deref(),
            Some("BareApp")
        );
    }

    #[test]
    fn paron_xcodebuild_command_never_emits_jobs_or_json() {
        let opts = ParonBuildOptions {
            scheme: Some("HelloSwiftUI".into()),
            configuration: "Debug".into(),
            sdk: "iphonesimulator".into(),
            extra_args: vec![
                "-jobs".into(),
                "4".into(),
                "-json".into(),
                "-jobs=2".into(),
                "-quiet".into(),
            ],
            ..Default::default()
        };
        let cmd = build_paron_xcodebuild_command(
            "/home/u/.local/bin/paron",
            "HelloSwiftUI.xcodeproj",
            false,
            "HelloSwiftUI",
            &opts,
            Path::new("/tmp/paron-dd"),
        );
        assert!(
            !cmd.iter()
                .any(|a| a == "-jobs" || a.starts_with("-jobs=") || a == "-json")
        );
        assert!(cmd.contains(&"-quiet".to_string()));
        assert_eq!(cmd.last().map(String::as_str), Some("build"));
    }

    #[test]
    fn decide_xcode_build_backend_protects_intel_sim_and_selects_linux_fast_path() {
        let cfg: IosmuxConfig = toml::from_str(
            r#"
[hosts.macbox]
transport = "ssh"
ssh_target = "macbox"

[[devices]]
id = "sim-iphone"
driver = "sim"
kind = "iphone_sim"
host = "macbox"
enabled = true

[[devices]]
id = "sim-ipad"
driver = "sim"
kind = "ipad_sim"
host = "macbox"
enabled = true

[[devices]]
id = "x86sim-local"
driver = "x86sim"
kind = "x86sim"
enabled = true

[[devices]]
id = "x86sim-watch"
driver = "x86sim"
kind = "x86sim_watch"
enabled = true
"#,
        )
        .unwrap();

        let ready = ParonReadiness {
            binary_path: Some("/home/u/.local/bin/paron".into()),
            has_swift_build: true,
            has_iphone_simulator_sdk: true,
            has_iphoneos_sdk: true,
            ..Default::default()
        };

        // 1. Linux + Auto + iphonesimulator + x86sim-local available -> Paron with macbox fallback
        let d = decide_xcode_build_backend(
            BuildBackend::Auto,
            "linux",
            &ready,
            &cfg,
            None,
            None,
            None,
            &[],
            "iphonesimulator",
            None,
            true,
        );
        assert_eq!(d.backend, SelectedXcodeBackend::ParonWithXcodebuildFallback);
        assert_eq!(
            preferred_driver_override_for_paron_artifact(&cfg, "iphonesimulator", &[]),
            vec!["x86sim-local".to_string()]
        );

        // 2. Explicit Intel sim-iphone -> must stay on xcodebuild (never ARM64 .app on Intel sim)
        let d_sim = decide_xcode_build_backend(
            BuildBackend::Auto,
            "linux",
            &ready,
            &cfg,
            None,
            None,
            Some("sim-iphone"),
            &[],
            "iphonesimulator",
            None,
            true,
        );
        assert_eq!(d_sim.backend, SelectedXcodeBackend::XcodebuildOnly);

        // 3. Explicit x86sim-local -> Paron fast path
        let d_x86 = decide_xcode_build_backend(
            BuildBackend::Auto,
            "linux",
            &ready,
            &cfg,
            None,
            None,
            Some("x86sim-local"),
            &[],
            "iphonesimulator",
            None,
            true,
        );
        assert_eq!(
            d_x86.backend,
            SelectedXcodeBackend::ParonWithXcodebuildFallback
        );

        // 4. Form-factor ipad (only Intel sim-ipad matches) -> xcodebuild
        let d_ipad = decide_xcode_build_backend(
            BuildBackend::Auto,
            "linux",
            &ready,
            &cfg,
            None,
            None,
            None,
            &["ipad".into()],
            "iphonesimulator",
            None,
            true,
        );
        assert_eq!(d_ipad.backend, SelectedXcodeBackend::XcodebuildOnly);

        // 5. watchsimulator or explicit --build-host or --ephemeral-host or macOS -> xcodebuild
        for (os, bhost, eph, sdk, dest) in [
            ("macos", None, None, "iphonesimulator", None),
            ("linux", Some("macbox"), None, "iphonesimulator", None),
            ("linux", None, Some("macbox"), "iphonesimulator", None),
            ("linux", None, None, "watchsimulator", None),
            ("linux", None, None, "iphoneos", None),
            (
                "linux",
                None,
                None,
                "iphonesimulator",
                Some("platform=watchOS Simulator"),
            ),
        ] {
            let dec = decide_xcode_build_backend(
                BuildBackend::Auto,
                os,
                &ready,
                &cfg,
                bhost,
                eph,
                None,
                &[],
                sdk,
                dest,
                true,
            );
            assert_eq!(
                dec.backend,
                SelectedXcodeBackend::XcodebuildOnly,
                "expected XcodebuildOnly for os={os} bhost={bhost:?} eph={eph:?} sdk={sdk} dest={dest:?}"
            );
        }

        // 6. Missing Paron readiness -> XcodebuildOnly
        let d_missing = decide_xcode_build_backend(
            BuildBackend::Auto,
            "linux",
            &ParonReadiness::default(),
            &cfg,
            None,
            None,
            None,
            &[],
            "iphonesimulator",
            None,
            true,
        );
        assert_eq!(d_missing.backend, SelectedXcodeBackend::XcodebuildOnly);

        // 7. Explicit Paron / Xcodebuild overrides
        let d_force_paron = decide_xcode_build_backend(
            BuildBackend::Paron,
            "linux",
            &ready,
            &cfg,
            Some("macbox"),
            None,
            None,
            &[],
            "iphoneos",
            None,
            true,
        );
        assert_eq!(d_force_paron.backend, SelectedXcodeBackend::ParonOnly);

        let d_force_xb = decide_xcode_build_backend(
            BuildBackend::Xcodebuild,
            "linux",
            &ready,
            &cfg,
            None,
            None,
            None,
            &[],
            "iphonesimulator",
            None,
            true,
        );
        assert_eq!(d_force_xb.backend, SelectedXcodeBackend::XcodebuildOnly);
    }

    #[tokio::test]
    async fn paron_plan_mode_and_fallback_behavior_work() {
        let proj_dir =
            std::env::temp_dir().join(format!("iosmux-paron-plan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&proj_dir);
        std::fs::create_dir_all(proj_dir.join("Demo.xcodeproj")).unwrap();

        let decision = XcodeBuildDecision {
            backend: SelectedXcodeBackend::ParonWithXcodebuildFallback,
            reason: "Linux-first `paron` fast path ready".into(),
        };
        let remote = RemoteBuildOptions {
            host_name: "macbox".into(),
            ssh_target: Some("macbox".into()),
            ..Default::default()
        };
        let paron_opts = ParonBuildOptions {
            paron_bin: "/nonexistent/paron-test-bin".into(),
            ..Default::default()
        };

        // Plan mode reports Paron fast path + auto-fallback without executing anything.
        let plan_out = run_dev_build_stage_with_backend(
            &proj_dir.display().to_string(),
            &DevTargetKind::XcodeProject,
            DevLoopMode::Plan,
            Some(&decision),
            Some(&paron_opts),
            Some(&remote),
            None,
        )
        .await
        .unwrap();
        assert!(plan_out.used_paron);
        let stage = plan_out.build_stage.unwrap();
        assert!(stage.ok);
        assert!(stage.tool.contains("paron xcodebuild"));
        assert!(stage.summary.contains("auto-fallback to `macbox`"));

        // Strict ParonOnly rejects unsupported watchsimulator SDK cleanly.
        let bad_paron = ParonBuildOptions {
            sdk: "watchsimulator".into(),
            ..Default::default()
        };
        let strict_dec = XcodeBuildDecision {
            backend: SelectedXcodeBackend::ParonOnly,
            reason: "explicit paron".into(),
        };
        let err = run_dev_build_stage_with_backend(
            &proj_dir.display().to_string(),
            &DevTargetKind::XcodeProject,
            DevLoopMode::Plan,
            Some(&strict_dec),
            Some(&bad_paron),
            None,
            None,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("iphonesimulator"));

        // ParonWithXcodebuildFallback falls back to remote xcodebuild when Paron errors, recording a note.
        let lock_dir =
            std::env::temp_dir().join(format!("iosmux-paron-plan-locks-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&lock_dir);
        let phase_mgr = HostPhaseManager::with_lock_dir(lock_dir.clone());
        let local_remote = RemoteBuildOptions {
            host_name: "fallback-host".into(),
            ssh_target: None,
            enforce_two_phase: false,
            ..Default::default()
        };
        let fb_out = run_dev_build_stage_with_backend(
            &proj_dir.display().to_string(),
            &DevTargetKind::XcodeProject,
            DevLoopMode::Run,
            Some(&decision),
            Some(&paron_opts),
            Some(&local_remote),
            Some(&phase_mgr),
        )
        .await
        .unwrap();
        assert!(!fb_out.used_paron);
        assert!(
            fb_out
                .notes
                .iter()
                .any(|n| n.contains("falling back to xcodebuild on `fallback-host`")),
            "expected fallback note, got {:?}",
            fb_out.notes
        );

        // Also cover the non-zero exit fallback path (when paron runs and returns ok=false).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let fake_root =
                std::env::temp_dir().join(format!("iosmux-paron-fakebin-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&fake_root);
            let bin_dir = fake_root.join("bin");
            let swb_dir = fake_root.join("lib/paron/swift-build");
            let sdk_dir = fake_root.join("sdks/iPhoneSimulator.sdk");
            std::fs::create_dir_all(&bin_dir).unwrap();
            std::fs::create_dir_all(&swb_dir).unwrap();
            std::fs::create_dir_all(&sdk_dir).unwrap();
            std::fs::write(swb_dir.join("swbuild"), "").unwrap();
            std::fs::write(sdk_dir.join("SDKSettings.json"), "{}").unwrap();
            let fake_paron = bin_dir.join("paron");
            std::fs::write(
                &fake_paron,
                "#!/bin/sh\necho 'error: unsupported Metal shader build phase' >&2\nexit 1\n",
            )
            .unwrap();
            std::fs::set_permissions(&fake_paron, std::fs::Permissions::from_mode(0o755)).unwrap();

            let failing_paron = ParonBuildOptions {
                paron_bin: fake_paron.display().to_string(),
                scheme: Some("Demo".into()),
                sdk_root: Some(sdk_dir.display().to_string()),
                ..Default::default()
            };
            let fb_fail = run_dev_build_stage_with_backend(
                &proj_dir.display().to_string(),
                &DevTargetKind::XcodeProject,
                DevLoopMode::Run,
                Some(&decision),
                Some(&failing_paron),
                Some(&local_remote),
                Some(&phase_mgr),
            )
            .await
            .unwrap();
            assert!(!fb_fail.used_paron);
            assert!(
                fb_fail
                    .notes
                    .iter()
                    .any(|n| n.contains("paron local build failed")
                        && n.contains("falling back to xcodebuild on `fallback-host`")),
                "expected failed-stage fallback note, got {:?}",
                fb_fail.notes
            );
            let _ = std::fs::remove_dir_all(&fake_root);
        }

        let _ = std::fs::remove_dir_all(&lock_dir);
        let _ = std::fs::remove_dir_all(&proj_dir);
    }
}
