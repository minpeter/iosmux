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
use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::artifact::{ArtifactPipelineReport, inspect_artifact_for_lanes};
use crate::config::{HostConfig, HostTransport, IosmuxConfig};
use crate::ecosystem::{ExternalToolOutput, build_peek_command, run_command_vec, run_xtool};
use crate::error::{IosmuxError, Result};
use crate::lease::DeviceLease;
use crate::phase_lock::HostPhaseManager;
use crate::sessions::ManagedService;
use crate::types::AppArtifact;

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

/// Build the incremental `rsync` command vector to push local source to a remote macOS host.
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

/// Rewrite remote staging paths (e.g. `/tmp/iosmux-build/<slug>/Foo.swift`) back to local paths
/// so compiler errors point directly to the developer's local files.
pub fn rewrite_remote_build_paths(text: &str, remote_root: &str, local_root: &Path) -> String {
    if remote_root.is_empty() {
        return text.to_string();
    }
    let local_str = local_root.display().to_string();
    text.replace(remote_root, &local_str)
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn default_local_build_cache_dir(slug: &str) -> PathBuf {
    let base = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
        .unwrap_or_else(std::env::temp_dir);
    base.join("iosmux").join("builds").join(slug)
}

/// Run the full transparent incremental `xcodebuild` bridge:
/// 1. Incremental `rsync` source -> remote macOS host (skipped if local macOS)
/// 2. Acquire cross-process `HostPhaseManager` exclusive build lock + `xcrun simctl shutdown all`
/// 3. Auto-discover scheme via `xcodebuild -list -json` (if omitted)
/// 4. Execute `xcodebuild -jobs N -sdk <sdk> -configuration <cfg> -derivedDataPath <dd> build`
/// 5. Pull built `.app` back to Linux local cache `~/.cache/iosmux/builds/<slug>/<App>.app`
/// 6. Inspect Mach-O slices and return `AppArtifact::AppBundle` ready for `iosmux dev`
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
    let slug = project_build_slug(&local_root);
    let remote_src = format!("/tmp/iosmux-build/{slug}");
    let remote_dd = format!("/tmp/iosmux-dd/{slug}");

    // Helper to execute a shell command on the build host (SSH or local).
    let run_host = |script: String, timeout_secs: u64| {
        let ssh = opts.ssh_target.clone();
        async move {
            let cmd = if let Some(target_ssh) = ssh {
                vec![
                    "ssh".into(),
                    "-o".into(),
                    "BatchMode=yes".into(),
                    "-o".into(),
                    "ConnectTimeout=10".into(),
                    target_ssh,
                    script,
                ]
            } else {
                vec!["/bin/sh".into(), "-lc".into(), script]
            };
            run_command_vec(&cmd, None, None, timeout_secs).await
        }
    };

    // 1. Incremental rsync push when building on a remote SSH Mac (e.g. macbox).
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

    // 2. Acquire Phase A exclusive host lock + shutdown simulators (critical for 16GB macbox!).
    let owned_mgr;
    let mgr = match phase_mgr {
        Some(m) => m,
        None => {
            owned_mgr = HostPhaseManager::new();
            &owned_mgr
        }
    };
    let guard = mgr.guard_for(&opts.host_name);
    let _permit = guard.acquire_build().await;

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

    let xb_out = run_host(xb_parts.join(" "), 600).await?;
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
                summary: format!("xcodebuild succeeded but no `.app` found in `{products_dir}`"),
            }),
            None,
            None,
        ));
    }

    // 6. Pull `.app` back to local Linux cache (or keep direct path if local macOS).
    let local_app = if let Some(ref ssh) = opts.ssh_target {
        let app_name = Path::new(&remote_app)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("App.app");
        let cache_dir = default_local_build_cache_dir(&slug);
        std::fs::create_dir_all(&cache_dir)?;
        let dst_app = cache_dir.join(app_name);
        let pull_cmd = vec![
            "rsync".into(),
            "-az".into(),
            "--delete".into(),
            format!("{ssh}:{remote_app}/"),
            format!("{}/", dst_app.display()),
        ];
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
        assert!(cmd.contains(&"--delete".to_string()));
        assert!(cmd.contains(&"DerivedData".to_string()));
        assert_eq!(cmd[cmd.len() - 2], "/home/dev/MyApp/");
        assert_eq!(cmd[cmd.len() - 1], "macbox:/tmp/iosmux-build/MyApp-1234/");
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
    }
}
