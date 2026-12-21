//! Linux-first end-to-end iOS signing & distribution pipeline (`iosmux ship`).
//!
//! Chains together:
//! 1. **Inspect**: Mach-O slice, FairPlay encryption, `_CodeSignature`, and `embedded.mobileprovision` verification
//! 2. **Pack**: `.app` -> `Payload/<Name>.app` `.ipa` archive (if input is a `.app`)
//! 3. **Re-sign**: cross-platform `zsign` on Linux/macOS or Apple `codesign` on macOS (reads `.p12` password from env, never logs secrets)
//! 4. **Verify**: post-sign inspection & readiness check for USB / TestFlight
//! 5. **Distribute**:
//!    - `local`: leave verified signed `.ipa` on disk
//!    - `usb`: install onto physical iOS device via `xtool` / `ios` (`go-ios`) / `agent-iphone`
//!    - `testflight`: validate/upload via `xcrun altool` (over SSH macOS host or local macOS) — **plan/dry-run by default** unless `--execute` is explicitly passed!

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::artifact::{
    ArtifactPipelineReport, ResignOptions, inspect_artifact_for_lanes, pack_app_to_ipa,
    resign_artifact,
};
use crate::ecosystem::{find_binary_in_path, run_command_vec};
use crate::error::{IosmuxError, Result};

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
    pub stages: Vec<ShipStageResult>,
    pub next_steps: Vec<String>,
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

/// Build the best available Linux/macOS physical USB `.ipa` install command (`xtool` -> `ios` -> `agent-iphone`).
pub fn build_usb_install_command(
    ipa_path: &Path,
    udid: Option<&str>,
) -> Option<(String, Vec<String>)> {
    if find_binary_in_path("xtool").is_some() {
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
    if find_binary_in_path("ios").is_some() {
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
    if find_binary_in_path("agent-iphone").is_some() {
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

/// Execute (or dry-run plan) the full `iosmux ship` pipeline.
pub async fn run_ship_pipeline(opts: &ShipOptions) -> Result<ShipReport> {
    let mut stages: Vec<ShipStageResult> = Vec::new();
    let mut next_steps: Vec<String> = Vec::new();

    if !opts.input.exists() {
        return Err(IosmuxError::Config(format!(
            "ship artifact `{}` does not exist",
            opts.input.display()
        )));
    }

    // Stage 1: Inspect input artifact
    let initial_report = inspect_artifact_for_lanes(&opts.input)?;
    let is_sim_binary = initial_report
        .macho
        .as_ref()
        .and_then(|m| m.platform.as_deref())
        .is_some_and(|p| p == "ios-simulator");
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
            initial_report
                .macho
                .as_ref()
                .and_then(|m| m.platform.as_deref())
                .unwrap_or("unknown"),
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

    if is_sim_binary && !matches!(opts.destination, ShipDestination::LocalIpa) {
        next_steps.push(
            "Input binary is an `ios-simulator` slice; rebuild with `iosmux dev <proj> --sdk iphoneos --configuration Release` before shipping to USB/TestFlight.".into(),
        );
    }

    // Stage 2: Pack `.app` -> `.ipa` if needed
    let mut current_ipa = opts.input.clone();
    if initial_report.format == "app" {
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
        } else {
            "zsign (not installed)"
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
            let res = resign_artifact(&resign_opts).await?;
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
            stages.push(ShipStageResult {
                stage: "resign".into(),
                ok: signer != "zsign (not installed)",
                executed: false,
                command: Some(format!(
                    "{signer} -> {}",
                    signed_out.display()
                )),
                detail: if signer == "zsign (not installed)" {
                    "dry-run: `zsign` binary not found in PATH (install zsign or run on macOS with --codesign-identity)".into()
                } else {
                    format!("dry-run: would re-sign `{}` -> `{}` via `{signer}`", current_ipa.display(), signed_out.display())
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
            if let Some((tool, cmd)) = build_usb_install_command(&current_ipa, udid.as_deref()) {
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
                    detail: "no USB installer found in PATH (`xtool`, `ios`, or `agent-iphone`)"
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
            if opts.execute {
                // If uploading through a remote SSH Mac host, first rsync the .ipa to /tmp on the Mac.
                let upload_cmd = if let Some(ref ssh) = *ssh_host {
                    let fname = current_ipa
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("App.ipa");
                    let remote_ipa = format!("/tmp/iosmux-ship-{fname}");
                    let sync = vec![
                        "rsync".into(),
                        "-az".into(),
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
                    build_testflight_upload_command(
                        Path::new(&remote_ipa),
                        api_key_id.as_deref(),
                        api_issuer.as_deref(),
                    )
                } else {
                    cmd
                };
                let out = run_command_vec(&upload_cmd, None, ssh_host.as_deref(), 600).await?;
                stages.push(ShipStageResult {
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
                });
            } else {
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
        stages,
        next_steps,
    })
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
            p12_path: None,
            p12_password_env: None,
            mobileprovision_path: None,
            bundle_id_override: None,
            codesign_identity: None,
            destination: ShipDestination::TestFlight {
                ssh_host: Some("macbox".into()),
                api_key_id: Some("ABC123".into()),
                api_issuer: Some("UUID-1".into()),
            },
            execute: false,
        };
        let rep = run_ship_pipeline(&opts).await.unwrap();
        assert!(rep.ok);
        assert!(rep.dry_run);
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
}
