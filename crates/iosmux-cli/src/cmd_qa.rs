//! QA flows, matrix sweeps, exploratory crawler, visual diff, HTML report rendering,
//! delta-debugging shrinker, Maestro, XCTest sharding, and Simbox subcommands.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use image::{ExtendedColorType, ImageEncoder};
use iosmux_core::lease::{DEFAULT_AUTO_LEASE_TTL_SECS, LeaseHeartbeatGuard};
use iosmux_core::{
    Appearance, DeviceConfig, DeviceOrientation, DiffMask, DynamicTypeSize, HostPhaseManager,
    HostTransport, IosDriver, IosmuxConfig, LeaseManager, RgbFrame, ShrinkOptions,
    VisualDiffOptions, build_xcresulttool_summary_command, build_xctest_command,
    compare_rgb_frames, export_maestro_yaml, import_maestro_yaml, load_flow_file,
    parse_test_run_summary, plan_xctest_shards, render_flow_toml, render_som_overlay,
    shrink_flow_on_driver, simbox_bisect, simbox_chaos, simbox_diff, simbox_doctor, simbox_driver,
    simbox_equiv, simbox_exec, simbox_fork_digest, simbox_play, simbox_recover_staging,
    simbox_setup, simbox_shrink, simbox_snap_world, simbox_start, simbox_status, simbox_stop,
    simbox_verify_with_options, wrap_xctest_with_cleanup_trap,
};
use iosmux_driver_sim::run_host_shell_with_timeout_secs;
use serde_json::{Value, json};
use tokio::task::JoinSet;

use crate::cli::{CrawlArgs, MaestroAction, MatrixArgs, ShrinkArgs, SimboxAction, XctestArgs};
use crate::drivers::{
    build_driver, canonical_xctest_lease_order, run_with_optional_crawl_permit,
    xctest_heartbeat_max_idle_secs,
};

async fn run_matrix_for_device(
    drv: Arc<dyn IosDriver>,
    device_id: &str,
    bundle_id: &str,
    out_dir: &Path,
    appearances: &[String],
    sizes: &[String],
    orientations: &[String],
) -> Result<Value> {
    std::fs::create_dir_all(out_dir)?;
    drv.open(bundle_id).await?;
    let _ = drv.wait_still(5).await;

    let mut cells = Vec::new();
    let mut light_frames: HashMap<(String, String), Arc<RgbFrame>> = HashMap::new();
    let mut dark_mode_checks = Vec::new();
    let t0 = Instant::now();

    for orient_str in orientations {
        let orient = DeviceOrientation::parse_str(orient_str)
            .with_context(|| format!("invalid orientation `{orient_str}`"))?;
        let _ = drv.set_orientation(orient).await;

        for size_str in sizes {
            let cs = DynamicTypeSize::parse_str(size_str)
                .with_context(|| format!("invalid Dynamic Type size `{size_str}`"))?;
            let _ = drv.set_content_size(cs).await;

            for app_str in appearances {
                let mode = match app_str.to_ascii_lowercase().as_str() {
                    "light" => Appearance::Light,
                    "dark" => Appearance::Dark,
                    other => bail!("invalid appearance `{other}`"),
                };
                drv.set_appearance(mode).await?;
                tokio::time::sleep(Duration::from_millis(250)).await;
                let _ = drv.wait_still(4).await;

                let slug = format!(
                    "{}_{}_{}",
                    orient_str.to_ascii_lowercase(),
                    cs.as_simctl_arg(),
                    app_str.to_ascii_lowercase()
                );
                let raw_path = out_dir.join(format!("{slug}.png"));
                let som_path = out_dir.join(format!("{slug}_som.png"));

                let (snap_res, rgb_res) = tokio::join!(drv.snapshot_ax(), drv.screenshot_rgb());
                let snap = snap_res?;
                let rgb_opt = rgb_res.ok().flatten();
                let fallback_path = if rgb_opt.is_none() {
                    Some(drv.screenshot(&raw_path).await?.path)
                } else {
                    None
                };

                let key = (orient_str.clone(), cs.as_simctl_arg().to_string());
                let keep_light_frame = matches!(mode, Appearance::Light);
                let light_baseline = if keep_light_frame {
                    None
                } else {
                    light_frames.get(&key).cloned()
                };
                let raw_path_bg = raw_path.clone();
                let som_path_bg = som_path.clone();
                let snap_rev = snap.rev.clone();
                let snap_screen_id = snap.screen_identity.clone();
                let snap_nodes_len = snap.nodes.len();

                let (audit, health, contrast_findings, dark_diff, saved_light) =
                    tokio::task::spawn_blocking(move || -> Result<_> {
                        use image::codecs::png::{CompressionType, FilterType, PngEncoder};

                        let audit = iosmux_core::audit_ax_snapshot(&snap);
                        let frame = if let Some(f) = rgb_opt {
                            let file = std::fs::File::create(&raw_path_bg)?;
                            PngEncoder::new_with_quality(
                                std::io::BufWriter::new(file),
                                CompressionType::Fast,
                                FilterType::Sub,
                            )
                            .write_image(
                                &f.rgb,
                                f.width,
                                f.height,
                                ExtendedColorType::Rgb8,
                            )?;
                            f
                        } else {
                            let p = fallback_path.expect("fallback screenshot path");
                            let img = image::open(&p)?.to_rgb8();
                            RgbFrame {
                                width: img.width(),
                                height: img.height(),
                                rgb: img.into_raw(),
                            }
                        };

                        let health = iosmux_core::analyze_screen_health(
                            frame.width,
                            frame.height,
                            &frame.rgb,
                        );
                        let contrast_findings = iosmux_core::estimate_ax_contrast(
                            frame.width,
                            frame.height,
                            &frame.rgb,
                            &snap,
                            4.5,
                        );
                        let dark_diff = light_baseline.as_deref().map(|light_f| {
                            let (diff_rep, _) = compare_rgb_frames(
                                light_f,
                                &frame,
                                &VisualDiffOptions {
                                    tolerance: 12,
                                    threshold_pct: 5.0,
                                    mask_status_bar: true,
                                    masks: vec![],
                                    resize_to_baseline: false,
                                },
                                false,
                            );
                            (diff_rep.changed_pct, diff_rep.mean_l1)
                        });

                        let (width, height) = (frame.width, frame.height);
                        let (mut som_rgb, saved_light) = if keep_light_frame {
                            let cloned = frame.rgb.clone();
                            (cloned, Some(Arc::new(frame)))
                        } else {
                            (frame.rgb, None)
                        };
                        render_som_overlay(width, height, &mut som_rgb, &snap, false);
                        {
                            let file = std::fs::File::create(&som_path_bg)?;
                            PngEncoder::new_with_quality(
                                std::io::BufWriter::new(file),
                                CompressionType::Fast,
                                FilterType::Sub,
                            )
                            .write_image(
                                &som_rgb,
                                width,
                                height,
                                ExtendedColorType::Rgb8,
                            )?;
                        }
                        Ok((audit, health, contrast_findings, dark_diff, saved_light))
                    })
                    .await
                    .context("matrix cell image pipeline task panicked")??;

                if let Some(light_arc) = saved_light {
                    light_frames.insert(key, light_arc);
                } else if let Some((changed_pct, mean_l1)) = dark_diff {
                    dark_mode_checks.push(json!({
                        "orientation": orient_str,
                        "content_size": cs.as_simctl_arg(),
                        "changed_pct": changed_pct,
                        "mean_l1": mean_l1,
                        "dark_mode_adapted": changed_pct >= 5.0,
                    }));
                }

                cells.push(json!({
                    "cell": slug,
                    "appearance": app_str,
                    "content_size": cs.as_simctl_arg(),
                    "orientation": orient_str,
                    "rev": snap_rev,
                    "dhash_hex": health.dhash_hex,
                    "body_luma_std": health.body_luma_std,
                    "likely_blank": health.likely_blank,
                    "likely_loading_spinner": health.likely_loading_spinner,
                    "screen_identity": snap_screen_id,
                    "nodes": snap_nodes_len,
                    "raw_png": raw_path,
                    "som_png": som_path,
                    "a11y_passed": audit.passed,
                    "a11y_errors": audit.error_count,
                    "a11y_warnings": audit.warning_count,
                    "a11y_issues": audit.issues,
                    "contrast_failures": contrast_findings.len(),
                    "contrast_findings": contrast_findings,
                }));
            }
        }
    }

    let telemetry =
        iosmux_core::capture_telemetry_snapshot(drv.as_ref(), Some(bundle_id), 0.0).await;

    let _ = drv.set_appearance(Appearance::Light).await;
    let _ = drv.set_content_size(DynamicTypeSize::Large).await;
    let _ = drv.set_orientation(DeviceOrientation::Portrait).await;

    let report = json!({
        "device_id": device_id,
        "bundle_id": bundle_id,
        "elapsed_ms": t0.elapsed().as_millis() as u64,
        "total_cells": cells.len(),
        "cells": cells,
        "dark_mode_checks": dark_mode_checks,
        "telemetry": telemetry,
        "report_path": out_dir.join("matrix-report.json"),
        "html_path": out_dir.join("matrix-report.html"),
    });
    let out_dir_bg = out_dir.to_path_buf();
    let report_bg = report.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        std::fs::write(
            out_dir_bg.join("matrix-report.json"),
            serde_json::to_string_pretty(&report_bg)?,
        )?;
        let _ = std::fs::write(
            out_dir_bg.join("matrix-report.html"),
            iosmux_core::render_matrix_html(&report_bg),
        );
        Ok(())
    })
    .await
    .context("matrix report write task panicked")??;
    Ok(report)
}

fn print_matrix_human(report: &Value) {
    let device_id = report["device_id"].as_str().unwrap_or("");
    let bundle_id = report["bundle_id"].as_str().unwrap_or("");
    println!(
        "=== iosmux matrix ({device_id} · {bundle_id}) completed {} cells in {} ms ===",
        report["total_cells"], report["elapsed_ms"]
    );
    if let Some(arr) = report["cells"].as_array() {
        for c in arr {
            println!(
                "  - {:<38} nodes={:<3} a11y_err={} a11y_warn={}",
                c["cell"].as_str().unwrap_or(""),
                c["nodes"],
                c["a11y_errors"],
                c["a11y_warnings"]
            );
        }
    }
    if let Some(dm) = report["dark_mode_checks"].as_array() {
        for d in dm {
            println!(
                "  [DarkMode {} / {}] changed={:.1}% (adapted={})",
                d["orientation"].as_str().unwrap_or(""),
                d["content_size"].as_str().unwrap_or(""),
                d["changed_pct"].as_f64().unwrap_or(0.0),
                d["dark_mode_adapted"]
            );
        }
    }
    if let Some(p) = report["report_path"].as_str() {
        println!("Report saved: {p}");
    }
}

pub fn cmd_compile_flow(
    session: &Path,
    name: Option<&str>,
    out: Option<&Path>,
    json_mode: bool,
) -> Result<()> {
    let actions = iosmux_core::load_recorded_session_jsonl(session)?;
    let flow_name = name.map(ToOwned::to_owned).unwrap_or_else(|| {
        session
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("recorded-flow")
            .to_string()
    });
    let spec = iosmux_core::compile_session_to_flow(&flow_name, &actions);
    let toml_text = iosmux_core::render_flow_toml(&spec)?;
    if let Some(out_path) = out {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(out_path, &toml_text)?;
        if json_mode {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "session": session,
                    "flow_name": spec.name,
                    "steps": spec.steps.len(),
                    "out": out_path,
                }))?
            );
        } else {
            println!(
                "Compiled {} recorded action(s) -> {} flow step(s): {}",
                actions.len(),
                spec.steps.len(),
                out_path.display()
            );
        }
    } else if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "flow_name": spec.name,
                "steps": spec.steps.len(),
                "toml": toml_text,
            }))?
        );
    } else {
        print!("{toml_text}");
    }
    Ok(())
}

pub fn generate_report_file(
    input: &Path,
    out: Option<&Path>,
) -> Result<(PathBuf, &'static str, usize)> {
    let raw = std::fs::read_to_string(input)
        .with_context(|| format!("failed to read {}", input.display()))?;
    let val: Value = serde_json::from_str(&raw)
        .with_context(|| format!("invalid JSON in {}", input.display()))?;
    let (html, kind) = iosmux_core::render_report_auto(&val)?;
    let out_path = out
        .map(Path::to_path_buf)
        .unwrap_or_else(|| input.with_extension("html"));
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&out_path, &html)?;
    Ok((out_path, kind, html.len()))
}

pub fn cmd_report(input: &Path, out: Option<&Path>, json_mode: bool) -> Result<()> {
    let (out_path, kind, bytes) = generate_report_file(input, out)?;
    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "kind": kind,
                "input": input,
                "html": out_path,
                "bytes": bytes,
            }))?
        );
    } else {
        println!(
            "Wrote self-contained HTML QA dashboard ({kind}, {} KB): {}",
            bytes / 1024,
            out_path.display()
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_diff(
    baseline: &Path,
    current: &Path,
    diff_out: Option<&Path>,
    tolerance: u8,
    threshold: f64,
    no_mask_status_bar: bool,
    masks: &[String],
    resize_to_baseline: bool,
    json_mode: bool,
) -> Result<()> {
    let base_img = image::open(baseline)
        .with_context(|| format!("failed to open baseline {}", baseline.display()))?
        .to_rgb8();
    let cur_img = image::open(current)
        .with_context(|| format!("failed to open current {}", current.display()))?
        .to_rgb8();
    let parsed_masks: Vec<DiffMask> = masks
        .iter()
        .map(|s| {
            DiffMask::parse(s).with_context(|| format!("invalid --mask `{s}` (expected x,y,w,h)"))
        })
        .collect::<Result<Vec<_>>>()?;
    let opts = VisualDiffOptions {
        tolerance,
        threshold_pct: threshold,
        mask_status_bar: !no_mask_status_bar,
        masks: parsed_masks,
        resize_to_baseline,
    };
    let (report, overlay) = compare_rgb_frames(
        &RgbFrame {
            width: base_img.width(),
            height: base_img.height(),
            rgb: base_img.into_raw(),
        },
        &RgbFrame {
            width: cur_img.width(),
            height: cur_img.height(),
            rgb: cur_img.into_raw(),
        },
        &opts,
        diff_out.is_some(),
    );
    if let (Some(out), Some(ov)) = (diff_out, overlay) {
        if let Some(parent) = out.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let img = image::RgbImage::from_raw(ov.width, ov.height, ov.rgb)
            .context("invalid diff RGB buffer")?;
        img.save(out)?;
    }
    if json_mode {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Diff {}: changed={} / {} px ({:.3}% <= {:.3}%), mean_l1={:.2}, max_ch={}",
            if report.passed { "PASS" } else { "FAIL" },
            report.changed_pixels,
            report.compared_pixels,
            report.changed_pct,
            report.threshold_pct,
            report.mean_l1,
            report.max_channel_diff
        );
        if let Some(bb) = report.diff_bbox {
            println!("Changed bbox: x={} y={} w={} h={}", bb.x, bb.y, bb.w, bb.h);
        }
    }
    if !report.passed {
        std::process::exit(1);
    }
    Ok(())
}

pub async fn cmd_maestro(action: MaestroAction, json_mode: bool) -> Result<()> {
    match action {
        MaestroAction::Import { input_yaml, out } => {
            let raw = std::fs::read_to_string(&input_yaml)?;
            let name = input_yaml
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("maestro-flow");
            let spec = import_maestro_yaml(name, &raw)?;
            let toml_out = render_flow_toml(&spec)?;
            if let Some(p) = out {
                std::fs::write(&p, &toml_out)?;
                println!(
                    "[OK] imported {} step(s) -> {}",
                    spec.steps.len(),
                    p.display()
                );
            } else if json_mode {
                println!("{}", serde_json::to_string_pretty(&spec)?);
            } else {
                print!("{toml_out}");
            }
        }
        MaestroAction::Export { input_flow, out } => {
            let spec = load_flow_file(&input_flow)?;
            let yaml_out = export_maestro_yaml(&spec);
            if let Some(p) = out {
                std::fs::write(&p, &yaml_out)?;
                println!(
                    "[OK] exported {} step(s) -> {}",
                    spec.steps.len(),
                    p.display()
                );
            } else {
                print!("{yaml_out}");
            }
        }
    }

    Ok(())
}

pub async fn cmd_simbox(bin: Option<String>, action: SimboxAction, json_mode: bool) -> Result<()> {
    let res = match action {
        SimboxAction::Status => simbox_status(bin.as_deref()).await?,
        SimboxAction::Doctor { profile } => {
            simbox_doctor(bin.as_deref(), profile.as_deref(), json_mode).await?
        }
        SimboxAction::Setup {
            device,
            dry_run,
            dev,
            yes,
        } => simbox_setup(bin.as_deref(), &device, dry_run, dev, yes).await?,
        SimboxAction::Start {
            device,
            timeout,
            ignore_load_limit,
        } => simbox_start(bin.as_deref(), &device, timeout, ignore_load_limit).await?,
        SimboxAction::Stop { device } => simbox_stop(bin.as_deref(), &device).await?,
        SimboxAction::Snap { dir, epoch_ms } => {
            simbox_snap_world(bin.as_deref(), &dir, epoch_ms).await?
        }
        SimboxAction::Fork { digest, label } => {
            simbox_fork_digest(bin.as_deref(), &digest, label.as_deref()).await?
        }
        SimboxAction::Verify {
            spec,
            world,
            before,
            spec_sha256,
        } => {
            simbox_verify_with_options(
                bin.as_deref(),
                &spec,
                &world,
                before.as_deref(),
                spec_sha256.as_deref(),
            )
            .await?
        }
        SimboxAction::Diff { world_a, world_b } => {
            simbox_diff(bin.as_deref(), &world_a, &world_b).await?
        }
        SimboxAction::Chaos {
            world,
            profile,
            args,
        } => simbox_chaos(bin.as_deref(), &world, profile.as_deref(), &args).await?,
        SimboxAction::Equiv {
            world_a,
            world_b,
            spec,
            args,
        } => simbox_equiv(bin.as_deref(), &world_a, &world_b, spec.as_deref(), &args).await?,
        SimboxAction::Shrink {
            spec,
            world,
            trace,
            args,
        } => simbox_shrink(bin.as_deref(), &spec, &world, trace.as_deref(), &args).await?,
        SimboxAction::Bisect {
            spec,
            good,
            bad,
            args,
        } => simbox_bisect(bin.as_deref(), &spec, &good, &bad, &args).await?,
        SimboxAction::RecoverStaging { dry_run, args } => {
            simbox_recover_staging(bin.as_deref(), dry_run, &args).await?
        }
        SimboxAction::Play {
            trace_or_script,
            device,
            args,
        } => simbox_play(bin.as_deref(), &trace_or_script, device.as_deref(), &args).await?,
        SimboxAction::Driver { action, args } => {
            simbox_driver(bin.as_deref(), &action, &args).await?
        }
        SimboxAction::Raw {
            ignore_load_limit,
            args,
        } => simbox_exec(bin.as_deref(), &args, ignore_load_limit, Some(300)).await?,
    };
    if json_mode {
        println!("{}", serde_json::to_string_pretty(&res)?);
    } else {
        if !res.stdout.trim().is_empty() {
            print!("{}", res.stdout);
        }
        if !res.stderr.trim().is_empty() {
            eprint!("{}", res.stderr);
        }
        if !res.ok {
            bail!("{} exited with code {}", res.command, res.exit_code);
        }
    }

    Ok(())
}

pub async fn cmd_xctest(
    cfg: &IosmuxConfig,
    phase_mgr: &HostPhaseManager,
    args: Box<XctestArgs>,
    json_mode: bool,
) -> Result<()> {
    let XctestArgs {
        host,
        xctestrun,
        devices,
        only_testing,
        result_dir,
        dry_run,
        timeout_secs,
        wait_secs,
        no_auto_lease,
    } = *args;
    let hcfg = cfg
        .hosts
        .get(&host)
        .with_context(|| format!("unknown host `{host}` in [hosts.*]"))?;
    let effective_timeout = timeout_secs
        .unwrap_or_else(|| hcfg.effective_xctest_timeout_secs())
        .max(1);
    let effective_lock_timeout = hcfg.effective_lock_timeout_secs().max(1);
    let mut dests = Vec::new();
    for dev_id in &devices {
        let dcfg = cfg
            .resolve_device(dev_id)
            .with_context(|| format!("unknown device `{dev_id}`"))?;
        let udid = dcfg
            .udid
            .clone()
            .with_context(|| format!("device `{dev_id}` has no UDID"))?;
        dests.push((dev_id.clone(), udid));
    }
    let shards = plan_xctest_shards(&dests, &xctestrun, &only_testing, result_dir.as_deref())?;
    if dry_run {
        let cmds: Vec<Value> = shards
            .iter()
            .map(|s| {
                json!({
                    "device_id": s.device_id,
                    "udid": s.udid,
                    "only_testing": s.only_testing,
                    "timeout_secs": effective_timeout,
                    "command": build_xctest_command(s),
                })
            })
            .collect();
        if json_mode {
            println!("{}", serde_json::to_string_pretty(&cmds)?);
        } else {
            for s in &shards {
                println!("[{}] {}", s.device_id, build_xctest_command(s));
            }
        }
    } else {
        // Acquire auto-leases for every unique target device before spawning shards,
        // starting progress-gated heartbeats immediately and releasing transient leases
        // cleanly even if a later acquisition or shard fails.
        let lease_mgr = LeaseManager::default_store();
        let lease_owner = LeaseManager::default_owner("iosmux-cli-xctest");
        let mut transient_leased_devices: Vec<String> = Vec::new();
        let mut acquired_leases: HashMap<String, iosmux_core::DeviceLease> = HashMap::new();
        let mut heartbeats: HashMap<String, Arc<LeaseHeartbeatGuard>> = HashMap::new();
        if !no_auto_lease && LeaseManager::auto_lease_enabled() {
            let lease_ttl = DEFAULT_AUTO_LEASE_TTL_SECS;
            let max_idle_secs = xctest_heartbeat_max_idle_secs(
                wait_secs.unwrap_or(0),
                effective_lock_timeout,
                effective_timeout,
            );
            let already_held: std::collections::HashSet<String> = lease_mgr
                .list()
                .unwrap_or_default()
                .into_iter()
                .filter(|l| l.owner == lease_owner)
                .map(|l| l.device_id)
                .collect();
            let unique_devs = canonical_xctest_lease_order(&devices);
            for dev_id in unique_devs {
                let acq_res = if let Some(w) = wait_secs.filter(|&w| w > 0) {
                    lease_mgr
                        .acquire_wait(
                            &dev_id,
                            &lease_owner,
                            lease_ttl,
                            Some(format!("cli:xctest:{host}")),
                            w,
                        )
                        .await
                        .map(Some)
                } else {
                    lease_mgr.ensure_auto_lease(
                        &dev_id,
                        &lease_owner,
                        lease_ttl,
                        Some(format!("cli:xctest:{host}")),
                    )
                };
                match acq_res {
                    Ok(Some(acquired_lease)) => {
                        let hb = Arc::new(LeaseHeartbeatGuard::start(
                            lease_mgr.clone(),
                            acquired_lease.device_id.clone(),
                            acquired_lease.owner.clone(),
                            acquired_lease.fencing_token,
                            lease_ttl,
                            max_idle_secs,
                        ));
                        hb.pulse();
                        for prev_hb in heartbeats.values() {
                            prev_hb.pulse();
                        }
                        heartbeats.insert(dev_id.clone(), hb);
                        acquired_leases.insert(dev_id.clone(), acquired_lease);
                        if !already_held.contains(&dev_id) {
                            transient_leased_devices.push(dev_id);
                        }
                    }
                    Ok(None) => {}
                    Err(e) => {
                        for hb in heartbeats.values() {
                            hb.stop();
                        }
                        heartbeats.clear();
                        for prev in &transient_leased_devices {
                            let _ = lease_mgr.release(prev, Some(&lease_owner), false);
                        }
                        return Err(e.into());
                    }
                }
            }
        }

        let mut set = JoinSet::new();
        for shard in shards {
            let hcfg_c = hcfg.clone();
            let pm = phase_mgr.clone();
            let host_c = host.clone();
            let lease_mgr_c = lease_mgr.clone();
            let shard_lease = acquired_leases.get(&shard.device_id).cloned();
            let shard_hb = heartbeats.get(&shard.device_id).cloned();
            set.spawn(async move {
                let started = Instant::now();
                let cmd = build_xctest_command(&shard);
                if let Some(ref hb) = shard_hb {
                    hb.pulse();
                }
                let crawl_permit = if hcfg_c.enforce_two_phase {
                    match pm
                        .guard_for(&host_c)
                        .acquire_crawl_for_op("xctest", Duration::from_secs(effective_lock_timeout))
                        .await
                    {
                        Ok(p) => Some(p),
                        Err(e) => {
                            return iosmux_core::XctestShardReport {
                                device_id: shard.device_id,
                                udid: shard.udid,
                                passed: false,
                                tests_run: 0,
                                failures: 1,
                                elapsed_ms: started.elapsed().as_millis() as u64,
                                command: cmd,
                                summary: e.to_string(),
                            };
                        }
                    }
                } else {
                    None
                };
                if let Some(ref hb) = shard_hb {
                    hb.pulse();
                }

                let op_ctx = format!("xctest on `{}`", shard.device_id);
                let exec_cmd = if hcfg_c.transport == HostTransport::Ssh {
                    wrap_xctest_with_cleanup_trap(&cmd)
                } else {
                    cmd.clone()
                };
                let res: Result<String> =
                    run_with_optional_crawl_permit(crawl_permit, &op_ctx, async {
                        if let Some(ref lease) = shard_lease {
                            lease_mgr_c.verify_fencing(
                                &shard.device_id,
                                &lease.owner,
                                lease.fencing_token,
                            )?;
                        }
                        Ok(
                            run_host_shell_with_timeout_secs(&hcfg_c, &exec_cmd, effective_timeout)
                                .await?,
                        )
                    })
                    .await;
                let (passed, summary, tests_run, failures) = match res {
                    Ok(out) => {
                        let xcresult_json = if let Some(ref rb) = shard.result_bundle_path {
                            let summary_cmd = build_xcresulttool_summary_command(rb);
                            run_host_shell_with_timeout_secs(&hcfg_c, &summary_cmd, 30)
                                .await
                                .ok()
                        } else {
                            None
                        };
                        let parsed = parse_test_run_summary(&out, xcresult_json.as_deref(), true);
                        let tail = out
                            .lines()
                            .rev()
                            .take(6)
                            .collect::<Vec<_>>()
                            .into_iter()
                            .rev()
                            .collect::<Vec<_>>()
                            .join("\n");
                        let summary = if parsed.tests_run == 0 {
                            if tail.is_empty() {
                                "FAIL-CLOSED: xcodebuild exited 0 but 0 tests were executed (check -only-testing filter or Swift Testing output)".to_string()
                            } else {
                                format!(
                                    "{tail}\nFAIL-CLOSED: xcodebuild exited 0 but 0 tests were executed"
                                )
                            }
                        } else {
                            tail
                        };
                        (parsed.passed, summary, parsed.tests_run, parsed.failures)
                    }
                    Err(e) => (false, e.to_string(), 0, 1),
                };
                iosmux_core::XctestShardReport {
                    device_id: shard.device_id,
                    udid: shard.udid,
                    passed,
                    tests_run,
                    failures,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    command: cmd,
                    summary,
                }
            });
        }
        let mut reports = Vec::new();
        let mut join_err: Option<anyhow::Error> = None;
        while let Some(r) = set.join_next().await {
            match r {
                Ok(rep) => reports.push(rep),
                Err(e) => {
                    if join_err.is_none() {
                        join_err = Some(anyhow::anyhow!("xctest shard task panicked: {e}"));
                    }
                }
            }
        }
        for hb in heartbeats.values() {
            hb.stop();
        }
        heartbeats.clear();
        for dev_id in &transient_leased_devices {
            let _ = lease_mgr.release(dev_id, Some(&lease_owner), false);
        }
        if let Some(err) = join_err {
            return Err(err);
        }
        if json_mode {
            println!("{}", serde_json::to_string_pretty(&reports)?);
        } else {
            for r in &reports {
                let tag = if r.passed { "PASS" } else { "FAIL" };
                println!(
                    "[{tag}] {} ({}ms): tests={} failures={}",
                    r.device_id, r.elapsed_ms, r.tests_run, r.failures
                );
            }
        }
        if reports.iter().any(|r| !r.passed) {
            bail!("one or more xctest shards failed");
        }
    }

    Ok(())
}

pub async fn cmd_qa(
    cfg: &IosmuxConfig,
    manifest: PathBuf,
    fix: bool,
    no_backup: bool,
    json_mode: bool,
) -> Result<()> {
    let backup = !no_backup;
    let report = iosmux_qa::audit_manifest(&manifest, &cfg.qa, fix, backup)?;
    if json_mode {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("=== iosmux QA Report ===");
        println!("Manifest       : {}", report.manifest_path);
        println!("Elapsed        : {} ms", report.elapsed_ms);
        println!(
            "Screens        : {} raw -> {} clean ({} removed)",
            report.raw_screens, report.clean_screens, report.removed_screens
        );
        println!("Apps w/screens : {}", report.apps_with_screens);
        println!("Missing icons  : {}", report.missing_icons);
        println!("Applied fix    : {} (backup={})", report.fixed, backup);
        if !report.by_device.is_empty() {
            println!("By device      : {:?}", report.by_device);
        }
        if !report.by_mode.is_empty() {
            println!("By mode        : {:?}", report.by_mode);
        }
        if !report.by_reason.is_empty() {
            println!("Reject reasons :");
            for (k, v) in &report.by_reason {
                println!("  - {:<24} {}", k, v);
            }
        }
        if !report.sample_findings.is_empty() {
            println!(
                "Sample findings (showing up to {}):",
                report.sample_findings.len().min(15)
            );
            for f in report.sample_findings.iter().take(15) {
                println!("  - {}/{}: {}", f.slug, f.screen_id, f.reason);
            }
        }
    }

    Ok(())
}

pub async fn cmd_matrix(cfg: &IosmuxConfig, args: Box<MatrixArgs>, json_mode: bool) -> Result<()> {
    let MatrixArgs {
        device_id,
        bundle_id,
        out_dir,
        appearances,
        sizes,
        orientations,
    } = *args;
    let mut seen_ids = std::collections::HashSet::new();
    let ids: Vec<String> = device_id
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .filter(|id| seen_ids.insert(id.clone()))
        .collect();
    if ids.is_empty() {
        bail!("at least one device ID is required");
    }
    let dev_cfgs: Vec<DeviceConfig> = ids
        .iter()
        .map(|id| {
            cfg.resolve_device(id)
                .with_context(|| format!("device `{id}` not found in config"))
        })
        .collect::<Result<Vec<_>>>()?;

    let multi = dev_cfgs.len() > 1;
    let mut tasks = Vec::with_capacity(dev_cfgs.len());
    for dev in dev_cfgs {
        let drv = build_driver(&dev, cfg)?;
        let target_dir = if multi {
            out_dir.join(iosmux_core::sanitize_device_id_for_path(&dev.id))
        } else {
            out_dir.clone()
        };
        let b = bundle_id.clone();
        let app_list = appearances.clone();
        let size_list = sizes.clone();
        let orient_list = orientations.clone();
        let id_str = dev.id.clone();
        tasks.push(tokio::spawn(async move {
            run_matrix_for_device(
                drv,
                &id_str,
                &b,
                &target_dir,
                &app_list,
                &size_list,
                &orient_list,
            )
            .await
        }));
    }

    let mut reports = Vec::with_capacity(tasks.len());
    for t in tasks {
        reports.push(t.await.context("matrix task panicked")??);
    }

    if multi {
        let combined = json!({
            "bundle_id": bundle_id,
            "devices": reports.len(),
            "reports": reports,
        });
        std::fs::create_dir_all(&out_dir)?;
        std::fs::write(
            out_dir.join("matrix-fleet-report.json"),
            serde_json::to_string_pretty(&combined)?,
        )?;
        if json_mode {
            println!("{}", serde_json::to_string_pretty(&combined)?);
        } else {
            for r in &reports {
                print_matrix_human(r);
            }
        }
    } else {
        let report = &reports[0];
        if json_mode {
            println!("{}", serde_json::to_string_pretty(report)?);
        } else {
            print_matrix_human(report);
        }
    }

    Ok(())
}

pub async fn cmd_crawl(cfg: &IosmuxConfig, args: Box<CrawlArgs>, json_mode: bool) -> Result<()> {
    let CrawlArgs {
        device_id,
        bundle_id,
        out_dir,
        max_steps,
        max_screens,
        allow_destructive,
    } = *args;
    let dev = cfg
        .resolve_device(&device_id)
        .with_context(|| format!("device `{device_id}` not found in config"))?;
    let drv = build_driver(&dev, cfg)?;
    let opts = iosmux_core::CrawlOptions {
        bundle_id,
        out_dir: out_dir.clone(),
        max_steps,
        max_screens,
        allow_destructive,
        ..iosmux_core::CrawlOptions::default()
    };
    let report = Arc::new(iosmux_core::crawl_app(drv.as_ref(), &opts).await?);
    let html_path = out_dir.join("crawl-report.html");
    let report_bg = Arc::clone(&report);
    let _ = tokio::task::spawn_blocking(move || {
        std::fs::write(&html_path, iosmux_core::render_crawl_html(&report_bg))
    })
    .await;
    if json_mode {
        println!("{}", serde_json::to_string_pretty(report.as_ref())?);
    } else {
        println!(
            "Crawl finished in {:.1}s: {} unique screens, {} steps, {} HIG errors, {} contrast failures, {} exits",
            report.elapsed_ms as f64 / 1000.0,
            report.unique_screens,
            report.steps_executed,
            report.total_a11y_errors,
            report.total_contrast_failures,
            report.unexpected_exits
        );
        println!("Report: {}", out_dir.join("crawl-report.json").display());
        println!("Graph : {}", out_dir.join("crawl-graph.mmd").display());
    }

    Ok(())
}

pub async fn cmd_trace(
    cfg: &IosmuxConfig,
    device_id: String,
    bundle_id: Option<String>,
    fps_secs: f64,
    json_mode: bool,
) -> Result<()> {
    let dev = cfg
        .resolve_device(&device_id)
        .with_context(|| format!("device `{device_id}` not found in config"))?;
    let drv = build_driver(&dev, cfg)?;
    let snap =
        iosmux_core::capture_telemetry_snapshot(drv.as_ref(), bundle_id.as_deref(), fps_secs).await;
    if json_mode {
        println!("{}", serde_json::to_string_pretty(&snap)?);
    } else {
        println!(
            "=== iosmux trace ({device_id}) · http_err={} · contrast_fail={} · alerts={} ===",
            snap.network_http_errors,
            snap.contrast_findings.len(),
            snap.alerts.len()
        );
        if let Some(ref f) = snap.fps {
            println!(
                "  FPS: {:.1} fps ({} frames, p50={:.1}ms, p90={:.1}ms, jank>33ms={})",
                f.delivered_fps,
                f.frames_delivered,
                f.gap_p50_ms,
                f.gap_p90_ms,
                f.jank_frames_over_33ms
            );
        }
        if let Some(ref h) = snap.screen_health {
            println!(
                "  Screen: dHash={} luma_std={:.1} blank={} spinner={}",
                h.dhash_hex, h.body_luma_std, h.likely_blank, h.likely_loading_spinner
            );
        }
        for a in &snap.alerts {
            println!("  [ALERT] {a}");
        }
    }

    Ok(())
}

pub async fn cmd_shrink(cfg: &IosmuxConfig, args: Box<ShrinkArgs>, json_mode: bool) -> Result<()> {
    let ShrinkArgs {
        device_id,
        flow,
        out,
        keep_prefix,
        max_attempts,
        reset_bundle_id,
        vars,
    } = *args;
    let spec = load_flow_file(&flow)?;
    let mut overrides = std::collections::BTreeMap::new();
    for kv in &vars {
        let (k, v) = kv
            .split_once('=')
            .with_context(|| format!("invalid --var `{kv}` (expected KEY=VALUE)"))?;
        overrides.insert(k.trim().to_string(), v.to_string());
    }
    let dev = cfg
        .resolve_device(&device_id)
        .with_context(|| format!("device `{device_id}` not found in config"))?;
    let drv = build_driver(&dev, cfg)?;
    let opts = ShrinkOptions {
        keep_prefix,
        max_attempts,
        reset_bundle_id,
    };
    let report = shrink_flow_on_driver(drv.as_ref(), &spec, &overrides, &opts).await;
    if let Some(ref out_path) = out {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(out_path, &report.minimal_toml)?;
    }
    if json_mode {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Shrink `{}`: {} -> {} steps (still_fails={}, attempts={})",
            report.flow_name,
            report.original_steps,
            report.minimal_steps,
            report.still_fails,
            report.attempts
        );
        if let Some(ref p) = out {
            println!("Wrote minimized flow -> {}", p.display());
        } else {
            println!("\n{}", report.minimal_toml);
        }
    }

    Ok(())
}

async fn run_flow_on_device_guarded(
    dev: DeviceConfig,
    cfg: Arc<IosmuxConfig>,
    phase_mgr: HostPhaseManager,
    spec: iosmux_core::FlowSpec,
    overrides: std::collections::BTreeMap<String, String>,
    art_dir: Option<PathBuf>,
    wait_lease: u64,
) -> Result<iosmux_core::FlowRunReport> {
    let drv = build_driver(&dev, &cfg)?;
    let crawl_host = drv.host_name().and_then(|h| {
        cfg.hosts
            .get(h)
            .filter(|hc| hc.enforce_two_phase)
            .map(|hc| (h.to_string(), hc.effective_lock_timeout_secs()))
    });

    let lease_mgr = LeaseManager::default_store();
    let owner = LeaseManager::default_owner("iosmux-cli-run");
    let already_held = lease_mgr.list().ok().is_some_and(|leases| {
        leases
            .iter()
            .any(|l| l.device_id == dev.id && l.owner == owner)
    });
    let note = Some(format!("cli:run:{}", spec.name));
    let acquired_lease = if wait_lease > 0 && !already_held && LeaseManager::auto_lease_enabled() {
        Some(
            lease_mgr
                .acquire_wait(
                    &dev.id,
                    &owner,
                    DEFAULT_AUTO_LEASE_TTL_SECS,
                    note,
                    wait_lease.min(3600),
                )
                .await?,
        )
    } else {
        lease_mgr.ensure_auto_lease(&dev.id, &owner, DEFAULT_AUTO_LEASE_TTL_SECS, note)?
    };
    let transient_lease_owner = if !already_held && acquired_lease.is_some() {
        Some(owner.clone())
    } else {
        None
    };

    if let Some(ref lease) = acquired_lease
        && let Err(err) = drv
            .on_lease_acquired(
                &lease.owner,
                DEFAULT_AUTO_LEASE_TTL_SECS,
                &format!("cli:run:{}", spec.name),
            )
            .await
    {
        if let Some(ref transient_owner) = transient_lease_owner {
            let _ = lease_mgr.release(&dev.id, Some(transient_owner), false);
        }
        return Err(err.into());
    }

    let heartbeat_max_idle_secs = crawl_host
        .as_ref()
        .map(|(_, secs)| *secs)
        .unwrap_or(0)
        .saturating_add(
            dev.timeout_secs
                .saturating_mul(spec.steps.len().max(1) as u64),
        )
        .max(DEFAULT_AUTO_LEASE_TTL_SECS * 2);
    let heartbeat = acquired_lease.as_ref().map(|lease| {
        LeaseHeartbeatGuard::start(
            lease_mgr.clone(),
            lease.device_id.clone(),
            lease.owner.clone(),
            lease.fencing_token,
            DEFAULT_AUTO_LEASE_TTL_SECS,
            heartbeat_max_idle_secs,
        )
    });

    let run_res: Result<iosmux_core::FlowRunReport> = async {
        if let Some(ref hb) = heartbeat {
            hb.pulse();
        }
        let crawl_permit = if let Some((ref h, lock_timeout_secs)) = crawl_host {
            Some(
                phase_mgr
                    .guard_for(h)
                    .acquire_crawl_for_op("run", Duration::from_secs(lock_timeout_secs))
                    .await?,
            )
        } else {
            None
        };
        if let Some(ref hb) = heartbeat {
            hb.pulse();
        }

        let op_ctx = format!("run `{}` on `{}`", spec.name, dev.id);
        run_with_optional_crawl_permit(crawl_permit, &op_ctx, async {
            if let Some(ref lease) = acquired_lease {
                lease_mgr.verify_fencing(&dev.id, &lease.owner, lease.fencing_token)?;
            }
            Ok(iosmux_core::run_flow(drv.as_ref(), &spec, &overrides, art_dir.as_deref()).await)
        })
        .await
    }
    .await;

    if let Some(hb) = heartbeat {
        hb.stop();
    }
    if let Some(ref transient_owner) = transient_lease_owner {
        let _ = drv.on_lease_released(transient_owner).await;
        let _ = lease_mgr.release(&dev.id, Some(transient_owner), false);
    }

    run_res
}

#[allow(clippy::too_many_arguments)]
pub async fn cmd_run(
    cfg: &IosmuxConfig,
    phase_mgr: &HostPhaseManager,
    device_id: String,
    flow: PathBuf,
    vars: Vec<String>,
    artifacts: Option<PathBuf>,
    junit: Option<PathBuf>,
    wait_lease: u64,
    json_mode: bool,
) -> Result<()> {
    let spec = iosmux_core::load_flow_file(&flow)?;
    let mut overrides = std::collections::BTreeMap::new();
    for kv in &vars {
        let (k, v) = kv
            .split_once('=')
            .with_context(|| format!("invalid --var `{kv}` (expected KEY=VALUE)"))?;
        overrides.insert(k.trim().to_string(), v.to_string());
    }
    let mut seen_ids = std::collections::HashSet::new();
    let ids: Vec<String> = device_id
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .filter(|id| seen_ids.insert(id.clone()))
        .collect();
    if ids.is_empty() {
        bail!("at least one device ID is required");
    }
    let dev_cfgs: Vec<DeviceConfig> = ids
        .iter()
        .map(|id| {
            cfg.resolve_device(id).with_context(|| {
                format!(
                    "device `{id}` not found in config (ad-hoc simulator syntax: `sim:<host>:<udid>[@iphone|@ipad|@watch|@vision|@tv|@duo]`)"
                )
            })
        })
        .collect::<Result<Vec<_>>>()?;

    let cfg_arc = Arc::new(cfg.clone());
    let mut tasks = Vec::with_capacity(dev_cfgs.len());
    for dev in dev_cfgs {
        let cfg_c = Arc::clone(&cfg_arc);
        let pm_c = phase_mgr.clone();
        let spec_c = spec.clone();
        let ov_c = overrides.clone();
        let art_dir = artifacts.as_ref().map(|base| {
            if ids.len() > 1 {
                base.join(iosmux_core::sanitize_device_id_for_path(&dev.id))
            } else {
                base.clone()
            }
        });
        tasks.push(tokio::spawn(async move {
            run_flow_on_device_guarded(dev, cfg_c, pm_c, spec_c, ov_c, art_dir, wait_lease).await
        }));
    }

    let mut reports = Vec::with_capacity(tasks.len());
    for t in tasks {
        reports.push(t.await.context("flow task panicked")??);
    }

    if let Some(junit_path) = junit {
        if let Some(parent) = junit_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&junit_path, iosmux_core::render_junit_xml(&reports))?;
    }

    let all_passed = reports.iter().all(|r| r.passed);
    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "passed": all_passed,
                "flow": spec.name,
                "devices": reports.len(),
                "reports": reports,
            }))?
        );
    } else {
        for r in &reports {
            println!(
                "Flow `{}` on `{}`: {} ({}/{} passed in {:.2}s)",
                r.flow_name,
                r.device_id,
                if r.passed { "PASS" } else { "FAIL" },
                r.passed_steps,
                r.total_steps,
                r.elapsed_ms as f64 / 1000.0
            );
            for s in &r.steps {
                if !s.passed {
                    println!(
                        "  [FAIL] step {} ({}): {}",
                        s.index,
                        s.name,
                        s.error.as_deref().unwrap_or("")
                    );
                }
            }
        }
    }
    if !all_passed {
        std::process::exit(1);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_auto_renders_multi_device_run_json_and_rejects_unrecognized_json() {
        let dir = std::env::temp_dir().join(format!("iosmux-report-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let multi_json = dir.join("multi-run.json");
        std::fs::write(
            &multi_json,
            serde_json::to_string_pretty(&json!({
                "passed": true,
                "flow": "smoke",
                "devices": 2,
                "reports": [
                    {
                        "flow_name": "smoke",
                        "device_id": "x86sim-local",
                        "passed": true,
                        "total_steps": 1,
                        "passed_steps": 1,
                        "failed_steps": 0,
                        "elapsed_ms": 120,
                        "steps": [{
                            "index": 1,
                            "name": "open",
                            "op": "open",
                            "passed": true,
                            "attempts": 1,
                            "elapsed_ms": 120
                        }]
                    },
                    {
                        "flow_name": "smoke",
                        "device_id": "sim-iphone",
                        "passed": true,
                        "total_steps": 1,
                        "passed_steps": 1,
                        "failed_steps": 0,
                        "elapsed_ms": 180,
                        "steps": [{
                            "index": 1,
                            "name": "open",
                            "op": "open",
                            "passed": true,
                            "attempts": 1,
                            "elapsed_ms": 180
                        }]
                    }
                ]
            }))
            .unwrap(),
        )
        .unwrap();

        let (out_path, kind, bytes) = generate_report_file(&multi_json, None).unwrap();
        assert_eq!(kind, "flow-multi");
        assert!(bytes > 200);
        let html = std::fs::read_to_string(&out_path).unwrap();
        assert!(html.contains("x86sim-local"));
        assert!(html.contains("sim-iphone"));
        assert!(!html.contains("iosmux QA Matrix — unknown"));

        let bad_json = dir.join("unknown.json");
        std::fs::write(&bad_json, r#"{"hello":"world"}"#).unwrap();
        let err = generate_report_file(&bad_json, None).unwrap_err();
        assert!(err.to_string().contains("unrecognized report JSON"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sanitize_device_id_for_path_preserves_safe_ids_and_cleans_adhoc_targets() {
        assert_eq!(
            iosmux_core::sanitize_device_id_for_path("sim-iphone"),
            "sim-iphone"
        );
        assert_eq!(
            iosmux_core::sanitize_device_id_for_path(
                "sim:macbox:AAAAAAAA-1111-2222-3333-444444444444@ipad"
            ),
            "sim-macbox-AAAAAAAA-1111-2222-3333-444444444444-ipad"
        );
        assert_eq!(iosmux_core::sanitize_device_id_for_path(".."), "device");
        assert_eq!(iosmux_core::sanitize_device_id_for_path(""), "device");
    }
}
