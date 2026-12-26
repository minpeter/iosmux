//! Device interaction, inspection, streaming, preview, and `x86sim` management subcommands.

use std::collections::{BTreeMap, HashMap};
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use image::codecs::jpeg::JpegEncoder;
use image::{ExtendedColorType, ImageEncoder};
use iosmux_core::lease::{DEFAULT_AUTO_LEASE_TTL_SECS, LeaseHeartbeatGuard};
use iosmux_core::{
    A11ySettings, AppArtifact, Appearance, BiometricAction, BiometricKind, DeviceConfig,
    DeviceOrientation, DynamicTypeSize, HardwareAction, HealthStatus, HostConfig, HostPhaseManager,
    HostTransport, IosDriver, IosmuxConfig, KeyAction, LaunchOptions, LeaseManager, LocationSpec,
    PreflightSeverity, PreflightStatus, PrivacyAction, RouteRequest, ScrollDir, StatusBarSpec,
    TapTarget, TaskRouter, apply_ecosystem_installs, build_peek_command, build_prefire_command,
    build_serve_sim_command, build_simless_command, build_simslim_auto_report_command,
    build_tapflow_command, build_webkit_proxy_command, build_xcode_mcp_preview_command_v2,
    collect_local_preflight_probe, downscale_rgb, evaluate_host_preflight, evaluate_memory_gate,
    parse_simslim_auto_report, plan_ecosystem_installs, preview_tier_info,
    probe_ecosystem_multi_host, probe_http_get_text, read_local_linux_memory, render_som_overlay,
    run_command_vec, spawn_background_command,
};
use iosmux_driver_sim::SimDriver;
use iosmux_driver_x86sim::X86SimDriver;
use serde_json::{Value, json};
use tokio::process::Command;
use tokio::task::JoinSet;

use crate::cli::{
    DeviceAction, DoctorArgs, ExecAction, PoolAction, PreviewAction, RuntimeAction, SavedAction,
    X86simAction,
};
use crate::drivers::{
    build_driver, build_drivers, resolve_x86sim_binary, run_doctor_reports,
    run_with_optional_crawl_permit, yes_no,
};

pub fn exec_action_is_read_only(action: &ExecAction) -> bool {
    match action {
        ExecAction::Ax { .. }
        | ExecAction::WaitStill { .. }
        | ExecAction::WaitFor { .. }
        | ExecAction::Assert { .. }
        | ExecAction::Logs { .. }
        | ExecAction::Screenshot { .. }
        | ExecAction::ClipboardGet
        | ExecAction::ListApps
        | ExecAction::AppState { .. }
        | ExecAction::Crashes { .. }
        | ExecAction::Audit { .. }
        | ExecAction::Fps { .. }
        | ExecAction::DefaultsRead { .. }
        | ExecAction::ElementAt { .. } => true,
        ExecAction::Alert { action, .. } => action.eq_ignore_ascii_case("status"),
        ExecAction::Prepare
        | ExecAction::Install { .. }
        | ExecAction::Open { .. }
        | ExecAction::Terminate { .. }
        | ExecAction::Tap { .. }
        | ExecAction::TapRef { .. }
        | ExecAction::TapText { .. }
        | ExecAction::Type { .. }
        | ExecAction::Key { .. }
        | ExecAction::Scroll { .. }
        | ExecAction::OpenUrl { .. }
        | ExecAction::Recover
        | ExecAction::Appearance { .. }
        | ExecAction::LongPress { .. }
        | ExecAction::Rotate { .. }
        | ExecAction::Hardware { .. }
        | ExecAction::ContentSize { .. }
        | ExecAction::A11y { .. }
        | ExecAction::StatusBar { .. }
        | ExecAction::Privacy { .. }
        | ExecAction::Biometric { .. }
        | ExecAction::Push { .. }
        | ExecAction::Location { .. }
        | ExecAction::ClipboardSet { .. }
        | ExecAction::AxAction { .. }
        | ExecAction::Uninstall { .. }
        | ExecAction::Clone { .. }
        | ExecAction::Erase
        | ExecAction::Park
        | ExecAction::DefaultsWrite { .. }
        | ExecAction::DefaultsDelete { .. }
        | ExecAction::TrustCert { .. }
        | ExecAction::Condition { .. }
        | ExecAction::EdgeSwipe { .. }
        | ExecAction::KeyCombo { .. }
        | ExecAction::Stop => false,
    }
}

fn exec_action_label(action: &ExecAction) -> &'static str {
    match action {
        ExecAction::Prepare => "prepare",
        ExecAction::Install { .. } => "install",
        ExecAction::Open { .. } => "open",
        ExecAction::Terminate { .. } => "terminate",
        ExecAction::Ax { .. } => "ax",
        ExecAction::Tap { .. } => "tap",
        ExecAction::TapRef { .. } => "tap_ref",
        ExecAction::TapText { .. } => "tap_text",
        ExecAction::Type { .. } => "type",
        ExecAction::Key { .. } => "key",
        ExecAction::Scroll { .. } => "scroll",
        ExecAction::OpenUrl { .. } => "open_url",
        ExecAction::WaitStill { .. } => "wait_still",
        ExecAction::WaitFor { .. } => "wait_for",
        ExecAction::Assert { .. } => "assert",
        ExecAction::Logs { .. } => "logs",
        ExecAction::Recover => "recover",
        ExecAction::Screenshot { .. } => "screenshot",
        ExecAction::Appearance { .. } => "appearance",
        ExecAction::LongPress { .. } => "long_press",
        ExecAction::Rotate { .. } => "rotate",
        ExecAction::Hardware { .. } => "hardware",
        ExecAction::ContentSize { .. } => "content_size",
        ExecAction::A11y { .. } => "a11y",
        ExecAction::StatusBar { .. } => "status_bar",
        ExecAction::Privacy { .. } => "privacy",
        ExecAction::Biometric { .. } => "biometric",
        ExecAction::Push { .. } => "push",
        ExecAction::Location { .. } => "location",
        ExecAction::ClipboardSet { .. } => "clipboard_set",
        ExecAction::ClipboardGet => "clipboard_get",
        ExecAction::Alert { .. } => "alert",
        ExecAction::AxAction { .. } => "ax_action",
        ExecAction::ListApps => "list_apps",
        ExecAction::Uninstall { .. } => "uninstall",
        ExecAction::AppState { .. } => "app_state",
        ExecAction::Crashes { .. } => "crashes",
        ExecAction::Audit { .. } => "audit",
        ExecAction::Fps { .. } => "fps",
        ExecAction::Clone { .. } => "clone",
        ExecAction::Erase => "erase",
        ExecAction::Park => "park",
        ExecAction::DefaultsRead { .. } => "defaults_read",
        ExecAction::DefaultsWrite { .. } => "defaults_write",
        ExecAction::DefaultsDelete { .. } => "defaults_delete",
        ExecAction::TrustCert { .. } => "trust_cert",
        ExecAction::ElementAt { .. } => "element_at",
        ExecAction::Condition { .. } => "condition",
        ExecAction::EdgeSwipe { .. } => "edge_swipe",
        ExecAction::KeyCombo { .. } => "key_combo",
        ExecAction::Stop => "stop",
    }
}

async fn acquire_exec_lease(
    lease_mgr: &LeaseManager,
    device_id: &str,
    owner: &str,
    action_label: &str,
    wait_lease: u64,
) -> Result<(Option<String>, Option<iosmux_core::DeviceLease>)> {
    let already_held = lease_mgr.list().ok().is_some_and(|leases| {
        leases
            .iter()
            .any(|l| l.device_id == device_id && l.owner == owner)
    });
    let note = Some(format!("cli:exec:{action_label}"));
    let acquired = if wait_lease > 0 && !already_held && LeaseManager::auto_lease_enabled() {
        Some(
            lease_mgr
                .acquire_wait(
                    device_id,
                    owner,
                    DEFAULT_AUTO_LEASE_TTL_SECS,
                    note,
                    wait_lease.min(3600),
                )
                .await?,
        )
    } else {
        lease_mgr.ensure_auto_lease(device_id, owner, DEFAULT_AUTO_LEASE_TTL_SECS, note)?
    };
    let to_release = if !already_held && acquired.is_some() {
        Some(owner.to_string())
    } else {
        None
    };
    Ok((to_release, acquired))
}

async fn exec_single_device(
    dev: &DeviceConfig,
    cfg: &IosmuxConfig,
    phase_mgr: &HostPhaseManager,
    action: &ExecAction,
    wait_lease: u64,
    json_mode: bool,
) -> Result<Value> {
    let drv = build_driver(dev, cfg)?;
    let action_label = exec_action_label(action);
    let crawl_host = drv.host_name().and_then(|h| {
        cfg.hosts
            .get(h)
            .filter(|hc| hc.enforce_two_phase)
            .map(|hc| (h.to_string(), hc.effective_lock_timeout_secs()))
    });

    let lease_mgr = LeaseManager::default_store();
    let (transient_lease_owner, acquired_lease) = if !exec_action_is_read_only(action) {
        let owner = LeaseManager::default_owner("iosmux-cli");
        let (to_release, acquired) =
            acquire_exec_lease(&lease_mgr, &dev.id, &owner, action_label, wait_lease).await?;
        if let Some(ref lease) = acquired
            && let Err(err) = drv
                .on_lease_acquired(
                    &lease.owner,
                    DEFAULT_AUTO_LEASE_TTL_SECS,
                    &format!("cli:exec:{action_label}"),
                )
                .await
        {
            if let Some(ref transient_owner) = to_release {
                let _ = lease_mgr.release(&dev.id, Some(transient_owner), false);
            }
            return Err(err.into());
        }
        (to_release, acquired)
    } else {
        (None, None)
    };

    let heartbeat_max_idle_secs = crawl_host
        .as_ref()
        .map(|(_, secs)| *secs)
        .unwrap_or(0)
        .max(dev.timeout_secs)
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

    let exec_res: Result<Value> = async {
        if let Some(ref hb) = heartbeat {
            hb.pulse();
        }
        let crawl_permit = if let Some((ref h, lock_timeout_secs)) = crawl_host {
            Some(
                phase_mgr
                    .guard_for(h)
                    .acquire_crawl_for_op(
                        &format!("exec:{action_label}"),
                        Duration::from_secs(lock_timeout_secs),
                    )
                    .await?,
            )
        } else {
            None
        };
        if let Some(ref hb) = heartbeat {
            hb.pulse();
        }

        let op_ctx = format!("exec:{action_label} on `{}`", dev.id);
        run_with_optional_crawl_permit(crawl_permit, &op_ctx, async {
            if let Some(ref lease) = acquired_lease {
                lease_mgr.verify_fencing(&dev.id, &lease.owner, lease.fencing_token)?;
            }
            exec_single_device_action(drv.as_ref(), dev, action, json_mode).await
        })
        .await
    }
    .await;

    if let Some(hb) = heartbeat {
        hb.stop();
    }
    if let Some(ref owner) = transient_lease_owner {
        let _ = drv.on_lease_released(owner).await;
        let _ = lease_mgr.release(&dev.id, Some(owner), false);
    }

    exec_res
}

async fn exec_single_device_action(
    drv: &dyn IosDriver,
    dev: &DeviceConfig,
    action: &ExecAction,
    json_mode: bool,
) -> Result<Value> {
    let device_id = dev.id.as_str();
    match action {
        ExecAction::Prepare => {
            drv.prepare().await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "prepare" }))
        }
        ExecAction::Install { target } => {
            let bid = drv.install(&AppArtifact::parse(target)).await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "install", "bundle_id": bid }))
        }
        ExecAction::Open {
            bundle_id,
            args,
            env,
            terminate_existing,
        } => {
            if args.is_empty() && env.is_empty() && !*terminate_existing {
                drv.open(bundle_id).await?;
                Ok(json!({
                    "ok": true,
                    "device_id": device_id,
                    "action": "open",
                    "bundle_id": bundle_id
                }))
            } else {
                let mut env_map = BTreeMap::new();
                for kv in env {
                    let (k, v) = kv
                        .split_once('=')
                        .with_context(|| format!("invalid --env `{kv}` (expected KEY=VALUE)"))?;
                    let key = k.trim();
                    if key.is_empty() {
                        bail!("invalid --env `{kv}` (empty variable name)");
                    }
                    env_map.insert(key.to_string(), v.to_string());
                }
                let opts = LaunchOptions {
                    args: args.clone(),
                    env: env_map,
                    terminate_running: *terminate_existing,
                };
                drv.launch_app(bundle_id, &opts).await?;
                Ok(json!({
                    "ok": true,
                    "device_id": device_id,
                    "action": "open",
                    "bundle_id": bundle_id,
                    "args": args,
                    "env_keys": opts.env.keys().collect::<Vec<_>>(),
                    "terminate_existing": terminate_existing,
                }))
            }
        }
        ExecAction::Terminate { bundle_id } => {
            drv.terminate(bundle_id).await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "terminate", "bundle_id": bundle_id }),
            )
        }
        ExecAction::Ax {
            all,
            limit,
            interactive,
            split_detail,
        } => {
            let mut snap = drv.snapshot_ax().await?;
            if *split_detail {
                let cutoff = snap.point_width * dev.split_view_detail_x_ratio;
                snap.nodes.retain(|n| n.frame.x >= cutoff);
                snap = snap.finalize();
            }
            if json_mode {
                Ok(serde_json::to_value(&snap)?)
            } else {
                let max_nodes = if *all { None } else { Some(*limit) };
                Ok(json!({
                    "device_id": device_id,
                    "compact": snap.to_compact_text(*interactive, max_nodes),
                    "rev": snap.rev,
                    "nodes": snap.nodes.len(),
                }))
            }
        }
        ExecAction::Tap { x, y } => {
            drv.tap(*x, *y).await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "tap", "x": x, "y": y }))
        }
        ExecAction::TapRef { ref_id } => {
            drv.tap_target(&TapTarget::Ref {
                ref_id: ref_id.clone(),
            })
            .await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "tap_ref", "ref_id": ref_id }))
        }
        ExecAction::TapText { label } => {
            drv.tap_target(&TapTarget::Text {
                query: label.clone(),
            })
            .await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "tap_text", "label": label }))
        }
        ExecAction::Type { text, secret } => {
            drv.type_text(text, *secret).await?;
            Ok(json!({
                "ok": true,
                "device_id": device_id,
                "action": "type",
                "chars": text.chars().count(),
                "secret": secret,
            }))
        }
        ExecAction::Key { key } => {
            let k = KeyAction::parse(key);
            drv.press_key(&k).await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "key", "key": k }))
        }
        ExecAction::Scroll { direction, ratio } => {
            let d: ScrollDir = (*direction).into();
            drv.scroll(d, *ratio).await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "scroll", "direction": d, "ratio": ratio }),
            )
        }
        ExecAction::OpenUrl { url } => {
            drv.open_url(url).await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "open_url", "url": url }))
        }
        ExecAction::WaitStill { timeout_secs } => {
            let res = drv.wait_still(*timeout_secs).await?;
            Ok(serde_json::to_value(res)?)
        }
        ExecAction::WaitFor {
            text,
            gone,
            timeout,
            poll_ms,
        } => {
            let start = Instant::now();
            let deadline = start + Duration::from_secs((*timeout).max(1));
            let needle = text.to_ascii_lowercase();
            loop {
                let snap = drv.snapshot_ax().await?;
                let found = snap.nodes.iter().find(|n| {
                    n.label.to_ascii_lowercase().contains(&needle)
                        || n.value
                            .as_deref()
                            .is_some_and(|v| v.to_ascii_lowercase().contains(&needle))
                });
                let matched = if *gone {
                    found.is_none()
                } else {
                    found.is_some()
                };
                if matched {
                    return Ok(json!({
                        "ok": true,
                        "matched": true,
                        "gone": gone,
                        "device_id": device_id,
                        "elapsed_ms": start.elapsed().as_millis() as u64,
                        "rev": snap.rev,
                        "screen_identity": snap.screen_identity,
                    }));
                }
                if Instant::now() >= deadline {
                    bail!(
                        "wait-for `{text}` (gone={gone}) timed out after {timeout}s on `{device_id}` (last screen: {})",
                        snap.screen_identity
                    );
                }
                tokio::time::sleep(Duration::from_millis((*poll_ms).clamp(50, 5000))).await;
            }
        }
        ExecAction::Assert {
            contains,
            not_contains,
            screen_id,
        } => {
            let snap = drv.snapshot_ax().await?;
            let mut failures: Vec<String> = Vec::new();
            for needle in contains {
                let nl = needle.to_ascii_lowercase();
                let present = snap.nodes.iter().any(|n| {
                    n.label.to_ascii_lowercase().contains(&nl)
                        || n.value
                            .as_deref()
                            .is_some_and(|v| v.to_ascii_lowercase().contains(&nl))
                });
                if !present {
                    failures.push(format!("missing expected text: \"{needle}\""));
                }
            }
            for needle in not_contains {
                let nl = needle.to_ascii_lowercase();
                let present = snap.nodes.iter().any(|n| {
                    n.label.to_ascii_lowercase().contains(&nl)
                        || n.value
                            .as_deref()
                            .is_some_and(|v| v.to_ascii_lowercase().contains(&nl))
                });
                if present {
                    failures.push(format!("unexpected text present: \"{needle}\""));
                }
            }
            if let Some(sid) = screen_id
                && !snap
                    .screen_identity
                    .to_ascii_lowercase()
                    .contains(&sid.to_ascii_lowercase())
            {
                failures.push(format!(
                    "screen_identity `{}` did not match `{sid}`",
                    snap.screen_identity
                ));
            }
            if !failures.is_empty() {
                bail!(
                    "UI assertion failed on `{device_id}` ({}): {}",
                    snap.screen_identity,
                    failures.join("; ")
                );
            }
            Ok(json!({
                "ok": true,
                "passed": true,
                "device_id": device_id,
                "rev": snap.rev,
                "screen_identity": snap.screen_identity,
            }))
        }
        ExecAction::Logs { bundle_id, lines } => {
            let text = drv.logs(bundle_id.as_deref(), *lines).await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "logs", "logs": text }))
        }
        ExecAction::Recover => {
            let res = drv.recover().await?;
            Ok(serde_json::to_value(res)?)
        }
        ExecAction::Screenshot { out, annotate } => {
            if *annotate {
                let (snap_res, rgb_res) = tokio::join!(drv.snapshot_ax(), drv.screenshot_rgb());
                let snap = snap_res?;
                let rgb_frame = match rgb_res {
                    Ok(Some(f)) => Some(f),
                    _ => None,
                };
                let fallback_path = if rgb_frame.is_none() {
                    Some(drv.screenshot(out).await?.path)
                } else {
                    None
                };
                let out_path = out.clone();
                let nodes_len = snap.nodes.len();
                let (width, height, bytes) =
                    tokio::task::spawn_blocking(move || -> anyhow::Result<(u32, u32, u64)> {
                        let frame = match rgb_frame {
                            Some(f) => f,
                            None => {
                                let p = fallback_path.expect("fallback screenshot path");
                                let img = image::open(&p)?.to_rgb8();
                                iosmux_core::RgbFrame {
                                    width: img.width(),
                                    height: img.height(),
                                    rgb: img.into_raw(),
                                }
                            }
                        };
                        let mut annotated = frame.rgb;
                        render_som_overlay(frame.width, frame.height, &mut annotated, &snap, false);
                        if let Some(parent) = out_path.parent()
                            && !parent.as_os_str().is_empty()
                        {
                            std::fs::create_dir_all(parent)?;
                        }
                        let is_png = out_path
                            .extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("png"));
                        if is_png {
                            use image::ImageEncoder;
                            use image::codecs::png::{CompressionType, FilterType, PngEncoder};
                            let file = std::fs::File::create(&out_path)?;
                            let writer = std::io::BufWriter::new(file);
                            let enc = PngEncoder::new_with_quality(
                                writer,
                                CompressionType::Fast,
                                FilterType::Sub,
                            );
                            enc.write_image(
                                &annotated,
                                frame.width,
                                frame.height,
                                image::ExtendedColorType::Rgb8,
                            )?;
                        } else {
                            let img =
                                image::RgbImage::from_raw(frame.width, frame.height, annotated)
                                    .context("invalid RGB buffer for annotated screenshot")?;
                            img.save(&out_path)?;
                        }
                        let bytes = std::fs::metadata(&out_path)?.len();
                        Ok((frame.width, frame.height, bytes))
                    })
                    .await
                    .context("annotated screenshot task join failed")??;
                Ok(json!({
                    "path": out,
                    "width": width,
                    "height": height,
                    "bytes": bytes,
                    "annotated": true,
                    "nodes": nodes_len,
                }))
            } else {
                let meta = drv.screenshot(out).await?;
                Ok(serde_json::to_value(meta)?)
            }
        }
        ExecAction::Appearance { mode } => {
            let m: Appearance = (*mode).into();
            drv.set_appearance(m).await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "appearance", "mode": m }))
        }
        ExecAction::LongPress { target, ms } => {
            let tgt = if target.starts_with('@') {
                TapTarget::Ref {
                    ref_id: target.clone(),
                }
            } else if let Some((xs, ys)) = target.split_once(',')
                && let (Ok(x), Ok(y)) = (xs.trim().parse::<f32>(), ys.trim().parse::<f32>())
            {
                TapTarget::Point { x, y }
            } else {
                TapTarget::Text {
                    query: target.clone(),
                }
            };
            drv.long_press(&tgt, *ms).await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "long_press", "target": target, "ms": ms }),
            )
        }
        ExecAction::Rotate { orientation } => {
            let o = DeviceOrientation::parse_str(orientation)
                .with_context(|| format!("invalid orientation `{orientation}`"))?;
            drv.set_orientation(o).await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "rotate", "orientation": o }))
        }
        ExecAction::Hardware { action } => {
            let hw = HardwareAction::parse_str(action)
                .with_context(|| format!("invalid hardware action `{action}`"))?;
            drv.hardware_action(hw).await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "hardware", "hardware_action": hw }),
            )
        }
        ExecAction::ContentSize { size } => {
            let cs = DynamicTypeSize::parse_str(size)
                .with_context(|| format!("invalid Dynamic Type size `{size}`"))?;
            drv.set_content_size(cs).await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "content_size", "size": cs.as_simctl_arg() }),
            )
        }
        ExecAction::A11y {
            increase_contrast,
            reduce_transparency,
            reduce_motion,
        } => {
            let settings = A11ySettings {
                increase_contrast: *increase_contrast,
                reduce_transparency: *reduce_transparency,
                reduce_motion: *reduce_motion,
            };
            drv.set_a11y_settings(&settings).await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "a11y", "settings": settings }),
            )
        }
        ExecAction::StatusBar {
            clear,
            time,
            data_network,
            wifi_bars,
            cellular_bars,
            battery_level,
            battery_state,
            operator_name,
        } => {
            let spec = StatusBarSpec {
                clear: *clear,
                time: time.clone(),
                data_network: data_network.clone(),
                wifi_bars: *wifi_bars,
                cellular_bars: *cellular_bars,
                battery_state: battery_state.clone(),
                battery_level: *battery_level,
                operator_name: operator_name.clone(),
            };
            drv.set_status_bar(&spec).await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "status_bar", "spec": spec }))
        }
        ExecAction::Privacy {
            action,
            service,
            bundle_id,
        } => {
            let act = PrivacyAction::parse_str(action).with_context(|| {
                format!("invalid privacy action `{action}` (use grant|revoke|reset)")
            })?;
            drv.privacy(act, service, bundle_id.as_deref()).await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "privacy", "privacy_action": act, "service": service, "bundle_id": bundle_id }),
            )
        }
        ExecAction::Biometric { action, kind } => {
            let act = BiometricAction::parse_str(action).with_context(|| {
                format!("invalid biometric action `{action}` (use enroll|unenroll|match|nomatch)")
            })?;
            let k = BiometricKind::parse_str(kind).with_context(|| {
                format!("invalid biometric kind `{kind}` (use face|touch|optic)")
            })?;
            drv.biometric(act, k).await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "biometric", "biometric_action": act, "kind": k }),
            )
        }
        ExecAction::Push {
            bundle_id,
            payload_json,
        } => {
            let payload: Value = serde_json::from_str(payload_json)
                .with_context(|| "invalid JSON for `push` payload")?;
            drv.push_notification(bundle_id, &payload).await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "push", "bundle_id": bundle_id }),
            )
        }
        ExecAction::Location {
            set,
            clear,
            scenario,
        } => {
            let spec = if *clear {
                LocationSpec::Clear
            } else if let Some(sc) = scenario {
                LocationSpec::Scenario { name: sc.clone() }
            } else if let Some(coords) = set {
                let (la, lo) = coords
                    .split_once(',')
                    .with_context(|| format!("invalid lat,lon `{coords}`"))?;
                let lat: f64 = la.trim().parse().context("invalid latitude")?;
                let lon: f64 = lo.trim().parse().context("invalid longitude")?;
                LocationSpec::Point { lat, lon }
            } else {
                bail!("location requires --set <lat,lon>, --scenario <name>, or --clear");
            };
            drv.set_location(&spec).await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "location", "spec": spec }))
        }
        ExecAction::ClipboardSet { text } => {
            drv.clipboard_set(text).await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "clipboard_set", "chars": text.chars().count() }),
            )
        }
        ExecAction::ClipboardGet => {
            let text = drv.clipboard_get().await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "clipboard_get", "text": text }),
            )
        }
        ExecAction::Alert {
            action,
            label,
            confirm_risky,
        } => {
            let res = drv
                .handle_alert(action, label.as_deref(), *confirm_risky)
                .await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "alert", "result": res }))
        }
        ExecAction::AxAction { target, action } => {
            let parsed_target = if target.trim().starts_with('@') {
                TapTarget::Ref {
                    ref_id: target.trim().to_string(),
                }
            } else {
                TapTarget::Text {
                    query: target.trim().to_string(),
                }
            };
            let res = drv.ax_action(&parsed_target, action).await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "ax_action", "result": res }))
        }
        ExecAction::ListApps => {
            let apps = drv.list_apps().await?;
            Ok(json!({ "ok": true, "device_id": device_id, "count": apps.len(), "apps": apps }))
        }
        ExecAction::Uninstall { bundle_id } => {
            drv.uninstall(bundle_id).await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "uninstall", "bundle_id": bundle_id }),
            )
        }
        ExecAction::AppState { bundle_id } => {
            let st = drv.app_state(bundle_id.as_deref()).await?;
            Ok(json!({ "ok": true, "device_id": device_id, "state": st }))
        }
        ExecAction::Crashes { bundle_id, limit } => {
            let cr = drv.crashes(bundle_id.as_deref(), *limit).await?;
            Ok(json!({ "ok": true, "device_id": device_id, "crashes": cr }))
        }
        ExecAction::Audit { dynamic_type } => {
            let rep = drv.ax_audit(*dynamic_type).await?;
            Ok(serde_json::to_value(rep)?)
        }
        ExecAction::Fps { secs } => {
            let rep = drv.profile_fps(*secs).await?;
            Ok(serde_json::to_value(rep)?)
        }
        ExecAction::Clone { new_name } => {
            let created = drv.clone_device(new_name).await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "clone", "created": created }))
        }
        ExecAction::Erase => {
            drv.erase_device().await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "erase" }))
        }
        ExecAction::Park => {
            drv.park().await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "park" }))
        }
        ExecAction::DefaultsRead { bundle_id, key } => {
            let val = drv.defaults_read(bundle_id, key.as_deref()).await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "defaults_read", "defaults": val }),
            )
        }
        ExecAction::DefaultsWrite {
            bundle_id,
            key,
            value,
            value_type,
        } => {
            drv.defaults_write(bundle_id, key, value, value_type.as_deref())
                .await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "defaults_write", "bundle_id": bundle_id, "key": key }),
            )
        }
        ExecAction::DefaultsDelete { bundle_id, key } => {
            drv.defaults_delete(bundle_id, key).await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "defaults_delete", "bundle_id": bundle_id, "key": key }),
            )
        }
        ExecAction::TrustCert { cert } => {
            drv.trust_cert(cert).await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "trust_cert", "cert": cert }))
        }
        ExecAction::ElementAt { x, y } => {
            let snap = drv.snapshot_ax().await?;
            let node = snap.node_at_point(*x, *y).cloned();
            Ok(json!({
                "ok": true,
                "device_id": device_id,
                "action": "element_at",
                "x": x,
                "y": y,
                "found": node.is_some(),
                "node": node,
            }))
        }
        ExecAction::Condition { condition } => {
            let cond = iosmux_core::DeviceCondition::parse_str(condition).with_context(|| {
                format!("invalid condition `{condition}` (use network_3g|network_lte|network_very_bad|network_loss100|network_wifi|thermal_fair|thermal_serious|thermal_critical|low_power_on|low_power_off|reset)")
            })?;
            drv.set_condition(cond).await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "condition", "condition": cond.as_str() }),
            )
        }
        ExecAction::EdgeSwipe { edge } => {
            let kind = iosmux_core::EdgeSwipeKind::parse_str(edge).with_context(|| {
                format!("invalid edge swipe `{edge}` (use control_center|notification_center|back_edge|home_indicator)")
            })?;
            drv.edge_swipe(kind).await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "edge_swipe", "edge": kind.as_str() }),
            )
        }
        ExecAction::KeyCombo { combo } => {
            let keys: Vec<String> = combo
                .split('+')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            drv.key_combo(&keys).await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "key_combo", "keys": keys }))
        }
        ExecAction::Stop => {
            drv.force_stop().await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "stop" }))
        }
    }
}

fn print_exec_human(device_id: &str, action: &ExecAction, val: &Value) {
    match action {
        ExecAction::Ax { .. } => {
            if let Some(c) = val.get("compact").and_then(Value::as_str) {
                println!("[{device_id}] {c}");
            } else {
                println!("{}", serde_json::to_string_pretty(val).unwrap_or_default());
            }
        }
        ExecAction::Logs { .. } => {
            if let Some(l) = val.get("logs").and_then(Value::as_str) {
                println!("{l}");
            }
        }
        ExecAction::Screenshot { .. } => {
            println!(
                "[{device_id}] Captured {} ({}x{}, {} bytes)",
                val["path"].as_str().unwrap_or("-"),
                val["width"].as_u64().unwrap_or(0),
                val["height"].as_u64().unwrap_or(0),
                val["bytes"].as_u64().unwrap_or(0),
            );
        }
        ExecAction::WaitStill { .. } => {
            println!(
                "[{device_id}] settled={} moved={} elapsed={}ms ({})",
                val["settled"].as_bool().unwrap_or(false),
                val["moved"].as_bool().unwrap_or(false),
                val["elapsed_ms"].as_u64().unwrap_or(0),
                val["detail"].as_str().unwrap_or(""),
            );
        }
        ExecAction::Recover => {
            println!(
                "[{device_id}] recovered={} method={} elapsed={}ms ({})",
                val["recovered"].as_bool().unwrap_or(false),
                val["method"].as_str().unwrap_or("-"),
                val["elapsed_ms"].as_u64().unwrap_or(0),
                val["detail"].as_str().unwrap_or(""),
            );
        }
        _ => {
            println!("[{device_id}] OK: {}", val);
        }
    }
}

pub async fn cmd_devices(
    cfg: &IosmuxConfig,
    cfg_path: Option<&Path>,
    all: bool,
    json_mode: bool,
) -> Result<()> {
    let drivers = build_drivers(cfg, all)?;
    if json_mode {
        let rows: Vec<_> = drivers
            .iter()
            .map(|d| {
                json!({
                    "id": d.id(),
                    "kind": d.kind(),
                    "host": d.host_name(),
                    "capabilities": d.capabilities(),
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "config": cfg_path,
                "devices": rows,
            }))?
        );
    } else if drivers.is_empty() {
        println!(
            "No enabled devices configured (config: {}). Run `iosmux init` or pass --all.",
            cfg_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "<none>".into())
        );
    } else {
        if let Some(p) = &cfg_path {
            eprintln!("[config: {}]", p.display());
        }
        println!(
            "{:<18} {:<16} {:<10} {:<6} {:<6} {:<6} {:<8}",
            "ID", "KIND", "HOST", "SRC", "IPA", "AX", "ZERO-WDA"
        );
        println!("{}", "-".repeat(78));
        for d in &drivers {
            let c = d.capabilities();
            println!(
                "{:<18} {:<16} {:<10} {:<6} {:<6} {:<6} {:<8}",
                d.id(),
                format!("{:?}", d.kind()),
                d.host_name().unwrap_or("-"),
                yes_no(c.supports_source_build),
                yes_no(c.supports_arm64_ipa),
                yes_no(c.native_ax_tree),
                yes_no(c.zero_wda),
            );
        }
    }

    Ok(())
}

async fn probe_local_tool_version(binary_path: &str) -> Option<String> {
    let out = tokio::time::timeout(
        Duration::from_secs(3),
        Command::new(binary_path).arg("--version").output(),
    )
    .await
    .ok()?
    .ok()?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let combined = format!("{stdout}\n{stderr}");
    let trimmed = combined.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(target_os = "macos")]
fn stat_macos_coresimulator() -> Option<(u32, String, u32)> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata("/Library/Developer/CoreSimulator").ok()?;
    let uid = meta.uid();
    let gid = meta.gid();
    let group_name = if gid == 0 {
        "wheel".to_string()
    } else {
        gid.to_string()
    };
    let mode = meta.mode() & 0o7777;
    Some((uid, group_name, mode))
}

#[cfg(not(target_os = "macos"))]
fn stat_macos_coresimulator() -> Option<(u32, String, u32)> {
    None
}

async fn collect_and_evaluate_preflight(
    cfg: &IosmuxConfig,
    all: bool,
) -> Result<iosmux_core::HostPreflightReport> {
    let cfg_for_probe = cfg.clone();
    let mut probe =
        tokio::task::spawn_blocking(move || collect_local_preflight_probe(&cfg_for_probe, all))
            .await
            .context("host preflight probe task failed")?;

    let mitmdump_bin = probe
        .binaries
        .get("mitmdump")
        .and_then(|v| v.as_deref())
        .map(ToOwned::to_owned);
    let xtool_bin = probe
        .binaries
        .get("xtool")
        .and_then(|v| v.as_deref())
        .map(ToOwned::to_owned);

    let (mitmdump_ver, xtool_ver) = tokio::join!(
        async {
            match mitmdump_bin.as_deref() {
                Some(path) => probe_local_tool_version(path).await,
                None => None,
            }
        },
        async {
            match xtool_bin.as_deref() {
                Some(path) => probe_local_tool_version(path).await,
                None => None,
            }
        }
    );

    if probe.mitmdump_version_output.is_none() {
        probe.mitmdump_version_output = mitmdump_ver;
    }
    if probe.xtool_version.is_none() {
        probe.xtool_version = xtool_ver;
    }
    if probe.macos_coresimulator_stat.is_none() {
        probe.macos_coresimulator_stat = stat_macos_coresimulator();
    }

    Ok(evaluate_host_preflight(cfg, all, &probe))
}

async fn collect_simslim_auto_reports(
    cfg: &IosmuxConfig,
    reports: &[iosmux_core::HealthReport],
    all: bool,
) -> Vec<Value> {
    let mut out = Vec::new();
    for dev in &cfg.devices {
        if dev.driver != "sim" || (!all && !dev.enabled) {
            continue;
        }
        let is_ready = reports
            .iter()
            .any(|r| r.device_id == dev.id && r.status == HealthStatus::Ready);
        if !is_ready {
            continue;
        }
        let Some(udid) = dev.udid.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let ssh_target = dev
            .host
            .as_deref()
            .and_then(|h| cfg.hosts.get(h))
            .filter(|hc| hc.transport == HostTransport::Ssh)
            .and_then(|hc| hc.ssh_target.as_deref());
        let cmd = build_simslim_auto_report_command(udid, 120);
        if let Ok(res) = run_command_vec(&cmd, None, ssh_target, 5).await
            && res.ok
            && let Ok(parsed) = parse_simslim_auto_report(&res.stdout)
        {
            out.push(json!({
                "device_id": dev.id,
                "udid": udid,
                "report": parsed,
            }));
        }
    }
    out
}

pub async fn cmd_doctor(
    cfg: &IosmuxConfig,
    cfg_path: Option<&Path>,
    phase_mgr: &HostPhaseManager,
    args: Box<DoctorArgs>,
    json_mode: bool,
) -> Result<()> {
    let DoctorArgs {
        all,
        preflight: preflight_only,
        strict,
        fix,
        apply,
        tools,
        diagnose_logs,
    } = *args;
    let cfg_for_preflight = cfg.clone();
    let preflight_task =
        tokio::spawn(async move { collect_and_evaluate_preflight(&cfg_for_preflight, all).await });
    let local_memory = read_local_linux_memory();

    let (reports, host_locks, daemon_diagnoses, simslim_reports) = if preflight_only {
        (Vec::new(), Vec::new(), None, Vec::new())
    } else {
        let drivers = build_drivers(cfg, all)?;
        let reports = run_doctor_reports(&drivers).await?;
        let simslim_reports = collect_simslim_auto_reports(cfg, &reports, all).await;
        let mut host_names: Vec<&String> = cfg.hosts.keys().collect();
        host_names.sort();
        let host_locks: Vec<_> = host_names
            .into_iter()
            .map(|h| {
                let inspection = phase_mgr.inspect_host_locks(h).ok();
                let phase_state = inspection
                    .as_ref()
                    .map(|i| i.phase_state.clone())
                    .unwrap_or_else(|| phase_mgr.probe_host_lock_local(h).state.to_string());
                let cold_boot_state = inspection
                    .as_ref()
                    .map(|i| i.cold_boot_state.clone())
                    .unwrap_or_else(|| HostPhaseManager::probe_cold_boot_lock(h).state.to_string());
                let upload_state = inspection
                    .as_ref()
                    .map(|i| i.upload_state.clone())
                    .unwrap_or_else(|| phase_mgr.probe_upload_lock_local(h).state.to_string());
                let active_crawl_slots = inspection
                    .as_ref()
                    .map(|i| i.active_crawl_slots.clone())
                    .unwrap_or_default();
                let max_sims = cfg
                    .hosts
                    .get(h)
                    .map(|hc| hc.max_concurrent_sims)
                    .unwrap_or(2);
                json!({
                    "host": h,
                    "lock_state": phase_state,
                    "upload_lock": upload_state,
                    "cold_boot_lock": cold_boot_state,
                    "active_crawl_slots": active_crawl_slots,
                    "max_concurrent_sims": max_sims,
                    "remote_lock": cfg.hosts.get(h).is_some_and(HostConfig::uses_remote_lock),
                    "locks": inspection.map(|i| i.locks).unwrap_or_default(),
                })
            })
            .collect();

        let daemon_diagnoses = if diagnose_logs {
            let mut diags = Vec::new();
            for dev in &cfg.devices {
                if dev.driver != "sim" || (!all && !dev.enabled) {
                    continue;
                }
                let host = dev
                    .host
                    .as_deref()
                    .and_then(|h| cfg.hosts.get(h))
                    .cloned()
                    .unwrap_or_default();
                let sim_drv = SimDriver::new(dev.clone(), host);
                match sim_drv.diagnose_disabled_daemons(120).await {
                    Ok(d) => diags.push(json!({
                        "device_id": dev.id,
                        "diagnosis": d,
                    })),
                    Err(e) => diags.push(json!({
                        "device_id": dev.id,
                        "error": e.to_string(),
                    })),
                }
            }
            Some(diags)
        } else {
            None
        };

        (reports, host_locks, daemon_diagnoses, simslim_reports)
    };

    let preflight_report = preflight_task
        .await
        .context("host preflight task failed")??;

    let (fix_plan, host_fix_plan, fix_results) = if fix {
        let eco = probe_ecosystem_multi_host(&cfg.hosts).await;
        let plan = plan_ecosystem_installs(&eco, std::env::consts::OS, &tools);
        let host_plan = if tools.is_empty() {
            preflight_report.host_remediation_actions()
        } else {
            Vec::new()
        };
        let results = if apply {
            apply_ecosystem_installs(&plan, &cfg.hosts).await
        } else {
            Vec::new()
        };
        (Some(plan), Some(host_plan), Some(results))
    } else {
        (None, None, None)
    };

    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "config": cfg_path,
                "local_memory": local_memory,
                "preflight": preflight_report,
                "host_locks": host_locks,
                "reports": reports,
                "simslim_reports": simslim_reports,
                "daemon_diagnoses": daemon_diagnoses,
                "fix_plan": fix_plan,
                "host_fix_plan": host_fix_plan,
                "fix_results": fix_results,
            }))?
        );
    } else {
        if let Some(p) = &cfg_path {
            eprintln!("[config: {}]", p.display());
        }
        if let Some(ref mem) = local_memory {
            println!(
                "Local Host RAM: {:.1}% available ({}/{} MiB)\n",
                mem.free_pct,
                mem.available_mb(),
                mem.total_mb()
            );
        }
        if !preflight_only {
            println!("{:<18} {:<14} {:<13} SUMMARY", "DEVICE", "KIND", "STATUS");
            println!("{}", "-".repeat(84));
            for r in &reports {
                let badge = match r.status {
                    HealthStatus::Ready => "READY",
                    HealthStatus::Parked => "PARKED",
                    HealthStatus::Degraded => "DEGRADED",
                    HealthStatus::Unavailable => "UNAVAILABLE",
                };
                println!(
                    "{:<18} {:<14} {:<13} {}",
                    r.device_id,
                    format!("{:?}", r.kind),
                    badge,
                    r.summary
                );
                for detail in &r.details {
                    println!("  └─ {detail}");
                }
            }
        }
        println!(
            "{}Host & Toolchain Requirements ({} ok, {} warn, {} missing):",
            if preflight_only { "" } else { "\n" },
            preflight_report.ok_count,
            preflight_report.warn_count,
            preflight_report.missing_count,
        );
        for chk in &preflight_report.checks {
            let badge = match chk.status {
                PreflightStatus::Ok => "OK     ",
                PreflightStatus::Warn => "WARN   ",
                PreflightStatus::Missing => "MISSING",
            };
            let sev_tag = if chk.status == PreflightStatus::Ok {
                String::new()
            } else {
                let label = match chk.severity {
                    PreflightSeverity::Required => "required",
                    PreflightSeverity::Recommended => "recommended",
                    PreflightSeverity::Optional => "optional",
                };
                format!(" [{label}]")
            };
            println!("  [{badge}] {:<27} {}{sev_tag}", chk.id, chk.current);
            if let Some(ref impact) = chk.impact {
                println!("            impact: {impact}");
            }
            if let Some(ref fix_cmd) = chk.remediation {
                println!("            fix   : {fix_cmd}");
            }
        }
        if !fix {
            let fixable = preflight_report.missing_fixable_tool_ids();
            if !fixable.is_empty() {
                println!(
                    "  Hint: auto-install missing tool(s) with `iosmux doctor --fix --tools {} --apply` (omit `--apply` for dry-run)",
                    fixable.join(",")
                );
            }
        }
        if !host_locks.is_empty() {
            println!("\nHost 2-Phase, Slot, Upload & Cold-Boot Locks:");
            for hl in &host_locks {
                let slots = hl["active_crawl_slots"]
                    .as_array()
                    .map(|a| a.len())
                    .unwrap_or(0);
                let max_sims = hl["max_concurrent_sims"].as_u64().unwrap_or(2);
                println!(
                    "  - {:<14} phase={:<14} slots={}/{} upload={:<9} cold_boot={:<12} remote_lock={}",
                    hl["host"].as_str().unwrap_or("-"),
                    hl["lock_state"].as_str().unwrap_or("-"),
                    slots,
                    max_sims,
                    hl["upload_lock"].as_str().unwrap_or("-"),
                    hl["cold_boot_lock"].as_str().unwrap_or("-"),
                    hl["remote_lock"].as_bool().unwrap_or(false),
                );
            }
        }
        if !simslim_reports.is_empty() {
            println!("\nsimslim Auto Wakeup Reports (last 120s):");
            for entry in &simslim_reports {
                let did = entry["device_id"].as_str().unwrap_or("-");
                let total = entry["report"]["total_wakeups"].as_u64().unwrap_or(0);
                let rec = entry["report"]["recommended_simslim_except"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(",")
                    })
                    .unwrap_or_default();
                if rec.is_empty() {
                    println!("  - {did}: {total} wakeup(s)");
                } else {
                    println!("  - {did}: {total} wakeup(s) · recommended simslim_except=[{rec}]");
                }
            }
        }
        if let Some(ref diags) = daemon_diagnoses {
            println!("\nDisabled-Daemon Log Diagnosis (last 120s):");
            if diags.is_empty() {
                println!("  No enabled `sim` devices configured.");
            } else {
                for entry in diags {
                    let did = entry["device_id"].as_str().unwrap_or("-");
                    if let Some(err) = entry["error"].as_str() {
                        println!("  - {did}: error ({err})");
                    } else {
                        let sum = entry["diagnosis"]["summary"].as_str().unwrap_or("ok");
                        println!("  - {did}: {sum}");
                        if let Some(arr) = entry["diagnosis"]["findings"].as_array() {
                            for f in arr {
                                println!(
                                    "      • [{}] {}",
                                    f["service_group"].as_str().unwrap_or("-"),
                                    f["remediation"].as_str().unwrap_or("-")
                                );
                            }
                        }
                    }
                }
            }
        }
        if let Some(ref plan) = fix_plan {
            println!(
                "\nEcosystem Remediation Plan ({} missing tools{}):",
                plan.len(),
                if apply {
                    ", APPLIED"
                } else {
                    ", dry-run — pass --apply to install"
                }
            );
            if plan.is_empty() {
                println!(
                    "  All relevant ecosystem tools for `{}` are already available!",
                    std::env::consts::OS
                );
            } else {
                for act in plan {
                    let mode = if act.auto_installable {
                        "AUTO"
                    } else {
                        "MANUAL"
                    };
                    println!(
                        "  [{mode:<6}] {:<22} host={:<8} -> {}",
                        act.tool_id,
                        act.host,
                        act.command.as_deref().unwrap_or(&act.install_hint)
                    );
                }
            }
        }
        if let Some(ref host_plan) = host_fix_plan
            && !host_plan.is_empty()
        {
            println!(
                "\nHost & Runtime Remediation Plan ({} manual action(s) — not auto-applied):",
                host_plan.len()
            );
            for act in host_plan {
                println!("  [MANUAL] {:<27} -> {}", act.check_id, act.remediation);
            }
        }
        if let Some(ref execs) = fix_results
            && !execs.is_empty()
        {
            println!("\nApplied Install Results:");
            for ex in execs {
                println!(
                    "  [{}] {:<22} host={:<8} ({}ms) {}",
                    if ex.ok { "OK" } else { "FAIL" },
                    ex.tool_id,
                    ex.host,
                    ex.elapsed_ms,
                    ex.summary
                );
            }
        }
    }

    if strict {
        let unavailable_devices: Vec<&str> = reports
            .iter()
            .filter(|r| r.status == HealthStatus::Unavailable)
            .map(|r| r.device_id.as_str())
            .collect();
        if preflight_report.has_required_failures() || !unavailable_devices.is_empty() {
            bail!(
                "doctor --strict failed: {} required preflight failure(s), {} unavailable device(s){}",
                preflight_report.required_failures,
                unavailable_devices.len(),
                if unavailable_devices.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", unavailable_devices.join(", "))
                }
            );
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn cmd_route(
    cfg: &IosmuxConfig,
    target: String,
    form_factors: Vec<String>,
    driver_override: Vec<String>,
    require_native_ax: bool,
    live: bool,
    json_mode: bool,
) -> Result<()> {
    let drivers = build_drivers(cfg, false)?;
    let router = TaskRouter::new(drivers.clone());
    let req = RouteRequest {
        artifact: Some(AppArtifact::parse(&target)),
        form_factors,
        driver_override,
        require_native_ax,
    };
    let dec = if live {
        let mut health = HashMap::new();
        for rep in run_doctor_reports(&drivers).await? {
            health.insert(rep.device_id.clone(), rep);
        }
        router.route_with_health(&req, &health)?
    } else {
        router.route(&req)?
    };

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&dec)?);
    } else {
        println!("Target : {}", dec.target);
        println!("Lane   : {}", dec.lane);
        println!("Selected (ranked):");
        for (i, c) in dec.selected.iter().enumerate() {
            println!(
                "  {}. {:<16} ({:?})  score={:<3}  [{}]",
                i + 1,
                c.device_id,
                c.kind,
                c.score,
                c.reasons.join(", ")
            );
        }
        if !dec.rejected.is_empty() {
            println!("Rejected:");
            for (id, reason) in &dec.rejected {
                println!("  - {:<16}: {reason}", id);
            }
        }
    }

    Ok(())
}

pub struct ExecOptions {
    pub ad_cmd: Option<String>,
    pub wait_lease: u64,
    pub json_mode: bool,
}

pub async fn cmd_exec(
    cfg: &IosmuxConfig,
    cfg_path: Option<&Path>,
    phase_mgr: &HostPhaseManager,
    device_id: String,
    action: ExecAction,
    opts: ExecOptions,
) -> Result<()> {
    let ExecOptions {
        ad_cmd,
        wait_lease,
        json_mode,
    } = opts;
    let ids: Vec<String> = device_id
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if ids.is_empty() {
        bail!("empty device_id");
    }
    let valid_ids: Vec<&str> = cfg.devices.iter().map(|d| d.id.as_str()).collect();
    let mut targets = Vec::new();
    for id in &ids {
        let mut dev = cfg.resolve_device(id).with_context(|| {
            format!(
                "device `{id}` not found in {} (available: [{}]; ad-hoc simulator syntax: `sim:<host>:<udid>[@iphone|@ipad|@watch|@vision|@tv|@duo]`)",
                cfg_path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "<none>".into()),
                valid_ids.join(", ")
            )
        })?;
        if let Some(cmd) = &ad_cmd {
            dev.agent_device_cmd = Some(cmd.clone());
        }
        targets.push(dev);
    }

    if targets.len() == 1 {
        let val =
            exec_single_device(&targets[0], cfg, phase_mgr, &action, wait_lease, json_mode).await?;
        if json_mode {
            println!("{}", serde_json::to_string_pretty(&val)?);
        } else {
            print_exec_human(&targets[0].id, &action, &val);
        }
    } else {
        // Parallel multi-device fan-out via JoinSet!
        let cfg_arc = Arc::new(cfg.clone());
        let mut set: JoinSet<(usize, String, Result<Value>)> = JoinSet::new();
        for (idx, dev) in targets.into_iter().enumerate() {
            let c = Arc::clone(&cfg_arc);
            let pm = phase_mgr.clone();
            let act = action.clone();
            let jm = json_mode;
            set.spawn(async move {
                let id = dev.id.clone();
                let res = exec_single_device(&dev, &c, &pm, &act, wait_lease, jm).await;
                (idx, id, res)
            });
        }
        let mut rows = Vec::new();
        while let Some(joined) = set.join_next().await {
            rows.push(joined?);
        }
        rows.sort_by_key(|(idx, _, _)| *idx);

        let mut failed = false;
        if json_mode {
            let arr: Vec<Value> = rows
                .into_iter()
                .map(|(_, id, res)| match res {
                    Ok(v) => json!({ "device_id": id, "ok": true, "result": v }),
                    Err(e) => {
                        failed = true;
                        json!({ "device_id": id, "ok": false, "error": e.to_string() })
                    }
                })
                .collect();
            println!("{}", serde_json::to_string_pretty(&arr)?);
        } else {
            for (_, id, res) in rows {
                match res {
                    Ok(v) => print_exec_human(&id, &action, &v),
                    Err(e) => {
                        failed = true;
                        eprintln!("[{id}] ERROR: {e}");
                    }
                }
            }
        }
        if failed {
            bail!("one or more devices failed during parallel exec");
        }
    }

    Ok(())
}

pub async fn cmd_x86sim(cfg: &IosmuxConfig, action: X86simAction, json_mode: bool) -> Result<()> {
    match action {
        X86simAction::Device { binary, action } => {
            let resolved_bin = resolve_x86sim_binary(binary, cfg);
            let cfg_stub: DeviceConfig = serde_json::from_value(json!({
                "id": "x86sim-device",
                "driver": "x86sim",
                "kind": "x86sim",
                "binary": resolved_bin,
            }))?;
            let drv = X86SimDriver::new(cfg_stub);
            let val = match action {
                DeviceAction::List => drv.device_list().await?,
                DeviceAction::Models => drv.device_models().await?,
                DeviceAction::Create { name, model } => {
                    drv.device_create(&name, model.as_deref()).await?
                }
                DeviceAction::Delete { name, stop } => drv.device_delete(&name, stop).await?,
                DeviceAction::Prune { dry_run } => drv.device_prune(dry_run).await?,
            };
            println!("{}", serde_json::to_string_pretty(&val)?);
        }
        X86simAction::Saved { binary, action } => {
            let resolved_bin = resolve_x86sim_binary(binary, cfg);
            let cfg_stub: DeviceConfig = serde_json::from_value(json!({
                "id": "x86sim-saved",
                "driver": "x86sim",
                "kind": "x86sim",
                "binary": resolved_bin,
            }))?;
            let drv = X86SimDriver::new(cfg_stub);
            let val = match action {
                SavedAction::List { sizes } => {
                    let items = drv.saved_list(sizes).await?;
                    json!({ "count": items.len(), "saved": items })
                }
                SavedAction::Save {
                    phone,
                    name,
                    replace,
                } => drv.saved_save(&phone, &name, replace).await?,
                SavedAction::Restore {
                    name,
                    new_phone,
                    replace,
                } => drv.saved_restore(&name, &new_phone, replace).await?,
                SavedAction::Delete { name } => drv.saved_delete(&name).await?,
            };
            println!("{}", serde_json::to_string_pretty(&val)?);
        }
        X86simAction::Runtime { binary, action } => {
            let resolved_bin = resolve_x86sim_binary(binary, cfg);
            let dcfg: DeviceConfig = serde_json::from_value(json!({
                "id": "x86sim-runtime",
                "driver": "x86sim",
                "kind": "x86sim",
                "binary": resolved_bin,
                "pixel_density": 2,
            }))?;
            let drv = X86SimDriver::new(dcfg);
            let val = match action {
                RuntimeAction::List { platform } => drv.runtime_list(Some(&platform)).await?,
                RuntimeAction::Fetch { build } => drv.runtime_fetch(&build).await?,
            };
            println!("{}", serde_json::to_string_pretty(&val)?);
        }
        X86simAction::Pair {
            watch,
            phone,
            binary,
        } => {
            let resolved_bin = resolve_x86sim_binary(binary, cfg);
            if watch.eq_ignore_ascii_case("status") && phone.is_none() {
                let mut args = vec!["pair".to_string(), "status".to_string()];
                if json_mode {
                    args.push("--json".into());
                }
                let out = Command::new(&resolved_bin)
                    .args(&args)
                    .output()
                    .await
                    .with_context(|| {
                        format!("failed to run `{resolved_bin} {}`", args.join(" "))
                    })?;
                if !out.status.success() {
                    bail!(
                        "`{resolved_bin} {}` failed: {}",
                        args.join(" "),
                        String::from_utf8_lossy(&out.stderr).trim()
                    );
                }
                print!("{}", String::from_utf8_lossy(&out.stdout));
            } else {
                let Some(phone) = phone else {
                    bail!(
                        "missing <PHONE> argument: usage `iosmux x86sim pair <WATCH> <PHONE>` or `iosmux x86sim pair status`"
                    );
                };
                let dcfg: DeviceConfig = serde_json::from_value(json!({
                    "id": "x86sim-pair",
                    "driver": "x86sim",
                    "kind": "x86sim_watch",
                    "udid": watch.clone(),
                    "binary": resolved_bin,
                    "pixel_density": 2,
                    "ignore_load_limit": true,
                }))?;
                let drv = X86SimDriver::new(dcfg);
                let val = drv.pair_watch(&watch, &phone).await?;
                println!("{}", serde_json::to_string_pretty(&val)?);
            }
        }
        X86simAction::Pool {
            pool,
            binary,
            action,
        } => {
            let bin = resolve_x86sim_binary(binary, cfg);
            let mut args = vec!["pool".to_string(), "--pool".into(), pool];
            let mut _cold_boot_permit = None;
            match action {
                PoolAction::Status => {
                    args.push("status".into());
                    if json_mode {
                        args.push("--json".into());
                    }
                }
                PoolAction::Up {
                    count,
                    preset,
                    freeze,
                    min_free_ram_pct,
                    no_boot_lock,
                } => {
                    if min_free_ram_pct > 0
                        && let Some(mem) = read_local_linux_memory()
                    {
                        let gate = evaluate_memory_gate(&mem, min_free_ram_pct);
                        if !gate.allowed {
                            bail!("`iosmux x86sim pool up` blocked: {}", gate.reason);
                        }
                    }
                    if !no_boot_lock {
                        _cold_boot_permit =
                            Some(HostPhaseManager::acquire_cold_boot_lock("local").await?);
                    }
                    args.extend([
                        "up".into(),
                        count.to_string(),
                        "--preset".into(),
                        preset,
                        "--freeze".into(),
                        freeze,
                    ]);
                }
                PoolAction::Take { ttl, reset, needs } => {
                    args.extend([
                        "take".into(),
                        "--ttl".into(),
                        ttl.to_string(),
                        "--reset".into(),
                        reset,
                    ]);
                    if !needs.is_empty() {
                        args.extend(["--needs".into(), needs.join(",")]);
                    }
                    if json_mode {
                        args.push("--json".into());
                    }
                }
                PoolAction::Release { phone, reset } => {
                    args.extend(["release".into(), phone, "--reset".into(), reset]);
                }
                PoolAction::Down { delete } => {
                    args.push("down".into());
                    if delete {
                        args.push("--delete".into());
                    }
                }
                PoolAction::Ksm { mode } => {
                    args.extend(["ksm".into(), mode]);
                }
            }
            let cmd_res = Command::new(&bin)
                .args(&args)
                .output()
                .await
                .with_context(|| format!("failed to run `{bin} {}`", args.join(" ")));
            if let Some(permit) = _cold_boot_permit.take() {
                let _ = permit.release().await;
            }
            let out = cmd_res?;
            if !out.status.success() {
                bail!(
                    "`{bin} {}` failed: {}",
                    args.join(" "),
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            print!("{}", String::from_utf8_lossy(&out.stdout));
        }
    }
    Ok(())
}

const XCODE_MCP_EXIT3_HINT: &str = "Xcode MCP bridge returned exit code 3 (authorization required or denied). Open Xcode with the target project loaded, enable Xcode Tools MCP access, and approve the `xcrun mcpbridge` authorization dialog before re-running.";

fn discover_xcode_project_in_dir(dir: &Path) -> Option<String> {
    let entries = std::fs::read_dir(dir).ok()?;
    let mut workspaces = Vec::new();
    let mut projects = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.ends_with(".xcworkspace") {
            workspaces.push(entry.path());
        } else if name_str.ends_with(".xcodeproj") {
            projects.push(entry.path());
        }
    }
    workspaces.sort();
    projects.sort();
    workspaces
        .into_iter()
        .next()
        .or_else(|| projects.into_iter().next())
        .map(|p| p.display().to_string())
}

#[allow(clippy::too_many_arguments)]
fn build_xcode_mcp_preview_cli_command(
    action: &str,
    project: Option<&str>,
    file: Option<&str>,
    device: Option<&str>,
    variant: Option<&str>,
    out: Option<&str>,
    backend: &str,
    bin: Option<&str>,
    dir: Option<&Path>,
    extra_args: &[String],
) -> Result<Vec<String>> {
    let norm_action = action.trim().to_ascii_lowercase();
    if !matches!(norm_action.as_str(), "render" | "status" | "info") {
        bail!(
            "invalid --action `{action}` for `iosmux preview xcode-mcp` (use render|status|info)"
        );
    }
    let norm_backend = backend.trim().to_ascii_lowercase();
    if !matches!(norm_backend.as_str(), "mcpbridge" | "xcode-mcp-kit") {
        bail!(
            "invalid --backend `{backend}` for `iosmux preview xcode-mcp` (use mcpbridge|xcode-mcp-kit)"
        );
    }

    let resolved_project = project
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| {
            let search_root = dir
                .map(Path::to_path_buf)
                .or_else(|| std::env::current_dir().ok())?;
            discover_xcode_project_in_dir(&search_root)
        });

    let effective_bin: Option<&str> = bin.map(str::trim).filter(|s| !s.is_empty()).or_else(|| {
        if norm_backend == "xcode-mcp-kit" {
            Some("xcode-mcp-kit")
        } else {
            None
        }
    });

    let raw_mcpbridge = effective_bin
        .is_some_and(|b| matches!(b, "mcpbridge" | "xcrun") || b.ends_with("/mcpbridge"));
    if norm_action == "render" && file.is_none() && !raw_mcpbridge {
        bail!(
            "`iosmux preview xcode-mcp --action render` requires `--file <path/to/View.swift>` (use `--action status` or `--action info` without `--file`)"
        );
    }

    let mut cmd = build_xcode_mcp_preview_command_v2(
        resolved_project.as_deref(),
        file,
        device,
        variant,
        out,
        effective_bin,
        extra_args,
    );
    if !raw_mcpbridge && norm_action != "render" && cmd.len() >= 2 && cmd[1] == "render" {
        cmd[1] = norm_action;
    }
    Ok(cmd)
}

fn preview_failure_hint(backend: &str, exit_code: i32) -> Option<&'static str> {
    if backend == "xcode-mcp" && exit_code == 3 {
        Some(XCODE_MCP_EXIT3_HINT)
    } else {
        None
    }
}

pub async fn cmd_preview(
    run: bool,
    background: bool,
    log: Option<PathBuf>,
    ssh: Option<String>,
    timeout: u64,
    action: PreviewAction,
    json_mode: bool,
) -> Result<()> {
    let (backend, cmd, url, cwd) = match action {
        PreviewAction::Peek { action, dir, args } => (
            "peek",
            build_peek_command(&action, dir.as_deref(), &args),
            None,
            None,
        ),
        PreviewAction::Simless { action, dir, args } => (
            "simless",
            build_simless_command(&action, &args),
            None,
            dir.map(PathBuf::from),
        ),
        PreviewAction::XcodeMcp {
            action,
            project,
            file,
            device,
            variant,
            out,
            backend: mcp_backend,
            bin,
            dir,
            args,
        } => {
            let cwd_path = dir.map(PathBuf::from);
            let cmd = build_xcode_mcp_preview_cli_command(
                &action,
                project.as_deref(),
                file.as_deref(),
                device.as_deref(),
                variant.as_deref(),
                out.as_deref(),
                &mcp_backend,
                bin.as_deref(),
                cwd_path.as_deref(),
                &args,
            )?;
            ("xcode-mcp", cmd, None, cwd_path)
        }
        PreviewAction::Prefire { action, dir, args } => (
            "prefire",
            build_prefire_command(&action, &args),
            None,
            dir.map(PathBuf::from),
        ),
        PreviewAction::ServeSim { port, udid } => (
            "serve-sim",
            build_serve_sim_command(port, udid.as_deref()),
            Some(format!("http://127.0.0.1:{port}")),
            None,
        ),
        PreviewAction::Tapflow { port } => (
            "tapflow",
            build_tapflow_command(port),
            Some(format!("http://127.0.0.1:{port}")),
            None,
        ),
        PreviewAction::Hub { port } => (
            "x86sim-hub",
            vec![
                "x86sim".into(),
                "serve".into(),
                "run".into(),
                "--listen".into(),
                format!("127.0.0.1:{port}"),
            ],
            Some(format!("http://127.0.0.1:{port}/")),
            None,
        ),
    };
    if background {
        let info = spawn_background_command(
            backend,
            &cmd,
            url.clone(),
            log.as_deref(),
            cwd.as_deref(),
            ssh.as_deref(),
        )?;
        if json_mode {
            println!("{}", serde_json::to_string_pretty(&info)?);
        } else {
            println!("started: {backend} (pid={})", info.pid);
            if let Some(u) = &info.url {
                println!("url:     {u}");
            }
            println!("log:     {}", info.log_path);
            println!("command: {}", info.command.join(" "));
        }
    } else if run {
        let res = run_command_vec(&cmd, cwd.as_deref(), ssh.as_deref(), timeout).await?;
        let hint = if res.ok {
            None
        } else {
            preview_failure_hint(backend, res.exit_code)
        };
        if json_mode {
            let mut val = serde_json::to_value(&res)?;
            if let (Some(obj), Some(h)) = (val.as_object_mut(), hint) {
                obj.insert("hint".into(), json!(h));
            }
            println!("{}", serde_json::to_string_pretty(&val)?);
        } else {
            if !res.stdout.is_empty() {
                print!("{}", res.stdout);
            }
            if !res.stderr.is_empty() {
                eprint!("{}", res.stderr);
            }
            if let Some(h) = hint {
                eprintln!("Hint: {h}");
            }
        }
        if !res.ok {
            std::process::exit(res.exit_code.max(1));
        }
    } else if json_mode {
        let (tier, tier_note) = preview_tier_info(backend);
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "backend": backend,
                "tier": tier,
                "tier_note": tier_note,
                "command": cmd,
                "url": url,
                "cwd": cwd.as_ref().map(|p| p.display().to_string()),
                "ssh_host": ssh,
            }))?
        );
    } else {
        let (tier, tier_note) = preview_tier_info(backend);
        println!("backend: {backend} ({tier}: {tier_note})");
        if let Some(u) = url {
            println!("url:     {u}");
        }
        if let Some(d) = &cwd {
            println!("cwd:     {}", d.display());
        }
        if let Some(h) = ssh {
            println!("ssh:     {h}");
        }
        println!("command: {}", cmd.join(" "));
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn cmd_webkit(
    listen_port: u16,
    inspector_start: u16,
    inspector_end: u16,
    udid: Option<String>,
    run: bool,
    log: Option<PathBuf>,
    ssh: Option<String>,
    probe: bool,
    json_mode: bool,
) -> Result<()> {
    let cmd =
        build_webkit_proxy_command(listen_port, inspector_start, inspector_end, udid.as_deref());
    let index_url = format!("http://127.0.0.1:{listen_port}/json");
    let spawned = if run {
        let info = spawn_background_command(
            "webkit",
            &cmd,
            Some(index_url.clone()),
            log.as_deref(),
            None,
            ssh.as_deref(),
        )?;
        if probe && ssh.is_none() {
            tokio::time::sleep(Duration::from_millis(1200)).await;
        }
        Some(info)
    } else {
        None
    };
    let probed = if probe && ssh.is_none() {
        match probe_http_get_text(listen_port, "/json", 5).await {
            Ok(body) => Some(serde_json::from_str::<Value>(&body).unwrap_or(json!(body))),
            Err(e) => Some(json!({ "error": e.to_string() })),
        }
    } else {
        None
    };
    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "command": cmd,
                "devtools_index_url": index_url,
                "spawned": spawned,
                "devices": probed,
            }))?
        );
    } else {
        if let Some(info) = &spawned {
            println!("started: ios_webkit_debug_proxy (pid={})", info.pid);
            println!("log:     {}", info.log_path);
        }
        println!("devtools_index: {index_url}");
        println!("command:        {}", cmd.join(" "));
        if let Some(devs) = &probed {
            println!("devices:        {}", serde_json::to_string_pretty(devs)?);
        }
    }

    Ok(())
}

pub async fn cmd_stream(
    cfg: &IosmuxConfig,
    device_id: String,
    port: Option<u16>,
    print_only: bool,
    json_mode: bool,
) -> Result<()> {
    let dev = cfg
        .resolve_device(&device_id)
        .with_context(|| format!("device `{device_id}` not found in config"))?;
    let effective_port = port.or(dev.stream_port);
    let drv = build_driver(&dev, cfg)?;
    let cmd_vec = drv.stream_command(effective_port)?;
    if print_only || json_mode {
        if json_mode {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "device_id": device_id,
                    "command": cmd_vec,
                    "port": effective_port,
                }))?
            );
        } else {
            println!("{}", cmd_vec.join(" "));
        }
    } else {
        eprintln!("[iosmux stream] launching: {}", cmd_vec.join(" "));
        let status = Command::new(&cmd_vec[0])
            .args(&cmd_vec[1..])
            .status()
            .await
            .with_context(|| format!("failed to start stream `{}`", cmd_vec[0]))?;
        if !status.success() {
            bail!("stream process exited with {status}");
        }
    }

    Ok(())
}

pub async fn cmd_watch(
    cfg: &IosmuxConfig,
    phase_mgr: &HostPhaseManager,
    interval: u64,
    iterations: u32,
    all: bool,
    json_mode: bool,
) -> Result<()> {
    let drivers = build_drivers(cfg, all)?;
    let mut tick = 0u32;
    loop {
        tick += 1;
        let reports = run_doctor_reports(&drivers).await?;
        let mut host_names: Vec<&String> = cfg.hosts.keys().collect();
        host_names.sort();
        let locks: Vec<Value> = host_names
            .into_iter()
            .map(|h| {
                let inspection = phase_mgr.inspect_host_locks(h).ok();
                let state = inspection
                    .as_ref()
                    .map(|i| i.phase_state.clone())
                    .unwrap_or_else(|| phase_mgr.probe_host_lock_local(h).state.to_string());
                let upload_state = inspection
                    .as_ref()
                    .map(|i| i.upload_state.clone())
                    .unwrap_or_else(|| phase_mgr.probe_upload_lock_local(h).state.to_string());
                let cold_boot_state = inspection
                    .as_ref()
                    .map(|i| i.cold_boot_state.clone())
                    .unwrap_or_else(|| HostPhaseManager::probe_cold_boot_lock(h).state.to_string());
                let active_crawl_slots = inspection
                    .as_ref()
                    .map(|i| i.active_crawl_slots.clone())
                    .unwrap_or_default();
                let max_sims = cfg
                    .hosts
                    .get(h)
                    .map(|hc| hc.max_concurrent_sims)
                    .unwrap_or(2);
                json!({
                    "host": h,
                    "state": state,
                    "upload_state": upload_state,
                    "cold_boot_state": cold_boot_state,
                    "active_crawl_slots": active_crawl_slots,
                    "max_concurrent_sims": max_sims,
                })
            })
            .collect();

        if json_mode {
            println!(
                "{}",
                serde_json::to_string(&json!({
                    "tick": tick,
                    "reports": reports,
                    "host_locks": locks,
                }))?
            );
        } else {
            if tick > 1 {
                print!("\x1b[2J\x1b[H");
            }
            println!("=== iosmux watch (tick {tick}, interval {interval}s) ===");
            println!("{:<18} {:<14} {:<13} SUMMARY", "DEVICE", "KIND", "STATUS");
            println!("{}", "-".repeat(84));
            for r in &reports {
                println!(
                    "{:<18} {:<14} {:<13} {}",
                    r.device_id,
                    format!("{:?}", r.kind),
                    format!("{:?}", r.status).to_uppercase(),
                    r.summary
                );
            }
            if !locks.is_empty() {
                let summary: Vec<String> = locks
                    .iter()
                    .map(|l| {
                        let slots = l["active_crawl_slots"]
                            .as_array()
                            .map(Vec::len)
                            .unwrap_or(0);
                        let max_sims = l["max_concurrent_sims"].as_u64().unwrap_or(2);
                        format!(
                            "{}={} (slots {}/{}, upload={}, boot={})",
                            l["host"].as_str().unwrap_or("-"),
                            l["state"].as_str().unwrap_or("-"),
                            slots,
                            max_sims,
                            l["upload_state"].as_str().unwrap_or("-"),
                            l["cold_boot_state"].as_str().unwrap_or("-"),
                        )
                    })
                    .collect();
                println!("Host locks: {}", summary.join(" | "));
            }
        }

        if iterations > 0 && tick >= iterations {
            break;
        }
        tokio::time::sleep(Duration::from_secs(interval.max(1))).await;
    }

    Ok(())
}

pub async fn cmd_bench(
    cfg: &IosmuxConfig,
    device_id: String,
    shots: usize,
    with_resume: bool,
    launch: Option<String>,
    json_mode: bool,
) -> Result<()> {
    let dev = cfg
        .resolve_device(&device_id)
        .with_context(|| format!("device `{device_id}` not found in config"))?;
    let drv = build_driver(&dev, cfg)?;
    let n = shots.max(1);

    if let Some(bundle_id) = launch {
        let rep = iosmux_core::measure_cold_launch(drv.as_ref(), &bundle_id, n, 20).await?;
        if json_mode {
            println!("{}", serde_json::to_string_pretty(&rep)?);
        } else {
            println!("=== iosmux bench --launch ({device_id}, {bundle_id}, {n} runs) ===");
            println!(
                "TTID (Initial Display) : p50={} ms (min={} ms, max={} ms)",
                rep.ttid_p50_ms
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".into()),
                rep.ttid_min_ms
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".into()),
                rep.ttid_max_ms
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".into()),
            );
            println!(
                "TTFD (Full Display)    : p50={} ms (min={} ms, max={} ms)",
                rep.ttfd_p50_ms
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".into()),
                rep.ttfd_min_ms
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".into()),
                rep.ttfd_max_ms
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".into()),
            );
        }
        return Ok(());
    }

    let t_ax = Instant::now();
    let snap = drv.snapshot_ax().await?;
    let ax_ms = t_ax.elapsed().as_millis() as u64;

    let mut rgb_times = Vec::new();
    let mut som_jpeg_times = Vec::new();
    let mut jpeg_bytes = 0usize;
    for _ in 0..n {
        let t0 = Instant::now();
        if let Some(frame) = drv.screenshot_rgb().await? {
            let rgb_ms = t0.elapsed().as_millis() as u64;
            rgb_times.push(rgb_ms);

            let t_som = Instant::now();
            let (dw, dh, mut scaled) = downscale_rgb(frame.width, frame.height, &frame.rgb, 720);
            render_som_overlay(dw, dh, &mut scaled, &snap, false);
            let mut buf = Cursor::new(Vec::with_capacity((dw as usize * dh as usize) / 4));
            JpegEncoder::new_with_quality(&mut buf, 80)
                .write_image(&scaled, dw, dh, ExtendedColorType::Rgb8)
                .context("jpeg encode failed")?;
            jpeg_bytes = buf.get_ref().len();
            som_jpeg_times.push(t0.elapsed().as_millis() as u64);
            let _ = t_som;
        }
    }

    let mut png_times = Vec::with_capacity(n);
    let mut png_bytes = 0u64;
    let mut png_dims = (0u32, 0u32);
    let tmp_png = std::env::temp_dir().join(format!("iosmux-bench-{}.png", std::process::id()));
    for _ in 0..n {
        let t0 = Instant::now();
        let meta = drv.screenshot(&tmp_png).await?;
        png_times.push(t0.elapsed().as_millis() as u64);
        png_bytes = meta.bytes;
        png_dims = (meta.width, meta.height);
    }
    let _ = std::fs::remove_file(&tmp_png);

    let t_ws = Instant::now();
    let ws_ms = drv
        .wait_still(5)
        .await
        .ok()
        .map(|_| t_ws.elapsed().as_millis() as u64);

    let (park_ms, resume_ms) = if with_resume {
        let tp = Instant::now();
        drv.park().await?;
        let p_ms = tp.elapsed().as_millis() as u64;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let tr = Instant::now();
        drv.prepare().await?;
        let r_ms = tr.elapsed().as_millis() as u64;
        (Some(p_ms), Some(r_ms))
    } else {
        (None, None)
    };

    let avg = |xs: &[u64]| -> Option<f64> {
        if xs.is_empty() {
            None
        } else {
            Some((xs.iter().sum::<u64>() as f64) / (xs.len() as f64))
        }
    };

    let report = json!({
        "device_id": device_id,
        "shots": n,
        "ax_snapshot_ms": ax_ms,
        "ax_nodes": snap.nodes.len(),
        "screen_identity": snap.screen_identity,
        "screenshot_rgb_ms": {
            "samples": rgb_times,
            "min": rgb_times.iter().min(),
            "avg": avg(&rgb_times),
        },
        "screenshot_som_jpeg_ms": {
            "samples": som_jpeg_times,
            "min": som_jpeg_times.iter().min(),
            "avg": avg(&som_jpeg_times),
            "jpeg_bytes": jpeg_bytes,
        },
        "screenshot_png_ms": {
            "samples": png_times,
            "min": png_times.iter().min(),
            "avg": avg(&png_times),
            "width": png_dims.0,
            "height": png_dims.1,
            "png_bytes": png_bytes,
        },
        "wait_still_ms": ws_ms,
        "park_ms": park_ms,
        "resume_ms": resume_ms,
    });

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("=== iosmux bench ({device_id}, {n} shots) ===");
        println!(
            "AX snapshot       : {ax_ms} ms ({} nodes · {})",
            snap.nodes.len(),
            snap.screen_identity
        );
        if let Some(a) = avg(&rgb_times) {
            println!(
                "Zero-copy RGB SHM : avg {a:.1} ms (min {} ms)",
                rgb_times.iter().min().copied().unwrap_or(0)
            );
        }
        if let Some(a) = avg(&som_jpeg_times) {
            println!(
                "Zero-copy SoM JPG : avg {a:.1} ms (min {} ms, {} KB)",
                som_jpeg_times.iter().min().copied().unwrap_or(0),
                jpeg_bytes / 1024
            );
        }
        if let Some(a) = avg(&png_times) {
            println!(
                "Zero-copy PNG     : avg {a:.1} ms (min {} ms, {}x{}, {} KB)",
                png_times.iter().min().copied().unwrap_or(0),
                png_dims.0,
                png_dims.1,
                png_bytes / 1024
            );
        }
        if let Some(w) = ws_ms {
            println!("wait_still        : {w} ms");
        }
        if let (Some(p), Some(r)) = (park_ms, resume_ms) {
            println!("park / resume     : {p} ms / {r} ms");
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_exec_actions_read_only_vs_mutating() {
        assert!(exec_action_is_read_only(&ExecAction::Ax {
            all: false,
            limit: 60,
            interactive: false,
            split_detail: false,
        }));
        assert!(exec_action_is_read_only(&ExecAction::Screenshot {
            out: PathBuf::from("out.png"),
            annotate: false,
        }));
        assert!(exec_action_is_read_only(&ExecAction::Logs {
            bundle_id: None,
            lines: 50,
        }));
        assert!(exec_action_is_read_only(&ExecAction::ListApps));
        assert!(exec_action_is_read_only(&ExecAction::Alert {
            action: "status".into(),
            label: None,
            confirm_risky: false,
        }));
        assert!(!exec_action_is_read_only(&ExecAction::Alert {
            action: "dismiss".into(),
            label: None,
            confirm_risky: false,
        }));
        assert!(!exec_action_is_read_only(&ExecAction::Tap {
            x: 10.0,
            y: 20.0
        }));
        assert!(!exec_action_is_read_only(&ExecAction::Open {
            bundle_id: "com.apple.Preferences".into(),
            args: vec![],
            env: vec![],
            terminate_existing: false,
        }));
        assert!(!exec_action_is_read_only(&ExecAction::DefaultsWrite {
            bundle_id: "com.example.app".into(),
            key: "k".into(),
            value: "v".into(),
            value_type: None,
        }));
    }

    #[tokio::test]
    async fn acquire_exec_lease_waits_for_released_lease_when_wait_lease_nonzero() {
        let dir = std::env::temp_dir().join(format!(
            "iosmux-cli-wait-lease-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let mgr = LeaseManager::at_dir(&dir);

        // Another agent holds the lease initially.
        let holder = mgr
            .acquire("sim-test", "other-agent", 60, Some("busy".into()))
            .unwrap();

        // With wait_lease == 0, immediate acquisition fails with PhaseViolation.
        let immediate_err = acquire_exec_lease(&mgr, "sim-test", "cli-waiter", "scroll", 0)
            .await
            .unwrap_err();
        assert!(
            immediate_err.to_string().contains("other-agent")
                || immediate_err.to_string().contains("lease"),
            "unexpected immediate error: {immediate_err}"
        );

        // Release holder's lease after 150ms while CLI waits up to 5s.
        let mgr_rel = mgr.clone();
        let rel_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            mgr_rel
                .release("sim-test", Some(&holder.owner), false)
                .unwrap();
        });

        let (to_release, acquired) =
            acquire_exec_lease(&mgr, "sim-test", "cli-waiter", "scroll", 5)
                .await
                .unwrap();
        rel_task.await.unwrap();

        assert_eq!(to_release.as_deref(), Some("cli-waiter"));
        let lease = acquired.expect("expected acquired lease after FIFO wait");
        assert_eq!(lease.owner, "cli-waiter");
        assert!(lease.fencing_token > holder.fencing_token);

        let _ = mgr.release("sim-test", Some("cli-waiter"), false);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn xcode_mcp_cli_command_supports_actions_backends_and_project_autodiscovery() {
        let dir = std::env::temp_dir().join(format!("iosmux-cli-xcode-mcp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("Demo.xcodeproj")).unwrap();
        std::fs::create_dir_all(dir.join("Demo.xcworkspace")).unwrap();

        // Auto-discovers .xcworkspace ahead of .xcodeproj.
        let discovered = discover_xcode_project_in_dir(&dir).unwrap();
        assert!(discovered.ends_with("Demo.xcworkspace"));

        // `render` requires `--file`.
        let err = build_xcode_mcp_preview_cli_command(
            "render",
            None,
            None,
            None,
            None,
            None,
            "mcpbridge",
            None,
            Some(&dir),
            &[],
        )
        .unwrap_err();
        assert!(err.to_string().contains("--file"));

        // `render` with `--file` includes auto-discovered `--project`.
        let render_cmd = build_xcode_mcp_preview_cli_command(
            "render",
            None,
            Some("Sources/HomeView.swift"),
            Some("iPhone 16 Pro"),
            Some("dark"),
            Some("/tmp/out.png"),
            "mcpbridge",
            None,
            Some(&dir),
            &[],
        )
        .unwrap();
        assert_eq!(render_cmd[0], "swiftui-preview-cli");
        assert_eq!(render_cmd[1], "render");
        assert!(render_cmd.iter().any(|a| a == "--project"));
        assert!(render_cmd.iter().any(|a| a.ends_with("Demo.xcworkspace")));
        assert!(render_cmd.iter().any(|a| a == "Sources/HomeView.swift"));

        // `status` works without `--file` and respects `--backend xcode-mcp-kit`.
        let status_cmd = build_xcode_mcp_preview_cli_command(
            "status",
            Some("/tmp/App.xcodeproj"),
            None,
            None,
            None,
            None,
            "xcode-mcp-kit",
            None,
            None,
            &[],
        )
        .unwrap();
        assert_eq!(status_cmd[0], "xcode-mcp-kit");
        assert_eq!(status_cmd[1], "status");
        assert!(status_cmd.iter().any(|a| a == "/tmp/App.xcodeproj"));

        // Exit code 3 yields an actionable Xcode MCP authorization hint.
        assert!(preview_failure_hint("xcode-mcp", 3).is_some());
        assert!(preview_failure_hint("xcode-mcp", 1).is_none());
        assert!(preview_failure_hint("peek", 3).is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
