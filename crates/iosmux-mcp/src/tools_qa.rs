use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use image::codecs::jpeg::JpegEncoder;
use image::{ExtendedColorType, ImageEncoder};
use iosmux_core::{
    DiffMask, RgbFrame, VisualDiffOptions, base64, compare_rgb_frames, downscale_rgb,
};
use serde_json::{Value, json};

use crate::server::{
    HeartbeatPulsingDriver, McpServer, ToolMutationKind, ToolOutput, classify_tool_mutation,
    string_array, temp_screenshot_path,
};

impl McpServer {
    pub(crate) async fn qa_tool(&self, args: Value) -> Result<ToolOutput, String> {
        let path = args
            .get("manifest_path")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing required argument `manifest_path`".to_string())?;
        let apply_fix = args.get("fix").and_then(Value::as_bool).unwrap_or(false);
        let write_backup = args.get("backup").and_then(Value::as_bool).unwrap_or(true);
        let qa_cfg = self.config.qa.clone();
        let manifest = PathBuf::from(path);
        let report = tokio::task::spawn_blocking(move || {
            iosmux_qa::audit_manifest(&manifest, &qa_cfg, apply_fix, write_backup)
        })
        .await
        .map_err(|e| format!("qa task join error: {e}"))?
        .map_err(|e| e.to_string())?;
        Ok(ToolOutput::json_val(
            &serde_json::to_value(report).map_err(|e| e.to_string())?,
        ))
    }

    pub(crate) async fn launch_bench_tool(
        &self,
        session_id: &str,
        args: Value,
    ) -> Result<ToolOutput, String> {
        let (device_id, drv) = self.resolve_driver(session_id, &args).await?;
        self.with_crawl_permit(session_id, &device_id, &drv, true, async {
            let bundle_id = self
                .resolve_bundle_id(session_id, &args)
                .await
                .ok_or_else(|| {
                    "`iosmux_launch_bench` requires `bundle_id` (or set via `iosmux_session`)"
                        .to_string()
                })?;
            let runs = args
                .get("runs")
                .and_then(Value::as_u64)
                .unwrap_or(3)
                .clamp(1, 20) as usize;
            let timeout_secs = args
                .get("timeout_secs")
                .and_then(Value::as_u64)
                .unwrap_or(20)
                .clamp(3, 120);
            let hb = self
                .sessions
                .device_heartbeat_guard(session_id, &device_id)
                .await;
            let pulsing_drv = HeartbeatPulsingDriver::new(Arc::clone(&drv), hb);
            let rep =
                iosmux_core::measure_cold_launch(&pulsing_drv, &bundle_id, runs, timeout_secs)
                    .await
                    .map_err(|e| e.to_string())?;
            self.sessions
                .pulse_device_heartbeat(session_id, &device_id)
                .await?;
            Ok(ToolOutput::json_val(
                &serde_json::to_value(rep).map_err(|e| e.to_string())?,
            ))
        })
        .await
    }

    pub(crate) async fn audit_tool(
        &self,
        session_id: &str,
        args: Value,
    ) -> Result<ToolOutput, String> {
        let (device_id, drv) = self.resolve_driver(session_id, &args).await?;
        let verify_lease =
            classify_tool_mutation("iosmux_audit", &args) == ToolMutationKind::MutatingDevice;
        self.with_crawl_permit(session_id, &device_id, &drv, verify_lease, async {
            let dynamic_type = args
                .get("dynamic_type")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let report = drv
                .ax_audit(dynamic_type)
                .await
                .map_err(|e| e.to_string())?;
            Ok(ToolOutput::json_val(
                &serde_json::to_value(report).map_err(|e| e.to_string())?,
            ))
        })
        .await
    }

    pub(crate) async fn perf_tool(
        &self,
        session_id: &str,
        args: Value,
    ) -> Result<ToolOutput, String> {
        let (device_id, drv) = self.resolve_driver(session_id, &args).await?;
        self.with_crawl_permit(session_id, &device_id, &drv, false, async {
            let duration_secs = args
                .get("duration_secs")
                .and_then(Value::as_f64)
                .unwrap_or(3.0);
            let report = drv
                .profile_fps(duration_secs)
                .await
                .map_err(|e| e.to_string())?;
            Ok(ToolOutput::json_val(
                &serde_json::to_value(report).map_err(|e| e.to_string())?,
            ))
        })
        .await
    }

    pub(crate) async fn visual_diff_tool(
        &self,
        session_id: &str,
        args: Value,
    ) -> Result<ToolOutput, String> {
        let baseline_path = args
            .get("baseline_path")
            .and_then(Value::as_str)
            .ok_or_else(|| "`iosmux_visual_diff` requires `baseline_path`".to_string())?
            .to_string();
        let baseline = tokio::task::spawn_blocking(move || {
            let base_img = image::open(&baseline_path)
                .map_err(|e| format!("failed to open baseline `{baseline_path}`: {e}"))?
                .to_rgb8();
            Ok::<RgbFrame, String>(RgbFrame {
                width: base_img.width(),
                height: base_img.height(),
                rgb: base_img.into_raw(),
            })
        })
        .await
        .map_err(|e| format!("baseline decode task join error: {e}"))??;

        let current = if let Some(cur_path) = args
            .get("current_path")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
        {
            tokio::task::spawn_blocking(move || {
                let cur_img = image::open(&cur_path)
                    .map_err(|e| format!("failed to open current `{cur_path}`: {e}"))?
                    .to_rgb8();
                Ok::<RgbFrame, String>(RgbFrame {
                    width: cur_img.width(),
                    height: cur_img.height(),
                    rgb: cur_img.into_raw(),
                })
            })
            .await
            .map_err(|e| format!("current decode task join error: {e}"))??
        } else {
            let (device_id, drv) = self.resolve_driver(session_id, &args).await?;
            self.with_crawl_permit(session_id, &device_id, &drv, false, async {
                if let Ok(Some(rgb)) = drv.screenshot_rgb().await {
                    Ok(rgb)
                } else {
                    let tmp = temp_screenshot_path(&device_id);
                    let meta = drv.screenshot(&tmp).await.map_err(|e| e.to_string())?;
                    let meta_path = meta.path.clone();
                    let decoded = tokio::task::spawn_blocking(move || {
                        let img = image::open(&meta_path)
                            .map_err(|e| format!("failed to decode screenshot: {e}"))?
                            .to_rgb8();
                        Ok::<RgbFrame, String>(RgbFrame {
                            width: img.width(),
                            height: img.height(),
                            rgb: img.into_raw(),
                        })
                    })
                    .await
                    .map_err(|e| format!("screenshot decode task join error: {e}"))?;
                    let _ = tokio::fs::remove_file(&tmp).await;
                    decoded
                }
            })
            .await?
        };

        let mut masks = Vec::new();
        if let Some(arr) = args.get("masks").and_then(Value::as_array) {
            for (idx, m) in arr.iter().enumerate() {
                if let Some(s) = m.as_str() {
                    let dm = DiffMask::parse(s).ok_or_else(|| {
                        format!(
                            "invalid mask at masks[{idx}]: expected \"x,y,w,h\" with w>0, h>0, got `{s}`"
                        )
                    })?;
                    masks.push(dm);
                } else {
                    let dm = serde_json::from_value::<DiffMask>(m.clone())
                        .map_err(|e| format!("invalid mask object at masks[{idx}]: {e}"))?;
                    masks.push(dm);
                }
            }
        }
        let opts = VisualDiffOptions {
            tolerance: args.get("tolerance").and_then(Value::as_u64).unwrap_or(8) as u8,
            threshold_pct: args
                .get("threshold_pct")
                .and_then(Value::as_f64)
                .unwrap_or(0.2),
            mask_status_bar: args
                .get("mask_status_bar")
                .and_then(Value::as_bool)
                .unwrap_or(true),
            masks,
            resize_to_baseline: args
                .get("resize_to_baseline")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        };
        let include_image = args
            .get("include_image")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let diff_out = args
            .get("diff_out_path")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let max_dim = args.get("max_dim").and_then(Value::as_u64).unwrap_or(720) as u32;

        let diff_out_for_traj = diff_out.clone();
        let (report_json, inline_b64) = tokio::task::spawn_blocking(move || {
            let render_overlay = include_image || diff_out.is_some();
            let (report, overlay_opt) =
                compare_rgb_frames(&baseline, &current, &opts, render_overlay);

            let report_json = serde_json::to_string(&report).map_err(|e| e.to_string())?;
            let Some(ov) = overlay_opt else {
                return Ok::<(String, Option<String>), String>((report_json, None));
            };

            let inline_b64 = if include_image {
                let (dw, dh, drgb) = downscale_rgb(ov.width, ov.height, &ov.rgb, max_dim);
                let mut jpeg_buf = Cursor::new(Vec::new());
                JpegEncoder::new_with_quality(&mut jpeg_buf, 82)
                    .write_image(&drgb, dw, dh, ExtendedColorType::Rgb8)
                    .map_err(|e| format!("JPEG encode failed: {e}"))?;
                Some(base64::encode(&jpeg_buf.into_inner()))
            } else {
                None
            };

            if let Some(path) = diff_out {
                let img = image::RgbImage::from_raw(ov.width, ov.height, ov.rgb)
                    .ok_or_else(|| "invalid diff overlay buffer".to_string())?;
                img.save(&path)
                    .map_err(|e| format!("failed to save diff image `{path}`: {e}"))?;
            }

            Ok((report_json, inline_b64))
        })
        .await
        .map_err(|e| format!("visual diff task join error: {e}"))??;

        if let Some(b64) = inline_b64 {
            return Ok(ToolOutput::text_and_image(report_json, b64, "image/jpeg"));
        }

        let mut out = ToolOutput::text(report_json);
        if let Some(path_str) = diff_out_for_traj
            && self.sessions.is_trajectory_enabled(session_id).await
            && let Ok(bytes) = tokio::fs::read(&path_str).await
        {
            let mime = crate::server::detect_image_mime(&bytes, Path::new(&path_str));
            out = out.with_trajectory_image(bytes, mime);
        }
        Ok(out)
    }

    pub(crate) async fn crawl_tool(
        &self,
        session_id: &str,
        args: Value,
    ) -> Result<ToolOutput, String> {
        let (device_id, drv) = self.resolve_driver(session_id, &args).await?;
        self.with_crawl_permit(session_id, &device_id, &drv, true, async {
            let bundle_id = args
                .get("bundle_id")
                .and_then(Value::as_str)
                .ok_or_else(|| "`iosmux_crawl` requires `bundle_id`".to_string())?
                .to_string();
            let out_dir = args
                .get("out_dir")
                .and_then(Value::as_str)
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    let ts = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    std::env::temp_dir().join(format!("iosmux-crawl-{ts}"))
                });
            let opts = iosmux_core::CrawlOptions {
                bundle_id,
                out_dir: out_dir.clone(),
                max_steps: args.get("max_steps").and_then(Value::as_u64).unwrap_or(15) as usize,
                max_screens: args
                    .get("max_screens")
                    .and_then(Value::as_u64)
                    .unwrap_or(10) as usize,
                allow_destructive: args
                    .get("allow_destructive")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                ..iosmux_core::CrawlOptions::default()
            };
            let hb = self
                .sessions
                .device_heartbeat_guard(session_id, &device_id)
                .await;
            let pulsing_drv = HeartbeatPulsingDriver::new(Arc::clone(&drv), hb);
            let report = iosmux_core::crawl_app(&pulsing_drv, &opts)
                .await
                .map_err(|e| e.to_string())?;
            self.sessions
                .pulse_device_heartbeat(session_id, &device_id)
                .await?;
            let html_path = out_dir.join("crawl-report.html");
            let html_path_io = html_path.clone();
            let report_for_html = report.clone();
            tokio::task::spawn_blocking(move || -> Result<(), String> {
                if let Some(parent) = html_path_io.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent).map_err(|e| {
                        format!(
                            "failed to create crawl output directory `{}`: {e}",
                            parent.display()
                        )
                    })?;
                }
                std::fs::write(
                    &html_path_io,
                    iosmux_core::render_crawl_html(&report_for_html),
                )
                .map_err(|e| {
                    format!(
                        "failed to write crawl HTML report `{}`: {e}",
                        html_path_io.display()
                    )
                })
            })
            .await
            .map_err(|e| format!("crawl HTML report task join failed: {e}"))??;
            let mermaid = iosmux_core::render_mermaid_graph(&report.screens, &report.transitions);
            Ok(ToolOutput::json_val(&json!({
                "report": report,
                "mermaid": mermaid,
                "html_path": html_path,
            })))
        })
        .await
    }

    pub(crate) async fn maestro_tool(&self, args: Value) -> Result<ToolOutput, String> {
        let action = args
            .get("action")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing required argument `action`".to_string())?;
        match action {
            "import" => {
                let yaml = args
                    .get("yaml")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "import requires `yaml`".to_string())?;
                let name = args
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("maestro-flow");
                let spec =
                    iosmux_core::import_maestro_yaml(name, yaml).map_err(|e| e.to_string())?;
                let toml = iosmux_core::render_flow_toml(&spec).map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(&json!({ "flow": spec, "toml": toml })))
            }
            "export" => {
                let flow_path = args
                    .get("flow_path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "export requires `flow_path`".to_string())?;
                let spec =
                    iosmux_core::load_flow_file(Path::new(flow_path)).map_err(|e| e.to_string())?;
                let yaml = iosmux_core::export_maestro_yaml(&spec);
                Ok(ToolOutput::json_val(&json!({ "yaml": yaml })))
            }
            other => Err(format!(
                "unsupported maestro action `{other}` (use import|export)"
            )),
        }
    }

    pub(crate) async fn simbox_tool(&self, args: Value) -> Result<ToolOutput, String> {
        let action = args
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("status");
        let bin = args.get("bin").and_then(Value::as_str);
        let ignore_load = args
            .get("ignore_load_limit")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let res = match action {
            "status" => iosmux_core::simbox_status(bin).await,
            "doctor" => {
                let profile = args.get("profile").and_then(Value::as_str);
                iosmux_core::simbox_doctor(bin, profile, true).await
            }
            "setup" => {
                let dev = args.get("device").and_then(Value::as_str).unwrap_or("iphone");
                let dry_run = args.get("dry_run").and_then(Value::as_bool).unwrap_or(true);
                let with_dev = args.get("dev").and_then(Value::as_bool).unwrap_or(false);
                iosmux_core::simbox_setup(bin, dev, dry_run, with_dev, !dry_run).await
            }
            "start" => {
                let dev = args
                    .get("device")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "start requires `device`".to_string())?;
                let timeout = args.get("timeout_secs").and_then(Value::as_u64).unwrap_or(360);
                iosmux_core::simbox_start(bin, dev, timeout, ignore_load).await
            }
            "stop" => {
                let dev = args
                    .get("device")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "stop requires `device`".to_string())?;
                iosmux_core::simbox_stop(bin, dev).await
            }
            "snap" => {
                let dir = args
                    .get("dir")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "snap requires `dir`".to_string())?;
                let epoch_ms = args.get("epoch_ms").and_then(Value::as_u64).or_else(|| {
                    args.get("out")
                        .and_then(Value::as_str)
                        .and_then(|s| s.trim().parse::<u64>().ok())
                });
                iosmux_core::simbox_snap_world(bin, dir, epoch_ms).await
            }
            "fork" => {
                let world = args
                    .get("world")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "fork requires `world`".to_string())?;
                let label = args
                    .get("label")
                    .or_else(|| args.get("out"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                iosmux_core::simbox_fork_digest(bin, world, label).await
            }
            "verify" => {
                let spec = args
                    .get("spec")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "verify requires `spec`".to_string())?;
                let world = args
                    .get("world")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "verify requires `world`".to_string())?;
                let before = args.get("before").and_then(Value::as_str);
                let spec_sha256 = args.get("spec_sha256").and_then(Value::as_str);
                iosmux_core::simbox_verify_with_options(bin, spec, world, before, spec_sha256).await
            }
            "diff" => {
                let a = args
                    .get("world_a")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "diff requires `world_a`".to_string())?;
                let b = args
                    .get("world_b")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "diff requires `world_b`".to_string())?;
                iosmux_core::simbox_diff(bin, a, b).await
            }
            "chaos" => {
                let world = args.get("world").and_then(Value::as_str).unwrap_or("");
                let profile = args.get("profile").and_then(Value::as_str);
                let extra_args = string_array(&args, "args");
                iosmux_core::simbox_chaos(bin, world, profile, &extra_args).await
            }
            "equiv" => {
                let world_a = args
                    .get("world_a")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "equiv requires `world_a`".to_string())?;
                let world_b = args
                    .get("world_b")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "equiv requires `world_b`".to_string())?;
                let spec = args.get("spec").and_then(Value::as_str);
                let extra_args = string_array(&args, "args");
                iosmux_core::simbox_equiv(bin, world_a, world_b, spec, &extra_args).await
            }
            "shrink" => {
                let spec = args
                    .get("spec")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "shrink requires `spec`".to_string())?;
                let world = args
                    .get("world")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "shrink requires `world`".to_string())?;
                let trace = args.get("trace").and_then(Value::as_str);
                let extra_args = string_array(&args, "args");
                iosmux_core::simbox_shrink(bin, spec, world, trace, &extra_args).await
            }
            "bisect" => {
                let spec = args
                    .get("spec")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "bisect requires `spec`".to_string())?;
                let good_world = args
                    .get("good_world")
                    .or_else(|| args.get("world_a"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| "bisect requires `good_world`".to_string())?;
                let bad_world = args
                    .get("bad_world")
                    .or_else(|| args.get("world_b"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| "bisect requires `bad_world`".to_string())?;
                let extra_args = string_array(&args, "args");
                iosmux_core::simbox_bisect(bin, spec, good_world, bad_world, &extra_args).await
            }
            "recover_staging" | "recover-staging" => {
                let dry_run = args.get("dry_run").and_then(Value::as_bool).unwrap_or(true);
                let extra_args = string_array(&args, "args");
                iosmux_core::simbox_recover_staging(bin, dry_run, &extra_args).await
            }
            "play" => {
                let trace = args
                    .get("trace")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "play requires `trace`".to_string())?;
                let device = args.get("device").and_then(Value::as_str);
                let extra_args = string_array(&args, "args");
                iosmux_core::simbox_play(bin, trace, device, &extra_args).await
            }
            "driver" => {
                let driver_action = args
                    .get("driver_action")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        "driver requires `driver_action` (probe|devices|capture|restore|reconcile)"
                            .to_string()
                    })?;
                let extra_args = string_array(&args, "args");
                iosmux_core::simbox_driver(bin, driver_action, &extra_args).await
            }
            "raw" => {
                let raw_args = string_array(&args, "args");
                iosmux_core::simbox_exec(bin, &raw_args, ignore_load, Some(300)).await
            }
            other => {
                return Err(format!(
                    "unsupported simbox action `{other}` (use status|doctor|setup|start|stop|snap|fork|verify|diff|chaos|equiv|shrink|bisect|recover_staging|play|driver|raw)"
                ));
            }
        }
        .map_err(|e| e.to_string())?;
        Ok(ToolOutput::json_val(
            &serde_json::to_value(res).unwrap_or(Value::Null),
        ))
    }

    pub(crate) async fn argent_tool(&self, args: Value) -> Result<ToolOutput, String> {
        let cwd = args.get("cwd").and_then(Value::as_str).map(PathBuf::from);
        let mut a_args = string_array(&args, "args");
        if a_args.is_empty() {
            a_args.push("doctor".to_string());
        }
        let res = iosmux_core::run_argent(None, &a_args, cwd.as_deref(), Some(120))
            .await
            .map_err(|e| e.to_string())?;
        Ok(ToolOutput::json_val(
            &serde_json::to_value(res).unwrap_or(Value::Null),
        ))
    }
}
