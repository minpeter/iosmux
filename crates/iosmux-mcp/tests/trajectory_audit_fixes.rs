use std::collections::HashMap;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use chrono::Utc;
use iosmux_core::{
    AppArtifact, Appearance, AxNode, AxSnapshot, AxSource, DeviceCondition, DeviceConfig,
    DeviceKind, DriverCapabilities, FrameMeta, HealthReport, HealthStatus, IosDriver, IosmuxConfig,
    IosmuxError, KeyAction, LeaseManager, NetworkAction, RectF32, Result as CoreResult, ScrollDir,
    SensorAction, TapTarget, TaskRouter, TrajectoryCollector, TrajectoryConfig,
};
use iosmux_mcp::McpServer;
use serde_json::{Value, json};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "iosmux-traj-audit-{tag}-{}-{seq}-{nanos}",
        std::process::id()
    ));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

struct AuditMockDevice {
    id: String,
    screen_label: Arc<std::sync::Mutex<String>>,
    pixel_rgb: Arc<std::sync::Mutex<[u8; 3]>>,
    fail_ax: Arc<AtomicBool>,
}

impl AuditMockDevice {
    fn new(id: &str, label: &str) -> Self {
        Self {
            id: id.to_string(),
            screen_label: Arc::new(std::sync::Mutex::new(label.to_string())),
            pixel_rgb: Arc::new(std::sync::Mutex::new([12, 34, 56])),
            fail_ax: Arc::new(AtomicBool::new(false)),
        }
    }

    fn set_label(&self, label: &str) {
        *self.screen_label.lock().unwrap() = label.to_string();
    }

    fn set_pixel(&self, rgb: [u8; 3]) {
        *self.pixel_rgb.lock().unwrap() = rgb;
    }

    fn set_fail_ax(&self, fail: bool) {
        self.fail_ax.store(fail, Ordering::SeqCst);
    }
}

#[async_trait]
impl IosDriver for AuditMockDevice {
    fn id(&self) -> &str {
        &self.id
    }

    fn kind(&self) -> DeviceKind {
        DeviceKind::IphoneSim
    }

    fn capabilities(&self) -> DriverCapabilities {
        DriverCapabilities {
            supports_source_build: true,
            supports_simulator_app: true,
            native_ax_tree: true,
            ..Default::default()
        }
    }

    async fn health_check(&self) -> CoreResult<HealthReport> {
        Ok(HealthReport {
            device_id: self.id.clone(),
            kind: DeviceKind::IphoneSim,
            status: HealthStatus::Ready,
            summary: "mock ready".into(),
            details: vec![],
            checked_at: Utc::now(),
        })
    }

    async fn prepare(&self) -> CoreResult<()> {
        Ok(())
    }

    async fn install(&self, _: &AppArtifact) -> CoreResult<String> {
        Ok("com.example.audit".into())
    }

    async fn open(&self, _: &str) -> CoreResult<()> {
        Ok(())
    }

    async fn terminate(&self, _: &str) -> CoreResult<()> {
        Ok(())
    }

    async fn snapshot_ax(&self) -> CoreResult<AxSnapshot> {
        if self.fail_ax.load(Ordering::SeqCst) {
            return Err(IosmuxError::command_failed_with_output(
                "sim-ax",
                1,
                r#"{"error":""}"#,
                "",
            ));
        }
        let label = self.screen_label.lock().unwrap().clone();
        Ok(AxSnapshot {
            source: AxSource::X86Sim,
            point_width: 402.0,
            point_height: 874.0,
            front_bundle_id: Some("com.example.audit".into()),
            rev: String::new(),
            screen_identity: String::new(),
            nodes: vec![
                AxNode {
                    id: format!("node.primary.{label}"),
                    role: "button".into(),
                    label: label.clone(),
                    clickable: true,
                    frame: RectF32 {
                        x: 20.0,
                        y: 200.0,
                        w: 360.0,
                        h: 44.0,
                    },
                    ..Default::default()
                },
                AxNode {
                    id: format!("node.detail.{label}"),
                    role: "staticText".into(),
                    label: format!("Full AX details for screen {label} {}", "x".repeat(600)),
                    clickable: false,
                    frame: RectF32 {
                        x: 20.0,
                        y: 260.0,
                        w: 360.0,
                        h: 88.0,
                    },
                    ..Default::default()
                },
            ],
        }
        .finalize())
    }

    async fn screenshot(&self, out_path: &Path) -> CoreResult<FrameMeta> {
        let rgb = *self.pixel_rgb.lock().unwrap();
        let img = image::RgbImage::from_pixel(32, 32, image::Rgb(rgb));
        img.save(out_path).unwrap();
        let bytes = std::fs::metadata(out_path).unwrap().len();
        Ok(FrameMeta {
            path: out_path.to_path_buf(),
            width: 32,
            height: 32,
            bytes,
            captured_at: Utc::now(),
        })
    }

    async fn tap(&self, _: f32, _: f32) -> CoreResult<()> {
        Ok(())
    }

    async fn tap_target(&self, _: &TapTarget) -> CoreResult<()> {
        Ok(())
    }

    async fn long_press(&self, _: &TapTarget, _: u64) -> CoreResult<()> {
        Ok(())
    }

    async fn type_text(&self, _: &str, _: bool) -> CoreResult<()> {
        Ok(())
    }

    async fn press_key(&self, _: &KeyAction) -> CoreResult<()> {
        Ok(())
    }

    async fn open_url(&self, _: &str) -> CoreResult<()> {
        Ok(())
    }

    async fn wait_still(&self, _: u32) -> CoreResult<iosmux_core::SettleResult> {
        Ok(iosmux_core::SettleResult {
            moved: false,
            settled: true,
            elapsed_ms: 1,
            detail: "settled".into(),
        })
    }

    async fn logs(&self, _: Option<&str>, _: usize) -> CoreResult<String> {
        Ok("ok".into())
    }

    async fn scroll(&self, _: ScrollDir, _: f32) -> CoreResult<()> {
        Ok(())
    }

    async fn set_appearance(&self, _: Appearance) -> CoreResult<()> {
        Ok(())
    }

    async fn set_condition(&self, _: DeviceCondition) -> CoreResult<()> {
        Ok(())
    }

    async fn defaults_read(&self, _: &str, _: Option<&str>) -> CoreResult<Value> {
        Ok(json!({}))
    }

    async fn defaults_write(&self, _: &str, _: &str, _: &str, _: Option<&str>) -> CoreResult<()> {
        Ok(())
    }

    async fn defaults_delete(&self, _: &str, _: &str) -> CoreResult<()> {
        Ok(())
    }

    async fn clipboard_set(&self, _: &str) -> CoreResult<()> {
        Ok(())
    }

    async fn network_ctl(&self, _: &NetworkAction) -> CoreResult<Value> {
        Ok(json!({ "ok": true }))
    }

    async fn sensor_ctl(&self, _: &SensorAction) -> CoreResult<Value> {
        Ok(json!({ "ok": true }))
    }

    async fn recover(&self) -> CoreResult<iosmux_core::RecoverResult> {
        Ok(iosmux_core::RecoverResult {
            recovered: true,
            method: "mock".into(),
            elapsed_ms: 1,
            detail: "ok".into(),
        })
    }

    async fn park(&self) -> CoreResult<()> {
        Ok(())
    }
}

fn build_server(dir: &Path, dev: Arc<AuditMockDevice>) -> (McpServer, PathBuf) {
    let dev_cfg: DeviceConfig = serde_json::from_value(json!({
        "id": dev.id,
        "driver": "sim",
        "kind": "iphone_sim",
        "enabled": true,
    }))
    .unwrap();
    let cfg = IosmuxConfig {
        hosts: HashMap::new(),
        devices: vec![dev_cfg],
        ..Default::default()
    };
    let router = Arc::new(TaskRouter::new(vec![dev as Arc<dyn IosDriver>]));
    let lease_mgr = LeaseManager::at_dir(dir.join("leases"));
    let traj_root = dir.join("trajectories");
    let traj_cfg = TrajectoryConfig::resolve(Some(&traj_root)).unwrap();
    let collector = TrajectoryCollector::new(Some(traj_cfg), "mcp", "test-mcp");
    let session_dir = PathBuf::from(collector.status().session_dir.unwrap());
    let server = McpServer::new(cfg, router)
        .with_lease_manager(lease_mgr)
        .with_trajectory(collector);
    (server, session_dir)
}

async fn call_tool(server: &McpServer, id: i64, name: &str, arguments: Value) -> Value {
    server
        .handle_jsonrpc_for_session(
            "default",
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {
                    "name": name,
                    "arguments": arguments,
                }
            }),
        )
        .await
        .expect("tools/call must return a JSON-RPC response")
}

fn read_manifest(session_dir: &Path) -> Value {
    let raw = std::fs::read_to_string(session_dir.join("manifest.json"))
        .expect("manifest.json must exist");
    serde_json::from_str(&raw).expect("manifest.json must be valid JSON")
}

fn read_events(session_dir: &Path) -> Vec<Value> {
    let raw =
        std::fs::read_to_string(session_dir.join("events.jsonl")).expect("events.jsonl must exist");
    raw.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("event line must be valid JSON"))
        .collect()
}

#[tokio::test]
async fn stdio_eof_and_server_drop_finalize_active_manifest() {
    // Part A: stdio EOF cleanly finalizes manifest.json via shutdown teardown.
    let dir_eof = unique_temp_dir("stdio-eof");
    let dev_eof = Arc::new(AuditMockDevice::new("sim-a", "Home"));
    let (server_eof, session_dir_eof) = build_server(&dir_eof, dev_eof);

    let req_line = format!(
        "{}\n",
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "iosmux_observe",
                "arguments": { "device_id": "sim-a" }
            }
        })
    );
    let out: Vec<u8> = Vec::new();
    server_eof
        .run_stdio_io(Cursor::new(req_line.into_bytes()), out)
        .await
        .expect("run_stdio_io should finish cleanly on EOF");

    let manifest_eof = read_manifest(&session_dir_eof);
    assert_eq!(manifest_eof["status"], "completed");
    assert!(manifest_eof["lock"]["ended_at_utc"].is_string());
    assert!(manifest_eof["lock"]["ended_at_ms"].is_u64());

    // Part B: Dropping server without explicit release still finalizes via CollectorInner::drop.
    let dir_drop = unique_temp_dir("drop-finalize");
    let session_dir_drop = {
        let dev_drop = Arc::new(AuditMockDevice::new("sim-b", "Settings"));
        let (server_drop, session_dir_drop) = build_server(&dir_drop, dev_drop);
        let resp = call_tool(
            &server_drop,
            1,
            "iosmux_observe",
            json!({ "device_id": "sim-b" }),
        )
        .await;
        assert_eq!(resp["result"]["isError"], json!(false));
        let active_manifest = read_manifest(&session_dir_drop);
        assert_eq!(active_manifest["status"], "active");
        session_dir_drop
    };
    let dropped_manifest = read_manifest(&session_dir_drop);
    assert_eq!(dropped_manifest["status"], "completed");
    assert!(dropped_manifest["lock"]["ended_at_utc"].is_string());
    assert_eq!(dropped_manifest["lock"]["end_reason"], "drop");

    let _ = std::fs::remove_dir_all(&dir_eof);
    let _ = std::fs::remove_dir_all(&dir_drop);
}

#[tokio::test]
async fn exec_screenshot_out_path_and_temp_ingested_and_deduplicated() {
    let dir = unique_temp_dir("exec-shot");
    let dev = Arc::new(AuditMockDevice::new("sim-shot", "Home"));
    let (server, session_dir) = build_server(&dir, Arc::clone(&dev));
    let ext_path = dir.join("external-shot.png");

    // 1. Explicit out_path with include_image=false must ingest into trajectory artifacts/.
    let r1 = call_tool(
        &server,
        1,
        "iosmux_exec",
        json!({
            "device_id": "sim-shot",
            "action": "screenshot",
            "out_path": ext_path.display().to_string(),
            "include_image": false
        }),
    )
    .await;
    assert_ne!(r1["result"]["isError"], json!(true));
    assert!(ext_path.exists());

    // 2. Identical frame with include_image=false (temp path, no explicit out_path) deduplicates
    //    AND keeps a deduplicated artifact reference in events.jsonl.
    let r2 = call_tool(
        &server,
        2,
        "iosmux_exec",
        json!({
            "device_id": "sim-shot",
            "action": "screenshot",
            "include_image": false
        }),
    )
    .await;
    assert_ne!(r2["result"]["isError"], json!(true));

    // 3. Different pixel frame stores a second distinct artifact.
    dev.set_pixel([200, 100, 50]);
    let r3 = call_tool(
        &server,
        3,
        "iosmux_exec",
        json!({
            "device_id": "sim-shot",
            "action": "screenshot",
            "out_path": ext_path.display().to_string(),
            "include_image": false
        }),
    )
    .await;
    assert_ne!(r3["result"]["isError"], json!(true));

    server.release_all_sessions().await;
    let manifest = read_manifest(&session_dir);
    let events = read_events(&session_dir);
    assert_eq!(events.len(), 3);

    let a1 = events[0]["artifacts"].as_array().unwrap();
    let a2 = events[1]["artifacts"].as_array().unwrap();
    let a3 = events[2]["artifacts"].as_array().unwrap();
    assert_eq!(a1.len(), 1);
    assert_eq!(a1[0]["kind"], "screenshot");
    assert_eq!(a1[0]["deduplicated"], Value::Null);
    assert!(session_dir.join(a1[0]["path"].as_str().unwrap()).exists());

    assert_eq!(a2.len(), 1);
    assert_eq!(a2[0]["kind"], "screenshot");
    assert_eq!(a2[0]["deduplicated"], json!(true));
    assert_eq!(a2[0]["path"], a1[0]["path"]);
    assert_eq!(a2[0]["sha256"], a1[0]["sha256"]);

    assert_eq!(a3.len(), 1);
    assert_eq!(a3[0]["kind"], "screenshot");
    assert_eq!(a3[0]["deduplicated"], Value::Null);
    assert_ne!(a3[0]["path"], a1[0]["path"]);
    assert!(session_dir.join(a3[0]["path"].as_str().unwrap()).exists());

    assert_eq!(manifest["summary"]["screenshot_count"], 2);
    assert_eq!(manifest["summary"]["deduplicated_screenshot_count"], 1);
    assert_eq!(manifest["summary"]["artifact_count"], 2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn observe_stores_full_ax_json_links_dedup_screenshots_and_ignores_failed_ax_count() {
    let dir = unique_temp_dir("observe-ax-dedup");
    let dev = Arc::new(AuditMockDevice::new("sim-obs", "Dashboard"));
    let (server, session_dir) = build_server(&dir, Arc::clone(&dev));

    // 1. Failed observe must NOT increment ax_snapshot_count and must not return an empty error.
    dev.set_fail_ax(true);
    let r_fail = call_tool(
        &server,
        1,
        "iosmux_observe",
        json!({ "device_id": "sim-obs", "include_image": true }),
    )
    .await;
    assert_eq!(r_fail["result"]["isError"], json!(true));
    let err_txt = r_fail["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!err_txt.trim().is_empty());

    let m_after_fail = read_manifest(&session_dir);
    assert_eq!(m_after_fail["summary"]["ax_snapshot_count"], 0);
    assert_eq!(m_after_fail["summary"]["error_count"], 1);

    // 2. Successful observe(include_image=true) stores screenshot + full AX JSON artifact.
    dev.set_fail_ax(false);
    let r_ok1 = call_tool(
        &server,
        2,
        "iosmux_observe",
        json!({ "device_id": "sim-obs", "include_image": true }),
    )
    .await;
    assert_ne!(r_ok1["result"]["isError"], json!(true));

    // 3. Second observe(include_image=true, format="json") bypasses AX short-circuit so it hits
    //    MCP screenshot deduplication (`blocks=2` text-only MCP response), yet trajectory must
    //    still record deduplicated screenshot + deduplicated AX artifact refs!
    let r_dedup = call_tool(
        &server,
        3,
        "iosmux_observe",
        json!({ "device_id": "sim-obs", "include_image": true, "format": "json" }),
    )
    .await;
    let blocks = r_dedup["result"]["content"].as_array().unwrap();
    assert_eq!(
        blocks.len(),
        2,
        "deduped MCP response should have 2 text blocks"
    );
    assert!(blocks.iter().all(|b| b["type"] == "text"));

    // 4. Third observe(include_image=true) hits AX short-circuit (screen did not change).
    let r_sc = call_tool(
        &server,
        4,
        "iosmux_observe",
        json!({ "device_id": "sim-obs", "include_image": true }),
    )
    .await;
    assert_ne!(r_sc["result"]["isError"], json!(true));

    server.release_all_sessions().await;
    let manifest = read_manifest(&session_dir);
    let events = read_events(&session_dir);
    assert_eq!(events.len(), 4);

    // Step 0: failed observe -> no artifacts (omitted via skip_serializing_if = "Vec::is_empty")
    assert_eq!(events[0]["ok"], json!(false));
    assert!(events[0].get("artifacts").is_none());

    // Step 1: full screenshot + full AX JSON on disk (>600 chars, not truncated)
    let arts1 = events[1]["artifacts"].as_array().unwrap();
    let shot1 = arts1.iter().find(|a| a["kind"] == "screenshot").unwrap();
    let ax1 = arts1.iter().find(|a| a["kind"] == "ax_tree").unwrap();
    let ax_disk_raw =
        std::fs::read_to_string(session_dir.join(ax1["path"].as_str().unwrap())).unwrap();
    let ax_disk: Value = serde_json::from_str(&ax_disk_raw).unwrap();
    assert_eq!(ax_disk["front_bundle_id"], "com.example.audit");
    assert_eq!(ax_disk["nodes"].as_array().unwrap().len(), 2);
    assert!(ax_disk["nodes"][1]["label"].as_str().unwrap().len() > 600);
    assert!(events[1]["observation_id"].is_string());

    // Step 2: MCP blocks=2 deduped observe still has both deduplicated screenshot & ax_tree refs!
    let arts2 = events[2]["artifacts"].as_array().unwrap();
    let shot2 = arts2.iter().find(|a| a["kind"] == "screenshot").unwrap();
    let ax2 = arts2.iter().find(|a| a["kind"] == "ax_tree").unwrap();
    assert_eq!(shot2["deduplicated"], json!(true));
    assert_eq!(shot2["path"], shot1["path"]);
    assert_eq!(shot2["sha256"], shot1["sha256"]);
    assert_eq!(ax2["deduplicated"], json!(true));
    assert_eq!(ax2["path"], ax1["path"]);

    // Step 3: short-circuited observe records screen_changed=false and deduplicated refs.
    assert_eq!(events[3]["short_circuited"], json!(true));
    assert_eq!(events[3]["screen_changed"], json!(false));
    let arts3 = events[3]["artifacts"].as_array().unwrap();
    let shot3 = arts3.iter().find(|a| a["kind"] == "screenshot").unwrap();
    assert_eq!(shot3["deduplicated"], json!(true));
    assert_eq!(shot3["path"], shot1["path"]);

    assert_eq!(manifest["summary"]["ax_snapshot_count"], 3);
    assert_eq!(manifest["summary"]["deduplicated_ax_count"], 2);
    assert_eq!(manifest["summary"]["deduplicated_screenshot_count"], 2);
    assert_eq!(manifest["summary"]["error_count"], 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn ui_action_steps_record_observation_and_revision_pairing() {
    let dir = unique_temp_dir("ui-pairing");
    let dev = Arc::new(AuditMockDevice::new("sim-pair", "ScreenOne"));
    let (server, session_dir) = build_server(&dir, Arc::clone(&dev));

    // Step 1: initial observe
    let _ = call_tool(
        &server,
        1,
        "iosmux_observe",
        json!({ "device_id": "sim-pair" }),
    )
    .await;

    // Step 2: tap with return_diff=true after screen changes
    dev.set_label("ScreenTwo");
    let _ = call_tool(
        &server,
        2,
        "iosmux_tap",
        json!({ "device_id": "sim-pair", "x": 100, "y": 200, "return_diff": true }),
    )
    .await;

    // Step 3: type without return_diff still preserves pre_observation_id & rev_before
    let _ = call_tool(
        &server,
        3,
        "iosmux_type",
        json!({ "device_id": "sim-pair", "text": "hello" }),
    )
    .await;

    // Step 4: batch with final_observe=true after screen changes again
    dev.set_label("ScreenThree");
    let _ = call_tool(
        &server,
        4,
        "iosmux_batch",
        json!({
            "device_id": "sim-pair",
            "steps": [{ "op": "tap", "x": 10, "y": 20 }],
            "final_observe": true
        }),
    )
    .await;

    server.release_all_sessions().await;
    let events = read_events(&session_dir);
    assert_eq!(events.len(), 4);

    let obs1 = events[0]["observation_id"].as_str().unwrap();
    let rev1 = events[0]["rev_after"].as_str().unwrap();

    // Tap with return_diff: links obs1 -> obs2, rev1 -> rev2, screen_changed = true
    assert_eq!(events[1]["method"], "iosmux_tap");
    assert_eq!(events[1]["pre_observation_id"], obs1);
    let obs2 = events[1]["observation_id"].as_str().unwrap();
    assert_ne!(obs2, obs1);
    assert_eq!(events[1]["rev_before"], rev1);
    let rev2 = events[1]["rev_after"].as_str().unwrap();
    assert_ne!(rev2, rev1);
    assert_eq!(events[1]["screen_changed"], json!(true));
    assert!(
        events[1]["artifacts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["kind"] == "ax_tree")
    );

    // Type without return_diff: still links pre_observation_id = obs2 and rev_before = rev2
    assert_eq!(events[2]["method"], "iosmux_type");
    assert_eq!(events[2]["pre_observation_id"], obs2);
    assert_eq!(events[2]["rev_before"], rev2);

    // Batch with final_observe: links obs2 -> obs3, rev2 -> rev3, screen_changed = true
    assert_eq!(events[3]["method"], "iosmux_batch");
    assert_eq!(events[3]["pre_observation_id"], obs2);
    let obs3 = events[3]["observation_id"].as_str().unwrap();
    assert_ne!(obs3, obs2);
    assert_eq!(events[3]["rev_before"], rev2);
    assert_ne!(events[3]["rev_after"].as_str().unwrap(), rev2);
    assert_eq!(events[3]["screen_changed"], json!(true));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn discovery_only_mcp_session_leaves_no_directory_while_substantive_flushes_buffer() {
    // Part A: Discovery-only session creates ZERO trajectory directory on disk.
    let dir_empty = unique_temp_dir("discovery-only");
    let empty_session_dir = {
        let dev = Arc::new(AuditMockDevice::new("sim-disc", "Home"));
        let (server, session_dir) = build_server(&dir_empty, dev);
        let _ = call_tool(&server, 1, "iosmux_devices", json!({ "action": "devices" })).await;
        let _ = call_tool(
            &server,
            2,
            "iosmux_session",
            json!({ "action": "lease_list" }),
        )
        .await;
        server.release_all_sessions().await;
        session_dir
    };
    assert!(
        !empty_session_dir.exists(),
        "discovery-only session must not materialize trajectory directory"
    );

    // Part B: Discovery calls buffered in memory, flushed once substantive call happens.
    let dir_sub = unique_temp_dir("discovery-then-sub");
    let dev = Arc::new(AuditMockDevice::new("sim-sub", "Home"));
    let (server, session_dir) = build_server(&dir_sub, dev);
    let _ = call_tool(&server, 1, "iosmux_devices", json!({ "action": "devices" })).await;
    let _ = call_tool(
        &server,
        2,
        "iosmux_session",
        json!({ "action": "lease_list" }),
    )
    .await;
    assert!(
        !session_dir.exists(),
        "directory must stay deferred until a substantive call arrives"
    );

    let _ = call_tool(
        &server,
        3,
        "iosmux_observe",
        json!({ "device_id": "sim-sub" }),
    )
    .await;
    server.release_all_sessions().await;

    assert!(session_dir.exists());
    let events = read_events(&session_dir);
    assert_eq!(events.len(), 3);
    assert_eq!(events[0]["method"], "iosmux_devices");
    assert_eq!(events[1]["method"], "iosmux_session");
    assert_eq!(events[2]["method"], "iosmux_observe");
    let manifest = read_manifest(&session_dir);
    assert_eq!(manifest["status"], "completed");
    assert_eq!(manifest["summary"]["step_count"], 3);

    let _ = std::fs::remove_dir_all(&dir_empty);
    let _ = std::fs::remove_dir_all(&dir_sub);
}
