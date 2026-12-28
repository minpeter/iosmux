use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use chrono::Utc;
use iosmux_core::{
    AppArtifact, Appearance, AxNode, AxSnapshot, AxSource, DeviceCondition, DeviceConfig,
    DeviceKind, DriverCapabilities, FrameMeta, HealthReport, HealthStatus, HostConfig,
    HostPhaseManager, HostTransport, IosDriver, IosmuxConfig, LeaseManager, NetworkAction, RectF32,
    Result as CoreResult, ScrollDir, SensorAction, TapTarget, TaskRouter, TrajectoryCollector,
    TrajectoryConfig,
};
use iosmux_driver_sim::{EphemeralSimPool, SimctlRunner};
use iosmux_mcp::schema::all_tool_definitions;
use iosmux_mcp::{
    HttpMcpOptions, McpServer, ToolMutationKind, classify_tool_mutation, session_lease_owner,
    trajectory_dir_name_for_session,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "iosmux-mcp-iso-{tag}-{}-{seq}-{nanos}",
        std::process::id()
    ));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

struct MockDevice {
    id: String,
    host: Option<String>,
    screen_label: Arc<std::sync::Mutex<String>>,
    tap_delay_ms: u64,
    tap_barrier: Arc<std::sync::Mutex<Option<Arc<tokio::sync::Barrier>>>>,
    inflight: Arc<AtomicUsize>,
    max_inflight: Arc<AtomicUsize>,
    global_inflight: Option<Arc<AtomicUsize>>,
    global_max_inflight: Option<Arc<AtomicUsize>>,
    mutation_calls: Arc<AtomicUsize>,
}

impl MockDevice {
    fn new(id: &str, label: &str) -> Self {
        Self {
            id: id.to_string(),
            host: None,
            screen_label: Arc::new(std::sync::Mutex::new(label.to_string())),
            tap_delay_ms: 0,
            tap_barrier: Arc::new(std::sync::Mutex::new(None)),
            inflight: Arc::new(AtomicUsize::new(0)),
            max_inflight: Arc::new(AtomicUsize::new(0)),
            global_inflight: None,
            global_max_inflight: None,
            mutation_calls: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn set_tap_barrier(&self, barrier: Option<Arc<tokio::sync::Barrier>>) {
        *self.tap_barrier.lock().unwrap() = barrier;
    }

    fn with_host(mut self, host: &str) -> Self {
        self.host = Some(host.to_string());
        self
    }

    fn with_delay(mut self, ms: u64) -> Self {
        self.tap_delay_ms = ms;
        self
    }

    fn with_global_counters(
        mut self,
        inflight: Arc<AtomicUsize>,
        max_inflight: Arc<AtomicUsize>,
    ) -> Self {
        self.global_inflight = Some(inflight);
        self.global_max_inflight = Some(max_inflight);
        self
    }

    fn set_label(&self, label: &str) {
        *self.screen_label.lock().unwrap() = label.to_string();
    }

    fn mutation_count(&self) -> usize {
        self.mutation_calls.load(Ordering::SeqCst)
    }

    fn max_concurrent(&self) -> usize {
        self.max_inflight.load(Ordering::SeqCst)
    }

    fn record_mutation(&self) {
        self.mutation_calls.fetch_add(1, Ordering::SeqCst);
    }
}

#[async_trait]
impl IosDriver for MockDevice {
    fn id(&self) -> &str {
        &self.id
    }

    fn kind(&self) -> DeviceKind {
        DeviceKind::IphoneSim
    }

    fn host_name(&self) -> Option<&str> {
        self.host.as_deref()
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
        self.record_mutation();
        Ok("com.example.app".into())
    }

    async fn open(&self, _: &str) -> CoreResult<()> {
        self.record_mutation();
        Ok(())
    }

    async fn terminate(&self, _: &str) -> CoreResult<()> {
        self.record_mutation();
        Ok(())
    }

    async fn snapshot_ax(&self) -> CoreResult<AxSnapshot> {
        let label = self.screen_label.lock().unwrap().clone();
        Ok(AxSnapshot {
            source: AxSource::X86Sim,
            point_width: 402.0,
            point_height: 874.0,
            front_bundle_id: Some("com.apple.Preferences".into()),
            rev: String::new(),
            screen_identity: String::new(),
            nodes: vec![AxNode {
                id: format!("node.{label}"),
                role: "button".into(),
                label,
                clickable: true,
                frame: RectF32 {
                    x: 20.0,
                    y: 200.0,
                    w: 360.0,
                    h: 44.0,
                },
                ..Default::default()
            }],
        }
        .finalize())
    }

    async fn screenshot(&self, out_path: &Path) -> CoreResult<FrameMeta> {
        let img = image::RgbImage::from_pixel(16, 16, image::Rgb([12, 34, 56]));
        img.save(out_path).unwrap();
        let bytes = std::fs::metadata(out_path).unwrap().len();
        Ok(FrameMeta {
            path: out_path.to_path_buf(),
            width: 16,
            height: 16,
            bytes,
            captured_at: Utc::now(),
        })
    }

    async fn tap(&self, _: f32, _: f32) -> CoreResult<()> {
        self.record_mutation();
        let cur = self.inflight.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_inflight.fetch_max(cur, Ordering::SeqCst);
        if let (Some(g), Some(gm)) = (&self.global_inflight, &self.global_max_inflight) {
            let gcur = g.fetch_add(1, Ordering::SeqCst) + 1;
            gm.fetch_max(gcur, Ordering::SeqCst);
        }
        let barrier_opt = self.tap_barrier.lock().unwrap().clone();
        if let Some(barrier) = barrier_opt {
            tokio::time::timeout(Duration::from_secs(5), barrier.wait())
                .await
                .expect("distinct devices must enter tap() concurrently without deadlocking");
        } else if self.tap_delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(self.tap_delay_ms)).await;
        }
        if let Some(g) = &self.global_inflight {
            g.fetch_sub(1, Ordering::SeqCst);
        }
        self.inflight.fetch_sub(1, Ordering::SeqCst);
        Ok(())
    }

    async fn tap_target(&self, _: &TapTarget) -> CoreResult<()> {
        self.tap(100.0, 200.0).await
    }

    async fn long_press(&self, _: &TapTarget, _: u64) -> CoreResult<()> {
        self.record_mutation();
        Ok(())
    }

    async fn type_text(&self, _: &str, _: bool) -> CoreResult<()> {
        self.record_mutation();
        Ok(())
    }

    async fn press_key(&self, _: &iosmux_core::KeyAction) -> CoreResult<()> {
        self.record_mutation();
        Ok(())
    }

    async fn open_url(&self, _: &str) -> CoreResult<()> {
        self.record_mutation();
        Ok(())
    }

    async fn wait_still(&self, _: u32) -> CoreResult<iosmux_core::SettleResult> {
        Ok(iosmux_core::SettleResult {
            moved: false,
            settled: true,
            elapsed_ms: 1,
            detail: "mock settled".into(),
        })
    }

    async fn logs(&self, _: Option<&str>, _: usize) -> CoreResult<String> {
        Ok("mock-log-line".into())
    }

    async fn scroll(&self, _: ScrollDir, _: f32) -> CoreResult<()> {
        self.record_mutation();
        Ok(())
    }

    async fn set_appearance(&self, _: Appearance) -> CoreResult<()> {
        self.record_mutation();
        Ok(())
    }

    async fn set_condition(&self, _: DeviceCondition) -> CoreResult<()> {
        self.record_mutation();
        Ok(())
    }

    async fn defaults_read(&self, _: &str, _: Option<&str>) -> CoreResult<Value> {
        Ok(json!({ "theme": "light" }))
    }

    async fn defaults_write(&self, _: &str, _: &str, _: &str, _: Option<&str>) -> CoreResult<()> {
        self.record_mutation();
        Ok(())
    }

    async fn defaults_delete(&self, _: &str, _: &str) -> CoreResult<()> {
        self.record_mutation();
        Ok(())
    }

    async fn clipboard_set(&self, _: &str) -> CoreResult<()> {
        self.record_mutation();
        Ok(())
    }

    async fn network_ctl(&self, _: &NetworkAction) -> CoreResult<Value> {
        self.record_mutation();
        Ok(json!({ "ok": true }))
    }

    async fn sensor_ctl(&self, _: &SensorAction) -> CoreResult<Value> {
        self.record_mutation();
        Ok(json!({ "ok": true }))
    }

    async fn recover(&self) -> CoreResult<iosmux_core::RecoverResult> {
        self.record_mutation();
        Ok(iosmux_core::RecoverResult {
            recovered: true,
            method: "mock-recover".into(),
            elapsed_ms: 1,
            detail: format!("recovered {}", self.id),
        })
    }

    async fn park(&self) -> CoreResult<()> {
        self.record_mutation();
        Ok(())
    }
}

fn device_config(id: &str, host: Option<&str>) -> DeviceConfig {
    let mut cfg: DeviceConfig = serde_json::from_value(json!({
        "id": id,
        "driver": "sim",
        "kind": "iphone_sim",
        "enabled": true,
    }))
    .unwrap();
    cfg.host = host.map(ToOwned::to_owned);
    cfg
}

fn build_test_server(
    dir: &Path,
    devices: Vec<Arc<MockDevice>>,
    hosts: HashMap<String, HostConfig>,
) -> McpServer {
    let cfg = IosmuxConfig {
        hosts,
        devices: devices
            .iter()
            .map(|d| device_config(&d.id, d.host.as_deref()))
            .collect(),
        ..Default::default()
    };
    let dyn_drivers: Vec<Arc<dyn IosDriver>> = devices
        .into_iter()
        .map(|d| d as Arc<dyn IosDriver>)
        .collect();
    let router = Arc::new(TaskRouter::new(dyn_drivers));
    let lease_mgr = LeaseManager::at_dir(dir.join("leases"));
    let phase_mgr = HostPhaseManager::with_lock_dir(dir.join("locks"));
    for (name, hcfg) in &cfg.hosts {
        phase_mgr.configure_host(name.clone(), hcfg);
    }
    McpServer::new(cfg, router)
        .with_lease_manager(lease_mgr)
        .with_phase_manager(phase_mgr)
}

fn tool_call_msg(id: i64, name: &str, arguments: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {
            "name": name,
            "arguments": arguments,
        }
    })
}

fn parse_tool_json(resp: &Value) -> Value {
    let text = resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        !text.contains('\n'),
        "MCP tool JSON payload must be compact single-line JSON, got: {text}"
    );
    serde_json::from_str(text).unwrap()
}

struct RawHttpResponse {
    status: u16,
    headers: HashMap<String, String>,
    body: String,
}

async fn send_raw_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> RawHttpResponse {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\n");
    let has_host = headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host"));
    if !has_host {
        req.push_str(&format!("Host: {addr}\r\n"));
    }
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    req.push_str("Connection: close\r\n\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8(raw).unwrap();
    let (head, body_part) = text.split_once("\r\n\r\n").unwrap();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut resp_headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            resp_headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    RawHttpResponse {
        status,
        headers: resp_headers,
        body: body_part.to_string(),
    }
}

#[test]
fn classify_tool_mutation_covers_all_49_tools_accurately() {
    let defs = all_tool_definitions();
    assert_eq!(defs.len(), 49);
    for def in &defs {
        let name = def["name"].as_str().unwrap();
        let _ = classify_tool_mutation(name, &json!({}));
    }

    // Read-only tools
    assert_eq!(
        classify_tool_mutation("iosmux_observe", &json!({})),
        ToolMutationKind::ReadOnly
    );
    assert_eq!(
        classify_tool_mutation("iosmux_defaults", &json!({ "action": "read" })),
        ToolMutationKind::ReadOnly
    );
    assert_eq!(
        classify_tool_mutation("iosmux_audit", &json!({ "dynamic_type": false })),
        ToolMutationKind::ReadOnly
    );
    assert_eq!(
        classify_tool_mutation("iosmux_exec", &json!({ "action": "ax" })),
        ToolMutationKind::ReadOnly
    );
    assert_eq!(
        classify_tool_mutation(
            "iosmux_exec",
            &json!({ "action": "alert", "alert_action": "status" })
        ),
        ToolMutationKind::ReadOnly
    );
    assert_eq!(
        classify_tool_mutation("iosmux_system", &json!({ "action": "list_apps" })),
        ToolMutationKind::ReadOnly
    );
    assert_eq!(
        classify_tool_mutation("iosmux_network", &json!({ "action": "log" })),
        ToolMutationKind::ReadOnly
    );
    assert_eq!(
        classify_tool_mutation("iosmux_host_lifecycle", &json!({ "action": "lock_status" })),
        ToolMutationKind::ReadOnly
    );

    // Mutating device tools (including previously-unguarded tools)
    for (tool, args) in [
        ("iosmux_tap", json!({ "text": "Go" })),
        ("iosmux_type", json!({ "text": "hello" })),
        ("iosmux_key", json!({ "key": "enter" })),
        ("iosmux_scroll", json!({ "direction": "down" })),
        ("iosmux_open_url", json!({ "url": "https://example.com" })),
        ("iosmux_batch", json!({ "steps": [] })),
        ("iosmux_gesture", json!({ "action": "long_press" })),
        (
            "iosmux_flow",
            json!({ "flow": { "name": "f", "steps": [] } }),
        ),
        ("iosmux_crawl", json!({ "bundle_id": "com.example" })),
        (
            "iosmux_defaults",
            json!({ "action": "write", "key": "k", "value": "v" }),
        ),
        ("iosmux_defaults", json!({ "action": "delete", "key": "k" })),
        ("iosmux_condition", json!({ "condition": "network_3g" })),
        ("iosmux_env", json!({ "appearance": "dark" })),
        (
            "iosmux_system",
            json!({ "action": "clipboard_set", "text": "x" }),
        ),
        ("iosmux_network", json!({ "action": "clear" })),
        (
            "iosmux_sensors",
            json!({ "sensor": "camera", "mode": "image" }),
        ),
        ("iosmux_recover", json!({})),
        ("iosmux_launch_bench", json!({ "bundle_id": "com.example" })),
        ("iosmux_audit", json!({ "dynamic_type": true })),
        (
            "iosmux_dev",
            json!({ "target": "com.example", "mode": "run" }),
        ),
        (
            "iosmux_exec",
            json!({ "action": "appearance", "mode": "dark" }),
        ),
    ] {
        assert_eq!(
            classify_tool_mutation(tool, &args),
            ToolMutationKind::MutatingDevice,
            "expected MutatingDevice for {tool} with {args}"
        );
    }

    // Host-level tools
    assert_eq!(
        classify_tool_mutation("iosmux_build", &json!({ "host": "mac", "cmd": "true" })),
        ToolMutationKind::HostLevel
    );
    assert_eq!(
        classify_tool_mutation(
            "iosmux_host_lifecycle",
            &json!({ "host": "mac", "action": "lock_break" })
        ),
        ToolMutationKind::HostLevel
    );
}

#[tokio::test]
async fn concurrent_sessions_isolate_defaults_snapshots_and_record_paths() {
    let dir = unique_temp_dir("session-iso");
    let dev_a = Arc::new(MockDevice::new("dev-a", "Alpha-V1"));
    let dev_b = Arc::new(MockDevice::new("dev-b", "Beta-V1"));
    let srv = build_test_server(
        &dir,
        vec![Arc::clone(&dev_a), Arc::clone(&dev_b)],
        HashMap::new(),
    );

    let rec_a = dir.join("rec-a.jsonl");
    let rec_b = dir.join("rec-b.jsonl");

    // Configure Session A and Session B independently
    let set_a = srv
        .handle_jsonrpc_for_session(
            "sess-a",
            tool_call_msg(
                1,
                "iosmux_session",
                json!({
                    "action": "set",
                    "device_id": "dev-a",
                    "bundle_id": "com.example.alpha",
                    "record_path": rec_a.display().to_string(),
                }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(set_a["result"]["isError"], false);

    let set_b = srv
        .handle_jsonrpc_for_session(
            "sess-b",
            tool_call_msg(
                2,
                "iosmux_session",
                json!({
                    "action": "set",
                    "device_id": "dev-b",
                    "bundle_id": "com.example.beta",
                    "record_path": rec_b.display().to_string(),
                }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(set_b["result"]["isError"], false);

    // Verify isolated session defaults
    let get_a = parse_tool_json(
        &srv.handle_jsonrpc_for_session(
            "sess-a",
            tool_call_msg(3, "iosmux_session", json!({ "action": "get" })),
        )
        .await
        .unwrap(),
    );
    let get_b = parse_tool_json(
        &srv.handle_jsonrpc_for_session(
            "sess-b",
            tool_call_msg(4, "iosmux_session", json!({ "action": "get" })),
        )
        .await
        .unwrap(),
    );
    assert_eq!(get_a["device_id"], "dev-a");
    assert_eq!(get_a["bundle_id"], "com.example.alpha");
    assert_eq!(get_b["device_id"], "dev-b");
    assert_eq!(get_b["bundle_id"], "com.example.beta");
    assert_ne!(get_a["owner"], get_b["owner"]);

    // Session A observes its default device (dev-a -> Alpha-V1)
    let obs_a1 = srv
        .handle_jsonrpc_for_session("sess-a", tool_call_msg(5, "iosmux_observe", json!({})))
        .await
        .unwrap();
    assert_eq!(obs_a1["result"]["isError"], false);
    assert!(
        obs_a1["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("Alpha-V1")
    );

    // Session B observes dev-a explicitly -> MUST get full AX tree (NOT short-circuited by Session A!)
    let obs_b_on_a1 = srv
        .handle_jsonrpc_for_session(
            "sess-b",
            tool_call_msg(6, "iosmux_observe", json!({ "device_id": "dev-a" })),
        )
        .await
        .unwrap();
    assert_eq!(obs_b_on_a1["result"]["isError"], false);
    let b_txt = obs_b_on_a1["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    assert!(
        !b_txt.starts_with("The screen did not change."),
        "Session B must not inherit Session A's snapshot cache: {b_txt}"
    );
    assert!(b_txt.contains("Alpha-V1"));

    // Screen on dev-a changes to Alpha-V2; Session B observes dev-a first (updating ONLY Session B's cache)
    dev_a.set_label("Alpha-V2");
    let obs_b_on_a2 = srv
        .handle_jsonrpc_for_session(
            "sess-b",
            tool_call_msg(7, "iosmux_observe", json!({ "device_id": "dev-a" })),
        )
        .await
        .unwrap();
    assert!(
        obs_b_on_a2["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("Alpha-V2")
    );

    // Session A now observes dev-a with diff -> MUST still see the transition from Alpha-V1 -> Alpha-V2!
    let obs_a2 = srv
        .handle_jsonrpc_for_session(
            "sess-a",
            tool_call_msg(8, "iosmux_observe", json!({ "format": "diff" })),
        )
        .await
        .unwrap();
    let a2_txt = obs_a2["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        !a2_txt.starts_with("The screen did not change."),
        "Session B's observe corrupted Session A's diff baseline: {a2_txt}"
    );
    assert!(
        a2_txt.contains("Alpha-V2"),
        "expected Alpha-V2 in diff: {a2_txt}"
    );

    // Second consecutive observe by Session A on unchanged Alpha-V2 short-circuits cleanly
    let obs_a3 = srv
        .handle_jsonrpc_for_session("sess-a", tool_call_msg(9, "iosmux_observe", json!({})))
        .await
        .unwrap();
    assert!(
        obs_a3["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .starts_with("The screen did not change.")
    );

    // Mutate default devices concurrently in Session A and Session B
    let (tap_a, tap_b) = tokio::join!(
        srv.handle_jsonrpc_for_session(
            "sess-a",
            tool_call_msg(10, "iosmux_tap", json!({ "text": "Alpha-V2" })),
        ),
        srv.handle_jsonrpc_for_session(
            "sess-b",
            tool_call_msg(11, "iosmux_tap", json!({ "text": "Beta-V1" })),
        ),
    );
    assert_eq!(tap_a.unwrap()["result"]["isError"], false);
    assert_eq!(tap_b.unwrap()["result"]["isError"], false);

    // Verify per-session record_path files never cross-contaminate
    let actions_a = iosmux_core::load_recorded_session_jsonl(&rec_a).unwrap();
    let actions_b = iosmux_core::load_recorded_session_jsonl(&rec_b).unwrap();
    assert!(actions_a.iter().any(|r| r.tool == "iosmux_tap"));
    assert!(
        actions_a
            .iter()
            .all(|r| r.device_id.as_deref() == Some("dev-a"))
    );
    assert!(actions_b.iter().any(|r| r.tool == "iosmux_tap"));
    assert!(
        actions_b
            .iter()
            .filter(|r| r.tool == "iosmux_tap")
            .all(|r| r.device_id.as_deref() == Some("dev-b"))
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn central_mutating_guard_blocks_all_unguarded_tools_and_enforces_fencing() {
    let dir = unique_temp_dir("central-guard");
    let dev_a = Arc::new(MockDevice::new("dev-a", "General"));
    let srv = build_test_server(&dir, vec![Arc::clone(&dev_a)], HashMap::new());

    // Session A observes and taps dev-a (automatically acquires session-scoped lease + fencing token)
    let obs_a = srv
        .handle_jsonrpc_for_session(
            "sess-a",
            tool_call_msg(1, "iosmux_observe", json!({ "device_id": "dev-a" })),
        )
        .await
        .unwrap();
    assert_eq!(obs_a["result"]["isError"], false);

    let tap_a = srv
        .handle_jsonrpc_for_session(
            "sess-a",
            tool_call_msg(
                2,
                "iosmux_tap",
                json!({ "device_id": "dev-a", "text": "General" }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(tap_a["result"]["isError"], false);
    let mutations_after_a = dev_a.mutation_count();
    assert_eq!(mutations_after_a, 1);

    // Verify lease owner uses session-scoped PID format (never "mcp-agent")
    let leases = srv.lease_manager().list().unwrap();
    assert_eq!(leases.len(), 1);
    assert_eq!(leases[0].owner, session_lease_owner("sess-a"));
    assert!(leases[0].owner.contains(&std::process::id().to_string()));
    assert!(leases[0].fencing_token >= 1);

    // Session B attempts ALL previously-unguarded mutating tools on dev-a -> EVERY ONE MUST BE BLOCKED!
    let blocked_calls: Vec<(&str, Value)> = vec![
        (
            "iosmux_batch",
            json!({ "device_id": "dev-a", "steps": [{ "op": "tap", "text": "General" }] }),
        ),
        (
            "iosmux_gesture",
            json!({ "device_id": "dev-a", "action": "long_press", "text": "General" }),
        ),
        (
            "iosmux_flow",
            json!({
                "device_id": "dev-a",
                "flow": { "name": "blocked", "steps": [{ "op": "tap", "text": "General" }] }
            }),
        ),
        (
            "iosmux_crawl",
            json!({ "device_id": "dev-a", "bundle_id": "com.apple.Preferences", "max_steps": 1 }),
        ),
        (
            "iosmux_defaults",
            json!({
                "device_id": "dev-a",
                "bundle_id": "com.apple.Preferences",
                "action": "write",
                "key": "example-key",
                "value": "example-val"
            }),
        ),
        (
            "iosmux_defaults",
            json!({
                "device_id": "dev-a",
                "bundle_id": "com.apple.Preferences",
                "action": "delete",
                "key": "example-key"
            }),
        ),
        ("iosmux_recover", json!({ "device_id": "dev-a" })),
        (
            "iosmux_condition",
            json!({ "device_id": "dev-a", "condition": "network_3g" }),
        ),
        (
            "iosmux_env",
            json!({ "device_id": "dev-a", "appearance": "dark" }),
        ),
        (
            "iosmux_system",
            json!({ "device_id": "dev-a", "action": "clipboard_set", "text": "blocked" }),
        ),
        (
            "iosmux_network",
            json!({ "device_id": "dev-a", "action": "clear" }),
        ),
        (
            "iosmux_sensors",
            json!({ "device_id": "dev-a", "sensor": "camera", "mode": "image", "source": "/tmp/mock.png" }),
        ),
        (
            "iosmux_launch_bench",
            json!({ "device_id": "dev-a", "bundle_id": "com.apple.Preferences", "runs": 1 }),
        ),
        (
            "iosmux_exec",
            json!({ "device_id": "dev-a", "action": "appearance", "mode": "dark" }),
        ),
        (
            "iosmux_audit",
            json!({ "device_id": "dev-a", "dynamic_type": true }),
        ),
    ];

    for (idx, (tool, args)) in blocked_calls.into_iter().enumerate() {
        let resp = srv
            .handle_jsonrpc_for_session("sess-b", tool_call_msg(100 + idx as i64, tool, args))
            .await
            .unwrap();
        assert_eq!(
            resp["result"]["isError"], true,
            "expected Session B `{tool}` to be blocked by central mutating lease guard"
        );
        let err_json = parse_tool_json(&resp);
        assert_eq!(
            err_json["error"]["code"], "CONFLICT",
            "expected CONFLICT error code for blocked `{tool}`, got: {err_json}"
        );
    }

    // Zero mutating driver calls slipped through from Session B!
    assert_eq!(dev_a.mutation_count(), mutations_after_a);

    // Read-only observe & defaults read STILL succeed for Session B without corrupting Session A's snapshot
    let obs_b = srv
        .handle_jsonrpc_for_session(
            "sess-b",
            tool_call_msg(200, "iosmux_observe", json!({ "device_id": "dev-a" })),
        )
        .await
        .unwrap();
    assert_eq!(obs_b["result"]["isError"], false);
    assert!(
        obs_b["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("General")
    );

    let def_read_b = srv
        .handle_jsonrpc_for_session(
            "sess-b",
            tool_call_msg(
                201,
                "iosmux_defaults",
                json!({ "device_id": "dev-a", "bundle_id": "com.apple.Preferences", "action": "read" }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(def_read_b["result"]["isError"], false);

    // Session A's next observe still detects unchanged screen (unaffected by Session B)
    let obs_a2 = srv
        .handle_jsonrpc_for_session(
            "sess-a",
            tool_call_msg(202, "iosmux_observe", json!({ "device_id": "dev-a" })),
        )
        .await
        .unwrap();
    assert!(
        obs_a2["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .starts_with("The screen did not change.")
    );

    // Fencing token enforcement: externally force-release Session A's lease -> Session A's stale token
    // MUST fail closed even if no new owner took the lease yet!
    srv.lease_manager().release("dev-a", None, true).unwrap();
    let stale_tap_a = srv
        .handle_jsonrpc_for_session(
            "sess-a",
            tool_call_msg(
                203,
                "iosmux_tap",
                json!({ "device_id": "dev-a", "text": "General" }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(stale_tap_a["result"]["isError"], true);
    let err_json = parse_tool_json(&stale_tap_a);
    assert_eq!(err_json["error"]["code"], "CONFLICT");
    assert!(
        err_json["error"]["message"]
            .as_str()
            .unwrap()
            .to_ascii_lowercase()
            .contains("fencing")
    );
    assert_eq!(dev_a.mutation_count(), mutations_after_a);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn per_device_mutation_lock_serializes_same_device_and_parallelizes_distinct_devices() {
    let dir = unique_temp_dir("per-device-lock");
    let global_inflight = Arc::new(AtomicUsize::new(0));
    let global_max = Arc::new(AtomicUsize::new(0));

    let dev_a = Arc::new(
        MockDevice::new("dev-a", "A")
            .with_delay(120)
            .with_global_counters(Arc::clone(&global_inflight), Arc::clone(&global_max)),
    );
    let dev_b = Arc::new(
        MockDevice::new("dev-b", "B")
            .with_delay(120)
            .with_global_counters(Arc::clone(&global_inflight), Arc::clone(&global_max)),
    );
    let srv = build_test_server(
        &dir,
        vec![Arc::clone(&dev_a), Arc::clone(&dev_b)],
        HashMap::new(),
    );

    // Two concurrent mutating calls to the SAME device inside one process MUST serialize (`max_inflight == 1`).
    let (r1, r2) = tokio::join!(
        srv.handle_jsonrpc_for_session(
            "sess-same",
            tool_call_msg(
                1,
                "iosmux_tap",
                json!({ "device_id": "dev-a", "text": "A" })
            ),
        ),
        srv.handle_jsonrpc_for_session(
            "sess-same",
            tool_call_msg(
                2,
                "iosmux_tap",
                json!({ "device_id": "dev-a", "text": "A" })
            ),
        ),
    );
    assert_eq!(r1.unwrap()["result"]["isError"], false);
    assert_eq!(r2.unwrap()["result"]["isError"], false);
    assert_eq!(
        dev_a.max_concurrent(),
        1,
        "same-device concurrent mutating calls must never overlap"
    );

    // Release sess-same, then synchronize concurrent mutating calls against DISTINCT devices
    // using a 2-party Barrier so concurrency is proven deterministically regardless of disk jitter.
    srv.release_session("sess-same").await;
    global_max.store(0, Ordering::SeqCst);
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    dev_a.set_tap_barrier(Some(Arc::clone(&barrier)));
    dev_b.set_tap_barrier(Some(Arc::clone(&barrier)));

    let (ra, rb) = tokio::join!(
        srv.handle_jsonrpc_for_session(
            "sess-1",
            tool_call_msg(
                3,
                "iosmux_tap",
                json!({ "device_id": "dev-a", "text": "A" })
            ),
        ),
        srv.handle_jsonrpc_for_session(
            "sess-2",
            tool_call_msg(
                4,
                "iosmux_tap",
                json!({ "device_id": "dev-b", "text": "B" })
            ),
        ),
    );
    dev_a.set_tap_barrier(None);
    dev_b.set_tap_barrier(None);
    assert_eq!(ra.unwrap()["result"]["isError"], false);
    assert_eq!(rb.unwrap()["result"]["isError"], false);
    assert_eq!(dev_a.max_concurrent(), 1);
    assert_eq!(dev_b.max_concurrent(), 1);
    assert_eq!(
        global_max.load(Ordering::SeqCst),
        2,
        "distinct devices should execute concurrently without global serialization"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn lease_aware_routing_wait_queue_and_fail_closed_phase_lock() {
    let dir = unique_temp_dir("route-wait-phase");
    let mut hosts = HashMap::new();
    let hcfg = HostConfig {
        transport: HostTransport::Local,
        enforce_two_phase: true,
        max_concurrent_sims: 2,
        lock_timeout_secs: Some(1),
        ..Default::default()
    };
    hosts.insert("mac-local".to_string(), hcfg);

    let dev_a = Arc::new(MockDevice::new("dev-a", "A").with_host("mac-local"));
    let dev_b = Arc::new(MockDevice::new("dev-b", "B").with_host("mac-local"));
    let srv = build_test_server(&dir, vec![Arc::clone(&dev_a), Arc::clone(&dev_b)], hosts);

    // 1. Session A runs iosmux_dev (auto-route) -> picks dev-a & acquires lease
    let dev_a_resp = srv
        .handle_jsonrpc_for_session(
            "sess-a",
            tool_call_msg(
                1,
                "iosmux_dev",
                json!({ "target": "com.apple.Preferences", "include_image": false }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(dev_a_resp["result"]["isError"], false);
    let dev_a_json = parse_tool_json(&dev_a_resp);
    let first_device = dev_a_json["device_id"].as_str().unwrap().to_string();

    // 2. Session B runs iosmux_dev (auto-route) -> MUST skip first_device and pick the other device!
    let dev_b_resp = srv
        .handle_jsonrpc_for_session(
            "sess-b",
            tool_call_msg(
                2,
                "iosmux_dev",
                json!({ "target": "com.apple.Preferences", "include_image": false }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(dev_b_resp["result"]["isError"], false);
    let dev_b_json = parse_tool_json(&dev_b_resp);
    let second_device = dev_b_json["device_id"].as_str().unwrap().to_string();
    assert_ne!(first_device, second_device);

    // 3. Session C runs iosmux_dev with wait_secs=0 -> fails because all devices are leased
    let dev_c_nowait = srv
        .handle_jsonrpc_for_session(
            "sess-c",
            tool_call_msg(
                3,
                "iosmux_dev",
                json!({ "target": "com.apple.Preferences", "include_image": false, "wait_secs": 0 }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(dev_c_nowait["result"]["isError"], true);

    // 4. Session C runs iosmux_dev with wait_secs=5 while Session A releases after 150ms -> Session C acquires first_device!
    let srv_rel = srv.clone();
    let releaser = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        srv_rel
            .handle_jsonrpc_for_session(
                "sess-a",
                tool_call_msg(4, "iosmux_session", json!({ "action": "release" })),
            )
            .await
            .unwrap()
    });
    let dev_c_wait = srv
        .handle_jsonrpc_for_session(
            "sess-c",
            tool_call_msg(
                5,
                "iosmux_dev",
                json!({ "target": "com.apple.Preferences", "include_image": false, "wait_secs": 5 }),
            ),
        )
        .await
        .unwrap();
    let rel_resp = releaser.await.unwrap();
    assert_eq!(rel_resp["result"]["isError"], false);
    assert_eq!(dev_c_wait["result"]["isError"], false);
    let dev_c_json = parse_tool_json(&dev_c_wait);
    assert_eq!(dev_c_json["device_id"], first_device);

    // 5. iosmux_lease default owner uses session-scoped PID (never "mcp-agent")
    srv.release_session("sess-b").await;
    srv.release_session("sess-c").await;
    let acq = srv
        .handle_jsonrpc_for_session(
            "sess-lease",
            tool_call_msg(
                6,
                "iosmux_lease",
                json!({ "action": "acquire", "device_id": "dev-a" }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(acq["result"]["isError"], false);
    let acq_json = parse_tool_json(&acq);
    assert_eq!(acq_json["owner"], session_lease_owner("sess-lease"));
    assert_ne!(acq_json["owner"], "mcp-agent");

    // 6. Fail-closed phase lock: holding Phase A build permit blocks Phase B observe on mac-local
    let build_permit = srv
        .phase_manager
        .guard_for("mac-local")
        .acquire_build()
        .await
        .unwrap();
    let blocked_obs = srv
        .handle_jsonrpc_for_session(
            "sess-lease",
            tool_call_msg(7, "iosmux_observe", json!({ "device_id": "dev-a" })),
        )
        .await
        .unwrap();
    assert_eq!(blocked_obs["result"]["isError"], true);
    let lock_status = srv
        .handle_jsonrpc_for_session(
            "sess-lease",
            tool_call_msg(
                8,
                "iosmux_host_lifecycle",
                json!({ "host": "mac-local", "action": "lock_status" }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(lock_status["result"]["isError"], false);
    let ls_json = parse_tool_json(&lock_status);
    assert_eq!(ls_json["local"]["phase_state"], "phase_a_build");

    drop(build_permit);
    let lock_break = srv
        .handle_jsonrpc_for_session(
            "sess-lease",
            tool_call_msg(
                9,
                "iosmux_host_lifecycle",
                json!({ "host": "mac-local", "action": "lock_break" }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(lock_break["result"]["isError"], false);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn streamable_http_end_to_end_isolation_security_and_lifecycle() {
    let dir = unique_temp_dir("http-e2e");
    let dev_a = Arc::new(MockDevice::new("dev-a", "HttpA-V1"));
    let dev_b = Arc::new(MockDevice::new("dev-b", "HttpB-V1"));
    let srv = build_test_server(
        &dir,
        vec![Arc::clone(&dev_a), Arc::clone(&dev_b)],
        HashMap::new(),
    );

    // 1. Fail-closed security: binding non-loopback without bearer_token and without allow_insecure_remote MUST fail!
    let insecure_err = srv
        .bind_http(HttpMcpOptions {
            bind: "0.0.0.0:0".to_string(),
            bearer_token: None,
            allow_insecure_remote: false,
            session_idle_timeout_secs: 60,
        })
        .await;
    assert!(
        insecure_err.is_err(),
        "non-loopback HTTP bind without bearer token must fail closed"
    );

    // 2. Bind authenticated localhost server on ephemeral port 127.0.0.1:0
    let test_token = "example-test-placeholder-token";
    let (addr, handle) = srv
        .bind_http(HttpMcpOptions {
            bind: "127.0.0.1:0".to_string(),
            bearer_token: Some(test_token.to_string()),
            allow_insecure_remote: false,
            session_idle_timeout_secs: 60,
        })
        .await
        .unwrap();

    // GET /health -> 200 OK with 0 active sessions
    let health0 = send_raw_http(addr, "GET", "/health", &[], "").await;
    assert_eq!(health0.status, 200);
    let health0_json: Value = serde_json::from_str(&health0.body).unwrap();
    assert_eq!(health0_json["ok"], true);
    assert_eq!(health0_json["transport"], "streamable-http");
    assert_eq!(health0_json["active_sessions"], 0);

    // Invalid Origin rejected (CSRF / cross-site browser protection)
    let bad_origin = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Origin", "https://evil.example"),
            ("Authorization", &format!("Bearer {test_token}")),
        ],
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    )
    .await;
    assert_eq!(bad_origin.status, 403);

    // Null Origin rejected
    let null_origin = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Origin", "null"),
            ("Authorization", &format!("Bearer {test_token}")),
        ],
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    )
    .await;
    assert_eq!(null_origin.status, 403);

    // Invalid Host header on loopback bind rejected (DNS rebinding protection)
    let bad_host = send_raw_http(
        addr,
        "GET",
        "/health",
        &[("Host", "rebind.evil.example:8931")],
        "",
    )
    .await;
    assert_eq!(bad_host.status, 403);

    // Missing or wrong Authorization: Bearer rejected with 401
    let no_auth = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[],
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    )
    .await;
    assert_eq!(no_auth.status, 401);

    let wrong_auth = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[("Authorization", "Bearer wrong-token-value")],
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    )
    .await;
    assert_eq!(wrong_auth.status, 401);

    let auth_header = format!("Bearer {test_token}");

    // Non-initialize request without Mcp-Session-Id -> 400
    let missing_sid = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[("Authorization", &auth_header)],
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
    )
    .await;
    assert_eq!(missing_sid.status, 400);

    // Unknown Mcp-Session-Id -> 404
    let unknown_sid = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Authorization", &auth_header),
            ("Mcp-Session-Id", "deadbeef000000000000000000000000"),
        ],
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
    )
    .await;
    assert_eq!(unknown_sid.status, 404);

    // Cross-port localhost Origin is blocked with 403 to prevent cross-port loopback CSRF.
    let cross_port_origin = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Authorization", &auth_header),
            ("Origin", "http://localhost:3000"),
        ],
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    )
    .await;
    assert_eq!(cross_port_origin.status, 403);

    // Initialize Session 1 (with exact same-origin loopback Origin) and Session 2
    let same_origin = format!("http://{addr}");
    let init1 = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[("Authorization", &auth_header), ("Origin", &same_origin)],
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    )
    .await;
    assert_eq!(init1.status, 200);
    let sid1 = init1.headers.get("mcp-session-id").unwrap().clone();
    assert_eq!(sid1.len(), 32);
    assert!(sid1.chars().all(|c| c.is_ascii_hexdigit()));

    let init2 = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[("Authorization", &auth_header)],
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    )
    .await;
    assert_eq!(init2.status, 200);
    let sid2 = init2.headers.get("mcp-session-id").unwrap().clone();
    assert_ne!(sid1, sid2);

    // Health reflects 2 active sessions
    let health2 = send_raw_http(addr, "GET", "/health", &[], "").await;
    let health2_json: Value = serde_json::from_str(&health2.body).unwrap();
    assert_eq!(health2_json["active_sessions"], 2);

    // Notification returns 202 Accepted
    let notif = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[("Authorization", &auth_header), ("Mcp-Session-Id", &sid1)],
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
    )
    .await;
    assert_eq!(notif.status, 202);

    // Session 1 taps dev-a (acquires lease on dev-a) and observes dev-a
    let tap1 = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[("Authorization", &auth_header), ("Mcp-Session-Id", &sid1)],
        &serde_json::to_string(&tool_call_msg(
            10,
            "iosmux_tap",
            json!({ "device_id": "dev-a", "text": "HttpA-V1" }),
        ))
        .unwrap(),
    )
    .await;
    assert_eq!(tap1.status, 200);
    let tap1_v: Value = serde_json::from_str(&tap1.body).unwrap();
    assert_eq!(tap1_v["result"]["isError"], false);

    // Session 2 trying to mutate dev-a via HTTP MUST be blocked by central lease guard!
    let blocked2 = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[("Authorization", &auth_header), ("Mcp-Session-Id", &sid2)],
        &serde_json::to_string(&tool_call_msg(
            11,
            "iosmux_batch",
            json!({ "device_id": "dev-a", "steps": [{ "op": "tap", "text": "HttpA-V1" }] }),
        ))
        .unwrap(),
    )
    .await;
    assert_eq!(blocked2.status, 200);
    let blocked2_v: Value = serde_json::from_str(&blocked2.body).unwrap();
    assert_eq!(blocked2_v["result"]["isError"], true);
    let blocked2_err = parse_tool_json(&blocked2_v);
    assert_eq!(blocked2_err["error"]["code"], "CONFLICT");

    // DELETE /mcp for Session 1 -> 204 No Content and immediately releases dev-a lease!
    let del1 = send_raw_http(
        addr,
        "DELETE",
        "/mcp",
        &[("Authorization", &auth_header), ("Mcp-Session-Id", &sid1)],
        "",
    )
    .await;
    assert_eq!(del1.status, 204);

    // Session 1 ID is now unknown (404)
    let after_del = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[("Authorization", &auth_header), ("Mcp-Session-Id", &sid1)],
        r#"{"jsonrpc":"2.0","id":12,"method":"ping"}"#,
    )
    .await;
    assert_eq!(after_del.status, 404);

    // Session 2 can now immediately mutate dev-a!
    let tap2 = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[("Authorization", &auth_header), ("Mcp-Session-Id", &sid2)],
        &serde_json::to_string(&tool_call_msg(
            13,
            "iosmux_tap",
            json!({ "device_id": "dev-a", "text": "HttpA-V1" }),
        ))
        .unwrap(),
    )
    .await;
    assert_eq!(tap2.status, 200);
    let tap2_v: Value = serde_json::from_str(&tap2.body).unwrap();
    assert_eq!(tap2_v["result"]["isError"], false);

    handle.shutdown().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

async fn send_verbatim_http(addr: SocketAddr, raw_request: &str) -> RawHttpResponse {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(raw_request.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8(raw).unwrap();
    let (head, body_part) = text.split_once("\r\n\r\n").unwrap();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut resp_headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            resp_headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    RawHttpResponse {
        status,
        headers: resp_headers,
        body: body_part.to_string(),
    }
}

#[tokio::test]
async fn exec_and_batch_do_not_self_deadlock_with_single_crawl_slot() {
    let dir = unique_temp_dir("single-crawl-slot");
    let mut hosts = HashMap::new();
    let hcfg = HostConfig {
        transport: HostTransport::Local,
        enforce_two_phase: true,
        max_concurrent_sims: 1,
        lock_timeout_secs: Some(2),
        ..Default::default()
    };
    hosts.insert("mac-one".to_string(), hcfg);

    let dev_a = Arc::new(MockDevice::new("dev-a", "Ready").with_host("mac-one"));
    let srv = build_test_server(&dir, vec![Arc::clone(&dev_a)], hosts);

    // Every delegated `iosmux_exec` action must acquire only ONE CrawlPermit (no self-deadlock on max_concurrent_sims=1).
    let exec_cases = vec![
        json!({ "device_id": "dev-a", "action": "tap", "text": "Ready" }),
        json!({ "device_id": "dev-a", "action": "type", "text": "hello" }),
        json!({ "device_id": "dev-a", "action": "key", "key": "home" }),
        json!({ "device_id": "dev-a", "action": "scroll", "direction": "down" }),
        json!({ "device_id": "dev-a", "action": "open_url", "url": "https://example.com" }),
        json!({ "device_id": "dev-a", "action": "wait_still", "timeout_secs": 1 }),
        json!({ "device_id": "dev-a", "action": "logs", "lines": 5 }),
        json!({ "device_id": "dev-a", "action": "recover" }),
        json!({ "device_id": "dev-a", "action": "ax" }),
    ];
    for (idx, args) in exec_cases.into_iter().enumerate() {
        let resp = tokio::time::timeout(
            Duration::from_secs(10),
            srv.handle_jsonrpc_for_session(
                "sess-one",
                tool_call_msg(idx as i64 + 1, "iosmux_exec", args.clone()),
            ),
        )
        .await
        .expect("iosmux_exec must not self-deadlock on max_concurrent_sims=1")
        .unwrap();
        assert_eq!(
            resp["result"]["isError"], false,
            "iosmux_exec failed for args={args}: {resp}"
        );
    }

    // `iosmux_batch` with `wait_for` and `assert` steps must also hold a single CrawlPermit (no nested acquisition).
    let batch_resp = tokio::time::timeout(
        Duration::from_secs(10),
        srv.handle_jsonrpc_for_session(
            "sess-one",
            tool_call_msg(
                50,
                "iosmux_batch",
                json!({
                    "device_id": "dev-a",
                    "steps": [
                        { "op": "tap", "text": "Ready" },
                        { "op": "wait_for", "text": "Ready", "timeout_secs": 2 },
                        { "op": "assert", "contains": ["Ready"] }
                    ]
                }),
            ),
        ),
    )
    .await
    .expect("iosmux_batch(wait_for, assert) must not self-deadlock on max_concurrent_sims=1")
    .unwrap();
    assert_eq!(
        batch_resp["result"]["isError"], false,
        "iosmux_batch failed: {batch_resp}"
    );
    let batch_json = parse_tool_json(&batch_resp);
    assert_eq!(batch_json["ok"], true);
    assert_eq!(batch_json["steps"].as_array().unwrap().len(), 3);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn http_parser_blocks_smuggling_and_duplicate_security_headers() {
    let dir = unique_temp_dir("http-smuggling");
    let dev_a = Arc::new(MockDevice::new("dev-a", "SmuggleA"));
    let srv = build_test_server(&dir, vec![Arc::clone(&dev_a)], HashMap::new());

    let token = "example-test-placeholder-token";
    let (addr, handle) = srv
        .bind_http(HttpMcpOptions {
            bind: "127.0.0.1:0".to_string(),
            bearer_token: Some(token.to_string()),
            allow_insecure_remote: false,
            session_idle_timeout_secs: 60,
        })
        .await
        .unwrap();

    let init_body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let init_hex = format!("{:x}", init_body.len());

    // 1. Both Content-Length and Transfer-Encoding -> 400
    let cl_te = send_verbatim_http(
        addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Length: {}\r\nTransfer-Encoding: chunked\r\n\r\n{init_hex}\r\n{init_body}\r\n0\r\n\r\n",
            init_body.len()
        ),
    )
    .await;
    assert_eq!(cl_te.status, 400, "CL+TE smuggling must return 400");

    // 2. Non-exact Transfer-Encoding (`gzip, chunked` and `xchunked`) -> 400
    for te in ["gzip, chunked", "xchunked", "chunked, chunked"] {
        let resp = send_verbatim_http(
            addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nTransfer-Encoding: {te}\r\n\r\n{init_hex}\r\n{init_body}\r\n0\r\n\r\n"
            ),
        )
        .await;
        assert_eq!(resp.status, 400, "non-exact TE `{te}` must return 400");
    }

    // 3. Leading `+` in Content-Length -> 400
    let plus_cl = send_verbatim_http(
        addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Length: +{}\r\n\r\n{init_body}",
            init_body.len()
        ),
    )
    .await;
    assert_eq!(
        plus_cl.status, 400,
        "leading + in Content-Length must return 400"
    );

    // 4. Leading `+` in chunk size -> 400
    let plus_chunk = send_verbatim_http(
        addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nTransfer-Encoding: chunked\r\n\r\n+{init_hex}\r\n{init_body}\r\n0\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(
        plus_chunk.status, 400,
        "leading + in chunk size must return 400"
    );

    // 5. Valid exact `Transfer-Encoding: chunked` succeeds (200 OK)
    let valid_chunk = send_verbatim_http(
        addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nTransfer-Encoding: chunked\r\n\r\n{init_hex}\r\n{init_body}\r\n0\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(
        valid_chunk.status, 200,
        "exact chunked body must succeed: {}",
        valid_chunk.body
    );
    let sid = valid_chunk.headers.get("mcp-session-id").unwrap().clone();

    // 6. Duplicate security-critical / framing headers MUST all return 400
    let dup_cases = vec![
        (
            "duplicate Host",
            format!("GET /health HTTP/1.1\r\nHost: evil.example\r\nHost: {addr}\r\n\r\n"),
        ),
        (
            "duplicate Origin",
            format!(
                "GET /health HTTP/1.1\r\nHost: {addr}\r\nOrigin: https://evil.example\r\nOrigin: http://127.0.0.1:3000\r\n\r\n"
            ),
        ),
        (
            "duplicate Authorization",
            format!(
                "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer wrong\r\nAuthorization: Bearer {token}\r\nContent-Length: 2\r\n\r\n{{}}"
            ),
        ),
        (
            "duplicate Transfer-Encoding",
            format!(
                "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
            ),
        ),
        (
            "duplicate Mcp-Session-Id",
            format!(
                "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nMcp-Session-Id: {sid}\r\nMcp-Session-Id: {sid}\r\nContent-Length: 2\r\n\r\n{{}}"
            ),
        ),
        (
            "duplicate Content-Length",
            format!(
                "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{{}}"
            ),
        ),
    ];
    for (label, raw) in dup_cases {
        let resp = send_verbatim_http(addr, &raw).await;
        assert_eq!(
            resp.status, 400,
            "{label} must return 400, got {}",
            resp.status
        );
    }

    // 7. Extra trailing tokens on request line -> 400
    let extra_tok = send_verbatim_http(
        addr,
        &format!("GET /health HTTP/1.1 EXTRA\r\nHost: {addr}\r\n\r\n"),
    )
    .await;
    assert_eq!(
        extra_tok.status, 400,
        "extra request-line token must return 400"
    );

    // 8. Missing Host header on HTTP/1.1 AND HTTP/1.0 loopback requests -> 400
    let no_host_11 = send_verbatim_http(addr, "GET /health HTTP/1.1\r\n\r\n").await;
    assert_eq!(
        no_host_11.status, 400,
        "HTTP/1.1 without Host must return 400"
    );
    let no_host_10 = send_verbatim_http(addr, "GET /health HTTP/1.0\r\n\r\n").await;
    assert_eq!(
        no_host_10.status, 400,
        "HTTP/1.0 loopback without Host must return 400"
    );

    handle.shutdown().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn cross_session_lease_renew_and_release_blocked_without_force() {
    let dir = unique_temp_dir("cross-sess-lease");
    let dev_a = Arc::new(MockDevice::new("dev-a", "LeaseA"));
    let srv = build_test_server(&dir, vec![Arc::clone(&dev_a)], HashMap::new());

    // 1. Direct/stdio sessions: Session A acquires dev-a; Session B omits `owner` on renew/release/lease_release -> MUST fail!
    let acq_a = srv
        .handle_jsonrpc_for_session(
            "sess-a",
            tool_call_msg(
                1,
                "iosmux_lease",
                json!({ "action": "acquire", "device_id": "dev-a", "ttl_secs": 300 }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(acq_a["result"]["isError"], false);

    let renew_b = srv
        .handle_jsonrpc_for_session(
            "sess-b",
            tool_call_msg(
                2,
                "iosmux_lease",
                json!({ "action": "renew", "device_id": "dev-a", "ttl_secs": 600 }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(renew_b["result"]["isError"], true);
    assert_eq!(parse_tool_json(&renew_b)["error"]["code"], "CONFLICT");

    let rel_b = srv
        .handle_jsonrpc_for_session(
            "sess-b",
            tool_call_msg(
                3,
                "iosmux_lease",
                json!({ "action": "release", "device_id": "dev-a" }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(rel_b["result"]["isError"], true);
    assert_eq!(parse_tool_json(&rel_b)["error"]["code"], "CONFLICT");

    let sess_rel_b = srv
        .handle_jsonrpc_for_session(
            "sess-b",
            tool_call_msg(
                4,
                "iosmux_session",
                json!({ "action": "lease_release", "device_id": "dev-a" }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(sess_rel_b["result"]["isError"], true);
    assert_eq!(parse_tool_json(&sess_rel_b)["error"]["code"], "CONFLICT");

    // Session A's lease is untouched and Session A can still renew & release its own lease with omitted `owner`!
    let renew_a = srv
        .handle_jsonrpc_for_session(
            "sess-a",
            tool_call_msg(
                5,
                "iosmux_lease",
                json!({ "action": "renew", "device_id": "dev-a", "ttl_secs": 600 }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(renew_a["result"]["isError"], false);

    let rel_a = srv
        .handle_jsonrpc_for_session(
            "sess-a",
            tool_call_msg(
                6,
                "iosmux_lease",
                json!({ "action": "release", "device_id": "dev-a" }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(rel_a["result"]["isError"], false);

    // 2. Strict Streamable HTTP sessions: Session 2 cannot impersonate Session 1's owner either unless force: true
    let (addr, handle) = srv
        .bind_http(HttpMcpOptions {
            bind: "127.0.0.1:0".to_string(),
            bearer_token: None,
            allow_insecure_remote: false,
            session_idle_timeout_secs: 60,
        })
        .await
        .unwrap();

    let init1 = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[],
        r#"{"jsonrpc":"2.0","id":10,"method":"initialize","params":{}}"#,
    )
    .await;
    let sid1 = init1.headers.get("mcp-session-id").unwrap().clone();
    let owner1 = session_lease_owner(&sid1);

    let init2 = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[],
        r#"{"jsonrpc":"2.0","id":11,"method":"initialize","params":{}}"#,
    )
    .await;
    let sid2 = init2.headers.get("mcp-session-id").unwrap().clone();

    let http_acq1 = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[("Mcp-Session-Id", &sid1)],
        &serde_json::to_string(&tool_call_msg(
            12,
            "iosmux_lease",
            json!({ "action": "acquire", "device_id": "dev-a", "ttl_secs": 300 }),
        ))
        .unwrap(),
    )
    .await;
    assert_eq!(
        serde_json::from_str::<Value>(&http_acq1.body).unwrap()["result"]["isError"],
        false
    );

    // Session 2 impersonation attempts (omitted owner + explicit Session 1 owner) MUST all fail closed
    for (idx, (tool, args)) in [
        (
            "iosmux_lease",
            json!({ "action": "renew", "device_id": "dev-a", "owner": owner1 }),
        ),
        (
            "iosmux_lease",
            json!({ "action": "release", "device_id": "dev-a", "owner": owner1 }),
        ),
        (
            "iosmux_lease",
            json!({ "action": "acquire", "device_id": "dev-a", "owner": owner1 }),
        ),
        (
            "iosmux_session",
            json!({ "action": "lease_release", "device_id": "dev-a", "owner": owner1 }),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let resp = send_raw_http(
            addr,
            "POST",
            "/mcp",
            &[("Mcp-Session-Id", &sid2)],
            &serde_json::to_string(&tool_call_msg(20 + idx as i64, tool, args)).unwrap(),
        )
        .await;
        let v: Value = serde_json::from_str(&resp.body).unwrap();
        assert_eq!(
            v["result"]["isError"], true,
            "HTTP impersonation `{tool}` must be blocked"
        );
        assert_eq!(parse_tool_json(&v)["error"]["code"], "CONFLICT");
    }

    // Explicit `force: true` still works as an administrative override
    let force_rel = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[("Mcp-Session-Id", &sid2)],
        &serde_json::to_string(&tool_call_msg(
            30,
            "iosmux_lease",
            json!({ "action": "release", "device_id": "dev-a", "force": true }),
        ))
        .unwrap(),
    )
    .await;
    assert_eq!(
        serde_json::from_str::<Value>(&force_rel.body).unwrap()["result"]["isError"],
        false
    );

    handle.shutdown().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn dev_auto_route_handles_concurrent_toctou_lease_race() {
    let dir = unique_temp_dir("dev-toctou");
    let dev_a = Arc::new(MockDevice::new("dev-a", "DevA"));
    let dev_b = Arc::new(MockDevice::new("dev-b", "DevB"));
    let srv = build_test_server(
        &dir,
        vec![Arc::clone(&dev_a), Arc::clone(&dev_b)],
        HashMap::new(),
    );

    // Two concurrent `iosmux_dev` auto-routes with both devices initially unleased:
    // even when both observe empty leases simultaneously (TOCTOU), the loser on candidate #0
    // MUST fall through `dec.selected` and acquire candidate #1 instead of failing!
    let (r1, r2) = tokio::join!(
        srv.handle_jsonrpc_for_session(
            "sess-r1",
            tool_call_msg(
                1,
                "iosmux_dev",
                json!({ "target": "com.apple.Preferences", "include_image": false }),
            ),
        ),
        srv.handle_jsonrpc_for_session(
            "sess-r2",
            tool_call_msg(
                2,
                "iosmux_dev",
                json!({ "target": "com.apple.Preferences", "include_image": false }),
            ),
        ),
    );
    let r1 = r1.unwrap();
    let r2 = r2.unwrap();
    assert_eq!(r1["result"]["isError"], false, "r1 failed: {r1}");
    assert_eq!(r2["result"]["isError"], false, "r2 failed: {r2}");
    let d1 = parse_tool_json(&r1)["device_id"]
        .as_str()
        .unwrap()
        .to_string();
    let d2 = parse_tool_json(&r2)["device_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(
        d1, d2,
        "concurrent auto-routed sessions must land on distinct devices"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn streamable_http_idle_reaper_evicts_expired_session_and_releases_leases() {
    let dir = unique_temp_dir("http-reaper");
    let dev_a = Arc::new(MockDevice::new("dev-a", "IdleA"));
    let srv = build_test_server(&dir, vec![Arc::clone(&dev_a)], HashMap::new());

    let (addr, handle) = srv
        .bind_http(HttpMcpOptions {
            bind: "127.0.0.1:0".to_string(),
            bearer_token: None,
            allow_insecure_remote: false,
            session_idle_timeout_secs: 1,
        })
        .await
        .unwrap();

    let init = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[],
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    )
    .await;
    assert_eq!(init.status, 200);
    let sid = init.headers.get("mcp-session-id").unwrap().clone();

    let tap = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[("Mcp-Session-Id", &sid)],
        &serde_json::to_string(&tool_call_msg(
            2,
            "iosmux_tap",
            json!({ "device_id": "dev-a", "text": "IdleA" }),
        ))
        .unwrap(),
    )
    .await;
    assert_eq!(tap.status, 200);
    assert_eq!(srv.lease_manager().list().unwrap().len(), 1);
    assert_eq!(srv.active_session_count(), 1);

    // Wait for background idle reaper to evict the 1s-idle session and release its lease
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if srv.active_session_count() == 0 && srv.lease_manager().list().unwrap().is_empty() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "idle HTTP session reaper failed to evict expired session and release lease"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    handle.shutdown().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn idle_expiry_recovers_cleanly_while_forced_release_fails_closed_once() {
    let dir = unique_temp_dir("idle-expiry-fencing");
    let dev_a = Arc::new(MockDevice::new("dev-a", "IdleFence"));
    let srv = build_test_server(&dir, vec![Arc::clone(&dev_a)], HashMap::new());
    let lease_file = dir.join("leases").join("leases.json");

    // 1. Session A taps dev-a -> acquires lease with fencing token T1.
    let tap1 = srv
        .handle_jsonrpc_for_session(
            "sess-a",
            tool_call_msg(
                1,
                "iosmux_tap",
                json!({ "device_id": "dev-a", "text": "IdleFence" }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(tap1["result"]["isError"], false);
    let t1 = srv.lease_manager().list().unwrap()[0].fencing_token;
    assert_eq!(dev_a.mutation_count(), 1);

    // 2. Simulate >60s idle expiry with ZERO foreign interference by backdating `expires_at`
    //    while preserving `device_last_holder`.
    {
        let mut store: Value =
            serde_json::from_str(&std::fs::read_to_string(&lease_file).unwrap()).unwrap();
        store["leases"][0]["expires_at"] = json!("2020-01-01T00:00:00Z");
        std::fs::write(&lease_file, serde_json::to_string_pretty(&store).unwrap()).unwrap();
    }

    // Session A's next tap MUST recover cleanly with a fresh token T2 > T1 (no permanent lockout!).
    let tap2 = srv
        .handle_jsonrpc_for_session(
            "sess-a",
            tool_call_msg(
                2,
                "iosmux_tap",
                json!({ "device_id": "dev-a", "text": "IdleFence" }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(
        tap2["result"]["isError"], false,
        "idle expiry without foreign interference must recover cleanly: {tap2}"
    );
    let t2 = srv.lease_manager().list().unwrap()[0].fencing_token;
    assert!(t2 > t1, "expected fresh token T2 ({t2}) > T1 ({t1})");
    assert_eq!(dev_a.mutation_count(), 2);

    // 3. External force-release -> Session A's next tap MUST fail closed ONCE with CONFLICT + fencing,
    //    clearing its stale token so the FOLLOWING tap can re-acquire cleanly (no permanent lockout!).
    srv.lease_manager().release("dev-a", None, true).unwrap();
    let fail_once = srv
        .handle_jsonrpc_for_session(
            "sess-a",
            tool_call_msg(
                3,
                "iosmux_tap",
                json!({ "device_id": "dev-a", "text": "IdleFence" }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(fail_once["result"]["isError"], true);
    let fail_err = parse_tool_json(&fail_once);
    assert_eq!(fail_err["error"]["code"], "CONFLICT");
    assert!(
        fail_err["error"]["message"]
            .as_str()
            .unwrap()
            .to_ascii_lowercase()
            .contains("fencing"),
        "expected fencing error on forced release: {fail_err}"
    );
    assert_eq!(
        dev_a.mutation_count(),
        2,
        "forced-release fencing failure must not mutate the device"
    );

    let recover_after_force = srv
        .handle_jsonrpc_for_session(
            "sess-a",
            tool_call_msg(
                4,
                "iosmux_tap",
                json!({ "device_id": "dev-a", "text": "IdleFence" }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(
        recover_after_force["result"]["isError"], false,
        "session must not be permanently locked out after one fail-closed fencing error: {recover_after_force}"
    );
    let t3 = srv.lease_manager().list().unwrap()[0].fencing_token;
    assert!(t3 > t2);
    assert_eq!(dev_a.mutation_count(), 3);

    // 4. Idle expiry WITH foreign owner intervention (Session B acquires and releases dev-a):
    //    Session A must fail closed ONCE, then recover on its subsequent call.
    {
        let mut store: Value =
            serde_json::from_str(&std::fs::read_to_string(&lease_file).unwrap()).unwrap();
        store["leases"][0]["expires_at"] = json!("2020-01-01T00:00:00Z");
        std::fs::write(&lease_file, serde_json::to_string_pretty(&store).unwrap()).unwrap();
    }
    let tap_b = srv
        .handle_jsonrpc_for_session(
            "sess-b",
            tool_call_msg(
                5,
                "iosmux_tap",
                json!({ "device_id": "dev-a", "text": "IdleFence" }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(tap_b["result"]["isError"], false);
    srv.release_session("sess-b").await;

    let foreign_fail = srv
        .handle_jsonrpc_for_session(
            "sess-a",
            tool_call_msg(
                6,
                "iosmux_tap",
                json!({ "device_id": "dev-a", "text": "IdleFence" }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(foreign_fail["result"]["isError"], true);
    assert_eq!(parse_tool_json(&foreign_fail)["error"]["code"], "CONFLICT");

    let recover_after_foreign = srv
        .handle_jsonrpc_for_session(
            "sess-a",
            tool_call_msg(
                7,
                "iosmux_tap",
                json!({ "device_id": "dev-a", "text": "IdleFence" }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(recover_after_foreign["result"]["isError"], false);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn in_flight_request_spared_from_idle_eviction_and_delete_waits_for_drain() {
    let dir = unique_temp_dir("inflight-drain");
    let dev_a = Arc::new(MockDevice::new("dev-a", "DrainA"));
    let srv = build_test_server(&dir, vec![Arc::clone(&dev_a)], HashMap::new());

    let (addr, handle) = srv
        .bind_http(HttpMcpOptions {
            bind: "127.0.0.1:0".to_string(),
            bearer_token: None,
            allow_insecure_remote: false,
            session_idle_timeout_secs: 2,
        })
        .await
        .unwrap();

    // Part A: An in-flight mutation running longer than `session_idle_timeout_secs` (2s) MUST
    // NOT be evicted or have its lease revoked by the idle reaper while still executing.
    let init1 = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[],
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    )
    .await;
    assert_eq!(init1.status, 200);
    let sid1 = init1.headers.get("mcp-session-id").unwrap().clone();

    let barrier1 = Arc::new(tokio::sync::Barrier::new(2));
    dev_a.set_tap_barrier(Some(Arc::clone(&barrier1)));
    let sid1_req = sid1.clone();
    let tap1_task = tokio::spawn(async move {
        send_raw_http(
            addr,
            "POST",
            "/mcp",
            &[("Mcp-Session-Id", &sid1_req)],
            &serde_json::to_string(&tool_call_msg(
                2,
                "iosmux_tap",
                json!({ "device_id": "dev-a", "text": "DrainA" }),
            ))
            .unwrap(),
        )
        .await
    });

    // Wait until the tap has entered the driver (lease acquired, in_flight_requests == 1).
    let enter_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while dev_a.inflight.load(Ordering::SeqCst) == 0 {
        assert!(
            !tap1_task.is_finished(),
            "tap1 exited early before entering driver"
        );
        assert!(tokio::time::Instant::now() < enter_deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Hold the request in-flight across >2.6s (> 2s idle timeout + multiple 250ms reaper sweeps).
    tokio::time::sleep(Duration::from_millis(2600)).await;
    assert_eq!(
        srv.active_session_count(),
        1,
        "in-flight session must be spared from idle eviction"
    );
    assert_eq!(
        srv.lease_manager().list().unwrap().len(),
        1,
        "lease must remain active while mutation is in-flight"
    );

    // Release the barrier so tap1 completes cleanly.
    barrier1.wait().await;
    dev_a.set_tap_barrier(None);
    let tap1_resp = tap1_task.await.unwrap();
    assert_eq!(tap1_resp.status, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&tap1_resp.body).unwrap()["result"]["isError"],
        false
    );

    // Once idle, the reaper evicts sid1 and releases its lease.
    let evict_deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    loop {
        if srv.active_session_count() == 0 && srv.lease_manager().list().unwrap().is_empty() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < evict_deadline,
            "idle session should be evicted after in-flight mutation finishes"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Part B: `DELETE /mcp` during an in-flight mutation marks the session `closing` immediately
    // (rejecting new POSTs with 404) and WAITS for the in-flight mutation to finish before
    // releasing the device lease!
    let init2 = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[],
        r#"{"jsonrpc":"2.0","id":10,"method":"initialize","params":{}}"#,
    )
    .await;
    assert_eq!(init2.status, 200);
    let sid2 = init2.headers.get("mcp-session-id").unwrap().clone();
    let drain_record = dir.join("drain-record.jsonl");
    let rec_setup = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[("Mcp-Session-Id", &sid2)],
        &serde_json::to_string(&tool_call_msg(
            101,
            "iosmux_session",
            json!({
                "action": "set",
                "record_path": drain_record.display().to_string(),
            }),
        ))
        .unwrap(),
    )
    .await;
    assert_eq!(rec_setup.status, 200);

    let barrier2 = Arc::new(tokio::sync::Barrier::new(2));
    dev_a.set_tap_barrier(Some(Arc::clone(&barrier2)));
    let sid2_tap = sid2.clone();
    let tap2_task = tokio::spawn(async move {
        send_raw_http(
            addr,
            "POST",
            "/mcp",
            &[("Mcp-Session-Id", &sid2_tap)],
            &serde_json::to_string(&tool_call_msg(
                11,
                "iosmux_tap",
                json!({ "device_id": "dev-a", "text": "DrainA" }),
            ))
            .unwrap(),
        )
        .await
    });

    let enter2_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while dev_a.inflight.load(Ordering::SeqCst) == 0 {
        assert!(
            !tap2_task.is_finished(),
            "tap2 exited early before entering driver"
        );
        assert!(tokio::time::Instant::now() < enter2_deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let sid2_del = sid2.clone();
    let del_task = tokio::spawn(async move {
        send_raw_http(addr, "DELETE", "/mcp", &[("Mcp-Session-Id", &sid2_del)], "").await
    });

    // Wait briefly for DELETE /mcp to mark closing = true and park on drain.
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        !del_task.is_finished(),
        "DELETE /mcp must wait for in-flight mutation to drain before returning"
    );
    assert_eq!(
        srv.lease_manager().list().unwrap().len(),
        1,
        "DELETE /mcp must NOT release the device lease while mutation is still in-flight"
    );

    // New POST /mcp requests for the closing session immediately fail with 404.
    let closing_post = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[("Mcp-Session-Id", &sid2)],
        r#"{"jsonrpc":"2.0","id":12,"method":"ping"}"#,
    )
    .await;
    assert_eq!(
        closing_post.status, 404,
        "closing session must immediately reject new requests with 404"
    );

    // Let the in-flight mutation complete -> DELETE drains, releases lease, and returns 204.
    barrier2.wait().await;
    dev_a.set_tap_barrier(None);
    let tap2_resp = tap2_task.await.unwrap();
    assert_eq!(tap2_resp.status, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&tap2_resp.body).unwrap()["result"]["isError"],
        false
    );
    let del_resp = del_task.await.unwrap();
    assert_eq!(del_resp.status, 204);
    assert!(srv.lease_manager().list().unwrap().is_empty());
    assert_eq!(srv.active_session_count(), 0);
    // Successful in-flight call finishing inside the graceful drain window MUST still be recorded.
    let drain_rec_txt = std::fs::read_to_string(&drain_record).unwrap_or_default();
    assert!(
        drain_rec_txt.contains("DrainA"),
        "in-flight call completed during graceful drain must be recorded: {drain_rec_txt}"
    );

    handle.shutdown().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn released_session_is_not_resurrected_by_post_call_recording() {
    let dir = unique_temp_dir("no-resurrection");
    let dev_a = Arc::new(MockDevice::new("dev-a", "NoZombie"));
    let traj_root = dir.join("traj");
    let traj_cfg = TrajectoryConfig::resolve(Some(&traj_root)).unwrap();
    let collector = TrajectoryCollector::new(Some(traj_cfg), "mcp", "test-mcp");
    let srv = build_test_server(&dir, vec![Arc::clone(&dev_a)], HashMap::new())
        .with_trajectory(collector);

    let (addr, handle) = srv
        .bind_http(HttpMcpOptions {
            bind: "127.0.0.1:0".to_string(),
            bearer_token: None,
            allow_insecure_remote: false,
            session_idle_timeout_secs: 60,
        })
        .await
        .unwrap();

    // 1. HTTP session with both trajectory AND record_path enabled calls `iosmux_session release`.
    let init = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[],
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    )
    .await;
    let sid = init.headers.get("mcp-session-id").unwrap().clone();
    let rec_path = dir.join("http-rec.jsonl");

    let set_resp = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[("Mcp-Session-Id", &sid)],
        &serde_json::to_string(&tool_call_msg(
            2,
            "iosmux_session",
            json!({
                "action": "set",
                "device_id": "dev-a",
                "record_path": rec_path.display().to_string(),
            }),
        ))
        .unwrap(),
    )
    .await;
    assert_eq!(set_resp.status, 200);

    let tap_resp = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[("Mcp-Session-Id", &sid)],
        &serde_json::to_string(&tool_call_msg(
            3,
            "iosmux_tap",
            json!({ "text": "NoZombie" }),
        ))
        .unwrap(),
    )
    .await;
    assert_eq!(tap_resp.status, 200);
    assert_eq!(srv.active_session_count(), 1);
    assert_eq!(srv.lease_manager().list().unwrap().len(), 1);

    let rel_resp = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[("Mcp-Session-Id", &sid)],
        &serde_json::to_string(&tool_call_msg(
            4,
            "iosmux_session",
            json!({ "action": "release" }),
        ))
        .unwrap(),
    )
    .await;
    assert_eq!(rel_resp.status, 200);
    let rel_v: Value = serde_json::from_str(&rel_resp.body).unwrap();
    assert_eq!(rel_v["result"]["isError"], false);
    let rel_json = parse_tool_json(&rel_v);
    assert_eq!(rel_json["existed"], true);
    assert_eq!(rel_json["released_devices"], json!(["dev-a"]));

    // Post-call `record_trajectory_step` & `record_tool_call` MUST NOT resurrect the released session!
    assert_eq!(
        srv.active_session_count(),
        0,
        "released HTTP session was resurrected as a zombie"
    );
    assert!(srv.lease_manager().list().unwrap().is_empty());

    let after_rel = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[("Mcp-Session-Id", &sid)],
        r#"{"jsonrpc":"2.0","id":5,"method":"ping"}"#,
    )
    .await;
    assert_eq!(after_rel.status, 404);

    // 2. Programmatic / stdio session also does not resurrect after `iosmux_session release`.
    let tap_stdio = srv
        .handle_jsonrpc_for_session(
            "sess-norevive",
            tool_call_msg(
                6,
                "iosmux_tap",
                json!({ "device_id": "dev-a", "text": "NoZombie" }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(tap_stdio["result"]["isError"], false);
    assert_eq!(srv.active_session_count(), 1);

    let rel_stdio = srv
        .handle_jsonrpc_for_session(
            "sess-norevive",
            tool_call_msg(7, "iosmux_session", json!({ "action": "release" })),
        )
        .await
        .unwrap();
    assert_eq!(rel_stdio["result"]["isError"], false);
    assert_eq!(
        srv.active_session_count(),
        0,
        "released stdio session was resurrected by post-call recording"
    );

    // 3. Default stdio session recreated after `iosmux_session release` MUST receive a fresh
    //    live TrajectoryCollector (not the permanently finished one) and continue recording.
    let def_tap1 = srv
        .handle_message(tool_call_msg(
            8,
            "iosmux_tap",
            json!({ "device_id": "dev-a", "text": "DefRun1" }),
        ))
        .await
        .unwrap();
    assert_eq!(def_tap1["result"]["isError"], false);
    let st1 = srv.trajectory_status();
    assert!(st1.enabled);
    assert_eq!(st1.step_count, 1);
    let run1_dir = PathBuf::from(st1.session_dir.expect("run1 session_dir"));

    let def_rel = srv
        .handle_message(tool_call_msg(
            9,
            "iosmux_session",
            json!({ "action": "release" }),
        ))
        .await
        .unwrap();
    assert_eq!(def_rel["result"]["isError"], false);
    assert_eq!(srv.active_session_count(), 0);
    let run1_manifest = std::fs::read_to_string(run1_dir.join("manifest.json")).unwrap();
    assert!(
        run1_manifest.contains("\"status\": \"completed\""),
        "run1 manifest must be completed after release: {run1_manifest}"
    );

    let def_tap2 = srv
        .handle_message(tool_call_msg(
            10,
            "iosmux_tap",
            json!({ "device_id": "dev-a", "text": "DefRun2" }),
        ))
        .await
        .unwrap();
    assert_eq!(def_tap2["result"]["isError"], false);
    let st2 = srv.trajectory_status();
    assert!(st2.enabled);
    assert_eq!(st2.step_count, 1);
    let run2_dir = PathBuf::from(st2.session_dir.expect("run2 session_dir"));
    assert_ne!(
        run1_dir, run2_dir,
        "recreated default session must start a distinct trajectory run directory"
    );
    let run1_events = std::fs::read_to_string(run1_dir.join("events.jsonl")).unwrap();
    assert_eq!(
        run1_events.lines().count(),
        1,
        "finished run1 must remain immutable: {run1_events}"
    );
    let run2_events = std::fs::read_to_string(run2_dir.join("events.jsonl")).unwrap();
    assert!(
        run2_events.contains("DefRun2"),
        "recreated default session must continue recording into run2: {run2_events}"
    );

    handle.shutdown().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

struct MockSimctlRunner {
    next_id: AtomicU64,
    deleted_udids: std::sync::Mutex<Vec<String>>,
}

impl MockSimctlRunner {
    fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            deleted_udids: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn deleted(&self) -> Vec<String> {
        self.deleted_udids.lock().unwrap().clone()
    }
}

#[async_trait]
impl SimctlRunner for MockSimctlRunner {
    async fn run(
        &self,
        _host: &HostConfig,
        script: &str,
        _timeout_secs: u64,
    ) -> CoreResult<String> {
        if script.contains("simctl clone ") {
            let seq = self.next_id.fetch_add(1, Ordering::SeqCst);
            return Ok(format!("11111111-2222-4333-8444-{seq:012}\n"));
        }
        if script.contains("simctl delete ")
            && let Some(tail) = script.split("simctl delete ").nth(1)
        {
            let udid = tail
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_matches('\'');
            if !udid.is_empty() {
                self.deleted_udids.lock().unwrap().push(udid.to_string());
            }
        }
        Ok(String::new())
    }
}

#[tokio::test]
async fn iosmux_pool_http_isolation_host_cap_clamping_template_fallback_and_session_close_checkin()
{
    let dir = unique_temp_dir("pool-ephemeral-iso");
    let template_udid = "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE";
    let mut hosts = HashMap::new();
    hosts.insert(
        "mac-eph".to_string(),
        HostConfig {
            transport: HostTransport::Local,
            ephemeral_template_udid: Some(template_udid.to_string()),
            max_ephemeral_clones: Some(1),
            ..Default::default()
        },
    );

    let runner = Arc::new(MockSimctlRunner::new());
    let pool = EphemeralSimPool::with_runner(dir.join("ephemeral"), Arc::clone(&runner) as _);
    let dev_a = Arc::new(MockDevice::new("dev-a", "PoolA"));
    let srv = build_test_server(&dir, vec![Arc::clone(&dev_a)], hosts).with_ephemeral_pool(pool);

    let (addr, handle) = srv
        .bind_http(HttpMcpOptions {
            bind: "127.0.0.1:0".to_string(),
            bearer_token: None,
            allow_insecure_remote: false,
            session_idle_timeout_secs: 60,
        })
        .await
        .unwrap();

    let init1 = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[],
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    )
    .await;
    let sid1 = init1.headers.get("mcp-session-id").unwrap().clone();
    let owner1 = session_lease_owner(&sid1);

    let init2 = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[],
        r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{}}"#,
    )
    .await;
    let sid2 = init2.headers.get("mcp-session-id").unwrap().clone();

    // 1. Session 1 omits `template_udid` (must fall back to `hcfg.ephemeral_template_udid`) and
    //    asks for `max_clones: 10` (must be clamped to `hcfg.max_ephemeral_clones == Some(1)`).
    let co1 = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[("Mcp-Session-Id", &sid1)],
        &serde_json::to_string(&tool_call_msg(
            3,
            "iosmux_pool",
            json!({
                "action": "ephemeral_checkout",
                "host": "mac-eph",
                "max_clones": 10,
            }),
        ))
        .unwrap(),
    )
    .await;
    assert_eq!(co1.status, 200);
    let co1_v: Value = serde_json::from_str(&co1.body).unwrap();
    assert_eq!(
        co1_v["result"]["isError"], false,
        "checkout1 failed: {co1_v}"
    );
    let co1_json = parse_tool_json(&co1_v);
    assert_eq!(co1_json["record"]["template_udid"], template_udid);
    assert_eq!(co1_json["record"]["owner"], owner1);
    let clone1_udid = co1_json["record"]["clone_udid"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Host cap clamping: Session 2 asking for `max_clones: 10` MUST fail because host cap is 1!
    let co2_capped = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[("Mcp-Session-Id", &sid2)],
        &serde_json::to_string(&tool_call_msg(
            4,
            "iosmux_pool",
            json!({
                "action": "ephemeral_checkout",
                "host": "mac-eph",
                "max_clones": 10,
            }),
        ))
        .unwrap(),
    )
    .await;
    let co2_v: Value = serde_json::from_str(&co2_capped.body).unwrap();
    assert_eq!(
        co2_v["result"]["isError"], true,
        "caller max_clones=10 must be clamped to HostConfig cap of 1"
    );

    // 3. HTTP multi-tenant isolation: Session 2 cannot impersonate Session 1's owner on checkout or checkin.
    for (id, args) in [
        (
            5,
            json!({
                "action": "ephemeral_checkout",
                "host": "mac-eph",
                "owner": owner1,
            }),
        ),
        (
            6,
            json!({
                "action": "ephemeral_checkin",
                "host": "mac-eph",
                "clone_udid": clone1_udid,
            }),
        ),
        (
            7,
            json!({
                "action": "ephemeral_checkin",
                "host": "mac-eph",
                "clone_udid": clone1_udid,
                "owner": owner1,
            }),
        ),
    ] {
        let resp = send_raw_http(
            addr,
            "POST",
            "/mcp",
            &[("Mcp-Session-Id", &sid2)],
            &serde_json::to_string(&tool_call_msg(id, "iosmux_pool", args)).unwrap(),
        )
        .await;
        let v: Value = serde_json::from_str(&resp.body).unwrap();
        assert_eq!(v["result"]["isError"], true);
        assert_eq!(parse_tool_json(&v)["error"]["code"], "CONFLICT");
    }
    assert!(
        runner.deleted().is_empty(),
        "blocked checkin must never delete another session's clone"
    );

    // 4. Closing Session 1 (`DELETE /mcp`) automatically checks in Session 1's ephemeral clone!
    let del1 = send_raw_http(addr, "DELETE", "/mcp", &[("Mcp-Session-Id", &sid1)], "").await;
    assert_eq!(del1.status, 204);
    assert!(
        runner.deleted().contains(&clone1_udid),
        "session close must auto-checkin tracked ephemeral clones: {:?}",
        runner.deleted()
    );

    // Session 2 can now check out a clone on mac-eph cleanly.
    let co2_ok = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[("Mcp-Session-Id", &sid2)],
        &serde_json::to_string(&tool_call_msg(
            8,
            "iosmux_pool",
            json!({
                "action": "ephemeral_checkout",
                "host": "mac-eph",
            }),
        ))
        .unwrap(),
    )
    .await;
    let co2_ok_v: Value = serde_json::from_str(&co2_ok.body).unwrap();
    assert_eq!(co2_ok_v["result"]["isError"], false);

    handle.shutdown().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn hashed_lease_owner_hides_raw_session_id_and_trajectory_dirs_are_collision_free() {
    let dir = unique_temp_dir("hashed-owner-traj");
    let dev_a = Arc::new(MockDevice::new("dev-a", "HashA"));
    let traj_root = dir.join("traj");
    let traj_cfg = TrajectoryConfig::resolve(Some(&traj_root)).unwrap();
    let collector = TrajectoryCollector::new(Some(traj_cfg), "mcp", "test-mcp");
    let srv = build_test_server(&dir, vec![Arc::clone(&dev_a)], HashMap::new())
        .with_trajectory(collector);

    // 1. Default session preserves `:default`; non-default hashes raw ID behind `:s-<16hex>`.
    let default_owner = session_lease_owner("default");
    assert!(default_owner.ends_with(":default"), "got {default_owner}");

    let raw_sid = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
    let hashed_owner = session_lease_owner(raw_sid);
    assert!(
        !hashed_owner.contains(raw_sid),
        "lease_owner must never leak raw Mcp-Session-Id: {hashed_owner}"
    );
    let suffix = hashed_owner.rsplit(":s-").next().unwrap();
    assert_eq!(suffix.len(), 16);
    assert!(suffix.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(hashed_owner, session_lease_owner(raw_sid));
    assert_ne!(
        hashed_owner,
        session_lease_owner("f0e1d2c3b4a5968778695a4b3c2d1e0f")
    );

    // 2. HTTP `lease_list` from Session 2 must never reveal Session 1's raw `Mcp-Session-Id`.
    let (addr, handle) = srv
        .bind_http(HttpMcpOptions {
            bind: "127.0.0.1:0".to_string(),
            bearer_token: None,
            allow_insecure_remote: false,
            session_idle_timeout_secs: 60,
        })
        .await
        .unwrap();

    let init1 = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[],
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    )
    .await;
    let sid1 = init1.headers.get("mcp-session-id").unwrap().clone();
    let init2 = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[],
        r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{}}"#,
    )
    .await;
    let sid2 = init2.headers.get("mcp-session-id").unwrap().clone();

    let acq1 = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[("Mcp-Session-Id", &sid1)],
        &serde_json::to_string(&tool_call_msg(
            3,
            "iosmux_lease",
            json!({ "action": "acquire", "device_id": "dev-a" }),
        ))
        .unwrap(),
    )
    .await;
    assert_eq!(
        serde_json::from_str::<Value>(&acq1.body).unwrap()["result"]["isError"],
        false
    );

    let list2 = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[("Mcp-Session-Id", &sid2)],
        &serde_json::to_string(&tool_call_msg(
            4,
            "iosmux_lease",
            json!({ "action": "list" }),
        ))
        .unwrap(),
    )
    .await;
    assert!(
        !list2.body.contains(&sid1),
        "lease_list leaked Session 1's raw Mcp-Session-Id: {}",
        list2.body
    );

    // 3. Trajectory subdirectory names are hash-only (`session-default` for default;
    //    `session-s-<sha256_16>` for non-default sessions), never embedding raw bearer
    //    `Mcp-Session-Id` values on disk and never colliding on distinct IDs like `a:b` vs `a?b`.
    assert_eq!(
        trajectory_dir_name_for_session("default"),
        "session-default"
    );
    let raw_traj_dir = trajectory_dir_name_for_session(raw_sid);
    assert!(
        !raw_traj_dir.contains(raw_sid),
        "trajectory dir must never embed raw Mcp-Session-Id: {raw_traj_dir}"
    );
    assert_eq!(
        raw_traj_dir,
        format!("session-s-{suffix}"),
        "trajectory dir hash suffix must match session_lease_owner"
    );

    let dir_colon = trajectory_dir_name_for_session("a:b");
    let dir_qmark = trajectory_dir_name_for_session("a?b");
    assert_ne!(
        dir_colon, dir_qmark,
        "distinct session IDs `a:b` and `a?b` must never collide in trajectory dir names"
    );
    assert!(dir_colon.starts_with("session-s-"));
    assert!(dir_qmark.starts_with("session-s-"));
    assert_eq!(dir_colon.len(), "session-s-".len() + 16);
    assert_eq!(dir_qmark.len(), "session-s-".len() + 16);

    // Verify two sessions `a:b` and `a?b` actually write into two distinct directories on disk.
    let _ = srv
        .handle_jsonrpc_for_session(
            "a:b",
            tool_call_msg(10, "iosmux_observe", json!({ "device_id": "dev-a" })),
        )
        .await
        .unwrap();
    let _ = srv
        .handle_jsonrpc_for_session(
            "a?b",
            tool_call_msg(11, "iosmux_observe", json!({ "device_id": "dev-a" })),
        )
        .await
        .unwrap();
    srv.release_session("a:b").await;
    srv.release_session("a?b").await;

    assert!(
        traj_root.join(&dir_colon).exists(),
        "expected trajectory dir for `a:b`"
    );
    assert!(
        traj_root.join(&dir_qmark).exists(),
        "expected trajectory dir for `a?b`"
    );

    handle.shutdown().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn iosmux_dev_defers_device_lease_until_after_build_stage() {
    let dir = unique_temp_dir("dev-defer-build");
    let dev_a = Arc::new(MockDevice::new("dev-a", "DeferA"));
    let srv = build_test_server(&dir, vec![Arc::clone(&dev_a)], HashMap::new());

    // Session A holds the exclusive lease on dev-a.
    let tap_a = srv
        .handle_jsonrpc_for_session(
            "sess-a",
            tool_call_msg(
                1,
                "iosmux_tap",
                json!({ "device_id": "dev-a", "text": "DeferA" }),
            ),
        )
        .await
        .unwrap();
    assert_eq!(tap_a["result"]["isError"], false);

    // Create a broken SwiftPM directory so `run_dev_build_stage_with_options` runs the build stage
    // and fails before deploy.
    let broken_pkg = dir.join("BrokenSwiftPkg");
    std::fs::create_dir_all(&broken_pkg).unwrap();
    std::fs::write(broken_pkg.join("Package.swift"), "// invalid manifest\n").unwrap();

    // Session B calls `iosmux_dev` with explicit `device_id: "dev-a"` and `mode: "run"`.
    // Because `DeviceMutationGuard` is deferred until AFTER the build stage, this MUST NOT fail
    // pre-build with a `CONFLICT` lease error!
    let dev_b = srv
        .handle_jsonrpc_for_session(
            "sess-b",
            tool_call_msg(
                2,
                "iosmux_dev",
                json!({
                    "device_id": "dev-a",
                    "target": broken_pkg.display().to_string(),
                    "mode": "run",
                    "include_image": false,
                }),
            ),
        )
        .await
        .unwrap();
    if dev_b["result"]["isError"] == true {
        let err = parse_tool_json(&dev_b);
        assert_ne!(
            err["error"]["code"], "CONFLICT",
            "iosmux_dev must defer device lease acquisition until after build stage, got pre-build lease conflict: {err}"
        );
    } else {
        let rep = parse_tool_json(&dev_b);
        assert_eq!(
            rep["ok"], false,
            "broken SwiftPM build should report ok=false"
        );
        assert!(
            rep["build_stage"].is_object(),
            "expected build_stage to have executed before device lease acquisition: {rep}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn closed_session_is_never_resurrected_by_inflight_dev_or_lease_wait() {
    let dir = unique_temp_dir("no-resurrect-inflight");
    let demo_app = dir.join("Demo.app");
    std::fs::create_dir_all(&demo_app).unwrap();
    std::fs::write(demo_app.join("Info.plist"), "<plist/>").unwrap();

    let mut hosts = HashMap::new();
    hosts.insert(
        "mac-r2".to_string(),
        HostConfig {
            transport: HostTransport::Local,
            enforce_two_phase: true,
            ..Default::default()
        },
    );
    let dev_a = Arc::new(MockDevice::new("dev-a", "R2NoResurrect").with_host("mac-r2"));
    let srv = build_test_server(&dir, vec![Arc::clone(&dev_a)], hosts)
        .with_session_drain_timeout(Duration::from_millis(80));

    let (addr, handle) = srv
        .bind_http(HttpMcpOptions {
            bind: "127.0.0.1:0".to_string(),
            bearer_token: None,
            allow_insecure_remote: false,
            session_idle_timeout_secs: 60,
        })
        .await
        .unwrap();

    let holder_owner = "external-holder-r2";

    // Case 1: `iosmux_dev` (explicit `device_id` + `wait_secs`) blocked in `acquire_wait`
    // while `DELETE /mcp` times out draining and removes the session.
    srv.lease_manager()
        .acquire("dev-a", holder_owner, 60, Some("hold".into()))
        .unwrap();
    let init1 = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[],
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    )
    .await;
    let sid1 = init1.headers.get("mcp-session-id").unwrap().clone();

    let sid1_req = sid1.clone();
    let demo_str = demo_app.display().to_string();
    let dev1_task = tokio::spawn(async move {
        send_raw_http(
            addr,
            "POST",
            "/mcp",
            &[("Mcp-Session-Id", &sid1_req)],
            &serde_json::to_string(&tool_call_msg(
                2,
                "iosmux_dev",
                json!({
                    "target": demo_str,
                    "device_id": "dev-a",
                    "mode": "run",
                    "wait_secs": 5,
                    "include_image": false,
                }),
            ))
            .unwrap(),
        )
        .await
    });

    tokio::time::sleep(Duration::from_millis(80)).await;
    let del1 = send_raw_http(addr, "DELETE", "/mcp", &[("Mcp-Session-Id", &sid1)], "").await;
    assert_eq!(del1.status, 204);
    assert_eq!(
        srv.active_session_count(),
        0,
        "DELETE /mcp must remove session after drain timeout"
    );

    // Release external holder so `acquire_wait` wakes up and hands the lease to the orphaned call.
    srv.lease_manager()
        .release("dev-a", Some(holder_owner), false)
        .unwrap();

    let dev1_resp = dev1_task.await.unwrap();
    let dev1_v: Value = serde_json::from_str(&dev1_resp.body).unwrap();
    assert_eq!(
        dev1_v["result"]["isError"], true,
        "in-flight iosmux_dev on removed session must fail, got: {dev1_v}"
    );
    let dev1_err = parse_tool_json(&dev1_v);
    assert!(
        dev1_err["error"]["message"]
            .as_str()
            .unwrap()
            .contains("closed or expired"),
        "expected closed/expired error, got: {dev1_err}"
    );
    assert_eq!(
        srv.active_session_count(),
        0,
        "completed in-flight iosmux_dev must NOT resurrect removed session"
    );
    assert!(
        srv.lease_manager().list().unwrap().is_empty(),
        "completed in-flight iosmux_dev must release any just-acquired lease"
    );
    assert_eq!(
        dev_a.mutation_count(),
        0,
        "closed session must NEVER call install/open on device"
    );

    // Case 2: `iosmux_dev` (auto-route without `device_id`, `wait_secs`) blocked in
    // `acquire_matching_wait` while `DELETE /mcp` removes the session.
    srv.lease_manager()
        .acquire("dev-a", holder_owner, 60, Some("hold".into()))
        .unwrap();
    let init2 = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[],
        r#"{"jsonrpc":"2.0","id":3,"method":"initialize","params":{}}"#,
    )
    .await;
    let sid2 = init2.headers.get("mcp-session-id").unwrap().clone();

    let sid2_req = sid2.clone();
    let demo_str2 = demo_app.display().to_string();
    let dev2_task = tokio::spawn(async move {
        send_raw_http(
            addr,
            "POST",
            "/mcp",
            &[("Mcp-Session-Id", &sid2_req)],
            &serde_json::to_string(&tool_call_msg(
                4,
                "iosmux_dev",
                json!({
                    "target": demo_str2,
                    "mode": "run",
                    "wait_secs": 5,
                    "include_image": false,
                }),
            ))
            .unwrap(),
        )
        .await
    });

    tokio::time::sleep(Duration::from_millis(80)).await;
    let del2 = send_raw_http(addr, "DELETE", "/mcp", &[("Mcp-Session-Id", &sid2)], "").await;
    assert_eq!(del2.status, 204);
    assert_eq!(srv.active_session_count(), 0);

    srv.lease_manager()
        .release("dev-a", Some(holder_owner), false)
        .unwrap();

    let dev2_resp = dev2_task.await.unwrap();
    let dev2_v: Value = serde_json::from_str(&dev2_resp.body).unwrap();
    assert_eq!(dev2_v["result"]["isError"], true);
    assert!(
        parse_tool_json(&dev2_v)["error"]["message"]
            .as_str()
            .unwrap()
            .contains("closed or expired")
    );
    assert_eq!(srv.active_session_count(), 0);
    assert!(srv.lease_manager().list().unwrap().is_empty());
    assert_eq!(dev_a.mutation_count(), 0);

    // Case 3: `iosmux_dev` blocked waiting for Phase B crawl permit (`with_crawl_permit`)
    // while `DELETE /mcp` removes the session and releases its lease.
    let build_permit = srv
        .phase_manager
        .guard_for("mac-r2")
        .acquire_build()
        .await
        .unwrap();
    let init3 = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[],
        r#"{"jsonrpc":"2.0","id":5,"method":"initialize","params":{}}"#,
    )
    .await;
    let sid3 = init3.headers.get("mcp-session-id").unwrap().clone();

    let sid3_req = sid3.clone();
    let demo_str3 = demo_app.display().to_string();
    let dev3_task = tokio::spawn(async move {
        send_raw_http(
            addr,
            "POST",
            "/mcp",
            &[("Mcp-Session-Id", &sid3_req)],
            &serde_json::to_string(&tool_call_msg(
                6,
                "iosmux_dev",
                json!({
                    "target": demo_str3,
                    "device_id": "dev-a",
                    "mode": "run",
                    "include_image": false,
                }),
            ))
            .unwrap(),
        )
        .await
    });

    // Wait until Session 3 has acquired its device lease and is parked waiting for the crawl permit.
    let lease_wait_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while srv.lease_manager().list().unwrap().is_empty() {
        assert!(tokio::time::Instant::now() < lease_wait_deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let del3 = send_raw_http(addr, "DELETE", "/mcp", &[("Mcp-Session-Id", &sid3)], "").await;
    assert_eq!(del3.status, 204);
    assert_eq!(srv.active_session_count(), 0);
    assert!(srv.lease_manager().list().unwrap().is_empty());

    // Release Phase A build permit -> `with_crawl_permit` wakes up and must abort BEFORE touching driver.
    let _ = build_permit.release().await;

    let dev3_resp = dev3_task.await.unwrap();
    let dev3_v: Value = serde_json::from_str(&dev3_resp.body).unwrap();
    assert_eq!(dev3_v["result"]["isError"], true);
    assert_eq!(srv.active_session_count(), 0);
    assert!(srv.lease_manager().list().unwrap().is_empty());
    assert_eq!(
        dev_a.mutation_count(),
        0,
        "crawl-wait wakeup on removed session must never call install/open"
    );

    // Case 4: `iosmux_session(action="lease_acquire", wait_secs=5)` blocked in `acquire_wait`
    // while `DELETE /mcp` removes the session -> returns error, does NOT recreate session, and
    // releases the just-acquired lease immediately.
    srv.lease_manager()
        .acquire("dev-a", holder_owner, 60, Some("hold".into()))
        .unwrap();
    let init4 = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[],
        r#"{"jsonrpc":"2.0","id":7,"method":"initialize","params":{}}"#,
    )
    .await;
    let sid4 = init4.headers.get("mcp-session-id").unwrap().clone();

    let sid4_req = sid4.clone();
    let acq4_task = tokio::spawn(async move {
        send_raw_http(
            addr,
            "POST",
            "/mcp",
            &[("Mcp-Session-Id", &sid4_req)],
            &serde_json::to_string(&tool_call_msg(
                8,
                "iosmux_session",
                json!({
                    "action": "lease_acquire",
                    "device_id": "dev-a",
                    "wait_secs": 5,
                }),
            ))
            .unwrap(),
        )
        .await
    });

    tokio::time::sleep(Duration::from_millis(80)).await;
    let del4 = send_raw_http(addr, "DELETE", "/mcp", &[("Mcp-Session-Id", &sid4)], "").await;
    assert_eq!(del4.status, 204);
    assert_eq!(srv.active_session_count(), 0);

    srv.lease_manager()
        .release("dev-a", Some(holder_owner), false)
        .unwrap();

    let acq4_resp = acq4_task.await.unwrap();
    let acq4_v: Value = serde_json::from_str(&acq4_resp.body).unwrap();
    assert_eq!(acq4_v["result"]["isError"], true);
    assert!(
        parse_tool_json(&acq4_v)["error"]["message"]
            .as_str()
            .unwrap()
            .contains("closed or expired")
    );
    assert_eq!(srv.active_session_count(), 0);
    assert!(
        srv.lease_manager().list().unwrap().is_empty(),
        "lease_acquire wakeup on removed session must immediately release acquired lease"
    );

    handle.shutdown().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn concurrent_duplicate_http_session_release_returns_without_drain_deadlock() {
    let dir = unique_temp_dir("dup-release-nodrainlock");
    let dev_a = Arc::new(MockDevice::new("dev-a", "DupRelA"));
    // Keep the default 30s drain timeout so any regression into mutual drain waiting
    // immediately fails our 3s ceiling instead of passing accidentally.
    let srv = build_test_server(&dir, vec![Arc::clone(&dev_a)], HashMap::new());

    let (addr, handle) = srv
        .bind_http(HttpMcpOptions {
            bind: "127.0.0.1:0".to_string(),
            bearer_token: None,
            allow_insecure_remote: false,
            session_idle_timeout_secs: 60,
        })
        .await
        .unwrap();

    // 1. Fire two concurrent HTTP `iosmux_session(action="release")` requests simultaneously.
    for iter in 0..5 {
        let init = send_raw_http(
            addr,
            "POST",
            "/mcp",
            &[],
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        )
        .await;
        let sid = init.headers.get("mcp-session-id").unwrap().clone();

        let tap = send_raw_http(
            addr,
            "POST",
            "/mcp",
            &[("Mcp-Session-Id", &sid)],
            &serde_json::to_string(&tool_call_msg(
                2,
                "iosmux_tap",
                json!({ "device_id": "dev-a", "text": "DupRelA" }),
            ))
            .unwrap(),
        )
        .await;
        assert_eq!(tap.status, 200);
        assert_eq!(srv.lease_manager().list().unwrap().len(), 1);

        let body1 = serde_json::to_string(&tool_call_msg(
            3,
            "iosmux_session",
            json!({ "action": "release" }),
        ))
        .unwrap();
        let body2 = serde_json::to_string(&tool_call_msg(
            4,
            "iosmux_session",
            json!({ "action": "release" }),
        ))
        .unwrap();

        let headers = [("Mcp-Session-Id", sid.as_str())];
        let started = tokio::time::Instant::now();
        let (r1, r2) = tokio::join!(
            send_raw_http(addr, "POST", "/mcp", &headers, &body1),
            send_raw_http(addr, "POST", "/mcp", &headers, &body2),
        );
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "iteration {iter}: concurrent duplicate HTTP session release stalled for {:?}",
            started.elapsed()
        );
        assert!(
            matches!(r1.status, 200 | 404) && matches!(r2.status, 200 | 404),
            "unexpected statuses: {} and {}",
            r1.status,
            r2.status
        );
        assert!(
            r1.status == 200 || r2.status == 200,
            "at least one concurrent release must return 200"
        );
        assert_eq!(srv.active_session_count(), 0);
        assert!(srv.lease_manager().list().unwrap().is_empty());
    }

    // 2. While `DELETE /mcp` is actively draining an in-flight `iosmux_tap`, a second concurrent
    //    `release_session` MUST return immediately (not wait 30s) AND MUST NOT prematurely yank
    //    the lease out from under the in-flight mutation!
    let init_b = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[],
        r#"{"jsonrpc":"2.0","id":10,"method":"initialize","params":{}}"#,
    )
    .await;
    let sid_b = init_b.headers.get("mcp-session-id").unwrap().clone();

    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    dev_a.set_tap_barrier(Some(Arc::clone(&barrier)));
    let sid_b_tap = sid_b.clone();
    let tap_task = tokio::spawn(async move {
        send_raw_http(
            addr,
            "POST",
            "/mcp",
            &[("Mcp-Session-Id", &sid_b_tap)],
            &serde_json::to_string(&tool_call_msg(
                11,
                "iosmux_tap",
                json!({ "device_id": "dev-a", "text": "DupRelA" }),
            ))
            .unwrap(),
        )
        .await
    });

    let wait_enter = tokio::time::Instant::now() + Duration::from_secs(5);
    while dev_a.inflight.load(Ordering::SeqCst) == 0 {
        assert!(tokio::time::Instant::now() < wait_enter);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let sid_b_del = sid_b.clone();
    let del_task = tokio::spawn(async move {
        send_raw_http(
            addr,
            "DELETE",
            "/mcp",
            &[("Mcp-Session-Id", &sid_b_del)],
            "",
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(!del_task.is_finished());

    let dup_started = tokio::time::Instant::now();
    let dup_rep = srv.release_session(&sid_b).await;
    assert!(
        dup_started.elapsed() < Duration::from_secs(2),
        "duplicate release_session on already-closing session stalled for {:?}",
        dup_started.elapsed()
    );
    assert!(dup_rep.existed);
    assert!(dup_rep.released_devices.is_empty());
    assert_eq!(
        srv.lease_manager().list().unwrap().len(),
        1,
        "duplicate release_session must not yank lease while primary DELETE is still draining"
    );

    // Unblock in-flight tap -> primary DELETE completes teardown cleanly.
    barrier.wait().await;
    dev_a.set_tap_barrier(None);
    let tap_resp = tap_task.await.unwrap();
    assert_eq!(tap_resp.status, 200);
    let del_resp = del_task.await.unwrap();
    assert_eq!(del_resp.status, 204);
    assert_eq!(srv.active_session_count(), 0);
    assert!(srv.lease_manager().list().unwrap().is_empty());

    handle.shutdown().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn replaced_same_id_session_isolates_leases_snapshots_recordings_and_trajectory() {
    let dir = unique_temp_dir("same-id-replacement");
    let dev_a = Arc::new(MockDevice::new("dev-a", "ScreenA"));
    let dev_b = Arc::new(MockDevice::new("dev-b", "ScreenB"));
    let traj_root = dir.join("trajectories");
    let traj_cfg = TrajectoryConfig::resolve(Some(&traj_root)).unwrap();
    let traj = TrajectoryCollector::new(Some(traj_cfg), "mcp", "test-mcp");
    let srv = build_test_server(
        &dir,
        vec![Arc::clone(&dev_a), Arc::clone(&dev_b)],
        HashMap::new(),
    )
    .with_trajectory(traj)
    .with_session_drain_timeout(Duration::from_millis(120));
    let lease_mgr = srv.lease_manager().clone();

    let sid = "reuse-agent";
    let s1_record = dir.join("s1-record.jsonl");
    let s2_record = dir.join("s2-record.jsonl");

    // Create generation S1 with its own record_path.
    let setup_s1 = srv
        .handle_message(tool_call_msg(
            1,
            "iosmux_session",
            json!({
                "_session_id": sid,
                "action": "set",
                "record_path": s1_record.display().to_string(),
            }),
        ))
        .await
        .unwrap();
    assert_eq!(setup_s1["result"]["isError"], false);

    // Hold dev-b externally so S1's `iosmux_lease acquire(wait_secs=5)` blocks in the FIFO queue.
    lease_mgr
        .acquire("dev-b", "external-holder", 120, Some("busy".into()))
        .unwrap();

    // Launch two in-flight requests on S1:
    // (1) `iosmux_tap(return_diff=true)` on dev-a paused behind `tap_barrier`.
    // (2) `iosmux_lease(action=acquire, wait_secs=5)` waiting on dev-b.
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    dev_a.set_tap_barrier(Some(Arc::clone(&barrier)));

    let srv_tap = srv.clone();
    let s1_tap_task = tokio::spawn(async move {
        srv_tap
            .handle_message(tool_call_msg(
                2,
                "iosmux_tap",
                json!({
                    "_session_id": sid,
                    "device_id": "dev-a",
                    "text": "StaleS1Tap",
                    "return_diff": true,
                }),
            ))
            .await
            .unwrap()
    });

    let wait_enter = tokio::time::Instant::now() + Duration::from_secs(5);
    while dev_a.inflight.load(Ordering::SeqCst) == 0 {
        assert!(tokio::time::Instant::now() < wait_enter);
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let srv_lease = srv.clone();
    let s1_lease_task = tokio::spawn(async move {
        srv_lease
            .handle_message(tool_call_msg(
                3,
                "iosmux_lease",
                json!({
                    "_session_id": sid,
                    "action": "acquire",
                    "device_id": "dev-b",
                    "wait_secs": 5,
                }),
            ))
            .await
            .unwrap()
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Force-teardown S1 after the 120ms drain timeout -> S1 is removed from the registry.
    let rel_rep = srv.release_session(sid).await;
    assert!(rel_rep.existed);
    assert_eq!(srv.active_session_count(), 0);

    // Recreate a brand-new generation S2 with the exact same ID `"reuse-agent"` and a fresh
    // `record_path`, while S1's orphaned requests are still running.
    let setup_s2 = srv
        .handle_message(tool_call_msg(
            4,
            "iosmux_session",
            json!({
                "_session_id": sid,
                "action": "set",
                "record_path": s2_record.display().to_string(),
            }),
        ))
        .await
        .unwrap();
    assert_eq!(setup_s2["result"]["isError"], false);

    // Unblock both orphaned S1 requests — also verify S2 can immediately acquire `dev-a`
    // under its isolated post-forced-teardown generation owner (`...:g1`) without S1's
    // finishing requests ever stealing or revoking S2's lease.
    let s2_acq_a = srv
        .handle_message(tool_call_msg(
            41,
            "iosmux_lease",
            json!({
                "_session_id": sid,
                "action": "acquire",
                "device_id": "dev-a",
            }),
        ))
        .await
        .unwrap();
    assert_eq!(s2_acq_a["result"]["isError"], false);
    let s2_owner_a = parse_tool_json(&s2_acq_a)["owner"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(
        s2_owner_a,
        session_lease_owner(sid),
        "replacement S2 after forced teardown must use a distinct generation-scoped lease owner"
    );
    assert!(s2_owner_a.ends_with(":g1"), "got: {s2_owner_a}");

    lease_mgr
        .release("dev-b", Some("external-holder"), false)
        .unwrap();
    barrier.wait().await;
    dev_a.set_tap_barrier(None);

    let s1_lease_resp = s1_lease_task.await.unwrap();
    assert_eq!(
        s1_lease_resp["result"]["isError"], true,
        "S1 lease wait finishing after S2 replaced S1 must fail closed, got: {s1_lease_resp}"
    );
    assert!(
        s1_lease_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("closed or expired"),
        "expected closed/expired error, got: {s1_lease_resp}"
    );
    // Orphaned lease acquired by S1 on dev-b must be released cleanly, while S2's live lease
    // on dev-a MUST remain intact under S2's generation owner.
    let active_after_s1 = lease_mgr.list().unwrap();
    assert!(
        active_after_s1.iter().all(|l| l.device_id != "dev-b"),
        "dev-b lease must not remain held after S1 was replaced by S2: {active_after_s1:?}"
    );
    assert!(
        active_after_s1
            .iter()
            .any(|l| l.device_id == "dev-a" && l.owner == s2_owner_a),
        "S2 live lease on dev-a must survive S1 teardown and completion: {active_after_s1:?}"
    );

    let _s1_tap_resp = s1_tap_task.await.unwrap();

    // S2's recording file must contain zero entries from S1's finishing `iosmux_tap`.
    if s2_record.exists() {
        let s2_rec_txt = std::fs::read_to_string(&s2_record).unwrap();
        assert!(
            !s2_rec_txt.contains("StaleS1Tap"),
            "S1 tool call must never append to S2 record_path: {s2_rec_txt}"
        );
    }

    // S2 must NOT have inherited S1's snapshot baseline for `dev-a`: S2's first `iosmux_observe`
    // must return the full AX tree rather than "The screen did not change."
    let s2_obs = srv
        .handle_message(tool_call_msg(
            5,
            "iosmux_observe",
            json!({
                "_session_id": sid,
                "device_id": "dev-a",
                "include_image": false,
            }),
        ))
        .await
        .unwrap();
    assert_eq!(s2_obs["result"]["isError"], false);
    let obs_text = s2_obs["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(
        !obs_text.starts_with("The screen did not change."),
        "S1 must not seed S2's snapshot baseline; got: {obs_text}"
    );

    // S2's trajectory run (identified by containing `iosmux_observe`) must not contain `StaleS1Tap`.
    let s2_traj_dir = traj_root.join(trajectory_dir_name_for_session(sid));
    let mut found_s2_run = false;
    if s2_traj_dir.exists() {
        for entry in std::fs::read_dir(&s2_traj_dir).unwrap().flatten() {
            let p = entry.path().join("events.jsonl");
            if p.exists() {
                let txt = std::fs::read_to_string(&p).unwrap_or_default();
                if txt.contains("iosmux_observe") {
                    found_s2_run = true;
                    assert!(
                        !txt.contains("StaleS1Tap"),
                        "S1 step leaked into S2 trajectory run: {txt}"
                    );
                }
            }
        }
    }
    assert!(
        found_s2_run,
        "expected S2 trajectory run with iosmux_observe"
    );

    let _ = srv.release_session(sid).await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn conflicting_stdio_session_ids_and_stale_bound_release_fail_closed() {
    let dir = unique_temp_dir("stdio-conflict-and-stale-release");
    let dev_a = Arc::new(MockDevice::new("dev-a", "ScreenA"));
    let srv = build_test_server(&dir, vec![dev_a], HashMap::new());
    let lease_mgr = srv.lease_manager().clone();

    // 1. Conflicting `_session_id` vs `arguments.session_id` on stdio `iosmux_session` MUST be
    //    rejected rather than admitting against A while mutating/acquiring leases for B.
    let conflict_resp = srv
        .handle_message(tool_call_msg(
            1,
            "iosmux_session",
            json!({
                "_session_id": "sess-a",
                "session_id": "sess-b",
                "action": "lease_acquire",
                "device_id": "dev-a",
            }),
        ))
        .await
        .unwrap();
    assert_eq!(conflict_resp["result"]["isError"], true);
    let conflict_txt = conflict_resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(
        conflict_txt.contains("conflicting session IDs"),
        "expected conflicting session IDs error, got: {conflict_txt}"
    );
    assert!(lease_mgr.list().unwrap().is_empty());

    // 2. A delayed release request bound to replaced generation S1 MUST NOT tear down S2 or
    //    release S2's live leases.
    let reg = iosmux_mcp::SessionRegistry::new(lease_mgr.clone());
    let sid = "reuse-release-sid";
    let s1_arc = reg.get_or_create_session(sid);
    let rel1 = reg.release_session(sid).await;
    assert!(rel1.existed);
    assert!(
        s1_arc.lock().await.finalized,
        "completed teardown must mark S1 finalized"
    );

    let s2_arc = reg.get_or_create_session(sid);
    assert!(!Arc::ptr_eq(&s1_arc, &s2_arc));
    let s2_owner = s2_arc.lock().await.lease_owner.clone();
    let s2_lease = lease_mgr.acquire("dev-a", &s2_owner, 60, None).unwrap();
    reg.record_lease_if_active(
        sid,
        Some(&s2_arc),
        "dev-a",
        &s2_owner,
        s2_lease.fencing_token,
    )
    .await
    .unwrap();

    // Simulate S1's delayed self-release resuming after S1 was replaced by S2.
    let stale_rep = iosmux_mcp::session::scope_request_session(
        sid.to_string(),
        Arc::clone(&s1_arc),
        reg.release_session(sid),
    )
    .await;
    assert!(
        !stale_rep.existed,
        "stale bound S1 release must fail closed without touching S2: {stale_rep:?}"
    );
    assert!(stale_rep.released_devices.is_empty());
    assert!(
        reg.get_existing_session(sid)
            .is_some_and(|cur| Arc::ptr_eq(&cur, &s2_arc)),
        "S2 must remain registered and active"
    );
    assert!(
        !s2_arc.lock().await.closing,
        "S2 must not be marked closing by stale S1 release"
    );
    assert!(
        lease_mgr
            .list()
            .unwrap()
            .iter()
            .any(|l| l.device_id == "dev-a" && l.owner == s2_owner),
        "S2 live lease must survive stale S1 release"
    );

    let _ = reg.release_session(sid).await;
    let _ = std::fs::remove_dir_all(&dir);
}
