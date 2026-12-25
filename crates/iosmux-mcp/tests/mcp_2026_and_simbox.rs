use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use chrono::Utc;
use iosmux_core::{
    AppArtifact, Appearance, AxNode, AxSnapshot, AxSource, DeviceConfig, DeviceKind,
    DriverCapabilities, FrameMeta, HealthReport, HealthStatus, IosDriver, IosmuxConfig,
    LeaseManager, RectF32, Result as CoreResult, ScrollDir, TaskRouter,
};
use iosmux_mcp::schema::{AGENT_CATALOG_BYTE_LIMIT, evaluate_catalog_budget};
use iosmux_mcp::{
    HttpMcpOptions, MCP_PROTOCOL_VERSION_2025_11_25, MCP_PROTOCOL_VERSION_2026_07_28, McpProfile,
    McpServer, TaskRegistry,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Notify;

fn unique_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "iosmux-mcp-2026-{tag}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

struct GateMockDriver {
    id: String,
    tap_calls: AtomicUsize,
    gate: Option<Arc<Notify>>,
    entered_tap: Arc<Notify>,
}

impl GateMockDriver {
    fn new(id: &str, gate: Option<Arc<Notify>>) -> Self {
        Self {
            id: id.to_string(),
            tap_calls: AtomicUsize::new(0),
            gate,
            entered_tap: Arc::new(Notify::new()),
        }
    }
}

#[async_trait]
impl IosDriver for GateMockDriver {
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
            summary: "ready".into(),
            details: vec![],
            checked_at: Utc::now(),
        })
    }
    async fn prepare(&self) -> CoreResult<()> {
        Ok(())
    }
    async fn install(&self, _: &AppArtifact) -> CoreResult<String> {
        Ok("com.example.App".into())
    }
    async fn open(&self, _: &str) -> CoreResult<()> {
        Ok(())
    }
    async fn terminate(&self, _: &str) -> CoreResult<()> {
        Ok(())
    }
    async fn snapshot_ax(&self) -> CoreResult<AxSnapshot> {
        Ok(AxSnapshot {
            source: AxSource::X86Sim,
            point_width: 390.0,
            point_height: 844.0,
            front_bundle_id: Some("com.example.App".into()),
            rev: String::new(),
            screen_identity: String::new(),
            nodes: vec![AxNode {
                id: "btn.ok".into(),
                role: "button".into(),
                label: "OK".into(),
                clickable: true,
                frame: RectF32 {
                    x: 10.0,
                    y: 20.0,
                    w: 100.0,
                    h: 40.0,
                },
                ..Default::default()
            }],
        }
        .finalize())
    }
    async fn screenshot(&self, out_path: &Path) -> CoreResult<FrameMeta> {
        let img = image::RgbImage::from_pixel(8, 8, image::Rgb([1, 2, 3]));
        img.save(out_path).unwrap();
        let bytes = std::fs::metadata(out_path).unwrap().len();
        Ok(FrameMeta {
            path: out_path.to_path_buf(),
            width: 8,
            height: 8,
            bytes,
            captured_at: Utc::now(),
        })
    }
    async fn tap(&self, _: f32, _: f32) -> CoreResult<()> {
        self.entered_tap.notify_waiters();
        if let Some(ref gate) = self.gate {
            gate.notified().await;
        }
        self.tap_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    async fn scroll(&self, _: ScrollDir, _: f32) -> CoreResult<()> {
        Ok(())
    }
    async fn set_appearance(&self, _: Appearance) -> CoreResult<()> {
        Ok(())
    }
    async fn park(&self) -> CoreResult<()> {
        Ok(())
    }
}

fn make_test_server(
    dir: &Path,
    driver: Arc<GateMockDriver>,
    profile: McpProfile,
) -> (McpServer, LeaseManager) {
    let dev_cfg: DeviceConfig = serde_json::from_value(json!({
        "id": driver.id,
        "driver": "sim",
        "kind": "iphone_sim",
        "enabled": true,
    }))
    .unwrap();
    let cfg = IosmuxConfig {
        devices: vec![dev_cfg],
        ..Default::default()
    };
    let router = Arc::new(TaskRouter::new(vec![driver as Arc<dyn IosDriver>]));
    let lease_mgr = LeaseManager::at_dir(dir.join("leases"));
    let srv = McpServer::new(cfg, router)
        .with_lease_manager(lease_mgr.clone())
        .with_profile(profile);
    (srv, lease_mgr)
}

struct RawHttpResponse {
    status: u16,
    headers: HashMap<String, String>,
    body: String,
}

async fn post_http(addr: SocketAddr, headers: &[(&str, &str)], body: &str) -> RawHttpResponse {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!(
        "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw).await;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body_part) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let mut hdr_map = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            hdr_map.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    RawHttpResponse {
        status,
        headers: hdr_map,
        body: body_part.to_string(),
    }
}

#[tokio::test]
async fn server_discover_works_without_initialize_or_session_on_stdio_and_http() {
    let dir = unique_temp_dir("discover");
    let drv = Arc::new(GateMockDriver::new("sim-1", None));
    let (full_srv, _) = make_test_server(&dir, Arc::clone(&drv), McpProfile::Full);
    let (agent_srv, _) = make_test_server(&dir, Arc::clone(&drv), McpProfile::Agent);

    // 1. Stdio `server/discover` requires no prior `initialize` and creates ZERO sessions.
    let stdio_full = full_srv
        .handle_message(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "server/discover"
        }))
        .await
        .unwrap();
    assert_eq!(full_srv.active_session_count(), 0);
    let res = &stdio_full["result"];
    assert_eq!(res["serverInfo"]["name"], "iosmux");
    assert_eq!(res["serverInfo"]["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(
        res["protocolVersions"],
        json!([
            MCP_PROTOCOL_VERSION_2026_07_28,
            MCP_PROTOCOL_VERSION_2025_11_25
        ])
    );
    assert_eq!(res["profile"], "full");
    assert_eq!(res["toolCount"], 49);
    assert_eq!(res["statelessSupported"], true);
    assert!(res["capabilities"]["tasks"]["list"].is_object());
    assert!(res["capabilities"]["tasks"]["cancel"].is_object());
    assert!(res["capabilities"]["tasks"]["requests"]["tools"]["call"].is_object());

    // Agent profile reports `profile: "agent"` and `toolCount: 15`, keeping schema budget < 32 KiB.
    let stdio_agent = agent_srv
        .handle_message(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "server/discover"
        }))
        .await
        .unwrap();
    assert_eq!(agent_srv.active_session_count(), 0);
    assert_eq!(stdio_agent["result"]["profile"], "agent");
    assert_eq!(stdio_agent["result"]["toolCount"], 15);
    let agent_tools = agent_srv.export_tools_json().as_array().cloned().unwrap();
    let agent_budget = evaluate_catalog_budget(&agent_tools, AGENT_CATALOG_BYTE_LIMIT);
    let full_tools = full_srv.export_tools_json().as_array().cloned().unwrap();
    let full_budget =
        evaluate_catalog_budget(&full_tools, iosmux_mcp::schema::FULL_CATALOG_BYTE_LIMIT);
    println!(
        "CATALOG_BUDGET agent_bytes={} (limit={}) full_bytes={} (limit={})",
        agent_budget.total_bytes,
        agent_budget.catalog_byte_limit,
        full_budget.total_bytes,
        full_budget.catalog_byte_limit,
    );
    assert!(
        agent_budget.within_budget && agent_budget.total_bytes < AGENT_CATALOG_BYTE_LIMIT,
        "Agent schema budget exceeded: {agent_budget:?}"
    );

    // 2. HTTP `POST /mcp` `server/discover` succeeds WITHOUT `Mcp-Session-Id` and leaks ZERO sessions.
    let (addr, handle) = full_srv
        .bind_http(HttpMcpOptions {
            bind: "127.0.0.1:0".into(),
            bearer_token: None,
            allow_insecure_remote: false,
            session_idle_timeout_secs: 60,
        })
        .await
        .unwrap();

    let http_resp = post_http(
        addr,
        &[],
        r#"{"jsonrpc":"2.0","id":"disc-1","method":"server/discover"}"#,
    )
    .await;
    assert_eq!(http_resp.status, 200, "body: {}", http_resp.body);
    assert!(
        !http_resp.headers.contains_key("mcp-session-id"),
        "server/discover must not mint or return Mcp-Session-Id"
    );
    assert_eq!(full_srv.active_session_count(), 0);
    let body_json: Value = serde_json::from_str(&http_resp.body).unwrap();
    assert_eq!(body_json["id"], "disc-1");
    assert_eq!(body_json["result"]["statelessSupported"], true);
    assert_eq!(body_json["result"]["toolCount"], 49);

    handle.shutdown().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn protocol_2026_07_28_negotiation_and_result_type_envelope_vs_2025_11_25() {
    let dir = unique_temp_dir("dual-mode");
    let drv = Arc::new(GateMockDriver::new("sim-1", None));
    let (srv, _) = make_test_server(&dir, drv, McpProfile::Full);

    // Session 1 negotiates `2026-07-28`.
    let init_26 = srv
        .handle_jsonrpc_for_session(
            "sess-2026",
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2026-07-28" }
            }),
        )
        .await
        .unwrap();
    assert_eq!(
        init_26["result"]["protocolVersion"],
        MCP_PROTOCOL_VERSION_2026_07_28
    );
    assert!(init_26["result"]["capabilities"]["tasks"]["requests"]["tools"]["call"].is_object());

    // Tool call on 2026-07-28 session includes `resultType: "complete"` (both success & isError).
    let ok_26 = srv
        .handle_jsonrpc_for_session(
            "sess-2026",
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "iosmux_devices",
                    "arguments": {}
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(ok_26["result"]["resultType"], "complete");
    assert_eq!(ok_26["result"]["isError"], false);

    let err_26 = srv
        .handle_jsonrpc_for_session(
            "sess-2026",
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "iosmux_unknown_tool",
                    "arguments": {}
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(err_26["result"]["resultType"], "complete");
    assert_eq!(err_26["result"]["isError"], true);

    // Session 2 negotiates `2025-11-25` (default) -> MUST omit `resultType` for backward compat.
    let init_25 = srv
        .handle_jsonrpc_for_session(
            "sess-2025",
            json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "initialize",
                "params": { "protocolVersion": "2025-11-25" }
            }),
        )
        .await
        .unwrap();
    assert_eq!(
        init_25["result"]["protocolVersion"],
        MCP_PROTOCOL_VERSION_2025_11_25
    );

    let ok_25 = srv
        .handle_jsonrpc_for_session(
            "sess-2025",
            json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "iosmux_devices",
                    "arguments": {}
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(ok_25["result"]["isError"], false);
    assert!(
        ok_25["result"].get("resultType").is_none(),
        "2025-11-25 tools/call must omit resultType"
    );

    // Per-request `_meta["io.modelcontextprotocol/protocolVersion"] = "2026-07-28"` overrides
    // effective version for that call without mutating the 2025-11-25 session default.
    let override_26 = srv
        .handle_jsonrpc_for_session(
            "sess-2025",
            json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "iosmux_devices",
                    "arguments": {},
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                        "io.modelcontextprotocol/clientCapabilities": { "sampling": {} },
                        "io.modelcontextprotocol/logLevel": "info"
                    }
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(override_26["result"]["resultType"], "complete");

    let after_override = srv
        .handle_jsonrpc_for_session(
            "sess-2025",
            json!({
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {
                    "name": "iosmux_devices",
                    "arguments": {}
                }
            }),
        )
        .await
        .unwrap();
    assert!(after_override["result"].get("resultType").is_none());

    srv.release_all_sessions().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn http_stateless_2026_meta_and_header_execute_and_release_ephemeral_leases() {
    let dir = unique_temp_dir("http-stateless");
    let drv = Arc::new(GateMockDriver::new("sim-1", None));
    let (srv, lease_mgr) = make_test_server(&dir, Arc::clone(&drv), McpProfile::Full);

    let (addr, handle) = srv
        .bind_http(HttpMcpOptions {
            bind: "127.0.0.1:0".into(),
            bearer_token: None,
            allow_insecure_remote: false,
            session_idle_timeout_secs: 60,
        })
        .await
        .unwrap();

    // 1. Legacy 2025-11-25 POST without Mcp-Session-Id still fails closed with 400.
    let denied = post_http(
        addr,
        &[],
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#,
    )
    .await;
    assert_eq!(denied.status, 400);
    assert_eq!(srv.active_session_count(), 0);

    // 2. Stateless 2026-07-28 POST via `_meta` on mutating tool (`iosmux_tap`):
    //    executes tap, returns `resultType: "complete"`, AND tears down ephemeral session + lease!
    let meta_body = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "iosmux_tap",
            "arguments": { "device_id": "sim-1", "x": 42.0, "y": 84.0 },
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": { "roots": { "listChanged": true } },
                "io.modelcontextprotocol/logLevel": "debug"
            }
        }
    });
    let stateless_meta = post_http(addr, &[], &meta_body.to_string()).await;
    assert_eq!(stateless_meta.status, 200, "body: {}", stateless_meta.body);
    assert_eq!(
        stateless_meta
            .headers
            .get("mcp-protocol-version")
            .map(String::as_str),
        Some("2026-07-28")
    );
    assert!(!stateless_meta.headers.contains_key("mcp-session-id"));
    let meta_json: Value = serde_json::from_str(&stateless_meta.body).unwrap();
    assert_eq!(meta_json["result"]["resultType"], "complete");
    assert_eq!(meta_json["result"]["isError"], false);
    assert_eq!(drv.tap_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        srv.active_session_count(),
        0,
        "ephemeral stateless session must be torn down immediately"
    );
    assert!(
        lease_mgr.list().unwrap().is_empty(),
        "ephemeral stateless session must release acquired device leases"
    );

    // 3. Stateless 2026-07-28 POST via `Mcp-Protocol-Version: 2026-07-28` header.
    let stateless_hdr = post_http(
        addr,
        &[("Mcp-Protocol-Version", "2026-07-28")],
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"iosmux_devices","arguments":{}}}"#,
    )
    .await;
    assert_eq!(stateless_hdr.status, 200);
    let hdr_json: Value = serde_json::from_str(&stateless_hdr.body).unwrap();
    assert_eq!(hdr_json["result"]["resultType"], "complete");
    assert_eq!(hdr_json["result"]["isError"], false);
    assert_eq!(srv.active_session_count(), 0);

    // 4. Invalid `_meta["io.modelcontextprotocol/logLevel"]` fails with JSON-RPC -32602 and cleans up.
    let bad_level = post_http(
        addr,
        &[],
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "ping",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/logLevel": "verbose_invalid"
                }
            }
        })
        .to_string(),
    )
    .await;
    assert_eq!(bad_level.status, 200);
    let bad_json: Value = serde_json::from_str(&bad_level.body).unwrap();
    assert_eq!(bad_json["error"]["code"], -32602);
    assert_eq!(srv.active_session_count(), 0);

    handle.shutdown().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn tasks_lifecycle_get_list_update_result_cancel_and_bounded_eviction() {
    let dir = unique_temp_dir("tasks-lifecycle");
    let gate = Arc::new(Notify::new());
    let drv = Arc::new(GateMockDriver::new("sim-task", Some(Arc::clone(&gate))));
    let (srv, _) = make_test_server(&dir, Arc::clone(&drv), McpProfile::Full);

    // Initialize 2026-07-28 session.
    let _ = srv
        .handle_jsonrpc_for_session(
            "sess-tasks",
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2026-07-28" }
            }),
        )
        .await
        .unwrap();

    // 1. Spawn async `iosmux_batch` task using `params.task`.
    let spawn1 = srv
        .handle_jsonrpc_for_session(
            "sess-tasks",
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "iosmux_batch",
                    "arguments": {
                        "device_id": "sim-task",
                        "steps": [{ "op": "tap", "x": 10.0, "y": 20.0 }]
                    },
                    "task": { "ttl": 60000 }
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(spawn1["result"]["resultType"], "task");
    let task1_id = spawn1["result"]["task"]["taskId"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(spawn1["result"]["task"]["status"], "working");
    assert_eq!(spawn1["result"]["task"]["ttl"], 60000);
    assert!(spawn1["result"]["task"]["createdAt"].is_string());

    // Wait until background driver reaches the gate.
    tokio::time::timeout(Duration::from_secs(2), drv.entered_tap.notified())
        .await
        .expect("background task should enter driver tap");

    // `tasks/get` shows working; `tasks/result` while working returns error.
    let get1 = srv
        .handle_jsonrpc_for_session(
            "sess-tasks",
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tasks/get",
                "params": { "taskId": task1_id }
            }),
        )
        .await
        .unwrap();
    assert_eq!(get1["result"]["status"], "working");

    let premature = srv
        .handle_jsonrpc_for_session(
            "sess-tasks",
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tasks/result",
                "params": { "taskId": task1_id }
            }),
        )
        .await
        .unwrap();
    assert!(premature.get("error").is_some());

    // `tasks/update` updates progress + statusMessage.
    let upd1 = srv
        .handle_jsonrpc_for_session(
            "sess-tasks",
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tasks/update",
                "params": {
                    "taskId": task1_id,
                    "statusMessage": "step 1/1 in progress",
                    "progress": { "current": 1, "total": 1 }
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(upd1["result"]["statusMessage"], "step 1/1 in progress");
    assert_eq!(upd1["result"]["progress"]["current"], 1);

    // Release gate -> task1 completes cleanly.
    gate.notify_waiters();
    for _ in 0..40 {
        let poll = srv
            .handle_jsonrpc_for_session(
                "sess-tasks",
                json!({
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tasks/get",
                    "params": { "taskId": task1_id }
                }),
            )
            .await
            .unwrap();
        if poll["result"]["status"] == "completed" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let res1 = srv
        .handle_jsonrpc_for_session(
            "sess-tasks",
            json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tasks/result",
                "params": { "taskId": task1_id }
            }),
        )
        .await
        .unwrap();
    assert_eq!(res1["result"]["resultType"], "complete");
    assert_eq!(res1["result"]["isError"], false);
    assert_eq!(drv.tap_calls.load(Ordering::SeqCst), 1);

    // 2. Spawn task2 via `_meta["io.modelcontextprotocol/task"] = true` and cancel it via `tasks/cancel`.
    let spawn2 = srv
        .handle_jsonrpc_for_session(
            "sess-tasks",
            json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {
                    "name": "iosmux_batch",
                    "arguments": {
                        "device_id": "sim-task",
                        "steps": [{ "op": "tap", "x": 50.0, "y": 60.0 }]
                    },
                    "_meta": {
                        "io.modelcontextprotocol/task": true
                    }
                }
            }),
        )
        .await
        .unwrap();
    let task2_id = spawn2["result"]["task"]["taskId"]
        .as_str()
        .unwrap()
        .to_string();

    tokio::time::timeout(Duration::from_secs(2), drv.entered_tap.notified())
        .await
        .expect("task2 should enter driver tap");

    let cancel2 = srv
        .handle_jsonrpc_for_session(
            "sess-tasks",
            json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tasks/cancel",
                "params": { "taskId": task2_id }
            }),
        )
        .await
        .unwrap();
    assert_eq!(cancel2["result"]["status"], "cancelled");

    // Unblock gate and ensure cancelled task did NOT run tap completion.
    gate.notify_waiters();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(drv.tap_calls.load(Ordering::SeqCst), 1);

    let res2 = srv
        .handle_jsonrpc_for_session(
            "sess-tasks",
            json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tasks/result",
                "params": { "taskId": task2_id }
            }),
        )
        .await
        .unwrap();
    assert!(
        res2["error"]["message"]
            .as_str()
            .unwrap()
            .contains("cancelled")
    );

    // 3. `tasks/list` pagination with `limit: 1` + `nextCursor`.
    let page1 = srv
        .handle_jsonrpc_for_session(
            "sess-tasks",
            json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tasks/list",
                "params": { "limit": 1 }
            }),
        )
        .await
        .unwrap();
    assert_eq!(page1["result"]["tasks"].as_array().unwrap().len(), 1);
    assert_eq!(page1["result"]["tasks"][0]["taskId"], task1_id);
    let cursor = page1["result"]["nextCursor"].as_str().unwrap().to_string();

    let page2 = srv
        .handle_jsonrpc_for_session(
            "sess-tasks",
            json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tasks/list",
                "params": { "limit": 1, "cursor": cursor }
            }),
        )
        .await
        .unwrap();
    assert_eq!(page2["result"]["tasks"].as_array().unwrap().len(), 1);
    assert_eq!(page2["result"]["tasks"][0]["taskId"], task2_id);
    assert!(page2["result"].get("nextCursor").is_none());

    // 4. Bounded TaskRegistry evicts oldest terminal task when at max capacity.
    let reg = TaskRegistry::new(2);
    let (t1, _) = reg.create_task("iosmux_dev", "s", false, None).unwrap();
    reg.complete_task(&t1, json!({ "content": [], "isError": false }));
    let (t2, _) = reg.create_task("iosmux_dev", "s", false, None).unwrap();
    reg.complete_task(&t2, json!({ "content": [], "isError": false }));
    let (t3, _) = reg.create_task("iosmux_dev", "s", false, None).unwrap();
    assert_eq!(reg.len(), 2);
    assert!(reg.get_task(&t1).is_err());
    assert!(reg.get_task(&t2).is_ok());
    assert!(reg.get_task(&t3).is_ok());

    srv.release_all_sessions().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn simbox_v050_actions_and_proxy_schema_dispatch_cleanly() {
    let dir = unique_temp_dir("simbox-v050");
    let fake_simbox = dir.join("fake-simbox.sh");
    std::fs::write(
        &fake_simbox,
        r#"#!/bin/sh
python3 -c 'import json, sys; print(json.dumps({"argv": sys.argv[1:]}))' "$@"
"#,
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake_simbox, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let drv = Arc::new(GateMockDriver::new("sim-1", None));
    let (srv, _) = make_test_server(&dir, drv, McpProfile::Full);
    let bin = fake_simbox.display().to_string();

    async fn call_simbox(srv: &McpServer, id: i64, args: Value) -> Vec<String> {
        let resp = srv
            .handle_message(json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {
                    "name": "iosmux_simbox",
                    "arguments": args
                }
            }))
            .await
            .unwrap();
        assert_eq!(
            resp["result"]["isError"], false,
            "iosmux_simbox failed: {resp}"
        );
        let payload: Value =
            serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(payload["ok"], true, "fake simbox failed: {payload}");
        payload["json"]["argv"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect()
    }

    // `snap` -> NO `--out` flag; supports optional `--epoch-ms`.
    let snap_argv = call_simbox(
        &srv,
        1,
        json!({ "bin": bin, "action": "snap", "dir": "/tmp/sim-state", "epoch_ms": 1700000000000u64 }),
    )
    .await;
    assert_eq!(
        snap_argv,
        vec![
            "snap",
            "/tmp/sim-state",
            "--epoch-ms",
            "1700000000000",
            "--json"
        ]
    );
    assert!(!snap_argv.iter().any(|a| a == "--out"));

    // `fork` -> NO `--out` flag; supports optional `--label`.
    let fork_argv = call_simbox(
        &srv,
        2,
        json!({ "bin": bin, "action": "fork", "world": "sha256:abcd", "label": "branch-1" }),
    )
    .await;
    assert_eq!(
        fork_argv,
        vec!["fork", "sha256:abcd", "--label", "branch-1", "--json"]
    );
    assert!(!fork_argv.iter().any(|a| a == "--out"));

    // `verify` with `before` and `spec_sha256`.
    let verify_argv = call_simbox(
        &srv,
        3,
        json!({
            "bin": bin,
            "action": "verify",
            "spec": "checks.simspec",
            "world": "sha256:after",
            "before": "sha256:before",
            "spec_sha256": "deadbeef"
        }),
    )
    .await;
    assert_eq!(
        verify_argv,
        vec![
            "verify",
            "--spec",
            "checks.simspec",
            "--world",
            "sha256:after",
            "--before",
            "sha256:before",
            "--spec-sha256",
            "deadbeef",
            "--json"
        ]
    );

    // `chaos`
    let chaos_argv = call_simbox(
        &srv,
        4,
        json!({ "bin": bin, "action": "chaos", "world": "sha256:w1", "profile": "flaky", "args": ["--seed", "7"] }),
    )
    .await;
    assert_eq!(
        chaos_argv,
        vec![
            "chaos",
            "sha256:w1",
            "--profile",
            "flaky",
            "--seed",
            "7",
            "--json"
        ]
    );

    // `equiv`
    let equiv_argv = call_simbox(
        &srv,
        5,
        json!({ "bin": bin, "action": "equiv", "world_a": "sha256:a", "world_b": "sha256:b", "spec": "eq.simspec" }),
    )
    .await;
    assert_eq!(
        equiv_argv,
        vec![
            "equiv",
            "sha256:a",
            "sha256:b",
            "--spec",
            "eq.simspec",
            "--json"
        ]
    );

    // `shrink`
    let shrink_argv = call_simbox(
        &srv,
        6,
        json!({ "bin": bin, "action": "shrink", "spec": "fail.simspec", "world": "sha256:bad", "trace": "run.simtrace" }),
    )
    .await;
    assert_eq!(
        shrink_argv,
        vec![
            "shrink",
            "--spec",
            "fail.simspec",
            "--world",
            "sha256:bad",
            "--trace",
            "run.simtrace",
            "--json"
        ]
    );

    // `bisect`
    let bisect_argv = call_simbox(
        &srv,
        7,
        json!({ "bin": bin, "action": "bisect", "spec": "reg.simspec", "good_world": "sha256:good", "bad_world": "sha256:bad" }),
    )
    .await;
    assert_eq!(
        bisect_argv,
        vec![
            "bisect",
            "--spec",
            "reg.simspec",
            "--good",
            "sha256:good",
            "--bad",
            "sha256:bad",
            "--json"
        ]
    );

    // `recover_staging`
    let recover_argv = call_simbox(
        &srv,
        8,
        json!({ "bin": bin, "action": "recover_staging", "dry_run": true }),
    )
    .await;
    assert_eq!(recover_argv, vec!["recover-staging", "--dry-run", "--json"]);

    // `play`
    let play_argv = call_simbox(
        &srv,
        9,
        json!({ "bin": bin, "action": "play", "trace": "motion.simtrace", "device": "iphone-1" }),
    )
    .await;
    assert_eq!(
        play_argv,
        vec!["play", "motion.simtrace", "--device", "iphone-1", "--json"]
    );

    // `driver`
    let driver_argv = call_simbox(
        &srv,
        10,
        json!({ "bin": bin, "action": "driver", "driver_action": "reconcile", "args": ["--all"] }),
    )
    .await;
    assert_eq!(driver_argv, vec!["driver", "reconcile", "--all", "--json"]);

    // `iosmux_proxy` schema accepts `hardump_path`, `http3`, and chaos rule fields (`jitter_ms`,
    // `drop_probability`, `reset_connection`) and rejects invalid probability > 1.0.
    let valid_proxy = srv.validate_tool_call(
        "iosmux_proxy",
        &json!({
            "action": "start",
            "lane": "qa-lane",
            "port": 8899,
            "hardump_path": "/tmp/out.har",
            "http3": false,
            "rules": [{
                "url_pattern": "/api/v1/feed",
                "status": 503,
                "delay_ms": 100,
                "jitter_ms": 50,
                "drop_probability": 0.25,
                "reset_connection": false
            }]
        }),
    );
    assert!(
        valid_proxy.is_ok(),
        "valid proxy schema failed: {valid_proxy:?}"
    );

    let bad_proxy = srv.validate_tool_call(
        "iosmux_proxy",
        &json!({
            "action": "start",
            "lane": "qa-lane",
            "rules": [{
                "url_pattern": "/api/v1/feed",
                "drop_probability": 1.5
            }]
        }),
    );
    assert!(bad_proxy.is_err());

    srv.release_all_sessions().await;
    let _ = std::fs::remove_dir_all(&dir);
}
