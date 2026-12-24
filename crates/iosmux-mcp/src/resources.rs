use serde_json::{Value, json};

use crate::server::{McpServer, capture_inline_image_for_mcp, fence_untrusted_text};

pub(crate) enum ResourceReadError {
    NotFound(String),
    Internal(String),
}

impl McpServer {
    pub(crate) fn list_resources(&self) -> Vec<Value> {
        let mut resources = vec![json!({
            "uri": "iosmux://devices",
            "name": "Configured iOS Devices",
            "description": "Inventory of configured iosmux devices, backends, hosts, and capabilities.",
            "mimeType": "application/json"
        })];
        for d in self.router.drivers() {
            let id = d.id();
            resources.push(json!({
                "uri": format!("iosmux://device/{id}/ax"),
                "name": format!("{id} Accessibility Tree"),
                "description": format!("Live compact AX snapshot for device `{id}`."),
                "mimeType": "text/plain"
            }));
            resources.push(json!({
                "uri": format!("iosmux://device/{id}/screen.jpg"),
                "name": format!("{id} Live Screenshot"),
                "description": format!("Live inline JPEG screenshot for device `{id}`."),
                "mimeType": "image/jpeg"
            }));
        }
        resources
    }

    pub(crate) async fn read_resource(
        &self,
        session_id: &str,
        uri: &str,
    ) -> Result<Vec<Value>, ResourceReadError> {
        if uri == "iosmux://devices" {
            let list: Vec<Value> = self
                .router
                .drivers()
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
            let text = serde_json::to_string(&json!({ "devices": list })).unwrap_or_default();
            return Ok(vec![json!({
                "uri": uri,
                "mimeType": "application/json",
                "text": text,
            })]);
        }

        if let Some(rest) = uri.strip_prefix("iosmux://device/")
            && let Some((dev_id, sub)) = rest.split_once('/')
        {
            if !matches!(sub, "ax" | "screen.jpg") {
                return Err(ResourceReadError::NotFound(format!(
                    "unknown resource URI: `{uri}`"
                )));
            }
            let drv = self
                .router
                .drivers()
                .iter()
                .find(|d| d.id() == dev_id)
                .cloned()
                .ok_or_else(|| {
                    ResourceReadError::NotFound(format!("device `{dev_id}` not found"))
                })?;
            return self
                .with_crawl_permit(session_id, dev_id, &drv, false, async {
                    match sub {
                        "ax" => {
                            let snap = drv.snapshot_ax().await.map_err(|e| e.to_string())?;
                            Ok(vec![json!({
                                "uri": uri,
                                "mimeType": "text/plain",
                                "text": fence_untrusted_text("ax", &snap.to_compact_text(false, Some(80))),
                            })])
                        }
                        "screen.jpg" => {
                            let (b64, mime, _, _) =
                                capture_inline_image_for_mcp(&drv, dev_id, 720, None).await?;
                            Ok(vec![json!({
                                "uri": uri,
                                "mimeType": mime,
                                "blob": b64,
                            })])
                        }
                        _ => unreachable!(),
                    }
                })
                .await
                .map_err(ResourceReadError::Internal);
        }
        Err(ResourceReadError::NotFound(format!(
            "unknown resource URI: `{uri}`"
        )))
    }
}

pub(crate) fn prompt_schemas() -> Value {
    json!([
        {
            "name": "ios_qa_audit",
            "description": "Guided Apple HIG + WCAG 2.1 contrast + Dark Mode + Dynamic Type QA audit workflow.",
            "arguments": [
                { "name": "device_id", "description": "Target iosmux device ID", "required": true },
                { "name": "bundle_id", "description": "iOS app bundle identifier", "required": true }
            ]
        },
        {
            "name": "ios_crash_triage",
            "description": "Guided crash, console log, FPS jank, and HTTP 4xx/5xx network triage workflow.",
            "arguments": [
                { "name": "device_id", "description": "Target iosmux device ID", "required": true },
                { "name": "bundle_id", "description": "iOS app bundle identifier", "required": true }
            ]
        },
        {
            "name": "ios_exploratory_crawl",
            "description": "Guided autonomous exploratory app crawl + HTML QA report + visual regression diff.",
            "arguments": [
                { "name": "device_id", "description": "Target iosmux device ID", "required": true },
                { "name": "bundle_id", "description": "iOS app bundle identifier", "required": true }
            ]
        }
    ])
}

pub(crate) fn render_prompt(name: &str, args: &Value) -> Result<Value, String> {
    let device_id = args
        .get("device_id")
        .and_then(Value::as_str)
        .unwrap_or("<device_id>");
    let bundle_id = args
        .get("bundle_id")
        .and_then(Value::as_str)
        .unwrap_or("<bundle_id>");

    let (desc, text) = match name {
        "ios_qa_audit" => (
            "Apple HIG + WCAG + Dark Mode + Dynamic Type QA Audit",
            format!(
                "Audit `{bundle_id}` on device `{device_id}`:\n\
                 1. Call `iosmux_exec` with `action: \"open\"`, `bundle_id: \"{bundle_id}\"` and `iosmux_wait_still`.\n\
                 2. Call `iosmux_observe` (`include_image: true`, `annotate: true`) and `iosmux_audit` (`dynamic_type: true`).\n\
                 3. Switch to Dark Mode via `iosmux_exec` (`action: \"appearance\"`, `mode: \"dark\"`), re-observe, and verify contrast + visual adaptation via `iosmux_visual_diff`.\n\
                 4. Test Accessibility Dynamic Type (`iosmux_env` `content_size: \"accessibility-extra-large\"`) and check for clipped/occluded elements.\n\
                 5. Restore Light Mode and `large` content size, then summarize all HIG errors, WCAG contrast failures, and layout regressions."
            ),
        ),
        "ios_crash_triage" => (
            "iOS Crash & Telemetry Triage",
            format!(
                "Triage runtime health of `{bundle_id}` on device `{device_id}`:\n\
                 1. Call `iosmux_system` with `action: \"app_state\"` and `action: \"crashes\"` for `{bundle_id}`.\n\
                 2. Fetch recent logs via `iosmux_logs` (`bundle_id: \"{bundle_id}\"`, `lines: 120`).\n\
                 3. Inspect zero-proxy URLSession traffic via `iosmux_network` (`action: \"log\"`) for HTTP 4xx/5xx failures.\n\
                 4. Sample 2s of live frame delivery via `iosmux_perf` (`duration_secs: 2.0`) to check for >33ms jank.\n\
                 5. Correlate crash/exit symptoms with logs and network errors into a root-cause report."
            ),
        ),
        "ios_exploratory_crawl" => (
            "Autonomous Exploratory Crawl & Visual Diff",
            format!(
                "Run an autonomous exploratory crawl on `{bundle_id}` (`{device_id}`):\n\
                 1. Call `iosmux_crawl` with `device_id: \"{device_id}\"`, `bundle_id: \"{bundle_id}\"`, `max_steps: 15`, `max_screens: 10`.\n\
                 2. Inspect the returned Mermaid screen-transition graph, HIG errors, WCAG contrast findings, and unexpected exits.\n\
                 3. Open the generated `crawl-report.html` path or compare key screens against baselines with `iosmux_visual_diff`."
            ),
        ),
        other => return Err(format!("unknown prompt `{other}`")),
    };

    Ok(json!({
        "description": desc,
        "messages": [
            {
                "role": "user",
                "content": {
                    "type": "text",
                    "text": text
                }
            }
        ]
    }))
}
