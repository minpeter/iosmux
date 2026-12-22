use serde::Serialize;
use serde_json::{Map, Value, json};

/// Codex host compaction threshold (bytes per normalized `inputSchema`, C34).
pub const CODEX_COMPACTION_LIMIT_BYTES: usize = 5_000;

/// Explicit catalog-wide byte ceiling for `McpProfile::Agent` (`tools/list`, C35).
pub const AGENT_CATALOG_BYTE_LIMIT: usize = 32_768;

/// Explicit catalog-wide byte ceiling for `McpProfile::Full` (`tools/list`, C35).
pub const FULL_CATALOG_BYTE_LIMIT: usize = 98_304;

/// Summary of catalog byte and depth budgets for CI conformance checks (C34/C35).
#[derive(Debug, Clone, Serialize)]
pub struct CatalogBudgetReport {
    pub tool_count: usize,
    pub total_bytes: usize,
    pub catalog_byte_limit: usize,
    pub max_input_schema_bytes: usize,
    pub max_input_schema_tool: String,
    pub codex_compaction_limit_bytes: usize,
    pub max_container_depth: usize,
    pub max_container_depth_tool: String,
    pub within_budget: bool,
}

/// Recursively canonicalize any JSON value so object keys are deterministically sorted.
pub fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut out = Map::new();
            for k in keys {
                if let Some(v) = map.get(k) {
                    out.insert(k.clone(), canonicalize_json(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

/// Serialize a JSON value canonically with deterministic key ordering and compact formatting.
pub fn canonical_json_string(value: &Value) -> String {
    let canon = canonicalize_json(value);
    serde_json::to_string(&canon).unwrap_or_else(|_| canon.to_string())
}

/// Compute a deterministic 64-bit FNV-1a hex fingerprint over the complete canonical
/// tool definition (`name`, `description`, `inputSchema`, `annotations`, etc.) for TOFU
/// pinning and rug-pull detection (C32).
pub fn definition_fingerprint(tool: &Value) -> String {
    let bytes = canonical_json_string(tool).into_bytes();
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x00000100000001b3);
    }
    format!("fnv1a64:{hash:016x}")
}

/// Measure nested container depth (objects/arrays inside schema properties/items/anyOf).
/// Root object is depth 0; direct property value objects/arrays are depth 1, etc.
pub fn measure_container_depth(schema: &Value) -> usize {
    measure_depth_inner(schema, 0)
}

fn measure_depth_inner(schema: &Value, depth: usize) -> usize {
    let Some(obj) = schema.as_object() else {
        return depth;
    };
    let mut max_d = depth;
    if let Some(props) = obj.get("properties").and_then(Value::as_object) {
        for prop in props.values() {
            let child_is_container = prop
                .get("properties")
                .or_else(|| prop.get("items"))
                .or_else(|| prop.get("anyOf"))
                .or_else(|| prop.get("oneOf"))
                .is_some();
            let next_d = if child_is_container { depth + 1 } else { depth };
            max_d = max_d.max(measure_depth_inner(prop, next_d));
        }
    }
    if let Some(items) = obj.get("items") {
        let child_is_container = items
            .get("properties")
            .or_else(|| items.get("items"))
            .or_else(|| items.get("anyOf"))
            .or_else(|| items.get("oneOf"))
            .is_some();
        let next_d = if child_is_container { depth + 1 } else { depth };
        max_d = max_d.max(measure_depth_inner(items, next_d));
    }
    for key in ["anyOf", "oneOf", "allOf"] {
        if let Some(branches) = obj.get(key).and_then(Value::as_array) {
            for br in branches {
                max_d = max_d.max(measure_depth_inner(br, depth));
            }
        }
    }
    max_d
}

/// Compute catalog budget metrics across a list of exported MCP tool definitions.
pub fn evaluate_catalog_budget(tools: &[Value], catalog_byte_limit: usize) -> CatalogBudgetReport {
    let total_bytes = canonical_json_string(&Value::Array(tools.to_vec())).len();
    let mut max_input_schema_bytes = 0usize;
    let mut max_input_schema_tool = String::new();
    let mut max_container_depth = 0usize;
    let mut max_container_depth_tool = String::new();

    for tool in tools {
        let name = tool
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("<unknown>");
        if let Some(input_schema) = tool.get("inputSchema") {
            let sz = canonical_json_string(input_schema).len();
            if sz > max_input_schema_bytes {
                max_input_schema_bytes = sz;
                max_input_schema_tool = name.to_string();
            }
            let d = measure_container_depth(input_schema);
            if d > max_container_depth {
                max_container_depth = d;
                max_container_depth_tool = name.to_string();
            }
        }
    }

    let within_budget =
        total_bytes <= catalog_byte_limit && max_input_schema_bytes <= CODEX_COMPACTION_LIMIT_BYTES;

    CatalogBudgetReport {
        tool_count: tools.len(),
        total_bytes,
        catalog_byte_limit,
        max_input_schema_bytes,
        max_input_schema_tool,
        codex_compaction_limit_bytes: CODEX_COMPACTION_LIMIT_BYTES,
        max_container_depth,
        max_container_depth_tool,
        within_budget,
    }
}

/// Look up a single canonical tool definition (including annotations) by exact published name.
pub fn tool_schema_by_name(name: &str) -> Option<Value> {
    all_tool_definitions()
        .into_iter()
        .find(|t| t.get("name").and_then(Value::as_str) == Some(name))
}

/// Return all 49 canonicalized tool definitions with behavior annotations attached.
pub fn all_tool_definitions() -> Vec<Value> {
    let raw = tool_schemas();
    let mut items = raw.as_array().cloned().unwrap_or_default();
    for item in &mut items {
        if let Some(obj) = item.as_object_mut()
            && !obj.contains_key("annotations")
            && let Some(name) = obj
                .get("name")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        {
            obj.insert("annotations".into(), tool_annotations_for(&name));
        }
        *item = canonicalize_json(item);
    }
    items
}

/// Semantic source schemas for all 49 published `iosmux_*` MCP tools.
///
/// Every tool follows the 8 fast-path rules:
/// - Object root; genuine no-argument tools use `{"type":"object","additionalProperties":false}`.
/// - Explicit `additionalProperties: false` on closed objects; explicit value schemas on open maps.
/// - Honest `required` (omitting `device_id` on session-defaulted tools and defaulted `action` fields).
/// - Single schema-valued `items` on every array; no bare boolean schemas; no unresolved `$ref`.
/// - 5-part routing-first descriptions (what, when to use, when NOT to use + alternative, returns, caveats).
pub fn tool_schemas() -> Value {
    let tap_target_obj = json!({
        "type": "object",
        "properties": {
            "ref_id": { "type": "string", "minLength": 1, "description": "Element ref from iosmux_observe, e.g. @e6." },
            "text": { "type": "string", "minLength": 1, "description": "Visible label text to match." },
            "x": { "type": "number", "minimum": 0, "description": "Horizontal point coordinate." },
            "y": { "type": "number", "minimum": 0, "description": "Vertical point coordinate." }
        },
        "additionalProperties": false
    });

    let batch_step_schema = json!({
        "type": "object",
        "properties": {
            "op": {
                "type": "string",
                "enum": [
                    "open", "terminate", "tap", "type", "key", "scroll", "open_url",
                    "wait_still", "wait_for", "assert", "appearance", "sleep",
                    "long_press", "rotate", "hardware", "content_size",
                    "location", "privacy", "biometric", "clipboard_set"
                ],
                "description": "Step operation name."
            },
            "bundle_id": { "type": "string", "minLength": 1 },
            "ref_id": { "type": "string", "minLength": 1 },
            "text": { "type": "string" },
            "x": { "type": "number", "minimum": 0 },
            "y": { "type": "number", "minimum": 0 },
            "secret": { "type": "boolean" },
            "key": { "type": "string", "minLength": 1 },
            "direction": { "type": "string", "enum": ["up", "down", "left", "right"] },
            "ratio": { "type": "number", "minimum": 0.05, "maximum": 1.0 },
            "url": { "type": "string", "minLength": 1 },
            "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 120 },
            "poll_ms": { "type": "integer", "minimum": 50, "maximum": 5000 },
            "gone": { "type": "boolean" },
            "screen_id": { "type": "string" },
            "contains": { "type": "array", "items": { "type": "string" } },
            "not_contains": { "type": "array", "items": { "type": "string" } },
            "not_occluded": { "type": "array", "items": { "type": "string" } },
            "strict": { "type": "boolean" },
            "mode": { "type": "string" },
            "ms": { "type": "integer", "minimum": 0, "maximum": 10000 },
            "duration_ms": { "type": "integer", "minimum": 50, "maximum": 30000 },
            "orientation": { "type": "string", "enum": ["portrait", "portrait_upside_down", "landscape_left", "landscape_right"] },
            "hardware_action": { "type": "string", "enum": ["shake", "memory_warning", "app_switcher", "lock", "side", "volume_up", "volume_down", "siri", "action_button", "wallet", "mute"] },
            "size": { "type": "string" },
            "privacy_action": { "type": "string", "enum": ["grant", "revoke", "reset"] },
            "service": { "type": "string" },
            "biometric_action": { "type": "string", "enum": ["enroll", "unenroll", "match", "nomatch"] },
            "biometric_kind": { "type": "string", "enum": ["face", "touch", "optic"] },
            "lat": { "type": "number", "minimum": -90, "maximum": 90 },
            "lon": { "type": "number", "minimum": -180, "maximum": 180 },
            "clear": { "type": "boolean" },
            "scenario": { "type": "string" },
            "waypoints": {
                "type": "array",
                "items": {
                    "type": "array",
                    "items": { "type": "number" },
                    "minItems": 2,
                    "maxItems": 2
                }
            },
            "speed_mps": { "type": "number", "minimum": 0 },
            "interval_secs": { "type": "number", "minimum": 0.1 },
            "button": { "type": "string", "enum": ["shake", "memory_warning", "app_switcher", "lock", "side", "volume_up", "volume_down", "siri", "action_button", "wallet", "mute"] },
            "content_size": { "type": "string" }
        },
        "required": ["op"],
        "additionalProperties": false
    });

    let flow_step_schema = json!({
        "type": "object",
        "properties": {
            "op": { "type": "string", "minLength": 1, "description": "Flow step operation (e.g. open, tap, type, assert, wait_for)." },
            "name": { "type": "string" },
            "retries": { "type": "integer", "minimum": 0, "maximum": 20 },
            "retry_delay_ms": { "type": "integer", "minimum": 0, "maximum": 60000 },
            "continue_on_error": { "type": "boolean" },
            "inside": { "type": "string" },
            "if_visible": { "type": "string" },
            "repeat": { "type": "integer", "minimum": 1, "maximum": 100 },
            "until_visible": { "type": "string" },
            "include": { "type": "string" },
            "bundle_id": { "type": "string" },
            "text": { "type": "string" },
            "ref_id": { "type": "string" },
            "x": { "type": "number", "minimum": 0 },
            "y": { "type": "number", "minimum": 0 },
            "duration_ms": { "type": "integer", "minimum": 0, "maximum": 60000 },
            "secret": { "type": "boolean" },
            "key": { "type": "string" },
            "direction": { "type": "string" },
            "ratio": { "type": "number", "minimum": 0.05, "maximum": 1.0 },
            "url": { "type": "string" },
            "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 300 },
            "gone": { "type": "boolean" },
            "contains": { "type": "array", "items": { "type": "string" } },
            "not_contains": { "type": "array", "items": { "type": "string" } },
            "mode": { "type": "string" },
            "size": { "type": "string" },
            "orientation": { "type": "string" },
            "hardware": { "type": "string" },
            "action": { "type": "string" },
            "service": { "type": "string" },
            "kind": { "type": "string" },
            "lat": { "type": "number", "minimum": -90, "maximum": 90 },
            "lon": { "type": "number", "minimum": -180, "maximum": 180 },
            "clear": { "type": "boolean" },
            "out_path": { "type": "string" },
            "max_errors": { "type": "integer", "minimum": 0 },
            "fields": { "type": "object", "additionalProperties": { "type": "string" } },
            "submit": { "type": "boolean" },
            "payload": { "type": "object", "additionalProperties": {} }
        },
        "required": ["op"],
        "additionalProperties": false
    });

    canonicalize_json(&json!([
        {
            "name": "iosmux_devices",
            "description": "List configured Apple targets (`devices`), run live health checks (`doctor`), rank devices for an app (`route`), or probe ecosystem tools (`ecosystem`). Use when discovering unknown `device_id` values, checking readiness, or routing an app (skip if `device_id` is already known). Do not use to boot/park host VMs (use `iosmux_host_lifecycle`) or acquire leases (use `iosmux_session`/`iosmux_lease`). Returns JSON `devices`, `reports`, routing decision, or ecosystem inventory. Caveat: `route` requires `target`; `doctor` runs live SSH/socket probes.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["devices", "list", "doctor", "route", "ecosystem"],
                        "default": "devices",
                        "description": "Operation: devices/list, doctor, route, or ecosystem."
                    },
                    "target": {
                        "type": "string",
                        "minLength": 1,
                        "description": "App path or bundle ID (required for route)."
                    },
                    "form_factors": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Form factors for route, e.g. [\"iphone\"]."
                    },
                    "driver_override": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Restrict drivers, e.g. [\"sim\", \"x86sim\"]."
                    },
                    "require_native_ax": {
                        "type": "boolean",
                        "description": "Require native AX tree support."
                    },
                    "live_health": {
                        "type": "boolean",
                        "description": "Probe live health before ranking."
                    }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_dev",
            "description": "Build, route, lease, install, launch, settle, and capture an initial AX tree plus screenshot for an Apple app target in one turn. Use this to start or iterate on a SwiftPM, Xcode project, `.app`, `.ipa`, or bundle ID workflow. Do not use it for single UI interactions on an already-running app (use `iosmux_tap`, `iosmux_observe`, or `iosmux_batch`). Returns JSON build/route/lease/AX summary plus an optional inline JPEG screenshot. Side effect: updates session default `device_id` and `bundle_id` in `mode=\"run\"`; use `mode=\"plan\"` for dry-run classification.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "minLength": 1,
                        "description": "SwiftPM/xtool directory, .xcodeproj/.xcworkspace path, .app, .ipa, or bundle ID."
                    },
                    "device_id": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Explicit device ID from iosmux_devices; omit to auto-route via TaskRouter."
                    },
                    "form_factors": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "description": "Optional form factors when auto-routing, e.g. [\"iphone\"], [\"watch\"], [\"vision\"]."
                    },
                    "mode": {
                        "type": "string",
                        "enum": ["run", "preview", "plan"],
                        "default": "run",
                        "description": "Execution mode: `run` full deploy+observe, `preview` SwiftUI preview build, `plan` dry-run."
                    },
                    "build_host": {
                        "type": "string",
                        "minLength": 1,
                        "description": "macOS build host ID from [hosts.*] for Xcode projects."
                    },
                    "scheme": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Xcode scheme name; auto-discovered when omitted."
                    },
                    "configuration": {
                        "type": "string",
                        "minLength": 1,
                        "default": "Debug",
                        "description": "Build configuration, e.g. Debug or Release."
                    },
                    "sdk": {
                        "type": "string",
                        "minLength": 1,
                        "default": "iphonesimulator",
                        "description": "Target Xcode SDK name, e.g. iphonesimulator."
                    },
                    "destination": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Explicit xcodebuild -destination string."
                    },
                    "preview": {
                        "anyOf": [
                            { "type": "boolean" },
                            {
                                "type": "string",
                                "enum": ["serve-sim", "tapflow", "peek", "webkit", "x86sim-hub"]
                            }
                        ],
                        "description": "Set true or a backend name to also launch a managed live preview service."
                    },
                    "start_preview": {
                        "type": "boolean",
                        "description": "In mode=preview, also spawn a managed `peek dev` background service."
                    },
                    "include_image": {
                        "type": "boolean",
                        "default": true,
                        "description": "Attach an inline downscaled JPEG screenshot after launch."
                    },
                    "max_dim": {
                        "type": "integer",
                        "minimum": 64,
                        "maximum": 2160,
                        "default": 720,
                        "description": "Max pixel width/height for the inline screenshot."
                    },
                    "timeout_secs": {
                        "type": "integer",
                        "minimum": 5,
                        "maximum": 3600,
                        "default": 300,
                        "description": "Build and deploy timeout in seconds."
                    }
                },
                "required": ["target"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_service",
            "description": "Manage background preview/streaming services (`serve-sim`, `tapflow`, `peek`, `webkit`, `x86sim-hub`) with auto SSH `-L` tunnels. Use for persistent live previews. Do not use for one-shot preview planning (use `iosmux_preview`) or UI inspection (use `iosmux_observe`). Returns JSON service records, probe output, or log tail text. Caveat: `start` spawns background processes and requires `backend`; `stop`/`logs`/`probe` require `id`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["start", "list", "stop", "logs", "probe"], "default": "list" },
                    "id": { "type": "string", "minLength": 1, "description": "Service ID (or `all` for stop)." },
                    "backend": { "type": "string", "enum": ["serve-sim", "tapflow", "peek", "webkit", "x86sim-hub"] },
                    "device_id": { "type": "string", "minLength": 1, "description": "Device ID to infer ssh_host/udid." },
                    "ssh_host": { "type": "string", "minLength": 1, "description": "Remote SSH host (opens -L tunnel unless no_tunnel)." },
                    "port": { "type": "integer", "minimum": 1, "maximum": 65535 },
                    "remote_port": { "type": "integer", "minimum": 1, "maximum": 65535 },
                    "udid": { "type": "string", "minLength": 1 },
                    "dir": { "type": "string", "minLength": 1, "description": "Project dir for peek." },
                    "no_tunnel": { "type": "boolean", "default": false },
                    "prune_dead": { "type": "boolean", "default": false },
                    "path": { "type": "string", "description": "HTTP probe path, e.g. / or /json." },
                    "log_path": { "type": "string", "minLength": 1 },
                    "tail": { "type": "integer", "minimum": 1, "maximum": 2000, "default": 80 },
                    "args": { "type": "array", "items": { "type": "string" } }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_doctor",
            "description": "Run live concurrent health probes across every configured iOS driver (`sim`, `x86sim`, `vphone`, `usb`). Use this when diagnosing offline simulators, broken SSH/QMP sockets, or verifying fleet readiness with zero arguments. Do not use it to list static device inventory or route an app (use `iosmux_devices` or `iosmux_route`), or to inspect VM host power state (use `iosmux_host_status`). Returns JSON `{reports: [...]}` with per-device status, summary, and timestamp. Caveat: executes live network/socket checks and may take several seconds if a host is unreachable.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_host_status",
            "description": "Probe live VM/container state and SSH readiness for one or all configured `[hosts.*]` providers (Proxmox, macbox KVM/QMP, Tart, QEMU, Static, Custom). Use this to verify whether a macOS build/simulator host is running before building or running tests. Do not use it to start, park, snapshot, or stop a host (use `iosmux_host_lifecycle`) or to check iOS simulator drivers (use `iosmux_doctor`). Returns JSON `{hosts: [...]}` with per-host power state and SSH reachability. Caveat: executes live hypervisor/SSH probes.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Configured host ID from [hosts.*]; omit to probe all configured hosts."
                    }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_host_lifecycle",
            "description": "Start, park, stop, snapshot, rollback, or clone a configured macOS/Linux host VM via its `HostProvider`. Use this when powering on a macbox/Tart/Proxmox host or managing VM snapshots. Do not use it for read-only host status checks (use `iosmux_host_status`) or x86sim device snapshots (use `iosmux_saved`). Returns JSON describing the completed host lifecycle operation. Caveat: destructive and stateful (`stop`, `rollback`, `clone` affect running VMs); `snapshot`/`rollback` require `name`, and `clone` requires `new_id`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Configured host ID from [hosts.*]."
                    },
                    "action": {
                        "type": "string",
                        "enum": ["up", "park", "stop", "snapshot", "rollback", "clone"],
                        "description": "Lifecycle operation to execute on the host."
                    },
                    "name": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Snapshot name; required for action=snapshot or rollback."
                    },
                    "new_id": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Target VM ID or name; required for action=clone."
                    },
                    "wait_ssh": {
                        "type": "boolean",
                        "default": true,
                        "description": "Wait for SSH readiness after action=up."
                    },
                    "force": {
                        "type": "boolean",
                        "default": false,
                        "description": "Force-kill instead of graceful shutdown on action=stop."
                    }
                },
                "required": ["host", "action"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_lease",
            "description": "Manage the cross-driver TTL device lease pool (`list`, `acquire`, `renew`, `release`, `prune`) to prevent concurrent agent or CI collisions. Use this when explicitly coordinating exclusive access to physical USB or simulator devices across multiple workers. Do not use it to set default `device_id`/`bundle_id` for the current session (use `iosmux_session`). Returns JSON lease records with lease ID, owner, and expiry TTL. Caveat: leases expire automatically after `ttl_secs` (default 900s); `renew` and `release` require `target` or `device_id`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["list", "acquire", "renew", "release", "prune"],
                        "default": "list",
                        "description": "Lease pool operation."
                    },
                    "device_id": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Explicit device ID to acquire, renew, or release."
                    },
                    "target": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Device ID or lease ID for renew/release."
                    },
                    "driver": {
                        "type": "string",
                        "enum": ["sim", "x86sim", "vphone", "usb"],
                        "description": "Driver filter when auto-acquiring without device_id."
                    },
                    "kind": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Device kind filter when auto-acquiring."
                    },
                    "owner": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Lease owner identifier."
                    },
                    "ttl_secs": {
                        "type": "integer",
                        "minimum": 10,
                        "maximum": 86400,
                        "default": 900,
                        "description": "Lease time-to-live in seconds."
                    },
                    "note": {
                        "type": "string",
                        "description": "Human-readable note stored on the lease."
                    },
                    "force": {
                        "type": "boolean",
                        "default": false,
                        "description": "Force release even if owned by another caller."
                    }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_artifact",
            "description": "Inspect Mach-O slices and lane compatibility for an `.app`/`.ipa`, pack `.app` to `.ipa`, unpack `.ipa` to `.app`, or run the signing/shipping pipeline. Use this to verify binary architectures (`arm64`/`x86_64`), repackage bundles, or dry-run/execute USB or TestFlight delivery. Do not use it to build from source or launch an app on a simulator (use `iosmux_dev` or `iosmux_exec`). Returns JSON inspection report, output bundle path, or ship plan/result. Caveat: `action=\"ship\"` defaults to dry-run (`execute=false`); setting `execute=true` signs and uploads/installs externally.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["inspect", "pack", "unpack", "ship"],
                        "default": "inspect",
                        "description": "Artifact operation."
                    },
                    "path": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Input .app or .ipa filesystem path."
                    },
                    "out_path": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Output path; required for pack and unpack, optional for ship."
                    },
                    "destination": {
                        "type": "string",
                        "enum": ["local", "usb", "testflight"],
                        "default": "local",
                        "description": "Delivery destination for action=ship."
                    },
                    "p12_path": { "type": "string", "minLength": 1, "description": "Path to PKCS#12 signing certificate." },
                    "p12_password_env": { "type": "string", "minLength": 1, "description": "Environment variable name holding the .p12 password (never pass raw secrets)." },
                    "profile_path": { "type": "string", "minLength": 1, "description": "Path to .mobileprovision file." },
                    "bundle_id": { "type": "string", "minLength": 1, "description": "Optional bundle ID override during resign." },
                    "codesign_identity": { "type": "string", "minLength": 1, "description": "macOS codesign identity name." },
                    "udid": { "type": "string", "minLength": 1, "description": "Physical device UDID for destination=usb." },
                    "ssh_host": { "type": "string", "minLength": 1, "description": "Remote macOS host for TestFlight upload." },
                    "api_key": { "type": "string", "minLength": 1, "description": "App Store Connect API key ID." },
                    "api_issuer": { "type": "string", "minLength": 1, "description": "App Store Connect API issuer UUID." },
                    "execute": { "type": "boolean", "default": false, "description": "Execute ship pipeline instead of dry-run planning." }
                },
                "required": ["path"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_farm",
            "description": "Bridge self-hosted physical iOS USB farm utilities (`usbip`, `uhubctl`, `pymobiledevice3`, Apple `devicectl`, WDA HTTP status, `go-ios`, `maestro-runner`). Use this for low-level physical USB hub inspection, DDI mounting, or legacy farm inventory. Do not use it for normal simulator/device UI automation (use `iosmux_observe`, `iosmux_tap`, `iosmux_exec`) or fleet discovery (use `iosmux_devices`). Returns JSON command output from the selected farm utility. Caveat: invokes external host/SSH binaries; `action=\"maestro_runner\"` requires `flow_path`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": [
                            "usbip_list", "usbip_ports", "pmd3_list", "pmd3_mount_ddi",
                            "uhubctl_list", "devicectl_list", "wda_status",
                            "go_ios_list", "maestro_runner"
                        ],
                        "description": "Farm utility operation."
                    },
                    "udid": { "type": "string", "minLength": 1, "description": "Physical device UDID filter." },
                    "host": { "type": "string", "minLength": 1, "description": "Configured host ID for devicectl_list." },
                    "ssh_host": { "type": "string", "minLength": 1, "description": "SSH target for uhubctl_list." },
                    "endpoint": { "type": "string", "minLength": 1, "description": "WDA HTTP endpoint URL for wda_status (default http://127.0.0.1:8100)." },
                    "flow_path": { "type": "string", "minLength": 1, "description": "Maestro flow file path; required for maestro_runner." },
                    "platform": { "type": "string", "minLength": 1, "description": "Target platform for maestro_runner." }
                },
                "required": ["action"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_proxy",
            "description": "Start, stop, or inspect per-lane `mitmdump` HTTP proxy sidecars for deterministic API mocking, latency injection, and traffic recording. Use this when intercepting network traffic via an external proxy lane rather than in-process URLSession hooks. Do not use it for zero-proxy simulator URLSession capture/mocking (use `iosmux_network`). Returns JSON list of active proxy sidecars or started/stopped lane status. Caveat: `start` and `stop` require `lane`; spawns a background `mitmdump` process.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["status", "start", "stop"],
                        "default": "status",
                        "description": "Proxy sidecar lifecycle action."
                    },
                    "lane": { "type": "string", "minLength": 1, "description": "Lane identifier; required for start and stop." },
                    "port": { "type": "integer", "minimum": 1, "maximum": 65535, "default": 8899, "description": "Proxy listen port." },
                    "listen_host": { "type": "string", "minLength": 1, "description": "Bind address for mitmdump." },
                    "rules": {
                        "type": "array",
                        "description": "Deterministic HTTP mock rules.",
                        "items": {
                            "type": "object",
                            "properties": {
                                "url_pattern": { "type": "string", "minLength": 1, "description": "URL substring or regex pattern to match." },
                                "method": { "type": "string", "minLength": 1, "description": "Optional HTTP verb filter, e.g. GET or POST." },
                                "status": { "type": "integer", "minimum": 100, "maximum": 599, "default": 200, "description": "HTTP status code to return." },
                                "headers": {
                                    "type": "object",
                                    "additionalProperties": { "type": "string" },
                                    "description": "Response header map."
                                },
                                "body": { "type": "string", "description": "Response body string." },
                                "delay_ms": { "type": "integer", "minimum": 0, "maximum": 60000, "description": "Artificial latency in milliseconds." }
                            },
                            "required": ["url_pattern"],
                            "additionalProperties": false
                        }
                    },
                    "record_flows_path": { "type": "string", "minLength": 1, "description": "Optional path to write recorded mitmproxy flows." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_maestro",
            "description": "Convert Maestro YAML flows to iosmux Flow TOML (`import`) or export an iosmux Flow file to Maestro YAML (`export`). Use this when migrating test suites between Maestro and iosmux. Do not use it to execute a flow on a device (use `iosmux_flow` or `iosmux_farm` with `maestro_runner`). Returns JSON containing the converted `flow` + `toml` or `yaml` text. Caveat: `import` requires `yaml` string; `export` requires `flow_path` on disk.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["import", "export"],
                        "description": "Conversion direction."
                    },
                    "name": { "type": "string", "minLength": 1, "description": "Flow name for action=import (default maestro-flow)." },
                    "yaml": { "type": "string", "minLength": 1, "description": "Raw Maestro YAML content; required for action=import." },
                    "flow_path": { "type": "string", "minLength": 1, "description": "Path to iosmux flow file; required for action=export." }
                },
                "required": ["action"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_simbox",
            "description": "Invoke the `simbox` execution and deterministic world verification bridge (`status`, `doctor`, `setup`, `start`, `stop`, `snap`, `fork`, `verify`, `diff`, `raw`). Use this when managing reproducible simbox worlds or verifying deterministic simulator runs. Do not use it for native x86sim reflink snapshots (use `iosmux_saved`) or standard UI actions (use `iosmux_observe`/`iosmux_tap`). Returns JSON output from the `simbox` binary. Caveat: requires `simbox` installed on host; `start`/`stop` require `device`, `snap` requires `dir`+`out`, `fork` requires `world`+`out`, `verify` requires `spec`+`world`, `diff` requires `world_a`+`world_b`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["status", "doctor", "setup", "start", "stop", "snap", "fork", "verify", "diff", "raw"],
                        "default": "status",
                        "description": "Simbox subcommand."
                    },
                    "bin": { "type": "string", "minLength": 1, "description": "Optional path override to simbox executable." },
                    "profile": { "type": "string", "minLength": 1, "description": "Doctor profile name when action=doctor." },
                    "device": { "type": "string", "minLength": 1, "description": "Target device preset/name (e.g. iphone, watch, vision, tv, duo)." },
                    "dry_run": { "type": "boolean", "default": true, "description": "Dry-run flag for action=setup." },
                    "dev": { "type": "boolean", "default": false, "description": "Install dev dependencies during action=setup." },
                    "ignore_load_limit": { "type": "boolean", "default": false, "description": "Bypass host load guard." },
                    "timeout_secs": { "type": "integer", "minimum": 10, "maximum": 3600, "default": 360, "description": "Timeout in seconds for action=start." },
                    "dir": { "type": "string", "minLength": 1, "description": "Source directory for action=snap." },
                    "out": { "type": "string", "minLength": 1, "description": "Output world path for snap/fork." },
                    "world": { "type": "string", "minLength": 1, "description": "World path for fork/verify." },
                    "spec": { "type": "string", "minLength": 1, "description": "Verification spec path for action=verify." },
                    "world_a": { "type": "string", "minLength": 1, "description": "First world path for action=diff." },
                    "world_b": { "type": "string", "minLength": 1, "description": "Second world path for action=diff." },
                    "args": { "type": "array", "items": { "type": "string" }, "description": "Raw CLI arguments for action=raw." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_ecosystem",
            "description": "Probe all 27+ Apple/iOS/watchOS/visionOS/tvOS open-source ecosystem tools (`xtool`, `peek`, `simbox`, `serve-sim`, `tapflow`, `go-ios`, `maestro-runner`, `lume`, `agent-sim`) across configured hosts. Use this to check which third-party CLIs are installed and their license isolation status with zero arguments. Do not use it to check live simulator device health (use `iosmux_doctor`) or list devices (use `iosmux_devices`). Returns JSON inventory of detected binaries and versions per host. Caveat: probes local and remote SSH hosts, which may add latency.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_xtool",
            "description": "Run the Linux-native SwiftPM iOS builder and deployer (`xtool`) without requiring macOS. Use this to invoke `xtool` directly for version checks, SwiftPM builds, or custom subcommands. Do not use it for full build+install+launch+observe dev loops (use `iosmux_dev`) or Xcode `.xcodeproj` builds on macOS (use `iosmux_dev` or `iosmux_build`). Returns JSON process exit status, stdout, and stderr. Caveat: executes external `xtool` subprocess with a 300s timeout.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "minLength": 1, "default": "status", "description": "Subcommand: `status` (--version), `raw` (pass args verbatim), or an xtool subcommand like `dev` or `build`." },
                    "cwd": { "type": "string", "minLength": 1, "description": "Working directory for xtool." },
                    "args": { "type": "array", "items": { "type": "string" }, "description": "Additional CLI arguments." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_preview",
            "description": "Plan, synchronously run, or background-spawn a live SwiftUI/simulator preview or WebKit CDP bridge (`x86sim-hub`, `peek`, `serve-sim`, `tapflow`, `webkit`). Use this for dry-run command planning (`run=false`, `background=false`) or ad-hoc single commands. Do not use it when you want managed lifecycle tracking, logs, and auto SSH `-L` tunnels (use `iosmux_service`). Returns JSON command plan, execution result, or spawned process info. Caveat: defaults to safe plan-only mode; set `run=true` or `background=true` to execute.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "backend": {
                        "type": "string",
                        "enum": ["x86sim-hub", "peek", "serve-sim", "tapflow", "webkit"],
                        "default": "x86sim-hub",
                        "description": "Preview or CDP bridge backend."
                    },
                    "port": { "type": "integer", "minimum": 1, "maximum": 65535, "default": 7380, "description": "Local/remote HTTP port." },
                    "udid": { "type": "string", "minLength": 1, "description": "Simulator or device UDID." },
                    "dir": { "type": "string", "minLength": 1, "description": "Project directory for backend=peek." },
                    "peek_action": { "type": "string", "minLength": 1, "default": "dev", "description": "Peek subcommand." },
                    "args": { "type": "array", "items": { "type": "string" }, "description": "Extra CLI arguments." },
                    "run": { "type": "boolean", "default": false, "description": "Execute synchronously instead of returning a plan." },
                    "background": { "type": "boolean", "default": false, "description": "Spawn in background." },
                    "probe": { "type": "boolean", "default": false, "description": "Probe /json after spawning local webkit proxy." },
                    "ssh_host": { "type": "string", "minLength": 1, "description": "Remote SSH host target." },
                    "log_path": { "type": "string", "minLength": 1, "description": "Log file path for background mode." },
                    "timeout_secs": { "type": "integer", "minimum": 5, "maximum": 3600, "default": 180, "description": "Timeout in seconds for run=true." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_argent",
            "description": "Invoke the `@swmansion/argent` CLI (`doctor`, `tools`, `run`, `e2e`, `server`) out-of-process. Use this when integrating with an existing Argent test project or checking Argent tooling health. Do not use it for native iosmux UI interactions or declarative flows (use `iosmux_flow` or `iosmux_batch`). Returns JSON exit code, stdout, and stderr. Caveat: defaults to `[\"doctor\"]` when `args` is omitted; times out after 120s.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "args": { "type": "array", "items": { "type": "string" }, "description": "CLI arguments passed to argent (defaults to [\"doctor\"])." },
                    "cwd": { "type": "string", "minLength": 1, "description": "Working directory for argent." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_runtime",
            "description": "List available Apple simulator runtimes (`ios`, `watchos`, `xros`, `tvos`), fetch a runtime build, or pair an Apple Watch with an iPhone via `x86sim`. Use this to inspect or provision multi-OS simulator runtimes on Linux x86sim. Do not use it to manage warm simulator pools (use `iosmux_pool`) or saved device snapshots (use `iosmux_saved`). Returns JSON runtime inventory, download result, or pairing metadata. Caveat: `fetch` requires `build`; `pair` requires both `watch` and `phone`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["list", "fetch", "pair"], "default": "list", "description": "Runtime operation." },
                    "platform": { "type": "string", "enum": ["all", "ios", "watchos", "xros", "tvos"], "default": "all", "description": "Platform filter for action=list." },
                    "build": { "type": "string", "minLength": 1, "description": "Runtime build identifier; required for action=fetch." },
                    "watch": { "type": "string", "minLength": 1, "description": "Watch simulator ID; required for action=pair." },
                    "phone": { "type": "string", "minLength": 1, "description": "iPhone simulator ID; required for action=pair." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_route",
            "description": "Rank and select the best configured iOS driver(s) for an `.ipa`, `.app`, Git/Xcode source path, or bundle ID. Use this when deciding which device lane can run a specific artifact before installing or testing. Do not use it to build/launch the app (use `iosmux_dev`) or list all devices without ranking (use `iosmux_devices`). Returns JSON routing decision with selected `device_id`s, scores, and rejection reasons. Caveat: read-only; set `live_health=true` to incorporate live driver health probes (slower).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "string", "minLength": 1, "description": "App target: .ipa path, .app path, project dir, git URL, or bundle ID." },
                    "form_factors": { "type": "array", "items": { "type": "string", "minLength": 1 }, "description": "Desired form factors, e.g. [\"iphone\"], [\"ipad\"]." },
                    "driver_override": { "type": "array", "items": { "type": "string", "minLength": 1 }, "description": "Restrict candidates to specific driver types." },
                    "require_native_ax": { "type": "boolean", "description": "Require native accessibility tree capability." },
                    "live_health": { "type": "boolean", "default": false, "description": "Probe live driver health before ranking." }
                },
                "required": ["target"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_observe",
            "description": "Capture a token-efficient compact/diff accessibility tree (with `@eN` refs, rev hash, occlusion flags, and redacted secrets) plus an optional inline JPEG screenshot. Use when you need to inspect unknown UI state or obtain `@eN` refs (skip when tapping directly by known visible text label). Do not use it to wait for an element to appear (use `iosmux_wait_for`) or verify assertions with pass/fail status (use `iosmux_assert`). Returns fenced `<untrusted source=\"ax\">` text (or JSON when `format=\"json\"`) plus an optional inline JPEG image block. Caveat: short-circuits to \"The screen did not change.\" when rev matches unless `force_full=true` or `format=\"json\"`; `device_id` may be omitted if set via `iosmux_session`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1, "description": "Target device ID from iosmux_devices; optional if session default is set." },
                    "format": { "type": "string", "enum": ["compact", "diff", "json"], "default": "compact", "description": "AX output format." },
                    "diff": { "type": "boolean", "default": false, "description": "Shorthand alias for format=diff." },
                    "force_full": { "type": "boolean", "default": false, "description": "Bypass unchanged-screen short-circuit and force a fresh snapshot/image." },
                    "interactive_only": { "type": "boolean", "default": false, "description": "Include only interactive elements in compact AX output." },
                    "max_nodes": { "type": "integer", "minimum": 1, "maximum": 2000, "description": "Maximum AX nodes to emit." },
                    "include_image": { "type": "boolean", "default": false, "description": "Attach inline downscaled JPEG screenshot." },
                    "annotate": { "type": "boolean", "default": false, "description": "Overlay Set-of-Mark (@eN) boxes on the inline JPEG." },
                    "max_dim": { "type": "integer", "minimum": 64, "maximum": 2160, "default": 720, "description": "Max pixel width/height for inline JPEG." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_tap",
            "description": "Tap a UI element by `@eN` `ref_id`, visible `text` label, or `(x, y)` point coordinates, with optional post-tap settle and AX diff. Use directly for single taps whenever you know the target's `@eN` `ref_id`, visible `text` label, or `(x, y)` coordinates (no prior `iosmux_observe` needed for known text). Do not use it for long presses, drags, pinches, or slider/switch value changes (use `iosmux_gesture`), or multi-step sequences (use `iosmux_batch`). Returns JSON `{ok, device_id, target}` or an AX diff string when `return_diff=true`. Caveat: mutates UI and auto-acquires a device lease; requires `ref_id`, `text`, or both `x` and `y`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1, "description": "Target device ID; optional if session default is set." },
                    "ref_id": { "type": "string", "minLength": 1, "description": "Element ref from iosmux_observe, e.g. @e6." },
                    "text": { "type": "string", "minLength": 1, "description": "Visible label text or role:label query to tap." },
                    "x": { "type": "number", "minimum": 0, "description": "Horizontal tap coordinate in points." },
                    "y": { "type": "number", "minimum": 0, "description": "Vertical tap coordinate in points." },
                    "settle": { "type": "boolean", "default": false, "description": "Wait for UI animations to settle after tapping." },
                    "return_diff": { "type": "boolean", "default": false, "description": "Return a compact AX diff instead of JSON acknowledgement." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_type",
            "description": "Type text into the currently focused iOS input field, with optional secret redaction (`secret=true`). Use this after focusing a text field via `iosmux_tap`. Do not use it to fill multiple named form fields at once (use `iosmux_gesture` with `action=\"fill_form\"`) or send navigation keys like Enter/Delete (use `iosmux_key`). Returns JSON `{ok, device_id, chars, secret}` without echoing secret values. Caveat: requires a focused input field; always set `secret=true` for passwords or tokens so recordings and trajectories redact the text.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1, "description": "Target device ID; optional if session default is set." },
                    "text": { "type": "string", "description": "Text string to type into the focused field." },
                    "secret": { "type": "boolean", "default": false, "description": "Redact text from logs, recordings, and telemetry." }
                },
                "required": ["text"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_key",
            "description": "Send a single navigation or keyboard key (`home`, `back`, `enter`, `escape`, `delete`, `tab`, or named key) to the target device. Use this to submit fields, dismiss keyboards, delete characters, or return to the Home screen. Do not use it to type text strings (use `iosmux_type`) or trigger physical hardware actions like shake/volume/lock (use `iosmux_gesture` with `action=\"hardware\"`). Returns JSON `{ok, device_id, key}`. Caveat: mutates device state and auto-acquires a lease; `device_id` may be omitted if set in `iosmux_session`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1, "description": "Target device ID; optional if session default is set." },
                    "key": { "type": "string", "minLength": 1, "description": "Key name, e.g. home, back, enter, escape, delete, tab." }
                },
                "required": ["key"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_scroll",
            "description": "Scroll the current viewport `up`, `down`, `left`, or `right` by a viewport fraction (`ratio` in 0.05..1.0). Use this to bring off-screen list items or controls into view before calling `iosmux_observe`. Do not use it for element-to-element drag-and-drop or pinch zoom (use `iosmux_gesture`). Returns JSON `{ok, device_id, direction, ratio}`. Caveat: mutates viewport state and auto-acquires a device lease; default `ratio` is 0.55.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1, "description": "Target device ID; optional if session default is set." },
                    "direction": { "type": "string", "enum": ["up", "down", "left", "right"], "description": "Scroll direction." },
                    "ratio": { "type": "number", "minimum": 0.05, "maximum": 1.0, "default": 0.55, "description": "Scroll distance as a fraction of viewport size." }
                },
                "required": ["direction"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_open_url",
            "description": "Open an HTTP/HTTPS URL or custom app deep link on the target iOS device. Use this to navigate directly to Universal Links, custom URL schemes, or Safari pages. Do not use it to launch an app by bundle ID (use `iosmux_exec` with `action=\"open\"` or `iosmux_system` with `action=\"launch_app\"`). Returns JSON `{ok, device_id, url}`. Caveat: mutates foreground app state and auto-acquires a device lease.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1, "description": "Target device ID; optional if session default is set." },
                    "url": { "type": "string", "minLength": 1, "description": "URL or deep link URI, e.g. myapp://settings or https://example.com." }
                },
                "required": ["url"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_wait_still",
            "description": "Block until on-screen UI animations settle (via frame diffing or driver settle detection). Use this after transitions or app launches before taking screenshots or visual diffs. Do not use it to wait for specific text or a screen identity to appear/disappear (use `iosmux_wait_for`). Returns JSON `{moved, settled, elapsed_ms, detail}`. Caveat: read-only, but continuous animations (spinners/video) may run until `timeout_secs` (default 10s).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1, "description": "Target device ID; optional if session default is set." },
                    "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 120, "default": 10, "description": "Maximum wait duration in seconds." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_wait_for",
            "description": "Poll the accessibility tree until a text substring or `screen_id` appears (or disappears when `gone=true`). Use this after taps, logins, or network loads to avoid wasting extra `iosmux_observe` turns. Do not use it for instant pass/fail verification without polling (use `iosmux_assert`) or animation settle without a target string (use `iosmux_wait_still`). Returns JSON `{matched, gone, device_id, elapsed_ms, rev, screen_identity, matched_node}`. Caveat: requires at least one of `text` or `screen_id`; returns `isError=true` on timeout.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1, "description": "Target device ID; optional if session default is set." },
                    "text": { "type": "string", "minLength": 1, "description": "Case-insensitive substring to match in any AX node label or value." },
                    "screen_id": { "type": "string", "minLength": 1, "description": "Case-insensitive substring to match in screen_identity." },
                    "gone": { "type": "boolean", "default": false, "description": "Wait for the condition to disappear instead of appear." },
                    "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 120, "default": 15, "description": "Maximum wait time in seconds." },
                    "poll_ms": { "type": "integer", "minimum": 50, "maximum": 5000, "default": 300, "description": "Polling interval in milliseconds." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_assert",
            "description": "Run immediate deterministic UI assertions (`contains`, `not_contains`, `not_occluded`, `screen_id`) against the live AX tree. Use this to verify expected UI state in a single read-only call. Do not use it to poll until a condition becomes true (use `iosmux_wait_for`) or check visual pixels against a baseline image (use `iosmux_visual_diff`). Returns JSON `{passed, device_id, rev, screen_identity, node_count, failures}`. Caveat: returns `isError=true` when any assertion fails unless `strict=false`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1, "description": "Target device ID; optional if session default is set." },
                    "contains": { "type": "array", "items": { "type": "string", "minLength": 1 }, "description": "Substrings that must appear in visible AX labels or values." },
                    "not_contains": { "type": "array", "items": { "type": "string", "minLength": 1 }, "description": "Substrings that must NOT appear in visible AX labels or values." },
                    "not_occluded": { "type": "array", "items": { "type": "string", "minLength": 1 }, "description": "Target labels that must exist and not be occluded by overlays." },
                    "screen_id": { "type": "string", "minLength": 1, "description": "Expected substring in screen_identity." },
                    "strict": { "type": "boolean", "default": true, "description": "Return isError=true if any assertion fails." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_batch",
            "description": "Execute an ordered sequence of UI operations (`open`, `tap`, `type`, `key`, `scroll`, `wait_for`, `assert`, etc.) in a single MCP turn, optionally ending with a compact AX snapshot and inline screenshot. Use this when executing 2+ known UI steps to cut round-trip latency. Do not use it for reusable TOML/JUnit test flows with retries or delta-debug shrinking (use `iosmux_flow`). Returns JSON per-step logs plus optional `final_observe` and inline JPEG block. Caveat: stops on the first failing step unless `continue_on_error=true`; mutates device state.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1, "description": "Target device ID; optional if session default is set." },
                    "steps": {
                        "type": "array",
                        "minItems": 1,
                        "items": batch_step_schema,
                        "description": "Ordered list of UI steps to execute sequentially."
                    },
                    "continue_on_error": { "type": "boolean", "default": false, "description": "Continue remaining steps after a step fails." },
                    "final_observe": { "type": "boolean", "default": true, "description": "Append final compact AX snapshot after steps finish." },
                    "include_image": { "type": "boolean", "default": false, "description": "Attach final inline JPEG screenshot." },
                    "annotate": { "type": "boolean", "default": false, "description": "Overlay Set-of-Mark (@eN) boxes on the final inline JPEG." },
                    "max_dim": { "type": "integer", "minimum": 64, "maximum": 2160, "default": 720, "description": "Max pixel dimension for the final inline JPEG." }
                },
                "required": ["steps"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_pool",
            "description": "Manage warm `x86sim` device pools (`status`, `up`, `take`, `release`, `down`, `ksm`) for fast parallel simulator checkout. Use this when scaling warm x86sim instances or checking pool capacity. Do not use it for cross-driver TTL device leases (use `iosmux_lease`) or saved filesystem snapshots (use `iosmux_saved`). Returns stdout JSON or text from `x86sim pool`. Caveat: `release` requires `phone`; `down` with `delete=true` destroys pooled instances; 120s timeout.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["status", "up", "take", "release", "down", "ksm"], "description": "Pool management action." },
                    "pool": { "type": "string", "minLength": 1, "default": "default", "description": "Pool name." },
                    "count": { "type": "integer", "minimum": 1, "maximum": 64, "default": 2, "description": "Instance count for action=up." },
                    "preset": { "type": "string", "minLength": 1, "default": "fast", "description": "Boot preset for action=up." },
                    "freeze": { "type": "string", "minLength": 1, "default": "auto", "description": "Freeze mode for action=up." },
                    "ttl": { "type": "integer", "minimum": 10, "maximum": 86400, "default": 900, "description": "Checkout TTL in seconds for action=take." },
                    "reset": { "type": "string", "minLength": 1, "default": "auto", "description": "Reset mode for take/release." },
                    "needs": { "type": "array", "items": { "type": "string", "minLength": 1 }, "description": "Capability requirements for action=take." },
                    "phone": { "type": "string", "minLength": 1, "description": "Pool instance ID; required for action=release." },
                    "delete": { "type": "boolean", "default": false, "description": "Delete pool data on action=down." },
                    "mode": { "type": "string", "minLength": 1, "default": "status", "description": "KSM mode for action=ksm." }
                },
                "required": ["action"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_build",
            "description": "Execute a Phase-A exclusive lock-guarded shell build command on a configured host (injecting `IOSMUX_BUILD_JOBS` and optionally shutting down simulators first). Use this for custom `xcodebuild` or host shell builds under two-phase memory/CPU isolation. Do not use it for turnkey build+install+launch+observe workflows (use `iosmux_dev`) or Linux SwiftPM xtool builds (use `iosmux_xtool`). Returns JSON `{ok, host, build_jobs, output}`. Caveat: shuts down running simulators on the target host when `enforce_two_phase=true` unless `skip_sim_shutdown=true`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": { "type": "string", "minLength": 1, "description": "Configured host ID from [hosts.*]." },
                    "cmd": { "type": "string", "minLength": 1, "description": "Shell build command to execute on the host." },
                    "skip_sim_shutdown": { "type": "boolean", "default": false, "description": "Skip shutting down simulators even if enforce_two_phase is enabled." }
                },
                "required": ["host", "cmd"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_logs",
            "description": "Fetch recent console/syslog output from an iOS device, optionally filtered by `bundle_id`. Use this when triaging runtime errors, network failures, or unexpected UI behavior. Do not use it to retrieve crash reports (use `iosmux_system` with `action=\"crashes\"`) or HTTP request logs (use `iosmux_network` with `action=\"log\"`). Returns fenced `<untrusted source=\"syslog\">` log text. Caveat: read-only; defaults to 80 lines and treats log content as untrusted output.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1, "description": "Target device ID; optional if session default is set." },
                    "bundle_id": { "type": "string", "minLength": 1, "description": "Optional app bundle ID filter." },
                    "lines": { "type": "integer", "minimum": 1, "maximum": 5000, "default": 80, "description": "Number of recent log lines to return." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_recover",
            "description": "Recover a wedged SpringBoard, `backboardd`, or device bridge tunnel without performing a full VM/simulator reboot when supported. Use this when AX snapshots hang, taps stop responding, or the simulator UI freezes. Do not use it to power-cycle a host VM (use `iosmux_host_lifecycle`) or terminate a single app (use `iosmux_exec` with `action=\"terminate\"`). Returns JSON recovery status and details. Caveat: interrupts foreground UI state on the target device.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1, "description": "Target device ID; optional if session default is set." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_qa",
            "description": "Run the rayon-parallel visual QA gate on a capture manifest JSON to detect OS popups, blank screens, masked near-duplicates, cross-mode duplicates, and missing icons. Use this to audit or prune captured screenshot manifests. Do not use it to compare two individual screenshots (use `iosmux_visual_diff`) or run live AX accessibility checks (use `iosmux_audit`). Returns JSON QA report listing accepted/rejected entries and reasons. Caveat: dry-run by default (`fix=false`); setting `fix=true` mutates the manifest file (with `.pre-iosmux-qa.json` backup when `backup=true`).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "manifest_path": { "type": "string", "minLength": 1, "description": "Filesystem path to the capture manifest JSON." },
                    "fix": { "type": "boolean", "default": false, "description": "Atomically prune rejected screens from the manifest when true." },
                    "backup": { "type": "boolean", "default": true, "description": "Write a .pre-iosmux-qa.json backup before modifying when fix=true." }
                },
                "required": ["manifest_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_exec",
            "description": "Low-level driver escape hatch for prepare, install, open, terminate, screenshot, appearance, alerts, clipboard, `ax_action`, logs, recover, park, and stop. Use for actions without a dedicated tool. Do not use for standard observe/tap/type/scroll (use `iosmux_observe`, `iosmux_tap`, `iosmux_type`, `iosmux_scroll`). Returns JSON status or text + inline JPEG (`screenshot`). Caveat: mutating actions auto-lease; destructive alert taps need `confirm_risky=true`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1, "description": "Device ID (optional if session default set)." },
                    "action": {
                        "type": "string",
                        "enum": [
                            "prepare", "install", "open", "terminate", "ax",
                            "tap", "type", "key", "scroll", "open_url",
                            "wait_still", "logs", "recover", "screenshot",
                            "appearance", "clipboard_get", "clipboard_set",
                            "alert", "ax_action", "park", "stop"
                        ],
                        "description": "Driver action."
                    },
                    "target": { "type": "string", "minLength": 1, "description": "App path for install." },
                    "bundle_id": { "type": "string", "minLength": 1, "description": "Bundle ID for open/terminate/logs." },
                    "format": { "type": "string", "enum": ["compact", "diff", "json"], "description": "AX format." },
                    "ref_id": { "type": "string", "minLength": 1, "description": "Element ref (@eN)." },
                    "text": { "type": "string", "description": "Label or input text." },
                    "secret": { "type": "boolean", "default": false, "description": "Redact typed text." },
                    "key": { "type": "string", "minLength": 1, "description": "Key name." },
                    "url": { "type": "string", "minLength": 1, "description": "URL or deep link." },
                    "x": { "type": "number", "minimum": 0 },
                    "y": { "type": "number", "minimum": 0 },
                    "direction": { "type": "string", "enum": ["up", "down", "left", "right"] },
                    "ratio": { "type": "number", "minimum": 0.05, "maximum": 1.0 },
                    "out_path": { "type": "string", "minLength": 1, "description": "PNG path for screenshot." },
                    "include_image": { "type": "boolean", "default": true },
                    "annotate": { "type": "boolean", "default": false, "description": "Overlay @eN boxes." },
                    "max_dim": { "type": "integer", "minimum": 64, "maximum": 2160, "default": 720 },
                    "mode": { "type": "string", "enum": ["light", "dark"] },
                    "alert_action": { "type": "string", "enum": ["status", "dismiss", "accept", "tap"], "default": "status" },
                    "label": { "type": "string", "minLength": 1, "description": "Alert button label." },
                    "confirm_risky": { "type": "boolean", "default": false },
                    "ax_action": { "type": "string", "enum": ["activate", "increment", "decrement", "scroll_to_visible", "show_menu", "magic_tap"], "default": "activate" },
                    "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 120 },
                    "lines": { "type": "integer", "minimum": 1, "maximum": 5000 }
                },
                "required": ["action"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_gesture",
            "description": "Perform advanced touch gestures (`long_press`, `drag`, `pinch`), control value edits (`set_value`), multi-field `fill_form`, screen `rotate`, or `hardware` button triggers (shake, memory warning, lock, volume, Siri, Wallet). Use this whenever interaction goes beyond a simple tap, type, or scroll. Do not use it for ordinary taps (use `iosmux_tap`), typing into a focused field (use `iosmux_type`), or viewport scrolling (use `iosmux_scroll`). Returns JSON `{ok, device_id, action, ...}`. Caveat: required companion parameters vary by `action` (`from`/`to` for drag, `cx`/`cy`/`r1`/`r2` for pinch, `fields` for fill_form, `orientation` for rotate, `hardware_action` for hardware).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1, "description": "Target device ID; optional if session default is set." },
                    "action": {
                        "type": "string",
                        "enum": ["long_press", "drag", "pinch", "set_value", "fill_form", "rotate", "hardware"],
                        "description": "Gesture or hardware operation."
                    },
                    "ref_id": { "type": "string", "minLength": 1, "description": "Element ref for long_press or set_value." },
                    "text": { "type": "string", "minLength": 1, "description": "Visible text target for long_press or set_value." },
                    "x": { "type": "number", "minimum": 0, "description": "X coordinate for long_press or set_value." },
                    "y": { "type": "number", "minimum": 0, "description": "Y coordinate for long_press or set_value." },
                    "from": tap_target_obj,
                    "to": {
                        "type": "object",
                        "properties": {
                            "ref_id": { "type": "string", "minLength": 1, "description": "Drag destination element ref." },
                            "text": { "type": "string", "minLength": 1, "description": "Drag destination visible text." },
                            "x": { "type": "number", "minimum": 0, "description": "Drag destination X point." },
                            "y": { "type": "number", "minimum": 0, "description": "Drag destination Y point." }
                        },
                        "additionalProperties": false,
                        "description": "Drag end target."
                    },
                    "hold_ms": { "type": "integer", "minimum": 0, "maximum": 10000, "default": 500, "description": "Initial press hold before drag in ms." },
                    "duration_ms": { "type": "integer", "minimum": 50, "maximum": 30000, "description": "Gesture duration in ms." },
                    "cx": { "type": "number", "minimum": 0, "description": "Pinch center X coordinate." },
                    "cy": { "type": "number", "minimum": 0, "description": "Pinch center Y coordinate." },
                    "r1": { "type": "number", "minimum": 1, "description": "Pinch starting radius in points." },
                    "r2": { "type": "number", "minimum": 1, "description": "Pinch ending radius in points." },
                    "value": { "type": "string", "description": "Target value for slider/switch/stepper/picker when action=set_value." },
                    "fields": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Map of field label or @ref -> text value for action=fill_form."
                    },
                    "submit": { "type": "boolean", "default": false, "description": "Press Enter/submit after action=fill_form." },
                    "orientation": {
                        "type": "string",
                        "enum": ["portrait", "portrait_upside_down", "landscape_left", "landscape_right"],
                        "description": "Target device orientation for action=rotate."
                    },
                    "hardware_action": {
                        "type": "string",
                        "enum": ["shake", "memory_warning", "app_switcher", "lock", "side", "volume_up", "volume_down", "siri", "action_button", "wallet", "mute"],
                        "description": "Hardware event for action=hardware."
                    }
                },
                "required": ["action"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_env",
            "description": "Configure deterministic iOS environment settings in one call: appearance, Dynamic Type `content_size`, accessibility toggles, language/locale/timezone, status bar overrides, GPS `location`, TCC `privacy` permissions, and `keychain_reset`. Use this to establish reproducible QA test conditions. Do not use it to simulate network throttling or thermal states (use `iosmux_condition`) or edit app UserDefaults (use `iosmux_defaults`). Returns JSON `{ok, device_id, applied}` listing applied changes. Caveat: setting `keychain_reset=true` wipes stored simulator credentials; changes persist on the simulator until reset.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1, "description": "Target device ID; optional if session default is set." },
                    "appearance": { "type": "string", "enum": ["light", "dark"], "description": "System appearance mode." },
                    "content_size": {
                        "type": "string",
                        "enum": [
                            "extra-small", "small", "medium", "large", "extra-large",
                            "extra-extra-large", "extra-extra-extra-large",
                            "accessibility-medium", "accessibility-large", "accessibility-extra-large",
                            "accessibility-extra-extra-large", "accessibility-extra-extra-extra-large",
                            "increment", "decrement"
                        ],
                        "description": "Dynamic Type preferred content size category."
                    },
                    "increase_contrast": { "type": "boolean", "description": "Toggle Increase Contrast accessibility setting." },
                    "reduce_transparency": { "type": "boolean", "description": "Toggle Reduce Transparency setting." },
                    "reduce_motion": { "type": "boolean", "description": "Toggle Reduce Motion setting." },
                    "language": { "type": "string", "minLength": 1, "description": "Comma-separated BCP-47 language list, e.g. ko-KR,en." },
                    "locale": { "type": "string", "minLength": 1, "description": "Locale identifier, e.g. ko_KR, en_US, ar_SA." },
                    "timezone": { "type": "string", "minLength": 1, "description": "IANA time zone (e.g. Asia/Seoul) or `host`." },
                    "status_bar": {
                        "type": "object",
                        "description": "Deterministic status bar override or clear.",
                        "properties": {
                            "clear": { "type": "boolean", "description": "Clear status bar overrides when true." },
                            "time": { "type": "string", "description": "Displayed clock string, e.g. 9:41." },
                            "data_network": { "type": "string", "description": "Network indicator, e.g. wifi or 5g." },
                            "wifi_bars": { "type": "integer", "minimum": 0, "maximum": 3 },
                            "cellular_bars": { "type": "integer", "minimum": 0, "maximum": 4 },
                            "battery_state": { "type": "string", "enum": ["charging", "charged", "discharging"] },
                            "battery_level": { "type": "integer", "minimum": 0, "maximum": 100 },
                            "operator_name": { "type": "string" }
                        },
                        "additionalProperties": false
                    },
                    "location": {
                        "type": "object",
                        "description": "GPS simulation: {lat, lon}, {clear: true}, {scenario}, or {waypoints, speed_mps}.",
                        "properties": {
                            "clear": { "type": "boolean", "description": "Clear simulated GPS location." },
                            "lat": { "type": "number", "minimum": -90, "maximum": 90, "description": "Latitude in degrees." },
                            "lon": { "type": "number", "minimum": -180, "maximum": 180, "description": "Longitude in degrees." },
                            "scenario": { "type": "string", "minLength": 1, "description": "Built-in route scenario, e.g. City Run." },
                            "waypoints": {
                                "type": "array",
                                "items": {
                                    "type": "array",
                                    "items": { "type": "number" },
                                    "minItems": 2,
                                    "maxItems": 2
                                },
                                "description": "Route waypoints as [[lat, lon], ...]."
                            },
                            "speed_mps": { "type": "number", "minimum": 0, "description": "Route playback speed in metres per second." },
                            "interval_secs": { "type": "number", "minimum": 0.1, "description": "Waypoint update interval in seconds." }
                        },
                        "additionalProperties": false
                    },
                    "privacy": {
                        "type": "array",
                        "description": "TCC privacy permission updates.",
                        "items": {
                            "type": "object",
                            "properties": {
                                "action": { "type": "string", "enum": ["grant", "revoke", "reset"] },
                                "service": { "type": "string", "minLength": 1, "description": "TCC service name, e.g. photos, camera, location, all." },
                                "bundle_id": { "type": "string", "minLength": 1 }
                            },
                            "required": ["action", "service"],
                            "additionalProperties": false
                        }
                    },
                    "keychain_reset": { "type": "boolean", "default": false, "description": "Reset simulator keychain when true." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_system",
            "description": "Execute iOS system and app lifecycle controls: biometrics, APNs push notifications, clipboard, media injection, file push/pull, uninstall, app list/state, launch with args/env, crash reports, and video recording. Use this for OS-level operations beyond UI gestures. Do not use it to configure appearance/locale/privacy (use `iosmux_env`), read syslog (use `iosmux_logs`), or tap UI elements (use `iosmux_tap`). Returns JSON `{ok, device_id, ...}` with action-specific output. Caveat: potentially destructive (`uninstall`, `file_push` overwrite files/apps); companion parameters depend on `action`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1, "description": "Target device ID; optional if session default is set." },
                    "action": {
                        "type": "string",
                        "enum": [
                            "biometric", "push_notification", "clipboard_set", "clipboard_get",
                            "add_media", "file_push", "file_pull", "uninstall",
                            "list_apps", "app_state", "launch_app", "crashes", "record_video"
                        ],
                        "description": "System or app lifecycle operation."
                    },
                    "biometric_action": { "type": "string", "enum": ["enroll", "unenroll", "match", "nomatch"] },
                    "biometric_kind": { "type": "string", "enum": ["face", "touch", "optic"], "default": "face" },
                    "bundle_id": { "type": "string", "minLength": 1, "description": "App bundle ID for push_notification/uninstall/app_state/launch_app/crashes." },
                    "payload": {
                        "type": "object",
                        "additionalProperties": {},
                        "description": "APNs JSON payload object (including `aps`) for action=push_notification."
                    },
                    "text": { "type": "string", "description": "Clipboard text for action=clipboard_set." },
                    "paths": { "type": "array", "items": { "type": "string", "minLength": 1 }, "description": "Media file paths for action=add_media." },
                    "local_path": { "type": "string", "minLength": 1, "description": "Local filesystem path for file_push or file_pull." },
                    "remote_path": { "type": "string", "description": "Device destination/source path for file_push or file_pull." },
                    "launch_args": { "type": "array", "items": { "type": "string" }, "description": "CLI launch arguments for action=launch_app." },
                    "env": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Environment variables map for action=launch_app."
                    },
                    "terminate_running": { "type": "boolean", "default": false, "description": "Terminate existing app instance before launch_app." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 20, "description": "Max crash reports for action=crashes." },
                    "record_action": { "type": "string", "enum": ["start", "stop", "status", "clip"], "default": "status", "description": "Sub-action for action=record_video." },
                    "out_path": { "type": "string", "minLength": 1, "description": "Output video path for record_video start/clip." },
                    "max_secs": { "type": "integer", "minimum": 1, "maximum": 600, "description": "Max recording seconds for record_video start." },
                    "seconds": { "type": "integer", "minimum": 1, "maximum": 120, "default": 5, "description": "Clip length in seconds for record_video clip." }
                },
                "required": ["action"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_network",
            "description": "Capture in-app URLSession HTTP traffic and add/list/remove deterministic network mocks without an external proxy. Use this to inspect HTTP 4xx/5xx responses or stub API endpoints inside an iOS app. Do not use it to run a mitmproxy sidecar across a lane (use `iosmux_proxy`) or simulate 3G/offline radio conditions (use `iosmux_condition`). Returns JSON traffic logs or mock rule state. Caveat: requires driver support for URLSession hooks; `capture` requires `bundle_id`+`enable`, `mock_add` requires `url`, `mock_remove` requires `id`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1, "description": "Target device ID; optional if session default is set." },
                    "action": {
                        "type": "string",
                        "enum": ["capture", "log", "clear", "mock_add", "mock_list", "mock_remove", "mock_clear"],
                        "description": "Network capture or mocking operation."
                    },
                    "bundle_id": { "type": "string", "minLength": 1, "description": "Target app bundle ID for capture or log filtering." },
                    "enable": { "type": "boolean", "description": "Enable/disable capture when action=capture." },
                    "relaunch": { "type": "boolean", "default": false, "description": "Relaunch app after toggling capture." },
                    "filter": { "type": "string", "description": "URL substring filter for action=log." },
                    "url": { "type": "string", "minLength": 1, "description": "URL pattern for action=mock_add." },
                    "status": { "type": "integer", "minimum": 100, "maximum": 599, "description": "Mock HTTP status code." },
                    "body": { "type": "string", "description": "Inline mock response body." },
                    "body_file": { "type": "string", "minLength": 1, "description": "Path to file used as mock response body." },
                    "latency_ms": { "type": "integer", "minimum": 0, "maximum": 60000, "description": "Simulated response delay in milliseconds." },
                    "fail": { "type": "string", "minLength": 1, "description": "Simulated transport failure mode." },
                    "id": { "type": "string", "minLength": 1, "description": "Mock rule ID for action=mock_remove." }
                },
                "required": ["action"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_sensors",
            "description": "Inject virtual iOS hardware sensor inputs and subsystem events: virtual camera (image/video/QR), CoreMotion, CoreNFC tag tap, CoreBluetooth BLE peripherals, BGTask execution, audio recording, and haptics logs. Use this to test camera/QR scanners, motion, NFC, BLE, or background tasks. Do not use it to set GPS coordinates (use `iosmux_env`) or trigger physical hardware buttons/shake (use `iosmux_gesture`). Returns JSON sensor state or recorded output metadata. Caveat: feature support depends on the active driver (primarily `x86sim`).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1, "description": "Target device ID; optional if session default is set." },
                    "sensor": {
                        "type": "string",
                        "enum": ["camera", "motion", "nfc", "bluetooth", "bg_task", "audio_record", "haptics"],
                        "description": "Target virtual sensor or subsystem."
                    },
                    "mode": { "type": "string", "minLength": 1, "description": "Sensor sub-mode, e.g. start, stop, image, qr, status." },
                    "source": { "type": "string", "minLength": 1, "description": "Camera source image/video path or QR string." },
                    "preset": { "type": "string", "minLength": 1, "description": "CoreMotion preset name." },
                    "attitude": { "type": "string", "description": "CoreMotion attitude tuple." },
                    "gravity": { "type": "string", "description": "CoreMotion gravity vector." },
                    "file": { "type": "string", "minLength": 1, "description": "Data file path for motion/nfc/bluetooth." },
                    "name": { "type": "string", "minLength": 1, "description": "BLE peripheral name." },
                    "characteristic": { "type": "string", "minLength": 1, "description": "BLE characteristic UUID." },
                    "value": { "type": "string", "description": "BLE characteristic value." },
                    "bundle_id": { "type": "string", "minLength": 1, "description": "App bundle ID for bg_task." },
                    "identifier": { "type": "string", "minLength": 1, "description": "BGTask identifier." },
                    "expire": { "type": "boolean", "description": "Simulate BGTask expiration." },
                    "out_path": { "type": "string", "minLength": 1, "description": "Output WAV/file path for audio_record." },
                    "secs": { "type": "integer", "minimum": 1, "maximum": 120, "description": "Recording duration in seconds for audio_record." }
                },
                "required": ["sensor"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_audit",
            "description": "Run a live iOS accessibility audit checking Apple HIG 44x44 pt touch targets, missing VoiceOver labels, duplicate interactive labels, occluded controls, and optional Dynamic Type/WCAG checks. Use this to evaluate UI accessibility compliance on the current screen. Do not use it to assert custom expected text (use `iosmux_assert`) or run visual screenshot QA on a manifest (use `iosmux_qa`). Returns JSON `{passed, errors, warnings, ...}` audit report. Caveat: read-only unless `dynamic_type=true` temporarily toggles font sizes on the device.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1, "description": "Target device ID; optional if session default is set." },
                    "dynamic_type": { "type": "boolean", "default": false, "description": "Also test Dynamic Type scaling regressions." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_perf",
            "description": "Profile real-time zero-copy frame delivery (FPS, p50/p90/p99/max frame gaps, jank frames >33 ms, GPU frame age) directly from the display ring. Use this to measure animation smoothness or detect rendering jank. Do not use it to measure cold app launch TTID/TTFD (use `iosmux_launch_bench`) or check driver health (use `iosmux_doctor`). Returns JSON performance metrics over the sample window. Caveat: read-only; blocks for `duration_secs` (default 3.0s) while sampling frames.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1, "description": "Target device ID; optional if session default is set." },
                    "duration_secs": { "type": "number", "minimum": 0.2, "maximum": 60.0, "default": 3.0, "description": "Sampling window in seconds." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_visual_diff",
            "description": "Compare a baseline PNG image against either a second PNG file or a live device frame (auto-masking the status bar), returning pixel diff metrics and an optional magenta highlight overlay. Use this for visual regression checks or comparing live UI against design mockups. Do not use it to audit an entire capture manifest (use `iosmux_qa`) or check AX text presence (use `iosmux_assert`). Returns JSON diff statistics plus an optional inline JPEG diff image. Caveat: omit `current_path` to capture live from `device_id` (or session default); enable `resize_to_baseline=true` when comparing against Figma mockups.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "baseline_path": { "type": "string", "minLength": 1, "description": "Path to baseline reference PNG image." },
                    "current_path": { "type": "string", "minLength": 1, "description": "Optional candidate PNG path; omit to capture live from device_id." },
                    "device_id": { "type": "string", "minLength": 1, "description": "Device ID for live capture when current_path is omitted." },
                    "tolerance": { "type": "integer", "minimum": 0, "maximum": 255, "default": 8, "description": "Per-channel RGB delta tolerance (0..255)." },
                    "threshold_pct": { "type": "number", "minimum": 0.0, "maximum": 100.0, "default": 0.2, "description": "Max changed pixel percentage allowed before failure." },
                    "mask_status_bar": { "type": "boolean", "default": true, "description": "Automatically ignore the top iOS status bar region." },
                    "masks": {
                        "type": "array",
                        "description": "Exclusion rectangles as \"x,y,w,h\" strings or {x,y,w,h} objects.",
                        "items": {
                            "anyOf": [
                                { "type": "string", "minLength": 7 },
                                {
                                    "type": "object",
                                    "properties": {
                                        "x": { "type": "integer", "minimum": 0 },
                                        "y": { "type": "integer", "minimum": 0 },
                                        "w": { "type": "integer", "minimum": 1 },
                                        "h": { "type": "integer", "minimum": 1 }
                                    },
                                    "required": ["x", "y", "w", "h"],
                                    "additionalProperties": false
                                }
                            ]
                        }
                    },
                    "diff_out_path": { "type": "string", "minLength": 1, "description": "Optional file path to save the diff overlay PNG." },
                    "resize_to_baseline": { "type": "boolean", "default": false, "description": "Resize candidate image to match baseline dimensions." },
                    "include_image": { "type": "boolean", "default": true, "description": "Attach inline JPEG diff highlight image." },
                    "max_dim": { "type": "integer", "minimum": 64, "maximum": 2160, "default": 720, "description": "Max pixel dimension for inline JPEG." }
                },
                "required": ["baseline_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_saved",
            "description": "Manage `x86sim` reflink saved device snapshots (`list`, `save`, `restore`, `delete`) and device provisioning/pruning (`device_list`, `device_prune`). Use this for instant save/restore of clean simulator states on Linux x86sim. Do not use it for host VM snapshots (use `iosmux_host_lifecycle`) or simbox worlds (use `iosmux_simbox`). Returns JSON snapshot/device listing or mutation outcome. Caveat: `save`/`restore` require `name`+`phone`, `delete` requires `name`; `device_prune` defaults to `dry_run=true`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["list", "save", "restore", "delete", "device_list", "device_prune"],
                        "description": "Saved snapshot or device housekeeping action."
                    },
                    "name": { "type": "string", "minLength": 1, "description": "Snapshot name for save/restore/delete." },
                    "phone": { "type": "string", "minLength": 1, "description": "x86sim phone ID for save/restore." },
                    "sizes": { "type": "boolean", "default": true, "description": "Include disk sizes in action=list." },
                    "force": { "type": "boolean", "default": false, "description": "Overwrite existing snapshot or running device state." },
                    "dry_run": { "type": "boolean", "default": true, "description": "Preview deletions without modifying disk for device_prune." }
                },
                "required": ["action"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_crawl",
            "description": "Autonomously explore an iOS app using AX+dHash screen deduplication, auto-dismissing OS alerts, avoiding destructive buttons by default, and running HIG/WCAG/blank audits. Use this for broad exploratory QA coverage and generating an HTML report plus Mermaid screen graph. Do not use it for scripted deterministic E2E flows (use `iosmux_flow`) or single-screen accessibility audits (use `iosmux_audit`). Returns JSON `{report, mermaid, html_path}`. Caveat: mutates app state across up to `max_steps` taps; keep `allow_destructive=false` unless testing destructive paths intentionally.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1, "description": "Target device ID; optional if session default is set." },
                    "bundle_id": { "type": "string", "minLength": 1, "description": "Target app bundle ID to crawl." },
                    "out_dir": { "type": "string", "minLength": 1, "description": "Directory for screenshots and crawl-report.html." },
                    "max_steps": { "type": "integer", "minimum": 1, "maximum": 500, "default": 15, "description": "Maximum navigation steps." },
                    "max_screens": { "type": "integer", "minimum": 1, "maximum": 200, "default": 10, "description": "Maximum distinct screens to capture." },
                    "allow_destructive": { "type": "boolean", "default": false, "description": "Allow tapping buttons labeled delete/remove/sign out." }
                },
                "required": ["bundle_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_flow",
            "description": "Execute a declarative UI test flow from `flow_path` (TOML/JSON) or inline `flow` object with variable interpolation, secret redaction, failure artifacts, JUnit XML export, or `shrink=true` ddmin minimization. Use this for repeatable E2E test suites or minimizing a failing reproducer. Do not use it for quick ad-hoc multi-step UI batches without a FlowSpec (use `iosmux_batch`) or converting Maestro YAML (use `iosmux_maestro`). Returns JSON flow execution or shrink report. Caveat: requires either `flow_path` or `flow`; returns `isError=true` if the flow fails.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1, "description": "Target device ID; optional if session default is set." },
                    "flow_path": { "type": "string", "minLength": 1, "description": "Path to a TOML or JSON flow file." },
                    "flow": {
                        "type": "object",
                        "description": "Inline FlowSpec object when flow_path is omitted.",
                        "properties": {
                            "name": { "type": "string", "minLength": 1, "description": "Flow name." },
                            "bundle_id": { "type": "string", "minLength": 1, "description": "Optional default bundle ID." },
                            "vars": {
                                "type": "object",
                                "additionalProperties": { "type": "string" },
                                "description": "Default flow variables."
                            },
                            "steps": {
                                "type": "array",
                                "minItems": 1,
                                "items": flow_step_schema,
                                "description": "Declarative flow steps."
                            }
                        },
                        "required": ["name", "steps"],
                        "additionalProperties": false
                    },
                    "vars": {
                        "type": "object",
                        "additionalProperties": { "type": "string" },
                        "description": "Runtime template variable overrides."
                    },
                    "artifacts_dir": { "type": "string", "minLength": 1, "description": "Directory for failure screenshots and AX artifacts." },
                    "junit_path": { "type": "string", "minLength": 1, "description": "Optional JUnit XML report output path." },
                    "shrink": { "type": "boolean", "default": false, "description": "Run ddmin delta-debugging to produce a minimal failing reproducer." },
                    "keep_prefix": { "type": "integer", "minimum": 0, "maximum": 100, "default": 1, "description": "Number of leading setup steps preserved while shrinking." },
                    "max_attempts": { "type": "integer", "minimum": 1, "maximum": 500, "default": 40, "description": "Maximum shrink evaluation attempts." },
                    "reset_bundle_id": { "type": "string", "minLength": 1, "description": "Bundle ID to terminate/relaunch between shrink attempts." },
                    "out_toml": { "type": "string", "minLength": 1, "description": "Output path for minimized TOML reproducer." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_session",
            "description": "Read, set, or clear active session defaults (`device_id`, `bundle_id`) and manage cross-driver TTL device leases (`lease_list`, `lease_acquire`, `lease_release`). Use this to bind a default device/app so follow-up tools can omit `device_id`, or to reserve a device exclusively. Do not use it to discover available device IDs (use `iosmux_devices`) or prune/renew existing leases (use `iosmux_lease`). Returns JSON `{ok, device_id, bundle_id}` or lease metadata. Caveat: session defaults apply to this server instance; leases expire after `ttl_secs` (default 600s).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["get", "set", "clear", "lease_list", "lease_acquire", "lease_release"],
                        "default": "get",
                        "description": "Session or lease operation."
                    },
                    "device_id": { "type": "string", "minLength": 1, "description": "Device ID to bind or lease." },
                    "bundle_id": { "type": "string", "minLength": 1, "description": "Default app bundle ID to bind." },
                    "target": { "type": "string", "minLength": 1, "description": "Device ID or lease ID for lease_release." },
                    "driver": { "type": "string", "enum": ["sim", "x86sim", "vphone", "usb"], "description": "Driver filter for lease_acquire." },
                    "kind": { "type": "string", "minLength": 1, "description": "Device kind filter for lease_acquire." },
                    "owner": { "type": "string", "minLength": 1, "description": "Lease owner identifier." },
                    "ttl_secs": { "type": "integer", "minimum": 10, "maximum": 86400, "default": 600, "description": "Lease TTL in seconds." },
                    "note": { "type": "string", "description": "Note recorded on acquired lease." },
                    "force": { "type": "boolean", "default": false, "description": "Force lease release." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_defaults",
            "description": "Read, write, or delete keys in an iOS app's sandbox `UserDefaults` plist (feature flags, onboarding bypass, persisted test state). Use this to inspect or seed app preferences directly without clicking through settings UI. Do not use it for system-wide appearance/locale/privacy settings (use `iosmux_env`) or file transfer (use `iosmux_system`). Returns JSON `{ok, device_id, bundle_id, defaults|action}`. Caveat: requires `bundle_id` (or a session default via `iosmux_session`); `write` requires `key`+`value`, `delete` requires `key`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1, "description": "Target device ID; optional if session default is set." },
                    "bundle_id": { "type": "string", "minLength": 1, "description": "App bundle ID; optional if session default is set." },
                    "action": { "type": "string", "enum": ["read", "write", "delete"], "default": "read", "description": "UserDefaults operation." },
                    "key": { "type": "string", "minLength": 1, "description": "Preference key name; required for write/delete, optional filter for read." },
                    "value": { "type": "string", "description": "Stringified preference value; required for action=write." },
                    "value_type": { "type": "string", "enum": ["string", "int", "float", "bool"], "description": "Explicit plist type for action=write." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_condition",
            "description": "Induce or reset a device network, thermal, or low-power condition (`network_3g`, `network_lte`, `network_very_bad`, `network_loss100`, `network_wifi`, `thermal_*`, `low_power_*`, `reset`). Use this to test offline resilience, degraded connectivity, or thermal/battery throttling. Do not use it to mock specific HTTP responses (use `iosmux_network` or `iosmux_proxy`) or set appearance/locale/GPS (use `iosmux_env`). Returns JSON `{ok, device_id, condition}`. Caveat: persists on the device until cleared with `condition=\"reset\"`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1, "description": "Target device ID; optional if session default is set." },
                    "condition": {
                        "type": "string",
                        "enum": [
                            "network_3g", "network_lte", "network_very_bad", "network_loss100",
                            "network_wifi", "thermal_fair", "thermal_serious", "thermal_critical",
                            "low_power_on", "low_power_off", "reset"
                        ],
                        "description": "Device condition profile to apply, or `reset` to restore normal conditions."
                    }
                },
                "required": ["condition"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_launch_bench",
            "description": "Measure zero-SDK cold app launch TTID (Time to Initial Display) and TTFD (Time to Full Display) across `runs` cold launches. Use this to benchmark startup latency regressions. Do not use it to measure steady-state FPS/jank (use `iosmux_perf`) or simply open an app once (use `iosmux_exec` with `action=\"open\"`). Returns JSON latency distribution (`min`, `p50`, `p95`, `max`, per-run timings). Caveat: terminates and relaunches the app `runs` times (1..20, default 3); requires `bundle_id` (or session default).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1, "description": "Target device ID; optional if session default is set." },
                    "bundle_id": { "type": "string", "minLength": 1, "description": "App bundle ID; optional if session default is set." },
                    "runs": { "type": "integer", "minimum": 1, "maximum": 20, "default": 3, "description": "Number of cold launch iterations." },
                    "timeout_secs": { "type": "integer", "minimum": 3, "maximum": 120, "default": 20, "description": "Per-launch timeout in seconds." }
                },
                "additionalProperties": false
            }
        }
    ]))
}

/// MCP behavior annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`,
/// `openWorldHint`) attached to every advertised tool schema.
pub fn tool_annotations_for(name: &str) -> Value {
    let (read_only, destructive, idempotent, open_world) = match name {
        // Strictly read-only inspection / observation / assertions / profiling
        "iosmux_devices" | "iosmux_doctor" | "iosmux_host_status" | "iosmux_ecosystem"
        | "iosmux_route" | "iosmux_observe" | "iosmux_wait_still" | "iosmux_wait_for"
        | "iosmux_assert" | "iosmux_logs" | "iosmux_audit" | "iosmux_perf"
        | "iosmux_visual_diff" => (true, false, true, false),
        // Potentially destructive or irreversible host/device/file mutations
        "iosmux_host_lifecycle"
        | "iosmux_system"
        | "iosmux_saved"
        | "iosmux_qa"
        | "iosmux_defaults" => (false, true, false, false),
        // Idempotent environment/session state setters
        "iosmux_session" | "iosmux_env" | "iosmux_condition" | "iosmux_lease" => {
            (false, false, true, false)
        }
        // Network/external-world tools
        "iosmux_proxy" | "iosmux_preview" | "iosmux_service" | "iosmux_xtool" | "iosmux_farm" => {
            (false, false, false, true)
        }
        // Standard interactive UI actions & orchestrators
        _ => (false, false, false, false),
    };
    canonicalize_json(&json!({
        "readOnlyHint": read_only,
        "destructiveHint": destructive,
        "idempotentHint": idempotent,
        "openWorldHint": open_world,
    }))
}

/// Coarse disclosure group used by `McpServer::with_tool_groups`.
pub fn tool_group_for(name: &str) -> &'static str {
    match name {
        "iosmux_session" => "session",
        "iosmux_dev" | "iosmux_service" | "iosmux_devices" | "iosmux_doctor" | "iosmux_route"
        | "iosmux_observe" | "iosmux_tap" | "iosmux_type" | "iosmux_key" | "iosmux_scroll"
        | "iosmux_open_url" | "iosmux_wait_still" | "iosmux_wait_for" | "iosmux_assert"
        | "iosmux_gesture" | "iosmux_exec" => "core",
        "iosmux_qa"
        | "iosmux_audit"
        | "iosmux_perf"
        | "iosmux_visual_diff"
        | "iosmux_crawl"
        | "iosmux_launch_bench" => "qa",
        "iosmux_batch" | "iosmux_flow" => "flow",
        _ => "system",
    }
}
