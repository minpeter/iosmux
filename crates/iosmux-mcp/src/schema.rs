use serde::Serialize;
use serde_json::{Map, Value, json};

/// Codex host compaction threshold (bytes per normalized `inputSchema`, C34).
pub const CODEX_COMPACTION_LIMIT_BYTES: usize = 5_000;

/// Explicit catalog-wide byte ceiling for `McpProfile::Agent` (`tools/list`, C35).
pub const AGENT_CATALOG_BYTE_LIMIT: usize = 32_768;

/// Explicit catalog-wide byte ceiling for `McpProfile::Full` (`tools/list`, C35).
pub const FULL_CATALOG_BYTE_LIMIT: usize = 65_536;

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
            "description": "List Apple targets (`devices`), run health checks (`doctor`), rank devices (`route`), or probe tools (`ecosystem`). Do not use to boot VMs (`iosmux_host_lifecycle`) or manage leases (`iosmux_session`/`iosmux_lease`). Returns JSON devices, reports, or routing info; `route` requires `target`.",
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
                        "items": { "type": "string", "minLength": 1 }
                    },
                    "require_native_ax": {
                        "type": "boolean"
                    },
                    "live_health": {
                        "type": "boolean"
                    }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_dev",
            "description": "Build, route, lease, install, launch, and capture initial AX + screenshot for an Apple app target. Do not use for single UI actions on a running app (`iosmux_tap`/`iosmux_observe`/`iosmux_batch`). Returns JSON summary + optional JPEG; updates session defaults in `mode=\"run\"`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "minLength": 1
                    },
                    "device_id": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Explicit device ID from iosmux_devices; omit to auto-route via TaskRouter."
                    },
                    "form_factors": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 }
                    },
                    "mode": {
                        "type": "string",
                        "enum": ["run", "preview", "plan"],
                        "default": "run",
                        "description": "Execution mode: `run` full deploy+observe, `preview` SwiftUI preview build, `plan` dry-run."
                    },
                    "build_host": {
                        "type": "string",
                        "minLength": 1
                    },
                    "scheme": {
                        "type": "string",
                        "minLength": 1
                    },
                    "configuration": {
                        "type": "string",
                        "minLength": 1,
                        "default": "Debug"
                    },
                    "sdk": {
                        "type": "string",
                        "minLength": 1,
                        "default": "iphonesimulator"
                    },
                    "destination": {
                        "type": "string",
                        "minLength": 1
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
                        "default": true
                    },
                    "max_dim": {
                        "type": "integer",
                        "minimum": 64,
                        "maximum": 2160,
                        "default": 720
                    },
                    "timeout_secs": {
                        "type": "integer",
                        "minimum": 5,
                        "maximum": 3600,
                        "default": 300
                    },
                    "wait_secs": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 3600,
                        "default": 0
                    }
                },
                "required": ["target"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_service",
            "description": "Manage background preview services (`serve-sim`, `tapflow`, `peek`, `webkit`, `x86sim-hub`) with auto SSH `-L` tunnels. Do not use for dry-run plans (`iosmux_preview`) or UI inspection (`iosmux_observe`). Returns JSON service records/logs; `start` needs `backend`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["start", "list", "stop", "logs", "probe"], "default": "list" },
                    "id": { "type": "string", "minLength": 1 },
                    "backend": { "type": "string", "enum": ["serve-sim", "tapflow", "peek", "webkit", "x86sim-hub"] },
                    "device_id": { "type": "string", "minLength": 1 },
                    "ssh_host": { "type": "string", "minLength": 1 },
                    "port": { "type": "integer", "minimum": 1, "maximum": 65535 },
                    "remote_port": { "type": "integer", "minimum": 1, "maximum": 65535 },
                    "udid": { "type": "string", "minLength": 1 },
                    "dir": { "type": "string", "minLength": 1 },
                    "no_tunnel": { "type": "boolean", "default": false },
                    "prune_dead": { "type": "boolean", "default": false },
                    "path": { "type": "string" },
                    "log_path": { "type": "string", "minLength": 1 },
                    "tail": { "type": "integer", "minimum": 1, "maximum": 2000, "default": 80 },
                    "args": { "type": "array", "items": { "type": "string" } }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_doctor",
            "description": "Run live concurrent health probes across all configured iOS drivers (`sim`, `x86sim`, `vphone`, `usb`) plus local host/kernel/toolchain preflight checks (`inotify`, `udmabuf`, `zram`, `x86sim` version drift, `zsign`, `xtool`, etc.) with zero args. Do not use to list static inventory (`iosmux_devices`) or VM power (`iosmux_host_status`). Returns JSON `{reports, host_locks, local_memory, preflight}`; executes live SSH/socket checks.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_host_status",
            "description": "Probe live VM/container state and SSH readiness for configured `[hosts.*]` providers. Do not use to start/park/stop hosts (`iosmux_host_lifecycle`) or check simulator drivers (`iosmux_doctor`). Returns JSON `{hosts: [...]}` with power state and SSH reachability.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {
                        "type": "string",
                        "minLength": 1
                    }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_host_lifecycle",
            "description": "Start, park, stop, snapshot, rollback, or clone a configured host VM via `HostProvider`. Do not use for read-only checks (`iosmux_host_status`) or x86sim snapshots (`iosmux_saved`). Returns JSON lifecycle outcome; destructive (`stop`/`rollback`/`clone` mutate VMs).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": {
                        "type": "string",
                        "minLength": 1
                    },
                    "action": {
                        "type": "string",
                        "enum": ["up", "park", "stop", "snapshot", "rollback", "clone", "lock_status", "lock_break"]
                    },
                    "name": {
                        "type": "string",
                        "minLength": 1
                    },
                    "new_id": {
                        "type": "string",
                        "minLength": 1
                    },
                    "wait_ssh": {
                        "type": "boolean",
                        "default": true
                    },
                    "force": {
                        "type": "boolean",
                        "default": false
                    }
                },
                "required": ["host", "action"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_lease",
            "description": "Manage cross-driver TTL device leases (`list`, `acquire`, `renew`, `release`, `prune`) to avoid concurrent collisions. Do not use to set session defaults (`iosmux_session`). Returns JSON lease records with expiry TTL (default 900s); `renew`/`release` need `target` or `device_id`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["list", "acquire", "renew", "release", "prune"],
                        "default": "list"
                    },
                    "device_id": {
                        "type": "string",
                        "minLength": 1
                    },
                    "target": {
                        "type": "string",
                        "minLength": 1
                    },
                    "driver": {
                        "type": "string",
                        "enum": ["sim", "x86sim", "fleet", "vphone", "usb"]
                    },
                    "kind": {
                        "type": "string",
                        "minLength": 1
                    },
                    "owner": {
                        "type": "string",
                        "minLength": 1
                    },
                    "ttl_secs": {
                        "type": "integer",
                        "minimum": 10,
                        "maximum": 86400,
                        "default": 900
                    },
                    "note": {
                        "type": "string"
                    },
                    "force": {
                        "type": "boolean",
                        "default": false
                    },
                    "wait_secs": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 3600,
                        "default": 0
                    }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_artifact",
            "description": "Inspect Mach-O slices for `.app`/`.ipa`, pack/unpack bundles, or run signing/shipping pipelines. Do not use to build/launch from source (`iosmux_dev`/`iosmux_exec`). Returns JSON report, output path, or ship plan; `ship` is dry-run unless `execute=true`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["inspect", "pack", "unpack", "ship", "archive"],
                        "default": "inspect"
                    },
                    "path": {
                        "type": "string",
                        "minLength": 1
                    },
                    "out_path": {
                        "type": "string",
                        "minLength": 1
                    },
                    "destination": {
                        "type": "string",
                        "enum": ["local", "usb", "testflight"],
                        "default": "local"
                    },
                    "p12_path": { "type": "string", "minLength": 1 },
                    "p12_password_env": { "type": "string", "minLength": 1, "description": "Environment variable name holding the .p12 password (never pass raw secrets)." },
                    "profile_path": { "type": "string", "minLength": 1 },
                    "bundle_id": { "type": "string", "minLength": 1 },
                    "codesign_identity": { "type": "string", "minLength": 1 },
                    "udid": { "type": "string", "minLength": 1 },
                    "ssh_host": { "type": "string", "minLength": 1 },
                    "host": { "type": "string", "minLength": 1 },
                    "device_id": { "type": "string", "minLength": 1 },
                    "lock_phase": { "type": "string", "enum": ["auto", "build", "upload", "none"], "default": "auto" },
                    "lock_timeout_secs": { "type": "integer", "minimum": 1, "maximum": 3600 },
                    "build_timeout_secs": { "type": "integer", "minimum": 10, "maximum": 7200 },
                    "scheme": { "type": "string", "minLength": 1 },
                    "configuration": { "type": "string", "minLength": 1 },
                    "sdk": { "type": "string", "minLength": 1 },
                    "archive_destination": { "type": "string", "minLength": 1 },
                    "export_options_plist": { "type": "string", "minLength": 1 },
                    "export_path": { "type": "string", "minLength": 1 },
                    "api_key": { "type": "string", "minLength": 1 },
                    "api_issuer": { "type": "string", "minLength": 1 },
                    "execute": { "type": "boolean", "default": false, "description": "Execute ship or archive pipeline instead of dry-run planning." }
                },
                "required": ["path"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_farm",
            "description": "Bridge self-hosted physical USB farm tools (`usbip`, `uhubctl`, `pymobiledevice3`, `devicectl`, WDA, `go-ios`, `maestro-runner`). Do not use for standard UI automation (`iosmux_observe`/`iosmux_tap`) or inventory (`iosmux_devices`). Returns JSON command output; `maestro_runner` needs `flow_path`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": [
                            "usbip_list", "usbip_ports", "pmd3_list", "pmd3_mount_ddi",
                            "uhubctl_list", "devicectl_list", "wda_status",
                            "go_ios_list", "maestro_runner"
                        ]
                    },
                    "udid": { "type": "string", "minLength": 1 },
                    "host": { "type": "string", "minLength": 1 },
                    "ssh_host": { "type": "string", "minLength": 1 },
                    "endpoint": { "type": "string", "minLength": 1 },
                    "flow_path": { "type": "string", "minLength": 1 },
                    "platform": { "type": "string", "minLength": 1 }
                },
                "required": ["action"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_proxy",
            "description": "Start, stop, or inspect per-lane `mitmdump` HTTP proxy sidecars for mocking and traffic capture. Do not use for zero-proxy URLSession hooks (`iosmux_network`). Returns JSON proxy lane status; `start`/`stop` require `lane` and spawn background `mitmdump`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["status", "start", "stop"],
                        "default": "status"
                    },
                    "lane": { "type": "string", "minLength": 1 },
                    "port": { "type": "integer", "minimum": 1, "maximum": 65535, "default": 8899 },
                    "listen_host": { "type": "string", "minLength": 1 },
                    "rules": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "url_pattern": { "type": "string", "minLength": 1 },
                                "method": { "type": "string", "minLength": 1 },
                                "status": { "type": "integer", "minimum": 100, "maximum": 599, "default": 200 },
                                "headers": {
                                    "type": "object",
                                    "additionalProperties": { "type": "string" }
                                },
                                "body": { "type": "string" },
                                "delay_ms": { "type": "integer", "minimum": 0, "maximum": 60000 }
                            },
                            "required": ["url_pattern"],
                            "additionalProperties": false
                        }
                    },
                    "record_flows_path": { "type": "string", "minLength": 1 }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_maestro",
            "description": "Convert Maestro YAML flows to iosmux Flow TOML (`import`) or export iosmux Flow to Maestro YAML (`export`). Do not use to run flows on a device (`iosmux_flow`/`iosmux_farm`). Returns JSON converted flow + TOML/YAML; `import` needs `yaml`, `export` needs `flow_path`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["import", "export"]
                    },
                    "name": { "type": "string", "minLength": 1 },
                    "yaml": { "type": "string", "minLength": 1 },
                    "flow_path": { "type": "string", "minLength": 1 }
                },
                "required": ["action"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_simbox",
            "description": "Invoke the `simbox` deterministic world bridge (`status`, `doctor`, `setup`, `start`, `stop`, `snap`, `fork`, `verify`, `diff`, `raw`). Do not use for x86sim snapshots (`iosmux_saved`) or UI actions (`iosmux_observe`/`iosmux_tap`). Returns JSON `simbox` output; requires `simbox` on host.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["status", "doctor", "setup", "start", "stop", "snap", "fork", "verify", "diff", "raw"],
                        "default": "status"
                    },
                    "bin": { "type": "string", "minLength": 1 },
                    "profile": { "type": "string", "minLength": 1 },
                    "device": { "type": "string", "minLength": 1 },
                    "dry_run": { "type": "boolean", "default": true },
                    "dev": { "type": "boolean", "default": false },
                    "ignore_load_limit": { "type": "boolean", "default": false },
                    "timeout_secs": { "type": "integer", "minimum": 10, "maximum": 3600, "default": 360 },
                    "dir": { "type": "string", "minLength": 1 },
                    "out": { "type": "string", "minLength": 1 },
                    "world": { "type": "string", "minLength": 1 },
                    "spec": { "type": "string", "minLength": 1 },
                    "world_a": { "type": "string", "minLength": 1 },
                    "world_b": { "type": "string", "minLength": 1 },
                    "args": { "type": "array", "items": { "type": "string" } }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_ecosystem",
            "description": "Probe 28+ Apple/iOS open-source ecosystem tools (`xtool`, `peek`, `simless`, `simslim`, `simbox`, `go-ios`, `lume`, etc.) across hosts with zero args. Do not use for simulator health (`iosmux_doctor`) or device listing (`iosmux_devices`). Returns JSON binary/version inventory per host.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_xtool",
            "description": "Run the Linux-native SwiftPM iOS builder/deployer (`xtool`) without macOS. Do not use for full build+install+observe loops (`iosmux_dev`) or macOS Xcode builds (`iosmux_build`). Returns JSON exit code, stdout, and stderr (300s timeout).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "minLength": 1, "default": "status", "description": "Subcommand: `status` (--version), `raw` (pass args verbatim), or an xtool subcommand like `dev` or `build`." },
                    "cwd": { "type": "string", "minLength": 1 },
                    "args": { "type": "array", "items": { "type": "string" } }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_preview",
            "description": "Plan, run, or spawn 3-tier SwiftUI/simulator preview or WebKit CDP bridges (`simless`, `xcode-mcp`, `prefire`, `peek`, `serve-sim`, `tapflow`, `x86sim-hub`, `webkit`). Do not use for managed tunnels/logs (`iosmux_service`). Returns JSON plan with `tier` or process info; plan-only unless `run=true` or `background=true`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "backend": {
                        "type": "string",
                        "enum": ["x86sim-hub", "peek", "simless", "xcode-mcp", "prefire", "serve-sim", "tapflow", "webkit"],
                        "default": "x86sim-hub",
                        "description": "Preview or CDP bridge backend across Tier 0/1/2."
                    },
                    "port": { "type": "integer", "minimum": 1, "maximum": 65535, "default": 7380 },
                    "udid": { "type": "string", "minLength": 1 },
                    "dir": { "type": "string", "minLength": 1 },
                    "peek_action": { "type": "string", "minLength": 1, "default": "dev" },
                    "simless_action": { "type": "string", "minLength": 1, "default": "status" },
                    "prefire_action": { "type": "string", "minLength": 1, "default": "mcp" },
                    "preview_file": { "type": "string", "minLength": 1 },
                    "preview_device": { "type": "string", "minLength": 1 },
                    "preview_variant": { "type": "string", "minLength": 1 },
                    "preview_out": { "type": "string", "minLength": 1 },
                    "xcode_mcp_bin": { "type": "string", "minLength": 1, "default": "swiftui-preview-cli" },
                    "args": { "type": "array", "items": { "type": "string" } },
                    "run": { "type": "boolean", "default": false },
                    "background": { "type": "boolean", "default": false },
                    "probe": { "type": "boolean", "default": false },
                    "ssh_host": { "type": "string", "minLength": 1 },
                    "log_path": { "type": "string", "minLength": 1 },
                    "timeout_secs": { "type": "integer", "minimum": 5, "maximum": 3600, "default": 180 }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_argent",
            "description": "Invoke `@swmansion/argent` CLI (`doctor`, `tools`, `run`, `e2e`, `server`) out-of-process. Do not use for native iosmux UI actions or flows (`iosmux_flow`/`iosmux_batch`). Returns JSON exit code, stdout, and stderr (defaults to `[\"doctor\"]`, 120s timeout).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "args": { "type": "array", "items": { "type": "string" } },
                    "cwd": { "type": "string", "minLength": 1 }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_runtime",
            "description": "List Apple simulator runtimes (`ios`, `watchos`, `xros`, `tvos`), fetch a build, or pair Watch+iPhone via `x86sim`. Do not use for warm pools (`iosmux_pool`) or snapshots (`iosmux_saved`). Returns JSON runtime/pair output; `fetch` needs `build`, `pair` needs `watch`+`phone`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["list", "fetch", "pair"], "default": "list", "description": "Runtime operation." },
                    "platform": { "type": "string", "enum": ["all", "ios", "watchos", "xros", "tvos"], "default": "all" },
                    "build": { "type": "string", "minLength": 1 },
                    "watch": { "type": "string", "minLength": 1 },
                    "phone": { "type": "string", "minLength": 1 }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_route",
            "description": "Rank and select the best configured iOS driver(s) for an `.ipa`, `.app`, source path, or bundle ID. Do not use to build/launch (`iosmux_dev`) or list devices unranked (`iosmux_devices`). Returns JSON selected `device_id`s, scores, and rejection reasons.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "string", "minLength": 1, "description": "App target: .ipa path, .app path, project dir, git URL, or bundle ID." },
                    "form_factors": { "type": "array", "items": { "type": "string", "minLength": 1 } },
                    "driver_override": { "type": "array", "items": { "type": "string", "minLength": 1 } },
                    "require_native_ax": { "type": "boolean" },
                    "live_health": { "type": "boolean", "default": false }
                },
                "required": ["target"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_observe",
            "description": "Capture compact/diff AX tree (`@eN` refs, rev, occlusion, redacted secrets) + optional JPEG screenshot. Do not use to wait for text (`iosmux_wait_for`) or run pass/fail checks (`iosmux_assert`). Returns fenced `<untrusted source=\"ax\">` text (or JSON) + optional JPEG; short-circuits unchanged revs unless `force_full=true`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "format": { "type": "string", "enum": ["compact", "diff", "json"], "default": "compact" },
                    "diff": { "type": "boolean", "default": false },
                    "force_full": { "type": "boolean", "default": false, "description": "Bypass unchanged-screen short-circuit and force a fresh snapshot/image." },
                    "interactive_only": { "type": "boolean", "default": false },
                    "max_nodes": { "type": "integer", "minimum": 1, "maximum": 2000 },
                    "include_image": { "type": "boolean", "default": false },
                    "annotate": { "type": "boolean", "default": false },
                    "max_dim": { "type": "integer", "minimum": 64, "maximum": 2160, "default": 720 }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_tap",
            "description": "Tap a UI element by `@eN` `ref_id`, visible `text`, or `(x, y)` coordinates, with optional settle/AX diff. Do not use for long-press/drag/pinch/sliders (`iosmux_gesture`) or multi-step runs (`iosmux_batch`). Returns JSON `{ok, device_id, target}` or AX diff; requires `ref_id`, `text`, or `x`+`y`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "ref_id": { "type": "string", "minLength": 1, "description": "Element ref from iosmux_observe, e.g. @e6." },
                    "text": { "type": "string", "minLength": 1, "description": "Visible label text or role:label query to tap." },
                    "x": { "type": "number", "minimum": 0 },
                    "y": { "type": "number", "minimum": 0 },
                    "settle": { "type": "boolean", "default": false },
                    "return_diff": { "type": "boolean", "default": false, "description": "Return a compact AX diff instead of JSON acknowledgement." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_type",
            "description": "Type text into the focused iOS input field with optional redaction (`secret=true`). Do not use to fill multiple named fields (`iosmux_gesture` `fill_form`) or send nav keys (`iosmux_key`). Returns JSON `{ok, device_id, chars, secret}`; set `secret=true` for passwords/tokens.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "text": { "type": "string", "description": "Text string to type into the focused field." },
                    "secret": { "type": "boolean", "default": false, "description": "Redact text from logs, recordings, and telemetry." }
                },
                "required": ["text"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_key",
            "description": "Send a single navigation/keyboard key (`home`, `back`, `enter`, `escape`, `delete`, `tab`) to the device. Do not use to type strings (`iosmux_type`) or trigger hardware events (`iosmux_gesture` `hardware`). Returns JSON `{ok, device_id, key}`; mutates state and auto-leases.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "key": { "type": "string", "minLength": 1 }
                },
                "required": ["key"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_scroll",
            "description": "Scroll the viewport `up`, `down`, `left`, or `right` by viewport fraction `ratio` (0.05..1.0, default 0.55). Do not use for drag-and-drop or pinch zoom (`iosmux_gesture`). Returns JSON `{ok, device_id, direction, ratio}`; mutates viewport and auto-leases.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "direction": { "type": "string", "enum": ["up", "down", "left", "right"] },
                    "ratio": { "type": "number", "minimum": 0.05, "maximum": 1.0, "default": 0.55 }
                },
                "required": ["direction"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_open_url",
            "description": "Open an HTTP/HTTPS URL or custom app deep link on the target iOS device. Do not use to launch by bundle ID (`iosmux_exec` `open` or `iosmux_system` `launch_app`). Returns JSON `{ok, device_id, url}`; mutates foreground app state and auto-leases.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "url": { "type": "string", "minLength": 1 }
                },
                "required": ["url"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_wait_still",
            "description": "Wait until on-screen UI animations settle via frame diffing or driver settle checks. Do not use to wait for specific text/screen (`iosmux_wait_for`). Returns JSON `{moved, settled, elapsed_ms, detail}`; continuous animations may wait until `timeout_secs` (default 10s).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 120, "default": 10 }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_wait_for",
            "description": "Poll the AX tree until `text` or `screen_id` appears (or disappears with `gone=true`). Do not use for instant checks (`iosmux_assert`) or animation settle (`iosmux_wait_still`). Returns JSON `{matched, gone, device_id, elapsed_ms, rev, screen_identity, matched_node}`; needs `text` or `screen_id`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "text": { "type": "string", "minLength": 1, "description": "Case-insensitive substring to match in any AX node label or value." },
                    "screen_id": { "type": "string", "minLength": 1, "description": "Case-insensitive substring to match in screen_identity." },
                    "gone": { "type": "boolean", "default": false, "description": "Wait for the condition to disappear instead of appear." },
                    "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 120, "default": 15 },
                    "poll_ms": { "type": "integer", "minimum": 50, "maximum": 5000, "default": 300 }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_assert",
            "description": "Run immediate deterministic AX assertions (`contains`, `not_contains`, `not_occluded`, `screen_id`). Do not use to poll until true (`iosmux_wait_for`) or diff pixels (`iosmux_visual_diff`). Returns JSON `{passed, device_id, rev, screen_identity, node_count, failures}`; `isError=true` on failure when `strict=true`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "contains": { "type": "array", "items": { "type": "string", "minLength": 1 } },
                    "not_contains": { "type": "array", "items": { "type": "string", "minLength": 1 } },
                    "not_occluded": { "type": "array", "items": { "type": "string", "minLength": 1 } },
                    "screen_id": { "type": "string", "minLength": 1, "description": "Expected substring in screen_identity." },
                    "strict": { "type": "boolean", "default": true, "description": "Return isError=true if any assertion fails." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_batch",
            "description": "Run an ordered sequence of UI steps (`open`, `tap`, `type`, `scroll`, `wait_for`, `assert`, etc.) in one turn with optional final AX/JPEG. Do not use for reusable TOML/JUnit flows or shrinking (`iosmux_flow`). Returns JSON per-step logs + optional `final_observe`; stops on first error unless `continue_on_error=true`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "steps": {
                        "type": "array",
                        "minItems": 1,
                        "items": batch_step_schema
                    },
                    "continue_on_error": { "type": "boolean", "default": false },
                    "final_observe": { "type": "boolean", "default": true },
                    "include_image": { "type": "boolean", "default": false },
                    "annotate": { "type": "boolean", "default": false },
                    "max_dim": { "type": "integer", "minimum": 64, "maximum": 2160, "default": 720 }
                },
                "required": ["steps"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_pool",
            "description": "Manage warm `x86sim` simulator pools (`status`, `up`, `take`, `release`, `down`, `ksm`). Do not use for cross-driver leases (`iosmux_lease`) or saved snapshots (`iosmux_saved`). Returns `x86sim pool` output; `release` needs `phone`, `down` with `delete=true` destroys data.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["status", "up", "take", "release", "down", "ksm", "ephemeral_checkout", "ephemeral_checkin", "ephemeral_list", "ephemeral_gc"], "description": "Pool management action." },
                    "pool": { "type": "string", "minLength": 1, "default": "default" },
                    "count": { "type": "integer", "minimum": 1, "maximum": 64, "default": 2 },
                    "preset": { "type": "string", "minLength": 1, "default": "fast" },
                    "freeze": { "type": "string", "minLength": 1, "default": "auto" },
                    "ttl": { "type": "integer", "minimum": 10, "maximum": 86400, "default": 900 },
                    "reset": { "type": "string", "minLength": 1, "default": "auto" },
                    "needs": { "type": "array", "items": { "type": "string", "minLength": 1 } },
                    "phone": { "type": "string", "minLength": 1 },
                    "delete": { "type": "boolean", "default": false },
                    "mode": { "type": "string", "minLength": 1, "default": "status" },
                    "min_free_ram_pct": { "type": "integer", "minimum": 0, "maximum": 95, "default": 15 },
                    "host": { "type": "string", "minLength": 1 },
                    "template_udid": { "type": "string", "minLength": 1 },
                    "clone_udid": { "type": "string", "minLength": 1 },
                    "owner": { "type": "string", "minLength": 1 },
                    "max_clones": { "type": "integer", "minimum": 1, "maximum": 64, "default": 4 },
                    "boot": { "type": "boolean", "default": false },
                    "force": { "type": "boolean", "default": false },
                    "reconcile_orphans": { "type": "boolean", "default": false }
                },
                "required": ["action"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_build",
            "description": "Run a Phase-A lock-guarded shell build on a host (injecting `IOSMUX_BUILD_JOBS`, optionally stopping simulators). Do not use for turnkey dev loops (`iosmux_dev`) or Linux SwiftPM (`iosmux_xtool`). Returns JSON `{ok, host, build_jobs, output}`; stops simulators when `enforce_two_phase=true`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "host": { "type": "string", "minLength": 1 },
                    "cmd": { "type": "string", "minLength": 1 },
                    "skip_sim_shutdown": { "type": "boolean", "default": false },
                    "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 7200 },
                    "lock_timeout_secs": { "type": "integer", "minimum": 1, "maximum": 3600 }
                },
                "required": ["host", "cmd"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_logs",
            "description": "Fetch recent device console/syslog lines, optionally filtered by `bundle_id`. Do not use for crash reports (`iosmux_system` `crashes`) or HTTP traffic (`iosmux_network` `log`). Returns fenced `<untrusted source=\"syslog\">` text (default 80 lines, read-only).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "bundle_id": { "type": "string", "minLength": 1 },
                    "lines": { "type": "integer", "minimum": 1, "maximum": 5000, "default": 80 }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_recover",
            "description": "Recover a wedged SpringBoard, `backboardd`, or device bridge tunnel without full VM reboot. Do not use to power-cycle a host VM (`iosmux_host_lifecycle`) or kill one app (`iosmux_exec` `terminate`). Returns JSON recovery status; interrupts foreground UI.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_qa",
            "description": "Run parallel visual QA on a capture manifest JSON (popups, blank screens, duplicates, missing icons). Do not use to diff two PNGs (`iosmux_visual_diff`) or audit live AX (`iosmux_audit`). Returns JSON accepted/rejected report; dry-run unless `fix=true`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "manifest_path": { "type": "string", "minLength": 1 },
                    "fix": { "type": "boolean", "default": false },
                    "backup": { "type": "boolean", "default": true }
                },
                "required": ["manifest_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_exec",
            "description": "Low-level driver escape hatch (`prepare`, `install`, `open`, `terminate`, `screenshot`, `appearance`, `alert`, `clipboard_*`, `ax_action`, `park`, `stop`). Do not use for standard observe/tap/type/scroll (`iosmux_observe`/`iosmux_tap`/`iosmux_type`/`iosmux_scroll`). Returns JSON status or JPEG; risky alerts need `confirm_risky=true`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "action": {
                        "type": "string",
                        "enum": [
                            "prepare", "install", "open", "terminate", "ax",
                            "tap", "type", "key", "scroll", "open_url",
                            "wait_still", "logs", "recover", "screenshot",
                            "appearance", "clipboard_get", "clipboard_set",
                            "alert", "ax_action", "park", "stop"
                        ]
                    },
                    "target": { "type": "string", "minLength": 1, "description": "App path for install." },
                    "bundle_id": { "type": "string", "minLength": 1 },
                    "format": { "type": "string", "enum": ["compact", "diff", "json"] },
                    "ref_id": { "type": "string", "minLength": 1, "description": "Element ref (@eN)." },
                    "text": { "type": "string", "description": "Label or input text." },
                    "secret": { "type": "boolean", "default": false, "description": "Redact typed text." },
                    "key": { "type": "string", "minLength": 1 },
                    "url": { "type": "string", "minLength": 1 },
                    "x": { "type": "number", "minimum": 0 },
                    "y": { "type": "number", "minimum": 0 },
                    "direction": { "type": "string", "enum": ["up", "down", "left", "right"] },
                    "ratio": { "type": "number", "minimum": 0.05, "maximum": 1.0 },
                    "out_path": { "type": "string", "minLength": 1 },
                    "include_image": { "type": "boolean", "default": true },
                    "annotate": { "type": "boolean", "default": false },
                    "max_dim": { "type": "integer", "minimum": 64, "maximum": 2160, "default": 720 },
                    "mode": { "type": "string", "enum": ["light", "dark"] },
                    "alert_action": { "type": "string", "enum": ["status", "dismiss", "accept", "tap"], "default": "status" },
                    "label": { "type": "string", "minLength": 1 },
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
            "description": "Run touch gestures (`long_press`, `drag`, `pinch`), `set_value`, `fill_form`, `rotate`, or `hardware` buttons. Do not use for simple taps (`iosmux_tap`), focused typing (`iosmux_type`), or scrolling (`iosmux_scroll`). Returns JSON `{ok, device_id, action, ...}`; companion fields depend on `action`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "action": {
                        "type": "string",
                        "enum": ["long_press", "drag", "pinch", "set_value", "fill_form", "rotate", "hardware"]
                    },
                    "ref_id": { "type": "string", "minLength": 1, "description": "Element ref for long_press or set_value." },
                    "text": { "type": "string", "minLength": 1, "description": "Visible text target for long_press or set_value." },
                    "x": { "type": "number", "minimum": 0 },
                    "y": { "type": "number", "minimum": 0 },
                    "from": tap_target_obj,
                    "to": {
                        "type": "object",
                        "properties": {
                            "ref_id": { "type": "string", "minLength": 1, "description": "Drag destination element ref." },
                            "text": { "type": "string", "minLength": 1, "description": "Drag destination visible text." },
                            "x": { "type": "number", "minimum": 0 },
                            "y": { "type": "number", "minimum": 0 }
                        },
                        "additionalProperties": false
                    },
                    "hold_ms": { "type": "integer", "minimum": 0, "maximum": 10000, "default": 500 },
                    "duration_ms": { "type": "integer", "minimum": 50, "maximum": 30000 },
                    "cx": { "type": "number", "minimum": 0 },
                    "cy": { "type": "number", "minimum": 0 },
                    "r1": { "type": "number", "minimum": 1 },
                    "r2": { "type": "number", "minimum": 1 },
                    "value": { "type": "string" },
                    "fields": {
                        "type": "object",
                        "additionalProperties": { "type": "string" }
                    },
                    "submit": { "type": "boolean", "default": false },
                    "orientation": {
                        "type": "string",
                        "enum": ["portrait", "portrait_upside_down", "landscape_left", "landscape_right"]
                    },
                    "hardware_action": {
                        "type": "string",
                        "enum": ["shake", "memory_warning", "app_switcher", "lock", "side", "volume_up", "volume_down", "siri", "action_button", "wallet", "mute"]
                    }
                },
                "required": ["action"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_env",
            "description": "Set deterministic iOS environment options (appearance, Dynamic Type, a11y toggles, locale/timezone, status bar, GPS, TCC privacy, `keychain_reset`). Do not use for network/thermal throttling (`iosmux_condition`) or UserDefaults (`iosmux_defaults`). Returns JSON `{ok, device_id, applied}`; `keychain_reset` wipes credentials.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "appearance": { "type": "string", "enum": ["light", "dark"] },
                    "content_size": {
                        "type": "string",
                        "enum": [
                            "extra-small", "small", "medium", "large", "extra-large",
                            "extra-extra-large", "extra-extra-extra-large",
                            "accessibility-medium", "accessibility-large", "accessibility-extra-large",
                            "accessibility-extra-extra-large", "accessibility-extra-extra-extra-large",
                            "increment", "decrement"
                        ]
                    },
                    "increase_contrast": { "type": "boolean" },
                    "reduce_transparency": { "type": "boolean" },
                    "reduce_motion": { "type": "boolean" },
                    "language": { "type": "string", "minLength": 1 },
                    "locale": { "type": "string", "minLength": 1 },
                    "timezone": { "type": "string", "minLength": 1 },
                    "status_bar": {
                        "type": "object",
                        "properties": {
                            "clear": { "type": "boolean" },
                            "time": { "type": "string" },
                            "data_network": { "type": "string" },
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
                        "properties": {
                            "clear": { "type": "boolean" },
                            "lat": { "type": "number", "minimum": -90, "maximum": 90 },
                            "lon": { "type": "number", "minimum": -180, "maximum": 180 },
                            "scenario": { "type": "string", "minLength": 1 },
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
                            "interval_secs": { "type": "number", "minimum": 0.1 }
                        },
                        "additionalProperties": false
                    },
                    "privacy": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "action": { "type": "string", "enum": ["grant", "revoke", "reset"] },
                                "service": { "type": "string", "minLength": 1 },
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
            "description": "Run OS/app lifecycle controls (biometrics, APNs push, clipboard, media, file push/pull, uninstall, apps, `launch_app`, crashes, `record_video`). Do not use for appearance/locale (`iosmux_env`), syslog (`iosmux_logs`), or taps (`iosmux_tap`). Returns JSON `{ok, device_id, ...}`; `uninstall`/`file_push` are destructive.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "action": {
                        "type": "string",
                        "enum": [
                            "biometric", "push_notification", "clipboard_set", "clipboard_get",
                            "add_media", "file_push", "file_pull", "uninstall",
                            "list_apps", "app_state", "launch_app", "crashes", "record_video"
                        ]
                    },
                    "biometric_action": { "type": "string", "enum": ["enroll", "unenroll", "match", "nomatch"] },
                    "biometric_kind": { "type": "string", "enum": ["face", "touch", "optic"], "default": "face" },
                    "bundle_id": { "type": "string", "minLength": 1 },
                    "payload": {
                        "type": "object",
                        "additionalProperties": {}
                    },
                    "text": { "type": "string", "description": "Clipboard text for action=clipboard_set." },
                    "paths": { "type": "array", "items": { "type": "string", "minLength": 1 } },
                    "local_path": { "type": "string", "minLength": 1 },
                    "remote_path": { "type": "string" },
                    "launch_args": { "type": "array", "items": { "type": "string" } },
                    "env": {
                        "type": "object",
                        "additionalProperties": { "type": "string" }
                    },
                    "terminate_running": { "type": "boolean", "default": false },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 20 },
                    "record_action": { "type": "string", "enum": ["start", "stop", "status", "clip"], "default": "status" },
                    "out_path": { "type": "string", "minLength": 1 },
                    "max_secs": { "type": "integer", "minimum": 1, "maximum": 600 },
                    "seconds": { "type": "integer", "minimum": 1, "maximum": 120, "default": 5 }
                },
                "required": ["action"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_network",
            "description": "Capture in-app URLSession HTTP traffic and manage deterministic mocks without a proxy. Do not use for mitmproxy lanes (`iosmux_proxy`) or 3G/offline profiles (`iosmux_condition`). Returns JSON traffic logs or mock rules; `capture` needs `bundle_id`+`enable`, `mock_add` needs `url`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "action": {
                        "type": "string",
                        "enum": ["capture", "log", "clear", "mock_add", "mock_list", "mock_remove", "mock_clear"]
                    },
                    "bundle_id": { "type": "string", "minLength": 1 },
                    "enable": { "type": "boolean" },
                    "relaunch": { "type": "boolean", "default": false },
                    "filter": { "type": "string" },
                    "url": { "type": "string", "minLength": 1 },
                    "status": { "type": "integer", "minimum": 100, "maximum": 599 },
                    "body": { "type": "string" },
                    "body_file": { "type": "string", "minLength": 1 },
                    "latency_ms": { "type": "integer", "minimum": 0, "maximum": 60000 },
                    "fail": { "type": "string", "minLength": 1 },
                    "id": { "type": "string", "minLength": 1 }
                },
                "required": ["action"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_sensors",
            "description": "Inject virtual sensor inputs (camera/QR, CoreMotion, NFC, BLE, BGTask, audio record, haptics). Do not use for GPS (`iosmux_env`) or hardware buttons (`iosmux_gesture`). Returns JSON sensor state or recording metadata (primarily `x86sim`).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "sensor": {
                        "type": "string",
                        "enum": ["camera", "motion", "nfc", "bluetooth", "bg_task", "audio_record", "haptics"]
                    },
                    "mode": { "type": "string", "minLength": 1 },
                    "source": { "type": "string", "minLength": 1 },
                    "preset": { "type": "string", "minLength": 1 },
                    "attitude": { "type": "string" },
                    "gravity": { "type": "string" },
                    "file": { "type": "string", "minLength": 1 },
                    "name": { "type": "string", "minLength": 1 },
                    "characteristic": { "type": "string", "minLength": 1 },
                    "value": { "type": "string" },
                    "bundle_id": { "type": "string", "minLength": 1 },
                    "identifier": { "type": "string", "minLength": 1 },
                    "expire": { "type": "boolean" },
                    "out_path": { "type": "string", "minLength": 1 },
                    "secs": { "type": "integer", "minimum": 1, "maximum": 120 }
                },
                "required": ["sensor"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_audit",
            "description": "Run a live iOS accessibility audit (44x44pt touch targets, VoiceOver labels, duplicates, occlusion, optional Dynamic Type). Do not use for custom assertions (`iosmux_assert`) or manifest QA (`iosmux_qa`). Returns JSON `{passed, errors, warnings, ...}`; `dynamic_type=true` toggles font sizes.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "dynamic_type": { "type": "boolean", "default": false, "description": "Also test Dynamic Type scaling regressions." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_perf",
            "description": "Profile real-time display-ring frame delivery (FPS, p50/p90/p99 frame gaps, jank >33ms). Do not use for cold launch timing (`iosmux_launch_bench`) or health (`iosmux_doctor`). Returns JSON perf metrics; read-only, blocks for `duration_secs` (default 3.0s).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "duration_secs": { "type": "number", "minimum": 0.2, "maximum": 60.0, "default": 3.0 }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_visual_diff",
            "description": "Compare a baseline PNG against a PNG file or live frame (auto-masking status bar) with optional magenta diff JPEG. Do not use for manifest QA (`iosmux_qa`) or AX checks (`iosmux_assert`). Returns JSON diff stats + optional JPEG; omits `current_path` to capture live.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "baseline_path": { "type": "string", "minLength": 1 },
                    "current_path": { "type": "string", "minLength": 1 },
                    "device_id": { "type": "string", "minLength": 1 },
                    "tolerance": { "type": "integer", "minimum": 0, "maximum": 255, "default": 8 },
                    "threshold_pct": { "type": "number", "minimum": 0.0, "maximum": 100.0, "default": 0.2 },
                    "mask_status_bar": { "type": "boolean", "default": true },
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
                    "diff_out_path": { "type": "string", "minLength": 1 },
                    "resize_to_baseline": { "type": "boolean", "default": false, "description": "Resize candidate image to match baseline dimensions." },
                    "include_image": { "type": "boolean", "default": true },
                    "max_dim": { "type": "integer", "minimum": 64, "maximum": 2160, "default": 720 }
                },
                "required": ["baseline_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_saved",
            "description": "Manage `x86sim` reflink snapshots (`list`, `save`, `restore`, `delete`) and device pruning (`device_list`, `device_prune`). Do not use for host VM snapshots (`iosmux_host_lifecycle`) or simbox worlds (`iosmux_simbox`). Returns JSON snapshot/device output; `device_prune` defaults to `dry_run=true`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["list", "save", "restore", "delete", "device_list", "device_prune"]
                    },
                    "name": { "type": "string", "minLength": 1 },
                    "phone": { "type": "string", "minLength": 1 },
                    "sizes": { "type": "boolean", "default": true },
                    "force": { "type": "boolean", "default": false },
                    "dry_run": { "type": "boolean", "default": true }
                },
                "required": ["action"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_crawl",
            "description": "Autonomously explore an iOS app with AX+dHash deduplication, alert dismissal, and HIG/WCAG/blank audits. Do not use for scripted E2E flows (`iosmux_flow`) or single-screen audits (`iosmux_audit`). Returns JSON `{report, mermaid, html_path}`; mutates app up to `max_steps`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "bundle_id": { "type": "string", "minLength": 1 },
                    "out_dir": { "type": "string", "minLength": 1 },
                    "max_steps": { "type": "integer", "minimum": 1, "maximum": 500, "default": 15 },
                    "max_screens": { "type": "integer", "minimum": 1, "maximum": 200, "default": 10 },
                    "allow_destructive": { "type": "boolean", "default": false, "description": "Allow tapping buttons labeled delete/remove/sign out." }
                },
                "required": ["bundle_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_flow",
            "description": "Run a declarative UI flow from `flow_path` (TOML/JSON) or inline `flow` with vars, JUnit export, or `shrink=true` ddmin minimization. Do not use for ad-hoc batches (`iosmux_batch`) or Maestro conversion (`iosmux_maestro`). Returns JSON flow/shrink report; requires `flow_path` or `flow`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "flow_path": { "type": "string", "minLength": 1 },
                    "flow": {
                        "type": "object",
                        "properties": {
                            "name": { "type": "string", "minLength": 1 },
                            "bundle_id": { "type": "string", "minLength": 1 },
                            "vars": {
                                "type": "object",
                                "additionalProperties": { "type": "string" }
                            },
                            "steps": {
                                "type": "array",
                                "minItems": 1,
                                "items": flow_step_schema
                            }
                        },
                        "required": ["name", "steps"],
                        "additionalProperties": false
                    },
                    "vars": {
                        "type": "object",
                        "additionalProperties": { "type": "string" }
                    },
                    "artifacts_dir": { "type": "string", "minLength": 1 },
                    "junit_path": { "type": "string", "minLength": 1 },
                    "shrink": { "type": "boolean", "default": false, "description": "Run ddmin delta-debugging to produce a minimal failing reproducer." },
                    "keep_prefix": { "type": "integer", "minimum": 0, "maximum": 100, "default": 1 },
                    "max_attempts": { "type": "integer", "minimum": 1, "maximum": 500, "default": 40 },
                    "reset_bundle_id": { "type": "string", "minLength": 1 },
                    "out_toml": { "type": "string", "minLength": 1 }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_session",
            "description": "Read, set, or clear session defaults (`device_id`, `bundle_id`) and manage TTL leases (`lease_list`, `lease_acquire`, `lease_release`). Do not use to discover devices (`iosmux_devices`) or renew/prune leases (`iosmux_lease`). Returns JSON `{ok, device_id, bundle_id}` or lease info.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["get", "set", "clear", "release", "lease_list", "lease_acquire", "lease_release"],
                        "default": "get"
                    },
                    "session_id": { "type": "string", "minLength": 1 },
                    "record_path": { "type": "string", "minLength": 1 },
                    "device_id": { "type": "string", "minLength": 1 },
                    "bundle_id": { "type": "string", "minLength": 1 },
                    "target": { "type": "string", "minLength": 1, "description": "Device ID or lease ID for lease_release." },
                    "driver": { "type": "string", "enum": ["sim", "x86sim", "fleet", "vphone", "usb"] },
                    "kind": { "type": "string", "minLength": 1 },
                    "owner": { "type": "string", "minLength": 1 },
                    "ttl_secs": { "type": "integer", "minimum": 10, "maximum": 86400, "default": 600 },
                    "wait_secs": { "type": "integer", "minimum": 0, "maximum": 3600, "default": 0 },
                    "note": { "type": "string" },
                    "force": { "type": "boolean", "default": false }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_defaults",
            "description": "Read, write, or delete keys in an app's sandbox `UserDefaults` plist. Do not use for system settings (`iosmux_env`) or file transfers (`iosmux_system`). Returns JSON `{ok, device_id, bundle_id, defaults|action}`; requires `bundle_id` (or session default), `write` needs `key`+`value`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "bundle_id": { "type": "string", "minLength": 1 },
                    "action": { "type": "string", "enum": ["read", "write", "delete"], "default": "read", "description": "UserDefaults operation." },
                    "key": { "type": "string", "minLength": 1 },
                    "value": { "type": "string" },
                    "value_type": { "type": "string", "enum": ["string", "int", "float", "bool"] }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_condition",
            "description": "Apply or reset device network, thermal, or low-power conditions (`network_3g`, `network_loss100`, `thermal_*`, `low_power_*`, `reset`). Do not use to mock HTTP (`iosmux_network`/`iosmux_proxy`) or set locale/GPS (`iosmux_env`). Returns JSON `{ok, device_id, condition}`; persists until `reset`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "condition": {
                        "type": "string",
                        "enum": [
                            "network_3g", "network_lte", "network_very_bad", "network_loss100",
                            "network_wifi", "thermal_fair", "thermal_serious", "thermal_critical",
                            "low_power_on", "low_power_off", "reset"
                        ]
                    }
                },
                "required": ["condition"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_launch_bench",
            "description": "Benchmark zero-SDK cold app launch TTID and TTFD across `runs` iterations (1..20, default 3). Do not use for FPS/jank (`iosmux_perf`) or single launch (`iosmux_exec` `open`). Returns JSON latency distribution (`min`, `p50`, `p95`, `max`); restarts app `runs` times.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "bundle_id": { "type": "string", "minLength": 1 },
                    "runs": { "type": "integer", "minimum": 1, "maximum": 20, "default": 3 },
                    "timeout_secs": { "type": "integer", "minimum": 3, "maximum": 120, "default": 20 }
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
