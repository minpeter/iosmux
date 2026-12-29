use std::collections::HashMap;
use std::sync::OnceLock;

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

struct CachedToolCatalog {
    tools: Vec<Value>,
    index: HashMap<String, usize>,
}

static CACHED_TOOL_CATALOG: OnceLock<CachedToolCatalog> = OnceLock::new();

fn cached_catalog() -> &'static CachedToolCatalog {
    CACHED_TOOL_CATALOG.get_or_init(|| {
        let raw = tool_schemas();
        let mut items = raw.as_array().cloned().unwrap_or_default();
        let mut index = HashMap::with_capacity(items.len());
        for (i, item) in items.iter_mut().enumerate() {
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
            if let Some(name) = item.get("name").and_then(Value::as_str) {
                index.insert(name.to_string(), i);
            }
        }
        CachedToolCatalog {
            tools: items,
            index,
        }
    })
}

/// Borrow the cached slice of all 49 canonicalized tool definitions without cloning.
pub fn all_tool_definitions_slice() -> &'static [Value] {
    &cached_catalog().tools
}

/// Look up a cached canonical tool definition by exact published name in O(1).
pub fn tool_schema_ref(name: &str) -> Option<&'static Value> {
    let cat = cached_catalog();
    cat.index.get(name).and_then(|&idx| cat.tools.get(idx))
}

/// Look up a single canonical tool definition (including annotations) by exact published name.
pub fn tool_schema_by_name(name: &str) -> Option<Value> {
    tool_schema_ref(name).cloned()
}

/// Return all 49 canonicalized tool definitions with behavior annotations attached.
pub fn all_tool_definitions() -> Vec<Value> {
    cached_catalog().tools.clone()
}

/// Semantic source schemas for all 49 published `iosmux_*` MCP tools.
///
/// Every tool follows the 8 fast-path rules:
/// - Object root; genuine no-argument tools use `{"type":"object","additionalProperties":false}`.
/// - Explicit `additionalProperties: false` on closed objects; explicit value schemas on open maps.
/// - Honest `required` (omitting `device_id` on session-defaulted tools and defaulted `action` fields).
/// - Single schema-valued `items` on every array; no bare boolean schemas; no unresolved `$ref`.
/// - Concise 1-sentence descriptions with clear action/parameter scope.
pub fn tool_schemas() -> Value {
    let tap_target_obj = json!({
        "type": "object",
        "properties": {
            "ref_id": { "type": "string", "minLength": 1, "description": "Element ref (e.g. @e6)." },
            "text": { "type": "string", "minLength": 1, "description": "Visible label text." },
            "x": { "type": "number", "minimum": 0 },
            "y": { "type": "number", "minimum": 0 }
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
                ]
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
            "op": { "type": "string", "minLength": 1, "description": "Flow op (e.g. prepare, install, trust_cert, open, tap, type, assert, wait_for, screenshot, park)." },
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
            "target": { "type": "string" },
            "out_path": { "type": "string" },
            "max_errors": { "type": "integer", "minimum": 0 },
            "terminate_existing": { "type": "boolean" },
            "args": { "type": "array", "items": { "type": "string" } },
            "env": { "type": "object", "additionalProperties": { "type": "string" } },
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
            "description": "List Apple devices, run driver health checks (`doctor`), rank targets (`route`), or probe tools (`ecosystem`).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["devices", "list", "doctor", "route", "ecosystem"],
                        "default": "devices"
                    },
                    "target": {
                        "type": "string",
                        "minLength": 1,
                        "description": "App path or bundle ID (required for route)."
                    },
                    "form_factors": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 }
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
            "description": "Build, route, lease, install, launch, and capture initial AX and screenshot for an Apple app target.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {
                        "type": "string",
                        "minLength": 1
                    },
                    "device_id": {
                        "type": "string",
                        "minLength": 1
                    },
                    "form_factors": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 }
                    },
                    "mode": {
                        "type": "string",
                        "enum": ["run", "preview", "plan"],
                        "default": "run"
                    },
                    "build_host": {
                        "type": "string",
                        "minLength": 1
                    },
                    "build_backend": {
                        "type": "string",
                        "enum": ["auto", "paron", "xcodebuild"],
                        "default": "auto"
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
                        "description": "Launch a managed preview service (true or backend name)."
                    },
                    "start_preview": {
                        "type": "boolean",
                        "description": "Also spawn a managed `peek dev` service in preview mode."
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
            "description": "Start, list, stop, probe, or tail logs for managed preview services (`serve-sim`, `tapflow`, `peek`, `webkit`, `x86sim-hub`).",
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
            "description": "Run live concurrent health probes across all configured iOS drivers and local host/toolchain preflight checks.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_host_status",
            "description": "Probe live VM/container power state and SSH readiness for configured `[hosts.*]` providers.",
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
            "description": "Start, park, stop, snapshot, rollback, clone, or inspect locks on a configured host VM.",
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
            "description": "Manage cross-driver TTL device leases (`list`, `acquire`, `renew`, `release`, `prune`).",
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
            "description": "Inspect `.app`/`.ipa` Mach-O slices, pack/unpack bundles, or plan/execute signing, archive, and ship pipelines.",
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
                    "p12_password_env": { "type": "string", "minLength": 1, "description": "Env var name holding the .p12 password." },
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
                    "execute": { "type": "boolean", "default": false, "description": "Execute ship/archive instead of dry-run." }
                },
                "required": ["path"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_farm",
            "description": "Invoke physical USB farm tools (`usbip`, `uhubctl`, `pymobiledevice3`, `devicectl`, WDA, `go-ios`, `maestro-runner`).",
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
            "description": "Start, stop, or inspect per-lane `mitmdump` HTTP proxy sidecars for mocking and traffic capture.",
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
                                "delay_ms": { "type": "integer", "minimum": 0, "maximum": 60000 },
                                "jitter_ms": { "type": "integer", "minimum": 0, "maximum": 60000 },
                                "drop_probability": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                                "reset_connection": { "type": "boolean", "default": false }
                            },
                            "required": ["url_pattern"],
                            "additionalProperties": false
                        }
                    },
                    "record_flows_path": { "type": "string", "minLength": 1 },
                    "hardump_path": { "type": "string", "minLength": 1 },
                    "http3": { "type": "boolean" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_maestro",
            "description": "Convert Maestro YAML flows to iosmux Flow TOML (`import`) or export iosmux flows to Maestro YAML (`export`).",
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
            "description": "Run `simbox` v0.5.0 deterministic world commands (`status`, `doctor`, `setup`, `start`, `stop`, `snap`, `fork`, `verify`, `diff`, `chaos`, `equiv`, `shrink`, `bisect`, `recover_staging`, `play`, `driver`, `raw`).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": [
                            "status",
                            "doctor",
                            "setup",
                            "start",
                            "stop",
                            "snap",
                            "fork",
                            "verify",
                            "diff",
                            "chaos",
                            "equiv",
                            "shrink",
                            "bisect",
                            "recover_staging",
                            "play",
                            "driver",
                            "raw"
                        ],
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
                    "epoch_ms": { "type": "integer", "minimum": 0 },
                    "label": { "type": "string", "minLength": 1 },
                    "world": { "type": "string", "minLength": 1 },
                    "before": { "type": "string", "minLength": 1 },
                    "spec": { "type": "string", "minLength": 1 },
                    "spec_sha256": { "type": "string", "minLength": 1 },
                    "world_a": { "type": "string", "minLength": 1 },
                    "world_b": { "type": "string", "minLength": 1 },
                    "good_world": { "type": "string", "minLength": 1 },
                    "bad_world": { "type": "string", "minLength": 1 },
                    "trace": { "type": "string", "minLength": 1 },
                    "driver_action": {
                        "type": "string",
                        "enum": ["probe", "devices", "capture", "restore", "reconcile"]
                    },
                    "args": { "type": "array", "items": { "type": "string" } }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_ecosystem",
            "description": "Probe installed Apple/iOS ecosystem CLI tools (`xtool`, `peek`, `simless`, `simbox`, `go-ios`, `lume`, etc.) across hosts.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_xtool",
            "description": "Run the Linux-native SwiftPM iOS builder/deployer (`xtool`) subcommands without macOS.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "minLength": 1, "default": "status", "description": "`status`, `raw`, or an xtool subcommand." },
                    "cwd": { "type": "string", "minLength": 1 },
                    "args": { "type": "array", "items": { "type": "string" } }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_preview",
            "description": "Plan, run, or spawn SwiftUI/simulator preview or WebKit CDP bridge commands (`simless`, `xcode-mcp`, `prefire`, `peek`, `serve-sim`, `tapflow`, `x86sim-hub`, `webkit`).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "backend": {
                        "type": "string",
                        "enum": ["x86sim-hub", "peek", "simless", "xcode-mcp", "prefire", "serve-sim", "tapflow", "webkit"],
                        "default": "x86sim-hub"
                    },
                    "port": { "type": "integer", "minimum": 1, "maximum": 65435, "default": 7380 },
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
            "description": "Run `@swmansion/argent` CLI commands (`doctor`, `tools`, `run`, `e2e`, `server`) out-of-process.",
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
            "description": "List Apple simulator runtimes, fetch a build, or pair Watch and iPhone via `x86sim`.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["list", "fetch", "pair"], "default": "list" },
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
            "description": "Rank and select the best configured iOS driver(s) for an `.ipa`, `.app`, project path, or bundle ID.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": { "type": "string", "minLength": 1, "description": "App target path, git URL, or bundle ID." },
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
            "description": "Capture the device AX tree (`@eN` refs, rev, occlusion) and an optional cropped, deduplicated, or annotated JPEG screenshot.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "format": { "type": "string", "enum": ["compact", "diff", "json"], "default": "compact" },
                    "diff": { "type": "boolean", "default": false },
                    "force_full": { "type": "boolean", "default": false, "description": "Bypass unchanged-screen and image dedup short-circuits." },
                    "interactive_only": { "type": "boolean", "default": false },
                    "max_nodes": { "type": "integer", "minimum": 1, "maximum": 2000 },
                    "include_image": { "type": "boolean", "default": false },
                    "annotate": { "type": "boolean", "default": false },
                    "dedup_image": { "type": "boolean", "default": true, "description": "Omit unchanged JPEG payloads within session streak/TTL caps." },
                    "clip": {
                        "type": "object",
                        "description": "Optional screen-point crop region for screenshot capture.",
                        "properties": {
                            "x": { "type": "number", "minimum": 0 },
                            "y": { "type": "number", "minimum": 0 },
                            "width": { "type": "number", "exclusiveMinimum": 0 },
                            "height": { "type": "number", "exclusiveMinimum": 0 }
                        },
                        "required": ["x", "y", "width", "height"],
                        "additionalProperties": false
                    },
                    "max_dim": { "type": "integer", "minimum": 64, "maximum": 2160, "default": 720 }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_tap",
            "description": "Tap a UI element by `@eN` `ref_id`, visible `text`, or `(x, y)` coordinates, with optional settle and AX diff.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "ref_id": { "type": "string", "minLength": 1, "description": "Element ref (e.g. @e6)." },
                    "text": { "type": "string", "minLength": 1, "description": "Visible label or role:label query." },
                    "x": { "type": "number", "minimum": 0 },
                    "y": { "type": "number", "minimum": 0 },
                    "settle": { "type": "boolean", "default": false },
                    "return_diff": { "type": "boolean", "default": false, "description": "Return compact AX diff after tapping." }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_type",
            "description": "Type text into the focused iOS input field (redacted when `secret=true`), with optional settle and AX diff.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "text": { "type": "string" },
                    "secret": { "type": "boolean", "default": false, "description": "Redact text from logs and recordings." },
                    "settle": { "type": "boolean", "default": false },
                    "return_diff": { "type": "boolean", "default": false, "description": "Return compact AX diff after typing." }
                },
                "required": ["text"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_key",
            "description": "Send a single navigation or keyboard key (`home`, `back`, `enter`, `escape`, `delete`, `tab`), with optional settle and AX diff.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "key": { "type": "string", "minLength": 1 },
                    "settle": { "type": "boolean", "default": false },
                    "return_diff": { "type": "boolean", "default": false, "description": "Return compact AX diff after key press." }
                },
                "required": ["key"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_scroll",
            "description": "Scroll the viewport `up`, `down`, `left`, or `right` by viewport fraction `ratio` (default 0.55), with optional settle and AX diff.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "direction": { "type": "string", "enum": ["up", "down", "left", "right"] },
                    "ratio": { "type": "number", "minimum": 0.05, "maximum": 1.0, "default": 0.55 },
                    "settle": { "type": "boolean", "default": false },
                    "return_diff": { "type": "boolean", "default": false, "description": "Return compact AX diff after scrolling." }
                },
                "required": ["direction"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_open_url",
            "description": "Open an HTTP/HTTPS URL or custom app deep link on the target iOS device.",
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
            "description": "Wait until on-screen UI animations settle via frame diffing or driver settle checks.",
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
            "description": "Poll the AX tree until `text` or `screen_id` appears (or disappears when `gone=true`).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "text": { "type": "string", "minLength": 1, "description": "Substring to match in AX label or value." },
                    "screen_id": { "type": "string", "minLength": 1, "description": "Substring to match in screen_identity." },
                    "gone": { "type": "boolean", "default": false, "description": "Wait for condition to disappear." },
                    "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 120, "default": 15 },
                    "poll_ms": { "type": "integer", "minimum": 50, "maximum": 5000, "default": 300 }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_assert",
            "description": "Run immediate deterministic AX assertions (`contains`, `not_contains`, `not_occluded`, `screen_id`).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "contains": { "type": "array", "items": { "type": "string", "minLength": 1 } },
                    "not_contains": { "type": "array", "items": { "type": "string", "minLength": 1 } },
                    "not_occluded": { "type": "array", "items": { "type": "string", "minLength": 1 } },
                    "screen_id": { "type": "string", "minLength": 1 },
                    "strict": { "type": "boolean", "default": true }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_batch",
            "description": "Execute an ordered sequence of UI steps in one turn with an optional final AX/JPEG observation.",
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
            "description": "Manage warm `x86sim` pools (`status`, `up`, `take`, `release`, `down`, `ksm`) and macOS `ephemeral_*` CoW clones.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["status", "up", "take", "release", "down", "ksm", "ephemeral_checkout", "ephemeral_checkin", "ephemeral_list", "ephemeral_gc", "ephemeral_evict_warm"] },
                    "pool": { "type": "string", "minLength": 1, "default": "default" },
                    "count": { "type": "integer", "minimum": 1, "maximum": 64, "default": 2 },
                    "preset": { "type": "string", "minLength": 1, "default": "fast" },
                    "freeze": { "type": "string", "minLength": 1, "default": "auto" },
                    "ttl": { "type": "integer", "minimum": 10, "maximum": 86400, "default": 1800 },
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
                    "reconcile_orphans": { "type": "boolean", "default": false },
                    "app_affinity": { "type": "string", "minLength": 1 },
                    "warm_idle_secs": { "type": "integer", "minimum": 0, "maximum": 86400 },
                    "installed_apps": { "type": "array", "items": { "type": "string", "minLength": 1 } },
                    "max_evict": { "type": "integer", "minimum": 0, "maximum": 64 }
                },
                "required": ["action"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_build",
            "description": "Run a Phase-A lock-guarded shell build on a host with `IOSMUX_BUILD_JOBS` concurrency control.",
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
            "description": "Fetch recent device console/syslog lines, optionally filtered by `bundle_id`.",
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
            "description": "Recover a wedged SpringBoard, `backboardd`, or device bridge tunnel without rebooting the host VM.",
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
            "description": "Run parallel visual QA checks on a capture manifest JSON (popups, blanks, duplicates, missing icons).",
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
            "description": "Run low-level driver actions (`prepare`, `install`, `open`, `terminate`, `screenshot`, `appearance`, `trust_cert`, `alert`, `clipboard_*`, `ax_action`, `park`, `stop`).",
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
                            "appearance", "trust_cert", "clipboard_get", "clipboard_set",
                            "alert", "ax_action", "park", "stop"
                        ]
                    },
                    "target": { "type": "string", "minLength": 1 },
                    "bundle_id": { "type": "string", "minLength": 1 },
                    "launch_args": { "type": "array", "items": { "type": "string" } },
                    "env": { "type": "object", "additionalProperties": { "type": "string" } },
                    "terminate_existing": { "type": "boolean", "default": false },
                    "format": { "type": "string", "enum": ["compact", "diff", "json"] },
                    "ref_id": { "type": "string", "minLength": 1 },
                    "text": { "type": "string" },
                    "secret": { "type": "boolean", "default": false },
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
            "description": "Perform touch gestures (`long_press`, `drag`, `pinch`), `set_value`, `fill_form`, `rotate`, or `hardware` buttons.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "action": {
                        "type": "string",
                        "enum": ["long_press", "drag", "pinch", "set_value", "fill_form", "rotate", "hardware"]
                    },
                    "ref_id": { "type": "string", "minLength": 1 },
                    "text": { "type": "string", "minLength": 1 },
                    "x": { "type": "number", "minimum": 0 },
                    "y": { "type": "number", "minimum": 0 },
                    "from": tap_target_obj,
                    "to": {
                        "type": "object",
                        "properties": {
                            "ref_id": { "type": "string", "minLength": 1 },
                            "text": { "type": "string", "minLength": 1 },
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
                    "secret": { "type": "boolean", "default": false },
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
            "description": "Configure device appearance, Dynamic Type, a11y toggles, locale/timezone, status bar, GPS, TCC privacy, or keychain reset.",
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
                    "keychain_reset": { "type": "boolean", "default": false }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_system",
            "description": "Control OS and app lifecycle (biometrics, APNs push, clipboard, media, file transfer, uninstall, apps, launch, crashes, video).",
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
                    "text": { "type": "string" },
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
            "description": "Capture in-app URLSession HTTP traffic and manage zero-proxy mock rules (`capture`, `log`, `clear`, `mock_*`).",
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
            "description": "Inject virtual sensor inputs (`camera`, `motion`, `nfc`, `bluetooth`, `bg_task`, `audio_record`, `haptics`).",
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
            "description": "Run a live iOS accessibility audit (touch targets, VoiceOver labels, duplicates, occlusion, optional Dynamic Type).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "dynamic_type": { "type": "boolean", "default": false }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_perf",
            "description": "Profile real-time display frame delivery (FPS, p50/p90/p99 frame gaps, and >33ms jank).",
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
            "description": "Compare a baseline PNG against a PNG file or live device frame with optional diff overlay JPEG.",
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
                        "description": "Exclusion rects as \"x,y,w,h\" or {x,y,w,h}.",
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
                    "resize_to_baseline": { "type": "boolean", "default": false },
                    "include_image": { "type": "boolean", "default": true },
                    "max_dim": { "type": "integer", "minimum": 64, "maximum": 2160, "default": 720 }
                },
                "required": ["baseline_path"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_saved",
            "description": "Manage `x86sim` reflink snapshots (`list`, `save`, `restore`, `delete`) and device pruning (`device_list`, `device_prune`).",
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
            "description": "Autonomously explore an iOS app with AX+dHash deduplication, alert dismissal, and HIG/WCAG/blank audits.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "bundle_id": { "type": "string", "minLength": 1 },
                    "out_dir": { "type": "string", "minLength": 1 },
                    "max_steps": { "type": "integer", "minimum": 1, "maximum": 500, "default": 15 },
                    "max_screens": { "type": "integer", "minimum": 1, "maximum": 200, "default": 10 },
                    "allow_destructive": { "type": "boolean", "default": false }
                },
                "required": ["bundle_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_flow",
            "description": "Run a declarative UI flow (`flow_path` or inline `flow`) with vars, JUnit export, or `shrink=true` ddmin minimization.",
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
                    "shrink": { "type": "boolean", "default": false, "description": "Minimize failing flow via ddmin." },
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
            "description": "Manage session defaults (`device_id`, `bundle_id`), session-scoped TTL leases, and dynamic `tool_groups` disclosure.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["get", "set", "clear", "release", "lease_list", "lease_acquire", "lease_release", "tool_groups"],
                        "default": "get"
                    },
                    "session_id": { "type": "string", "minLength": 1 },
                    "record_path": { "type": "string", "minLength": 1 },
                    "device_id": { "type": "string", "minLength": 1 },
                    "bundle_id": { "type": "string", "minLength": 1 },
                    "target": { "type": "string", "minLength": 1 },
                    "driver": { "type": "string", "enum": ["sim", "x86sim", "fleet", "vphone", "usb"] },
                    "kind": { "type": "string", "minLength": 1 },
                    "owner": { "type": "string", "minLength": 1 },
                    "ttl_secs": { "type": "integer", "minimum": 10, "maximum": 86400, "default": 600 },
                    "wait_secs": { "type": "integer", "minimum": 0, "maximum": 3600, "default": 0 },
                    "note": { "type": "string" },
                    "force": { "type": "boolean", "default": false },
                    "tool_groups": {
                        "type": "array",
                        "items": {
                            "type": "string",
                            "enum": ["agent", "core", "qa", "flow", "system", "session", "all"]
                        },
                        "description": "Tool groups for action=tool_groups."
                    },
                    "tool_groups_mode": {
                        "type": "string",
                        "enum": ["get", "add", "remove", "set", "reset"],
                        "description": "Defaults to `get` when `tool_groups` is omitted, or `set` when supplied."
                    }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_defaults",
            "description": "Read, write, or delete keys in an app's sandbox `UserDefaults` plist.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device_id": { "type": "string", "minLength": 1 },
                    "bundle_id": { "type": "string", "minLength": 1 },
                    "action": { "type": "string", "enum": ["read", "write", "delete"], "default": "read" },
                    "key": { "type": "string", "minLength": 1 },
                    "value": { "type": "string" },
                    "value_type": { "type": "string", "enum": ["string", "int", "float", "bool"] }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "iosmux_condition",
            "description": "Apply or reset simulated network, thermal, or low-power device conditions.",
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
            "description": "Benchmark zero-SDK cold app launch TTID and TTFD latency across repeated runs.",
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
        // Strictly read-only inspection / observation / assertions / profiling / conversion
        "iosmux_devices" | "iosmux_doctor" | "iosmux_host_status" | "iosmux_ecosystem"
        | "iosmux_route" | "iosmux_observe" | "iosmux_wait_still" | "iosmux_wait_for"
        | "iosmux_assert" | "iosmux_logs" | "iosmux_perf" | "iosmux_visual_diff"
        | "iosmux_maestro" => (true, false, true, false),
        // Potentially destructive or irreversible host/device/file mutations
        "iosmux_host_lifecycle"
        | "iosmux_system"
        | "iosmux_saved"
        | "iosmux_qa"
        | "iosmux_defaults"
        | "iosmux_pool" => (false, true, false, false),
        // Idempotent environment setter with optional destructive keychain_reset
        "iosmux_env" => (false, true, true, false),
        // Idempotent environment/session state setters
        "iosmux_session" | "iosmux_condition" | "iosmux_lease" => (false, false, true, false),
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
