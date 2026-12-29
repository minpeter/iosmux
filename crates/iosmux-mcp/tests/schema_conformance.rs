use std::collections::BTreeSet;
use std::sync::Arc;

use iosmux_core::{IosmuxConfig, TaskRouter};
use iosmux_mcp::schema::{
    AGENT_CATALOG_BYTE_LIMIT, CODEX_COMPACTION_LIMIT_BYTES, FULL_CATALOG_BYTE_LIMIT,
    all_tool_definitions, canonical_json_string, canonicalize_json, definition_fingerprint,
    evaluate_catalog_budget, tool_schema_by_name,
};
use iosmux_mcp::validator::{
    ErrorCode, classify_runtime_error, sanitize_error_text, truncate_echo, validate_tool_arguments,
};
use iosmux_mcp::{AGENT_CORE_TOOLS, McpProfile, McpServer};
use serde_json::{Value, json};

fn make_server(profile: McpProfile) -> McpServer {
    let router = Arc::new(TaskRouter::new(vec![]));
    McpServer::new(IosmuxConfig::default(), router).with_profile(profile)
}

fn walk_schema<F: FnMut(&Value, &str)>(node: &Value, path: &str, f: &mut F) {
    f(node, path);
    if let Some(obj) = node.as_object() {
        if let Some(props) = obj.get("properties").and_then(Value::as_object) {
            for (k, v) in props {
                walk_schema(v, &format!("{path}.properties.{k}"), f);
            }
        }
        if let Some(items) = obj.get("items") {
            walk_schema(items, &format!("{path}.items"), f);
        }
        if let Some(addl) = obj.get("additionalProperties")
            && addl.is_object()
        {
            walk_schema(addl, &format!("{path}.additionalProperties"), f);
        }
        for key in ["anyOf", "oneOf", "allOf"] {
            if let Some(arr) = obj.get(key).and_then(Value::as_array) {
                for (i, v) in arr.iter().enumerate() {
                    walk_schema(v, &format!("{path}.{key}[{i}]"), f);
                }
            }
        }
    }
}

#[test]
fn published_tool_names_stable_and_hygienic() {
    let tools = all_tool_definitions();
    assert_eq!(tools.len(), 49, "expected all 49 published iosmux_* tools");

    let mut seen = BTreeSet::new();
    for tool in &tools {
        let name = tool["name"].as_str().expect("tool name must be string");
        assert!(name.starts_with("iosmux_"), "unexpected prefix: {name}");
        assert!(
            name.len() <= 64
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'),
            "invalid tool name charset/len: {name}"
        );
        assert!(seen.insert(name.to_string()), "duplicate tool name: {name}");

        let desc = tool["description"]
            .as_str()
            .expect("tool description must be string");
        assert!(
            desc.len() >= 20 && desc.len() <= 240,
            "description length out of concise bounds (20..=240) for {name}: {} chars",
            desc.len()
        );
    }

    for core in AGENT_CORE_TOOLS {
        assert!(seen.contains(core), "missing Agent core tool {core}");
    }
}

#[test]
fn every_tool_satisfies_schema_hygiene_and_strict_mcp_conformance() {
    let tools = all_tool_definitions();

    for tool in &tools {
        let name = tool["name"].as_str().unwrap();
        let schema = &tool["inputSchema"];
        assert_eq!(
            schema.get("type").and_then(Value::as_str),
            Some("object"),
            "{name}: root must be object"
        );

        // Genuine no-argument shape (C01)
        if matches!(name, "iosmux_doctor" | "iosmux_ecosystem") {
            assert_eq!(
                canonical_json_string(schema),
                r#"{"additionalProperties":false,"properties":{},"type":"object"}"#,
                "{name}: no-arg tool must use exact closed empty object without dummy properties"
            );
        }

        // Deep walk invariants
        walk_schema(schema, name, &mut |node, path| {
            assert!(!node.is_boolean(), "{path}: bare boolean schema disallowed");
            if let Some(obj) = node.as_object() {
                if let Some(addl) = obj.get("additionalProperties") {
                    assert!(
                        addl == &Value::Bool(false) || addl.is_object(),
                        "{path}: additionalProperties must be false or schema object, got {addl}"
                    );
                }
                if obj.get("type").and_then(Value::as_str) == Some("array") {
                    assert!(
                        obj.get("items").is_some_and(Value::is_object),
                        "{path}: array must declare single schema-valued `items`"
                    );
                }
                if obj.get("type").and_then(Value::as_str) == Some("object") {
                    assert!(
                        obj.contains_key("additionalProperties"),
                        "{path}: object must explicitly declare additionalProperties policy"
                    );
                }
                // No untyped properties without type / anyOf / oneOf / $ref / const / enum
                if path.contains(".properties.") && !path.ends_with(".additionalProperties") {
                    let has_shape = obj.contains_key("type")
                        || obj.contains_key("anyOf")
                        || obj.contains_key("oneOf")
                        || obj.contains_key("$ref")
                        || obj.contains_key("const")
                        || obj.contains_key("enum");
                    assert!(has_shape, "{path}: property lacks explicit type or union");
                }
                if let Some(req) = obj.get("required").and_then(Value::as_array) {
                    let props = obj.get("properties").and_then(Value::as_object);
                    let mut uniq = BTreeSet::new();
                    for r in req {
                        let rk = r.as_str().expect("required item must be string");
                        assert!(uniq.insert(rk), "{path}: duplicate required key {rk}");
                        assert!(
                            props.is_some_and(|p| p.contains_key(rk)),
                            "{path}: required key {rk} missing from properties"
                        );
                    }
                }
                assert!(
                    !obj.contains_key("$ref") && !obj.contains_key("$id"),
                    "{path}: unexpected unresolved $ref/$id in published tool"
                );
            }
        });
    }
}

#[test]
fn host_compaction_and_catalog_wide_budgets_pass() {
    let full_tools = all_tool_definitions();
    let full_budget = evaluate_catalog_budget(&full_tools, FULL_CATALOG_BYTE_LIMIT);
    assert!(
        full_budget.within_budget,
        "Full catalog exceeded budget: {full_budget:?}"
    );
    assert!(
        full_budget.max_input_schema_bytes <= CODEX_COMPACTION_LIMIT_BYTES,
        "tool {} ({} bytes) exceeds Codex {} byte compaction limit",
        full_budget.max_input_schema_tool,
        full_budget.max_input_schema_bytes,
        CODEX_COMPACTION_LIMIT_BYTES
    );

    let agent_srv = make_server(McpProfile::Agent);
    let agent_tools = agent_srv.export_tools_json().as_array().cloned().unwrap();
    assert_eq!(agent_tools.len(), 15);
    let agent_budget = evaluate_catalog_budget(&agent_tools, AGENT_CATALOG_BYTE_LIMIT);
    assert!(
        agent_budget.within_budget,
        "Agent catalog exceeded budget: {agent_budget:?}"
    );
}

#[tokio::test]
async fn tools_list_serialization_is_byte_identical_and_tofu_pins_annotations() {
    let srv = make_server(McpProfile::Full);
    let r1 = srv
        .handle_message(json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}))
        .await
        .unwrap();
    let r2 = srv
        .handle_message(json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}))
        .await
        .unwrap();

    let b1 = serde_json::to_string(&r1).unwrap();
    let b2 = serde_json::to_string(&r2).unwrap();
    assert_eq!(b1, b2, "repeated tools/list must be byte-identical (C35)");

    // Shuffled object keys canonicalize to the exact same bytes (C31)
    let a = json!({"z": 1, "a": {"d": true, "b": 2}});
    let b = json!({"a": {"b": 2, "d": true}, "z": 1});
    assert_eq!(canonical_json_string(&a), canonical_json_string(&b));
    assert_eq!(canonicalize_json(&a), canonicalize_json(&b));

    // C32: flipping readOnlyHint / destructiveHint without changing description alters TOFU hash
    let obs = tool_schema_by_name("iosmux_observe").unwrap();
    let mut poisoned = obs.clone();
    poisoned["annotations"]["destructiveHint"] = Value::Bool(true);
    assert_ne!(
        definition_fingerprint(&obs),
        definition_fingerprint(&poisoned),
        "TOFU definition fingerprint must detect annotation-only rug pulls (C32)"
    );
}

#[tokio::test]
async fn runtime_validator_and_actionable_errors_enforce_source_contract() {
    let srv = make_server(McpProfile::Full);

    // 1. Unknown tool -> isError: true + UNKNOWN_TOOL + did_you_mean
    let unk = srv
        .handle_message(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "iosmux_obserbe", "arguments": {} }
        }))
        .await
        .unwrap();
    assert_eq!(unk["result"]["isError"], true);
    let unk_body: Value =
        serde_json::from_str(unk["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(unk_body["success"], false);
    assert_eq!(unk_body["error"]["code"], "UNKNOWN_TOOL");
    assert_eq!(unk_body["error"]["retryable"], true);
    assert!(
        unk_body["error"]["retry_hint"]
            .as_str()
            .unwrap()
            .contains("iosmux_observe")
    );

    // 2. Closed object rejects misspelled parameter with Did you mean suggestion
    let typo = srv
        .handle_message(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "iosmux_observe", "arguments": { "devce_id": "sim-1" } }
        }))
        .await
        .unwrap();
    assert_eq!(typo["result"]["isError"], true);
    let typo_body: Value =
        serde_json::from_str(typo["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(typo_body["error"]["code"], "VALIDATION_ERROR");
    assert!(
        typo_body["error"]["retry_hint"]
            .as_str()
            .unwrap()
            .contains("device_id")
    );

    // 3. No-arg tool rejects extra arguments
    let noarg_bad = srv
        .handle_message(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "iosmux_doctor", "arguments": { "unused": true } }
        }))
        .await
        .unwrap();
    assert_eq!(noarg_bad["result"]["isError"], true);
    let noarg_body: Value =
        serde_json::from_str(noarg_bad["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(noarg_body["error"]["code"], "VALIDATION_ERROR");
    assert!(
        noarg_body["error"]["retry_hint"]
            .as_str()
            .unwrap()
            .contains("takes no arguments")
    );

    // 4. Invalid enum returns allowed_values + did-you-mean
    let bad_enum = srv
        .handle_message(json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "iosmux_scroll", "arguments": { "direction": "dowm" } }
        }))
        .await
        .unwrap();
    assert_eq!(bad_enum["result"]["isError"], true);
    let enum_body: Value =
        serde_json::from_str(bad_enum["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(enum_body["error"]["code"], "VALIDATION_ERROR");
    assert!(
        enum_body["error"]["retry_hint"]
            .as_str()
            .unwrap()
            .contains("down")
    );

    // 5. C27 wire-valid, source-invalid: float for integer & out-of-range ratio rejected at runtime
    let bad_int = srv.validate_tool_call("iosmux_observe", &json!({"max_dim": 720.5}));
    assert!(bad_int.is_err());
    let bad_ratio =
        srv.validate_tool_call("iosmux_scroll", &json!({"direction": "down", "ratio": 2.5}));
    assert!(bad_ratio.is_err());

    // 6. C30 sanitization: strip ANSI & bidi overrides, truncate echoed values <= 40 chars
    let dirty =
        "\x1b[31mEVIL\x1b[0m\u{202E}hidden\u{200B}_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let clean = sanitize_error_text(dirty);
    assert!(!clean.contains('\x1b'));
    assert!(!clean.contains('\u{202E}'));
    assert!(!clean.contains('\u{200B}'));
    let echoed = truncate_echo(dirty);
    assert!(echoed.ends_with("..."));
    assert!(echoed.chars().count() <= 43);

    // 7. Runtime error classification assigns honest retryable & stable ErrorCode
    let nf = classify_runtime_error("iosmux_observe", "device `foo` not found");
    assert_eq!(nf.code, ErrorCode::NotFound);
    assert!(!nf.retryable);

    let to = classify_runtime_error("iosmux_wait_for", "wait_for timed out after 15s");
    assert_eq!(to.code, ErrorCode::UpstreamTimeout);
    assert!(to.retryable);

    // Timeout classification must take precedence over user-supplied text containing "Invalid" or "Not found".
    let to_invalid = classify_runtime_error(
        "iosmux_wait_for",
        "wait_for timed out after 15s waiting for text \"Invalid password\"",
    );
    assert_eq!(to_invalid.code, ErrorCode::UpstreamTimeout);
    assert!(to_invalid.retryable);

    let to_not_found = classify_runtime_error(
        "iosmux_wait_for",
        "wait_for timed out after 15s waiting for \"Page not found\"",
    );
    assert_eq!(to_not_found.code, ErrorCode::UpstreamTimeout);
}

#[tokio::test]
async fn hidden_tools_are_blocked_in_tools_call_under_agent_and_group_profiles() {
    // Agent profile hides `iosmux_host_lifecycle` and `iosmux_saved`
    let agent_srv = make_server(McpProfile::Agent);
    let resp = agent_srv
        .handle_message(json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "iosmux_host_lifecycle",
                "arguments": { "host": "macbox", "action": "stop" }
            }
        }))
        .await
        .unwrap();
    assert_eq!(resp["result"]["isError"], true);
    let body: Value =
        serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(body["error"]["code"], "AUTH_SCOPE_DENIED");
    assert_eq!(body["error"]["retryable"], false);

    // Group-filtered server hides tools outside the configured group
    let group_srv = make_server(McpProfile::Full).with_tool_groups(vec!["session".into()]);
    let hidden_call = group_srv
        .handle_message(json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "iosmux_saved",
                "arguments": { "action": "device_prune", "dry_run": false }
            }
        }))
        .await
        .unwrap();
    assert_eq!(hidden_call["result"]["isError"], true);
    let gbody: Value = serde_json::from_str(
        hidden_call["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(gbody["error"]["code"], "AUTH_SCOPE_DENIED");
}

#[test]
fn flow_and_batch_step_schemas_accept_valid_executor_fields_and_reject_removed_noops() {
    let srv = make_server(McpProfile::Full);

    // Inline flow steps with `fields` (op="fill"), `payload` (op="push"), and `edge_swipe` `direction`
    let flow_args = json!({
        "flow": {
            "name": "login-and-push",
            "steps": [
                {
                    "op": "fill",
                    "fields": { "Email": "user@example.com", "Password": "${PASS}" },
                    "submit": true
                },
                {
                    "op": "push",
                    "bundle_id": "com.example.app",
                    "payload": { "aps": { "alert": "Hello", "badge": 1 } }
                },
                {
                    "op": "edge_swipe",
                    "direction": "control_center"
                }
            ]
        }
    });
    assert!(
        srv.validate_tool_call("iosmux_flow", &flow_args).is_ok(),
        "valid inline flow with fields/payload/edge_swipe must validate"
    );

    // Batch steps with location waypoints/speed_mps/interval_secs, hardware `button`, and `content_size`
    let batch_args = json!({
        "steps": [
            {
                "op": "location",
                "waypoints": [[37.5665, 126.9780], [37.5700, 126.9820]],
                "speed_mps": 5.0,
                "interval_secs": 0.5
            },
            { "op": "hardware", "button": "shake" },
            { "op": "content_size", "content_size": "extra-large" }
        ]
    });
    assert!(
        srv.validate_tool_call("iosmux_batch", &batch_args).is_ok(),
        "valid batch steps with waypoints/button/content_size must validate"
    );

    // Removed misleading / no-op parameters must be rejected
    let stale_prune = srv.validate_tool_call(
        "iosmux_saved",
        &json!({ "action": "device_prune", "dry_run": false, "stale_only": true }),
    );
    assert!(
        stale_prune.is_err(),
        "stale_only must be rejected so dry_run=false never runs an unrestricted prune"
    );

    let peek_action_svc = srv.validate_tool_call(
        "iosmux_service",
        &json!({ "action": "start", "backend": "peek", "peek_action": "build" }),
    );
    assert!(
        peek_action_svc.is_err(),
        "no-op peek_action must be rejected on iosmux_service"
    );
}

#[test]
fn validator_layer4_ref_and_runtime_keywords() {
    // Layer-4 local $ref resolution + Draft 2020-12 siblings + Runtime-enforced keywords
    let schema = json!({
        "type": "object",
        "$defs": {
            "Item": {
                "type": "object",
                "properties": {
                    "id": { "type": "string", "format": "uuid" },
                    "when": { "type": "string", "format": "date-time" },
                    "step": { "type": "number", "multipleOf": 0.5 }
                },
                "required": ["id"],
                "additionalProperties": false
            }
        },
        "properties": {
            "item": {
                "$ref": "#/$defs/Item",
                "minProperties": 2,
                "maxProperties": 3
            },
            "tags": {
                "type": "array",
                "items": { "type": "string" },
                "uniqueItems": true
            },
            "forbidden": {
                "not": { "const": "bad" }
            }
        },
        "required": ["item"],
        "additionalProperties": false
    });

    // Valid payload passes
    assert!(
        validate_tool_arguments(
            "test_l4",
            &schema,
            &json!({
                "item": {
                    "id": "550e8400-e29b-41d4-a716-446655440000",
                    "when": "2026-12-22T10:30:00Z",
                    "step": 1.5
                },
                "tags": ["a", "b"],
                "forbidden": "good"
            })
        )
        .is_ok()
    );

    // $ref bypass closed: invalid UUID or extra field inside $ref target is rejected
    assert!(
        validate_tool_arguments(
            "test_l4",
            &schema,
            &json!({ "item": { "id": "not-a-uuid", "step": 1.0 } })
        )
        .is_err()
    );
    // Multi-byte UTF-8 in date-time must return Err cleanly without panicking
    assert!(
        validate_tool_arguments(
            "test_l4",
            &schema,
            &json!({
                "item": {
                    "id": "550e8400-e29b-41d4-a716-446655440000",
                    "when": "한글날짜시간테스트입니다T10:30:00Z"
                }
            })
        )
        .is_err()
    );
    // Sibling minProperties on $ref enforced (only 1 property fails minProperties=2)
    assert!(
        validate_tool_arguments(
            "test_l4",
            &schema,
            &json!({ "item": { "id": "550e8400-e29b-41d4-a716-446655440000" } })
        )
        .is_err()
    );
    // multipleOf enforced
    assert!(
        validate_tool_arguments(
            "test_l4",
            &schema,
            &json!({
                "item": {
                    "id": "550e8400-e29b-41d4-a716-446655440000",
                    "step": 1.3
                }
            })
        )
        .is_err()
    );
    // uniqueItems enforced
    assert!(
        validate_tool_arguments(
            "test_l4",
            &schema,
            &json!({
                "item": {
                    "id": "550e8400-e29b-41d4-a716-446655440000",
                    "step": 1.0
                },
                "tags": ["dup", "dup"]
            })
        )
        .is_err()
    );
    // not enforced
    assert!(
        validate_tool_arguments(
            "test_l4",
            &schema,
            &json!({
                "item": {
                    "id": "550e8400-e29b-41d4-a716-446655440000",
                    "step": 1.0
                },
                "forbidden": "bad"
            })
        )
        .is_err()
    );
}

#[test]
fn all_tool_name_references_in_descriptions_exist_in_catalog() {
    let tools = all_tool_definitions();
    let known: BTreeSet<String> = tools
        .iter()
        .filter_map(|t| t["name"].as_str().map(ToOwned::to_owned))
        .collect();

    fn collect_strings(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::String(s) => out.push(s.clone()),
            Value::Array(arr) => {
                for item in arr {
                    collect_strings(item, out);
                }
            }
            Value::Object(map) => {
                for (k, val) in map {
                    if matches!(
                        k.as_str(),
                        "description"
                            | "title"
                            | "properties"
                            | "items"
                            | "anyOf"
                            | "oneOf"
                            | "allOf"
                            | "inputSchema"
                    ) {
                        collect_strings(val, out);
                    }
                }
            }
            _ => {}
        }
    }

    for tool in &tools {
        let tool_name = tool["name"].as_str().unwrap();
        let mut texts = Vec::new();
        collect_strings(tool, &mut texts);
        for txt in texts {
            let bytes = txt.as_bytes();
            let mut i = 0;
            while i + 7 <= bytes.len() {
                if &bytes[i..i + 7] == b"iosmux_" {
                    let prev_ok =
                        i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
                    let mut end = i + 7;
                    while end < bytes.len()
                        && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                    {
                        end += 1;
                    }
                    let token = &txt[i..end];
                    // Ignore placeholder wildcards like `iosmux_*` (which stops right after `iosmux_`).
                    if prev_ok && token.len() > 7 {
                        assert!(
                            known.contains(token),
                            "tool `{tool_name}` references unknown tool `{token}` in description: {txt}"
                        );
                    }
                    i = end;
                } else {
                    i += 1;
                }
            }
        }
    }
}

#[test]
fn uncertain_mutation_errors_are_non_retryable_with_input_may_have_applied() {
    use iosmux_mcp::validator::classify_runtime_error_with_mutation;

    let tap_timeout = classify_runtime_error_with_mutation(
        "iosmux_tap",
        true,
        "driver timed out waiting for HID ack after 10s",
    );
    assert_eq!(tap_timeout.code, ErrorCode::UpstreamTimeout);
    assert!(
        !tap_timeout.retryable,
        "mid-flight timeout on mutating device tool must NOT be auto-retried"
    );
    assert_eq!(
        tap_timeout
            .details
            .as_ref()
            .and_then(|d| d.get("input_may_have_applied"))
            .and_then(Value::as_bool),
        Some(true)
    );

    let tap_pipe = classify_runtime_error_with_mutation(
        "iosmux_type",
        true,
        "remote ssh channel closed: broken pipe",
    );
    assert_eq!(tap_pipe.code, ErrorCode::UpstreamUnavailable);
    assert!(!tap_pipe.retryable);
    assert_eq!(
        tap_pipe
            .details
            .as_ref()
            .and_then(|d| d.get("input_may_have_applied"))
            .and_then(Value::as_bool),
        Some(true)
    );

    // Read-only timeout stays retryable and preserves structured WaitDiagnostics details.
    let wait_diag = json!({
        "timed_out": true,
        "message": "wait_for timed out after 5s",
        "polls": 10,
        "blind_reads": 0,
        "visible_sample": ["Settings", "General"],
        "hint": "Inspect visible_sample"
    })
    .to_string();
    let wf_err = classify_runtime_error_with_mutation("iosmux_wait_for", false, &wait_diag);
    assert_eq!(wf_err.code, ErrorCode::UpstreamTimeout);
    assert!(wf_err.retryable);
    assert_eq!(
        wf_err
            .details
            .as_ref()
            .and_then(|d| d.get("polls"))
            .and_then(Value::as_u64),
        Some(10)
    );

    // UI label containing "Timeout" must NOT misclassify a not-found error as UPSTREAM_TIMEOUT.
    let label_nf = classify_runtime_error_with_mutation(
        "iosmux_tap",
        true,
        "target \"Timeout settings\" not found in AX tree",
    );
    assert_eq!(label_nf.code, ErrorCode::NotFound);
    assert!(
        label_nf
            .details
            .as_ref()
            .and_then(|d| d.get("input_may_have_applied"))
            .is_none()
    );

    // Partial batch/flow failure (`ok: false` with executed steps) flags `input_may_have_applied`.
    let partial_batch = json!({
        "ok": false,
        "steps": [{ "op": "tap", "ok": true }, { "op": "assert", "ok": false }]
    })
    .to_string();
    let batch_err = classify_runtime_error_with_mutation("iosmux_batch", true, &partial_batch);
    assert_eq!(batch_err.code, ErrorCode::ExecutionError);
    assert!(!batch_err.retryable);
    assert_eq!(
        batch_err
            .details
            .as_ref()
            .and_then(|d| d.get("input_may_have_applied"))
            .and_then(Value::as_bool),
        Some(true)
    );
}

#[tokio::test]
async fn dynamic_tool_groups_expand_agent_profile_and_enforce_static_allowlist() {
    // 1. Agent profile starts with 15 tools (hiding `iosmux_audit`) and can dynamically add `qa`.
    let agent_srv = make_server(McpProfile::Agent);
    let list_before = agent_srv
        .handle_message(json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}))
        .await
        .unwrap();
    let names_before: BTreeSet<String> = list_before["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(names_before.len(), 15);
    assert!(!names_before.contains("iosmux_audit"));

    // Initialize advertises `tools.listChanged: true` on stdio, and `{}` on HTTP.
    let init = agent_srv
        .handle_message(json!({"jsonrpc":"2.0","id":2,"method":"initialize","params":{}}))
        .await
        .unwrap();
    assert_eq!(init["result"]["capabilities"]["tools"]["listChanged"], true);

    let init_http = agent_srv
        .handle_jsonrpc_for_session(
            "http-test-sess",
            json!({"jsonrpc":"2.0","id":22,"method":"initialize","params":{}}),
        )
        .await
        .unwrap();
    assert!(
        init_http["result"]["capabilities"]["tools"]
            .get("listChanged")
            .is_none(),
        "HTTP initialize must not advertise listChanged without an HTTP notification stream"
    );

    // Dynamically enable `qa` group in session
    let add_qa = agent_srv
        .handle_message(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "iosmux_session",
                "arguments": {
                    "action": "tool_groups",
                    "tool_groups_mode": "add",
                    "tool_groups": ["qa"]
                }
            }
        }))
        .await
        .unwrap();
    assert_eq!(add_qa["result"]["isError"], false);
    let add_body: Value =
        serde_json::from_str(add_qa["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(add_body["tools_list_changed"], true);

    let list_after = agent_srv
        .handle_message(json!({"jsonrpc":"2.0","id":4,"method":"tools/list"}))
        .await
        .unwrap();
    let names_after: BTreeSet<String> = list_after["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    assert!(names_after.contains("iosmux_audit"));
    assert!(names_after.contains("iosmux_session"));
    assert!(names_after.len() > 15);

    // Calling `iosmux_audit` is no longer blocked by AUTH_SCOPE_DENIED (fails cleanly on missing device)
    let call_audit = agent_srv
        .handle_message(json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "iosmux_audit",
                "arguments": { "device_id": "nonexistent" }
            }
        }))
        .await
        .unwrap();
    let audit_body: Value =
        serde_json::from_str(call_audit["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_ne!(audit_body["error"]["code"], "AUTH_SCOPE_DENIED");

    // Reset restores the baseline 15-tool Agent profile
    let reset = agent_srv
        .handle_message(json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "iosmux_session",
                "arguments": {
                    "action": "tool_groups",
                    "tool_groups_mode": "reset"
                }
            }
        }))
        .await
        .unwrap();
    assert_eq!(reset["result"]["isError"], false);
    let list_reset = agent_srv
        .handle_message(json!({"jsonrpc":"2.0","id":7,"method":"tools/list"}))
        .await
        .unwrap();
    assert_eq!(list_reset["result"]["tools"].as_array().unwrap().len(), 15);

    // 2. Static `--tool-groups session` allowlist CANNOT be escalated dynamically to `system`/`all`.
    let restricted = make_server(McpProfile::Full).with_tool_groups(vec!["session".into()]);
    let escalate = restricted
        .handle_message(json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "iosmux_session",
                "arguments": {
                    "action": "tool_groups",
                    "tool_groups_mode": "add",
                    "tool_groups": ["system"]
                }
            }
        }))
        .await
        .unwrap();
    assert_eq!(escalate["result"]["isError"], true);

    // 3. Removing `"all"` clears dynamic groups cleanly (keeping only `iosmux_session` anti-lockout).
    let full_srv = make_server(McpProfile::Full);
    let rm_all = full_srv
        .handle_message(json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "iosmux_session",
                "arguments": {
                    "action": "tool_groups",
                    "tool_groups_mode": "remove",
                    "tool_groups": ["all"]
                }
            }
        }))
        .await
        .unwrap();
    assert_eq!(rm_all["result"]["isError"], false);
    let rm_body: Value =
        serde_json::from_str(rm_all["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(rm_body["tools_list_changed"], true);
    assert_eq!(rm_body["enabled_tool_count"], 1);
    assert_eq!(rm_body["enabled_tools"], json!(["iosmux_session"]));

    // 4. Removing a concrete group from composite `agent` preset returns an explicit error instead of no-op.
    let rm_from_agent = agent_srv
        .handle_message(json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "iosmux_session",
                "arguments": {
                    "action": "tool_groups",
                    "tool_groups_mode": "remove",
                    "tool_groups": ["core"]
                }
            }
        }))
        .await
        .unwrap();
    assert_eq!(rm_from_agent["result"]["isError"], true);
}
