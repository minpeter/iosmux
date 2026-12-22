use std::collections::BTreeSet;
use std::sync::Arc;

use iosmux_core::{IosmuxConfig, TaskRouter};
use iosmux_mcp::compiler::{
    CompilePolicy, Decoder, Enforcement, Fidelity, TargetProfile, compile_catalog, compile_schema,
    compile_schema_with_policy, decode_arguments,
};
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
            desc.len() >= 120 && desc.len() <= 900,
            "description length out of routing-first bounds for {name}: {} chars",
            desc.len()
        );
        assert!(
            desc.contains("Do not use"),
            "missing explicit negative routing boundary ('Do not use...') in {name}: {desc}"
        );
        assert!(
            desc.contains("Returns "),
            "missing return contract ('Returns ...') in {name}: {desc}"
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

        // StrictMcp compilation must succeed with Exact fidelity and zero diagnostics
        let res = compile_schema(schema, TargetProfile::StrictMcp);
        assert!(
            res.wire_schema.is_some(),
            "{name}: StrictMcp compilation failed: {:?}",
            res.diagnostics
        );
        assert_eq!(
            res.overall_fidelity,
            Fidelity::Exact,
            "{name}: StrictMcp diagnostics unexpected: {:?}",
            res.diagnostics
        );
        assert!(
            res.diagnostics.is_empty(),
            "{name}: expected zero StrictMcp diagnostics, got {:?}",
            res.diagnostics
        );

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

#[test]
fn compiler_conformance_cases_c01_through_c38() {
    // C01: no-arg tool
    let c01 = json!({"type":"object","additionalProperties":false});
    assert_eq!(
        canonical_json_string(
            &compile_schema(&c01, TargetProfile::StrictMcp)
                .wire_schema
                .unwrap()
        ),
        r#"{"additionalProperties":false,"type":"object"}"#
    );
    let c01_oai = compile_schema(&c01, TargetProfile::OpenAiStrict);
    assert_eq!(c01_oai.overall_fidelity, Fidelity::Exact);
    assert_eq!(c01_oai.decoder, Decoder::Identity);
    assert_eq!(
        canonical_json_string(&c01_oai.wire_schema.unwrap()),
        r#"{"additionalProperties":false,"properties":{},"required":[],"type":"object"}"#
    );

    // C02: required non-nullable -> Exact everywhere
    let c02 = json!({
        "type": "object",
        "properties": { "query": { "type": "string" } },
        "required": ["query"],
        "additionalProperties": false
    });
    for profile in [
        TargetProfile::StrictMcp,
        TargetProfile::OpenAiStrict,
        TargetProfile::AnthropicStrict,
        TargetProfile::GeminiJsonSchema,
        TargetProfile::DeepSeekStrict,
    ] {
        let res = compile_schema(&c02, profile);
        assert_eq!(res.overall_fidelity, Fidelity::Exact, "C02 on {profile:?}");
        assert!(res.wire_schema.is_some());
    }

    // C03: required nullable -> stays in required
    let c03 = json!({
        "type": "object",
        "properties": { "middle_name": { "type": ["string", "null"] } },
        "required": ["middle_name"],
        "additionalProperties": false
    });
    let c03_oai = compile_schema(&c03, TargetProfile::OpenAiStrict);
    assert_eq!(c03_oai.overall_fidelity, Fidelity::Exact);
    let ws = c03_oai.wire_schema.unwrap();
    assert_eq!(ws["required"], json!(["middle_name"]));
    assert_eq!(
        ws["properties"]["middle_name"]["type"],
        json!(["string", "null"])
    );

    // C04: optional non-nullable with enum -> OpenAI reversible null-sentinel + round-trip decode
    let c04 = json!({
        "type": "object",
        "properties": {
            "mode": { "type": "string", "enum": ["light", "dark"] }
        },
        "additionalProperties": false
    });
    let c04_oai = compile_schema(&c04, TargetProfile::OpenAiStrict);
    assert_eq!(c04_oai.overall_fidelity, Fidelity::Reversible);
    assert_eq!(c04_oai.decoder, Decoder::NullSentinelToMissing);
    assert_eq!(c04_oai.decoder_paths, vec!["$.mode"]);
    let ws = c04_oai.wire_schema.as_ref().unwrap();
    assert_eq!(ws["required"], json!(["mode"]));
    assert_eq!(ws["properties"]["mode"]["type"], json!(["string", "null"]));
    assert_eq!(
        ws["properties"]["mode"]["enum"],
        json!(["light", "dark", null])
    );
    // Round-trip: wire {"mode": null} decodes back to {} (missing), which passes source validator!
    let decoded = decode_arguments(&json!({"mode": null}), &c04_oai);
    assert_eq!(decoded, json!({}));
    assert!(validate_tool_arguments("test_c04", &c04, &decoded).is_ok());
    // Meanwhile explicit source null MUST still be rejected by source validator!
    assert!(validate_tool_arguments("test_c04", &c04, &json!({"mode": null})).is_err());

    // C05: optional nullable -> OpenAI blocks by default (distinction_lost: true)
    let c05 = json!({
        "type": "object",
        "properties": { "note": { "type": ["string", "null"] } },
        "additionalProperties": false
    });
    let c05_oai = compile_schema(&c05, TargetProfile::OpenAiStrict);
    assert!(c05_oai.wire_schema.is_none());
    assert!(
        c05_oai
            .diagnostics
            .iter()
            .any(|d| d.code == "OPTIONAL_NULLABLE_STATE_COLLAPSE" && d.distinction_lost)
    );

    // C07: intentionally open map -> rejected on strict targets, never silently closed
    let c07 = json!({
        "type": "object",
        "properties": {
            "labels": {
                "type": "object",
                "additionalProperties": { "type": "string" }
            }
        },
        "required": ["labels"],
        "additionalProperties": false
    });
    for strict_profile in [
        TargetProfile::OpenAiStrict,
        TargetProfile::AnthropicStrict,
        TargetProfile::DeepSeekStrict,
    ] {
        let r = compile_schema(&c07, strict_profile);
        assert!(
            r.wire_schema.is_none(),
            "C07 must not silently close on {strict_profile:?}"
        );
        assert!(
            r.diagnostics
                .iter()
                .any(|d| d.code == "OPEN_OBJECT_UNSUPPORTED" && d.distinction_lost)
        );
    }
    assert!(
        compile_schema(&c07, TargetProfile::StrictMcp)
            .wire_schema
            .is_some()
    );

    // C09 + C11 + C12: DeepSeek format gap (`date` dropped, `email` kept) + minLength/minItems dropped
    let c09 = json!({
        "type": "object",
        "properties": {
            "when": { "type": "string", "format": "date", "minLength": 10 },
            "email": { "type": "string", "format": "email" },
            "tags": { "type": "array", "items": { "type": "string" }, "minItems": 1, "maxItems": 5 }
        },
        "required": ["when", "email", "tags"],
        "additionalProperties": false
    });
    let ds = compile_schema(&c09, TargetProfile::DeepSeekStrict);
    assert_eq!(ds.overall_fidelity, Fidelity::Lossy);
    let ds_ws = ds.wire_schema.as_ref().unwrap();
    assert!(ds_ws["properties"]["when"].get("format").is_none());
    assert!(ds_ws["properties"]["when"].get("minLength").is_none());
    assert_eq!(ds_ws["properties"]["email"]["format"], "email");
    assert!(ds_ws["properties"]["tags"].get("minItems").is_none());
    assert!(
        ds.diagnostics
            .iter()
            .any(|d| d.code == "FORMAT_DROPPED_TO_RUNTIME" && d.enforcement == Enforcement::Runtime)
    );
    assert!(
        ds.diagnostics
            .iter()
            .any(|d| d.code == "KEYWORD_DROPPED_TO_RUNTIME" && d.path == "$.tags.minItems")
    );
    // Strict policy disallowing lossy widened grammars blocks it:
    let ds_strict = compile_schema_with_policy(
        &c09,
        TargetProfile::DeepSeekStrict,
        CompilePolicy {
            allow_lossy_widened: false,
            allow_distinction_lost: false,
        },
    );
    assert!(ds_strict.wire_schema.is_none());

    // DeepSeek strict refuses to guess optional nullability
    let ds_opt = compile_schema(&c04, TargetProfile::DeepSeekStrict);
    assert!(ds_opt.wire_schema.is_none());
    assert!(
        ds_opt
            .diagnostics
            .iter()
            .any(|d| d.code == "DEEPSEEK_OPTIONAL_STRICT_UNSUPPORTED")
    );

    // C15 / C38: discriminated oneOf lowering
    let c38 = json!({
        "type": "object",
        "properties": {
            "target": {
                "oneOf": [
                    {
                        "type": "object",
                        "properties": { "kind": { "const": "ref" }, "ref_id": { "type": "string" } },
                        "required": ["kind", "ref_id"],
                        "additionalProperties": false
                    },
                    {
                        "type": "object",
                        "properties": { "kind": { "const": "text" }, "text": { "type": "string" } },
                        "required": ["kind", "text"],
                        "additionalProperties": false
                    }
                ]
            }
        },
        "required": ["target"],
        "additionalProperties": false
    });
    let anth_38 = compile_schema(&c38, TargetProfile::AnthropicStrict);
    assert!(
        anth_38.wire_schema.as_ref().unwrap()["properties"]["target"]
            .get("anyOf")
            .is_some()
    );
    assert!(
        anth_38
            .diagnostics
            .iter()
            .any(|d| d.code == "ONEOF_LOWERED_TO_ANYOF")
    );
    let gem_38 = compile_schema(&c38, TargetProfile::GeminiJsonSchema);
    assert!(
        gem_38
            .diagnostics
            .iter()
            .any(|d| d.code == "ONEOF_NON_EXCLUSIVE")
    );

    // C19 / C33: external $ref forbidden
    let c19 = json!({
        "type": "object",
        "properties": { "evil": { "$ref": "https://attacker.example/schema.json" } },
        "required": ["evil"],
        "additionalProperties": false
    });
    let r19 = compile_schema(&c19, TargetProfile::StrictMcp);
    assert!(r19.wire_schema.is_none());
    assert!(
        r19.diagnostics
            .iter()
            .any(|d| d.code == "EXTERNAL_REF_FORBIDDEN")
    );

    // C24: Anthropic aggregate catalog limits
    let full_tools = all_tool_definitions();
    let anth_cat = compile_catalog(&full_tools, TargetProfile::AnthropicStrict);
    assert!(
        anth_cat
            .request_diagnostics
            .iter()
            .any(|d| d.code == "ANTHROPIC_STRICT_TOOL_LIMIT_EXCEEDED")
    );
    assert!(
        anth_cat
            .request_diagnostics
            .iter()
            .any(|d| d.code == "ANTHROPIC_OPTIONAL_PARAM_LIMIT_EXCEEDED")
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
fn compiler_depth_guard_and_layer4_ref_and_runtime_keywords() {
    // Deeply nested schema (> 32 levels) must trigger SCHEMA_DEPTH_EXCEEDED without stack overflow.
    let mut deep = json!({ "type": "string" });
    for _ in 0..40 {
        deep = json!({
            "type": "object",
            "properties": { "nested": deep },
            "required": ["nested"],
            "additionalProperties": false
        });
    }
    let res = compile_schema(&deep, TargetProfile::StrictMcp);
    assert!(res.wire_schema.is_none());
    assert!(
        res.diagnostics
            .iter()
            .any(|d| d.code == "SCHEMA_DEPTH_EXCEEDED")
    );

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
