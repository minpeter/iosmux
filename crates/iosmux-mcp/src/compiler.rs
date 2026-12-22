//! Four-layer target-profile schema compiler with zero silent drops.
//!
//! Separates:
//! 1. Semantic source contract (`schema.rs`)
//! 2. Versioned target profile (`TargetProfile`)
//! 3. Wire schema compiler + explicit diagnostics (`compile_schema`)
//! 4. Reversible transport decoder (`decode_arguments`) + runtime source validator (`validator.rs`)

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::schema::{CODEX_COMPACTION_LIMIT_BYTES, canonical_json_string, canonicalize_json};

/// Date when provider-matrix rules embedded in this compiler were verified.
pub const MATRIX_VERIFIED_AT: &str = "2026-12-18";

/// Maximum schema nesting depth allowed during compilation (DoS / stack-overflow guard).
pub const MAX_COMPILE_DEPTH: usize = 32;

/// Versioned tool-input target profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetProfile {
    /// MCP `2026-07-28` Draft 2020-12 `inputSchema` (with Codex compaction budget check).
    StrictMcp,
    /// OpenAI Responses/Chat function strict mode (`strict: true`, all properties required,
    /// closed objects, null-sentinel encoding for optional non-nullable fields).
    OpenAiStrict,
    /// Anthropic Messages API strict tool mode (`strict: true`, honest optional fields,
    /// closed objects, `oneOf` -> `anyOf`, numeric/length/item-count bounds validated at runtime).
    AnthropicStrict,
    /// Gemini `generateContent` `parametersJsonSchema` (JSON Schema dialect, never OpenAPI `nullable`).
    GeminiJsonSchema,
    /// DeepSeek `/beta` strict function mode (`strict: true`, all properties required,
    /// closed objects, drops `minLength`/`maxLength`/`minItems`/`maxItems` and non-allowlisted formats,
    /// refuses to guess optional null encoding).
    DeepSeekStrict,
}

impl TargetProfile {
    /// Canonical target profile identifier from the provider matrix.
    pub fn target_id(self) -> &'static str {
        match self {
            Self::StrictMcp => "mcp.2026-07-28.inputSchema",
            Self::OpenAiStrict => "openai.responses.function.strict",
            Self::AnthropicStrict => "anthropic.messages.tool.strict.raw",
            Self::GeminiJsonSchema => "gemini.generateContent.function.parametersJsonSchema",
            Self::DeepSeekStrict => "deepseek.beta.chat.function.strict",
        }
    }

    pub fn verified_at(self) -> &'static str {
        MATRIX_VERIFIED_AT
    }
}

/// Semantic fidelity grade of a transform or compilation result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fidelity {
    Exact,
    Reversible,
    Lossy,
    Unsupported,
}

/// Where a constraint is enforced for a given target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Enforcement {
    Grammar,
    Runtime,
    Descriptive,
    None,
}

/// Reversible transport decoder required before running source-contract validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Decoder {
    Identity,
    NullSentinelToMissing,
    None,
}

/// Structured compiler diagnostic emitted whenever a keyword is transformed, dropped,
/// widened, or rejected (zero silent drops).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub path: String,
    pub code: String,
    pub fidelity: Fidelity,
    pub enforcement: Enforcement,
    pub distinction_lost: bool,
    pub message: String,
    pub action: String,
}

/// Policy controlling whether widened-grammar `Lossy` transforms (with `distinction_lost: false`)
/// are emitted for runtime validation. `distinction_lost: true` is rejected by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompilePolicy {
    /// Allow dropping grammar-unsupported bounds/formats when `distinction_lost == false`
    /// and the runtime source validator enforces them before execution.
    pub allow_lossy_widened: bool,
    /// Allow emitting schemas with `distinction_lost == true` (strongly discouraged; default `false`).
    pub allow_distinction_lost: bool,
}

impl Default for CompilePolicy {
    fn default() -> Self {
        Self {
            allow_lossy_widened: true,
            allow_distinction_lost: false,
        }
    }
}

/// Result of compiling a single semantic source schema for one `TargetProfile`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompileResult {
    pub target_id: String,
    pub verified_at: String,
    pub wire_schema: Option<Value>,
    pub decoder: Decoder,
    /// JSON Pointer-like dot paths (e.g. `$.max_dim`, `$.steps[].ratio`) where wire `null`
    /// decodes back to missing under `Decoder::NullSentinelToMissing`.
    pub decoder_paths: Vec<String>,
    pub overall_fidelity: Fidelity,
    pub diagnostics: Vec<Diagnostic>,
}

/// Aggregate catalog compilation report (captures request-wide limits like Anthropic C24).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogCompileReport {
    pub target_id: String,
    pub verified_at: String,
    pub tool_count: usize,
    pub accepted_count: usize,
    pub rejected_count: usize,
    pub total_optional_params: usize,
    pub total_union_params: usize,
    pub request_diagnostics: Vec<Diagnostic>,
}

const DEEPSEEK_ALLOWED_FORMATS: [&str; 5] = ["email", "hostname", "ipv4", "ipv6", "uuid"];
const OPENAI_ALLOWED_FORMATS: [&str; 9] = [
    "date-time",
    "time",
    "date",
    "duration",
    "email",
    "hostname",
    "ipv4",
    "ipv6",
    "uuid",
];
const ANTHROPIC_ALLOWED_FORMATS: [&str; 10] = [
    "date-time",
    "time",
    "date",
    "duration",
    "email",
    "hostname",
    "uri",
    "ipv4",
    "ipv6",
    "uuid",
];

/// Compile a semantic source JSON Schema for `profile` with default policy.
pub fn compile_schema(source: &Value, profile: TargetProfile) -> CompileResult {
    compile_schema_with_policy(source, profile, CompilePolicy::default())
}

/// Compile a semantic source JSON Schema for `profile` under an explicit `CompilePolicy`.
pub fn compile_schema_with_policy(
    source: &Value,
    profile: TargetProfile,
    policy: CompilePolicy,
) -> CompileResult {
    let mut ctx = CompileCtx {
        profile,
        diagnostics: Vec::new(),
        decoder_paths: Vec::new(),
        defs: source
            .as_object()
            .and_then(|o| o.get("$defs").or_else(|| o.get("definitions")))
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default(),
    };

    // Preflight: root must be a schema object of type "object" (no bare booleans, no root unions).
    let wire_opt = ctx.compile_root(source);

    let overall_fidelity = ctx
        .diagnostics
        .iter()
        .map(|d| d.fidelity)
        .max()
        .unwrap_or(Fidelity::Exact);

    let has_unsupported = ctx
        .diagnostics
        .iter()
        .any(|d| d.fidelity == Fidelity::Unsupported);
    let has_distinction_lost = ctx.diagnostics.iter().any(|d| d.distinction_lost);
    let has_lossy = ctx
        .diagnostics
        .iter()
        .any(|d| d.fidelity == Fidelity::Lossy);

    let blocked = wire_opt.is_none()
        || has_unsupported
        || (has_distinction_lost && !policy.allow_distinction_lost)
        || (has_lossy && !policy.allow_lossy_widened);

    let (wire_schema, decoder) = if blocked {
        (None, Decoder::None)
    } else {
        let dec = if !ctx.decoder_paths.is_empty() {
            Decoder::NullSentinelToMissing
        } else {
            Decoder::Identity
        };
        (wire_opt.map(|v| canonicalize_json(&v)), dec)
    };

    // Host compaction budget check for StrictMcp (C34).
    if profile == TargetProfile::StrictMcp
        && let Some(ref ws) = wire_schema
    {
        let byte_len = canonical_json_string(ws).len();
        if byte_len > CODEX_COMPACTION_LIMIT_BYTES {
            ctx.diagnostics.push(Diagnostic {
                path: "$".into(),
                code: "HOST_COMPACTION_THRESHOLD_EXCEEDED".into(),
                fidelity: Fidelity::Lossy,
                enforcement: Enforcement::Descriptive,
                distinction_lost: false,
                message: format!(
                    "normalized inputSchema is {byte_len} bytes, exceeding Codex compaction threshold of {CODEX_COMPACTION_LIMIT_BYTES} bytes"
                ),
                action: "flatten schema or shorten parameter descriptions to stay under 5,000 bytes".into(),
            });
        }
    }

    let final_fidelity = ctx
        .diagnostics
        .iter()
        .map(|d| d.fidelity)
        .max()
        .unwrap_or(overall_fidelity);

    CompileResult {
        target_id: profile.target_id().to_string(),
        verified_at: profile.verified_at().to_string(),
        wire_schema,
        decoder,
        decoder_paths: ctx.decoder_paths,
        overall_fidelity: final_fidelity,
        diagnostics: ctx.diagnostics,
    }
}

/// Compile a full catalog of MCP tool definitions and check request-wide target limits (e.g. C24).
pub fn compile_catalog(tools: &[Value], profile: TargetProfile) -> CatalogCompileReport {
    let mut accepted_count = 0usize;
    let mut rejected_count = 0usize;
    let mut total_optional_params = 0usize;
    let mut total_union_params = 0usize;
    let mut request_diagnostics = Vec::new();

    for tool in tools {
        let Some(input_schema) = tool.get("inputSchema") else {
            rejected_count += 1;
            continue;
        };
        let res = compile_schema(input_schema, profile);
        if res.wire_schema.is_some() {
            accepted_count += 1;
        } else {
            rejected_count += 1;
        }
        let (opt, uni) = count_optional_and_unions(input_schema);
        total_optional_params += opt;
        total_union_params += uni;
    }

    if profile == TargetProfile::AnthropicStrict {
        if tools.len() > 20 {
            request_diagnostics.push(Diagnostic {
                path: "$catalog".into(),
                code: "ANTHROPIC_STRICT_TOOL_LIMIT_EXCEEDED".into(),
                fidelity: Fidelity::Unsupported,
                enforcement: Enforcement::None,
                distinction_lost: false,
                message: format!(
                    "catalog has {} tools; Anthropic strict mode limit is 20 strict tools per request",
                    tools.len()
                ),
                action: "use McpProfile::Agent (15 tools) or tool_groups filtering".into(),
            });
        }
        if total_optional_params > 24 {
            request_diagnostics.push(Diagnostic {
                path: "$catalog".into(),
                code: "ANTHROPIC_OPTIONAL_PARAM_LIMIT_EXCEEDED".into(),
                fidelity: Fidelity::Unsupported,
                enforcement: Enforcement::None,
                distinction_lost: false,
                message: format!(
                    "catalog has {total_optional_params} optional parameters; Anthropic strict limit is 24 combined"
                ),
                action: "scope active tools or use non-strict mode with runtime validation".into(),
            });
        }
        if total_union_params > 16 {
            request_diagnostics.push(Diagnostic {
                path: "$catalog".into(),
                code: "ANTHROPIC_UNION_PARAM_LIMIT_EXCEEDED".into(),
                fidelity: Fidelity::Unsupported,
                enforcement: Enforcement::None,
                distinction_lost: false,
                message: format!(
                    "catalog has {total_union_params} union parameters; Anthropic strict limit is 16 combined"
                ),
                action: "reduce union-typed parameters or scope active tools".into(),
            });
        }
    }

    CatalogCompileReport {
        target_id: profile.target_id().to_string(),
        verified_at: profile.verified_at().to_string(),
        tool_count: tools.len(),
        accepted_count,
        rejected_count,
        total_optional_params,
        total_union_params,
        request_diagnostics,
    }
}

/// Decode returned wire arguments back to semantic source representation using the compiler's
/// declared `Decoder`. For `Decoder::NullSentinelToMissing`, removes keys whose value is `null`
/// at every path listed in `compile.decoder_paths` (reversible C04 round trip).
pub fn decode_arguments(args: &Value, compile: &CompileResult) -> Value {
    match compile.decoder {
        Decoder::Identity | Decoder::None => args.clone(),
        Decoder::NullSentinelToMissing => {
            let mut out = args.clone();
            let path_set: BTreeSet<&str> =
                compile.decoder_paths.iter().map(String::as_str).collect();
            strip_null_sentinels(&mut out, "$", &path_set);
            out
        }
    }
}

fn strip_null_sentinels(val: &mut Value, path: &str, sentinel_paths: &BTreeSet<&str>) {
    match val {
        Value::Object(map) => {
            let keys: Vec<String> = map.keys().cloned().collect();
            for k in keys {
                let child_path = format!("{path}.{k}");
                if matches!(map.get(&k), Some(Value::Null))
                    && sentinel_paths.contains(child_path.as_str())
                {
                    map.remove(&k);
                } else if let Some(child) = map.get_mut(&k) {
                    strip_null_sentinels(child, &child_path, sentinel_paths);
                }
            }
        }
        Value::Array(arr) => {
            let item_path = format!("{path}[]");
            for item in arr.iter_mut() {
                strip_null_sentinels(item, &item_path, sentinel_paths);
            }
        }
        _ => {}
    }
}

struct CompileCtx {
    profile: TargetProfile,
    diagnostics: Vec<Diagnostic>,
    decoder_paths: Vec<String>,
    defs: Map<String, Value>,
}

impl CompileCtx {
    fn compile_root(&mut self, source: &Value) -> Option<Value> {
        if source.is_boolean() {
            self.diagnostics.push(Diagnostic {
                path: "$".into(),
                code: "BARE_BOOLEAN_SCHEMA".into(),
                fidelity: Fidelity::Unsupported,
                enforcement: Enforcement::None,
                distinction_lost: false,
                message: "root schema cannot be a bare boolean".into(),
                action: "use an object schema {\"type\":\"object\",\"additionalProperties\":false}"
                    .into(),
            });
            return None;
        }
        let Some(obj) = source.as_object() else {
            self.diagnostics.push(Diagnostic {
                path: "$".into(),
                code: "NON_OBJECT_SCHEMA".into(),
                fidelity: Fidelity::Unsupported,
                enforcement: Enforcement::None,
                distinction_lost: false,
                message: "schema root must be a JSON object".into(),
                action: "wrap tool arguments in an object schema".into(),
            });
            return None;
        };

        if obj.contains_key("anyOf") || obj.contains_key("oneOf") {
            self.diagnostics.push(Diagnostic {
                path: "$".into(),
                code: "ROOT_UNION_UNSUPPORTED".into(),
                fidelity: Fidelity::Unsupported,
                enforcement: Enforcement::None,
                distinction_lost: false,
                message: "root-level anyOf/oneOf is rejected for portable tool inputs (C14)".into(),
                action: "hoist root to {\"type\":\"object\"} with discriminated sub-fields".into(),
            });
            return None;
        }

        if obj.get("type").and_then(Value::as_str) != Some("object") {
            self.diagnostics.push(Diagnostic {
                path: "$".into(),
                code: "ROOT_MUST_BE_OBJECT".into(),
                fidelity: Fidelity::Unsupported,
                enforcement: Enforcement::None,
                distinction_lost: false,
                message: "portable tool inputSchema root must declare \"type\": \"object\"".into(),
                action: "set \"type\": \"object\" on root inputSchema".into(),
            });
            return None;
        }

        // Genuine no-argument object shape (C01)
        let is_empty_props = obj
            .get("properties")
            .and_then(Value::as_object)
            .is_none_or(Map::is_empty);
        let is_closed = obj.get("additionalProperties") == Some(&Value::Bool(false));
        let has_req = obj
            .get("required")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty());

        if is_empty_props && is_closed && !has_req {
            return match self.profile {
                TargetProfile::StrictMcp => Some(json!({
                    "type": "object",
                    "additionalProperties": false
                })),
                TargetProfile::OpenAiStrict
                | TargetProfile::AnthropicStrict
                | TargetProfile::GeminiJsonSchema
                | TargetProfile::DeepSeekStrict => Some(json!({
                    "type": "object",
                    "properties": {},
                    "required": [],
                    "additionalProperties": false
                })),
            };
        }

        self.compile_node(source, "$", 0)
    }

    fn compile_node(&mut self, node: &Value, path: &str, depth: usize) -> Option<Value> {
        if depth > MAX_COMPILE_DEPTH {
            self.diagnostics.push(Diagnostic {
                path: path.into(),
                code: "SCHEMA_DEPTH_EXCEEDED".into(),
                fidelity: Fidelity::Unsupported,
                enforcement: Enforcement::None,
                distinction_lost: true,
                message: format!(
                    "schema nesting depth exceeds maximum bound of {MAX_COMPILE_DEPTH}"
                ),
                action: "flatten nested schema definitions".into(),
            });
            return None;
        }
        if node.is_boolean() {
            self.diagnostics.push(Diagnostic {
                path: path.into(),
                code: "BARE_BOOLEAN_SCHEMA".into(),
                fidelity: Fidelity::Unsupported,
                enforcement: Enforcement::None,
                distinction_lost: false,
                message: "bare boolean schema is disallowed across strict MCP hosts".into(),
                action: "replace boolean schema with an explicit typed schema object".into(),
            });
            return None;
        }

        let obj = node.as_object()?;

        // Security check C19/C33: reject external $ref or $id URIs.
        for kw in ["$ref", "$id"] {
            if let Some(uri) = obj.get(kw).and_then(Value::as_str) {
                let lower = uri.to_ascii_lowercase();
                if lower.starts_with("http://")
                    || lower.starts_with("https://")
                    || lower.starts_with("file://")
                {
                    self.diagnostics.push(Diagnostic {
                        path: format!("{path}.{kw}"),
                        code: "EXTERNAL_REF_FORBIDDEN".into(),
                        fidelity: Fidelity::Unsupported,
                        enforcement: Enforcement::None,
                        distinction_lost: false,
                        message: format!(
                            "external {kw} URI `{uri}` is forbidden (C19/C33 SSRF guard)"
                        ),
                        action: "inline local schema definitions under root $defs".into(),
                    });
                    return None;
                }
                if kw == "$ref" {
                    if let Some(name) = uri
                        .strip_prefix("#/$defs/")
                        .or_else(|| uri.strip_prefix("#/definitions/"))
                    {
                        if !self.defs.contains_key(name) {
                            self.diagnostics.push(Diagnostic {
                                path: format!("{path}.$ref"),
                                code: "UNRESOLVED_INTERNAL_REF".into(),
                                fidelity: Fidelity::Unsupported,
                                enforcement: Enforcement::None,
                                distinction_lost: false,
                                message: format!("unresolved internal $ref `{uri}`"),
                                action: "define target in root $defs or inline it".into(),
                            });
                            return None;
                        }
                    } else {
                        self.diagnostics.push(Diagnostic {
                            path: format!("{path}.$ref"),
                            code: "UNSUPPORTED_REF_POINTER".into(),
                            fidelity: Fidelity::Unsupported,
                            enforcement: Enforcement::None,
                            distinction_lost: false,
                            message: format!("unsupported $ref pointer `{uri}`"),
                            action: "use internal #/$defs/<name> pointers only".into(),
                        });
                        return None;
                    }
                }
            }
        }

        // Check `allOf` / `not`
        if obj.contains_key("not")
            && matches!(
                self.profile,
                TargetProfile::OpenAiStrict
                    | TargetProfile::AnthropicStrict
                    | TargetProfile::DeepSeekStrict
            )
        {
            self.diagnostics.push(Diagnostic {
                path: format!("{path}.not"),
                code: "NOT_UNSUPPORTED".into(),
                fidelity: Fidelity::Unsupported,
                enforcement: Enforcement::None,
                distinction_lost: false,
                message: "`not` composition is unsupported on this target".into(),
                action: "express constraint positively or validate at runtime".into(),
            });
            return None;
        }
        if obj.contains_key("allOf")
            && matches!(
                self.profile,
                TargetProfile::OpenAiStrict
                    | TargetProfile::GeminiJsonSchema
                    | TargetProfile::DeepSeekStrict
            )
        {
            self.diagnostics.push(Diagnostic {
                path: format!("{path}.allOf"),
                code: "ALLOF_UNSUPPORTED".into(),
                fidelity: Fidelity::Unsupported,
                enforcement: Enforcement::None,
                distinction_lost: false,
                message: "`allOf` composition is rejected or ignored on this target (C16)".into(),
                action: "merge subschemas into a single object schema".into(),
            });
            return None;
        }

        let mut out = Map::new();

        // Copy safe annotation metadata
        for meta_key in ["description", "title", "$defs", "$ref"] {
            if let Some(v) = obj.get(meta_key) {
                if meta_key == "$defs" {
                    if let Some(dmap) = v.as_object() {
                        let mut compiled_defs = Map::new();
                        for (dk, dv) in dmap {
                            if let Some(cdv) =
                                self.compile_node(dv, &format!("{path}.$defs.{dk}"), depth + 1)
                            {
                                compiled_defs.insert(dk.clone(), cdv);
                            }
                        }
                        out.insert("$defs".into(), Value::Object(compiled_defs));
                    }
                } else {
                    out.insert(meta_key.into(), v.clone());
                }
            }
        }

        // Handle `default` (C22)
        if let Some(def_val) = obj.get("default") {
            match self.profile {
                TargetProfile::OpenAiStrict => {
                    self.diagnostics.push(Diagnostic {
                        path: format!("{path}.default"),
                        code: "DEFAULT_DROPPED".into(),
                        fidelity: Fidelity::Lossy,
                        enforcement: Enforcement::Runtime,
                        distinction_lost: false,
                        message: "dropped `default` annotation for OpenAI strict wire schema; application defaulting applies at runtime".into(),
                        action: "apply default in server handler".into(),
                    });
                }
                _ => {
                    out.insert("default".into(), def_val.clone());
                }
            }
        }

        // Handle `const` / `enum`
        if let Some(c) = obj.get("const") {
            out.insert("const".into(), c.clone());
        }
        if let Some(e) = obj.get("enum") {
            out.insert("enum".into(), e.clone());
        }

        // Handle `type`
        if let Some(t) = obj.get("type") {
            out.insert("type".into(), t.clone());
        }

        // Handle `oneOf` -> `anyOf` lowering (C15 / C38)
        if let Some(one_of) = obj.get("oneOf").and_then(Value::as_array) {
            let mut branches = Vec::with_capacity(one_of.len());
            for (idx, br) in one_of.iter().enumerate() {
                if let Some(cbr) = self.compile_node(br, &format!("{path}.oneOf[{idx}]"), depth + 1)
                {
                    branches.push(cbr);
                }
            }
            match self.profile {
                TargetProfile::StrictMcp => {
                    out.insert("oneOf".into(), Value::Array(branches));
                }
                TargetProfile::OpenAiStrict
                | TargetProfile::AnthropicStrict
                | TargetProfile::DeepSeekStrict => {
                    self.diagnostics.push(Diagnostic {
                        path: format!("{path}.oneOf"),
                        code: "ONEOF_LOWERED_TO_ANYOF".into(),
                        fidelity: Fidelity::Lossy,
                        enforcement: Enforcement::Runtime,
                        distinction_lost: false,
                        message: "lowered `oneOf` to `anyOf`; exclusive branch matching is enforced at runtime (C38)".into(),
                        action: "validate branch exclusivity in runtime source validator".into(),
                    });
                    out.insert("anyOf".into(), Value::Array(branches));
                }
                TargetProfile::GeminiJsonSchema => {
                    self.diagnostics.push(Diagnostic {
                        path: format!("{path}.oneOf"),
                        code: "ONEOF_NON_EXCLUSIVE".into(),
                        fidelity: Fidelity::Lossy,
                        enforcement: Enforcement::Runtime,
                        distinction_lost: false,
                        message: "Gemini treats `oneOf` non-exclusively like `anyOf`; runtime validator enforces exclusivity (C15/C38)".into(),
                        action: "validate branch exclusivity in runtime source validator".into(),
                    });
                    out.insert("oneOf".into(), Value::Array(branches));
                }
            }
        }

        // Handle `anyOf`
        if let Some(any_of) = obj.get("anyOf").and_then(Value::as_array) {
            let mut branches = Vec::with_capacity(any_of.len());
            for (idx, br) in any_of.iter().enumerate() {
                if let Some(cbr) = self.compile_node(br, &format!("{path}.anyOf[{idx}]"), depth + 1)
                {
                    branches.push(cbr);
                }
            }
            out.insert("anyOf".into(), Value::Array(branches));
        }

        // Handle `format` (C08/C09)
        if let Some(fmt) = obj.get("format").and_then(Value::as_str) {
            let allowed = match self.profile {
                TargetProfile::StrictMcp | TargetProfile::GeminiJsonSchema => true,
                TargetProfile::OpenAiStrict => OPENAI_ALLOWED_FORMATS.contains(&fmt),
                TargetProfile::AnthropicStrict => ANTHROPIC_ALLOWED_FORMATS.contains(&fmt),
                TargetProfile::DeepSeekStrict => DEEPSEEK_ALLOWED_FORMATS.contains(&fmt),
            };
            if allowed {
                out.insert("format".into(), Value::String(fmt.to_string()));
            } else {
                self.diagnostics.push(Diagnostic {
                    path: format!("{path}.format"),
                    code: "FORMAT_DROPPED_TO_RUNTIME".into(),
                    fidelity: Fidelity::Lossy,
                    enforcement: Enforcement::Runtime,
                    distinction_lost: false,
                    message: format!(
                        "format `{fmt}` is not in {} allowlist; stripped from wire schema and enforced at runtime (C09)",
                        self.profile.target_id()
                    ),
                    action: "validate string format in runtime validator".into(),
                });
            }
        }

        // Handle `pattern`, numeric bounds, string length bounds, array bounds (C10/C11/C12)
        self.copy_or_drop_constraint(obj, &mut out, path, "pattern");
        for kw in [
            "minimum",
            "maximum",
            "exclusiveMinimum",
            "exclusiveMaximum",
            "multipleOf",
            "minLength",
            "maxLength",
            "minItems",
            "maxItems",
            "minProperties",
            "maxProperties",
            "uniqueItems",
        ] {
            self.copy_or_drop_constraint(obj, &mut out, path, kw);
        }

        // Handle array `items` (Invariant #4)
        let is_array = type_includes(obj.get("type"), "array");
        if is_array {
            match obj.get("items") {
                Some(items) if items.is_object() => {
                    if let Some(c_items) = self.compile_node(items, &format!("{path}[]"), depth + 1)
                    {
                        out.insert("items".into(), c_items);
                    }
                }
                _ => {
                    self.diagnostics.push(Diagnostic {
                        path: format!("{path}.items"),
                        code: "ARRAY_MISSING_SCHEMA_ITEMS".into(),
                        fidelity: Fidelity::Unsupported,
                        enforcement: Enforcement::None,
                        distinction_lost: false,
                        message: "array schema must declare a single schema-valued `items` object"
                            .into(),
                        action: "add an explicit schema object to `items`".into(),
                    });
                    return None;
                }
            }
        }

        // Handle object `properties`, `required`, `additionalProperties` (C02..C07)
        let is_object = type_includes(obj.get("type"), "object") || obj.contains_key("properties");
        if is_object {
            self.compile_object_fields(obj, &mut out, path, depth)?;
        }

        Some(Value::Object(out))
    }

    fn copy_or_drop_constraint(
        &mut self,
        src: &Map<String, Value>,
        out: &mut Map<String, Value>,
        path: &str,
        kw: &str,
    ) {
        let Some(val) = src.get(kw) else {
            return;
        };
        let keep = match (self.profile, kw) {
            (TargetProfile::StrictMcp, _) => true,
            (TargetProfile::OpenAiStrict, "minProperties" | "maxProperties" | "uniqueItems") => {
                false
            }
            (TargetProfile::OpenAiStrict, _) => true,
            (
                TargetProfile::AnthropicStrict,
                "minimum" | "maximum" | "exclusiveMinimum" | "exclusiveMaximum" | "multipleOf"
                | "minLength" | "maxLength" | "maxItems" | "minProperties" | "maxProperties"
                | "uniqueItems",
            ) => false,
            (TargetProfile::AnthropicStrict, "minItems") => val.as_u64().is_some_and(|n| n <= 1),
            (TargetProfile::AnthropicStrict, _) => true,
            (
                TargetProfile::GeminiJsonSchema,
                "minLength" | "maxLength" | "minProperties" | "maxProperties" | "uniqueItems",
            ) => false,
            (TargetProfile::GeminiJsonSchema, _) => true,
            (
                TargetProfile::DeepSeekStrict,
                "minLength" | "maxLength" | "minItems" | "maxItems" | "minProperties"
                | "maxProperties" | "uniqueItems",
            ) => false,
            (TargetProfile::DeepSeekStrict, _) => true,
        };

        if keep {
            out.insert(kw.into(), val.clone());
        } else {
            self.diagnostics.push(Diagnostic {
                path: format!("{path}.{kw}"),
                code: "KEYWORD_DROPPED_TO_RUNTIME".into(),
                fidelity: Fidelity::Lossy,
                enforcement: Enforcement::Runtime,
                distinction_lost: false,
                message: format!(
                    "keyword `{kw}` is unsupported in {} grammar; removed from wire schema and enforced at runtime",
                    self.profile.target_id()
                ),
                action: "keep enforcement in runtime source validator".into(),
            });
        }
    }

    fn compile_object_fields(
        &mut self,
        obj: &Map<String, Value>,
        out: &mut Map<String, Value>,
        path: &str,
        depth: usize,
    ) -> Option<()> {
        let props = obj.get("properties").and_then(Value::as_object);
        let addl = obj.get("additionalProperties");

        // Validate `required` entries exist in `properties` and have no duplicates.
        let mut req_set = BTreeSet::new();
        if let Some(req_arr) = obj.get("required").and_then(Value::as_array) {
            for entry in req_arr {
                let Some(k) = entry.as_str() else {
                    self.diagnostics.push(Diagnostic {
                        path: format!("{path}.required"),
                        code: "INVALID_REQUIRED_ENTRY".into(),
                        fidelity: Fidelity::Unsupported,
                        enforcement: Enforcement::None,
                        distinction_lost: false,
                        message: "non-string entry in `required`".into(),
                        action: "use string property names in `required`".into(),
                    });
                    return None;
                };
                if !req_set.insert(k.to_string()) {
                    self.diagnostics.push(Diagnostic {
                        path: format!("{path}.required"),
                        code: "DUPLICATE_REQUIRED_ENTRY".into(),
                        fidelity: Fidelity::Unsupported,
                        enforcement: Enforcement::None,
                        distinction_lost: false,
                        message: format!("duplicate `required` entry `{k}`"),
                        action: "deduplicate `required` array".into(),
                    });
                    return None;
                }
                if props.is_none_or(|p| !p.contains_key(k)) {
                    self.diagnostics.push(Diagnostic {
                        path: format!("{path}.required"),
                        code: "REQUIRED_KEY_NOT_IN_PROPERTIES".into(),
                        fidelity: Fidelity::Unsupported,
                        enforcement: Enforcement::None,
                        distinction_lost: false,
                        message: format!("`required` key `{k}` is missing from `properties`"),
                        action: "declare property or remove from `required`".into(),
                    });
                    return None;
                }
            }
        }

        // Check open-object policy (C07): never silently close an intentionally open map!
        let is_explicitly_closed = matches!(addl, Some(Value::Bool(false)));
        let is_intentionally_open = matches!(addl, Some(Value::Object(_)));

        if matches!(addl, Some(Value::Bool(true))) {
            self.diagnostics.push(Diagnostic {
                path: format!("{path}.additionalProperties"),
                code: "BARE_BOOLEAN_ADDITIONAL_PROPERTIES".into(),
                fidelity: Fidelity::Unsupported,
                enforcement: Enforcement::None,
                distinction_lost: false,
                message: "bare `additionalProperties: true` is disallowed; use false or a typed value schema".into(),
                action: "replace with additionalProperties: false or {\"type\":\"string\"}".into(),
            });
            return None;
        }

        if is_intentionally_open {
            match self.profile {
                TargetProfile::StrictMcp | TargetProfile::GeminiJsonSchema => {
                    if let Some(addl_schema) = addl {
                        let compiled_addl = self.compile_node(
                            addl_schema,
                            &format!("{path}.additionalProperties"),
                            depth + 1,
                        )?;
                        out.insert("additionalProperties".into(), compiled_addl);
                    }
                }
                TargetProfile::OpenAiStrict
                | TargetProfile::AnthropicStrict
                | TargetProfile::DeepSeekStrict => {
                    self.diagnostics.push(Diagnostic {
                        path: format!("{path}.additionalProperties"),
                        code: "OPEN_OBJECT_UNSUPPORTED".into(),
                        fidelity: Fidelity::Unsupported,
                        enforcement: Enforcement::None,
                        distinction_lost: true,
                        message: format!(
                            "intentionally open object map cannot be preserved by {} (requires additionalProperties: false, C07)",
                            self.profile.target_id()
                        ),
                        action: "do not silently close the map; use key/value entry array or non-strict target".into(),
                    });
                    return None;
                }
            }
        } else if is_explicitly_closed {
            out.insert("additionalProperties".into(), Value::Bool(false));
        } else if props.is_some() {
            // Unspecified additionalProperties on an object with properties
            match self.profile {
                TargetProfile::StrictMcp => {
                    self.diagnostics.push(Diagnostic {
                        path: format!("{path}.additionalProperties"),
                        code: "MISSING_ADDITIONAL_PROPERTIES_POLICY".into(),
                        fidelity: Fidelity::Lossy,
                        enforcement: Enforcement::Runtime,
                        distinction_lost: false,
                        message: "object omits `additionalProperties`; explicitly declare `false` for closed objects".into(),
                        action: "set additionalProperties: false".into(),
                    });
                }
                TargetProfile::OpenAiStrict
                | TargetProfile::AnthropicStrict
                | TargetProfile::DeepSeekStrict => {
                    self.diagnostics.push(Diagnostic {
                        path: format!("{path}.additionalProperties"),
                        code: "OPEN_OBJECT_UNSUPPORTED".into(),
                        fidelity: Fidelity::Unsupported,
                        enforcement: Enforcement::None,
                        distinction_lost: true,
                        message: "strict target requires explicit `additionalProperties: false` on every object".into(),
                        action: "set additionalProperties: false in source schema".into(),
                    });
                    return None;
                }
                TargetProfile::GeminiJsonSchema => {}
            }
        }

        if let Some(props_map) = props {
            let mut compiled_props = Map::new();
            let mut wire_required: Vec<Value> = Vec::new();

            let mut keys: Vec<&String> = props_map.keys().collect();
            keys.sort();

            for k in keys {
                let prop_schema = &props_map[k];
                let prop_path = format!("{path}.{k}");
                let is_req = req_set.contains(k);
                let mut compiled_prop = self.compile_node(prop_schema, &prop_path, depth + 1)?;

                match self.profile {
                    TargetProfile::OpenAiStrict => {
                        if !is_req {
                            if schema_allows_null(prop_schema) {
                                // C05: Optional nullable collapses missing vs explicit null!
                                self.diagnostics.push(Diagnostic {
                                    path: prop_path.clone(),
                                    code: "OPTIONAL_NULLABLE_STATE_COLLAPSE".into(),
                                    fidelity: Fidelity::Lossy,
                                    enforcement: Enforcement::None,
                                    distinction_lost: true,
                                    message: format!(
                                        "optional nullable field `{k}` collapses missing vs explicit null on all-properties-required target (C05)"
                                    ),
                                    action: "reject by default or split into explicit presence state".into(),
                                });
                            } else {
                                // C04: Optional non-nullable -> reversible null-sentinel encoding!
                                compiled_prop = make_nullable_for_sentinel(compiled_prop);
                                self.decoder_paths.push(prop_path.clone());
                                self.diagnostics.push(Diagnostic {
                                    path: prop_path.clone(),
                                    code: "OPTIONAL_NULL_SENTINEL".into(),
                                    fidelity: Fidelity::Reversible,
                                    enforcement: Enforcement::Grammar,
                                    distinction_lost: false,
                                    message: format!(
                                        "encoded optional non-nullable `{k}` as required nullable sentinel (decode wire null -> missing, C04)"
                                    ),
                                    action: "run decode_arguments(Decoder::NullSentinelToMissing) before runtime validation".into(),
                                });
                            }
                        }
                        wire_required.push(Value::String(k.clone()));
                    }
                    TargetProfile::DeepSeekStrict => {
                        if !is_req {
                            // Provider matrix: DeepSeek strict requires all properties and does NOT
                            // document null-sentinel encoding; do not guess!
                            self.diagnostics.push(Diagnostic {
                                path: prop_path.clone(),
                                code: "DEEPSEEK_OPTIONAL_STRICT_UNSUPPORTED".into(),
                                fidelity: Fidelity::Unsupported,
                                enforcement: Enforcement::None,
                                distinction_lost: true,
                                message: format!(
                                    "DeepSeek strict beta requires every property and does not document optional null encoding for `{k}`"
                                ),
                                action: "use non-strict DeepSeek tool calling with runtime source validation".into(),
                            });
                        }
                        wire_required.push(Value::String(k.clone()));
                    }
                    TargetProfile::StrictMcp
                    | TargetProfile::AnthropicStrict
                    | TargetProfile::GeminiJsonSchema => {
                        if is_req {
                            wire_required.push(Value::String(k.clone()));
                        }
                    }
                }

                compiled_props.insert(k.clone(), compiled_prop);
            }

            out.insert("properties".into(), Value::Object(compiled_props));
            if !wire_required.is_empty()
                || matches!(
                    self.profile,
                    TargetProfile::OpenAiStrict | TargetProfile::DeepSeekStrict
                )
            {
                out.insert("required".into(), Value::Array(wire_required));
            }
        }

        Some(())
    }
}

fn type_includes(ty: Option<&Value>, needle: &str) -> bool {
    match ty {
        Some(Value::String(s)) => s == needle,
        Some(Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some(needle)),
        _ => false,
    }
}

fn schema_allows_null(schema: &Value) -> bool {
    schema_allows_null_inner(schema, 0)
}

fn schema_allows_null_inner(schema: &Value, depth: usize) -> bool {
    if depth > MAX_COMPILE_DEPTH {
        return false;
    }
    let Some(obj) = schema.as_object() else {
        return false;
    };
    if type_includes(obj.get("type"), "null") {
        return true;
    }
    if obj.get("nullable") == Some(&Value::Bool(true)) {
        return true;
    }
    if let Some(arr) = obj.get("enum").and_then(Value::as_array)
        && arr.iter().any(Value::is_null)
    {
        return true;
    }
    for key in ["anyOf", "oneOf"] {
        if let Some(branches) = obj.get(key).and_then(Value::as_array)
            && branches
                .iter()
                .any(|b| schema_allows_null_inner(b, depth + 1))
        {
            return true;
        }
    }
    false
}

/// Transform a non-nullable property schema into a nullable wire schema for OpenAI strict
/// reversible null-sentinel encoding (including adding `null` into `enum` or `anyOf`!).
fn make_nullable_for_sentinel(mut schema: Value) -> Value {
    let Some(obj) = schema.as_object_mut() else {
        return schema;
    };

    if obj.contains_key("$ref") {
        let ref_schema = Value::Object(obj.clone());
        return json!({
            "anyOf": [ref_schema, { "type": "null" }]
        });
    }

    if let Some(any_of) = obj.get_mut("anyOf").and_then(Value::as_array_mut) {
        if !any_of.iter().any(schema_allows_null) {
            any_of.push(json!({ "type": "null" }));
        }
        return Value::Object(obj.clone());
    }

    if let Some(ty) = obj.get("type").cloned() {
        match ty {
            Value::String(s) if s != "null" => {
                obj.insert("type".into(), json!([s, "null"]));
            }
            Value::Array(mut arr) => {
                if !arr.iter().any(|v| v.as_str() == Some("null")) {
                    arr.push(Value::String("null".into()));
                }
                obj.insert("type".into(), Value::Array(arr));
            }
            _ => {}
        }
    }

    // C04 rule: when `enum` is present, `null` MUST also be added to `enum`!
    if let Some(enum_arr) = obj.get_mut("enum").and_then(Value::as_array_mut)
        && !enum_arr.iter().any(Value::is_null)
    {
        enum_arr.push(Value::Null);
    }

    Value::Object(obj.clone())
}

fn count_optional_and_unions(schema: &Value) -> (usize, usize) {
    count_optional_and_unions_inner(schema, 0)
}

fn count_optional_and_unions_inner(schema: &Value, depth: usize) -> (usize, usize) {
    if depth > MAX_COMPILE_DEPTH {
        return (0, 0);
    }
    let Some(obj) = schema.as_object() else {
        return (0, 0);
    };
    let mut optional = 0usize;
    let mut unions = 0usize;

    if obj.contains_key("anyOf") || obj.contains_key("oneOf") {
        unions += 1;
    }

    if let Some(props) = obj.get("properties").and_then(Value::as_object) {
        let req: BTreeSet<&str> = obj
            .get("required")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        for (k, v) in props {
            if !req.contains(k.as_str()) {
                optional += 1;
            }
            let (co, cu) = count_optional_and_unions_inner(v, depth + 1);
            optional += co;
            unions += cu;
        }
    }

    if let Some(items) = obj.get("items") {
        let (co, cu) = count_optional_and_unions_inner(items, depth + 1);
        optional += co;
        unions += cu;
    }

    for key in ["anyOf", "oneOf"] {
        if let Some(branches) = obj.get(key).and_then(Value::as_array) {
            for br in branches {
                let (co, cu) = count_optional_and_unions_inner(br, depth + 1);
                optional += co;
                unions += cu;
            }
        }
    }

    (optional, unions)
}
