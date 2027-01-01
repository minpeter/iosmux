//! Strict runtime source-contract validator and structured actionable MCP errors.
//!
//! Validates every incoming `tools/call` payload against the semantic source contract
//! BEFORE handler dispatch (Rule #6 & §1.7), enforcing:
//! - object root, closed objects (`additionalProperties: false`) with did-you-mean hints,
//! - required fields, explicit nullability, strict integer/number/string/boolean/array/object types,
//! - enum membership with allowed-value enumeration,
//! - numeric/string/array bounds and regex `pattern` (size-bounded against ReDoS),
//! - bounded nesting depth and payload byte size (C33 DoS guard),
//! - sanitized error messages (strips ANSI/bidi/control sequences and truncates echoed input <= 40 chars).

use std::collections::HashMap;
use std::io::Write;
use std::sync::{Mutex as StdMutex, OnceLock};

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::schema::canonical_json_string;

const MAX_ARGUMENT_BYTES: usize = 512 * 1024;
const MAX_VALIDATION_DEPTH: usize = 16;
const MAX_ECHO_CHARS: usize = 40;
const MAX_CACHED_REGEXES: usize = 256;

static REGEX_CACHE: OnceLock<StdMutex<HashMap<String, Regex>>> = OnceLock::new();

fn get_or_compile_regex(pat: &str) -> Result<Regex, regex::Error> {
    let cache = REGEX_CACHE.get_or_init(|| StdMutex::new(HashMap::new()));
    if let Some(re) = cache.lock().unwrap_or_else(|e| e.into_inner()).get(pat) {
        return Ok(re.clone());
    }
    let compiled = RegexBuilder::new(pat).size_limit(1 << 16).build()?;
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= MAX_CACHED_REGEXES {
        guard.clear();
    }
    guard.insert(pat.to_string(), compiled.clone());
    Ok(compiled)
}

struct LimitedByteCounter {
    count: usize,
    limit: usize,
}

impl Write for LimitedByteCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.count = self.count.saturating_add(buf.len());
        if self.count > self.limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "payload exceeds byte limit",
            ));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Small stable MCP error code vocabulary for actionable model recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    ValidationError,
    UnknownTool,
    NotFound,
    AuthScopeDenied,
    RateLimited,
    Conflict,
    UpstreamTimeout,
    UpstreamUnavailable,
    PreconditionFailed,
    ExecutionError,
}

/// Structured model-visible execution or validation error returned with `isError: true`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolError {
    pub code: ErrorCode,
    pub message: String,
    pub retryable: bool,
    pub retry_hint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

impl ToolError {
    pub fn validation(message: impl Into<String>, retry_hint: impl Into<String>) -> Self {
        Self {
            code: ErrorCode::ValidationError,
            message: sanitize_error_text(&message.into()),
            retryable: true,
            retry_hint: sanitize_error_text(&retry_hint.into()),
            details: None,
        }
    }

    pub fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }

    pub fn unknown_tool(tool_name: &str, known_tools: &[&str]) -> Self {
        let safe_name = truncate_echo(tool_name);
        let suggestion = closest_match(tool_name, known_tools);
        let hint = match suggestion {
            Some(best) => format!(
                "Did you mean `{best}`? Call tools/list to inspect available iosmux_* tools."
            ),
            None => "Call tools/list to inspect available iosmux_* tools.".into(),
        };
        Self {
            code: ErrorCode::UnknownTool,
            message: format!("unknown tool `{safe_name}`"),
            retryable: true,
            retry_hint: hint,
            details: suggestion.map(|s| json!({ "did_you_mean": s })),
        }
    }

    pub fn hidden_tool(tool_name: &str) -> Self {
        let safe_name = truncate_echo(tool_name);
        Self {
            code: ErrorCode::AuthScopeDenied,
            message: format!(
                "tool `{safe_name}` is not enabled in the active MCP profile or tool groups"
            ),
            retryable: false,
            retry_hint: "Call tools/list to inspect enabled tools for this server profile.".into(),
            details: None,
        }
    }

    /// Serialize to canonical compact JSON envelope `{ "error": ..., "success": false }`.
    pub fn to_mcp_json_string(&self) -> String {
        canonical_json_string(&json!({
            "success": false,
            "error": self,
        }))
    }
}

/// Strip ANSI escape codes, bidi overrides/isolates, zero-width characters, and C0/C1 controls
/// from untrusted strings before returning them in error responses (C30).
pub fn sanitize_error_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            // Strip ANSI CSI/OSC sequences
            if matches!(chars.peek(), Some('[')) {
                chars.next();
                for nc in chars.by_ref() {
                    if ('@'..='~').contains(&nc) {
                        break;
                    }
                }
            }
            continue;
        }
        let code = c as u32;
        let is_bidi_or_zw = matches!(
            code,
            0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2069 | 0xFEFF
        );
        if is_bidi_or_zw {
            continue;
        }
        if c.is_control() && c != '\n' && c != '\t' {
            continue;
        }
        out.push(c);
    }
    out
}

/// Sanitize and truncate untrusted echoed values to at most 40 characters.
pub fn truncate_echo(input: &str) -> String {
    let clean = sanitize_error_text(input);
    let count = clean.chars().count();
    if count <= MAX_ECHO_CHARS {
        clean
    } else {
        let prefix: String = clean.chars().take(MAX_ECHO_CHARS).collect();
        format!("{prefix}...")
    }
}

/// Validate `args` strictly against the semantic source `inputSchema` before dispatch.
pub fn validate_tool_arguments(
    tool_name: &str,
    schema: &Value,
    args: &Value,
) -> Result<(), ToolError> {
    let mut counter = LimitedByteCounter {
        count: 0,
        limit: MAX_ARGUMENT_BYTES,
    };
    if serde_json::to_writer(&mut counter, args).is_err() && counter.count > MAX_ARGUMENT_BYTES {
        return Err(ToolError::validation(
            format!("arguments payload for `{tool_name}` exceeds {MAX_ARGUMENT_BYTES} byte limit"),
            "Reduce payload size (e.g., pass a file path instead of inline data).",
        ));
    }
    if !args.is_object() {
        return Err(ToolError::validation(
            format!("arguments for `{tool_name}` must be a JSON object"),
            "Pass a JSON object matching the tool's inputSchema.",
        ));
    }
    validate_node(tool_name, schema, schema, args, "$", 0)
}

fn resolve_local_ref<'a>(root: &'a Value, pointer: &str) -> Option<&'a Value> {
    let ptr = pointer.strip_prefix('#')?;
    if ptr.is_empty() {
        return Some(root);
    }
    root.pointer(ptr)
}

fn validate_node(
    tool_name: &str,
    root_schema: &Value,
    schema: &Value,
    value: &Value,
    path: &str,
    depth: usize,
) -> Result<(), ToolError> {
    if depth > MAX_VALIDATION_DEPTH {
        return Err(ToolError::validation(
            format!("argument nesting depth exceeds maximum of {MAX_VALIDATION_DEPTH} at `{path}`"),
            "Flatten nested arguments to match the tool schema.",
        ));
    }

    if let Some(b) = schema.as_bool() {
        return if b {
            Ok(())
        } else {
            Err(ToolError::validation(
                format!("value at `{path}` is disallowed by `false` schema"),
                format!("Remove or change `{path}`."),
            ))
        };
    }

    let Some(sobj) = schema.as_object() else {
        return Ok(());
    };

    // Follow local `$ref` pointers (and continue evaluating Draft 2020-12 sibling keywords).
    if let Some(ref_uri) = sobj.get("$ref").and_then(Value::as_str) {
        let lower = ref_uri.trim().to_ascii_lowercase();
        if lower.starts_with("http://")
            || lower.starts_with("https://")
            || lower.starts_with("file://")
            || !ref_uri.starts_with('#')
        {
            return Err(ToolError::validation(
                format!(
                    "external $ref `{}` at `{path}` is forbidden",
                    truncate_echo(ref_uri)
                ),
                "Inline local schema definitions under root $defs.",
            ));
        }
        let Some(target) = resolve_local_ref(root_schema, ref_uri) else {
            return Err(ToolError::validation(
                format!(
                    "unresolved internal $ref `{}` at `{path}`",
                    truncate_echo(ref_uri)
                ),
                "Fix the tool schema so internal $ref resolves under root $defs.",
            ));
        };
        validate_node(tool_name, root_schema, target, value, path, depth + 1)?;
    }

    // Composition: `anyOf`
    if let Some(branches) = sobj.get("anyOf").and_then(Value::as_array) {
        let mut matched = false;
        let mut last_err: Option<ToolError> = None;
        for br in branches {
            match validate_node(tool_name, root_schema, br, value, path, depth + 1) {
                Ok(()) => {
                    matched = true;
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        if !matched {
            return Err(last_err.unwrap_or_else(|| {
                ToolError::validation(
                    format!("value at `{path}` did not match any allowed schema branch"),
                    format!("Inspect `{tool_name}` inputSchema for accepted types at `{path}`."),
                )
            }));
        }
    }

    // Composition: `oneOf` (exclusive matching)
    if let Some(branches) = sobj.get("oneOf").and_then(Value::as_array) {
        let mut matches = 0usize;
        let mut last_err: Option<ToolError> = None;
        for br in branches {
            match validate_node(tool_name, root_schema, br, value, path, depth + 1) {
                Ok(()) => matches += 1,
                Err(e) => last_err = Some(e),
            }
        }
        if matches > 1 {
            return Err(ToolError::validation(
                format!("value at `{path}` matched {matches} branches of exclusive `oneOf`"),
                "Provide fields matching exactly one variant.",
            ));
        }
        if matches == 0 {
            return Err(last_err.unwrap_or_else(|| {
                ToolError::validation(
                    format!("value at `{path}` matched 0 branches of `oneOf`"),
                    "Provide fields matching one allowed variant.",
                )
            }));
        }
    }

    // Composition: `allOf`
    if let Some(branches) = sobj.get("allOf").and_then(Value::as_array) {
        for br in branches {
            validate_node(tool_name, root_schema, br, value, path, depth + 1)?;
        }
    }

    // Composition: `not`
    if let Some(not_schema) = sobj.get("not")
        && validate_node(tool_name, root_schema, not_schema, value, path, depth + 1).is_ok()
    {
        return Err(ToolError::validation(
            format!("value at `{path}` must NOT match negated `not` schema"),
            format!("Provide a value at `{path}` that satisfies the negated constraint."),
        ));
    }

    // Type check
    if let Some(expected_ty) = sobj.get("type")
        && !value_matches_type(value, expected_ty)
    {
        return Err(ToolError::validation(
            format!(
                "invalid type at `{path}` for `{tool_name}`: expected {}, got {}",
                format_expected_type(expected_ty),
                json_type_name(value)
            ),
            format!(
                "Provide a valid {} value for `{path}`.",
                format_expected_type(expected_ty)
            ),
        )
        .with_details(json!({ "path": path, "expected": expected_ty })));
    }

    // Const check
    if let Some(expected_const) = sobj.get("const")
        && !json_values_equal(value, expected_const)
    {
        return Err(ToolError::validation(
            format!("invalid constant value at `{path}`"),
            format!("Set `{path}` to {expected_const}."),
        ));
    }

    // Enum check
    if let Some(allowed) = sobj.get("enum").and_then(Value::as_array)
        && !allowed
            .iter()
            .any(|candidate| json_values_equal(value, candidate))
    {
        let allowed_strs: Vec<String> = allowed
            .iter()
            .map(|v| {
                v.as_str()
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| v.to_string())
            })
            .collect();
        let got_preview = value
            .as_str()
            .map(truncate_echo)
            .unwrap_or_else(|| truncate_echo(&value.to_string()));
        let str_refs: Vec<&str> = allowed.iter().filter_map(Value::as_str).collect();
        let dym = value
            .as_str()
            .and_then(|s| closest_match(s, &str_refs))
            .map(|s| format!(" Did you mean `{s}`?"))
            .unwrap_or_default();
        return Err(ToolError::validation(
            format!("invalid value `{got_preview}` at `{path}` for `{tool_name}`"),
            format!("Use one of [{}].{dym}", allowed_strs.join(", ")),
        )
        .with_details(json!({ "path": path, "allowed_values": allowed })));
    }

    // String constraints
    if let Some(s) = value.as_str() {
        let char_len = s.chars().count();
        if let Some(min_len) = sobj.get("minLength").and_then(Value::as_u64)
            && (char_len as u64) < min_len
        {
            return Err(ToolError::validation(
                format!("string at `{path}` is too short (minLength={min_len})"),
                format!("Provide a non-empty string with at least {min_len} character(s)."),
            ));
        }
        if let Some(max_len) = sobj.get("maxLength").and_then(Value::as_u64)
            && (char_len as u64) > max_len
        {
            return Err(ToolError::validation(
                format!("string at `{path}` exceeds maxLength={max_len}"),
                format!("Shorten `{path}` to at most {max_len} characters."),
            ));
        }
        if let Some(pat) = sobj.get("pattern").and_then(Value::as_str) {
            let re = get_or_compile_regex(pat).map_err(|_| {
                ToolError::validation(
                    format!("invalid regex pattern in schema at `{path}`"),
                    "Contact server maintainer to fix schema pattern.",
                )
            })?;
            if !re.is_match(s) {
                return Err(ToolError::validation(
                    format!("string at `{path}` does not match required pattern `{pat}`"),
                    format!("Format `{path}` to match `{pat}`."),
                ));
            }
        }
        if let Some(fmt) = sobj.get("format").and_then(Value::as_str)
            && !validate_string_format(fmt, s)
        {
            return Err(ToolError::validation(
                format!(
                    "string `{}` at `{path}` does not match format `{fmt}`",
                    truncate_echo(s)
                ),
                format!("Provide a valid `{fmt}` value for `{path}`."),
            ));
        }
    }

    // Numeric constraints
    if let Some(num) = value.as_f64() {
        if let Some(min) = sobj.get("minimum").and_then(Value::as_f64)
            && num < min
        {
            return Err(ToolError::validation(
                format!("number at `{path}` ({num}) is below minimum {min}"),
                format!("Pass a value >= {min} for `{path}`."),
            ));
        }
        if let Some(max) = sobj.get("maximum").and_then(Value::as_f64)
            && num > max
        {
            return Err(ToolError::validation(
                format!("number at `{path}` ({num}) exceeds maximum {max}"),
                format!("Pass a value <= {max} for `{path}`."),
            ));
        }
        if let Some(emin) = sobj.get("exclusiveMinimum").and_then(Value::as_f64)
            && num <= emin
        {
            return Err(ToolError::validation(
                format!("number at `{path}` ({num}) must be > {emin}"),
                format!("Pass a value strictly greater than {emin} for `{path}`."),
            ));
        }
        if let Some(emax) = sobj.get("exclusiveMaximum").and_then(Value::as_f64)
            && num >= emax
        {
            return Err(ToolError::validation(
                format!("number at `{path}` ({num}) must be < {emax}"),
                format!("Pass a value strictly less than {emax} for `{path}`."),
            ));
        }
        if let Some(mult) = sobj.get("multipleOf").and_then(Value::as_f64)
            && mult.is_finite()
            && mult > 0.0
            && !is_multiple_of(num, mult)
        {
            return Err(ToolError::validation(
                format!("number at `{path}` ({num}) must be a multiple of {mult}"),
                format!("Pass a multiple of {mult} for `{path}`."),
            ));
        }
    }

    // Array constraints
    if let Some(arr) = value.as_array() {
        if let Some(min_items) = sobj.get("minItems").and_then(Value::as_u64)
            && (arr.len() as u64) < min_items
        {
            return Err(ToolError::validation(
                format!("array at `{path}` requires at least {min_items} item(s)"),
                format!("Include at least {min_items} element(s) in `{path}`."),
            ));
        }
        if let Some(max_items) = sobj.get("maxItems").and_then(Value::as_u64)
            && (arr.len() as u64) > max_items
        {
            return Err(ToolError::validation(
                format!("array at `{path}` exceeds maxItems={max_items}"),
                format!("Provide at most {max_items} element(s) in `{path}`."),
            ));
        }
        if sobj.get("uniqueItems") == Some(&Value::Bool(true)) && !array_items_unique(arr) {
            return Err(ToolError::validation(
                format!("array at `{path}` contains duplicate items (uniqueItems=true)"),
                format!("Deduplicate elements in `{path}`."),
            ));
        }
        if let Some(item_schema) = sobj.get("items") {
            for (idx, item) in arr.iter().enumerate() {
                validate_node(
                    tool_name,
                    root_schema,
                    item_schema,
                    item,
                    &format!("{path}[{idx}]"),
                    depth + 1,
                )?;
            }
        }
    }

    // Object constraints
    if let Some(obj) = value.as_object() {
        if let Some(min_props) = sobj.get("minProperties").and_then(Value::as_u64)
            && (obj.len() as u64) < min_props
        {
            return Err(ToolError::validation(
                format!("object at `{path}` requires at least {min_props} propert(ies)"),
                format!("Include at least {min_props} field(s) in `{path}`."),
            ));
        }
        if let Some(max_props) = sobj.get("maxProperties").and_then(Value::as_u64)
            && (obj.len() as u64) > max_props
        {
            return Err(ToolError::validation(
                format!("object at `{path}` exceeds maxProperties={max_props}"),
                format!("Provide at most {max_props} field(s) in `{path}`."),
            ));
        }
        let props = sobj.get("properties").and_then(Value::as_object);

        if let Some(req_arr) = sobj.get("required").and_then(Value::as_array) {
            for req in req_arr {
                if let Some(rk) = req.as_str()
                    && !obj.contains_key(rk)
                {
                    let desc_hint = props
                        .and_then(|p| p.get(rk))
                        .and_then(|ps| ps.get("description"))
                        .and_then(Value::as_str)
                        .map(|d| format!(" ({d})"))
                        .unwrap_or_default();
                    return Err(ToolError::validation(
                        format!("missing required field `{rk}` at `{path}` for `{tool_name}`"),
                        format!("Include required field `{rk}`{desc_hint} and retry."),
                    )
                    .with_details(json!({ "path": path, "missing_field": rk })));
                }
            }
        }

        let addl = sobj.get("additionalProperties");
        let valid_keys: Vec<&str> = props
            .map(|p| p.keys().map(String::as_str).collect())
            .unwrap_or_default();

        for (k, v) in obj {
            let child_path = format!("{path}.{k}");
            if let Some(ps) = props.and_then(|p| p.get(k)) {
                validate_node(tool_name, root_schema, ps, v, &child_path, depth + 1)?;
            } else {
                match addl {
                    Some(Value::Bool(false)) => {
                        let safe_k = truncate_echo(k);
                        let hint = if valid_keys.is_empty() {
                            format!("`{tool_name}` takes no arguments; pass {{}}.")
                        } else if let Some(best) = closest_match(k, &valid_keys) {
                            format!(
                                "Did you mean `{best}`? Allowed fields: [{}].",
                                valid_keys.join(", ")
                            )
                        } else {
                            format!(
                                "Remove `{safe_k}`. Allowed fields: [{}].",
                                valid_keys.join(", ")
                            )
                        };
                        return Err(ToolError::validation(
                            format!("unexpected field `{safe_k}` at `{path}` for `{tool_name}`"),
                            hint,
                        )
                        .with_details(json!({
                            "path": child_path,
                            "allowed_fields": valid_keys,
                        })));
                    }
                    Some(addl_schema) if addl_schema.is_object() => {
                        validate_node(
                            tool_name,
                            root_schema,
                            addl_schema,
                            v,
                            &child_path,
                            depth + 1,
                        )?;
                    }
                    _ => {}
                }
            }
        }
    }

    Ok(())
}

/// Convert a raw handler error string into a structured, actionable `ToolError`.
fn is_timeout_error_message(lower: &str) -> bool {
    [
        "timed out",
        "deadline elapsed",
        "deadline exceeded",
        "operation timeout",
        "request timeout",
        "read timeout",
        "write timeout",
        "connect timeout",
        "ssh timeout",
        "command timeout",
        "timeout after",
        "timeout waiting",
        "timeout expired",
        "timeout:",
        "error: timeout",
    ]
    .iter()
    .any(|p| lower.contains(p))
        || lower == "timeout"
}

pub fn classify_runtime_error(tool_name: &str, raw: &str) -> ToolError {
    classify_runtime_error_with_mutation(tool_name, false, raw)
}

/// Convert a raw handler error string into a structured `ToolError`, distinguishing
/// read-only calls from mutating device operations where a mid-flight timeout or transport
/// drop means input may have already been applied on the device.
pub fn classify_runtime_error_with_mutation(
    tool_name: &str,
    is_mutating_device: bool,
    raw: &str,
) -> ToolError {
    let trimmed = raw.trim();

    // Preserve structured JSON failure payloads (e.g. iosmux_assert / iosmux_batch /
    // iosmux_flow / iosmux_wait_for diagnostics) inside `details`.
    if trimmed.starts_with('{')
        && let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
    {
        if parsed.get("timed_out") == Some(&Value::Bool(true)) {
            let msg = parsed
                .get("message")
                .and_then(Value::as_str)
                .map(sanitize_error_text)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("`{tool_name}` timed out"));
            if is_mutating_device {
                let mut details = parsed;
                if let Some(obj) = details.as_object_mut() {
                    obj.insert("input_may_have_applied".into(), Value::Bool(true));
                }
                return ToolError {
                    code: ErrorCode::UpstreamTimeout,
                    message: msg,
                    retryable: false,
                    retry_hint: "The mutation may have already been applied on the device. Call `iosmux_observe` to verify screen state before retrying.".into(),
                    details: Some(details),
                };
            }
            let hint = parsed
                .get("hint")
                .and_then(Value::as_str)
                .map(sanitize_error_text)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    "Inspect `details.visible_sample` or call `iosmux_observe` before retrying."
                        .into()
                });
            return ToolError {
                code: ErrorCode::UpstreamTimeout,
                message: msg,
                retryable: true,
                retry_hint: hint,
                details: Some(parsed),
            };
        }
        if parsed.get("passed") == Some(&Value::Bool(false)) {
            let summary = parsed
                .get("failures")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join("; ")
                })
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("`{tool_name}` check failed"));
            return ToolError {
                code: ErrorCode::ExecutionError,
                message: sanitize_error_text(&summary),
                retryable: false,
                retry_hint: "Inspect `details` and run `iosmux_observe` to verify the live screen state before retrying.".into(),
                details: Some(parsed),
            };
        }
        if parsed.get("ok") == Some(&Value::Bool(false)) {
            let mut details = parsed;
            if is_mutating_device {
                let any_step_ran = details
                    .get("steps")
                    .and_then(Value::as_array)
                    .is_some_and(|arr| !arr.is_empty())
                    || details
                        .get("completed_steps")
                        .and_then(Value::as_u64)
                        .is_some_and(|n| n > 0);
                if any_step_ran && let Some(obj) = details.as_object_mut() {
                    obj.insert("input_may_have_applied".into(), Value::Bool(true));
                }
            }
            return ToolError {
                code: ErrorCode::ExecutionError,
                message: format!("`{tool_name}` failed during execution"),
                retryable: false,
                retry_hint: "Inspect `details.steps` for the failing step and adjust arguments or screen state.".into(),
                details: Some(details),
            };
        }
    }

    let clean = {
        let sanitized = sanitize_error_text(trimmed);
        if sanitized.trim().is_empty() {
            format!("`{tool_name}` failed with an empty error response")
        } else {
            sanitized
        }
    };
    let lower = clean.to_ascii_lowercase();

    // Check explicit timeout phrases BEFORE scanning for validation/not-found keywords so waiting
    // for user-supplied text like "Invalid password" or "Not found" still classifies as timeout,
    // without false-matching UI labels containing the word "Timeout" (e.g. `"Timeout settings" not found`).
    if is_timeout_error_message(&lower) {
        if is_mutating_device {
            return ToolError {
                code: ErrorCode::UpstreamTimeout,
                message: clean,
                retryable: false,
                retry_hint: "The mutation timed out in flight and may have already been applied on the device. Call `iosmux_observe` to verify screen state before retrying.".into(),
                details: Some(json!({ "input_may_have_applied": true })),
            };
        }
        return ToolError {
            code: ErrorCode::UpstreamTimeout,
            message: clean,
            retryable: true,
            retry_hint: "Check current UI state via `iosmux_observe` or increase `timeout_secs` before retrying.".into(),
            details: None,
        };
    }

    if lower.contains("missing required")
        || lower.contains("requires `")
        || lower.contains("invalid ")
        || lower.contains("unsupported ")
        || lower.contains("unknown iosmux_")
    {
        return ToolError {
            code: ErrorCode::ValidationError,
            message: clean,
            retryable: true,
            retry_hint: format!(
                "Check required/companion fields for `{tool_name}` (or bind defaults via `iosmux_session`) and retry."
            ),
            details: None,
        };
    }

    if lower.contains("not found") || lower.contains("unknown host") {
        let hint = if lower.contains("device `") {
            "Call `iosmux_devices` (action=\"devices\") to list valid device_id values."
        } else if lower.contains("host") {
            "Call `iosmux_host_status` to list configured host IDs."
        } else {
            "Verify the target identifier or path exists and retry."
        };
        return ToolError {
            code: ErrorCode::NotFound,
            message: clean,
            retryable: false,
            retry_hint: hint.into(),
            details: None,
        };
    }

    if lower.contains("device_estopped") {
        return ToolError {
            code: ErrorCode::PreconditionFailed,
            message: clean,
            retryable: false,
            retry_hint: "Clear the agent-iphone emergency stop from a local human operator terminal (`agent-iphone estop --clear`) before retrying.".into(),
            details: None,
        };
    }

    if lower.contains("fencing")
        || lower.contains("control_locked")
        || lower.contains("control_busy")
        || lower.contains("phase lock violation")
        || (lower.contains("lease")
            && (lower.contains("held by")
                || lower.contains("leased by")
                || lower.contains("currently leased")
                || lower.contains("already leased")
                || lower.contains("owned by")
                || lower.contains("busy")
                || lower.contains("conflict")))
    {
        return ToolError {
            code: ErrorCode::Conflict,
            message: clean,
            retryable: true,
            retry_hint: "Inspect active leases via `iosmux_session` (action=\"lease_list\") or choose another device from `iosmux_devices`.".into(),
            details: None,
        };
    }

    if lower.contains("permission") || lower.contains("denied") || lower.contains("unauthorized") {
        return ToolError {
            code: ErrorCode::AuthScopeDenied,
            message: clean,
            retryable: false,
            retry_hint: "Verify host/device permissions or TCC grants via `iosmux_env`.".into(),
            details: None,
        };
    }

    if lower.contains("connection refused")
        || lower.contains("unreachable")
        || lower.contains("failed to spawn")
        || lower.contains("not installed")
        || lower.contains("broken pipe")
        || lower.contains("connection reset")
        || lower.contains("unexpected eof")
    {
        let mid_flight_drop = lower.contains("broken pipe")
            || lower.contains("connection reset")
            || lower.contains("unexpected eof");
        if is_mutating_device && mid_flight_drop {
            return ToolError {
                code: ErrorCode::UpstreamUnavailable,
                message: clean,
                retryable: false,
                retry_hint: "Transport dropped mid-mutation; input may have been applied. Run `iosmux_observe` (and `iosmux_recover` if needed) before retrying.".into(),
                details: Some(json!({ "input_may_have_applied": true })),
            };
        }
        return ToolError {
            code: ErrorCode::UpstreamUnavailable,
            message: clean,
            retryable: true,
            retry_hint: "Run `iosmux_doctor` or `iosmux_recover` to restore driver connectivity, then retry.".into(),
            details: None,
        };
    }

    ToolError {
        code: ErrorCode::ExecutionError,
        message: clean,
        retryable: false,
        retry_hint: "Inspect the error message and device state via `iosmux_observe` or `iosmux_doctor` before retrying.".into(),
        details: None,
    }
}

fn value_matches_type(value: &Value, expected: &Value) -> bool {
    match expected {
        Value::String(ty) => single_type_match(value, ty),
        Value::Array(arr) => arr
            .iter()
            .filter_map(Value::as_str)
            .any(|ty| single_type_match(value, ty)),
        _ => true,
    }
}

fn single_type_match(value: &Value, ty: &str) -> bool {
    match ty {
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "null" => value.is_null(),
        "array" => value.is_array(),
        "object" => value.is_object(),
        // Strict integer check: reject floats like 1.5, strings, booleans.
        "integer" => value.is_i64() || value.is_u64(),
        "number" => value.is_number(),
        _ => true,
    }
}

fn json_type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) if n.is_i64() || n.is_u64() => "integer",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn format_expected_type(expected: &Value) -> String {
    match expected {
        Value::String(s) => s.clone(),
        Value::Array(arr) => arr
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(" | "),
        other => other.to_string(),
    }
}

fn closest_match<'a>(needle: &str, candidates: &[&'a str]) -> Option<&'a str> {
    let mut best: Option<(&'a str, usize)> = None;
    let n_low = needle.to_ascii_lowercase();
    for &cand in candidates {
        let d = levenshtein(&n_low, &cand.to_ascii_lowercase());
        let max_dist = (cand.len() / 2).clamp(2, 4);
        if d <= max_dist && best.is_none_or(|(_, bd)| d < bd) {
            best = Some((cand, d));
        }
    }
    best.map(|(s, _)| s)
}

fn levenshtein(a: &str, b: &str) -> usize {
    let av: Vec<char> = a.chars().collect();
    let bv: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=bv.len()).collect();
    let mut curr = vec![0; bv.len() + 1];
    for (i, &ac) in av.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &bc) in bv.iter().enumerate() {
            let cost = usize::from(ac != bc);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[bv.len()]
}

fn is_multiple_of(num: f64, mult: f64) -> bool {
    if !num.is_finite() || !mult.is_finite() || mult <= 0.0 {
        return false;
    }
    let ratio = num / mult;
    let rounded = ratio.round();
    if !rounded.is_finite() {
        return false;
    }
    let eps = 1e-9_f64.max(1e-9 * ratio.abs());
    (ratio - rounded).abs() <= eps
}

fn json_values_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(na), Value::Number(nb)) => match (na.as_f64(), nb.as_f64()) {
            (Some(fa), Some(fb)) => fa == fb,
            _ => na == nb,
        },
        (Value::Array(aa), Value::Array(ab)) => {
            aa.len() == ab.len()
                && aa
                    .iter()
                    .zip(ab.iter())
                    .all(|(x, y)| json_values_equal(x, y))
        }
        (Value::Object(oa), Value::Object(ob)) => {
            oa.len() == ob.len()
                && oa
                    .iter()
                    .all(|(k, va)| ob.get(k).is_some_and(|vb| json_values_equal(va, vb)))
        }
        _ => a == b,
    }
}

fn array_items_unique(arr: &[Value]) -> bool {
    for i in 0..arr.len() {
        for j in (i + 1)..arr.len() {
            if json_values_equal(&arr[i], &arr[j]) {
                return false;
            }
        }
    }
    true
}

fn validate_string_format(fmt: &str, s: &str) -> bool {
    match fmt {
        "date" => {
            if !s.is_ascii() || s.len() != 10 {
                return false;
            }
            let b = s.as_bytes();
            b[4] == b'-'
                && b[7] == b'-'
                && b[0..4].iter().all(u8::is_ascii_digit)
                && b[5..7].iter().all(u8::is_ascii_digit)
                && b[8..10].iter().all(u8::is_ascii_digit)
                && (1..=12).contains(&s[5..7].parse::<u32>().unwrap_or(0))
                && (1..=31).contains(&s[8..10].parse::<u32>().unwrap_or(0))
        }
        "time" => validate_rfc3339_time(s),
        "date-time" => {
            if !s.is_ascii() || s.len() < 20 {
                return false;
            }
            let b = s.as_bytes();
            (b[10] == b'T' || b[10] == b't')
                && validate_string_format("date", &s[..10])
                && validate_rfc3339_time(&s[11..])
        }
        "duration" => {
            if !s.is_ascii() || s.len() < 2 || !s.starts_with('P') {
                return false;
            }
            s.bytes().skip(1).all(|c| {
                c.is_ascii_digit()
                    || matches!(c, b'Y' | b'M' | b'W' | b'D' | b'T' | b'H' | b'S' | b'.')
            })
        }
        "email" => {
            let Some((local, domain)) = s.split_once('@') else {
                return false;
            };
            !local.is_empty()
                && !local.chars().any(char::is_whitespace)
                && !domain.chars().any(char::is_whitespace)
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
        }
        "hostname" => {
            if !s.is_ascii() || s.is_empty() || s.len() > 253 {
                return false;
            }
            s.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'-')
            })
        }
        "uri" => {
            let Some((scheme, rest)) = s.split_once(':') else {
                return false;
            };
            !rest.is_empty()
                && !s.chars().any(char::is_whitespace)
                && scheme.is_ascii()
                && scheme
                    .bytes()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphabetic())
                && scheme
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
        }
        "uuid" => {
            if !s.is_ascii() || s.len() != 36 {
                return false;
            }
            let b = s.as_bytes();
            b[8] == b'-'
                && b[13] == b'-'
                && b[18] == b'-'
                && b[23] == b'-'
                && b.iter()
                    .enumerate()
                    .all(|(i, c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
        }
        "ipv4" => s.parse::<std::net::Ipv4Addr>().is_ok(),
        "ipv6" => s.parse::<std::net::Ipv6Addr>().is_ok(),
        _ => true,
    }
}

fn validate_rfc3339_time(s: &str) -> bool {
    if !s.is_ascii() || s.len() < 9 {
        return false;
    }
    let b = s.as_bytes();
    if !(b[2] == b':'
        && b[5] == b':'
        && b[0..2].iter().all(u8::is_ascii_digit)
        && b[3..5].iter().all(u8::is_ascii_digit)
        && b[6..8].iter().all(u8::is_ascii_digit))
    {
        return false;
    }
    let hh = s[0..2].parse::<u32>().unwrap_or(99);
    let mm = s[3..5].parse::<u32>().unwrap_or(99);
    let ss = s[6..8].parse::<u32>().unwrap_or(99);
    if hh > 23 || mm > 59 || ss > 60 {
        return false;
    }
    let mut rest = &s[8..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if frac_len == 0 {
            return false;
        }
        rest = &after_dot[frac_len..];
    }
    if rest == "Z" || rest == "z" {
        return true;
    }
    if rest.len() == 6 {
        let rb = rest.as_bytes();
        let sign_ok = rb[0] == b'+' || rb[0] == b'-';
        let digits_ok = rb[3] == b':'
            && rb[1..3].iter().all(u8::is_ascii_digit)
            && rb[4..6].iter().all(u8::is_ascii_digit);
        if sign_ok && digits_ok {
            let oh = rest[1..3].parse::<u32>().unwrap_or(99);
            let om = rest[4..6].parse::<u32>().unwrap_or(99);
            return oh <= 23 && om <= 59;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_runtime_error_never_returns_empty_message() {
        let err = classify_runtime_error_with_mutation("iosmux_exec", true, "   \n\x00  ");
        assert!(!err.message.trim().is_empty());
        assert!(err.message.contains("iosmux_exec"));
        assert!(err.message.contains("empty error response"));
    }
}
