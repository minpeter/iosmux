//! `x86sim` CLI command validation, output parsers, plist/app extraction, and file confinement.

use std::path::{Path, PathBuf};

use iosmux_core::{DeviceKind, InstalledApp, IosmuxError, Result, SavedStateInfo, SettleResult};
use serde_json::{Value, json};

/// Infer the specific `DeviceKind` for an `x86sim` device from its OS/model strings.
pub fn classify_x86sim_device_kind(os_or_platform: &str, model: &str) -> DeviceKind {
    let os_l = os_or_platform.to_ascii_lowercase();
    let model_l = model.to_ascii_lowercase();
    if os_l.contains("watch") || model_l.contains("watch") {
        DeviceKind::X86SimWatch
    } else if os_l.contains("vision") || os_l.contains("xros") || model_l.contains("vision") {
        DeviceKind::X86SimVision
    } else if os_l.contains("tvos") || model_l.contains("apple tv") {
        DeviceKind::X86SimTv
    } else if model_l.contains("duo") || model_l.contains("fold") {
        DeviceKind::X86SimDuo
    } else {
        DeviceKind::X86Sim
    }
}

pub(crate) fn is_sensitive_or_ref_form_key(key: &str) -> bool {
    let trimmed = key.trim();
    trimmed.starts_with('@') || iosmux_core::is_secure_role_or_label("", trimmed)
}

pub(crate) fn form_requires_secure_stdin_fallback(fields: &[(String, String)]) -> bool {
    fields.iter().any(|(k, _)| is_sensitive_or_ref_form_key(k))
}

pub(crate) fn validate_x86sim_bundle_id(bundle_id: &str) -> Result<&str> {
    let bid = bundle_id.trim();
    if bid.is_empty() {
        return Err(IosmuxError::Config(
            "defaults_read requires non-empty bundle_id".into(),
        ));
    }
    if bid.contains('/')
        || bid.contains('\\')
        || bid.contains("..")
        || bid.contains('\0')
        || bid.chars().any(char::is_control)
    {
        return Err(IosmuxError::Config(format!(
            "defaults_read bundle_id `{bid}` contains forbidden path or control characters"
        )));
    }
    Ok(bid)
}

pub(crate) fn validate_remote_pull_path(remote: &str) -> Result<PathBuf> {
    if remote.contains('\0') || remote.contains('\\') {
        return Err(IosmuxError::Config(format!(
            "file_pull remote path `{remote}` contains forbidden characters"
        )));
    }
    if Path::new(remote).components().any(|c| {
        matches!(
            c,
            std::path::Component::ParentDir | std::path::Component::Prefix(_)
        )
    }) {
        return Err(IosmuxError::Config(format!(
            "file_pull remote path `{remote}` must not contain parent-directory traversal (`..`)"
        )));
    }
    let rel_str = remote.trim_start_matches('/');
    if rel_str.trim().is_empty() {
        return Err(IosmuxError::Config(
            "file_pull remote path must not be empty".into(),
        ));
    }
    let mut clean_rel = PathBuf::new();
    for comp in Path::new(rel_str).components() {
        match comp {
            std::path::Component::Normal(seg) => clean_rel.push(seg),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => {
                return Err(IosmuxError::Config(format!(
                    "file_pull remote path `{remote}` contains invalid path component"
                )));
            }
        }
    }
    if clean_rel.as_os_str().is_empty() {
        return Err(IosmuxError::Config(
            "file_pull remote path must not be empty".into(),
        ));
    }
    Ok(clean_rel)
}

pub(crate) fn resolve_safe_file_pull_path(base: &Path, remote: &str) -> Result<PathBuf> {
    let rel = validate_remote_pull_path(remote)?;
    let canon_base = std::fs::canonicalize(base).map_err(|err| IosmuxError::CommandFailed {
        cmd: format!("x86sim:file_pull({remote})"),
        stderr: format!("device path `{}` is not accessible: {err}", base.display()),
    })?;
    let candidates = [
        canon_base
            .join("data/Containers/Shared/AppGroup")
            .join(&rel),
        canon_base.join("data").join(&rel),
    ];
    for cand in candidates {
        let Ok(canon_cand) = std::fs::canonicalize(&cand) else {
            continue;
        };
        if canon_cand.starts_with(&canon_base) && canon_cand.is_file() {
            return Ok(canon_cand);
        }
    }
    Err(IosmuxError::CommandFailed {
        cmd: format!("x86sim:file_pull({remote})"),
        stderr: format!(
            "remote file `{remote}` not found under {}",
            canon_base.display()
        ),
    })
}

pub(crate) fn parse_simple_xml_plist_map(xml: &str) -> serde_json::Map<String, Value> {
    let mut map = serde_json::Map::new();
    let mut cursor = xml;
    while let Some(ks) = cursor.find("<key>") {
        let after = &cursor[ks + 5..];
        let Some(ke) = after.find("</key>") else {
            break;
        };
        let key = after[..ke].trim().to_string();
        let rest = &after[ke + 6..];
        let next_key = rest.find("<key>").unwrap_or(rest.len());
        let win = rest[..next_key].trim();
        if let Some(ss) = win.find("<string>")
            && let Some(se) = win[ss + 8..].find("</string>")
        {
            map.insert(
                key,
                Value::String(win[ss + 8..ss + 8 + se].trim().to_string()),
            );
        } else if let Some(is) = win.find("<integer>")
            && let Some(ie) = win[is + 9..].find("</integer>")
            && let Ok(n) = win[is + 9..is + 9 + ie].trim().parse::<i64>()
        {
            map.insert(key, json!(n));
        } else if let Some(rs) = win.find("<real>")
            && let Some(re) = win[rs + 6..].find("</real>")
            && let Ok(f) = win[rs + 6..rs + 6 + re].trim().parse::<f64>()
        {
            map.insert(key, json!(f));
        } else if win.contains("<true/>") {
            map.insert(key, json!(true));
        } else if win.contains("<false/>") {
            map.insert(key, json!(false));
        }
        cursor = rest;
    }
    map
}

/// Parse `x86sim saved list --json` output into typed `SavedStateInfo` entries.
pub fn parse_x86sim_saved_list(val: &Value) -> Vec<SavedStateInfo> {
    let arr = val
        .get("saved")
        .and_then(Value::as_array)
        .or_else(|| val.as_array());
    let Some(items) = arr else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| {
            let name = item
                .get("name")
                .or_else(|| item.get("id"))
                .and_then(Value::as_str)?
                .to_string();
            Some(SavedStateInfo {
                name,
                from: item
                    .get("from")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                model: item
                    .get("model")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                runtime: item
                    .get("runtime")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                home_reached: item
                    .get("home_reached")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                size_mb: item.get("size_mb").and_then(Value::as_u64),
                path: item
                    .get("path")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
            })
        })
        .collect()
}

pub(crate) fn parse_x86sim_listapps(val: &Value) -> Vec<InstalledApp> {
    let mut apps = Vec::new();
    if let Some(arr) = val.as_array() {
        for item in arr {
            let bundle_id = item
                .get("bundle_id")
                .or_else(|| item.get("CFBundleIdentifier"))
                .or_else(|| item.get("id"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if bundle_id.is_empty() {
                continue;
            }
            apps.push(InstalledApp {
                bundle_id,
                name: item
                    .get("name")
                    .or_else(|| item.get("CFBundleDisplayName"))
                    .or_else(|| item.get("CFBundleName"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                app_type: item
                    .get("type")
                    .or_else(|| item.get("ApplicationType"))
                    .and_then(Value::as_str)
                    .unwrap_or("User")
                    .to_string(),
                version: item
                    .get("version")
                    .or_else(|| item.get("CFBundleShortVersionString"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                bundle_path: item
                    .get("path")
                    .or_else(|| item.get("Path"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
            });
        }
    } else if let Some(map) = val.as_object() {
        if let Some(apps_val) = map.get("apps")
            && (apps_val.is_array() || apps_val.is_object())
        {
            return parse_x86sim_listapps(apps_val);
        }
        for (k, item) in map {
            if !item.is_object() {
                continue;
            }
            apps.push(InstalledApp {
                bundle_id: item
                    .get("bundle_id")
                    .or_else(|| item.get("bundleId"))
                    .or_else(|| item.get("CFBundleIdentifier"))
                    .and_then(Value::as_str)
                    .unwrap_or(k)
                    .to_string(),
                name: item
                    .get("name")
                    .or_else(|| item.get("display_name"))
                    .or_else(|| item.get("CFBundleDisplayName"))
                    .or_else(|| item.get("CFBundleName"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                app_type: item
                    .get("type")
                    .or_else(|| item.get("ApplicationType"))
                    .and_then(Value::as_str)
                    .unwrap_or("User")
                    .to_string(),
                version: item
                    .get("version")
                    .or_else(|| item.get("CFBundleShortVersionString"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                bundle_path: item
                    .get("path")
                    .or_else(|| item.get("Path"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
            });
        }
    }
    apps.sort_by(|a, b| a.bundle_id.cmp(&b.bundle_id));
    apps
}

/// Parse JSON from command stdout even when surrounded by warning lines or trailing text.
pub fn parse_json_tolerant(raw: &str, context: &str) -> Result<Value> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(IosmuxError::Parse {
            context: context.to_string(),
            detail: "empty output".into(),
        });
    }
    if let Ok(v) = serde_json::from_str::<Value>(trimmed)
        && (v.is_object() || v.is_array())
    {
        return Ok(v);
    }

    let first_obj = trimmed.find('{');
    let first_arr = trimmed.find('[');
    let start = match (first_obj, first_arr) {
        (Some(a), Some(b)) => a.min(b),
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => {
            return Err(IosmuxError::Parse {
                context: context.to_string(),
                detail: format!(
                    "no JSON object/array found in output: {}",
                    trimmed.chars().take(160).collect::<String>()
                ),
            });
        }
    };

    let candidate = &trimmed[start..];
    if let Ok(v) = serde_json::from_str::<Value>(candidate)
        && (v.is_object() || v.is_array())
    {
        return Ok(v);
    }

    let mut stream = serde_json::Deserializer::from_str(candidate).into_iter::<Value>();
    if let Some(Ok(v)) = stream.next()
        && (v.is_object() || v.is_array())
    {
        return Ok(v);
    }

    Err(IosmuxError::Parse {
        context: context.to_string(),
        detail: format!(
            "failed to parse JSON payload: {}",
            candidate.chars().take(160).collect::<String>()
        ),
    })
}

pub fn parse_wait_still_output(raw: &str, wall_ms: u64) -> SettleResult {
    let trimmed = raw.trim();
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        let settled = v
            .get("settled")
            .or_else(|| v.get("still"))
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let elapsed_ms = v
            .get("elapsed_ms")
            .and_then(Value::as_u64)
            .unwrap_or(wall_ms);
        let moved = v
            .get("moved")
            .and_then(Value::as_bool)
            .unwrap_or(elapsed_ms > 250);
        return SettleResult {
            moved,
            settled,
            elapsed_ms,
            detail: trimmed.to_string(),
        };
    }

    let lower = trimmed.to_ascii_lowercase();
    let settled = !lower.contains("still changing")
        && !lower.contains("timed out")
        && !lower.contains("not settled");
    let elapsed_ms = extract_duration_ms(&lower).unwrap_or(wall_ms);
    let moved = if lower.contains("already still")
        || lower.contains("did not move")
        || lower.contains("nothing moved")
        || lower.contains("was still")
    {
        false
    } else {
        elapsed_ms > 250 || !settled
    };

    SettleResult {
        moved,
        settled,
        elapsed_ms,
        detail: trimmed.to_string(),
    }
}

fn extract_duration_ms(lower: &str) -> Option<u64> {
    let tokens: Vec<&str> = lower.split_whitespace().collect();
    for (i, tok) in tokens.iter().enumerate() {
        let clean = tok.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.');
        if let Some(num) = clean.strip_suffix("ms")
            && let Ok(v) = num.parse::<f64>()
        {
            return Some(v.round() as u64);
        }
        if let Some(num) = clean.strip_suffix('s')
            && !num.is_empty()
            && let Ok(v) = num.parse::<f64>()
        {
            return Some((v * 1000.0).round() as u64);
        }
        if let Ok(v) = clean.parse::<f64>()
            && let Some(next) = tokens.get(i + 1)
        {
            let unit = next.trim_matches(|c: char| !c.is_ascii_alphabetic());
            if unit == "ms" {
                return Some(v.round() as u64);
            }
            if unit == "s" || unit == "sec" || unit == "secs" {
                return Some((v * 1000.0).round() as u64);
            }
        }
    }
    None
}

/// Extract clean bundle ID from `x86sim install` stdout or fallback to `.app/Info.plist`.
pub fn extract_bundle_id(stdout: &str, artifact_path: &Path) -> String {
    let trimmed = stdout.trim();
    if let Ok(v) = serde_json::from_str::<Value>(trimmed)
        && let Some(bid) = v
            .get("bundle_id")
            .or_else(|| v.get("bundleId"))
            .or_else(|| v.get("CFBundleIdentifier"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        return bid.to_string();
    }

    // Look for explicit key/value or reverse-DNS token in stdout lines.
    for line in trimmed.lines().rev() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        if let Some((_, rhs)) = l
            .split_once("bundle_id=")
            .or_else(|| l.split_once("bundle id:"))
            && let Some(tok) = rhs.split_whitespace().next()
        {
            let clean = tok.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ')' | '('));
            if is_probable_bundle_id(clean) {
                return clean.to_string();
            }
        }
        for tok in l.split_whitespace().rev() {
            let clean = tok.trim_matches(|c: char| {
                matches!(c, '"' | '\'' | ',' | ';' | ':' | '(' | ')' | '[' | ']')
            });
            if is_probable_bundle_id(clean) {
                return clean.to_string();
            }
        }
    }

    // Fallback: inspect `<path>/Info.plist` for XML `CFBundleIdentifier`.
    if let Some(bid) = read_bundle_id_from_app_plist(artifact_path) {
        return bid;
    }

    trimmed
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| {
            artifact_path
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default()
        })
}

fn is_probable_bundle_id(token: &str) -> bool {
    if token.len() < 3 || token.contains('/') || token.contains('\\') || token.contains('=') {
        return false;
    }
    let lower = token.to_ascii_lowercase();
    if lower.ends_with(".app")
        || lower.ends_with(".ipa")
        || lower.ends_with(".zip")
        || lower.ends_with(".plist")
        || lower.ends_with(".xcarchive")
        || lower.ends_with(".png")
    {
        return false;
    }
    let mut parts = token.split('.');
    let Some(first) = parts.next() else {
        return false;
    };
    let rest: Vec<&str> = parts.collect();
    if rest.is_empty() || first.is_empty() {
        return false;
    }
    if !first.chars().all(|c| c.is_ascii_alphabetic() || c == '-') {
        return false;
    }
    rest.iter().all(|p| {
        !p.is_empty()
            && p.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    })
}

fn read_bundle_id_from_app_plist(artifact_path: &Path) -> Option<String> {
    let plist_path = if artifact_path.is_dir() {
        artifact_path.join("Info.plist")
    } else {
        return None;
    };
    let raw = std::fs::read_to_string(plist_path).ok()?;
    let key_idx = raw.find("<key>CFBundleIdentifier</key>")?;
    let after = &raw[key_idx + "<key>CFBundleIdentifier</key>".len()..];
    let str_start = after.find("<string>")? + "<string>".len();
    let after_start = &after[str_start..];
    let str_end = after_start.find("</string>")?;
    let bid = after_start[..str_end].trim();
    if bid.is_empty() {
        None
    } else {
        Some(bid.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::X86SimDriver;
    use crate::ax::merge_x86sim_audit_findings;
    use crate::tests::test_device_config;
    use iosmux_core::{AxAuditReport, DeviceOrientation, X86SimFidelity};

    #[test]
    fn extracts_clean_bundle_id_from_stdout_and_plist() {
        let out =
            "Converting ARM64 IPA...\nInstalling...\nInstalled com.example.MyApp successfully\n";
        assert_eq!(
            extract_bundle_id(out, Path::new("/tmp/MyApp.ipa")),
            "com.example.MyApp"
        );

        let app_dir =
            std::env::temp_dir().join(format!("iosmux-test-app-{}.app", std::process::id()));
        std::fs::create_dir_all(&app_dir).unwrap();
        std::fs::write(
            app_dir.join("Info.plist"),
            r#"<?xml version="1.0"?><plist><dict><key>CFBundleIdentifier</key><string>com.example.FromPlist</string></dict></plist>"#,
        )
        .unwrap();
        assert_eq!(extract_bundle_id("ok\n", &app_dir), "com.example.FromPlist");
        let _ = std::fs::remove_dir_all(&app_dir);
    }

    #[test]
    fn parses_wait_still_text_and_json() {
        let ok = parse_wait_still_output("still after 420 ms", 450);
        assert!(ok.settled);
        assert!(ok.moved);
        assert_eq!(ok.elapsed_ms, 420);

        let changing = parse_wait_still_output("still changing after 10s", 10_010);
        assert!(!changing.settled);
        assert!(changing.moved);
        assert_eq!(changing.elapsed_ms, 10_000);

        let nothing_moved =
            parse_wait_still_output("the screen was still (nothing moved in 0.6 s)", 610);
        assert!(nothing_moved.settled);
        assert!(!nothing_moved.moved);
        assert_eq!(nothing_moved.elapsed_ms, 600);

        let js = parse_wait_still_output(r#"{"settled":true,"moved":false,"elapsed_ms":120}"#, 150);
        assert!(js.settled);
        assert!(!js.moved);
        assert_eq!(js.elapsed_ms, 120);
    }

    #[test]
    fn parses_listapps_wrapped_object_and_merges_native_audit() {
        let wrapped = json!({
            "apps": {
                "com.apple.Preferences": {
                    "CFBundleDisplayName": "Settings",
                    "ApplicationType": "System",
                    "CFBundleShortVersionString": "1.0"
                },
                "com.example.App": {
                    "name": "Example",
                    "type": "User"
                }
            }
        });
        let apps = parse_x86sim_listapps(&wrapped);
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[0].bundle_id, "com.apple.Preferences");
        assert_eq!(apps[0].name, "Settings");
        assert_eq!(apps[1].bundle_id, "com.example.App");
        assert_eq!(apps[1].name, "Example");

        assert_eq!(
            DeviceOrientation::parse_str("landscape-left"),
            Some(DeviceOrientation::LandscapeLeft)
        );
        assert_eq!(
            DeviceOrientation::parse_str("portrait-upside-down"),
            Some(DeviceOrientation::PortraitUpsideDown)
        );

        let mut rep = AxAuditReport {
            source: "iosmux-core".into(),
            screen_identity: "test".into(),
            rev: "abc".into(),
            total_nodes: 2,
            interactive_nodes: 1,
            error_count: 0,
            warning_count: 0,
            passed: true,
            issues: vec![],
            native_raw: None,
        };
        let native = json!({
            "findings": [
                {
                    "ref": "e29",
                    "rule": "hit-region",
                    "severity": "warning",
                    "role": "adjustable",
                    "label": "Search",
                    "frame": [161.0, 703.8, 80.0, 30.0],
                    "message": "touch target 80 x 30 pt is smaller than 44 x 44 pt"
                }
            ]
        });
        merge_x86sim_audit_findings(&mut rep, &native);
        assert_eq!(rep.issues.len(), 1);
        assert_eq!(rep.warning_count, 1);
        assert_eq!(rep.issues[0].ref_id.as_deref(), Some("@e29"));
    }

    #[test]
    fn parses_x86sim_saved_list_json() {
        let raw = json!({
            "schema": 1,
            "saved": [
                {
                    "name": "bench-base",
                    "from": "pilot-iphone",
                    "model": "iPhone 17 Pro",
                    "runtime": "ios-27.2-24B8117-arm64",
                    "home_reached": true,
                    "size_mb": 2024,
                    "path": "/tmp/saved/bench-base"
                }
            ]
        });
        let list = parse_x86sim_saved_list(&raw);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "bench-base");
        assert_eq!(list[0].size_mb, Some(2024));
        assert!(list[0].home_reached);
    }

    #[test]
    fn file_pull_confines_paths_and_rejects_traversal_and_host_paths() {
        let root =
            std::env::temp_dir().join(format!("iosmux-x86sim-pull-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let data_dir = root.join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let good_file = data_dir.join("notes.txt");
        std::fs::write(&good_file, "hello").unwrap();

        // Valid relative or container-rooted path succeeds
        let resolved = resolve_safe_file_pull_path(&root, "notes.txt").unwrap();
        assert_eq!(resolved, std::fs::canonicalize(&good_file).unwrap());
        let resolved_slash = resolve_safe_file_pull_path(&root, "/notes.txt").unwrap();
        assert_eq!(resolved_slash, std::fs::canonicalize(&good_file).unwrap());

        // Host `/etc/passwd` MUST NOT be read directly
        assert!(resolve_safe_file_pull_path(&root, "/etc/passwd").is_err());

        // Parent traversal MUST be rejected immediately
        assert!(matches!(
            resolve_safe_file_pull_path(&root, "../../etc/passwd"),
            Err(IosmuxError::Config(_))
        ));
        assert!(matches!(
            resolve_safe_file_pull_path(&root, "sub/../../etc/passwd"),
            Err(IosmuxError::Config(_))
        ));
        assert!(matches!(
            resolve_safe_file_pull_path(&root, "sub\\..\\etc\\passwd"),
            Err(IosmuxError::Config(_))
        ));

        // Symlink escape outside device root MUST be rejected
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let escape_link = data_dir.join("escape");
            let _ = symlink("/etc/passwd", &escape_link);
            assert!(resolve_safe_file_pull_path(&root, "escape").is_err());
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn defaults_read_bundle_id_rejects_traversal_and_fill_form_protects_secrets() {
        assert_eq!(
            validate_x86sim_bundle_id("com.example.App").unwrap(),
            "com.example.App"
        );
        for bad in ["", "  ", "../evil", "a/b", "a\\b", "a\0b", "a\nb"] {
            assert!(
                validate_x86sim_bundle_id(bad).is_err(),
                "expected error for bundle_id `{bad:?}`"
            );
        }

        assert!(form_requires_secure_stdin_fallback(&[(
            "Password".into(),
            "s3cr3t".into()
        )]));
        assert!(form_requires_secure_stdin_fallback(&[(
            "@e4".into(),
            "value".into()
        )]));
        assert!(!form_requires_secure_stdin_fallback(&[(
            "Email".into(),
            "user@example.com".into()
        )]));

        // Fast fidelity caps effective pixel scale to 2; High uses full pixel_density (e.g. 3)
        let mut cfg = test_device_config("x86sim");
        cfg.pixel_density = 3;
        cfg.fidelity = X86SimFidelity::Fast;
        assert_eq!(X86SimDriver::new(cfg.clone()).effective_pixel_scale(), 2.0);
        cfg.fidelity = X86SimFidelity::High;
        assert_eq!(X86SimDriver::new(cfg).effective_pixel_scale(), 3.0);
    }
}
