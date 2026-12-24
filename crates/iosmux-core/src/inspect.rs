//! Pure-Rust `.app` bundle & `.ipa` archive static analyzer (inspired by Emerge Tools):
//! computes binary/framework/assets/localization size breakdowns, Top-10 largest files,
//! and extracts `Info.plist` metadata (`CFBundleIdentifier`, versions, URL schemes,
//! and `NS*UsageDescription` TCC permission keys) with zero external dependencies.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use flate2::read::DeflateDecoder;
use serde::{Deserialize, Serialize};

use crate::error::{IosmuxError, Result};

/// Entry metadata parsed from a ZIP Central Directory inside an `.ipa` archive.
#[derive(Debug, Clone)]
pub(crate) struct ZipCentralEntry {
    pub name: String,
    pub method: u16,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub local_header_offset: usize,
}

/// Parse the ZIP Central Directory of an `.ipa` buffer without external ZIP crates.
pub(crate) fn parse_zip_central_directory(
    data: &[u8],
    context: &str,
) -> Result<Vec<ZipCentralEntry>> {
    if data.len() < 22 || &data[0..4] != b"PK\x03\x04" {
        return Err(IosmuxError::Parse {
            context: context.to_string(),
            detail: "file is not a valid ZIP/.ipa archive".into(),
        });
    }

    let search_start = data.len().saturating_sub(65557);
    let eocd_pos = (search_start..=data.len() - 22)
        .rev()
        .find(|&i| &data[i..i + 4] == b"PK\x05\x06")
        .ok_or_else(|| IosmuxError::Parse {
            context: context.to_string(),
            detail: "ZIP End of Central Directory not found".into(),
        })?;

    let cd_size = u32::from_le_bytes([
        data[eocd_pos + 12],
        data[eocd_pos + 13],
        data[eocd_pos + 14],
        data[eocd_pos + 15],
    ]) as usize;
    let cd_offset = u32::from_le_bytes([
        data[eocd_pos + 16],
        data[eocd_pos + 17],
        data[eocd_pos + 18],
        data[eocd_pos + 19],
    ]) as usize;

    if cd_offset.saturating_add(cd_size) > data.len() {
        return Err(IosmuxError::Parse {
            context: context.to_string(),
            detail: "corrupt ZIP central directory bounds".into(),
        });
    }

    let mut out = Vec::new();
    let mut pos = cd_offset;
    let end = cd_offset + cd_size;
    while pos + 46 <= end && &data[pos..pos + 4] == b"PK\x01\x02" {
        let method = u16::from_le_bytes([data[pos + 10], data[pos + 11]]);
        let comp_sz = u32::from_le_bytes([
            data[pos + 20],
            data[pos + 21],
            data[pos + 22],
            data[pos + 23],
        ]) as u64;
        let uncomp_sz = u32::from_le_bytes([
            data[pos + 24],
            data[pos + 25],
            data[pos + 26],
            data[pos + 27],
        ]) as u64;
        let name_len = u16::from_le_bytes([data[pos + 28], data[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([data[pos + 30], data[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([data[pos + 32], data[pos + 33]]) as usize;
        let local_hdr_off = u32::from_le_bytes([
            data[pos + 42],
            data[pos + 43],
            data[pos + 44],
            data[pos + 45],
        ]) as usize;

        let name_end = pos + 46 + name_len;
        if name_end > end {
            break;
        }
        let name = String::from_utf8_lossy(&data[pos + 46..name_end]).into_owned();
        out.push(ZipCentralEntry {
            name,
            method,
            compressed_size: comp_sz,
            uncompressed_size: uncomp_sz,
            local_header_offset: local_hdr_off,
        });
        pos = name_end + extra_len + comment_len;
    }
    Ok(out)
}

/// Extract up to `max_bytes` of a ZIP entry (supporting both stored `method=0` and
/// raw Deflate `method=8`).
pub(crate) fn extract_zip_entry_bytes(
    data: &[u8],
    entry: &ZipCentralEntry,
    max_bytes: usize,
) -> Option<Vec<u8>> {
    let lh = entry.local_header_offset;
    if lh + 30 > data.len() || &data[lh..lh + 4] != b"PK\x03\x04" {
        return None;
    }
    let lh_name = u16::from_le_bytes([data[lh + 26], data[lh + 27]]) as usize;
    let lh_extra = u16::from_le_bytes([data[lh + 28], data[lh + 29]]) as usize;
    let start = lh + 30 + lh_name + lh_extra;

    match entry.method {
        0 => {
            let len = (entry.uncompressed_size as usize).min(max_bytes);
            let end = start.checked_add(len)?;
            if end > data.len() {
                return None;
            }
            Some(data[start..end].to_vec())
        }
        8 => {
            let comp_len = entry.compressed_size as usize;
            let end = start.checked_add(comp_len)?;
            if end > data.len() {
                return None;
            }
            let mut decoder = DeflateDecoder::new(&data[start..end]).take(max_bytes as u64);
            let mut out = Vec::with_capacity((entry.uncompressed_size as usize).min(max_bytes));
            decoder.read_to_end(&mut out).ok()?;
            Some(out)
        }
        _ => None,
    }
}

pub(crate) fn populate_report_from_plist_bytes(bytes: &[u8], report: &mut AppInspectionReport) {
    if bytes.starts_with(b"bplist00") {
        report.bundle_id = crate::artifact::extract_bplist_top_string(bytes, "CFBundleIdentifier");
        report.display_name =
            crate::artifact::extract_bplist_top_string(bytes, "CFBundleDisplayName")
                .or_else(|| crate::artifact::extract_bplist_top_string(bytes, "CFBundleName"));
        report.short_version =
            crate::artifact::extract_bplist_top_string(bytes, "CFBundleShortVersionString");
        report.build_version = crate::artifact::extract_bplist_top_string(bytes, "CFBundleVersion");
        report.minimum_os_version =
            crate::artifact::extract_bplist_top_string(bytes, "MinimumOSVersion");
        report.executable_name =
            crate::artifact::extract_bplist_top_string(bytes, "CFBundleExecutable");
    } else if let Ok(text) = std::str::from_utf8(bytes) {
        populate_from_xml_plist(text, report);
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppFileEntry {
    pub path: String,
    pub bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compressed_bytes: Option<u64>,
    pub category: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppCategoryBreakdown {
    pub executable_bytes: u64,
    pub frameworks_bytes: u64,
    pub plugins_bytes: u64,
    pub assets_car_bytes: u64,
    pub localizations_bytes: u64,
    pub other_bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppInspectionReport {
    pub artifact_path: String,
    pub artifact_kind: String,
    pub total_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compressed_bytes: Option<u64>,
    pub file_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub short_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minimum_os_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable_name: Option<String>,
    #[serde(default)]
    pub url_schemes: Vec<String>,
    #[serde(default)]
    pub tcc_permissions: BTreeMap<String, String>,
    pub breakdown: AppCategoryBreakdown,
    pub largest_files: Vec<AppFileEntry>,
}

/// Inspect a local `.app` directory or `.ipa` archive.
pub fn inspect_app_artifact(path: &Path) -> Result<AppInspectionReport> {
    if !path.exists() {
        return Err(IosmuxError::Config(format!(
            "artifact does not exist: {}",
            path.display()
        )));
    }
    if path.is_dir() {
        inspect_app_dir(path)
    } else {
        inspect_ipa_zip(path)
    }
}

fn classify_entry(rel_path: &str, executable_name: Option<&str>) -> &'static str {
    let norm = rel_path.trim_start_matches("./");
    // Strip `Payload/Foo.app/` prefix when inspecting `.ipa`
    let inner = if let Some(rest) = norm.strip_prefix("Payload/") {
        if let Some((_, after_app)) = rest.split_once(".app/") {
            after_app
        } else {
            norm
        }
    } else {
        norm
    };
    if let Some(exec) = executable_name
        && !exec.is_empty()
        && inner == exec
    {
        return "executable";
    }
    if inner.starts_with("Frameworks/") {
        "frameworks"
    } else if inner.starts_with("PlugIns/") || inner.starts_with("Extensions/") {
        "plugins"
    } else if inner.eq_ignore_ascii_case("Assets.car") || inner.ends_with("/Assets.car") {
        "assets_car"
    } else if inner.contains(".lproj/") {
        "localizations"
    } else {
        "other"
    }
}

fn add_to_breakdown(bd: &mut AppCategoryBreakdown, cat: &str, bytes: u64) {
    match cat {
        "executable" => bd.executable_bytes += bytes,
        "frameworks" => bd.frameworks_bytes += bytes,
        "plugins" => bd.plugins_bytes += bytes,
        "assets_car" => bd.assets_car_bytes += bytes,
        "localizations" => bd.localizations_bytes += bytes,
        _ => bd.other_bytes += bytes,
    }
}

fn inspect_app_dir(root: &Path) -> Result<AppInspectionReport> {
    let mut report = AppInspectionReport {
        artifact_path: root.display().to_string(),
        artifact_kind: "app_bundle".into(),
        ..AppInspectionReport::default()
    };

    let plist_path = root.join("Info.plist");
    if plist_path.is_file()
        && let Ok(bytes) = std::fs::read(&plist_path)
    {
        populate_report_from_plist_bytes(&bytes, &mut report);
    }

    let mut entries = Vec::new();
    walk_dir_collect(root, root, report.executable_name.as_deref(), &mut entries)?;
    report.file_count = entries.len();
    for e in &entries {
        report.total_bytes += e.bytes;
        add_to_breakdown(&mut report.breakdown, &e.category, e.bytes);
    }
    entries.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.path.cmp(&b.path)));
    entries.truncate(10);
    report.largest_files = entries;
    Ok(report)
}

fn walk_dir_collect(
    root: &Path,
    cur: &Path,
    exec_name: Option<&str>,
    out: &mut Vec<AppFileEntry>,
) -> Result<()> {
    for ent in std::fs::read_dir(cur)? {
        let ent = ent?;
        let p = ent.path();
        let meta = std::fs::symlink_metadata(&p)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            walk_dir_collect(root, &p, exec_name, out)?;
        } else if meta.is_file() {
            let rel = p
                .strip_prefix(root)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            let cat = classify_entry(&rel, exec_name);
            out.push(AppFileEntry {
                path: rel,
                bytes: meta.len(),
                compressed_bytes: None,
                category: cat.into(),
            });
        }
    }
    Ok(())
}

/// Pure-Rust ZIP Central Directory reader for `.ipa` files (supports stored + Deflate
/// entries and both XML & binary `bplist00` `Info.plist`).
fn inspect_ipa_zip(path: &Path) -> Result<AppInspectionReport> {
    let data = std::fs::read(path)?;
    let ctx = format!("inspect_app_artifact({})", path.display());
    let cd_entries = parse_zip_central_directory(&data, &ctx)?;

    let mut report = AppInspectionReport {
        artifact_path: path.display().to_string(),
        artifact_kind: "ipa_archive".into(),
        compressed_bytes: Some(data.len() as u64),
        ..AppInspectionReport::default()
    };

    let mut raw_entries: Vec<(String, u64, u64)> = Vec::new();
    for entry in &cd_entries {
        if entry.name.ends_with('/') {
            continue;
        }
        // Extract top-level Payload/*.app/Info.plist (stored OR deflated, XML OR bplist00)
        if entry.name.starts_with("Payload/")
            && entry.name.ends_with(".app/Info.plist")
            && entry.name.matches('/').count() == 2
            && let Some(bytes) = extract_zip_entry_bytes(&data, entry, 2 * 1024 * 1024)
        {
            populate_report_from_plist_bytes(&bytes, &mut report);
        }
        raw_entries.push((
            entry.name.clone(),
            entry.uncompressed_size,
            entry.compressed_size,
        ));
    }

    let mut entries = Vec::with_capacity(raw_entries.len());
    for (name, uncomp_sz, comp_sz) in raw_entries {
        let cat = classify_entry(&name, report.executable_name.as_deref());
        report.total_bytes += uncomp_sz;
        add_to_breakdown(&mut report.breakdown, cat, uncomp_sz);
        entries.push(AppFileEntry {
            path: name,
            bytes: uncomp_sz,
            compressed_bytes: Some(comp_sz),
            category: cat.into(),
        });
    }
    report.file_count = entries.len();
    entries.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.path.cmp(&b.path)));
    entries.truncate(10);
    report.largest_files = entries;
    Ok(report)
}

/// Update `<dict>` nesting depth across an XML plist fragment.
fn update_dict_depth(segment: &str, depth: &mut usize) {
    let mut s = segment;
    while let Some(pos) = s.find('<') {
        s = &s[pos + 1..];
        let Some(end) = s.find('>') else {
            break;
        };
        let tag = s[..end].trim();
        if tag == "dict" {
            *depth += 1;
        } else if tag == "/dict" {
            *depth = depth.saturating_sub(1);
        }
        s = &s[end + 1..];
    }
}

/// Lightweight XML `Info.plist` extractor for core metadata, URL schemes, and TCC usage strings.
pub fn populate_from_xml_plist(xml: &str, report: &mut AppInspectionReport) {
    let mut cursor = xml;
    let mut dict_depth = 0usize;

    while let Some(k_start) = cursor.find("<key>") {
        update_dict_depth(&cursor[..k_start], &mut dict_depth);
        let after_open = &cursor[k_start + 5..];
        let Some(k_end) = after_open.find("</key>") else {
            break;
        };
        let key = after_open[..k_end].trim();
        let rest = &after_open[k_end + 6..];

        if key == "CFBundleURLSchemes" {
            if let Some(arr_start) = rest.find("<array>")
                && let Some(arr_end) = rest[arr_start..].find("</array>")
            {
                let mut arr_body = &rest[arr_start + 7..arr_start + arr_end];
                while let Some(s_start) = arr_body.find("<string>") {
                    let s_after = &arr_body[s_start + 8..];
                    let Some(s_end) = s_after.find("</string>") else {
                        break;
                    };
                    let scheme = s_after[..s_end].trim();
                    if !scheme.is_empty() && !report.url_schemes.iter().any(|u| u == scheme) {
                        report.url_schemes.push(scheme.to_string());
                    }
                    arr_body = &s_after[s_end + 9..];
                }
            }
            cursor = rest;
            continue;
        }

        // Only populate top-level app metadata from the root `<dict>` (`dict_depth <= 1`)
        // so nested `<dict>` blocks (e.g. `NSExtension` or `CFBundleDocumentTypes`) cannot
        // overwrite `CFBundleIdentifier` or other top-level keys.
        if dict_depth <= 1 {
            // Grab immediately following `<string>...</string>` before the next `<key>` or dict boundary.
            let next_bound = [
                rest.find("<key>"),
                rest.find("</dict>"),
                rest.find("<dict>"),
            ]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(rest.len());
            let window = &rest[..next_bound];
            if let Some(s_start) = window.find("<string>") {
                let s_after = &window[s_start + 8..];
                if let Some(s_end) = s_after.find("</string>") {
                    let val = s_after[..s_end].trim().to_string();
                    match key {
                        "CFBundleIdentifier" => report.bundle_id = Some(val),
                        "CFBundleDisplayName" => report.display_name = Some(val),
                        "CFBundleName" if report.display_name.is_none() => {
                            report.display_name = Some(val);
                        }
                        "CFBundleShortVersionString" => report.short_version = Some(val),
                        "CFBundleVersion" => report.build_version = Some(val),
                        "MinimumOSVersion" => report.minimum_os_version = Some(val),
                        "CFBundleExecutable" => report.executable_name = Some(val),
                        other if other.starts_with("NS") && other.ends_with("UsageDescription") => {
                            report.tcc_permissions.insert(other.to_string(), val);
                        }
                        _ => {}
                    }
                }
            }
        }
        cursor = rest;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspects_app_bundle_plist_sizes_schemes_and_tcc_keys() {
        let dir = std::env::temp_dir().join(format!(
            "iosmux-inspect-test-{}.app",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(dir.join("Frameworks")).unwrap();
        std::fs::create_dir_all(dir.join("en.lproj")).unwrap();
        std::fs::write(
            dir.join("Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.example.Demo</string>
  <key>CFBundleDisplayName</key><string>DemoApp</string>
  <key>CFBundleShortVersionString</key><string>2.4.0</string>
  <key>CFBundleVersion</key><string>420</string>
  <key>MinimumOSVersion</key><string>17.0</string>
  <key>CFBundleExecutable</key><string>DemoBin</string>
  <key>NSCameraUsageDescription</key><string>Scan QR codes</string>
  <key>NSLocationWhenInUseUsageDescription</key><string>Find stores nearby</string>
  <key>CFBundleURLTypes</key>
  <array><dict>
    <key>CFBundleURLSchemes</key>
    <array><string>demoapp</string><string>demo-oauth</string></array>
  </dict></array>
</dict></plist>"#,
        )
        .unwrap();
        std::fs::write(dir.join("DemoBin"), vec![0u8; 4096]).unwrap();
        std::fs::write(dir.join("Assets.car"), vec![1u8; 2048]).unwrap();
        std::fs::write(dir.join("Frameworks/Core.dylib"), vec![2u8; 1024]).unwrap();
        std::fs::write(dir.join("en.lproj/Localizable.strings"), vec![3u8; 256]).unwrap();

        let rep = inspect_app_artifact(&dir).unwrap();
        assert_eq!(rep.artifact_kind, "app_bundle");
        assert_eq!(rep.bundle_id.as_deref(), Some("com.example.Demo"));
        assert_eq!(rep.display_name.as_deref(), Some("DemoApp"));
        assert_eq!(rep.short_version.as_deref(), Some("2.4.0"));
        assert_eq!(rep.minimum_os_version.as_deref(), Some("17.0"));
        assert_eq!(rep.url_schemes, vec!["demoapp", "demo-oauth"]);
        assert_eq!(rep.tcc_permissions.len(), 2);
        assert_eq!(rep.breakdown.executable_bytes, 4096);
        assert_eq!(rep.breakdown.assets_car_bytes, 2048);
        assert_eq!(rep.breakdown.frameworks_bytes, 1024);
        assert_eq!(rep.breakdown.localizations_bytes, 256);
        assert_eq!(rep.largest_files[0].path, "DemoBin");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn nested_dict_does_not_overwrite_top_level_bundle_identifier() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.example.MainApp</string>
  <key>NSExtension</key>
  <dict>
    <key>CFBundleIdentifier</key><string>com.example.NestedExtension</string>
    <key>CFBundleDisplayName</key><string>NestedName</string>
  </dict>
  <key>CFBundleShortVersionString</key><string>3.0.0</string>
  <key>CFBundleURLTypes</key>
  <array><dict>
    <key>CFBundleURLSchemes</key><array><string>mainapp</string></array>
  </dict></array>
</dict></plist>"#;
        let mut rep = AppInspectionReport::default();
        populate_from_xml_plist(xml, &mut rep);
        assert_eq!(rep.bundle_id.as_deref(), Some("com.example.MainApp"));
        assert_eq!(rep.display_name, None);
        assert_eq!(rep.short_version.as_deref(), Some("3.0.0"));
        assert_eq!(rep.url_schemes, vec!["mainapp"]);
    }
}
