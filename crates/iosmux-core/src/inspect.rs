//! Pure-Rust `.app` bundle & `.ipa` archive static analyzer (inspired by Emerge Tools):
//! computes binary/framework/assets/localization size breakdowns, Top-10 largest files,
//! and extracts `Info.plist` metadata (`CFBundleIdentifier`, versions, URL schemes,
//! and `NS*UsageDescription` TCC permission keys) with zero external dependencies.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use flate2::read::DeflateDecoder;
use serde::{Deserialize, Serialize};

use crate::error::{IosmuxError, Result};

const ZIP_EOCD_TAIL_MAX: usize = 65_557;
const MAX_CENTRAL_DIR_BYTES: usize = 64 * 1024 * 1024;

/// Entry metadata parsed from a ZIP Central Directory inside an `.ipa` archive.
#[derive(Debug, Clone)]
pub(crate) struct ZipCentralEntry {
    pub name: String,
    pub method: u16,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub external_attrs: u32,
    pub local_header_offset: usize,
}

#[derive(Debug, Clone, Copy)]
struct ZipEocdInfo {
    total_entries: usize,
    cd_offset: u64,
    cd_size: usize,
}

fn parse_zip_eocd_strict(tail: &[u8], total_file_len: u64, context: &str) -> Result<ZipEocdInfo> {
    if tail.len() < 22 || total_file_len < 22 {
        return Err(IosmuxError::Parse {
            context: context.to_string(),
            detail: "file is not a valid ZIP/.ipa archive".into(),
        });
    }

    let eocd_pos = (0..=tail.len() - 22)
        .rev()
        .find(|&i| {
            if &tail[i..i + 4] != b"PK\x05\x06" {
                return false;
            }
            let comment_len = u16::from_le_bytes([tail[i + 20], tail[i + 21]]) as usize;
            i.checked_add(22)
                .and_then(|end| end.checked_add(comment_len))
                == Some(tail.len())
        })
        .ok_or_else(|| IosmuxError::Parse {
            context: context.to_string(),
            detail: "ZIP End of Central Directory not found".into(),
        })?;

    let disk_num = u16::from_le_bytes([tail[eocd_pos + 4], tail[eocd_pos + 5]]);
    let cd_start_disk = u16::from_le_bytes([tail[eocd_pos + 6], tail[eocd_pos + 7]]);
    let entries_on_disk = u16::from_le_bytes([tail[eocd_pos + 8], tail[eocd_pos + 9]]);
    let total_entries = u16::from_le_bytes([tail[eocd_pos + 10], tail[eocd_pos + 11]]);
    let cd_size_u32 = u32::from_le_bytes([
        tail[eocd_pos + 12],
        tail[eocd_pos + 13],
        tail[eocd_pos + 14],
        tail[eocd_pos + 15],
    ]);
    let cd_offset_u32 = u32::from_le_bytes([
        tail[eocd_pos + 16],
        tail[eocd_pos + 17],
        tail[eocd_pos + 18],
        tail[eocd_pos + 19],
    ]);

    if disk_num == u16::MAX
        || cd_start_disk == u16::MAX
        || entries_on_disk == u16::MAX
        || total_entries == u16::MAX
        || cd_size_u32 == u32::MAX
        || cd_offset_u32 == u32::MAX
    {
        return Err(IosmuxError::Parse {
            context: context.to_string(),
            detail: "ZIP64 sentinel values are not supported by strict ZIP validator".into(),
        });
    }
    if disk_num != 0 || cd_start_disk != 0 || entries_on_disk != total_entries {
        return Err(IosmuxError::Parse {
            context: context.to_string(),
            detail: "multi-disk or inconsistent ZIP EOCD entry counts".into(),
        });
    }
    if total_entries == 0 || cd_size_u32 == 0 {
        return Err(IosmuxError::Parse {
            context: context.to_string(),
            detail: "empty ZIP archive rejected".into(),
        });
    }

    let eocd_tail_dist = (tail.len() - eocd_pos) as u64;
    let Some(eocd_file_offset) = total_file_len.checked_sub(eocd_tail_dist) else {
        return Err(IosmuxError::Parse {
            context: context.to_string(),
            detail: "corrupt ZIP EOCD offset".into(),
        });
    };
    let cd_offset = u64::from(cd_offset_u32);
    let cd_size_u64 = u64::from(cd_size_u32);
    let Some(cd_end) = cd_offset.checked_add(cd_size_u64) else {
        return Err(IosmuxError::Parse {
            context: context.to_string(),
            detail: "corrupt ZIP central directory bounds".into(),
        });
    };
    if cd_end > eocd_file_offset || cd_end > total_file_len {
        return Err(IosmuxError::Parse {
            context: context.to_string(),
            detail: "corrupt ZIP central directory bounds".into(),
        });
    }
    let cd_size = usize::try_from(cd_size_u32).map_err(|_| IosmuxError::Parse {
        context: context.to_string(),
        detail: "ZIP central directory size overflow".into(),
    })?;
    if cd_size > MAX_CENTRAL_DIR_BYTES {
        return Err(IosmuxError::Parse {
            context: context.to_string(),
            detail: format!(
                "ZIP central directory size ({cd_size} bytes) exceeds safety limit ({MAX_CENTRAL_DIR_BYTES} bytes)"
            ),
        });
    }

    Ok(ZipEocdInfo {
        total_entries: usize::from(total_entries),
        cd_offset,
        cd_size,
    })
}

fn parse_zip_central_directory_slice_strict(
    cd_bytes: &[u8],
    expected_entries: usize,
    context: &str,
) -> Result<Vec<ZipCentralEntry>> {
    let end = cd_bytes.len();
    let mut out = Vec::with_capacity(expected_entries.min(4096));
    let mut pos = 0usize;

    while pos < end {
        let Some(hdr_end) = pos.checked_add(46) else {
            return Err(IosmuxError::Parse {
                context: context.to_string(),
                detail: "ZIP central directory header offset overflow".into(),
            });
        };
        if hdr_end > end {
            return Err(IosmuxError::Parse {
                context: context.to_string(),
                detail: "truncated ZIP central directory header".into(),
            });
        }
        if &cd_bytes[pos..pos + 4] != b"PK\x01\x02" {
            return Err(IosmuxError::Parse {
                context: context.to_string(),
                detail: "corrupt ZIP central directory entry signature".into(),
            });
        }

        let method = u16::from_le_bytes([cd_bytes[pos + 10], cd_bytes[pos + 11]]);
        let comp_sz_u32 = u32::from_le_bytes([
            cd_bytes[pos + 20],
            cd_bytes[pos + 21],
            cd_bytes[pos + 22],
            cd_bytes[pos + 23],
        ]);
        let uncomp_sz_u32 = u32::from_le_bytes([
            cd_bytes[pos + 24],
            cd_bytes[pos + 25],
            cd_bytes[pos + 26],
            cd_bytes[pos + 27],
        ]);
        let name_len = u16::from_le_bytes([cd_bytes[pos + 28], cd_bytes[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([cd_bytes[pos + 30], cd_bytes[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([cd_bytes[pos + 32], cd_bytes[pos + 33]]) as usize;
        let external_attrs = u32::from_le_bytes([
            cd_bytes[pos + 38],
            cd_bytes[pos + 39],
            cd_bytes[pos + 40],
            cd_bytes[pos + 41],
        ]);
        let local_hdr_off_u32 = u32::from_le_bytes([
            cd_bytes[pos + 42],
            cd_bytes[pos + 43],
            cd_bytes[pos + 44],
            cd_bytes[pos + 45],
        ]);

        if comp_sz_u32 == u32::MAX || uncomp_sz_u32 == u32::MAX || local_hdr_off_u32 == u32::MAX {
            return Err(IosmuxError::Parse {
                context: context.to_string(),
                detail: "ZIP64 central directory entry sentinel is not supported".into(),
            });
        }
        let local_hdr_off = usize::try_from(local_hdr_off_u32).map_err(|_| IosmuxError::Parse {
            context: context.to_string(),
            detail: "ZIP local header offset overflow".into(),
        })?;

        let Some(name_end) = hdr_end.checked_add(name_len) else {
            return Err(IosmuxError::Parse {
                context: context.to_string(),
                detail: "ZIP central directory entry name length overflow".into(),
            });
        };
        if name_end > end {
            return Err(IosmuxError::Parse {
                context: context.to_string(),
                detail: "truncated ZIP central directory entry name".into(),
            });
        }
        let Some(next_pos) = name_end
            .checked_add(extra_len)
            .and_then(|p| p.checked_add(comment_len))
        else {
            return Err(IosmuxError::Parse {
                context: context.to_string(),
                detail: "ZIP central directory entry trailing length overflow".into(),
            });
        };
        if next_pos > end {
            return Err(IosmuxError::Parse {
                context: context.to_string(),
                detail: "truncated ZIP central directory entry extra/comment".into(),
            });
        }

        let name = String::from_utf8_lossy(&cd_bytes[hdr_end..name_end]).into_owned();
        out.push(ZipCentralEntry {
            name,
            method,
            compressed_size: u64::from(comp_sz_u32),
            uncompressed_size: u64::from(uncomp_sz_u32),
            external_attrs,
            local_header_offset: local_hdr_off,
        });
        pos = next_pos;
    }

    if pos != end {
        return Err(IosmuxError::Parse {
            context: context.to_string(),
            detail: "trailing unparsed bytes in ZIP central directory".into(),
        });
    }
    if out.len() != expected_entries {
        return Err(IosmuxError::Parse {
            context: context.to_string(),
            detail: format!(
                "ZIP central directory entry count mismatch: parsed {} entries, EOCD declared {expected_entries}",
                out.len()
            ),
        });
    }
    Ok(out)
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

    let tail_start = data.len().saturating_sub(ZIP_EOCD_TAIL_MAX);
    let eocd = parse_zip_eocd_strict(&data[tail_start..], data.len() as u64, context)?;
    let cd_start = usize::try_from(eocd.cd_offset).map_err(|_| IosmuxError::Parse {
        context: context.to_string(),
        detail: "corrupt ZIP central directory offset".into(),
    })?;
    let Some(cd_end) = cd_start.checked_add(eocd.cd_size) else {
        return Err(IosmuxError::Parse {
            context: context.to_string(),
            detail: "corrupt ZIP central directory bounds".into(),
        });
    };
    if cd_end > data.len() {
        return Err(IosmuxError::Parse {
            context: context.to_string(),
            detail: "corrupt ZIP central directory bounds".into(),
        });
    }

    parse_zip_central_directory_slice_strict(&data[cd_start..cd_end], eocd.total_entries, context)
}

fn validate_zip_entries_list(entries: &[ZipCentralEntry], context: &str) -> Result<()> {
    for entry in entries {
        if entry.name.contains('\0') {
            return Err(IosmuxError::Parse {
                context: context.to_string(),
                detail: "unsafe ZIP entry contains NUL byte".into(),
            });
        }
        if entry.name.starts_with('/') || entry.name.starts_with('\\') {
            return Err(IosmuxError::Parse {
                context: context.to_string(),
                detail: format!("unsafe ZIP entry with absolute path: `{}`", entry.name),
            });
        }
        if entry.name.split(['/', '\\']).any(|seg| seg == "..") {
            return Err(IosmuxError::Parse {
                context: context.to_string(),
                detail: format!("unsafe ZIP entry with path traversal: `{}`", entry.name),
            });
        }
        let unix_mode = entry.external_attrs >> 16;
        if (unix_mode & 0o170000) == 0o120000 {
            return Err(IosmuxError::Parse {
                context: context.to_string(),
                detail: format!("unsafe ZIP symlink entry rejected: `{}`", entry.name),
            });
        }
    }
    Ok(())
}

/// Validate all entries in a ZIP/IPA archive buffer before extraction to block Zip-Slip path
/// traversal (`..`), absolute paths (leading `/` or `\`), NUL bytes, Unix symlinks
/// (`S_IFLNK = 0o120000`), malformed/truncated central directories, and unsupported ZIP64 archives.
pub fn validate_zip_entries_safe(zip_bytes: &[u8]) -> Result<()> {
    let entries = parse_zip_central_directory(zip_bytes, "validate_zip_entries_safe")?;
    validate_zip_entries_list(&entries, "validate_zip_entries_safe")
}

/// Validate a ZIP/IPA file on disk by seeking only to the tail (`min(file_len, 65_557)` bytes)
/// to locate EOCD and reading ONLY the central directory range into memory (avoiding loading
/// multi-hundred-MB `.ipa` payloads into RAM).
pub fn validate_zip_file_safe(path: &Path) -> Result<()> {
    let ctx = format!("validate_zip_file_safe({})", path.display());
    let mut f = File::open(path)?;
    let file_len = f.metadata()?.len();
    if file_len < 22 {
        return Err(IosmuxError::Parse {
            context: ctx,
            detail: "file is not a valid ZIP/.ipa archive".into(),
        });
    }

    let mut magic = [0u8; 4];
    f.read_exact(&mut magic)?;
    if &magic != b"PK\x03\x04" {
        return Err(IosmuxError::Parse {
            context: ctx,
            detail: "file is not a valid ZIP/.ipa archive".into(),
        });
    }

    let tail_len = file_len.min(ZIP_EOCD_TAIL_MAX as u64) as usize;
    let tail_start = file_len - tail_len as u64;
    f.seek(SeekFrom::Start(tail_start))?;
    let mut tail = vec![0u8; tail_len];
    f.read_exact(&mut tail)?;

    let eocd = parse_zip_eocd_strict(&tail, file_len, &ctx)?;
    f.seek(SeekFrom::Start(eocd.cd_offset))?;
    let mut cd_buf = vec![0u8; eocd.cd_size];
    f.read_exact(&mut cd_buf)?;

    let entries = parse_zip_central_directory_slice_strict(&cd_buf, eocd.total_entries, &ctx)?;
    validate_zip_entries_list(&entries, &ctx)
}

/// Extract up to `max_bytes` of a ZIP entry (supporting both stored `method=0` and
/// raw Deflate `method=8`).
pub(crate) fn extract_zip_entry_bytes(
    data: &[u8],
    entry: &ZipCentralEntry,
    max_bytes: usize,
) -> Option<Vec<u8>> {
    let lh = entry.local_header_offset;
    let lh_hdr_end = lh.checked_add(30)?;
    if lh_hdr_end > data.len() || &data[lh..lh + 4] != b"PK\x03\x04" {
        return None;
    }
    let lh_name = u16::from_le_bytes([data[lh + 26], data[lh + 27]]) as usize;
    let lh_extra = u16::from_le_bytes([data[lh + 28], data[lh + 29]]) as usize;
    let start = lh_hdr_end.checked_add(lh_name)?.checked_add(lh_extra)?;
    if start > data.len() {
        return None;
    }

    match entry.method {
        0 => {
            let uncomp = usize::try_from(entry.uncompressed_size).ok()?;
            let len = uncomp.min(max_bytes);
            let end = start.checked_add(len)?;
            if end > data.len() {
                return None;
            }
            Some(data[start..end].to_vec())
        }
        8 => {
            let comp_len = usize::try_from(entry.compressed_size).ok()?;
            let end = start.checked_add(comp_len)?;
            if end > data.len() {
                return None;
            }
            let uncomp = usize::try_from(entry.uncompressed_size)
                .unwrap_or(max_bytes)
                .min(max_bytes);
            let mut decoder = DeflateDecoder::new(&data[start..end]).take(max_bytes as u64);
            let mut out = Vec::with_capacity(uncomp);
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

    fn build_single_entry_zip(name: &str, unix_mode: u32, payload: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        let name_bytes = name.as_bytes();
        let sz = payload.len() as u32;
        buf.extend_from_slice(b"PK\x03\x04");
        buf.extend_from_slice(&20u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&sz.to_le_bytes());
        buf.extend_from_slice(&sz.to_le_bytes());
        buf.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(name_bytes);
        buf.extend_from_slice(payload);

        let cd_offset = buf.len() as u32;
        let mut cd = Vec::new();
        cd.extend_from_slice(b"PK\x01\x02");
        cd.extend_from_slice(&((3u16 << 8) | 20u16).to_le_bytes()); // Unix version made by
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&sz.to_le_bytes());
        cd.extend_from_slice(&sz.to_le_bytes());
        cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&(unix_mode << 16).to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(name_bytes);
        let cd_size = cd.len() as u32;
        buf.extend_from_slice(&cd);

        buf.extend_from_slice(b"PK\x05\x06");
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&cd_size.to_le_bytes());
        buf.extend_from_slice(&cd_offset.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf
    }

    #[test]
    fn validate_zip_entries_safe_blocks_traversal_absolute_nul_and_symlinks() {
        let safe_zip = build_single_entry_zip("Payload/Demo.app/Info.plist", 0o100644, b"ok");
        assert!(validate_zip_entries_safe(&safe_zip).is_ok());

        for (bad_name, mode) in [
            ("../../escape.txt", 0o100644),
            ("Payload/Demo.app/../../escape.plist", 0o100644),
            ("/etc/passwd", 0o100644),
            ("\\windows\\system32\\evil.dll", 0o100644),
            ("Payload/Demo.app/bad\0name", 0o100644),
            ("Payload/Demo.app/link_to_etc", 0o120777),
        ] {
            let bad_zip = build_single_entry_zip(bad_name, mode, b"/etc/passwd");
            assert!(
                validate_zip_entries_safe(&bad_zip).is_err(),
                "expected unsafe ZIP entry `{bad_name}` (mode {mode:o}) to be rejected"
            );
        }
    }

    #[test]
    fn validate_zip_entries_safe_fails_closed_on_corrupt_truncated_mismatch_empty_and_zip64() {
        let base_zip = build_single_entry_zip("Payload/Demo.app/Info.plist", 0o100644, b"ok");
        let eocd_off = base_zip.len() - 22;
        let cd_size =
            u32::from_le_bytes(base_zip[eocd_off + 12..eocd_off + 16].try_into().unwrap());
        let cd_off =
            u32::from_le_bytes(base_zip[eocd_off + 16..eocd_off + 20].try_into().unwrap()) as usize;

        // 1. Truncated CD entry (cd_size cut short mid-name)
        let mut trunc_cd = base_zip.clone();
        trunc_cd[eocd_off + 12..eocd_off + 16].copy_from_slice(&(cd_size - 5).to_le_bytes());
        assert!(
            matches!(
                validate_zip_entries_safe(&trunc_cd),
                Err(IosmuxError::Parse { .. })
            ),
            "truncated central directory entry must fail closed"
        );

        // 2. Corrupt CD entry signature
        let mut bad_sig = base_zip.clone();
        bad_sig[cd_off..cd_off + 4].copy_from_slice(b"XXXX");
        assert!(
            matches!(
                validate_zip_entries_safe(&bad_sig),
                Err(IosmuxError::Parse { .. })
            ),
            "corrupt CD signature must fail closed"
        );

        // 3. Trailing unparsed bytes inside CD bounds (inject 8 garbage bytes after entry)
        let mut trailing_cd = Vec::new();
        trailing_cd.extend_from_slice(&base_zip[..eocd_off]);
        trailing_cd.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01, 0x02, 0x03]);
        trailing_cd.extend_from_slice(&base_zip[eocd_off..]);
        let new_eocd = trailing_cd.len() - 22;
        trailing_cd[new_eocd + 12..new_eocd + 16].copy_from_slice(&(cd_size + 8).to_le_bytes());
        assert!(
            matches!(
                validate_zip_entries_safe(&trailing_cd),
                Err(IosmuxError::Parse { .. })
            ),
            "trailing unparsed bytes inside CD must fail closed"
        );

        // 4. Entry count mismatch against EOCD total_entries
        let mut count_mismatch = base_zip.clone();
        count_mismatch[eocd_off + 8..eocd_off + 10].copy_from_slice(&2u16.to_le_bytes());
        count_mismatch[eocd_off + 10..eocd_off + 12].copy_from_slice(&2u16.to_le_bytes());
        assert!(
            matches!(
                validate_zip_entries_safe(&count_mismatch),
                Err(IosmuxError::Parse { .. })
            ),
            "EOCD total_entries mismatch must fail closed"
        );

        // 5. Empty archive (total_entries == 0)
        let mut empty_zip = base_zip.clone();
        empty_zip[eocd_off + 8..eocd_off + 10].copy_from_slice(&0u16.to_le_bytes());
        empty_zip[eocd_off + 10..eocd_off + 12].copy_from_slice(&0u16.to_le_bytes());
        empty_zip[eocd_off + 12..eocd_off + 16].copy_from_slice(&0u32.to_le_bytes());
        assert!(
            matches!(
                validate_zip_entries_safe(&empty_zip),
                Err(IosmuxError::Parse { .. })
            ),
            "empty archive must fail closed"
        );

        // 6. ZIP64 sentinels (0xFFFF total_entries and 0xFFFFFFFF cd_offset / entry sizes)
        let mut zip64_eocd = base_zip.clone();
        zip64_eocd[eocd_off + 10..eocd_off + 12].copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(
            matches!(
                validate_zip_entries_safe(&zip64_eocd),
                Err(IosmuxError::Parse { .. })
            ),
            "ZIP64 EOCD sentinel must fail closed"
        );

        let mut zip64_entry = base_zip.clone();
        zip64_entry[cd_off + 20..cd_off + 24].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(
            matches!(
                validate_zip_entries_safe(&zip64_entry),
                Err(IosmuxError::Parse { .. })
            ),
            "ZIP64 entry sentinel must fail closed"
        );
    }

    #[test]
    fn validate_zip_file_safe_seeks_tail_and_validates_large_archive_without_full_read() {
        // Payload larger than ZIP_EOCD_TAIL_MAX (65,557 bytes) to exercise tail seeking.
        let large_payload = vec![0x5Au8; 90_000];
        let safe_zip =
            build_single_entry_zip("Payload/Demo.app/BigAsset.bin", 0o100644, &large_payload);
        let bad_zip = build_single_entry_zip("../../escape.bin", 0o100644, &large_payload);

        let dir = std::env::temp_dir().join(format!(
            "iosmux-zip-file-safe-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let safe_path = dir.join("safe.ipa");
        let bad_path = dir.join("bad.ipa");
        std::fs::write(&safe_path, &safe_zip).unwrap();
        std::fs::write(&bad_path, &bad_zip).unwrap();

        assert!(validate_zip_file_safe(&safe_path).is_ok());
        assert!(matches!(
            validate_zip_file_safe(&bad_path),
            Err(IosmuxError::Parse { .. })
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_zip_entry_bytes_handles_overflowing_local_header_offsets_without_panic() {
        let data = b"PK\x03\x04short";
        let overflow_entry = ZipCentralEntry {
            name: "a".into(),
            method: 0,
            compressed_size: 10,
            uncompressed_size: 10,
            external_attrs: 0,
            local_header_offset: usize::MAX - 5,
        };
        assert!(extract_zip_entry_bytes(data, &overflow_entry, 64).is_none());
    }
}
