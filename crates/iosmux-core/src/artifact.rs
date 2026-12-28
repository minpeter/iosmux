//! App artifact inspection, Mach-O slice analysis, `.app` <-> `.ipa` packaging,
//! and out-of-process `zsign` / `codesign` / `ipatool` re-signing pipeline.
//!
//! Because each `iosmux` lane requires a different binary format (`sim` = simulator `.app`,
//! `x86sim` = ARM64/x86_64 simulator `.app`, `vphone` = decrypted ARM64 `.ipa`,
//! `usb` = provisioning-signed ARM64 `.ipa`), this module verifies compatibility
//! before deploying and wraps external signing tools without leaking passwords.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static PACK_STAGE_COUNTER: AtomicU64 = AtomicU64::new(1);

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::process::Command;

use crate::ecosystem::find_binary_in_path;
use crate::error::{IosmuxError, Result};
use crate::inspect::{
    extract_zip_entry_bytes, parse_zip_central_directory, validate_zip_file_safe,
};

const CPU_TYPE_X86_64: u32 = 0x0100_0007;
const CPU_TYPE_ARM64: u32 = 0x0100_000c;
const MH_MAGIC_64: u32 = 0xfeed_facf;
const MH_CIGAM_64: u32 = 0xcffa_edfe;
const FAT_MAGIC: u32 = 0xcafe_babe;
const FAT_CIGAM: u32 = 0xbeba_feca;
const FAT_MAGIC_64: u32 = 0xcafe_babf;
const FAT_CIGAM_64: u32 = 0xbfba_feca;
const LC_ENCRYPTION_INFO_64: u32 = 0x2c;
const LC_BUILD_VERSION: u32 = 0x32;
const PLATFORM_MACOS: u32 = 1;
const PLATFORM_IOS: u32 = 2;
const PLATFORM_TVOS: u32 = 3;
const PLATFORM_WATCHOS: u32 = 4;
const PLATFORM_MACCATALYST: u32 = 6;
const PLATFORM_IOSSIMULATOR: u32 = 7;
const PLATFORM_TVOSSIMULATOR: u32 = 8;
const PLATFORM_WATCHOSSIMULATOR: u32 = 9;
const PLATFORM_VISIONOS: u32 = 11;
const PLATFORM_VISIONOSSIMULATOR: u32 = 12;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MachoAnalysis {
    pub binary_path: String,
    pub is_fat: bool,
    pub architectures: Vec<String>,
    pub platform: Option<String>,
    /// All unique Mach-O platforms observed across every slice in a thin or universal binary.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub platforms: Vec<String>,
    /// `Some(true)` if FairPlay `cryptid != 0` (App Store encrypted; cannot run on `vphone`).
    pub encrypted: Option<bool>,
}

impl MachoAnalysis {
    pub fn has_platform(&self, target: &str) -> bool {
        self.platforms.iter().any(|p| p == target) || self.platform.as_deref() == Some(target)
    }

    pub fn has_any_platform(&self) -> bool {
        !self.platforms.is_empty() || self.platform.is_some()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LaneCompatibility {
    pub lane: String,
    pub compatible: bool,
    pub reason: String,
    pub suggested_action: Option<String>,
}

/// Parsed metadata extracted from an `embedded.mobileprovision` CMS/PKCS#7 blob.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProvisioningProfileInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub team_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_id_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub creation_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expiration_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub days_until_expiry: Option<i64>,
    pub expired: bool,
    /// True when the profile expires within 7 days (typical of free Apple ID sideloading).
    pub short_lived_7day: bool,
    pub provisioned_devices_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub get_task_allow: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactPipelineReport {
    pub path: String,
    pub format: String,
    pub bundle_id: Option<String>,
    pub has_code_signature: bool,
    pub has_embedded_mobileprovision: bool,
    /// True when `SC_Info/*.sinf` (App Store FairPlay metadata) is present inside the bundle/`.ipa`.
    #[serde(default)]
    pub has_sc_info_sinf: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provisioning: Option<ProvisioningProfileInfo>,
    pub macho: Option<MachoAnalysis>,
    pub lanes: Vec<LaneCompatibility>,
}

#[derive(Debug, Clone)]
pub struct ResignOptions {
    pub input_path: PathBuf,
    pub output_path: PathBuf,
    pub p12_path: Option<PathBuf>,
    pub p12_password: Option<String>,
    pub mobileprovision_path: Option<PathBuf>,
    pub bundle_id_override: Option<String>,
    pub bundle_name_override: Option<String>,
    /// macOS `codesign` identity when using Apple codesign instead of `zsign`.
    pub codesign_identity: Option<String>,
    pub zsign_bin: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SignBackend {
    /// Automatically choose `codesign` (when `codesign_identity` is set), explicit `rxc`
    /// (when `zsign_bin` ends in `rxc`), `zsign` (if on PATH), or pure-Rust `rxc sign app` fallback.
    #[default]
    Auto,
    Codesign,
    Rxc,
    Zsign,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResignResult {
    pub tool: String,
    pub input_path: String,
    pub output_path: String,
    pub bundle_id_override: Option<String>,
    pub detail: String,
}

fn macho_platform_name(plat: u32) -> String {
    match plat {
        PLATFORM_MACOS => "macos".to_string(),
        PLATFORM_IOS => "ios-device".to_string(),
        PLATFORM_TVOS => "tvos".to_string(),
        PLATFORM_WATCHOS => "watchos".to_string(),
        PLATFORM_MACCATALYST => "mac-catalyst".to_string(),
        PLATFORM_IOSSIMULATOR => "ios-simulator".to_string(),
        PLATFORM_TVOSSIMULATOR => "tvos-simulator".to_string(),
        PLATFORM_WATCHOSSIMULATOR => "watchos-simulator".to_string(),
        PLATFORM_VISIONOS => "visionos".to_string(),
        PLATFORM_VISIONOSSIMULATOR => "visionos-simulator".to_string(),
        other => format!("platform-{other}"),
    }
}

/// Descriptor `(cputype, slice_offset, slice_size)` parsed from `FAT_MAGIC` or `FAT_MAGIC_64`.
fn parse_fat_slices(fat_header: &[u8]) -> Option<Vec<(u32, u64, u64)>> {
    if fat_header.len() < 8 {
        return None;
    }
    let magic_be = u32::from_be_bytes([fat_header[0], fat_header[1], fat_header[2], fat_header[3]]);
    let (is_64, is_le) = match magic_be {
        FAT_MAGIC => (false, false),
        FAT_CIGAM => (false, true),
        FAT_MAGIC_64 => (true, false),
        FAT_CIGAM_64 => (true, true),
        _ => return None,
    };
    let read_u32 = |off: usize| -> Option<u32> {
        let bytes: [u8; 4] = fat_header.get(off..off.checked_add(4)?)?.try_into().ok()?;
        Some(if is_le {
            u32::from_le_bytes(bytes)
        } else {
            u32::from_be_bytes(bytes)
        })
    };
    let read_u64 = |off: usize| -> Option<u64> {
        let bytes: [u8; 8] = fat_header.get(off..off.checked_add(8)?)?.try_into().ok()?;
        Some(if is_le {
            u64::from_le_bytes(bytes)
        } else {
            u64::from_be_bytes(bytes)
        })
    };
    let nfat = (read_u32(4)? as usize).min(16);
    let stride = if is_64 { 32usize } else { 20usize };
    let mut slices = Vec::with_capacity(nfat);
    for i in 0..nfat {
        let off = 8usize.checked_add(i.checked_mul(stride)?)?;
        if off.checked_add(stride)? > fat_header.len() {
            break;
        }
        let cputype = read_u32(off)?;
        let (slice_off, slice_sz) = if is_64 {
            (read_u64(off + 8)?, read_u64(off + 16)?)
        } else {
            (
                u64::from(read_u32(off + 8)?),
                u64::from(read_u32(off + 12)?),
            )
        };
        slices.push((cputype, slice_off, slice_sz));
    }
    Some(slices)
}

fn merge_slice_analysis(target: &mut MachoAnalysis, inner: &MachoAnalysis) {
    for arch in &inner.architectures {
        if !target.architectures.iter().any(|a| a == arch) {
            target.architectures.push(arch.clone());
        }
    }
    for plat in &inner.platforms {
        if !target.platforms.iter().any(|p| p == plat) {
            target.platforms.push(plat.clone());
        }
    }
    if let Some(ref plat) = inner.platform
        && !target.platforms.iter().any(|p| p == plat)
    {
        target.platforms.push(plat.clone());
    }
    if target.platform.is_none() {
        target.platform = target.platforms.first().cloned();
    }
    match (target.encrypted, inner.encrypted) {
        (Some(true), _) | (_, Some(true)) => target.encrypted = Some(true),
        (None, Some(false)) => target.encrypted = Some(false),
        _ => {}
    }
}

/// Inspect a Mach-O thin or universal fat binary directly from its header bytes.
pub fn analyze_macho_file(path: &Path) -> Result<MachoAnalysis> {
    let mut f = File::open(path)?;
    let mut buf = vec![0u8; 16_384];
    let n = f.read(&mut buf)?;
    buf.truncate(n);
    let mut analysis = analyze_macho_bytes(path, &buf)?;
    // If universal fat binary, inspect ALL thin slices to collect every platform, arch, and
    // encryption flag while forbidding nested fat headers.
    if analysis.is_fat
        && let Some(slices) = parse_fat_slices(&buf)
    {
        for (_, slice_off, _) in slices {
            if slice_off == 0 {
                continue;
            }
            if f.seek(SeekFrom::Start(slice_off)).is_ok() {
                let mut slice_buf = vec![0u8; 16_384];
                if let Ok(sn) = f.read(&mut slice_buf) {
                    slice_buf.truncate(sn);
                    if parse_fat_slices(&slice_buf).is_some() {
                        return Err(IosmuxError::Parse {
                            context: path.display().to_string(),
                            detail: "nested Mach-O fat header is not allowed".into(),
                        });
                    }
                    if let Ok(inner) = analyze_macho_bytes_inner(path, &slice_buf, false) {
                        merge_slice_analysis(&mut analysis, &inner);
                    }
                }
            }
        }
    }
    Ok(analysis)
}

pub fn analyze_macho_bytes(path: &Path, data: &[u8]) -> Result<MachoAnalysis> {
    analyze_macho_bytes_inner(path, data, true)
}

fn analyze_macho_bytes_inner(path: &Path, data: &[u8], allow_fat: bool) -> Result<MachoAnalysis> {
    if data.len() < 16 {
        return Err(IosmuxError::Parse {
            context: path.display().to_string(),
            detail: "binary too small for Mach-O header".into(),
        });
    }
    let magic_be = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let magic_le = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);

    if let Some(slices) = parse_fat_slices(data) {
        if !allow_fat {
            return Err(IosmuxError::Parse {
                context: path.display().to_string(),
                detail: "nested Mach-O fat header is not allowed".into(),
            });
        }
        let archs: Vec<String> = slices
            .iter()
            .map(|(cputype, _, _)| cpu_type_name(*cputype))
            .collect();
        let mut analysis = MachoAnalysis {
            binary_path: path.display().to_string(),
            is_fat: true,
            architectures: archs,
            platform: None,
            platforms: Vec::new(),
            encrypted: None,
        };
        for (_, slice_off, _) in slices {
            if slice_off == 0 {
                continue;
            }
            if let Ok(off) = usize::try_from(slice_off)
                && off < data.len()
            {
                if parse_fat_slices(&data[off..]).is_some() {
                    return Err(IosmuxError::Parse {
                        context: path.display().to_string(),
                        detail: "nested Mach-O fat header is not allowed".into(),
                    });
                }
                if let Ok(inner) = analyze_macho_bytes_inner(path, &data[off..], false) {
                    merge_slice_analysis(&mut analysis, &inner);
                }
            }
        }
        return Ok(analysis);
    }

    if magic_le == MH_MAGIC_64 || magic_be == MH_CIGAM_64 {
        if data.len() < 32 {
            return Err(IosmuxError::Parse {
                context: path.display().to_string(),
                detail: "truncated Mach-O 64 header".into(),
            });
        }
        let cputype = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
        let ncmds = u32::from_le_bytes([data[16], data[17], data[18], data[19]]) as usize;
        let mut offset = 32usize;
        let mut platforms: Vec<String> = Vec::new();
        let mut encrypted = None;

        for _ in 0..ncmds.min(256) {
            if offset.checked_add(8).is_none_or(|e| e > data.len()) {
                break;
            }
            let cmd = u32::from_le_bytes([
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
            ]);
            let cmdsize = u32::from_le_bytes([
                data[offset + 4],
                data[offset + 5],
                data[offset + 6],
                data[offset + 7],
            ]) as usize;
            let Some(next_offset) = offset.checked_add(cmdsize) else {
                break;
            };
            if cmdsize < 8 || next_offset > data.len() {
                break;
            }
            if cmd == LC_BUILD_VERSION && cmdsize >= 24 {
                let plat = u32::from_le_bytes([
                    data[offset + 8],
                    data[offset + 9],
                    data[offset + 10],
                    data[offset + 11],
                ]);
                let name = macho_platform_name(plat);
                if !platforms.iter().any(|p| p == &name) {
                    platforms.push(name);
                }
            } else if cmd == LC_ENCRYPTION_INFO_64 && cmdsize >= 20 {
                let cryptid = u32::from_le_bytes([
                    data[offset + 16],
                    data[offset + 17],
                    data[offset + 18],
                    data[offset + 19],
                ]);
                encrypted = Some(cryptid != 0);
            }
            offset = next_offset;
        }

        let platform = platforms.first().cloned();
        return Ok(MachoAnalysis {
            binary_path: path.display().to_string(),
            is_fat: false,
            architectures: vec![cpu_type_name(cputype)],
            platform,
            platforms,
            encrypted,
        });
    }

    Err(IosmuxError::Parse {
        context: path.display().to_string(),
        detail: format!("unrecognized Mach-O magic: 0x{magic_be:08x}"),
    })
}

fn cpu_type_name(cputype: u32) -> String {
    match cputype {
        CPU_TYPE_X86_64 => "x86_64".to_string(),
        CPU_TYPE_ARM64 => "arm64".to_string(),
        other => format!("cpu-0x{other:x}"),
    }
}

/// Parse the embedded XML plist inside an Apple `embedded.mobileprovision` CMS/PKCS#7 blob.
pub fn parse_mobileprovision_bytes(raw: &[u8]) -> Option<ProvisioningProfileInfo> {
    parse_mobileprovision_bytes_at(raw, Utc::now())
}

fn parse_mobileprovision_bytes_at(
    raw: &[u8],
    now: DateTime<Utc>,
) -> Option<ProvisioningProfileInfo> {
    let start_marker = b"<plist";
    let end_marker = b"</plist>";
    let start = raw
        .windows(start_marker.len())
        .position(|w| w == start_marker)?;
    let end_rel = raw[start..]
        .windows(end_marker.len())
        .position(|w| w == end_marker)?;
    let xml = std::str::from_utf8(&raw[start..start + end_rel + end_marker.len()]).ok()?;

    let name = extract_plist_string(xml, "Name");
    let team_name = extract_plist_string(xml, "TeamName");
    let app_id_name = extract_plist_string(xml, "AppIDName");
    let creation_date = extract_plist_date(xml, "CreationDate");
    let expiration_date = extract_plist_date(xml, "ExpirationDate");
    let get_task_allow = extract_plist_bool(xml, "get-task-allow");
    let provisioned_devices_count = count_plist_array_strings(xml, "ProvisionedDevices");

    let (days_until_expiry, expired, short_lived_7day) = if let Some(ref exp_str) = expiration_date
        && let Ok(exp_dt) = DateTime::parse_from_rfc3339(exp_str)
    {
        let exp_utc = exp_dt.with_timezone(&Utc);
        let secs = (exp_utc - now).num_seconds();
        let expired = secs <= 0;
        let days = if expired { 0 } else { secs / 86_400 };
        let total_span_days = creation_date
            .as_deref()
            .and_then(|c| DateTime::parse_from_rfc3339(c).ok())
            .map(|c| (exp_utc - c.with_timezone(&Utc)).num_days());
        let short_lived = total_span_days.is_some_and(|span| span <= 8) || (!expired && days <= 7);
        (Some(days), expired, short_lived)
    } else {
        (None, false, false)
    };

    Some(ProvisioningProfileInfo {
        name,
        team_name,
        app_id_name,
        creation_date,
        expiration_date,
        days_until_expiry,
        expired,
        short_lived_7day,
        provisioned_devices_count,
        get_task_allow,
    })
}

fn extract_plist_date(xml: &str, key: &str) -> Option<String> {
    let needle = format!("<key>{key}</key>");
    let pos = xml.find(&needle)?;
    let rest = &xml[pos + needle.len()..];
    let next_key = rest.find("<key>").unwrap_or(rest.len());
    let window = &rest[..next_key];
    let s_start = window.find("<date>")?;
    let after = &window[s_start + 6..];
    let s_end = after.find("</date>")?;
    Some(after[..s_end].trim().to_string())
}

fn extract_plist_bool(xml: &str, key: &str) -> Option<bool> {
    let needle = format!("<key>{key}</key>");
    let pos = xml.find(&needle)?;
    let rest = &xml[pos + needle.len()..];
    let next_key = rest.find("<key>").unwrap_or(rest.len());
    let window = &rest[..next_key];
    if window.contains("<true/>") || window.contains("<true />") {
        Some(true)
    } else if window.contains("<false/>") || window.contains("<false />") {
        Some(false)
    } else {
        None
    }
}

fn count_plist_array_strings(xml: &str, key: &str) -> usize {
    let needle = format!("<key>{key}</key>");
    let Some(pos) = xml.find(&needle) else {
        return 0;
    };
    let rest = &xml[pos + needle.len()..];
    let next_key = rest.find("<key>").unwrap_or(rest.len());
    let window = &rest[..next_key];
    let Some(arr_start) = window.find("<array>") else {
        return 0;
    };
    let Some(arr_end) = window[arr_start..].find("</array>") else {
        return 0;
    };
    let body = &window[arr_start + 7..arr_start + arr_end];
    body.matches("<string>").count()
}

fn read_plist_id_and_exec_bytes(bytes: &[u8]) -> (Option<String>, Option<String>) {
    if bytes.starts_with(b"bplist00") {
        return (
            extract_bplist_top_string(bytes, "CFBundleIdentifier"),
            extract_bplist_top_string(bytes, "CFBundleExecutable"),
        );
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return (None, None);
    };
    (
        extract_plist_string(text, "CFBundleIdentifier"),
        extract_plist_string(text, "CFBundleExecutable"),
    )
}

#[derive(Debug, Default)]
struct ExtractedArtifactMeta {
    bundle_id: Option<String>,
    has_sig: bool,
    has_prov: bool,
    has_sc_info_sinf: bool,
    provisioning: Option<ProvisioningProfileInfo>,
    macho: Option<MachoAnalysis>,
}

fn inspect_ipa_for_lanes(path: &Path) -> Result<ExtractedArtifactMeta> {
    let data = std::fs::read(path)?;
    let ctx = format!("inspect_artifact_for_lanes({})", path.display());
    let entries = parse_zip_central_directory(&data, &ctx)?;

    // Locate top-level `Payload/<Name>.app/` prefix
    let app_prefix = entries.iter().find_map(|e| {
        let rest = e.name.strip_prefix("Payload/")?;
        let (app_dir, _) = rest.split_once(".app/")?;
        if !app_dir.contains('/') {
            Some(format!("Payload/{app_dir}.app/"))
        } else {
            None
        }
    });

    let Some(prefix) = app_prefix else {
        return Ok(ExtractedArtifactMeta::default());
    };

    let info_path = format!("{prefix}Info.plist");
    let sig_prefix = format!("{prefix}_CodeSignature/");
    let prov_path = format!("{prefix}embedded.mobileprovision");
    let sc_info_prefix = format!("{prefix}SC_Info/");

    let mut bundle_id = None;
    let mut exec_name = None;
    let mut has_sig = false;
    let mut has_prov = false;
    let mut has_sc_info_sinf = false;
    let mut provisioning = None;

    for e in &entries {
        if e.name == info_path
            && let Some(bytes) = extract_zip_entry_bytes(&data, e, 2 * 1024 * 1024)
        {
            let (bid, exec) = read_plist_id_and_exec_bytes(&bytes);
            bundle_id = bid;
            exec_name = exec;
        } else if e.name.starts_with(&sig_prefix) {
            has_sig = true;
        } else if e.name == prov_path {
            has_prov = true;
            if let Some(bytes) = extract_zip_entry_bytes(&data, e, 2 * 1024 * 1024) {
                provisioning = parse_mobileprovision_bytes(&bytes);
            }
        } else if e.name.starts_with(&sc_info_prefix) && e.name.ends_with(".sinf") {
            has_sc_info_sinf = true;
        }
    }

    let fallback_exec = prefix
        .trim_end_matches(".app/")
        .rsplit('/')
        .next()
        .map(ToOwned::to_owned);
    let macho = exec_name.or(fallback_exec).and_then(|exec| {
        let exec_entry_name = format!("{prefix}{exec}");
        let entry = entries.iter().find(|e| e.name == exec_entry_name)?;
        // Read enough header bytes to cover thin Mach-O or all universal fat slice headers.
        let mut head = extract_zip_entry_bytes(&data, entry, 65_536)?;
        let mut analysis = analyze_macho_bytes(Path::new(&exec_entry_name), &head).ok()?;
        if analysis.is_fat
            && let Some(slices) = parse_fat_slices(&head)
        {
            let max_need = slices
                .iter()
                .filter_map(|(_, off, _)| usize::try_from(*off).ok()?.checked_add(16_384))
                .max()
                .unwrap_or(head.len());
            if max_need > head.len()
                && max_need <= 64 * 1024 * 1024
                && let Some(wider) = extract_zip_entry_bytes(&data, entry, max_need)
            {
                head = wider;
            }
            for (_, slice_off, _) in slices {
                if slice_off == 0 {
                    continue;
                }
                if let Ok(off) = usize::try_from(slice_off)
                    && off < head.len()
                    && let Ok(inner) =
                        analyze_macho_bytes_inner(Path::new(&exec_entry_name), &head[off..], false)
                {
                    merge_slice_analysis(&mut analysis, &inner);
                }
            }
        }
        Some(analysis)
    });

    Ok(ExtractedArtifactMeta {
        bundle_id,
        has_sig,
        has_prov,
        has_sc_info_sinf,
        provisioning,
        macho,
    })
}

/// Evaluate which `iosmux` lanes (`sim`, `x86sim`, `vphone`, `usb`) can directly run an artifact.
pub fn inspect_artifact_for_lanes(path: &Path) -> Result<ArtifactPipelineReport> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let format = if ext == "ipa" {
        "ipa".to_string()
    } else if ext == "app" || path.is_dir() {
        "app".to_string()
    } else {
        ext
    };

    let ExtractedArtifactMeta {
        bundle_id,
        has_sig,
        has_prov,
        has_sc_info_sinf,
        provisioning,
        macho,
    } = if format == "app" && path.is_dir() {
        let info_plist = path.join("Info.plist");
        let (bid, exec_name) = read_plist_id_and_exec(&info_plist);
        let sig = path.join("_CodeSignature").exists();
        let prov_path = path.join("embedded.mobileprovision");
        let prov = prov_path.exists();
        let prov_info = if prov {
            std::fs::read(&prov_path)
                .ok()
                .and_then(|b| parse_mobileprovision_bytes(&b))
        } else {
            None
        };
        let sc_sinf = path.join("SC_Info").is_dir()
            && std::fs::read_dir(path.join("SC_Info"))
                .ok()
                .is_some_and(|mut rd| {
                    rd.any(|ent| {
                        ent.ok().is_some_and(|e| {
                            e.path().extension().and_then(|x| x.to_str()) == Some("sinf")
                        })
                    })
                });
        let fallback_exec = path
            .file_stem()
            .and_then(|s| s.to_str())
            .map(ToOwned::to_owned);
        let macho = exec_name
            .or(fallback_exec)
            .map(|e| path.join(e))
            .filter(|p| p.is_file())
            .and_then(|p| analyze_macho_file(&p).ok());
        ExtractedArtifactMeta {
            bundle_id: bid,
            has_sig: sig,
            has_prov: prov,
            has_sc_info_sinf: sc_sinf,
            provisioning: prov_info,
            macho,
        }
    } else if format == "ipa" && path.is_file() {
        inspect_ipa_for_lanes(path)?
    } else {
        ExtractedArtifactMeta::default()
    };

    let has_sim_plat = macho
        .as_ref()
        .is_some_and(|m| m.has_platform("ios-simulator"));
    let has_dev_plat = macho.as_ref().is_some_and(|m| m.has_platform("ios-device"));
    let has_known_plat = macho.as_ref().is_some_and(MachoAnalysis::has_any_platform);
    let sim_platform_ok = !has_known_plat || has_sim_plat;
    let dev_platform_ok = !has_known_plat || has_dev_plat;
    let incompatible_plat_label = macho
        .as_ref()
        .and_then(|m| {
            if !m.platforms.is_empty() {
                Some(m.platforms.join(", "))
            } else {
                m.platform.clone()
            }
        })
        .unwrap_or_else(|| "unknown".to_string());
    let has_arm64 = macho
        .as_ref()
        .is_some_and(|m| m.architectures.iter().any(|a| a == "arm64"));
    let has_x86 = macho
        .as_ref()
        .is_some_and(|m| m.architectures.iter().any(|a| a == "x86_64"));
    let encrypted = macho.as_ref().and_then(|m| m.encrypted).unwrap_or(false) || has_sc_info_sinf;
    let prov_expired = provisioning.as_ref().is_some_and(|p| p.expired);

    let sim_compat = if format == "app" && sim_platform_ok {
        LaneCompatibility {
            lane: "sim".into(),
            compatible: true,
            reason: if has_x86 || has_arm64 {
                format!(
                    "simulator .app bundle ({:?})",
                    macho.as_ref().map(|m| &m.architectures)
                )
            } else {
                ".app bundle ready for xcrun simctl install".into()
            },
            suggested_action: None,
        }
    } else {
        LaneCompatibility {
            lane: "sim".into(),
            compatible: false,
            reason: if format == "app" && has_known_plat && !has_sim_plat {
                format!(
                    "`{incompatible_plat_label}` binary cannot run on iOS Simulator (requires ios-simulator)"
                )
            } else {
                "macOS Xcode Simulator requires an iphonesimulator .app build".into()
            },
            suggested_action: Some("rebuild with `-sdk iphonesimulator` on macbox".into()),
        }
    };

    let x86sim_compat = if format == "app" && sim_platform_ok {
        LaneCompatibility {
            lane: "x86sim".into(),
            compatible: true,
            reason: "simulator .app compatible with x86sim AOT/Darling runtime".into(),
            suggested_action: None,
        }
    } else {
        LaneCompatibility {
            lane: "x86sim".into(),
            compatible: false,
            reason: if format == "app" && has_known_plat && !has_sim_plat {
                format!(
                    "`{incompatible_plat_label}` binary cannot run on x86sim (requires ios-simulator)"
                )
            } else {
                "x86sim requires an iphonesimulator .app bundle".into()
            },
            suggested_action: Some("build simulator .app or unpack simulator zip".into()),
        }
    };

    let has_arm64_or_unknown = macho.is_none() || has_arm64;
    let vphone_compat = if (format == "ipa" && dev_platform_ok && has_arm64_or_unknown)
        || (has_dev_plat && has_arm64 && !encrypted)
    {
        LaneCompatibility {
            lane: "vphone".into(),
            compatible: !encrypted,
            reason: if encrypted {
                if has_sc_info_sinf {
                    "App Store FairPlay encrypted .ipa (SC_Info/*.sinf / cryptid != 0) cannot run on vphone".into()
                } else {
                    "FairPlay encrypted binary (cryptid != 0) cannot run on vphone".into()
                }
            } else {
                "decrypted ARM64 iOS artifact compatible with vphone".into()
            },
            suggested_action: if encrypted {
                Some("decrypt .ipa before deploying to vphone".into())
            } else {
                None
            },
        }
    } else {
        LaneCompatibility {
            lane: "vphone".into(),
            compatible: false,
            reason: if has_known_plat && !has_dev_plat {
                format!(
                    "`{incompatible_plat_label}` binary cannot run on vphone (requires ios-device)"
                )
            } else if format == "ipa" && macho.is_some() && !has_arm64 {
                "vphone ARM64 VM requires an arm64 binary slice (none found in .ipa)".into()
            } else {
                "vphone ARM64 VM requires a decrypted device .ipa".into()
            },
            suggested_action: Some(
                "pack arm64 ios-device .app into .ipa via `iosmux artifact pack`".into(),
            ),
        }
    };

    let usb_compat = if (format == "ipa" && dev_platform_ok && has_arm64_or_unknown)
        || (has_dev_plat && has_arm64 && has_sig && has_prov)
    {
        let mut reason: String = if format == "ipa" {
            if has_sc_info_sinf {
                "App Store FairPlay .ipa (SC_Info/*.sinf) — only installs on devices authorized for the purchasing Apple ID unless decrypted".into()
            } else if prov_expired {
                "signed .ipa has an expired embedded.mobileprovision — re-sign before USB install"
                    .into()
            } else if has_sig && has_prov {
                "signed ARM64 .ipa with embedded.mobileprovision ready for physical iOS install"
                    .into()
            } else {
                ".ipa ready for physical iOS install (re-sign with `iosmux artifact resign` if provisioning differs)".into()
            }
        } else {
            "signed ARM64 device .app with embedded.mobileprovision".into()
        };
        if let Some(ref p) = provisioning
            && p.short_lived_7day
            && !p.expired
        {
            reason.push_str(&format!(
                " (warning: short-lived 7-day free-account profile, ~{}d left)",
                p.days_until_expiry.unwrap_or(0)
            ));
        }
        LaneCompatibility {
            lane: "usb".into(),
            compatible: !prov_expired,
            reason,
            suggested_action: if prov_expired || !has_prov {
                Some("run `iosmux artifact resign` with `.p12` + `.mobileprovision`".into())
            } else {
                None
            },
        }
    } else {
        LaneCompatibility {
            lane: "usb".into(),
            compatible: false,
            reason: if has_sim_plat && !has_dev_plat {
                "iphonesimulator slice cannot run on physical iPhone/iPad".into()
            } else if has_known_plat && !has_dev_plat {
                format!(
                    "`{incompatible_plat_label}` binary cannot run on physical iPhone/iPad (requires ios-device)"
                )
            } else {
                "physical iOS device requires a signed ARM64 .ipa".into()
            },
            suggested_action: Some(
                "build `-sdk iphoneos` and sign with `iosmux artifact resign`".into(),
            ),
        }
    };

    Ok(ArtifactPipelineReport {
        path: path.display().to_string(),
        format,
        bundle_id,
        has_code_signature: has_sig,
        has_embedded_mobileprovision: has_prov,
        has_sc_info_sinf,
        provisioning,
        macho,
        lanes: vec![sim_compat, x86sim_compat, vphone_compat, usb_compat],
    })
}

fn read_plist_id_and_exec(plist_path: &Path) -> (Option<String>, Option<String>) {
    let Ok(bytes) = std::fs::read(plist_path) else {
        return (None, None);
    };
    read_plist_id_and_exec_bytes(&bytes)
}

/// Minimal zero-dependency reader for top-level string values inside Apple binary plists (`bplist00`).
pub(crate) fn extract_bplist_top_string(data: &[u8], target_key: &str) -> Option<String> {
    if data.len() < 40 || !data.starts_with(b"bplist00") {
        return None;
    }
    let body_limit = data.len() - 32;
    let trailer = &data[body_limit..];
    let offset_int_size = trailer[6] as usize;
    let object_ref_size = trailer[7] as usize;
    let num_objects = usize::try_from(u64::from_be_bytes(trailer[8..16].try_into().ok()?)).ok()?;
    let top_object = usize::try_from(u64::from_be_bytes(trailer[16..24].try_into().ok()?)).ok()?;
    let offset_table_offset =
        usize::try_from(u64::from_be_bytes(trailer[24..32].try_into().ok()?)).ok()?;

    if !(1..=8).contains(&offset_int_size)
        || !(1..=8).contains(&object_ref_size)
        || top_object >= num_objects
        || offset_table_offset < 8
    {
        return None;
    }
    let table_end = offset_table_offset.checked_add(num_objects.checked_mul(offset_int_size)?)?;
    if table_end > body_limit {
        return None;
    }

    let read_be_uint = |slice: &[u8]| -> Option<usize> {
        if slice.is_empty() || slice.len() > 8 {
            return None;
        }
        let mut v = 0u64;
        for &b in slice {
            v = (v << 8) | u64::from(b);
        }
        usize::try_from(v).ok()
    };
    let obj_offset = |idx: usize| -> Option<usize> {
        if idx >= num_objects {
            return None;
        }
        let pos = offset_table_offset.checked_add(idx.checked_mul(offset_int_size)?)?;
        let end = pos.checked_add(offset_int_size)?;
        let off = read_be_uint(data.get(pos..end)?)?;
        (off >= 8 && off < offset_table_offset).then_some(off)
    };
    let read_size = |pos: usize, low: u8| -> Option<(usize, usize)> {
        if low < 0x0f {
            return (pos <= offset_table_offset).then_some((low as usize, pos));
        }
        if pos >= offset_table_offset {
            return None;
        }
        let int_marker = *data.get(pos)?;
        let next_pos = pos.checked_add(1)?;
        if (int_marker & 0xf0) != 0x10 {
            return None;
        }
        let shift = u32::from(int_marker & 0x0f);
        if shift > 3 {
            // Cap integer size at 1 << 3 = 8 bytes (u64).
            return None;
        }
        let byte_count = 1usize << shift;
        let end = next_pos.checked_add(byte_count)?;
        if end > offset_table_offset {
            return None;
        }
        let val = read_be_uint(data.get(next_pos..end)?)?;
        Some((val, end))
    };
    let read_string = |idx: usize| -> Option<String> {
        let off = obj_offset(idx)?;
        let marker = *data.get(off)?;
        let kind = marker & 0xf0;
        let low = marker & 0x0f;
        let (len, start) = read_size(off.checked_add(1)?, low)?;
        match kind {
            0x50 => {
                let end = start.checked_add(len)?;
                if end > offset_table_offset {
                    return None;
                }
                let raw = data.get(start..end)?;
                std::str::from_utf8(raw).ok().map(ToOwned::to_owned)
            }
            0x60 => {
                let byte_len = len.checked_mul(2)?;
                let end = start.checked_add(byte_len)?;
                if end > offset_table_offset {
                    return None;
                }
                let raw = data.get(start..end)?;
                let u16s: Vec<u16> = raw
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|&c| u16::from_be_bytes(c))
                    .collect();
                String::from_utf16(&u16s).ok()
            }
            _ => None,
        }
    };

    let root_off = obj_offset(top_object)?;
    let marker = *data.get(root_off)?;
    if (marker & 0xf0) != 0xd0 {
        return None;
    }
    let (count, cursor) = read_size(root_off.checked_add(1)?, marker & 0x0f)?;
    let keys_bytes = count.checked_mul(object_ref_size)?;
    let vals_start = cursor.checked_add(keys_bytes)?;
    let vals_end = vals_start.checked_add(keys_bytes)?;
    if vals_end > offset_table_offset {
        return None;
    }
    for i in 0..count {
        let k_off = cursor.checked_add(i.checked_mul(object_ref_size)?)?;
        let k_end = k_off.checked_add(object_ref_size)?;
        let k_ref = read_be_uint(data.get(k_off..k_end)?)?;
        if read_string(k_ref).as_deref() == Some(target_key) {
            let v_pos = vals_start.checked_add(i.checked_mul(object_ref_size)?)?;
            let v_end = v_pos.checked_add(object_ref_size)?;
            let v_ref = read_be_uint(data.get(v_pos..v_end)?)?;
            return read_string(v_ref);
        }
    }
    None
}

fn extract_plist_string(xml: &str, key: &str) -> Option<String> {
    let needle = format!("<key>{key}</key>");
    let idx = xml.find(&needle)?;
    let rest = &xml[idx + needle.len()..];
    let bound = [rest.find("<key>"), rest.find("</dict>")]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(rest.len());
    let window = &rest[..bound];
    let s_start = window.find("<string>")? + "<string>".len();
    let after = &window[s_start..];
    let s_end = after.find("</string>")?;
    let val = after[..s_end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

/// Create a unique, private (`0o700` on Unix) temporary staging directory without clobbering
/// concurrent callers in the same process.
fn create_unique_private_stage_dir(prefix: &str) -> Result<PathBuf> {
    let base = std::env::temp_dir();
    let pid = std::process::id();
    for _ in 0..64 {
        let seq = PACK_STAGE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let candidate = base.join(format!("{prefix}-{pid}-{seq}-{nanos}"));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(IosmuxError::Config(format!(
        "failed to create unique staging directory for `{prefix}`"
    )))
}

/// Pack a `.app` directory into a valid `Payload/<Name>.app` `.ipa` archive using `zip`.
pub async fn pack_app_to_ipa(app_dir: &Path, out_ipa: &Path) -> Result<PathBuf> {
    if !app_dir.is_dir() {
        return Err(IosmuxError::Config(format!(
            "`{}` is not a .app directory",
            app_dir.display()
        )));
    }
    let app_name = app_dir
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| IosmuxError::Config("invalid .app directory name".into()))?;
    let stage = create_unique_private_stage_dir("iosmux-pack")?;
    let payload_dir = stage.join("Payload");
    std::fs::create_dir(&payload_dir)?;

    // Copy .app into Payload/ using `cp -R --` to preserve symlinks/permissions and block flag injection.
    let cp_out = Command::new("cp")
        .arg("-R")
        .arg("--")
        .arg(app_dir)
        .arg(payload_dir.join(app_name))
        .output()
        .await
        .map_err(|e| IosmuxError::spawn_failed("cp", e))?;
    if !cp_out.status.success() {
        let _ = std::fs::remove_dir_all(&stage);
        return Err(IosmuxError::command_failed_with_output(
            "cp -R",
            cp_out.status,
            &String::from_utf8_lossy(&cp_out.stdout),
            &String::from_utf8_lossy(&cp_out.stderr),
        ));
    }

    let abs_out = if out_ipa.is_absolute() {
        out_ipa.to_path_buf()
    } else {
        std::env::current_dir()?.join(out_ipa)
    };
    if let Some(parent) = abs_out.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let zip_out = Command::new("zip")
        .current_dir(&stage)
        .args(["-qry", &abs_out.display().to_string(), "--", "Payload"])
        .output()
        .await
        .map_err(|e| IosmuxError::spawn_failed("zip", e))?;
    let _ = std::fs::remove_dir_all(&stage);
    if !zip_out.status.success() {
        return Err(IosmuxError::command_failed_with_output(
            "zip",
            zip_out.status,
            &String::from_utf8_lossy(&zip_out.stdout),
            &String::from_utf8_lossy(&zip_out.stderr),
        ));
    }
    Ok(abs_out)
}

/// Unpack an `.ipa` into `out_dir` and return the extracted `Payload/*.app` directory path.
///
/// Validates all ZIP Central Directory entries against Zip-Slip (`..`), absolute paths,
/// NUL bytes, and Unix symlinks before invoking `unzip`.
pub async fn unpack_ipa_to_app(ipa_path: &Path, out_dir: &Path) -> Result<PathBuf> {
    if !ipa_path.is_file() {
        return Err(IosmuxError::Config(format!(
            "`{}` does not exist",
            ipa_path.display()
        )));
    }
    validate_zip_file_safe(ipa_path)?;
    std::fs::create_dir_all(out_dir)?;
    let out = Command::new("unzip")
        .args([
            "-oq",
            &ipa_path.display().to_string(),
            "-d",
            &out_dir.display().to_string(),
        ])
        .output()
        .await
        .map_err(|e| IosmuxError::spawn_failed("unzip", e))?;
    if !out.status.success() {
        return Err(IosmuxError::command_failed_with_output(
            "unzip",
            out.status,
            &String::from_utf8_lossy(&out.stdout),
            &String::from_utf8_lossy(&out.stderr),
        ));
    }
    let payload = out_dir.join("Payload");
    if let Ok(rd) = std::fs::read_dir(&payload) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("app") {
                return Ok(p);
            }
        }
    }
    Err(IosmuxError::Parse {
        context: ipa_path.display().to_string(),
        detail: "no Payload/*.app found inside .ipa archive".into(),
    })
}

fn escape_xml_text(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn replace_xml_plist_string(xml: &str, key: &str, new_val: &str) -> Option<String> {
    let needle = format!("<key>{key}</key>");
    let escaped = escape_xml_text(new_val);
    if let Some(key_idx) = xml.find(&needle) {
        let after_key_idx = key_idx + needle.len();
        let rest = &xml[after_key_idx..];
        let bound = [rest.find("<key>"), rest.find("</dict>")]
            .into_iter()
            .flatten()
            .min()
            .unwrap_or(rest.len());
        let window = &rest[..bound];
        let s_open = window.find("<string>")?;
        let s_content_start = after_key_idx + s_open + "<string>".len();
        let s_close_rel = xml[s_content_start..].find("</string>")?;
        let s_content_end = s_content_start + s_close_rel;
        let mut out = String::with_capacity(xml.len() + escaped.len());
        out.push_str(&xml[..s_content_start]);
        out.push_str(&escaped);
        out.push_str(&xml[s_content_end..]);
        return Some(out);
    }
    // Insert into root `<dict>` if key does not exist yet.
    let dict_pos = xml.find("<dict>")?;
    let insert_at = dict_pos + "<dict>".len();
    let mut out = String::with_capacity(xml.len() + key.len() + escaped.len() + 32);
    out.push_str(&xml[..insert_at]);
    out.push_str(&format!("\n  <key>{key}</key><string>{escaped}</string>"));
    out.push_str(&xml[insert_at..]);
    Some(out)
}

async fn apply_codesign_plist_overrides(
    app_dir: &Path,
    bundle_id_override: Option<&str>,
    bundle_name_override: Option<&str>,
) -> Result<()> {
    if bundle_id_override.is_none() && bundle_name_override.is_none() {
        return Ok(());
    }
    let plist_path = app_dir.join("Info.plist");
    if !plist_path.is_file() {
        return Err(IosmuxError::Unsupported {
            driver: "codesign".into(),
            op: format!(
                "bundle_id_override/bundle_name_override requires Info.plist at {}",
                plist_path.display()
            ),
        });
    }
    let raw = std::fs::read(&plist_path)?;
    if !raw.starts_with(b"bplist00")
        && let Ok(mut xml) = std::str::from_utf8(&raw).map(ToOwned::to_owned)
        && xml.contains("<dict>")
    {
        let mut ok = true;
        if let Some(bid) = bundle_id_override {
            match replace_xml_plist_string(&xml, "CFBundleIdentifier", bid) {
                Some(updated) => xml = updated,
                None => ok = false,
            }
        }
        if ok && let Some(bname) = bundle_name_override {
            match replace_xml_plist_string(&xml, "CFBundleDisplayName", bname) {
                Some(updated) => xml = updated,
                None => ok = false,
            }
        }
        if ok {
            std::fs::write(&plist_path, xml.as_bytes())?;
            return Ok(());
        }
    }

    // Binary plist (`bplist00`) or non-standard XML: use macOS `plutil` out-of-process, or
    // fail honestly with `Unsupported` rather than silently ignoring overrides.
    if find_binary_in_path("plutil").is_none() {
        return Err(IosmuxError::Unsupported {
            driver: "codesign".into(),
            op: "bundle_id_override on binary Info.plist requires macOS `plutil`".into(),
        });
    }
    let mut updates: Vec<(&str, &str)> = Vec::new();
    if let Some(bid) = bundle_id_override {
        updates.push(("CFBundleIdentifier", bid));
    }
    if let Some(bname) = bundle_name_override {
        updates.push(("CFBundleDisplayName", bname));
    }
    for (key, val) in updates {
        let out = Command::new("plutil")
            .args([
                "-replace",
                key,
                "-string",
                val,
                "--",
                &plist_path.display().to_string(),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await
            .map_err(|e| IosmuxError::spawn_failed("plutil", e))?;
        if !out.status.success() {
            return Err(IosmuxError::command_failed_with_output(
                format!("plutil -replace {key}"),
                out.status,
                &String::from_utf8_lossy(&out.stdout),
                &String::from_utf8_lossy(&out.stderr),
            ));
        }
    }
    Ok(())
}

/// Collect nested signable targets (`.dylib`, `.framework`, `.appex`, `.xpc`) ordered
/// bottom-up (deepest path components first) so `codesign` signs inside-out without `--deep`.
fn collect_nested_signable_targets(app_dir: &Path) -> Vec<PathBuf> {
    fn walk(dir: &Path, root: &Path, out: &mut Vec<PathBuf>) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
            if meta.is_dir() {
                walk(&p, root, out);
                if p != root && matches!(ext, "framework" | "appex" | "xpc") {
                    out.push(p);
                }
            } else if meta.is_file() && ext == "dylib" {
                out.push(p);
            }
        }
    }

    let mut targets = Vec::new();
    walk(app_dir, app_dir, &mut targets);
    targets.sort_by(|a, b| {
        b.components()
            .count()
            .cmp(&a.components().count())
            .then_with(|| a.cmp(b))
    });
    targets
}

async fn run_codesign_single(ident: &str, target: &Path) -> Result<String> {
    let mut cmd = Command::new("codesign");
    cmd.args([
        "--force",
        "--sign",
        ident,
        "--",
        &target.display().to_string(),
    ])
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let out = tokio::time::timeout(Duration::from_secs(120), cmd.output())
        .await
        .map_err(|_| IosmuxError::Timeout {
            cmd: "codesign".into(),
            timeout_secs: 120,
        })?
        .map_err(|e| IosmuxError::spawn_failed("codesign", e))?;
    if !out.status.success() {
        return Err(IosmuxError::command_failed_with_output(
            "codesign",
            out.status,
            &String::from_utf8_lossy(&out.stdout),
            &String::from_utf8_lossy(&out.stderr),
        ));
    }
    Ok(String::from_utf8_lossy(&out.stderr).trim().to_string())
}

async fn run_codesign_app(ident: &str, app_dir: &Path) -> Result<String> {
    let nested = collect_nested_signable_targets(app_dir);
    let mut details = Vec::new();
    for target in nested {
        let d = run_codesign_single(ident, &target).await?;
        if !d.is_empty() {
            details.push(d);
        }
    }
    let main_detail = run_codesign_single(ident, app_dir).await?;
    if !main_detail.is_empty() {
        details.push(main_detail);
    }
    Ok(details.join("\n"))
}

async fn copy_app_bundle(src: &Path, dst: &Path) -> Result<()> {
    let cp_out = Command::new("cp")
        .arg("-R")
        .arg("--")
        .arg(src)
        .arg(dst)
        .output()
        .await
        .map_err(|e| IosmuxError::spawn_failed("cp", e))?;
    if !cp_out.status.success() {
        return Err(IosmuxError::command_failed_with_output(
            "cp -R",
            cp_out.status,
            &String::from_utf8_lossy(&cp_out.stdout),
            &String::from_utf8_lossy(&cp_out.stderr),
        ));
    }
    Ok(())
}

/// Build pure-Rust `rxc sign app` arguments (`software-mansion-labs/rxctools`).
pub fn build_rxc_sign_args(opts: &ResignOptions) -> Vec<String> {
    let mut args = vec!["sign".to_string(), "app".to_string()];
    if let Some(ref p12) = opts.p12_path {
        args.push("--p12".into());
        args.push(p12.display().to_string());
    }
    if let Some(ref pw) = opts.p12_password {
        args.push("--p12-password".into());
        args.push(pw.clone());
    }
    if let Some(ref mp) = opts.mobileprovision_path {
        args.push("--provisioning-profile".into());
        args.push(mp.display().to_string());
    }
    if let Some(ref bid) = opts.bundle_id_override {
        args.push("--bundle-id".into());
        args.push(bid.clone());
    }
    if let Some(ref bname) = opts.bundle_name_override {
        args.push("--bundle-name".into());
        args.push(bname.clone());
    }
    args.push("--output".into());
    args.push(opts.output_path.display().to_string());
    args.push(opts.input_path.display().to_string());
    args
}

async fn run_rxc_sign(opts: &ResignOptions, rxc_bin: &str) -> Result<ResignResult> {
    let args = build_rxc_sign_args(opts);
    let out = tokio::time::timeout(
        Duration::from_secs(180),
        Command::new(rxc_bin)
            .args(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output(),
    )
    .await
    .map_err(|_| IosmuxError::Timeout {
        cmd: "rxc sign app".into(),
        timeout_secs: 180,
    })?
    .map_err(|e| IosmuxError::spawn_failed(rxc_bin, e))?;

    let sanitize = |s: &str| -> String {
        if let Some(ref pw) = opts.p12_password
            && !pw.is_empty()
        {
            s.replace(pw, "[REDACTED]")
        } else {
            s.to_string()
        }
    };

    if !out.status.success() {
        return Err(IosmuxError::command_failed_with_output(
            "rxc sign app [args redacted]",
            out.status,
            &sanitize(&String::from_utf8_lossy(&out.stdout)),
            &sanitize(&String::from_utf8_lossy(&out.stderr)),
        ));
    }

    Ok(ResignResult {
        tool: rxc_bin.to_string(),
        input_path: opts.input_path.display().to_string(),
        output_path: opts.output_path.display().to_string(),
        bundle_id_override: opts.bundle_id_override.clone(),
        detail: sanitize(String::from_utf8_lossy(&out.stdout).trim()),
    })
}

/// Re-sign an `.ipa` or `.app` using the selected [`SignBackend`] (`codesign`, pure-Rust `rxc sign app`,
/// or cross-platform `zsign`). Never echoes `.p12` passwords in returned errors or detail strings.
pub async fn resign_artifact_with_backend(
    opts: &ResignOptions,
    backend: SignBackend,
    rxc_bin: Option<&str>,
) -> Result<ResignResult> {
    let explicit_zsign_is_rxc = opts.zsign_bin.as_deref().is_some_and(|b| {
        Path::new(b)
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case("rxc"))
    });

    let resolved_backend = match backend {
        SignBackend::Auto => {
            if opts.codesign_identity.is_some() {
                SignBackend::Codesign
            } else if explicit_zsign_is_rxc {
                SignBackend::Rxc
            } else if opts.zsign_bin.is_some() || find_binary_in_path("zsign").is_some() {
                SignBackend::Zsign
            } else if find_binary_in_path(rxc_bin.unwrap_or("rxc")).is_some() {
                SignBackend::Rxc
            } else {
                SignBackend::Zsign
            }
        }
        other => other,
    };

    match resolved_backend {
        SignBackend::Codesign => {
            let ident = opts.codesign_identity.as_deref().ok_or_else(|| {
                IosmuxError::Config(
                    "codesign backend requires `codesign_identity` to be set".into(),
                )
            })?;
            let out_is_ipa = opts
                .output_path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("ipa"));

            if !opts.input_path.is_dir() {
                let stage = create_unique_private_stage_dir("iosmux-codesign")?;
                let res = async {
                    let app_dir = unpack_ipa_to_app(&opts.input_path, &stage).await?;
                    if let Some(ref mp) = opts.mobileprovision_path {
                        std::fs::copy(mp, app_dir.join("embedded.mobileprovision"))?;
                    }
                    apply_codesign_plist_overrides(
                        &app_dir,
                        opts.bundle_id_override.as_deref(),
                        opts.bundle_name_override.as_deref(),
                    )
                    .await?;
                    let detail = run_codesign_app(ident, &app_dir).await?;
                    let packed = pack_app_to_ipa(&app_dir, &opts.output_path).await?;
                    Ok::<_, IosmuxError>((packed, detail))
                }
                .await;
                let _ = std::fs::remove_dir_all(&stage);
                let (packed, detail) = res?;
                return Ok(ResignResult {
                    tool: "codesign".into(),
                    input_path: opts.input_path.display().to_string(),
                    output_path: packed.display().to_string(),
                    bundle_id_override: opts.bundle_id_override.clone(),
                    detail,
                });
            }

            if out_is_ipa {
                let stage = create_unique_private_stage_dir("iosmux-codesign")?;
                let app_name = opts
                    .input_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("App.app");
                let staged_app = stage.join(app_name);
                let res = async {
                    copy_app_bundle(&opts.input_path, &staged_app).await?;
                    if let Some(ref mp) = opts.mobileprovision_path {
                        std::fs::copy(mp, staged_app.join("embedded.mobileprovision"))?;
                    }
                    apply_codesign_plist_overrides(
                        &staged_app,
                        opts.bundle_id_override.as_deref(),
                        opts.bundle_name_override.as_deref(),
                    )
                    .await?;
                    let detail = run_codesign_app(ident, &staged_app).await?;
                    let packed = pack_app_to_ipa(&staged_app, &opts.output_path).await?;
                    Ok::<_, IosmuxError>((packed, detail))
                }
                .await;
                let _ = std::fs::remove_dir_all(&stage);
                let (packed, detail) = res?;
                return Ok(ResignResult {
                    tool: "codesign".into(),
                    input_path: opts.input_path.display().to_string(),
                    output_path: packed.display().to_string(),
                    bundle_id_override: opts.bundle_id_override.clone(),
                    detail,
                });
            }

            let target_app = if !opts.output_path.as_os_str().is_empty()
                && opts.output_path != opts.input_path
            {
                if opts.output_path.exists() {
                    let _ = std::fs::remove_dir_all(&opts.output_path);
                }
                if let Some(parent) = opts.output_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)?;
                }
                copy_app_bundle(&opts.input_path, &opts.output_path).await?;
                opts.output_path.clone()
            } else {
                opts.input_path.clone()
            };
            if let Some(ref mp) = opts.mobileprovision_path {
                std::fs::copy(mp, target_app.join("embedded.mobileprovision"))?;
            }
            apply_codesign_plist_overrides(
                &target_app,
                opts.bundle_id_override.as_deref(),
                opts.bundle_name_override.as_deref(),
            )
            .await?;
            let detail = run_codesign_app(ident, &target_app).await?;
            Ok(ResignResult {
                tool: "codesign".into(),
                input_path: opts.input_path.display().to_string(),
                output_path: target_app.display().to_string(),
                bundle_id_override: opts.bundle_id_override.clone(),
                detail,
            })
        }
        SignBackend::Rxc => {
            let bin = rxc_bin
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    explicit_zsign_is_rxc
                        .then_some(opts.zsign_bin.as_deref())
                        .flatten()
                })
                .unwrap_or("rxc");
            run_rxc_sign(opts, bin).await
        }
        SignBackend::Zsign | SignBackend::Auto => {
            let zsign = opts.zsign_bin.as_deref().unwrap_or("zsign");
            let mut args: Vec<String> = Vec::new();
            if let Some(ref p12) = opts.p12_path {
                args.push("-k".into());
                args.push(p12.display().to_string());
            }
            if let Some(ref pw) = opts.p12_password {
                args.push("-p".into());
                args.push(pw.clone());
            }
            if let Some(ref mp) = opts.mobileprovision_path {
                args.push("-m".into());
                args.push(mp.display().to_string());
            }
            if let Some(ref bid) = opts.bundle_id_override {
                args.push("-b".into());
                args.push(bid.clone());
            }
            if let Some(ref bname) = opts.bundle_name_override {
                args.push("-n".into());
                args.push(bname.clone());
            }
            args.push("-o".into());
            args.push(opts.output_path.display().to_string());
            args.push(opts.input_path.display().to_string());

            let out = tokio::time::timeout(
                Duration::from_secs(180),
                Command::new(zsign)
                    .args(&args)
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .output(),
            )
            .await
            .map_err(|_| IosmuxError::Timeout {
                cmd: "zsign".into(),
                timeout_secs: 180,
            })?
            .map_err(|e| IosmuxError::spawn_failed(zsign, e))?;

            let sanitize = |s: &str| -> String {
                if let Some(ref pw) = opts.p12_password
                    && !pw.is_empty()
                {
                    s.replace(pw, "[REDACTED]")
                } else {
                    s.to_string()
                }
            };

            if !out.status.success() {
                return Err(IosmuxError::command_failed_with_output(
                    "zsign [args redacted]",
                    out.status,
                    &sanitize(&String::from_utf8_lossy(&out.stdout)),
                    &sanitize(&String::from_utf8_lossy(&out.stderr)),
                ));
            }

            Ok(ResignResult {
                tool: zsign.to_string(),
                input_path: opts.input_path.display().to_string(),
                output_path: opts.output_path.display().to_string(),
                bundle_id_override: opts.bundle_id_override.clone(),
                detail: sanitize(String::from_utf8_lossy(&out.stdout).trim()),
            })
        }
    }
}

/// Re-sign an `.ipa` or `.app` using `zsign` / `rxc sign app` (cross-platform Linux/macOS) or macOS `codesign`.
/// When using `codesign`, always signs the `.app` bundle BEFORE packing into an `.ipa` and
/// honors `opts.output_path`. Never echoes `.p12` password in returned error messages.
pub async fn resign_artifact(opts: &ResignOptions) -> Result<ResignResult> {
    resign_artifact_with_backend(opts, SignBackend::Auto, None).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analyzes_macho_64_ios_device_and_encryption_flag() {
        let mut bytes = vec![0u8; 96];
        // MH_MAGIC_64 (LE)
        bytes[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        // CPU_TYPE_ARM64
        bytes[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
        // ncmds = 2
        bytes[16..20].copy_from_slice(&2u32.to_le_bytes());
        // Load command 1: LC_BUILD_VERSION (size 24, platform = PLATFORM_IOS)
        bytes[32..36].copy_from_slice(&LC_BUILD_VERSION.to_le_bytes());
        bytes[36..40].copy_from_slice(&24u32.to_le_bytes());
        bytes[40..44].copy_from_slice(&PLATFORM_IOS.to_le_bytes());
        // Load command 2: LC_ENCRYPTION_INFO_64 (size 24, cryptid = 1)
        bytes[56..60].copy_from_slice(&LC_ENCRYPTION_INFO_64.to_le_bytes());
        bytes[60..64].copy_from_slice(&24u32.to_le_bytes());
        bytes[72..76].copy_from_slice(&1u32.to_le_bytes());

        let analysis = analyze_macho_bytes(Path::new("DemoApp"), &bytes).unwrap();
        assert!(!analysis.is_fat);
        assert_eq!(analysis.architectures, vec!["arm64"]);
        assert_eq!(analysis.platform.as_deref(), Some("ios-device"));
        assert_eq!(analysis.encrypted, Some(true));
    }

    #[test]
    fn analyzes_universal_fat_binary_slices() {
        let mut bytes = vec![0u8; 64];
        bytes[0..4].copy_from_slice(&FAT_MAGIC.to_be_bytes());
        bytes[4..8].copy_from_slice(&2u32.to_be_bytes());
        bytes[8..12].copy_from_slice(&CPU_TYPE_X86_64.to_be_bytes());
        bytes[28..32].copy_from_slice(&CPU_TYPE_ARM64.to_be_bytes());

        let analysis = analyze_macho_bytes(Path::new("Universal"), &bytes).unwrap();
        assert!(analysis.is_fat);
        assert_eq!(analysis.architectures, vec!["x86_64", "arm64"]);
    }

    #[test]
    fn inspects_synthetic_simulator_app_for_lanes() {
        let dir = std::env::temp_dir().join(format!("iosmux-art-test-{}.app", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("Info.plist"),
            "<plist><dict><key>CFBundleIdentifier</key><string>com.demo.sim</string><key>CFBundleExecutable</key><string>Demo</string></dict></plist>",
        )
        .unwrap();
        let mut bin = vec![0u8; 64];
        bin[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        bin[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
        bin[16..20].copy_from_slice(&1u32.to_le_bytes());
        bin[32..36].copy_from_slice(&LC_BUILD_VERSION.to_le_bytes());
        bin[36..40].copy_from_slice(&24u32.to_le_bytes());
        bin[40..44].copy_from_slice(&PLATFORM_IOSSIMULATOR.to_le_bytes());
        std::fs::write(dir.join("Demo"), &bin).unwrap();

        let rep = inspect_artifact_for_lanes(&dir).unwrap();
        assert_eq!(rep.bundle_id.as_deref(), Some("com.demo.sim"));
        assert!(
            rep.lanes
                .iter()
                .find(|l| l.lane == "sim")
                .unwrap()
                .compatible
        );
        assert!(
            rep.lanes
                .iter()
                .find(|l| l.lane == "x86sim")
                .unwrap()
                .compatible
        );
        assert!(
            !rep.lanes
                .iter()
                .find(|l| l.lane == "usb")
                .unwrap()
                .compatible
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn build_synthetic_zip(files: &[(&str, &[u8], bool)]) -> Vec<u8> {
        use flate2::Compression;
        use flate2::write::DeflateEncoder;
        use std::io::Write;

        let mut buf = Vec::new();
        let mut cd = Vec::new();
        for &(name, raw, deflate) in files {
            let local_off = buf.len() as u32;
            let (method, payload): (u16, Vec<u8>) = if deflate {
                let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
                enc.write_all(raw).unwrap();
                (8, enc.finish().unwrap())
            } else {
                (0, raw.to_vec())
            };
            let name_bytes = name.as_bytes();
            let comp_sz = payload.len() as u32;
            let uncomp_sz = raw.len() as u32;

            // Local file header
            buf.extend_from_slice(b"PK\x03\x04");
            buf.extend_from_slice(&20u16.to_le_bytes()); // version
            buf.extend_from_slice(&0u16.to_le_bytes()); // flags
            buf.extend_from_slice(&method.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes()); // mod time/date
            buf.extend_from_slice(&0u32.to_le_bytes()); // crc32 (unused by reader)
            buf.extend_from_slice(&comp_sz.to_le_bytes());
            buf.extend_from_slice(&uncomp_sz.to_le_bytes());
            buf.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes()); // extra len
            buf.extend_from_slice(name_bytes);
            buf.extend_from_slice(&payload);

            // Central directory header
            cd.extend_from_slice(b"PK\x01\x02");
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&method.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&comp_sz.to_le_bytes());
            cd.extend_from_slice(&uncomp_sz.to_le_bytes());
            cd.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // extra
            cd.extend_from_slice(&0u16.to_le_bytes()); // comment
            cd.extend_from_slice(&0u16.to_le_bytes()); // disk
            cd.extend_from_slice(&0u16.to_le_bytes()); // int attrs
            cd.extend_from_slice(&0u32.to_le_bytes()); // ext attrs
            cd.extend_from_slice(&local_off.to_le_bytes());
            cd.extend_from_slice(name_bytes);
        }
        let cd_offset = buf.len() as u32;
        let cd_size = cd.len() as u32;
        buf.extend_from_slice(&cd);

        // End of Central Directory
        buf.extend_from_slice(b"PK\x05\x06");
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&(files.len() as u16).to_le_bytes());
        buf.extend_from_slice(&(files.len() as u16).to_le_bytes());
        buf.extend_from_slice(&cd_size.to_le_bytes());
        buf.extend_from_slice(&cd_offset.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf
    }

    #[test]
    fn inspects_deflated_ipa_with_macho_provisioning_and_fairplay_sinf() {
        let plist = br#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.demo.realapp</string>
  <key>CFBundleDisplayName</key><string>RealApp</string>
  <key>CFBundleShortVersionString</key><string>1.2.3</string>
  <key>CFBundleExecutable</key><string>RealApp</string>
  <key>NSCameraUsageDescription</key><string>Camera access</string>
</dict></plist>"#;

        let mut macho = vec![0u8; 96];
        macho[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        macho[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
        macho[16..20].copy_from_slice(&2u32.to_le_bytes());
        macho[32..36].copy_from_slice(&LC_BUILD_VERSION.to_le_bytes());
        macho[36..40].copy_from_slice(&24u32.to_le_bytes());
        macho[40..44].copy_from_slice(&PLATFORM_IOS.to_le_bytes());
        macho[56..60].copy_from_slice(&LC_ENCRYPTION_INFO_64.to_le_bytes());
        macho[60..64].copy_from_slice(&24u32.to_le_bytes());
        macho[72..76].copy_from_slice(&0u32.to_le_bytes()); // decrypted

        // CMS-wrapped mobileprovision with 7-day free-account span
        let now = Utc::now();
        let created = (now - chrono::Duration::days(1))
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string();
        let expires = (now + chrono::Duration::days(6))
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string();
        let prov_cms = format!(
            "CMS_HEADER_BYTES<plist version=\"1.0\"><dict>\
            <key>Name</key><string>iOS Team Provisioning Profile</string>\
            <key>TeamName</key><string>Personal Free Team</string>\
            <key>CreationDate</key><date>{created}</date>\
            <key>ExpirationDate</key><date>{expires}</date>\
            <key>ProvisionedDevices</key><array><string>00008140-AAA</string><string>00008101-BBB</string></array>\
            <key>Entitlements</key><dict><key>get-task-allow</key><true/></dict>\
            </dict></plist>CMS_TRAILER_BYTES"
        );

        let zip_bytes = build_synthetic_zip(&[
            ("Payload/RealApp.app/Info.plist", plist, true),
            ("Payload/RealApp.app/RealApp", &macho, true),
            (
                "Payload/RealApp.app/_CodeSignature/CodeResources",
                b"sig",
                true,
            ),
            (
                "Payload/RealApp.app/embedded.mobileprovision",
                prov_cms.as_bytes(),
                true,
            ),
        ]);

        let ipa_path = std::env::temp_dir().join(format!(
            "iosmux-deflated-ipa-test-{}.ipa",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::write(&ipa_path, &zip_bytes).unwrap();

        // 1. `inspect_app_artifact` must decompress Deflate Info.plist
        let app_rep = crate::inspect::inspect_app_artifact(&ipa_path).unwrap();
        assert_eq!(app_rep.bundle_id.as_deref(), Some("com.demo.realapp"));
        assert_eq!(app_rep.display_name.as_deref(), Some("RealApp"));
        assert_eq!(app_rep.short_version.as_deref(), Some("1.2.3"));
        assert_eq!(app_rep.executable_name.as_deref(), Some("RealApp"));
        assert!(
            app_rep
                .tcc_permissions
                .contains_key("NSCameraUsageDescription")
        );

        // 2. `inspect_artifact_for_lanes` must inspect .ipa Mach-O + signature + provisioning
        let lane_rep = inspect_artifact_for_lanes(&ipa_path).unwrap();
        assert_eq!(lane_rep.format, "ipa");
        assert_eq!(lane_rep.bundle_id.as_deref(), Some("com.demo.realapp"));
        assert!(lane_rep.has_code_signature);
        assert!(lane_rep.has_embedded_mobileprovision);
        assert!(!lane_rep.has_sc_info_sinf);
        let m = lane_rep.macho.as_ref().unwrap();
        assert_eq!(m.architectures, vec!["arm64"]);
        assert_eq!(m.platform.as_deref(), Some("ios-device"));
        assert_eq!(m.encrypted, Some(false));
        let prov = lane_rep.provisioning.as_ref().unwrap();
        assert_eq!(prov.team_name.as_deref(), Some("Personal Free Team"));
        assert_eq!(prov.provisioned_devices_count, 2);
        assert_eq!(prov.get_task_allow, Some(true));
        assert!(!prov.expired);
        assert!(prov.short_lived_7day);
        assert!(
            lane_rep
                .lanes
                .iter()
                .find(|l| l.lane == "vphone")
                .unwrap()
                .compatible
        );
        let usb_lane = lane_rep.lanes.iter().find(|l| l.lane == "usb").unwrap();
        assert!(usb_lane.compatible);
        assert!(usb_lane.reason.contains("7-day"));

        // 3. FairPlay SC_Info/*.sinf blocks vphone
        let sinf_zip = build_synthetic_zip(&[
            ("Payload/RealApp.app/Info.plist", plist, true),
            ("Payload/RealApp.app/RealApp", &macho, true),
            (
                "Payload/RealApp.app/SC_Info/RealApp.sinf",
                b"fairplay",
                false,
            ),
        ]);
        std::fs::write(&ipa_path, &sinf_zip).unwrap();
        let sinf_rep = inspect_artifact_for_lanes(&ipa_path).unwrap();
        assert!(sinf_rep.has_sc_info_sinf);
        assert!(
            !sinf_rep
                .lanes
                .iter()
                .find(|l| l.lane == "vphone")
                .unwrap()
                .compatible
        );

        let _ = std::fs::remove_file(&ipa_path);
    }

    #[test]
    fn extract_plist_string_respects_key_boundary_and_vphone_checks_arm64() {
        let xml = "<plist><dict><key>EmptyKey</key><integer>42</integer><key>Other</key><string>Wrong</string></dict></plist>";
        assert_eq!(extract_plist_string(xml, "EmptyKey"), None);
        assert_eq!(extract_plist_string(xml, "Other").as_deref(), Some("Wrong"));

        // x86_64-only .ipa must NOT be marked compatible with vphone or usb
        let plist = br#"<plist><dict><key>CFBundleIdentifier</key><string>com.demo.x86</string><key>CFBundleExecutable</key><string>X86App</string></dict></plist>"#;
        let mut macho = vec![0u8; 64];
        macho[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        macho[4..8].copy_from_slice(&CPU_TYPE_X86_64.to_le_bytes());
        macho[16..20].copy_from_slice(&1u32.to_le_bytes());
        macho[32..36].copy_from_slice(&LC_BUILD_VERSION.to_le_bytes());
        macho[36..40].copy_from_slice(&24u32.to_le_bytes());
        macho[40..44].copy_from_slice(&PLATFORM_IOS.to_le_bytes());

        let zip_bytes = build_synthetic_zip(&[
            ("Payload/X86App.app/Info.plist", plist, false),
            ("Payload/X86App.app/X86App", &macho, false),
        ]);
        let ipa_path = std::env::temp_dir().join(format!(
            "iosmux-x86-ipa-test-{}.ipa",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::write(&ipa_path, &zip_bytes).unwrap();
        let rep = inspect_artifact_for_lanes(&ipa_path).unwrap();
        assert!(
            !rep.lanes
                .iter()
                .find(|l| l.lane == "vphone")
                .unwrap()
                .compatible
        );
        assert!(
            !rep.lanes
                .iter()
                .find(|l| l.lane == "usb")
                .unwrap()
                .compatible
        );
        let _ = std::fs::remove_file(&ipa_path);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rxc_sign_app_backend_builds_args_and_redacts_p12_password() {
        use std::os::unix::fs::PermissionsExt;

        let opts = ResignOptions {
            input_path: PathBuf::from("/tmp/in.ipa"),
            output_path: PathBuf::from("/tmp/out.ipa"),
            p12_path: Some(PathBuf::from("/tmp/cert.p12")),
            p12_password: Some("ULTRA_SECRET_P12_PW".into()),
            mobileprovision_path: Some(PathBuf::from("/tmp/dev.mobileprovision")),
            bundle_id_override: Some("com.example.resigned".into()),
            bundle_name_override: Some("ResignedApp".into()),
            codesign_identity: None,
            zsign_bin: None,
        };
        assert_eq!(
            build_rxc_sign_args(&opts),
            vec![
                "sign",
                "app",
                "--p12",
                "/tmp/cert.p12",
                "--p12-password",
                "ULTRA_SECRET_P12_PW",
                "--provisioning-profile",
                "/tmp/dev.mobileprovision",
                "--bundle-id",
                "com.example.resigned",
                "--bundle-name",
                "ResignedApp",
                "--output",
                "/tmp/out.ipa",
                "/tmp/in.ipa",
            ]
        );

        let dir = std::env::temp_dir().join(format!(
            "iosmux-rxc-sign-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let fake_rxc = dir.join("rxc");
        std::fs::write(&fake_rxc, "#!/bin/sh\necho \"signed with $4\"\n").unwrap();
        std::fs::set_permissions(&fake_rxc, std::fs::Permissions::from_mode(0o755)).unwrap();

        let res = resign_artifact_with_backend(&opts, SignBackend::Rxc, fake_rxc.to_str())
            .await
            .unwrap();
        assert_eq!(res.output_path, "/tmp/out.ipa");
        assert!(!res.detail.contains("ULTRA_SECRET_P12_PW"));

        // Verify password is also scrubbed on non-zero failure.
        let fail_rxc = dir.join("rxc-fail");
        std::fs::write(
            &fail_rxc,
            "#!/bin/sh\necho \"bad password ULTRA_SECRET_P12_PW\" >&2\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&fail_rxc, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = resign_artifact_with_backend(&opts, SignBackend::Rxc, fail_rxc.to_str())
            .await
            .unwrap_err()
            .to_string();
        assert!(!err.contains("ULTRA_SECRET_P12_PW"));
        assert!(err.contains("[REDACTED]"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bplist_rejects_utf16_overflow_shift_overflow_and_out_of_bounds_offsets() {
        // 1. UTF-16 `len * 2` overflow crafted 64-byte bplist00
        let mut utf16_evil = Vec::new();
        utf16_evil.extend_from_slice(b"bplist00");
        let off0 = utf16_evil.len() as u8;
        utf16_evil.extend_from_slice(&[0xd1, 0x01, 0x02]);
        let off1 = utf16_evil.len() as u8;
        utf16_evil.extend_from_slice(&[0x51, b'k']);
        let off2 = utf16_evil.len() as u8;
        utf16_evil.push(0x6f);
        utf16_evil.push(0x13);
        utf16_evil.extend_from_slice(&0x8000_0000_0000_0002u64.to_be_bytes());
        utf16_evil.extend_from_slice(&[0x00, 0x41, 0x00, 0x42, 0x00, 0x43, 0x00, 0x44]);
        let ot_off = utf16_evil.len() as u64;
        utf16_evil.extend_from_slice(&[off0, off1, off2]);
        utf16_evil.extend_from_slice(&[0u8; 6]);
        utf16_evil.push(1);
        utf16_evil.push(1);
        utf16_evil.extend_from_slice(&3u64.to_be_bytes());
        utf16_evil.extend_from_slice(&0u64.to_be_bytes());
        utf16_evil.extend_from_slice(&ot_off.to_be_bytes());
        assert_eq!(extract_bplist_top_string(&utf16_evil, "k"), None);

        // 2. Integer shift > 3 (int_marker 0x14 => 16 bytes) must be rejected
        let mut shift_evil = Vec::new();
        shift_evil.extend_from_slice(b"bplist00");
        let off0 = shift_evil.len() as u8;
        shift_evil.extend_from_slice(&[0xd1, 0x01, 0x02]);
        let off1 = shift_evil.len() as u8;
        shift_evil.extend_from_slice(&[0x51, b'k']);
        let off2 = shift_evil.len() as u8;
        shift_evil.push(0x5f);
        shift_evil.push(0x14);
        shift_evil.extend_from_slice(&[0x01u8; 16]);
        let ot_off = shift_evil.len() as u64;
        shift_evil.extend_from_slice(&[off0, off1, off2]);
        shift_evil.extend_from_slice(&[0u8; 6]);
        shift_evil.push(1);
        shift_evil.push(1);
        shift_evil.extend_from_slice(&3u64.to_be_bytes());
        shift_evil.extend_from_slice(&0u64.to_be_bytes());
        shift_evil.extend_from_slice(&ot_off.to_be_bytes());
        assert_eq!(extract_bplist_top_string(&shift_evil, "k"), None);

        // 3. Valid bplist00 still parses accurately
        let mut valid = Vec::new();
        valid.extend_from_slice(b"bplist00");
        let off0 = valid.len() as u8;
        valid.extend_from_slice(&[0xd1, 0x01, 0x02]);
        let off1 = valid.len() as u8;
        valid.push(0x51);
        valid.push(b'k');
        let off2 = valid.len() as u8;
        valid.push(0x52);
        valid.extend_from_slice(b"ok");
        let ot_off = valid.len() as u64;
        valid.extend_from_slice(&[off0, off1, off2]);
        valid.extend_from_slice(&[0u8; 6]);
        valid.push(1);
        valid.push(1);
        valid.extend_from_slice(&3u64.to_be_bytes());
        valid.extend_from_slice(&0u64.to_be_bytes());
        valid.extend_from_slice(&ot_off.to_be_bytes());
        assert_eq!(
            extract_bplist_top_string(&valid, "k").as_deref(),
            Some("ok")
        );
    }

    fn build_thin_macho(cputype: u32, platform_id: u32, cmdsize: u32) -> Vec<u8> {
        let mut bin = vec![0u8; 32 + (cmdsize as usize).max(24)];
        bin[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        bin[4..8].copy_from_slice(&cputype.to_le_bytes());
        bin[16..20].copy_from_slice(&1u32.to_le_bytes());
        bin[32..36].copy_from_slice(&LC_BUILD_VERSION.to_le_bytes());
        bin[36..40].copy_from_slice(&cmdsize.to_le_bytes());
        bin[40..44].copy_from_slice(&platform_id.to_le_bytes());
        bin
    }

    #[test]
    fn analyzes_fat_magic_64_multi_slice_and_rejects_catalyst_visionos_for_ios_device() {
        // 1. FAT_MAGIC_64 with arm64 ios-device slice
        let dev_slice = build_thin_macho(CPU_TYPE_ARM64, PLATFORM_IOS, 24);
        let mut fat64 = vec![0u8; 64];
        fat64[0..4].copy_from_slice(&FAT_MAGIC_64.to_be_bytes());
        fat64[4..8].copy_from_slice(&1u32.to_be_bytes());
        fat64[8..12].copy_from_slice(&CPU_TYPE_ARM64.to_be_bytes());
        fat64[16..24].copy_from_slice(&64u64.to_be_bytes());
        fat64[24..32].copy_from_slice(&(dev_slice.len() as u64).to_be_bytes());
        fat64.extend_from_slice(&dev_slice);
        let a64 = analyze_macho_bytes(Path::new("Fat64App"), &fat64).unwrap();
        assert!(a64.is_fat);
        assert!(a64.has_platform("ios-device"));
        assert_eq!(a64.architectures, vec!["arm64"]);

        // 2. Universal 2-slice (slice 0 = x86_64 ios-simulator, slice 1 = arm64 ios-device)
        let sim_slice = build_thin_macho(CPU_TYPE_X86_64, PLATFORM_IOSSIMULATOR, 24);
        let off0 = 64u32;
        let off1 = off0 + sim_slice.len() as u32;
        let mut fat2 = vec![0u8; 64];
        fat2[0..4].copy_from_slice(&FAT_MAGIC.to_be_bytes());
        fat2[4..8].copy_from_slice(&2u32.to_be_bytes());
        // slice 0
        fat2[8..12].copy_from_slice(&CPU_TYPE_X86_64.to_be_bytes());
        fat2[16..20].copy_from_slice(&off0.to_be_bytes());
        fat2[20..24].copy_from_slice(&(sim_slice.len() as u32).to_be_bytes());
        // slice 1
        fat2[28..32].copy_from_slice(&CPU_TYPE_ARM64.to_be_bytes());
        fat2[36..40].copy_from_slice(&off1.to_be_bytes());
        fat2[40..44].copy_from_slice(&(dev_slice.len() as u32).to_be_bytes());
        fat2.extend_from_slice(&sim_slice);
        fat2.extend_from_slice(&dev_slice);
        let a2 = analyze_macho_bytes(Path::new("DualSlice"), &fat2).unwrap();
        assert!(a2.has_platform("ios-simulator"));
        assert!(a2.has_platform("ios-device"));

        // 3. Truncated LC_BUILD_VERSION (cmdsize < 24) must be ignored
        let short_cmd = build_thin_macho(CPU_TYPE_ARM64, PLATFORM_IOS, 12);
        let a_short = analyze_macho_bytes(Path::new("ShortBuildVer"), &short_cmd).unwrap();
        assert_eq!(a_short.platform, None);
        assert!(a_short.platforms.is_empty());

        // 4. Mac Catalyst (6), macOS (1), watchOS (4), visionOS (11) must NOT be compatible with usb/vphone
        let plist = br#"<plist><dict><key>CFBundleIdentifier</key><string>com.demo.other</string><key>CFBundleExecutable</key><string>OtherApp</string></dict></plist>"#;
        for (plat_id, expected_name) in [
            (PLATFORM_MACCATALYST, "mac-catalyst"),
            (PLATFORM_MACOS, "macos"),
            (PLATFORM_WATCHOS, "watchos"),
            (PLATFORM_VISIONOS, "visionos"),
        ] {
            let bin = build_thin_macho(CPU_TYPE_ARM64, plat_id, 24);
            let analyzed = analyze_macho_bytes(Path::new("OtherApp"), &bin).unwrap();
            assert_eq!(analyzed.platform.as_deref(), Some(expected_name));
            let zip = build_synthetic_zip(&[
                ("Payload/OtherApp.app/Info.plist", plist, false),
                ("Payload/OtherApp.app/OtherApp", &bin, false),
            ]);
            let ipa = std::env::temp_dir().join(format!(
                "iosmux-plat-{plat_id}-{}.ipa",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos()
            ));
            std::fs::write(&ipa, &zip).unwrap();
            let rep = inspect_artifact_for_lanes(&ipa).unwrap();
            assert!(
                !rep.lanes
                    .iter()
                    .find(|l| l.lane == "usb")
                    .unwrap()
                    .compatible,
                "{expected_name} must not be usb-compatible"
            );
            assert!(
                !rep.lanes
                    .iter()
                    .find(|l| l.lane == "vphone")
                    .unwrap()
                    .compatible,
                "{expected_name} must not be vphone-compatible"
            );
            let _ = std::fs::remove_file(&ipa);
        }
    }

    #[test]
    fn analyze_macho_bytes_rejects_chained_nested_fat_headers_without_recursion_dos() {
        // Build a crafted 64-level chain of FAT_MAGIC headers where every header points 16 slices
        // at the next FAT_MAGIC header (would trigger 16^64 exponential recursion if unbounded).
        let stride = 8usize + 16 * 20;
        let levels = 64usize;
        let mut bomb = vec![0u8; stride * levels];
        for level in 0..levels {
            let base = level * stride;
            bomb[base..base + 4].copy_from_slice(&FAT_MAGIC.to_be_bytes());
            bomb[base + 4..base + 8].copy_from_slice(&16u32.to_be_bytes());
            let next_off = if level + 1 < levels {
                ((level + 1) * stride) as u32
            } else {
                0u32
            };
            for i in 0..16 {
                let entry = base + 8 + i * 20;
                bomb[entry..entry + 4].copy_from_slice(&CPU_TYPE_ARM64.to_be_bytes());
                bomb[entry + 8..entry + 12].copy_from_slice(&next_off.to_be_bytes());
                bomb[entry + 12..entry + 16].copy_from_slice(&(stride as u32).to_be_bytes());
            }
        }

        let started = std::time::Instant::now();
        let err = analyze_macho_bytes(Path::new("NestedFatBomb"), &bomb).unwrap_err();
        assert!(
            matches!(err, IosmuxError::Parse { .. }),
            "expected Parse error for nested FAT_MAGIC chain, got: {err:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "nested fat header rejection took too long: {:?}",
            started.elapsed()
        );

        // Also reject FAT_MAGIC_64 nested inside FAT_MAGIC.
        let mut nested64 = vec![0u8; 128];
        nested64[0..4].copy_from_slice(&FAT_MAGIC.to_be_bytes());
        nested64[4..8].copy_from_slice(&1u32.to_be_bytes());
        nested64[8..12].copy_from_slice(&CPU_TYPE_ARM64.to_be_bytes());
        nested64[16..20].copy_from_slice(&64u32.to_be_bytes());
        nested64[20..24].copy_from_slice(&64u32.to_be_bytes());
        nested64[64..68].copy_from_slice(&FAT_MAGIC_64.to_be_bytes());
        nested64[68..72].copy_from_slice(&1u32.to_be_bytes());
        assert!(matches!(
            analyze_macho_bytes(Path::new("NestedFat64"), &nested64),
            Err(IosmuxError::Parse { .. })
        ));
    }

    #[tokio::test]
    async fn unpack_ipa_to_app_blocks_zip_slip_before_unzip() {
        let evil_zip = build_synthetic_zip(&[
            ("../../outside-escape.txt", b"pwn", false),
            ("Payload/Evil.app/Info.plist", b"<plist/>", false),
        ]);
        let stage = create_unique_private_stage_dir("iosmux-zipslip-test").unwrap();
        let ipa_path = stage.join("evil.ipa");
        let out_dir = stage.join("out");
        std::fs::write(&ipa_path, &evil_zip).unwrap();

        let err = unpack_ipa_to_app(&ipa_path, &out_dir).await.unwrap_err();
        assert!(
            err.to_string().contains("path traversal"),
            "unexpected error: {err}"
        );
        assert!(
            !out_dir.exists(),
            "out_dir must not be created on unsafe zip"
        );
        let _ = std::fs::remove_dir_all(&stage);
    }

    #[tokio::test]
    async fn codesign_plist_overrides_apply_xml_and_reject_unupdatable_binary_plist() {
        let stage = create_unique_private_stage_dir("iosmux-codesign-plist").unwrap();
        let app_dir = stage.join("Demo.app");
        std::fs::create_dir_all(app_dir.join("PlugIns/Ext.appex/Frameworks/Sub.framework"))
            .unwrap();
        std::fs::write(
            app_dir.join("PlugIns/Ext.appex/Frameworks/Sub.framework/libsub.dylib"),
            b"dylib",
        )
        .unwrap();
        std::fs::write(
            app_dir.join("Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.old.app</string>
</dict></plist>"#,
        )
        .unwrap();

        // Bottom-up nested target ordering signs dylib before framework before appex
        let targets = collect_nested_signable_targets(&app_dir);
        assert_eq!(targets.len(), 3);
        assert!(targets[0].ends_with("libsub.dylib"));
        assert!(targets[1].ends_with("Sub.framework"));
        assert!(targets[2].ends_with("Ext.appex"));

        // XML bundle_id_override + bundle_name_override update Info.plist honestly
        apply_codesign_plist_overrides(&app_dir, Some("com.new.app"), Some("NewApp"))
            .await
            .unwrap();
        let updated = std::fs::read_to_string(app_dir.join("Info.plist")).unwrap();
        assert!(updated.contains("<key>CFBundleIdentifier</key><string>com.new.app</string>"));
        assert!(updated.contains("<key>CFBundleDisplayName</key><string>NewApp</string>"));

        // On Linux without plutil, binary plist override must fail with Unsupported rather than
        // silently succeeding while ignoring bundle_id_override.
        if find_binary_in_path("plutil").is_none() {
            std::fs::write(app_dir.join("Info.plist"), b"bplist00fake").unwrap();
            let err = apply_codesign_plist_overrides(&app_dir, Some("com.fail.app"), None)
                .await
                .unwrap_err();
            assert!(matches!(err, IosmuxError::Unsupported { .. }));
        }
        let _ = std::fs::remove_dir_all(&stage);
    }
}
