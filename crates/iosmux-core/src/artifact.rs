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
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::process::Command;

use crate::error::{IosmuxError, Result};

const CPU_TYPE_X86_64: u32 = 0x0100_0007;
const CPU_TYPE_ARM64: u32 = 0x0100_000c;
const MH_MAGIC_64: u32 = 0xfeed_facf;
const MH_CIGAM_64: u32 = 0xcffa_edfe;
const FAT_MAGIC: u32 = 0xcafe_babe;
const FAT_CIGAM: u32 = 0xbeba_feca;
const LC_ENCRYPTION_INFO_64: u32 = 0x2c;
const LC_BUILD_VERSION: u32 = 0x32;
const PLATFORM_IOS: u32 = 2;
const PLATFORM_IOSSIMULATOR: u32 = 7;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MachoAnalysis {
    pub binary_path: String,
    pub is_fat: bool,
    pub architectures: Vec<String>,
    pub platform: Option<String>,
    /// `Some(true)` if FairPlay `cryptid != 0` (App Store encrypted; cannot run on `vphone`).
    pub encrypted: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LaneCompatibility {
    pub lane: String,
    pub compatible: bool,
    pub reason: String,
    pub suggested_action: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactPipelineReport {
    pub path: String,
    pub format: String,
    pub bundle_id: Option<String>,
    pub has_code_signature: bool,
    pub has_embedded_mobileprovision: bool,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResignResult {
    pub tool: String,
    pub input_path: String,
    pub output_path: String,
    pub bundle_id_override: Option<String>,
    pub detail: String,
}

/// Inspect a Mach-O thin or universal fat binary directly from its header bytes.
pub fn analyze_macho_file(path: &Path) -> Result<MachoAnalysis> {
    let mut f = File::open(path)?;
    let mut buf = vec![0u8; 16_384];
    let n = f.read(&mut buf)?;
    buf.truncate(n);
    let mut analysis = analyze_macho_bytes(path, &buf)?;
    // If universal fat binary, peek into the first slice to extract platform & encryption metadata.
    if analysis.is_fat
        && analysis.platform.is_none()
        && buf.len() >= 20
        && let Some(slice_off) = first_fat_slice_offset(&buf)
        && f.seek(SeekFrom::Start(slice_off as u64)).is_ok()
    {
        let mut slice_buf = vec![0u8; 16_384];
        if let Ok(sn) = f.read(&mut slice_buf) {
            slice_buf.truncate(sn);
            if let Ok(inner) = analyze_macho_bytes(path, &slice_buf) {
                analysis.platform = inner.platform;
                analysis.encrypted = inner.encrypted;
            }
        }
    }
    Ok(analysis)
}

fn first_fat_slice_offset(fat_header: &[u8]) -> Option<u32> {
    if fat_header.len() < 20 {
        return None;
    }
    let magic_be = u32::from_be_bytes([fat_header[0], fat_header[1], fat_header[2], fat_header[3]]);
    if magic_be != FAT_MAGIC && magic_be != FAT_CIGAM {
        return None;
    }
    let nfat = u32::from_be_bytes([fat_header[4], fat_header[5], fat_header[6], fat_header[7]]);
    if nfat == 0 {
        return None;
    }
    // fat_arch struct: cputype (4), cpusubtype (4), offset (4), size (4), align (4)
    Some(u32::from_be_bytes([
        fat_header[16],
        fat_header[17],
        fat_header[18],
        fat_header[19],
    ]))
}

pub fn analyze_macho_bytes(path: &Path, data: &[u8]) -> Result<MachoAnalysis> {
    if data.len() < 16 {
        return Err(IosmuxError::Parse {
            context: path.display().to_string(),
            detail: "binary too small for Mach-O header".into(),
        });
    }
    let magic_be = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let magic_le = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);

    if magic_be == FAT_MAGIC || magic_be == FAT_CIGAM {
        let nfat = u32::from_be_bytes([data[4], data[5], data[6], data[7]]) as usize;
        let mut archs = Vec::new();
        for i in 0..nfat.min(16) {
            let off = 8 + i * 20;
            if off + 20 > data.len() {
                break;
            }
            let cputype =
                u32::from_be_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
            archs.push(cpu_type_name(cputype));
        }
        return Ok(MachoAnalysis {
            binary_path: path.display().to_string(),
            is_fat: true,
            architectures: archs,
            platform: None,
            encrypted: None,
        });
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
        let mut platform = None;
        let mut encrypted = None;

        for _ in 0..ncmds.min(256) {
            if offset + 8 > data.len() {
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
            if cmdsize < 8 || offset + cmdsize > data.len() {
                break;
            }
            if cmd == LC_BUILD_VERSION && cmdsize >= 12 {
                let plat = u32::from_le_bytes([
                    data[offset + 8],
                    data[offset + 9],
                    data[offset + 10],
                    data[offset + 11],
                ]);
                platform = Some(match plat {
                    PLATFORM_IOS => "ios-device".to_string(),
                    PLATFORM_IOSSIMULATOR => "ios-simulator".to_string(),
                    other => format!("platform-{other}"),
                });
            } else if cmd == LC_ENCRYPTION_INFO_64 && cmdsize >= 20 {
                let cryptid = u32::from_le_bytes([
                    data[offset + 16],
                    data[offset + 17],
                    data[offset + 18],
                    data[offset + 19],
                ]);
                encrypted = Some(cryptid != 0);
            }
            offset += cmdsize;
        }

        return Ok(MachoAnalysis {
            binary_path: path.display().to_string(),
            is_fat: false,
            architectures: vec![cpu_type_name(cputype)],
            platform,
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

    let (bundle_id, has_sig, has_prov, macho) = if format == "app" && path.is_dir() {
        let info_plist = path.join("Info.plist");
        let (bid, exec_name) = read_plist_id_and_exec(&info_plist);
        let sig = path.join("_CodeSignature").exists();
        let prov = path.join("embedded.mobileprovision").exists();
        let fallback_exec = path
            .file_stem()
            .and_then(|s| s.to_str())
            .map(ToOwned::to_owned);
        let macho = exec_name
            .or(fallback_exec)
            .map(|e| path.join(e))
            .filter(|p| p.is_file())
            .and_then(|p| analyze_macho_file(&p).ok());
        (bid, sig, prov, macho)
    } else {
        (None, false, false, None)
    };

    let is_sim_plat = macho
        .as_ref()
        .and_then(|m| m.platform.as_deref())
        .is_some_and(|p| p == "ios-simulator");
    let is_dev_plat = macho
        .as_ref()
        .and_then(|m| m.platform.as_deref())
        .is_some_and(|p| p == "ios-device");
    let has_arm64 = macho
        .as_ref()
        .is_some_and(|m| m.architectures.iter().any(|a| a == "arm64"));
    let has_x86 = macho
        .as_ref()
        .is_some_and(|m| m.architectures.iter().any(|a| a == "x86_64"));
    let encrypted = macho.as_ref().and_then(|m| m.encrypted).unwrap_or(false);

    let sim_compat = if format == "app" && !is_dev_plat {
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
            reason: "macOS Xcode Simulator requires an iphonesimulator .app build".into(),
            suggested_action: Some("rebuild with `-sdk iphonesimulator` on macbox".into()),
        }
    };

    let x86sim_compat = if format == "app" && !is_dev_plat {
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
            reason: "x86sim requires an iphonesimulator .app bundle".into(),
            suggested_action: Some("build simulator .app or unpack simulator zip".into()),
        }
    };

    let vphone_compat = if format == "ipa" || (is_dev_plat && has_arm64 && !encrypted) {
        LaneCompatibility {
            lane: "vphone".into(),
            compatible: !encrypted,
            reason: if encrypted {
                "FairPlay encrypted binary (cryptid != 0) cannot run on vphone".into()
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
            reason: "vphone ARM64 VM requires a decrypted device .ipa".into(),
            suggested_action: Some(
                "pack arm64 ios-device .app into .ipa via `iosmux artifact pack`".into(),
            ),
        }
    };

    let usb_compat = if format == "ipa" || (is_dev_plat && has_arm64 && has_sig && has_prov) {
        LaneCompatibility {
            lane: "usb".into(),
            compatible: true,
            reason: if format == "ipa" {
                ".ipa ready for physical iOS install (re-sign with `iosmux artifact resign` if provisioning differs)".into()
            } else {
                "signed ARM64 device .app with embedded.mobileprovision".into()
            },
            suggested_action: if !has_prov && format == "app" {
                Some("run `iosmux artifact resign` with `.p12` + `.mobileprovision`".into())
            } else {
                None
            },
        }
    } else {
        LaneCompatibility {
            lane: "usb".into(),
            compatible: false,
            reason: if is_sim_plat {
                "iphonesimulator slice cannot run on physical iPhone/iPad".into()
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
        macho,
        lanes: vec![sim_compat, x86sim_compat, vphone_compat, usb_compat],
    })
}

fn read_plist_id_and_exec(plist_path: &Path) -> (Option<String>, Option<String>) {
    let Ok(bytes) = std::fs::read(plist_path) else {
        return (None, None);
    };
    if bytes.starts_with(b"bplist00") {
        return (
            extract_bplist_top_string(&bytes, "CFBundleIdentifier"),
            extract_bplist_top_string(&bytes, "CFBundleExecutable"),
        );
    }
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return (None, None);
    };
    (
        extract_plist_string(text, "CFBundleIdentifier"),
        extract_plist_string(text, "CFBundleExecutable"),
    )
}

/// Minimal zero-dependency reader for top-level string values inside Apple binary plists (`bplist00`).
pub(crate) fn extract_bplist_top_string(data: &[u8], target_key: &str) -> Option<String> {
    if data.len() < 40 || !data.starts_with(b"bplist00") {
        return None;
    }
    let trailer = &data[data.len() - 32..];
    let offset_int_size = trailer[6] as usize;
    let object_ref_size = trailer[7] as usize;
    let num_objects = u64::from_be_bytes(trailer[8..16].try_into().ok()?) as usize;
    let top_object = u64::from_be_bytes(trailer[16..24].try_into().ok()?) as usize;
    let offset_table_offset = u64::from_be_bytes(trailer[24..32].try_into().ok()?) as usize;

    if offset_int_size == 0
        || offset_int_size > 8
        || object_ref_size == 0
        || object_ref_size > 8
        || top_object >= num_objects
    {
        return None;
    }
    let table_end = offset_table_offset.checked_add(num_objects.checked_mul(offset_int_size)?)?;
    if table_end > data.len() - 32 {
        return None;
    }

    let read_be_uint = |slice: &[u8]| -> usize {
        let mut v = 0usize;
        for &b in slice {
            v = (v << 8) | (b as usize);
        }
        v
    };
    let obj_offset = |idx: usize| -> Option<usize> {
        if idx >= num_objects {
            return None;
        }
        let pos = offset_table_offset + idx * offset_int_size;
        Some(read_be_uint(&data[pos..pos + offset_int_size]))
    };
    let read_size = |mut pos: usize, low: u8| -> Option<(usize, usize)> {
        if low < 0x0f {
            return Some((low as usize, pos));
        }
        let int_marker = *data.get(pos)?;
        pos += 1;
        if (int_marker & 0xf0) != 0x10 {
            return None;
        }
        let byte_count = 1usize << (int_marker & 0x0f);
        let slice = data.get(pos..pos + byte_count)?;
        Some((read_be_uint(slice), pos + byte_count))
    };
    let read_string = |idx: usize| -> Option<String> {
        let off = obj_offset(idx)?;
        let marker = *data.get(off)?;
        let kind = marker & 0xf0;
        let low = marker & 0x0f;
        let (len, start) = read_size(off + 1, low)?;
        match kind {
            0x50 => {
                let raw = data.get(start..start + len)?;
                std::str::from_utf8(raw).ok().map(ToOwned::to_owned)
            }
            0x60 => {
                let raw = data.get(start..start + len * 2)?;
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
    let (count, mut cursor) = read_size(root_off + 1, marker & 0x0f)?;
    let keys_bytes = count.checked_mul(object_ref_size)?;
    let vals_start = cursor.checked_add(keys_bytes)?;
    if vals_start.checked_add(keys_bytes)? > data.len() - 32 {
        return None;
    }
    for i in 0..count {
        let k_ref = read_be_uint(&data[cursor..cursor + object_ref_size]);
        cursor += object_ref_size;
        if read_string(k_ref).as_deref() == Some(target_key) {
            let v_pos = vals_start + i * object_ref_size;
            let v_ref = read_be_uint(&data[v_pos..v_pos + object_ref_size]);
            return read_string(v_ref);
        }
    }
    None
}

fn extract_plist_string(xml: &str, key: &str) -> Option<String> {
    let needle = format!("<key>{key}</key>");
    let idx = xml.find(&needle)?;
    let rest = &xml[idx + needle.len()..];
    let s_start = rest.find("<string>")? + "<string>".len();
    let after = &rest[s_start..];
    let s_end = after.find("</string>")?;
    let val = after[..s_end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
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
    let stage = std::env::temp_dir().join(format!("iosmux-pack-{}", std::process::id()));
    let payload_dir = stage.join("Payload");
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&payload_dir)?;

    // Copy .app into Payload/ using `cp -R` to preserve symlinks and permissions.
    let cp_out = Command::new("cp")
        .arg("-R")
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
        .args(["-qry", &abs_out.display().to_string(), "Payload"])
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
pub async fn unpack_ipa_to_app(ipa_path: &Path, out_dir: &Path) -> Result<PathBuf> {
    if !ipa_path.is_file() {
        return Err(IosmuxError::Config(format!(
            "`{}` does not exist",
            ipa_path.display()
        )));
    }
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

/// Re-sign an `.ipa` using `zsign` (cross-platform Linux/macOS) or macOS `codesign`.
/// Never echoes `.p12` password in returned error messages.
pub async fn resign_artifact(opts: &ResignOptions) -> Result<ResignResult> {
    if let Some(ref ident) = opts.codesign_identity {
        let mut cmd = Command::new("codesign");
        cmd.args([
            "--force",
            "--deep",
            "--sign",
            ident,
            &opts.input_path.display().to_string(),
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
        return Ok(ResignResult {
            tool: "codesign".into(),
            input_path: opts.input_path.display().to_string(),
            output_path: opts.input_path.display().to_string(),
            bundle_id_override: opts.bundle_id_override.clone(),
            detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }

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
}
