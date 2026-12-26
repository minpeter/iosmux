//! Zero-dependency simulator host stability guards & diagnostics:
//! - Pre-boot free RAM headroom gate (`MIN_FREE_PCT`) for macOS (`vm_stat`/`sysctl`) and Linux (`/proc/meminfo`)
//! - `dyld_shared_cache` presence & sharing health check (`iosmux doctor`)
//! - Post-failure simulator log analyzer diagnosing missing/disabled daemons (`simslim_except` / `x86sim --needs`)

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{IosmuxError, Result};
use crate::shell::shell_escape;

/// Default minimum percentage of free/available host RAM required before cold-booting a simulator.
pub const DEFAULT_MIN_FREE_RAM_PCT: u8 = 15;

/// Default minimum free disk space in GiB required on a build/simulator host before
/// remote `xcodebuild`/`archive` builds or ephemeral simulator clones (`0` disables gate).
pub const DEFAULT_MIN_FREE_DISK_GB: u32 = 5;

/// Portable POSIX shell snippet to probe writable host disk headroom (`df -Pk` 1K-blocks)
/// on `$HOME` (measuring macOS `/System/Volumes/Data` rather than the sealed `/` snapshot)
/// with automatic fallback to `/`.
pub const POSIX_DISK_PROBE_SHELL: &str =
    "df -Pk \"${HOME:-/}\" 2>/dev/null | tail -n 1 || df -Pk / 2>/dev/null | tail -n 1";

/// Build a POSIX `df -Pk` disk headroom probe targeting a specific directory on the host.
pub fn build_posix_disk_probe_shell(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return POSIX_DISK_PROBE_SHELL.to_string();
    }
    let escaped = shell_escape(trimmed);
    format!("df -Pk {escaped} 2>/dev/null | tail -n 1 || {POSIX_DISK_PROBE_SHELL}")
}

/// Lightweight macOS shell snippet to collect total RAM + `vm_stat` page counts in a single exec.
pub const MACOS_MEMORY_PROBE_SHELL: &str =
    "sysctl -n hw.memsize 2>/dev/null || true; vm_stat 2>/dev/null || true";

/// O(1) macOS shell snippet to check CoreSimulator `dyld_shared_cache` files
/// (both legacy `CoreSimulator/Caches/dyld` and iOS 27+ prebuilt `RuntimeRoot/.../dyld_sim_shared_cache*`)
/// using fixed-depth POSIX `/bin/sh` globs (zsh-safe, zero recursive `find`, no `simslim measure`).
/// Intended for hot `health_check()` probes where traversing `RuntimeRoot` via `find` or invoking
/// `simslim measure` synchronously can exceed the probe timeout under heavy host load.
pub const MACOS_DYLD_CACHE_FILES_PROBE_SHELL: &str = "\
/bin/sh -c 'cache_files=\"\"; \
for p in \
  \"$HOME\"/Library/Developer/CoreSimulator/Caches/dyld/*.dylddata \
  \"$HOME\"/Library/Developer/CoreSimulator/Caches/dyld/*/*.dylddata \
  \"$HOME\"/Library/Developer/CoreSimulator/Caches/dyld/*/*/*.dylddata \
  \"$HOME\"/Library/Developer/CoreSimulator/Caches/dyld/*/*/*/*.dylddata \
  \"$HOME\"/Library/Developer/CoreSimulator/Caches/dyld/*/dyld_sim_shared_cache* \
  \"$HOME\"/Library/Developer/CoreSimulator/Caches/dyld/*/*/dyld_sim_shared_cache* \
  \"$HOME\"/Library/Developer/CoreSimulator/Caches/dyld/*/*/*/dyld_sim_shared_cache* \
  /Library/Developer/CoreSimulator/Caches/dyld/*.dylddata \
  /Library/Developer/CoreSimulator/Caches/dyld/*/*.dylddata \
  /Library/Developer/CoreSimulator/Caches/dyld/*/*/*.dylddata \
  /Library/Developer/CoreSimulator/Caches/dyld/*/*/*/*.dylddata \
  /Library/Developer/CoreSimulator/Caches/dyld/*/dyld_sim_shared_cache* \
  /Library/Developer/CoreSimulator/Caches/dyld/*/*/dyld_sim_shared_cache* \
  /Library/Developer/CoreSimulator/Caches/dyld/*/*/*/dyld_sim_shared_cache* \
  /Library/Developer/CoreSimulator/Volumes/*/Library/Developer/CoreSimulator/Profiles/Runtimes/*.simruntime/Contents/Resources/RuntimeRoot/System/Library/Caches/com.apple.dyld/dyld_sim_shared_cache* \
  /Library/Developer/CoreSimulator/Volumes/*/*.simruntime/Contents/Resources/RuntimeRoot/System/Library/Caches/com.apple.dyld/dyld_sim_shared_cache* \
  /Library/Developer/CoreSimulator/Profiles/Runtimes/*.simruntime/Contents/Resources/RuntimeRoot/System/Library/Caches/com.apple.dyld/dyld_sim_shared_cache* \
  /Applications/Xcode*.app/Contents/Developer/Platforms/iPhoneOS.platform/Library/Developer/CoreSimulator/Profiles/Runtimes/*.simruntime/Contents/Resources/RuntimeRoot/System/Library/Caches/com.apple.dyld/dyld_sim_shared_cache*; do \
  if [ -e \"$p\" ]; then cache_files=\"$p\"; break; fi; \
done; \
if [ -n \"$cache_files\" ]; then echo \"DYLD_CACHE_FILES=present\"; else echo \"DYLD_CACHE_FILES=missing\"; fi'";

/// Full macOS diagnostic shell snippet to check CoreSimulator `dyld_shared_cache` files
/// (via O(1) fixed-depth POSIX globs) and run `simslim measure <booted_udid> --json` when available.
pub const MACOS_DYLD_CACHE_PROBE_SHELL: &str = concat!(
    "/bin/sh -c 'cache_files=\"\"; \
for p in \
  \"$HOME\"/Library/Developer/CoreSimulator/Caches/dyld/*.dylddata \
  \"$HOME\"/Library/Developer/CoreSimulator/Caches/dyld/*/*.dylddata \
  \"$HOME\"/Library/Developer/CoreSimulator/Caches/dyld/*/*/*.dylddata \
  \"$HOME\"/Library/Developer/CoreSimulator/Caches/dyld/*/*/*/*.dylddata \
  \"$HOME\"/Library/Developer/CoreSimulator/Caches/dyld/*/dyld_sim_shared_cache* \
  \"$HOME\"/Library/Developer/CoreSimulator/Caches/dyld/*/*/dyld_sim_shared_cache* \
  \"$HOME\"/Library/Developer/CoreSimulator/Caches/dyld/*/*/*/dyld_sim_shared_cache* \
  /Library/Developer/CoreSimulator/Caches/dyld/*.dylddata \
  /Library/Developer/CoreSimulator/Caches/dyld/*/*.dylddata \
  /Library/Developer/CoreSimulator/Caches/dyld/*/*/*.dylddata \
  /Library/Developer/CoreSimulator/Caches/dyld/*/*/*/*.dylddata \
  /Library/Developer/CoreSimulator/Caches/dyld/*/dyld_sim_shared_cache* \
  /Library/Developer/CoreSimulator/Caches/dyld/*/*/dyld_sim_shared_cache* \
  /Library/Developer/CoreSimulator/Caches/dyld/*/*/*/dyld_sim_shared_cache* \
  /Library/Developer/CoreSimulator/Volumes/*/Library/Developer/CoreSimulator/Profiles/Runtimes/*.simruntime/Contents/Resources/RuntimeRoot/System/Library/Caches/com.apple.dyld/dyld_sim_shared_cache* \
  /Library/Developer/CoreSimulator/Volumes/*/*.simruntime/Contents/Resources/RuntimeRoot/System/Library/Caches/com.apple.dyld/dyld_sim_shared_cache* \
  /Library/Developer/CoreSimulator/Profiles/Runtimes/*.simruntime/Contents/Resources/RuntimeRoot/System/Library/Caches/com.apple.dyld/dyld_sim_shared_cache* \
  /Applications/Xcode*.app/Contents/Developer/Platforms/iPhoneOS.platform/Library/Developer/CoreSimulator/Profiles/Runtimes/*.simruntime/Contents/Resources/RuntimeRoot/System/Library/Caches/com.apple.dyld/dyld_sim_shared_cache*; do \
  if [ -e \"$p\" ]; then cache_files=\"$p\"; break; fi; \
done; \
if [ -n \"$cache_files\" ]; then echo \"DYLD_CACHE_FILES=present\"; else echo \"DYLD_CACHE_FILES=missing\"; fi'; ",
    "if command -v simslim >/dev/null 2>&1; then \
  udid=$(xcrun simctl list devices booted 2>/dev/null | sed -n 's/.*(\\([0-9A-Fa-f-]\\{36\\}\\)).*/\\1/p' | head -n 1); \
  if [ -n \"$udid\" ]; then \
    json_out=$(simslim measure \"$udid\" --json 2>/dev/null | tr '\\n' ' ' || true); \
    if [ -n \"$json_out\" ]; then echo \"SIMSLIM_MEASURE_JSON=$json_out\"; fi; \
  fi; \
fi"
);

/// Build a parameterized macOS `dyld_shared_cache` probe shell command.
///
/// When `udid` is provided, runs `simslim measure <udid> --json` for that specific simulator
/// (capturing `sharedCacheUnshared` and `dyldCacheMissing` flags introduced in `simslim v0.19.0`)
/// alongside the O(1) legacy + iOS 27+ prebuilt `RuntimeRoot` cache file probe.
pub fn build_macos_dyld_cache_probe_shell(udid: Option<&str>) -> String {
    let Some(u) = udid.map(str::trim).filter(|s| !s.is_empty()) else {
        return MACOS_DYLD_CACHE_PROBE_SHELL.to_string();
    };
    let escaped = shell_escape(u);
    format!(
        "{MACOS_DYLD_CACHE_FILES_PROBE_SHELL}; \
if command -v simslim >/dev/null 2>&1; then \
  json_out=$(simslim measure {escaped} --json 2>/dev/null | tr '\\n' ' ' || true); \
  if [ -n \"$json_out\" ]; then echo \"SIMSLIM_MEASURE_JSON=$json_out\"; fi; \
fi"
    )
}

/// Snapshot of host physical memory headroom.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostMemorySnapshot {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub free_pct: f64,
    pub source: String,
}

impl HostMemorySnapshot {
    pub fn total_mb(&self) -> u64 {
        self.total_bytes / (1024 * 1024)
    }

    pub fn available_mb(&self) -> u64 {
        self.available_bytes / (1024 * 1024)
    }
}

/// Evaluation result of the pre-boot `MIN_FREE_PCT` admission gate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryGateResult {
    pub allowed: bool,
    pub free_pct: f64,
    pub min_free_ram_pct: u8,
    pub available_mb: u64,
    pub total_mb: u64,
    pub reason: String,
}

/// Parse Linux `/proc/meminfo` text into a [`HostMemorySnapshot`].
/// Uses `MemAvailable` when present, falling back to `MemFree + Buffers + Cached`.
pub fn parse_linux_meminfo(raw: &str) -> Option<HostMemorySnapshot> {
    let mut mem_total_kb: Option<u64> = None;
    let mut mem_avail_kb: Option<u64> = None;
    let mut mem_free_kb: u64 = 0;
    let mut buffers_kb: u64 = 0;
    let mut cached_kb: u64 = 0;

    for line in raw.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let val_kb = rest
            .split_whitespace()
            .next()
            .and_then(|n| n.parse::<u64>().ok());
        let Some(kb) = val_kb else {
            continue;
        };
        match key.trim() {
            "MemTotal" => mem_total_kb = Some(kb),
            "MemAvailable" => mem_avail_kb = Some(kb),
            "MemFree" => mem_free_kb = kb,
            "Buffers" => buffers_kb = kb,
            "Cached" => cached_kb = kb,
            _ => {}
        }
    }

    let total_kb = mem_total_kb.filter(|&v| v > 0)?;
    let avail_kb = mem_avail_kb
        .unwrap_or_else(|| {
            mem_free_kb
                .saturating_add(buffers_kb)
                .saturating_add(cached_kb)
        })
        .min(total_kb);

    let total_bytes = total_kb.saturating_mul(1024);
    let available_bytes = avail_kb.saturating_mul(1024);
    let free_pct = (available_bytes as f64 / total_bytes as f64) * 100.0;

    Some(HostMemorySnapshot {
        total_bytes,
        available_bytes,
        free_pct,
        source: "linux:/proc/meminfo".to_string(),
    })
}

/// Read local Linux `/proc/meminfo` (returns `None` on non-Linux hosts or if unreadable).
pub fn read_local_linux_memory() -> Option<HostMemorySnapshot> {
    let raw = std::fs::read_to_string("/proc/meminfo").ok()?;
    parse_linux_meminfo(&raw)
}

/// Parse combined macOS `sysctl -n hw.memsize` + `vm_stat` output into a [`HostMemorySnapshot`].
/// Available RAM follows macOS Activity Monitor semantics:
/// `(Pages free + Pages speculative + Pages inactive + Pages purgeable) * page_size`.
pub fn parse_macos_memory_probe(raw: &str) -> Option<HostMemorySnapshot> {
    let mut total_bytes: Option<u64> = None;
    let mut page_size: u64 = 16_384; // Apple Silicon default; overridden by vm_stat header
    let mut free_pages: u64 = 0;
    let mut speculative_pages: u64 = 0;
    let mut inactive_pages: u64 = 0;
    let mut purgeable_pages: u64 = 0;
    let mut saw_vm_stat = false;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // First numeric line from `sysctl -n hw.memsize`
        if total_bytes.is_none()
            && trimmed.chars().all(|c| c.is_ascii_digit())
            && let Ok(bytes) = trimmed.parse::<u64>()
            && bytes >= 64 * 1024 * 1024
        {
            total_bytes = Some(bytes);
            continue;
        }
        if let Some(idx) = trimmed.find("page size of ") {
            let after = &trimmed[idx + "page size of ".len()..];
            if let Some(ps) = after
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                && ps > 0
            {
                page_size = ps;
                saw_vm_stat = true;
            }
            continue;
        }
        if let Some((label, rest)) = trimmed.split_once(':') {
            let digits = rest.trim().trim_end_matches('.');
            let Ok(pages) = digits.parse::<u64>() else {
                continue;
            };
            match label.trim() {
                "Pages free" => {
                    free_pages = pages;
                    saw_vm_stat = true;
                }
                "Pages speculative" => {
                    speculative_pages = pages;
                    saw_vm_stat = true;
                }
                "Pages inactive" => {
                    inactive_pages = pages;
                    saw_vm_stat = true;
                }
                "Pages purgeable" => {
                    purgeable_pages = pages;
                    saw_vm_stat = true;
                }
                _ => {}
            }
        }
    }

    if !saw_vm_stat {
        return None;
    }
    let total = total_bytes.filter(|&v| v > 0)?;
    let avail_pages = free_pages
        .saturating_add(speculative_pages)
        .saturating_add(inactive_pages)
        .saturating_add(purgeable_pages);
    let available_bytes = avail_pages.saturating_mul(page_size).min(total);
    let free_pct = (available_bytes as f64 / total as f64) * 100.0;

    Some(HostMemorySnapshot {
        total_bytes: total,
        available_bytes,
        free_pct,
        source: "macos:vm_stat".to_string(),
    })
}

/// Evaluate whether a cold boot is permitted under the configured `min_free_ram_pct` threshold.
pub fn evaluate_memory_gate(
    snapshot: &HostMemorySnapshot,
    min_free_ram_pct: u8,
) -> MemoryGateResult {
    let available_mb = snapshot.available_mb();
    let total_mb = snapshot.total_mb();
    if min_free_ram_pct == 0 {
        return MemoryGateResult {
            allowed: true,
            free_pct: snapshot.free_pct,
            min_free_ram_pct,
            available_mb,
            total_mb,
            reason: format!(
                "RAM gate disabled (min_free_ram_pct=0); host has {:.1}% free ({available_mb}/{total_mb} MiB)",
                snapshot.free_pct
            ),
        };
    }

    let allowed = snapshot.free_pct >= f64::from(min_free_ram_pct);
    let reason = if allowed {
        format!(
            "RAM headroom ok: {:.1}% free ({available_mb}/{total_mb} MiB >= {min_free_ram_pct}% min)",
            snapshot.free_pct
        )
    } else {
        format!(
            "RAM headroom gate blocked cold boot: only {:.1}% free ({available_mb}/{total_mb} MiB < {min_free_ram_pct}% `min_free_ram_pct`); park idle simulators or lower `min_free_ram_pct`",
            snapshot.free_pct
        )
    };

    MemoryGateResult {
        allowed,
        free_pct: snapshot.free_pct,
        min_free_ram_pct,
        available_mb,
        total_mb,
        reason,
    }
}

/// Snapshot of host disk headroom (typically probed via POSIX `df -Pk` or `df -h`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostDiskSnapshot {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub used_pct: f64,
    pub mount_point: String,
    pub source: String,
}

impl HostDiskSnapshot {
    pub fn available_mb(&self) -> u64 {
        self.available_bytes / (1024 * 1024)
    }

    pub fn available_gb(&self) -> f64 {
        self.available_bytes as f64 / (1024.0 * 1024.0 * 1024.0)
    }

    pub fn total_gb(&self) -> f64 {
        self.total_bytes as f64 / (1024.0 * 1024.0 * 1024.0)
    }
}

/// Evaluation result of the host free-disk headroom admission gate (`min_free_disk_gb`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskGateResult {
    pub allowed: bool,
    pub available_bytes: u64,
    pub total_bytes: u64,
    pub available_gb: f64,
    pub total_gb: f64,
    pub used_pct: f64,
    pub min_free_disk_gb: u32,
    pub mount_point: String,
    pub reason: String,
}

fn parse_human_size_bytes(tok: &str) -> Option<u64> {
    let s = tok.trim();
    if s.is_empty() {
        return None;
    }
    let split_idx = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let (num_part, suffix) = s.split_at(split_idx);
    let val: f64 = num_part.parse().ok()?;
    if !val.is_finite() || val < 0.0 {
        return None;
    }
    let unit = suffix.trim().to_ascii_lowercase();
    let mult: f64 = match unit.as_str() {
        "" | "b" | "bi" => 1.0,
        "k" | "kb" | "ki" | "kib" => 1024.0,
        "m" | "mb" | "mi" | "mib" => 1024.0 * 1024.0,
        "g" | "gb" | "gi" | "gib" => 1024.0 * 1024.0 * 1024.0,
        "t" | "tb" | "ti" | "tib" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        "p" | "pb" | "pi" | "pib" => 1024.0 * 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    Some((val * mult).round() as u64)
}

fn parse_pct_token(tok: &str) -> Option<f64> {
    let num = tok.trim().strip_suffix('%')?;
    let pct: f64 = num.parse().ok()?;
    if pct.is_finite() && (0.0..=100.0).contains(&pct) {
        Some(pct)
    } else {
        None
    }
}

/// Parse `df -Pk` (POSIX 1K-blocks) or `df -h` (macOS/Linux human units, including macOS
/// `iused/ifree/%iused` columns and wrapped 2-line device paths) into a [`HostDiskSnapshot`].
pub fn parse_df_disk_probe(raw: &str) -> Option<HostDiskSnapshot> {
    let mut pending_fs: Option<String> = None;
    let mut parsed: Option<HostDiskSnapshot> = None;

    for raw_line in raw.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("filesystem ")
            || lower.contains("1024-blocks")
            || lower.contains("1k-blocks")
            || lower.contains("mounted on")
        {
            pending_fs = None;
            continue;
        }

        let combined;
        let line = if let Some(fs) = pending_fs.take() {
            combined = format!("{fs} {trimmed}");
            combined.as_str()
        } else {
            let mut ws = trimmed.split_whitespace();
            if ws.next().is_some() && ws.next().is_none() {
                pending_fs = Some(trimmed.to_string());
                continue;
            }
            trimmed
        };

        let cols: Vec<&str> = line.split_whitespace().collect();
        let Some(pct_idx) = cols.iter().position(|c| parse_pct_token(c).is_some()) else {
            continue;
        };
        if pct_idx < 3 {
            continue;
        }
        let Some(used_pct) = parse_pct_token(cols[pct_idx]) else {
            continue;
        };

        let total_tok = cols[pct_idx - 3];
        let used_tok = cols[pct_idx - 2];
        let avail_tok = cols[pct_idx - 1];

        let (total_bytes, available_bytes, source) =
            if let (Ok(total_k), Ok(_used_k), Ok(avail_k)) = (
                total_tok.parse::<u64>(),
                used_tok.parse::<u64>(),
                avail_tok.parse::<u64>(),
            ) {
                (
                    total_k.saturating_mul(1024),
                    avail_k.saturating_mul(1024),
                    "df:posix-1k".to_string(),
                )
            } else {
                let Some(t) = parse_human_size_bytes(total_tok) else {
                    continue;
                };
                let Some(_u) = parse_human_size_bytes(used_tok) else {
                    continue;
                };
                let Some(a) = parse_human_size_bytes(avail_tok) else {
                    continue;
                };
                (t, a, "df:human".to_string())
            };

        if total_bytes == 0 {
            continue;
        }

        // macOS `df -h` appends `iused ifree %iused` between `Capacity` and `Mounted on`.
        let mount_start = cols[pct_idx + 1..]
            .iter()
            .position(|c| parse_pct_token(c).is_some())
            .map(|offset| pct_idx + 1 + offset + 1)
            .unwrap_or(pct_idx + 1);
        let mount_point = if mount_start < cols.len() {
            cols[mount_start..].join(" ")
        } else {
            "/".to_string()
        };

        parsed = Some(HostDiskSnapshot {
            total_bytes,
            available_bytes: available_bytes.min(total_bytes),
            used_pct,
            mount_point,
            source,
        });
    }

    parsed
}

/// Evaluate whether a host has enough free disk space under `min_free_disk_gb`.
pub fn evaluate_disk_gate(snapshot: &HostDiskSnapshot, min_free_disk_gb: u32) -> DiskGateResult {
    let available_gb = snapshot.available_gb();
    let total_gb = snapshot.total_gb();
    if min_free_disk_gb == 0 {
        return DiskGateResult {
            allowed: true,
            available_bytes: snapshot.available_bytes,
            total_bytes: snapshot.total_bytes,
            available_gb,
            total_gb,
            used_pct: snapshot.used_pct,
            min_free_disk_gb,
            mount_point: snapshot.mount_point.clone(),
            reason: format!(
                "disk gate disabled (min_free_disk_gb=0); {} has {:.2}/{:.1} GiB free ({:.0}% used)",
                snapshot.mount_point, available_gb, total_gb, snapshot.used_pct
            ),
        };
    }

    let required_bytes = u64::from(min_free_disk_gb).saturating_mul(1024 * 1024 * 1024);
    let allowed = snapshot.available_bytes >= required_bytes;
    let reason = if allowed {
        format!(
            "disk headroom ok on {}: {:.2}/{:.1} GiB free ({:.0}% used, >= {} GiB min)",
            snapshot.mount_point, available_gb, total_gb, snapshot.used_pct, min_free_disk_gb
        )
    } else {
        format!(
            "disk headroom gate blocked operation on {}: only {:.2} GiB ({} MiB) free of {:.1} GiB ({:.0}% used < {} GiB `min_free_disk_gb`); clean stale Xcode DerivedData (`~/Library/Developer/Xcode/DerivedData`), `xcrun simctl delete unavailable`, or adjust `min_free_disk_gb`",
            snapshot.mount_point,
            available_gb,
            snapshot.available_mb(),
            total_gb,
            snapshot.used_pct,
            min_free_disk_gb
        )
    };

    DiskGateResult {
        allowed,
        available_bytes: snapshot.available_bytes,
        total_bytes: snapshot.total_bytes,
        available_gb,
        total_gb,
        used_pct: snapshot.used_pct,
        min_free_disk_gb,
        mount_point: snapshot.mount_point.clone(),
        reason,
    }
}

/// Health classification for CoreSimulator `dyld_shared_cache`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DyldCacheStatus {
    Ok,
    MissingOrUnshared,
    Unknown,
}

/// Structured result of probing CoreSimulator `dyld_shared_cache` sharing on a macOS host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DyldCacheHealth {
    pub status: DyldCacheStatus,
    pub warning: Option<String>,
    pub detail: String,
}

fn extract_simslim_measure_json(probe_stdout: &str) -> Option<Value> {
    for line in probe_stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("SIMSLIM_MEASURE_JSON=")
            && let Ok(v) = serde_json::from_str::<Value>(rest.trim())
        {
            return Some(v);
        }
    }
    let trimmed = probe_stdout.trim();
    if trimmed.starts_with('{')
        && let Ok(v) = serde_json::from_str::<Value>(trimmed)
        && (v.get("sharedCacheUnshared").is_some()
            || v.get("dyldCacheMissing").is_some()
            || v.get("shared_cache_unshared").is_some()
            || v.get("dyld_cache_missing").is_some())
    {
        return Some(v);
    }
    None
}

/// Analyze combined output of [`MACOS_DYLD_CACHE_PROBE_SHELL`] / [`build_macos_dyld_cache_probe_shell`]
/// (or raw `simslim measure <udid> --json`) for missing or unshared `dyld_shared_cache`.
pub fn analyze_dyld_shared_cache_probe(probe_stdout: &str) -> DyldCacheHealth {
    if let Some(val) = extract_simslim_measure_json(probe_stdout) {
        let shared_cache_unshared = val
            .get("sharedCacheUnshared")
            .or_else(|| val.get("shared_cache_unshared"))
            .and_then(Value::as_bool);
        let dyld_cache_missing = val
            .get("dyldCacheMissing")
            .or_else(|| val.get("dyld_cache_missing"))
            .and_then(Value::as_bool);
        let runtime_id = val
            .get("runtimeId")
            .or_else(|| val.get("runtime_id"))
            .or_else(|| val.get("runtime"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if shared_cache_unshared == Some(true) {
            return DyldCacheHealth {
                status: DyldCacheStatus::MissingOrUnshared,
                warning: Some(
                    "WARNING: simslim measure reports `sharedCacheUnshared=true` — macOS 27.2.x 4x RAM __DATA_CONST unsharing bug (FB25870208); upgrade host to macOS 27.3+ or fall back to an iOS 26.5 simulator runtime".to_string(),
                ),
                detail: "sharedCacheUnshared=true (macOS 27.2.x FB25870208 4x RAM __DATA_CONST bug)".to_string(),
            };
        }
        if dyld_cache_missing == Some(true) {
            let target = runtime_id.unwrap_or("--all");
            return DyldCacheHealth {
                status: DyldCacheStatus::MissingOrUnshared,
                warning: Some(format!(
                    "WARNING: simslim measure reports `dyldCacheMissing=true` (~10x simulator RAM penalty); run `xcrun simctl runtime dyld_shared_cache update {target}` on the macOS host"
                )),
                detail: format!("dyldCacheMissing=true (runtime={target})"),
            };
        }
        if shared_cache_unshared == Some(false) || dyld_cache_missing == Some(false) {
            return DyldCacheHealth {
                status: DyldCacheStatus::Ok,
                warning: None,
                detail: "verified shared via simslim measure --json".to_string(),
            };
        }
    }

    let lower = probe_stdout.to_ascii_lowercase();
    let explicit_missing = probe_stdout.contains("DYLD_CACHE_FILES=missing");
    let explicit_present = probe_stdout.contains("DYLD_CACHE_FILES=present");

    // Detect `simslim measure` or CoreSimulator unshared dyld_shared_cache warnings (~10x RAM penalty).
    let measure_warns_unshared = lower.lines().any(|line| {
        let mentions_dyld = line.contains("dyld") || line.contains("shared cache");
        let bad_signal = line.contains("missing")
            || line.contains("unshared")
            || line.contains("not shared")
            || line.contains("no shared cache")
            || line.contains("not found")
            || line.contains("10x");
        mentions_dyld
            && bad_signal
            && !line.starts_with("dyld_cache_files=")
            && !line.starts_with("simslim_measure_json=")
    });

    if explicit_missing || measure_warns_unshared {
        let detail = if measure_warns_unshared {
            "unshared/missing dyld_shared_cache reported by simslim measure".to_string()
        } else {
            "no dyld_shared_cache map found in CoreSimulator/Caches/dyld or RuntimeRoot".to_string()
        };
        return DyldCacheHealth {
            status: DyldCacheStatus::MissingOrUnshared,
            warning: Some(
                "WARNING: CoreSimulator dyld_shared_cache missing/unshared (~10x simulator RAM penalty); run `xcrun simctl runtime dyld_shared_cache update --all` on the macOS host".to_string(),
            ),
            detail,
        };
    }

    if explicit_present {
        return DyldCacheHealth {
            status: DyldCacheStatus::Ok,
            warning: None,
            detail: "present".to_string(),
        };
    }

    DyldCacheHealth {
        status: DyldCacheStatus::Unknown,
        warning: None,
        detail: "unknown".to_string(),
    }
}

/// Single diagnostic match linking a simulator error log line to a disabled daemon group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonMissingFinding {
    pub service_group: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x86sim_need: Option<String>,
    pub matched_signature: String,
    pub evidence_line: String,
    pub remediation: String,
}

/// Aggregated diagnosis from scanning simulator/app logs for disabled-daemon failures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonLogDiagnosis {
    pub findings: Vec<DaemonMissingFinding>,
    pub recommended_simslim_except: Vec<String>,
    pub recommended_x86sim_needs: Vec<String>,
    pub summary: String,
}

struct DaemonSignatureRule {
    service_group: &'static str,
    x86sim_need: Option<&'static str>,
    /// Valid `simslim --except` category ID to recommend (`None` if disabled/not managed by `simslim`,
    /// e.g. `photos` on 16 GB VMs or `locationd` which `simslim` never disables).
    simslim_except_category: Option<&'static str>,
    patterns: &'static [&'static str],
    remediation: &'static str,
}

const DAEMON_SIGNATURE_RULES: &[DaemonSignatureRule] = &[
    DaemonSignatureRule {
        service_group: "store",
        x86sim_need: None,
        simslim_except_category: Some("store"),
        patterns: &[
            "com.apple.storekitd",
            "storekitd",
            "asderrordomain",
            "skerrordomain",
            "storekit",
        ],
        remediation: "Add `\"store\"` to `simslim_except` (or switch to `simslim_mode = \"auto\"`) for StoreKit / IAP support.",
    },
    DaemonSignatureRule {
        service_group: "push",
        x86sim_need: None,
        simslim_except_category: Some("store"),
        patterns: &[
            "com.apple.apsd",
            "com.apple.usernoted",
            "usernoted",
            "unerrordomain",
            "apsd",
        ],
        remediation: "Add `\"store\"` to `simslim_except` (or use `simslim_mode = \"auto\"`) for UserNotifications / push delivery.",
    },
    DaemonSignatureRule {
        service_group: "location",
        x86sim_need: Some("location"),
        simslim_except_category: None,
        patterns: &[
            "com.apple.locationd",
            "locationd",
            "kclerrordomain",
            "corelocation",
        ],
        remediation: "Pass `--needs location` on x86sim pool (note: `simslim` never disables `locationd`, so no `simslim_except` entry is needed).",
    },
    DaemonSignatureRule {
        service_group: "web",
        x86sim_need: Some("safari"),
        simslim_except_category: Some("web"),
        patterns: &[
            "com.apple.safariservices",
            "com.apple.webkit.networking",
            "safariviewservice",
            "wkerror",
            "sfsafariviewcontroller",
        ],
        remediation: "Add `\"web\"` to `simslim_except` (or pass `--needs safari` on x86sim pool) for SafariServices / WKWebView.",
    },
    DaemonSignatureRule {
        service_group: "widgets",
        x86sim_need: Some("widgets"),
        simslim_except_category: Some("widgets"),
        patterns: &[
            "com.apple.chrono",
            "chronod",
            "com.apple.linkd",
            "linkd",
            "widgetkit",
            "activitykit",
        ],
        remediation: "Add `\"widgets\"` to `simslim_except` for WidgetKit / Live Activities / AppIntents (`chronod`, `linkd`).",
    },
    DaemonSignatureRule {
        service_group: "icloud",
        x86sim_need: None,
        simslim_except_category: Some("icloud"),
        patterns: &[
            "com.apple.cloudd",
            "ckerrordomain",
            "nsubiquitouskeyvaluestore",
            "cloudkit",
        ],
        remediation: "Add `\"icloud\"` to `simslim_except` for CloudKit / iCloud KV sync.",
    },
    DaemonSignatureRule {
        service_group: "pim",
        x86sim_need: None,
        simslim_except_category: Some("pim"),
        patterns: &[
            "com.apple.contactsd",
            "com.apple.calaccessd",
            "cnerrordomain",
            "ekerrordomain",
            "contactsd",
            "calaccessd",
        ],
        remediation: "Ensure `\"pim\"` is kept in `simslim_except` for Contacts / Calendar / EventKit.",
    },
    DaemonSignatureRule {
        service_group: "photos",
        x86sim_need: Some("photos"),
        simslim_except_category: None,
        patterns: &[
            "phphotoserrordomain",
            "com.apple.assetsd",
            "com.apple.photolibraryd",
            "photolibraryd",
            "assetsd",
        ],
        remediation: "Photos daemon disabled; NEVER add `\"photos\"` to `simslim_except` on 16GB VMs — use `simslim_mode = \"auto\"` (iOS 18.5+ on-demand) or `--needs photos` on x86sim.",
    },
    DaemonSignatureRule {
        service_group: "siri",
        x86sim_need: None,
        simslim_except_category: Some("siri"),
        patterns: &["siriknowledged", "com.apple.siri", "inintent", "sirikit"],
        remediation: "Add `\"siri\"` to `simslim_except` if testing SiriKit / AppIntents.",
    },
    DaemonSignatureRule {
        service_group: "maps",
        x86sim_need: Some("maps"),
        simslim_except_category: Some("apps"),
        patterns: &["com.apple.geod", "geoerrordomain", "mkerrordomain"],
        remediation: "Add `\"apps\"` to `simslim_except` (or `--needs maps` on x86sim pool) for MapKit / GeoServices.",
    },
    DaemonSignatureRule {
        service_group: "assets",
        x86sim_need: Some("assets"),
        simslim_except_category: None,
        patterns: &["com.apple.mobileassetd", "mobileassetd", "aserrordomain"],
        remediation: "Pass `--needs assets` on x86sim pool or keep asset daemons enabled for MobileAsset downloads.",
    },
    DaemonSignatureRule {
        service_group: "bgtask",
        x86sim_need: Some("bgtask"),
        simslim_except_category: None,
        patterns: &["bgtaskscheduler", "com.apple.dasd", "duetexpertd"],
        remediation: "Pass `--needs bgtask` on x86sim pool or keep background scheduler daemons enabled.",
    },
];

/// Keywords indicating an actual failure/refusal rather than routine informational log noise.
const FAILURE_INDICATORS: &[&str] = &[
    "error",
    "fail",
    "invalidated",
    "interrupted",
    "connection",
    "mach",
    "xpc",
    "denied",
    "unavailable",
    "refused",
    "disabled",
    "timeout",
    "timed out",
    "could not",
    "unable to",
    "missing",
    "not running",
    "fault",
];

/// Scan simulator / app error logs for known disabled-daemon failure signatures (`SimPilot`-style
/// post-failure diagnosis) and compute concrete `simslim_except` / `x86sim --needs` recommendations.
pub fn diagnose_disabled_daemon_logs(
    log_text: &str,
    current_simslim_except: &[String],
) -> DaemonLogDiagnosis {
    let existing_except: HashSet<String> = current_simslim_except
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    let mut matched_groups: HashSet<&'static str> = HashSet::new();
    let mut findings = Vec::new();
    let mut rec_except = Vec::new();
    let mut rec_needs = Vec::new();

    for line in log_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if !FAILURE_INDICATORS.iter().any(|kw| lower.contains(kw)) {
            continue;
        }
        for rule in DAEMON_SIGNATURE_RULES {
            if matched_groups.contains(rule.service_group) {
                continue;
            }
            if let Some(&sig) = rule.patterns.iter().find(|p| lower.contains(**p)) {
                matched_groups.insert(rule.service_group);
                let evidence = if trimmed.len() > 220 {
                    let mut end = 220;
                    while end > 0 && !trimmed.is_char_boundary(end) {
                        end -= 1;
                    }
                    format!("{}...", &trimmed[..end])
                } else {
                    trimmed.to_string()
                };
                findings.push(DaemonMissingFinding {
                    service_group: rule.service_group.to_string(),
                    x86sim_need: rule.x86sim_need.map(ToOwned::to_owned),
                    matched_signature: sig.to_string(),
                    evidence_line: evidence,
                    remediation: rule.remediation.to_string(),
                });
                if let Some(cat) = rule.simslim_except_category
                    && !existing_except.contains(cat)
                    && !rec_except.iter().any(|s| s == cat)
                {
                    rec_except.push(cat.to_string());
                }
                if let Some(need) = rule.x86sim_need
                    && !rec_needs.iter().any(|s| s == need)
                {
                    rec_needs.push(need.to_string());
                }
            }
        }
    }

    let summary = if findings.is_empty() {
        "No disabled-daemon failure signatures detected in logs.".to_string()
    } else {
        let groups: Vec<&str> = findings.iter().map(|f| f.service_group.as_str()).collect();
        let mut msg = format!(
            "Detected {} likely disabled-daemon failure(s): [{}]",
            findings.len(),
            groups.join(", ")
        );
        if !rec_except.is_empty() {
            msg.push_str(&format!(
                "; try adding {:?} to `simslim_except`",
                rec_except
            ));
        }
        if !rec_needs.is_empty() {
            msg.push_str(&format!(
                " or `--needs {}` on x86sim pool",
                rec_needs.join(",")
            ));
        }
        msg
    };

    DaemonLogDiagnosis {
        findings,
        recommended_simslim_except: rec_except,
        recommended_x86sim_needs: rec_needs,
        summary,
    }
}

/// One ground-truth XPC daemon wakeup reported by `simslim auto report <udid> --since <N>s --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimslimAutoWakeup {
    pub label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    pub count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<String>,
}

/// Parsed ground-truth daemon wakeup report from `simslim auto report <udid> --since <N>s --json`
/// (`simslim v0.19.0+`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimslimAutoReport {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since_secs: Option<u64>,
    pub total_wakeups: u64,
    pub wakeups: Vec<SimslimAutoWakeup>,
    pub recommended_simslim_except: Vec<String>,
}

/// Build the `simslim auto report <udid> --since <N>s --json` command vector (`simslim v0.19.0+`).
pub fn build_simslim_auto_report_command(udid: &str, since_secs: u64) -> Vec<String> {
    vec![
        "simslim".to_string(),
        "auto".to_string(),
        "report".to_string(),
        udid.trim().to_string(),
        "--since".to_string(),
        format!("{}s", since_secs.max(1)),
        "--json".to_string(),
    ]
}

/// Parse JSON output from `simslim auto report <udid> --since <N>s --json` into a structured
/// [`SimslimAutoReport`] surfacing ground-truth XPC daemon wakeups.
pub fn parse_simslim_auto_report(raw: &str) -> Result<SimslimAutoReport> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(IosmuxError::Parse {
            context: "simslim auto report".into(),
            detail: "empty output (expected JSON)".into(),
        });
    }
    let val: Value = serde_json::from_str(trimmed).map_err(|e| IosmuxError::Parse {
        context: "simslim auto report".into(),
        detail: format!("malformed JSON: {e}"),
    })?;

    let udid = val
        .get("udid")
        .or_else(|| val.get("device"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let since_secs = val
        .get("sinceSecs")
        .or_else(|| val.get("since_secs"))
        .or_else(|| val.get("windowSecs"))
        .and_then(Value::as_u64);

    let items = val
        .as_array()
        .or_else(|| {
            val.get("wakeups")
                .or_else(|| val.get("daemons"))
                .or_else(|| val.get("services"))
                .or_else(|| val.get("events"))
                .and_then(Value::as_array)
        })
        .ok_or_else(|| IosmuxError::Parse {
            context: "simslim auto report".into(),
            detail: "missing wakeups/daemons/services array in JSON".into(),
        })?;

    let mut wakeups = Vec::with_capacity(items.len());
    let mut total_wakeups = 0u64;
    let mut rec_except = Vec::new();

    for item in items {
        let Some(label) = item
            .get("label")
            .or_else(|| item.get("daemon"))
            .or_else(|| item.get("service"))
            .or_else(|| item.get("name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let category = item
            .get("category")
            .or_else(|| item.get("group"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let count = item
            .get("count")
            .or_else(|| item.get("wakeups"))
            .or_else(|| item.get("hits"))
            .and_then(Value::as_u64)
            .unwrap_or(1);
        let last_seen = item
            .get("lastSeen")
            .or_else(|| item.get("last_seen"))
            .or_else(|| item.get("timestamp"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        total_wakeups = total_wakeups.saturating_add(count);
        if let Some(ref cat) = category {
            let norm = cat.to_ascii_lowercase();
            // Never recommend `photos` in `simslim_except` on 16GB VMs.
            if norm != "photos" && !rec_except.iter().any(|c| c == &norm) {
                rec_except.push(norm);
            }
        }
        wakeups.push(SimslimAutoWakeup {
            label: label.to_string(),
            category,
            count,
            last_seen,
        });
    }

    Ok(SimslimAutoReport {
        udid,
        since_secs,
        total_wakeups,
        wakeups,
        recommended_simslim_except: rec_except,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_linux_meminfo_and_evaluates_gate() {
        let raw = "\
MemTotal:       16384000 kB
MemFree:         1024000 kB
MemAvailable:    3276800 kB
Buffers:          512000 kB
Cached:          2048000 kB
";
        let snap = parse_linux_meminfo(raw).expect("valid linux meminfo");
        assert!((snap.free_pct - 20.0).abs() < 0.1);
        assert_eq!(snap.available_mb(), 3200);
        assert_eq!(snap.total_mb(), 16000);

        let pass = evaluate_memory_gate(&snap, 15);
        assert!(pass.allowed);

        let block = evaluate_memory_gate(&snap, 25);
        assert!(!block.allowed);
        assert!(block.reason.contains("blocked cold boot"));

        let disabled = evaluate_memory_gate(&snap, 0);
        assert!(disabled.allowed);
    }

    #[test]
    fn parses_macos_vm_stat_and_sysctl_memsize() {
        // 16 GiB host with 16384-byte pages (total = 1,048,576 pages).
        // Available = (50000 + 10000 + 140000 + 9715) = 209,715 pages (~20.0%).
        let raw = "\
17179869184
Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                               50000.
Pages active:                            600000.
Pages inactive:                          140000.
Pages speculative:                        10000.
Pages wired down:                        200000.
Pages purgeable:                           9715.
";
        let snap = parse_macos_memory_probe(raw).expect("valid macOS probe");
        assert_eq!(snap.total_mb(), 16_384);
        assert!((snap.free_pct - 20.0).abs() < 0.2, "got {}", snap.free_pct);
        assert!(evaluate_memory_gate(&snap, 15).allowed);
        assert!(!evaluate_memory_gate(&snap, 25).allowed);
    }

    #[test]
    fn analyzes_dyld_shared_cache_probe_states() {
        let ok = analyze_dyld_shared_cache_probe("DYLD_CACHE_FILES=present\n");
        assert_eq!(ok.status, DyldCacheStatus::Ok);
        assert!(ok.warning.is_none());

        let missing = analyze_dyld_shared_cache_probe("DYLD_CACHE_FILES=missing\n");
        assert_eq!(missing.status, DyldCacheStatus::MissingOrUnshared);
        assert!(
            missing
                .warning
                .as_deref()
                .unwrap()
                .contains("dyld_shared_cache update --all")
        );

        let simslim_warn = analyze_dyld_shared_cache_probe(
            "DYLD_CACHE_FILES=present\nWARN: dyld_shared_cache not shared across sims (~10x RAM)\n",
        );
        assert_eq!(simslim_warn.status, DyldCacheStatus::MissingOrUnshared);
        assert!(simslim_warn.warning.is_some());

        // simslim v0.19.0 JSON: macOS 27.2.x FB25870208 4x RAM __DATA_CONST bug
        let fb_bug = analyze_dyld_shared_cache_probe(
            "DYLD_CACHE_FILES=present\nSIMSLIM_MEASURE_JSON={\"sharedCacheUnshared\":true,\"dyldCacheMissing\":false}\n",
        );
        assert_eq!(fb_bug.status, DyldCacheStatus::MissingOrUnshared);
        let fb_warn = fb_bug.warning.as_deref().unwrap();
        assert!(fb_warn.contains("FB25870208"));
        assert!(fb_warn.contains("27.3+"));
        assert!(fb_warn.contains("26.5"));

        // simslim v0.19.0 JSON: missing cache with specific runtimeId
        let json_missing = analyze_dyld_shared_cache_probe(
            "DYLD_CACHE_FILES=missing\nSIMSLIM_MEASURE_JSON={\"sharedCacheUnshared\":false,\"dyldCacheMissing\":true,\"runtimeId\":\"com.apple.CoreSimulator.SimRuntime.iOS-27-2\"}\n",
        );
        assert_eq!(json_missing.status, DyldCacheStatus::MissingOrUnshared);
        assert!(
            json_missing
                .warning
                .as_deref()
                .unwrap()
                .contains("dyld_shared_cache update com.apple.CoreSimulator.SimRuntime.iOS-27-2")
        );

        // simslim v0.19.0 JSON: iOS 27+ prebuilt shared cache overrides empty legacy dir
        let ios27_ok = analyze_dyld_shared_cache_probe(
            "DYLD_CACHE_FILES=missing\nSIMSLIM_MEASURE_JSON={\"sharedCacheUnshared\":false,\"dyldCacheMissing\":false}\n",
        );
        assert_eq!(ios27_ok.status, DyldCacheStatus::Ok);
        assert!(ios27_ok.warning.is_none());

        let probe_cmd =
            build_macos_dyld_cache_probe_shell(Some("11111111-2222-3333-4444-555555555555"));
        assert!(probe_cmd.contains("simslim measure 11111111-2222-3333-4444-555555555555 --json"));
        assert!(
            probe_cmd.contains(
                "RuntimeRoot/System/Library/Caches/com.apple.dyld/dyld_sim_shared_cache*"
            )
        );
        assert!(
            !probe_cmd.contains("find "),
            "dyld probe must use O(1) fixed-depth globs instead of recursive find"
        );
        assert!(MACOS_DYLD_CACHE_FILES_PROBE_SHELL.starts_with("/bin/sh -c "));
        assert!(!MACOS_DYLD_CACHE_FILES_PROBE_SHELL.contains("find "));
        assert!(!MACOS_DYLD_CACHE_FILES_PROBE_SHELL.contains("simslim measure"));
        assert!(
            MACOS_DYLD_CACHE_FILES_PROBE_SHELL.contains(
                "RuntimeRoot/System/Library/Caches/com.apple.dyld/dyld_sim_shared_cache*"
            )
        );
    }

    #[test]
    fn maps_push_maps_location_and_linkd_to_valid_simslim_categories() {
        let logs = "\
Error: com.apple.apsd connection refused
Error: com.apple.geod Mach service unavailable
Error: com.apple.locationd CoreLocation failed
Error: com.apple.linkd XPC connection invalidated
";
        let diag = diagnose_disabled_daemon_logs(logs, &[]);
        assert_eq!(diag.findings.len(), 4);
        assert!(
            diag.recommended_simslim_except
                .contains(&"store".to_string()),
            "push must map to valid `store` category"
        );
        assert!(
            diag.recommended_simslim_except
                .contains(&"apps".to_string()),
            "maps must map to valid `apps` category"
        );
        assert!(
            diag.recommended_simslim_except
                .contains(&"widgets".to_string()),
            "com.apple.linkd must map to `widgets`"
        );
        assert!(
            !diag
                .recommended_simslim_except
                .contains(&"push".to_string())
        );
        assert!(
            !diag
                .recommended_simslim_except
                .contains(&"maps".to_string())
        );
        assert!(
            !diag
                .recommended_simslim_except
                .contains(&"location".to_string()),
            "locationd is never disabled by simslim"
        );
        assert!(
            diag.recommended_x86sim_needs
                .contains(&"location".to_string())
        );
        assert!(diag.recommended_x86sim_needs.contains(&"maps".to_string()));
    }

    #[test]
    fn parses_simslim_auto_report_json_and_excludes_photos_from_except() {
        assert_eq!(
            build_simslim_auto_report_command("ABCD-1234", 120),
            vec![
                "simslim",
                "auto",
                "report",
                "ABCD-1234",
                "--since",
                "120s",
                "--json"
            ]
        );

        let raw = r#"{
            "udid": "ABCD-1234",
            "sinceSecs": 120,
            "wakeups": [
                {"label": "com.apple.storekitd", "category": "store", "count": 3, "lastSeen": "2026-12-25T10:00:00Z"},
                {"label": "com.apple.chronod", "category": "widgets", "count": 2},
                {"label": "com.apple.assetsd", "category": "photos", "count": 5}
            ]
        }"#;
        let rep = parse_simslim_auto_report(raw).unwrap();
        assert_eq!(rep.udid.as_deref(), Some("ABCD-1234"));
        assert_eq!(rep.since_secs, Some(120));
        assert_eq!(rep.total_wakeups, 10);
        assert_eq!(rep.wakeups.len(), 3);
        assert_eq!(rep.recommended_simslim_except, vec!["store", "widgets"]);
    }

    #[test]
    fn diagnoses_disabled_daemon_failure_logs_and_protects_photos_rule() {
        let logs = "\
2026-12-22 10:00:01.100 MyApp[1234] Info: app launched cleanly
2026-12-22 10:00:02.210 MyApp[1234] Error: XPC connection to com.apple.storekitd invalidated (ASDErrorDomain Code=509)
2026-12-22 10:00:03.450 MyApp[1234] Fault: PHPhotosErrorDomain Code=3301 unable to connect to com.apple.assetsd
2026-12-22 10:00:04.120 MyApp[1234] Error: WidgetKit chronod Mach service unavailable
2026-12-22 10:00:04.900 MyApp[1234] Error: CNErrorDomain contactsd connection refused
";
        let diag = diagnose_disabled_daemon_logs(logs, &["pim".into(), "apps".into()]);
        assert_eq!(diag.findings.len(), 4);
        assert!(
            diag.recommended_simslim_except
                .contains(&"store".to_string())
        );
        assert!(
            diag.recommended_simslim_except
                .contains(&"widgets".to_string())
        );
        // `pim` already in current_simslim_except -> not re-recommended
        assert!(!diag.recommended_simslim_except.contains(&"pim".to_string()));
        // `photos` is NEVER recommended for simslim_except due to 16GB RAM blowup rule
        assert!(
            !diag
                .recommended_simslim_except
                .contains(&"photos".to_string())
        );
        assert!(
            diag.recommended_x86sim_needs
                .contains(&"photos".to_string())
        );
        assert!(
            diag.recommended_x86sim_needs
                .contains(&"widgets".to_string())
        );
    }

    #[test]
    fn diagnoses_multibyte_utf8_logs_without_panicking_and_scopes_assets_bgtask() {
        let prefix = "Error: com.apple.storekitd failed: ";
        let long_utf8 = format!("{prefix}{}", "한".repeat(100));
        let logs = format!(
            "{long_utf8}\nError: com.apple.mobileassetd unavailable\nError: bgtaskscheduler failed\n"
        );
        let diag = diagnose_disabled_daemon_logs(&logs, &[]);
        assert_eq!(diag.findings.len(), 3);
        assert!(diag.findings[0].evidence_line.ends_with("..."));
        assert!(
            diag.recommended_simslim_except
                .contains(&"store".to_string())
        );
        assert!(
            !diag
                .recommended_simslim_except
                .contains(&"assets".to_string())
        );
        assert!(
            !diag
                .recommended_simslim_except
                .contains(&"bgtask".to_string())
        );
        assert!(
            diag.recommended_x86sim_needs
                .contains(&"assets".to_string())
        );
        assert!(
            diag.recommended_x86sim_needs
                .contains(&"bgtask".to_string())
        );
    }

    #[test]
    fn parses_posix_and_macos_df_disk_probes_and_evaluates_gate() {
        // 1. macOS `df -Pk` on /System/Volumes/Data (~917 MiB free of ~160 GiB -> blocked at 5 GiB)
        let mac_posix = "\
Filesystem     1024-blocks      Used Available Capacity Mounted on
/dev/disk1s1     167567320 149981592    939008     100% /System/Volumes/Data
";
        let low = parse_df_disk_probe(mac_posix).expect("valid macOS df -Pk");
        assert_eq!(low.source, "df:posix-1k");
        assert_eq!(low.mount_point, "/System/Volumes/Data");
        assert_eq!(low.available_mb(), 917);
        assert!((low.used_pct - 100.0).abs() < 0.01);

        let blocked = evaluate_disk_gate(&low, DEFAULT_MIN_FREE_DISK_GB);
        assert!(!blocked.allowed);
        assert!(blocked.reason.contains("min_free_disk_gb"));
        assert!(blocked.reason.contains("DerivedData"));

        let disabled = evaluate_disk_gate(&low, 0);
        assert!(disabled.allowed);

        // 2. macOS `df -h` with iused/ifree/%iused columns
        let mac_human = "/dev/disk1s1     160Gi   143Gi   910Mi   100%    1.3M  9.4M   12%   /System/Volumes/Data";
        let parsed_h = parse_df_disk_probe(mac_human).expect("valid macOS df -h");
        assert_eq!(parsed_h.source, "df:human");
        assert_eq!(parsed_h.mount_point, "/System/Volumes/Data");
        assert_eq!(parsed_h.available_mb(), 910);
        assert!(!evaluate_disk_gate(&parsed_h, 5).allowed);

        // 3. Linux/macOS healthy `df -h` + wrapped 2-line `df -Pk` with space in mount point
        let linux_h = "/dev/disk3s1 228Gi 110Gi 100Gi 53% /";
        let ok_snap = parse_df_disk_probe(linux_h).expect("valid df -h");
        assert!(evaluate_disk_gate(&ok_snap, 5).allowed);

        let wrapped = "\
/dev/mapper/vg0-root
  52428800 20971520 31457280 40% /Volumes/Mac Build
";
        let wrapped_snap = parse_df_disk_probe(wrapped).expect("valid wrapped df -Pk");
        assert_eq!(wrapped_snap.mount_point, "/Volumes/Mac Build");
        assert!((wrapped_snap.available_gb() - 30.0).abs() < 0.01);
        assert!(evaluate_disk_gate(&wrapped_snap, 5).allowed);
        assert!(!evaluate_disk_gate(&wrapped_snap, 40).allowed);

        // 4. Unparseable / empty returns None (fail-open for mock outputs)
        assert!(parse_df_disk_probe("").is_none());
        assert!(parse_df_disk_probe("not a df line").is_none());
    }
}
