//! `x86sim` pool, jetsam mark pruning, raw launcher resolution, memory, and health helpers.

use std::cmp::Ordering;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use serde_json::Value;

#[derive(Debug, Clone)]
pub(crate) struct PhoneRuntimeInfo {
    pub(crate) state: String,
    pub(crate) uptime_secs: Option<u64>,
}

pub(crate) fn find_matched_phone<'a>(
    parsed: &'a Value,
    target_phone: Option<&str>,
) -> Option<&'a Value> {
    let phones = parsed.get("phones")?.as_array()?;
    if let Some(tp) = target_phone {
        phones
            .iter()
            .find(|p| p.get("name").and_then(Value::as_str) == Some(tp))
    } else {
        phones.first()
    }
}

pub(crate) fn extract_phone_runtime_json(
    parsed: &Value,
    target_phone: Option<&str>,
) -> Option<(String, Option<u32>, Option<u64>)> {
    let matched = find_matched_phone(parsed, target_phone)?;
    let state = matched
        .get("state")
        .and_then(Value::as_str)?
        .to_ascii_lowercase();
    let phone_name = matched.get("name").and_then(Value::as_str);

    let mut pid = matched
        .get("pid")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok());

    if pid.is_none()
        && let Some(pname) = phone_name
        && let Some(running) = parsed
            .pointer("/limits/usage/running")
            .and_then(Value::as_array)
    {
        for entry in running {
            if entry.get("name").and_then(Value::as_str) == Some(pname)
                && let Some(p) = entry
                    .get("pid")
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok())
            {
                pid = Some(p);
                break;
            }
        }
    }

    let json_uptime_secs = matched
        .get("uptime_secs")
        .or_else(|| matched.get("uptime"))
        .and_then(Value::as_u64);

    Some((state, pid, json_uptime_secs))
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn extract_phone_runtime_info(
    parsed: &Value,
    target_phone: Option<&str>,
) -> Option<PhoneRuntimeInfo> {
    let (state, pid, json_uptime_secs) = extract_phone_runtime_json(parsed, target_phone)?;
    let uptime_secs = json_uptime_secs.or_else(|| pid.and_then(process_uptime_secs));
    Some(PhoneRuntimeInfo { state, uptime_secs })
}

/// Resolve the preferred `x86sim` binary path, bypassing AppImage FUSE mount/unmount
/// overhead (~363 ms/call) when an extracted raw launcher exists under
/// `<XDG_DATA_HOME or $HOME/.local/share>/x86sim/app/<version>/tools/launcher/target/release/x86sim`.
///
/// Explicit non-AppImage custom paths (e.g. `/custom/path/x86sim` or test mock scripts)
/// are returned unchanged.
pub fn resolve_preferred_x86sim_binary(configured: Option<&str>) -> String {
    resolve_preferred_x86sim_binary_with_data_home(configured, xdg_data_home().as_deref())
}

pub(crate) fn resolve_preferred_x86sim_binary_with_data_home(
    configured: Option<&str>,
    data_home: Option<&Path>,
) -> String {
    let raw = configured
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("x86sim");
    let raw_path = Path::new(raw);

    let lookup_path = if raw_path.components().count() == 1 {
        find_executable_in_path(raw).unwrap_or_else(|| raw_path.to_path_buf())
    } else {
        raw_path.to_path_buf()
    };

    if let Some(data_home) = data_home
        && let Some(launcher) = resolve_raw_launcher_from_paths(&lookup_path, data_home)
    {
        return launcher.to_string_lossy().into_owned();
    }

    raw.to_string()
}

/// Pure, testable resolver mapping an AppImage path (or bare `"x86sim"`) to its extracted
/// raw launcher binary under `<data_home>/x86sim/app/<version>/tools/launcher/target/release/x86sim`.
///
/// Returns `None` for explicit non-AppImage paths or when no executable raw launcher exists.
pub fn resolve_raw_launcher_from_paths(
    configured_path: &Path,
    data_home: &Path,
) -> Option<PathBuf> {
    let resolved =
        std::fs::canonicalize(configured_path).unwrap_or_else(|_| configured_path.to_path_buf());
    let is_bare_x86sim = configured_path == Path::new("x86sim");
    let is_appimage = is_appimage_path(&resolved) || is_appimage_path(configured_path);

    if !is_bare_x86sim && !is_appimage {
        return None;
    }

    let app_root = data_home.join("x86sim").join("app");
    if !app_root.is_dir() {
        return None;
    }

    let entries = std::fs::read_dir(&app_root).ok()?;
    let mut candidates: Vec<(String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let ver_path = entry.path();
        if !ver_path.is_dir() {
            continue;
        }
        let ver_name = entry.file_name().to_string_lossy().into_owned();
        let launcher = ver_path.join("tools/launcher/target/release/x86sim");
        if is_executable_file(&launcher) {
            candidates.push((ver_name, launcher));
        }
    }

    if candidates.is_empty() {
        return None;
    }

    // Prefer the version directory matching the AppImage filename when present.
    if is_appimage {
        let appimage_name = resolved
            .file_name()
            .or_else(|| configured_path.file_name())
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if let Some(ver) = extract_version_from_appimage_name(appimage_name)
            && let Some((_, path)) = candidates.iter().find(|(name, _)| name == &ver)
        {
            return Some(path.clone());
        }
        let appimage_lower = appimage_name.to_ascii_lowercase();
        if let Some((_, path)) = candidates
            .iter()
            .filter(|(name, _)| {
                !name.is_empty() && appimage_lower.contains(&name.to_ascii_lowercase())
            })
            .max_by(|(a, _), (b, _)| {
                a.len()
                    .cmp(&b.len())
                    .then_with(|| compare_version_names(a, b))
            })
        {
            return Some(path.clone());
        }
    }

    // Fallback: highest semver (falling back to lexicographic) executable version directory.
    candidates.sort_by(|(a, _), (b, _)| compare_version_names(a, b));
    candidates.pop().map(|(_, path)| path)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RawLauncherContext {
    pub(crate) x86sim_root: PathBuf,
    pub(crate) app_version_dir: PathBuf,
    pub(crate) app_bin_dir: PathBuf,
    pub(crate) version: String,
}

/// Extract `<x86sim_root>`, `<app_version_dir>`, `<version>`, and `<app_version_dir>/bin`
/// from a raw launcher path shaped like `<x86sim_root>/app/<version>/tools/launcher/target/release/x86sim`.
pub(crate) fn raw_launcher_context(bin: &Path) -> Option<RawLauncherContext> {
    if bin.file_name()?.to_str()? != "x86sim" {
        return None;
    }
    let release_dir = bin.parent()?;
    if release_dir.file_name()?.to_str()? != "release" {
        return None;
    }
    let target_dir = release_dir.parent()?;
    if target_dir.file_name()?.to_str()? != "target" {
        return None;
    }
    let launcher_dir = target_dir.parent()?;
    if launcher_dir.file_name()?.to_str()? != "launcher" {
        return None;
    }
    let tools_dir = launcher_dir.parent()?;
    if tools_dir.file_name()?.to_str()? != "tools" {
        return None;
    }
    let version_dir = tools_dir.parent()?;
    let version = version_dir.file_name()?.to_str()?.to_string();
    let app_dir = version_dir.parent()?;
    if app_dir.file_name()?.to_str()? != "app" {
        return None;
    }
    let x86sim_root = app_dir.parent()?;
    Some(RawLauncherContext {
        x86sim_root: x86sim_root.to_path_buf(),
        app_version_dir: version_dir.to_path_buf(),
        app_bin_dir: version_dir.join("bin"),
        version,
    })
}

pub(crate) fn format_binary_detail(bin: &str) -> String {
    let path = Path::new(bin);
    if raw_launcher_context(path).is_some() {
        return format!("binary={bin} (raw-launcher)");
    }
    let resolved = if path.components().count() == 1 {
        find_executable_in_path(bin).unwrap_or_else(|| path.to_path_buf())
    } else {
        path.to_path_buf()
    };
    let canon = std::fs::canonicalize(&resolved).unwrap_or(resolved);
    if is_appimage_path(&canon) || is_appimage_path(path) {
        format!("binary={bin} (AppImage)")
    } else {
        format!("binary={bin}")
    }
}

pub(crate) fn xdg_data_home() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME")
        && !xdg.is_empty()
    {
        return Some(PathBuf::from(xdg));
    }
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(|h| PathBuf::from(h).join(".local").join("share"))
}

pub(crate) fn default_x86sim_scratch_dir() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME")
        && !xdg.is_empty()
    {
        return Some(PathBuf::from(xdg).join("x86sim"));
    }
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(|h| PathBuf::from(h).join(".cache").join("x86sim"))
}

pub(crate) fn prepend_dir_to_path(dir: &Path) -> Option<std::ffi::OsString> {
    let existing = std::env::var_os("PATH").unwrap_or_default();
    let mut paths: Vec<PathBuf> = std::env::split_paths(&existing).collect();
    if paths.iter().any(|p| p == dir) {
        return None;
    }
    paths.insert(0, dir.to_path_buf());
    std::env::join_paths(paths).ok()
}

fn find_executable_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

pub(crate) fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

pub(crate) fn is_appimage_path(path: &Path) -> bool {
    path.file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|name| name.to_ascii_lowercase().ends_with(".appimage"))
}

fn extract_version_from_appimage_name(filename: &str) -> Option<String> {
    let lower = filename.to_ascii_lowercase();
    let stem = if lower.ends_with(".appimage") {
        &filename[..filename.len() - ".appimage".len()]
    } else {
        filename
    };
    for part in stem.split(['-', '_']) {
        let trimmed = part.strip_prefix('v').unwrap_or(part);
        if trimmed.contains('.')
            && trimmed
                .split('.')
                .all(|seg| !seg.is_empty() && seg.chars().all(|c| c.is_ascii_digit()))
        {
            return Some(trimmed.to_string());
        }
    }
    None
}

fn parse_version_tuple(name: &str) -> Option<Vec<u64>> {
    let trimmed = name.trim();
    let trimmed = trimmed.strip_prefix('v').unwrap_or(trimmed);
    let core = trimmed.split(['-', '+']).next()?;
    let parts: Vec<u64> = core
        .split('.')
        .map(|p| p.parse::<u64>().ok())
        .collect::<Option<Vec<_>>>()?;
    if parts.is_empty() { None } else { Some(parts) }
}

fn compare_version_names(a: &str, b: &str) -> Ordering {
    match (parse_version_tuple(a), parse_version_tuple(b)) {
        (Some(va), Some(vb)) => va
            .cmp(&vb)
            .then_with(|| {
                let a_stable = !a.contains('-');
                let b_stable = !b.contains('-');
                a_stable.cmp(&b_stable)
            })
            .then_with(|| a.cmp(b)),
        (Some(_), None) => Ordering::Greater,
        (None, Some(_)) => Ordering::Less,
        (None, None) => a.cmp(b),
    }
}

/// Parse total proportional memory (`(Pss + SwapPss) / 1024` MiB) from Linux `/proc/<pid>/smaps_rollup`.
pub fn parse_smaps_rollup_total_mem_mb(raw: &str) -> Option<u64> {
    let mut pss_kb: Option<u64> = None;
    let mut swap_pss_kb: Option<u64> = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Pss:") {
            if let Some(kb) = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
            {
                pss_kb = Some(kb);
            }
        } else if let Some(rest) = trimmed.strip_prefix("SwapPss:")
            && let Some(kb) = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
        {
            swap_pss_kb = Some(kb);
        }
    }
    if pss_kb.is_none() && swap_pss_kb.is_none() {
        return None;
    }
    Some(pss_kb.unwrap_or(0).saturating_add(swap_pss_kb.unwrap_or(0)) / 1024)
}

/// TTL for the coalesced `/proc` `darlingserver` memory snapshot shared across all
/// `x86sim` devices during concurrent `health_check` / `/api/overview` waves.
const DARLING_PROC_SNAPSHOT_TTL: Duration = Duration::from_secs(3);

#[derive(Debug, Clone)]
struct DarlingProcSnapshot {
    pid: u32,
    cmdline: Vec<u8>,
    mem_mb: u64,
}

struct DarlingProcCacheEntry {
    captured_at: Instant,
    snapshots: Vec<DarlingProcSnapshot>,
}

static DARLING_PROC_CACHE: OnceLock<Mutex<Option<DarlingProcCacheEntry>>> = OnceLock::new();

fn darling_proc_cache() -> &'static Mutex<Option<DarlingProcCacheEntry>> {
    DARLING_PROC_CACHE.get_or_init(|| Mutex::new(None))
}

/// Invalidate the shared `/proc` `darlingserver` memory snapshot (called after `stop`/`force_stop`).
pub(crate) fn invalidate_darlingserver_mem_cache() {
    if let Ok(mut guard) = darling_proc_cache().lock() {
        *guard = None;
    }
}

fn cmdline_arg0_is_darlingserver(cmdline_bytes: &[u8]) -> bool {
    let Some(arg0_bytes) = cmdline_bytes.split(|&b| b == 0).find(|s| !s.is_empty()) else {
        return false;
    };
    let arg0 = String::from_utf8_lossy(arg0_bytes);
    Path::new(arg0.as_ref())
        .file_name()
        .and_then(|n| n.to_str())
        == Some("darlingserver")
}

fn cmdline_matches_darlingserver(cmdline_bytes: &[u8], device_name: &str) -> bool {
    let dev = device_name.trim();
    if dev.is_empty() || cmdline_bytes.is_empty() {
        return false;
    }
    let mut args = cmdline_bytes
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s));

    let Some(arg0) = args.next() else {
        return false;
    };
    let is_darlingserver = Path::new(arg0.as_ref())
        .file_name()
        .and_then(|n| n.to_str())
        == Some("darlingserver");
    if !is_darlingserver {
        return false;
    }

    let prefix_name = format!("a64prefix-{dev}");
    let prefix_segment = format!("/{prefix_name}/");
    let prefix_suffix = format!("/{prefix_name}");
    let dev_segment = format!("/{dev}/");
    let dev_suffix = format!("/{dev}");

    args.any(|arg| {
        let trimmed = arg.trim_end_matches('/');
        trimmed == prefix_name
            || trimmed.ends_with(&prefix_suffix)
            || trimmed.contains(&prefix_segment)
            || trimmed.ends_with(&dev_suffix)
            || trimmed.contains(&dev_segment)
    })
}

fn scan_darlingserver_procs_in(proc_root: &Path) -> Vec<DarlingProcSnapshot> {
    let Ok(entries) = std::fs::read_dir(proc_root) else {
        return Vec::new();
    };
    let mut snapshots = Vec::new();
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(pid_str) = fname.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        let proc_dir = entry.path();
        // Fast pre-filter via `/proc/<pid>/comm` (13B "darlingserver" <= Linux 15B TASK_COMM_LEN-1):
        // reading `comm` avoids acquiring remote `mm_struct` locks / user-page walks (`cmdline`)
        // across 1,000+ unrelated host PIDs.
        let Ok(comm) = std::fs::read_to_string(proc_dir.join("comm")) else {
            continue;
        };
        if comm.trim_end() != "darlingserver" {
            continue;
        }
        let Ok(cmdline) = std::fs::read(proc_dir.join("cmdline")) else {
            continue;
        };
        if !cmdline_arg0_is_darlingserver(&cmdline) {
            continue;
        }
        let Ok(smaps) = std::fs::read_to_string(proc_dir.join("smaps_rollup")) else {
            continue;
        };
        if let Some(mem_mb) = parse_smaps_rollup_total_mem_mb(&smaps) {
            snapshots.push(DarlingProcSnapshot {
                pid,
                cmdline,
                mem_mb,
            });
        }
    }
    snapshots
}

fn select_darlingserver_mem_mb(
    snapshots: &[DarlingProcSnapshot],
    device_name: &str,
) -> Option<(u32, u64)> {
    let mut best: Option<(u32, u64)> = None;
    for snap in snapshots {
        if cmdline_matches_darlingserver(&snap.cmdline, device_name)
            && best.is_none_or(|(_, prev_mb)| snap.mem_mb > prev_mb)
        {
            best = Some((snap.pid, snap.mem_mb));
        }
    }
    best
}

/// Inspect Linux `/proc` for a running `darlingserver` matching `device_name`
/// (`a64prefix-<device_name>` or `/<device_name>`), returning `(pid, total_mem_mb)`
/// where `total_mem_mb = (Pss + SwapPss) / 1024` from `/proc/<pid>/smaps_rollup`.
///
/// Uses `/proc/<pid>/comm` pre-filtering and a 3s process-wide coalesced snapshot cache
/// so multi-device `health_check` waves scan `/proc` once instead of once per device.
pub fn inspect_darlingserver_mem_mb(device_name: &str) -> Option<(u32, u64)> {
    if device_name.trim().is_empty() {
        return None;
    }
    let mut guard = darling_proc_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let need_refresh = match guard.as_ref() {
        Some(entry) => entry.captured_at.elapsed() >= DARLING_PROC_SNAPSHOT_TTL,
        None => true,
    };
    if need_refresh {
        let snapshots = scan_darlingserver_procs_in(Path::new("/proc"));
        *guard = Some(DarlingProcCacheEntry {
            captured_at: Instant::now(),
            snapshots,
        });
    }
    guard
        .as_ref()
        .and_then(|entry| select_darlingserver_mem_mb(&entry.snapshots, device_name))
}

/// Summary of symlink-safe stale `x86sim-{jetsam,suspended}` PID mark pruning.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JetsamMarkPruneReport {
    pub scanned_files: usize,
    pub pruned_files: usize,
    pub skipped_symlinks: usize,
    pub skipped_live_pids: usize,
    pub reclaimed_bytes: u64,
}

fn is_safe_phone_segment(phone: &str) -> bool {
    !phone.is_empty()
        && !phone.contains('/')
        && !phone.contains('\\')
        && !phone.contains("..")
        && !phone.contains('\0')
        && phone != "."
}

pub(crate) fn resolve_x86sim_scratch_dir() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("X86SIM_SCRATCH")
        && !explicit.trim().is_empty()
    {
        return Some(PathBuf::from(explicit));
    }
    default_x86sim_scratch_dir()
}

/// Format an advisory warning when Linux `fs.inotify.max_user_instances` is too low for
/// high-density multi-device `x86sim` pools (~52-70 instances per device).
pub fn format_inotify_instance_warning(max_instances: u64) -> Option<String> {
    if max_instances < 4096 {
        Some(format!(
            "WARN: fs.inotify.max_user_instances={max_instances} (< 4096; multi-sim waves hit EMFILE around ~17-20 devices; raise via `sudo sysctl -w fs.inotify.max_user_instances=8192`)"
        ))
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn read_linux_inotify_max_user_instances() -> Option<u64> {
    std::fs::read_to_string("/proc/sys/fs/inotify/max_user_instances")
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
}

/// Read-only count of numeric mark files under `<scratch>/a64prefix-<phone>/private/var/run/x86sim-{jetsam,suspended}`.
pub fn count_jetsam_mark_files(phone: &str, scratch_dir: &Path) -> usize {
    if !is_safe_phone_segment(phone) {
        return 0;
    }
    let prefix_dir = scratch_dir.join(format!("a64prefix-{phone}"));
    let run_base = prefix_dir.join("private").join("var").join("run");
    for ancestor in [
        prefix_dir.as_path(),
        &prefix_dir.join("private"),
        &prefix_dir.join("private").join("var"),
        run_base.as_path(),
    ] {
        let Ok(meta) = std::fs::symlink_metadata(ancestor) else {
            return 0;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return 0;
        }
    }
    let mut total = 0usize;
    for sub in ["x86sim-jetsam", "x86sim-suspended"] {
        let dir = run_base.join(sub);
        let Ok(meta) = std::fs::symlink_metadata(&dir) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                if entry
                    .file_name()
                    .to_str()
                    .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
                {
                    total += 1;
                }
            }
        }
    }
    total
}

#[derive(Debug, PartialEq, Eq)]
enum LiveGuestPidState {
    /// Confirmed no live `.init.pid` process in `proc_dir`.
    Stopped,
    /// Confirmed running simulator with non-empty live guest Darwin PID set from cgroup v2.
    Live(std::collections::HashSet<String>),
    /// Unable to confirm live guest PIDs (fail closed: do NOT delete any marks).
    Unknown,
}

fn collect_cgroup_procs_recursive(
    dir: &Path,
    depth: usize,
    out_pids: &mut Vec<String>,
) -> std::io::Result<()> {
    if depth > 16 {
        return Ok(());
    }
    let meta = std::fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "cgroup path is not a regular directory",
        ));
    }
    let procs_path = dir.join("cgroup.procs");
    let procs_meta = std::fs::symlink_metadata(&procs_path)?;
    if procs_meta.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "cgroup.procs is a symlink",
        ));
    }
    let cg_procs = std::fs::read_to_string(&procs_path)?;
    for lpid in cg_procs.split_whitespace() {
        if !lpid.is_empty() && lpid.bytes().all(|b| b.is_ascii_digit()) {
            out_pids.push(lpid.to_string());
        }
    }
    for entry in std::fs::read_dir(dir)?.flatten() {
        let child = entry.path();
        let Ok(child_meta) = std::fs::symlink_metadata(&child) else {
            continue;
        };
        if child_meta.file_type().is_symlink() || !child_meta.is_dir() {
            continue;
        }
        let _ = collect_cgroup_procs_recursive(&child, depth + 1, out_pids);
    }
    Ok(())
}

fn discover_live_guest_darwin_pids(
    prefix_dir: &Path,
    proc_dir: &Path,
    cgroup_root: &Path,
) -> LiveGuestPidState {
    let init_pid_path = prefix_dir.join(".init.pid");
    let meta = match std::fs::symlink_metadata(&init_pid_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return LiveGuestPidState::Stopped,
        Err(_) => return LiveGuestPidState::Unknown,
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return LiveGuestPidState::Unknown;
    }
    let Ok(init_pid_raw) = std::fs::read_to_string(&init_pid_path) else {
        return LiveGuestPidState::Unknown;
    };
    let init_pid = init_pid_raw.trim();
    if init_pid.is_empty() || !init_pid.bytes().all(|b| b.is_ascii_digit()) {
        return LiveGuestPidState::Unknown;
    }

    let init_proc_dir = proc_dir.join(init_pid);
    match std::fs::symlink_metadata(&init_proc_dir) {
        Ok(m) if m.is_dir() => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return LiveGuestPidState::Stopped,
        _ => return LiveGuestPidState::Unknown,
    }

    let cg_raw = match std::fs::read_to_string(init_proc_dir.join("cgroup")) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if matches!(
                std::fs::symlink_metadata(&init_proc_dir),
                Err(e2) if e2.kind() == std::io::ErrorKind::NotFound
            ) {
                return LiveGuestPidState::Stopped;
            }
            return LiveGuestPidState::Unknown;
        }
        Err(_) => return LiveGuestPidState::Unknown,
    };
    let Some(cg_rel) = cg_raw
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains(".."))
    else {
        return LiveGuestPidState::Unknown;
    };

    let cg_dir = cgroup_root.join(cg_rel.trim_start_matches('/'));
    let mut host_pids = Vec::new();
    if collect_cgroup_procs_recursive(&cg_dir, 0, &mut host_pids).is_err() {
        return LiveGuestPidState::Unknown;
    }

    let mut live = std::collections::HashSet::new();
    for lpid in host_pids {
        let Ok(status) = std::fs::read_to_string(proc_dir.join(&lpid).join("status")) else {
            continue;
        };
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("NSpid:") {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                if parts.len() >= 2
                    && let Some(&dpid) = parts.last()
                    && dpid.bytes().all(|b| b.is_ascii_digit())
                {
                    live.insert(dpid.to_string());
                }
                break;
            }
        }
    }

    if live.is_empty() {
        // `.init.pid` is alive in `/proc`, yet we enumerated 0 guest Darwin PIDs; fail closed.
        return LiveGuestPidState::Unknown;
    }
    LiveGuestPidState::Live(live)
}

#[cfg(unix)]
struct OwnedDirFd(libc::c_int);

#[cfg(unix)]
impl Drop for OwnedDirFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: `self.0` is an exclusively owned file descriptor opened by us.
            unsafe {
                libc::close(self.0);
            }
        }
    }
}

#[cfg(unix)]
fn is_symlink_at(parent_fd: libc::c_int, name: &str) -> bool {
    let Ok(c_name) = std::ffi::CString::new(name) else {
        return false;
    };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `parent_fd` is a valid open directory FD and `c_name` is NUL-terminated.
    let rc = unsafe {
        libc::fstatat(
            parent_fd,
            c_name.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    rc == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFLNK
}

#[cfg(unix)]
fn open_dir_nofollow(parent_fd: libc::c_int, name: &str) -> std::io::Result<OwnedDirFd> {
    let c_name = std::ffi::CString::new(name)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in name"))?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `c_name` is a valid NUL-terminated C string; `openat` returns `-1` on error.
    let fd = unsafe { libc::openat(parent_fd, c_name.as_ptr(), flags) };
    if fd < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(OwnedDirFd(fd))
    }
}

#[cfg(unix)]
fn open_root_dir(path: &Path) -> std::io::Result<OwnedDirFd> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path"))?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
    // SAFETY: `c_path` is a valid NUL-terminated C string.
    let fd = unsafe { libc::open(c_path.as_ptr(), flags) };
    if fd < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(OwnedDirFd(fd))
    }
}

#[cfg(unix)]
fn prune_marks_in_pinned_dir(
    sub_fd: libc::c_int,
    live_dpids: &std::collections::HashSet<String>,
    min_age: Duration,
    now_secs: i64,
    report: &mut JetsamMarkPruneReport,
) {
    // Duplicate FD so `fdopendir` + `closedir` takes ownership of the dup without closing `sub_fd`.
    // SAFETY: `sub_fd` is a valid open directory FD.
    let dup_fd = unsafe { libc::fcntl(sub_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return;
    }
    // SAFETY: `dup_fd` is a freshly duplicated directory FD owned by `fdopendir`.
    let dirp = unsafe { libc::fdopendir(dup_fd) };
    if dirp.is_null() {
        // SAFETY: `fdopendir` failed, so we still own `dup_fd`.
        unsafe {
            libc::close(dup_fd);
        }
        return;
    }

    let mut names = Vec::new();
    loop {
        // SAFETY: `dirp` is a valid `DIR*` owned exclusively by this function.
        let dent = unsafe { libc::readdir(dirp) };
        if dent.is_null() {
            break;
        }
        // SAFETY: `d_name` in `dirent` is NUL-terminated.
        let c_name = unsafe { std::ffi::CStr::from_ptr((*dent).d_name.as_ptr()) };
        let Ok(name) = c_name.to_str() else {
            continue;
        };
        if !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit()) {
            names.push(name.to_string());
        }
    }
    // SAFETY: closes `dirp` and its owned `dup_fd`.
    unsafe {
        libc::closedir(dirp);
    }

    let min_age_secs = min_age.as_secs().min(i64::MAX as u64) as i64;
    for name in names {
        report.scanned_files += 1;
        if live_dpids.contains(&name) {
            report.skipped_live_pids += 1;
            continue;
        }
        let Ok(c_name) = std::ffi::CString::new(name.as_str()) else {
            continue;
        };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `sub_fd` is pinned to the verified directory inode; `AT_SYMLINK_NOFOLLOW` prevents symlink traversal.
        let rc =
            unsafe { libc::fstatat(sub_fd, c_name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
        if rc != 0 {
            continue;
        }
        let ftype = st.st_mode & libc::S_IFMT;
        if ftype == libc::S_IFLNK {
            report.skipped_symlinks += 1;
            continue;
        }
        if ftype != libc::S_IFREG {
            continue;
        }
        if !min_age.is_zero() {
            let age_secs = now_secs.saturating_sub(st.st_mtime);
            if age_secs < min_age_secs {
                continue;
            }
        }
        // SAFETY: `unlinkat` operates relative to the pinned `sub_fd` inode, immune to parent directory symlink swaps.
        if unsafe { libc::unlinkat(sub_fd, c_name.as_ptr(), 0) } == 0 {
            report.pruned_files += 1;
            if st.st_size > 0 {
                report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(st.st_size as u64);
            }
        }
    }
}

/// Live-PID-aware, `openat`/`fstatat`/`unlinkat` TOCTOU-safe pruner for stale
/// `x86sim-{jetsam,suspended}` PID mark files.
///
/// Security invariants:
/// - Fails closed whenever live guest Darwin PIDs cannot be confirmed for a running prefix
///   (or when `require_live_pids == true` and `.init.pid` / cgroup v2 enumeration yields none).
/// - Opens every directory component under `scratch_dir` with `O_DIRECTORY | O_NOFOLLOW` and
///   unlinks via `unlinkat(sub_fd, name, 0)`, eliminating guest-side symlink swap TOCTOU races.
pub fn prune_stale_jetsam_marks_in_scratch_with_cgroup(
    phone: &str,
    scratch_dir: &Path,
    proc_dir: &Path,
    cgroup_root: &Path,
    min_age: Duration,
    require_live_pids: bool,
) -> JetsamMarkPruneReport {
    let mut report = JetsamMarkPruneReport::default();
    if !is_safe_phone_segment(phone) {
        return report;
    }

    let prefix_dir = scratch_dir.join(format!("a64prefix-{phone}"));
    let live_dpids = match discover_live_guest_darwin_pids(&prefix_dir, proc_dir, cgroup_root) {
        LiveGuestPidState::Live(set) => set,
        LiveGuestPidState::Stopped => {
            if require_live_pids {
                // Caller asserted the simulator is running/paused, yet `.init.pid` was missing/dead.
                // Fail closed rather than assuming all marks are stale.
                return report;
            }
            std::collections::HashSet::new()
        }
        LiveGuestPidState::Unknown => {
            // Fail closed: cannot prove which guest PIDs are alive.
            return report;
        }
    };

    #[cfg(unix)]
    {
        let Ok(root_fd) = open_root_dir(scratch_dir) else {
            return report;
        };
        let mut cur_fd = root_fd;
        for component in [
            format!("a64prefix-{phone}"),
            "private".into(),
            "var".into(),
            "run".into(),
        ] {
            match open_dir_nofollow(cur_fd.0, &component) {
                Ok(next) => cur_fd = next,
                Err(e) => {
                    if e.raw_os_error() == Some(libc::ELOOP) || is_symlink_at(cur_fd.0, &component)
                    {
                        report.skipped_symlinks += 1;
                    }
                    return report;
                }
            }
        }
        let now_secs = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        for sub in ["x86sim-jetsam", "x86sim-suspended"] {
            match open_dir_nofollow(cur_fd.0, sub) {
                Ok(sub_fd) => {
                    prune_marks_in_pinned_dir(
                        sub_fd.0,
                        &live_dpids,
                        min_age,
                        now_secs,
                        &mut report,
                    );
                }
                Err(e) => {
                    if e.raw_os_error() == Some(libc::ELOOP) || is_symlink_at(cur_fd.0, sub) {
                        report.skipped_symlinks += 1;
                    }
                }
            }
        }
        report
    }

    #[cfg(not(unix))]
    {
        let _ = (live_dpids, min_age);
        report
    }
}

/// Live-PID-aware, symlink-safe pruner for stale `x86sim-{jetsam,suspended}` PID mark files.
pub fn prune_stale_jetsam_marks_in_scratch(
    phone: &str,
    scratch_dir: &Path,
    proc_dir: &Path,
    min_age: Duration,
) -> JetsamMarkPruneReport {
    prune_stale_jetsam_marks_in_scratch_with_cgroup(
        phone,
        scratch_dir,
        proc_dir,
        Path::new("/sys/fs/cgroup"),
        min_age,
        false,
    )
}

/// Prune stale dead-PID `x86sim-{jetsam,suspended}` marks for `phone` in the default scratch directory,
/// optionally requiring live cgroup v2 PID confirmation (`require_live_pids = true` for running/paused sims).
pub fn prune_stale_jetsam_marks_for_state(
    phone: &str,
    min_age: Duration,
    require_live_pids: bool,
) -> JetsamMarkPruneReport {
    let Some(scratch) = resolve_x86sim_scratch_dir() else {
        return JetsamMarkPruneReport::default();
    };
    prune_stale_jetsam_marks_in_scratch_with_cgroup(
        phone,
        &scratch,
        Path::new("/proc"),
        Path::new("/sys/fs/cgroup"),
        min_age,
        require_live_pids,
    )
}

/// Prune stale dead-PID `x86sim-{jetsam,suspended}` marks for `phone` in the default scratch directory.
pub fn prune_stale_jetsam_marks(phone: &str, min_age: Duration) -> JetsamMarkPruneReport {
    prune_stale_jetsam_marks_for_state(phone, min_age, false)
}

/// Compute Linux process uptime in seconds from `/proc/<pid>/stat` + `/proc/uptime`,
/// falling back to `/proc/<pid>` mtime vs current wall clock.
pub(crate) fn process_uptime_secs(pid: u32) -> Option<u64> {
    if pid == 0 {
        return None;
    }
    let stat_path = format!("/proc/{pid}/stat");
    if let (Ok(stat), Ok(up_raw)) = (
        std::fs::read_to_string(&stat_path),
        std::fs::read_to_string("/proc/uptime"),
    ) && let Some(sys_up) = up_raw
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<f64>().ok())
    {
        // SAFETY: `sysconf(_SC_CLK_TCK)` is thread-safe and has no preconditions.
        let tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        let clk_tck = if tck > 0 { tck as f64 } else { 100.0 };
        if let Some(secs) = parse_proc_stat_uptime(&stat, sys_up, clk_tck) {
            return Some(secs);
        }
    }

    let proc_dir = format!("/proc/{pid}");
    let meta = std::fs::metadata(proc_dir).ok()?;
    let modified = meta.modified().ok()?;
    SystemTime::now()
        .duration_since(modified)
        .ok()
        .map(|d| d.as_secs())
}

/// Parse `/proc/<pid>/stat` field 22 (`starttime`) into process uptime in seconds.
pub fn parse_proc_stat_uptime(
    stat_content: &str,
    system_uptime_secs: f64,
    clk_tck: f64,
) -> Option<u64> {
    if clk_tck <= 0.0 {
        return None;
    }
    let rparen = stat_content.rfind(')')?;
    let after = stat_content.get(rparen + 1..)?;
    // Field 3 (state) is index 0 after ')'; field 22 (starttime) is index 19.
    let starttime_ticks: u64 = after.split_whitespace().nth(19)?.parse().ok()?;
    let start_secs = starttime_ticks as f64 / clk_tck;
    let uptime = (system_uptime_secs - start_secs).max(0.0);
    Some(uptime.floor() as u64)
}

/// Inspect `/run/user/<uid>/x86sim*/mtlvk*.state` (and `$XDG_RUNTIME_DIR`) when present.
pub(crate) fn inspect_mtlvk_state_files() -> Vec<String> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    // SAFETY: `geteuid` has no preconditions.
    let uid = unsafe { libc::geteuid() };
    dirs.push(PathBuf::from(format!("/run/user/{uid}")));
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR")
        && !xdg.trim().is_empty()
    {
        let p = PathBuf::from(xdg.trim());
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    }

    let mut out = Vec::new();
    for base in dirs {
        let Ok(entries) = std::fs::read_dir(&base) else {
            continue;
        };
        for entry in entries.flatten() {
            let dir_name = entry.file_name();
            let dir_str = dir_name.to_string_lossy();
            if !dir_str.starts_with("x86sim") || !entry.path().is_dir() {
                continue;
            }
            let Ok(sub_entries) = std::fs::read_dir(entry.path()) else {
                continue;
            };
            for sub in sub_entries.flatten() {
                let fname = sub.file_name();
                let fstr = fname.to_string_lossy();
                if fstr.starts_with("mtlvk")
                    && fstr.ends_with(".state")
                    && let Ok(content) = std::fs::read_to_string(sub.path())
                    && let Some(summary) = parse_mtlvk_state_content(&content)
                {
                    out.push(format!("mtlvk_state[{dir_str}/{fstr}]={summary}"));
                }
            }
        }
    }
    out
}

/// Parse `mtlvk*.state` (JSON or key=value lines) extracting `udmabuf` and `mirrored` counters.
pub fn parse_mtlvk_state_content(content: &str) -> Option<String> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        let mut parts = Vec::new();
        if let Some(u) = v.get("udmabuf") {
            parts.push(format!("udmabuf={u}"));
        }
        if let Some(m) = v.get("mirrored") {
            parts.push(format!("mirrored={m}"));
        }
        if !parts.is_empty() {
            return Some(parts.join(", "));
        }
    }

    let mut parts = Vec::new();
    for token in trimmed.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
        let t = token.trim();
        if t.is_empty() {
            continue;
        }
        if let Some((k, v)) = t.split_once('=').or_else(|| t.split_once(':')) {
            let kl = k.trim().to_ascii_lowercase();
            if kl.contains("udmabuf") || kl.contains("mirrored") {
                parts.push(format!("{}={}", k.trim(), v.trim().trim_matches('"')));
            }
        }
    }

    if parts.is_empty() {
        None
    } else {
        Some(parts.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_stat_uptime_and_mtlvk_state() {
        // Field 2 has spaces and parentheses; field 22 (index 19 after ')') = 10000 ticks (=100s)
        let stat =
            "12345 (x86sim (a64)) S 1 12345 12345 0 -1 4194304 10 0 0 0 5 2 0 0 20 0 4 0 10000 0 0";
        let up = parse_proc_stat_uptime(stat, 85_000.0, 100.0).unwrap();
        assert_eq!(up, 84_900);

        assert_eq!(
            parse_mtlvk_state_content(r#"{"udmabuf":true,"mirrored":0}"#).as_deref(),
            Some("udmabuf=true, mirrored=0")
        );
        assert_eq!(
            parse_mtlvk_state_content("udmabuf=1 mirrored=0\n").as_deref(),
            Some("udmabuf=1, mirrored=0")
        );
    }

    #[cfg(unix)]
    fn make_executable_file(path: &Path) {
        use std::os::unix::fs::PermissionsExt;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, "#!/bin/sh\nexit 0\n").unwrap();
        let mut perms = std::fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(path, perms).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn resolve_raw_launcher_matches_appimage_version_and_highest_semver() {
        let root = std::env::temp_dir().join(format!(
            "iosmux-x86sim-launcher-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let data_home = root.join("share");
        let opt_dir = root.join("opt");
        let bin_dir = root.join("bin");
        std::fs::create_dir_all(&opt_dir).unwrap();
        std::fs::create_dir_all(&bin_dir).unwrap();

        let launcher_0_2 = data_home.join("x86sim/app/0.2.0/tools/launcher/target/release/x86sim");
        let launcher_0_12 =
            data_home.join("x86sim/app/0.12.9/tools/launcher/target/release/x86sim");
        let launcher_0_18_rc =
            data_home.join("x86sim/app/0.18.0-rc1/tools/launcher/target/release/x86sim");
        let launcher_0_18 =
            data_home.join("x86sim/app/0.18.0/tools/launcher/target/release/x86sim");
        let launcher_0_19_nonexec =
            data_home.join("x86sim/app/0.19.0/tools/launcher/target/release/x86sim");

        make_executable_file(&launcher_0_2);
        make_executable_file(&launcher_0_12);
        make_executable_file(&launcher_0_18_rc);
        make_executable_file(&launcher_0_18);
        // Non-executable 0.19.0 must be skipped.
        std::fs::create_dir_all(launcher_0_19_nonexec.parent().unwrap()).unwrap();
        std::fs::write(&launcher_0_19_nonexec, "not executable").unwrap();

        // Symlink `~/.local/bin/x86sim -> .../x86sim-0.12.9-x86_64.AppImage` matches exact version 0.12.9.
        let appimage_0_12 = opt_dir.join("x86sim-0.12.9-x86_64.AppImage");
        make_executable_file(&appimage_0_12);
        let symlink_0_12 = bin_dir.join("x86sim");
        std::os::unix::fs::symlink(&appimage_0_12, &symlink_0_12).unwrap();

        let resolved_exact = resolve_raw_launcher_from_paths(&symlink_0_12, &data_home)
            .expect("AppImage symlink should resolve to matching raw launcher");
        assert_eq!(resolved_exact, launcher_0_12);

        // Bare `"x86sim"` selects highest executable semver (0.18.0 > 0.18.0-rc1 > 0.12.9 > 0.2.0),
        // skipping non-executable 0.19.0.
        let resolved_bare = resolve_raw_launcher_from_paths(Path::new("x86sim"), &data_home)
            .expect("bare x86sim should resolve to highest executable raw launcher");
        assert_eq!(resolved_bare, launcher_0_18);

        // AppImage with unversioned filename falls back to highest executable version.
        let unversioned_appimage = opt_dir.join("x86sim-latest.appimage");
        make_executable_file(&unversioned_appimage);
        let resolved_fallback_ver =
            resolve_raw_launcher_from_paths(&unversioned_appimage, &data_home)
                .expect("unversioned AppImage should pick highest executable version");
        assert_eq!(resolved_fallback_ver, launcher_0_18);

        // Verify raw_launcher_context + format_binary_detail labeling.
        let ctx = raw_launcher_context(&resolved_bare).expect("context should parse");
        assert_eq!(ctx.x86sim_root, data_home.join("x86sim"));
        assert_eq!(ctx.app_bin_dir, data_home.join("x86sim/app/0.18.0/bin"));
        assert!(format_binary_detail(&resolved_bare.to_string_lossy()).ends_with("(raw-launcher)"));
        assert!(format_binary_detail(&symlink_0_12.to_string_lossy()).ends_with("(AppImage)"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn resolve_raw_launcher_preserves_custom_scripts_and_handles_missing_launcher() {
        let root = std::env::temp_dir().join(format!(
            "iosmux-x86sim-launcher-custom-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let data_home = root.join("share");
        let mock_script = root.join("custom/mock-x86sim.sh");
        let custom_x86sim = root.join("custom/x86sim");
        let launcher_0_18 =
            data_home.join("x86sim/app/0.18.0/tools/launcher/target/release/x86sim");

        make_executable_file(&mock_script);
        make_executable_file(&custom_x86sim);
        make_executable_file(&launcher_0_18);

        // Explicit non-AppImage custom paths and mock scripts MUST NEVER be overridden.
        assert_eq!(
            resolve_raw_launcher_from_paths(&mock_script, &data_home),
            None
        );
        assert_eq!(
            resolve_raw_launcher_from_paths(&custom_x86sim, &data_home),
            None
        );
        assert_eq!(
            resolve_preferred_x86sim_binary(Some(&mock_script.to_string_lossy())),
            mock_script.to_string_lossy()
        );
        assert_eq!(
            resolve_preferred_x86sim_binary(Some(&custom_x86sim.to_string_lossy())),
            custom_x86sim.to_string_lossy()
        );
        assert_eq!(resolve_preferred_x86sim_binary(Some("/bin/sh")), "/bin/sh");

        // Missing raw launcher falls back cleanly to None (preserving AppImage path).
        let empty_data_home = root.join("empty-share");
        let appimage = root.join("x86sim-0.18.0-x86_64.AppImage");
        make_executable_file(&appimage);
        assert_eq!(
            resolve_raw_launcher_from_paths(&appimage, &empty_data_home),
            None
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn parses_smaps_rollup_total_mem_mb_and_matches_darlingserver_cmdline() {
        let bloated = "\
5d4a0b4d0000-7ffe33e17000 ---p 00000000 00:00 0                          [rollup]
Rss:               13448 kB
Pss:                4581 kB
Pss_Dirty:          3932 kB
Pss_Anon:           3920 kB
Swap:             556652 kB
SwapPss:          556120 kB
Locked:                0 kB
";
        assert_eq!(parse_smaps_rollup_total_mem_mb(bloated), Some(547));

        let fresh = "\
Rss:               12000 kB
Pss:                9011 kB
Swap:                  0 kB
SwapPss:               0 kB
";
        assert_eq!(parse_smaps_rollup_total_mem_mb(fresh), Some(8));

        // Pss without SwapPss still computes cleanly.
        assert_eq!(parse_smaps_rollup_total_mem_mb("Pss: 20480 kB\n"), Some(20));
        // Empty or unrelated content returns None.
        assert_eq!(parse_smaps_rollup_total_mem_mb(""), None);
        assert_eq!(
            parse_smaps_rollup_total_mem_mb("Rss: 10000 kB\nSwap: 20000 kB\n"),
            None
        );

        // Cmdline matching checks argv[0] basename == darlingserver and exact device path segment.
        let cmd_match = [
            "darlingserver",
            "/home/runner/.cache/x86sim/a64prefix-sim-main",
            "0",
            "0",
            "4",
            "0",
            "",
        ]
        .join("\0");
        assert!(cmdline_matches_darlingserver(
            cmd_match.as_bytes(),
            "sim-main"
        ));
        assert!(!cmdline_matches_darlingserver(
            cmd_match.as_bytes(),
            "bench"
        ));
        assert!(!cmdline_matches_darlingserver(
            cmd_match.as_bytes(),
            "watch"
        ));

        let cmd_slash = [
            "/opt/darling/libexec/darlingserver",
            "/var/lib/x86sim/sim-main",
            "0",
            "",
        ]
        .join("\0");
        assert!(cmdline_matches_darlingserver(
            cmd_slash.as_bytes(),
            "sim-main"
        ));

        let cmd_shell_wrapper =
            b"bash\0-c\0darlingserver /home/runner/.cache/x86sim/a64prefix-sim-main\0";
        assert!(!cmdline_matches_darlingserver(
            cmd_shell_wrapper,
            "sim-main"
        ));
    }

    #[test]
    fn scan_darlingserver_procs_prefilters_comm_and_selects_multiple_devices_in_one_pass() {
        let root = std::env::temp_dir().join(format!(
            "iosmux-x86sim-darling-proc-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);

        // Unrelated PID: non-darlingserver `comm` must be skipped without needing cmdline/smaps.
        let pid_other = root.join("1001");
        std::fs::create_dir_all(&pid_other).unwrap();
        std::fs::write(pid_other.join("comm"), "rustc\n").unwrap();

        // Matching darlingserver for sim-main (smaller memory) and another higher-mem PID.
        let pid_main_small = root.join("2001");
        std::fs::create_dir_all(&pid_main_small).unwrap();
        std::fs::write(pid_main_small.join("comm"), "darlingserver\n").unwrap();
        std::fs::write(
            pid_main_small.join("cmdline"),
            b"darlingserver\0/tmp/x86sim/a64prefix-sim-main\x000\0",
        )
        .unwrap();
        std::fs::write(
            pid_main_small.join("smaps_rollup"),
            "Pss: 10240 kB\nSwapPss: 0 kB\n",
        )
        .unwrap();

        let pid_main_big = root.join("2002");
        std::fs::create_dir_all(&pid_main_big).unwrap();
        std::fs::write(pid_main_big.join("comm"), "darlingserver\n").unwrap();
        std::fs::write(
            pid_main_big.join("cmdline"),
            b"/opt/darling/darlingserver\0/tmp/x86sim/a64prefix-sim-main\0",
        )
        .unwrap();
        std::fs::write(
            pid_main_big.join("smaps_rollup"),
            "Pss: 40960 kB\nSwapPss: 10240 kB\n",
        )
        .unwrap();

        // Matching darlingserver for watch device.
        let pid_watch = root.join("3001");
        std::fs::create_dir_all(&pid_watch).unwrap();
        std::fs::write(pid_watch.join("comm"), "darlingserver\n").unwrap();
        std::fs::write(
            pid_watch.join("cmdline"),
            b"darlingserver\0/tmp/x86sim/a64prefix-watch\0",
        )
        .unwrap();
        std::fs::write(
            pid_watch.join("smaps_rollup"),
            "Pss: 25600 kB\nSwapPss: 0 kB\n",
        )
        .unwrap();

        let snaps = scan_darlingserver_procs_in(&root);
        assert_eq!(snaps.len(), 3);
        assert_eq!(
            select_darlingserver_mem_mb(&snaps, "sim-main"),
            Some((2002, 50))
        );
        assert_eq!(
            select_darlingserver_mem_mb(&snaps, "watch"),
            Some((3001, 25))
        );
        assert_eq!(select_darlingserver_mem_mb(&snaps, "vision"), None);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn prune_stale_jetsam_marks_unlinks_dead_files_and_skips_symlinks_and_traversal() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!(
            "iosmux-x86sim-jetsam-prune-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let mark_dir = root
            .join("a64prefix-testphone")
            .join("private")
            .join("var")
            .join("run")
            .join("x86sim-jetsam");
        let empty_proc = root.join("empty-proc");
        let victim = root.join("victim-do-not-delete.txt");
        std::fs::create_dir_all(&mark_dir).unwrap();
        std::fs::create_dir_all(&empty_proc).unwrap();
        std::fs::write(&victim, "keep-me").unwrap();

        let dead_mark = mark_dir.join("1001");
        let non_numeric = mark_dir.join("notes.txt");
        let symlink_mark = mark_dir.join("2002");
        std::fs::write(&dead_mark, "0 0 0 0\n").unwrap();
        std::fs::write(&non_numeric, "ignore").unwrap();
        symlink(&victim, &symlink_mark).unwrap();

        assert_eq!(count_jetsam_mark_files("testphone", &root), 2);

        // Fresh file MUST NOT be pruned when min_age = 120s.
        let r_fresh = prune_stale_jetsam_marks_in_scratch(
            "testphone",
            &root,
            &empty_proc,
            Duration::from_secs(120),
        );
        assert_eq!(r_fresh.pruned_files, 0);
        assert_eq!(r_fresh.skipped_symlinks, 1);
        assert!(dead_mark.exists());

        // With min_age = 0 (stopped/rotated), dead numeric mark is pruned, symlink & non-numeric kept!
        let r_zero =
            prune_stale_jetsam_marks_in_scratch("testphone", &root, &empty_proc, Duration::ZERO);
        assert_eq!(r_zero.pruned_files, 1);
        assert_eq!(r_zero.skipped_symlinks, 1);
        assert!(!dead_mark.exists());
        assert!(non_numeric.exists());
        assert!(symlink_mark.symlink_metadata().is_ok());
        assert!(victim.exists());

        // Path traversal phone name MUST be rejected cleanly.
        let r_bad =
            prune_stale_jetsam_marks_in_scratch("../escape", &root, &empty_proc, Duration::ZERO);
        assert_eq!(r_bad.pruned_files, 0);

        // Fail closed when `require_live_pids = true` and `.init.pid` is absent (H5).
        let mark_live_req = mark_dir.join("3003");
        std::fs::write(&mark_live_req, "0 0 0 0\n").unwrap();
        let r_req = prune_stale_jetsam_marks_in_scratch_with_cgroup(
            "testphone",
            &root,
            &empty_proc,
            &root.join("cg"),
            Duration::ZERO,
            true,
        );
        assert_eq!(r_req.pruned_files, 0);
        assert!(mark_live_req.exists());

        // Fail closed when `.init.pid` is alive in proc_dir but cgroup v2 is missing/unreadable (H5).
        let prefix_dir = root.join("a64prefix-testphone");
        std::fs::write(prefix_dir.join(".init.pid"), "5555\n").unwrap();
        std::fs::create_dir_all(empty_proc.join("5555")).unwrap();
        std::fs::write(
            empty_proc.join("5555").join("cgroup"),
            "1:name=systemd:/foo\n",
        )
        .unwrap();
        let r_cg_miss = prune_stale_jetsam_marks_in_scratch_with_cgroup(
            "testphone",
            &root,
            &empty_proc,
            &root.join("cg"),
            Duration::ZERO,
            false,
        );
        assert_eq!(r_cg_miss.pruned_files, 0);
        assert!(mark_live_req.exists());

        // Live guest PIDs discovered recursively in nested child cgroup MUST be protected, while dead PIDs are pruned (H5).
        let cg_root = root.join("cg");
        let cg_leaf = cg_root.join("sim.slice").join("child.scope");
        std::fs::create_dir_all(&cg_leaf).unwrap();
        std::fs::write(empty_proc.join("5555").join("cgroup"), "0::/sim.slice\n").unwrap();
        std::fs::write(cg_root.join("sim.slice").join("cgroup.procs"), "5555\n").unwrap();
        std::fs::write(cg_leaf.join("cgroup.procs"), "5556\n").unwrap();
        std::fs::write(
            empty_proc.join("5555").join("status"),
            "Name:\tlaunchd\nNSpid:\t5555\t1\n",
        )
        .unwrap();
        std::fs::create_dir_all(empty_proc.join("5556")).unwrap();
        std::fs::write(
            empty_proc.join("5556").join("status"),
            "Name:\tSpringBoard\nNSpid:\t5556\t42\n",
        )
        .unwrap();
        let live_mark = mark_dir.join("42");
        std::fs::write(&live_mark, "0 0 0 0\n").unwrap();
        let r_live = prune_stale_jetsam_marks_in_scratch_with_cgroup(
            "testphone",
            &root,
            &empty_proc,
            &cg_root,
            Duration::ZERO,
            true,
        );
        assert_eq!(r_live.pruned_files, 1); // 3003 pruned
        assert_eq!(r_live.skipped_live_pids, 1); // 42 protected from nested child cgroup!
        assert!(live_mark.exists());
        assert!(!mark_live_req.exists());

        // Symlinked `x86sim-suspended` directory MUST be rejected via O_NOFOLLOW (H6).
        let victim_dir = root.join("victim-dir");
        std::fs::create_dir_all(&victim_dir).unwrap();
        let victim_num = victim_dir.join("9999");
        std::fs::write(&victim_num, "do-not-delete").unwrap();
        let susp_link = prefix_dir
            .join("private")
            .join("var")
            .join("run")
            .join("x86sim-suspended");
        symlink(&victim_dir, &susp_link).unwrap();
        let r_link_dir = prune_stale_jetsam_marks_in_scratch_with_cgroup(
            "testphone",
            &root,
            &empty_proc,
            &cg_root,
            Duration::ZERO,
            true,
        );
        assert!(r_link_dir.skipped_symlinks >= 2);
        assert!(victim_num.exists());

        let _ = std::fs::remove_dir_all(&root);
    }
}
