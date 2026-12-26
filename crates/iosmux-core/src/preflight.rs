//! Fast, zero-network local host, kernel, runtime-drift, and toolchain preflight checks
//! surfaced by `iosmux doctor` (CLI + MCP).
//!
//! All evaluation logic operates on a pure [`HostPreflightProbe`] snapshot so every threshold,
//! OS branch, and remediation hint is deterministically unit-testable without mutating host state.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::{HostProviderKind, HostTransport, IosmuxConfig};
use crate::ecosystem::{
    MIN_SAFE_MITMPROXY_VERSION, find_binary_in_path, mitmproxy_version_warning,
    parse_mitmproxy_version,
};
use crate::sim_guard::{DEFAULT_MIN_FREE_RAM_PCT, HostMemorySnapshot, read_local_linux_memory};
use crate::x86sim_version::{X86SimVersion, detect_x86sim_version_with_env, parse_x86sim_version};

/// Recommended minimum Linux `fs.inotify.max_user_instances` for concurrent `x86sim` pools
/// (each booted simulator uses ~52-70 instances; default 1024 hits `EMFILE` around 17-20 devices).
pub const MIN_RECOMMENDED_INOTIFY_INSTANCES: u64 = 4096;

/// Recommended target value suggested in remediation commands for `fs.inotify.max_user_instances`.
pub const TARGET_INOTIFY_INSTANCES: u64 = 8192;

/// Recommended minimum Linux `fs.inotify.max_user_watches` for concurrent simulators & build watchers.
pub const MIN_RECOMMENDED_INOTIFY_WATCHES: u64 = 65_536;

/// Minimum elapsed age (seconds) before an `x86sim-<pid>.scope` with no guest boot process
/// (`launchd_sim` / `SpringBoard` / `Carousel` / `PineBoard`) is classified as stuck starting.
pub const STUCK_X86SIM_BOOT_SECS: u64 = 600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreflightCategory {
    HostKernel,
    Runtime,
    Toolchain,
}

/// Criticality of a preflight requirement for the active configuration and local OS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreflightSeverity {
    /// Required by active configured drivers or host transport (failure breaks configured lanes).
    Required,
    /// Recommended for full local capability, scale, or performance.
    Recommended,
    /// Optional companion CLI (missing degrades only optional subcommands).
    Optional,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreflightStatus {
    Ok,
    Warn,
    Missing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightCheck {
    pub id: String,
    pub category: PreflightCategory,
    pub severity: PreflightSeverity,
    pub status: PreflightStatus,
    pub current: String,
    pub requirement: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub impact: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    /// Optional ecosystem tool ID suitable for `iosmux doctor --fix --tools <id> --apply`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix_tool_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunningX86SimProcess {
    pub pid: u32,
    /// `"serve"` or `"sim"`
    pub role: String,
    pub version: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxSwapSummary {
    pub total_kb: u64,
    pub zram_kb: u64,
    pub zram_devices: usize,
}

/// Snapshot of a Linux systemd user `x86sim-<pid>.scope` inside `x86sim.slice`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct X86SimScopeInspection {
    /// systemd scope unit name (e.g. `"x86sim-1247729.scope"`).
    pub scope_name: String,
    /// Numeric launcher PID encoded in the scope unit name.
    pub scope_pid: u32,
    /// Live process count reported in `cgroup.procs`.
    pub proc_count: usize,
    /// True if any process inside the scope is an `x86sim` launcher or `darling` host runtime.
    pub has_runtime_proc: bool,
    /// True if guest boot progressed to `launchd_sim` or the OS shell (`SpringBoard`/`Carousel`/`PineBoard`).
    pub has_guest_boot_proc: bool,
    /// Wall-clock age in seconds of the launcher process (populated when checking stuck-starting scopes).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub launcher_age_secs: Option<u64>,
    /// Up to 4 distinct process `comm` names sampled from the scope for concise diagnostics.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sample_comms: Vec<String>,
}

impl X86SimScopeInspection {
    /// True when the scope still holds live stray process(es) (e.g. `sleep`) but no `x86sim`/`darling` runtime.
    pub fn is_orphan(&self) -> bool {
        self.proc_count > 0 && !self.has_runtime_proc
    }

    /// True when `x86sim`/`darling` runtime is alive for >= [`STUCK_X86SIM_BOOT_SECS`] without guest `launchd_sim`.
    pub fn is_stuck_starting(&self) -> bool {
        self.has_runtime_proc
            && !self.has_guest_boot_proc
            && self
                .launcher_age_secs
                .is_some_and(|age| age >= STUCK_X86SIM_BOOT_SECS)
    }
}

/// Non-auto host/kernel/runtime remediation step surfaced alongside `iosmux doctor --fix`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostRemediationAction {
    pub check_id: String,
    pub category: PreflightCategory,
    pub severity: PreflightSeverity,
    pub status: PreflightStatus,
    pub summary: String,
    pub remediation: String,
}

/// Local readiness snapshot for the `paron` Linux-native `.xcodeproj`/`.xcworkspace` builder.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParonReadiness {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    pub has_swift_build: bool,
    pub has_iphone_simulator_sdk: bool,
    pub has_iphoneos_sdk: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_dir: Option<String>,
    /// True when the local `paron` cache directory exists and contains populated entries
    /// (distinguishing warm ~8s incremental builds from cold ~3-5m first-run macro/PCM builds).
    #[serde(default)]
    pub cache_warm: bool,
}

impl ParonReadiness {
    /// True if `paron`, its bundled `swbuild` (`swift-build`), and the SDK required for `sdk` exist.
    pub fn ready_for_sdk(&self, sdk: &str) -> bool {
        if self.binary_path.is_none() || !self.has_swift_build {
            return false;
        }
        match sdk.trim().to_ascii_lowercase().as_str() {
            "iphonesimulator" => self.has_iphone_simulator_sdk,
            "iphoneos" => self.has_iphoneos_sdk,
            _ => false,
        }
    }

    /// True if `paron` + `swift-build` + at least one prepared iOS SDK are available.
    pub fn is_ready(&self) -> bool {
        self.binary_path.is_some()
            && self.has_swift_build
            && (self.has_iphone_simulator_sdk || self.has_iphoneos_sdk)
    }

    /// Human-readable summary of available prepared SDK names.
    pub fn available_sdk_labels(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.has_iphone_simulator_sdk {
            out.push("iPhoneSimulator");
        }
        if self.has_iphoneos_sdk {
            out.push("iPhoneOS");
        }
        out
    }
}

/// Pure, testable detector for `paron` readiness (`binary`, `swift-build/swbuild`, and prepared SDKs).
pub fn detect_paron_readiness_with(
    binary_path: Option<&str>,
    env_swift_build: Option<&Path>,
    env_sim_sdk: Option<&Path>,
    env_os_sdk: Option<&Path>,
    xdg_data_home: Option<&Path>,
    home_dir: Option<&Path>,
) -> ParonReadiness {
    let default_cache = home_dir.map(|h| h.join(".cache"));
    detect_paron_readiness_with_cache(
        binary_path,
        env_swift_build,
        env_sim_sdk,
        env_os_sdk,
        xdg_data_home,
        default_cache.as_deref(),
        home_dir,
    )
}

/// Pure, testable detector for `paron` readiness including explicit `$XDG_CACHE_HOME` cold/warm cache probing.
pub fn detect_paron_readiness_with_cache(
    binary_path: Option<&str>,
    env_swift_build: Option<&Path>,
    env_sim_sdk: Option<&Path>,
    env_os_sdk: Option<&Path>,
    xdg_data_home: Option<&Path>,
    xdg_cache_home: Option<&Path>,
    home_dir: Option<&Path>,
) -> ParonReadiness {
    let resolved_bin = binary_path
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let has_swift_build = env_swift_build.is_some_and(|dir| dir.join("swbuild").is_file())
        || resolved_bin.as_deref().is_some_and(|bin_str| {
            let p = Path::new(bin_str);
            let canonical = std::fs::canonicalize(p).ok();
            let check_candidate = |cand: &Path| {
                let Some(bin_dir) = cand.parent() else {
                    return false;
                };
                bin_dir
                    .parent()
                    .is_some_and(|prefix| prefix.join("lib/paron/swift-build/swbuild").is_file())
                    || bin_dir.join("swift-build/swbuild").is_file()
            };
            check_candidate(p) || canonical.as_deref().is_some_and(check_candidate)
        });

    let has_sdk = |env_override: Option<&Path>, sdk_dir_name: &str| -> bool {
        if let Some(p) = env_override
            && p.join("SDKSettings.json").is_file()
        {
            return true;
        }
        if let Some(xdg) = xdg_data_home
            && xdg
                .join("paron")
                .join("sdks")
                .join(sdk_dir_name)
                .join("SDKSettings.json")
                .is_file()
        {
            return true;
        }
        if let Some(home) = home_dir
            && home
                .join(".local/share/paron/sdks")
                .join(sdk_dir_name)
                .join("SDKSettings.json")
                .is_file()
        {
            return true;
        }
        false
    };

    let paron_cache_path = xdg_cache_home
        .map(|c| c.join("paron"))
        .or_else(|| home_dir.map(|h| h.join(".cache/paron")));
    let cache_warm = paron_cache_path.as_deref().is_some_and(|dir| {
        std::fs::read_dir(dir)
            .ok()
            .and_then(|mut it| it.next())
            .is_some()
    });
    let cache_dir = paron_cache_path.map(|p| p.display().to_string());

    ParonReadiness {
        binary_path: resolved_bin,
        has_swift_build,
        has_iphone_simulator_sdk: has_sdk(env_sim_sdk, "iPhoneSimulator.sdk"),
        has_iphoneos_sdk: has_sdk(env_os_sdk, "iPhoneOS.sdk"),
        cache_dir,
        cache_warm,
    }
}

/// Detect local `paron` readiness using standard environment variables and XDG/HOME paths.
pub fn detect_paron_local_readiness(explicit_bin: Option<&str>) -> ParonReadiness {
    let resolved = match explicit_bin.map(str::trim).filter(|s| !s.is_empty()) {
        Some(bin) => {
            let p = Path::new(bin);
            if p.components().count() > 1 {
                p.is_file().then(|| bin.to_string())
            } else {
                find_binary_in_path(bin)
            }
        }
        None => find_binary_in_path("paron"),
    };
    detect_paron_readiness_for_binary(resolved.as_deref())
}

fn detect_paron_readiness_for_binary(resolved_bin: Option<&str>) -> ParonReadiness {
    let env_swift_build = std::env::var_os("PARON_SWIFT_BUILD")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let env_sim_sdk = std::env::var_os("IPHONESIMULATOR_SDK")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let env_os_sdk = std::env::var_os("IPHONEOS_SDK")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let xdg_data_home = std::env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let xdg_cache_home = std::env::var_os("XDG_CACHE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let home_dir = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);

    detect_paron_readiness_with_cache(
        resolved_bin,
        env_swift_build.as_deref(),
        env_sim_sdk.as_deref(),
        env_os_sdk.as_deref(),
        xdg_data_home.as_deref(),
        xdg_cache_home.as_deref(),
        home_dir.as_deref(),
    )
}

/// Pure data snapshot collected from the local host and fed into [`evaluate_host_preflight`].
#[derive(Debug, Clone, Default)]
pub struct HostPreflightProbe {
    pub host_os: String,
    pub host_arch: String,
    pub memory: Option<HostMemorySnapshot>,
    pub inotify_max_user_instances: Option<u64>,
    pub inotify_max_user_watches: Option<u64>,
    pub udmabuf_rw: Option<bool>,
    pub kvm_rw: Option<bool>,
    pub swaps: Option<LinuxSwapSummary>,
    pub x86sim_installed_version: Option<X86SimVersion>,
    pub running_x86sim_processes: Vec<RunningX86SimProcess>,
    pub x86sim_scopes: Vec<X86SimScopeInspection>,
    /// Optional macOS `/Library/Developer/CoreSimulator` `(uid, group_name, mode)` stat snapshot.
    pub macos_coresimulator_stat: Option<(u32, String, u32)>,
    /// Optional installed `xtool --version` output string.
    pub xtool_version: Option<String>,
    /// Optional installed `mitmdump --version` output string.
    pub mitmdump_version_output: Option<String>,
    /// Optional local `paron` Linux-native `.xcodeproj` builder readiness snapshot.
    pub paron_readiness: Option<ParonReadiness>,
    pub binaries: BTreeMap<String, Option<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostPreflightReport {
    pub host_os: String,
    pub host_arch: String,
    pub ok_count: usize,
    pub warn_count: usize,
    pub missing_count: usize,
    pub required_failures: usize,
    pub recommended_issues: usize,
    pub checks: Vec<PreflightCheck>,
}

impl HostPreflightReport {
    /// True if any check reported `Warn` or `Missing`.
    pub fn has_issues(&self) -> bool {
        self.warn_count > 0 || self.missing_count > 0
    }

    /// True if any `Required` check reported `Warn` or `Missing`.
    pub fn has_required_failures(&self) -> bool {
        self.required_failures > 0
    }

    /// Tool IDs among missing checks that can be remediated via `iosmux doctor --fix --tools ...`.
    pub fn missing_fixable_tool_ids(&self) -> Vec<&str> {
        self.checks
            .iter()
            .filter(|c| c.status == PreflightStatus::Missing)
            .filter_map(|c| c.fix_tool_id.as_deref())
            .collect()
    }

    /// Manual host, kernel, runtime, and non-ecosystem remediation actions for `iosmux doctor --fix`.
    pub fn host_remediation_actions(&self) -> Vec<HostRemediationAction> {
        self.checks
            .iter()
            .filter(|c| c.status != PreflightStatus::Ok)
            .filter(|c| c.fix_tool_id.is_none())
            .filter_map(|c| {
                c.remediation.as_ref().map(|rem| HostRemediationAction {
                    check_id: c.id.clone(),
                    category: c.category,
                    severity: c.severity,
                    status: c.status,
                    summary: c.current.clone(),
                    remediation: rem.clone(),
                })
            })
            .collect()
    }
}

/// Parse Linux `/proc/swaps` content into total & `zram` swap capacity (in KiB).
pub fn parse_linux_swaps(raw: &str) -> LinuxSwapSummary {
    let mut summary = LinuxSwapSummary::default();
    for line in raw.lines().skip(1) {
        let mut parts = line.split_whitespace();
        let Some(filename) = parts.next() else {
            continue;
        };
        let _swap_type = parts.next();
        let Some(size_kb) = parts.next().and_then(|s| s.parse::<u64>().ok()) else {
            continue;
        };
        summary.total_kb = summary.total_kb.saturating_add(size_kb);
        if filename.contains("/zram") {
            summary.zram_kb = summary.zram_kb.saturating_add(size_kb);
            summary.zram_devices = summary.zram_devices.saturating_add(1);
        }
    }
    summary
}

/// Extract version from an extracted `x86sim` launcher path such as
/// `/home/u/.local/share/x86sim/app/0.18.0/tools/launcher/target/release/x86sim`.
pub fn extract_x86sim_version_from_argv0(argv0: &str) -> Option<String> {
    let path = Path::new(argv0);
    if path.file_name().and_then(|s| s.to_str()) != Some("x86sim") {
        return None;
    }
    let normalized = argv0.replace('\\', "/");
    let (_, after_app) = normalized.split_once("/x86sim/app/")?;
    let ver_seg = after_app.split('/').next()?;
    let parsed = parse_x86sim_version(ver_seg)?;
    Some(parsed.to_string())
}

/// Parse a Linux `/proc/<pid>/cmdline` byte slice for top-level running `x86sim` launcher processes
/// (`x86sim serve ...` or `x86sim ctl boot`). Helper daemons (`ctl simaudio`, `ctl jetsam`,
/// `ctl mdnsresponder`) and non-`x86sim` processes return `None`.
pub fn parse_x86sim_proc_cmdline(pid: u32, raw_cmdline: &[u8]) -> Option<RunningX86SimProcess> {
    let args: Vec<String> = raw_cmdline
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect();
    let argv0 = args.first()?;
    let version = extract_x86sim_version_from_argv0(argv0)?;
    let role = match (
        args.get(1).map(String::as_str),
        args.get(2).map(String::as_str),
    ) {
        (Some("serve"), _) => "serve",
        (Some("ctl"), Some("boot")) if args.get(3).is_none() => "sim",
        _ => return None,
    };
    Some(RunningX86SimProcess {
        pid,
        role: role.to_string(),
        version,
    })
}

/// Scan `/proc/<pid>/cmdline` on Linux for running top-level `x86sim` (`serve` / `ctl boot`) processes.
pub fn scan_running_x86sim_processes() -> Vec<RunningX86SimProcess> {
    if !cfg!(target_os = "linux") {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        let cmdline_path = entry.path().join("cmdline");
        let Ok(raw) = std::fs::read(cmdline_path) else {
            continue;
        };
        if let Some(proc_info) = parse_x86sim_proc_cmdline(pid, &raw) {
            found.push(proc_info);
        }
    }
    found.sort_by_key(|p| p.pid);
    found
}

/// Extract numeric PID from a simulator scope name `x86sim-<pid>.scope`.
/// Ignores shared infrastructure scopes such as `x86sim-mtlvk-*.scope` or `x86sim-serve-*.service`.
pub fn parse_x86sim_scope_pid(scope_name: &str) -> Option<u32> {
    let rest = scope_name.strip_prefix("x86sim-")?.strip_suffix(".scope")?;
    if rest.is_empty() || !rest.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    rest.parse::<u32>().ok()
}

/// Compute elapsed wall-clock age in seconds for a Linux process from `/proc/<pid>/stat`,
/// `/proc/uptime` seconds, and `CLK_TCK` ticks/sec.
pub fn compute_process_age_secs(
    proc_stat: &str,
    system_uptime_secs: f64,
    clk_tck: u64,
) -> Option<u64> {
    if clk_tck == 0 || !system_uptime_secs.is_finite() || system_uptime_secs < 0.0 {
        return None;
    }
    // Field 2 `(comm)` can contain spaces or parentheses; fields after the LAST `')'` start at field 3 (state).
    let (_, after_comm) = proc_stat.rsplit_once(')')?;
    // Field 22 (`starttime`) is 0-indexed index 19 after field 2 (3 -> 0, ..., 22 -> 19).
    let start_ticks = after_comm.split_whitespace().nth(19)?.parse::<u64>().ok()?;
    let start_secs = start_ticks as f64 / clk_tck as f64;
    if start_secs > system_uptime_secs {
        return Some(0);
    }
    Some((system_uptime_secs - start_secs) as u64)
}

#[cfg(target_os = "linux")]
fn read_linux_system_uptime_secs() -> Option<f64> {
    let raw = std::fs::read_to_string("/proc/uptime").ok()?;
    raw.split_whitespace().next()?.parse::<f64>().ok()
}

#[cfg(target_os = "linux")]
fn linux_clk_tck() -> u64 {
    // SAFETY: `sysconf(_SC_CLK_TCK)` is a thread-safe POSIX query returning ticks per second.
    let val = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if val > 0 { val as u64 } else { 100 }
}

fn format_compact_duration(secs: u64) -> String {
    if secs >= 3600 {
        format!("{}h{}m", secs / 3600, (secs % 3600) / 60)
    } else if secs >= 60 {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

/// Scan Linux systemd user cgroup v2 `x86sim.slice` for active `x86sim-<pid>.scope` units,
/// capturing orphan (stray non-runtime process) and stuck-starting (no `launchd_sim`) scopes.
pub fn scan_x86sim_systemd_scopes() -> Vec<X86SimScopeInspection> {
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `geteuid` is always safe and side-effect-free.
        let uid = unsafe { libc::geteuid() };
        let slice_dir =
            format!("/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/x86sim.slice");
        let Ok(entries) = std::fs::read_dir(&slice_dir) else {
            return Vec::new();
        };

        let mut uptime_cache: Option<Option<f64>> = None;
        let clk_tck = linux_clk_tck();
        let mut scopes = Vec::new();

        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_dir() {
                continue;
            }
            let Some(scope_name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            let Some(scope_pid) = parse_x86sim_scope_pid(&scope_name) else {
                continue;
            };
            let procs_path = entry.path().join("cgroup.procs");
            let Ok(procs_raw) = std::fs::read_to_string(&procs_path) else {
                continue;
            };
            let pids: Vec<u32> = procs_raw
                .lines()
                .filter_map(|l| l.trim().parse::<u32>().ok())
                .collect();
            if pids.is_empty() {
                continue;
            }

            let mut has_runtime_proc = false;
            let mut has_guest_boot_proc = false;
            let mut sample_comms: Vec<String> = Vec::new();
            let mut boot_pid: Option<u32> = None;

            for &pid in &pids {
                let Ok(comm_raw) = std::fs::read_to_string(format!("/proc/{pid}/comm")) else {
                    continue;
                };
                let comm = comm_raw.trim();
                if matches!(
                    comm,
                    "x86sim-boot" | "x86sim-ctl" | "x86sim" | "darling" | "darlingserver"
                ) {
                    has_runtime_proc = true;
                    if comm == "x86sim-boot" && boot_pid.is_none() {
                        boot_pid = Some(pid);
                    }
                }
                if matches!(
                    comm,
                    "launchd_sim" | "SpringBoard" | "Carousel" | "PineBoard"
                ) {
                    has_guest_boot_proc = true;
                }
                if sample_comms.len() < 4 && !sample_comms.iter().any(|s| s == comm) {
                    sample_comms.push(comm.to_string());
                }
            }

            let launcher_age_secs = if has_runtime_proc && !has_guest_boot_proc {
                let uptime = *uptime_cache.get_or_insert_with(read_linux_system_uptime_secs);
                let target_pid = boot_pid.unwrap_or(scope_pid);
                uptime.and_then(|up| {
                    let stat = std::fs::read_to_string(format!("/proc/{target_pid}/stat")).ok()?;
                    compute_process_age_secs(&stat, up, clk_tck)
                })
            } else {
                None
            };

            scopes.push(X86SimScopeInspection {
                scope_name,
                scope_pid,
                proc_count: pids.len(),
                has_runtime_proc,
                has_guest_boot_proc,
                launcher_age_secs,
                sample_comms,
            });
        }

        scopes.sort_by_key(|s| s.scope_pid);
        scopes
    }
}

fn read_linux_sysctl_u64(path: &str) -> Option<u64> {
    std::fs::read_to_string(path)
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
}

fn check_device_rw(path: &str) -> Option<bool> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let ok = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .is_ok();
    Some(ok)
}

fn collect_config_binaries(cfg: &IosmuxConfig, include_disabled: bool) -> Vec<String> {
    let mut bins = vec![
        "zsign".to_string(),
        "xtool".to_string(),
        "paron".to_string(),
        "x86sim".to_string(),
        "agent-iphone".to_string(),
        "pymobiledevice3".to_string(),
        "ssh".to_string(),
        "rsync".to_string(),
        "docker".to_string(),
        "simbox".to_string(),
        "mitmdump".to_string(),
        "ios_webkit_debug_proxy".to_string(),
        "vphone-cli".to_string(),
        "codesign".to_string(),
        "rsvg-convert".to_string(),
        "rxc".to_string(),
    ];
    for dev in &cfg.devices {
        if !include_disabled && !dev.enabled {
            continue;
        }
        if let Some(ref b) = dev.binary
            && !b.trim().is_empty()
        {
            bins.push(b.clone());
        }
        if let Some(ref b) = dev.agent_iphone_cmd
            && !b.trim().is_empty()
        {
            bins.push(b.clone());
        }
    }
    bins.sort();
    bins.dedup();
    bins
}

/// Collect local host, kernel, runtime-drift, and toolchain probe facts without network I/O.
pub fn collect_local_preflight_probe(
    cfg: &IosmuxConfig,
    include_disabled: bool,
) -> HostPreflightProbe {
    let host_os = std::env::consts::OS.to_string();
    let host_arch = std::env::consts::ARCH.to_string();
    let is_linux = host_os.eq_ignore_ascii_case("linux");

    let mut binaries = BTreeMap::new();
    for bin in collect_config_binaries(cfg, include_disabled) {
        let resolved = find_binary_in_path(&bin);
        binaries.insert(bin, resolved);
    }

    let x86sim_bin = cfg
        .devices
        .iter()
        .find(|d| (include_disabled || d.enabled) && d.driver == "x86sim")
        .and_then(|d| d.binary.as_deref())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("x86sim");
    let x86sim_installed_version = if is_linux {
        binaries
            .get(x86sim_bin)
            .and_then(Option::as_deref)
            .and_then(|resolved| detect_x86sim_version_with_env(resolved, &[]))
    } else {
        None
    };

    let swaps = if is_linux {
        std::fs::read_to_string("/proc/swaps")
            .ok()
            .map(|raw| parse_linux_swaps(&raw))
    } else {
        None
    };

    let paron_readiness = if is_linux {
        Some(detect_paron_readiness_for_binary(
            binaries.get("paron").and_then(Option::as_deref),
        ))
    } else {
        None
    };

    HostPreflightProbe {
        host_os,
        host_arch,
        memory: if is_linux {
            read_local_linux_memory()
        } else {
            None
        },
        inotify_max_user_instances: if is_linux {
            read_linux_sysctl_u64("/proc/sys/fs/inotify/max_user_instances")
        } else {
            None
        },
        inotify_max_user_watches: if is_linux {
            read_linux_sysctl_u64("/proc/sys/fs/inotify/max_user_watches")
        } else {
            None
        },
        udmabuf_rw: check_device_rw("/dev/udmabuf"),
        kvm_rw: check_device_rw("/dev/kvm"),
        swaps,
        x86sim_installed_version,
        running_x86sim_processes: if is_linux {
            scan_running_x86sim_processes()
        } else {
            Vec::new()
        },
        x86sim_scopes: if is_linux {
            scan_x86sim_systemd_scopes()
        } else {
            Vec::new()
        },
        macos_coresimulator_stat: None,
        xtool_version: None,
        mitmdump_version_output: None,
        paron_readiness,
        binaries,
    }
}

/// Whether stale jetsam marks should still emit a warning on this `x86sim` version.
///
/// Suppressed on `x86sim >= 0.20.0` where upstream basic jetsam pruning (`#859`) landed.
pub fn should_warn_stale_jetsam_marks(
    x86sim_version: Option<&X86SimVersion>,
    stale_mark_count: usize,
) -> bool {
    if stale_mark_count == 0 {
        return false;
    }
    !x86sim_version.is_some_and(X86SimVersion::has_basic_jetsam_pruning)
}

/// Format an optional stale jetsam mark diagnostic, returning `None` when suppressed on `x86sim >= 0.20.0`.
pub fn format_stale_jetsam_mark_diagnostic(
    x86sim_version: Option<&X86SimVersion>,
    stale_mark_count: usize,
) -> Option<String> {
    if !should_warn_stale_jetsam_marks(x86sim_version, stale_mark_count) {
        return None;
    }
    Some(format!(
        "{stale_mark_count} stale jetsam mark(s) detected on x86sim < 0.20.0; upgrade to x86sim >= 0.20.0 for automatic basic jetsam pruning (#859)"
    ))
}

/// Check macOS Xcode 27.3 CoreSimulator authenticity permissions on `/Library/Developer/CoreSimulator`.
///
/// Xcode 27.3 RC enforces `root:wheel` (`uid=0`, `group=wheel`, never `daemon`) and mode `0755`.
pub fn check_macos_coresimulator_permissions(
    owner_uid: u32,
    group_name: &str,
    mode: u32,
) -> PreflightCheck {
    let perms = mode & 0o777;
    let group_trimmed = group_name.trim();
    let ok = owner_uid == 0 && group_trimmed == "wheel" && perms == 0o755;
    let daemon_note = if group_trimmed.eq_ignore_ascii_case("daemon") {
        " (group `daemon` triggers Xcode 27.3 CoreSimulator authenticity failure)"
    } else {
        ""
    };
    PreflightCheck {
        id: "host.macos_coresimulator_perms".into(),
        category: PreflightCategory::HostKernel,
        severity: PreflightSeverity::Required,
        status: if ok {
            PreflightStatus::Ok
        } else {
            PreflightStatus::Warn
        },
        current: format!("uid={owner_uid} group={group_trimmed} mode={perms:04o}{daemon_note}"),
        requirement: "root:wheel 0755 on /Library/Developer/CoreSimulator (Xcode 27.3+)".into(),
        impact: (!ok).then(|| {
            "Xcode 27.3 CoreSimulator rejects /Library/Developer/CoreSimulator when owned by `daemon` or not `root:wheel 0755`".into()
        }),
        remediation: (!ok).then(|| {
            "sudo chown root:wheel /Library/Developer/CoreSimulator && sudo chmod 755 /Library/Developer/CoreSimulator".into()
        }),
        fix_tool_id: None,
    }
}

/// Check whether `rsvg-convert` (`librsvg2-tools`) is installed when using `xtool >= 2.0`
/// (required by `AssetKit` `.xcassets` -> `Assets.car` compilation on Linux).
pub fn check_xtool_rsvg_convert(
    xtool_version: Option<&str>,
    rsvg_convert_path: Option<&str>,
) -> Option<PreflightCheck> {
    let ver_str = xtool_version?.trim();
    let is_v2_or_newer = ver_str
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-')
        .filter_map(|tok| {
            let clean = tok
                .strip_prefix('v')
                .or_else(|| tok.strip_prefix('V'))
                .unwrap_or(tok);
            let mut parts = clean.split('.');
            let major = parts.next()?.parse::<u64>().ok()?;
            let _minor = parts.next()?.parse::<u64>().ok()?;
            Some(major)
        })
        .any(|major| major >= 2);
    if !is_v2_or_newer {
        return None;
    }
    match rsvg_convert_path.map(str::trim).filter(|s| !s.is_empty()) {
        Some(path) => Some(PreflightCheck {
            id: "tool.xtool_rsvg_convert".into(),
            category: PreflightCategory::Toolchain,
            severity: PreflightSeverity::Recommended,
            status: PreflightStatus::Ok,
            current: path.to_string(),
            requirement: "`rsvg-convert` on PATH for xtool >= 2.0 AssetKit".into(),
            impact: None,
            remediation: None,
            fix_tool_id: None,
        }),
        None => Some(PreflightCheck {
            id: "tool.xtool_rsvg_convert".into(),
            category: PreflightCategory::Toolchain,
            severity: PreflightSeverity::Recommended,
            status: PreflightStatus::Missing,
            current: "`rsvg-convert` not found in PATH".into(),
            requirement: "`rsvg-convert` (`librsvg2-tools`) for xtool >= 2.0 AssetKit".into(),
            impact: Some(
                "xtool >= 2.0 AssetKit SVG/vector `.xcassets` compilation into `Assets.car` fails without `rsvg-convert`".into(),
            ),
            remediation: Some(
                "Install librsvg2-tools (e.g. `sudo apt install librsvg2-tools` or `brew install librsvg`)".into(),
            ),
            fix_tool_id: None,
        }),
    }
}

/// Check installed `mitmdump` version against `>= 12.3.1` (Brotli CVE-2026-111497 + HTTP/3 QUIC).
pub fn check_mitmdump_version(mitmdump_version_output: &str) -> Option<PreflightCheck> {
    let ver = parse_mitmproxy_version(mitmdump_version_output)?;
    let (min_maj, min_min, min_pat) = MIN_SAFE_MITMPROXY_VERSION;
    let warning = mitmproxy_version_warning(mitmdump_version_output);
    Some(PreflightCheck {
        id: "tool.mitmdump_version".into(),
        category: PreflightCategory::Toolchain,
        severity: PreflightSeverity::Recommended,
        status: if warning.is_some() {
            PreflightStatus::Warn
        } else {
            PreflightStatus::Ok
        },
        current: format!("{}.{}.{}", ver.0, ver.1, ver.2),
        requirement: format!(
            "mitmdump >= {min_maj}.{min_min}.{min_pat} (CVE-2026-111497 + HTTP/3)"
        ),
        impact: warning,
        remediation: (ver < MIN_SAFE_MITMPROXY_VERSION).then(|| {
            "uv tool install \"mitmproxy>=12.3.2\" (avoid old OS apt mitmproxy 8.x)".into()
        }),
        fix_tool_id: (ver < MIN_SAFE_MITMPROXY_VERSION).then(|| "mitmdump".into()),
    })
}

/// Evaluate all host, kernel, runtime-drift, and toolchain requirements from a probe snapshot.
pub fn evaluate_host_preflight(
    cfg: &IosmuxConfig,
    include_disabled: bool,
    probe: &HostPreflightProbe,
) -> HostPreflightReport {
    let is_linux = probe.host_os.eq_ignore_ascii_case("linux");
    let is_macos = probe.host_os.eq_ignore_ascii_case("macos");
    let is_x86_64 = probe.host_arch == "x86_64";

    let active_devices: Vec<_> = cfg
        .devices
        .iter()
        .filter(|d| include_disabled || d.enabled)
        .collect();
    let empty_config = cfg.devices.is_empty() && cfg.hosts.is_empty();

    let has_x86sim = active_devices.iter().any(|d| d.driver == "x86sim");
    let has_usb = active_devices.iter().any(|d| d.driver == "usb");
    let has_vphone = active_devices.iter().any(|d| d.driver == "vphone");
    let has_ssh_host = cfg
        .hosts
        .values()
        .any(|h| h.transport == HostTransport::Ssh);
    let has_local_macbox = cfg
        .hosts
        .values()
        .any(|h| h.provider == HostProviderKind::Macbox && h.provider_ssh_target.is_none());
    let has_local_kvm_host = cfg.hosts.values().any(|h| {
        h.provider_ssh_target.is_none()
            && matches!(
                h.provider,
                HostProviderKind::Macbox | HostProviderKind::Qemu
            )
    });

    let mut checks = Vec::new();

    // --- 1. Host / Kernel checks ---
    if let Some(ref mem) = probe.memory {
        let min_pct = f64::from(DEFAULT_MIN_FREE_RAM_PCT);
        let ok = mem.free_pct >= min_pct;
        checks.push(PreflightCheck {
            id: "host.ram_headroom".into(),
            category: PreflightCategory::HostKernel,
            severity: PreflightSeverity::Recommended,
            status: if ok {
                PreflightStatus::Ok
            } else {
                PreflightStatus::Warn
            },
            current: format!(
                "{:.1}% free ({}/{} MiB)",
                mem.free_pct,
                mem.available_mb(),
                mem.total_mb()
            ),
            requirement: format!(">= {DEFAULT_MIN_FREE_RAM_PCT}% available RAM"),
            impact: (!ok).then(|| {
                "Low host RAM headroom blocks simulator cold-boot admission gate and risks OOM/jetsam kills".into()
            }),
            remediation: (!ok)
                .then(|| "Park idle simulators or free host RAM before booting new devices".into()),
            fix_tool_id: None,
        });
    }

    if is_linux && (has_x86sim || empty_config) {
        if let Some(max_inst) = probe.inotify_max_user_instances {
            let ok = max_inst >= MIN_RECOMMENDED_INOTIFY_INSTANCES;
            checks.push(PreflightCheck {
                id: "host.inotify_instances".into(),
                category: PreflightCategory::HostKernel,
                severity: PreflightSeverity::Recommended,
                status: if ok {
                    PreflightStatus::Ok
                } else {
                    PreflightStatus::Warn
                },
                current: max_inst.to_string(),
                requirement: format!(">= {MIN_RECOMMENDED_INOTIFY_INSTANCES} (target {TARGET_INOTIFY_INSTANCES})"),
                impact: (!ok).then(|| {
                    "Each x86sim simulator consumes ~52-70 inotify instances; values <= 1024 hit EMFILE around 17-20 concurrent devices".into()
                }),
                remediation: (!ok).then(|| {
                    format!(
                        "sudo sysctl -w fs.inotify.max_user_instances={TARGET_INOTIFY_INSTANCES} && echo 'fs.inotify.max_user_instances = {TARGET_INOTIFY_INSTANCES}' | sudo tee -a /etc/sysctl.d/60-inotify.conf"
                    )
                }),
                fix_tool_id: None,
            });
        }

        if let Some(max_watches) = probe.inotify_max_user_watches {
            let ok = max_watches >= MIN_RECOMMENDED_INOTIFY_WATCHES;
            checks.push(PreflightCheck {
                id: "host.inotify_watches".into(),
                category: PreflightCategory::HostKernel,
                severity: PreflightSeverity::Recommended,
                status: if ok {
                    PreflightStatus::Ok
                } else {
                    PreflightStatus::Warn
                },
                current: max_watches.to_string(),
                requirement: format!(">= {MIN_RECOMMENDED_INOTIFY_WATCHES}"),
                impact: (!ok).then(|| {
                    "Low inotify watch limit can break file-watching dev loops and multi-simulator pools".into()
                }),
                remediation: (!ok).then(|| {
                    "sudo sysctl -w fs.inotify.max_user_watches=524288".into()
                }),
                fix_tool_id: None,
            });
        }

        if has_x86sim {
            if let Some(rw) = probe.udmabuf_rw {
                checks.push(PreflightCheck {
                    id: "host.udmabuf".into(),
                    category: PreflightCategory::HostKernel,
                    severity: PreflightSeverity::Recommended,
                    status: if rw {
                        PreflightStatus::Ok
                    } else {
                        PreflightStatus::Warn
                    },
                    current: if rw {
                        "/dev/udmabuf rw".into()
                    } else {
                        "/dev/udmabuf missing or not rw".into()
                    },
                    requirement: "/dev/udmabuf read/write access".into(),
                    impact: (!rw).then(|| {
                        "Without /dev/udmabuf rw access, x86sim falls back to slower mirrored GPU framebuffer copies".into()
                    }),
                    remediation: (!rw).then(|| {
                        "Load kernel udmabuf module and grant current user rw permissions on /dev/udmabuf".into()
                    }),
                    fix_tool_id: None,
                });
            }

            if let Some(ref swaps) = probe.swaps {
                let has_zram = swaps.zram_kb > 0;
                let zram_gib = swaps.zram_kb as f64 / (1024.0 * 1024.0);
                let total_gib = swaps.total_kb as f64 / (1024.0 * 1024.0);
                checks.push(PreflightCheck {
                    id: "host.zram_swap".into(),
                    category: PreflightCategory::HostKernel,
                    severity: PreflightSeverity::Recommended,
                    status: if has_zram {
                        PreflightStatus::Ok
                    } else {
                        PreflightStatus::Warn
                    },
                    current: if has_zram {
                        format!("zram active ({zram_gib:.1} GiB across {} dev)", swaps.zram_devices)
                    } else if swaps.total_kb > 0 {
                        format!("no zram (disk swap {total_gib:.1} GiB)")
                    } else {
                        "no swap / no zram".into()
                    },
                    requirement: "zram compressed swap active".into(),
                    impact: (!has_zram).then(|| {
                        "Dense x86sim pools benefit from zram compressed swap (~3x effective headroom for idle simulator pages)".into()
                    }),
                    remediation: (!has_zram).then(|| {
                        "Enable zram swap (e.g. systemd-zram-generator or zram-tools) for higher simulator density".into()
                    }),
                    fix_tool_id: None,
                });
            }
        }
    }

    if is_linux
        && has_local_kvm_host
        && let Some(rw) = probe.kvm_rw
    {
        checks.push(PreflightCheck {
            id: "host.kvm".into(),
            category: PreflightCategory::HostKernel,
            severity: PreflightSeverity::Required,
            status: if rw {
                PreflightStatus::Ok
            } else {
                PreflightStatus::Missing
            },
            current: if rw {
                "/dev/kvm rw".into()
            } else {
                "/dev/kvm missing or inaccessible".into()
            },
            requirement: "/dev/kvm read/write access".into(),
            impact: (!rw).then(|| {
                "Local macbox/QEMU KVM host requires /dev/kvm hardware virtualization".into()
            }),
            remediation: (!rw).then(|| {
                "Enable KVM virtualization in BIOS/kernel and add your user to the `kvm` group"
                    .into()
            }),
            fix_tool_id: None,
        });
    }

    // --- 2. Runtime version & live process drift checks ---
    if is_linux && (has_x86sim || (empty_config && is_x86_64)) {
        let x86sim_bin = active_devices
            .iter()
            .find(|d| d.driver == "x86sim")
            .and_then(|d| d.binary.as_deref())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("x86sim");
        let resolved = probe.binaries.get(x86sim_bin).and_then(Option::as_deref);
        let sev = if has_x86sim {
            PreflightSeverity::Required
        } else {
            PreflightSeverity::Recommended
        };

        match (resolved, &probe.x86sim_installed_version) {
            (None, _) => {
                checks.push(PreflightCheck {
                    id: "runtime.x86sim_version".into(),
                    category: PreflightCategory::Runtime,
                    severity: sev,
                    status: PreflightStatus::Missing,
                    current: format!("`{x86sim_bin}` not found in PATH"),
                    requirement: "x86sim >= 0.19.1".into(),
                    impact: Some(
                        "Local Linux VM-less iOS/watchOS/visionOS simulators cannot run without x86sim".into(),
                    ),
                    remediation: Some(
                        "Install x86sim AppImage (>= 0.19.1) from https://github.com/x86sim/x86sim/releases".into(),
                    ),
                    fix_tool_id: None,
                });
            }
            (Some(path), None) => {
                checks.push(PreflightCheck {
                    id: "runtime.x86sim_version".into(),
                    category: PreflightCategory::Runtime,
                    severity: PreflightSeverity::Recommended,
                    status: PreflightStatus::Warn,
                    current: format!("unparseable version ({path})"),
                    requirement: "x86sim >= 0.19.1".into(),
                    impact: Some(
                        "iosmux cannot verify #844 JIT/AOT cache fix and conservatively disables live JIT/AOT autosave".into(),
                    ),
                    remediation: Some(
                        "Verify `x86sim --version` works or update x86sim from https://github.com/x86sim/x86sim/releases".into(),
                    ),
                    fix_tool_id: None,
                });
            }
            (Some(_), Some(ver)) => {
                if !ver.has_pidns_jitcache_tmp_fix() {
                    checks.push(PreflightCheck {
                        id: "runtime.x86sim_version".into(),
                        category: PreflightCategory::Runtime,
                        severity: PreflightSeverity::Recommended,
                        status: PreflightStatus::Warn,
                        current: ver.to_string(),
                        requirement: "x86sim >= 0.20.0 (floor 0.19.1)".into(),
                        impact: Some(
                            "x86sim < 0.19.1 lacks #844 multi-sim JIT/AOT cache fix (autosave guard forced) and 5x faster PNG capture".into(),
                        ),
                        remediation: Some(
                            "Upgrade x86sim AppImage to >= 0.20.0 from https://github.com/x86sim/x86sim/releases".into(),
                        ),
                        fix_tool_id: None,
                    });
                } else if let Some(advisory) = ver.upgrade_advisory() {
                    checks.push(PreflightCheck {
                        id: "runtime.x86sim_version".into(),
                        category: PreflightCategory::Runtime,
                        severity: PreflightSeverity::Optional,
                        status: PreflightStatus::Warn,
                        current: ver.to_string(),
                        requirement: "x86sim >= 0.20.0 recommended (0.19.1 floor met)".into(),
                        impact: Some(advisory),
                        remediation: Some(
                            "Upgrade x86sim AppImage to >= 0.20.0 from https://github.com/x86sim/x86sim/releases".into(),
                        ),
                        fix_tool_id: None,
                    });
                } else {
                    checks.push(PreflightCheck {
                        id: "runtime.x86sim_version".into(),
                        category: PreflightCategory::Runtime,
                        severity: PreflightSeverity::Recommended,
                        status: PreflightStatus::Ok,
                        current: ver.to_string(),
                        requirement: "x86sim >= 0.20.0".into(),
                        impact: None,
                        remediation: None,
                        fix_tool_id: None,
                    });
                }

                // Compare running `x86sim` processes against installed version.
                if !probe.running_x86sim_processes.is_empty() {
                    let mut stale_versions: BTreeMap<String, (usize, usize)> = BTreeMap::new();
                    let mut stale_total = 0usize;
                    let mut current_total = 0usize;
                    for proc_info in &probe.running_x86sim_processes {
                        let is_older = parse_x86sim_version(&proc_info.version)
                            .is_some_and(|running| running < *ver);
                        if is_older {
                            stale_total += 1;
                            let entry =
                                stale_versions.entry(proc_info.version.clone()).or_default();
                            if proc_info.role == "serve" {
                                entry.0 += 1;
                            } else {
                                entry.1 += 1;
                            }
                        } else {
                            current_total += 1;
                        }
                    }

                    if stale_total > 0 {
                        let breakdown: Vec<String> = stale_versions
                            .iter()
                            .map(|(v, (serves, sims))| {
                                let mut parts = Vec::new();
                                if *serves > 0 {
                                    parts.push(format!("{serves} serve"));
                                }
                                if *sims > 0 {
                                    parts.push(format!("{sims} sim"));
                                }
                                format!("{v} ({})", parts.join(", "))
                            })
                            .collect();
                        let cur_suffix = if current_total > 0 {
                            format!("; {current_total} up-to-date")
                        } else {
                            String::new()
                        };
                        checks.push(PreflightCheck {
                            id: "runtime.x86sim_drift".into(),
                            category: PreflightCategory::Runtime,
                            severity: PreflightSeverity::Recommended,
                            status: PreflightStatus::Warn,
                            current: format!(
                                "{stale_total} older process(es) on {} vs installed {ver}{cur_suffix}",
                                breakdown.join("; ")
                            ),
                            requirement: format!("running x86sim processes == installed {ver}"),
                            impact: Some(
                                "Older running x86sim serve/simulators keep pre-upgrade behavior until restarted (missing newer AOT/JIT fixes & perf)".into(),
                            ),
                            remediation: Some(
                                "Restart stale x86sim serve (`x86sim serve stop && x86sim serve --bg`) and older simulators (`x86sim restart <NAME>`) when current sessions are idle".into(),
                            ),
                            fix_tool_id: None,
                        });
                    } else {
                        checks.push(PreflightCheck {
                            id: "runtime.x86sim_drift".into(),
                            category: PreflightCategory::Runtime,
                            severity: PreflightSeverity::Recommended,
                            status: PreflightStatus::Ok,
                            current: format!(
                                "all {current_total} running process(es) match >= {ver}"
                            ),
                            requirement: format!("running x86sim processes == installed {ver}"),
                            impact: None,
                            remediation: None,
                            fix_tool_id: None,
                        });
                    }
                }
            }
        }

        // Inspect Linux systemd user `x86sim.slice` scopes for orphan leftovers or stuck-starting sims.
        if !probe.x86sim_scopes.is_empty() {
            let orphans: Vec<&X86SimScopeInspection> = probe
                .x86sim_scopes
                .iter()
                .filter(|s| s.is_orphan())
                .collect();
            let stuck: Vec<&X86SimScopeInspection> = probe
                .x86sim_scopes
                .iter()
                .filter(|s| s.is_stuck_starting())
                .collect();

            if orphans.is_empty() && stuck.is_empty() {
                checks.push(PreflightCheck {
                    id: "runtime.x86sim_scopes".into(),
                    category: PreflightCategory::Runtime,
                    severity: PreflightSeverity::Recommended,
                    status: PreflightStatus::Ok,
                    current: format!(
                        "{} active scope(s) healthy (0 orphan, 0 stuck)",
                        probe.x86sim_scopes.len()
                    ),
                    requirement: "no orphan or stuck-starting x86sim scopes".into(),
                    impact: None,
                    remediation: None,
                    fix_tool_id: None,
                });
            } else {
                if !orphans.is_empty() {
                    let desc: Vec<String> = orphans
                        .iter()
                        .map(|s| {
                            let comms = if s.sample_comms.is_empty() {
                                "unknown".to_string()
                            } else {
                                s.sample_comms.join(",")
                            };
                            format!("{} ({} proc: {comms})", s.scope_name, s.proc_count)
                        })
                        .collect();
                    let stop_units: Vec<&str> =
                        orphans.iter().map(|s| s.scope_name.as_str()).collect();
                    checks.push(PreflightCheck {
                        id: "runtime.x86sim_orphan_scopes".into(),
                        category: PreflightCategory::Runtime,
                        severity: PreflightSeverity::Recommended,
                        status: PreflightStatus::Warn,
                        current: format!(
                            "{} orphan scope(s) with no x86sim/darling runtime: {}",
                            orphans.len(),
                            desc.join(", ")
                        ),
                        requirement: "no orphan x86sim-*.scope systemd units".into(),
                        impact: Some(
                            "Orphan scopes hold leftover processes and cgroup slices from dead simulators".into(),
                        ),
                        remediation: Some(format!(
                            "systemctl --user stop {}",
                            stop_units.join(" ")
                        )),
                        fix_tool_id: None,
                    });
                }
                if !stuck.is_empty() {
                    let desc: Vec<String> = stuck
                        .iter()
                        .map(|s| {
                            let age = s
                                .launcher_age_secs
                                .map(format_compact_duration)
                                .unwrap_or_else(|| "?".into());
                            format!("{} (age {age}, {} procs)", s.scope_name, s.proc_count)
                        })
                        .collect();
                    let stop_units: Vec<&str> =
                        stuck.iter().map(|s| s.scope_name.as_str()).collect();
                    checks.push(PreflightCheck {
                        id: "runtime.x86sim_stuck_scopes".into(),
                        category: PreflightCategory::Runtime,
                        severity: PreflightSeverity::Recommended,
                        status: PreflightStatus::Warn,
                        current: format!(
                            "{} scope(s) stuck starting >= {}m without launchd_sim: {}",
                            stuck.len(),
                            STUCK_X86SIM_BOOT_SECS / 60,
                            desc.join(", ")
                        ),
                        requirement: "booted x86sim scopes reach launchd_sim promptly".into(),
                        impact: Some(
                            "Stuck simulators keep darlingserver/mldr processes, RAM, and inotify instances allocated without ever becoming usable".into(),
                        ),
                        remediation: Some(format!(
                            "Stop stuck simulator(s) via `x86sim stop <NAME>` or `systemctl --user stop {}`",
                            stop_units.join(" ")
                        )),
                        fix_tool_id: None,
                    });
                }
            }
        }
    }

    // --- 3. Local Toolchain & Companion CLI checks ---
    // Signing: `zsign` on Linux (Recommended for standalone Linux .ipa re-signing), or `codesign`/`zsign` on macOS.
    if is_linux {
        checks.push(check_binary(
            probe,
            "tool.zsign",
            "zsign",
            PreflightSeverity::Recommended,
            "Linux-native .ipa re-signing (`iosmux artifact resign`, `iosmux ship`) unavailable without zsign",
            "iosmux doctor --fix --tools zsign --apply",
            Some("zsign"),
        ));
        checks.push(check_binary(
            probe,
            "tool.xtool",
            "xtool",
            PreflightSeverity::Recommended,
            "Linux-native SwiftPM iOS app builds & installs (`iosmux xtool`) unavailable without xtool",
            "Install xtool from https://github.com/xtool-org/xtool/releases",
            None,
        ));
        checks.push(check_paron_preflight(probe));
    } else if is_macos {
        checks.push(check_binary(
            probe,
            "tool.codesign",
            "codesign",
            PreflightSeverity::Recommended,
            "macOS .app/.ipa code signing unavailable without codesign (Xcode Command Line Tools)",
            "xcode-select --install",
            None,
        ));
        checks.push(check_binary(
            probe,
            "tool.zsign",
            "zsign",
            PreflightSeverity::Optional,
            "Cross-platform .p12/.mobileprovision `.ipa` re-signing fallback unavailable (macOS `codesign` still works)",
            "iosmux doctor --fix --tools zsign --apply",
            Some("zsign"),
        ));
    }

    if has_usb {
        let agent_iphone_bin = active_devices
            .iter()
            .find(|d| d.driver == "usb")
            .and_then(|d| d.agent_iphone_cmd.as_deref())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("agent-iphone");
        checks.push(check_binary(
            probe,
            "tool.agent-iphone",
            agent_iphone_bin,
            PreflightSeverity::Required,
            "Configured USB physical iPhone lane(s) cannot operate without agent-iphone",
            "iosmux doctor --fix --tools agent-iphone --apply",
            Some("agent-iphone"),
        ));
        checks.push(check_binary(
            probe,
            "tool.pymobiledevice3",
            "pymobiledevice3",
            PreflightSeverity::Recommended,
            "Physical iOS DDI mount, crash pull, and RSD helpers (`iosmux farm pmd3-*`) unavailable",
            "iosmux doctor --fix --tools pymobiledevice3 --apply",
            Some("pymobiledevice3"),
        ));
    }

    if has_ssh_host {
        checks.push(check_binary(
            probe,
            "tool.ssh",
            "ssh",
            PreflightSeverity::Required,
            "Configured SSH remote host(s) cannot be reached without OpenSSH client",
            "Install openssh-client (e.g. `sudo apt install openssh-client`)",
            None,
        ));
        checks.push(check_binary(
            probe,
            "tool.rsync",
            "rsync",
            PreflightSeverity::Recommended,
            "Fast incremental remote source staging (`iosmux dev`) unavailable without rsync",
            "Install rsync (e.g. `sudo apt install rsync`)",
            None,
        ));
    }

    if is_linux && has_local_macbox {
        checks.push(check_binary(
            probe,
            "tool.docker",
            "docker",
            PreflightSeverity::Required,
            "Local `macbox` host lifecycle (`iosmux host up/park/stop`) requires docker",
            "Install Docker Engine and ensure current user can access the Docker socket",
            None,
        ));
    }

    if has_vphone {
        checks.push(check_binary(
            probe,
            "tool.vphone-cli",
            "vphone-cli",
            PreflightSeverity::Required,
            "Configured `vphone` device lane(s) require vphone-cli",
            "Install vphone-cli from https://github.com/Lakr233/vphone-cli",
            None,
        ));
    }

    // Optional cross-lane QA companion CLIs (informational — never count as required failures).
    checks.push(check_binary(
        probe,
        "tool.simbox",
        "simbox",
        PreflightSeverity::Optional,
        "Deterministic snap/fork/fault/replay verification (`iosmux simbox`) unavailable",
        "iosmux doctor --fix --tools simbox --apply",
        Some("simbox"),
    ));
    checks.push(check_binary(
        probe,
        "tool.mitmdump",
        "mitmdump",
        PreflightSeverity::Optional,
        "Per-lane HTTP mock & HAR capture sidecar (`iosmux proxy`) unavailable",
        "iosmux doctor --fix --tools mitmdump --apply",
        Some("mitmdump"),
    ));
    checks.push(check_binary(
        probe,
        "tool.ios_webkit_debug_proxy",
        "ios_webkit_debug_proxy",
        PreflightSeverity::Optional,
        "Safari/WKWebView CDP bridge (`iosmux webkit`) unavailable",
        "Install ios-webkit-debug-proxy (https://github.com/google/ios-webkit-debug-proxy)",
        None,
    ));

    if is_macos && let Some((uid, ref group, mode)) = probe.macos_coresimulator_stat {
        checks.push(check_macos_coresimulator_permissions(uid, group, mode));
    }
    if let Some(check) = check_xtool_rsvg_convert(
        probe.xtool_version.as_deref(),
        probe
            .binaries
            .get("rsvg-convert")
            .and_then(Option::as_deref),
    ) {
        checks.push(check);
    }
    if let Some(ref mitm_out) = probe.mitmdump_version_output
        && let Some(check) = check_mitmdump_version(mitm_out)
    {
        checks.push(check);
    }

    let ok_count = checks
        .iter()
        .filter(|c| c.status == PreflightStatus::Ok)
        .count();
    let warn_count = checks
        .iter()
        .filter(|c| c.status == PreflightStatus::Warn)
        .count();
    let missing_count = checks
        .iter()
        .filter(|c| c.status == PreflightStatus::Missing)
        .count();
    let required_failures = checks
        .iter()
        .filter(|c| c.severity == PreflightSeverity::Required && c.status != PreflightStatus::Ok)
        .count();
    let recommended_issues = checks
        .iter()
        .filter(|c| c.severity == PreflightSeverity::Recommended && c.status != PreflightStatus::Ok)
        .count();

    HostPreflightReport {
        host_os: probe.host_os.clone(),
        host_arch: probe.host_arch.clone(),
        ok_count,
        warn_count,
        missing_count,
        required_failures,
        recommended_issues,
        checks,
    }
}

/// Probe the current local host and evaluate all host, kernel, runtime-drift, and toolchain requirements.
pub fn probe_host_preflight(cfg: &IosmuxConfig, include_disabled: bool) -> HostPreflightReport {
    let probe = collect_local_preflight_probe(cfg, include_disabled);
    evaluate_host_preflight(cfg, include_disabled, &probe)
}

fn check_paron_preflight(probe: &HostPreflightProbe) -> PreflightCheck {
    let requirement =
        "`paron` + `swift-build` + prepared iOS SDK (optional Linux `.xcodeproj` fast path)";
    if let Some(ref pr) = probe.paron_readiness {
        match pr.binary_path.as_deref() {
            None => PreflightCheck {
                id: "tool.paron".into(),
                category: PreflightCategory::Toolchain,
                severity: PreflightSeverity::Optional,
                status: PreflightStatus::Missing,
                current: "`paron` not found in PATH".into(),
                requirement: requirement.into(),
                impact: Some(
                    "Linux-native `.xcodeproj`/`.xcworkspace` builds (`iosmux dev --build-backend auto|paron`) unavailable; falls back to remote macOS xcodebuild".into(),
                ),
                remediation: Some(
                    "Install paron from https://github.com/matinzd/paron/releases and run `paron sdk prepare --sdk <path> --out ~/.local/share/paron/sdks/iPhoneSimulator.sdk`".into(),
                ),
                fix_tool_id: None,
            },
            Some(path) if pr.is_ready() => {
                let cache_note = if pr.cache_warm {
                    "cache: warm"
                } else {
                    "cache: cold (first build warms Swift macros & SDK PCMs ~3-5m)"
                };
                PreflightCheck {
                    id: "tool.paron".into(),
                    category: PreflightCategory::Toolchain,
                    severity: PreflightSeverity::Optional,
                    status: PreflightStatus::Ok,
                    current: format!(
                        "{} (sdks: {}; {})",
                        path,
                        pr.available_sdk_labels().join(", "),
                        cache_note
                    ),
                    requirement: requirement.into(),
                    impact: None,
                    remediation: None,
                    fix_tool_id: None,
                }
            }
            Some(path) => {
                let mut missing = Vec::new();
                if !pr.has_swift_build {
                    missing.push("bundled `swift-build/swbuild`");
                }
                if !pr.has_iphone_simulator_sdk && !pr.has_iphoneos_sdk {
                    missing.push("prepared iOS SDK (`iPhoneSimulator.sdk` or `iPhoneOS.sdk`)");
                }
                PreflightCheck {
                    id: "tool.paron".into(),
                    category: PreflightCategory::Toolchain,
                    severity: PreflightSeverity::Optional,
                    status: PreflightStatus::Warn,
                    current: format!("{path} (missing {})", missing.join(" and ")),
                    requirement: requirement.into(),
                    impact: Some(
                        "`paron` binary is installed but cannot run local `.xcodeproj` builds until `swift-build` and an iOS SDK are prepared (`iosmux dev` will fall back to macOS xcodebuild)".into(),
                    ),
                    remediation: Some(
                        "Run `paron doctor` and `paron sdk prepare --sdk <path> --out ~/.local/share/paron/sdks/iPhoneSimulator.sdk`".into(),
                    ),
                    fix_tool_id: None,
                }
            }
        }
    } else {
        check_binary(
            probe,
            "tool.paron",
            "paron",
            PreflightSeverity::Optional,
            "Linux-native `.xcodeproj`/`.xcworkspace` builds (`iosmux dev --build-backend auto|paron`) unavailable; falls back to remote macOS xcodebuild",
            "Install paron from https://github.com/matinzd/paron/releases and run `paron sdk prepare --sdk <path> --out ~/.local/share/paron/sdks/iPhoneSimulator.sdk`",
            None,
        )
    }
}

fn check_binary(
    probe: &HostPreflightProbe,
    id: &str,
    binary: &str,
    severity: PreflightSeverity,
    impact: &str,
    remediation: &str,
    fix_tool_id: Option<&str>,
) -> PreflightCheck {
    let resolved = probe.binaries.get(binary).and_then(Option::as_deref);
    match resolved {
        Some(path) => PreflightCheck {
            id: id.to_string(),
            category: PreflightCategory::Toolchain,
            severity,
            status: PreflightStatus::Ok,
            current: path.to_string(),
            requirement: format!("`{binary}` on PATH"),
            impact: None,
            remediation: None,
            fix_tool_id: None,
        },
        None => PreflightCheck {
            id: id.to_string(),
            category: PreflightCategory::Toolchain,
            severity,
            status: PreflightStatus::Missing,
            current: format!("`{binary}` not found in PATH"),
            requirement: format!("`{binary}` on PATH"),
            impact: Some(impact.to_string()),
            remediation: Some(remediation.to_string()),
            fix_tool_id: fix_tool_id.map(str::to_string),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn linux_probe_base() -> HostPreflightProbe {
        let mut bins = BTreeMap::new();
        for b in [
            "zsign",
            "xtool",
            "paron",
            "x86sim",
            "agent-iphone",
            "pymobiledevice3",
            "ssh",
            "rsync",
            "docker",
            "simbox",
            "mitmdump",
            "ios_webkit_debug_proxy",
        ] {
            bins.insert(b.to_string(), Some(format!("/usr/local/bin/{b}")));
        }
        HostPreflightProbe {
            host_os: "linux".into(),
            host_arch: "x86_64".into(),
            memory: Some(HostMemorySnapshot {
                total_bytes: 128 * 1024 * 1024 * 1024,
                available_bytes: 64 * 1024 * 1024 * 1024,
                free_pct: 50.0,
                source: "linux:/proc/meminfo".into(),
            }),
            inotify_max_user_instances: Some(8192),
            inotify_max_user_watches: Some(524_288),
            udmabuf_rw: Some(true),
            kvm_rw: Some(true),
            swaps: Some(LinuxSwapSummary {
                total_kb: 32 * 1024 * 1024,
                zram_kb: 32 * 1024 * 1024,
                zram_devices: 1,
            }),
            x86sim_installed_version: Some(X86SimVersion::new(0, 20, 0, None)),
            running_x86sim_processes: vec![RunningX86SimProcess {
                pid: 1001,
                role: "sim".into(),
                version: "0.20.0".into(),
            }],
            x86sim_scopes: vec![X86SimScopeInspection {
                scope_name: "x86sim-1001.scope".into(),
                scope_pid: 1001,
                proc_count: 95,
                has_runtime_proc: true,
                has_guest_boot_proc: true,
                launcher_age_secs: None,
                sample_comms: vec!["x86sim-boot".into(), "launchd_sim".into()],
            }],
            macos_coresimulator_stat: None,
            xtool_version: None,
            mitmdump_version_output: None,
            paron_readiness: Some(ParonReadiness {
                binary_path: Some("/usr/local/bin/paron".into()),
                has_swift_build: true,
                has_iphone_simulator_sdk: true,
                has_iphoneos_sdk: true,
                ..Default::default()
            }),
            binaries: bins,
        }
    }

    fn full_linux_config() -> IosmuxConfig {
        toml::from_str(
            r#"
[hosts.macbox]
transport = "ssh"
ssh_target = "macbox"
provider = "macbox"

[[devices]]
id = "x86sim-local"
driver = "x86sim"
kind = "x86sim"
enabled = true

[[devices]]
id = "usb-iphone"
driver = "usb"
kind = "physical_iphone"
enabled = true
"#,
        )
        .expect("valid test config")
    }

    #[test]
    fn parses_linux_swaps_for_zram_and_disk() {
        let raw = "\
Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority
/dev/zram0                              partition\t32956668\t4229032\t\t100
/swapfile                               file\t\t4194304\t\t0\t\t-2
";
        let swaps = parse_linux_swaps(raw);
        assert_eq!(swaps.zram_devices, 1);
        assert_eq!(swaps.zram_kb, 32_956_668);
        assert_eq!(swaps.total_kb, 32_956_668 + 4_194_304);
    }

    #[test]
    fn parses_x86sim_proc_cmdline_and_ignores_helper_daemons() {
        let serve = b"/home/u/.local/share/x86sim/app/0.18.0/tools/launcher/target/release/x86sim\0serve\0run\0--listen\x00127.0.0.1:7380\0";
        assert_eq!(
            parse_x86sim_proc_cmdline(1292729, serve),
            Some(RunningX86SimProcess {
                pid: 1292729,
                role: "serve".into(),
                version: "0.18.0".into(),
            })
        );

        let boot = b"/home/u/.local/share/x86sim/app/0.19.1/tools/launcher/target/release/x86sim\0ctl\0boot\0";
        assert_eq!(
            parse_x86sim_proc_cmdline(1908972, boot),
            Some(RunningX86SimProcess {
                pid: 1908972,
                role: "sim".into(),
                version: "0.19.1".into(),
            })
        );

        // Helper daemons and unrelated commands must not be counted as simulator boots.
        let helper = b"/home/u/.local/share/x86sim/app/0.19.1/tools/launcher/target/release/x86sim\0ctl\0jetsam\0";
        assert_eq!(parse_x86sim_proc_cmdline(1909027, helper), None);

        let inner = b"/home/u/.local/share/x86sim/app/0.12.9/tools/launcher/target/release/x86sim\0ctl\0boot\0inner\0";
        assert_eq!(parse_x86sim_proc_cmdline(1247729, inner), None);

        let python = b"python3\0-c\0/x86sim/app/0.18.0/tools/launcher/target/release/x86sim\0";
        assert_eq!(parse_x86sim_proc_cmdline(999, python), None);
    }

    #[test]
    fn healthy_linux_host_reports_zero_issues() {
        let cfg = full_linux_config();
        let probe = linux_probe_base();
        let rep = evaluate_host_preflight(&cfg, false, &probe);

        assert_eq!(rep.warn_count, 0, "unexpected warnings: {:#?}", rep.checks);
        assert_eq!(
            rep.missing_count, 0,
            "unexpected missing: {:#?}",
            rep.checks
        );
        assert_eq!(rep.required_failures, 0);
        assert!(!rep.has_issues());
    }

    #[test]
    fn flags_missing_zsign_low_inotify_and_stale_x86sim_processes() {
        let cfg = full_linux_config();
        let mut probe = linux_probe_base();
        probe.binaries.insert("zsign".into(), None);
        probe.inotify_max_user_instances = Some(1024);
        probe.udmabuf_rw = Some(false);
        probe.swaps = Some(LinuxSwapSummary::default());
        probe.running_x86sim_processes = vec![
            RunningX86SimProcess {
                pid: 100,
                role: "serve".into(),
                version: "0.18.0".into(),
            },
            RunningX86SimProcess {
                pid: 101,
                role: "sim".into(),
                version: "0.18.0".into(),
            },
            RunningX86SimProcess {
                pid: 102,
                role: "sim".into(),
                version: "0.18.0".into(),
            },
            RunningX86SimProcess {
                pid: 103,
                role: "sim".into(),
                version: "0.20.0".into(),
            },
        ];

        let rep = evaluate_host_preflight(&cfg, false, &probe);
        assert_eq!(rep.required_failures, 0);
        assert!(rep.has_issues());

        let zsign = rep.checks.iter().find(|c| c.id == "tool.zsign").unwrap();
        assert_eq!(zsign.status, PreflightStatus::Missing);
        assert_eq!(zsign.fix_tool_id.as_deref(), Some("zsign"));
        assert!(zsign.remediation.as_deref().unwrap().contains("zsign"));
        assert!(rep.missing_fixable_tool_ids().contains(&"zsign"));

        let inotify = rep
            .checks
            .iter()
            .find(|c| c.id == "host.inotify_instances")
            .unwrap();
        assert_eq!(inotify.status, PreflightStatus::Warn);
        assert!(
            inotify
                .remediation
                .as_deref()
                .unwrap()
                .contains("fs.inotify.max_user_instances=8192")
        );

        let drift = rep
            .checks
            .iter()
            .find(|c| c.id == "runtime.x86sim_drift")
            .unwrap();
        assert_eq!(drift.status, PreflightStatus::Warn);
        assert!(drift.current.contains("3 older process(es)"));
        assert!(drift.current.contains("0.18.0 (1 serve, 2 sim)"));
        assert!(drift.current.contains("1 up-to-date"));
    }

    #[test]
    fn flags_required_failures_when_configured_lane_binaries_or_kvm_missing() {
        let cfg = full_linux_config();
        let mut probe = linux_probe_base();
        probe.binaries.insert("x86sim".into(), None);
        probe.binaries.insert("agent-iphone".into(), None);
        probe.binaries.insert("ssh".into(), None);
        probe.binaries.insert("docker".into(), None);
        probe.kvm_rw = Some(false);

        let rep = evaluate_host_preflight(&cfg, false, &probe);
        assert_eq!(rep.required_failures, 5);
        assert!(rep.has_required_failures());
    }

    #[test]
    fn parses_x86sim_scope_names_and_proc_stat_age() {
        assert_eq!(
            parse_x86sim_scope_pid("x86sim-1247729.scope"),
            Some(1247729)
        );
        assert_eq!(
            parse_x86sim_scope_pid("x86sim-mtlvk-444447-782267.scope"),
            None
        );
        assert_eq!(
            parse_x86sim_scope_pid("x86sim-serve-90294c38.service"),
            None
        );
        assert_eq!(parse_x86sim_scope_pid("x86sim-.scope"), None);

        // Field 2 `(comm)` contains spaces + nested parens; field 22 (starttime) = 100_000 ticks (1000s at 100Hz).
        let stat =
            "3116494 (x86sim (boot)) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 100000 0 0";
        assert_eq!(compute_process_age_secs(stat, 2500.5, 100), Some(1500));
        assert_eq!(compute_process_age_secs(stat, 500.0, 100), Some(0));
    }

    #[test]
    fn flags_orphan_and_stuck_starting_x86sim_scopes_and_surfaces_host_fix_plan() {
        let cfg = full_linux_config();
        let mut probe = linux_probe_base();
        probe.x86sim_scopes = vec![
            X86SimScopeInspection {
                scope_name: "x86sim-1247729.scope".into(),
                scope_pid: 1247729,
                proc_count: 1,
                has_runtime_proc: false,
                has_guest_boot_proc: false,
                launcher_age_secs: None,
                sample_comms: vec!["sleep".into()],
            },
            X86SimScopeInspection {
                scope_name: "x86sim-3116494.scope".into(),
                scope_pid: 3116494,
                proc_count: 14,
                has_runtime_proc: true,
                has_guest_boot_proc: false,
                launcher_age_secs: Some(241_980),
                sample_comms: vec!["x86sim-boot".into(), "darlingserver".into(), "mldr".into()],
            },
            // Freshly booting simulator (30s old) must NOT be flagged as stuck.
            X86SimScopeInspection {
                scope_name: "x86sim-9999999.scope".into(),
                scope_pid: 9999999,
                proc_count: 10,
                has_runtime_proc: true,
                has_guest_boot_proc: false,
                launcher_age_secs: Some(30),
                sample_comms: vec!["x86sim-boot".into(), "darlingserver".into()],
            },
        ];

        let rep = evaluate_host_preflight(&cfg, false, &probe);
        assert_eq!(rep.warn_count, 2);

        let orphan = rep
            .checks
            .iter()
            .find(|c| c.id == "runtime.x86sim_orphan_scopes")
            .expect("orphan scope warning");
        assert_eq!(orphan.status, PreflightStatus::Warn);
        assert!(orphan.current.contains("x86sim-1247729.scope"));
        assert!(
            orphan
                .remediation
                .as_deref()
                .unwrap()
                .contains("systemctl --user stop x86sim-1247729.scope")
        );

        let stuck = rep
            .checks
            .iter()
            .find(|c| c.id == "runtime.x86sim_stuck_scopes")
            .expect("stuck scope warning");
        assert_eq!(stuck.status, PreflightStatus::Warn);
        assert!(stuck.current.contains("x86sim-3116494.scope"));
        assert!(!stuck.current.contains("x86sim-9999999.scope"));
        assert!(
            stuck
                .remediation
                .as_deref()
                .unwrap()
                .contains("systemctl --user stop x86sim-3116494.scope")
        );

        let host_fixes = rep.host_remediation_actions();
        assert_eq!(host_fixes.len(), 2);
        assert!(
            host_fixes
                .iter()
                .any(|h| h.check_id == "runtime.x86sim_orphan_scopes")
        );
        assert!(
            host_fixes
                .iter()
                .any(|h| h.check_id == "runtime.x86sim_stuck_scopes")
        );
    }

    #[test]
    fn v015_preflight_checks_x86sim_020_advisory_jetsam_coresim_xtool_and_mitmdump() {
        let cfg = full_linux_config();
        let mut probe = linux_probe_base();
        probe.x86sim_installed_version = Some(X86SimVersion::new(0, 19, 1, None));
        probe.running_x86sim_processes = vec![];
        probe.xtool_version = Some("xtool 2.0.0-beta.5".into());
        probe.mitmdump_version_output = Some("Mitmproxy: 8.1.1".into());

        let rep = evaluate_host_preflight(&cfg, false, &probe);
        let ver_check = rep
            .checks
            .iter()
            .find(|c| c.id == "runtime.x86sim_version")
            .unwrap();
        assert_eq!(ver_check.status, PreflightStatus::Warn);
        assert_eq!(ver_check.severity, PreflightSeverity::Optional);
        assert!(ver_check.impact.as_deref().unwrap().contains("#910"));
        assert!(
            ver_check
                .impact
                .as_deref()
                .unwrap()
                .contains("darlingserver#17")
        );

        let rsvg_check = rep
            .checks
            .iter()
            .find(|c| c.id == "tool.xtool_rsvg_convert")
            .unwrap();
        assert_eq!(rsvg_check.status, PreflightStatus::Missing);
        assert!(
            rsvg_check
                .remediation
                .as_deref()
                .unwrap()
                .contains("librsvg2-tools")
        );

        let mitm_check = rep
            .checks
            .iter()
            .find(|c| c.id == "tool.mitmdump_version")
            .unwrap();
        assert_eq!(mitm_check.status, PreflightStatus::Warn);
        assert!(
            mitm_check
                .impact
                .as_deref()
                .unwrap()
                .contains("CVE-2026-111497")
        );
        assert!(
            mitm_check
                .remediation
                .as_deref()
                .unwrap()
                .contains("mitmproxy>=12.3.2")
        );

        // Stale jetsam marks skipped on x86sim >= 0.20.0 (#859)
        let v19 = X86SimVersion::new(0, 19, 1, None);
        let v20 = X86SimVersion::new(0, 20, 0, None);
        assert!(should_warn_stale_jetsam_marks(Some(&v19), 5));
        assert!(format_stale_jetsam_mark_diagnostic(Some(&v19), 5).is_some());
        assert!(!should_warn_stale_jetsam_marks(Some(&v20), 5));
        assert!(format_stale_jetsam_mark_diagnostic(Some(&v20), 5).is_none());

        // macOS Xcode 27.3 CoreSimulator permissions
        let ok_perm = check_macos_coresimulator_permissions(0, "wheel", 0o40755);
        assert_eq!(ok_perm.status, PreflightStatus::Ok);
        let bad_perm = check_macos_coresimulator_permissions(0, "daemon", 0o775);
        assert_eq!(bad_perm.status, PreflightStatus::Warn);
        assert!(bad_perm.current.contains("daemon"));
        assert!(
            bad_perm
                .remediation
                .as_deref()
                .unwrap()
                .contains("chown root:wheel")
        );

        // xtool 1.x does not require rsvg-convert
        assert!(check_xtool_rsvg_convert(Some("xtool 1.26.0"), None).is_none());
        // mitmdump 12.3.2 passes
        let mitm_ok = check_mitmdump_version("Mitmproxy: 12.3.2").unwrap();
        assert_eq!(mitm_ok.status, PreflightStatus::Ok);
    }

    #[test]
    fn paron_preflight_reports_ready_partial_warn_and_optional_missing() {
        let cfg = full_linux_config();

        // 1. Ready state with both SDKs
        let probe_ready = linux_probe_base();
        let rep_ready = evaluate_host_preflight(&cfg, false, &probe_ready);
        let p_ready = rep_ready
            .checks
            .iter()
            .find(|c| c.id == "tool.paron")
            .unwrap();
        assert_eq!(p_ready.severity, PreflightSeverity::Optional);
        assert_eq!(p_ready.status, PreflightStatus::Ok);
        assert!(p_ready.current.contains("iPhoneSimulator"));
        assert!(p_ready.current.contains("iPhoneOS"));

        // 2. Installed binary but missing SDKs -> Warn (never a required failure)
        let mut probe_partial = linux_probe_base();
        probe_partial.paron_readiness = Some(ParonReadiness {
            binary_path: Some("/home/u/.local/bin/paron".into()),
            has_swift_build: true,
            has_iphone_simulator_sdk: false,
            has_iphoneos_sdk: false,
            ..Default::default()
        });
        let rep_partial = evaluate_host_preflight(&cfg, false, &probe_partial);
        assert_eq!(rep_partial.required_failures, 0);
        let p_partial = rep_partial
            .checks
            .iter()
            .find(|c| c.id == "tool.paron")
            .unwrap();
        assert_eq!(p_partial.status, PreflightStatus::Warn);
        assert!(p_partial.current.contains("prepared iOS SDK"));
        assert!(
            p_partial
                .remediation
                .as_deref()
                .unwrap()
                .contains("paron sdk prepare")
        );

        // 3. Missing binary -> Optional Missing (never breaks required_failures)
        let mut probe_missing = linux_probe_base();
        probe_missing.binaries.insert("paron".into(), None);
        probe_missing.paron_readiness = Some(ParonReadiness::default());
        let rep_missing = evaluate_host_preflight(&cfg, false, &probe_missing);
        assert_eq!(rep_missing.required_failures, 0);
        let p_missing = rep_missing
            .checks
            .iter()
            .find(|c| c.id == "tool.paron")
            .unwrap();
        assert_eq!(p_missing.status, PreflightStatus::Missing);
        assert_eq!(p_missing.severity, PreflightSeverity::Optional);

        // 4. Filesystem detection via detect_paron_readiness_with
        let root = std::env::temp_dir().join(format!("iosmux-paron-probe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let bin_dir = root.join("bin");
        let swb_dir = root.join("lib/paron/swift-build");
        let sim_sdk = root.join("share/paron/sdks/iPhoneSimulator.sdk");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&swb_dir).unwrap();
        std::fs::create_dir_all(&sim_sdk).unwrap();
        let paron_bin = bin_dir.join("paron");
        std::fs::write(&paron_bin, "").unwrap();
        std::fs::write(swb_dir.join("swbuild"), "").unwrap();
        std::fs::write(sim_sdk.join("SDKSettings.json"), "{}").unwrap();

        let detected = detect_paron_readiness_with_cache(
            Some(&paron_bin.display().to_string()),
            None,
            None,
            None,
            Some(&root.join("share")),
            Some(&root.join("cache")),
            None,
        );
        assert!(detected.has_swift_build);
        assert!(detected.ready_for_sdk("iphonesimulator"));
        assert!(!detected.ready_for_sdk("iphoneos"));
        assert!(detected.is_ready());
        assert!(!detected.cache_warm);

        let paron_cache = root.join("cache/paron");
        std::fs::create_dir_all(&paron_cache).unwrap();
        std::fs::write(paron_cache.join("sdk.pcm"), "warm").unwrap();
        let detected_warm = detect_paron_readiness_with_cache(
            Some(&paron_bin.display().to_string()),
            None,
            None,
            None,
            Some(&root.join("share")),
            Some(&root.join("cache")),
            None,
        );
        assert!(detected_warm.cache_warm);
        let _ = std::fs::remove_dir_all(&root);
    }
}
