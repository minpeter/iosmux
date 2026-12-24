//! Fast, zero-network local host, kernel, runtime-drift, and toolchain preflight checks
//! surfaced by `iosmux doctor` (CLI + MCP).
//!
//! All evaluation logic operates on a pure [`HostPreflightProbe`] snapshot so every threshold,
//! OS branch, and remediation hint is deterministically unit-testable without mutating host state.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::config::{HostProviderKind, HostTransport, IosmuxConfig};
use crate::ecosystem::find_binary_in_path;
use crate::sim_guard::{DEFAULT_MIN_FREE_RAM_PCT, HostMemorySnapshot, read_local_linux_memory};
use crate::x86sim_version::{X86SimVersion, detect_x86sim_version_with_env, parse_x86sim_version};

/// Recommended minimum Linux `fs.inotify.max_user_instances` for concurrent `x86sim` pools
/// (each booted simulator uses ~52-70 instances; default 1024 hits `EMFILE` around 17-20 devices).
pub const MIN_RECOMMENDED_INOTIFY_INSTANCES: u64 = 4096;

/// Recommended target value suggested in remediation commands for `fs.inotify.max_user_instances`.
pub const TARGET_INOTIFY_INSTANCES: u64 = 8192;

/// Recommended minimum Linux `fs.inotify.max_user_watches` for concurrent simulators & build watchers.
pub const MIN_RECOMMENDED_INOTIFY_WATCHES: u64 = 65_536;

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
        binaries,
    }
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
                let ok = ver.has_pidns_jitcache_tmp_fix();
                checks.push(PreflightCheck {
                    id: "runtime.x86sim_version".into(),
                    category: PreflightCategory::Runtime,
                    severity: PreflightSeverity::Recommended,
                    status: if ok {
                        PreflightStatus::Ok
                    } else {
                        PreflightStatus::Warn
                    },
                    current: ver.to_string(),
                    requirement: "x86sim >= 0.19.1".into(),
                    impact: (!ok).then(|| {
                        "x86sim < 0.19.1 lacks #844 multi-sim JIT/AOT cache fix (autosave guard forced) and 5x faster PNG capture".into()
                    }),
                    remediation: (!ok).then(|| {
                        "Upgrade x86sim AppImage to >= 0.19.1 from https://github.com/x86sim/x86sim/releases".into()
                    }),
                    fix_tool_id: None,
                });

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
                                "Restart stale x86sim serve (`x86sim serve stop && x86sim serve start`) and older simulators when current sessions are idle".into(),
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
            x86sim_installed_version: Some(X86SimVersion::new(0, 19, 1, None)),
            running_x86sim_processes: vec![RunningX86SimProcess {
                pid: 1001,
                role: "sim".into(),
                version: "0.19.1".into(),
            }],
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
                version: "0.19.1".into(),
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
}
