//! Zero-dependency simulator host stability guards & diagnostics:
//! - Pre-boot free RAM headroom gate (`MIN_FREE_PCT`) for macOS (`vm_stat`/`sysctl`) and Linux (`/proc/meminfo`)
//! - `dyld_shared_cache` presence & sharing health check (`iosmux doctor`)
//! - Post-failure simulator log analyzer diagnosing missing/disabled daemons (`simslim_except` / `x86sim --needs`)

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

/// Default minimum percentage of free/available host RAM required before cold-booting a simulator.
pub const DEFAULT_MIN_FREE_RAM_PCT: u8 = 15;

/// Lightweight macOS shell snippet to collect total RAM + `vm_stat` page counts in a single exec.
pub const MACOS_MEMORY_PROBE_SHELL: &str =
    "sysctl -n hw.memsize 2>/dev/null || true; vm_stat 2>/dev/null || true";

/// Lightweight macOS shell snippet to check CoreSimulator `dyld_shared_cache` files and optional `simslim measure` warnings.
pub const MACOS_DYLD_CACHE_PROBE_SHELL: &str = "\
cache_files=$(find \"$HOME/Library/Developer/CoreSimulator/Caches/dyld\" /Library/Developer/CoreSimulator/Caches/dyld -maxdepth 4 \\( -name '*.dylddata' -o -name 'dyld_sim_shared_cache*' \\) 2>/dev/null | head -n 5); \
if [ -n \"$cache_files\" ]; then echo \"DYLD_CACHE_FILES=present\"; else echo \"DYLD_CACHE_FILES=missing\"; fi; \
if command -v simslim >/dev/null 2>&1; then simslim measure 2>&1 | grep -Ei 'dyld|shared.?cache|unshared|10x|warn' | head -n 4 || true; fi";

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

/// Analyze combined output of [`MACOS_DYLD_CACHE_PROBE_SHELL`] (or `simslim measure`) for missing/unshared `dyld_shared_cache`.
pub fn analyze_dyld_shared_cache_probe(probe_stdout: &str) -> DyldCacheHealth {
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
        mentions_dyld && bad_signal && !line.starts_with("dyld_cache_files=")
    });

    if explicit_missing || measure_warns_unshared {
        let detail = if measure_warns_unshared {
            "unshared/missing dyld_shared_cache reported by simslim measure".to_string()
        } else {
            "no dyld_shared_cache map found in CoreSimulator/Caches/dyld".to_string()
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
    /// Whether this group may safely be added to `simslim_except` (false for `photos` on 16GB VMs).
    allow_simslim_except: bool,
    patterns: &'static [&'static str],
    remediation: &'static str,
}

const DAEMON_SIGNATURE_RULES: &[DaemonSignatureRule] = &[
    DaemonSignatureRule {
        service_group: "store",
        x86sim_need: None,
        allow_simslim_except: true,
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
        allow_simslim_except: true,
        patterns: &[
            "com.apple.apsd",
            "com.apple.usernoted",
            "usernoted",
            "unerrordomain",
            "apsd",
        ],
        remediation: "Add `\"push\"` to `simslim_except` for UserNotifications / push delivery.",
    },
    DaemonSignatureRule {
        service_group: "location",
        x86sim_need: Some("location"),
        allow_simslim_except: true,
        patterns: &[
            "com.apple.locationd",
            "locationd",
            "kclerrordomain",
            "corelocation",
        ],
        remediation: "Add `\"location\"` to `simslim_except` (or pass `--needs location` on x86sim pool).",
    },
    DaemonSignatureRule {
        service_group: "web",
        x86sim_need: Some("safari"),
        allow_simslim_except: true,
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
        allow_simslim_except: true,
        patterns: &["com.apple.chrono", "chronod", "widgetkit", "activitykit"],
        remediation: "Add `\"widgets\"` to `simslim_except` for WidgetKit / Live Activities (`chronod`).",
    },
    DaemonSignatureRule {
        service_group: "icloud",
        x86sim_need: None,
        allow_simslim_except: true,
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
        allow_simslim_except: true,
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
        allow_simslim_except: false,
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
        allow_simslim_except: true,
        patterns: &["siriknowledged", "com.apple.siri", "inintent", "sirikit"],
        remediation: "Add `\"siri\"` to `simslim_except` if testing SiriKit / AppIntents.",
    },
    DaemonSignatureRule {
        service_group: "maps",
        x86sim_need: Some("maps"),
        allow_simslim_except: true,
        patterns: &["com.apple.geod", "geoerrordomain", "mkerrordomain"],
        remediation: "Add `\"maps\"` to `simslim_except` (or `--needs maps` on x86sim pool) for MapKit / GeoServices.",
    },
    DaemonSignatureRule {
        service_group: "assets",
        x86sim_need: Some("assets"),
        allow_simslim_except: false,
        patterns: &["com.apple.mobileassetd", "mobileassetd", "aserrordomain"],
        remediation: "Pass `--needs assets` on x86sim pool or keep asset daemons enabled for MobileAsset downloads.",
    },
    DaemonSignatureRule {
        service_group: "bgtask",
        x86sim_need: Some("bgtask"),
        allow_simslim_except: false,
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
                if rule.allow_simslim_except && !existing_except.contains(rule.service_group) {
                    rec_except.push(rule.service_group.to_string());
                }
                if let Some(need) = rule.x86sim_need {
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
}
