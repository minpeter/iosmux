use std::cmp::Ordering;
use std::ffi::OsStr;
use std::fmt;
use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// Minimum `x86sim` release that ships the cross-PID-namespace `O_EXCL` random-suffixed
/// temp-file fix for shared JIT/AOT caches (`x86sim/x86sim#844` + `x86sim/dynarmic#19` / `#851`,
/// closing `x86sim/x86sim#843`).
pub const PIDNS_JITCACHE_FIX_MIN_VERSION: (u64, u64, u64) = (0, 19, 1);

/// Recommended minimum `x86sim` release (`v0.20.0`) shipping LLVM-23 bundled lavapipe (`#910`),
/// `darlingserver#17` OOM fix, iOS 27.3 (`#909`) full-speed support, `-27%` boot CPU, and basic
/// jetsam mark pruning (`#859`).
pub const RECOMMENDED_MIN_VERSION: (u64, u64, u64) = (0, 20, 0);

const VERSION_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Parsed semantic version of an installed `x86sim` binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X86SimVersion {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Option<String>,
}

impl X86SimVersion {
    pub fn new(major: u64, minor: u64, patch: u64, prerelease: Option<String>) -> Self {
        Self {
            major,
            minor,
            patch,
            prerelease,
        }
    }

    /// Returns `true` when this `x86sim` version includes the cross-PID-namespace
    /// `O_EXCL` random-suffixed temp-file fix for shared JIT/AOT cache saves
    /// (`x86sim/x86sim#844` + `x86sim/dynarmic#19` / `#851`, shipped in `v0.19.1`).
    ///
    /// Prereleases of `0.19.1` (e.g. `0.19.1-rc1`, `0.19.1-pre.1`) fail safe (`false`)
    /// because they may predate `#844`/`#851`. A `-dirty` tag on `0.19.1` (as emitted by
    /// extracted AppImage raw launchers when `X86SIM_VERSION` is unset) is treated as `true`.
    pub fn has_pidns_jitcache_tmp_fix(&self) -> bool {
        self.meets_floor(PIDNS_JITCACHE_FIX_MIN_VERSION)
    }

    /// Returns `true` when this `x86sim` version meets [`RECOMMENDED_MIN_VERSION`] (`>= 0.20.0`),
    /// which ships LLVM-23 lavapipe (`#910`), `darlingserver#17` OOM fix, iOS 27.3 (`#909`),
    /// `-27%` boot CPU, and basic jetsam pruning (`#859`).
    pub fn meets_recommended_min(&self) -> bool {
        self.meets_floor(RECOMMENDED_MIN_VERSION)
    }

    /// Returns `true` when basic jetsam mark pruning (`x86sim#859`, landed in `v0.20.0`) is present.
    pub fn has_basic_jetsam_pruning(&self) -> bool {
        self.meets_recommended_min()
    }

    /// Returns a gentle upgrade advisory when `0.19.1 <= self < 0.20.0`.
    pub fn upgrade_advisory(&self) -> Option<String> {
        if self.has_pidns_jitcache_tmp_fix() && !self.meets_recommended_min() {
            Some(format!(
                "x86sim {self} meets the 0.19.1 safety floor, but upgrading to >= 0.20.0 adds LLVM-23 lavapipe SwiftUI rendering fix (#910), darlingserver#17 OOM fix, iOS 27.3 support (#909), basic jetsam pruning (#859), and -27% boot CPU"
            ))
        } else {
            None
        }
    }

    fn meets_floor(&self, floor: (u64, u64, u64)) -> bool {
        match (self.major, self.minor, self.patch).cmp(&floor) {
            Ordering::Greater => true,
            Ordering::Less => false,
            Ordering::Equal => match self.prerelease.as_deref() {
                None => true,
                Some(pre) => pre.eq_ignore_ascii_case("dirty"),
            },
        }
    }
}

impl fmt::Display for X86SimVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if let Some(pre) = &self.prerelease {
            write!(f, "-{pre}")?;
        }
        Ok(())
    }
}

impl Ord for X86SimVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (&self.prerelease, &other.prerelease) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => a.cmp(b),
            })
    }
}

impl PartialOrd for X86SimVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn parse_semver_token(raw: &str) -> Option<X86SimVersion> {
    if raw.contains('/') || raw.contains('\\') || raw.contains('=') {
        return None;
    }
    let trimmed = raw
        .trim_start_matches(['(', '['])
        .trim_end_matches([',', ')', ']', ';', ':', '.']);
    let trimmed = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    if trimmed.is_empty() {
        return None;
    }
    let without_build = match trimmed.split_once('+') {
        Some((before, build)) => {
            if build.is_empty() {
                return None;
            }
            before
        }
        None => trimmed,
    };
    let (core, prerelease) = match without_build.split_once('-') {
        Some((c, pre)) => {
            if pre.is_empty()
                || !pre
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '.' || ch == '-')
            {
                return None;
            }
            (c, Some(pre.to_string()))
        }
        None => (without_build, None),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some(X86SimVersion {
        major,
        minor,
        patch,
        prerelease,
    })
}

/// Parse an `x86sim --version` output banner or bare semver string (e.g.
/// `"x86Sim 0.19.1 (Darling ..., userns mode)\ndata ..."` or `"0.19.1-rc1"`).
pub fn parse_x86sim_version(raw: &str) -> Option<X86SimVersion> {
    // 1. Prefer an explicit `x86Sim <ver> ...` banner line (handles warning prefixes cleanly).
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut tokens = trimmed.split_whitespace();
        if let Some(first) = tokens.next()
            && first.eq_ignore_ascii_case("x86sim")
            && let Some(ver_tok) = tokens.next()
            && let Some(ver) = parse_semver_token(ver_tok)
        {
            return Some(ver);
        }
    }

    // 2. Fallback: scan tokens on the first non-empty line (for bare `"0.19.1"` / `"v0.19.1-rc1"`).
    let first_line = raw.lines().map(str::trim).find(|l| !l.is_empty())?;
    for token in first_line.split_whitespace() {
        if let Some(ver) = parse_semver_token(token) {
            return Some(ver);
        }
    }
    None
}

/// Decide whether the `#843` shared JIT/AOT autosave safety guard
/// (`X86SIM_A64_JITCACHE_AUTOSAVE=0`, `X86SIM_A64_AOT_LIVE=0`) should be enabled.
///
/// - `explicit = Some(true)`: always enforce the guard.
/// - `explicit = Some(false)`: always disable the guard.
/// - `explicit = None` (auto): enforce on `< 0.19.1` or unparseable/missing version (fail-safe);
///   allow live JIT/AOT autosave on `>= 0.19.1` (`x86sim/x86sim#844` + `x86sim/dynarmic#19`).
pub fn should_disable_shared_jitcache_autosave(
    explicit: Option<bool>,
    detected_version: Option<&X86SimVersion>,
) -> bool {
    match explicit {
        Some(v) => v,
        None => !detected_version.is_some_and(X86SimVersion::has_pidns_jitcache_tmp_fix),
    }
}

/// Probe `<bin> --version` synchronously (bounded by a 3s timeout) and parse the `x86sim` version.
pub fn detect_x86sim_version_with_env(
    bin: &str,
    extra_env: &[(&str, &OsStr)],
) -> Option<X86SimVersion> {
    let mut cmd = Command::new(bin);
    cmd.arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().ok()?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_thread = std::thread::spawn(move || {
        let mut buf = String::new();
        if let Some(mut out) = stdout_pipe {
            let _ = out.read_to_string(&mut buf);
        }
        buf
    });
    let stderr_thread = std::thread::spawn(move || {
        let mut buf = String::new();
        if let Some(mut err) = stderr_pipe {
            let _ = err.read_to_string(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + VERSION_PROBE_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    if !status.success() {
        return None;
    }
    let stdout = stdout_thread.join().unwrap_or_default();
    if let Some(ver) = parse_x86sim_version(&stdout) {
        return Some(ver);
    }
    let stderr = stderr_thread.join().unwrap_or_default();
    parse_x86sim_version(&stderr)
}

/// Cached process-wide probe of default `x86sim --version` (used by `simbox` env construction).
pub fn detect_default_x86sim_version() -> Option<&'static X86SimVersion> {
    static CACHED: OnceLock<Option<X86SimVersion>> = OnceLock::new();
    CACHED
        .get_or_init(|| detect_x86sim_version_with_env("x86sim", &[]))
        .as_ref()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_x86sim_version_banners_and_semver_variants() {
        let v18 = parse_x86sim_version(
            "x86Sim 0.18.0 (Darling 57010625717bcd4a, userns mode)\ndata /home/u/.local/share/x86sim\ncache /home/u/.cache/x86sim\n",
        )
        .expect("0.18.0 banner");
        assert_eq!(v18, X86SimVersion::new(0, 18, 0, None));
        assert!(!v18.has_pidns_jitcache_tmp_fix());

        let v19_0 = parse_x86sim_version("x86Sim 0.19.0 (Darling abc123, userns mode)")
            .expect("0.19.0 banner");
        assert_eq!(v19_0, X86SimVersion::new(0, 19, 0, None));
        assert!(!v19_0.has_pidns_jitcache_tmp_fix());

        let v19_1_rc = parse_x86sim_version("x86Sim 0.19.1-rc1 (Darling abc123, userns mode)")
            .expect("0.19.1-rc1 banner");
        assert_eq!(v19_1_rc, X86SimVersion::new(0, 19, 1, Some("rc1".into())));
        assert!(
            !v19_1_rc.has_pidns_jitcache_tmp_fix(),
            "0.19.1-rc1 must fail safe as < 0.19.1"
        );

        let v19_1 = parse_x86sim_version("x86Sim 0.19.1 (Darling abc123, userns mode)")
            .expect("0.19.1 banner");
        assert_eq!(v19_1, X86SimVersion::new(0, 19, 1, None));
        assert!(v19_1.has_pidns_jitcache_tmp_fix());

        let v19_1_dirty =
            parse_x86sim_version("x86Sim 0.19.1-dirty (checkout)").expect("0.19.1-dirty");
        assert!(v19_1_dirty.has_pidns_jitcache_tmp_fix());

        let v19_2_rc = parse_x86sim_version("v0.19.2-rc1").expect("0.19.2-rc1");
        assert!(v19_2_rc.has_pidns_jitcache_tmp_fix());

        let v20 = parse_x86sim_version("0.20.0").expect("0.20.0");
        assert_eq!(v20, X86SimVersion::new(0, 20, 0, None));
        assert!(v20.has_pidns_jitcache_tmp_fix());

        let with_warn =
            parse_x86sim_version("Warning: experimental\nx86Sim 0.19.1+build7 (Darling def)\n")
                .expect("warning-prefixed banner");
        assert_eq!(with_warn, X86SimVersion::new(0, 19, 1, None));
        assert!(with_warn.has_pidns_jitcache_tmp_fix());
    }

    #[test]
    fn rejects_unparseable_version_outputs() {
        for bad in [
            "",
            "   \n  ",
            "x86Sim dev (checkout)",
            "error: unknown flag --version",
            "0.19",
            "v0.19.1.2",
            "data /home/user/.local/share/x86sim/app/0.19.1/x86sim",
            "0.19.1-",
            "0.19.1+",
        ] {
            assert_eq!(
                parse_x86sim_version(bad),
                None,
                "expected None for unparseable input: {bad:?}"
            );
        }
    }

    #[test]
    fn guard_policy_respects_explicit_overrides_and_version_threshold() {
        let v18 = parse_x86sim_version("0.18.0").unwrap();
        let v19_0 = parse_x86sim_version("0.19.0").unwrap();
        let v19_1_rc = parse_x86sim_version("0.19.1-rc1").unwrap();
        let v19_1 = parse_x86sim_version("0.19.1").unwrap();
        let v20 = parse_x86sim_version("0.20.0").unwrap();

        // Explicit true always guards, even on >= 0.19.1.
        assert!(should_disable_shared_jitcache_autosave(
            Some(true),
            Some(&v19_1)
        ));
        assert!(should_disable_shared_jitcache_autosave(
            Some(true),
            Some(&v20)
        ));
        assert!(should_disable_shared_jitcache_autosave(Some(true), None));

        // Explicit false always disables guard, even on < 0.19.1 or unknown.
        assert!(!should_disable_shared_jitcache_autosave(
            Some(false),
            Some(&v18)
        ));
        assert!(!should_disable_shared_jitcache_autosave(
            Some(false),
            Some(&v19_0)
        ));
        assert!(!should_disable_shared_jitcache_autosave(Some(false), None));

        // Auto (None): guard on < 0.19.1, 0.19.1-rc1, or unparseable; allow on >= 0.19.1.
        assert!(should_disable_shared_jitcache_autosave(None, None));
        assert!(should_disable_shared_jitcache_autosave(None, Some(&v18)));
        assert!(should_disable_shared_jitcache_autosave(None, Some(&v19_0)));
        assert!(should_disable_shared_jitcache_autosave(
            None,
            Some(&v19_1_rc)
        ));
        assert!(!should_disable_shared_jitcache_autosave(None, Some(&v19_1)));
        assert!(!should_disable_shared_jitcache_autosave(None, Some(&v20)));
    }

    #[test]
    fn recommended_min_version_and_upgrade_advisory_cover_020_features() {
        let v19_0 = parse_x86sim_version("0.19.0").unwrap();
        let v19_1 = parse_x86sim_version("0.19.1").unwrap();
        let v20_rc = parse_x86sim_version("0.20.0-rc1").unwrap();
        let v20 = parse_x86sim_version("0.20.0").unwrap();
        let v20_dirty = parse_x86sim_version("0.20.0-dirty").unwrap();

        assert!(!v19_0.meets_recommended_min());
        assert!(v19_0.upgrade_advisory().is_none());

        assert!(!v19_1.meets_recommended_min());
        assert!(!v19_1.has_basic_jetsam_pruning());
        let adv = v19_1.upgrade_advisory().expect("advisory for 0.19.1");
        assert!(adv.contains("#910"));
        assert!(adv.contains("darlingserver#17"));
        assert!(adv.contains("#909"));
        assert!(adv.contains("-27%"));

        assert!(!v20_rc.meets_recommended_min());
        assert!(v20.meets_recommended_min());
        assert!(v20.has_basic_jetsam_pruning());
        assert!(v20.upgrade_advisory().is_none());
        assert!(v20_dirty.meets_recommended_min());
    }

    #[cfg(unix)]
    #[test]
    fn detect_version_drains_large_output_and_requires_success_exit() {
        use std::os::unix::fs::PermissionsExt;

        let dir =
            std::env::temp_dir().join(format!("iosmux-x86sim-ver-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Script writing >100 KiB to stdout (exceeding 64 KiB Linux pipe buffer) before version banner.
        let large_bin = dir.join("large-x86sim");
        std::fs::write(
            &large_bin,
            "#!/bin/sh\nprintf 'x86Sim 0.19.1 (test)\\n'\nhead -c 131072 /dev/zero | tr '\\0' 'a'\nprintf '\\n'\n",
        )
        .unwrap();
        std::fs::set_permissions(&large_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let ver = detect_x86sim_version_with_env(large_bin.to_str().unwrap(), &[]);
        assert_eq!(ver, Some(X86SimVersion::new(0, 19, 1, None)));

        // Non-zero exit must be rejected even if stdout contains a semver-looking string.
        let fail_bin = dir.join("fail-x86sim");
        std::fs::write(&fail_bin, "#!/bin/sh\necho 'x86Sim 0.19.1'\nexit 1\n").unwrap();
        std::fs::set_permissions(&fail_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            detect_x86sim_version_with_env(fail_bin.to_str().unwrap(), &[]),
            None
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
