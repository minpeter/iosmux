//! `xcodebuild test-without-building` shard planner and command builder for
//! parallel execution across `sim` destinations with host 2-Phase lock awareness.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{IosmuxError, Result};

static XCTEST_RUN_NONCE: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XctestShardSpec {
    pub device_id: String,
    pub udid: String,
    pub xctestrun_path: String,
    pub only_testing: Vec<String>,
    pub result_bundle_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XctestShardReport {
    pub device_id: String,
    pub udid: String,
    pub passed: bool,
    pub tests_run: usize,
    pub failures: usize,
    pub elapsed_ms: u64,
    pub command: String,
    pub summary: String,
}

/// Distribute `test_targets` round-robin across `(device_id, udid)` destinations.
/// If `test_targets` is empty, each destination runs the full `.xctestrun` suite.
pub fn plan_xctest_shards(
    destinations: &[(String, String)],
    xctestrun_path: &str,
    test_targets: &[String],
    result_dir: Option<&str>,
) -> Result<Vec<XctestShardSpec>> {
    if destinations.is_empty() {
        return Err(IosmuxError::Config(
            "xctest sharding requires at least one simulator destination".into(),
        ));
    }
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let nonce = XCTEST_RUN_NONCE.fetch_add(1, Ordering::Relaxed);
    let run_id = format!("{ts_ms}-{}-{nonce}", std::process::id());

    let mut shards: Vec<XctestShardSpec> = destinations
        .iter()
        .map(|(id, udid)| {
            let safe_id = crate::sanitize_device_id_for_path(id);
            XctestShardSpec {
                device_id: id.clone(),
                udid: udid.clone(),
                xctestrun_path: xctestrun_path.to_string(),
                only_testing: Vec::new(),
                result_bundle_path: result_dir
                    .map(|d| format!("{}/{safe_id}-{run_id}.xcresult", d.trim_end_matches('/'))),
            }
        })
        .collect();

    let shard_count = shards.len();
    for (idx, target) in test_targets.iter().enumerate() {
        shards[idx % shard_count].only_testing.push(target.clone());
    }
    Ok(shards)
}

/// Build the shell-escaped `xcodebuild test-without-building` command for one shard.
pub fn build_xctest_command(shard: &XctestShardSpec) -> String {
    let mut parts = vec![
        "xcodebuild".to_string(),
        "test-without-building".to_string(),
        "-xctestrun".to_string(),
        sh_q(&shard.xctestrun_path),
        "-destination".to_string(),
        sh_q(&format!("id={}", shard.udid)),
    ];
    for t in &shard.only_testing {
        parts.push(format!("-only-testing:{}", sh_q(t)));
    }
    if let Some(ref rb) = shard.result_bundle_path {
        parts.push("-resultBundlePath".to_string());
        parts.push(sh_q(rb));
    }
    parts.join(" ")
}

/// Wrap an `xcodebuild` command with a POSIX cleanup trap so that if a remote SSH session
/// drops or times out (`HUP`/`INT`/`TERM`), the remote macOS shell terminates its child
/// `xcodebuild` process and direct descendants without signaling the caller's process group
/// or re-entering the trap handler.
pub fn wrap_xctest_with_cleanup_trap(cmd: &str) -> String {
    format!(
        "_iosmux_xc_pid=\"\"; \
         _iosmux_cleanup() {{ _pid=${{_iosmux_xc_pid:-$!}}; _iosmux_xc_pid=\"\"; if [ -n \"$_pid\" ]; then pkill -TERM -P \"$_pid\" 2>/dev/null || true; kill -TERM \"$_pid\" 2>/dev/null || true; fi; }}; \
         trap 'trap - HUP INT TERM EXIT; _iosmux_cleanup; exit 129' HUP; \
         trap 'trap - HUP INT TERM EXIT; _iosmux_cleanup; exit 130' INT; \
         trap 'trap - HUP INT TERM EXIT; _iosmux_cleanup; exit 143' TERM; \
         trap 'trap - HUP INT TERM EXIT; _iosmux_cleanup' EXIT; \
         ({cmd}) & _iosmux_xc_pid=$!; \
         wait \"$_iosmux_xc_pid\"; _iosmux_rc=$?; _iosmux_xc_pid=\"\"; trap - HUP INT TERM EXIT; exit \"$_iosmux_rc\""
    )
}

/// Build the `xcrun xcresulttool get test-results summary` command for a `.xcresult` bundle.
pub fn build_xcresulttool_summary_command(result_bundle_path: &str) -> String {
    format!(
        "xcrun xcresulttool get test-results summary --path {} --format json",
        sh_q(result_bundle_path)
    )
}

/// Parse `xcrun xcresulttool get test-results summary --path <bundle> --format json` output
/// into `(tests_run, failures)`.
pub fn parse_xcresulttool_summary_json(raw: &str) -> Option<(usize, usize)> {
    let val: Value = serde_json::from_str(raw.trim()).ok()?;
    let failed = val.get("failedTests").and_then(Value::as_u64)?;
    let total = val
        .get("totalTestCount")
        .and_then(Value::as_u64)
        .or_else(|| {
            let passed = val.get("passedTests").and_then(Value::as_u64)?;
            let skipped = val.get("skippedTests").and_then(Value::as_u64).unwrap_or(0);
            Some(passed.saturating_add(failed).saturating_add(skipped))
        })?;
    let mut failures = usize::try_from(failed).ok()?;
    if failures == 0
        && val
            .get("result")
            .and_then(Value::as_str)
            .is_some_and(|r| r.eq_ignore_ascii_case("failed"))
    {
        failures = 1;
    }
    Some((usize::try_from(total).ok()?, failures))
}

/// Structured result of evaluating an `xcodebuild` test run (fail-closed on `tests_run == 0`
/// or non-zero exit status).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TestRunSummary {
    pub tests_run: usize,
    pub failures: usize,
    pub passed: bool,
}

/// Evaluate an `xcodebuild` run using `xcresulttool` JSON when available, otherwise dual
/// XCTest + Xcode 16+ Swift Testing stdout parsing. Fails closed whenever `!exit_ok`,
/// `tests_run == 0`, or `failures > 0`.
pub fn parse_test_run_summary(
    output: &str,
    xcresult_json: Option<&str>,
    exit_ok: bool,
) -> TestRunSummary {
    let (tests_run, failures) = xcresult_json
        .and_then(parse_xcresulttool_summary_json)
        .unwrap_or_else(|| parse_xctest_counts(output));
    let passed = exit_ok && tests_run > 0 && failures == 0;
    TestRunSummary {
        tests_run,
        failures,
        passed,
    }
}

/// Parse both legacy XCTest (`Executed N tests, with M failures`) and Xcode 16+ Swift Testing
/// (`Test run with N tests ... passed/failed ... with M issue(s)`) summaries from `xcodebuild`
/// output.
///
/// `xcodebuild` emits `Executed ...` summaries at every nesting level (individual test classes,
/// `.xctest` bundles, and outer `All tests` / `Selected tests` suites). To avoid 2x–3x double
/// counting, prefer `All tests` / `Selected tests` summaries when present, then `.xctest`
/// bundle summaries, and fall back to summing all `Executed` lines only when no outer suite
/// summary exists. Swift Testing summary lines (`Test run with N tests ...`) are summed
/// alongside XCTest counts to support mixed suites.
pub fn parse_xctest_counts(output: &str) -> (usize, usize) {
    let mut top_run = 0usize;
    let mut top_fail = 0usize;
    let mut saw_top = false;

    let mut bundle_run = 0usize;
    let mut bundle_fail = 0usize;
    let mut saw_bundle = false;

    let mut all_run = 0usize;
    let mut all_fail = 0usize;

    let mut swift_testing_run = 0usize;
    let mut swift_testing_fail = 0usize;

    let mut pending_suite: Option<String> = None;

    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Test Suite '")
            && let Some(end_quote) = rest.find('\'')
        {
            let suite_name = &rest[..end_quote];
            let after = &rest[end_quote + 1..];
            if after.contains(" passed") || after.contains(" failed") {
                pending_suite = Some(suite_name.to_string());
            } else if after.contains(" started") {
                pending_suite = None;
            }
            continue;
        }

        // Xcode 16+ Swift Testing summary:
        //   "✔ Test run with 12 tests in 3 suites passed after 1.42 seconds."
        //   "✘ Test run with 12 tests in 3 suites failed after 1.80 seconds with 2 issues."
        //   "✘ Test run with 1 test failed after 0.12 seconds with 1 issue."
        if let Some(idx) = line.find("Test run with ") {
            let rest = &line[idx + "Test run with ".len()..];
            if let Some(run) = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<usize>().ok())
                && (rest.contains(" passed") || rest.contains(" failed"))
            {
                swift_testing_run += run;
                if let Some(fail_idx) = rest.find(" failed") {
                    let after_failed = &rest[fail_idx + " failed".len()..];
                    let issues = after_failed
                        .find("with ")
                        .and_then(|wi| after_failed[wi + "with ".len()..].split_whitespace().next())
                        .and_then(|s| s.parse::<usize>().ok())
                        .unwrap_or(1);
                    swift_testing_fail += issues.max(1);
                }
            }
            continue;
        }

        if let Some(idx) = line.find("Executed ") {
            let rest = &line[idx + "Executed ".len()..];
            let Some(run) = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<usize>().ok())
            else {
                continue;
            };
            let fail = rest
                .find("with ")
                .and_then(|fi| rest[fi + "with ".len()..].split_whitespace().next())
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(0);

            all_run += run;
            all_fail += fail;

            if let Some(suite) = pending_suite.take() {
                if suite.eq_ignore_ascii_case("All tests")
                    || suite.eq_ignore_ascii_case("Selected tests")
                {
                    saw_top = true;
                    top_run += run;
                    top_fail += fail;
                } else if suite.ends_with(".xctest") {
                    saw_bundle = true;
                    bundle_run += run;
                    bundle_fail += fail;
                }
            }
        }
    }

    let (xc_run, xc_fail) = if saw_top {
        (top_run, top_fail)
    } else if saw_bundle {
        (bundle_run, bundle_fail)
    } else {
        (all_run, all_fail)
    };
    (xc_run + swift_testing_run, xc_fail + swift_testing_fail)
}

fn sh_q(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shards_targets_round_robin_and_parses_counts() {
        let dests = vec![
            ("sim-iphone".into(), "UDID-1".into()),
            ("sim-ipad".into(), "UDID-2".into()),
        ];
        let targets = vec![
            "AppUITests/LoginTests".into(),
            "AppUITests/FeedTests".into(),
            "AppUITests/SettingsTests".into(),
        ];
        let shards =
            plan_xctest_shards(&dests, "/tmp/App.xctestrun", &targets, Some("/tmp/res")).unwrap();
        assert_eq!(shards.len(), 2);
        assert_eq!(shards[0].only_testing.len(), 2);
        assert_eq!(shards[1].only_testing.len(), 1);
        let cmd = build_xctest_command(&shards[0]);
        assert!(cmd.contains("xcodebuild test-without-building"));
        assert!(cmd.contains("-destination 'id=UDID-1'"));
        assert!(cmd.contains("-only-testing:'AppUITests/LoginTests'"));

        let sample = "Test Suite 'All tests' passed.\n\t Executed 14 tests, with 1 failure (0 unexpected) in 12.4s\n";
        assert_eq!(parse_xctest_counts(sample), (14, 1));
    }

    #[test]
    fn parse_xctest_counts_does_not_double_count_nested_suites() {
        let nested = r#"
Test Suite 'All tests' started at 2026-12-24 10:00:00.000.
Test Suite 'AppUITests.xctest' started at 2026-12-24 10:00:00.001.
Test Suite 'LoginTests' started at 2026-12-24 10:00:00.002.
Test Suite 'LoginTests' passed at 2026-12-24 10:00:02.000.
	 Executed 2 tests, with 0 failures (0 unexpected) in 1.99 (2.00) seconds
Test Suite 'FeedTests' started at 2026-12-24 10:00:02.001.
Test Suite 'FeedTests' failed at 2026-12-24 10:00:06.000.
	 Executed 3 tests, with 1 failure (0 unexpected) in 3.90 (4.00) seconds
Test Suite 'AppUITests.xctest' failed at 2026-12-24 10:00:06.001.
	 Executed 5 tests, with 1 failure (0 unexpected) in 5.89 (6.00) seconds
Test Suite 'All tests' failed at 2026-12-24 10:00:06.002.
	 Executed 5 tests, with 1 failure (0 unexpected) in 5.89 (6.02) seconds
"#;
        assert_eq!(parse_xctest_counts(nested), (5, 1));

        // Selected tests (used by `-only-testing:`)
        let selected = "Test Suite 'LoginTests' passed.\n\t Executed 2 tests, with 0 failures in 1s\nTest Suite 'Selected tests' passed.\n\t Executed 2 tests, with 0 failures in 1s\n";
        assert_eq!(parse_xctest_counts(selected), (2, 0));

        // Fallback when only class suites are present (no outer summary)
        let classes_only = "Test Suite 'LoginTests' passed.\n\t Executed 2 tests, with 0 failures in 1s\nTest Suite 'FeedTests' failed.\n\t Executed 3 tests, with 1 failure in 2s\n";
        assert_eq!(parse_xctest_counts(classes_only), (5, 1));
    }

    #[test]
    fn parses_swift_testing_xcresulttool_json_and_fails_closed_on_zero_tests() {
        let st_pass = "◇ Test run started.\n✔ Test \"loginFlow\" passed after 0.12 seconds.\n✔ Test run with 12 tests in 3 suites passed after 1.42 seconds.\n";
        assert_eq!(parse_xctest_counts(st_pass), (12, 0));
        let s1 = parse_test_run_summary(st_pass, None, true);
        assert_eq!(
            s1,
            TestRunSummary {
                tests_run: 12,
                failures: 0,
                passed: true
            }
        );

        let st_fail = "◇ Test run started.\n✘ Test \"checkout\" failed.\n✘ Test run with 12 tests in 3 suites failed after 1.80 seconds with 2 issues.\n";
        assert_eq!(parse_xctest_counts(st_fail), (12, 2));
        let s2 = parse_test_run_summary(st_fail, None, false);
        assert!(!s2.passed);

        // 0 tests matched (`-only-testing` typo) with exit 0 MUST fail closed!
        let zero_tests =
            "Test Suite 'Selected tests' started at 2026-12-28.\n** TEST EXECUTE SUCCEEDED **\n";
        let s3 = parse_test_run_summary(zero_tests, None, true);
        assert_eq!(s3.tests_run, 0);
        assert!(!s3.passed, "0 executed tests must never report passed=true");

        // xcresulttool summary JSON takes precedence and catches Failed status.
        let xcr_ok = r#"{"totalTestCount":8,"passedTests":8,"failedTests":0,"skippedTests":0,"result":"Passed"}"#;
        assert_eq!(parse_xcresulttool_summary_json(xcr_ok), Some((8, 0)));
        let s4 = parse_test_run_summary("", Some(xcr_ok), true);
        assert_eq!(
            s4,
            TestRunSummary {
                tests_run: 8,
                failures: 0,
                passed: true
            }
        );

        let xcr_fail_result =
            r#"{"totalTestCount":4,"passedTests":4,"failedTests":0,"result":"Failed"}"#;
        assert_eq!(
            parse_xcresulttool_summary_json(xcr_fail_result),
            Some((4, 1))
        );
    }

    #[test]
    fn plan_xctest_shards_assigns_unique_xcresult_paths_and_wraps_cleanup_trap() {
        let dests = vec![("sim-iphone".into(), "UDID-1".into())];
        let run1 = plan_xctest_shards(&dests, "/tmp/App.xctestrun", &[], Some("/tmp/res")).unwrap();
        let run2 = plan_xctest_shards(&dests, "/tmp/App.xctestrun", &[], Some("/tmp/res")).unwrap();
        let p1 = run1[0].result_bundle_path.as_deref().unwrap();
        let p2 = run2[0].result_bundle_path.as_deref().unwrap();
        assert_ne!(p1, p2, "concurrent runs must not collide on .xcresult path");
        assert!(p1.starts_with("/tmp/res/sim-iphone-"));
        assert!(p1.ends_with(".xcresult"));

        let wrapped = wrap_xctest_with_cleanup_trap("xcodebuild test-without-building");
        assert!(wrapped.contains("_iosmux_cleanup()"));
        assert!(
            wrapped.contains("trap 'trap - HUP INT TERM EXIT; _iosmux_cleanup; exit 143' TERM")
        );
        assert!(wrapped.contains("pkill -TERM -P \"$_pid\""));
        assert!(wrapped.contains("kill -TERM \"$_pid\""));
        assert!(
            !wrapped.contains("-$$"),
            "cleanup trap must not blindly signal the caller process group (-$$)"
        );
    }

    #[cfg(unix)]
    #[test]
    fn wrap_xctest_with_cleanup_trap_preserves_exit_codes_and_cleans_up_on_sigterm() {
        let ok_script = wrap_xctest_with_cleanup_trap("echo ok; exit 0");
        let ok_out = std::process::Command::new("sh")
            .args(["-c", &ok_script])
            .output()
            .unwrap();
        assert_eq!(ok_out.status.code(), Some(0));
        assert_eq!(String::from_utf8_lossy(&ok_out.stdout).trim(), "ok");

        let fail_script = wrap_xctest_with_cleanup_trap("exit 65");
        let fail_out = std::process::Command::new("sh")
            .args(["-c", &fail_script])
            .output()
            .unwrap();
        assert_eq!(fail_out.status.code(), Some(65));

        // Verify SIGTERM disarms trap cleanly, terminates the child + descendant, and does not
        // kill the caller process group.
        let pid_file =
            std::env::temp_dir().join(format!("iosmux-xctest-trap-pid-{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&pid_file);
        let cmd = format!(
            "sh -c 'echo $$ > {}; exec sleep 30'",
            sh_q(&pid_file.to_string_lossy())
        );
        let wrapped = wrap_xctest_with_cleanup_trap(&cmd);

        let mut child = std::process::Command::new("sh")
            .args(["-c", &wrapped])
            .spawn()
            .unwrap();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let descendant_pid: i32 = loop {
            if let Ok(raw) = std::fs::read_to_string(&pid_file)
                && let Ok(pid) = raw.trim().parse::<i32>()
                && pid > 0
            {
                break pid;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for wrapped child to write pid file"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        };

        // Send SIGTERM to the wrapper shell.
        unsafe {
            libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
        }
        let status = child.wait().unwrap();
        assert!(
            !status.success(),
            "wrapper shell should exit non-zero after SIGTERM"
        );

        // Descendant sleep process must be terminated promptly by the trap handler.
        let dead_deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        let mut descendant_dead = false;
        while std::time::Instant::now() < dead_deadline {
            let alive = unsafe { libc::kill(descendant_pid, 0) } == 0;
            if !alive {
                descendant_dead = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        if !descendant_dead {
            unsafe {
                libc::kill(descendant_pid, libc::SIGKILL);
            }
        }
        let _ = std::fs::remove_file(&pid_file);
        assert!(
            descendant_dead,
            "trap handler must terminate descendant process {descendant_pid}"
        );
    }
}
