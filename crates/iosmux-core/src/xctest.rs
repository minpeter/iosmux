//! `xcodebuild test-without-building` shard planner and command builder for
//! parallel execution across `sim` destinations with host 2-Phase lock awareness.

use serde::{Deserialize, Serialize};

use crate::error::{IosmuxError, Result};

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
    let mut shards: Vec<XctestShardSpec> = destinations
        .iter()
        .map(|(id, udid)| XctestShardSpec {
            device_id: id.clone(),
            udid: udid.clone(),
            xctestrun_path: xctestrun_path.to_string(),
            only_testing: Vec::new(),
            result_bundle_path: result_dir.map(|d| format!("{d}/{id}.xcresult")),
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

/// Parse `Executed N tests, with M failures` lines from `xcodebuild` output.
///
/// `xcodebuild` emits `Executed ...` summaries at every nesting level (individual test classes,
/// `.xctest` bundles, and outer `All tests` / `Selected tests` suites). To avoid 2x–3x double
/// counting, prefer `All tests` / `Selected tests` summaries when present, then `.xctest`
/// bundle summaries, and fall back to summing all `Executed` lines only when no outer suite
/// summary exists.
pub fn parse_xctest_counts(output: &str) -> (usize, usize) {
    let mut top_run = 0usize;
    let mut top_fail = 0usize;
    let mut saw_top = false;

    let mut bundle_run = 0usize;
    let mut bundle_fail = 0usize;
    let mut saw_bundle = false;

    let mut all_run = 0usize;
    let mut all_fail = 0usize;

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

    if saw_top {
        (top_run, top_fail)
    } else if saw_bundle {
        (bundle_run, bundle_fail)
    } else {
        (all_run, all_fail)
    }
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
}
