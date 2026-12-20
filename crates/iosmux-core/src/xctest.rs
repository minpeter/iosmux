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
pub fn parse_xctest_counts(output: &str) -> (usize, usize) {
    let mut total_run = 0usize;
    let mut total_fail = 0usize;
    for line in output.lines() {
        if let Some(idx) = line.find("Executed ") {
            let rest = &line[idx + "Executed ".len()..];
            let run = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(0);
            let fail = rest
                .find("with ")
                .and_then(|fi| rest[fi + "with ".len()..].split_whitespace().next())
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(0);
            total_run += run;
            total_fail += fail;
        }
    }
    (total_run, total_fail)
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
}
