//! Automated Delta-Debugging (`ddmin`) minimal failing UI flow reproducer (`iosmux shrink`).
//!
//! Given a failing multi-step declarative [`FlowSpec`], iteratively eliminates unrelated
//! steps down to a 1-minimal failing sequence while caching tested subsets to avoid
//! redundant simulator/device replays.

use std::collections::{BTreeMap, HashSet};
use std::future::Future;

use serde::{Deserialize, Serialize};

use crate::driver::IosDriver;
use crate::flow::{FlowRunReport, FlowSpec, FlowStep, render_flow_toml, run_flow};

/// Coarse failure classification used by the `ddmin` oracle to distinguish true
/// bug reproductions from incidental precondition breaks (missing `@eN` target)
/// or infrastructure/transport timeouts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureClass {
    AssertionMismatch,
    StaleRef,
    MissingTarget,
    OccludedTarget,
    Timeout,
    InfraTransport,
    DriverUnsupported,
    CommandError,
}

/// Canonical failure signature extracted from the first failing step of a `FlowRunReport`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailureSignature {
    pub step_op: String,
    pub step_name: String,
    pub class: FailureClass,
    pub detail_key: String,
}

fn normalize_failure_detail_key(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    let collapsed: String = trimmed.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.chars().take(120).collect()
}

/// Extract a deterministic [`FailureSignature`] from the first failing step of a [`FlowRunReport`].
pub fn classify_failure_signature(report: &FlowRunReport) -> Option<FailureSignature> {
    let failed = report.steps.iter().find(|s| !s.passed && !s.skipped)?;
    let op = failed.op.trim().to_ascii_lowercase();
    let raw_err = failed.error.as_deref().unwrap_or("");
    let err_l = raw_err.to_ascii_lowercase();

    let class = if err_l.contains("stale_ref") {
        FailureClass::StaleRef
    } else if op == "assert"
        || err_l.contains("assert")
        || err_l.contains("expected text")
        || err_l.contains("forbidden text")
        || err_l.contains("not found on screen")
        || err_l.contains("mismatch")
    {
        FailureClass::AssertionMismatch
    } else if err_l.contains("occluded") {
        FailureClass::OccludedTarget
    } else if err_l.contains("not found in current ax tree")
        || err_l.contains("not found after")
        || (err_l.contains("target") && err_l.contains("not found"))
    {
        FailureClass::MissingTarget
    } else if err_l.contains("timed out") || err_l.contains("timeout") {
        FailureClass::Timeout
    } else if err_l.contains("io error")
        || err_l.contains("broken pipe")
        || err_l.contains("connection refused")
        || err_l.contains("connection reset")
        || err_l.contains("daemon closed")
        || err_l.contains("qmp protocol error")
        || err_l.contains("ssh")
    {
        FailureClass::InfraTransport
    } else if err_l.contains("unsupported operation") {
        FailureClass::DriverUnsupported
    } else {
        FailureClass::CommandError
    };

    Some(FailureSignature {
        step_op: op,
        step_name: failed.name.trim().to_string(),
        class,
        detail_key: normalize_failure_detail_key(raw_err),
    })
}

/// Return `true` only when `candidate` reproduces the **same** failure signature as `baseline`
/// (same failing step op + error class + assertion/detail parity), rejecting fault substitution
/// such as turning an app assertion failure into a missing-`@eN` precondition error or timeout.
pub fn failure_signatures_match(baseline: &FailureSignature, candidate: &FailureSignature) -> bool {
    if baseline.class != candidate.class {
        return false;
    }
    if baseline.step_op != candidate.step_op {
        return false;
    }
    match baseline.class {
        FailureClass::AssertionMismatch | FailureClass::CommandError => {
            if !baseline.step_name.is_empty()
                && !candidate.step_name.is_empty()
                && baseline.step_name != candidate.step_name
            {
                return false;
            }
            baseline.detail_key == candidate.detail_key
        }
        FailureClass::MissingTarget
        | FailureClass::StaleRef
        | FailureClass::OccludedTarget
        | FailureClass::Timeout
        | FailureClass::InfraTransport
        | FailureClass::DriverUnsupported => baseline.detail_key == candidate.detail_key,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShrinkOptions {
    /// Number of leading setup steps (e.g. `open` / `prepare`) to always preserve.
    pub keep_prefix: usize,
    /// Maximum number of replay attempts before returning the best reduction found so far.
    pub max_attempts: usize,
    /// Optional app bundle ID to terminate before every candidate replay for deterministic isolation.
    pub reset_bundle_id: Option<String>,
}

impl Default for ShrinkOptions {
    fn default() -> Self {
        Self {
            keep_prefix: 1,
            max_attempts: 40,
            reset_bundle_id: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShrinkReport {
    pub flow_name: String,
    pub original_steps: usize,
    pub minimal_steps: usize,
    pub attempts: usize,
    pub still_fails: bool,
    pub kept_indices: Vec<usize>,
    pub removed_indices: Vec<usize>,
    pub minimal_flow: FlowSpec,
    pub minimal_toml: String,
}

/// Generic Zeller & Hildebrandt `ddmin` reducer over index sequence `0..len` with
/// subset memoization so identical candidates are never re-evaluated.
pub async fn ddmin_indices<F, Fut>(
    len: usize,
    max_attempts: usize,
    mut fails: F,
) -> (Vec<usize>, usize)
where
    F: FnMut(Vec<usize>) -> Fut,
    Fut: Future<Output = bool>,
{
    let mut subset: Vec<usize> = (0..len).collect();
    if len == 0 || max_attempts == 0 {
        return (subset, 0);
    }

    let mut tested: HashSet<Vec<usize>> = HashSet::new();
    tested.insert(subset.clone());
    let mut attempts = 0usize;

    // Quick check: if empty sequence already fails, nothing from the shrinkable tail is needed.
    if attempts < max_attempts {
        let empty: Vec<usize> = Vec::new();
        tested.insert(empty.clone());
        attempts += 1;
        if fails(empty).await {
            return (Vec::new(), attempts);
        }
    }

    let mut granularity = 2usize;
    while subset.len() >= 2 && attempts < max_attempts {
        let n = granularity.min(subset.len());
        let mut reduced = false;

        // Partition `subset` into `n` balanced contiguous chunks.
        let mut chunks: Vec<Vec<usize>> = Vec::with_capacity(n);
        let base = subset.len() / n;
        let rem = subset.len() % n;
        let mut cursor = 0usize;
        for i in 0..n {
            let sz = base + usize::from(i < rem);
            chunks.push(subset[cursor..cursor + sz].to_vec());
            cursor += sz;
        }

        // 1. Try complements first (removing a chunk preserves flow context & converges fast on UI tests).
        for i in 0..chunks.len() {
            if attempts >= max_attempts {
                break;
            }
            let mut comp = Vec::with_capacity(subset.len().saturating_sub(chunks[i].len()));
            for (j, ch) in chunks.iter().enumerate() {
                if j != i {
                    comp.extend_from_slice(ch);
                }
            }
            if tested.contains(&comp) {
                continue;
            }
            tested.insert(comp.clone());
            attempts += 1;
            if fails(comp.clone()).await {
                subset = comp;
                granularity = (n - 1).max(2);
                reduced = true;
                break;
            }
        }
        if reduced {
            continue;
        }

        // 2. Try individual chunks (aggressive halving when only a tiny contiguous window fails).
        if n > 2 {
            for ch in &chunks {
                if attempts >= max_attempts {
                    break;
                }
                if ch.is_empty() || tested.contains(ch) {
                    continue;
                }
                tested.insert(ch.clone());
                attempts += 1;
                if fails(ch.clone()).await {
                    subset = ch.clone();
                    granularity = 2;
                    reduced = true;
                    break;
                }
            }
            if reduced {
                continue;
            }
        }

        if granularity < subset.len() {
            granularity = (granularity * 2).min(subset.len());
        } else {
            break;
        }
    }

    (subset, attempts)
}

/// Shrink a failing [`FlowSpec`] using a custom async predicate `fails(candidate_steps) -> bool`.
pub async fn shrink_flow_with_predicate<F, Fut>(
    spec: &FlowSpec,
    opts: &ShrinkOptions,
    mut fails: F,
) -> ShrinkReport
where
    F: FnMut(Vec<FlowStep>) -> Fut,
    Fut: Future<Output = bool>,
{
    let original_steps = spec.steps.len();
    let prefix_len = opts.keep_prefix.min(original_steps);

    // Verify original flow actually fails before attempting reduction.
    let mut attempts = 1usize;
    if !fails(spec.steps.clone()).await {
        let minimal_flow = spec.clone();
        let minimal_toml = render_flow_toml(&minimal_flow).unwrap_or_default();
        return ShrinkReport {
            flow_name: spec.name.clone(),
            original_steps,
            minimal_steps: original_steps,
            attempts,
            still_fails: false,
            kept_indices: (0..original_steps).collect(),
            removed_indices: Vec::new(),
            minimal_flow,
            minimal_toml,
        };
    }

    let shrinkable = &spec.steps[prefix_len..];
    let prefix = &spec.steps[..prefix_len];
    let remaining_budget = opts.max_attempts.saturating_sub(1);

    let (kept_tail_rel, dd_attempts) =
        ddmin_indices(shrinkable.len(), remaining_budget, |rel_indices| {
            let mut candidate = Vec::with_capacity(prefix.len() + rel_indices.len());
            candidate.extend_from_slice(prefix);
            for idx in rel_indices {
                candidate.push(shrinkable[idx].clone());
            }
            fails(candidate)
        })
        .await;
    attempts += dd_attempts;

    let mut kept_indices: Vec<usize> = (0..prefix_len).collect();
    kept_indices.extend(kept_tail_rel.iter().map(|i| prefix_len + *i));
    let kept_set: HashSet<usize> = kept_indices.iter().copied().collect();
    let removed_indices: Vec<usize> = (0..original_steps)
        .filter(|i| !kept_set.contains(i))
        .collect();

    let minimal_steps_vec: Vec<FlowStep> = kept_indices
        .iter()
        .map(|&i| spec.steps[i].clone())
        .collect();
    let minimal_flow = FlowSpec {
        name: format!("{}-min", spec.name),
        bundle_id: spec.bundle_id.clone(),
        vars: spec.vars.clone(),
        steps: minimal_steps_vec,
    };
    let minimal_toml = render_flow_toml(&minimal_flow).unwrap_or_default();

    ShrinkReport {
        flow_name: spec.name.clone(),
        original_steps,
        minimal_steps: minimal_flow.steps.len(),
        attempts,
        still_fails: true,
        kept_indices,
        removed_indices,
        minimal_flow,
        minimal_toml,
    }
}

/// Shrink a failing [`FlowSpec`] using a report-returning runner so `ddmin` only accepts
/// reductions that reproduce the exact baseline [`FailureSignature`] (preventing fault
/// substitution into missing-`@eN` precondition errors or infra timeouts).
pub async fn shrink_flow_with_report_oracle<F, Fut>(
    spec: &FlowSpec,
    opts: &ShrinkOptions,
    mut run_candidate: F,
) -> ShrinkReport
where
    F: FnMut(Vec<FlowStep>) -> Fut,
    Fut: Future<Output = FlowRunReport>,
{
    let original_steps = spec.steps.len();
    let prefix_len = opts.keep_prefix.min(original_steps);

    let initial_rep = run_candidate(spec.steps.clone()).await;
    let baseline_sig = if initial_rep.passed {
        None
    } else {
        classify_failure_signature(&initial_rep)
    };

    let Some(baseline_sig) = baseline_sig else {
        let minimal_flow = spec.clone();
        let minimal_toml = render_flow_toml(&minimal_flow).unwrap_or_default();
        return ShrinkReport {
            flow_name: spec.name.clone(),
            original_steps,
            minimal_steps: original_steps,
            attempts: 1,
            still_fails: false,
            kept_indices: (0..original_steps).collect(),
            removed_indices: Vec::new(),
            minimal_flow,
            minimal_toml,
        };
    };

    let shrinkable = &spec.steps[prefix_len..];
    let prefix = &spec.steps[..prefix_len];
    let remaining_budget = opts.max_attempts.saturating_sub(1);

    let (kept_tail_rel, dd_attempts) =
        ddmin_indices(shrinkable.len(), remaining_budget, |rel_indices| {
            let mut candidate = Vec::with_capacity(prefix.len() + rel_indices.len());
            candidate.extend_from_slice(prefix);
            for idx in rel_indices {
                candidate.push(shrinkable[idx].clone());
            }
            let fut = run_candidate(candidate);
            let expected = baseline_sig.clone();
            async move {
                let rep = fut.await;
                if rep.passed {
                    return false;
                }
                classify_failure_signature(&rep)
                    .is_some_and(|sig| failure_signatures_match(&expected, &sig))
            }
        })
        .await;

    let attempts = 1 + dd_attempts;
    let mut kept_indices: Vec<usize> = (0..prefix_len).collect();
    kept_indices.extend(kept_tail_rel.iter().map(|i| prefix_len + *i));
    let kept_set: HashSet<usize> = kept_indices.iter().copied().collect();
    let removed_indices: Vec<usize> = (0..original_steps)
        .filter(|i| !kept_set.contains(i))
        .collect();

    let minimal_steps_vec: Vec<FlowStep> = kept_indices
        .iter()
        .map(|&i| spec.steps[i].clone())
        .collect();
    let minimal_flow = FlowSpec {
        name: format!("{}-min", spec.name),
        bundle_id: spec.bundle_id.clone(),
        vars: spec.vars.clone(),
        steps: minimal_steps_vec,
    };
    let minimal_toml = render_flow_toml(&minimal_flow).unwrap_or_default();

    ShrinkReport {
        flow_name: spec.name.clone(),
        original_steps,
        minimal_steps: minimal_flow.steps.len(),
        attempts,
        still_fails: true,
        kept_indices,
        removed_indices,
        minimal_flow,
        minimal_toml,
    }
}

/// Run live delta-debugging flow reduction against a concrete [`IosDriver`].
pub async fn shrink_flow_on_driver(
    drv: &dyn IosDriver,
    spec: &FlowSpec,
    vars: &BTreeMap<String, String>,
    opts: &ShrinkOptions,
) -> ShrinkReport {
    let reset_bid = opts
        .reset_bundle_id
        .clone()
        .or_else(|| spec.bundle_id.clone());

    shrink_flow_with_report_oracle(spec, opts, |candidate_steps| {
        let reset = reset_bid.clone();
        let candidate = FlowSpec {
            name: spec.name.clone(),
            bundle_id: spec.bundle_id.clone(),
            vars: spec.vars.clone(),
            steps: candidate_steps,
        };
        async move {
            if let Some(ref bid) = reset {
                let _ = drv.terminate(bid).await;
                tokio::time::sleep(std::time::Duration::from_millis(350)).await;
            }
            run_flow(drv, &candidate, vars, None).await
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(op: &str, name: &str) -> FlowStep {
        FlowStep {
            op: op.to_string(),
            name: Some(name.to_string()),
            ..FlowStep::default()
        }
    }

    #[tokio::test]
    async fn shrinks_twelve_step_failing_flow_to_exact_two_trigger_steps() {
        let steps: Vec<FlowStep> = vec![
            step("open", "launch"),
            step("tap_text", "noise-1"),
            step("tap_text", "noise-2"),
            step("tap_text", "trigger-a"),
            step("scroll", "noise-3"),
            step("wait_still", "noise-4"),
            step("tap_text", "noise-5"),
            step("type", "noise-6"),
            step("tap_text", "trigger-b"),
            step("tap_text", "noise-7"),
            step("wait_still", "noise-8"),
            step("assert_ax", "noise-9"),
        ];
        let spec = FlowSpec {
            name: "checkout-bug".into(),
            bundle_id: Some("com.demo.shop".into()),
            vars: BTreeMap::new(),
            steps,
        };

        let opts = ShrinkOptions {
            keep_prefix: 1,
            max_attempts: 40,
            reset_bundle_id: None,
        };

        // Failure occurs if and only if both `trigger-a` and `trigger-b` execute in order.
        let report = shrink_flow_with_predicate(&spec, &opts, |cand| async move {
            let names: Vec<&str> = cand.iter().filter_map(|s| s.name.as_deref()).collect();
            let pos_a = names.iter().position(|n| *n == "trigger-a");
            let pos_b = names.iter().position(|n| *n == "trigger-b");
            matches!((pos_a, pos_b), (Some(a), Some(b)) if a < b)
        })
        .await;

        assert!(report.still_fails);
        assert_eq!(report.original_steps, 12);
        assert_eq!(report.minimal_steps, 3); // kept prefix `launch` + `trigger-a` + `trigger-b`
        assert_eq!(report.kept_indices, vec![0, 3, 8]);
        assert!(report.minimal_toml.contains("trigger-a"));
        assert!(report.minimal_toml.contains("trigger-b"));
        assert!(!report.minimal_toml.contains("noise-5"));
    }

    #[tokio::test]
    async fn returns_unmodified_when_flow_already_passes() {
        let spec = FlowSpec {
            name: "green-flow".into(),
            bundle_id: None,
            vars: BTreeMap::new(),
            steps: vec![step("open", "launch"), step("wait_still", "settle")],
        };
        let report =
            shrink_flow_with_predicate(&spec, &ShrinkOptions::default(), |_| async { false }).await;
        assert!(!report.still_fails);
        assert_eq!(report.minimal_steps, 2);
        assert_eq!(report.attempts, 1);
    }

    #[tokio::test]
    async fn signature_oracle_rejects_missing_ref_precondition_and_timeout_substitution() {
        use crate::flow::FlowStepResult;

        let spec = FlowSpec {
            name: "checkout-assert-bug".into(),
            bundle_id: Some("com.demo.shop".into()),
            vars: BTreeMap::new(),
            steps: vec![
                step("open", "launch"),
                step("tap", "open_cart"),
                step("tap", "noise_banner"),
                step("tap", "apply_coupon"),
                step("assert", "verify_total"),
            ],
        };

        let opts = ShrinkOptions {
            keep_prefix: 1,
            max_attempts: 40,
            reset_bundle_id: None,
        };

        let make_report = |passed: bool, failed_op: &str, failed_name: &str, err: Option<&str>| {
            let steps = if passed {
                vec![]
            } else {
                vec![FlowStepResult {
                    index: 0,
                    name: failed_name.into(),
                    op: failed_op.into(),
                    passed: false,
                    skipped: false,
                    attempts: 1,
                    elapsed_ms: 10,
                    error: err.map(ToOwned::to_owned),
                    failure_screenshot: None,
                    before_screenshot: None,
                    after_screenshot: None,
                    tap_point: None,
                    screen_identity: None,
                }]
            };
            FlowRunReport {
                flow_name: "checkout-assert-bug".into(),
                device_id: "sim-1".into(),
                passed,
                total_steps: steps.len(),
                passed_steps: 0,
                failed_steps: usize::from(!passed),
                elapsed_ms: 10,
                point_width: 393.0,
                point_height: 852.0,
                steps,
            }
        };

        // Simulation:
        // - If `apply_coupon` runs WITHOUT `open_cart`, it fails with a MissingTarget (`@e7 not found in current AX tree`).
        // - If `noise_banner` runs alone with `assert`, simulate a transient infra timeout.
        // - The REAL bug (`assert` `verify_total` mismatch) reproduces iff `open_cart` -> `apply_coupon` -> `verify_total` run!
        let report = shrink_flow_with_report_oracle(&spec, &opts, |cand| {
            let names: Vec<String> = cand.iter().filter_map(|s| s.name.clone()).collect();
            let has_cart = names.iter().any(|n| n == "open_cart");
            let has_coupon = names.iter().any(|n| n == "apply_coupon");
            let has_assert = names.iter().any(|n| n == "verify_total");
            let has_noise = names.iter().any(|n| n == "noise_banner");
            let rep = if has_coupon && !has_cart {
                make_report(
                    false,
                    "tap",
                    "apply_coupon",
                    Some("target Ref { ref_id: \"@e7\" } not found in current AX tree"),
                )
            } else if !has_cart && !has_coupon && has_noise && has_assert {
                make_report(
                    false,
                    "assert",
                    "verify_total",
                    Some("command timed out after 15s"),
                )
            } else if has_cart && has_coupon && has_assert {
                make_report(
                    false,
                    "assert",
                    "verify_total",
                    Some("assertion failed: expected text \"$10.00\" not found on screen"),
                )
            } else {
                make_report(true, "", "", None)
            };
            async move { rep }
        })
        .await;

        assert!(report.still_fails);
        // Must NOT shrink to just `[launch, apply_coupon]` (MissingTarget) or `[launch, noise_banner, verify_total]` (Timeout)!
        // Must preserve exact reproducer: `[launch, open_cart, apply_coupon, verify_total]`.
        let kept_names: Vec<&str> = report
            .minimal_flow
            .steps
            .iter()
            .filter_map(|s| s.name.as_deref())
            .collect();
        assert_eq!(
            kept_names,
            vec!["launch", "open_cart", "apply_coupon", "verify_total"]
        );
    }
}
