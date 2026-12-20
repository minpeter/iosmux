//! Automated Delta-Debugging (`ddmin`) minimal failing UI flow reproducer (`iosmux shrink`).
//!
//! Given a failing multi-step declarative [`FlowSpec`], iteratively eliminates unrelated
//! steps down to a 1-minimal failing sequence while caching tested subsets to avoid
//! redundant simulator/device replays.

use std::collections::{BTreeMap, HashSet};
use std::future::Future;

use serde::{Deserialize, Serialize};

use crate::driver::IosDriver;
use crate::flow::{FlowSpec, FlowStep, render_flow_toml, run_flow};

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

    shrink_flow_with_predicate(spec, opts, |candidate_steps| {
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
            let rep = run_flow(drv, &candidate, vars, None).await;
            !rep.passed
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
}
