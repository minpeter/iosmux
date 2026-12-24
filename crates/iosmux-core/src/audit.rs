use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::types::{AxNode, AxSnapshot, RectF32};

/// Severity of an accessibility audit finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditSeverity {
    Error,
    Warning,
    Info,
}

/// Single accessibility issue discovered on a screen.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AxAuditIssue {
    pub rule: String,
    pub severity: AuditSeverity,
    pub ref_id: Option<String>,
    pub role: String,
    pub label: String,
    pub frame: RectF32,
    pub message: String,
}

/// Structured accessibility audit report (Apple HIG + VoiceOver checks).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AxAuditReport {
    pub screen_identity: String,
    pub rev: String,
    pub source: String,
    pub total_nodes: usize,
    pub interactive_nodes: usize,
    pub error_count: usize,
    pub warning_count: usize,
    pub passed: bool,
    pub issues: Vec<AxAuditIssue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_raw: Option<serde_json::Value>,
}

fn is_interactive_control(n: &AxNode) -> bool {
    if n.clickable {
        return true;
    }
    let r = n.role.to_ascii_lowercase();
    matches!(
        r.as_str(),
        "button"
            | "link"
            | "switch"
            | "toggle"
            | "slider"
            | "stepper"
            | "textfield"
            | "text_field"
            | "securetextfield"
            | "searchfield"
            | "tab"
            | "segmentedcontrol"
            | "picker"
    )
}

/// Pure-Rust universal iOS accessibility audit running over any `AxSnapshot`.
/// Checks Apple HIG 44x44 pt hit targets, missing VoiceOver labels, duplicate interactive
/// labels, occluded controls, and severe sibling hitbox overlaps.
pub fn audit_ax_snapshot(snap: &AxSnapshot) -> AxAuditReport {
    let mut issues = Vec::new();
    let mut interactive: Vec<(usize, &AxNode)> = Vec::new();
    let mut label_counts: BTreeMap<String, Vec<(usize, &AxNode)>> = BTreeMap::new();

    for (idx, n) in snap.nodes.iter().enumerate() {
        if n.is_status_bar() {
            continue;
        }
        if !is_interactive_control(n) {
            continue;
        }
        interactive.push((idx, n));

        let ref_id = Some(n.display_ref(idx));
        let trimmed_label = n.label.trim();
        let trimmed_val = match n.value.as_deref().map(str::trim) {
            Some("[REDACTED]") | Some("") | None => "",
            Some(v) => v,
        };

        // Rule 1: Missing VoiceOver label on interactive control
        if trimmed_label.is_empty() && trimmed_val.is_empty() {
            issues.push(AxAuditIssue {
                rule: "missing_label".into(),
                severity: AuditSeverity::Error,
                ref_id: ref_id.clone(),
                role: n.role.clone(),
                label: n.label.clone(),
                frame: n.frame,
                message: format!(
                    "Interactive {} ({}) has no accessible label or value for VoiceOver",
                    n.role,
                    n.display_ref(idx)
                ),
            });
        } else if !trimmed_label.is_empty() {
            label_counts
                .entry(trimmed_label.to_ascii_lowercase())
                .or_default()
                .push((idx, n));
        }

        // Rule 2: Apple HIG minimum 44x44 pt touch target size
        if n.frame.w > 0.0 && n.frame.h > 0.0 && (n.frame.w < 44.0 || n.frame.h < 44.0) {
            let sev = if n.frame.w < 32.0 || n.frame.h < 32.0 {
                AuditSeverity::Error
            } else {
                AuditSeverity::Warning
            };
            issues.push(AxAuditIssue {
                rule: "touch_target_small".into(),
                severity: sev,
                ref_id: ref_id.clone(),
                role: n.role.clone(),
                label: n.label.clone(),
                frame: n.frame,
                message: format!(
                    "Touch target {:.0}x{:.0} pt is smaller than Apple HIG 44x44 pt minimum",
                    n.frame.w, n.frame.h
                ),
            });
        }

        // Rule 3: Occluded interactive control
        if n.occluded {
            issues.push(AxAuditIssue {
                rule: "occluded_control".into(),
                severity: AuditSeverity::Error,
                ref_id,
                role: n.role.clone(),
                label: n.label.clone(),
                frame: n.frame,
                message: format!(
                    "Interactive control \"{}\" is occluded by {}",
                    n.label,
                    n.under.as_deref().unwrap_or("an overlapping overlay")
                ),
            });
        }
    }

    // Rule 4: Duplicate interactive labels (ambiguous for VoiceOver & semantic selectors)
    for nodes in label_counts.values() {
        if nodes.len() > 1 {
            let refs: Vec<String> = nodes.iter().map(|(i, n)| n.display_ref(*i)).collect();
            let (first_idx, first_node) = nodes[0];
            issues.push(AxAuditIssue {
                rule: "duplicate_interactive_label".into(),
                severity: AuditSeverity::Warning,
                ref_id: Some(first_node.display_ref(first_idx)),
                role: first_node.role.clone(),
                label: first_node.label.clone(),
                frame: first_node.frame,
                message: format!(
                    "{} interactive controls share identical label \"{}\" ({})",
                    nodes.len(),
                    first_node.label,
                    refs.join(", ")
                ),
            });
        }
    }

    // Rule 5: Severe sibling interactive hitbox overlap (>60% of smaller control's area, excluding pure containment)
    for a in 0..interactive.len() {
        let (ia, na) = interactive[a];
        let area_a = na.frame.w * na.frame.h;
        if area_a <= 1.0 {
            continue;
        }
        for &(ib, nb) in &interactive[(a + 1)..] {
            let area_b = nb.frame.w * nb.frame.h;
            if area_b <= 1.0 {
                continue;
            }
            let ix0 = na.frame.x.max(nb.frame.x);
            let iy0 = na.frame.y.max(nb.frame.y);
            let ix1 = (na.frame.x + na.frame.w).min(nb.frame.x + nb.frame.w);
            let iy1 = (na.frame.y + na.frame.h).min(nb.frame.y + nb.frame.h);
            if ix1 <= ix0 || iy1 <= iy0 {
                continue;
            }
            let inter = (ix1 - ix0) * (iy1 - iy0);
            let min_area = area_a.min(area_b);
            let max_area = area_a.max(area_b);
            // Skip clear container/child nesting (smaller fully inside much larger container).
            if inter / min_area > 0.95 && max_area / min_area > 2.0 {
                continue;
            }
            if inter / min_area >= 0.6 {
                issues.push(AxAuditIssue {
                    rule: "overlapping_targets".into(),
                    severity: AuditSeverity::Warning,
                    ref_id: Some(na.display_ref(ia)),
                    role: na.role.clone(),
                    label: na.label.clone(),
                    frame: na.frame,
                    message: format!(
                        "{} (\"{}\") overlaps {:.0}% with {} (\"{}\")",
                        na.display_ref(ia),
                        na.label,
                        (inter / min_area) * 100.0,
                        nb.display_ref(ib),
                        nb.label
                    ),
                });
            }
        }
    }

    let error_count = issues
        .iter()
        .filter(|i| i.severity == AuditSeverity::Error)
        .count();
    let warning_count = issues
        .iter()
        .filter(|i| i.severity == AuditSeverity::Warning)
        .count();

    AxAuditReport {
        screen_identity: snap.screen_identity.clone(),
        rev: snap.rev.clone(),
        source: "iosmux-core".into(),
        total_nodes: snap.nodes.len(),
        interactive_nodes: interactive.len(),
        error_count,
        warning_count,
        passed: error_count == 0,
        issues,
        native_raw: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::AxSource;

    #[test]
    fn audit_detects_small_target_missing_label_duplicate_and_occlusion() {
        let snap = AxSnapshot {
            source: AxSource::X86Sim,
            point_width: 390.0,
            point_height: 844.0,
            front_bundle_id: Some("com.example.app".into()),
            rev: String::new(),
            screen_identity: String::new(),
            nodes: vec![
                AxNode {
                    id: "btn1".into(),
                    role: "button".into(),
                    label: "".into(),
                    clickable: true,
                    frame: RectF32 {
                        x: 16.0,
                        y: 120.0,
                        w: 28.0,
                        h: 28.0,
                    },
                    ..Default::default()
                },
                AxNode {
                    id: "btn2".into(),
                    role: "button".into(),
                    label: "Buy".into(),
                    clickable: true,
                    frame: RectF32 {
                        x: 16.0,
                        y: 200.0,
                        w: 120.0,
                        h: 48.0,
                    },
                    ..Default::default()
                },
                AxNode {
                    id: "btn3".into(),
                    role: "button".into(),
                    label: "Buy".into(),
                    clickable: true,
                    occluded: true,
                    under: Some("Alert".into()),
                    frame: RectF32 {
                        x: 16.0,
                        y: 280.0,
                        w: 120.0,
                        h: 48.0,
                    },
                    ..Default::default()
                },
            ],
        }
        .finalize();

        let rep = audit_ax_snapshot(&snap);
        assert!(!rep.passed);
        assert!(rep.issues.iter().any(|i| i.rule == "missing_label"));
        assert!(rep.issues.iter().any(|i| i.rule == "touch_target_small"));
        assert!(rep.issues.iter().any(|i| i.rule == "occluded_control"));
        assert!(
            rep.issues
                .iter()
                .any(|i| i.rule == "duplicate_interactive_label")
        );
    }

    #[test]
    fn audit_flags_unlabeled_redacted_secure_field_and_orders_duplicates_deterministically() {
        let snap = AxSnapshot {
            source: AxSource::X86Sim,
            point_width: 390.0,
            point_height: 844.0,
            front_bundle_id: Some("com.example.app".into()),
            rev: String::new(),
            screen_identity: String::new(),
            nodes: vec![
                // Status bar at y = 0.0 should be ignored.
                AxNode {
                    id: "sb".into(),
                    role: "button".into(),
                    label: "".into(),
                    clickable: true,
                    frame: RectF32 {
                        x: 0.0,
                        y: 0.0,
                        w: 30.0,
                        h: 20.0,
                    },
                    ..Default::default()
                },
                // Unlabeled secure text field whose value becomes "[REDACTED]" after finalize().
                AxNode {
                    id: "secret".into(),
                    role: "secureTextField".into(),
                    label: "".into(),
                    value: Some("hunter2".into()),
                    clickable: true,
                    frame: RectF32 {
                        x: 16.0,
                        y: 120.0,
                        w: 300.0,
                        h: 48.0,
                    },
                    ..Default::default()
                },
                // Duplicates inserted in reverse alphabetical order to verify deterministic BTreeMap ordering.
                AxNode {
                    id: "z1".into(),
                    role: "button".into(),
                    label: "Zebra".into(),
                    clickable: true,
                    frame: RectF32 {
                        x: 16.0,
                        y: 200.0,
                        w: 120.0,
                        h: 48.0,
                    },
                    ..Default::default()
                },
                AxNode {
                    id: "z2".into(),
                    role: "button".into(),
                    label: "Zebra".into(),
                    clickable: true,
                    frame: RectF32 {
                        x: 16.0,
                        y: 260.0,
                        w: 120.0,
                        h: 48.0,
                    },
                    ..Default::default()
                },
                AxNode {
                    id: "a1".into(),
                    role: "button".into(),
                    label: "Alpha".into(),
                    clickable: true,
                    frame: RectF32 {
                        x: 16.0,
                        y: 320.0,
                        w: 120.0,
                        h: 48.0,
                    },
                    ..Default::default()
                },
                AxNode {
                    id: "a2".into(),
                    role: "button".into(),
                    label: "Alpha".into(),
                    clickable: true,
                    frame: RectF32 {
                        x: 16.0,
                        y: 380.0,
                        w: 120.0,
                        h: 48.0,
                    },
                    ..Default::default()
                },
            ],
        }
        .finalize();

        let rep = audit_ax_snapshot(&snap);
        assert_eq!(rep.interactive_nodes, 5);
        assert!(
            rep.issues
                .iter()
                .any(|i| i.rule == "missing_label" && i.role == "secureTextField")
        );
        let dup_labels: Vec<&str> = rep
            .issues
            .iter()
            .filter(|i| i.rule == "duplicate_interactive_label")
            .map(|i| i.label.as_str())
            .collect();
        assert_eq!(dup_labels, vec!["Alpha", "Zebra"]);
    }
}
