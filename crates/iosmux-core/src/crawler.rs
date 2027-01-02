//! Autonomous exploratory iOS App Crawler powered by AX tree + 64-bit perceptual `dHash`.
//!
//! Discovers unique screens via BFS-like exploration, avoids destructive controls,
//! dismisses OS permission dialogs, detects app crashes/exits, audits every screen
//! with Apple HIG + WCAG 2.1 contrast + blank/spinner heuristics, and emits both
//! structured JSON (`crawl-report.json`) and a Mermaid state graph (`crawl-graph.mmd`).

use std::collections::HashSet;
use std::io::BufWriter;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use image::codecs::png::{CompressionType, FilterType, PngEncoder};
use image::{ExtendedColorType, ImageEncoder};
use serde::{Deserialize, Serialize};

use crate::audit::{AxAuditReport, audit_ax_snapshot};
use crate::driver::IosDriver;
use crate::error::Result;
use crate::som::render_som_overlay;
use crate::types::{AxNode, AxSnapshot, KeyAction, RgbFrame, TapTarget};
use crate::vision::{
    ContrastFinding, ScreenHealthHeuristic, analyze_screen_health, estimate_ax_contrast,
    hamming_distance,
};

/// Configuration for an autonomous exploratory app crawl.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrawlOptions {
    pub bundle_id: String,
    pub out_dir: PathBuf,
    #[serde(default = "default_max_steps")]
    pub max_steps: usize,
    #[serde(default = "default_max_screens")]
    pub max_screens: usize,
    #[serde(default = "default_settle_secs")]
    pub settle_secs: u32,
    #[serde(default = "default_dhash_threshold")]
    pub dhash_dup_threshold: u32,
    #[serde(default = "default_true")]
    pub save_som: bool,
    #[serde(default = "default_true")]
    pub check_contrast: bool,
    #[serde(default)]
    pub allow_destructive: bool,
}

fn default_max_steps() -> usize {
    12
}
fn default_max_screens() -> usize {
    10
}
fn default_settle_secs() -> u32 {
    3
}
fn default_dhash_threshold() -> u32 {
    4
}
fn default_true() -> bool {
    true
}

impl Default for CrawlOptions {
    fn default() -> Self {
        Self {
            bundle_id: String::new(),
            out_dir: PathBuf::from("./iosmux-crawl"),
            max_steps: default_max_steps(),
            max_screens: default_max_screens(),
            settle_secs: default_settle_secs(),
            dhash_dup_threshold: default_dhash_threshold(),
            save_som: true,
            check_contrast: true,
            allow_destructive: false,
        }
    }
}

/// One unique screen discovered during exploration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrawledScreen {
    pub screen_id: String,
    pub screen_identity: String,
    pub rev: String,
    pub dhash_hex: String,
    pub front_bundle_id: Option<String>,
    pub raw_png: PathBuf,
    pub som_png: Option<PathBuf>,
    pub interactive_nodes: usize,
    pub a11y_errors: usize,
    pub a11y_warnings: usize,
    pub contrast_failures: usize,
    pub health: ScreenHealthHeuristic,
    pub audit: AxAuditReport,
    pub contrast_findings: Vec<ContrastFinding>,
}

/// A directed UI state transition edge observed during the crawl.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrawlTransition {
    pub step: usize,
    pub from_screen: String,
    pub action: String,
    pub target_label: String,
    pub to_screen: String,
    pub elapsed_ms: u64,
    pub status: String,
}

/// Complete report returned by `crawl_app()`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrawlReport {
    pub device_id: String,
    pub bundle_id: String,
    pub elapsed_ms: u64,
    pub steps_executed: usize,
    pub unique_screens: usize,
    pub total_a11y_errors: usize,
    pub total_a11y_warnings: usize,
    pub total_contrast_failures: usize,
    pub blank_or_spinner_screens: usize,
    pub unexpected_exits: usize,
    pub alerts_dismissed: usize,
    pub screens: Vec<CrawledScreen>,
    pub transitions: Vec<CrawlTransition>,
    pub mermaid_graph: String,
}

/// Returns `true` if a control label looks destructive (should be skipped during unattended crawl).
pub fn is_destructive_label(label: &str) -> bool {
    let l = label.trim().to_ascii_lowercase();
    if l.is_empty() {
        return false;
    }
    const BLOCKED: &[&str] = &[
        "delete",
        "erase",
        "reset",
        "sign out",
        "log out",
        "logout",
        "remove",
        "purchase",
        "buy now",
        "pay ",
        "factory",
        "deactivate",
        "unsubscribe",
        "삭제",
        "초기화",
        "로그아웃",
        "탈퇴",
        "결제",
    ];
    BLOCKED.iter().any(|kw| l.contains(kw))
}

/// Returns `true` if a control label looks like a back/close navigation button.
pub fn is_back_label(label: &str) -> bool {
    let l = label.trim().to_ascii_lowercase();
    matches!(
        l.as_str(),
        "back" | "close" | "cancel" | "done" | "dismiss" | "뒤로" | "닫기" | "취소"
    ) || l.starts_with("back ")
}

/// Detect common iOS permission/alert accept labels to dismiss non-blocking OS prompts.
pub fn find_os_alert_dismiss_target(snap: &AxSnapshot) -> Option<String> {
    let is_springboard = snap
        .front_bundle_id
        .as_deref()
        .is_some_and(|b| b.eq_ignore_ascii_case("com.apple.springboard"));
    if !is_springboard {
        return None;
    }
    const ALLOW_LABELS: &[&str] = &[
        "Allow While Using App",
        "Allow Once",
        "Allow",
        "OK",
        "Continue",
        "Not Now",
        "허용",
        "확인",
    ];
    for wanted in ALLOW_LABELS {
        if let Some(node) = snap
            .nodes
            .iter()
            .find(|n| n.clickable && !n.occluded && n.label.eq_ignore_ascii_case(wanted))
        {
            return Some(node.label.clone());
        }
    }
    None
}

/// Select the next unexplored, non-destructive, visible clickable element on the current screen.
pub fn pick_next_crawl_candidate<'a>(
    snap: &'a AxSnapshot,
    screen_id: &str,
    tried: &HashSet<(String, String)>,
    allow_destructive: bool,
) -> Option<(usize, &'a AxNode, String)> {
    for (idx, node) in snap.nodes.iter().enumerate() {
        if !node.clickable || node.occluded {
            continue;
        }
        // Skip top status-bar chrome.
        if node.frame.y < 54.0 && node.frame.h <= 44.0 {
            continue;
        }
        let label = node.label.trim();
        if label.is_empty() {
            continue;
        }
        if is_back_label(label) {
            continue;
        }
        if !allow_destructive && is_destructive_label(label) {
            continue;
        }
        // Skip text/search input fields in pure tap exploration.
        let role_l = node.role.to_ascii_lowercase();
        if role_l.contains("textfield") || role_l.contains("searchfield") {
            continue;
        }
        let key = format!("{}:{}", role_l, label.to_ascii_lowercase());
        if tried.contains(&(screen_id.to_string(), key.clone())) {
            continue;
        }
        return Some((idx, node, key));
    }
    None
}

/// Render a Mermaid `flowchart LR` state transition diagram for the crawled screens.
pub fn render_mermaid_graph(screens: &[CrawledScreen], transitions: &[CrawlTransition]) -> String {
    let mut lines = vec!["flowchart LR".to_string()];
    for s in screens {
        let title = s
            .screen_identity
            .replace('"', "'")
            .replace(['[', ']', '(', ')'], " ");
        let short = if title.chars().count() > 36 {
            format!("{}...", title.chars().take(33).collect::<String>())
        } else {
            title
        };
        let badge = if s.a11y_errors > 0 {
            format!(" [{} err]", s.a11y_errors)
        } else {
            String::new()
        };
        lines.push(format!(
            "  {}[\"{}: {}{}\"]",
            s.screen_id, s.screen_id, short, badge
        ));
    }
    let mut seen_edges = HashSet::new();
    for tr in transitions {
        if tr.from_screen.is_empty() || tr.to_screen.is_empty() {
            continue;
        }
        let lbl = tr
            .target_label
            .replace('"', "'")
            .replace('|', "/")
            .chars()
            .take(28)
            .collect::<String>();
        let key = (tr.from_screen.clone(), tr.to_screen.clone(), lbl.clone());
        if seen_edges.insert(key) {
            lines.push(format!(
                "  {} -->|\"{}\"| {}",
                tr.from_screen, lbl, tr.to_screen
            ));
        }
    }
    lines.join("\n")
}

/// Fast, zero-clone PNG writer using `CompressionType::Fast` + `FilterType::Sub` directly
/// from a borrowed RGB8 slice (avoiding a 12-17 MiB buffer clone and default zlib level-6 cost).
fn write_rgb_png_fast(path: &Path, width: u32, height: u32, rgb: &[u8]) -> std::io::Result<()> {
    let expected = (width as usize)
        .saturating_mul(height as usize)
        .saturating_mul(3);
    if width == 0 || height == 0 || rgb.len() != expected {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid RGB buffer dimensions for PNG encoding",
        ));
    }
    let file = std::fs::File::create(path)?;
    let writer = BufWriter::new(file);
    PngEncoder::new_with_quality(writer, CompressionType::Fast, FilterType::Sub)
        .write_image(rgb, width, height, ExtendedColorType::Rgb8)
        .map_err(|e| std::io::Error::other(e.to_string()))
}

/// Capture an RGB frame from `drv` using `screenshot_rgb()` fast path or temp PNG fallback.
async fn capture_rgb_frame(drv: &dyn IosDriver, tmp_png: &Path) -> Result<RgbFrame> {
    if let Ok(Some(rgb)) = drv.screenshot_rgb().await {
        return Ok(rgb);
    }
    let meta = drv.screenshot(tmp_png).await?;
    let p = meta.path;
    let img = tokio::task::spawn_blocking(move || image::open(&p).map(|im| im.to_rgb8()))
        .await
        .map_err(|e| crate::error::IosmuxError::Parse {
            context: "crawl screenshot join".into(),
            detail: e.to_string(),
        })?
        .map_err(|e| crate::error::IosmuxError::Parse {
            context: "crawl screenshot decode".into(),
            detail: e.to_string(),
        })?;
    Ok(RgbFrame {
        width: img.width(),
        height: img.height(),
        rgb: img.into_raw(),
    })
}

/// Run an autonomous exploratory iOS app crawl against `drv`.
pub async fn crawl_app(drv: &dyn IosDriver, opts: &CrawlOptions) -> Result<CrawlReport> {
    std::fs::create_dir_all(&opts.out_dir)?;
    let started = Instant::now();

    drv.open(&opts.bundle_id).await?;
    let _ = drv.wait_still(opts.settle_secs.max(2)).await;

    let mut screens: Vec<CrawledScreen> = Vec::new();
    let mut screen_hashes: Vec<(String, String, u64)> = Vec::new(); // (screen_id, screen_identity, dhash)
    let mut transitions: Vec<CrawlTransition> = Vec::new();
    let mut tried: HashSet<(String, String)> = HashSet::new();
    let mut unexpected_exits = 0usize;
    let mut alerts_dismissed = 0usize;
    let mut steps_executed = 0usize;

    let tmp_png = opts.out_dir.join(".tmp-crawl-capture.png");

    // Helper closure-style macro/function to register or match current screen.
    let observe_and_record = async |drv: &dyn IosDriver,
                                    screens: &mut Vec<CrawledScreen>,
                                    screen_hashes: &mut Vec<(String, String, u64)>|
           -> Result<(String, AxSnapshot, bool)> {
        let snap = drv.snapshot_ax().await?;
        let frame = capture_rgb_frame(drv, &tmp_png).await?;
        let (frame, health) = tokio::task::spawn_blocking(move || {
            let health = analyze_screen_health(frame.width, frame.height, &frame.rgb);
            (frame, health)
        })
        .await
        .map_err(|e| crate::error::IosmuxError::Parse {
            context: "crawl screen health join".into(),
            detail: e.to_string(),
        })?;
        let hash = u64::from_str_radix(&health.dhash_hex, 16).unwrap_or(0);

        // Match against existing discovered screens (exact identity + close perceptual hash).
        for (sid, ident, prev_hash) in screen_hashes.iter() {
            if *ident == snap.screen_identity
                && hamming_distance(*prev_hash, hash) <= opts.dhash_dup_threshold
            {
                return Ok((sid.clone(), snap, false));
            }
        }

        let sid = format!("S{}", screens.len() + 1);
        let raw_png = opts.out_dir.join(format!("{sid}.png"));
        let som_png = opts
            .save_som
            .then(|| opts.out_dir.join(format!("{sid}_som.png")));
        let raw_png_io = raw_png.clone();
        let som_png_io = som_png.clone();
        let snap_for_io = snap.clone();
        let check_contrast = opts.check_contrast;

        // Offload contrast audit, zero-clone fast PNG encoding, and in-place SoM overlay to
        // a single blocking task so tokio workers and concurrent lease heartbeats never stall.
        let (audit, contrast_findings) = tokio::task::spawn_blocking(move || {
            let audit = audit_ax_snapshot(&snap_for_io);
            let contrast_findings = if check_contrast {
                estimate_ax_contrast(frame.width, frame.height, &frame.rgb, &snap_for_io, 4.5)
            } else {
                Vec::new()
            };
            let _ = write_rgb_png_fast(&raw_png_io, frame.width, frame.height, &frame.rgb);
            if let Some(ref p) = som_png_io {
                let mut som_rgb = frame.rgb;
                render_som_overlay(frame.width, frame.height, &mut som_rgb, &snap_for_io, false);
                let _ = write_rgb_png_fast(p, frame.width, frame.height, &som_rgb);
            }
            (audit, contrast_findings)
        })
        .await
        .map_err(|e| crate::error::IosmuxError::Parse {
            context: "crawl screen artifact encode join".into(),
            detail: e.to_string(),
        })?;

        screens.push(CrawledScreen {
            screen_id: sid.clone(),
            screen_identity: snap.screen_identity.clone(),
            rev: snap.rev.clone(),
            dhash_hex: health.dhash_hex.clone(),
            front_bundle_id: snap.front_bundle_id.clone(),
            raw_png,
            som_png,
            interactive_nodes: audit.interactive_nodes,
            a11y_errors: audit.error_count,
            a11y_warnings: audit.warning_count,
            contrast_failures: contrast_findings.len(),
            health,
            audit,
            contrast_findings,
        });
        screen_hashes.push((sid.clone(), snap.screen_identity.clone(), hash));
        Ok((sid, snap, true))
    };

    let (mut cur_sid, mut cur_snap, _) =
        observe_and_record(drv, &mut screens, &mut screen_hashes).await?;

    let root_sid = cur_sid.clone();

    for step in 1..=opts.max_steps {
        if screens.len() >= opts.max_screens {
            break;
        }
        steps_executed = step;
        let step_t0 = Instant::now();

        // 1. Handle OS permission alert if SpringBoard popped one up.
        if let Some(alert_btn) = find_os_alert_dismiss_target(&cur_snap) {
            alerts_dismissed += 1;
            let _ = drv
                .tap_target(&TapTarget::Text {
                    query: alert_btn.clone(),
                })
                .await;
            let _ = drv.wait_still(opts.settle_secs).await;
            let (next_sid, next_snap, _) =
                observe_and_record(drv, &mut screens, &mut screen_hashes).await?;
            transitions.push(CrawlTransition {
                step,
                from_screen: cur_sid,
                action: "dismiss_alert".into(),
                target_label: alert_btn,
                to_screen: next_sid.clone(),
                elapsed_ms: step_t0.elapsed().as_millis() as u64,
                status: "ok".into(),
            });
            cur_sid = next_sid;
            cur_snap = next_snap;
            continue;
        }

        // 2. Detect unexpected exit/crash out of target app and relaunch cleanly.
        if let Some(front) = cur_snap.front_bundle_id.as_deref()
            && !front.eq_ignore_ascii_case(&opts.bundle_id)
        {
            unexpected_exits += 1;
            let _ = drv.open(&opts.bundle_id).await;
            let _ = drv.wait_still(opts.settle_secs).await;
            let (next_sid, next_snap, _) =
                observe_and_record(drv, &mut screens, &mut screen_hashes).await?;
            transitions.push(CrawlTransition {
                step,
                from_screen: cur_sid,
                action: "relaunch_after_exit".into(),
                target_label: front.to_string(),
                to_screen: next_sid.clone(),
                elapsed_ms: step_t0.elapsed().as_millis() as u64,
                status: "recovered".into(),
            });
            cur_sid = next_sid;
            cur_snap = next_snap;
            continue;
        }

        // 3. Pick an unexplored clickable element on the current screen.
        if let Some((_idx, node, action_key)) =
            pick_next_crawl_candidate(&cur_snap, &cur_sid, &tried, opts.allow_destructive)
        {
            tried.insert((cur_sid.clone(), action_key));
            let label = node.label.clone();
            let tap_target = if let Some(ref r) = node.ref_id {
                TapTarget::Ref { ref_id: r.clone() }
            } else {
                TapTarget::Text {
                    query: label.clone(),
                }
            };

            let tap_res = drv.tap_target(&tap_target).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
            let _ = drv.wait_still(opts.settle_secs).await;

            let (next_sid, next_snap, is_new) =
                observe_and_record(drv, &mut screens, &mut screen_hashes).await?;
            let status = match tap_res {
                Ok(()) if is_new => "discovered_screen",
                Ok(()) if next_sid != cur_sid => "navigated",
                Ok(()) => "same_screen",
                Err(_) => "tap_error",
            };
            transitions.push(CrawlTransition {
                step,
                from_screen: cur_sid.clone(),
                action: "tap".into(),
                target_label: label,
                to_screen: next_sid.clone(),
                elapsed_ms: step_t0.elapsed().as_millis() as u64,
                status: status.into(),
            });

            // If we navigated into a sub-screen, backtrack if we already exhausted it later,
            // or continue exploring from it.
            cur_sid = next_sid;
            cur_snap = next_snap;
            continue;
        }

        // 4. Current screen exhausted: backtrack via visible Back/Close button or `KeyAction::Back` or root relaunch.
        if cur_sid != root_sid {
            let back_btn = cur_snap
                .nodes
                .iter()
                .find(|n| n.clickable && !n.occluded && is_back_label(&n.label))
                .map(|n| n.label.clone());
            let back_label = if let Some(lbl) = back_btn {
                let _ = drv
                    .tap_target(&TapTarget::Text { query: lbl.clone() })
                    .await;
                lbl
            } else {
                let _ = drv.press_key(&KeyAction::Back).await;
                "key:back".into()
            };
            let _ = drv.wait_still(opts.settle_secs).await;
            let (next_sid, next_snap, _) =
                observe_and_record(drv, &mut screens, &mut screen_hashes).await?;
            transitions.push(CrawlTransition {
                step,
                from_screen: cur_sid.clone(),
                action: "backtrack".into(),
                target_label: back_label,
                to_screen: next_sid.clone(),
                elapsed_ms: step_t0.elapsed().as_millis() as u64,
                status: if next_sid != cur_sid { "ok" } else { "stuck" }.into(),
            });
            if next_sid == cur_sid {
                // Stuck on subscreen: relaunch target app to return to root.
                let _ = drv.terminate(&opts.bundle_id).await;
                let _ = drv.open(&opts.bundle_id).await;
                let _ = drv.wait_still(opts.settle_secs).await;
                let (re_sid, re_snap, _) =
                    observe_and_record(drv, &mut screens, &mut screen_hashes).await?;
                cur_sid = re_sid;
                cur_snap = re_snap;
            } else {
                cur_sid = next_sid;
                cur_snap = next_snap;
            }
        } else {
            // Root screen itself has no unexplored elements left — exploration complete!
            break;
        }
    }

    let _ = std::fs::remove_file(&tmp_png);

    let mermaid_graph = render_mermaid_graph(&screens, &transitions);
    let _ = std::fs::write(opts.out_dir.join("crawl-graph.mmd"), &mermaid_graph);

    let report = CrawlReport {
        device_id: drv.id().to_string(),
        bundle_id: opts.bundle_id.clone(),
        elapsed_ms: started.elapsed().as_millis() as u64,
        steps_executed,
        unique_screens: screens.len(),
        total_a11y_errors: screens.iter().map(|s| s.a11y_errors).sum(),
        total_a11y_warnings: screens.iter().map(|s| s.a11y_warnings).sum(),
        total_contrast_failures: screens.iter().map(|s| s.contrast_failures).sum(),
        blank_or_spinner_screens: screens
            .iter()
            .filter(|s| s.health.likely_blank || s.health.likely_loading_spinner)
            .count(),
        unexpected_exits,
        alerts_dismissed,
        screens,
        transitions,
        mermaid_graph,
    };

    let _ = std::fs::write(
        opts.out_dir.join("crawl-report.json"),
        serde_json::to_string_pretty(&report)?,
    );

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{AxSource, RectF32};

    #[test]
    fn destructive_filter_and_candidate_picker_protect_state() {
        assert!(is_destructive_label("Delete Account"));
        assert!(is_destructive_label("초기화"));
        assert!(!is_destructive_label("General"));
        assert!(is_back_label("Back"));

        let snap = AxSnapshot {
            source: AxSource::X86Sim,
            point_width: 402.0,
            point_height: 874.0,
            front_bundle_id: Some("com.apple.Preferences".into()),
            rev: String::new(),
            screen_identity: String::new(),
            nodes: vec![
                AxNode {
                    id: "back".into(),
                    ref_id: Some("@e1".into()),
                    role: "button".into(),
                    label: "Back".into(),
                    value: None,
                    clickable: true,
                    hittable: None,
                    frame: RectF32 {
                        x: 10.0,
                        y: 60.0,
                        w: 60.0,
                        h: 44.0,
                    },
                    hidden_content_below: false,
                    occluded: false,
                    under: None,
                    activation_point: None,
                    is_secure: false,
                },
                AxNode {
                    id: "del".into(),
                    ref_id: Some("@e2".into()),
                    role: "button".into(),
                    label: "Reset All Settings".into(),
                    value: None,
                    clickable: true,
                    hittable: None,
                    frame: RectF32 {
                        x: 16.0,
                        y: 120.0,
                        w: 370.0,
                        h: 52.0,
                    },
                    hidden_content_below: false,
                    occluded: false,
                    under: None,
                    activation_point: None,
                    is_secure: false,
                },
                AxNode {
                    id: "gen".into(),
                    ref_id: Some("@e3".into()),
                    role: "button".into(),
                    label: "General".into(),
                    value: None,
                    clickable: true,
                    hittable: None,
                    frame: RectF32 {
                        x: 16.0,
                        y: 180.0,
                        w: 370.0,
                        h: 52.0,
                    },
                    hidden_content_below: false,
                    occluded: false,
                    under: None,
                    activation_point: None,
                    is_secure: false,
                },
            ],
        }
        .finalize();

        let tried = HashSet::new();
        let (_, picked, key) =
            pick_next_crawl_candidate(&snap, "S1", &tried, false).expect("should pick General");
        assert_eq!(picked.label, "General");
        assert_eq!(key, "button:general");

        let mut tried2 = HashSet::new();
        tried2.insert(("S1".into(), key));
        assert!(pick_next_crawl_candidate(&snap, "S1", &tried2, false).is_none());
    }

    #[test]
    fn write_rgb_png_fast_roundtrips_pixels_and_rejects_mismatched_len() {
        let dir =
            std::env::temp_dir().join(format!("iosmux-crawler-png-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("fast.png");
        let rgb = vec![
            10, 20, 30, 40, 50, 60, // row 0
            70, 80, 90, 100, 110, 120, // row 1
        ];
        write_rgb_png_fast(&path, 2, 2, &rgb).expect("fast PNG encode should succeed");
        let decoded = image::open(&path).expect("valid PNG").to_rgb8();
        assert_eq!((decoded.width(), decoded.height()), (2, 2));
        assert_eq!(decoded.into_raw(), rgb);

        let bad = write_rgb_png_fast(&path, 2, 2, &[1, 2, 3]);
        assert!(bad.is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
