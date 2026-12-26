//! Zero-SDK iOS Cold Launch Profiler (`TTID` & `TTFD`):
//! Measures Time to Initial Display (first non-blank visual frame distinct from SpringBoard)
//! and Time to Full Display (first settled frame with no further visual churn or spinner)
//! purely from the display pipeline (`screenshot_rgb` SHM or `screenshot` PNG) — no app SDK required.

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::driver::IosDriver;
use crate::error::Result;
use crate::types::RgbFrame;
use crate::vision::{analyze_screen_health, dhash64, format_dhash, hamming_distance};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LaunchSample {
    pub run: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttid_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttfd_ms: Option<u64>,
    pub timed_out: bool,
    pub frames_sampled: usize,
    pub baseline_dhash: String,
    pub final_dhash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LaunchBenchReport {
    pub device_id: String,
    pub bundle_id: String,
    pub runs: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttid_min_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttid_p50_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttid_max_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttfd_min_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttfd_p50_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttfd_max_ms: Option<u64>,
    pub samples: Vec<LaunchSample>,
}

async fn grab_rgb(drv: &dyn IosDriver) -> Result<RgbFrame> {
    if let Ok(Some(frame)) = drv.screenshot_rgb().await {
        return Ok(frame);
    }
    let tmp = std::env::temp_dir().join(format!(
        "iosmux-launch-{}-{}.png",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let meta = match drv.screenshot(&tmp).await {
        Ok(m) => m,
        Err(e) => {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(e);
        }
    };
    let decode_path = meta.path;
    let cleanup_path = tmp;
    tokio::task::spawn_blocking(move || {
        let decode_res = image::open(&decode_path).map(|img| img.to_rgb8());
        let _ = std::fs::remove_file(&cleanup_path);
        let img = decode_res.map_err(|e| crate::error::IosmuxError::Parse {
            context: "launch screenshot decode".into(),
            detail: e.to_string(),
        })?;
        Ok(RgbFrame {
            width: img.width(),
            height: img.height(),
            rgb: img.into_raw(),
        })
    })
    .await
    .map_err(|e| crate::error::IosmuxError::Parse {
        context: "launch screenshot decode join".into(),
        detail: e.to_string(),
    })?
}

/// Fast stride-sampled mean L1 pixel difference over the body (skipping top 6% status bar).
fn body_mean_l1(a: &RgbFrame, b: &RgbFrame) -> f64 {
    if a.width != b.width || a.height != b.height || a.width == 0 || a.height == 0 {
        return 255.0;
    }
    let w = a.width as usize;
    let h = a.height as usize;
    let y0 = ((h as f64) * 0.06).round() as usize;
    let step_x = (w / 48).max(1);
    let step_y = (h / 64).max(1);
    let mut sum: u64 = 0;
    let mut count: u64 = 0;
    let mut y = y0;
    while y < h {
        let row = y * w * 3;
        let mut x = 0;
        while x < w {
            let off = row + x * 3;
            if off + 2 < a.rgb.len() && off + 2 < b.rgb.len() {
                sum += a.rgb[off].abs_diff(b.rgb[off]) as u64
                    + a.rgb[off + 1].abs_diff(b.rgb[off + 1]) as u64
                    + a.rgb[off + 2].abs_diff(b.rgb[off + 2]) as u64;
                count += 3;
            }
            x += step_x;
        }
        y += step_y;
    }
    if count == 0 {
        0.0
    } else {
        (sum as f64) / (count as f64)
    }
}

fn summarize(vals: &[u64]) -> (Option<u64>, Option<u64>, Option<u64>) {
    if vals.is_empty() {
        return (None, None, None);
    }
    let mut sorted = vals.to_vec();
    sorted.sort_unstable();
    let min = sorted.first().copied();
    let max = sorted.last().copied();
    let p50 = Some(sorted[sorted.len() / 2]);
    (min, p50, max)
}

/// Run `runs` cold launches of `bundle_id` and compute TTID & TTFD percentiles.
pub async fn measure_cold_launch(
    drv: &dyn IosDriver,
    bundle_id: &str,
    runs: usize,
    timeout_secs: u64,
) -> Result<LaunchBenchReport> {
    let n = runs.max(1);
    let budget = Duration::from_secs(timeout_secs.max(3));
    let mut samples = Vec::with_capacity(n);

    for run_idx in 1..=n {
        let _ = drv.terminate(bundle_id).await;
        tokio::time::sleep(Duration::from_millis(450)).await;

        let base_frame = Arc::new(grab_rgb(drv).await?);
        let base_for_hash = Arc::clone(&base_frame);
        let base_dhash = tokio::task::spawn_blocking(move || {
            dhash64(
                base_for_hash.width,
                base_for_hash.height,
                &base_for_hash.rgb,
                true,
            )
        })
        .await
        .map_err(|e| crate::error::IosmuxError::Parse {
            context: "launch baseline hash join".into(),
            detail: e.to_string(),
        })?;

        let t0 = Instant::now();
        drv.open(bundle_id).await?;
        let poll_start = Instant::now();

        let mut ttid_ms: Option<u64> = None;
        let mut ttfd_ms: Option<u64> = None;
        let mut prev_frame: Option<Arc<RgbFrame>> = None;
        let mut quiet_since: Option<(Instant, u64)> = None;
        let mut quiet_streak: usize = 0;
        let mut frames_sampled = 0usize;
        let mut last_dhash = base_dhash;

        while poll_start.elapsed() < budget {
            let cur = Arc::new(grab_rgb(drv).await?);
            let now = Instant::now();
            let elapsed = t0.elapsed().as_millis() as u64;
            frames_sampled += 1;

            let cur_bg = Arc::clone(&cur);
            let base_bg = Arc::clone(&base_frame);
            let prev_bg = if ttid_ms.is_some() {
                prev_frame.as_ref().map(Arc::clone)
            } else {
                None
            };
            let (health, cur_dhash, diff_from_base, step_l1) =
                tokio::task::spawn_blocking(move || {
                    let health = analyze_screen_health(cur_bg.width, cur_bg.height, &cur_bg.rgb);
                    let cur_dhash = u64::from_str_radix(&health.dhash_hex, 16).unwrap_or(0);
                    let diff_from_base = body_mean_l1(&base_bg, &cur_bg);
                    let step_l1 = prev_bg.as_deref().map(|prev| body_mean_l1(prev, &cur_bg));
                    (health, cur_dhash, diff_from_base, step_l1)
                })
                .await
                .map_err(|e| crate::error::IosmuxError::Parse {
                    context: "launch frame analysis join".into(),
                    detail: e.to_string(),
                })?;

            last_dhash = cur_dhash;
            let hdist = hamming_distance(base_dhash, cur_dhash);

            // TTID: first non-blank frame visually distinct from pre-launch SpringBoard
            if ttid_ms.is_none() && !health.likely_blank && (hdist >= 6 || diff_from_base >= 4.0) {
                ttid_ms = Some(elapsed);
            }

            // TTFD: first moment after TTID when consecutive frames settle cleanly for >= 250ms
            if let Some(step_l1) = step_l1 {
                if step_l1 <= 1.2 && !health.likely_loading_spinner && !health.likely_blank {
                    quiet_streak += 1;
                    let (q_inst, q_ms) = *quiet_since.get_or_insert((now, elapsed));
                    if q_inst.elapsed() >= Duration::from_millis(250) && quiet_streak >= 2 {
                        ttfd_ms = Some(q_ms);
                        break;
                    }
                } else {
                    quiet_since = None;
                    quiet_streak = 0;
                }
            }

            prev_frame = Some(cur);
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        let timed_out = ttid_ms.is_none() || ttfd_ms.is_none();
        samples.push(LaunchSample {
            run: run_idx,
            ttid_ms,
            ttfd_ms,
            timed_out,
            frames_sampled,
            baseline_dhash: format_dhash(base_dhash),
            final_dhash: format_dhash(last_dhash),
        });
    }

    let ttids: Vec<u64> = samples.iter().filter_map(|s| s.ttid_ms).collect();
    let ttfds: Vec<u64> = samples.iter().filter_map(|s| s.ttfd_ms).collect();
    let (ttid_min_ms, ttid_p50_ms, ttid_max_ms) = summarize(&ttids);
    let (ttfd_min_ms, ttfd_p50_ms, ttfd_max_ms) = summarize(&ttfds);

    Ok(LaunchBenchReport {
        device_id: drv.id().to_string(),
        bundle_id: bundle_id.to_string(),
        runs: n,
        ttid_min_ms,
        ttid_p50_ms,
        ttid_max_ms,
        ttfd_min_ms,
        ttfd_p50_ms,
        ttfd_max_ms,
        samples,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{
        AppArtifact, Appearance, AxSnapshot, AxSource, DeviceKind, DriverCapabilities, FrameMeta,
        HealthReport, HealthStatus, ScrollDir,
    };
    use async_trait::async_trait;
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn make_pattern_frame(w: u32, h: u32, seed: u8) -> RgbFrame {
        let mut rgb = vec![0u8; (w * h * 3) as usize];
        for y in 0..h {
            for x in 0..w {
                let off = ((y * w + x) * 3) as usize;
                let stripe = (((x / 8) + (y / 8) + seed as u32) % 2) as u8;
                let v = if stripe == 0 {
                    seed.wrapping_mul(40)
                } else {
                    240u8.saturating_sub(seed.wrapping_mul(20))
                };
                rgb[off] = v;
                rgb[off + 1] = v.wrapping_add(seed * 17);
                rgb[off + 2] = 255u8.saturating_sub(v);
            }
        }
        RgbFrame {
            width: w,
            height: h,
            rgb,
        }
    }

    struct LaunchMockDriver {
        step: AtomicUsize,
    }

    #[async_trait]
    impl IosDriver for LaunchMockDriver {
        fn id(&self) -> &str {
            "launch-mock"
        }
        fn kind(&self) -> DeviceKind {
            DeviceKind::X86Sim
        }
        fn capabilities(&self) -> DriverCapabilities {
            DriverCapabilities::default()
        }
        async fn health_check(&self) -> Result<HealthReport> {
            Ok(HealthReport {
                device_id: "launch-mock".into(),
                kind: DeviceKind::X86Sim,
                status: HealthStatus::Ready,
                summary: "ok".into(),
                details: vec![],
                checked_at: chrono::Utc::now(),
            })
        }
        async fn prepare(&self) -> Result<()> {
            Ok(())
        }
        async fn install(&self, _: &AppArtifact) -> Result<String> {
            Ok("com.test".into())
        }
        async fn open(&self, _: &str) -> Result<()> {
            Ok(())
        }
        async fn terminate(&self, _: &str) -> Result<()> {
            self.step.store(0, Ordering::SeqCst);
            Ok(())
        }
        async fn snapshot_ax(&self) -> Result<AxSnapshot> {
            Ok(AxSnapshot {
                source: AxSource::X86Sim,
                point_width: 393.0,
                point_height: 852.0,
                front_bundle_id: None,
                rev: String::new(),
                screen_identity: String::new(),
                nodes: vec![],
            }
            .finalize())
        }
        async fn screenshot(&self, out_path: &Path) -> Result<FrameMeta> {
            Ok(FrameMeta {
                path: out_path.to_path_buf(),
                width: 64,
                height: 128,
                bytes: 0,
                captured_at: chrono::Utc::now(),
            })
        }
        async fn screenshot_rgb(&self) -> Result<Option<RgbFrame>> {
            let s = self.step.fetch_add(1, Ordering::SeqCst);
            // 0: SpringBoard baseline
            // 1: Blank white splash (ignored for TTID)
            // 2: Initial UI (TTID!)
            // 3+: Final settled UI (TTFD!)
            let frame = match s {
                0 => make_pattern_frame(64, 128, 1),
                1 => RgbFrame {
                    width: 64,
                    height: 128,
                    rgb: vec![255u8; 64 * 128 * 3],
                },
                2 => make_pattern_frame(64, 128, 3),
                _ => make_pattern_frame(64, 128, 5),
            };
            Ok(Some(frame))
        }
        async fn tap(&self, _: f32, _: f32) -> Result<()> {
            Ok(())
        }
        async fn scroll(&self, _: ScrollDir, _: f32) -> Result<()> {
            Ok(())
        }
        async fn set_appearance(&self, _: Appearance) -> Result<()> {
            Ok(())
        }
        async fn park(&self) -> Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn measures_cold_launch_ttid_and_ttfd_zero_sdk() {
        let drv = LaunchMockDriver {
            step: AtomicUsize::new(0),
        };
        let rep = measure_cold_launch(&drv, "com.example.App", 2, 5)
            .await
            .unwrap();
        assert_eq!(rep.runs, 2);
        assert!(rep.ttid_p50_ms.is_some());
        assert!(rep.ttfd_p50_ms.is_some());
        assert!(rep.ttfd_p50_ms.unwrap() >= rep.ttid_p50_ms.unwrap());
        assert!(rep.samples.iter().all(|s| !s.timed_out));
    }

    struct BadPngFallbackDriver {
        last_path: std::sync::Mutex<Option<std::path::PathBuf>>,
    }

    #[async_trait]
    impl IosDriver for BadPngFallbackDriver {
        fn id(&self) -> &str {
            "bad-png-mock"
        }
        fn kind(&self) -> DeviceKind {
            DeviceKind::IphoneSim
        }
        fn capabilities(&self) -> DriverCapabilities {
            DriverCapabilities::default()
        }
        async fn health_check(&self) -> Result<HealthReport> {
            Ok(HealthReport::unavailable(
                "bad-png-mock",
                DeviceKind::IphoneSim,
                "mock",
            ))
        }
        async fn prepare(&self) -> Result<()> {
            Ok(())
        }
        async fn install(&self, _: &AppArtifact) -> Result<String> {
            Ok("com.test".into())
        }
        async fn open(&self, _: &str) -> Result<()> {
            Ok(())
        }
        async fn terminate(&self, _: &str) -> Result<()> {
            Ok(())
        }
        async fn snapshot_ax(&self) -> Result<AxSnapshot> {
            Ok(AxSnapshot {
                source: AxSource::X86Sim,
                point_width: 393.0,
                point_height: 852.0,
                front_bundle_id: None,
                rev: String::new(),
                screen_identity: String::new(),
                nodes: vec![],
            }
            .finalize())
        }
        async fn screenshot(&self, out_path: &Path) -> Result<FrameMeta> {
            std::fs::write(out_path, b"not-a-valid-png").unwrap();
            *self.last_path.lock().unwrap() = Some(out_path.to_path_buf());
            Ok(FrameMeta {
                path: out_path.to_path_buf(),
                width: 0,
                height: 0,
                bytes: 15,
                captured_at: chrono::Utc::now(),
            })
        }
        async fn screenshot_rgb(&self) -> Result<Option<RgbFrame>> {
            Ok(None)
        }
        async fn tap(&self, _: f32, _: f32) -> Result<()> {
            Ok(())
        }
        async fn scroll(&self, _: ScrollDir, _: f32) -> Result<()> {
            Ok(())
        }
        async fn set_appearance(&self, _: Appearance) -> Result<()> {
            Ok(())
        }
        async fn park(&self) -> Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn grab_rgb_fallback_cleans_temp_file_on_decode_error() {
        let drv = BadPngFallbackDriver {
            last_path: std::sync::Mutex::new(None),
        };
        let err = grab_rgb(&drv).await.unwrap_err();
        assert!(err.to_string().contains("launch screenshot decode"));
        let created = drv
            .last_path
            .lock()
            .unwrap()
            .clone()
            .expect("path recorded");
        assert!(
            !created.exists(),
            "temp PNG should be removed even when decode fails: {}",
            created.display()
        );
    }
}
