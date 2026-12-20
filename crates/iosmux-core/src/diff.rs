use serde::{Deserialize, Serialize};

use crate::types::RgbFrame;

/// Pixel rectangle mask excluded from visual regression diffing.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct DiffMask {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

impl DiffMask {
    #[inline]
    pub fn contains(&self, px: u32, py: u32) -> bool {
        px >= self.x
            && px < self.x.saturating_add(self.w)
            && py >= self.y
            && py < self.y.saturating_add(self.h)
    }

    /// Parse `x,y,w,h` string into a `DiffMask`.
    pub fn parse(spec: &str) -> Option<Self> {
        let parts: Vec<u32> = spec
            .split(',')
            .map(|s| s.trim().parse::<u32>().ok())
            .collect::<Option<Vec<_>>>()?;
        if parts.len() != 4 {
            return None;
        }
        Some(Self {
            x: parts[0],
            y: parts[1],
            w: parts[2],
            h: parts[3],
        })
    }
}

/// Configuration options for pixel-accurate visual regression diffing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VisualDiffOptions {
    /// Max per-channel RGB difference tolerated before a pixel counts as changed (default: 8).
    #[serde(default = "default_tolerance")]
    pub tolerance: u8,
    /// Max percentage of compared pixels allowed to change before failing (default: 0.2%).
    #[serde(default = "default_threshold_pct")]
    pub threshold_pct: f64,
    /// Ignore the top 6% status bar band (clock, battery, signal jitter).
    #[serde(default = "default_true")]
    pub mask_status_bar: bool,
    /// Extra rectangular pixel masks to exclude (e.g. dynamic timestamps or ads).
    #[serde(default)]
    pub masks: Vec<DiffMask>,
    /// Resize candidate frame to match baseline dimensions before diffing (ideal for Figma mockups).
    #[serde(default)]
    pub resize_to_baseline: bool,
}

fn default_tolerance() -> u8 {
    8
}
fn default_threshold_pct() -> f64 {
    0.2
}
fn default_true() -> bool {
    true
}

impl Default for VisualDiffOptions {
    fn default() -> Self {
        Self {
            tolerance: default_tolerance(),
            threshold_pct: default_threshold_pct(),
            mask_status_bar: true,
            masks: Vec::new(),
            resize_to_baseline: false,
        }
    }
}

/// Result of comparing two RGB24 screenshots.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VisualDiffReport {
    pub passed: bool,
    pub width: u32,
    pub height: u32,
    pub dimension_mismatch: bool,
    pub compared_pixels: u64,
    pub changed_pixels: u64,
    pub changed_pct: f64,
    pub mean_l1: f64,
    pub max_channel_diff: u8,
    pub tolerance: u8,
    pub threshold_pct: f64,
    /// Bounding box `(x, y, w, h)` of all changed pixels, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_bbox: Option<DiffMask>,
    /// Original `(width, height)` of candidate frame if `resize_to_baseline` rescaled it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resized_from: Option<(u32, u32)>,
}

/// Bilinearly resize an RGB24 frame to `(dst_w, dst_h)` in pure Rust.
pub fn resize_rgb_bilinear(src: &RgbFrame, dst_w: u32, dst_h: u32) -> RgbFrame {
    if src.width == dst_w && src.height == dst_h {
        return src.clone();
    }
    if src.width == 0 || src.height == 0 || dst_w == 0 || dst_h == 0 {
        return RgbFrame {
            width: dst_w,
            height: dst_h,
            rgb: vec![0u8; (dst_w as usize) * (dst_h as usize) * 3],
        };
    }
    let sw = src.width as usize;
    let sh = src.height as usize;
    let dw = dst_w as usize;
    let dh = dst_h as usize;
    let mut out = vec![0u8; dw * dh * 3];
    let scale_x = (sw as f32) / (dw as f32);
    let scale_y = (sh as f32) / (dh as f32);

    for dy in 0..dh {
        let fy = ((dy as f32 + 0.5) * scale_y - 0.5).clamp(0.0, (sh - 1) as f32);
        let y0 = fy.floor() as usize;
        let y1 = (y0 + 1).min(sh - 1);
        let wy = fy - (y0 as f32);

        for dx in 0..dw {
            let fx = ((dx as f32 + 0.5) * scale_x - 0.5).clamp(0.0, (sw - 1) as f32);
            let x0 = fx.floor() as usize;
            let x1 = (x0 + 1).min(sw - 1);
            let wx = fx - (x0 as f32);

            let i00 = (y0 * sw + x0) * 3;
            let i10 = (y0 * sw + x1) * 3;
            let i01 = (y1 * sw + x0) * 3;
            let i11 = (y1 * sw + x1) * 3;
            let o = (dy * dw + dx) * 3;

            if i11 + 2 >= src.rgb.len() {
                continue;
            }
            for c in 0..3 {
                let top = src.rgb[i00 + c] as f32 * (1.0 - wx) + src.rgb[i10 + c] as f32 * wx;
                let bot = src.rgb[i01 + c] as f32 * (1.0 - wx) + src.rgb[i11 + c] as f32 * wx;
                let v = top * (1.0 - wy) + bot * wy;
                out[o + c] = v.round().clamp(0.0, 255.0) as u8;
            }
        }
    }
    RgbFrame {
        width: dst_w,
        height: dst_h,
        rgb: out,
    }
}

/// Compare two RGB24 frames and optionally render a visual diff image
/// (dimmed grayscale baseline + vivid magenta highlights on changed pixels + cyan diff bbox).
pub fn compare_rgb_frames(
    baseline: &RgbFrame,
    current: &RgbFrame,
    opts: &VisualDiffOptions,
    render_diff_overlay: bool,
) -> (VisualDiffReport, Option<RgbFrame>) {
    let resized_holder;
    let (cur, resized_from) = if opts.resize_to_baseline
        && baseline.width > 0
        && baseline.height > 0
        && current.width > 0
        && current.height > 0
        && (current.width != baseline.width || current.height != baseline.height)
    {
        resized_holder = resize_rgb_bilinear(current, baseline.width, baseline.height);
        (&resized_holder, Some((current.width, current.height)))
    } else {
        (current, None)
    };

    let w = baseline.width.min(cur.width);
    let h = baseline.height.min(cur.height);
    let dimension_mismatch = baseline.width != cur.width || baseline.height != cur.height;

    if w == 0 || h == 0 {
        return (
            VisualDiffReport {
                passed: !dimension_mismatch,
                width: w,
                height: h,
                dimension_mismatch,
                compared_pixels: 0,
                changed_pixels: 0,
                changed_pct: if dimension_mismatch { 100.0 } else { 0.0 },
                mean_l1: 0.0,
                max_channel_diff: 0,
                tolerance: opts.tolerance,
                threshold_pct: opts.threshold_pct,
                diff_bbox: None,
                resized_from,
            },
            None,
        );
    }

    let status_bar_h = if opts.mask_status_bar {
        ((h as f64) * 0.06).round() as u32
    } else {
        0
    };

    let mut diff_rgb = if render_diff_overlay {
        vec![0u8; (w as usize) * (h as usize) * 3]
    } else {
        Vec::new()
    };

    let mut compared_pixels: u64 = 0;
    let mut changed_pixels: u64 = 0;
    let mut l1_sum: u64 = 0;
    let mut max_ch_diff: u8 = 0;

    let mut min_x = u32::MAX;
    let mut min_y = u32::MAX;
    let mut max_x = 0u32;
    let mut max_y = 0u32;

    let bw = baseline.width as usize;
    let cw = cur.width as usize;
    let ow = w as usize;

    for y in 0..h {
        let b_row = (y as usize) * bw * 3;
        let c_row = (y as usize) * cw * 3;
        let o_row = (y as usize) * ow * 3;
        let in_status_bar = y < status_bar_h;

        for x in 0..w {
            let bx = b_row + (x as usize) * 3;
            let cx = c_row + (x as usize) * 3;
            if bx + 2 >= baseline.rgb.len() || cx + 2 >= cur.rgb.len() {
                continue;
            }
            let (br, bg, bb) = (baseline.rgb[bx], baseline.rgb[bx + 1], baseline.rgb[bx + 2]);
            let (cr, cg, cb) = (cur.rgb[cx], cur.rgb[cx + 1], cur.rgb[cx + 2]);

            let masked = in_status_bar || opts.masks.iter().any(|m| m.contains(x, y));
            if masked {
                if render_diff_overlay {
                    let ox = o_row + (x as usize) * 3;
                    let gray = ((77 * br as u32 + 150 * bg as u32 + 29 * bb as u32) >> 9) as u8;
                    diff_rgb[ox] = gray;
                    diff_rgb[ox + 1] = gray;
                    diff_rgb[ox + 2] = gray.saturating_add(16);
                }
                continue;
            }

            compared_pixels += 1;
            let dr = br.abs_diff(cr);
            let dg = bg.abs_diff(cg);
            let db = bb.abs_diff(cb);
            let ch_max = dr.max(dg).max(db);
            l1_sum += (dr as u64 + dg as u64 + db as u64) / 3;
            if ch_max > max_ch_diff {
                max_ch_diff = ch_max;
            }

            let is_changed = ch_max > opts.tolerance;
            if is_changed {
                changed_pixels += 1;
                if x < min_x {
                    min_x = x;
                }
                if y < min_y {
                    min_y = y;
                }
                if x > max_x {
                    max_x = x;
                }
                if y > max_y {
                    max_y = y;
                }
                if render_diff_overlay {
                    let ox = o_row + (x as usize) * 3;
                    // Vivid magenta/red highlight scaled by severity
                    let boost = ch_max.saturating_add(80);
                    diff_rgb[ox] = 255;
                    diff_rgb[ox + 1] = 24;
                    diff_rgb[ox + 2] = boost;
                }
            } else if render_diff_overlay {
                let ox = o_row + (x as usize) * 3;
                // Dimmed grayscale context so changes pop immediately
                let gray =
                    (((77 * br as u32 + 150 * bg as u32 + 29 * bb as u32) >> 8) * 3 / 5) as u8;
                diff_rgb[ox] = gray;
                diff_rgb[ox + 1] = gray;
                diff_rgb[ox + 2] = gray;
            }
        }
    }

    let diff_bbox = if changed_pixels > 0 {
        Some(DiffMask {
            x: min_x,
            y: min_y,
            w: max_x - min_x + 1,
            h: max_y - min_y + 1,
        })
    } else {
        None
    };

    // Draw a 2px cyan bounding box around the changed region in the overlay image.
    if render_diff_overlay && let Some(bb) = diff_bbox {
        let x0 = bb.x.saturating_sub(2) as usize;
        let y0 = bb.y.saturating_sub(2) as usize;
        let x1 = (bb.x + bb.w + 1).min(w.saturating_sub(1)) as usize;
        let y1 = (bb.y + bb.h + 1).min(h.saturating_sub(1)) as usize;
        for t in 0..2usize {
            let yt = (y0 + t).min(h as usize - 1);
            let yb = y1.saturating_sub(t);
            for x in x0..=x1 {
                for y in [yt, yb] {
                    let off = (y * ow + x) * 3;
                    diff_rgb[off] = 0;
                    diff_rgb[off + 1] = 230;
                    diff_rgb[off + 2] = 255;
                }
            }
            let xl = (x0 + t).min(w as usize - 1);
            let xr = x1.saturating_sub(t);
            for y in y0..=y1 {
                for x in [xl, xr] {
                    let off = (y * ow + x) * 3;
                    diff_rgb[off] = 0;
                    diff_rgb[off + 1] = 230;
                    diff_rgb[off + 2] = 255;
                }
            }
        }
    }

    let changed_pct = if compared_pixels == 0 {
        0.0
    } else {
        (changed_pixels as f64) * 100.0 / (compared_pixels as f64)
    };
    let mean_l1 = if compared_pixels == 0 {
        0.0
    } else {
        (l1_sum as f64) / (compared_pixels as f64)
    };
    let passed = !dimension_mismatch && changed_pct <= opts.threshold_pct;

    let report = VisualDiffReport {
        passed,
        width: w,
        height: h,
        dimension_mismatch,
        compared_pixels,
        changed_pixels,
        changed_pct,
        mean_l1,
        max_channel_diff: max_ch_diff,
        tolerance: opts.tolerance,
        threshold_pct: opts.threshold_pct,
        diff_bbox,
        resized_from,
    };

    let overlay = render_diff_overlay.then_some(RgbFrame {
        width: w,
        height: h,
        rgb: diff_rgb,
    });
    (report, overlay)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn visual_diff_ignores_status_bar_and_locates_changed_bbox() {
        let w = 100u32;
        let h = 200u32;
        let base = RgbFrame {
            width: w,
            height: h,
            rgb: vec![200u8; (w * h * 3) as usize],
        };
        let mut cur = base.clone();

        // Change status bar (y = 2) -> should be masked out!
        for x in 10..40 {
            let off = ((2 * w + x) * 3) as usize;
            cur.rgb[off] = 10;
            cur.rgb[off + 1] = 10;
            cur.rgb[off + 2] = 10;
        }
        let (rep_same, _) = compare_rgb_frames(&base, &cur, &VisualDiffOptions::default(), false);
        assert!(rep_same.passed);
        assert_eq!(rep_same.changed_pixels, 0);

        // Change a 10x10 patch at (30, 80) -> should be detected with exact bbox!
        for y in 80..90 {
            for x in 30..40 {
                let off = ((y * w + x) * 3) as usize;
                cur.rgb[off] = 20;
                cur.rgb[off + 1] = 220;
                cur.rgb[off + 2] = 30;
            }
        }
        let (rep_diff, overlay) =
            compare_rgb_frames(&base, &cur, &VisualDiffOptions::default(), true);
        assert!(!rep_diff.passed);
        assert_eq!(rep_diff.changed_pixels, 100);
        let bb = rep_diff.diff_bbox.unwrap();
        assert_eq!((bb.x, bb.y, bb.w, bb.h), (30, 80, 10, 10));
        assert!(overlay.is_some());
    }

    #[test]
    fn visual_diff_resize_to_baseline_handles_figma_scale_differences() {
        let base = RgbFrame {
            width: 80,
            height: 160,
            rgb: vec![120u8; 80 * 160 * 3],
        };
        let cur_2x = RgbFrame {
            width: 160,
            height: 320,
            rgb: vec![120u8; 160 * 320 * 3],
        };
        // Without resize_to_baseline -> fails dimension_mismatch
        let (rep_fail, _) =
            compare_rgb_frames(&base, &cur_2x, &VisualDiffOptions::default(), false);
        assert!(!rep_fail.passed);
        assert!(rep_fail.dimension_mismatch);

        // With resize_to_baseline -> passes cleanly with resized_from metadata
        let opts = VisualDiffOptions {
            resize_to_baseline: true,
            ..VisualDiffOptions::default()
        };
        let (rep_ok, _) = compare_rgb_frames(&base, &cur_2x, &opts, false);
        assert!(rep_ok.passed);
        assert!(!rep_ok.dimension_mismatch);
        assert_eq!(rep_ok.resized_from, Some((160, 320)));
    }
}
