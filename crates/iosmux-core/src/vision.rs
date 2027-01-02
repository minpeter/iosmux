//! Pure-Rust, zero-dependency perceptual vision primitives for iOS visual QA & crawling:
//! - 64-bit perceptual difference hash (`dhash64`) with optional top-6% status-bar masking
//! - WCAG 2.1 relative-luminance contrast estimator over real rendered AX element bounds
//! - Blank / splash / centered-spinner screen-health heuristic

use serde::{Deserialize, Serialize};

use crate::types::{AxSnapshot, RectF32};

/// Compute a 64-bit perceptual difference hash (9x8 luma grid) over an RGB24 frame.
/// When `mask_status_bar` is true, the top 6% of the frame (clock/signal/battery) is skipped
/// so identical screens captured at different timestamps hash identically.
pub fn dhash64(width: u32, height: u32, rgb: &[u8], mask_status_bar: bool) -> u64 {
    let w = width as usize;
    let h = height as usize;
    if w < 9 || h < 8 || rgb.len() < w.saturating_mul(h).saturating_mul(3) {
        return 0;
    }

    let y_start = if mask_status_bar {
        ((h as f64) * 0.06).round() as usize
    } else {
        0
    };
    let eff_h = h.saturating_sub(y_start).max(8);

    // Sample a 9x8 average-luminance grid (stride-sampled for sub-millisecond speed).
    let mut grid = [0u32; 9 * 8];
    let row_bytes = w * 3;
    for gy in 0..8 {
        let sy0 = y_start + (gy * eff_h) / 8;
        let sy1 = (y_start + ((gy + 1) * eff_h) / 8).max(sy0 + 1).min(h);
        let y_step = ((sy1 - sy0) / 8).max(1);
        for gx in 0..9 {
            let sx0 = (gx * w) / 9;
            let sx1 = (((gx + 1) * w) / 9).max(sx0 + 1).min(w);
            let x_step = ((sx1 - sx0) / 8).max(1);

            let mut sum = 0u64;
            let mut count = 0u64;
            let mut sy = sy0;
            while sy < sy1 {
                let row_off = sy * row_bytes;
                let mut sx = sx0;
                while sx < sx1 {
                    let off = row_off + sx * 3;
                    // Fast integer Rec.709 luma scaled by 256.
                    let luma = (54 * rgb[off] as u64
                        + 183 * rgb[off + 1] as u64
                        + 19 * rgb[off + 2] as u64)
                        >> 8;
                    sum += luma;
                    count += 1;
                    sx += x_step;
                }
                sy += y_step;
            }
            grid[gy * 9 + gx] = sum.checked_div(count).unwrap_or(0) as u32;
        }
    }

    let mut hash = 0u64;
    let mut bit = 0u32;
    for gy in 0..8 {
        for gx in 0..8 {
            if grid[gy * 9 + gx] > grid[gy * 9 + gx + 1] {
                hash |= 1u64 << bit;
            }
            bit += 1;
        }
    }
    hash
}

/// Bitwise Hamming distance between two 64-bit perceptual hashes (`0` = identical, `<= 6` = near-duplicate).
#[inline]
pub fn hamming_distance(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

/// Format a 64-bit `dHash` as a fixed 16-char lowercase hex string.
pub fn format_dhash(h: u64) -> String {
    format!("{h:016x}")
}

/// WCAG 2.1 visual contrast finding for a rendered UI element.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContrastFinding {
    pub ref_id: String,
    pub role: String,
    pub label: String,
    pub frame: RectF32,
    pub estimated_ratio: f64,
    pub required_ratio: f64,
    pub passes_aa: bool,
}

/// Estimate real-pixel WCAG 2.1 contrast ratio `(L1 + 0.05) / (L2 + 0.05)` for each visible
/// labeled element in `snap` using the 5th vs 95th percentile relative luminance inside its box.
pub fn estimate_ax_contrast(
    width: u32,
    height: u32,
    rgb: &[u8],
    snap: &AxSnapshot,
    min_ratio: f64,
) -> Vec<ContrastFinding> {
    let w = width as usize;
    let h = height as usize;
    if w < 16 || h < 16 || rgb.len() < w.saturating_mul(h).saturating_mul(3) {
        return Vec::new();
    }
    let pw = if snap.point_width > 1.0 {
        snap.point_width
    } else {
        402.0
    };
    let ph = if snap.point_height > 1.0 {
        snap.point_height
    } else {
        874.0
    };
    let sx = (w as f32) / pw;
    let sy = (h as f32) / ph;
    let row_bytes = w * 3;

    let mut findings = Vec::new();
    let mut lumas = Vec::with_capacity(256);

    for (i, node) in snap.nodes.iter().enumerate() {
        if node.occluded || node.label.trim().is_empty() {
            continue;
        }
        if node.frame.w < 14.0 || node.frame.h < 14.0 {
            continue;
        }
        // Skip status bar chrome.
        if node.frame.y < 54.0 && node.frame.h <= 44.0 {
            continue;
        }

        let x0 = (node.frame.x * sx).round().clamp(0.0, (w - 1) as f32) as usize;
        let y0 = (node.frame.y * sy).round().clamp(0.0, (h - 1) as f32) as usize;
        let x1 = ((node.frame.x + node.frame.w) * sx)
            .round()
            .clamp(0.0, w as f32) as usize;
        let y1 = ((node.frame.y + node.frame.h) * sy)
            .round()
            .clamp(0.0, h as f32) as usize;
        if x1 <= x0 + 4 || y1 <= y0 + 4 {
            continue;
        }

        // Inset by 1px to avoid sampling sibling borders.
        let ix0 = x0 + 1;
        let iy0 = y0 + 1;
        let ix1 = x1 - 1;
        let iy1 = y1 - 1;
        let step_x = ((ix1 - ix0) / 16).max(1);
        let step_y = ((iy1 - iy0) / 16).max(1);

        lumas.clear();
        let mut y = iy0;
        while y < iy1 {
            let row_off = y * row_bytes;
            let mut x = ix0;
            while x < ix1 {
                let off = row_off + x * 3;
                lumas.push(srgb_relative_luminance(
                    rgb[off],
                    rgb[off + 1],
                    rgb[off + 2],
                ));
                x += step_x;
            }
            y += step_y;
        }
        if lumas.len() < 8 {
            continue;
        }
        lumas.sort_by(|a, b| a.total_cmp(b));
        let lo = lumas[lumas.len() / 20];
        let hi = lumas[(lumas.len() * 19) / 20];
        let ratio = (hi + 0.05) / (lo + 0.05);
        let required = if node.frame.h >= 36.0 {
            min_ratio.min(3.0)
        } else {
            min_ratio
        };
        let passes = ratio >= required;
        if !passes {
            findings.push(ContrastFinding {
                ref_id: node.display_ref(i),
                role: node.role.clone(),
                label: node.label.clone(),
                frame: node.frame,
                estimated_ratio: (ratio * 100.0).round() / 100.0,
                required_ratio: required,
                passes_aa: false,
            });
        }
    }
    findings
}

/// W3C WCAG 2.1 sRGB relative luminance in `[0.0, 1.0]`.
#[inline]
pub fn srgb_relative_luminance(r: u8, g: u8, b: u8) -> f64 {
    #[inline]
    fn lin(c: u8) -> f64 {
        let v = (c as f64) / 255.0;
        if v <= 0.04045 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    }
    0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)
}

/// Visual health heuristic summarizing whether a captured frame looks blank, loading, or rich UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScreenHealthHeuristic {
    pub body_luma_std: f64,
    pub outer_luma_std: f64,
    pub center_luma_std: f64,
    pub likely_blank: bool,
    pub likely_loading_spinner: bool,
    pub dhash_hex: String,
}

/// Analyze body vs outer-ring vs center luminance variance to detect blank screens or loading spinners.
pub fn analyze_screen_health(width: u32, height: u32, rgb: &[u8]) -> ScreenHealthHeuristic {
    let w = width as usize;
    let h = height as usize;
    let hash = dhash64(width, height, rgb, true);
    if w < 16 || h < 16 || rgb.len() < w.saturating_mul(h).saturating_mul(3) {
        return ScreenHealthHeuristic {
            body_luma_std: 0.0,
            outer_luma_std: 0.0,
            center_luma_std: 0.0,
            likely_blank: true,
            likely_loading_spinner: false,
            dhash_hex: format_dhash(hash),
        };
    }

    let y0 = ((h as f64) * 0.08).round() as usize;
    let y1 = ((h as f64) * 0.94).round() as usize;
    let cx0 = (w * 35) / 100;
    let cx1 = (w * 65) / 100;
    let cy0 = (h * 35) / 100;
    let cy1 = (h * 65) / 100;

    let step_x = (w / 64).max(1);
    let step_y = ((y1 - y0) / 96).max(1);
    let row_bytes = w * 3;

    let (mut b_sum, mut b_sq, mut b_n) = (0.0f64, 0.0f64, 0u64);
    let (mut o_sum, mut o_sq, mut o_n) = (0.0f64, 0.0f64, 0u64);
    let (mut c_sum, mut c_sq, mut c_n) = (0.0f64, 0.0f64, 0u64);

    let mut y = y0;
    while y < y1 {
        let row_off = y * row_bytes;
        let mut x = 0usize;
        while x < w {
            let off = row_off + x * 3;
            let luma = 0.2126 * rgb[off] as f64
                + 0.7152 * rgb[off + 1] as f64
                + 0.0722 * rgb[off + 2] as f64;
            b_sum += luma;
            b_sq += luma * luma;
            b_n += 1;
            if x >= cx0 && x < cx1 && y >= cy0 && y < cy1 {
                c_sum += luma;
                c_sq += luma * luma;
                c_n += 1;
            } else {
                o_sum += luma;
                o_sq += luma * luma;
                o_n += 1;
            }
            x += step_x;
        }
        y += step_y;
    }

    let stddev = |s: f64, sq: f64, n: u64| -> f64 {
        if n == 0 {
            return 0.0;
        }
        let mean = s / n as f64;
        ((sq / n as f64) - mean * mean).max(0.0).sqrt()
    };

    let body_std = stddev(b_sum, b_sq, b_n);
    let outer_std = stddev(o_sum, o_sq, o_n);
    let center_std = stddev(c_sum, c_sq, c_n);

    let likely_blank = body_std < 2.5;
    // Classic iOS loading / spinner screen: nearly uniform background outside center, active indicator inside center.
    let likely_loading_spinner = !likely_blank && outer_std < 3.5 && center_std > 10.0;

    ScreenHealthHeuristic {
        body_luma_std: (body_std * 100.0).round() / 100.0,
        outer_luma_std: (outer_std * 100.0).round() / 100.0,
        center_luma_std: (center_std * 100.0).round() / 100.0,
        likely_blank,
        likely_loading_spinner,
        dhash_hex: format_dhash(hash),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{AxNode, AxSource};

    #[test]
    fn dhash_ignores_status_bar_and_detects_layout_change() {
        let (w, h) = (180u32, 320u32);
        let mut a = vec![240u8; (w * h * 3) as usize];
        // Draw gradient in body
        for y in 40..h {
            for x in 0..w {
                let off = ((y * w + x) * 3) as usize;
                let v = ((x * 255) / w) as u8;
                a[off] = v;
                a[off + 1] = v;
                a[off + 2] = v;
            }
        }
        let mut b = a.clone();
        // Change only top 4% status bar (clock)
        for y in 0..12 {
            for x in 0..w {
                let off = ((y * w + x) * 3) as usize;
                b[off] = 10;
                b[off + 1] = 200;
                b[off + 2] = 50;
            }
        }
        let ha = dhash64(w, h, &a, true);
        let hb = dhash64(w, h, &b, true);
        assert_eq!(hamming_distance(ha, hb), 0);

        // Invert body gradient -> large Hamming distance
        let mut c = a.clone();
        for y in 40..h {
            for x in 0..w {
                let off = ((y * w + x) * 3) as usize;
                let v = 255 - ((x * 255) / w) as u8;
                c[off] = v;
                c[off + 1] = v;
                c[off + 2] = v;
            }
        }
        let hc = dhash64(w, h, &c, true);
        assert!(hamming_distance(ha, hc) >= 32);
    }

    #[test]
    fn contrast_and_spinner_heuristics_detect_defects() {
        let (w, h) = (200u32, 400u32);
        // Low-contrast gray-on-gray button + spinner check
        let mut frame = vec![200u8; (w * h * 3) as usize];
        // Subtle 210 text on 200 bg -> contrast ~1.1x (fails 4.5)
        for y in 120..150 {
            for x in 30..170 {
                if (x + y) % 3 == 0 {
                    let off = ((y * w + x) * 3) as usize;
                    frame[off] = 212;
                    frame[off + 1] = 212;
                    frame[off + 2] = 212;
                }
            }
        }
        let snap = AxSnapshot {
            source: AxSource::X86Sim,
            point_width: 200.0,
            point_height: 400.0,
            front_bundle_id: Some("com.example.app".into()),
            rev: String::new(),
            screen_identity: String::new(),
            nodes: vec![AxNode {
                id: "btn".into(),
                ref_id: Some("@e1".into()),
                role: "button".into(),
                label: "Continue".into(),
                value: None,
                clickable: true,
                hittable: None,
                frame: RectF32 {
                    x: 20.0,
                    y: 115.0,
                    w: 160.0,
                    h: 32.0,
                },
                hidden_content_below: false,
                occluded: false,
                under: None,
                activation_point: None,
                is_secure: false,
            }],
        }
        .finalize();
        let findings = estimate_ax_contrast(w, h, &frame, &snap, 4.5);
        assert_eq!(findings.len(), 1);
        assert!(!findings[0].passes_aa);
        assert!(findings[0].estimated_ratio < 1.5);

        // Spinner screen: flat white outside, high-contrast black ring in center
        let mut spinner = vec![255u8; (w * h * 3) as usize];
        for y in 180..220 {
            for x in 80..120 {
                if (x + y) % 2 == 0 {
                    let off = ((y * w + x) * 3) as usize;
                    spinner[off] = 20;
                    spinner[off + 1] = 20;
                    spinner[off + 2] = 20;
                }
            }
        }
        let health = analyze_screen_health(w, h, &spinner);
        assert!(!health.likely_blank);
        assert!(health.likely_loading_spinner);
    }
}
