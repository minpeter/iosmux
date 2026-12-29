//! Pure-Rust, zero-dependency RGB downscaler and Set-of-Mark (`@eN`) visual grounding overlay.
//!
//! Renders high-contrast bounding boxes and crisp 5x7 pixel-font `@eN` badges directly
//! onto an RGB24 buffer so multimodal agents can ground visual controls accurately
//! across all iOS drivers (`x86sim`, `sim`, `usb`, `vphone`) without extra dependencies.

use serde::{Deserialize, Serialize};

use crate::types::AxSnapshot;
use crate::{IosmuxError, Result};

/// A screen-point crop rectangle used to restrict inline screenshot capture and Set-of-Mark overlays.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ScreenClipRect {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

impl ScreenClipRect {
    /// Validate that all coordinates are finite, origin is non-negative, and dimensions are positive.
    pub fn validated(x: f32, y: f32, width: f32, height: f32) -> Result<Self> {
        if !x.is_finite() || !y.is_finite() || !width.is_finite() || !height.is_finite() {
            return Err(IosmuxError::Config(
                "clip coordinates must be finite numbers".into(),
            ));
        }
        if x < 0.0 || y < 0.0 {
            return Err(IosmuxError::Config(
                "clip x and y must be non-negative screen points".into(),
            ));
        }
        if width <= 0.0 || height <= 0.0 {
            return Err(IosmuxError::Config(
                "clip width and height must be positive screen points".into(),
            ));
        }
        Ok(Self {
            x,
            y,
            width,
            height,
        })
    }
}

/// Exact affine mapping between an encoded image's pixel coordinates and iOS screen points.
///
/// Embedded as a compact one-line header alongside inline screenshots so multimodal agents can
/// convert pixel positions (`img_x`, `img_y`) directly into accurate `tap` screen points even
/// when the image was downscaled or cropped via `clip`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ImageCoordinateMap {
    pub image_width: u32,
    pub image_height: u32,
    pub point_width: f32,
    pub point_height: f32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clip: Option<ScreenClipRect>,
    pub scale_x: f32,
    pub scale_y: f32,
    pub offset_x: f32,
    pub offset_y: f32,
}

impl ImageCoordinateMap {
    /// Compute exact pixel-to-point scaling and offset parameters.
    pub fn compute(
        image_width: u32,
        image_height: u32,
        point_width: f32,
        point_height: f32,
        clip: Option<ScreenClipRect>,
    ) -> Self {
        let pw = if point_width.is_finite() && point_width > 1.0 {
            point_width
        } else {
            402.0
        };
        let ph = if point_height.is_finite() && point_height > 1.0 {
            point_height
        } else {
            874.0
        };
        let (offset_x, offset_y, region_w, region_h) = match clip {
            Some(c) => (
                c.x,
                c.y,
                c.width.max(f32::EPSILON),
                c.height.max(f32::EPSILON),
            ),
            None => (0.0, 0.0, pw, ph),
        };
        let iw = image_width.max(1) as f32;
        let ih = image_height.max(1) as f32;
        Self {
            image_width,
            image_height,
            point_width: pw,
            point_height: ph,
            clip,
            scale_x: region_w / iw,
            scale_y: region_h / ih,
            offset_x,
            offset_y,
        }
    }

    /// Convert an image pixel coordinate `(img_x, img_y)` into iOS screen points `(tap_x, tap_y)`.
    pub fn image_to_point(&self, img_x: f32, img_y: f32) -> (f32, f32) {
        (
            self.offset_x + img_x * self.scale_x,
            self.offset_y + img_y * self.scale_y,
        )
    }

    /// Format a compact, deterministic one-line coordinate mapping header for MCP tool output.
    pub fn format_header(&self) -> String {
        let pw = self.point_width.round() as i32;
        let ph = self.point_height.round() as i32;
        if let Some(c) = self.clip {
            format!(
                "Image: {}x{}px | Screen: {}x{}pt | Clip: ({:.1},{:.1},{:.1}x{:.1})pt | Map: tap_x = {:.1} + img_x * {:.4}, tap_y = {:.1} + img_y * {:.4}",
                self.image_width,
                self.image_height,
                pw,
                ph,
                c.x,
                c.y,
                c.width,
                c.height,
                self.offset_x,
                self.scale_x,
                self.offset_y,
                self.scale_y,
            )
        } else {
            format!(
                "Image: {}x{}px | Screen: {}x{}pt | Map: tap_x = img_x * {:.4}, tap_y = img_y * {:.4}",
                self.image_width, self.image_height, pw, ph, self.scale_x, self.scale_y,
            )
        }
    }
}

/// Crop an RGB24 frame using a screen-point rectangle and return `(crop_w, crop_h, rgb, actual_clip)`.
///
/// The returned `actual_clip` reflects the exact pixel-aligned, screen-clamped rectangle in
/// screen points so subsequent pixel-to-point coordinate mapping stays mathematically exact.
pub fn crop_rgb_by_points(
    width: u32,
    height: u32,
    rgb: &[u8],
    point_width: f32,
    point_height: f32,
    clip: ScreenClipRect,
) -> Result<(u32, u32, Vec<u8>, ScreenClipRect)> {
    let w = width as usize;
    let h = height as usize;
    let expected = w
        .checked_mul(h)
        .and_then(|px| px.checked_mul(3))
        .ok_or_else(|| IosmuxError::Config("image dimensions overflow RGB24 buffer size".into()))?;
    if w == 0 || h == 0 || rgb.len() < expected {
        return Err(IosmuxError::Config(
            "invalid RGB24 buffer for clip crop".into(),
        ));
    }
    let validated = ScreenClipRect::validated(clip.x, clip.y, clip.width, clip.height)?;
    let pw = if point_width.is_finite() && point_width > 1.0 {
        point_width
    } else {
        402.0
    };
    let ph = if point_height.is_finite() && point_height > 1.0 {
        point_height
    } else {
        874.0
    };

    let sx = (w as f32) / pw;
    let sy = (h as f32) / ph;

    let px0 = (validated.x * sx).floor().clamp(0.0, w as f32) as usize;
    let py0 = (validated.y * sy).floor().clamp(0.0, h as f32) as usize;
    let px1 = ((validated.x + validated.width) * sx)
        .ceil()
        .clamp(0.0, w as f32) as usize;
    let py1 = ((validated.y + validated.height) * sy)
        .ceil()
        .clamp(0.0, h as f32) as usize;

    if px1 <= px0 || py1 <= py0 {
        return Err(IosmuxError::Config(format!(
            "clip rectangle ({:.1},{:.1},{:.1}x{:.1})pt falls outside screen bounds ({:.0}x{:.0}pt)",
            validated.x, validated.y, validated.width, validated.height, pw, ph
        )));
    }

    let cw = px1 - px0;
    let ch = py1 - py0;
    let mut out = vec![0u8; cw * ch * 3];
    let src_row_bytes = w * 3;
    let dst_row_bytes = cw * 3;
    let src_x_off = px0 * 3;

    for row in 0..ch {
        let src_start = (py0 + row) * src_row_bytes + src_x_off;
        let dst_start = row * dst_row_bytes;
        out[dst_start..dst_start + dst_row_bytes]
            .copy_from_slice(&rgb[src_start..src_start + dst_row_bytes]);
    }

    let actual_clip = ScreenClipRect {
        x: (px0 as f32) / sx,
        y: (py0 as f32) / sy,
        width: (cw as f32) / sx,
        height: (ch as f32) / sy,
    };

    Ok((cw as u32, ch as u32, out, actual_clip))
}

/// High-contrast cycling RGB palette for bounding boxes and label badges.
const PALETTE: &[(u8, u8, u8)] = &[
    (255, 87, 34),  // vivid orange
    (0, 188, 212),  // cyan
    (233, 30, 99),  // magenta
    (76, 175, 80),  // green
    (63, 81, 181),  // indigo
    (255, 193, 7),  // amber
    (156, 39, 176), // purple
];

const OCCLUDED_COLOR: (u8, u8, u8) = (220, 38, 38);

/// Fast integer box-area downscale of an RGB24 buffer so `max(width, height) <= max_dim`.
/// Returns the original dimensions and a clone if already within bounds.
pub fn downscale_rgb(width: u32, height: u32, rgb: &[u8], max_dim: u32) -> (u32, u32, Vec<u8>) {
    let w = width as usize;
    let h = height as usize;
    if w == 0 || h == 0 || rgb.len() < w.saturating_mul(h).saturating_mul(3) {
        return (width, height, rgb.to_vec());
    }
    let max_d = max_dim.max(64) as usize;
    if w <= max_d && h <= max_d {
        return (width, height, rgb[..w * h * 3].to_vec());
    }

    let (dw, dh) = if w >= h {
        let new_h = ((h as u64 * max_d as u64) / w as u64).max(1) as usize;
        (max_d, new_h)
    } else {
        let new_w = ((w as u64 * max_d as u64) / h as u64).max(1) as usize;
        (new_w, max_d)
    };

    let mut out = vec![0u8; dw * dh * 3];
    let src_row_bytes = w * 3;

    // Fast specialized 2x2 box average when halving exact dimensions (e.g. 2x Retina -> 1x).
    if dw * 2 == w && dh * 2 == h {
        for dy in 0..dh {
            let r0 = &rgb[(dy * 2) * src_row_bytes..(dy * 2 + 1) * src_row_bytes];
            let r1 = &rgb[(dy * 2 + 1) * src_row_bytes..(dy * 2 + 2) * src_row_bytes];
            let out_row = &mut out[dy * dw * 3..(dy + 1) * dw * 3];
            for dx in 0..dw {
                let s = dx * 6;
                let d = dx * 3;
                out_row[d] =
                    ((r0[s] as u16 + r0[s + 3] as u16 + r1[s] as u16 + r1[s + 3] as u16 + 2) >> 2)
                        as u8;
                out_row[d + 1] = ((r0[s + 1] as u16
                    + r0[s + 4] as u16
                    + r1[s + 1] as u16
                    + r1[s + 4] as u16
                    + 2)
                    >> 2) as u8;
                out_row[d + 2] = ((r0[s + 2] as u16
                    + r0[s + 5] as u16
                    + r1[s + 2] as u16
                    + r1[s + 5] as u16
                    + 2)
                    >> 2) as u8;
            }
        }
        return (dw as u32, dh as u32, out);
    }

    // Precompute horizontal span ranges once to eliminate inner-loop divisions.
    let x_spans: Vec<(usize, usize)> = (0..dw)
        .map(|dx| {
            let sx0 = (dx * w) / dw;
            let sx1 = (((dx + 1) * w) / dw).max(sx0 + 1).min(w);
            (sx0 * 3, sx1 * 3)
        })
        .collect();

    for dy in 0..dh {
        let sy0 = (dy * h) / dh;
        let sy1 = (((dy + 1) * h) / dh).max(sy0 + 1).min(h);
        let y_count = (sy1 - sy0) as u32;
        let out_row = &mut out[dy * dw * 3..(dy + 1) * dw * 3];

        for (dx, &(sx0_b, sx1_b)) in x_spans.iter().enumerate() {
            let mut r_sum = 0u32;
            let mut g_sum = 0u32;
            let mut b_sum = 0u32;
            let area = y_count * ((sx1_b - sx0_b) / 3) as u32;

            for sy in sy0..sy1 {
                let row_off = sy * src_row_bytes;
                let row_slice = &rgb[row_off + sx0_b..row_off + sx1_b];
                for px in row_slice.as_chunks::<3>().0 {
                    r_sum += px[0] as u32;
                    g_sum += px[1] as u32;
                    b_sum += px[2] as u32;
                }
            }

            let half = area >> 1;
            let dst = dx * 3;
            out_row[dst] = ((r_sum + half) / area) as u8;
            out_row[dst + 1] = ((g_sum + half) / area) as u8;
            out_row[dst + 2] = ((b_sum + half) / area) as u8;
        }
    }

    (dw as u32, dh as u32, out)
}

/// Draw Set-of-Mark (`@eN`) bounding boxes and readable pixel-font badges onto an RGB24 buffer.
pub fn render_som_overlay(
    width: u32,
    height: u32,
    rgb: &mut [u8],
    snap: &AxSnapshot,
    interactive_only: bool,
) {
    render_som_overlay_clipped(width, height, rgb, snap, interactive_only, None);
}

/// Draw Set-of-Mark (`@eN`) bounding boxes and badges onto a full or screen-point-clipped RGB24 buffer.
pub fn render_som_overlay_clipped(
    width: u32,
    height: u32,
    rgb: &mut [u8],
    snap: &AxSnapshot,
    interactive_only: bool,
    clip: Option<ScreenClipRect>,
) {
    let w = width as usize;
    let h = height as usize;
    if w < 16 || h < 16 || rgb.len() < w * h * 3 {
        return;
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
    let (origin_x, origin_y, view_w, view_h) = match clip {
        Some(c) if c.width > 0.0 && c.height > 0.0 => (c.x, c.y, c.width, c.height),
        _ => (0.0, 0.0, pw, ph),
    };
    let sx = (w as f32) / view_w;
    let sy = (h as f32) / view_h;

    let mut color_idx = 0usize;
    let mut placed_badges: Vec<(usize, usize, usize, usize)> = Vec::new();
    for (i, node) in snap.nodes.iter().enumerate() {
        if interactive_only && !node.clickable {
            continue;
        }
        // Skip noisy top status-bar chrome (`y < 54, h <= 44`) on unclipped full-screen renders.
        if clip.is_none() && node.frame.y > 0.0 && node.frame.y < 54.0 && node.frame.h <= 44.0 {
            continue;
        }

        let (x0, y0, x1, y1) = if node.frame.w > 1.0 && node.frame.h > 1.0 {
            let nx0 = node.frame.x;
            let ny0 = node.frame.y;
            let nx1 = node.frame.x + node.frame.w;
            let ny1 = node.frame.y + node.frame.h;
            if nx1 <= origin_x
                || ny1 <= origin_y
                || nx0 >= origin_x + view_w
                || ny0 >= origin_y + view_h
            {
                continue;
            }
            let lx = ((nx0 - origin_x) * sx).round().clamp(0.0, (w - 1) as f32) as usize;
            let ly = ((ny0 - origin_y) * sy).round().clamp(0.0, (h - 1) as f32) as usize;
            let rx = ((nx1 - origin_x) * sx).round().clamp(0.0, (w - 1) as f32) as usize;
            let ry = ((ny1 - origin_y) * sy).round().clamp(0.0, (h - 1) as f32) as usize;
            (lx, ly, rx, ry)
        } else {
            // Point-only nodes (e.g. compact text without explicit box): draw a small reticle.
            let (cx_pt, cy_pt) = node.tap_point();
            if cx_pt <= 0.0 && cy_pt <= 0.0 {
                continue;
            }
            if cx_pt < origin_x
                || cy_pt < origin_y
                || cx_pt > origin_x + view_w
                || cy_pt > origin_y + view_h
            {
                continue;
            }
            let cx = ((cx_pt - origin_x) * sx).round().clamp(0.0, (w - 1) as f32) as usize;
            let cy = ((cy_pt - origin_y) * sy).round().clamp(0.0, (h - 1) as f32) as usize;
            (
                cx.saturating_sub(14),
                cy.saturating_sub(10),
                (cx + 14).min(w - 1),
                (cy + 10).min(h - 1),
            )
        };

        if x1 <= x0 + 2 || y1 <= y0 + 2 {
            continue;
        }

        let color = if node.occluded {
            OCCLUDED_COLOR
        } else {
            let role_l = node.role.to_ascii_lowercase();
            if role_l.contains("textfield") || role_l.contains("search") {
                (0, 188, 212) // semantic cyan for text inputs
            } else if role_l.contains("switch") || role_l.contains("toggle") {
                (76, 175, 80) // semantic green for switches/toggles
            } else {
                let c = PALETTE[color_idx % PALETTE.len()];
                color_idx += 1;
                c
            }
        };

        draw_rect_outline(rgb, w, h, x0, y0, x1, y1, color, 2);

        let tag = node.display_ref(i);
        // Scale badge font cleanly: 1x on compact images, 2x on high-res (>750px wide).
        let scale = if w >= 750 { 2usize } else { 1usize };
        let glyph_w = 5 * scale;
        let glyph_h = 7 * scale;
        let char_step = glyph_w + scale;
        let pad_x = 2 * scale;
        let pad_y = 2 * scale;
        let text_w = tag.len().saturating_mul(char_step).saturating_sub(scale);
        let badge_w = text_w + pad_x * 2;
        let badge_h = glyph_h + pad_y * 2;

        let mut bx = x0.min(w.saturating_sub(badge_w + 1));
        let mut by = if y0 >= badge_h {
            y0 - badge_h
        } else {
            y0.min(h.saturating_sub(badge_h + 1))
        };

        // Avoid overlapping an already-placed `@eN` badge (e.g. nested container + inner input).
        for _ in 0..8 {
            let bx1 = (bx + badge_w).min(w);
            let by1 = (by + badge_h).min(h);
            let collision = placed_badges
                .iter()
                .find(|&&(px0, py0, px1, py1)| bx < px1 && bx1 > px0 && by < py1 && by1 > py0)
                .copied();
            let Some((_, _, px1, py1)) = collision else {
                break;
            };
            let next_x = px1 + 2;
            if next_x + badge_w < w {
                bx = next_x;
            } else {
                bx = x0.min(w.saturating_sub(badge_w + 1));
                let next_y = py1 + 2;
                if next_y + badge_h < h {
                    by = next_y;
                } else {
                    break;
                }
            }
        }
        placed_badges.push((bx, by, (bx + badge_w).min(w), (by + badge_h).min(h)));

        fill_rect(
            rgb,
            w,
            h,
            bx,
            by,
            (bx + badge_w).min(w),
            (by + badge_h).min(h),
            color,
        );

        let fg = if luminance(color) > 170 {
            (16, 16, 16)
        } else {
            (255, 255, 255)
        };

        for (ci, ch) in tag.chars().enumerate() {
            let gx = bx + pad_x + ci * char_step;
            let gy = by + pad_y;
            draw_glyph_5x7(rgb, w, h, gx, gy, ch, scale, fg);
        }
    }
}

fn luminance((r, g, b): (u8, u8, u8)) -> u32 {
    (2126 * r as u32 + 7152 * g as u32 + 722 * b as u32) / 10_000
}

#[inline]
fn set_px(rgb: &mut [u8], w: usize, h: usize, x: usize, y: usize, color: (u8, u8, u8)) {
    if x < w && y < h {
        let off = (y * w + x) * 3;
        rgb[off] = color.0;
        rgb[off + 1] = color.1;
        rgb[off + 2] = color.2;
    }
}

#[allow(clippy::too_many_arguments)]
fn fill_rect(
    rgb: &mut [u8],
    w: usize,
    h: usize,
    x0: usize,
    y0: usize,
    x1: usize,
    y1: usize,
    color: (u8, u8, u8),
) {
    let xe = x1.min(w);
    let ye = y1.min(h);
    for y in y0..ye {
        let row_start = (y * w + x0) * 3;
        let row_end = (y * w + xe) * 3;
        for px in rgb[row_start..row_end].as_chunks_mut::<3>().0 {
            px[0] = color.0;
            px[1] = color.1;
            px[2] = color.2;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_rect_outline(
    rgb: &mut [u8],
    w: usize,
    h: usize,
    x0: usize,
    y0: usize,
    x1: usize,
    y1: usize,
    color: (u8, u8, u8),
    thickness: usize,
) {
    for t in 0..thickness {
        let top = (y0 + t).min(h - 1);
        let bot = y1.saturating_sub(t).min(h - 1);
        for x in x0..=x1.min(w - 1) {
            set_px(rgb, w, h, x, top, color);
            set_px(rgb, w, h, x, bot, color);
        }
        let left = (x0 + t).min(w - 1);
        let right = x1.saturating_sub(t).min(w - 1);
        for y in y0..=y1.min(h - 1) {
            set_px(rgb, w, h, left, y, color);
            set_px(rgb, w, h, right, y, color);
        }
    }
}

/// Minimal 5x7 bitmap font covering `@`, digits `0-9`, and `e`/`E`/`a-z` needed for `@eN` tags.
fn glyph_bitmap_5x7(ch: char) -> [u8; 7] {
    match ch {
        '@' => [
            0b01110, 0b10001, 0b10111, 0b10101, 0b10111, 0b10000, 0b01110,
        ],
        'e' | 'E' => [
            0b00000, 0b00000, 0b01110, 0b10001, 0b11111, 0b10000, 0b01110,
        ],
        '0' => [
            0b01110, 0b10001, 0b10011, 0b10101, 0b11001, 0b10001, 0b01110,
        ],
        '1' => [
            0b00100, 0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110,
        ],
        '2' => [
            0b01110, 0b10001, 0b00001, 0b00110, 0b01000, 0b10000, 0b11111,
        ],
        '3' => [
            0b11110, 0b00001, 0b00001, 0b01110, 0b00001, 0b00001, 0b11110,
        ],
        '4' => [
            0b00010, 0b00110, 0b01010, 0b10010, 0b11111, 0b00010, 0b00010,
        ],
        '5' => [
            0b11111, 0b10000, 0b11110, 0b00001, 0b00001, 0b10001, 0b01110,
        ],
        '6' => [
            0b01110, 0b10000, 0b11110, 0b10001, 0b10001, 0b10001, 0b01110,
        ],
        '7' => [
            0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b01000, 0b01000,
        ],
        '8' => [
            0b01110, 0b10001, 0b10001, 0b01110, 0b10001, 0b10001, 0b01110,
        ],
        '9' => [
            0b01110, 0b10001, 0b10001, 0b01111, 0b00001, 0b00001, 0b01110,
        ],
        _ => [
            0b00000, 0b01110, 0b01010, 0b01010, 0b01010, 0b01110, 0b00000,
        ],
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_glyph_5x7(
    rgb: &mut [u8],
    w: usize,
    h: usize,
    x: usize,
    y: usize,
    ch: char,
    scale: usize,
    color: (u8, u8, u8),
) {
    let rows = glyph_bitmap_5x7(ch);
    for (ry, bits) in rows.iter().enumerate() {
        for rx in 0..5 {
            if (bits >> (4 - rx)) & 1 == 1 {
                for sy in 0..scale {
                    for sx in 0..scale {
                        set_px(rgb, w, h, x + rx * scale + sx, y + ry * scale + sy, color);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{AxNode, AxSource, RectF32};

    #[test]
    fn downscales_rgb_preserving_aspect_and_bounds() {
        let src = vec![120u8; 804 * 1748 * 3];
        let (dw, dh, out) = downscale_rgb(804, 1748, &src, 720);
        assert_eq!(dh, 720);
        assert_eq!(dw, 331);
        assert_eq!(out.len(), (dw * dh * 3) as usize);
        assert_eq!(out[0], 120);
    }

    #[test]
    fn renders_som_overlay_boxes_and_badges_safely() {
        let mut buf = vec![240u8; 331 * 720 * 3];
        let snap = AxSnapshot {
            source: AxSource::X86Sim,
            point_width: 402.0,
            point_height: 874.0,
            front_bundle_id: Some("com.apple.Preferences".into()),
            rev: String::new(),
            screen_identity: String::new(),
            nodes: vec![
                AxNode {
                    id: "clock".into(),
                    role: "text".into(),
                    label: "9:41".into(),
                    frame: RectF32 {
                        x: 20.0,
                        y: 12.0,
                        w: 50.0,
                        h: 22.0,
                    },
                    ..Default::default()
                },
                AxNode {
                    id: "com.apple.settings.general".into(),
                    ref_id: Some("@e6".into()),
                    role: "button".into(),
                    label: "General".into(),
                    clickable: true,
                    frame: RectF32 {
                        x: 16.0,
                        y: 316.0,
                        w: 370.0,
                        h: 44.0,
                    },
                    ..Default::default()
                },
            ],
        }
        .finalize();

        render_som_overlay(331, 720, &mut buf, &snap, true);
        // Should have drawn non-background pixels around the General button & badge.
        let modified = buf
            .as_chunks::<3>()
            .0
            .iter()
            .filter(|&&p| p != [240, 240, 240])
            .count();
        assert!(
            modified > 200,
            "expected SoM overlay pixels, got {modified}"
        );
    }

    #[test]
    fn crop_rgb_and_coordinate_map_round_trip_accurately() {
        // 2x Retina 804x1748 RGB image for 402x874pt screen.
        let mut src = vec![0u8; 804 * 1748 * 3];
        // Paint pixel (200, 600) — which corresponds to screen point (100, 300).
        let idx = (600 * 804 + 200) * 3;
        src[idx] = 250;
        src[idx + 1] = 100;
        src[idx + 2] = 50;

        let clip = ScreenClipRect::validated(50.0, 250.0, 200.0, 200.0).unwrap();
        let (cw, ch, cropped, actual) =
            crop_rgb_by_points(804, 1748, &src, 402.0, 874.0, clip).unwrap();
        assert_eq!((cw, ch), (400, 400));
        // Point (100, 300) is offset (50, 50)pt -> pixel (100, 100) in cropped image.
        let cidx = (100 * cw as usize + 100) * 3;
        assert_eq!(&cropped[cidx..cidx + 3], &[250, 100, 50]);

        let cmap = ImageCoordinateMap::compute(cw, ch, 402.0, 874.0, Some(actual));
        let (tx, ty) = cmap.image_to_point(100.0, 100.0);
        assert!((tx - 100.0).abs() < 0.01);
        assert!((ty - 300.0).abs() < 0.01);
        let hdr = cmap.format_header();
        assert!(hdr.contains("Image: 400x400px"));
        assert!(hdr.contains("Screen: 402x874pt"));
        assert!(hdr.contains("Clip: (50.0,250.0,200.0x200.0)pt"));
        assert!(hdr.contains("tap_x = 50.0 + img_x * 0.5000"));

        // Out-of-bounds clip fails cleanly.
        let oob = ScreenClipRect::validated(900.0, 900.0, 50.0, 50.0).unwrap();
        assert!(crop_rgb_by_points(804, 1748, &src, 402.0, 874.0, oob).is_err());

        // Invalid dimensions rejected.
        assert!(ScreenClipRect::validated(-1.0, 0.0, 10.0, 10.0).is_err());
        assert!(ScreenClipRect::validated(0.0, 0.0, 0.0, 10.0).is_err());
        assert!(ScreenClipRect::validated(f32::NAN, 0.0, 10.0, 10.0).is_err());

        // Full-screen coordinate map header omits Clip segment.
        let full = ImageCoordinateMap::compute(331, 720, 402.0, 874.0, None);
        let full_hdr = full.format_header();
        assert!(
            full_hdr.starts_with("Image: 331x720px | Screen: 402x874pt | Map: tap_x = img_x *")
        );
        assert!(!full_hdr.contains("Clip:"));
    }

    #[test]
    fn clipped_som_overlay_excludes_outside_nodes_and_draws_inside_nodes() {
        let mut buf = vec![240u8; 200 * 200 * 3];
        let snap = AxSnapshot {
            source: AxSource::X86Sim,
            point_width: 402.0,
            point_height: 874.0,
            front_bundle_id: Some("com.apple.Preferences".into()),
            rev: String::new(),
            screen_identity: String::new(),
            nodes: vec![
                AxNode {
                    id: "outside".into(),
                    ref_id: Some("@e1".into()),
                    role: "button".into(),
                    label: "Outside".into(),
                    clickable: true,
                    frame: RectF32 {
                        x: 10.0,
                        y: 60.0,
                        w: 80.0,
                        h: 40.0,
                    },
                    ..Default::default()
                },
                AxNode {
                    id: "inside".into(),
                    ref_id: Some("@e2".into()),
                    role: "button".into(),
                    label: "Inside".into(),
                    clickable: true,
                    frame: RectF32 {
                        x: 50.0,
                        y: 320.0,
                        w: 100.0,
                        h: 44.0,
                    },
                    ..Default::default()
                },
            ],
        }
        .finalize();

        let clip = ScreenClipRect::validated(20.0, 300.0, 200.0, 200.0).unwrap();
        render_som_overlay_clipped(200, 200, &mut buf, &snap, true, Some(clip));
        let modified = buf
            .as_chunks::<3>()
            .0
            .iter()
            .filter(|&&p| p != [240, 240, 240])
            .count();
        assert!(modified > 100);

        // Clipping an empty region draws nothing.
        let mut empty_buf = vec![240u8; 200 * 200 * 3];
        let empty_clip = ScreenClipRect::validated(200.0, 600.0, 150.0, 150.0).unwrap();
        render_som_overlay_clipped(200, 200, &mut empty_buf, &snap, true, Some(empty_clip));
        assert!(empty_buf.iter().all(|&b| b == 240));
    }
}
