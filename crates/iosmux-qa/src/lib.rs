use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;
use std::time::Instant;

use chrono::Utc;
use iosmux_core::{IosmuxError, QaConfig, Result};
use rayon::prelude::*;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

const THUMB_W: usize = 96;
const THUMB_H: usize = 160;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QaFinding {
    pub slug: String,
    pub screen_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QaReport {
    pub manifest_path: String,
    pub raw_screens: usize,
    pub clean_screens: usize,
    pub removed_screens: usize,
    pub apps_with_screens: usize,
    pub missing_icons: usize,
    pub by_reason: BTreeMap<String, usize>,
    pub by_device: BTreeMap<String, usize>,
    pub by_mode: BTreeMap<String, usize>,
    pub elapsed_ms: u128,
    #[serde(default)]
    pub screens_per_sec: f64,
    #[serde(default)]
    pub dhash_pruned_pairs: usize,
    pub fixed: bool,
    #[serde(default)]
    pub sample_findings: Vec<QaFinding>,
}

fn popup_strong_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(enable dictation\?|find devices on local networks\?|would like to send you notifications|would like full access|to your photo library|allow cellular usage|ask app not to track|would like to access your|would like to use bluetooth|would like to use your location)",
        )
        .expect("valid popup regex")
    })
}

fn detect_os_popup(texts: &[String]) -> Option<String> {
    let joined = texts.join(" | ");
    if let Some(m) = popup_strong_re().find(&joined) {
        return Some(format!("os_popup:{}", m.as_str()));
    }
    let lowered: Vec<String> = texts
        .iter()
        .map(|t| t.trim().to_ascii_lowercase())
        .collect();
    let has_deny = lowered
        .iter()
        .any(|t| t == "don't allow" || t == "don’t allow");
    let has_allow = lowered.iter().any(|t| {
        matches!(
            t.as_str(),
            "allow" | "allow full access" | "allow once" | "allow while using app"
        )
    });
    if has_deny && has_allow {
        return Some("os_popup:Allow/Don't Allow dialog".to_string());
    }
    None
}

fn classify_device(screen: &Value) -> &'static str {
    let field_lower = |key: &str| {
        screen
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase()
    };

    let sid = field_lower("id");
    let lbl = field_lower("label");
    let wp = field_lower("webp_path");
    let ax = field_lower("ax_source");
    let drv = field_lower("driver");
    let kind = field_lower("device_kind");
    let dev = field_lower("device");
    let wp_name = Path::new(&wp)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");

    let pw = screen
        .get("point_width")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let w = screen.get("width").and_then(Value::as_f64).unwrap_or(0.0);
    let h = screen.get("height").and_then(Value::as_f64).unwrap_or(0.0);
    let ratio = if w.max(h) > 0.0 {
        w.min(h) / w.max(h)
    } else {
        0.0
    };

    let is_ipad = sid.contains("ipad")
        || lbl.contains("ipad")
        || wp.contains("ipad")
        || dev.contains("ipad")
        || kind.contains("ipad")
        || pw >= 700.0
        || (w >= 900.0 && h >= 900.0 && ratio > 0.65);

    let is_x86sim = sid.contains("x86sim")
        || sid.contains("x86_sim")
        || lbl.contains("x86sim")
        || lbl.contains("x86_sim")
        || wp.contains("x86sim")
        || wp.contains("x86_sim")
        || matches!(drv.as_str(), "x86sim" | "x86_sim")
        || matches!(kind.as_str(), "x86sim" | "x86_sim")
        || dev.contains("x86sim")
        || dev.contains("x86_sim")
        || matches!(ax.as_str(), "x86sim" | "x86_sim");
    if is_x86sim {
        return "x86sim";
    }

    let is_usb = sid.starts_with("usb_")
        || sid.starts_with("usb-")
        || sid.contains("_usb")
        || sid.contains("-usb")
        || sid.starts_with("phys_")
        || sid.starts_with("physical_")
        || sid.contains("physical")
        || lbl.contains("usb")
        || lbl.contains("physical")
        || wp.contains("/usb/")
        || wp_name.starts_with("usb_")
        || wp_name.starts_with("usb-")
        || wp_name.contains("_usb")
        || wp.contains("physical")
        || matches!(drv.as_str(), "usb" | "physical")
        || kind.starts_with("physical")
        || kind.contains("usb")
        || dev.contains("usb")
        || dev.contains("physical")
        || matches!(
            ax.as_str(),
            "core_device_zero_wda" | "coredevice" | "wda" | "agent_iphone" | "usb"
        );
    if is_usb {
        return if is_ipad { "iPad_USB" } else { "iPhone_USB" };
    }

    let is_vphone = sid.contains("vphone")
        || lbl.contains("vphone")
        || wp.contains("vphone")
        || drv == "vphone"
        || kind == "vphone"
        || dev.contains("vphone")
        || matches!(ax.as_str(), "vphone_ui_tree" | "vphone");
    if is_vphone {
        return "vphone";
    }

    if is_ipad {
        "iPad_Sim"
    } else if sid.starts_with("sim_")
        || sid.starts_with("sim-")
        || wp.contains("sim_")
        || matches!(drv.as_str(), "sim" | "simctl")
        || kind == "iphone_sim"
        || dev.contains("iphone_sim")
        || matches!(
            ax.as_str(),
            "agent_device" | "ax_sim" | "baguette" | "sim_use"
        )
    {
        "iPhone_Sim"
    } else {
        "vphone"
    }
}

enum PixelLayout<'a> {
    Rgb { raw: &'a [u8], stride: usize },
    Luma { raw: &'a [u8], stride: usize },
}

struct ThumbAnalysis {
    thumb: Vec<u8>,
    mean_luma: f32,
    thumb_std: f32,
    dhash: u64,
    likely_spinner: bool,
}

/// Compute a 64-bit perceptual difference hash (9x8 cell horizontal gradients) directly
/// from the `96x160` grayscale thumbnail already in L1 cache.
fn thumb_dhash64(thumb: &[u8]) -> u64 {
    let mut cells = [0u32; 9 * 8];
    for gy in 0..8 {
        let y0 = (gy * THUMB_H) / 8;
        let y1 = ((gy + 1) * THUMB_H) / 8;
        for gx in 0..9 {
            let x0 = (gx * THUMB_W) / 9;
            let x1 = ((gx + 1) * THUMB_W) / 9;
            let mut sum = 0u64;
            let mut cnt = 0u64;
            for y in y0..y1 {
                let row = &thumb[y * THUMB_W..(y + 1) * THUMB_W];
                for &v in &row[x0..x1] {
                    sum += v as u64;
                    cnt += 1;
                }
            }
            cells[gy * 9 + gx] = (sum / cnt.max(1)) as u32;
        }
    }
    let mut hash = 0u64;
    let mut bit = 0u32;
    for gy in 0..8 {
        for gx in 0..8 {
            if cells[gy * 9 + gx] > cells[gy * 9 + gx + 1] {
                hash |= 1u64 << bit;
            }
            bit += 1;
        }
    }
    hash
}

/// Compute body standard deviation and, if non-blank, a `96x160` grayscale thumbnail (`Vec<u8>`),
/// mean/std luma, 64-bit perceptual `dHash`, and centered loading-spinner heuristic
/// directly from the decoded image's body sub-rectangle without full-res intermediate allocations.
fn analyze_body_and_thumb(
    dyn_img: &image::DynamicImage,
    min_body_std: f32,
) -> std::result::Result<ThumbAnalysis, String> {
    let fallback_rgb;
    let (w, h, layout) = match dyn_img {
        image::DynamicImage::ImageRgb8(img) => (
            img.width() as usize,
            img.height() as usize,
            PixelLayout::Rgb {
                raw: img.as_raw(),
                stride: 3,
            },
        ),
        image::DynamicImage::ImageRgba8(img) => (
            img.width() as usize,
            img.height() as usize,
            PixelLayout::Rgb {
                raw: img.as_raw(),
                stride: 4,
            },
        ),
        image::DynamicImage::ImageLuma8(img) => (
            img.width() as usize,
            img.height() as usize,
            PixelLayout::Luma {
                raw: img.as_raw(),
                stride: 1,
            },
        ),
        image::DynamicImage::ImageLumaA8(img) => (
            img.width() as usize,
            img.height() as usize,
            PixelLayout::Luma {
                raw: img.as_raw(),
                stride: 2,
            },
        ),
        _ => {
            fallback_rgb = dyn_img.to_rgb8();
            (
                fallback_rgb.width() as usize,
                fallback_rgb.height() as usize,
                PixelLayout::Rgb {
                    raw: fallback_rgb.as_raw(),
                    stride: 3,
                },
            )
        }
    };

    if w < 10 || h < 10 {
        return Err("corrupt_webp".into());
    }
    let y0 = ((h as f32) * 0.08) as usize;
    let y1 = (((h as f32) * 0.95) as usize).max(y0 + 1).min(h);
    let body_h = y1 - y0;

    // Fast body standard deviation across channels, sampling every 2nd pixel
    let mut sum = 0u64;
    let mut sum_sq = 0u64;
    let mut count = 0u64;
    match layout {
        PixelLayout::Rgb { raw, stride } => {
            let row_bytes = w * stride;
            for y in (y0..y1).step_by(2) {
                let row = &raw[y * row_bytes..(y + 1) * row_bytes];
                for x in (0..w).step_by(2) {
                    let off = x * stride;
                    let r = row[off] as u64;
                    let g = row[off + 1] as u64;
                    let b = row[off + 2] as u64;
                    sum += r + g + b;
                    sum_sq += r * r + g * g + b * b;
                    count += 3;
                }
            }
        }
        PixelLayout::Luma { raw, stride } => {
            let row_bytes = w * stride;
            for y in (y0..y1).step_by(2) {
                let row = &raw[y * row_bytes..(y + 1) * row_bytes];
                for x in (0..w).step_by(2) {
                    let v = row[x * stride] as u64;
                    sum += v;
                    sum_sq += v * v;
                    count += 1;
                }
            }
        }
    }
    let n = count.max(1) as f64;
    let mean = (sum as f64) / n;
    let var = ((sum_sq as f64) / n - mean * mean).max(0.0);
    let std = var.sqrt() as f32;
    if std < min_body_std {
        return Err(format!("blank:std={std:.2}"));
    }

    // Box/area-downsample body sub-rectangle directly into a 96x160 grayscale Vec<u8> (15 KB)
    let mut thumb = vec![0u8; THUMB_W * THUMB_H];
    match layout {
        PixelLayout::Rgb { raw, stride } => {
            let row_bytes = w * stride;
            for ty in 0..THUMB_H {
                let sy0 = y0 + (ty * body_h) / THUMB_H;
                let sy1 = (y0 + ((ty + 1) * body_h) / THUMB_H).max(sy0 + 1).min(y1);
                let out_row = &mut thumb[ty * THUMB_W..(ty + 1) * THUMB_W];
                for (tx, out_px) in out_row.iter_mut().enumerate() {
                    let sx0 = (tx * w) / THUMB_W;
                    let sx1 = (((tx + 1) * w) / THUMB_W).max(sx0 + 1).min(w);
                    let mut r_sum = 0u64;
                    let mut g_sum = 0u64;
                    let mut b_sum = 0u64;
                    for sy in sy0..sy1 {
                        let slice =
                            &raw[sy * row_bytes + sx0 * stride..sy * row_bytes + sx1 * stride];
                        for px in slice.chunks_exact(stride) {
                            r_sum += px[0] as u64;
                            g_sum += px[1] as u64;
                            b_sum += px[2] as u64;
                        }
                    }
                    let area = ((sy1 - sy0) * (sx1 - sx0)) as u64;
                    let denom = area * 10_000;
                    *out_px =
                        ((2126 * r_sum + 7152 * g_sum + 722 * b_sum + denom / 2) / denom) as u8;
                }
            }
        }
        PixelLayout::Luma { raw, stride } => {
            let row_bytes = w * stride;
            for ty in 0..THUMB_H {
                let sy0 = y0 + (ty * body_h) / THUMB_H;
                let sy1 = (y0 + ((ty + 1) * body_h) / THUMB_H).max(sy0 + 1).min(y1);
                let out_row = &mut thumb[ty * THUMB_W..(ty + 1) * THUMB_W];
                for (tx, out_px) in out_row.iter_mut().enumerate() {
                    let sx0 = (tx * w) / THUMB_W;
                    let sx1 = (((tx + 1) * w) / THUMB_W).max(sx0 + 1).min(w);
                    let mut y_sum = 0u64;
                    for sy in sy0..sy1 {
                        let slice =
                            &raw[sy * row_bytes + sx0 * stride..sy * row_bytes + sx1 * stride];
                        for px in slice.chunks_exact(stride) {
                            y_sum += px[0] as u64;
                        }
                    }
                    let area = ((sy1 - sy0) * (sx1 - sx0)) as u64;
                    *out_px = ((y_sum + area / 2) / area) as u8;
                }
            }
        }
    }

    let mut thumb_sum = 0u64;
    let mut thumb_sq = 0u64;
    let mut outer_sum = 0u64;
    let mut outer_sq = 0u64;
    let mut outer_cnt = 0u64;
    let mut center_sum = 0u64;
    let mut center_sq = 0u64;
    let mut center_cnt = 0u64;

    let cx0 = (THUMB_W * 36) / 100;
    let cx1 = (THUMB_W * 64) / 100;
    let cy0 = (THUMB_H * 36) / 100;
    let cy1 = (THUMB_H * 64) / 100;

    for y in 0..THUMB_H {
        let row = &thumb[y * THUMB_W..(y + 1) * THUMB_W];
        let in_cy = y >= cy0 && y < cy1;
        for (x, &px) in row.iter().enumerate() {
            let v = px as u64;
            thumb_sum += v;
            thumb_sq += v * v;
            if in_cy && x >= cx0 && x < cx1 {
                center_sum += v;
                center_sq += v * v;
                center_cnt += 1;
            } else {
                outer_sum += v;
                outer_sq += v * v;
                outer_cnt += 1;
            }
        }
    }

    let len_f = thumb.len().max(1) as f64;
    let mean_f = (thumb_sum as f64) / len_f;
    let thumb_std = ((thumb_sq as f64) / len_f - mean_f * mean_f)
        .max(0.0)
        .sqrt() as f32;

    let outer_mean = (outer_sum as f64) / (outer_cnt.max(1) as f64);
    let outer_std = ((outer_sq as f64) / (outer_cnt.max(1) as f64) - outer_mean * outer_mean)
        .max(0.0)
        .sqrt() as f32;
    let center_mean = (center_sum as f64) / (center_cnt.max(1) as f64);
    let center_std = ((center_sq as f64) / (center_cnt.max(1) as f64) - center_mean * center_mean)
        .max(0.0)
        .sqrt() as f32;

    let likely_spinner = outer_std < 3.0 && center_std > 12.0;
    let dhash = thumb_dhash64(&thumb);

    Ok(ThumbAnalysis {
        thumb,
        mean_luma: mean_f as f32,
        thumb_std,
        dhash,
        likely_spinner,
    })
}

struct DecodedScreen {
    app_idx: usize,
    scr_idx: usize,
    slug: String,
    screen_id: String,
    device: &'static str,
    mode: String,
    text_set: Vec<String>,
    has_api_error: bool,
    reject_reason: Option<String>,
    md5: Option<[u8; 16]>,
    thumb: Option<Vec<u8>>,
    mean_luma: f32,
    thumb_std: f32,
    dhash: u64,
}

fn decode_one(
    app_idx: usize,
    scr_idx: usize,
    slug: &str,
    screen: &Value,
    cfg: &QaConfig,
) -> DecodedScreen {
    let screen_id = screen
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_string();
    let device = classify_device(screen);
    let mode = screen
        .get("ui_mode")
        .and_then(Value::as_str)
        .unwrap_or("light")
        .to_ascii_lowercase();
    let texts: Vec<String> = screen
        .get("texts")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                .collect()
        })
        .unwrap_or_default();

    let text_set: Vec<String> = texts
        .iter()
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let has_api_error = text_set
        .iter()
        .any(|t| t.contains("your api key is invalid"))
        || (texts.len() > 1
            && texts
                .join(" ")
                .to_ascii_lowercase()
                .contains("your api key is invalid"));

    let mut base = DecodedScreen {
        app_idx,
        scr_idx,
        slug: slug.to_string(),
        screen_id,
        device,
        mode,
        text_set,
        has_api_error,
        reject_reason: None,
        md5: None,
        thumb: None,
        mean_luma: 0.0,
        thumb_std: 0.0,
        dhash: 0,
    };

    if cfg.reject_os_popups
        && let Some(pop) = detect_os_popup(&texts)
    {
        base.reject_reason = Some(pop);
        return base;
    }

    // Short-circuit manifest-flagged blanks before any disk I/O, MD5, or WebP decode
    if screen
        .get("is_blank")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        base.reject_reason = Some("blank:manifest_flag".into());
        return base;
    }

    let wp = screen
        .get("webp_path")
        .and_then(Value::as_str)
        .unwrap_or("");
    if wp.is_empty() {
        base.reject_reason = Some("missing_or_empty_webp".into());
        return base;
    }

    let raw_bytes = match std::fs::read(wp) {
        Ok(b) if !b.is_empty() => b,
        _ => {
            base.reject_reason = Some("missing_or_empty_webp".into());
            return base;
        }
    };

    let digest = md5::compute(&raw_bytes).0;
    let dyn_img = match image::load_from_memory(&raw_bytes) {
        Ok(img) => img,
        Err(_) => {
            base.reject_reason = Some("corrupt_webp".into());
            return base;
        }
    };

    match analyze_body_and_thumb(&dyn_img, cfg.min_body_std) {
        Ok(ta) => {
            if cfg.reject_loading_spinners && ta.likely_spinner && base.text_set.len() <= 1 {
                base.reject_reason = Some("spinner:centered_indicator".into());
                return base;
            }
            base.md5 = Some(digest);
            base.thumb = Some(ta.thumb);
            base.mean_luma = ta.mean_luma;
            base.thumb_std = ta.thumb_std;
            base.dhash = ta.dhash;
        }
        Err(reason) => {
            base.reject_reason = Some(reason);
        }
    }
    base
}

/// Early-exit bounded L1 mean distance between two equal-length byte slices.
/// Returns `Some(diff)` iff `diff < max_diff`; returns `None` immediately once partial sum
/// exceeds `max_diff * len` (exact mathematical equivalence to `l1_mean(a, b) < max_diff`).
fn l1_mean_bounded(a: &[u8], b: &[u8], max_diff: f32) -> Option<f32> {
    if a.len() != b.len() || a.is_empty() || max_diff <= 0.0 {
        return None;
    }
    let len = a.len();
    let max_sum = (max_diff as f64 * len as f64).ceil() as u64;
    let mut sum = 0u64;

    // Process in 64-byte fixed chunks so LLVM auto-vectorizes while exiting early on mismatches.
    let (a_chunks, a_rem) = a.as_chunks::<64>();
    let (b_chunks, b_rem) = b.as_chunks::<64>();
    for (ax, bx) in a_chunks.iter().zip(b_chunks.iter()) {
        let mut block = 0u32;
        for i in 0..64 {
            block += ax[i].abs_diff(bx[i]) as u32;
        }
        sum += block as u64;
        if sum >= max_sum {
            return None;
        }
    }
    for (&x, &y) in a_rem.iter().zip(b_rem.iter()) {
        sum += x.abs_diff(y) as u64;
    }
    let diff = (sum as f32) / (len as f32);
    if diff < max_diff { Some(diff) } else { None }
}

struct AppDedupResult {
    app_idx: usize,
    keep_mask: Vec<bool>,
    clean_screens: usize,
    removed_screens: usize,
    dhash_pruned_pairs: usize,
    by_reason: BTreeMap<String, usize>,
    by_device: BTreeMap<String, usize>,
    by_mode: BTreeMap<String, usize>,
    findings: Vec<QaFinding>,
}

fn dedup_app(
    app_idx: usize,
    screen_count: usize,
    items: &[&DecodedScreen],
    cfg: &QaConfig,
) -> AppDedupResult {
    let mut keep_mask = vec![false; screen_count];
    let mut kept_per_dev: HashMap<&'static str, Vec<&DecodedScreen>> = HashMap::new();
    let mut seen_md5: HashSet<[u8; 16]> = HashSet::new();
    let mut by_reason: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_device: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_mode: BTreeMap<String, usize> = BTreeMap::new();
    let mut findings: Vec<QaFinding> = Vec::new();
    let mut clean_screens = 0usize;
    let mut removed_screens = 0usize;
    let mut dhash_pruned_pairs = 0usize;

    for &item in items {
        if let Some(reason) = &item.reject_reason {
            let bucket = reason.split(':').next().unwrap_or(reason).to_string();
            *by_reason.entry(bucket).or_insert(0) += 1;
            removed_screens += 1;
            if findings.len() < 50 {
                findings.push(QaFinding {
                    slug: item.slug.clone(),
                    screen_id: item.screen_id.clone(),
                    reason: reason.clone(),
                });
            }
            continue;
        }

        let mut drop_bucket: Option<String> = None;
        let mut drop_detail: Option<String> = None;

        if let Some(md5) = item.md5
            && seen_md5.contains(&md5)
        {
            drop_bucket = Some("exact_md5_dup".into());
            let orig = kept_per_dev
                .get(item.device)
                .and_then(|v| v.iter().find(|p| p.md5 == Some(md5)))
                .map(|p| p.screen_id.as_str());
            drop_detail = Some(match orig {
                Some(id) => format!("exact_md5_dup_of:{id}"),
                None => "exact_md5_dup".into(),
            });
        }

        let entry = kept_per_dev.entry(item.device).or_default();
        if drop_bucket.is_none()
            && let Some(thumb) = &item.thumb
        {
            for prev in entry.iter() {
                if let Some(p_thumb) = &prev.thumb {
                    if item.mode == prev.mode {
                        // Exact API-error short-circuit needs no pixel comparison.
                        if item.has_api_error && prev.has_api_error {
                            drop_bucket = Some("api_error_dup".into());
                            drop_detail = Some(format!("api_error_dup_of:{}", prev.screen_id));
                            break;
                        }
                        let same_text = item.text_set.len() >= 3 && item.text_set == prev.text_set;
                        let max_thresh = if same_text {
                            cfg.near_dup_l1_threshold.max(cfg.same_text_l1_threshold)
                        } else {
                            cfg.near_dup_l1_threshold
                        };
                        // Exact triangle-inequality lower bound: `L1(a,b) >= |mean(a) - mean(b)|`.
                        if (item.mean_luma - prev.mean_luma).abs() >= max_thresh {
                            continue;
                        }
                        // Fast 1-cycle POPCNT perceptual dHash structural pre-filter on textured screens.
                        if item.thumb_std >= 12.0
                            && prev.thumb_std >= 12.0
                            && (item.dhash ^ prev.dhash).count_ones() > 28
                        {
                            dhash_pruned_pairs += 1;
                            continue;
                        }
                        if let Some(diff) = l1_mean_bounded(thumb, p_thumb, max_thresh) {
                            if diff < cfg.near_dup_l1_threshold {
                                drop_bucket = Some("near_dup_L1".into());
                                drop_detail =
                                    Some(format!("near_dup_L1={diff:.2}_of:{}", prev.screen_id));
                                break;
                            }
                            if same_text && diff < cfg.same_text_l1_threshold {
                                drop_bucket = Some("same_text_dup".into());
                                drop_detail = Some(format!(
                                    "same_text_dup_L1={diff:.2}_of:{}",
                                    prev.screen_id
                                ));
                                break;
                            }
                        }
                    } else {
                        if (item.mean_luma - prev.mean_luma).abs() >= cfg.cross_mode_l1_threshold {
                            continue;
                        }
                        if let Some(diff) =
                            l1_mean_bounded(thumb, p_thumb, cfg.cross_mode_l1_threshold)
                        {
                            drop_bucket = Some("cross_mode_dup".into());
                            drop_detail =
                                Some(format!("cross_mode_dup_L1={diff:.2}_of:{}", prev.screen_id));
                            break;
                        }
                    }
                }
            }
        }

        if let Some(bucket) = drop_bucket {
            *by_reason.entry(bucket).or_insert(0) += 1;
            removed_screens += 1;
            if findings.len() < 50 {
                findings.push(QaFinding {
                    slug: item.slug.clone(),
                    screen_id: item.screen_id.clone(),
                    reason: drop_detail.unwrap_or_default(),
                });
            }
        } else {
            if let Some(md5) = item.md5 {
                seen_md5.insert(md5);
            }
            entry.push(item);
            keep_mask[item.scr_idx] = true;
            clean_screens += 1;
            *by_device.entry(item.device.to_string()).or_insert(0) += 1;
            *by_mode.entry(item.mode.clone()).or_insert(0) += 1;
        }
    }

    AppDedupResult {
        app_idx,
        keep_mask,
        clean_screens,
        removed_screens,
        dhash_pruned_pairs,
        by_reason,
        by_device,
        by_mode,
        findings,
    }
}

/// Run a rayon-parallel QA audit (and optional atomic `--fix` + `--backup`) on a manifest.
pub fn audit_manifest(
    manifest_path: &Path,
    cfg: &QaConfig,
    apply_fix: bool,
    write_backup: bool,
) -> Result<QaReport> {
    let t0 = Instant::now();
    let raw = std::fs::read_to_string(manifest_path)?;
    let mut root: Value = serde_json::from_str(&raw)?;

    let apps = root
        .get("apps")
        .and_then(Value::as_array)
        .ok_or_else(|| IosmuxError::Config("manifest missing `apps` array".into()))?;

    let mut missing_icons = 0usize;
    let mut jobs: Vec<(usize, usize, String)> = Vec::new();
    let mut screen_counts: Vec<usize> = Vec::with_capacity(apps.len());
    for (ai, app) in apps.iter().enumerate() {
        if let Some(ip) = app.get("icon_path").and_then(Value::as_str)
            && !ip.is_empty()
        {
            match std::fs::metadata(ip) {
                Ok(m) if m.len() > 0 => {}
                _ => missing_icons += 1,
            }
        }
        let slug = app
            .get("slug")
            .or_else(|| app.get("bundle_id"))
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let n = app
            .get("screens")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        screen_counts.push(n);
        for si in 0..n {
            jobs.push((ai, si, slug.clone()));
        }
    }

    let raw_screens = jobs.len();

    // Parallel decode across all CPU cores with rayon
    let decoded: Vec<DecodedScreen> = jobs
        .par_iter()
        .map(|(ai, si, slug)| {
            let screen = &apps[*ai]["screens"][*si];
            decode_one(*ai, *si, slug, screen, cfg)
        })
        .collect();

    // Group decoded items back by app_idx preserving original screen order
    let mut by_app: Vec<Vec<&DecodedScreen>> = vec![Vec::new(); apps.len()];
    for d in &decoded {
        by_app[d.app_idx].push(d);
    }

    // Parallelize per-app dedup across apps, keeping deterministic app-index ordering
    let mut app_results: Vec<AppDedupResult> = by_app
        .par_iter()
        .enumerate()
        .map(|(ai, items)| dedup_app(ai, screen_counts[ai], items, cfg))
        .collect();
    app_results.sort_by_key(|r| r.app_idx);

    let mut by_reason: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_device: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_mode: BTreeMap<String, usize> = BTreeMap::new();
    let mut findings: Vec<QaFinding> = Vec::new();
    let mut keep_mask: Vec<Vec<bool>> = Vec::with_capacity(apps.len());
    let mut clean_screens = 0usize;
    let mut removed_screens = 0usize;
    let mut apps_with_screens = 0usize;
    let mut dhash_pruned_pairs = 0usize;

    for res in app_results {
        keep_mask.push(res.keep_mask);
        clean_screens += res.clean_screens;
        removed_screens += res.removed_screens;
        dhash_pruned_pairs += res.dhash_pruned_pairs;
        if res.clean_screens > 0 {
            apps_with_screens += 1;
        }
        for (k, v) in res.by_reason {
            *by_reason.entry(k).or_insert(0) += v;
        }
        for (k, v) in res.by_device {
            *by_device.entry(k).or_insert(0) += v;
        }
        for (k, v) in res.by_mode {
            *by_mode.entry(k).or_insert(0) += v;
        }
        if findings.len() < 50 {
            let remaining = 50 - findings.len();
            findings.extend(res.findings.into_iter().take(remaining));
        }
    }

    let mut fixed = false;
    if apply_fix && removed_screens > 0 {
        if write_backup {
            let bak = manifest_path.with_extension("pre-iosmux-qa.json");
            std::fs::copy(manifest_path, bak)?;
        }
        if let Some(apps_mut) = root.get_mut("apps").and_then(Value::as_array_mut) {
            for (ai, app) in apps_mut.iter_mut().enumerate() {
                if let Some(screens) = app.get_mut("screens").and_then(Value::as_array_mut) {
                    let mask = &keep_mask[ai];
                    let mut idx = 0usize;
                    screens.retain(|_| {
                        let k = mask.get(idx).copied().unwrap_or(false);
                        idx += 1;
                        k
                    });
                }
            }
        }
        root["generated_at"] = Value::String(Utc::now().to_rfc3339());
        let tmp = manifest_path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_string_pretty(&root)?)?;
        std::fs::rename(&tmp, manifest_path)?;
        fixed = true;
    }

    let elapsed = t0.elapsed();
    let elapsed_secs = elapsed.as_secs_f64().max(1e-6);
    let screens_per_sec = ((raw_screens as f64 / elapsed_secs) * 10.0).round() / 10.0;

    Ok(QaReport {
        manifest_path: manifest_path.display().to_string(),
        raw_screens,
        clean_screens,
        removed_screens,
        apps_with_screens,
        missing_icons,
        by_reason,
        by_device,
        by_mode,
        elapsed_ms: elapsed.as_millis(),
        screens_per_sec,
        dhash_pruned_pairs,
        fixed,
        sample_findings: findings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn unique_temp_dir(prefix: &str) -> PathBuf {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "iosmux_qa_test_{prefix}_{}_{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    fn write_test_png(path: &Path, w: u32, h: u32, pixel_fn: impl Fn(u32, u32) -> [u8; 3]) {
        let mut img = image::RgbImage::new(w, h);
        for y in 0..h {
            for x in 0..w {
                img.put_pixel(x, y, image::Rgb(pixel_fn(x, y)));
            }
        }
        img.save_with_format(path, image::ImageFormat::Png)
            .expect("save synthetic png");
    }

    #[test]
    fn popup_detector_catches_real_alerts_without_hn_false_positive() {
        let real = vec![
            "Allow “Fladder” to find devices".into(),
            "on local networks?".into(),
            "Don't Allow".into(),
            "Allow".into(),
        ];
        assert!(detect_os_popup(&real).is_some());

        let hn = vec![
            "Tapping Don't Allow did not stop an app".into(),
            "from accessing camera in iOS".into(),
        ];
        assert!(detect_os_popup(&hn).is_none());

        let export = vec![
            "Choose the passwords and passkeys you would like to export to another app.".into(),
        ];
        assert!(detect_os_popup(&export).is_none());
    }

    #[test]
    fn classify_device_recognizes_all_five_categories() {
        // 1. x86sim
        assert_eq!(classify_device(&json!({"id": "x86sim_01"})), "x86sim");
        assert_eq!(
            classify_device(&json!({"id": "x86_sim_02", "ax_source": "x86_sim"})),
            "x86sim"
        );
        assert_eq!(
            classify_device(&json!({"id": "s1", "driver": "x86sim"})),
            "x86sim"
        );

        // 2. USB / Physical (iPhone_USB & iPad_USB)
        assert_eq!(
            classify_device(&json!({"id": "usb_01", "ax_source": "core_device_zero_wda"})),
            "iPhone_USB"
        );
        assert_eq!(
            classify_device(&json!({"id": "phys_01", "device_kind": "physical_iphone"})),
            "iPhone_USB"
        );
        assert_eq!(
            classify_device(&json!({"id": "s1", "driver": "usb", "point_width": 393})),
            "iPhone_USB"
        );
        assert_eq!(
            classify_device(&json!({
                "id": "usb_ipad_01",
                "ax_source": "core_device_zero_wda",
                "point_width": 820
            })),
            "iPad_USB"
        );
        assert_eq!(
            classify_device(&json!({"id": "phys_02", "device_kind": "physical_ipad"})),
            "iPad_USB"
        );

        // 3. iPad_Sim
        assert_eq!(
            classify_device(&json!({"id": "sim_ipad_01", "point_width": 820})),
            "iPad_Sim"
        );
        assert_eq!(
            classify_device(&json!({"id": "s2", "label": "Settings (iPad)"})),
            "iPad_Sim"
        );
        assert_eq!(
            classify_device(&json!({"id": "s3", "width": 2048, "height": 2732})),
            "iPad_Sim"
        );

        // 4. iPhone_Sim
        assert_eq!(
            classify_device(&json!({"id": "sim_01", "ax_source": "agent_device"})),
            "iPhone_Sim"
        );
        assert_eq!(
            classify_device(&json!({"id": "s4", "ax_source": "baguette"})),
            "iPhone_Sim"
        );
        assert_eq!(
            classify_device(&json!({"id": "s5", "ax_source": "sim_use"})),
            "iPhone_Sim"
        );

        // 5. vphone
        assert_eq!(
            classify_device(&json!({"id": "vphone_01", "ax_source": "vphone_ui_tree"})),
            "vphone"
        );
        assert_eq!(
            classify_device(&json!({"id": "legacy_01", "width": 1179, "height": 2556})),
            "vphone"
        );
    }

    #[test]
    fn l1_mean_bounded_accuracy_and_early_exit() {
        assert_eq!(
            l1_mean_bounded(&[10, 20, 30], &[10, 20, 30], 1.0),
            Some(0.0)
        );
        // diffs: |10-14|=4, |20-16|=4, |30-40|=10, |40-20|=20 => sum=38 => mean=9.5
        let m = l1_mean_bounded(&[10, 20, 30, 40], &[14, 16, 40, 20], 10.0).unwrap();
        assert!((m - 9.5).abs() < 1e-6, "expected 9.5, got {m}");
        assert_eq!(
            l1_mean_bounded(&[10, 20, 30, 40], &[14, 16, 40, 20], 9.0),
            None
        );

        // Full 96x160 thumbnail early-exits when threshold is exceeded and computes exact 255.0 when permitted
        let zeros = vec![0u8; THUMB_W * THUMB_H];
        let maxes = vec![255u8; THUMB_W * THUMB_H];
        assert_eq!(l1_mean_bounded(&zeros, &maxes, 10.0), None);
        assert!((l1_mean_bounded(&zeros, &maxes, 256.0).unwrap() - 255.0).abs() < 1e-6);

        // Empty or mismatched lengths return None
        assert_eq!(l1_mean_bounded(&[], &[], 1.0), None);
        assert_eq!(l1_mean_bounded(&[1, 2], &[1], 1.0), None);
    }

    #[test]
    fn is_blank_short_circuits_before_disk_io_even_with_missing_file() {
        let cfg = QaConfig::default();
        let screen = json!({
            "id": "sim_blank_01",
            "is_blank": true,
            "webp_path": "/nonexistent/path/that/does/not/exist.webp",
            "texts": []
        });
        let decoded = decode_one(0, 0, "demo", &screen, &cfg);
        assert_eq!(
            decoded.reject_reason.as_deref(),
            Some("blank:manifest_flag"),
            "expected blank short-circuit instead of missing_or_empty_webp"
        );
        assert!(decoded.md5.is_none());
        assert!(decoded.thumb.is_none());

        // Also works when webp_path is completely omitted
        let screen_no_path = json!({
            "id": "sim_blank_02",
            "is_blank": true
        });
        let decoded2 = decode_one(0, 1, "demo", &screen_no_path, &cfg);
        assert_eq!(
            decoded2.reject_reason.as_deref(),
            Some("blank:manifest_flag")
        );
    }

    #[test]
    fn exact_md5_dedup_catches_identical_files_and_keeps_distinct() {
        let dir = unique_temp_dir("md5");
        let img_a1 = dir.join("a1.png");
        let img_a2 = dir.join("a2.png");
        let img_b = dir.join("b.png");

        // High-contrast vertical stripe pattern A
        write_test_png(&img_a1, 128, 256, |x, _y| {
            if (x / 16).is_multiple_of(2) {
                [240, 240, 240]
            } else {
                [15, 15, 15]
            }
        });
        std::fs::copy(&img_a1, &img_a2).expect("copy identical bytes");

        // Visually distinct horizontal stripe pattern B
        write_test_png(&img_b, 128, 256, |_x, y| {
            if (y / 16).is_multiple_of(2) {
                [220, 60, 40]
            } else {
                [20, 40, 200]
            }
        });

        let manifest_path = dir.join("manifest.json");
        let manifest = json!({
            "apps": [{
                "slug": "md5-app",
                "screens": [
                    {"id": "sim_01", "webp_path": img_a1, "ui_mode": "light"},
                    {"id": "sim_02", "webp_path": img_a2, "ui_mode": "light"},
                    {"id": "sim_03", "webp_path": img_b, "ui_mode": "light"}
                ]
            }]
        });
        std::fs::write(&manifest_path, serde_json::to_string(&manifest).unwrap()).unwrap();

        let report = audit_manifest(&manifest_path, &QaConfig::default(), false, false)
            .expect("audit_manifest succeeds");
        assert_eq!(report.raw_screens, 3);
        assert_eq!(report.clean_screens, 2);
        assert_eq!(report.removed_screens, 1);
        assert_eq!(report.by_reason.get("exact_md5_dup"), Some(&1));
        assert_eq!(report.sample_findings.len(), 1);
        assert_eq!(report.sample_findings[0].screen_id, "sim_02");
        assert_eq!(report.sample_findings[0].reason, "exact_md5_dup_of:sim_01");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn has_api_error_duplicate_detection_works_across_distinct_visuals() {
        let dir = unique_temp_dir("api_err");
        let img1 = dir.join("err1.png");
        let img2 = dir.join("err2.png");
        let img3 = dir.join("err3_dark.png");

        // Three visually very different high-contrast images so L1 never triggers near_dup
        write_test_png(&img1, 128, 256, |x, _y| {
            if x < 64 { [250, 250, 250] } else { [5, 5, 5] }
        });
        write_test_png(&img2, 128, 256, |x, _y| {
            if x < 64 { [5, 5, 5] } else { [250, 250, 250] }
        });
        write_test_png(&img3, 128, 256, |_x, y| {
            if y < 128 {
                [240, 10, 10]
            } else {
                [10, 10, 240]
            }
        });

        let cfg = QaConfig::default();
        let s1 = json!({
            "id": "sim_err_1",
            "webp_path": img1,
            "ui_mode": "light",
            "texts": ["Error 401", "Your API key is invalid.", "Retry"]
        });
        let s2 = json!({
            "id": "sim_err_2",
            "webp_path": img2,
            "ui_mode": "light",
            "texts": ["Notice", "YOUR API KEY IS INVALID — please update settings"]
        });
        let s3 = json!({
            "id": "sim_err_3_dark",
            "webp_path": img3,
            "ui_mode": "dark",
            "texts": ["Error", "Your API key is invalid"]
        });

        assert!(decode_one(0, 0, "api-app", &s1, &cfg).has_api_error);
        assert!(decode_one(0, 1, "api-app", &s2, &cfg).has_api_error);

        let manifest_path = dir.join("manifest.json");
        let manifest = json!({
            "apps": [{
                "slug": "api-app",
                "screens": [s1, s2, s3]
            }]
        });
        std::fs::write(&manifest_path, serde_json::to_string(&manifest).unwrap()).unwrap();

        let report =
            audit_manifest(&manifest_path, &cfg, false, false).expect("audit_manifest succeeds");
        assert_eq!(report.raw_screens, 3);
        assert_eq!(report.clean_screens, 2);
        assert_eq!(report.removed_screens, 1);
        assert_eq!(report.by_reason.get("api_error_dup"), Some(&1));
        assert_eq!(report.sample_findings.len(), 1);
        assert_eq!(report.sample_findings[0].screen_id, "sim_err_2");
        assert_eq!(
            report.sample_findings[0].reason,
            "api_error_dup_of:sim_err_1"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn centered_spinner_rejected_unless_real_text_present_and_dhash_prunes_distinct_screens() {
        let dir = unique_temp_dir("spinner_dhash");
        let spin_img = dir.join("spinner.png");
        let left_dark = dir.join("left_dark.png");
        let right_dark = dir.join("right_dark.png");

        // Flat white background with high-contrast square only in center (simulated loading spinner)
        write_test_png(&spin_img, 128, 256, |x, y| {
            let in_center = (52..76).contains(&x) && (116..140).contains(&y);
            if in_center && ((x + y) % 2 == 0) {
                [20, 20, 20]
            } else {
                [245, 245, 245]
            }
        });
        // Two opposite horizontal gradients with width=192 (exact 2*THUMB_W) so both have
        // IDENTICAL mean_luma (127.5), forcing the perceptual dHash pre-filter to prune them!
        write_test_png(&left_dark, 192, 256, |x, _y| {
            let v = ((x * 255) / 191) as u8;
            [v, v, v]
        });
        write_test_png(&right_dark, 192, 256, |x, _y| {
            let v = (255 - (x * 255) / 191) as u8;
            [v, v, v]
        });

        let cfg = QaConfig::default();
        let manifest_path = dir.join("manifest.json");
        let manifest = json!({
            "apps": [{
                "slug": "v2-app",
                "screens": [
                    { "id": "sim_spin_empty", "webp_path": spin_img, "ui_mode": "light", "texts": [] },
                    { "id": "sim_spin_with_text", "webp_path": spin_img, "ui_mode": "light", "texts": ["Sign In", "Continue"] },
                    { "id": "sim_grad_l", "webp_path": left_dark, "ui_mode": "light", "texts": ["Left"] },
                    { "id": "sim_grad_r", "webp_path": right_dark, "ui_mode": "light", "texts": ["Right"] }
                ]
            }]
        });
        std::fs::write(&manifest_path, serde_json::to_string(&manifest).unwrap()).unwrap();

        let report = audit_manifest(&manifest_path, &cfg, false, false).unwrap();
        assert_eq!(report.raw_screens, 4);
        assert_eq!(report.by_reason.get("spinner"), Some(&1));
        assert_eq!(report.clean_screens, 3);
        assert!(report.dhash_pruned_pairs >= 1);
        assert!(report.screens_per_sec > 0.0);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
