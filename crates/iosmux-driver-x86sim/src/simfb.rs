//! Zero-copy `SIMFB` v1/v2 shared-memory framebuffer reader (pure MIT Rust).
//!
//! Reads the out-of-process `x86sim` framebuffer ring file directly via `mmap(2)`
//! and `futex(2)` without spawning a subprocess or linking any GPL code.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::BufWriter;
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering, fence};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use chrono::Utc;
use image::codecs::png::{CompressionType, FilterType, PngEncoder};
use image::{ExtendedColorType, ImageEncoder};
use iosmux_core::{FpsProfileReport, FrameMeta, RgbFrame, SettleResult};

const HEADER_SIZE: usize = 4096;
const MAGIC_LE: u32 = u32::from_le_bytes(*b"SFBR");
const MAGIC_BE: u32 = u32::from_be_bytes(*b"SFBR");

const OFF_MAGIC: usize = 0;
const OFF_VERSION: usize = 4;
const OFF_NSLOTS: usize = 8;
const OFF_SLOT_BYTES_U32: usize = 12;
const OFF_SLOT_BYTES_U64: usize = 16;
const OFF_FUTEX_LOW_U32: usize = 32;
const OFF_LATEST: usize = 40;
const OFF_WANT_NS: usize = 48;
const OFF_HELD: usize = 56;
const OFF_SLOTS_BASE: usize = 64;
const SLOT_HDR_SIZE: usize = 32;

const MAX_NSLOTS: u32 = 4;
const MAX_DIMENSION: u32 = 16_384;
const WANT_HORIZON_NS: u64 = 3_000_000_000;
const HELD_WAIT_MAX_MS: u64 = 250;
const MAX_SNAPSHOT_RETRIES: usize = 3;
const MAX_CACHED_RINGS: usize = 64;

static CACHE_ACCESS_SEQ: AtomicU64 = AtomicU64::new(1);
static TMP_PNG_SEQ: AtomicU64 = AtomicU64::new(1);

/// RAII wrapper around an `mmap(2)` mapping so `munmap(2)` always runs.
struct MmapGuard {
    ptr: *mut libc::c_void,
    len: usize,
    writable: bool,
}

// SAFETY: `MmapGuard` points to a shared OS SHM mapping accessed exclusively through
// volatile/atomic operations and kept alive via `Arc` until all readers drop it.
unsafe impl Send for MmapGuard {}
unsafe impl Sync for MmapGuard {}

struct CachedRing {
    dev: u64,
    ino: u64,
    len: usize,
    last_access: u64,
    map: Arc<MmapGuard>,
    hdr: RingHeader,
}

fn ring_cache() -> &'static Mutex<HashMap<PathBuf, CachedRing>> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, CachedRing>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn open_or_get_cached_ring(ring_path: &Path) -> Option<(Arc<MmapGuard>, RingHeader)> {
    let path_meta = std::fs::metadata(ring_path).ok()?;
    let path_len = usize::try_from(path_meta.len()).ok()?;
    if path_len < HEADER_SIZE {
        return None;
    }
    #[cfg(unix)]
    let (path_dev, path_ino) = (path_meta.dev(), path_meta.ino());
    #[cfg(not(unix))]
    let (path_dev, path_ino) = (0u64, 0u64);

    if let Ok(mut guard) = ring_cache().lock()
        && let Some(entry) = guard.get_mut(ring_path)
        && entry.dev == path_dev
        && entry.ino == path_ino
        && entry.len == path_len
    {
        entry.last_access = CACHE_ACCESS_SEQ.fetch_add(1, Ordering::Relaxed);
        return Some((Arc::clone(&entry.map), entry.hdr));
    }

    let (file, writable) = match OpenOptions::new().read(true).write(true).open(ring_path) {
        Ok(f) => (f, true),
        Err(_) => (File::open(ring_path).ok()?, false),
    };
    // Use fd-based `file.metadata()` right before `mmap` to avoid path-based TOCTOU SIGBUS.
    let fd_meta = file.metadata().ok()?;
    let file_len = usize::try_from(fd_meta.len()).ok()?;
    if file_len < HEADER_SIZE {
        return None;
    }
    #[cfg(unix)]
    let (dev, ino) = (fd_meta.dev(), fd_meta.ino());
    #[cfg(not(unix))]
    let (dev, ino) = (0u64, 0u64);

    let map = Arc::new(MmapGuard::map(&file, file_len, writable)?);
    let hdr = validate_header(map.base(), file_len)?;

    if let Ok(mut guard) = ring_cache().lock() {
        if !guard.contains_key(ring_path) && guard.len() >= MAX_CACHED_RINGS {
            // First evict rings whose backing files have been removed.
            guard.retain(|p, _| p.exists());
            // If still at capacity, evict the least-recently-used entries.
            while guard.len() >= MAX_CACHED_RINGS {
                if let Some(lru_key) = guard
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_access)
                    .map(|(k, _)| k.clone())
                {
                    guard.remove(&lru_key);
                } else {
                    break;
                }
            }
        }
        guard.insert(
            ring_path.to_path_buf(),
            CachedRing {
                dev,
                ino,
                len: file_len,
                last_access: CACHE_ACCESS_SEQ.fetch_add(1, Ordering::Relaxed),
                map: Arc::clone(&map),
                hdr,
            },
        );
    }
    Some((map, hdr))
}

#[inline]
fn bump_want_ns(map: &MmapGuard, horizon_ns: u64) {
    if map.writable {
        let want_target = realtime_now_ns().saturating_add(horizon_ns);
        // SAFETY: `OFF_WANT_NS` (48) is 8-byte aligned and within `HEADER_SIZE` (4096).
        let want_ns = unsafe { &*(map.base_mut().add(OFF_WANT_NS).cast::<AtomicU64>()) };
        want_ns.fetch_max(want_target, Ordering::Release);
    }
}

impl MmapGuard {
    fn map(file: &File, len: usize, writable: bool) -> Option<Self> {
        if len < HEADER_SIZE {
            return None;
        }
        let prot = if writable {
            libc::PROT_READ | libc::PROT_WRITE
        } else {
            libc::PROT_READ
        };
        // SAFETY: Valid file descriptor and non-zero length verified above.
        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                prot,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED || ptr.is_null() {
            return None;
        }
        Some(Self { ptr, len, writable })
    }

    fn base(&self) -> *const u8 {
        self.ptr.cast::<u8>()
    }

    fn base_mut(&self) -> *mut u8 {
        self.ptr.cast::<u8>()
    }
}

impl Drop for MmapGuard {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` and `self.len` came from a successful `mmap` call.
        unsafe {
            let _ = libc::munmap(self.ptr, self.len);
        }
    }
}

/// Locate the `SIMFB` ring file for a phone name (or default phone when empty / `"default"`).
pub fn locate_ring_file(phone: &str) -> Option<PathBuf> {
    let trimmed = phone.trim();
    // Reject path traversal, path separators, NUL bytes, or control characters.
    if trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.chars().any(char::is_control)
    {
        return None;
    }
    let names: Vec<String> = if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("default") {
        vec![
            "x86sim-a64-simfb.ring".to_string(),
            "x86sim-a64-default-simfb.ring".to_string(),
        ]
    } else {
        vec![format!("x86sim-a64-{trimmed}-simfb.ring")]
    };

    let mut dirs: Vec<PathBuf> = vec![PathBuf::from("/dev/shm")];
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR")
        && !xdg.trim().is_empty()
    {
        let p = PathBuf::from(xdg.trim());
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    }
    // SAFETY: `geteuid` has no preconditions and always succeeds.
    let uid = unsafe { libc::geteuid() };
    let run_user = PathBuf::from(format!("/run/user/{uid}"));
    if !dirs.contains(&run_user) {
        dirs.push(run_user);
    }

    for dir in dirs {
        for name in &names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Fast zero-subprocess in-memory RGB24 frame capture directly from the `SIMFB` SHM ring.
/// Avoids PNG encoding and disk I/O completely (~3-5 ms for 804x1748).
pub fn capture_rgb(phone: &str) -> Option<RgbFrame> {
    let ring_path = locate_ring_file(phone)?;
    capture_rgb_from_path(&ring_path)
}

/// Capture an in-memory RGB24 frame directly from a specific `SIMFB` ring file path.
/// Reuses a persistent `mmap(2)` handle keyed by `(dev, ino, len)` to avoid per-frame
/// open/mmap/munmap page-table teardown overhead (~1.5-3 ms for 804x1748).
pub fn capture_rgb_from_path(ring_path: &Path) -> Option<RgbFrame> {
    let (map, hdr) = open_or_get_cached_ring(ring_path)?;
    bump_want_ns(&map, WANT_HORIZON_NS);
    wait_if_held(&map, hdr.version);

    let frame = snapshot_latest_slot(map.base(), &hdr)?;
    Some(RgbFrame {
        width: frame.width,
        height: frame.height,
        rgb: frame.rgb,
    })
}

/// Zero-subprocess visual settle detector reading directly from the `SIMFB` SHM ring.
/// Waits via `FUTEX_WAIT` until the body area (below the 6% status bar) stays visually
/// quiet for `250 ms`, ignoring tiny blinking carets/spinners (`mean_l1 <= 1.2`).
pub fn wait_still_shm(phone: &str, timeout_secs: u32) -> Option<SettleResult> {
    let ring_path = locate_ring_file(phone)?;
    wait_still_from_path(&ring_path, timeout_secs)
}

pub fn wait_still_from_path(ring_path: &Path, timeout_secs: u32) -> Option<SettleResult> {
    let (map, hdr) = open_or_get_cached_ring(ring_path)?;
    let start = Instant::now();
    let timeout = Duration::from_secs(timeout_secs.max(1) as u64);
    let quiet_window = Duration::from_millis(250);
    let deadline = start + timeout;

    bump_want_ns(&map, WANT_HORIZON_NS);
    wait_if_held(&map, hdr.version);

    let mut prev_fp = snapshot_body_luma_fingerprint(map.base(), &hdr)?;
    let mut last_seq = prev_fp.seq;
    let mut last_change = Instant::now();
    let mut moved = false;

    // SAFETY: Offset 32 is 4-byte aligned and within the 4096-byte mapped header.
    let futex_word = unsafe { &*(map.base().add(OFF_FUTEX_LOW_U32).cast::<AtomicU32>()) };

    loop {
        if last_change.elapsed() >= quiet_window {
            return Some(SettleResult {
                settled: true,
                moved,
                elapsed_ms: start.elapsed().as_millis() as u64,
                detail: format!("simfb_shm_quiet (seq={last_seq})"),
            });
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Some(SettleResult {
                settled: false,
                moved,
                elapsed_ms: start.elapsed().as_millis() as u64,
                detail: format!("simfb_shm_timeout (seq={last_seq})"),
            });
        };
        if remaining.is_zero() {
            return Some(SettleResult {
                settled: false,
                moved,
                elapsed_ms: start.elapsed().as_millis() as u64,
                detail: format!("simfb_shm_timeout (seq={last_seq})"),
            });
        }

        bump_want_ns(&map, WANT_HORIZON_NS);
        let fw_val = futex_word.load(Ordering::Acquire);
        let until_quiet = quiet_window.saturating_sub(last_change.elapsed());
        let wait_slice = remaining.min(until_quiet).min(Duration::from_millis(60));
        if hdr.version >= 2 {
            futex_wait_u32(
                futex_word as *const AtomicU32 as *const u32,
                fw_val,
                wait_slice,
            );
        } else {
            std::thread::sleep(wait_slice.min(Duration::from_millis(10)));
        }

        if let Some(cur_fp) = snapshot_body_luma_fingerprint(map.base(), &hdr)
            && cur_fp.seq != last_seq
        {
            last_seq = cur_fp.seq;
            if prev_fp.luma.len() == cur_fp.luma.len() {
                let sum: u64 = prev_fp
                    .luma
                    .iter()
                    .zip(cur_fp.luma.iter())
                    .map(|(&a, &b)| a.abs_diff(b) as u64)
                    .sum();
                let mean_l1 = (sum as f64) / (cur_fp.luma.len().max(1) as f64);
                if mean_l1 > 1.2 {
                    moved = true;
                    last_change = Instant::now();
                    prev_fp = cur_fp;
                }
            } else {
                moved = true;
                last_change = Instant::now();
                prev_fp = cur_fp;
            }
        }
    }
}

/// Real-time zero-copy frame-pacing, FPS, and GPU jank (>33ms) profiler over `SIMFB` SHM.
pub fn profile_fps_shm(phone: &str, duration_secs: f64) -> Option<FpsProfileReport> {
    let ring_path = locate_ring_file(phone)?;
    profile_fps_from_path(&ring_path, duration_secs)
}

pub fn profile_fps_from_path(ring_path: &Path, duration_secs: f64) -> Option<FpsProfileReport> {
    let (map, hdr) = open_or_get_cached_ring(ring_path)?;
    let clamped_secs = if duration_secs.is_finite() {
        duration_secs.clamp(0.2, 60.0)
    } else {
        3.0
    };
    let target_dur = Duration::from_secs_f64(clamped_secs);
    let start = Instant::now();
    let deadline = start + target_dur;

    bump_want_ns(&map, ((clamped_secs + 3.0) * 1e9) as u64);
    wait_if_held(&map, hdr.version);

    // SAFETY: Offset 32 is 4-byte aligned and within the 4096-byte mapped header.
    let futex_word = unsafe { &*(map.base().add(OFF_FUTEX_LOW_U32).cast::<AtomicU32>()) };

    let mut last_seq = read_latest_slot_meta(map.base(), &hdr)
        .map(|m| m.seq)
        .unwrap_or(0);
    let mut last_time_ns: Option<u64> = None;
    let mut gaps_ms: Vec<f64> = Vec::new();
    let mut age_ms_samples: Vec<f64> = Vec::new();
    let mut frames_delivered: u64 = 0;

    while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        if remaining.is_zero() {
            break;
        }
        let fw_val = futex_word.load(Ordering::Acquire);
        let slice = remaining.min(Duration::from_millis(50));
        if hdr.version >= 2 {
            futex_wait_u32(futex_word as *const AtomicU32 as *const u32, fw_val, slice);
        } else {
            std::thread::sleep(slice.min(Duration::from_millis(5)));
        }

        if let Some(meta) = read_latest_slot_meta(map.base(), &hdr)
            && meta.seq > last_seq
        {
            let delta_frames = meta.seq - last_seq;
            frames_delivered += delta_frames;
            last_seq = meta.seq;
            if let Some(prev_t) = last_time_ns
                && meta.time_ns > prev_t
            {
                let gap = (meta.time_ns - prev_t) as f64 / 1_000_000.0;
                gaps_ms.push(gap);
            }
            if meta.time_ns > 0 {
                last_time_ns = Some(meta.time_ns);
            }
            if meta.age_us > 0 {
                age_ms_samples.push(meta.age_us as f64 / 1000.0);
            }
        }
    }

    let elapsed_ms = start.elapsed().as_millis().max(1) as u64;
    let delivered_fps = (frames_delivered as f64) * 1000.0 / (elapsed_ms as f64);

    gaps_ms.sort_by(|a, b| a.total_cmp(b));
    let pct = |p: f64| -> f64 {
        if gaps_ms.is_empty() {
            return 0.0;
        }
        let idx = ((gaps_ms.len() - 1) as f64 * p).round() as usize;
        gaps_ms[idx.min(gaps_ms.len() - 1)]
    };
    let jank_frames_over_33ms = gaps_ms.iter().filter(|&&g| g > 33.4).count() as u64;
    let gpu_age_avg_ms = if age_ms_samples.is_empty() {
        0.0
    } else {
        age_ms_samples.iter().sum::<f64>() / (age_ms_samples.len() as f64)
    };
    let gpu_age_max_ms = age_ms_samples.iter().copied().fold(0.0f64, f64::max);

    Some(FpsProfileReport {
        duration_ms: elapsed_ms,
        frames_delivered,
        delivered_fps,
        gap_p50_ms: pct(0.50),
        gap_p90_ms: pct(0.90),
        gap_p99_ms: pct(0.99),
        gap_max_ms: gaps_ms.last().copied().unwrap_or(0.0),
        jank_frames_over_33ms,
        gpu_age_avg_ms,
        gpu_age_max_ms,
        source: "simfb_shm".into(),
    })
}

/// Fast zero-subprocess PNG screenshot directly from the `SIMFB` shared-memory ring.
///
/// Returns `None` if the ring file does not exist, fails header validation, has no
/// published frame, or cannot be snapshotted cleanly so the caller can fall back to CLI.
pub fn capture_png(phone: &str, out_path: &Path) -> Option<FrameMeta> {
    let ring_path = locate_ring_file(phone)?;
    capture_png_from_path(&ring_path, out_path)
}

/// Capture a PNG directly from a specific `SIMFB` ring file path.
pub fn capture_png_from_path(ring_path: &Path, out_path: &Path) -> Option<FrameMeta> {
    let frame = capture_rgb_from_path(ring_path)?;
    write_rgb_png(out_path, frame.width, frame.height, &frame.rgb)?;
    let bytes = std::fs::metadata(out_path).ok()?.len();

    Some(FrameMeta {
        path: out_path.to_path_buf(),
        width: frame.width,
        height: frame.height,
        bytes,
        captured_at: Utc::now(),
    })
}

#[derive(Debug, Clone, Copy)]
struct RingHeader {
    version: u32,
    nslots: u32,
    slot_bytes: usize,
}

struct CapturedFrame {
    width: u32,
    height: u32,
    rgb: Vec<u8>,
}

fn read_u32_volatile(base: *const u8, offset: usize) -> u32 {
    // SAFETY: Caller guarantees `offset + 4 <= map.len` and 4-byte alignment.
    unsafe { ptr::read_volatile(base.add(offset).cast::<u32>()) }
}

fn read_u64_volatile(base: *const u8, offset: usize) -> u64 {
    // SAFETY: Caller guarantees `offset + 8 <= map.len` and 8-byte alignment.
    unsafe { ptr::read_volatile(base.add(offset).cast::<u64>()) }
}

fn validate_header(base: *const u8, file_len: usize) -> Option<RingHeader> {
    if file_len < HEADER_SIZE {
        return None;
    }

    let magic = read_u32_volatile(base, OFF_MAGIC);
    if magic != MAGIC_LE && magic != MAGIC_BE {
        return None;
    }

    let version = read_u32_volatile(base, OFF_VERSION);
    if !(1..=3).contains(&version) {
        return None;
    }

    let nslots = read_u32_volatile(base, OFF_NSLOTS);
    if !(1..=MAX_NSLOTS).contains(&nslots) {
        return None;
    }

    // Primary layout puts `slot_bytes` as `u32` at offset 12; also accept 8-byte aligned
    // `u64` at offset 16 when offset 12 is zero padding.
    let sb32 = read_u32_volatile(base, OFF_SLOT_BYTES_U32);
    let slot_bytes = if sb32 > 0 {
        sb32 as usize
    } else {
        let sb64 = read_u64_volatile(base, OFF_SLOT_BYTES_U64);
        if sb64 == 0 {
            return None;
        }
        usize::try_from(sb64).ok()?
    };

    let total_slots = (nslots as usize).checked_mul(slot_bytes)?;
    let required_len = HEADER_SIZE.checked_add(total_slots)?;
    if required_len > file_len {
        return None;
    }

    Some(RingHeader {
        version,
        nslots,
        slot_bytes,
    })
}

fn realtime_now_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid mutable pointer to `libc::timespec`.
    if unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts) } == 0 && ts.tv_sec >= 0 {
        (ts.tv_sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec.max(0) as u64)
    } else {
        Utc::now()
            .timestamp_nanos_opt()
            .and_then(|ns| u64::try_from(ns).ok())
            .unwrap_or(0)
    }
}

fn wait_if_held(map: &MmapGuard, version: u32) {
    // SAFETY: Offsets 32 and 56 are aligned and within the 4096-byte mapped header.
    let held = unsafe { &*(map.base().add(OFF_HELD).cast::<AtomicU64>()) };
    if held.load(Ordering::Acquire) != 1 {
        return;
    }

    // SAFETY: Offset 32 is 4-byte aligned and within the 4096-byte mapped header.
    let futex_word = unsafe { &*(map.base().add(OFF_FUTEX_LOW_U32).cast::<AtomicU32>()) };
    let initial = futex_word.load(Ordering::Acquire);
    let deadline = Instant::now() + Duration::from_millis(HELD_WAIT_MAX_MS);

    while held.load(Ordering::Acquire) == 1 && futex_word.load(Ordering::Acquire) == initial {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }

        if version >= 2 {
            futex_wait_u32(
                futex_word as *const AtomicU32 as *const u32,
                initial,
                remaining.min(Duration::from_millis(50)),
            );
        } else {
            std::thread::sleep(remaining.min(Duration::from_millis(5)));
        }
    }
}

#[cfg(target_os = "linux")]
fn futex_wait_u32(addr: *const u32, expected: u32, timeout: Duration) {
    let ts = libc::timespec {
        tv_sec: timeout.as_secs() as libc::time_t,
        tv_nsec: timeout.subsec_nanos() as libc::c_long,
    };
    // SAFETY: Valid cross-process SHM futex word pointer and relative timespec.
    // Note: Do NOT use `FUTEX_PRIVATE_FLAG` because the producer lives in another process.
    unsafe {
        let _ = libc::syscall(
            libc::SYS_futex,
            addr,
            libc::FUTEX_WAIT,
            expected,
            &ts as *const libc::timespec,
            ptr::null::<libc::c_void>(),
            0u32,
        );
    }
}

#[cfg(not(target_os = "linux"))]
fn futex_wait_u32(_addr: *const u32, _expected: u32, timeout: Duration) {
    std::thread::sleep(timeout.min(Duration::from_millis(5)));
}

fn snapshot_latest_slot(base: *const u8, hdr: &RingHeader) -> Option<CapturedFrame> {
    // SAFETY: Offset 40 is 8-byte aligned and within the 4096-byte header.
    let latest_atomic = unsafe { &*(base.add(OFF_LATEST).cast::<AtomicU64>()) };

    let mut rgb: Vec<u8> = Vec::new();

    for _attempt in 0..MAX_SNAPSHOT_RETRIES {
        let latest_raw = latest_atomic.load(Ordering::Acquire);
        if latest_raw == u64::MAX {
            return None;
        }
        let slot_idx = (latest_raw as usize) % (hdr.nslots as usize);
        let slot_hdr_off = OFF_SLOTS_BASE + slot_idx * SLOT_HDR_SIZE;

        // SAFETY: `slot_idx < 4`, so `slot_hdr_off + 32 <= 192 < 4096`.
        let slot_seq = unsafe { &*(base.add(slot_hdr_off).cast::<AtomicU64>()) };
        let seq_before = slot_seq.load(Ordering::Acquire);
        if seq_before == 0 {
            continue;
        }

        // Slot header fields: seq (+0), time_ns (+8), width (+16), height (+20), stride (+24), age_us (+28)
        let _time_ns = read_u64_volatile(base, slot_hdr_off + 8);
        let width = read_u32_volatile(base, slot_hdr_off + 16);
        let height = read_u32_volatile(base, slot_hdr_off + 20);
        let stride = read_u32_volatile(base, slot_hdr_off + 24);
        let _age_us = read_u32_volatile(base, slot_hdr_off + 28);

        if width == 0 || height == 0 || width > MAX_DIMENSION || height > MAX_DIMENSION {
            continue;
        }
        let Some(row_bytes) = (width as usize).checked_mul(4) else {
            continue;
        };
        let stride_bytes = stride as usize;
        if stride_bytes < row_bytes {
            continue;
        }
        let Some(needed_bytes) = (height as usize).checked_mul(stride_bytes) else {
            continue;
        };
        if needed_bytes > hdr.slot_bytes {
            continue;
        }

        let Some(data_off) = slot_idx
            .checked_mul(hdr.slot_bytes)
            .and_then(|off| HEADER_SIZE.checked_add(off))
        else {
            continue;
        };
        let Some(rgb_len) = (width as usize)
            .checked_mul(height as usize)
            .and_then(|px| px.checked_mul(3))
        else {
            continue;
        };
        let Some(rgb_row_bytes) = (width as usize).checked_mul(3) else {
            continue;
        };

        rgb.resize(rgb_len, 0);

        for y in 0..(height as usize) {
            let src_off = data_off + y * stride_bytes;
            // SAFETY: Bounds verified by `4096 + nslots * slot_bytes <= file_len`
            // and `height * stride_bytes <= slot_bytes`. Volatile reads avoid Rust data-race UB
            // on live cross-process SHM.
            let src_ptr = unsafe { base.add(src_off) };
            let dst_row = &mut rgb[y * rgb_row_bytes..(y + 1) * rgb_row_bytes];
            if (src_ptr as usize).is_multiple_of(4) {
                let src_u32 = src_ptr.cast::<u32>();
                for (x, dst) in dst_row.as_chunks_mut::<3>().0.iter_mut().enumerate() {
                    let px = unsafe { ptr::read_volatile(src_u32.add(x)) }.to_ne_bytes();
                    dst[0] = px[2];
                    dst[1] = px[1];
                    dst[2] = px[0];
                }
            } else {
                for (x, dst) in dst_row.as_chunks_mut::<3>().0.iter_mut().enumerate() {
                    let off = x * 4;
                    unsafe {
                        dst[0] = ptr::read_volatile(src_ptr.add(off + 2));
                        dst[1] = ptr::read_volatile(src_ptr.add(off + 1));
                        dst[2] = ptr::read_volatile(src_ptr.add(off));
                    }
                }
            }
        }

        fence(Ordering::Acquire);
        let seq_after = slot_seq.load(Ordering::Acquire);
        if seq_after == seq_before {
            return Some(CapturedFrame { width, height, rgb });
        }
    }

    None
}

struct SlotMeta {
    seq: u64,
    time_ns: u64,
    age_us: u32,
}

struct BodyFingerprint {
    seq: u64,
    luma: Vec<u8>,
}

fn read_latest_slot_meta(base: *const u8, hdr: &RingHeader) -> Option<SlotMeta> {
    // SAFETY: Offset 40 is 8-byte aligned and within the 4096-byte header.
    let latest_atomic = unsafe { &*(base.add(OFF_LATEST).cast::<AtomicU64>()) };
    for _ in 0..MAX_SNAPSHOT_RETRIES {
        let latest_raw = latest_atomic.load(Ordering::Acquire);
        if latest_raw == u64::MAX {
            return None;
        }
        let slot_idx = (latest_raw as usize) % (hdr.nslots as usize);
        let slot_hdr_off = OFF_SLOTS_BASE + slot_idx * SLOT_HDR_SIZE;
        // SAFETY: `slot_idx < 4`, so `slot_hdr_off + 32 <= 192 < 4096`.
        let slot_seq = unsafe { &*(base.add(slot_hdr_off).cast::<AtomicU64>()) };
        let seq_before = slot_seq.load(Ordering::Acquire);
        if seq_before == 0 {
            continue;
        }
        let time_ns = read_u64_volatile(base, slot_hdr_off + 8);
        let age_us = read_u32_volatile(base, slot_hdr_off + 28);
        fence(Ordering::Acquire);
        if slot_seq.load(Ordering::Acquire) == seq_before {
            return Some(SlotMeta {
                seq: seq_before,
                time_ns,
                age_us,
            });
        }
    }
    None
}

/// Sample a 32x64 grayscale fingerprint directly from the BGRA SHM slot (below the 6% status bar)
/// without allocating a full-resolution RGB buffer (<0.08 ms per frame).
fn snapshot_body_luma_fingerprint(base: *const u8, hdr: &RingHeader) -> Option<BodyFingerprint> {
    const SAMPLE_W: usize = 32;
    const SAMPLE_H: usize = 64;
    // SAFETY: Offset 40 is 8-byte aligned and within the 4096-byte header.
    let latest_atomic = unsafe { &*(base.add(OFF_LATEST).cast::<AtomicU64>()) };

    for _ in 0..MAX_SNAPSHOT_RETRIES {
        let latest_raw = latest_atomic.load(Ordering::Acquire);
        if latest_raw == u64::MAX {
            return None;
        }
        let slot_idx = (latest_raw as usize) % (hdr.nslots as usize);
        let slot_hdr_off = OFF_SLOTS_BASE + slot_idx * SLOT_HDR_SIZE;
        // SAFETY: `slot_idx < 4`, so `slot_hdr_off + 32 <= 192 < 4096`.
        let slot_seq = unsafe { &*(base.add(slot_hdr_off).cast::<AtomicU64>()) };
        let seq_before = slot_seq.load(Ordering::Acquire);
        if seq_before == 0 {
            continue;
        }

        let width = read_u32_volatile(base, slot_hdr_off + 16) as usize;
        let height = read_u32_volatile(base, slot_hdr_off + 20) as usize;
        let stride = read_u32_volatile(base, slot_hdr_off + 24) as usize;
        let valid_dims = width > 0
            && height > 0
            && width <= MAX_DIMENSION as usize
            && height <= MAX_DIMENSION as usize
            && width.checked_mul(4).is_some_and(|rb| stride >= rb)
            && height
                .checked_mul(stride)
                .is_some_and(|nb| nb <= hdr.slot_bytes);
        if !valid_dims {
            continue;
        }

        let Some(data_off) = slot_idx
            .checked_mul(hdr.slot_bytes)
            .and_then(|off| HEADER_SIZE.checked_add(off))
        else {
            continue;
        };
        let y_start = (height * 6) / 100;
        let body_h = height.saturating_sub(y_start).max(1);
        let mut luma = Vec::with_capacity(SAMPLE_W * SAMPLE_H);

        for sy in 0..SAMPLE_H {
            let y = y_start + (sy * body_h) / SAMPLE_H;
            let row_off = data_off + y * stride;
            for sx in 0..SAMPLE_W {
                let x = (sx * width) / SAMPLE_W;
                let off = row_off + x * 4;
                // SAFETY: Bounds verified above (`y < height`, `x < width`, `off + 4 <= file_len`).
                let (b, g, r) = unsafe {
                    (
                        ptr::read_volatile(base.add(off)),
                        ptr::read_volatile(base.add(off + 1)),
                        ptr::read_volatile(base.add(off + 2)),
                    )
                };
                luma.push(((77 * r as u32 + 150 * g as u32 + 29 * b as u32) >> 8) as u8);
            }
        }

        fence(Ordering::Acquire);
        if slot_seq.load(Ordering::Acquire) == seq_before {
            return Some(BodyFingerprint {
                seq: seq_before,
                luma,
            });
        }
    }
    None
}

fn write_rgb_png(out_path: &Path, width: u32, height: u32, rgb: &[u8]) -> Option<()> {
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).ok()?;
    }
    let file_name = out_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("frame.png");
    let seq = TMP_PNG_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{file_name}.tmp.{}.{seq}", std::process::id());
    let tmp_path = match out_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };

    let write_res = (|| -> Option<()> {
        let file = File::create(&tmp_path).ok()?;
        let writer = BufWriter::new(file);
        let encoder = PngEncoder::new_with_quality(writer, CompressionType::Fast, FilterType::Sub);
        encoder
            .write_image(rgb, width, height, ExtendedColorType::Rgb8)
            .ok()?;
        Some(())
    })();
    if write_res.is_none() {
        let _ = std::fs::remove_file(&tmp_path);
        return None;
    }
    if std::fs::rename(&tmp_path, out_path).is_err() {
        let _ = std::fs::remove_file(&tmp_path);
        return None;
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::atomic::{AtomicU64 as StdAtomicU64, Ordering as StdOrdering};

    fn unique_temp_path(label: &str, ext: &str) -> PathBuf {
        static COUNTER: StdAtomicU64 = StdAtomicU64::new(0);
        let n = COUNTER.fetch_add(1, StdOrdering::Relaxed);
        std::env::temp_dir().join(format!(
            "iosmux-simfb-test-{}-{}-{n}.{ext}",
            std::process::id(),
            label
        ))
    }

    fn write_u32_le(buf: &mut [u8], off: usize, val: u32) {
        buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    fn write_u64_le(buf: &mut [u8], off: usize, val: u64) {
        buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
    }

    struct SyntheticRingSpec {
        magic: u32,
        version: u32,
        nslots: u32,
        slot_bytes: u32,
        latest: u64,
        slot_idx: usize,
        width: u32,
        height: u32,
        stride: u32,
        seq: u64,
    }

    fn build_synthetic_ring(spec: SyntheticRingSpec) -> Vec<u8> {
        let total_len = HEADER_SIZE + (spec.nslots as usize) * (spec.slot_bytes as usize);
        let mut buf = vec![0u8; total_len];
        write_u32_le(&mut buf, OFF_MAGIC, spec.magic);
        write_u32_le(&mut buf, OFF_VERSION, spec.version);
        write_u32_le(&mut buf, OFF_NSLOTS, spec.nslots);
        write_u32_le(&mut buf, OFF_SLOT_BYTES_U32, spec.slot_bytes);
        write_u64_le(&mut buf, OFF_LATEST, spec.latest);
        write_u64_le(&mut buf, OFF_WANT_NS, 0);
        write_u64_le(&mut buf, OFF_HELD, 0);

        let slot_hdr = OFF_SLOTS_BASE + spec.slot_idx * SLOT_HDR_SIZE;
        write_u64_le(&mut buf, slot_hdr, spec.seq);
        write_u64_le(&mut buf, slot_hdr + 8, 1_234_567_890);
        write_u32_le(&mut buf, slot_hdr + 16, spec.width);
        write_u32_le(&mut buf, slot_hdr + 20, spec.height);
        write_u32_le(&mut buf, slot_hdr + 24, spec.stride);
        write_u32_le(&mut buf, slot_hdr + 28, 120);

        let data_off = HEADER_SIZE + spec.slot_idx * (spec.slot_bytes as usize);
        for y in 0..spec.height {
            for x in 0..spec.width {
                let px_off = data_off + (y as usize) * (spec.stride as usize) + (x as usize) * 4;
                // BGRA bytes: B = 10 + x, G = 40 + y, R = 200, A = 0
                buf[px_off] = (10 + x) as u8;
                buf[px_off + 1] = (40 + y) as u8;
                buf[px_off + 2] = 200;
                buf[px_off + 3] = 0;
            }
        }
        buf
    }

    #[test]
    fn captures_valid_simfb_v2_ring_to_png() {
        let ring_path = unique_temp_path("v2", "ring");
        let png_path = unique_temp_path("v2", "png");

        // Use non-tight stride (20 bytes for 4-pixel wide row) to verify row stride handling.
        let data = build_synthetic_ring(SyntheticRingSpec {
            magic: MAGIC_LE,
            version: 2,
            nslots: 2,
            slot_bytes: 4096,
            latest: 1,
            slot_idx: 1,
            width: 4,
            height: 3,
            stride: 20,
            seq: 7,
        });
        std::fs::write(&ring_path, &data).unwrap();

        let meta = capture_png_from_path(&ring_path, &png_path).expect("valid ring should capture");
        assert_eq!(meta.width, 4);
        assert_eq!(meta.height, 3);
        assert!(meta.bytes > 0);
        assert_eq!(meta.path, png_path);

        // Verify `want_ns` was bumped in the mapped ring file.
        let updated = std::fs::read(&ring_path).unwrap();
        let want_ns = u64::from_le_bytes(updated[OFF_WANT_NS..OFF_WANT_NS + 8].try_into().unwrap());
        assert!(want_ns > 0, "want_ns should be bumped on capture");

        // Verify PNG dimensions and BGRA -> RGB conversion.
        let img = image::open(&png_path)
            .expect("output should be valid PNG")
            .to_rgb8();
        assert_eq!(img.dimensions(), (4, 3));
        assert_eq!(img.get_pixel(0, 0).0, [200, 40, 10]);
        assert_eq!(img.get_pixel(3, 2).0, [200, 42, 13]);

        let _ = std::fs::remove_file(&ring_path);
        let _ = std::fs::remove_file(&png_path);
    }

    #[test]
    fn accepts_big_endian_magic_and_v1_header() {
        let ring_path = unique_temp_path("v1-be", "ring");
        let png_path = unique_temp_path("v1-be", "png");

        let data = build_synthetic_ring(SyntheticRingSpec {
            magic: MAGIC_BE,
            version: 1,
            nslots: 1,
            slot_bytes: 4096,
            latest: 0,
            slot_idx: 0,
            width: 2,
            height: 2,
            stride: 8,
            seq: 1,
        });
        std::fs::write(&ring_path, &data).unwrap();

        let meta = capture_png_from_path(&ring_path, &png_path).expect("BE magic v1 should work");
        assert_eq!(meta.width, 2);
        assert_eq!(meta.height, 2);
        let dims = image::image_dimensions(&png_path).unwrap();
        assert_eq!(dims, (2, 2));

        let _ = std::fs::remove_file(&ring_path);
        let _ = std::fs::remove_file(&png_path);
    }

    #[test]
    fn rejects_malformed_headers() {
        let png_path = unique_temp_path("bad", "png");

        // 1. Too short (< 4096 bytes)
        let short_path = unique_temp_path("bad-short", "ring");
        std::fs::write(&short_path, vec![0u8; 512]).unwrap();
        assert!(capture_png_from_path(&short_path, &png_path).is_none());
        let _ = std::fs::remove_file(&short_path);

        // 2. Wrong magic
        let bad_magic = unique_temp_path("bad-magic", "ring");
        let data = build_synthetic_ring(SyntheticRingSpec {
            magic: u32::from_le_bytes(*b"NOPE"),
            version: 2,
            nslots: 1,
            slot_bytes: 4096,
            latest: 0,
            slot_idx: 0,
            width: 2,
            height: 2,
            stride: 8,
            seq: 1,
        });
        std::fs::write(&bad_magic, &data).unwrap();
        assert!(capture_png_from_path(&bad_magic, &png_path).is_none());
        let _ = std::fs::remove_file(&bad_magic);

        // 3. Supported v3 ring (x86sim v0.18+) succeeds
        let v3_ring = unique_temp_path("ok-v3", "ring");
        let data = build_synthetic_ring(SyntheticRingSpec {
            magic: MAGIC_LE,
            version: 3,
            nslots: 1,
            slot_bytes: 4096,
            latest: 0,
            slot_idx: 0,
            width: 2,
            height: 2,
            stride: 8,
            seq: 1,
        });
        std::fs::write(&v3_ring, &data).unwrap();
        assert!(capture_png_from_path(&v3_ring, &png_path).is_some());
        let _ = std::fs::remove_file(&v3_ring);

        // 3b. Unsupported version (4)
        let bad_ver = unique_temp_path("bad-ver", "ring");
        let data = build_synthetic_ring(SyntheticRingSpec {
            magic: MAGIC_LE,
            version: 4,
            nslots: 1,
            slot_bytes: 4096,
            latest: 0,
            slot_idx: 0,
            width: 2,
            height: 2,
            stride: 8,
            seq: 1,
        });
        std::fs::write(&bad_ver, &data).unwrap();
        assert!(capture_png_from_path(&bad_ver, &png_path).is_none());
        let _ = std::fs::remove_file(&bad_ver);

        // 4. Invalid nslots (5)
        let bad_slots = unique_temp_path("bad-slots", "ring");
        let mut data = build_synthetic_ring(SyntheticRingSpec {
            magic: MAGIC_LE,
            version: 2,
            nslots: 2,
            slot_bytes: 4096,
            latest: 0,
            slot_idx: 0,
            width: 2,
            height: 2,
            stride: 8,
            seq: 1,
        });
        write_u32_le(&mut data, OFF_NSLOTS, 5);
        std::fs::write(&bad_slots, &data).unwrap();
        assert!(capture_png_from_path(&bad_slots, &png_path).is_none());
        let _ = std::fs::remove_file(&bad_slots);

        // 5. Truncated payload (4096 + nslots * slot_bytes > file_len)
        let trunc = unique_temp_path("bad-trunc", "ring");
        let mut f = File::create(&trunc).unwrap();
        let data = build_synthetic_ring(SyntheticRingSpec {
            magic: MAGIC_LE,
            version: 2,
            nslots: 2,
            slot_bytes: 4096,
            latest: 0,
            slot_idx: 0,
            width: 2,
            height: 2,
            stride: 8,
            seq: 1,
        });
        f.write_all(&data[..HEADER_SIZE + 1024]).unwrap();
        assert!(capture_png_from_path(&trunc, &png_path).is_none());
        let _ = std::fs::remove_file(&trunc);

        // 6. Zero slot_bytes
        let zero_sb = unique_temp_path("bad-sb", "ring");
        let mut data = build_synthetic_ring(SyntheticRingSpec {
            magic: MAGIC_LE,
            version: 2,
            nslots: 1,
            slot_bytes: 4096,
            latest: 0,
            slot_idx: 0,
            width: 2,
            height: 2,
            stride: 8,
            seq: 1,
        });
        write_u32_le(&mut data, OFF_SLOT_BYTES_U32, 0);
        std::fs::write(&zero_sb, &data).unwrap();
        assert!(capture_png_from_path(&zero_sb, &png_path).is_none());
        let _ = std::fs::remove_file(&zero_sb);

        // 7. Unpublished slot (seq == 0)
        let zero_seq = unique_temp_path("bad-seq", "ring");
        let data = build_synthetic_ring(SyntheticRingSpec {
            magic: MAGIC_LE,
            version: 2,
            nslots: 1,
            slot_bytes: 4096,
            latest: 0,
            slot_idx: 0,
            width: 2,
            height: 2,
            stride: 8,
            seq: 0,
        });
        std::fs::write(&zero_seq, &data).unwrap();
        assert!(capture_png_from_path(&zero_seq, &png_path).is_none());
        let _ = std::fs::remove_file(&zero_seq);

        // 8. Invalid stride (stride < width * 4)
        let bad_stride = unique_temp_path("bad-stride", "ring");
        let data = build_synthetic_ring(SyntheticRingSpec {
            magic: MAGIC_LE,
            version: 2,
            nslots: 1,
            slot_bytes: 4096,
            latest: 0,
            slot_idx: 0,
            width: 4,
            height: 2,
            stride: 8,
            seq: 1,
        });
        std::fs::write(&bad_stride, &data).unwrap();
        assert!(capture_png_from_path(&bad_stride, &png_path).is_none());
        let _ = std::fs::remove_file(&bad_stride);

        let _ = std::fs::remove_file(&png_path);
    }

    #[test]
    fn locate_ring_file_rejects_path_traversal_and_control_chars() {
        assert!(locate_ring_file("../etc/passwd").is_none());
        assert!(locate_ring_file("foo/bar").is_none());
        assert!(locate_ring_file("foo\\bar").is_none());
        assert!(locate_ring_file("phone\0evil").is_none());
        assert!(locate_ring_file("phone\nevil").is_none());
    }

    #[test]
    fn write_rgb_png_atomically_replaces_without_leaving_temp_files() {
        let dir =
            std::env::temp_dir().join(format!("iosmux-simfb-atomic-png-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("frame.png");
        let rgb = vec![255u8, 0, 0, 0, 255, 0, 0, 0, 255, 10, 20, 30];
        assert!(write_rgb_png(&out, 2, 2, &rgb).is_some());
        assert_eq!(image::image_dimensions(&out).unwrap(), (2, 2));
        let entries: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert_eq!(entries.len(), 1, "no sibling temp file should remain");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
