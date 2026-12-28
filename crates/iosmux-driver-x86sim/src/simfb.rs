//! Zero-copy `SIMFB` v1/v2 shared-memory framebuffer reader (pure MIT Rust).
//!
//! Reads the out-of-process `x86sim` framebuffer ring file directly via `mmap(2)`
//! and `futex(2)` without spawning a subprocess or linking any GPL code.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::BufWriter;
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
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
const OFF_FLAGS: usize = 24;
const OFF_FUTEX_LOW_U32: usize = 32;
const OFF_LATEST: usize = 40;
const OFF_WANT_NS: usize = 48;
const OFF_HELD: usize = 56;
const OFF_SLOTS_BASE: usize = 64;
const SLOT_HDR_SIZE: usize = 32;

/// Optional header flag at `OFF_FLAGS` (offset 24): producer uses strict odd/even seqlock
/// (odd sequence number while writing, even sequence number when stable).
const FLAG_SEQLOCK_ODD_EVEN: u32 = 1 << 0;

const MAX_NSLOTS: u32 = 4;
const MAX_DIMENSION: u32 = 16_384;
const WANT_HORIZON_NS: u64 = 3_000_000_000;
const HELD_WAIT_MAX_MS: u64 = 250;
const MAX_SNAPSHOT_RETRIES: usize = 3;
const MAX_CACHED_RINGS: usize = 64;
const CACHE_PRUNE_INTERVAL: u64 = 64;

static CACHE_ACCESS_SEQ: AtomicU64 = AtomicU64::new(1);
static TMP_PNG_SEQ: AtomicU64 = AtomicU64::new(1);

/// RAII wrapper around an `mmap(2)` mapping so `munmap(2)` always runs.
///
/// Retains the opened backing [`File`] handle so every read can verify `fstat(fd)` size and
/// `st_nlink > 0` (evicting truncated/unlinked rings before touching pages).
struct MmapGuard {
    ptr: *mut libc::c_void,
    len: usize,
    writable: bool,
    file: File,
    shrink_sealed: bool,
}

// SAFETY: `MmapGuard` points to a shared OS SHM mapping accessed exclusively through
// volatile/atomic operations and kept alive via `Arc` until all readers drop it.
unsafe impl Send for MmapGuard {}
unsafe impl Sync for MmapGuard {}

/// Pure `pread(2)`/`pwrite(2)` backing handle used when `IOSMUX_SIMFB_SAFE_PREAD=1` is active on
/// an unsealed SHM file so `mmap(2)` is never called and `SIGBUS` cannot occur.
struct PreadGuard {
    file: File,
    writable: bool,
    shrink_sealed: bool,
}

enum RingHandle {
    Mmap(MmapGuard),
    Pread(PreadGuard),
}

struct CachedRing {
    dev: u64,
    ino: u64,
    len: usize,
    last_access: u64,
    map: Arc<RingHandle>,
    hdr: RingHeader,
}

fn ring_cache() -> &'static Mutex<HashMap<PathBuf, CachedRing>> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, CachedRing>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(target_os = "linux")]
fn is_fd_shrink_sealed(fd: libc::c_int) -> bool {
    // SAFETY: `F_GET_SEALS` is a read-only `fcntl(2)` query on a valid open file descriptor.
    let seals = unsafe { libc::fcntl(fd, libc::F_GET_SEALS) };
    seals >= 0 && (seals & libc::F_SEAL_SHRINK) != 0
}

#[cfg(not(target_os = "linux"))]
fn is_fd_shrink_sealed(_fd: libc::c_int) -> bool {
    false
}

fn safe_pread_env_enabled() -> bool {
    std::env::var("IOSMUX_SIMFB_SAFE_PREAD")
        .ok()
        .is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
}

/// Verify via `fstat(fd)` that the backing ring has not been truncated below `required_len`
/// or unlinked (`st_nlink == 0`), avoiding uncatchable `SIGBUS` faults on shrunk `/dev/shm` files.
fn is_file_backing_intact(file: &File, required_len: usize, shrink_sealed: bool) -> bool {
    let Ok(meta) = file.metadata() else {
        return false;
    };
    let Ok(cur_len) = usize::try_from(meta.len()) else {
        return false;
    };
    if cur_len < required_len || cur_len < HEADER_SIZE {
        return false;
    }
    #[cfg(unix)]
    if !shrink_sealed && meta.nlink() == 0 {
        return false;
    }
    true
}

impl PreadGuard {
    fn is_backing_intact(&self, required_len: usize) -> bool {
        is_file_backing_intact(&self.file, required_len, self.shrink_sealed)
    }
}

impl RingHandle {
    fn is_backing_intact(&self, required_len: usize) -> bool {
        match self {
            Self::Mmap(m) => m.is_backing_intact(required_len),
            Self::Pread(p) => p.is_backing_intact(required_len),
        }
    }

    fn is_pread(&self) -> bool {
        matches!(self, Self::Pread(_))
    }

    fn is_shrink_sealed(&self) -> bool {
        match self {
            Self::Mmap(m) => m.shrink_sealed,
            Self::Pread(p) => p.shrink_sealed,
        }
    }

    fn bump_want_ns(&self, horizon_ns: u64) {
        match self {
            Self::Mmap(m) => bump_want_ns(m, horizon_ns),
            Self::Pread(p) => bump_want_ns_pread(&p.file, p.writable, horizon_ns),
        }
    }

    fn wait_if_held(&self, version: u32) {
        match self {
            Self::Mmap(m) => wait_if_held(m, version),
            Self::Pread(p) => wait_if_held_pread(&p.file),
        }
    }

    fn read_held(&self) -> Option<u64> {
        match self {
            Self::Mmap(m) => {
                // SAFETY: Offset 56 is 8-byte aligned and within the 4096-byte mapped header.
                let held_atomic = unsafe { &*(m.base().add(OFF_HELD).cast::<AtomicU64>()) };
                Some(held_atomic.load(Ordering::Acquire))
            }
            Self::Pread(p) => pread_u64(&p.file, OFF_HELD),
        }
    }

    fn wait_for_update(&self, version: u32, wait_slice: Duration, poll_cap: Duration) {
        match self {
            Self::Mmap(m) => {
                // SAFETY: Offset 32 is 4-byte aligned and within the 4096-byte mapped header.
                let futex_word = unsafe { &*(m.base().add(OFF_FUTEX_LOW_U32).cast::<AtomicU32>()) };
                let fw_val = futex_word.load(Ordering::Acquire);
                if version >= 2 {
                    futex_wait_u32(
                        futex_word as *const AtomicU32 as *const u32,
                        fw_val,
                        wait_slice,
                    );
                } else {
                    std::thread::sleep(wait_slice.min(poll_cap));
                }
            }
            Self::Pread(_) => {
                std::thread::sleep(wait_slice.min(poll_cap));
            }
        }
    }

    fn snapshot_latest_slot(&self, hdr: &RingHeader) -> Option<CapturedFrame> {
        match self {
            Self::Mmap(m) => snapshot_latest_slot(m.base(), hdr),
            Self::Pread(p) => snapshot_latest_slot_pread(&p.file, hdr),
        }
    }

    fn snapshot_body_luma_fingerprint(&self, hdr: &RingHeader) -> Option<BodyFingerprint> {
        match self {
            Self::Mmap(m) => snapshot_body_luma_fingerprint(m.base(), hdr),
            Self::Pread(p) => snapshot_body_luma_fingerprint_pread(&p.file, hdr),
        }
    }

    fn read_latest_slot_meta(&self, hdr: &RingHeader) -> Option<SlotMeta> {
        match self {
            Self::Mmap(m) => read_latest_slot_meta(m.base(), hdr),
            Self::Pread(p) => read_latest_slot_meta_pread(&p.file, hdr),
        }
    }
}

/// Immediately evict a single ring path from the process-wide `SIMFB` mmap cache.
pub fn evict_ring_cache_entry(ring_path: &Path) {
    if let Ok(mut guard) = ring_cache().lock() {
        guard.remove(ring_path);
    }
}

fn prune_deleted_entries_locked(guard: &mut HashMap<PathBuf, CachedRing>) -> usize {
    let before = guard.len();
    guard.retain(|path, entry| {
        path.exists() && entry.map.is_backing_intact(entry.hdr.required_len())
    });
    before.saturating_sub(guard.len())
}

/// Evict all cached `SIMFB` ring mappings whose backing files were unlinked (`st_nlink == 0`)
/// or truncated below their required ring size, returning the number of evicted mappings.
pub fn prune_deleted_ring_cache() -> usize {
    match ring_cache().lock() {
        Ok(mut guard) => prune_deleted_entries_locked(&mut guard),
        Err(_) => 0,
    }
}

fn open_ring_file_nofollow(ring_path: &Path) -> Option<(File, bool)> {
    #[cfg(unix)]
    {
        let mut rw = OpenOptions::new();
        rw.read(true).write(true).custom_flags(libc::O_NOFOLLOW);
        if let Ok(f) = rw.open(ring_path) {
            return Some((f, true));
        }
        let mut ro = OpenOptions::new();
        ro.read(true).custom_flags(libc::O_NOFOLLOW);
        let f = ro.open(ring_path).ok()?;
        Some((f, false))
    }
    #[cfg(not(unix))]
    {
        match OpenOptions::new().read(true).write(true).open(ring_path) {
            Ok(f) => Some((f, true)),
            Err(_) => Some((File::open(ring_path).ok()?, false)),
        }
    }
}

fn open_or_get_cached_ring(ring_path: &Path) -> Option<(Arc<RingHandle>, RingHeader)> {
    // Reject symlinks up front via `symlink_metadata` (matching `O_NOFOLLOW` on open).
    let path_meta = std::fs::symlink_metadata(ring_path).ok()?;
    if path_meta.file_type().is_symlink() || !path_meta.file_type().is_file() {
        evict_ring_cache_entry(ring_path);
        return None;
    }
    let path_len = usize::try_from(path_meta.len()).ok()?;
    if path_len < HEADER_SIZE {
        evict_ring_cache_entry(ring_path);
        return None;
    }
    #[cfg(unix)]
    let (path_dev, path_ino) = (path_meta.dev(), path_meta.ino());
    #[cfg(not(unix))]
    let (path_dev, path_ino) = (0u64, 0u64);
    let safe_pread_requested = safe_pread_env_enabled();

    if let Ok(mut guard) = ring_cache().lock() {
        let mut hit: Option<(Arc<RingHandle>, RingHeader)> = None;
        let mut evict_stale = false;
        let mut should_periodic_prune = false;
        if let Some(entry) = guard.get_mut(ring_path) {
            let mode_matches =
                entry.map.is_shrink_sealed() || entry.map.is_pread() == safe_pread_requested;
            if entry.dev == path_dev
                && entry.ino == path_ino
                && entry.len == path_len
                && mode_matches
                && entry.map.is_backing_intact(entry.hdr.required_len())
            {
                let seq = CACHE_ACCESS_SEQ.fetch_add(1, Ordering::Relaxed);
                entry.last_access = seq;
                should_periodic_prune = seq.is_multiple_of(CACHE_PRUNE_INTERVAL);
                hit = Some((Arc::clone(&entry.map), entry.hdr));
            } else {
                evict_stale = true;
            }
        }
        if evict_stale {
            guard.remove(ring_path);
        }
        if should_periodic_prune {
            prune_deleted_entries_locked(&mut guard);
        }
        if let Some(found) = hit {
            return Some(found);
        }
    }

    let (file, writable) = open_ring_file_nofollow(ring_path)?;
    // Use fd-based `file.metadata()` (`fstat`) right before opening to avoid path-based TOCTOU SIGBUS.
    let fd_meta = file.metadata().ok()?;
    if !fd_meta.is_file() {
        return None;
    }
    let file_len = usize::try_from(fd_meta.len()).ok()?;
    if file_len < HEADER_SIZE {
        return None;
    }
    #[cfg(unix)]
    if fd_meta.nlink() == 0 {
        return None;
    }
    #[cfg(unix)]
    let (dev, ino) = (fd_meta.dev(), fd_meta.ino());
    #[cfg(not(unix))]
    let (dev, ino) = (0u64, 0u64);

    // Check `IOSMUX_SIMFB_SAFE_PREAD` and `F_SEAL_SHRINK` on the opened fd BEFORE calling `mmap(2)`
    // so an unsealed SHM file is NEVER mapped when safe-pread mode is requested.
    #[cfg(unix)]
    let shrink_sealed = is_fd_shrink_sealed(file.as_raw_fd());
    #[cfg(not(unix))]
    let shrink_sealed = false;

    let (map, hdr) = if !shrink_sealed && safe_pread_requested {
        let pread = PreadGuard {
            file,
            writable,
            shrink_sealed,
        };
        if !pread.is_backing_intact(HEADER_SIZE) {
            return None;
        }
        let hdr = validate_header_pread(&pread.file)?;
        if !pread.is_backing_intact(hdr.required_len()) {
            return None;
        }
        (Arc::new(RingHandle::Pread(pread)), hdr)
    } else {
        let guard = MmapGuard::map(file, file_len, writable, shrink_sealed)?;
        if !guard.is_backing_intact(HEADER_SIZE) {
            return None;
        }
        let hdr = validate_header(guard.base(), file_len)?;
        if !guard.is_backing_intact(hdr.required_len()) {
            return None;
        }
        (Arc::new(RingHandle::Mmap(guard)), hdr)
    };

    if let Ok(mut guard) = ring_cache().lock() {
        // Always prune unlinked/truncated rings on miss so stopped pools do not leak mappings.
        prune_deleted_entries_locked(&mut guard);
        if !guard.contains_key(ring_path) && guard.len() >= MAX_CACHED_RINGS {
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

fn bump_want_ns_pread(file: &File, writable: bool, horizon_ns: u64) {
    if !writable {
        return;
    }
    let want_target = realtime_now_ns().saturating_add(horizon_ns);
    let current = pread_u64(file, OFF_WANT_NS).unwrap_or(0);
    if want_target > current {
        let _ = pwrite_u64(file, OFF_WANT_NS, want_target);
    }
}

impl MmapGuard {
    fn map(file: File, len: usize, writable: bool, shrink_sealed: bool) -> Option<Self> {
        if len < HEADER_SIZE {
            return None;
        }
        let prot = if writable {
            libc::PROT_READ | libc::PROT_WRITE
        } else {
            libc::PROT_READ
        };
        let raw_fd = file.as_raw_fd();
        // SAFETY: Valid file descriptor and non-zero length verified above.
        let ptr = unsafe { libc::mmap(ptr::null_mut(), len, prot, libc::MAP_SHARED, raw_fd, 0) };
        if ptr == libc::MAP_FAILED || ptr.is_null() {
            return None;
        }
        Some(Self {
            ptr,
            len,
            writable,
            file,
            shrink_sealed,
        })
    }

    fn is_backing_intact(&self, required_len: usize) -> bool {
        is_file_backing_intact(&self.file, required_len, self.shrink_sealed)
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
    if !map.is_backing_intact(hdr.required_len()) {
        evict_ring_cache_entry(ring_path);
        return None;
    }
    map.bump_want_ns(WANT_HORIZON_NS);
    map.wait_if_held(hdr.version);
    if !map.is_backing_intact(hdr.required_len()) {
        evict_ring_cache_entry(ring_path);
        return None;
    }

    let frame = map.snapshot_latest_slot(&hdr)?;
    Some(RgbFrame {
        width: frame.width,
        height: frame.height,
        rgb: frame.rgb,
    })
}

/// Safe `pread(2)` capture helper for unsealed SHM rings (immune to `SIGBUS` under `ftruncate`).
pub fn capture_rgb_from_path_pread(ring_path: &Path) -> Option<RgbFrame> {
    let (file, writable) = open_ring_file_nofollow(ring_path)?;
    let hdr = validate_header_pread(&file)?;
    bump_want_ns_pread(&file, writable, WANT_HORIZON_NS);
    wait_if_held_pread(&file);
    let frame = snapshot_latest_slot_pread(&file, &hdr)?;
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

    if !map.is_backing_intact(hdr.required_len()) {
        evict_ring_cache_entry(ring_path);
        return None;
    }

    map.bump_want_ns(WANT_HORIZON_NS);
    map.wait_if_held(hdr.version);

    if !map.is_backing_intact(hdr.required_len()) {
        evict_ring_cache_entry(ring_path);
        return Some(SettleResult {
            settled: false,
            moved: false,
            elapsed_ms: start.elapsed().as_millis() as u64,
            detail: "simfb_shm_stalled (backing ring truncated or unlinked)".into(),
        });
    }

    if map.read_held() != Some(0) {
        return Some(SettleResult {
            settled: false,
            moved: false,
            elapsed_ms: start.elapsed().as_millis() as u64,
            detail: "simfb_shm_stalled (OFF_HELD stuck at 1)".into(),
        });
    }

    let mut prev_fp = map.snapshot_body_luma_fingerprint(&hdr)?;
    let mut last_seq = prev_fp.seq;
    let mut last_change = Instant::now();
    let mut moved = false;
    let mut first_failed_read: Option<Instant> = None;

    loop {
        if !map.is_backing_intact(hdr.required_len()) {
            evict_ring_cache_entry(ring_path);
            return Some(SettleResult {
                settled: false,
                moved,
                elapsed_ms: start.elapsed().as_millis() as u64,
                detail: format!("simfb_shm_stalled (ring truncated/unlinked, seq={last_seq})"),
            });
        }

        if let Some(failed_since) = first_failed_read
            && failed_since.elapsed() >= quiet_window
        {
            return Some(SettleResult {
                settled: false,
                moved,
                elapsed_ms: start.elapsed().as_millis() as u64,
                detail: format!(
                    "simfb_shm_stalled (OFF_HELD stuck or unreadable ring, seq={last_seq})"
                ),
            });
        }

        if first_failed_read.is_none() && last_change.elapsed() >= quiet_window {
            // Re-verify backing ring and live snapshot before declaring settled.
            if map.read_held() == Some(0)
                && let Some(final_fp) = map.snapshot_body_luma_fingerprint(&hdr)
            {
                if final_fp.seq != last_seq {
                    last_seq = final_fp.seq;
                    if fingerprint_changed(&prev_fp, &final_fp) {
                        moved = true;
                        last_change = Instant::now();
                        prev_fp = final_fp;
                        continue;
                    }
                }
                return Some(SettleResult {
                    settled: true,
                    moved,
                    elapsed_ms: start.elapsed().as_millis() as u64,
                    detail: format!("simfb_shm_quiet (seq={last_seq})"),
                });
            }
            first_failed_read = Some(Instant::now());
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

        map.bump_want_ns(WANT_HORIZON_NS);
        let until_quiet = quiet_window.saturating_sub(last_change.elapsed());
        let wait_slice = remaining
            .min(if until_quiet.is_zero() {
                Duration::from_millis(20)
            } else {
                until_quiet
            })
            .min(Duration::from_millis(60));
        map.wait_for_update(hdr.version, wait_slice, Duration::from_millis(10));

        if !map.is_backing_intact(hdr.required_len()) {
            evict_ring_cache_entry(ring_path);
            return Some(SettleResult {
                settled: false,
                moved,
                elapsed_ms: start.elapsed().as_millis() as u64,
                detail: format!("simfb_shm_stalled (ring truncated/unlinked, seq={last_seq})"),
            });
        }

        match map.snapshot_body_luma_fingerprint(&hdr) {
            Some(cur_fp) => {
                first_failed_read = None;
                if cur_fp.seq != last_seq {
                    last_seq = cur_fp.seq;
                    if fingerprint_changed(&prev_fp, &cur_fp) {
                        moved = true;
                        last_change = Instant::now();
                        prev_fp = cur_fp;
                    }
                }
            }
            None => {
                first_failed_read.get_or_insert_with(Instant::now);
            }
        }
    }
}

fn fingerprint_changed(prev_fp: &BodyFingerprint, cur_fp: &BodyFingerprint) -> bool {
    if prev_fp.luma.len() != cur_fp.luma.len() {
        return true;
    }
    let sum: u64 = prev_fp
        .luma
        .iter()
        .zip(cur_fp.luma.iter())
        .map(|(&a, &b)| a.abs_diff(b) as u64)
        .sum();
    let mean_l1 = (sum as f64) / (cur_fp.luma.len().max(1) as f64);
    mean_l1 > 1.2
}

/// Real-time zero-copy frame-pacing, FPS, and GPU jank (>33ms) profiler over `SIMFB` SHM.
pub fn profile_fps_shm(phone: &str, duration_secs: f64) -> Option<FpsProfileReport> {
    let ring_path = locate_ring_file(phone)?;
    profile_fps_from_path(&ring_path, duration_secs)
}

pub fn profile_fps_from_path(ring_path: &Path, duration_secs: f64) -> Option<FpsProfileReport> {
    let (map, hdr) = open_or_get_cached_ring(ring_path)?;
    if !map.is_backing_intact(hdr.required_len()) {
        evict_ring_cache_entry(ring_path);
        return None;
    }
    let clamped_secs = if duration_secs.is_finite() {
        duration_secs.clamp(0.2, 60.0)
    } else {
        3.0
    };
    let target_dur = Duration::from_secs_f64(clamped_secs);
    let start = Instant::now();
    let deadline = start + target_dur;

    map.bump_want_ns(((clamped_secs + 3.0) * 1e9) as u64);
    map.wait_if_held(hdr.version);
    if !map.is_backing_intact(hdr.required_len()) {
        evict_ring_cache_entry(ring_path);
        return None;
    }

    let mut last_seq = map.read_latest_slot_meta(&hdr).map(|m| m.seq).unwrap_or(0);
    let mut last_time_ns: Option<u64> = None;
    let mut gaps_ms: Vec<f64> = Vec::new();
    let mut age_ms_samples: Vec<f64> = Vec::new();
    let mut frames_delivered: u64 = 0;

    while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        if remaining.is_zero() {
            break;
        }
        if !map.is_backing_intact(hdr.required_len()) {
            evict_ring_cache_entry(ring_path);
            break;
        }
        let slice = remaining.min(Duration::from_millis(50));
        map.wait_for_update(hdr.version, slice, Duration::from_millis(5));
        if !map.is_backing_intact(hdr.required_len()) {
            evict_ring_cache_entry(ring_path);
            break;
        }

        if let Some(meta) = map.read_latest_slot_meta(&hdr)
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
    seqlock_odd_even: bool,
}

impl RingHeader {
    fn required_len(&self) -> usize {
        HEADER_SIZE.saturating_add((self.nslots as usize).saturating_mul(self.slot_bytes))
    }

    #[inline]
    fn is_seq_in_progress(&self, seq: u64) -> bool {
        seq == 0 || (self.seqlock_odd_even && (seq & 1) != 0)
    }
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

fn validate_header_bytes(hdr_buf: &[u8; HEADER_SIZE], file_len: usize) -> Option<RingHeader> {
    if file_len < HEADER_SIZE {
        return None;
    }

    let magic = u32::from_ne_bytes(hdr_buf[OFF_MAGIC..OFF_MAGIC + 4].try_into().ok()?);
    if magic != MAGIC_LE && magic != MAGIC_BE {
        return None;
    }

    let version = u32::from_ne_bytes(hdr_buf[OFF_VERSION..OFF_VERSION + 4].try_into().ok()?);
    if !(1..=3).contains(&version) {
        return None;
    }

    let nslots = u32::from_ne_bytes(hdr_buf[OFF_NSLOTS..OFF_NSLOTS + 4].try_into().ok()?);
    if !(1..=MAX_NSLOTS).contains(&nslots) {
        return None;
    }

    let sb32 = u32::from_ne_bytes(
        hdr_buf[OFF_SLOT_BYTES_U32..OFF_SLOT_BYTES_U32 + 4]
            .try_into()
            .ok()?,
    );
    let slot_bytes = if sb32 > 0 {
        sb32 as usize
    } else {
        let sb64 = u64::from_ne_bytes(
            hdr_buf[OFF_SLOT_BYTES_U64..OFF_SLOT_BYTES_U64 + 8]
                .try_into()
                .ok()?,
        );
        if sb64 == 0 {
            return None;
        }
        usize::try_from(sb64).ok()?
    };

    let flags = u32::from_ne_bytes(hdr_buf[OFF_FLAGS..OFF_FLAGS + 4].try_into().ok()?);
    let total_slots = (nslots as usize).checked_mul(slot_bytes)?;
    let required_len = HEADER_SIZE.checked_add(total_slots)?;
    if required_len > file_len {
        return None;
    }

    Some(RingHeader {
        version,
        nslots,
        slot_bytes,
        seqlock_odd_even: (flags & FLAG_SEQLOCK_ODD_EVEN) != 0,
    })
}

#[cfg(unix)]
fn pread_exact(file: &File, offset: u64, buf: &mut [u8]) -> Option<()> {
    let mut read_total = 0usize;
    while read_total < buf.len() {
        let off = offset.checked_add(read_total as u64)?;
        match file.read_at(&mut buf[read_total..], off) {
            Ok(0) => return None,
            Ok(n) => read_total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    Some(())
}

#[cfg(not(unix))]
fn pread_exact(_file: &File, _offset: u64, _buf: &mut [u8]) -> Option<()> {
    None
}

#[cfg(unix)]
fn pwrite_exact(file: &File, offset: u64, buf: &[u8]) -> Option<()> {
    let mut written_total = 0usize;
    while written_total < buf.len() {
        let off = offset.checked_add(written_total as u64)?;
        match file.write_at(&buf[written_total..], off) {
            Ok(0) => return None,
            Ok(n) => written_total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    Some(())
}

#[cfg(not(unix))]
fn pwrite_exact(_file: &File, _offset: u64, _buf: &[u8]) -> Option<()> {
    None
}

fn pread_u32(file: &File, offset: usize) -> Option<u32> {
    let mut buf = [0u8; 4];
    pread_exact(file, offset as u64, &mut buf)?;
    Some(u32::from_ne_bytes(buf))
}

fn pread_u64(file: &File, offset: usize) -> Option<u64> {
    let mut buf = [0u8; 8];
    pread_exact(file, offset as u64, &mut buf)?;
    Some(u64::from_ne_bytes(buf))
}

fn pwrite_u64(file: &File, offset: usize, val: u64) -> Option<()> {
    pwrite_exact(file, offset as u64, &val.to_ne_bytes())
}

fn validate_header_pread(file: &File) -> Option<RingHeader> {
    let meta = file.metadata().ok()?;
    let file_len = usize::try_from(meta.len()).ok()?;
    if file_len < HEADER_SIZE {
        return None;
    }
    let mut hdr_buf = [0u8; HEADER_SIZE];
    pread_exact(file, 0, &mut hdr_buf)?;
    validate_header_bytes(&hdr_buf, file_len)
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

    let flags = read_u32_volatile(base, OFF_FLAGS);
    let total_slots = (nslots as usize).checked_mul(slot_bytes)?;
    let required_len = HEADER_SIZE.checked_add(total_slots)?;
    if required_len > file_len {
        return None;
    }

    Some(RingHeader {
        version,
        nslots,
        slot_bytes,
        seqlock_odd_even: (flags & FLAG_SEQLOCK_ODD_EVEN) != 0,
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

fn wait_if_held_pread(file: &File) {
    if pread_u64(file, OFF_HELD) != Some(1) {
        return;
    }
    let initial = pread_u32(file, OFF_FUTEX_LOW_U32);
    let deadline = Instant::now() + Duration::from_millis(HELD_WAIT_MAX_MS);

    while pread_u64(file, OFF_HELD) == Some(1) && pread_u32(file, OFF_FUTEX_LOW_U32) == initial {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        std::thread::sleep(remaining.min(Duration::from_millis(5)));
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
    snapshot_latest_slot_with_hook(base, hdr, || {})
}

fn snapshot_latest_slot_with_hook(
    base: *const u8,
    hdr: &RingHeader,
    mut on_after_copy: impl FnMut(),
) -> Option<CapturedFrame> {
    // SAFETY: Offsets 40 and 56 are 8-byte aligned and within the 4096-byte header.
    let latest_atomic = unsafe { &*(base.add(OFF_LATEST).cast::<AtomicU64>()) };
    let held_atomic = unsafe { &*(base.add(OFF_HELD).cast::<AtomicU64>()) };

    let mut rgb: Vec<u8> = Vec::new();

    for _attempt in 0..MAX_SNAPSHOT_RETRIES {
        if held_atomic.load(Ordering::Acquire) != 0 {
            std::thread::yield_now();
            continue;
        }
        let latest_raw = latest_atomic.load(Ordering::Acquire);
        if latest_raw == u64::MAX {
            return None;
        }
        let slot_idx = (latest_raw as usize) % (hdr.nslots as usize);
        let slot_hdr_off = OFF_SLOTS_BASE + slot_idx * SLOT_HDR_SIZE;

        // SAFETY: `slot_idx < 4`, so `slot_hdr_off + 32 <= 192 < 4096`.
        let slot_seq = unsafe { &*(base.add(slot_hdr_off).cast::<AtomicU64>()) };
        let seq_before = slot_seq.load(Ordering::Acquire);
        if hdr.is_seq_in_progress(seq_before) {
            std::thread::yield_now();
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

        on_after_copy();

        fence(Ordering::Acquire);
        let seq_after = slot_seq.load(Ordering::Acquire);
        let held_after = held_atomic.load(Ordering::Acquire);
        let latest_after = latest_atomic.load(Ordering::Acquire);
        if seq_after == seq_before
            && held_after == 0
            && (hdr.nslots > 1 || latest_after == latest_raw)
        {
            return Some(CapturedFrame { width, height, rgb });
        }
    }

    None
}

fn snapshot_latest_slot_pread(file: &File, hdr: &RingHeader) -> Option<CapturedFrame> {
    snapshot_latest_slot_pread_with_hook(file, hdr, || {})
}

fn snapshot_latest_slot_pread_with_hook(
    file: &File,
    hdr: &RingHeader,
    mut on_after_copy: impl FnMut(),
) -> Option<CapturedFrame> {
    let mut hdr_buf = [0u8; HEADER_SIZE];
    let mut raw_buf: Vec<u8> = Vec::new();
    let mut rgb: Vec<u8> = Vec::new();

    for _attempt in 0..MAX_SNAPSHOT_RETRIES {
        pread_exact(file, 0, &mut hdr_buf)?;
        let held_before = u64::from_ne_bytes(hdr_buf[OFF_HELD..OFF_HELD + 8].try_into().ok()?);
        if held_before != 0 {
            std::thread::yield_now();
            continue;
        }
        let latest_raw = u64::from_ne_bytes(hdr_buf[OFF_LATEST..OFF_LATEST + 8].try_into().ok()?);
        if latest_raw == u64::MAX {
            return None;
        }
        let slot_idx = (latest_raw as usize) % (hdr.nslots as usize);
        let slot_hdr_off = OFF_SLOTS_BASE + slot_idx * SLOT_HDR_SIZE;
        let seq_before =
            u64::from_ne_bytes(hdr_buf[slot_hdr_off..slot_hdr_off + 8].try_into().ok()?);
        if hdr.is_seq_in_progress(seq_before) {
            std::thread::yield_now();
            continue;
        }

        let width = u32::from_ne_bytes(
            hdr_buf[slot_hdr_off + 16..slot_hdr_off + 20]
                .try_into()
                .ok()?,
        );
        let height = u32::from_ne_bytes(
            hdr_buf[slot_hdr_off + 20..slot_hdr_off + 24]
                .try_into()
                .ok()?,
        );
        let stride = u32::from_ne_bytes(
            hdr_buf[slot_hdr_off + 24..slot_hdr_off + 28]
                .try_into()
                .ok()?,
        );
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

        raw_buf.resize(needed_bytes, 0);
        // Short read on concurrent `ftruncate` returns `None` cleanly instead of `SIGBUS`.
        pread_exact(file, data_off as u64, &mut raw_buf)?;

        on_after_copy();

        let mut verify_hdr = [0u8; 256];
        pread_exact(file, 0, &mut verify_hdr)?;
        let held_after = u64::from_ne_bytes(verify_hdr[OFF_HELD..OFF_HELD + 8].try_into().ok()?);
        let latest_after =
            u64::from_ne_bytes(verify_hdr[OFF_LATEST..OFF_LATEST + 8].try_into().ok()?);
        let seq_after =
            u64::from_ne_bytes(verify_hdr[slot_hdr_off..slot_hdr_off + 8].try_into().ok()?);
        if seq_after != seq_before
            || held_after != 0
            || (hdr.nslots == 1 && latest_after != latest_raw)
        {
            continue;
        }

        rgb.resize(rgb_len, 0);
        for y in 0..(height as usize) {
            let src_row = &raw_buf[y * stride_bytes..y * stride_bytes + row_bytes];
            let dst_row = &mut rgb[y * rgb_row_bytes..(y + 1) * rgb_row_bytes];
            for (src, dst) in src_row
                .as_chunks::<4>()
                .0
                .iter()
                .zip(dst_row.as_chunks_mut::<3>().0.iter_mut())
            {
                dst[0] = src[2];
                dst[1] = src[1];
                dst[2] = src[0];
            }
        }
        return Some(CapturedFrame { width, height, rgb });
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
    // SAFETY: Offsets 40 and 56 are 8-byte aligned and within the 4096-byte header.
    let latest_atomic = unsafe { &*(base.add(OFF_LATEST).cast::<AtomicU64>()) };
    let held_atomic = unsafe { &*(base.add(OFF_HELD).cast::<AtomicU64>()) };
    for _ in 0..MAX_SNAPSHOT_RETRIES {
        if held_atomic.load(Ordering::Acquire) != 0 {
            std::thread::yield_now();
            continue;
        }
        let latest_raw = latest_atomic.load(Ordering::Acquire);
        if latest_raw == u64::MAX {
            return None;
        }
        let slot_idx = (latest_raw as usize) % (hdr.nslots as usize);
        let slot_hdr_off = OFF_SLOTS_BASE + slot_idx * SLOT_HDR_SIZE;
        // SAFETY: `slot_idx < 4`, so `slot_hdr_off + 32 <= 192 < 4096`.
        let slot_seq = unsafe { &*(base.add(slot_hdr_off).cast::<AtomicU64>()) };
        let seq_before = slot_seq.load(Ordering::Acquire);
        if hdr.is_seq_in_progress(seq_before) {
            continue;
        }
        let time_ns = read_u64_volatile(base, slot_hdr_off + 8);
        let age_us = read_u32_volatile(base, slot_hdr_off + 28);
        fence(Ordering::Acquire);
        if slot_seq.load(Ordering::Acquire) == seq_before
            && held_atomic.load(Ordering::Acquire) == 0
            && (hdr.nslots > 1 || latest_atomic.load(Ordering::Acquire) == latest_raw)
        {
            return Some(SlotMeta {
                seq: seq_before,
                time_ns,
                age_us,
            });
        }
    }
    None
}

fn read_latest_slot_meta_pread(file: &File, hdr: &RingHeader) -> Option<SlotMeta> {
    let mut hdr_buf = [0u8; 256];
    let mut verify_hdr = [0u8; 256];
    for _ in 0..MAX_SNAPSHOT_RETRIES {
        pread_exact(file, 0, &mut hdr_buf)?;
        let held_before = u64::from_ne_bytes(hdr_buf[OFF_HELD..OFF_HELD + 8].try_into().ok()?);
        if held_before != 0 {
            std::thread::yield_now();
            continue;
        }
        let latest_raw = u64::from_ne_bytes(hdr_buf[OFF_LATEST..OFF_LATEST + 8].try_into().ok()?);
        if latest_raw == u64::MAX {
            return None;
        }
        let slot_idx = (latest_raw as usize) % (hdr.nslots as usize);
        let slot_hdr_off = OFF_SLOTS_BASE + slot_idx * SLOT_HDR_SIZE;
        let seq_before =
            u64::from_ne_bytes(hdr_buf[slot_hdr_off..slot_hdr_off + 8].try_into().ok()?);
        if hdr.is_seq_in_progress(seq_before) {
            continue;
        }
        let time_ns = u64::from_ne_bytes(
            hdr_buf[slot_hdr_off + 8..slot_hdr_off + 16]
                .try_into()
                .ok()?,
        );
        let age_us = u32::from_ne_bytes(
            hdr_buf[slot_hdr_off + 28..slot_hdr_off + 32]
                .try_into()
                .ok()?,
        );
        pread_exact(file, 0, &mut verify_hdr)?;
        let held_after = u64::from_ne_bytes(verify_hdr[OFF_HELD..OFF_HELD + 8].try_into().ok()?);
        let latest_after =
            u64::from_ne_bytes(verify_hdr[OFF_LATEST..OFF_LATEST + 8].try_into().ok()?);
        let seq_after =
            u64::from_ne_bytes(verify_hdr[slot_hdr_off..slot_hdr_off + 8].try_into().ok()?);
        if seq_after == seq_before
            && held_after == 0
            && (hdr.nslots > 1 || latest_after == latest_raw)
        {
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
    // SAFETY: Offsets 40 and 56 are 8-byte aligned and within the 4096-byte header.
    let latest_atomic = unsafe { &*(base.add(OFF_LATEST).cast::<AtomicU64>()) };
    let held_atomic = unsafe { &*(base.add(OFF_HELD).cast::<AtomicU64>()) };

    for _ in 0..MAX_SNAPSHOT_RETRIES {
        if held_atomic.load(Ordering::Acquire) != 0 {
            std::thread::yield_now();
            continue;
        }
        let latest_raw = latest_atomic.load(Ordering::Acquire);
        if latest_raw == u64::MAX {
            return None;
        }
        let slot_idx = (latest_raw as usize) % (hdr.nslots as usize);
        let slot_hdr_off = OFF_SLOTS_BASE + slot_idx * SLOT_HDR_SIZE;
        // SAFETY: `slot_idx < 4`, so `slot_hdr_off + 32 <= 192 < 4096`.
        let slot_seq = unsafe { &*(base.add(slot_hdr_off).cast::<AtomicU64>()) };
        let seq_before = slot_seq.load(Ordering::Acquire);
        if hdr.is_seq_in_progress(seq_before) {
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
        if slot_seq.load(Ordering::Acquire) == seq_before
            && held_atomic.load(Ordering::Acquire) == 0
            && (hdr.nslots > 1 || latest_atomic.load(Ordering::Acquire) == latest_raw)
        {
            return Some(BodyFingerprint {
                seq: seq_before,
                luma,
            });
        }
    }
    None
}

fn snapshot_body_luma_fingerprint_pread(file: &File, hdr: &RingHeader) -> Option<BodyFingerprint> {
    const SAMPLE_W: usize = 32;
    const SAMPLE_H: usize = 64;
    let mut hdr_buf = [0u8; 256];
    let mut verify_hdr = [0u8; 256];
    let mut row_buf: Vec<u8> = Vec::new();

    for _ in 0..MAX_SNAPSHOT_RETRIES {
        pread_exact(file, 0, &mut hdr_buf)?;
        let held_before = u64::from_ne_bytes(hdr_buf[OFF_HELD..OFF_HELD + 8].try_into().ok()?);
        if held_before != 0 {
            std::thread::yield_now();
            continue;
        }
        let latest_raw = u64::from_ne_bytes(hdr_buf[OFF_LATEST..OFF_LATEST + 8].try_into().ok()?);
        if latest_raw == u64::MAX {
            return None;
        }
        let slot_idx = (latest_raw as usize) % (hdr.nslots as usize);
        let slot_hdr_off = OFF_SLOTS_BASE + slot_idx * SLOT_HDR_SIZE;
        let seq_before =
            u64::from_ne_bytes(hdr_buf[slot_hdr_off..slot_hdr_off + 8].try_into().ok()?);
        if hdr.is_seq_in_progress(seq_before) {
            continue;
        }

        let width = u32::from_ne_bytes(
            hdr_buf[slot_hdr_off + 16..slot_hdr_off + 20]
                .try_into()
                .ok()?,
        ) as usize;
        let height = u32::from_ne_bytes(
            hdr_buf[slot_hdr_off + 20..slot_hdr_off + 24]
                .try_into()
                .ok()?,
        ) as usize;
        let stride = u32::from_ne_bytes(
            hdr_buf[slot_hdr_off + 24..slot_hdr_off + 28]
                .try_into()
                .ok()?,
        ) as usize;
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

        let Some(row_bytes) = width.checked_mul(4) else {
            continue;
        };
        let Some(data_off) = slot_idx
            .checked_mul(hdr.slot_bytes)
            .and_then(|off| HEADER_SIZE.checked_add(off))
        else {
            continue;
        };
        let y_start = (height * 6) / 100;
        let body_h = height.saturating_sub(y_start).max(1);
        let mut luma = Vec::with_capacity(SAMPLE_W * SAMPLE_H);
        row_buf.resize(row_bytes, 0);

        for sy in 0..SAMPLE_H {
            let y = y_start + (sy * body_h) / SAMPLE_H;
            let row_off = data_off + y * stride;
            pread_exact(file, row_off as u64, &mut row_buf)?;
            for sx in 0..SAMPLE_W {
                let x = (sx * width) / SAMPLE_W;
                let off = x * 4;
                let (b, g, r) = (row_buf[off], row_buf[off + 1], row_buf[off + 2]);
                luma.push(((77 * r as u32 + 150 * g as u32 + 29 * b as u32) >> 8) as u8);
            }
        }

        pread_exact(file, 0, &mut verify_hdr)?;
        let held_after = u64::from_ne_bytes(verify_hdr[OFF_HELD..OFF_HELD + 8].try_into().ok()?);
        let latest_after =
            u64::from_ne_bytes(verify_hdr[OFF_LATEST..OFF_LATEST + 8].try_into().ok()?);
        let seq_after =
            u64::from_ne_bytes(verify_hdr[slot_hdr_off..slot_hdr_off + 8].try_into().ok()?);
        if seq_after == seq_before
            && held_after == 0
            && (hdr.nslots > 1 || latest_after == latest_raw)
        {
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

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_ring_file_via_nofollow() {
        let target_path = unique_temp_path("symlink-target", "ring");
        let link_path = unique_temp_path("symlink-alias", "ring");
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
            seq: 2,
        });
        std::fs::write(&target_path, &data).unwrap();
        let _ = std::fs::remove_file(&link_path);
        std::os::unix::fs::symlink(&target_path, &link_path).unwrap();

        assert!(
            capture_rgb_from_path(&link_path).is_none(),
            "symlink ring path must be rejected (O_NOFOLLOW)"
        );
        assert!(
            capture_rgb_from_path_pread(&link_path).is_none(),
            "pread path must also reject symlink rings"
        );
        assert!(capture_rgb_from_path(&target_path).is_some());

        evict_ring_cache_entry(&target_path);
        let _ = std::fs::remove_file(&link_path);
        let _ = std::fs::remove_file(&target_path);
    }

    #[test]
    fn truncated_or_unlinked_ring_is_evicted_without_sigbus_and_pread_handles_truncation() {
        let ring_path = unique_temp_path("ftruncate-safe", "ring");
        let data = build_synthetic_ring(SyntheticRingSpec {
            magic: MAGIC_LE,
            version: 2,
            nslots: 2,
            slot_bytes: 4096,
            latest: 0,
            slot_idx: 0,
            width: 4,
            height: 4,
            stride: 16,
            seq: 3,
        });
        std::fs::write(&ring_path, &data).unwrap();

        // Warm cache + verify both mmap and pread capture cleanly.
        assert!(capture_rgb_from_path(&ring_path).is_some());
        let pread_frame = capture_rgb_from_path_pread(&ring_path).expect("pread captures");
        assert_eq!((pread_frame.width, pread_frame.height), (4, 4));

        // Truncate backing file in-place below required size -> must return None (no SIGBUS!) and evict.
        let f = OpenOptions::new().write(true).open(&ring_path).unwrap();
        f.set_len(HEADER_SIZE as u64).unwrap();
        drop(f);
        assert!(capture_rgb_from_path(&ring_path).is_none());
        assert!(capture_rgb_from_path_pread(&ring_path).is_none());

        // Restore, re-warm cache, unlink backing file, and verify prune_deleted_ring_cache evicts it.
        std::fs::write(&ring_path, &data).unwrap();
        assert!(capture_rgb_from_path(&ring_path).is_some());
        assert!(
            ring_cache().lock().unwrap().contains_key(&ring_path),
            "ring should be present in cache after capture"
        );
        std::fs::remove_file(&ring_path).unwrap();
        let _ = prune_deleted_ring_cache();
        assert!(
            !ring_cache().lock().unwrap().contains_key(&ring_path),
            "unlinked cached ring must be pruned immediately"
        );
        assert!(capture_rgb_from_path(&ring_path).is_none());

        // Deterministically verify prune_deleted_entries_locked return count without
        // cross-test contention on the process-wide global cache.
        let live_path = unique_temp_path("prune-live", "ring");
        let dead_path = unique_temp_path("prune-dead", "ring");
        std::fs::write(&live_path, &data).unwrap();
        std::fs::write(&dead_path, &data).unwrap();
        let (live_map, live_hdr) = open_or_get_cached_ring(&live_path).expect("open live");
        let (dead_map, dead_hdr) = open_or_get_cached_ring(&dead_path).expect("open dead");
        let mut local_cache = HashMap::new();
        local_cache.insert(
            live_path.clone(),
            CachedRing {
                dev: 0,
                ino: 1,
                len: data.len(),
                last_access: 1,
                map: live_map,
                hdr: live_hdr,
            },
        );
        local_cache.insert(
            dead_path.clone(),
            CachedRing {
                dev: 0,
                ino: 2,
                len: data.len(),
                last_access: 2,
                map: dead_map,
                hdr: dead_hdr,
            },
        );
        std::fs::remove_file(&dead_path).unwrap();
        let evicted = prune_deleted_entries_locked(&mut local_cache);
        assert_eq!(evicted, 1, "exactly the unlinked ring must be pruned");
        assert!(local_cache.contains_key(&live_path));
        assert!(!local_cache.contains_key(&dead_path));
        evict_ring_cache_entry(&live_path);
        evict_ring_cache_entry(&dead_path);
        let _ = std::fs::remove_file(&live_path);
    }

    #[test]
    fn snapshot_rejects_held_flag_and_odd_seqlock_when_flag_enabled() {
        // 1. OFF_HELD == 1 must be rejected even on v2 rings.
        let held_path = unique_temp_path("held-reject", "ring");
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
            seq: 2,
        });
        write_u64_le(&mut data, OFF_HELD, 1);
        std::fs::write(&held_path, &data).unwrap();
        assert!(
            capture_rgb_from_path(&held_path).is_none(),
            "OFF_HELD == 1 must prevent torn snapshot"
        );
        assert!(capture_rgb_from_path_pread(&held_path).is_none());
        evict_ring_cache_entry(&held_path);
        let _ = std::fs::remove_file(&held_path);

        // 2. FLAG_SEQLOCK_ODD_EVEN rejects odd seq (in-progress write) and accepts even seq.
        let seq_path = unique_temp_path("seqlock-odd", "ring");
        let mut odd_data = build_synthetic_ring(SyntheticRingSpec {
            magic: MAGIC_LE,
            version: 3,
            nslots: 1,
            slot_bytes: 4096,
            latest: 0,
            slot_idx: 0,
            width: 2,
            height: 2,
            stride: 8,
            seq: 3,
        });
        write_u32_le(&mut odd_data, OFF_FLAGS, FLAG_SEQLOCK_ODD_EVEN);
        std::fs::write(&seq_path, &odd_data).unwrap();
        assert!(
            capture_rgb_from_path(&seq_path).is_none(),
            "odd seq must be rejected when FLAG_SEQLOCK_ODD_EVEN is set"
        );
        assert!(capture_rgb_from_path_pread(&seq_path).is_none());

        // Flip seq to even (4) -> capture succeeds.
        write_u64_le(&mut odd_data, OFF_SLOTS_BASE, 4);
        std::fs::write(&seq_path, &odd_data).unwrap();
        evict_ring_cache_entry(&seq_path);
        assert!(capture_rgb_from_path(&seq_path).is_some());
        assert!(capture_rgb_from_path_pread(&seq_path).is_some());
        evict_ring_cache_entry(&seq_path);
        let _ = std::fs::remove_file(&seq_path);
    }

    #[test]
    fn wait_still_fails_closed_when_producer_stuck_held_or_ring_unlinked() {
        // Case A: OFF_HELD stuck at 1 must return settled: false (`simfb_shm_stalled`).
        let held_path = unique_temp_path("wait-held", "ring");
        let mut data = build_synthetic_ring(SyntheticRingSpec {
            magic: MAGIC_LE,
            version: 2,
            nslots: 1,
            slot_bytes: 4096,
            latest: 0,
            slot_idx: 0,
            width: 4,
            height: 4,
            stride: 16,
            seq: 2,
        });
        write_u64_le(&mut data, OFF_HELD, 1);
        std::fs::write(&held_path, &data).unwrap();
        let res = wait_still_from_path(&held_path, 1).expect("returns stalled result");
        assert!(!res.settled, "stuck OFF_HELD must never settle true");
        assert!(res.detail.contains("simfb_shm_stalled"));
        evict_ring_cache_entry(&held_path);
        let _ = std::fs::remove_file(&held_path);

        // Case B: Backing ring unlinked mid-wait must return settled: false (`simfb_shm_stalled`).
        let unlinked_path = unique_temp_path("wait-unlink", "ring");
        let ok_data = build_synthetic_ring(SyntheticRingSpec {
            magic: MAGIC_LE,
            version: 1,
            nslots: 1,
            slot_bytes: 4096,
            latest: 0,
            slot_idx: 0,
            width: 4,
            height: 4,
            stride: 16,
            seq: 2,
        });
        std::fs::write(&unlinked_path, &ok_data).unwrap();
        let unlink_target = unlinked_path.clone();
        let remover = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(40));
            let _ = std::fs::remove_file(&unlink_target);
        });
        let res = wait_still_from_path(&unlinked_path, 2).expect("returns stalled result");
        remover.join().unwrap();
        assert!(!res.settled, "unlinked ring must never settle true");
        assert!(res.detail.contains("simfb_shm_stalled"));
        evict_ring_cache_entry(&unlinked_path);
    }

    #[test]
    fn safe_pread_env_never_mmaps_unsealed_ring_across_capture_wait_and_profile() {
        static ENV_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        let _env_guard = ENV_LOCK.get_or_init(|| Mutex::new(())).lock().unwrap();

        struct EnvRestore(Option<std::ffi::OsString>);
        impl Drop for EnvRestore {
            fn drop(&mut self) {
                match self.0.take() {
                    Some(v) => unsafe { std::env::set_var("IOSMUX_SIMFB_SAFE_PREAD", v) },
                    None => unsafe { std::env::remove_var("IOSMUX_SIMFB_SAFE_PREAD") },
                }
            }
        }

        let prev = std::env::var_os("IOSMUX_SIMFB_SAFE_PREAD");
        let _restore = EnvRestore(prev);
        unsafe { std::env::set_var("IOSMUX_SIMFB_SAFE_PREAD", "1") };

        let ring_path = unique_temp_path("safe-pread-no-mmap", "ring");
        let data = build_synthetic_ring(SyntheticRingSpec {
            magic: MAGIC_LE,
            version: 2,
            nslots: 2,
            slot_bytes: 4096,
            latest: 1,
            slot_idx: 1,
            width: 4,
            height: 4,
            stride: 16,
            seq: 5,
        });
        std::fs::write(&ring_path, &data).unwrap();

        // 1. capture_rgb_from_path must succeed using pure pread/pwrite without calling mmap(2).
        let frame = capture_rgb_from_path(&ring_path).expect("safe-pread capture succeeds");
        assert_eq!((frame.width, frame.height), (4, 4));
        assert_eq!(&frame.rgb[..3], &[200, 40, 10]);

        // Verify cache entry is pure Pread (never Mmap) and want_ns was bumped via pwrite(2).
        {
            let guard = ring_cache().lock().unwrap();
            let entry = guard.get(&ring_path).expect("ring cached in pread mode");
            assert!(
                entry.map.is_pread(),
                "IOSMUX_SIMFB_SAFE_PREAD=1 on unsealed fd must NEVER construct MmapGuard"
            );
        }
        let updated = std::fs::read(&ring_path).unwrap();
        let want_ns = u64::from_le_bytes(updated[OFF_WANT_NS..OFF_WANT_NS + 8].try_into().unwrap());
        assert!(want_ns > 0, "bump_want_ns_pread must update OFF_WANT_NS");

        #[cfg(target_os = "linux")]
        {
            let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
            let fname = ring_path.file_name().unwrap().to_str().unwrap();
            assert!(
                !maps.contains(fname),
                "unsealed ring file {fname} must NOT appear in /proc/self/maps under safe-pread"
            );
        }

        // 2. wait_still_from_path must settle cleanly via pure pread without mmap.
        let settle = wait_still_from_path(&ring_path, 2).expect("wait_still succeeds in pread");
        assert!(settle.settled, "quiet ring must settle under safe-pread");

        // 3. profile_fps_from_path must run cleanly via pure pread without mmap.
        let report = profile_fps_from_path(&ring_path, 0.2).expect("profile_fps succeeds in pread");
        assert_eq!(report.source, "simfb_shm");

        #[cfg(target_os = "linux")]
        {
            let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
            let fname = ring_path.file_name().unwrap().to_str().unwrap();
            assert!(
                !maps.contains(fname),
                "ring file {fname} must remain unmapped after wait_still and profile_fps"
            );
        }

        evict_ring_cache_entry(&ring_path);
        let _ = std::fs::remove_file(&ring_path);
    }

    #[test]
    fn multi_slot_ring_succeeds_when_latest_advances_to_another_slot_during_capture() {
        let ring_path = unique_temp_path("multislot-advance", "ring");
        let mut data = build_synthetic_ring(SyntheticRingSpec {
            magic: MAGIC_LE,
            version: 2,
            nslots: 4,
            slot_bytes: 4096,
            latest: 0,
            slot_idx: 0,
            width: 4,
            height: 3,
            stride: 16,
            seq: 10,
        });
        // Also populate slot 1 with a newer frame (seq = 11, different red channel = 77).
        let slot1_hdr = OFF_SLOTS_BASE + SLOT_HDR_SIZE;
        write_u64_le(&mut data, slot1_hdr, 11);
        write_u64_le(&mut data, slot1_hdr + 8, 2_234_567_890);
        write_u32_le(&mut data, slot1_hdr + 16, 4);
        write_u32_le(&mut data, slot1_hdr + 20, 3);
        write_u32_le(&mut data, slot1_hdr + 24, 16);
        write_u32_le(&mut data, slot1_hdr + 28, 80);
        let slot1_data = HEADER_SIZE + 4096;
        for px in data[slot1_data..slot1_data + 3 * 16].as_chunks_mut::<4>().0 {
            px[0] = 5;
            px[1] = 6;
            px[2] = 77;
            px[3] = 0;
        }
        std::fs::write(&ring_path, &data).unwrap();

        // Case 1 (mmap, 4-slot): OFF_LATEST advances 0 -> 1 mid-capture while slot 0 seq stays 10.
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&ring_path)
            .unwrap();
        let map = MmapGuard::map(file, data.len(), true, false).unwrap();
        let hdr = validate_header(map.base(), data.len()).unwrap();
        assert_eq!(hdr.nslots, 4);

        let mut mmap_attempts = 0usize;
        let base_mut = map.base_mut();
        let mmap_frame = snapshot_latest_slot_with_hook(map.base(), &hdr, || {
            mmap_attempts += 1;
            let latest_atomic = unsafe { &*(base_mut.add(OFF_LATEST).cast::<AtomicU64>()) };
            latest_atomic.store(1, Ordering::Release);
        })
        .expect("4-slot mmap capture must succeed when OFF_LATEST advances to another slot");
        assert_eq!(mmap_attempts, 1, "should succeed without spurious retry");
        assert_eq!((mmap_frame.width, mmap_frame.height), (4, 3));
        assert_eq!(&mmap_frame.rgb[..3], &[200, 40, 10]);

        // Reset OFF_LATEST back to 0 for pread test.
        unsafe { &*(base_mut.add(OFF_LATEST).cast::<AtomicU64>()) }.store(0, Ordering::Release);

        // Case 2 (pread, 4-slot): OFF_LATEST advances 0 -> 1 mid-capture while slot 0 seq stays 10.
        let mut pread_attempts = 0usize;
        let pread_frame = snapshot_latest_slot_pread_with_hook(&map.file, &hdr, || {
            pread_attempts += 1;
            let _ = pwrite_u64(&map.file, OFF_LATEST, 1);
        })
        .expect("4-slot pread capture must succeed when OFF_LATEST advances to another slot");
        assert_eq!(
            pread_attempts, 1,
            "pread should succeed without spurious retry"
        );
        assert_eq!((pread_frame.width, pread_frame.height), (4, 3));
        assert_eq!(&pread_frame.rgb[..3], &[200, 40, 10]);

        // Case 3 (4-slot torn write): if slot 0's OWN seq changes mid-capture, MUST reject.
        unsafe { &*(base_mut.add(OFF_LATEST).cast::<AtomicU64>()) }.store(0, Ordering::Release);
        let mut cur_seq = 10u64;
        let torn = snapshot_latest_slot_with_hook(map.base(), &hdr, || {
            cur_seq += 4;
            let slot0_seq = unsafe { &*(base_mut.add(OFF_SLOTS_BASE).cast::<AtomicU64>()) };
            slot0_seq.store(cur_seq, Ordering::Release);
        });
        assert!(
            torn.is_none(),
            "changed slot seq must still reject torn frame"
        );
        drop(map);
        let _ = std::fs::remove_file(&ring_path);

        // Case 4 (1-slot): OFF_LATEST changing mid-capture MUST still reject in both mmap & pread.
        let single_path = unique_temp_path("singleslot-latest-change", "ring");
        let single_data = build_synthetic_ring(SyntheticRingSpec {
            magic: MAGIC_LE,
            version: 2,
            nslots: 1,
            slot_bytes: 4096,
            latest: 0,
            slot_idx: 0,
            width: 2,
            height: 2,
            stride: 8,
            seq: 2,
        });
        std::fs::write(&single_path, &single_data).unwrap();
        let sf = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&single_path)
            .unwrap();
        let smap = MmapGuard::map(sf, single_data.len(), true, false).unwrap();
        let shdr = validate_header(smap.base(), single_data.len()).unwrap();
        assert_eq!(shdr.nslots, 1);

        let sbase_mut = smap.base_mut();
        let mut next_latest = 1u64;
        let single_mmap = snapshot_latest_slot_with_hook(smap.base(), &shdr, || {
            let latest_atomic = unsafe { &*(sbase_mut.add(OFF_LATEST).cast::<AtomicU64>()) };
            latest_atomic.store(next_latest, Ordering::Release);
            next_latest += 1;
        });
        assert!(
            single_mmap.is_none(),
            "1-slot mmap capture must reject when OFF_LATEST changes mid-capture"
        );

        let single_pread = snapshot_latest_slot_pread_with_hook(&smap.file, &shdr, || {
            let _ = pwrite_u64(&smap.file, OFF_LATEST, next_latest);
            next_latest += 1;
        });
        assert!(
            single_pread.is_none(),
            "1-slot pread capture must reject when OFF_LATEST changes mid-capture"
        );

        drop(smap);
        let _ = std::fs::remove_file(&single_path);
    }
}
