# Linux x86_64 Workstation Operator Tuning Guide

Practical tuning notes for running `iosmux` on Linux x86_64 workstations (for example, AMD Threadripper CPUs paired with AMD Polaris RX 570, RDNA 2/3, or NVIDIA GPUs) across VM-less [`x86sim`](https://github.com/x86sim/x86sim), KVM `macbox` / `reims-vgpu`, and USB physical iOS 27+ devices.

> `iosmux` invokes all backends out-of-process and never links GPL or PolyForm Noncommercial code. Install and license each backend separately from its upstream project.

---

## 1. `x86sim v0.19.1+` (and `v0.18.0`) Performance & Stability Tuning

### Key Upstream Improvements in `x86sim v0.19.0` / `v0.19.1`

- **Cross-PID-namespace JIT/AOT cache safety (`#844` + `dynarmic#19` + `#851`, `v0.19.1`, closes `#843`):** All JIT/AOT cache writers now use `O_EXCL` random-suffixed temp files instead of colliding on container-local `.tmp.<pid>`. `iosmux` (`X86SimDriver`, `simbox`, and `cf-do-fleet` `node-agent`) automatically probes `x86sim --version`: it keeps `X86SIM_A64_JITCACHE_AUTOSAVE=0` / `X86SIM_A64_AOT_LIVE=0` active on `< 0.19.1` (or unparseable versions) and re-enables live autosave on `>= 0.19.1` unless explicitly overridden via `disable_shared_jitcache_autosave` or `FLEET_DISABLE_SHARED_JITCACHE_AUTOSAVE`.
- **Fuller first AOT image (`#850`, `v0.19.1`):** Tightened `HOT_BYTES_PER_BLOCK` (260 -> 125) so the first AOT image holds ~1,718 libraries / 11.3M blocks (~2.9 GB vs 115 libs in `v0.19.0`). Always run `x86sim aot update` after upgrading to `v0.19.1`, and watch disk budgets on constrained containers (16 GB `standard-3`).
- **Higher default disk I/O cap (`#825`, `v0.19.0`):** Default per-phone cgroup disk I/O limit increased from `40M / 4000 IOPS` to `400M / 40000 IOPS`. `X86SIM_IO_BOOT_MAX=400M` / `X86SIM_IO_TEST_MAX=400M` remain safe (no-op at 400M on `>= 0.19.0`, still lifts `< 0.19.0`). On dense shared-disk hosts booting many phones at once, consider capping `io_max` explicitly if disk latency spikes.
- **Auto-lavapipe fallback (`#775`, `v0.19.0`) & 5× faster PNG screenshots (`#779`, `v0.19.0`):** `mtlvk` automatically selects its bundled lavapipe ICD when the host lacks a usable Vulkan GPU (`MTLVK_AUTO_CPU` removed), and CLI `x86sim screenshot` uses fast `fdeflate` PNG encoding (~5× faster fallback when `SIMFB` SHM is unavailable).
- **Runtime stability (`#771`, `#831`, `#838`–`#842`, `#847`, `#848`):** Faster process startup, ~25% lower library-loading CPU, `diagnosticd` log streaming fix, AOT lock release fix, `darlingserver` crash & zombie-daemon fixes. Note that `jetsam.rs` stale-mark scanning remains open in `v0.19.1` — see [JETSAM-PROFILING-AND-PATCH.md](./JETSAM-PROFILING-AND-PATCH.md).

### AOT Cache & Graphics Fidelity

Keep the ARM64→x86_64 AOT binary translation cache warm and set the fast graphics fidelity profile for automated QA crawls:

```bash
# Refresh AOT translator / pre-translated system caches after any x86sim or runtime update
x86sim aot update

# Use the fast fidelity preset (skips expensive visual effects unnecessary for UI/AX crawls)
x86sim fidelity fast
```

### Verify `/dev/udmabuf` Zero-Copy Path (`"mirrored": 0`)

Zero-copy framebuffer sharing between `mtlvk` (Vulkan) and the host compositor/capture consumer depends on `/dev/udmabuf`. If `/dev/udmabuf` is missing or unreadable by your user, `x86sim` falls back to CPU-mirrored copies, increasing latency and memory bandwidth.

```bash
# Confirm kernel module and device permissions
ls -la /dev/udmabuf
sudo modprobe udmabuf

# Optional udev rule so non-root operators in the `video` or `render` group can open it:
# /etc/udev/rules.d/99-udmabuf.rules
# KERNEL=="udmabuf", GROUP="render", MODE="0660"

# Verify zero-copy is active ("mirrored": 0)
x86sim check --json
```

Confirm the JSON health report reports `"mirrored": 0` (no mirrored shadow buffers) before launching multi-device pools. On AMD Polaris (RX 570) and RDNA GPUs, ensure Mesa RADV (`vulkan-radeon`) is active and `VK_ICD_FILENAMES` points to RADV rather than `llvmpipe`.

### Recommended Runtime Environment Variables

Export these variables in your workstation shell, systemd unit, or wrapper invoking `x86sim`:

```bash
export SIMFB_MAX_INFLIGHT=1       # Bound framebuffer queue depth to 1 frame (eliminates stale/laggy frames)
export DARLING_RPC_SPIN=256       # Cap user-space RPC spin count (prevents Threadripper core burn under load)
export SIMFB_SURFACE_LOCK=0       # Disable redundant surface lock contention during high-rate capture
export SIMFB_COPY_THREADS=4       # Cap CPU copy worker threads if a fallback copy path is triggered
export X86SIM_IO_BOOT_MAX=400M    # Matches v0.19.0+ default (#825); lifts <0.19.0's 40 MB/s boot cap on NVMe hosts
```

**Why `X86SIM_IO_BOOT_MAX=400M` matters:** Prior to `x86sim v0.19.0` (`#825`), `x86sim` applied a conservative `40M` (40 MB/s) cgroup I/O throttle during simulator boot. Keeping `400M` configured ensures fast NVMe cold boots on `< 0.19.0` while matching the `v0.19.0+` default (`400M / 40000 IOPS`).

### Memory Hygiene: `zram`-Only Swap (No Disk Swap)

Never pair active `x86sim` pools with a disk/NVMe swapfile or swap partition. Under multi-simulator memory pressure, kernel reclaim triggers **disk swap LRU inversion** — paging out hot dyld shared caches and translated code pages to disk, causing cascading stalls across every simulator in the pool.

Use **`zram`-only swap** (in-RAM LZ4/ZSTD compressed pages) and disable disk swap completely:

```bash
# Inspect active swap devices; remove any disk partition or /swapfile from /etc/fstab
swapon --show
sudo swapoff /swapfile   # example: disable disk-backed swap

# Configure zram (e.g. via systemd-zram-generator in /etc/systemd/zram-generator.conf):
# [zram0]
# zram-size = min(ram / 2, 32768)
# compression-algorithm = zstd
# swap-priority = 100
```

### Lean Pooling, Idle Freezing, and KSM

Run multi-simulator workloads with the `lean` preset, cgroup freezing on idle instances, and Kernel Same-page Merging (`ksm idle`) to deduplicate shared iOS runtime pages across pooled simulators:

```bash
x86sim pool up --preset lean --freeze on
x86sim ksm idle
```

### Mandatory `<24h` Pool Rotation (`x86sim#763` Mitigation)

Long-lived `x86sim` simulator pools can degrade or stall after ~24 hours of continuous uptime (tracked upstream as `x86sim#763`). Always enforce a hard `<24h` lifecycle cap on every pool or worker process using `timeout 86400` (or a daily systemd timer / `RuntimeMaxSec=20h`) and recycle cleanly:

```bash
# Example supervised pool loop rotating before the 24h ceiling
timeout 86400 x86sim pool up --preset lean --freeze on
# On exit (status 124), tear down cleanly and bring up a fresh pool:
x86sim pool down
```

---

## 2. Display & Input: Local Zero-Copy SHM vs. Remote Browser Streaming

Choose the transport based on where the consumer runs:

### Local Zero-Copy SHM (`SIMFB` + `simhid.sock` — `tomacco` Pattern)

For local workstation inspection, computer-vision pipelines, or ultra-low-latency desktop viewing on the same Linux host:

- **Video:** Read frames directly from `SIMFB` shared memory (zero-copy with `/dev/udmabuf`, `"mirrored": 0`) rather than re-encoding H.264 or invoking `png` disk round-trips per frame.
- **Input:** Send pointer, touch, and key events directly over the local `simhid.sock` Unix domain socket.
- This mirrors the **`tomacco`** pattern: minimal CPU overhead, no encoder latency, and deterministic frame pacing when paired with `SIMFB_MAX_INFLIGHT=1`.

### Remote Browser Streaming (`x86sim serve` & `serve-sim`)

For remote operators, headless servers, or embedded previews inside **T3 Code**:

- **`x86sim serve`**: Streams hardware- or software-encoded **H.264** frames to browsers using **WebCodecs** with interactive pointer/keyboard forwarding over WebSocket.
- **`serve-sim` routes**: Expose per-device stream endpoints behind your reverse proxy or T3 Code preview routes so remote agents and users can observe live iOS simulator sessions directly in a browser tab without X11/VNC forwarding.

| Mode | Video Path | Input Path | Best Used For |
| :--- | :--- | :--- | :--- |
| **Local SHM (`tomacco` pattern)** | `SIMFB` + `/dev/udmabuf` zero-copy | `simhid.sock` (Unix socket) | Local workstation viewer, high-FPS QA capture, lowest latency |
| **Remote Web (`x86sim serve` / `serve-sim`)** | H.264 over WebCodecs | WebSocket HID bridge | Remote operators, headless Linux boxes, T3 Code browser previews |

---

## 3. `macbox` / `reims-vgpu` Tuning & Caveats

When running a Linux KVM macOS guest (`macbox`) alongside `iosmux` for Xcode compilation and native `CoreSimulator` crawls:

### Strict 2-Phase Isolation on 16 GB VMs

A 16 GB macOS VM cannot safely run parallel `xcodebuild` compilations and booted iOS Simulators simultaneously without triggering severe memory compression, swap thrashing, or Jetsam kills. Configure `[hosts.macbox]` in `iosmux.toml`:

```toml
[hosts.macbox]
transport = "ssh"
ssh_target = "macbox"
memory_budget_gb = 16
enforce_two_phase = true
build_jobs = 2
simslim_mode = "auto"
simslim_except = ["pim", "apps", "search"]
animation_drag_coefficient = 0.01
```

- **Phase A (Exclusive Build):** Invoke builds via `iosmux build --host macbox --cmd "xcodebuild ... -jobs 2 ..."`. With `enforce_two_phase = true`, `iosmux` acquires the host-wide exclusive `PhaseLock` and automatically runs `xcrun simctl shutdown all` before compilation starts.
- **Phase B (Simulator Crawl / QA):** Once builds finish and the Phase A lock releases, `SimDriver` boots the target simulator(s), applies `simslim auto`, `0.01x` animation drag, and `9:41` status bar, and runs UI/QA crawls with zero concurrent compiler pressure.

### `simslim auto` Caveat: NEVER Exclude `photos`

Prefer `simslim auto` (`simslim` v0.18.0+) to trim unused Simulator background daemons and save gigabytes of VM RAM.

> **Critical rule:** Whether configuring `simslim_except` or maintaining a manual fallback list, **NEVER disable/exclude `photos`**. Stripping the `photos` subsystem breaks `PHPhotoLibrary`, `PhotosUI` pickers, media-backed apps, and triggers silent runtime crashes or blank picker sheets during QA crawls.

### Kernel & OS Ceilings

- **AMD GPU + `reims-vgpu` requires Linux kernel `>= 7.2`:** Newer `reims-vgpu` builds targeting AMD host GPUs depend on DRM/KVM/DMABUF interfaces landed in **Linux kernel 7.2+**. Verify `uname -r` before enabling GPU-accelerated `reims-vgpu` on Polaris/RDNA cards; older kernels must stay on older `reims-vgpu` pins or software fallback.
- **macOS 26 Intel Ceiling:** macOS 26 is the final x86_64/Intel macOS release line. Any x86_64 KVM `macbox` guest hits a hard OS/Xcode ceiling at macOS 26. Plan accordingly:
  - Use `macbox` for Intel-compatible Xcode builds and CoreSimulator workloads up to the macOS 26 / Xcode ceiling.
  - Offload iOS 27+ runtime execution on Linux x86_64 to VM-less `x86sim` or USB physical devices (`UsbDriver`), and offload post-Intel Xcode SDK builds to an Apple Silicon macOS host.

---

## 4. Physical iOS 27+ Zero-WDA CoreDevice on Linux

On Linux x86_64, physical iPhones and iPads running **iOS 27+** can be driven directly over USB without macOS, Xcode, or WebDriverAgent (WDA) signing/rebuild cycles:

1. **CoreDevice USB Stack (`agent-iphone` + `jkcoxson/idevice`):**
   - Configure `UsbDriver` with `prefer_zero_wda_ios27 = true` in `iosmux.toml`.
   - `agent-iphone` leverages [`jkcoxson/idevice`](https://github.com/jkcoxson/idevice) over the CoreDevice RSD tunnel (`com.apple.coredevice.displayservice` and companion CoreDevice services) for fast screenshots, UI control, and device lifecycle directly from Linux.
   - Ensure `usbmuxd` is running (`systemctl status usbmuxd`) and the device is paired and trusted on the Linux host.

2. **`rPlayHub` RVRA-Patched FFmpeg Note:**
   - Stock distribution `ffmpeg` packages on Linux **cannot decode raw RVRA-encapsulated video streams** emitted by newer iOS CoreDevice / AirPlay display pipelines.
   - If your capture or streaming pipeline consumes live RVRA video streams directly from a physical iOS 27+ device on Linux, build or install the **RVRA-patched FFmpeg** maintained/documented by `rPlayHub` and place it ahead of `/usr/bin/ffmpeg` in `PATH` (or point your stream worker explicitly to the patched binary).

---

## 5. Verified Production Benchmarks (Linux x86_64 · RX 570 · `x86sim` v0.18.0 · zram-only)

Measured end-to-end on AMD Ryzen Threadripper PRO 3945WX + AMD Radeon RX 570 (RADV POLARIS10) + Linux 7.0 + `zram` (`31.4 GiB zstd`, `zswap=N`, zero disk swap) + `x86sim v0.18.0` (`codegen 0x4d` AOT, `fidelity fast`, `SIMFB_MAX_INFLIGHT=1`, `DARLING_RPC_SPIN=256`, `SIMFB_SURFACE_LOCK=0`, `SIMFB_COPY_THREADS=4`, `X86SIM_IO_BOOT_MAX=400M`):

| Metric | Baseline (`v0.12.9`, `high`, disk swap, CLI) | Tuned `iosmux` (`v0.18.0`, `zram-only`, cached `SIMFB` v3 + Round 6) | Speedup |
| --- | --- | --- | --- |
| Cold boot (`prepare`) | `77.5 s` | **`46.7 s`** | **1.66× faster** |
| Resume from pause (`prepare`) | `30.4 s` | **`0.60 s`** (raw thaw `0.14 s`) | **51× faster** |
| Cached `SIMFB` v3 RGB capture (persistent `mmap`, 804×1748) | `352–396 ms` PNG CLI (`6.4 ms` uncached mmap) | **`2–3.7 ms` (v0.2.0 R20: min `2 ms`, avg `2.7 ms`)** | **95×–198× faster** |
| Zero-copy `SIMFB` v3 PNG (`Fast` + `Sub`) | `352–396 ms` (`144–166 ms` v0.18 CLI) | **`4–6.9 ms` in-process (avg `5.3 ms`, `131–228 KB`) / `17.6 ms` CLI** | **22×–70× faster** |
| Zero-copy Set-of-Mark (`@eN`) annotated JPEG | N/A | **`16.4 ms` avg (v0.2.0 R20 specialized 2×2 downscale, `39–58 KB`)** | — |
| `wait_still` (pure-Rust `SIMFB` SHM `FUTEX_WAIT` + 32×64 luma) | `750–835 ms` (`x86sim wait still` subprocess) | **`250 ms` (v0.2.0 R20 exact quiet-window floor)** | **3.0×–3.3× faster** |
| `tap-text` / `tap-ref` (`--after none`) | `2,868–3,988 ms` (implicit post-tap settle + AX) | **`303–402 ms`** (`tap-text`) / **`855 ms`** (`tap-ref` under heavy load) | **7×–13× faster** |
| `iosmux doctor` / `route --live` (4 devices, offline Wi-Fi USB) | `4,710 ms` (sequential ARP stall) | **`1,212–1,236 ms`** (parallel `devices`+bounded `1.2s` `status`) | **3.8×–3.9× faster** |
| Active scroll FPS (avg / peak) | `2.9 / 6 fps` | **`15.4 / 33 fps`** (live zero-copy `iosmux exec fps` SHM profiler) | **5.3× avg / 5.5× peak** |
| Frame gap p50 / p90 | `213.5 / 1,058 ms` | **`28.2 / 76.1 ms`** | **7.6× / 13.9× lower** |
| GPU wait avg / max | `24.0 ms` / `>1,000 ms` stalls | **`9.4–9.7 ms` / `16.5–22.2 ms`** (`0` watchdogs) | **zero 1s stalls** |
| Automated 4-cell QA Matrix (`Light/Dark` × `Large/aXL` + SoM + HIG audit) | Manual multi-minute sweep | **`10.8–11.6 s`** (4× PNG + 4× SoM + 4× AX/HIG + Dark Mode check) | — |
| Pure-Rust Visual Regression Diff (`804×1748` + status-bar mask + overlay) | N/A | **`36 ms` MCP (inline diff JPEG) / `43–48 ms` CLI** | — |
| MCP `iosmux_observe` unchanged screen | full AX + JPEG (`~1,260 ms` + vision tokens) | **`182 ms`**, 1 text block (`The screen did not change.`) | **6.9× faster + 0 vision tokens** |
| MCP `iosmux_exec(screenshot)` zero-disk JPEG | `32 ms` (PNG→disk→decode→JPEG) | **`17.2–18.6 ms` (`25–28 KB`, zero disk I/O)** | **1.8× faster** |
| `iosmux-qa` WebP dedup (triangle-inequality + bounded L1) | — | **100 scr: `45 ms` idle (`2,222 scr/s`) · 1,000 scr: `797 ms` (`1,255 scr/s` @ load1~40)** | **sub-second @ 1,000 screens** |

