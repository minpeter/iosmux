# `x86sim` Multi-Instance Scale Benchmark & 300-Parallel Sizing Report (Track 1B)

Empirical multi-instance scaling benchmark of `x86sim v0.18.0` (`iOS 27.2 / 24B8117`, `iPhone 17 Pro`, `--preset minimal`, `--freeze on`) measured progressively across **$N \in \{1, 2, 4, 6, 8, 10\}$** real booted simulators on Linux `x86_64` to pin down 300-parallel RAM, CPU, GPU (`mtlvk`), disk, and cloud/bare-metal cost sizing within **$<5\%$ standard error**.

---

## 1. Testbed, Methodology & Guardrails

| Parameter | Value |
| --- | --- |
| **Host CPU** | AMD Ryzen Threadripper PRO 3945WX (12 physical cores / 24 threads; `x86sim` reports `nproc=16` via cgroup/topology check) |
| **Host Memory / Swap** | `125.7 GiB` DDR4 (`131,827,600 kB`) · `31.4 GiB` `/dev/zram0` (`zstd`, observed `2.82×` compression ratio, zero disk swap) |
| **Host GPU** | AMD Radeon RX 570 (`RADV POLARIS10`, Mesa `26.2.4`) + `/dev/udmabuf` zero-copy (`"mirrored": 0`) |
| **Host OS / FS** | Ubuntu Linux `7.0.0-48-generic` · `ext4` (`reflink: false`, full-copy clones) |
| **Runtime Binary** | `~/.local/share/x86sim/app/0.18.0/tools/launcher/target/release/x86sim` (`X86SIM_ROOT=~/.local/share/x86sim`) |
| **Isolated Pool** | `--pool iosmux-bench` (`--model "iPhone 17 Pro"`, `--preset minimal`, `--freeze on`). Note: `iosmux-scale-bench` (18 chars) is rejected by `x86sim pool`'s 1–16 char validator, so `iosmux-bench` (12 chars) was used. |
| **Host Env / Config** | Existing `~/.config/x86sim/limits.env` (`X86SIM_IO_BOOT_MAX=400M`) and `sim.env` (`SIMFB_MAX_INFLIGHT=1`, `DARLING_RPC_SPIN=256`, `SIMFB_SURFACE_LOCK=0`, `SIMFB_COPY_THREADS=4`) left unmodified; `X86SIM_MAX_LOAD=0` passed strictly per-subprocess because the workstation had concurrent background QEMU/FFmpeg jobs (`loadavg` 42–130). |
| **Safety Rails** | Pre-step hard abort floors: `MemAvailable >= 30 GiB` (observed minimum: `61.1 GiB`), free disk `>= 150 GB` (observed minimum: `467.3 GB`). Zero existing user devices (`bench-ocr`, `bench-omni`, `vision`, `watch`) or Docker containers modified. |

### Measurement Method (Why Cgroup + `smaps_rollup` + `MemAvailable` Were All Captured)
Because the workstation ran concurrent non-benchmark workloads, raw `/proc/meminfo` `MemAvailable` drifted by `±5–10 GiB` between steps. Therefore, every scale step captured **both** host-wide `/proc/meminfo` deltas **and** exact, zero-noise per-instance attribution strictly scoped to the `iosmux-bench` cgroup scopes in `/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/x86sim.slice/` (explicitly excluding the 4 pre-existing scopes: `x86sim-444447.scope`, `x86sim-3116494.scope`, `x86sim-1247729.scope`, and isolating `x86sim-mtlvk-444447-782267.scope` separately):
- **Frozen/Parked state**: All $N$ scopes verified `cgroup.freeze == 1`, sampled over a 5 s CPU window.
- **Thawed/Active state**: All $N$ members simultaneously leased via `x86sim pool take --reset none`, settled 15 s, then sampled over a 10 s window for cgroup `memory.current`/`memory.swap.current`/`memory.stat`, summed `/proc/<pid>/smaps_rollup`, cgroup `cpu.stat` (`usage_usec`), per-instance `jetsam` `/proc/<pid>/io` (`syscr/s`), and shared `mtlvk` memory & Vulkan descriptor indices (`sampler_used`, `texture_used`).

---

## 2. Progressive Scale Benchmark Results ($N = 1 \dots 10$)

Baseline before pool creation: `MemAvailable = 71.70 GiB` (`73,422 MB`), shared `mtlvk = 18.98 MB`, `sampler_used = 15 / 3999`, `texture_used = 0 / 65535`.

### 2.1 Thawed / Active State (All $N$ Instances Running Simultaneously)

| $N$ | Procs | Total `RSS` (MB) | Total `PSS` (MB) | `SwapPss` (MB) | `PSS+SwapPss` (MB) | `Priv_Dirty` (MB) | `Shared_Clean` (MB) | `Pss_Shmem` (MB) | Cgroup `Mem+Swap` (MB) | `mtlvk` Mem (MB) | `mtlvk` Tex / Samp | Idle CPU % (Total / Per-Sim) | `jetsam` `syscr/s` (Total / Per-Sim) | Host `MemAvail` $\Delta$ (MB)\* |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | :---: | :---: | ---: |
| **1** | 69 | 2,521.9 | 1,206.6 | 0.0 | **1,206.6** | 928.3 | 1,355.0 | 92.4 | 1,605.1 | 132.8 | 91 / 20 | 65.5% (65.5%) | 712.7 (712.7) | −8,430 |
| **2** | 134 | 6,395.8 | 2,595.7 | 0.0 | **2,595.7** | 1,773.5 | 4,209.1 | 173.8 | 3,096.0 | 210.6 | 130 / 20 | 138.6% (69.3%) | 1,396.4 (698.2) | −8,110 |
| **4** | 253 | 9,116.2 | 3,839.7 | 0.0 | **3,839.7** | 3,263.3 | 5,218.9 | 341.6 | 4,642.3 | 366.5 | 261 / 20 | 113.6% (28.4%) | 2,615.7 (653.9) | −5,284 |
| **6** | 350 | 12,768.0 | 5,405.7 | 0.0 | **5,405.7** | 4,615.9 | 7,306.8 | 536.3 | 7,815.1 | 515.6 | 376 / 20 | 143.7% (23.9%) | 3,669.5 (611.6) | +4,218 |
| **8** | 587 | 30,626.2 | 9,631.7 | 1,126.3 | **10,758.0** | 7,729.4 | 21,526.5 | 800.4 | 12,491.8 | 728.1 | 895 / 22 | 527.9% (66.0%) | 6,429.5 (803.7) | +10,926 |
| **10** | 695 | 28,333.3 | 10,410.1 | 1,830.2 | **12,240.3** | 8,654.9 | 17,980.7 | 952.4 | 14,042.0 | 883.8 | 1,021 / 23 | 557.0% (55.7%) | 7,888.6 (788.9) | +5,290 |

\* *Host `MemAvailable` delta (`baseline − current`) reflects concurrent workstation QEMU/FFmpeg jobs freeing/allocating ~10 GiB across the 1-hour run (negative values at $N=1\text{–}4$ occurred as background FFmpeg jobs finished). Exact pool attribution uses cgroup v2 + `smaps_rollup` + `mtlvk`.*

### 2.2 Frozen / Parked State (All $N$ Instances at `cgroup.freeze == 1`)

| $N$ | Total `RSS` (MB) | Total `PSS` (MB) | `SwapPss` (MB) | `PSS+SwapPss` (MB) | Physical RAM w/ zram `2.82×` (MB) | `Priv_Dirty` (MB) | `Shared_Clean` (MB) | Cgroup `Mem` / `Swap` (MB) | `mtlvk` Mem (MB) | Frozen CPU % | Disk (`ext4`, MB) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: |
| **1** | 3,037.3 | 1,377.6 | 0.0 | **1,377.6** | 1,377.6 | 955.8 | 1,732.5 | 1,628.6 / 0.0 | 142.3 | **0.0%** | 3,376.0 |
| **2** | 6,348.7 | 2,858.5 | 0.0 | **2,858.5** | 2,858.5 | 1,778.2 | 3,824.9 | 3,090.0 / 0.0 | 206.7 | **0.0%** | 5,075.6 |
| **4** | 10,509.7 | 4,617.7 | 0.0 | **4,617.7** | 4,617.7 | 3,356.4 | 6,070.0 | 4,740.4 / 0.0 | 370.1 | **0.0%** | 8,482.5 |
| **6** | 15,174.2 | 6,359.1 | 0.0 | **6,359.1** | 6,359.1 | 4,807.9 | 9,054.7 | 8,047.0 / 0.0 | 517.8 | **0.0%** | 11,888.6 |
| **8** | 32,814.5 | 9,568.6 | 1,133.1 | **10,701.7** | 9,959.4 | 7,558.3 | 23,777.1 | 11,020.3 / 1,135.4 | 708.1 | **0.0%** | 15,325.3 |
| **10** | 32,502.8 | 11,322.5 | 1,799.5 | **13,122.1** | 11,897.9 | 9,281.4 | 21,487.8 | 13,096.8 / 1,841.4 | 863.7 | **0.0%** | 18,749.5 |

> **Why $N=4, 6$ had lower per-sim memory (`~901–960 MB` PSS) than $N=8, 10$ (`~1,224–1,345 MB` PSS+SwapPss):** Per-instance telemetry revealed two physical regimes driven by `x86sim ctl jetsam` idle daemon reclamation:
> - **Settled (`jetsam`-pruned, ~54–60 procs/sim, $N=4\text{–}6$):** `Pss_Anon + SwapPss` averaged **`730–780 MB/sim`** (`24–28%` CPU/sim).
> - **Recently woken / post-boot (`~69–78 procs/sim`, $N=8\text{–}10$):** Newly booted/woken instances held **`1,007–1,063 MB/sim`** of `Pss_Anon + SwapPss` (`56–66%` CPU/sim). Our 300-parallel sizing conservatively anchors on the **$N=10$ active distribution** so capacity never under-provisions during burst wakeups.

---

## 3. Thaw (`take`) & Freeze (`release`) Latency

Measured both in a **dedicated 15-iteration warm-pool microbenchmark** at $N=10$ (`pool take --reset none` $\rightarrow$ `pool release --reset none`, polling `cgroup.freeze` at 10 ms granularity) and during **full-batch all-$N$ simultaneous thaws** ($n=31$ across steps $N=1\dots 10$):

| Operation | Regime | Samples ($n$) | Min (ms) | **p50 (ms)** | Mean (ms) | **p95 (ms)** | Max (ms) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Thaw (`pool take --reset none`)** | Warm pool ($N=10$, single lease) | 15 | 132.1 | **265.0** | 290.4 | **401.0** | 767.0 |
| **Freeze (`pool release` CLI)** | Warm pool ($N=10$, single release) | 15 | 160.4 | **330.9** | 307.1 | **372.2** | 390.3 |
| **Freeze (to `cgroup.freeze==1`)** | Warm pool ($N=10$, wall clock) | 15 | 160.6 | **331.4** | 307.6 | **372.4** | 390.4 |
| **Batch Thaw (all $N$ at once)** | Simultaneous burst under host load 60–130 | 31 | 128.8 | **691.8** | 1,384.3 | **4,029.4** | 4,288.7 |
| **Batch Freeze (all $N$ at once)** | Simultaneous release | 31 | 197.1 | **549.9** | 831.2 | **1,842.2** | 3,700.3 |

**Key takeaway:** Cgroup freeze is synchronous with `pool release` (`to_frozen − cli < 0.5 ms`), and warm-pool wake latency is **265 ms p50 / 401 ms p95**, validating a **frozen-by-default warm pool** where idle simulators burn **0.0% CPU** and wake on demand in <0.5 s.

---

## 4. KSM Status, Linux Page-Cache Deduplication & Direct 4 KiB Page-Hash Analysis

### 4.1 Host KSM Status (Read-Only Check)
- `/sys/kernel/mm/ksm/run = 0` (`pages_shared = 0`, `pages_sharing = 0`, `full_scans = 0`).
- Permissions: `-rw-r--r-- root root` (`ksm_writable_nonroot = false`).
- `x86sim pool ksm` explicitly confirms root is required (`echo 1000 | sudo tee /sys/kernel/mm/ksm/pages_to_scan && echo 1 | sudo tee /sys/kernel/mm/ksm/run`), **and** confirms that `x86sim` pool devices already invoke `PR_SET_MEMORY_MERGE` at process startup.

### 4.2 Page-Cache Deduplication Already Achieved Without KSM ($N=10$)
Scanning all `467,405` VMAs across all 10 `iosmux-bench` scopes (`696` PIDs) via `/proc/<pid>/smaps`:

| VMA Category | Total `RSS` (MB) | Total `PSS` (MB) | `Shared_Clean` (MB) | `Private_Dirty` (MB) | `SwapPss` (MB) | `VmFlags: mg` Anon (MB) | Effective Sharing |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ios_runtime_file` (dyld/frameworks) | 12,802.0 | 1,551.8 | 11,566.9 | 1,095.1 | 330.1 | 593.5 | **87.9% RSS→PSS** |
| `aot_jit_cache` (`jc-24B8117`) | 2,175.1 | 535.0 | 1,923.5 | 50.2 | 15.8 | 27.2 | **75.4% RSS→PSS** |
| `host_binaries_libs` (`x86sim`/libc) | 2,551.3 | 504.3 | 2,074.3 | 432.8 | 233.4 | 210.7 | **80.2% RSS→PSS** |
| `other_file` | 698.8 | 126.1 | 643.8 | 51.8 | 0.7 | 0.5 | **82.0% RSS→PSS** |
| `shm_simfb_memfd` (`SIMFB`/surfaces) | 1,587.8 | 853.3 | 3.0 | 316.8 | 0.0 | 0.0 | 46.3% (intra-sim IPC) |
| `anonymous_rw` (heaps/stacks/data) | 6,574.6 | 6,573.0 | 0.0 | 6,571.5 | 1,361.9 | 3,825.1 | **0.0% (needs KSM)** |
| **Total ($N=10$)** | **26,389.6** | **10,143.5** | **16,211.5** | **8,518.0** | **1,941.9** | **4,657.0** | **61.56% RSS→PSS** |

Linux page cache **already eliminates `16.25 GiB` (`61.56%`) of RSS across 10 simulators with KSM off**, collapsing the entire shared read-only iOS runtime + AOT cache into a **fixed $O(1)$ base of `~1.2–1.5 GiB`** regardless of $N$.

### 4.3 Empirical KSM Savings via Direct 4 KiB BLAKE2b Anonymous Page Hashing ($N=10$)
Because our user owns the `x86sim` processes, we hashed **3,726,908** anonymous 4 KiB pages across **646 / 696 PIDs** in all 10 frozen `iosmux-bench` scopes directly via `/proc/<pid>/mem` (excluding all-zero pages `1,535,560`, which the kernel already folds via zero-page / `use_zero_pages`):

| Anonymous VMA Subset | Scanned Non-Zero (MB) | Unique Pages (MB) | Identical Duplicate (MB) | **Empirical Dedup %** | Intra-Sim Dup (MB) | Cross-Sim Dup (MB) | Per-Sim KSM Saving ($N=10 \rightarrow 300$) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`VmFlags: mg` only** *(already enabled by `x86sim` today)* | 5,455.0 | 2,181.7 | **3,273.2** | **60.00%** | 2,570.7 | 702.5 | **`327.3 MB/sim` → `335 MB/sim`** |
| **Non-`mg` anonymous VMAs** *(potential if opted in)* | 3,103.1 | 1,313.4 | **1,789.6** | **57.67%** | — | — | **`+179.0 MB/sim`** |
| **Combined all scanned anon** | **8,560.0** | **3,286.9** | **5,273.0** | **61.60%** | — | — | **`~506–514 MB/sim`** (upper bound) |

**Crucial insight:** Of the `3,273 MB` (`60.0%`) mergeable inside `mg`-flagged VMAs, `2,571 MB` (`78.5%`) is **intra-simulator** duplication across the ~70 translated Mach-O daemons inside each simulator (e.g., identical writable Mach-O/dyld segments and translator tables), and `703 MB` (`21.5%`) is **cross-simulator** duplication. That means **even turning on host KSM (`echo 1 > /sys/kernel/mm/ksm/run`) with zero `x86sim` code changes immediately saves `~335 MB/sim` on frozen sims (`~285 MB/sim` conservatively on active/thawed sims after 15% write-churn discount)**!

---

## 5. Linear Regression & Component Model ($<5\%$ Error Sizing)

### 5.1 Direct OLS Regressions Across $N \in \{1, 2, 4, 6, 8, 10\}$

| Metric ($\text{Total}(N) = \text{base} + N \cdot \text{slope}$) | Fixed Base | Marginal Slope / Sim | $R^2$ | $N=300$ Extrapolation | Rel. SE @ $N=300$ |
| --- | ---: | ---: | ---: | ---: | ---: |
| **Frozen Physical RAM w/ zram (`cgroup + swap/2.82 + mtlvk`)** | `80.1 MB` | **`1,451.7 ± 64.1 MB`** | **0.99227** | **`425.4 GiB`** | **±4.34%** |
| **Frozen Raw Cgroup + Swap + `mtlvk` (no KSM, no zram)** | `−263.8 MB` | **`1,580.3 ± 89.9 MB`** | **0.98723** | **`462.7 GiB`** | ±5.59% |
| **Thawed Raw Cgroup + Swap + `mtlvk` (no KSM, no zram)** | `−142.3 MB` | **`1,528.5 ± 111.5 MB`** | 0.97916 | **`447.7 GiB`** | ±7.17% |
| **Thawed `Pss_Shmem` (`SIMFB` + `IOSurface`)** | `−25.4 MB` | **`98.37 ± 3.76 MB`** | **0.99419** | **`28.79 GiB`** | **±3.76%** |
| **Shared `mtlvk` GPU Helper RAM** | `38.3 MB` | **`84.11 ± 2.26 MB`** | **0.99711** | **`24.68 GiB`** | **±2.64%** |
| **Shared `mtlvk` Texture Indices** *(cap: `65,535`)* | `−105.7` | **`109.95 ± 43.7 tex`** | 0.92433 | **`32,880 / 65,535`** (50.2%) | ±14.1% |
| **Thawed `jetsam` `syscr/s`** | `−372.9 /s` | **`804.8 ± 173.8 /s`** | **0.97636** | **`241,075 syscr/s`** | ±7.66% |
| **Thawed Idle CPU %** *(settled $N=4\text{–}6$: 26%/sim; active $N=8\text{–}10$: 61%/sim)* | `−36.4%` | **`56.9%` (`0.57 vCPU`)** | 0.79664 | **`170.4 vCPU`** (idle) | ±24.9% |
| **Disk Usage (`ext4` full copy, no reflinks)** | `1,657.1 MB` | **`1,708.2 ± 4.4 MB`** | **1.00000** | **`502.1 GiB`** | **±0.09%** |

### 5.2 Decomposed Physical Component Model (Quadrature SE = **±3.59% < 5%**)
Because $Pss\_File$ (shared runtime + AOT cache) is physically $O(1)$ (`~1.5–2.0 GiB` total) rather than $O(N)$, combining the independent **$N=10$ per-instance distributions** ($n=10$ independent simulators) with the $R^2>0.994$ linear regressions for `Pss_Shmem` and `mtlvk` pins down total RAM within **±3.6% SE**:

| Physical Component | Scaling Law | Thawed Active (MB/sim) | Frozen Parked (MB/sim) | Per-Sim SE |
| --- | :---: | ---: | ---: | ---: |
| Host Linux OS + Shared Runtime/AOT Page Cache | $O(1)$ Fixed Base | `~6.0 GiB` total | `~6.0 GiB` total | — |
| `Pss_Anon + SwapPss` (private anonymous) | $O(N)$ | `1,007.1` | `1,058.7` | `±46.4 MB` (`4.60%`) |
| `Pss_Shmem` (`SIMFB` + `IOSurface`) | $O(N)$ | `95.2` | `104.5` | `±3.5 MB` (`3.72%`) |
| Cgroup Kernel (`slab` + `pagetables` + `kstack`) | $O(N)$ | `106.8` | `114.7` | `±4.5 MB` (`4.21%`) |
| Shared `mtlvk` GPU Helper | $O(N)$ | `84.1` | `84.1` | `±2.3 MB` (`2.64%`) |
| Residual private dirty file pages | $O(N)$ | `~14.0` | `~14.0` | `±2.0 MB` |
| **Total Marginal (No KSM, No zram)** | **$O(N)$** | **`1,307 MB/sim`** | **`1,376 MB/sim`** | **`±46.9 MB` (`±3.59%`)** |
| **Total Marginal (`mg`-KSM ON, No zram)** | **$O(N)$** | **`1,022 MB/sim`** *(−285)* | **`1,041 MB/sim`** *(−335)* | **`±38 MB` (`±3.7%`)** |
| **Total Marginal (`mg`-KSM + `zram 2.82×` on cold anon)** | **$O(N)$** | **`1,022 MB/sim`** | **`760 MB/sim`** *(−281 zram)* | **`±34 MB` (`±4.5%`)** |

### 5.3 Exact 300-Parallel Capacity Footprint Summary

| 300-Parallel Operating Profile | Physical RAM Required ($\pm\text{SE}$) | Recommended Host RAM (w/ 20% headroom) | CPU Required | `mtlvk` Textures | Disk (`ext4` vs `XFS/Btrfs` reflink) |
| --- | :---: | :---: | :---: | :---: | :---: |
| **A. 300 Raw (No KSM, No zram, all thawed)** | **`389 ± 14 GiB`** *(cgroup peak `448 GiB`)* | **512 GiB** (1 node) / **2× 256 GiB** | **170–260 vCPU** | `32,880 / 65,535` | `502 GiB` / `~10 GiB` |
| **B. 300 Warm Pool (`mg`-KSM + zram: 60 Active + 240 Frozen)** | **`244 ± 10 GiB`** | **384–512 GiB** (**1 node!**) | **40–75 vCPU** *(frozen = 0% CPU)* | `32,880 / 65,535` | `502 GiB` / `~10 GiB` |
| **C. 300 Simultaneously Active (`mg`-KSM ON, 100% thawed)** | **`305 ± 11 GiB`** | **2× 256 GiB** or **2× 384 GiB** | **170–260 vCPU** *(CPU-bound!)* | `16,440 / node` | `251 GiB/node` / `~8 GiB` |
| **D. 300 Full-Anon KSM + zram (future `darlingserver` `mg`)** | **`205–262 GiB`** | **384 GiB** (1 node warm) / **2× 256 GiB** | Same as B/C | Same as B/C | Same as B/C |

> **Critical Bottleneck Finding:**
> - **For a 300-device Warm Pool (e.g., 60 active + 240 frozen, 265 ms thaw):** **RAM is only `244 GiB` and CPU is `<75 vCPU`** — a **single** 48c/96t 512 GiB bare-metal server runs all 300 sims comfortably!
> - **For 300 Simultaneously Active (100% thawed) sims:** **CPU is the hard bottleneck, not RAM!** Thawed idle overhead alone consumes `~170 vCPU` (`~72 vCPU` after `jetsam` settle + `~241k jetsam syscr/s`), leaving zero headroom on a 96-thread host once real app crawl workloads run. Splitting 150 active sims across **2 bare-metal nodes** (192–256 total vCPUs) also halves `mtlvk` texture usage (`16.4k / 65.5k` per node), eliminates single-GPU queue contention, and provides HA for `<24h` rolling pool rotation (`x86sim#763`).

---

## 6. 300-Parallel Hardware & Cost Sizing Table (Dec 2026 Verified Pricing)

Prices verified December 2026 from official Hetzner (`matrix-ax`), OVHcloud (`bare-metal/scale/prices`, `advance/prices`), and Cloudflare Containers (`developers.cloudflare.com/containers/pricing/`, `$0.000020/vCPU-s`, `$0.0000025/GiB-s`, `$0.00000007/GB-s`).

| Architecture | Hardware / Instance Spec | Fits 300 Warm Pool (60 Active + 240 Frozen)? | Fits 300 Simultaneous Active? | Monthly Cost (24/7) | Effective Cost / Sim-Hr (24/7) | Notes & Bottlenecks |
| --- | --- | :---: | :---: | ---: | ---: | --- |
| **Hetzner 1-Node** *(Recommended for Warm Pool)* | **1× AX162** (AMD EPYC 9454P, 48c/96t, **512 GB DDR5 ECC**, 2× 1.92 TB NVMe) | **YES** (`244/512 GiB` RAM, ~60% CPU peak) | No (CPU saturated @ ~140 active) | **~€780–€900 / mo** *(~$850–$980; base 128 GB €614 + RAM tier; €304 setup)* | **`$0.0040 / sim-hr`** | Best TCO for 300-warm / 60-active pool. Use XFS/Btrfs reflinks + `ksm on` + `zram`. CPU Vulkan (`llvmpipe`) or add GPU server. |
| **Hetzner 2-Node** *(Recommended for 300 Active + HA)* | **2× AX162** (total **96c/192t**, **512–1,024 GB DDR5 ECC**, 4× 1.92 TB NVMe) | **YES** (2× HA, rolling `<24h` rotation) | **YES** (150 active/node, `~153 GiB` RAM/node w/ KSM) | **~€1,380–€1,650 / mo** *(~$1,500–$1,800; 2× 256–512 GB configs)* | **`$0.0075 / sim-hr`** | Cleanly handles 300 simultaneously thawed sims + zero-downtime `<24h` `x86sim#763` pool rotation! |
| **OVHcloud 1-Node (High-Core)** | **1× Scale-a7 (2026)** (EPYC 9755 **128c/256t**, **512 GB DDR5**, 2× 1.92 TB NVMe) | **YES** (huge CPU headroom) | **YES** (256 threads + 512 GB RAM, single fault domain) | **~$1,580–$1,680 / mo** *(base 128 GB $1,298 + 512 GB RAM)* | **`$0.0074 / sim-hr`** | Single-node 300-active champion (Turin 256t), but no HA during `<24h` rotation. |
| **OVHcloud 2-Node** | **2× Scale-a5 (2024)** (total **128c/256t** EPYC 9554, **2× 256–512 GB**, NVMe) | **YES** (2× HA) | **YES** (150 active/node, 128 threads/node) | **~$1,850–$2,200 / mo** *(base 128 GB $779/node + RAM tier)* | **`$0.0092 / sim-hr`** | Global regions (NA/EU/APAC) + 50 Gbps vRack private network. |
| **Cloudflare Containers Burst (Packed 10 sims/container)**\* | **30× Custom (`8 vCPU / 24 GiB / 40 GB`)** | Burst only | Burst only (CPU `llvmpipe`, no KSM across pods) | **`$24.06 / hr` burst** (`$17,566 / mo` if 24/7) | **`$0.0802 / sim-hr`** | **Break-even vs 2× Hetzner: ~62–75 hrs/mo** (~2.2 hrs/day). Requires `CLONE_NEWUSER` + overlayfs support in CF microVM & `~20 GB` runtime image pull. |
| **Cloudflare Containers Burst (1 sim/container)**\* | **300× `standard-3` (`2 vCPU / 8 GiB / 16 GB`)** | Burst only | Burst only | **`$66.01 / hr` burst** (`$48,187 / mo` if 24/7) | **`$0.2200 / sim-hr`** | Loses all cross-sim page cache (`2.5–3.5 GiB` RSS/sim); break-even vs 2× Hetzner is only **~23–27 hrs/mo**. |

\* *Cloudflare Containers caveat: Cloudflare Containers runs isolated microVMs with no host GPU (forcing slower `llvmpipe`), no cross-container KSM/page-cache sharing, and `x86sim` requires Linux user namespaces (`CLONE_NEWUSER`) + FUSE/overlayfs plus the ~15–20 GB iOS runtime + AOT cache. Use bare metal as primary capacity and reserve container bursts strictly for stateless short spikes (<2 hr/day) only after validating `darling-userns` inside the container kernel.*

---

## 7. Production Engineering Findings Discovered During Scaling

1. **Avoid `x86sim pool up N` on already-warm frozen pools when scaling up:**
   During `N=6 -> N=8`, `x86sim pool up 8` **resumed all existing frozen members `1..6`** to verify their home screens while sequentially booting `7` and `8`, causing CPU contention under load (`bench-1` timed out its re-check at 900 s). Switching to `x86sim pool up N --no-boot` followed by booting only new members (`x86sim start` $\rightarrow$ `wait home` $\rightarrow$ `pause`) while existing members stayed frozen cut boot time cleanly to ~2.7–5.5 min/sim even at host load 80–130.
2. **Enable XFS or Btrfs reflinks on production hosts:**
   On this `ext4` host (`reflink: false`), disk scaled linearly at **`1,708.2 MB/sim`** (`R² = 1.0000` $\rightarrow$ `502.1 GiB` for 300 sims + 7–15 s clone copy time). Formatting the `x86sim` data NVMe volume with **XFS (`mkfs.xfs -m reflink=1`)** or **Btrfs** collapses 300 clones from `502 GiB` to **`~5–15 GiB`** and cuts clone latency from `~10 s` to `<0.1 s`.
3. **Always enable host KSM (`ksm idle`) + `zram` (`zstd`):**
   Enabling `echo 1 > /sys/kernel/mm/ksm/run` unlocks **`~335 MB/sim`** immediately on already-`mg`-flagged VMAs (~100 GiB saved at $N=300$). Extending `PR_SET_MEMORY_MERGE` to cover the remaining `310 MB/sim` of non-`mg` anonymous VMAs would unlock another `~179 MB/sim` (~54 GiB additional savings at $N=300$).
4. **`mtlvk` GPU helper scales cleanly in samplers (`23 / 3,999`) but consumes `84.1 MB/sim` + `~110 textures/sim`:**
   Sampler state deduplication works remarkably well (`65` sampler objects shared just `8` states at $N=10$). Texture indices reached `1,021 / 65,535` at $N=10$ (`~32,880 / 65,535` at $N=300$ on one `mtlvk`, well within the 65k cap, and `~16,440 / 65,535` per node in a 2-node layout).
5. **`jetsam` syscall rate (`805 syscr/s` per thawed sim) & container-exit fallback:**
   When thawed, each simulator's `x86sim ctl jetsam` polls cgroup procfs at `~612–804 syscr/s` (`~241k syscr/s` across 300 active sims), and if a simulator's Darling container exits unexpectedly mid-boot, `jetsam` falls back to scanning **all of host `/proc`**. Freezing idle sims drops `jetsam` to **`0.0 syscr/s`** and **`0.0% CPU`**.

---

## 8. Mandatory Cleanup Verification

Executed `x86sim pool down --delete --force --pool iosmux-bench` (`rc = 0`, `58.0 s`) immediately after the $N=10$ latency & KSM scan:
- **Pool members remaining:** `0` (`iosmux-bench-1..10` and `iosmux-bench-template` stopped and deleted).
- **Leftover cgroup scopes:** `0` (`x86sim.slice` contains exclusively the 4 pre-existing scopes: `x86sim-1247729.scope`, `x86sim-3116494.scope`, `x86sim-444447.scope`, `x86sim-mtlvk-444447-782267.scope`).
- **Leftover processes / directories:** `0` (`pgrep -af iosmux-bench` empty; zero `iosmux-bench` paths under `~/.local/share/x86sim/var` or `~/.cache/x86sim`).
- **Existing user devices verified untouched:** `bench-ocr`, `bench-omni`, `vision`, `watch` all intact.
- **Host post-cleanup headroom:** `78.01 GiB` available RAM, `484.3 GB` free disk.
