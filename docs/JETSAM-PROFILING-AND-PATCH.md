# `x86sim ctl jetsam` Idle Overhead Profiling & Mitigation Guide

**Upstream Status:**
- Dead mark pruning landed on upstream `main` in [x86sim/x86sim#859](https://github.com/x86sim/x86sim/pull/859) (post-`v0.19.1`).
- Full follow-up (live-PID-scoped marks, bounded 4 KiB `/proc` reads + namespace cache, `FULL_EVERY = 300s`, cgroup v2 `POLLPRI`/`inotify` backoff) is tracked in [x86sim/x86sim#862](https://github.com/x86sim/x86sim/pull/862).
- `iosmux` ships zero-modification runtime mitigations (`prune_stale_jetsam_marks_for_state` in Rust and `pruneStaleJetsamMarks` in `cf-do-fleet` `node-agent`) active on `x86sim <= v0.19.1`.

---

## 1. Executive Summary

Live profiling of long-lived `x86sim v0.18.0`–`v0.19.1` simulators on unified cgroup v2 Linux hosts identified three compounding sources of idle CPU and `/proc` syscall overhead inside `x86sim ctl jetsam`:

1. **Unbounded stale `x86sim-jetsam.*` / `x86sim-suspended.*` mark files (Primary: ~95% of syscalls on long-lived sims):**
   Every 2 seconds, `jetsam` reads the full state directory and issues 2 `read()` syscalls per mark file without ever unlinking marks for exited PIDs. After ~42 h of uptime, a single simulator with 9 live guest PIDs accumulated **8,985 stale mark files** (99.90% dead), driving **~9,074 `read()`/s (~4.4–6.6% of a CPU core)** completely idle.
2. **Periodic full host `/proc` `readlink` scan (`FULL_EVERY = 30s`):**
   Even when cgroup v2 scope mode is active, `Live::sweep_pids()` ignores `cgroup.procs` every 30 s and enumerates every PID on the host (`readlink("/proc/<p>/ns/pid")`), causing $O(N^2)$ host-wide scan amplification across dense multi-simulator pools.
3. **Unbuffered `/proc/<p>/{status,stat,cmdline}` reads & fixed 2 s unjittered wakeups:**
   `read_to_string()` triggers a second EOF `read()` per proc file, and synchronized 2 s wakeups create thundering-herd spikes across fleets when simulators are booted together.

---

## 2. Measured Overhead & Scale Projection

Measured on a 12-core / 24-thread Linux `x86_64` host (`unified cgroup v2`, `x86sim v0.18.0`) comparing a long-lived simulator (42 h uptime, 8,985 stale marks) against a freshly booted simulator (0 stale marks):

| Configuration | Active Sims ($N$) | Total `read()`/s | `openat()`/s | `readlink()`/s | Total `jetsam` CPU |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Stock `<= v0.19.1` — fresh (0 stale marks) | 1 | ~429 | ~450 | ~42 | ~0.4% |
| Stock `<= v0.19.1` — long-lived (8,985 stale marks) | 1 | **~9,075** | ~10,000 | ~42 | **~4.4–6.6%** |
| Stock `<= v0.19.1` — long-lived fleet (unmitigated) | 300 | **~2,722,000** | ~6,836,000 | ~57,550 | **~13.3 cores** |
| **Upstream `#859` + `#862` (idle cgroup v2 backoff)** | **300** | **~500** | **~1,500** | **~0** | **~0.02 cores** |

---

## 3. Built-In Zero-Mod Mitigations in `iosmux`

Until upstream `#859` and `#862` ship in a released `x86sim` version, `iosmux` automatically mitigates the overhead without modifying `x86sim` binaries:

1. **Freeze-on-idle (`cgroup.freeze = 1`):**
   Use `x86sim pool up --freeze on` or `iosmux exec <dev> park` (`x86sim pause`). Frozen simulators drop `jetsam` to **0.0 `read()`/s and 0.0% CPU** while waking in ~265 ms p50.
2. **Symlink-safe stale mark GC:**
   `iosmux-driver-x86sim` (`prune_stale_jetsam_marks_for_state`) and `infra/cf-do-fleet` `node-agent` (`pruneStaleJetsamMarks` / `POST /slots/:id/prune-marks`) inspect state directories while a slot is stopped/sleeping, verify every candidate with `lstat` (never following symlinks), and unlink dead `x86sim-jetsam.*` / `x86sim-suspended.*` files. This immediately drops a long-lived simulator from `~9,074 read()/s` to `~90 read()/s` (~100× reduction).
3. **Mandatory `<24h` pool rotation:**
   Rotating pooled simulators before 24 h uptime caps mark accumulation and also prevents long-uptime degradation (`x86sim#763`).

---

## 4. Operator Notes on `/proc` Isolation

- Mounting `/proc` with `hidepid=2` does **not** isolate simulators that share the same host UID; every process owned by that UID remains visible during `FULL_EVERY` scans.
- Running per-simulator or per-shard UIDs (or container PID namespaces such as Cloudflare Containers) isolates `/proc` visibility and bounds any residual fallback scan to the container's own PIDs.
- For upstream patch details and implementation status, see [docs/patches/README.md](./patches/README.md).
