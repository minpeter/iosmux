# Upstream `x86sim` / `dynarmic` Patch Status Ledger

This directory stores reference patches produced during `iosmux` Linux x86_64 fleet profiling and stability engineering. `iosmux` remains strictly MIT-licensed and never links or vendors GPL/upstream binaries.

## Status as of `x86sim v0.19.1`

| Patch File | Upstream Issue / PR | Status in `x86sim v0.19.1` | Action in `iosmux` |
| :--- | :--- | :--- | :--- |
| [x86sim-pidns-tmp-fix.patch](./x86sim-pidns-tmp-fix.patch) | `x86sim/x86sim#843`, fixed by `#844` + `#851` | **Shipped upstream in `v0.19.1`** (archived for `<= v0.19.0`) | `iosmux` auto-detects `x86sim --version`: disables shared JIT/AOT autosave on `< 0.19.1` (fail-safe on unknown/prerelease) and re-enables live autosave on `>= 0.19.1`. |
| [dynarmic-pidns-tmp-fix.patch](./dynarmic-pidns-tmp-fix.patch) | `x86sim/x86sim#843`, fixed by `x86sim/dynarmic#19` + `x86sim#851` | **Shipped upstream in `v0.19.1`** (archived for `<= v0.19.0`) | Same version-aware auto-detection above; no manual patch needed on `v0.19.1+`. |
| [x86sim-jetsam-cgroupv2.patch](./x86sim-jetsam-cgroupv2.patch) | Track 2 `jetsam.rs`: dead mark pruning landed on `main` in [x86sim/x86sim#859](https://github.com/x86sim/x86sim/pull/859); full follow-up (live-PID-scoped marks, 4 KiB `/proc` + namespace cache, `FULL_EVERY = 300s`, cgroup v2 `POLLPRI`/`inotify` backoff) open in [x86sim/x86sim#862](https://github.com/x86sim/x86sim/pull/862) | **Unreleased in `v0.19.1`** (`#859` merged post-`v0.19.1`; `#862` open; note `v0.19.0` `#771` fixed Darling `wl_post_event` zombie reaping, *not* `jetsam.rs`) | **Kept active on `<= v0.19.1`.** `iosmux` keeps symlink-safe stale mark GC (`prune_stale_jetsam_marks_for_state` in Rust and `pruneStaleJetsamMarks` in `cf-do-fleet` `node-agent`). |
