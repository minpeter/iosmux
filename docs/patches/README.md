# Upstream `x86sim` / `dynarmic` Patch Status Ledger

This directory stores reference patches produced during `iosmux` Linux x86_64 fleet profiling and stability engineering. `iosmux` remains strictly MIT-licensed and never links or vendors GPL/upstream binaries.

## Status as of `x86sim v0.19.1`

| Patch File | Upstream Issue / PR | Status in `x86sim v0.19.1` | Action in `iosmux` |
| :--- | :--- | :--- | :--- |
| [x86sim-pidns-tmp-fix.patch](./x86sim-pidns-tmp-fix.patch) | `x86sim/x86sim#843`, fixed by `#844` + `#851` | **Shipped upstream in `v0.19.1`** (archived for `<= v0.19.0`) | `iosmux` auto-detects `x86sim --version`: disables shared JIT/AOT autosave on `< 0.19.1` (fail-safe on unknown/prerelease) and re-enables live autosave on `>= 0.19.1`. |
| [dynarmic-pidns-tmp-fix.patch](./dynarmic-pidns-tmp-fix.patch) | `x86sim/x86sim#843`, fixed by `x86sim/dynarmic#19` + `x86sim#851` | **Shipped upstream in `v0.19.1`** (archived for `<= v0.19.0`) | Same version-aware auto-detection above; no manual patch needed on `v0.19.1+`. |
| [x86sim-jetsam-cgroupv2.patch](./x86sim-jetsam-cgroupv2.patch) | Track 2 `jetsam.rs` (`FULL_EVERY = 30.0`, unpruned `read_marks()`, fixed `POLL = 2.0`) | **Still open in `v0.19.1`** (note: `v0.19.0` `#771` fixed Darling `wl_post_event` zombie reaping, *not* `jetsam.rs` polling/mark accumulation) | **Kept active.** `iosmux` keeps symlink-safe stale mark GC (`prune_stale_jetsam_marks_for_state` in Rust and `pruneStaleJetsamMarks` in `cf-do-fleet` `node-agent`). |
