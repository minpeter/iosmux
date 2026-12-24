# Upstream `x86sim` / `dynarmic` Patch Status Ledger

`iosmux` is strictly MIT-licensed and never links, distributes, or vendors upstream `x86sim` or `dynarmic` source code or patches. This ledger tracks upstream issues and PRs relevant to running Linux `x86_64` iOS simulator fleets with `iosmux`.

## Status as of `x86sim v0.19.1`

| Topic | Upstream Issue / PR | Status in `x86sim v0.19.1` | Runtime Handling in `iosmux` |
| :--- | :--- | :--- | :--- |
| PID-namespace `/tmp` shared JIT/AOT autosave fix (`x86sim`) | [x86sim/x86sim#843](https://github.com/x86sim/x86sim/issues/843), fixed by [#844](https://github.com/x86sim/x86sim/pull/844) + [#851](https://github.com/x86sim/x86sim/pull/851) | **Shipped upstream in `v0.19.1`** | `iosmux` auto-detects `x86sim --version`: disables shared JIT/AOT autosave on `< 0.19.1` (fail-safe on unknown/prerelease) and re-enables live autosave on `>= 0.19.1`. |
| PID-namespace `/tmp` fix (`dynarmic`) | [x86sim/x86sim#843](https://github.com/x86sim/x86sim/issues/843), fixed by [x86sim/dynarmic#19](https://github.com/x86sim/dynarmic/pull/19) + [x86sim#851](https://github.com/x86sim/x86sim/pull/851) | **Shipped upstream in `v0.19.1`** | Covered automatically by the same version-aware detection; no manual patch needed on `v0.19.1+`. |
| `jetsam.rs` cgroup v2 memory pressure & stale mark GC | Dead mark pruning landed on `main` in [x86sim/x86sim#859](https://github.com/x86sim/x86sim/pull/859); follow-up (live-PID-scoped marks, bounded `/proc` + namespace cache, `FULL_EVERY = 300s`, cgroup v2 `POLLPRI`/`inotify` backoff) tracked in [x86sim/x86sim#862](https://github.com/x86sim/x86sim/pull/862) | **Unreleased in `v0.19.1`** (`#859` merged post-`v0.19.1`; `#862` open) | **Mitigated at runtime on `<= v0.19.1`.** `iosmux` runs symlink-safe stale mark GC (`prune_stale_jetsam_marks_for_state` in Rust and `pruneStaleJetsamMarks` in `cf-do-fleet` `node-agent`). |
