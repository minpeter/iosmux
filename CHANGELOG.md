# Changelog

All notable changes to `iosmux` are documented in this file.

## [0.18.0] — 2026-12-29

### Highlights — Observe Vision Efficiency & Coordinate Precision, Wait Diagnostics & Uncertain-Mutation Classification, Dynamic Per-Session Tool Groups, `SimDriver` Parity, `xccov` Coverage Parser (#20), and Async I/O & Probe Offloading

- **Observe Vision Efficiency & Coordinate Precision (`iosmux-core`, `iosmux-mcp`, #20)**:
  - Added screen-point `clip` cropping (`ScreenClipRect`, `crop_rgb_by_points`, `render_som_overlay_clipped`) before downscale/encoding on `iosmux_observe`.
  - Emits orientation-reconciled `ImageCoordinateMap` metadata in a separate trusted note block so `content[0]` preserves `<untrusted source="ax">` prompt-injection fencing.
  - Added SHA-256 screenshot deduplication with a bounded compaction ceiling (max 3 consecutive deduplicated frames or 5 minutes) plus empty-AX lock-screen hints, without poisoning baselines on failed clip/image calls.
- **Wait Diagnostics, Blind-Read Guard & Uncertain-Mutation Classification (`iosmux-mcp`, #20)**:
  - Hardened `iosmux_wait_for` so 0-node empty AX trees (`blind_reads`) never falsely satisfy `gone: true`, returning fenced/truncated `visible_sample`, `last_screen_identity`, and query length metadata (without echoing raw query strings) on timeout.
  - Added a task-local mutation dispatch phase marker so post-dispatch timeouts/drops on mutating tools return `retryable: false` + `input_may_have_applied: true` while pre-mutation failures and non-timeout label errors remain accurately classified.
- **Dynamic Per-Session Tool-Group Discovery (`iosmux-mcp`, #20)**:
  - Extended `iosmux_session` with `tool_groups` and `tool_groups_mode` (`get` | `add` | `remove` | `reset`) within static allowlist bounds, emitting `notifications/tools/list_changed` and advertising `capabilities.tools.listChanged: true` on stdio only.
- **`SimDriver` Parity & Universal AX Alert Handling (`iosmux-core`, `iosmux-driver-sim`, #20)**:
  - Added default AX-backed `handle_alert` on `IosDriver` with container-priority scoping, whole-word/phrase polarity matching, destructive-button guard checking button labels and alert title/body (including CJK tokens) unless `confirm_risky: true`, and prompt-injection fencing on returned alert text.
  - Implemented `SimDriver` `drag`, `hardware_action`, `set_locale`, `file_push`/`file_pull`, safe `record_video` (private `0700` dir, PID verification, watchdog cancellation), and metadata-preserving `clear_app_data`.
- **`xccov` Coverage Parser, Action Diff Parity & Schema Guard (`iosmux-core`, `iosmux-mcp`, #20)**:
  - Added `parse_xccov_report_json` and `xcresult_coverage_summary` supporting both object-root and `--only-targets` array-root `xcrun xccov view --report --json` payloads.
  - Added shared `settle`/`return_diff` support across `iosmux_tap`, `iosmux_type`, `iosmux_key`, and `iosmux_scroll`, plus CI cross-reference checks across all MCP tool descriptions.
- **Async Worker & Probe Offloading (`iosmux-mcp`, `iosmux-driver-fleet`, `iosmux-driver-x86sim`, `iosmux-host`, `iosmux-cli`)**:
  - Offloaded blocking file I/O and host probes from Tokio worker threads and extended the `x86sim` check cache with explicit invalidation.

## [0.17.2] — 2026-12-28

### Highlights — Fail-Closed SHM/FIFO/QA Hardening (#15), Control-Plane DoS & Zero-Trust Boundaries (#16), and Cross-Driver AX/SSH/QEMU/CF DO Guardrails (#18)

- **Fail-Closed Core Correctness, SIMFB SHM, FIFO Leases & QA Parsing (`iosmux-core`, `iosmux-driver-x86sim`, `iosmux-driver-sim`, `iosmux-driver-usb`, `iosmux-cli`, #15)**:
  - Hardened `simfb` SHM reads with Unix `O_NOFOLLOW`, `F_SEAL_SHRINK`/`fstat` truncation & unlink eviction, `IOSMUX_SIMFB_SAFE_PREAD=1` mmap-free `pread(2)` mode across capture/wait/profile, `OFF_HELD` re-validation, `FLAG_SEQLOCK_ODD_EVEN` support, multi-slot `OFF_LATEST` handling, and fail-closed `simfb_shm_stalled` reporting.
  - Hardened FIFO lease queueing with atomic rename ticket creation and a 2-second grace window using conservative wildcard-blocking placeholders so settling tickets cannot be bypassed.
  - Removed silent false-positive fallbacks across `UsbDriver` (`wait_still`, `set_condition`, post-recovery probe before clearing circuit breaker), `SimDriver` (`set_condition` unsupported network profiles, blank `bundle_id` privacy reset guard, `axe serve` idempotency/reaping), and `X86SimDriver` (`Reset` error propagation, `--stdin` fallback).
  - Added `xcresulttool` JSON and Xcode 16+ Swift Testing stdout parsing (failing closed when `tests_run == 0`), unique per-run `.xcresult` paths, and a race-free POSIX `xctest` cleanup trap (`_iosmux_cleanup`, per-signal `129`/`130`/`143` exit codes, no caller process-group `-$$`).
- **Control-Plane DoS Limits, Zero-Trust Parsers & Secret/Prompt Boundaries (`iosmux-cli`, `iosmux-mcp`, `iosmux-core`, #16)**:
  - Hardened Mission Control UI HTTP/MJPEG handling with `400` rejection on truncated requests, 2s MJPEG write timeouts, per-`(device_id, max_width, quality, fps)` `watch` frame coalescing, unbiased `select!`, and immediate disconnect on unexpected client payloads.
  - Hardened Streamable HTTP MCP with 15s response write timeouts, strict chunked framing (rejecting HTTP/1.0 chunked), bounded task registry eviction, and end-to-end `scheme://host[:port]` preservation in `normalize_allowed_hosts`.
  - Capped Mach-O fat binary inspection at depth 1 (blocking nested `FAT_MAGIC`/`FAT_MAGIC_64` DoS), added fail-closed ZIP Central Directory validation (`validate_zip_entries_safe`) and tail-seeking `validate_zip_file_safe(path)` for large `.ipa` archives.
  - Extended secret redaction across `@eN@<rev>` refs, full selector syntaxes, `fill_form` `secret: true`, multi-space/tab `Bearer` headers, descending-length secret scrubbing, and `shell.rs` error redaction.
- **Cross-Driver AX/Geometry Parity, SSH/QEMU Fencing & CF DO Fleet Guardrails (`iosmux-core`, `iosmux-driver-sim`, `iosmux-driver-usb`, `iosmux-host`, `infra/cf-do-fleet`, #18)**:
  - Added quantized `(qw, qh)` and `activation_point` to `AxSnapshot::compute_rev()`, generation-pinned `@eN@<rev>` `STALE_REF` validation, modal/non-occluded hit-test priority, Liquid Glass occlusion with toolbar/tabbar subtree exemption, USB `lock_transition_mu`/`drag(hold_ms)`/lazy `edge_swipe` AX, and Maestro `tapOn`/`longPressOn` point/ratio parity.
  - Added `SshControlLane` multiplexing separation, boot-ID-checked monotonic `remote_lock` expiration, async `terminate_local_pid` with per-service locks and `(pid, started_at)` identity-checked registry commits, and QEMU PID process-name verification in `iosmux-host`.
  - Hardened `infra/cf-do-fleet` (`burst-container.ts` `safeCloseWs` reserved close-code guard, `Sec-WebSocket-Protocol`/`Extensions` forwarding, inactivity timeout throttling & failed-wake `fenceToken` tombstoning; `node-agent` in-flight `.ipa` upload byte caps with immediate `413 PAYLOAD_TOO_LARGE`).

## [0.17.1] — 2026-12-27

### Highlights — Ad-Hoc Multi-Simulator Targets, Launch Options & `trust_cert` Parity, Guarded `iosmux run`, and `paron` Cold/Warm Cache Preflight (#13)

- **Ad-Hoc Simulator Targeting (`sim:<host>:<udid>[@iphone|@ipad|@watch|@vision|@tv|@duo]`, `iosmux-core`, `iosmux-cli`, `iosmux-mcp`, #13)**:
  - Added `parse_adhoc_sim_target` and `IosmuxConfig::resolve_device`, allowing CLI commands (`exec`, `run`, `matrix`, `crawl`, `trace`, `shrink`, `xctest`, `stream`, `bench`, `serve`, `dev`, `lease`) and MCP tools (`iosmux_session`, `iosmux_exec`, `iosmux_flow`, `iosmux_dev`, `iosmux_service`) to address arbitrary simulator UDIDs on any configured `[hosts.<name>]` without hardcoding every UDID in `iosmux.local.toml`.
  - Inherits host/backend defaults while clearing pinned `stream_port` values, bounds the MCP ad-hoc driver cache (128 entries), and refuses to resurrect `enabled = false` configured devices.
- **Launch Arguments, Env Vars & `trust_cert` Parity Across CLI, MCP & Declarative Flows (`iosmux-core`, `iosmux-cli`, `iosmux-mcp`, #13)**:
  - Added repeatable `--arg` (supporting hyphenated flags like `-AppleLanguages`), `--env KEY=VALUE` (reporting `env_keys` only in JSON output), and `--terminate-existing` to `iosmux exec <device> open <bundle_id>`.
  - Exposed `"trust_cert"` and `open` launch parameters (`launch_args`, `env`, `terminate_existing`) on `iosmux_exec` without adding any new MCP tools (keeping `--profile agent` at 15 tools / `--profile full` at 49 tools).
  - Extended declarative `FlowStep` (`iosmux run` / `iosmux_flow`) with `prepare`, `install`, `trust_cert`, `open` (`args`/`env`/`terminate_existing`), `park`, and `stop` ops, auto-injected `${device_id}` / `${device_id_safe}` (`sanitize_device_id_for_path`), and auto-created parent directories for `screenshot` outputs.
- **2-Phase Host Guard & Auto-Lease Enforcement on `iosmux run` (`iosmux-cli`, #13)**:
  - Added `--wait-lease <secs>` to `iosmux run`, deduplicated multi-device target IDs (`run`/`matrix`), and routed each target through `HostPhaseManager` Phase B crawl permits (`max_concurrent_sims` + Phase A build isolation), session-scoped auto-leases, and `LeaseHeartbeatGuard`.
- **Linux `paron` Cold/Warm Cache Preflight & Docs Fix (`iosmux-core`, `README.md`, `CHANGELOG.md`, #13)**:
  - Extended `ParonReadiness` with `cache_dir` and `cache_warm` (`detect_paron_readiness_with_cache` probing `$XDG_CACHE_HOME/paron` or `~/.cache/paron`) so `iosmux doctor --preflight` explicitly distinguishes `cache: warm` from `cache: cold (first build warms Swift macros & SDK PCMs ~3-5m)`, and fixed `paron` links to `https://github.com/matinzd/paron`.

## [0.17.0] — 2026-12-27

### Highlights — Linux-First `paron` Fast Path (#9), Rust Single-SSOT Consolidation (#10), Release Binary & MCP Efficiency Overhaul (#11), and Host Disk Headroom Guard

- **Linux-First `paron` Build Fast Path with Automatic `xcodebuild` Fallback (`iosmux-core`, `iosmux-cli`, `iosmux-mcp`, #9)**:
  - Integrated [`paron`](https://github.com/matinzd/paron) as the default Linux-first iOS Simulator build backend (`--build-backend auto|paron|xcodebuild`, `iosmux_dev`) when targeting ARM64 `x86sim` lanes with `iphonesimulator`, transparently falling back to remote Mac `xcodebuild` when unavailable or incompatible.
  - Added `paron` SDK/toolchain readiness detection to `iosmux doctor --preflight` and `iosmux ecosystem`.
- **Host Writable Disk Headroom Guard (`HostConfig::min_free_disk_gb`, `iosmux-core`, `iosmux-driver-sim`, `iosmux-cli`, `iosmux-mcp`)**:
  - Added POSIX `df -Pk "${HOME:-/}"` disk headroom probing (`POSIX_DISK_PROBE_SHELL`, `parse_df_disk_probe`, `evaluate_disk_gate`, default `min_free_disk_gb = 5` GiB, `0` disables) measuring macOS `/System/Volumes/Data` rather than the sealed `/` system snapshot.
  - Wired fail-fast disk headroom gates into remote `xcodebuild` (`iosmux dev`), `iosmux archive`, `iosmux build` / `iosmux_build`, `SimDriver::prepare`, and `EphemeralSimPool::checkout` (with soft eviction of oldest `WarmIdle` clones before rejecting), plus `disk_free` telemetry and `[low host disk]` `Degraded` surfacing in `iosmux doctor`, `iosmux host list --json`, and `/api/overview`.
- **Release Binary Size, MCP `tools/list` Cache & Runtime Efficiency (`Cargo.toml`, `iosmux-mcp`, `iosmux-cli`, `iosmux-driver-*`, #11)**:
  - Enabled `[profile.release]` (`strip = "symbols"`, `lto = "thin"`, `codegen-units = 1`, `panic = "abort"`), cutting the Linux x86_64 release binary by ~48% (`35.08 MiB` → `18.35 MiB`).
  - Cached pre-serialized canonical `tools/list` JSON per `(profile, tool_groups)` in `iosmux-mcp` (**7.83×** faster 500-call CPU) and switched stdio MCP to a lightweight single-worker Tokio runtime (**-37% PSS** across 12 idle sessions).
  - Offloaded blocking `x86sim`/`sim` I/O, deduplicated AX tree finalization, coalesced app label & `darlingserver` `/proc` scans, cached USB daemon socket discovery off-thread, and async-ified farm filesystem checks.
- **Rust Single-SSOT Architecture & Maintenance Hygiene (#10, `web/`)**:
  - Permanently froze the experimental Blood `0.0.22` port at tag `v0.16.0` (`2d3fa4f`), removing dual-language maintenance overhead from `main` while recording invariants in `AGENTS.md`.
  - Upgraded `web/` `vitest` to `^4.1.12` (resolving all 5 Dependabot advisories in `web/package-lock.json` with zero production bundle impact) and stopped emitting deprecated `simfb_copy_threads` in `iosmux init` and `iosmux.example.toml`.

## [0.16.0] — 2026-12-26

### Highlights — React + Tailwind Mission Control UI, End-to-End Runtime Performance Overhaul, USB Socket Auto-Discovery & Parallel Blood 0.0.22 Workspace (#8)

- **Mission Control Web UI React + Tailwind Migration (`web/`, `iosmux-cli`)**:
  - Migrated the embedded Mission Control UI to a modular React 19 + TypeScript + Tailwind v4 single-file Vite bundle (`crates/iosmux-cli/assets/index.html`) with URL-persisted state (`nuqs`), `@tanstack/react-query`, structural loading skeletons, true-proportion Apple hardware mockups (titanium device frames, Dark Mode lighting), Live MJPEG palette polish, bottom-right brand footer, RFC 9110 gzip negotiation + `ETag`/`304`, and `/favicon.ico` `204`.
- **UI, MCP & Driver Performance & Concurrency Optimizations (`iosmux-cli`, `iosmux-mcp`, `iosmux-driver-sim`, `iosmux-driver-usb`, `iosmux-driver-x86sim`, `iosmux-core`)**:
  - **Singleflight Coalescing & SWR**: Added singleflight coalescing for `/api/devices/:id/screen.jpg`, `/api/devices/:id/ax` (shared with `point_dims` warmup), and remote sim host health probes (`3s` positive / `2s` negative TTL, `300s`/`30s` split static sim host probe cache), plus unbounded SWR overview cache with serialized ecosystem refresh and transient timeout grace.
  - **Zero-Reencode Hardware JPEG Passthrough & Async Image Offloading**: Streamed raw binary SSH screenshots (fixing BSD `mktemp` races), added zero-reencode hardware JPEG passthrough (`screenshot_jpeg`) for UI and unannotated MCP frames, eliminated `axe serve` AX JSON double-serialization round-trips, offloaded async vision/QA/MCP image pipelines to `spawn_blocking`, added dynamic gzip (`>= 1024 B`, `Vary: Accept-Encoding`) for `/api/overview` & `/api/devices/:id/ax`, parallelized local/SSH ecosystem probing with single-split `PATH`, and switched dark matrix SoM cells to zero-clone in-place rendering.
  - **Fast-Fail & State Guards**: Prechecked `device.plist` `SimDeviceState` before `simctl`/SSH/`axe serve` UI ops, fast-failed missing `x86sim` SIMFB rings, mapped parked `x86sim`/`sim` and lease-lock errors to HTTP `409 Conflict`, and preflighted MJPEG streams before switching to multipart framing.
- **Physical USB Socket Auto-Discovery & Direct Daemon RPC (`iosmux-driver-usb`)**:
  - Auto-discovered per-UDID `agent-iphone` `daemon.sock` and userspace `usbmuxd.sock`, and switched `UsbDriver::health_check` and `tap_target` to direct daemon RPCs (`status`, `read -> act`) to eliminate redundant ping RTTs.
- **Parallel Blood 0.0.22 Workspace Port (#8)**:
  - Added a complete 13-package native Blood 0.0.22 port (`workspace.blood`, `packages/**`, `scripts/sync_blood_ui_assets.py`) alongside the Rust workspace (zero changes to `crates/**` or `web/**`) with 100% feature parity verified via side-by-side parity (`40/40`) and concurrency (`10/10`) suites.
- **Cross-Platform CI & Release Hardening (`.github/workflows/ci.yml`, `iosmux-core`, `iosmux-driver-x86sim`)**:
  - Gated Linux-only inotify imports in `iosmux-driver-x86sim` and kept Unix socket test paths under macOS `SUN_LEN`, replaced fixed-sleep assertions in `remote_lock` heartbeat tests with bounded polling to eliminate macOS CI flakes, and added automated `Cargo.toml` / `server.json` / Blood version-parity verification to CI.

## [0.15.0] — 2026-12-25

### Highlights — Ecosystem Catch-Up, Dual-Transport `VphoneDriver`, MCP `2026-07-28`, Warm Clone Pools & Native MJPEG Mission Control

- **Dual-Transport `VphoneDriver` (`iosmux-driver-vphone`, `iosmux-core`)**:
  - Split `VphoneDriver` into verified transports: **macOS `Lakr233/vphone-cli` v3.4.x** (`vphone.sock` async JSON-line client + live `display.geometry` viewport scaling + `input.type` RPC + `vphone-launchpad-cli` fallback) and **Linux `YahiaAngelo/vphone-linux` + QEMU QMP** (`vphone` CLI + `qmp.rs`).
  - Added optional `DeviceConfig::vphone_transport` and `vphone_socket` overrides, eliminating hardcoded `448x932` geometry assumptions on Duo/iPad/Watch/Vision targets.
- **MCP `2026-07-28` Dual-Mode Protocol & `simbox v0.5.0` (`iosmux-mcp`, `iosmux-core`, `iosmux-cli`)**:
  - Added dual-mode MCP `2026-07-28` alongside `2025-11-25`: zero-handshake `server/discover`, stateless per-request `_meta` (`io.modelcontextprotocol/protocolVersion`, `clientCapabilities`, `logLevel`) on stdio and Streamable HTTP (`POST /mcp` with ephemeral per-request session cleanup), `resultType: "complete"` envelope, and bounded async `tasks/*` (`get`, `list`, `cancel`, `update`, `result`) while keeping `McpProfile::Agent` at **18,490 bytes** (well below the 32 KiB budget).
  - Upgraded `simbox` integration to `v0.5.0` (removed invalid `--out` from `snap`/`fork`, injected `SIMBOX_X86SIM_TAG`, added `chaos`, `equiv`, `shrink`, `bisect`, `recover-staging`, `play`, `driver`, and `verify --before/--spec-sha256`).
- **Native Multipart MJPEG Live Stream, Mission Control UI Wiring & `serve-sim` Guard (`iosmux-cli`)**:
  - Added `GET /api/devices/:id/stream.mjpeg` (`multipart/x-mixed-replace; boundary=iosmuxframe`, `?fps=1..15`, `?quality=30..90`, `?max_width=240..1440`, capped concurrent streams, clean abort on disconnect) and exposed `mjpeg_url` / `serve_sim_supported` in `/api/overview` across `x86sim`, `sim`, `usb`, and `vphone`.
  - Wired a minimalist **Live** (`L`) toggle + progressive-disclosure FPS selector (`3`/`6`/`10`/`15 fps`) into the redesigned Mission Control UI with seamless crosshair click-to-tap, automatic socket teardown on toggle-off / device switch / `visibilitychange` / `beforeunload`, and UI + API `serve-sim` Apple Silicon guards (`is_serve_sim_supported`) so `x86_64` `macbox` and Linux devices never blindly invoke arm64-only binaries.
- **Simulator, Warm Clone Pool & `simslim v0.19.0` Upgrades (`iosmux-driver-sim`, `iosmux-core`)**:
  - Fixed `SimBackend::Baguette` to `v0.6.1` CLI syntax (`launch --udid --bundle-id`, `describe-ui`, `tap`/`swipe`/`type`/`key`/`press`, `screenshot --output`, `interface appearance`, stdout `{"ok":false}` exit-3 parsing) + persistent `baguette input --udid` NDJSON helpers; fixed `AXe v2.3.0` `axe settings set --appearance`; added `agent-device open --no-snapshot`.
  - Upgraded `SimDriver` for `simslim v0.19.0` (`--no-reboot` / pre-boot `--no-boot`, `SIMSLIM_BOOT_TIMEOUT`, `HostConfig::simslim_profile`, `simslim auto report --json`), fixed daemon signature mappings (`push`→`store`, `maps`→`apps`, `location`→`None`, `linkd`→`widgets`), and upgraded iOS 27+ dyld cache & `FB25870208` `sharedCacheUnshared` detection.
  - Added `simslim clone` CoW (with `simctl clone` fallback), `min_free_ram_pct` pre-boot admission gate with soft warm-slot eviction, and a **Warm Ephemeral Clone Pool** (`HostConfig::warm_idle_secs`, `--app-affinity`, `evict-warm`).
- **`x86Sim v0.20.0`, USB Strict Lock Default, `rxc` Signing, `mitmproxy v12.3.2` & Fleet/Host Upgrades (`iosmux-core`, `iosmux-driver-x86sim`, `iosmux-driver-usb`, `iosmux-farm`, `iosmux-host`, `infra/cf-do-fleet`)**:
  - Updated `x86sim` hygiene to `v0.20.0` (recommended min `0.20.0`, legacy-only `SIMFB_COPY_THREADS`, `"kind": "retail"` guard, `record_video` `frames`/`lost_frames`, CF Containers 8 vCPU / 24576 MiB / 40000 MB limits, 20 GB snapshot guard, and 30-day TTL audit/keep-alive/prune).
  - Defaulted `DeviceConfig::bridge_control_lock` to `true` on USB devices for `agent-iphone >= 0.4.33` strict lock policy, added pure-Rust `rxc` signing (`--backend rxc`) & `rxc devicectl` install fallback, added `mitmproxy >= 12.3.1` CVE warning + `--hardump` / `--http3`/`--no-http3` + chaos fault injection, fixed `PreviewAction::XcodeMcp` (`--action render|status|info`, exit-3 hint, `XcodeMCPKit`) & `Tapflow` default port `4000`, added `simless v0.8.0` Kitless auto-init, and upgraded `pymobiledevice3 v11.83.2`, `GeoPort` (superseding discontinued `Reloc`), `openai/tart 2.43.0 --vsock-socket`, `trycua/cua` `lume-v0.11.5`, and [docs/ECOSYSTEM-MAP.md](docs/ECOSYSTEM-MAP.md).

## [0.14.0] — 2026-12-25

### Highlights — Bidirectional `agent-iphone` Control Lock Bridge, CLI `--wait-lease`, MCP Idle Lease Reaper & Reverse-Proxy UI

- **Bidirectional `agent-iphone` `control_lock` Bridge (`iosmux-core`, `iosmux-driver-usb`)**:
  - Wired `IosDriver` lease lifecycle hooks (`on_lease_acquired`, `on_lease_renewed`, `on_lease_released`) directly through `ResilientDriver` (bypassing circuit-breaker gating so external locks never leak) into `UsbDriver`'s `agent-iphone` `control_lock` with `session_key` propagation on both daemon IPC (including `read`/`phone_read`/`clipboard_get`/`alert_status`) and CLI fallback (honoring `IOSMUX_LEASE_OWNER` on same-owner read-only commands).
  - Mapped `CONTROL_LOCKED`, `CONTROL_BUSY`, and `DEVICE_ESTOPPED` cleanly to `IosmuxError::PhaseViolation` (and MCP `Conflict` / `PreconditionFailed`) with automatic `iosmux` lease rollback on external lock conflicts.
- **Fair CLI Lease Queuing & MCP Idle Lease Reaper (`iosmux-cli`, `iosmux-mcp`)**:
  - Added global `--wait-lease <SECS>` to `iosmux exec` so CLI callers wait in the fair FIFO lease queue instead of failing immediately on contention.
  - Added idle auto-lease release reaping (`IOSMUX_MCP_IDLE_LEASE_SECS`, default `180s`) for stdio and Streamable HTTP MCP sessions so idle agent threads release held device leases (and bridged USB `control_lock`s) while preserving session defaults and transparently re-acquiring on the next call.
- **Remote Simulator, SSH Multiplexing & `simslim` Hardening (`iosmux-driver-sim`, `iosmux-core`, `iosmux-host`, `iosmux-farm`)**:
  - Resolved `axe` simulator `front_bundle_id` from root `AXApplication` labels (system apps, SpringBoard, and lazily cached `simctl listapps`) with bounded transient retry for empty/1-node post-open AX trees.
  - Split `SimBackend::SimUse` from `Baguette` using native `--device` flags and `/data/entries` / `appPackage` JSON parsing, piped `axe serve` stderr into a bounded tail, and stopped classifying device-state or SSH transport errors as missing backends.
  - Unified SSH `ControlMaster=auto` multiplexing (`ConnectTimeout=15s`, `ControlPersist=120s`, keepalives) across remote lock, sim driver, host, farm, sessions, devloop, ship, and ops, with bounded transient SSH retry + stale ControlMaster socket reset.
  - Added `$HOME/go/bin` to remote simulator `PATH` for non-login `simslim` discovery, skipped destructive `simslim` reboots on already-slimmed booted sims, and raised `prepare` timeout to `240s`.
- **Reverse-Proxy UI Support (`iosmux-cli`, `iosmux-core`)**:
  - Added `--allowed-host` reverse-proxy Host/Origin allowlisting and an unauthenticated `/healthz` liveness endpoint to `iosmux ui`.

## [0.13.0] — 2026-12-24

### Highlights — Security/Locking Hardening, Slimmer MCP/CLI Surfaces & Full-Stack Modularization (#7)

- **Core, Locking, Path Safety & Preflight Hardening (`iosmux-core`, `iosmux-host`, `iosmux-farm`, `iosmux-qa`)**:
  - Unified shell escaping (`shell_escape`), SSH host validation (`validate_ssh_host`), and secret scrubbing (`sanitize_json_value`) as a single source of truth in `iosmux-core` and deduplicated across drivers, host, and farm crates.
  - Hardened atomic JSON writes (`0o700`/`0o600`), symlink-safe lock/lease path handling, and `#[cfg(target_os = "linux")]` preflight guards for clean macOS builds.
- **MCP Surface Slimming & Validation Hardening (`iosmux-mcp`)**:
  - Removed the dead `compiler.rs` module (~1,218 LOC) and tightened all 49 tool schemas/descriptions, trimming the `tools/list` payload by >45% while preserving strict Layer-4 runtime validation.
  - Guarded `iosmux_preview` port arithmetic against overflow (`<= 65435` + `checked_add`), hardened recursive secret redaction in recorded tool calls, and split the monolithic `lib.rs` into focused handler/session/transport modules.
- **CLI Subcommand Consolidation, `iosmux report` Auto-Detection & Modularization (`iosmux-cli`)**:
  - Consolidated `x86sim`-specific management subcommands under `iosmux x86sim <device|saved|runtime|pair|pool>`, moved `size` under `iosmux artifact size`, and removed the unused `argent` alias (`47 -> 41` top-level subcommands).
  - Upgraded `iosmux report` to use `iosmux_core::render_report_auto()` so multi-device `iosmux run --json` outputs render cleanly with explicit kind detection instead of falling back to `unknown`.
  - Split `iosmux-cli` command handlers, `iosmux ui` web mission control, and driver implementations (`iosmux-driver-sim`, `iosmux-driver-x86sim`, `iosmux-driver-usb`, `iosmux-driver-fleet`, `iosmux-driver-vphone`) into modular files and fixed live QA issues across drivers.
- **Hybrid CF DO Fleet Modularization, Rust↔TS Wire Contract & Node 22 Hardening (`infra/cf-do-fleet/`)**:
  - Removed the ~430 LOC echo-only WebSocket server in `node-agent` (replacing it with immediate `426 Upgrade Required` rejection), decomposed `node-agent` and the Cloudflare Worker into focused modules (`routes.ts`, `proc-telemetry.ts`, `simfb.ts`, `x86sim-cli.ts`, `coordinator-do.ts`, `auth-ssrf.ts`), and added cross-language `contract-fixtures.json` wire-contract tests verified by both Rust and TypeScript.
  - Fixed Node 22 shutdown & timer lifecycle issues (`Connection: close` on 413 JSON responses, `server.closeIdleConnections()` in `agent.close()`, and ref-safe active request timeouts in `coordinator-do.ts` / `burst-container.ts`) and added `tsc --noEmit` to CI.

## [0.12.1] — 2026-12-24

### Highlights — Host/Kernel/Toolchain Preflight Diagnostics, Orphan/Stuck `x86sim` Scope Detection & `zsign` Auto-Fix

- **Host, Kernel, Runtime-Drift & Toolchain Preflight Engine (`iosmux-core::preflight`)**:
  - Added fast, zero-network local preflight checks surfaced automatically in `iosmux doctor` (CLI + `--json`) and MCP (`iosmux_doctor`, `iosmux_devices(action="doctor")`), plus `iosmux doctor --preflight` (<0.5s local-only mode) and `iosmux doctor --strict` (non-zero CI exit on required failures or unavailable enabled devices).
  - Audits Linux RAM headroom (`>= 15%`), `fs.inotify.max_user_instances` (`>= 4096`), `fs.inotify.max_user_watches` (`>= 65536`), `/dev/udmabuf` rw access, `zram` compressed swap, `/dev/kvm` rw access, installed `x86sim` version (`>= 0.19.1`), and running `x86sim serve`/`ctl boot` process version drift via `/proc`.
  - Scans Linux systemd user cgroup v2 `x86sim.slice` (`x86sim-<pid>.scope`) to detect orphan leftover scopes (stray non-runtime processes such as `sleep`) and stuck-starting scopes alive `>= 10m` without guest `launchd_sim`/`SpringBoard`/`Carousel`/`PineBoard`, emitting exact `systemctl --user stop` remediation hints.
  - Audits config- & OS-aware local toolchain binaries (`zsign`, `xtool`, `agent-iphone`, `pymobiledevice3`, `ssh`, `rsync`, `docker`, `vphone-cli`, `simbox`, `mitmdump`, `ios_webkit_debug_proxy`) with clear `impact` and `fix` instructions.
- **Enhanced `iosmux doctor --fix` & SHA-256 Verified `zsign` Auto-Install (`iosmux-core::ecosystem`)**:
  - Upgraded `zsign` in `plan_ecosystem_installs()` from manual build hint to auto-installable SHA-256-verified official `zhlynn/zsign` GitHub release tarballs (`zsign-linux-musl-static.tar.gz`, `zsign-linux-aarch64.tar.gz`, `zsign-macos-arm64.tar.gz`) into `~/.local/bin/zsign`.
  - Surfaced `host_fix_plan` (`HostRemediationAction`) alongside missing tool plans in `iosmux doctor --fix` so manual kernel/runtime remediations are visible without ever auto-mutating host sysctls or running simulators under `--apply`.

## [0.12.0] — 2026-12-24

### Highlights — Parallel Agent Concurrency Isolation, Streamable HTTP MCP & `x86Sim v0.19.1` Catch-Up

- **Parallel Agent Concurrency Isolation, Remote Mac Locks & Ephemeral Simulator Clones (#5)**:
  - **Authoritative Local & Remote Mac Host Locks**: Made `HostPhaseManager` fail-closed with bounded timeouts, holder metadata, `iosmux lock status|break`, and cross-process slot locking. Added SSH-backed remote macOS locking (`remote_lock`) with monotonic renewal deadlines, canonical host keys, remote-clock TTL reaping, and heartbeats so multiple Linux clients coordinate cleanly against shared Mac build hosts. Added a dedicated `Upload` lock phase for TestFlight `altool`, first-class `iosmux archive` under Phase A, fenced USB lease enforcement (`renew_fenced`) in `ship`, `rsync --delete` inside the build lock with per-session build caches, and full Phase B + lease wiring across `xctest`, `exec`, and `dev`.
  - **Crash- & Stall-Proof Leases with Fencing**: Recorded structured `pid`, `host`, `proc_start_ticks`, and monotonic `fencing_token` per lease; rejected Linux zombies and PID reuse via `/proc/<pid>/stat`; added progress-gated `LeaseHeartbeatGuard` renewal + atomic `release_if_fencing_matches`; and separated natural idle expiry from forced-release tombstones.
  - **Lease-Aware Routing, FIFO Wait Queuing & Ephemeral `simctl clone` Pools**: Made `TaskRouter` skip devices leased by other owners with caller affinity, added file-backed FIFO queuing (`--wait-secs`) with dead-waiter cleanup, and added APFS Copy-on-Write `xcrun simctl clone` ephemeral simulator pools (`iosmux ephemeral`, `iosmux dev --ephemeral-host`, MCP `iosmux_pool`) with workstation-scoped orphan GC.
  - **Isolated MCP Sessions & Streamable HTTP Transport (`iosmux mcp --http`)**: Split MCP server state into per-session `SessionRegistry` entries with generation-scoped owners, graceful drain + atomic recording sealing, centralized auto-lease + per-device serialization across all 49 tools, strict session-ID conflict rejection, and a fail-closed Streamable HTTP MCP transport with Bearer auth, `Mcp-Session-Id`, `Origin`/`Host` validation, connection caps, and automatic lease release on `DELETE /mcp` or idle eviction.
- **`x86Sim v0.19.0` / `v0.19.1` Catch-Up & Version-Aware `#843` JIT/AOT Guard (#6)**:
  - **Auto-Gated Live JIT/AOT Caching (`iosmux-core::x86sim_version`, `iosmux-driver-x86sim`, `simbox`, `infra/cf-do-fleet/node-agent`)**: Changed `disable_shared_jitcache_autosave` to `Option<bool>` (`None` default probes `x86sim --version` with caching): keeps the fail-safe `#843` guard active on `< 0.19.1`, prereleases, or unknown versions, and automatically re-enables live JIT/AOT caching on `>= 0.19.1` where upstream `#844` + `dynarmic#19` + `#851` shipped. Explicit `true`/`false` overrides and env vars always win.
  - **Raw Launcher Version Injection (`#812`)**: Injects `X86SIM_APP` and `X86SIM_VERSION` when invoking the extracted raw launcher directly so `--version` reports clean semver.
  - **CF Containers Burst Runtime & Upstream Patch Tracking**: Updated burst container defaults and tuning docs for `x86Sim v0.19.1` (`#775` lavapipe fallback, `#850` fuller first AOT image, `#825` 400 MB/s per-phone I/O cap), archived the merged PID-ns patches, and linked upstream jetsam follow-ups (`x86sim/x86sim#859`, `x86sim/x86sim#862`) while keeping stale mark GC active on `<= v0.19.1`.

## [0.11.0] — 2026-12-23

### Highlights — Pre-Merge `x86sim#843` JIT Cache Safety Guard, CF Containers Burst Runtime & 200× Fleet Performance

- **Pre-Merge Shared JIT Cache Corruption Guard (`x86sim/x86sim#843`) & Host Capacity Diagnostics**:
  - Added `DeviceConfig::disable_shared_jitcache_autosave` (default `true`, opt-out via `iosmux.toml` or explicit `X86SIM_A64_JITCACHE_AUTOSAVE` / `X86SIM_A64_AOT_LIVE` env overrides) in `iosmux-core`, `iosmux-driver-x86sim`, `simbox_exec`, and `infra/cf-do-fleet` bare-metal `node-agent` (multi-slot default). Prevents cross-PID-namespace `.tmp.<getpid()>` shared cache corruption (`launchd_sim killed by signal 5`) on unpatched `x86sim` hosts while keeping read-only `.aot`/`.bin` cache loads at full speed.
  - Added a non-blocking Linux `fs.inotify.max_user_instances` (`< 4096`) advisory warning to `X86SimDriver::health()` surfacing the ~17–20 device host kernel cap (`sysctl -w fs.inotify.max_user_instances=8192`).
  - Archived verified upstream root-cause patches (`docs/patches/x86sim-pidns-tmp-fix.patch`, `docs/patches/dynarmic-pidns-tmp-fix.patch`; filed upstream as `x86sim/x86sim#844` + `x86sim/dynarmic#19`).
- **Cloudflare Containers `x86sim` SquashFS + R2 + Incremental Snapshot Burst Runtime (`infra/cf-do-fleet/`)**:
  - Integrated read-only R2 runtime streaming (`R2Gateway`), SHA-256-verified HTTP/1.1 keep-alive + `posix_fallocate` hydration (`hydrate-r2.py`, 5.76× faster loopback throughput), SquashFS `-b 128K` zstd-15 (7.2× lower single-block fault cost, optional `lz4-hc -b 64K` at 30.7×), `threads=multi-percpu` mount + loop readahead, incremental container snapshots, and optional EPYC native AOT pre-warming (`--aot-budget-mb`).
- **O(1) Fleet Scheduler, 65×–747× Faster `/proc` Scan & Zero-Copy SIMFB SHM Capture (`infra/cf-do-fleet/`)**:
  - Upgraded `FleetScheduler` with symmetric `NodeSlotIndex`, indexed binary min-heap, and O(nodes) incremental `getStatus()` (at 3,000-slot scale: `reapExpired` 1,576.7×, `acquire` 768.9×, `renew` 430.5×, full lifecycle 443.9× faster).
  - Replaced O(all-PIDs) `smaps_rollup` scanning in `node-agent` with cgroup v2 `x86sim.slice` discovery + `VmRSS`/`VmSwap` upper-bound short-circuit + 30s rollup cache (65×–747× faster live `/proc` scan).
  - Added zero-dependency SIMFB SHM zero-copy PNG screenshot & `wait-still` capture in `node-agent` (`X-Iosmux-Capture-Source: simfb-shm`, ~27.9 ms idle with 0 CLI spawns and seamless CLI fallback).

## [0.10.0] — 2026-12-23

### Highlights — Remote Hybrid Fleet Driver, `x86sim` Scale Hardening & MCP Catalog Slimming

- **Remote Hybrid Fleet Client Driver (`iosmux-driver-fleet`, `driver = "fleet"`) & Orchestrator (`infra/cf-do-fleet/`)**:
  - Added the `iosmux-driver-fleet` Rust `IosDriver` crate wired into `iosmux` CLI and MCP (`iosmux_lease`, `iosmux_session`, `iosmux doctor`, `iosmux exec`), supporting cross-process `flock` lease persistence (`0o700`/`0o600`, `O_NOFOLLOW`), strict URL/SSRF & redirect guards (`Policy::none()`), secret redaction, bounded 100 MiB uploads/streaming proxy, and automatic stale-lease recovery.
  - Added the MIT-licensed hybrid fleet control plane in `infra/cf-do-fleet/` (`FleetCoordinatorDO` with O(1) incremental SQLite persistence, monotonic fencing tokens, circuit breakers, slot-scoped HTTP/WS proxy isolation, `BurstSimulatorContainer` `$0`-sleep burst overflow, and bare-metal `node-agent` with lease-bound `/slot/:id/*` data-plane actions); architecture documented in `docs/HYBRID-DO-FLEET.md`.
- **`x86sim` Linux Scale Optimizations, Host Stability Guards & Jetsam Profiling (`docs/BENCHMARK-300-SCALE.md`, `docs/JETSAM-PROFILING-AND-PATCH.md`)**:
  - **Direct Raw Launcher Bypass**: `X86SimDriver` invokes the native `x86sim` Rust launcher directly (bypassing the Python wrapper), cutting per-call startup overhead by ~410–453 ms (`iosmux device list` median `2,135.9 ms` → `1,313.4 ms`, −38.5%).
  - **Host RAM Headroom & Boot Serialization (`iosmux-core::sim_guard`, `HostPhaseManager`)**: Added pre-boot `min_free_ram_pct` admission gating (Linux `/proc/meminfo` + macOS `vm_stat`), serialized per-host cold-boot `flock`, CoreSimulator `dyld_shared_cache` sharing checks, and disabled-daemon log diagnostics (`iosmux doctor --diagnose-logs`).
  - **Bloat Watchdog & TOCTOU-Safe Stale Jetsam Mark Pruner**: Added per-slot `darlingserver` PSS+SwapPss rotation (`darling_max_mem_mb`), live-PID-aware `openat(O_DIRECTORY|O_NOFOLLOW)` / `fstatat` / `unlinkat` pruning for dead `x86sim-{jetsam,suspended}` marks, and the upstream cgroup v2 event-driven jetsam patch (`docs/patches/x86sim-jetsam-cgroupv2.patch`, >11,300× idle `read()` reduction).
  - **3-Tier SwiftUI Preview Ladder**: Extended `iosmux preview` / `iosmux_preview` and `iosmux ecosystem` with Tier 0 `simless`, Tier 1 `xcode-mcp` (`swiftui-preview-cli`/`mcpbridge`) & `prefire`, and Tier 2 streaming/CDP bridges.
- **MCP Schema Contract Hardening & Catalog Slimming (#3, #4)**:
  - Hardened Layer-4 runtime argument validator and tool-call profile gating (`#3`), slimmed the 49-tool full catalog from 83.9 KB to ~54 KB with explicit empty `properties: {}` (`#4`), and dropped Intel macOS (`darwin-x86_64`) from the release matrix (`c07cab8`).

## [0.9.0] — 2026-12-22

### Highlights — MCP 2025-11-25 Schema Compiler, USB Daemon IPC & Mission Control Redesign

- **MCP Tool Schema 4-Layer Compiler & Runtime Validator (#2)**:
  - Upgraded `iosmux-mcp` tool schemas with a 4-layer schema compiler and strict runtime argument validator for safer, higher-precision agent tool execution.
- **USB Daemon IPC, IPA Forensics, `agent-iphone` Parity & Release Packaging (#1)**:
  - Added daemon IPC and IPA forensics to `iosmux-driver-usb` / `iosmux-core` with `agent-iphone` feature parity, MCP `2025-11-25` protocol alignment, opt-in trajectory/usage capture, and 4-target release archive packaging.
- **Mission Control UI Redesign & macOS Fix**:
  - Redesigned the embedded Mission Control UI and architecture diagram to match the blueprint aesthetic, fixed macOS false-path detection, and kept UDS test socket paths within macOS's 104-byte `SUN_LEN` limit.

## [0.8.0] — 2026-12-21

### Highlights — Linux-First Apple Dev Toolkit for Coding Agents

- **Transparent Remote Mac Incremental `xcodebuild` Bridge (`iosmux dev` / `iosmux_dev`)**:
  - `iosmux dev <xcode-project-dir>` (and MCP `iosmux_dev`) now transparently builds `.xcodeproj` and `.xcworkspace` projects from Linux without manual SSH: incremental `rsync` push → cross-process 2-Phase Lock (`HostPhaseManager` + `xcrun simctl shutdown all`) → auto scheme discovery (`xcodebuild -list -json`) → bounded `xcodebuild -jobs N -sdk <sdk>` with compact Swift/Clang error extraction → `rsync` pull of compiled `.app` into `~/.cache/iosmux/builds/<slug>/` → Phase B auto-lease → deploy/launch/settle/AX!
  - Added `--build-host`, `--scheme`, `--configuration`, `--sdk`, and `--destination` flags to CLI `iosmux dev` and MCP `iosmux_dev`.
  - **Live-verified end-to-end**: built a real SwiftUI sample app (`CounterSample.xcodeproj`) from Linux via `macbox` (`124.6s`), pulled universal `x86_64+arm64` `.app` back to Linux, auto-leased & booted `sim-iphone`, launched `com.example.counter`, tapped `Increment` twice, and verified `Count: 0` → `Count: 2` in the live Accessibility tree.
- **Built-in Single-Binary Local Web Mission Control UI (`iosmux ui`)**:
  - Zero-dependency async HTTP/1.1 dashboard (`iosmux ui --bind 127.0.0.1 --port 7777`) embedded directly into the Rust binary with no external frontend build step.
  - Exposes interactive SPA (`/`) + JSON/JPEG control API (`/api/overview`, `/api/devices/:id/screen.jpg`, `/api/devices/:id/ax`, `/api/devices/:id/tap`, `/api/leases/release`, `/api/services/start`, `/api/services/stop`) displaying live device health, on-demand JPEG snapshots, AX trees, host 2-phase locks, active TTL leases, managed background services + SSH tunnels, and the 27-tool multi-host ecosystem matrix.
  - Live-verified HTTP 200 across `/`, `/api/overview`, `/api/devices/sim-iphone/screen.jpg` (331×720 JFIF JPEG), and `/api/devices/sim-iphone/ax`.
- **Automated Delta-Debugging Minimal Reproducer (`iosmux shrink` / `iosmux_flow shrink: true`)**:
  - Added `iosmux-core::shrink` implementing Zeller & Hildebrandt `ddmin` reduction with candidate memoization, `--keep-prefix`, `--max-attempts`, `--reset-bundle-id`, and minimal `.toml` export to automatically shrink failing multi-step UI flows to a 1-minimal reproducer.
- **OS-Aware Self-Healing Environment Planner/Installer (`iosmux doctor --fix`)**:
  - Added `plan_ecosystem_installs` and `apply_ecosystem_installs` in `iosmux-core::ecosystem`, wired into `iosmux doctor --fix [--apply] [--tools ...]` (safe dry-run by default).
- **Linux End-to-End Signing & Distribution Pipeline (`iosmux ship` / `iosmux_artifact action="ship"`)**:
  - Added `iosmux-core::ship` chaining Mach-O + binary `Info.plist` inspection → `.app` → `.ipa` packing → `zsign`/`codesign` re-signing (env-var password isolation) → USB (`xtool`/`go-ios`/`agent-iphone`) or TestFlight (`xcrun altool` local or via SSH Mac) distribution, defaulting to safe dry-run unless `--execute` is passed.
- **Pure-Rust Binary Plist (`bplist00`) Inspector Fix**:
  - Upgraded `iosmux-core::artifact` with a zero-dependency pure-Rust `bplist00` top-level dictionary parser + executable stem fallback so compiled Xcode `.app` bundles always resolve `CFBundleIdentifier` and universal Mach-O slices (`["x86_64", "arm64"]`) accurately on Linux.

## [0.7.0] — 2026-12-21

### Highlights — Phase 2 Organic Integration

- **15-Tool Organic MCP Agent Facade (`--profile agent`, default)**:
  - Added `McpProfile::{Agent, Full}` and `iosmux mcp --profile <agent|full>` (default `agent` in CLI, `full` exposes all **49 tools**).
  - Slimmed the default agent surface to **15 non-overlapping core tools**: `iosmux_dev`, `iosmux_observe`, `iosmux_tap`, `iosmux_type`, `iosmux_key`, `iosmux_scroll`, `iosmux_gesture`, `iosmux_wait_for`, `iosmux_assert`, `iosmux_batch`, `iosmux_flow`, `iosmux_service`, `iosmux_devices` (unified `devices|doctor|route|ecosystem`), `iosmux_session` (session defaults + TTL `lease_list|lease_acquire|lease_release`), and `iosmux_exec`.
  - Wired automatic cross-driver TTL lease guarding (`LeaseManager::ensure_auto_lease`) on mutating MCP device actions so concurrent agents never collide (`IOSMUX_AUTO_LEASE=0` to opt out).
- **Unified Managed Background Service & Auto SSH `-L` Tunnel Registry (`iosmux service` / `iosmux_service`)**:
  - Added `iosmux-core::sessions` tracking `serve-sim`, `tapflow`, `peek`, `webkit`, and `x86sim-hub` in a single persistent JSON registry (`~/.cache/iosmux/services.json`) with `start`, `list`, `stop` (`<id>` or `all`), `logs`, and `probe`.
  - Automatically infers `ssh_host` and `udid` from `--device <id>` / `device_id` and opens an SSH `-L` local loopback tunnel when launching remote `macbox` services so Linux browsers and agents connect directly to `http://127.0.0.1:<port>`.
  - Live-verified: local `webkit-19221` (iPhone 16 iOS 27.2.1 CDP JSON) and remote `macbox` `serve-sim-13200` probed live over auto SSH `-L` tunnel from Linux `http://127.0.0.1:13200/`, with clean teardown.
- **One-Shot Organic Dev Loop (`iosmux dev` / `iosmux_dev`)**:
  - Added `iosmux-core::devloop` classifying SwiftPM / SwiftUI `.swift` dirs, `xtool.yml` projects, `.app`, `.ipa`, and bundle IDs, orchestrating build/inspect → `TaskRouter` device selection → automatic TTL lease → `prepare`/`install`/`open`/`wait_still`/`snapshot_ax` (+ inline JPEG screenshot and optional managed preview service) in a single call.
- **Multi-Host Ecosystem Discovery (`iosmux ecosystem` / `iosmux_ecosystem`)**:
  - Added concurrent batched SSH probing (`probe_ecosystem_multi_host`) scanning both local Linux and configured remote hosts (`macbox`) together — live-verified reporting `14/27 local | 19/27 available across hosts (local, macbox)`.
- **Driver Auto-Fallback Chains**:
  - Added `SimBackend::Auto` (`sim_backend = "auto"`) in `SimDriver` automatically resolving and falling back down `axe` → `sim-use` → `agent-device` → `baguette`.
  - Added automatic out-of-process `go-ios` (`ios list --details` / `ios setlocation`) fallback in `UsbDriver` when `agent-iphone` fails or is missing.

## [0.6.1] — 2026-12-21

### Highlights

- **Real Execution & Background Spawning for Preview, WebKit & Argent Bridges**:
  - Upgraded `iosmux preview` (`peek`, `serve-sim`, `tapflow`, `hub`) and MCP `iosmux_preview` with `--run` (synchronous execution), `--background` (detached server spawn returning PID/URL/log), and `--ssh <host>` (remote execution on `macbox`/macOS hosts).
  - Upgraded `iosmux webkit` (`ios_webkit_debug_proxy`) with `--run`, `--ssh`, and `--probe` (live `http://127.0.0.1:<port>/json` DevTools target verification).
  - Added `iosmux argent` CLI and `iosmux_argent` MCP tool (**47 MCP tools total**).
- **Live-Verified CLI Alignments Across Newly Installed Ecosystem Tools**:
  - `AgentSimHostProvider`: aligned with real `agent-sim v0.3.1` commands (`up`, `down`, `snapshot-phone save|restore`, tab-separated `status` parser).
  - `maestro-runner`: fixed urfave/cli global flag order (`--platform`, `--device` before `test`) + added `--host <ssh>` remote execution.
  - `Reloc`: corrected metadata to AGPL-3.0 on-device iOS app driven via `reloc://start|stop|route|favorite` URL schemes (`iosmux farm reloc --device <id>` dispatches via `open_url`).
  - `serve-sim` & `tapflow`: aligned with real CLI flags (`serve-sim --port <p> [<udid>]`, `tapflow start --platform ios`) and live-verified both running natively on `macbox` (`x86_64` macOS 26.7.3) alongside `sim-use 0.16.1` universal binary.
  - Live-verified on Linux host (**14/27 tools installed locally + 6 more on `macbox`**): `go-ios 1.3.2`, `ios_webkit_debug_proxy 1.9.3` (live iPhone 16 iOS 27.2.1 CDP), `peek 0.3.0` (`2.6s` Linux → iOS 27.1 SwiftUI dylib build), `maestro-runner 1.1.31`, `agent-sim 0.3.1`, and `argent 0.39.0`.

## [0.6.0] — 2026-12-21

### Highlights

- **Multi-OS Apple Simulator Support (`watchOS`, `visionOS`, `tvOS`, `iPhone Duo`)**:
  - Added `DeviceKind::{WatchSim, VisionSim, TvSim, DuoSim, X86SimWatch, X86SimVision, X86SimTv, X86SimDuo}` with form-factor-aware routing (`--form-factors watch,vision,tv,duo`), `X86SimDriver` device classification (`classify_x86sim_device_kind`), runtime management (`iosmux runtime list|fetch`), Watch↔iPhone pairing (`iosmux pair`), and `ignore_load_limit = true` (`X86SIM_MAX_LOAD=0`) support for busy multi-agent workstations.
  - Upgraded `iosmux init` to auto-discover local `watchOS`, `visionOS`, `tvOS`, and `iPhone Duo` `x86sim` instances alongside iOS simulators and USB/Tailscale physical devices.
- **First-Class `Simbox` Integration (`anshpay/simbox`)**:
  - Added `iosmux-core::simbox` out-of-process wrapper (`status`, `doctor`, `setup`, `start`, `stop`, `snap`, `fork`, `verify`, `diff`, `exec`) with automatic `X86SIM_MAX_LOAD=0` / `SSL_CERT_FILE` handling and tolerant JSON extraction.
  - Exposed via `iosmux simbox ...` CLI and `iosmux_simbox` MCP tool.
- **Broad 2025–2026 Apple Ecosystem Bridges & Discovery (`docs/ECOSYSTEM-MAP.md`)**:
  - Added `iosmux-core::ecosystem` cataloging 27 OSS tools across 7 categories with live `PATH` discovery (`iosmux ecosystem`, `iosmux_ecosystem`).
  - Added out-of-process CLI/MCP bridges for **`xtool`** (`iosmux xtool`, `iosmux_xtool` — Linux/cross-platform SwiftPM iOS build/deploy/sign), **`peek` / `serve-sim` / `tapflow`** (`iosmux preview`, `iosmux_preview` — live SwiftUI `#Preview` & WebRTC/WebCodecs/MJPEG streaming), and **`ios-webkit-debug-proxy`** (`iosmux webkit` — Safari/WKWebView CDP bridge).
  - Extended **`iosmux-farm`** with **`go-ios`** (`list`, `launch`, `set-location`, `tunnel`), **`maestro-runner`** (parallel Go runner), and **`Reloc` / `iReloc`** GPS simulation helpers.
  - Extended **`iosmux-host`** with **`LumeHostProvider`** (`trycua/lume` Apple Silicon macOS VMs) and **`AgentSimHostProvider`** (`Developing-Gamer/agent-sim` GPU-less Linux macOS VMs).
- **MCP Server v5 (`46` Tools)**:
  - Added `iosmux_simbox`, `iosmux_ecosystem`, `iosmux_xtool`, `iosmux_preview`, and `iosmux_runtime` (+ extended `iosmux_farm` with `go_ios_list` & `maestro_runner`), bringing the MCP tool surface to **46 tools** with full MIT out-of-process isolation.

## [0.5.0] — 2026-12-20

### Highlights

- **Cross-Driver Lease Pool, Artifact Pipeline, Farm & Host Provisioning**:
  - Added `iosmux-host` provisioning plane (`Proxmox`, `macbox`, `Tart`, `QEMU`, `Custom`), `iosmux-farm` (`usbip`, `netmuxd`, `uhubctl`, `pymobiledevice3` DDI/tunnel, WDA fallback), cross-driver TTL lease pool (`iosmux lease`), Mach-O / `.ipa` / `.app` artifact inspection & signing pipeline (`iosmux artifact`), `mitmproxy` sidecar, Maestro YAML bidirectional bridge, and `xcodebuild` test sharding.
  - Expanded MCP server to 41 tools.

## [0.4.0] — 2026-12-20

### Highlights

- **`SimDriver` Persistent AXe Pipe & Universal `simctl launch` Fast-Path**:
  - Added a persistent out-of-process `axe serve --udid <UDID>` bidirectional NDJSON stdin/stdout pipe (`AxeServeChild`) in `iosmux-driver-sim` with automatic retry on transient IndigoHID refusals (`No translation object` / `The input was refused`) and fast `axe swipe --duration 0.25` scrolling.
  - Switched `SimDriver::open()` across all macOS backends (`agent-device`, `axe`, `baguette`, `sim-use`) to `xcrun simctl launch`, eliminating `agent-device open` cold-launch stalls on `macbox` (**43.06s / 10.77s → 0.73s / 0.88s**; TTID **14.28s → 1.31s**; TTFD **15.10s → 2.56s**; `macbox-axe` 8/8 E2E PASS).
- **`UsbDriver` Direct `agent-iphone` Daemon UDS IPC, Hardware JPEG & Full `IosDriver` Parity**:
  - Added a pure-MIT out-of-process Unix domain socket JSON-RPC 2.0 client (`$AGENT_IPHONE_SOCKET` / `~/.cache/agent-iphone/daemon.sock`) with automatic CLI subprocess fallback when no daemon is running and zero-overhead `daemon_ipc=connected|cli_fallback` reporting in `iosmux doctor`.
  - Wired daemon UDS fast-paths across `health_check`, `open`, `terminate`, `snapshot_ax`, `screenshot`, `screenshot_rgb`, `tap`, `tap_target`, `scroll`, `press_key`, `type_text`, `open_url`, `drag`, `edge_swipe`, `hardware_action`, `long_press`, `pinch`, `set_value`, `uninstall`, `app_state`, `key_combo`, `list_apps`, and `park`.
  - Enabled iOS on-device hardware JPEG (`.jpg` + `image_format: "jpeg"` + `include_image: false`) for `screenshot_rgb` and `include_image: false` for `screenshot`, eliminating base64 JSON bloat.
  - Added `device_ip` config field for automatic Tailscale (`--tailnet-ip`) vs LAN Wi-Fi (`--wifi-host`) routing and fixed cold USB `nusb` contention in `doctor`.
  - **Live Physical iOS 27.2.1 Benchmarks (Zero-WDA CoreDevice RSD)**:
    - **USB-C iPhone 16 (`iPhone17,3`)**: `list-apps` (216 apps) **1,828 ms → 62.6 ms (29.2×)**, `doctor` **3,317 ms → 248.9 ms (13.3×)**, `app-state` **1,764 ms → 162.3 ms (10.9×)**, `screenshot_png` (2.06 MB retina) **2,871 ms → 656.0 ms (4.4×)**, `screenshot_rgb` **3,519 ms → 712.8 ms (4.9×)**, `ax` **4,291 ms → 1,160 ms (3.7×)**; controlled Settings E2E **11/11 PASS**.
    - **Tailscale WAN iPad Air Gen 4 (`iPad13,1`)**: `list-apps` (91 apps) **2,653 ms → 129.5 ms (20.5×)**, `doctor` **1,597 ms → 130.0 ms (12.3×)**, `screenshot_rgb` **2,784 ms → 528.0 ms (min 331 ms, 5.3×)**, `screenshot_png` min **325 ms (8.1×)**; dual physical device parallel fan-out (`usb-iphone,tailnet-ipad`) **3/3 PASS**.
- **Zero-Config `iosmux init` USB + Tailscale Discovery**:
  - Upgraded `iosmux init` to auto-detect `physical_iphone` vs `physical_ipad` via `agent-iphone devices` and concurrently probe online Tailscale iOS peers (`tailscale status --json`) to emit ready-to-use `device_ip` entries without duplicate UDIDs.
- **`VphoneDriver` QMP `screendump` PPM Fast-Path & Full Parity**:
  - Generalized `QmpClient::execute_with_args` and added pure-Rust PPM P6 framebuffer decoding (`parse_ppm_p6_to_rgb`) for `screenshot_rgb()` directly over QMP `screendump` (with `vphone-cli screenshot` fallback).
  - Implemented `drag`, `long_press`, `edge_swipe` (4 edges), `press_key(Back)`, `wait_still`, `logs`, `app_state`, `file_push`, `file_pull`, `crashes`, and `set_orientation` on `VphoneDriver` with in-process mock QMP & CLI unit tests.

## [0.3.0] — 2026-12-20 (Rounds 21–26)

### Highlights

- **Spatial Relative Selectors, Hit-Testing & Composable Flow Control (Round 21)**:
  - Extended `Selector` grammar with Maestro-style spatial operators (`right_of(anchor)`, `left_of(anchor)`, `above(anchor)`, `below(anchor)`, `inside(container)` — both targeted like `switch:right_of(Wi-Fi)` and bare like `right_of(Wi-Fi)`).
  - Added coordinate hit-testing (`AxSnapshot::node_at_point(x, y)` / `iosmux exec <dev> element-at <x> <y>`) returning the deepest non-occluded containing element.
  - Added container-scoped scrolling (`scroll_to_target_inside` + `inside = "#carousel"` in flows) for horizontal carousels and SplitView panes.
  - Added declarative flow control: `op = "include"` (reusable subflow composition with recursion guard `<= 8` and var merging), `if_visible` conditional step guards (emitting JUnit `<skipped />`), and `repeat` / `until_visible` bounded loops.
- **Interactive Flow Trace Replay HTML & MCP Session→Flow Compiler (Round 22)**:
  - `run_flow` now captures per-step Before/After trace frames, tap coordinates, and screen identities when `--artifacts` is set, emitting `flow-trace.json` + zero-CDN Playwright/Midscene-inspired **`flow-trace.html`** (interactive filmstrip, latency bars, Before/After frame toggle, red tap crosshair overlay, keyboard navigation, and auto-replay).
  - `iosmux report <json>` auto-detects `FlowRunReport`, `CrawlReport`, and `matrix` reports.
  - Added **`iosmux mcp --record <session.jsonl>`** (with automatic secret redaction) and **`iosmux compile-flow <session.jsonl>`** to compile interactive AI agent sessions into clean, reproducible `flow.toml` files.
- **App Sandbox `UserDefaults`, Root CA Trust, Static `.app`/`.ipa` Analyzer & Figma Diff Resize (Round 23)**:
  - Added `defaults_read`, `defaults_write`, `defaults_delete`, and `trust_cert` on `IosDriver` / `ResilientDriver` (implemented on `SimDriver` via `xcrun simctl get_app_container` / `plutil` / `simctl keychain add-root-cert` over Local & SSH, and `X86SimDriver` via `get_app_container`).
  - Added pure-Rust zero-dependency **`iosmux inspect-app <path.app|path.ipa>`** (binary/frameworks/plugins/Assets.car/localizations size breakdown, Top-10 largest files, XML `Info.plist` metadata, URL schemes, and `NS*UsageDescription` TCC keys, including pure-Rust ZIP central directory parsing for `.ipa`).
  - Added bilinear `resize_rgb_bilinear` + **`iosmux diff --resize-to-baseline`** (and MCP `resize_to_baseline: true`) for Figma mockup vs live simulator comparison.
- **Zero-SDK Cold Launch Profiler (`TTID`/`TTFD`), Condition Inducer & System Gestures (Round 24)**:
  - Added **`measure_cold_launch`** (`iosmux bench <dev> --launch <bundle_id>` & MCP `iosmux_launch_bench`): measures **TTID** (Time to Initial Display) and **TTFD** (Time to Full Display) across N cold launches purely from `screenshot_rgb` SHM / `screenshot` frames with zero app SDK integration.
  - Added **`DeviceCondition`** (`network_3g`, `network_lte`, `network_very_bad`, `network_loss100`, `network_wifi`, `thermal_*`, `low_power_*`, `reset`) across `X86SimDriver` (real zero-proxy latency/drop rules + status bar), `SimDriver`, and `UsbDriver` (out-of-process `pymobiledevice3 developer dvt condition`).
  - Added cross-driver **`edge_swipe`** (`control_center`, `notification_center`, `back_edge`, `home_indicator`) and **`key_combo`** (`cmd+a`, `shift+tab`, etc.) in CLI, flows, and daemon.
- **`SimBackend::Axe`, `iosmux serve` Persistent Daemon & MCP Server v3 (Round 25)**:
  - Added **`SimBackend::Axe`** (`sim_backend = "axe"`) supporting `AXe v2.3+` (`describe-ui --minimal-keys`, nested AX tree parsing, `tap`, `type`, `gesture`, `button`/`key`) strictly out-of-process.
  - Added **`iosmux serve <device_id>`** persistent NDJSON stdio daemon eliminating per-command startup & config parsing overhead.
  - Expanded **MCP Server v3** to **34 tools** (+ `iosmux_session`, `iosmux_defaults`, `iosmux_condition`, `iosmux_launch_bench`), adding session-scoped default `device_id`/`bundle_id` fallback, `--record <session.jsonl>`, and `--tool-groups <core,qa,system,flow,session>` progressive disclosure.

## [0.2.0] — 2026-12-20 (Rounds 1–20)

### Highlights

- **Full-Spectrum iOS Platform Control (`IosDriver`)**: Unified async trait across all 4 out-of-process drivers (`SimDriver`, `X86SimDriver`, `VphoneDriver`, `UsbDriver`) covering gestures (`long_press`, `drag`, `pinch`, `set_value`, `fill_form`), hardware (`set_orientation`, `hardware_action`), accessibility & localization (`set_content_size`, `set_a11y_settings`, `set_locale`, `set_status_bar`), security (`privacy`, `biometric`, `push_notification`, `keychain_reset`), location/pasteboard/files (`set_location`, `clipboard_*`, `add_media`, `file_push`/`file_pull`), lifecycle & diagnostics (`uninstall`, `list_apps`, `app_state`, `launch_app`, `crashes`, `ax_audit`, `record_video`, `profile_fps`, `network_ctl`, `sensor_ctl`), and device provisioning (`clone_device`, `erase_device`).
- **Zero-Copy `SIMFB` SHM & Vision Pipeline**:
  - Persistent cached `SIMFB` v1/v2 `mmap(2)` handles (`screenshot_rgb` avg `3.7 ms`, min `2 ms` on 804×1748 frames).
  - Pure-Rust SHM `wait_still` via cross-process `SYS_futex` (`250–311 ms`) and live SHM `profile_fps` (FPS, p50/p90/p99/max gaps, jank >33ms).
  - Specialized 2×2 & hoisted-span `downscale_rgb`, semantic role-colored **Set-of-Mark (`--annotate`)** overlay, 64-bit perceptual `dhash64` (status-bar masked), WCAG 2.1 contrast estimator (`estimate_ax_contrast`), and blank/centered-spinner screen health heuristics (`analyze_screen_health`).
  - SSH ControlMaster multiplexing + remote JPEG `screenshot_rgb()` (`mktemp` + `EXIT` trap) and `reims-vgpu` stderr-tolerant JSON parsing in `SimDriver` (live-verified 19/19 PASS on `macbox` iOS 26.5).
- **Autonomous QA, Exploratory Crawling, Reporting & Telemetry**:
  - **Reflink Saved Snapshots & Provisioning**: `iosmux saved <list|save|restore|delete>` and `iosmux device <list|models|create|delete|prune>`.
  - **Autonomous Exploratory App Crawler**: `iosmux crawl` with dual `screen_identity` + `dhash64` dedup, destructive-action filter, OS permission alert auto-dismissal, crash/exit auto-relaunch, HIG + WCAG audits, and Mermaid transition graphs (`crawl-graph.mmd`).
  - **Zero-CDN Interactive HTML QA Dashboard**: `iosmux report` (auto-generated by `matrix` and `crawl`) with dark-mode layout, inline JPEG thumbnails, and Raw/SoM click toggles.
  - **Full-Stack Telemetry Correlator**: `iosmux trace` capturing concurrent app state, crashes, zero-proxy URLSession HTTP 4xx/5xx error counts, AX audit, WCAG contrast, screen health, and live FPS.
  - **Declarative UI Flow Runner & Parallel Fleet Fan-Out**: `iosmux run <dev1,dev2> <flow.toml>` & `iosmux matrix <dev1,dev2>` with `${VAR}` interpolation, step retries, failure screenshots + AX dumps, secret redaction, and JUnit XML CI output (`--junit`).
- **Self-Healing Middleware & Unified Selector Engine**:
  - **`ResilientDriver`**: Bounded exponential-backoff retries on transient reads, automatic `recover()` trigger on consecutive failures, and half-open circuit-breaker protection wired into every driver.
  - **Unified CSS-like `Selector` Engine**: `@eN`, `id:<id>` / `#<id>`, `role:<role>`, `<role>:<label>` (e.g. `button:Save`, `switch:Wi-Fi`), `text~=<glob>`, and plain text fallback, plus cross-driver `scroll_to_target`.
- **MCP Server v2 (`iosmux mcp`)**:
  - Expanded to **30 tools** (adding `iosmux_saved`, `iosmux_crawl`, `iosmux_flow`).
  - Added standard MCP **`resources/list` & `resources/read`** (`iosmux://devices`, `iosmux://device/<id>/ax`, `iosmux://device/<id>/screen.jpg`).
  - Added standard MCP **`prompts/list` & `prompts/get`** (`ios_qa_audit`, `ios_crash_triage`, `ios_exploratory_crawl`).
- **`iosmux-qa` v2 Visual Intelligence**:
  - Direct `96x160` grayscale `Vec<u8>` area-downsampling, O(1) MD5 dedup, triangle-inequality lower-bound pruning, 1-cycle POPCNT perceptual `dHash` pre-filter, centered loading-spinner rejection (`spinner:centered_indicator`), and throughput telemetry (`screens_per_sec`, `dhash_pruned_pairs`).
- **Security & Soundness Hardening**:
  - **Zero production `.unwrap()` calls** across all 8 workspace crates.
  - Deep secret redaction across AX snapshots, `fill_form`, flow step errors, secret-named flow vars (`password`, `token`, `otp`, `api_key`, `cvv`, `bearer`, etc.), and JUnit XML.
  - Strict path-traversal & control-character rejection in `SIMFB` SHM ring lookup + bounds-checked `unsafe` tests.
  - **89/89 unit tests** passing with `cargo clippy --workspace --all-targets -- -D warnings` clean.

## [0.1.0] — Initial Release

- Core 8-crate MIT-licensed Rust workspace (`iosmux-core`, `iosmux-driver-{sim,x86sim,vphone,usb}`, `iosmux-qa`, `iosmux-mcp`, `iosmux-cli`) with strict out-of-process license isolation.
