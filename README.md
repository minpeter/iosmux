<p align="center">
  <img src="assets/banner.png" alt="iosmux — Linux-first Apple dev toolkit for coding agents" width="100%" />
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-38bdf8.svg?style=flat-square" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/rust-Edition%202024-f59e0b.svg?style=flat-square" alt="Rust Edition 2024" />
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/version-v0.18.0-34d399.svg?style=flat-square" alt="Version v0.18.0" /></a>
  <a href=".github/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/minpeter/iosmux/ci.yml?branch=main&style=flat-square&label=CI" alt="CI" /></a>
  <img src="https://img.shields.io/badge/MCP-15%20Core%20%2F%2049%20Full-a78bfa.svg?style=flat-square" alt="MCP Tools" />
  <img src="https://img.shields.io/badge/platforms-Linux%20%7C%20macOS-94a3b8.svg?style=flat-square" alt="Linux and macOS" />
</p>

<p align="center">
  <strong>One MIT-licensed Rust binary &amp; MCP server to build, run, inspect, and ship Apple apps from Linux — with or without a Mac.</strong><br/>
  Unifies VM-less Linux simulators (<code>x86sim</code>), transparent remote Mac <code>xcodebuild</code>, physical USB/Tailscale iPhones, ARM64 <code>vphone</code>, visual QA, and an embedded Web Mission Control behind a single <code>IosDriver</code> trait.
</p>

---

> **Independent Project & License Isolation Notice**
>
> `iosmux` is an **independent, MIT-licensed** orchestrator, resource guard, QA engine, and MCP server — not affiliated with, endorsed by, or a fork/redistribution of [`x86sim`](https://github.com/x86sim/x86sim) or Apple Inc. All external runtimes and tools (`x86sim`, `macbox`, `vphone-linux`, `agent-iphone`, `go-ios`, `axe`, `sim-use`, `simslim`, `zsign`, etc.) are invoked **strictly out-of-process** via CLI, SSH, Unix sockets, QMP, or SHM. `iosmux` **never links, embeds, or redistributes** GPL, AGPL, or PolyForm code.

---

## Why `iosmux`?

Developing and testing Apple apps with AI coding agents on Linux usually means juggling a dozen incompatible tools — one CLI for SwiftUI previews, another for VM-less simulators, manual SSH for `xcodebuild` on a remote Mac, fragile WDA setups for physical iPhones, and no protection against OOM crashes or parallel agent collisions.

`iosmux` turns that fragmented stack into **one coherent Apple dev toolkit**:

| Capability | What It Does |
| :--- | :--- |
| **One-Shot Dev Loop (`iosmux dev`)** | Point at a `.xcodeproj`/`.xcworkspace`, SwiftPM/xtool project, `.app`, or `.ipa` from Linux → auto-builds (Linux-first [`paron`](https://github.com/matinzd/paron) / `peek` / `xtool` fast path with automatic fallback to incremental `rsync` + remote Mac `xcodebuild` with local-path error rewriting) → acquires TTL lease → deploys → returns live AX tree + screenshot. |
| **15-Tool Organic MCP (`iosmux mcp`)** | Concurrent stdio **or Streamable HTTP (`--http 127.0.0.1:8931`)** JSON-RPC 2.0 server with per-session isolation (`Mcp-Session-Id`), optional Bearer auth (`--bearer-token-env`), `--profile agent` (default, 15 focused tools) and `--profile full` (all 49 tools), AX `rev` caching, inline Set-of-Mark JPEG screenshots, centralized TTL lease guards, and session recording (`--record` → `compile-flow`). |
| **Embedded Web Mission Control (`iosmux ui`)** | Zero-dependency single-binary light/dark workbench (`http://127.0.0.1:7777/`) with host-grouped device shelves, true-proportion form-factor frames (iPhone, iPad, Watch, Vision Pro, TV), single-frame JPEG capture & native multipart MJPEG live streaming, precision click-to-tap crosshair, AX element inspector with hover-to-locate & tap, host lock slots/holders (Phase A / Phase B / Upload / ColdBoot), active leases, managed services, and searchable ecosystem matrix. |
| **2-Phase Host Guard, Remote Lock & TTL Leases** | Fail-closed cross-process `flock`, per-slot `max_concurrent_sims` caps, host RAM (`min_free_ram_pct`) & writable disk (`min_free_disk_gb`) headroom gates, and authoritative remote SSH macOS locks (`iosmux lock status\|break`) prevent concurrent `xcodebuild`/`archive` + `CoreSimulator` OOMs and disk-full failures across machines, while FIFO wait-queued TTL leases (`--wait-secs`, fencing tokens, heartbeats, dead-PID/reuse reaping) and APFS CoW ephemeral clones (`iosmux ephemeral`) keep multi-agent runs collision-free. |
| **Automated Flow Minimizer (`iosmux shrink`)** | Zeller `ddmin` delta-debugging shrinks failing multi-step declarative TOML/JSON UI flows into a 1-minimal reproducer automatically. |
| **Parallel Visual & HIG QA (`iosmux-qa`)** | `rayon`-parallel OS popup detection, blank-frame rejection, Light/Dark cross-mode dedup, Apple HIG + WCAG contrast audit, Figma visual regression `diff`, and zero-SDK cold-launch TTID/TTFD profiling. |
| **Managed Services + Auto SSH Tunnels** | Unified `iosmux service start/list/stop/probe` for `serve-sim`, `tapflow`, `peek`, `webkit`, and `x86sim-hub` — automatically opening `ssh -L` loopback tunnels when running on a remote Mac. |
| **Linux Signing & Ship (`iosmux ship`)** | Pure-Rust `bplist00` + Fat Mach-O inspector → `.app`→`.ipa` pack → `zsign`/`codesign` re-sign (env-var password isolation) → USB or TestFlight (`xcrun altool`) distribution (safe dry-run by default). |

---

## System Architecture

<p align="center">
  <img src="assets/architecture.png" alt="iosmux System Architecture" width="100%" />
</p>

### Execution Lanes Across Host Platforms

| Dimension | Linux x86_64 Workstation | Linux ARM64 Host | macOS Apple Silicon Host |
| :--- | :--- | :--- | :--- |
| **Primary Simulator** | `X86SimDriver` (VM-less [`x86sim`](https://github.com/x86sim/x86sim), iOS 27 / watchOS / visionOS / tvOS) and/or `SimDriver` over SSH to remote Mac / `macbox` | `VphoneDriver` (KVM ARM64 `vphone-linux`) | `SimDriver` (native `CoreSimulator` via `axe` → `sim-use` → `agent-device` → `baguette`) |
| **Physical Devices** | `UsbDriver` (`agent-iphone` Zero-WDA RSD + `go-ios` fallback over USB-C / Wi-Fi / Tailscale) | `UsbDriver` (`agent-iphone` / `go-ios`) | `UsbDriver` (`agent-iphone` / `devicectl`) |
| **Xcode Source Builds** | Transparent remote offload via `iosmux dev` (`rsync` + 2-Phase Lock) | Remote SSH offload to macOS host | Native local `xcodebuild` |
| **Graphics / Streaming** | Zero-copy `SIMFB` SHM (`3.7 ms`) + `mtlvk` Vulkan; remote H.264/WebCodecs (`serve-sim`) | QEMU QMP `screendump` / VNC | Native Apple Silicon Metal |
| **Best Fit** | Linux-first coding agents, CI fleets, hybrid `x86sim` + remote Mac + USB rigs | Native ARM64 `.ipa` sandboxes | Native Xcode compilation & latest SDK builds |

> See [docs/LINUX-X86_64-TUNING.md](docs/LINUX-X86_64-TUNING.md) for Linux x86_64 workstation tuning (`x86sim`, `/dev/udmabuf`, `zram`, `macbox`, and physical iOS 27+ zero-WDA CoreDevice).

---

## Quick Start

### 1. Build & Auto-Discover

```bash
git clone https://github.com/minpeter/iosmux.git
cd iosmux
cargo build --release
cp target/release/iosmux ~/.local/bin/iosmux

# Auto-detect local x86sim, USB & Tailscale iOS devices, remote SSH Macs, and vphone -> iosmux.local.toml
iosmux init

# Check driver health plus host/kernel/runtime/toolchain preflight requirements
iosmux doctor
iosmux doctor --preflight        # fast local host/kernel/toolchain check only (<0.5s, skips SSH/USB)
iosmux doctor --strict           # non-zero exit if required preflight checks fail or a device is unavailable
iosmux doctor --fix              # dry-run plan for missing tools & manual host remediations (--apply installs safe tools, incl. SHA-256 verified zsign)
```

Config auto-discovery order: `--config` → `$IOSMUX_CONFIG` → `./iosmux.local.toml` → `./iosmux.toml` → `~/.config/iosmux/config.toml` → `./iosmux.example.toml`. Add `--json` to any subcommand for machine-readable output.

### 2. Connect to Your Coding Agent (MCP)

Add `iosmux` to Claude Desktop, Claude Code, Cursor, Codex, or any stdio MCP client:

```json
{
  "mcpServers": {
    "iosmux": {
      "command": "iosmux",
      "args": ["mcp"],
      "env": {
        "RUST_LOG": "warn"
      }
    }
  }
}
```

- **Default (`--profile agent`, 15 tools)**: `iosmux_dev`, `iosmux_observe`, `iosmux_tap`, `iosmux_type`, `iosmux_key`, `iosmux_scroll`, `iosmux_gesture`, `iosmux_wait_for`, `iosmux_assert`, `iosmux_batch`, `iosmux_flow`, `iosmux_service`, `iosmux_devices` (`devices|doctor|route|ecosystem`), `iosmux_session` (defaults + TTL leases), and `iosmux_exec`.
- **Full (`--profile full`, 49 tools)**: Exposes every QA, host provisioning, farm, artifact/ship, proxy, Maestro, Simbox, xtool, preview, and runtime tool individually.
- **MCP Resources & Prompts**: `iosmux://devices`, `iosmux://device/<id>/ax`, `iosmux://device/<id>/screen.jpg` + built-in prompts `ios_qa_audit`, `ios_crash_triage`, `ios_exploratory_crawl`.

### 3. One-Shot Dev Loop & Web Mission Control

```bash
# Build a SwiftUI/Xcode project from Linux (remote Mac rsync + 2-phase lock) and launch on a free simulator
iosmux dev ./MyApp --wait-secs 60

# Or spin up an isolated APFS CoW ephemeral clone simulator for the run
iosmux dev ./MyApp --ephemeral-host macbox

# Fast Linux SwiftUI #Preview build via peek
iosmux dev ./MySwiftUIApp --mode preview

# Serve Streamable HTTP MCP for concurrent multi-agent clients (loopback by default; --bearer-token-env for remote)
iosmux mcp --http 127.0.0.1:8931 --bearer-token-env IOSMUX_MCP_TOKEN

# Launch the embedded single-binary Mission Control UI
iosmux ui --port 7777

# Optional: develop the React/TypeScript UI with Vite HMR (proxies /api to :7777)
# and rebuild the single-file embedded asset compiled into the Rust binary
(cd web && npm ci && npm run dev)
(cd web && npm run build)
```

<p align="center">
  <img src="assets/mission-control.png" alt="iosmux Embedded Web Mission Control UI" width="100%" />
</p>

---

## Live Verified Performance Snapshot (`v0.12.1`)

| Lane | Environment | Measured Latency / Throughput |
| :--- | :--- | :--- |
| **`X86SimDriver`** | Linux x86_64 VM-less iOS 27 (`SIMFB` SHM) | `screenshot_rgb` **3.7 ms** (min **2 ms**), `wait_still` **250–311 ms** (`SYS_futex`), `park`/`resume` **~0.6s** (cgroup v2) |
| **`SimDriver`** | Remote macOS KVM iOS 26 (`axe` / `simctl`) | `open` **0.73s** (`simctl launch`, down from 43.06s), TTID **1.31s**, TTFD **2.56s**, persistent `axe serve` NDJSON pipe |
| **Remote `xcodebuild`** | Linux → SSH Mac (`iosmux dev`, 2-Phase Lock) | Incremental `rsync` + universal `x86_64+arm64` `.app` build → cross-lane deploy verified on both Linux `x86sim` & remote `CoreSimulator` |
| **`UsbDriver` (USB-C)** | Physical iPhone (iOS 27, Daemon UDS IPC) | `list-apps` (216 apps) **62.6 ms**, `app-state` **162 ms**, `screenshot_png` **656 ms**, `screenshot_rgb` **713 ms** |
| **`UsbDriver` (Tailscale)** | Physical iPad (iOS 27, Daemon UDS IPC) | `list-apps` (91 apps) **130 ms**, `doctor` **130 ms**, `screenshot_png` min **325 ms**, `screenshot_rgb` min **331 ms** |

---

## CLI Reference

<details>
<summary><strong>Device Control, Selectors &amp; Inspection</strong></summary>

```bash
# Inventory, health, host/toolchain preflight, multi-host ecosystem discovery, and smart target routing
iosmux devices --all --json
iosmux doctor
iosmux doctor --preflight --strict
iosmux doctor --fix --tools zsign --apply
iosmux ecosystem
iosmux route ./MyApp.ipa --live
iosmux route com.example.app --form-factors watch

# Unified IosDriver actions (comma-separated device IDs run concurrently!)
iosmux exec x86sim-local,sim-iphone prepare
iosmux exec x86sim-local install ./Build/MyApp.app
iosmux exec x86sim-local open com.example.app
iosmux exec x86sim-local ax --interactive
iosmux exec x86sim-local tap-ref @e6
iosmux exec x86sim-local tap-text "button:General"          # CSS-like & spatial selectors: switch:right_of(Wi-Fi)
iosmux exec x86sim-local long-press "General" --ms 800
iosmux exec x86sim-local type "hello" --secret              # Redacted from logs, errors, and JUnit XML
iosmux exec x86sim-local key home
iosmux exec x86sim-local scroll down --ratio 0.55
iosmux exec x86sim-local wait-still 10
iosmux exec x86sim-local wait-for "General" --timeout 10
iosmux exec x86sim-local assert --contains "About" --not-contains "Error"
iosmux exec x86sim-local appearance dark
iosmux exec x86sim-local content-size accessibility-extra-large
iosmux exec x86sim-local status-bar --time 9:41 --wifi-bars 3 --battery-level 100
iosmux exec x86sim-local screenshot ./out/screen-som.png --annotate   # Set-of-Mark @eN overlay
iosmux exec x86sim-local audit --json                                 # Apple HIG + VoiceOver audit
iosmux exec x86sim-local fps --secs 3 --json                          # Zero-copy SIMFB FPS/jank profiler
iosmux exec x86sim-local crashes --limit 10 --json
iosmux exec x86sim-local logs com.example.app --lines 80
iosmux exec x86sim-local park
```

</details>

<details>
<summary><strong>QA Flows, Delta-Debugging Shrinker, Crawler &amp; Visual Diff</strong></summary>

```bash
# Declarative TOML/JSON flows with parallel fleet fan-out & CI JUnit XML
iosmux run x86sim-local,sim-iphone ./flows/login.toml --var ENV=staging --artifacts ./out/art --junit ./out/junit.xml

# Automatically minimize a failing UI flow to a 1-minimal reproducer (Zeller ddmin)
iosmux shrink x86sim-local ./flows/failing.toml --out ./flows/minimal.toml

# Record interactive MCP sessions and compile into declarative flows
iosmux mcp --record ./session.jsonl --tool-groups core,qa,session
iosmux compile-flow ./session.jsonl --name recorded-smoke --out ./flows/recorded-smoke.toml

# Autonomous exploratory crawler + Light/Dark/Dynamic-Type QA matrix + zero-CDN HTML report
iosmux crawl x86sim-local com.apple.Preferences --out-dir ./out/crawl --max-steps 15 --max-screens 10
iosmux matrix x86sim-local,sim-iphone com.apple.Preferences --out-dir ./out/matrix --appearances light,dark
iosmux report ./out/matrix/matrix-report.json --out ./out/matrix/dashboard.html

# Pure-Rust visual regression diff (auto-masks status bar; --resize-to-baseline for Figma mockups)
iosmux diff ./out/baseline.png ./out/current.png --resize-to-baseline --diff-out ./out/diff.png --threshold 0.2 --json

# Cold launch TTID/TTFD benchmark & rayon manifest QA gate
iosmux bench x86sim-local --launch com.apple.Preferences --shots 3 --json
iosmux qa ./data/pilot-manifest.json --fix
```

</details>

<details>
<summary><strong>Managed Services, Host 2-Phase Lock, Artifact Inspect &amp; Ship Pipeline</strong></summary>

```bash
# Managed background services with automatic SSH -L tunneling to 127.0.0.1
iosmux service start serve-sim --device sim-iphone
iosmux service start webkit --port 9221
iosmux service list
iosmux service probe webkit-9221
iosmux service stop all

# Exclusive Phase A build & first-class archive on a constrained remote Mac (cross-process + remote SSH lock)
iosmux build --host macbox --timeout-secs 600 --lock-timeout-secs 300 \
  --cmd "xcodebuild -project App.xcodeproj -scheme App -sdk iphonesimulator -jobs 2 build"
iosmux archive ./MyApp --host macbox --out ./build/MyApp.xcarchive --execute

# Inspect or clear stale local + remote SSH host locks (Phase A, Phase B slots, Upload, ColdBoot)
iosmux lock status --host macbox
iosmux lock break --host macbox --stale-only

# Ephemeral APFS CoW cloned simulator pool (`xcrun simctl clone`) & FIFO device lease queue
iosmux ephemeral checkout --host macbox --boot --json
iosmux ephemeral list --host macbox
iosmux ephemeral gc --host macbox --reconcile-orphans
iosmux lease acquire --driver sim --owner agent-1 --wait-secs 60
iosmux lease list

# Sharded XCTest with auto-lease, Phase B slot locks, and configurable per-shard timeout (default 900s)
iosmux xctest --host macbox --xctestrun ./Build/App.xctestrun --devices sim-iphone,sim-ipad --timeout-secs 900 --wait-secs 60

# Static .app/.ipa inspector (pure-Rust bplist00 + Fat Mach-O platform/FairPlay check)
iosmux artifact size ./Build/MyApp.app --json

# Linux signing & distribution pipeline (dry-run by default; pass --execute to run)
iosmux ship ./Build/MyApp.app --p12 ./dev.p12 --p12-password-env P12_PASS --profile ./dev.mobileprovision --usb --device usb-iphone
iosmux ship ./Build/MyApp.ipa --testflight --host macbox --lock-phase upload --execute

# x86sim warm pools (cgroup v2 freeze + KSM) & persistent NDJSON daemon
iosmux x86sim pool up 4 --preset lean --freeze on
iosmux x86sim pool take --ttl 1800 --reset apps --json
iosmux serve x86sim-local
```

</details>

---

## License Isolation Matrix

Every crate in this workspace (`iosmux-core`, `iosmux-host`, `iosmux-farm`, `iosmux-driver-*`, `iosmux-qa`, `iosmux-mcp`, `iosmux-cli`) is **MIT-licensed**. All external runtimes stay strictly behind an OS process boundary:

| Component | Role | License | Boundary | Linked into `iosmux`? |
| :--- | :--- | :--- | :--- | :--- |
| **`iosmux`** (this repo) | Core multiplexer, 2-phase lock, QA gate, Web UI, MCP server | **MIT** | Native Rust binary | Core binary |
| **[`x86sim`](https://github.com/x86sim/x86sim)** | Linux x86_64 VM-less iOS/watchOS/visionOS Simulator | **GPL-3.0** | Out-of-process CLI / SHM / HTTP | **No** |
| **`macbox`** | Linux KVM macOS VM appliance & `reims-vgpu` | **PolyForm Noncommercial** | Out-of-process SSH | **No** |
| **`vphone-linux`** | Virtualized ARM64 iOS (`vphone-cli` + QEMU) | **MIT** / **GPL-2.0** | Out-of-process CLI + QMP socket | **No** |
| **`agent-iphone` / `idevice`** | Physical USB/Wi-Fi/Tailscale iOS control & RSD tunnel | **MIT** | Out-of-process CLI + Daemon UDS | **No** |
| **`simslim` / `axe` / `sim-use` / `baguette`** | macOS Simulator slimming & automation backends | **MIT / Apache-2.0** | Out-of-process CLI (local/SSH) | **No** |

---

## Documentation & Community

- [Changelog](CHANGELOG.md) — Release history through `v0.12.1`
- [Ecosystem Map](docs/ECOSYSTEM-MAP.md) — 35-tool Apple/iOS OSS inventory & integration matrix
- [Hybrid Cloudflare DO Fleet](docs/HYBRID-DO-FLEET.md) — Bare-metal `x86sim` + Cloudflare Containers burst architecture
- [Linux x86_64 Tuning Guide](docs/LINUX-X86_64-TUNING.md) — Hardware, `x86sim`, `zram`, `macbox`, and iOS 27+ zero-WDA setup
- [300-Sim Scale Benchmark](docs/BENCHMARK-300-SCALE.md) & [Jetsam Profiling Notes](docs/JETSAM-PROFILING-AND-PATCH.md) ([Upstream Patches](docs/patches/README.md))
- [Example Config](iosmux.example.toml) — Annotated configuration template for all 5 lanes (including remote Fleet)
- [Contributing](CONTRIBUTING.md) & [Security Policy](SECURITY.md)

## License

[MIT](LICENSE)
