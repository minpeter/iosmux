# Apple / iOS / watchOS / visionOS / tvOS Open-Source Ecosystem Map (`iosmux v0.12+`)

Comprehensive inventory of open-source runtimes, Linux builders, live previews, chaos/verification engines, UI automation frameworks, device farm bridges, and macOS VM hypervisors integrated or tracked by `iosmux`.

All external tools are invoked **strictly out-of-process** over CLI / SSH / QMP / Unix socket / stdio IPC to preserve `iosmux`'s MIT license boundary.

---

## 1. Simulator & Virtual iOS Runtimes

| Tool | Repo | Stars (Dec 2026) | License | Host OS | Role | `iosmux` Integration |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- |
| **`x86sim`** | `x86sim/x86sim` | ★784 | GPL-3.0 (isolated) | Linux x86_64 | VM-less Apple 27.x Simulators (**iOS, iPadOS, watchOS, visionOS, tvOS, Duo**) via ARM64→x86_64 AOT + Darling + Vulkan `mtlvk` + feature presets (`full`/`lean`/`minimal`) + KSM + cgroup freeze | `X86SimDriver`, `iosmux runtime`, `iosmux pair`, `iosmux pool` |
| **`simslim`** | `MobAI-App/simslim` | ★5,108 | MIT | macOS | Disables ~180 unneeded simulator background daemons (~4× less RAM per sim across iOS/watchOS/tvOS/visionOS) | `SimDriver` (`simslim_mode = "auto"`) |
| **`Carryseed`** | `everettjf/carryseed` | ★533 | GPL-3.0 (isolated) | Apple Silicon Mac | Runs unmodified iPhone iOS firmware userspace (`ikernel` XNU shim + `libkrun` ARM64 Linux VM + Metal passthrough, <10s boot) | Tracked (Apple Silicon Mac only) |
| **`vphone-cli`** | `Lakr233/vphone-cli` | — | MIT / GPL-2.0 | Linux / macOS ARM64 | Virtualized ARM64 iOS (`vresearch101`) with `vphone-cli` (v3.1.1+) + QEMU QMP | `VphoneDriver` |
| **`isim`** | `kolabs-dev/isim` | — | MIT | Linux x86_64 / ARM64 | Clean-room MIT Linux iOS Simulator runtime (pure-Rust Mach-O/dyld loader + UIKit/SwiftUI harness) | Cataloged clean-room MIT lane |
| **`XCLoom`** | `xcloom/xcloom` | ★2 | FSL-1.1 / Apache-2.0 | macOS / Linux (7 SDK-free tools) | Rust Xcode replacement with app-aware `--for` simulator slimming (150 daemons, -63% RAM), APFS `clonefile` CAS & `.dylib` hot patching | Reference (app-aware slimming & Linux tools) |
| **`simx` / `sim-guard` / `SimPilot` / `simflock`** | `namvox/simx`, `annayal-consumerxai/sim-guard`, `haithamassoli/SimPilot`, `danmunoz/simflock` | ★22 / ★16 / ★0 / ★3 | MIT | macOS | Multi-agent `simslim` pool/lease peers: TTL leases + WS streaming (`simx`), `MIN_FREE_PCT` RAM guard (`sim-guard`), static analyzer + post-run log validator (`SimPilot`), warm `--app` affinity (`simflock`) | Reference patterns for `iosmux pool` / `SimDriver` |
| **`avdslim`** | `kdbhalala/avdslim` | ★398 | MIT | macOS / Linux / Win | Android AVD counterpart to `simslim` (QEMU `-lowram`, `-gpu host`, 45+ daemon disable, -71% RAM) | Cross-ref (`agent-android`) |

## 2. Linux-Native Swift / iOS Build & Live Preview Toolchains

| Tool | Repo | Stars (Dec 2026) | License | Host OS | Role | `iosmux` Integration |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- |
| **`xtool`** | `xtool-org/xtool` | ★19,089 | MIT | Linux / macOS / Win | Cross-platform Xcode replacement: build, sign & deploy SwiftPM iOS apps on Linux | `iosmux xtool`, `iosmux_xtool` MCP |
| **`peek`** | `kimikr/peek` | ★30 (Dec 2026 new) | MIT | Linux → real iPhone | Live SwiftUI `#Preview` / `@main` hot-reload (1–2s signed `.dylib` → `dlopen`) + `peek test` on real iPhone without a Mac | `iosmux preview peek`, `iosmux_preview` MCP |
| **`simless`** | `abacusai/simless` | ★58 (Dec 2026) | Apache-2.0 | Apple Silicon Mac | **Tier 0** simulator-free headless SwiftUI accessibility tree & PNG renderer, ~2s hot-reload, unit & XCUITest runner (~30 MB/host) | `iosmux preview simless`, `iosmux_preview` (`backend="simless"`) |
| **Xcode 27.2+ Headless MCP (`RenderPreview`)** | Apple `xcrun mcp-server`/`mcpbridge`, `appcoda/swiftui-preview-cli`, `artemnovichkov/xcode-mods` | ★0 / ★36 | Proprietary / MIT wrappers | macOS (Xcode 26.3+/27.2+) | **Tier 1** official pixel-exact `#Preview` headless MCP rendering (`RenderPreview`) with signed CLI & Claude Code Canvas wrappers | `iosmux preview xcode-mcp`, `iosmux_preview` (`backend="xcode-mcp"`) |
| **`Prefire`** | `BarredEwe/Prefire` | ★544 | Apache-2.0 | macOS | **Tier 1** `#Preview`/`@Previewable` snapshot/a11y generator + built-in AI-agent MCP server (`prefire mcp`) | `iosmux preview prefire`, `iosmux_preview` (`backend="prefire"`) |
| **`SnapshotPreviews`** | `getsentry/SnapshotPreviews` | ★633 | MIT | macOS | Zero-boilerplate runtime discovery & PNG/JSON snapshot export of SwiftUI/UIKit `#Preview` across all 5 Apple OSes (ex-Emerge Tools) | Reference (CI visual-regression feeder) |
| **`InjectionNext` / `Inject`** | `johnno1962/InjectionNext`, `krzysztofzablocki/Inject` | ★454 / ★3,500 | MIT | macOS | Sub-second `.dylib` hot-swapping inside running Simulator/device apps (`InjectionNext` v2.0.1+ includes MCP server for screenshots + touch replay) | Reference (inner-loop hot reload) |
| **`swiftui-rune-preview`** | `timsonner/swiftui-rune-preview` | ★0 (Dec 2026) | MIT | Linux (Vulkan / `lavapipe`) | Clean-room pure-Linux SwiftUI hot-reload (~2s) + headless PNG & JSON tree renderer (`SwiftUILinux` + Rust/Rune) | Tracked clean-room Linux lane |
| **`zsign`** | `zhlynn/zsign` | ★3,000+ | MIT | Linux / macOS | Cross-platform Mach-O & `.ipa` signing with `.p12` + `.mobileprovision` | `iosmux artifact resign` |
| **`isideload`** | `nab138/isideload` | — | MIT | Linux / macOS / Win | Pure-Rust cross-platform iOS `.ipa` signer & sideloader (free & paid Apple ID provisioning) | Cataloged in `iosmux ecosystem` |
| **`rxctools`** | `kmagiera/rxctools` | — | MIT | Linux / macOS | Pure-Rust open-source `actool` / `ibtool` / `momc` / `mapc` asset & CoreData compiler for Linux | Cataloged in `iosmux ecosystem` |
| **`Project Malum`** | `Cam396/ProjectMalum` | — | OSS | Linux / macOS / iOS | Research reference for unsigned/JIT/sideloading workflows alongside `LiveContainer + SideStore` | Reference |
| **`axe` (SwiftUI)** | `k-kohey/axe` | ★103 | MIT | macOS | CLI SwiftUI preview hot reloader | Reference |
| **`ios-builder`** | `MobAI-App/ios-builder` | ★1,274 | MIT | Linux / CI | Build & develop iOS apps without a Mac using GitHub Actions / Codemagic / Bitrise + hot reload | Reference |

## 3. Live Browser Streaming & WebKit / WKWebView Debugging

| Tool | Repo | Stars (Dec 2026) | License | Host OS | Role | `iosmux` Integration |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- |
| **`serve-sim`** | `EvanBacon/serve-sim` | ★3,016 | MIT | macOS / macbox | `npx serve-sim` — 60 FPS MJPEG + WebSocket browser streaming for iOS, iPad, Watch + log forwarding + drag-drop media | `iosmux preview serve-sim`, `iosmux_preview` MCP |
| **`tapflow`** | `jo-duchan/tapflow` | ★2,571 | MIT | macOS / Linux | Self-hosted team-wide iOS & Android simulator live streaming | `iosmux preview tapflow`, `iosmux_preview` MCP |
| **`simutil`** | `dungngminh/simutil` | ★1,244 | MIT | macOS / Linux | Desktop/TUI/CLI simulator launcher, streamer, recorder, automator | Reference |
| **`ios-webkit-debug-proxy`** | `google/ios-webkit-debug-proxy` | ★5,400+ | BSD-3 | Linux / macOS | Chrome DevTools Protocol (CDP) bridge for Safari & `WKWebView` hybrid apps | `iosmux webkit`, `iosmux_preview` (`backend="webkit"`) |

## 4. Verification, Chaos, State Replay & Network Mocking

| Tool | Repo | Stars (Dec 2026) | License | Host OS | Role | `iosmux` Integration |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- |
| **`simbox`** | `anshpay/simbox` | ★3,712 | MIT | Linux x86_64 / macOS | World `snap`/`fork`, loopback HTTP `chaos`/`fault_arm`, SQLite/JSON/plist `diff`/`equiv`, `.simspec` `verify`/`shrink`/`bisect`, `.simtrace` replay, visual/Liquid-Glass/a11y sweeps, multi-OS setup/start | `iosmux simbox`, `iosmux_simbox` MCP + standalone `simbox mcp` |
| **`mitmproxy`** | `mitmproxy/mitmproxy` | ★38,000+ | MIT | Linux / macOS | Per-lane `mitmdump` sidecar for deterministic HTTP API mocking, latency injection & flow dumps | `iosmux proxy`, `iosmux_proxy` MCP |

## 5. AI Agent & UI Test Automation Runners

| Tool | Repo | Stars (Dec 2026) | License | Host OS | Role | `iosmux` Integration |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- |
| **`agent-iphone`** | `minpeter/agent-iphone` | — | MIT | Linux / macOS / Win | Pure-Rust zero-WDA CoreDevice RSD physical iOS 17–27+ daemon (`v0.4.19+`, USB-C, Wi-Fi, Tailscale, clipboard, alerts, `ax-action`, `control-lock`) | `UsbDriver` |
| **`MobileBuildMCP`** | `getsentry/MobileBuildMCP` | ★6,682 | MIT | macOS / Linux | Sentry MCP server for structured mobile build diagnostics & project automation | Cataloged in `iosmux ecosystem` |
| **`argent`** | `software-mansion/argent` | ★3,413 | MIT | macOS / Linux | Token-efficient AI agent toolkit for iOS, Android, web, macOS & TV (drive UI, E2E, profile) | Cataloged in `iosmux ecosystem` |
| **`baguette`** | `tddworks/baguette` | ★2,383 | Apache-2.0 | macOS | Headless control for simulators & real iPhones with 60fps streaming, 3D models & multi-finger gestures | `SimDriver` (`sim_backend = "baguette"`) |
| **`sim-use`** | `lycorp-jp/sim-use` | ★1,600 | Apache-2.0 | macOS | AI agent eyes & hands on iOS Simulator & Android | `SimDriver` (`sim_backend = "sim-use"`) |
| **`AXe`** | `cameroncooke/AXe` | ★500+ | MIT | macOS | Persistent-pipe macOS Simulator accessibility/HID CLI (`axe serve`) | `SimDriver` (`sim_backend = "axe"`) |
| **`ios-simulator-skill`** | `conorluddy/ios-simulator-skill` | ★1,369 | MIT | macOS | Progressive-disclosure Xcode & Simulator skill (incl. Duo support) | Reference |
| **`maestro-runner`** | `devicelab-dev/maestro-runner` | ★559 | Apache-2.0 | Linux / macOS | 100% OSS Go drop-in Maestro alternative for real iOS devices & simulators (no paywall) | `iosmux farm maestro-runner`, `iosmux_farm` MCP |
| **`xcode-mcp-server`** / **`xcodeproj-mcp-server`** | `r-huijts/xcode-mcp-server`, `giginet/xcodeproj-mcp-server` | ★386 / ★135 | MIT | macOS | Xcode project manipulation & build MCPs | Reference for macbox |

## 6. Physical Device Farm, Sensors & Legacy Protocols

| Tool | Repo | Stars (Dec 2026) | License | Host OS | Role | `iosmux` Integration |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- |
| **`pymobiledevice3`** | `doronz88/pymobiledevice3` | ★4,000+ | GPL-3.0 (isolated) | Linux / macOS | Lockdown, DDI mount, DVT Instruments, crash logs, RSD tunnels | `iosmux farm pmd3`, `iosmux_farm` MCP |
| **`go-ios`** | `danielpaulus/go-ios` | ★2,392 | MIT | Linux / macOS / Win | Single-binary Go iOS controller (RSD tunnel, DDI, WDA, syslog, crash reports, location) | `iosmux farm go-ios`, `iosmux_farm` MCP |
| **`device-hub-pro`** | `gitemre/device-hub-pro` | — | MIT | Linux / macOS | Multi-device iOS/Android physical farm dashboard & remote session broker | Cataloged in `iosmux ecosystem` |
| **`Reloc` / `iReloc`** | `Reukix/Reloc`, `copymuse/iReloc` | ★5,660 / ★1,356 | AGPL-3.0 / MIT | iOS / Linux / macOS | Accessory-level virtual GPS simulator (iAP2 / MFi-v3 / NMEA) | `iosmux farm reloc` |
| **`usbip` / `netmuxd` / `uhubctl`** | Linux kernel / `jkcoxson/netmuxd` / `mvp/uhubctl` | — | GPL-2.0 / MIT | Linux | Remote USB-over-IP passthrough, TCP usbmuxd bridge, per-port USB power cycling | `iosmux farm usbip/netmuxd/uhubctl` |
| **`devicectl` / `WDA` / `idb`** | Apple / Appium / Meta | — | Proprietary / Apache-2.0 / MIT | macOS / HTTP | Official CoreDevice CLI, legacy iOS 15–18 WDA HTTP fallback, Facebook `idb` | `iosmux farm devicectl/wda/idb` |

## 7. Host Hypervisors & Provisioning Plane (`iosmux-host`)

| Provider | Upstream | Host OS | Role | `iosmux` Integration |
| :--- | :--- | :--- | :--- | :--- |
| **`macbox`** | `reims-vgpu` / Docker KVM | Linux x86_64 | Local Docker + KVM macOS VM with QMP pause/resume & snapshots | `HostProviderKind::Macbox` |
| **`proxmox`** | Proxmox VE `qm` | Linux cluster | Remote/local Proxmox VE macOS/Linux VM lifecycle + snapshots + template clone | `HostProviderKind::Proxmox` |
| **`tart`** | `cirruslabs/tart` | Apple Silicon Mac | Virtualization.framework macOS VM lifecycle & OCI image cloning | `HostProviderKind::Tart` |
| **`lume`** | `trycua/lume` | Apple Silicon Mac | Lightweight MIT Apple Silicon macOS/Linux VM CLI | `HostProviderKind::Lume` |
| **`agent-sim`** | `Developing-Gamer/agent-sim` (★737) | Linux x86_64 (no GPU) | Headless macOS & iOS simulators on GPU-less Linux VMs | `HostProviderKind::AgentSim` |
| **`qemu`** | QEMU QMP | Any Linux | Direct QMP socket VM lifecycle (`vphone`, `quickemu`, custom KVM) | `HostProviderKind::Qemu` |
| **`custom`** | Shell hooks | Any | Extensible hooks for Orka, UTM, AWS EC2 Mac, Scaleway, etc. | `HostProviderKind::Custom` |

---

## Phase 2 Optimization Roadmap (Post-Exploration)

Once all capabilities are wired in and battle-tested, the next consolidation phase should focus on:
1. **Unified Multi-OS E2E Pipelines**: One `iosmux flow` targeting `iphone + ipad + watch + vision` in parallel (including `x86sim pair` companion sync tests).
2. **Linux Inner-Loop Acceleration**: Chain `iosmux xtool` (build `.app`/`.ipa` on Linux) → `iosmux simbox` (state snapshot + fault injection) → `iosmux crawl`/`matrix` (visual & a11y QA) with zero `macbox` round-trips for pure SwiftUI apps.
3. **Real-Device Instant Preview**: Wire `peek dev` + `agent-iphone` so edits on Linux hot-reload onto the plugged-in USB iPhone 16 in ~1.5s while `iosmux` captures live screenshots & logs.
4. **Unified Web Preview Hub**: Consolidate `x86sim serve` (`:7380`), `serve-sim` (`:3200`), and `ios_webkit_debug_proxy` (`:9221`) behind a single `iosmux dashboard` multiplexer.
