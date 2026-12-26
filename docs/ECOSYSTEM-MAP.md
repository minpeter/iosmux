# Apple / iOS / watchOS / visionOS / tvOS Open-Source Ecosystem Map (`iosmux v0.15.0`)

> **Last verified:** `2026-12-25` · **Target baseline:** `iosmux v0.15.0`

Comprehensive inventory of open-source runtimes, Linux builders, live previews, chaos/verification engines, UI automation frameworks, device farm bridges, and macOS VM hypervisors integrated or tracked by `iosmux`.

All external tools are invoked **strictly out-of-process** over CLI / SSH / QMP / Unix socket / stdio IPC to preserve `iosmux`'s MIT license boundary. Copyleft (`GPL-*`, `AGPL-*`, `LGPL-*`) and noncommercial (`PolyForm Noncommercial 1.0.0`) projects are explicitly flagged and never linked in-process.

---

## 1. Simulator & Virtual iOS Runtimes

| Tool | Repo | Stars (2026-12-25) | License | Host OS | Role | `iosmux` Integration |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- |
| **`x86sim`** | `x86sim/x86sim` | ★816 | GPL-3.0 (isolated) | Linux x86_64 | `v0.20.0` — VM-less Apple 27.x Simulators (**iOS 27.3, iPadOS, watchOS, visionOS, tvOS, Duo**) via ARM64→x86_64 AOT/live JIT + Darling + Vulkan `mtlvk`/LLVM 23 lavapipe/`vrooom` + feature presets + KSM + cgroup freeze | `X86SimDriver`, `iosmux runtime`, `iosmux pair`, `iosmux pool` |
| **`tiann/iDroid`** | `tiann/iDroid` | ★20,794 | GPL-3.0 (isolated) | ARM64 Linux (Docker) | `v0.12.0` — VM-less, zero-emulation stock iOS 27.2.1 / iPadOS / watchOS / tvOS userland on ARM64 Linux (Graviton, Ampere, Asahi) | Tracked ARM64 Linux lane |
| **`vphone-cli`** | `Lakr233/vphone-cli` | ★17,699 | MIT | **Apple Silicon Mac only** | `v3.4.2` — Virtualized ARM64 iOS (`vresearch101`) via **`Hypervisor.framework` (no QMP)**; controlled over `vphone.sock` / `vphone-launchpad-cli` | `VphoneDriver` (macOS transport) |
| **`vphone-linux`** | `YahiaAngelo/vphone-linux` | ★581 | MIT / QEMU GPL-2.0 (isolated) | Linux x86_64 / ARM64 KVM | `v0.9.1` — Virtualized ARM64 iOS 27 (`vresearch101`) on Linux via QEMU (TCG+Vulkan `reims-vgpu` or KVM), QMP, 7–9s snapshots & `vphone mcp` | `VphoneDriver` (Linux QMP transport) |
| **`simslim`** | `MobAI-App/simslim` | ★5,147 | MIT | macOS | `v0.19.0` — Disables ~180 unneeded simulator daemons (~4× less RAM), `on --no-boot`, `auto --no-reboot`, `simslim clone`, macOS 27.2.x `FB25870208` RAM probe | `SimDriver` (`simslim_mode = "auto"`) |
| **`Carryseed`** | `everettjf/carryseed` | ★612 | GPL-3.0 (isolated) | Apple Silicon Mac | `v0.16.2` — `iDroid` macOS fork running unmodified iOS firmware userspace (`ikernel` + `libkrun` ARM64 VM + Metal passthrough, `app debug`, <10s boot) | Tracked (Apple Silicon Mac only) |
| **`xnulinux`** | `AFK-surf/xnulinux` | ★6,935 | OSS | Linux | Experimental XNU/Darwin-on-Linux kernel & userspace runtime compatibility layer | Tracked research lane |
| **`kido`** | `kido-sh/kido` | ★566 | Apache-2.0 | ARM64 Linux | ~1s-boot ARM64 Linux Darwin microVM runtime | Tracked ARM64 Linux lane |
| **`SimRun`** | `unixzii/SimRun` | ★435 | MIT | macOS | Runs iOS Simulator `.app` bundles directly without booting a full Simulator instance | Reference (fast launch) |
| **`ioswine`** | `dipa-studio/ioswine` | ★183 | MIT | Linux | Clean-room Linux iOS binary compatibility layer | Tracked clean-room lane |
| **`reimv` / `fastqvm`** | `Kuddev/reimv` (`fastqvm`) | ★152 | Apache-2.0 | Linux | Fast QEMU-based virtualized Apple runtime harness | Tracked Linux VM lane |
| **`isim`** | `kolabs-dev/isim` | ★91 | Apache-2.0 | Linux x86_64 / ARM64 | `v0.36.0` (stalled since `2026-11-10`) — Pure-Rust Mach-O/dyld loader + UIKit/SwiftUI harness | Cataloged clean-room lane |
| **`XCLoom`** | `xcloom/xcloom` | ★2 | FSL-1.1 / Apache-2.0 | macOS / Linux | Rust Xcode replacement with app-aware `--for` simulator slimming (150 daemons, -63% RAM), APFS `clonefile` CAS & `.dylib` hot patching | Reference (app-aware slimming) |
| **`avdslim`** | `kdbhalala/avdslim` | ★398 | MIT | macOS / Linux / Win | Android AVD counterpart to `simslim` (QEMU `-lowram`, `-gpu host`, 45+ daemon disable, -71% RAM) | Cross-ref (`agent-android`) |

## 2. Linux-Native Swift / iOS Build, Signing & Live Preview Toolchains

| Tool | Repo | Stars (2026-12-25) | License | Host OS | Role | `iosmux` Integration |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- |
| **`paron`** | `matinzd/paron` | — | MIT (bundled `swift-build`: Apache-2.0) | Linux / macOS | Linux-native `.xcodeproj`/`.xcworkspace` & SwiftPM iOS builder (`paron xcodebuild`, `paron build`) powered by Apple `swift-build` (ARM64 simulator & device `.app` without a Mac) | `iosmux dev --build-backend auto\|paron` (Linux-first fast path + auto `macbox` fallback) |
| **`xtool`** | `xtool-org/xtool` | ★19,655 | MIT | Linux / macOS / Win | `1.26.0` / `2.0.0-beta.5` — Cross-platform Xcode replacement: build, sign & deploy SwiftPM iOS apps on Linux (`2.0.0-beta.5` bundles Linux `actool` + `xcstringstool`) | `iosmux xtool`, `iosmux_xtool` MCP |
| **`AssetKit`** | `xtool-org/AssetKit` | — | MIT | Linux / macOS | Linux-native `.xcassets` → `Assets.car` (`actool`) & `xcstringstool` compiler powering `xtool 2.0` (requires `rsvg-convert`) | Bundled via `xtool 2.0` |
| **`iloader`** | `nab138/iloader` | ★6,240 | MIT | Linux / macOS / Win | `v2.4.5` — De facto cross-platform iOS sideloader & provisioning CLI/GUI; supersedes `khcrysalis/Impactor` (**archived 2026-11-17**) | Cataloged in `iosmux ecosystem` |
| **`zsign`** | `zhlynn/zsign` | ★2,011 | MIT | Linux / macOS | `v1.1.3` — Cross-platform Mach-O & `.ipa` signing with `.p12` + `.mobileprovision` | `iosmux artifact resign` |
| **`apple-codesign-quick`** | `apple-codesign-quick` | — | MIT / Apache-2.0 | Linux / macOS / Win | `v0.2.0` — Fast pure-Rust Apple code-signing crate replacing stalled `indygreg/apple-codesign` | Candidate in-process signer |
| **`rxctools` (`rxc`)** | `software-mansion-labs/rxctools` (ex-`kmagiera/rxctools`) | — | MIT | Linux / macOS | `v0.5.1` — Rust Xcode iPhone CLI (`rxc devicectl`, `rxc sign app`, `rxc xcodebuild test-without-building`, `rxc tunnel`) | Cataloged in `iosmux ecosystem` (`rxc`) |
| **`isideload`** | `nab138/isideload` | — | MIT | Linux / macOS / Win | `0.6.4` — **Library-only Rust crate** for `.ipa` signing/sideloading (`isidecli` binary pending PR #39; use `iloader` for CLI) | Cataloged (library-only) |
| **`xcross`** | `arxdeus/xcross` | ★289 | AGPL-3.0 (isolated) | Linux | Linux→TestFlight cross-build pipeline for Flutter, KMP & Swift iOS apps | Reference (isolated CLI) |
| **`rules_applecross`** | `apple-cross-toolchain/rules_applecross` | ★86 | Apache-2.0 | Linux | Bazel Linux-to-iOS cross-compilation ruleset with `actool` + `metal-clang` | Reference (Bazel Linux builds) |
| **`simless`** | `abacusai/simless` | ★59 | Apache-2.0 | Apple Silicon Mac | `v0.8.0` (**Kitless mode**) — **Tier 0** zero-source-edit `#Preview` discovery, headless SwiftUI a11y tree & PNG renderer, ~2s hot-reload (~30 MB/host) | `iosmux preview simless`, `iosmux_preview` (`backend="simless"`) |
| **`peek`** | `kimikr/peek` | ★30 | MIT | Linux → real iPhone | Live SwiftUI `#Preview` / `@main` hot-reload (1–2s signed `.dylib` → `dlopen`) + `peek test` on real iPhone without a Mac | `iosmux preview peek`, `iosmux_preview` MCP |
| **Xcode 27.2+/27.3 RC Headless MCP (`RenderPreview`)** | Apple `xcrun mcpbridge`, `appcoda/swiftui-preview-cli`, `artemnovichkov/xcode-mods` | ★0 / ★36 | Proprietary / MIT wrappers | macOS (Xcode 26.3+/27.3 RC) | **Tier 1** official pixel-exact `#Preview` headless MCP rendering (Xcode 27.3 RC requires `workspaceIdentifier` & array `previewVariantOverrides`) | `iosmux preview xcode-mcp`, `iosmux_preview` (`backend="xcode-mcp"`) |
| **`XcodeMCPKit`** | `lynns-lab/XcodeMCPKit` | ★33 | MIT | macOS | `v0.30.0` — Swift MCP client/wrapper already updated for Xcode 27.3 RC `RenderPreview` & `workspaceIdentifier` | Reference for `xcode-mcp` |
| **`xcrun-mcpbridge-tools-list`** | `farkasseb/xcrun-mcpbridge-tools-list` | — | MIT | macOS | Live catalog & schema diff tracker of Apple's `xcrun mcpbridge` tools across Xcode 27.x releases | Reference (protocol tracking) |
| **`Prefire`** | `BarredEwe/Prefire` | ★544 | Apache-2.0 | macOS | **Tier 1** `#Preview`/`@Previewable` snapshot/a11y generator + built-in AI-agent MCP server (`prefire mcp`) | `iosmux preview prefire`, `iosmux_preview` (`backend="prefire"`) |
| **`SnapshotPreviews`** | `getsentry/SnapshotPreviews` | ★633 | MIT | macOS | Zero-boilerplate runtime discovery & PNG/JSON snapshot export of SwiftUI/UIKit `#Preview` across all 5 Apple OSes | Reference (CI visual-regression feeder) |
| **`InjectionNext` / `Inject`** | `johnno1962/InjectionNext`, `krzysztofzablocki/Inject` | ★454 / ★3,500 | MIT | macOS | Sub-second `.dylib` hot-swapping inside running Simulator/device apps (`InjectionNext` v2.0.1+ includes MCP server) | Reference (inner-loop hot reload) |
| **`swiftui-rune-preview`** | `timsonner/swiftui-rune-preview` | ★0 | MIT | Linux (Vulkan / `lavapipe`) | Clean-room pure-Linux SwiftUI hot-reload (~2s) + headless PNG & JSON tree renderer (`SwiftUILinux` + Rust/Rune) | Tracked clean-room Linux lane |
| **`axe` (SwiftUI)** | `k-kohey/axe` | ★103 | MIT | macOS | CLI SwiftUI preview hot reloader | Reference |
| **`ios-builder`** | `MobAI-App/ios-builder` | ★1,274 | MIT | Linux / CI | Build & develop iOS apps without a Mac using GitHub Actions / Codemagic / Bitrise + hot reload | Reference |

## 3. Live Browser Streaming, MCP Apps & WebKit / WKWebView Debugging

| Tool | Repo | Stars (2026-12-25) | License | Host OS | Role | `iosmux` Integration |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- |
| **`ios-webkit-debug-proxy`** | `google/ios-webkit-debug-proxy` | ★6,223 | BSD-3 | Linux / macOS | `v1.9.3` (WebSocket overflow `#442`/`#444` patched) — Chrome DevTools Protocol (CDP) bridge for Safari & `WKWebView` hybrid apps | `iosmux webkit`, `iosmux_preview` (`backend="webkit"`) |
| **`serve-sim`** | `EvanBacon/serve-sim` | ★3,026 | Apache-2.0 | **Apple Silicon (`arm64`) macOS only** | `npx serve-sim` — 60 FPS MJPEG + WebSocket browser streaming for iOS, iPad, Watch + log forwarding (incompatible with x86_64 `macbox`) | `iosmux preview serve-sim`, `iosmux_preview` MCP |
| **`tapflow`** | `jo-duchan/tapflow` | ★2,664 | MIT | macOS / Linux | `v0.37.0` — Self-hosted team-wide iOS & Android simulator live streaming (`:4000` default; AI QA stabilization + Linux Android setup) | `iosmux preview tapflow`, `iosmux_preview` MCP |
| **`simutil`** | `dungngminh/simutil` | ★1,244 | MIT | macOS / Linux | `app-v0.8.0` — Desktop/TUI/CLI simulator launcher, streamer, recorder & Maestro-standardized automator | Reference |
| **`dsh-ios`** | `ZSeven-W/dsh-ios` | ★499 | MIT | macOS | Lightweight iOS live preview & device screen streaming harness | Reference |
| **`sim-agentation`** | `lcandy2/sim-agentation` | ★68 | Apache-2.0 | macOS | Interactive visual UI annotation & agent feedback overlay for iOS Simulator | Reference (visual QA overlay) |
| **`tether`** | `ldakhoa/tether` | ★48 | GPL-3.0 (isolated) | macOS / Linux | `v0.8.0` — Rust live iOS device/simulator screen streaming & remote control bridge | Reference (isolated CLI) |
| **`ios-simulator-mcp-app`** | `Veynode/ios-simulator-mcp-app` | — | MIT | macOS | **MCP Apps (`ext-apps`)** interactive live simulator widget embedded directly inside chat UIs | Reference (`iosmux ui` MCP App track) |

## 4. Verification, Chaos, State Replay & Network Mocking

| Tool | Repo | Stars (2026-12-25) | License | Host OS | Role | `iosmux` Integration |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- |
| **`mitmproxy`** | `mitmproxy/mitmproxy` | ★48,045 | MIT | Linux / macOS | `v12.3.2` (Brotli **CVE-2026-111497** patched, HTTP/3 QUIC) — Per-lane `mitmdump` sidecar for deterministic API mocking, latency injection & flow dumps | `iosmux proxy`, `iosmux_proxy` MCP |
| **`Shopify/toxiproxy`** | `Shopify/toxiproxy` | ★12,622 | MIT | Linux / macOS | Deterministic TCP chaos proxy (latency, jitter, bandwidth caps, resets, partitions) | Candidate TCP chaos sidecar |
| **`mobilerun` / `iOSWorld`** | `droidrun/mobilerun` | ★10,486 | MIT | Linux / macOS | Mobile agent evaluation harness & `iOSWorld` real-app benchmark suite | Benchmark & eval reference |
| **`simbox`** | `anshpay/simbox` | ★3,781 | MIT | Linux x86_64 / macOS | `v0.5.0` — Tier-1 Rust `WorldDriver` (`android`, `linux-x86sim`, `mac-native`), `snap`/`fork`, `MultiWorld` (2–32 nodes), QEMU `icount`/`rr`, SQLite diff, 19 MCP tools, `simbox play` motion replay | `iosmux simbox`, `iosmux_simbox` MCP + `simbox mcp` |
| **`tear`** | `anomalyco/tear` | ★2,271 | MIT | Linux / macOS | Deterministic Simulation Testing (DST) & model-based shrinking engine (`tpbt1_`/`tpbt2_` replay tokens) for Swift Testing/XCTest, Rust & TS | Synergy partner for `iosmux qa` |
| **`accessibility-agents`** | `Community-Access/accessibility-agents` | ★480 | MIT | Cross-platform | Automated WCAG 2.2 AA accessibility auditing agent toolkit | Reference for `iosmux crawl` a11y |
| **`harness`** | `awizemann/harness` | ★369 | MIT | macOS / Linux | VLM-driven exploratory QA & UX friction report generator | Reference for visual QA sweeps |

## 5. AI Agent, UI Test Automation & Multi-Agent Pooling

| Tool | Repo | Stars (2026-12-25) | License | Host OS | Role | `iosmux` Integration |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- |
| **`mobile-mcp`** | `mobile-next/mobile-mcp` | ★11,571 | Apache-2.0 | macOS / Linux (Android) | High-adoption cross-platform iOS & Android MCP automation server (~980 tok/sign-in; macOS-dependent for iOS) | Primary ecosystem benchmark peer |
| **`MobileBuildMCP`** | `getsentry/MobileBuildMCP` (ex-`XcodeBuildMCP`) | ★6,687 | MIT | macOS / Linux | `v2.7.1` — Sentry MCP server for structured mobile build diagnostics & project automation | Cataloged in `iosmux ecosystem` |
| **`agent-device`** | `callstack/agent-device` (ex-`callstackincubator/agent-device`) | ★5,887 | MIT | macOS / Linux (Android) | `v0.22.14` — Cross-platform agent CLI/MCP (`open --no-snapshot`, `gesture pan`; ~664 tok/sign-in, macOS-dependent for iOS) | Ecosystem benchmark peer |
| **`argent`** | `software-mansion/argent` | ★3,440 | **Apache-2.0 + proprietary closed-source binaries** | macOS / Linux | `v0.40.0` — Token-efficient AI agent toolkit for iOS, Android, web, macOS & TV (closed-source binary components) | Cataloged in `iosmux ecosystem` (license-flagged) |
| **`AXe`** | `cameroncooke/AXe` | ★2,485 | **GPL-3.0 (isolated)** | macOS | `v2.3.0` — Persistent-pipe Simulator & real-device (`--agent`) AX/HID CLI, `split-view`, `--web` WKWebView, `settings set --appearance/--liquid-glass` | `SimDriver` (`sim_backend = "axe"`) |
| **`baguette`** | `tddworks/baguette` | ★2,389 | Apache-2.0 | macOS | `v0.6.1` — Headless Simulator & real-iPhone control (CoreDevice 699 Universal HID, `baguette heal`, NDJSON `input` pipe, 60fps streaming) | `SimDriver` (`sim_backend = "baguette"`) |
| **`ios-simulator-mcp`** | `joshuayoes/ios-simulator-mcp` | ★2,249 | MIT | macOS | Popular lightweight macOS iOS Simulator MCP server (`simctl` + AX) | Ecosystem peer |
| **`sim-use`** | `lycorp-jp/sim-use` | ★1,610 | Apache-2.0 | macOS | `v0.16.1` — AI agent eyes & hands on iOS Simulator & Android (visual coordinate default, iPhone Duo cover tab, native video capture) | `SimDriver` (`sim_backend = "sim-use"`) |
| **`ios-simulator-skill`** | `conorluddy/ios-simulator-skill` | ★1,369 | MIT | macOS | Progressive-disclosure Xcode & Simulator skill (incl. iPhone Duo support) | Reference |
| **`iphone-control`** | `Derrors/iphone-control` | ★783 | MIT | macOS / Linux | Pure-Rust physical iOS 27+ device control **without an Apple ID** | Reference for zero-signing USB lane |
| **`swipt`** | `swipt-automation/swipt` | ★676 | GPL-3.0 (isolated) | macOS | Go single-JS/TS-REPL MCP over CoreDevice + AX minimizing multi-turn agent round-trips | Reference (REPL MCP pattern) |
| **`maestro-runner`** | `devicelab-dev/maestro-runner` | ★574 | Apache-2.0 | Linux / macOS | 100% OSS Go drop-in Maestro alternative for real iOS devices & simulators (`--launch-env`, no paywall) | `iosmux farm maestro-runner`, `iosmux_farm` MCP |
| **`terminal-phone`** | `govijr/terminal-phone` | ★472 | MIT | macOS | Inline live phone display inside Ghostty/kitty/WezTerm/VS Code terminals + `@e4` short-ref MCP | Reference (inline TUI & short refs) |
| **`xcode-mcp-server` / `xcodeproj-mcp-server`** | `r-huijts/xcode-mcp-server`, `giginet/xcodeproj-mcp-server` | ★386 / ★135 | MIT | macOS | Xcode project manipulation & build MCP servers | Reference for `macbox` |
| **`iphone-cli`** | `HyunSeob/iphone-cli` | ★292 | MIT | macOS / Linux | Pure-Rust unsigned accessibility control CLI for physical iPhones | Reference for `UsbDriver` |
| **`agent-iphone`** | `minpeter/agent-iphone` | ★227 | **AGPL-3.0 (isolated)** | Linux / macOS / Win | `v0.4.33` — Pure-Rust zero-WDA CoreDevice RSD physical iOS 17–27+ daemon (`lock_policy = strict`, USB-C, Wi-Fi, Tailscale, `ax-action`, `control-lock`) | `UsbDriver` (out-of-process IPC) |
| **`satellites`** | `joshuanewton/satellites` | ★136 | MIT | macOS | Lightweight iOS Simulator companion & agent automation CLI | Reference |
| **`embody`** | `LambdaTest/embody` | ★128 | Apache-2.0 | Cloud / Hosted | Hosted cloud single-MCP mobile automation server (cloud counterpart to local-first `iosmux`) | Cloud-MCP comparison peer |
| **`xq`** | `freddi-kit/xq` | ★86 | MIT | macOS | Concise CLI/MCP iOS Simulator query & UI automation helper | Reference |
| **`hinge`** | `artemnovichkov/hinge` | ★48 | MIT | macOS | Foldable iPhone Duo hinge-angle & posture control CLI for Xcode 27.3+ Simulator | Reference (Duo `XCUIHinge`) |
| **`trail`** | `ailtonvivaz/trail` | ★26 | Apache-2.0 | macOS / Linux | Automated E2E testing driving real VoiceOver & TalkBack screen readers | Reference (real VoiceOver QA) |
| **`simulator-use`** | `NoMac-app/simulator-use` | — | MIT | macOS | Ultra-compact iOS Simulator agent CLI & public token-efficiency benchmark (~194 tok/sign-in) | Token-budget benchmark target |

### Multi-Agent Simulator Pooling & Build-Lane Peers

| Tool | Repo | Stars (2026-12-25) | License | Host OS | Role | `iosmux` Relevance |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- |
| **`simfleet`** | `entropyconquers/simfleet` | ★130 | MIT | macOS | Multi-simulator fleet manager with React Native Metro port leasing | Reference for `iosmux pool` |
| **`manzanas`** | `BariBariGood/manzanas` | ★23 | Apache-2.0 | macOS | Cross-Mac warm simulator pool with persistent run journal | Reference for multi-Mac pools |
| **`simx` / `sim-guard` / `SimPilot` / `simflock`** | `namvox/simx`, `annayal-consumerxai/sim-guard`, `haithamassoli/SimPilot`, `danmunoz/simflock` | ★22 / ★16 / ★0 / ★3 | MIT | macOS | `simslim` lease peers: TTL leases + WS streaming (`simx`), `MIN_FREE_PCT` RAM guard (`sim-guard`), log validator (`SimPilot`), warm `--app` affinity (`simflock`) | Reference patterns for `EphemeralSimPool` |
| **`atc`** | `rock3r/atc` | ★20 | Apache-2.0 | macOS | Warm-affinity FIFO simulator pool scheduler | Reference for idle-TTL warm clones |
| **`warden`** | `delacournz/warden` | ★6 | MIT | macOS | SQLite WAL short-lease + heartbeat dual-TTL simulator lock manager | Reference for lease persistence |
| **`xclane`** | `stefanoshea/xclane` | ★4 | MIT | macOS | APFS `clonefile` fixed-path Xcode build lanes for parallel agents | Reference for parallel build isolation |

## 6. Physical Device Farm, Sensors & Legacy Protocols

| Tool | Repo | Stars (2026-12-25) | License | Host OS | Role | `iosmux` Integration |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- |
| **`Reloc`** *(Discontinued)* | `Reukix/Reloc` | ★5,781 | AGPL-3.0 (isolated) | iOS / macOS | **Discontinued & incompatible with iOS 27.4 beta** (iAP2/MFi-v3 GPS spoofing broken); superseded by `GeoPort` | Deprecated (`iosmux farm reloc`) |
| **`pymobiledevice3`** | `doronz88/pymobiledevice3` | ★3,286 | GPL-3.0 (isolated) | Linux / macOS | `v11.83.2` (**GHSA-37x3-57cr-78rg** patched) — `tunneld --upstream` federation + circuit breaker, Xcode 27.3 DDI, on-device MP4 recording, IndigoHID, `--remotepairing-host` | `iosmux farm pmd3`, `iosmux_farm` MCP |
| **`GeoPort`** | `GeoPortApp/geoport-desktop` | ★3,193 | OSS | Linux / macOS / Win | Active cross-platform virtual GPS simulator for physical iOS devices (active successor to discontinued `Reukix/Reloc`) | Successor for `iosmux farm` GPS |
| **`go-ios`** | `danielpaulus/go-ios` | ★2,399 | MIT | Linux / macOS / Win | Single-binary Go iOS controller (RSD tunnel, DDI, WDA, syslog, crash reports, location) | `iosmux farm go-ios`, `iosmux_farm` MCP |
| **`prod-FARM-IOS-Core`** | `annayal-consumerxai/prod-FARM-IOS-Core` | ★1,993 | Apache-2.0 | Linux / macOS | Production physical iOS device farm core orchestration engine | Reference for farm scaling |
| **`iReloc`** | `copymuse/iReloc` | ★1,548 | **AGPL-3.0 (isolated)** | iOS / Linux / macOS | `v1.1.0` — Accessory-level virtual GPS simulator (iAP2 / MFi-v3 / NMEA) | `iosmux farm reloc` (out-of-process) |
| **`GADS`** | `shamanec/GADS` | ★458 | AGPL-3.0 (isolated) | Linux / macOS | Go/Appium Device Streaming physical iOS/Android farm & web broker | Reference (isolated farm peer) |
| **`RoamRun`** | `mh-mobile/RoamRun` | ★432 | MIT | Linux / macOS | Physical mobile device test runner & remote execution bridge | Reference for remote device runs |
| **`iphone-link` + `devicehub_rs`** | `kelvindaniyar/iphone-link`, `jkcoxson/devicehub_rs` | ★327 / — | GPL-3.0 (isolated) / MIT | Linux / macOS | Rust 60fps CoreDevice screen mirroring (`iphone-link`) paired with Rust RSD/device hub multiplexing (`devicehub_rs`) | Reference for Linux live device view |
| **`usbip` / `netmuxd` / `uhubctl`** | Linux kernel / `jkcoxson/netmuxd` / `mvp/uhubctl` | — / ★228 / — | GPL-2.0 / **LGPL-2.1** / GPL-2.0 | Linux | Remote USB-over-IP passthrough, TCP `usbmuxd` bridge (`netmuxd v0.4.4`), per-port USB power cycling | `iosmux farm usbip/netmuxd/uhubctl` |
| **`MirrOS`** | `Cristiant2608/MirrOS` | ★10 | MIT | Linux (Wayland / X11) | Lightweight `scrcpy`-style Linux CoreDevice screen mirroring for physical iPhones | Reference for Linux mirroring |
| **`rust-ios-device`** | `oslo254804746/rust-ios-device` | ★9 | Apache-2.0 | Linux / macOS | Pure-Rust CoreDevice protocol client verified on iOS 27.2 | Reference for Rust CoreDevice |
| **`device-hub-pro`** | `gitemre/device-hub-pro` | — | MIT | Linux / macOS | Multi-device iOS/Android physical farm dashboard & remote session broker | Cataloged in `iosmux ecosystem` |
| **`devicectl` / `appium-ios` / `idb`** | Apple / `appium/appium-ios` (ex-`WebDriverAgent`) / Meta | — | Proprietary / Apache-2.0 / MIT | macOS / HTTP | Official CoreDevice CLI, `appium-ios v17.7.1` legacy WDA HTTP fallback, Meta `idb` | `iosmux farm devicectl/wda/idb` |

## 7. Host Hypervisors, Bare-Metal & Provisioning Plane (`iosmux-host`)

| Provider / Tool | Upstream | Stars (2026-12-25) | License | Host OS | Role | `iosmux` Integration |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- |
| **`lume` (`cua`)** | `trycua/cua` (ex-`trycua/lume`) | ★37,058 | MIT | Apple Silicon Mac | `lume-v0.11.5` — Lightweight Apple Silicon macOS/Linux VM CLI (`--unattended tahoe`, `lume shutdown`, `LUME_TELEMETRY_ENABLED=0`) | `HostProviderKind::Lume` |
| **`tart` / `orchard`** | `openai/tart`, `openai/orchard` (ex-`cirruslabs/*`) | ★8,449 / ★661 | FSL-1.1 / MIT | Apple Silicon Mac | `tart 2.43.0` (`--vsock-socket` zero-DHCP host socket + `tart-guest-agent v0.16.0`) & `orchard 0.59.0` (WireGuard VM fleet orchestration) | `HostProviderKind::Tart` |
| **`Project Malum`** | `Cam396/ProjectMalum` | ★914 | MIT | Raspberry Pi 5 (ARM64) | `v0.3.2` — **Bare-metal macOS 27 on Raspberry Pi 5** hardware bring-up *(moved from §2)* | Tracked ARM64 bare-metal host |
| **`agent-sim`** | `Developing-Gamer/agent-sim` | ★741 | Apache-2.0 | Linux x86_64 | `v0.4.1` — **`x86sim`-based VM-less Linux AI agent layer** (not a macOS VM hypervisor) | `HostProviderKind::AgentSim` |
| **`macOS-vz-kubelet`** | `agoda-com/macOS-vz-kubelet` | ★416 | Apache-2.0 | Apple Silicon Mac | Kubernetes Virtualization.framework kubelet scheduling ephemeral macOS VMs as K8s pods | Reference (K8s Mac fleet) |
| **`osx-proxmox-next`** | `lucid-fabrics/osx-proxmox-next` | ★340 | MIT | Linux (Proxmox VE 9) | `v0.42.7` — One-command Proxmox VE 9 macOS Tahoe VM provisioning & template builder | Provisioning companion for `HostProviderKind::Proxmox` |
| **`macbox`** | `0xdaniell/macbox` (`reims-vgpu` / Docker KVM) | ★197 | **PolyForm Noncommercial 1.0.0** *(noncommercial only!)* | Linux x86_64 | Local Docker + KVM macOS VM with QMP pause/resume & snapshots. **Noncommercial license boundary: prohibited for commercial use/redistribution without separate license** | `HostProviderKind::Macbox` (user-supplied, isolated) |
| **`cuprum`** | `quickemu-project/cuprum` | — | GPL-3.0 (isolated) | Linux x86_64 | Quickemu-family Linux KVM macOS VM with VirtIO-GPU + Vulkan Venus Metal driver | Tracked Linux KVM graphics lane |
| **`proxmox`** | Proxmox VE `qm` | — | AGPL-3.0 (host infra) | Linux cluster | Remote/local Proxmox VE macOS/Linux VM lifecycle + snapshots + template clone | `HostProviderKind::Proxmox` |
| **`qemu`** | QEMU QMP | — | GPL-2.0 (isolated) | Any Linux | Direct QMP socket VM lifecycle (`vphone-linux`, `quickemu`, custom KVM) | `HostProviderKind::Qemu` |
| **`custom`** | Shell hooks / Cloudflare Containers | — | User-defined | Any | Extensible hooks for Orka, UTM, AWS EC2 Mac, Scaleway, and Cloudflare Containers (up to 8 vCPU / 24 GiB RAM / 40 GB disk, 30-day snapshot TTL) | `HostProviderKind::Custom` |

---

## 8. Late-2026 Protocol & Benchmark Shifts

- **Xcode 27.3 RC (`27C47`) & iOS 27.4 Beta**:
  - `xcrun mcpbridge` now mandates `workspaceIdentifier`, and `RenderPreview` switched to array-typed `previewVariantOverrides` plus `snapshot.path` (already tracked by `lynns-lab/XcodeMCPKit v0.30.0` and `farkasseb/xcrun-mcpbridge-tools-list`).
  - CoreSimulator enforces strict `root:wheel 755` integrity checks; CoreDevice `699` altered stream symbols (`baguette v0.6.1` patched); iPhone Duo adds `XCUIHinge` (`artemnovichkov/hinge`).
  - iOS 27.4 beta breaks accessory iAP2/MFi-v3 GPS spoofing (`Reukix/Reloc` discontinued; migrate to `GeoPort`).
- **MCP `2026-07-28` (`rmcp v3.17.0`)**:
  - Introduces stateless `server/discover`, `resultType: "complete"`, `io.modelcontextprotocol/tasks`, and `subscriptions/listen`.
  - **MCP Apps (`ext-apps`)** enables interactive live simulator views embedded directly in chat clients (`Veynode/ios-simulator-mcp-app`).
- **Token-Efficiency Benchmark Landscape**:
  - Per-turn token budget on standard sign-in flows is now the primary agent-automation metric: `RocketSim` (**161 tok**) and `NoMac-app/simulator-use` (**194 tok**) lead, followed by `callstack/agent-device` (**664 tok**) and `mobile-next/mobile-mcp` (**980 tok**), versus Apple's official `Xcode 27 MCP` (**12,732 tok**). `iosmux --profile agent` targets `<300 tok` with compact AX diffs and bounded tool schemas.

---

## Phase 2 Optimization Roadmap (Post-Exploration)

1. **Unified Multi-OS E2E Pipelines**: One `iosmux flow` targeting `iphone + ipad + watch + vision` in parallel (including `x86sim pair` companion sync tests and iPhone Duo `XCUIHinge` states).
2. **Linux Inner-Loop Acceleration**: Chain `paron` (Linux-native `.xcodeproj`/`.xcworkspace` builds via `iosmux dev --build-backend auto`) and `iosmux xtool` (`2.0` + `AssetKit`) → `x86sim` + `iosmux simbox v0.5.0` (state snapshot + fault injection) → `iosmux crawl`/`matrix` (visual & a11y QA) with zero `macbox` round-trips for compatible SwiftUI/UIKit iOS apps (and automatic `macbox` fallback when Xcode-only phases are needed).
3. **Real-Device Instant Preview**: Wire `peek dev` + `agent-iphone v0.4.33` so edits on Linux hot-reload onto a plugged-in USB iPhone in ~1.5s while `iosmux` captures live screenshots & logs.
4. **Unified Web Preview Hub**: Consolidate native `iosmux ui` MJPEG streaming (`x86sim` SHM + x86_64 `macbox`), `serve-sim` (Apple Silicon macOS), `tapflow` (`:4000`), and `ios_webkit_debug_proxy` (`:9221`) behind one `iosmux dashboard` multiplexer and future MCP App (`ext-apps`) widget.
