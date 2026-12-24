//! Apple/iOS/watchOS/visionOS/tvOS open-source ecosystem catalog, live host probe,
//! and out-of-process bridges for Linux SwiftUI builders (`xtool`), live previews
//! (`peek`, `serve-sim`, `tapflow`, `x86sim serve`), WebKit CDP (`ios-webkit-debug-proxy`),
//! and alternative runners (`maestro-runner`, `go-ios`, `argent`).

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::process::Command;

use crate::config::{HostConfig, HostTransport};
use crate::error::{IosmuxError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EcosystemCategory {
    SimulatorRuntime,
    LinuxSwiftBuild,
    LivePreviewStreaming,
    VerificationChaos,
    AutomationRunner,
    PhysicalFarm,
    HostHypervisor,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EcosystemToolSpec {
    pub id: String,
    pub category: EcosystemCategory,
    pub binary: String,
    pub upstream: String,
    pub license: String,
    pub platforms: Vec<String>,
    pub summary: String,
    pub install_hint: String,
    pub iosmux_surface: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EcosystemToolProbe {
    #[serde(flatten)]
    pub spec: EcosystemToolSpec,
    pub installed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_path: Option<String>,
    /// Remote configured hosts (e.g. `macbox`) where this tool binary was found on PATH.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub remote_paths: BTreeMap<String, String>,
}

impl EcosystemToolProbe {
    /// True if installed locally OR on at least one configured remote host.
    pub fn available_anywhere(&self) -> bool {
        self.installed || !self.remote_paths.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EcosystemReport {
    pub total: usize,
    pub installed_count: usize,
    /// Number of tools available locally OR on at least one configured remote host.
    #[serde(default)]
    pub available_anywhere_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub probed_hosts: Vec<String>,
    pub tools: Vec<EcosystemToolProbe>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalToolOutput {
    pub ok: bool,
    pub command: String,
    pub exit_code: i32,
    pub elapsed_ms: u64,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpawnedProcessInfo {
    pub backend: String,
    pub command: Vec<String>,
    pub pid: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    pub log_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh_host: Option<String>,
}

/// Canonical catalog of all process-isolated external tools recognized by `iosmux`.
pub fn ecosystem_catalog() -> Vec<EcosystemToolSpec> {
    vec![
        // 1. Simulator Runtimes
        tool(
            "x86sim",
            EcosystemCategory::SimulatorRuntime,
            "x86sim",
            "https://github.com/x86sim/x86sim",
            "GPL-3.0 (process-isolated)",
            &["linux-x86_64"],
            "VM-less Apple 27.x Simulators (iOS, iPadOS, watchOS, visionOS, tvOS, Duo) via AOT + Darling + Vulkan",
            "AppImage from https://github.com/x86sim/x86sim/releases",
            "X86SimDriver / iosmux runtime / iosmux pair / iosmux pool",
        ),
        tool(
            "simslim",
            EcosystemCategory::SimulatorRuntime,
            "simslim",
            "https://github.com/MobAI-App/simslim",
            "MIT",
            &["macos"],
            "Disable unnecessary iOS/watchOS/tvOS/visionOS Simulator daemons (~4x lower RAM per sim)",
            "brew install MobAI-App/tap/simslim",
            "SimDriver (simslim_mode = auto)",
        ),
        tool(
            "vphone-cli",
            EcosystemCategory::SimulatorRuntime,
            "vphone-cli",
            "https://github.com/Lakr233/vphone-cli",
            "MIT / GPL-2.0 (QEMU)",
            &["linux-arm64", "linux-x86_64", "macos-arm64"],
            "Virtualized ARM64 iOS (vresearch101) with native UI tree, WebRTC/QMP streaming & automation (v3.1.1+)",
            "Install vphone-cli from https://github.com/Lakr233/vphone-cli",
            "VphoneDriver",
        ),
        tool(
            "isim",
            EcosystemCategory::SimulatorRuntime,
            "isim",
            "https://github.com/kolabs-dev/isim",
            "MIT",
            &["linux-x86_64", "linux-arm64"],
            "Clean-room MIT Linux iOS Simulator runtime (pure-Rust Mach-O/dyld loader + UIKit/SwiftUI harness)",
            "Build from https://github.com/kolabs-dev/isim (experimental clean-room MIT lane)",
            "Tracked clean-room MIT runtime",
        ),
        // 2. Linux Swift / iOS Build & Preview Toolchains
        tool(
            "xtool",
            EcosystemCategory::LinuxSwiftBuild,
            "xtool",
            "https://github.com/xtool-org/xtool",
            "MIT",
            &["linux", "macos", "windows"],
            "Cross-platform Xcode replacement: build, sign, and deploy SwiftPM iOS apps on Linux",
            "Install from https://github.com/xtool-org/xtool/releases",
            "iosmux xtool / iosmux_xtool",
        ),
        tool(
            "rxctools",
            EcosystemCategory::LinuxSwiftBuild,
            "rxctools",
            "https://github.com/kmagiera/rxctools",
            "MIT",
            &["linux", "macos"],
            "Pure-Rust open-source `actool` / `ibtool` / `momc` / `mapc` asset & CoreData compiler replacement for Linux",
            "cargo install rxctools (or https://github.com/kmagiera/rxctools)",
            "Linux Swift/iOS asset compilation reference",
        ),
        tool(
            "isideload",
            EcosystemCategory::LinuxSwiftBuild,
            "isideload",
            "https://github.com/nab138/isideload",
            "MIT",
            &["linux", "macos", "windows"],
            "Pure-Rust cross-platform iOS app signer & sideloader (free & paid Apple ID provisioning, Anisette-ready)",
            "cargo install isideload (or https://github.com/nab138/isideload)",
            "Linux signing/sideloading reference alongside zsign",
        ),
        tool(
            "peek",
            EcosystemCategory::LinuxSwiftBuild,
            "peek",
            "https://github.com/kimikr/peek",
            "MIT",
            &["linux"],
            "Live SwiftUI #Preview & @main hot-reload (1-2s dylib reload) + peek test on real iPhone from Linux",
            "curl -fsSL https://raw.githubusercontent.com/kimikr/peek/main/scripts/install.sh | sh",
            "iosmux preview peek --run / iosmux_preview",
        ),
        tool(
            "simless",
            EcosystemCategory::LinuxSwiftBuild,
            "simless",
            "https://github.com/abacusai/simless",
            "Apache-2.0",
            &["macos-arm64"],
            "Tier 0 simulator-free headless SwiftUI accessibility tree & PNG renderer + ~2s hot-reload & XCUITest runner (~30 MB/host on Apple Silicon Mac)",
            "git clone https://github.com/abacusai/simless && cd simless && swift build -c release && ln -s \"$PWD/.build/release/simless\" ~/.local/bin/simless",
            "iosmux preview simless --run / iosmux_preview (backend=simless)",
        ),
        tool(
            "swiftui-preview-cli",
            EcosystemCategory::LivePreviewStreaming,
            "swiftui-preview-cli",
            "https://github.com/appcoda/swiftui-preview-cli",
            "MIT",
            &["macos"],
            "Tier 1 code-signed CLI wrapper around Apple Xcode 26.3+/27.2+ headless MCP (`xcrun mcpbridge` `RenderPreview`) for pixel-exact `#Preview` PNG snapshots",
            "Build from https://github.com/appcoda/swiftui-preview-cli (or use `xcrun mcpbridge` on Xcode 26.3+/27.2+)",
            "iosmux preview xcode-mcp / iosmux_preview (backend=xcode-mcp)",
        ),
        tool(
            "prefire",
            EcosystemCategory::LivePreviewStreaming,
            "prefire",
            "https://github.com/BarredEwe/Prefire",
            "Apache-2.0",
            &["macos"],
            "Tier 1 `#Preview`/`@Previewable` snapshot & accessibility generator with built-in AI-agent MCP server (`prefire mcp`)",
            "brew install barredewe/prefire/prefire",
            "iosmux preview prefire / iosmux_preview (backend=prefire)",
        ),
        tool(
            "carryseed",
            EcosystemCategory::SimulatorRuntime,
            "carryseed",
            "https://github.com/everettjf/carryseed",
            "GPL-3.0 (process-isolated)",
            &["macos-arm64"],
            "Apple Silicon unmodified iOS firmware userspace runtime (ikernel XNU shim + libkrun ARM64 Linux VM + Metal passthrough)",
            "Apple Silicon Mac only: https://github.com/everettjf/carryseed",
            "macOS host reference",
        ),
        tool(
            "zsign",
            EcosystemCategory::LinuxSwiftBuild,
            "zsign",
            "https://github.com/zhlynn/zsign",
            "MIT",
            &["linux", "macos"],
            "Cross-platform Mach-O & .ipa code signing with p12 + mobileprovision",
            "Official release tarball from https://github.com/zhlynn/zsign/releases (or `iosmux doctor --fix --tools zsign --apply`)",
            "iosmux artifact resign / iosmux ship",
        ),
        // 3. Live Preview, Streaming & WebKit CDP
        tool(
            "serve-sim",
            EcosystemCategory::LivePreviewStreaming,
            "serve-sim",
            "https://github.com/EvanBacon/serve-sim",
            "MIT",
            &["macos"],
            "60fps browser streaming (MJPEG + WebSocket) for iOS, iPad, Watch & Duo Simulators (universal x86_64+arm64)",
            "npm i -g serve-sim (on macOS/macbox)",
            "iosmux preview --ssh macbox --background serve-sim / iosmux_preview",
        ),
        tool(
            "tapflow",
            EcosystemCategory::LivePreviewStreaming,
            "tapflow",
            "https://github.com/jo-duchan/tapflow",
            "MIT",
            &["macos"],
            "Self-hosted team-wide H.264 iOS & Android simulator live streaming (`@tapflowio/ios-agent` requires macOS)",
            "npm i -g tapflow (on macOS/macbox)",
            "iosmux preview tapflow --ssh macbox --run / iosmux_preview",
        ),
        tool(
            "ios-webkit-debug-proxy",
            EcosystemCategory::LivePreviewStreaming,
            "ios_webkit_debug_proxy",
            "https://github.com/google/ios-webkit-debug-proxy",
            "BSD-3-Clause",
            &["linux", "macos"],
            "Chrome DevTools Protocol (CDP) bridge for Safari & WKWebView debugging on iOS devices",
            "Build from https://github.com/google/ios-webkit-debug-proxy or brew install ios-webkit-debug-proxy",
            "iosmux webkit --run / iosmux_preview",
        ),
        // 4. Verification, Chaos, Replay & Network Mocking
        tool(
            "simbox",
            EcosystemCategory::VerificationChaos,
            "simbox",
            "https://github.com/anshpay/simbox",
            "MIT",
            &["linux-x86_64", "macos"],
            "World snap/fork, HTTP fault injection, SQLite/plist diff, .simspec verify/shrink/bisect, .simtrace replay & multi-OS orchestration",
            "uv tool install simbox==0.2.2",
            "iosmux simbox / iosmux_simbox",
        ),
        tool(
            "mitmdump",
            EcosystemCategory::VerificationChaos,
            "mitmdump",
            "https://github.com/mitmproxy/mitmproxy",
            "MIT",
            &["linux", "macos"],
            "Deterministic per-lane HTTP API mocking, latency/status injection, and HAR/flow capture",
            "apt install mitmproxy / uv tool install mitmproxy",
            "iosmux proxy / iosmux_proxy",
        ),
        // 5. Automation & AI Agent Runners
        tool(
            "agent-iphone",
            EcosystemCategory::AutomationRunner,
            "agent-iphone",
            "https://github.com/minpeter/agent-iphone",
            "MIT",
            &["linux", "macos", "windows"],
            "Pure-Rust zero-WDA CoreDevice RSD iOS 17–27+ physical device daemon (USB-C, Wi-Fi LAN, Tailscale WAN, clipboard, alerts, ax-action, control-lock)",
            "cargo install agent-iphone (or GitHub Releases: https://github.com/minpeter/agent-iphone/releases)",
            "UsbDriver",
        ),
        tool(
            "mobile-build-mcp",
            EcosystemCategory::AutomationRunner,
            "mobile-build-mcp",
            "https://github.com/getsentry/MobileBuildMCP",
            "MIT",
            &["macos", "linux"],
            "Sentry MobileBuildMCP for structured Xcode/Gradle mobile build diagnostics and project automation",
            "npx -y @sentry/mobile-build-mcp (https://github.com/getsentry/MobileBuildMCP)",
            "macOS/CI build MCP reference",
        ),
        tool(
            "device-hub-pro",
            EcosystemCategory::PhysicalFarm,
            "device-hub-pro",
            "https://github.com/gitemre/device-hub-pro",
            "MIT",
            &["macos", "linux"],
            "Multi-device iOS/Android physical farm dashboard & remote session broker",
            "https://github.com/gitemre/device-hub-pro",
            "Physical farm reference",
        ),
        tool(
            "agent-device",
            EcosystemCategory::AutomationRunner,
            "agent-device",
            "local/agent-device",
            "MIT",
            &["macos"],
            "macOS CoreSimulator accessibility & gesture driver",
            "Install on macOS/macbox host",
            "SimDriver (sim_backend = agent-device)",
        ),
        tool(
            "baguette",
            EcosystemCategory::AutomationRunner,
            "baguette",
            "https://github.com/tddworks/baguette",
            "Apache-2.0",
            &["macos"],
            "Headless control for iOS simulators & real iPhones with 60fps streaming and multi-finger gestures",
            "https://github.com/tddworks/baguette",
            "SimDriver (sim_backend = baguette)",
        ),
        tool(
            "sim-use",
            EcosystemCategory::AutomationRunner,
            "sim-use",
            "https://github.com/lycorp-jp/sim-use",
            "Apache-2.0",
            &["macos"],
            "AI agent eyes & hands on iOS Simulator and Android",
            "https://github.com/lycorp-jp/sim-use",
            "SimDriver (sim_backend = sim-use)",
        ),
        tool(
            "axe",
            EcosystemCategory::AutomationRunner,
            "axe",
            "https://github.com/cameroncooke/AXe",
            "MIT",
            &["macos"],
            "Fast persistent-pipe macOS Simulator accessibility & gesture CLI (`axe serve`)",
            "brew install cameroncooke/axe/axe",
            "SimDriver (sim_backend = axe)",
        ),
        tool(
            "maestro-runner",
            EcosystemCategory::AutomationRunner,
            "maestro-runner",
            "https://github.com/devicelab-dev/maestro-runner",
            "Apache-2.0",
            &["linux", "macos"],
            "100% OSS Go drop-in Maestro runner for real iOS devices & simulators with zero paywall",
            "Install from https://github.com/devicelab-dev/maestro-runner/releases",
            "iosmux maestro / iosmux farm maestro-runner",
        ),
        tool(
            "argent",
            EcosystemCategory::AutomationRunner,
            "argent",
            "https://github.com/software-mansion/argent",
            "Apache-2.0 + Proprietary Binaries (process-isolated)",
            &["macos", "linux"],
            "Token-efficient AI agent toolkit for iOS, Android, macOS, TV & web (UI drive, E2E, profiling)",
            "npm i -g @swmansion/argent",
            "iosmux argent / iosmux_argent",
        ),
        // 6. Physical Device Farm & Legacy Protocols
        tool(
            "pymobiledevice3",
            EcosystemCategory::PhysicalFarm,
            "pymobiledevice3",
            "https://github.com/doronz88/pymobiledevice3",
            "GPL-3.0 (process-isolated)",
            &["linux", "macos"],
            "Pure-Python iOS lockdown, DDI mount, DVT Instruments, crash logs, and RSD tunnels",
            "uv tool install pymobiledevice3",
            "iosmux farm pmd3-* / iosmux_farm",
        ),
        tool(
            "go-ios",
            EcosystemCategory::PhysicalFarm,
            "ios",
            "https://github.com/danielpaulus/go-ios",
            "MIT",
            &["linux", "macos", "windows"],
            "Single-binary Go iOS controller: RSD tunnel, DDI, WDA, syslog, crash reports, location simulation",
            "npm i -g go-ios (or binary from https://github.com/danielpaulus/go-ios/releases)",
            "iosmux farm go-ios / iosmux_farm",
        ),
        tool(
            "reloc",
            EcosystemCategory::PhysicalFarm,
            "reloc",
            "https://github.com/Reukix/Reloc",
            "AGPL-3.0 (on-device iOS app, discontinued)",
            &["ios"],
            "On-device iOS/iPadOS virtual accessory GPS app (iAP2 / MFi-v3 / NMEA), driven via `reloc://` URL scheme",
            "Sideload Reloc iOS app and drive via `iosmux farm reloc --device <id>` (`reloc://start?...`)",
            "iosmux farm reloc --device <id>",
        ),
        tool(
            "usbip",
            EcosystemCategory::PhysicalFarm,
            "usbip",
            "https://docs.kernel.org/usb/usbip_protocol.html",
            "GPL-2.0 (kernel/OS CLI)",
            &["linux"],
            "Network USB passthrough for sharing physical iPhones across Linux/Proxmox nodes",
            "apt install linux-tools-generic",
            "iosmux farm usbip-* / iosmux_farm",
        ),
        tool(
            "uhubctl",
            EcosystemCategory::PhysicalFarm,
            "uhubctl",
            "https://github.com/mvp/uhubctl",
            "GPL-2.0 (OS CLI)",
            &["linux", "macos"],
            "USB hub per-port power cycling for 24/7 unattended physical iPhone recovery",
            "apt install uhubctl",
            "iosmux farm uhubctl-* / iosmux_farm",
        ),
        // 7. Host Hypervisors & Provisioning
        tool(
            "tart",
            EcosystemCategory::HostHypervisor,
            "tart",
            "https://github.com/cirruslabs/tart",
            "Fair Source / BSL",
            &["macos-arm64"],
            "Apple Silicon macOS Virtualization.framework VM CLI",
            "brew install cirruslabs/cli/tart",
            "HostProviderKind::Tart",
        ),
        tool(
            "lume",
            EcosystemCategory::HostHypervisor,
            "lume",
            "https://github.com/trycua/lume",
            "MIT",
            &["macos-arm64"],
            "Lightweight Apple Silicon macOS/Linux VM manager with OCI images & API",
            "brew install trycua/lume/lume",
            "HostProviderKind::Lume",
        ),
        tool(
            "agent-sim",
            EcosystemCategory::HostHypervisor,
            "agent-sim",
            "https://github.com/Developing-Gamer/agent-sim",
            "MIT",
            &["linux-x86_64"],
            "Headless macOS & iOS simulators on GPU-less Linux VMs for AI agents",
            "https://github.com/Developing-Gamer/agent-sim",
            "HostProviderKind::AgentSim",
        ),
    ]
}

#[allow(clippy::too_many_arguments)]
fn tool(
    id: &str,
    category: EcosystemCategory,
    binary: &str,
    upstream: &str,
    license: &str,
    platforms: &[&str],
    summary: &str,
    install_hint: &str,
    iosmux_surface: &str,
) -> EcosystemToolSpec {
    EcosystemToolSpec {
        id: id.to_string(),
        category,
        binary: binary.to_string(),
        upstream: upstream.to_string(),
        license: license.to_string(),
        platforms: platforms.iter().map(|s| s.to_string()).collect(),
        summary: summary.to_string(),
        install_hint: install_hint.to_string(),
        iosmux_surface: iosmux_surface.to_string(),
    }
}

/// Resolve an executable on `PATH` without spawning a shell.
pub fn find_binary_in_path(binary: &str) -> Option<String> {
    if binary.contains('/') {
        let p = Path::new(binary);
        return if p.is_file() {
            Some(p.display().to_string())
        } else {
            None
        };
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if candidate.is_file() {
            return Some(candidate.display().to_string());
        }
    }
    None
}

/// Probe every tool in the ecosystem catalog against the current host `PATH`.
pub fn probe_ecosystem() -> EcosystemReport {
    let mut tools = Vec::new();
    let mut installed_count = 0usize;
    for spec in ecosystem_catalog() {
        let resolved = find_binary_in_path(&spec.binary);
        let installed = resolved.is_some();
        if installed {
            installed_count += 1;
        }
        tools.push(EcosystemToolProbe {
            spec,
            installed,
            resolved_path: resolved,
            remote_paths: BTreeMap::new(),
        });
    }
    EcosystemReport {
        total: tools.len(),
        installed_count,
        available_anywhere_count: installed_count,
        probed_hosts: vec!["local".to_string()],
        tools,
    }
}

/// Probe every tool in the ecosystem catalog locally AND concurrently across all
/// configured SSH hosts (e.g. `macbox`), using one batched SSH command per host.
pub async fn probe_ecosystem_multi_host(hosts: &HashMap<String, HostConfig>) -> EcosystemReport {
    let mut report = probe_ecosystem();
    let ssh_hosts: Vec<(String, String)> = hosts
        .iter()
        .filter(|(_, h)| h.transport == HostTransport::Ssh)
        .filter_map(|(id, h)| {
            h.ssh_target
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .map(|target| (id.clone(), target.to_string()))
        })
        .collect();
    if ssh_hosts.is_empty() {
        return report;
    }

    let binaries: Vec<String> = report.tools.iter().map(|t| t.spec.binary.clone()).collect();
    let joined_bins = binaries.join(" ");
    let probe_script = format!(
        "export PATH=\"/usr/local/bin:$HOME/.local/bin:$HOME/go/bin:/opt/homebrew/bin:$PATH\"; \
         for b in {joined_bins}; do \
           p=$(command -v \"$b\" 2>/dev/null || true); \
           if [ -n \"$p\" ]; then printf '%s\\t%s\\n' \"$b\" \"$p\"; fi; \
         done"
    );

    let mut handles = Vec::new();
    for (host_id, target) in ssh_hosts {
        let Ok(valid_target) = crate::shell::validate_ssh_host(&target).map(str::to_string) else {
            continue;
        };
        let script = probe_script.clone();
        handles.push(tokio::spawn(async move {
            let control_dir = crate::shell::ensure_ssh_control_dir();
            let ssh_args =
                crate::shell::build_ssh_multiplex_args(&control_dir, &valid_target, &script, 5);
            let out = tokio::time::timeout(
                Duration::from_secs(8),
                Command::new("ssh")
                    .args(&ssh_args)
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .stdin(Stdio::null())
                    .output(),
            )
            .await;
            let mut found: HashMap<String, String> = HashMap::new();
            let reachable = match out {
                Ok(Ok(o)) if o.status.success() => {
                    for line in String::from_utf8_lossy(&o.stdout).lines() {
                        if let Some((bin, path)) = line.split_once('\t') {
                            let b = bin.trim();
                            let p = path.trim();
                            if !b.is_empty() && !p.is_empty() {
                                found.insert(b.to_string(), p.to_string());
                            }
                        }
                    }
                    true
                }
                _ => false,
            };
            (host_id, reachable, found)
        }));
    }

    for h in handles {
        if let Ok((host_id, reachable, found)) = h.await
            && reachable
        {
            report.probed_hosts.push(host_id.clone());
            for tool in &mut report.tools {
                if let Some(p) = found.get(&tool.spec.binary) {
                    tool.remote_paths.insert(host_id.clone(), p.clone());
                }
            }
        }
    }

    report.available_anywhere_count = report
        .tools
        .iter()
        .filter(|t| t.available_anywhere())
        .count();
    report
}

/// Terminate an entire Unix process group spawned with `process_group(0)` (`SIGKILL`).
/// No-op on non-Unix platforms or invalid PIDs.
pub fn kill_process_group(pid: u32) {
    #[cfg(unix)]
    {
        if pid == 0 || pid > i32::MAX as u32 {
            return;
        }
        // SAFETY: `pid` is the process-group leader PID returned by `Child::id()` after
        // `Command::process_group(0)`. Passing `-pgid` to `kill(2)` kills the entire group.
        unsafe {
            let pgid = pid as libc::pid_t;
            libc::kill(-pgid, libc::SIGKILL);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
    }
}

/// RAII guard that sends `SIGKILL` to a spawned child's Unix process group on drop unless disarmed.
pub struct ProcessGroupGuard {
    pid: Option<u32>,
}

impl ProcessGroupGuard {
    pub fn new(pid: Option<u32>) -> Self {
        Self { pid }
    }

    pub fn kill_now(&mut self) {
        if let Some(pid) = self.pid.take() {
            kill_process_group(pid);
        }
    }

    pub fn disarm(&mut self) {
        self.pid = None;
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        self.kill_now();
    }
}

struct AbortTasksGuard {
    handles: Vec<tokio::task::AbortHandle>,
}

impl AbortTasksGuard {
    fn new(handles: Vec<tokio::task::AbortHandle>) -> Self {
        Self { handles }
    }

    fn abort_all(&mut self) {
        for handle in self.handles.drain(..) {
            handle.abort();
        }
    }

    fn disarm(&mut self) {
        self.handles.clear();
    }
}

impl Drop for AbortTasksGuard {
    fn drop(&mut self) {
        self.abort_all();
    }
}

/// Raw captured output from a bounded external command execution.
pub struct CapturedCommandOutput {
    pub status: std::process::ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdin_write_result: Option<std::io::Result<()>>,
    pub elapsed_ms: u64,
}

/// Spawn and run a command in its own Unix process group with optional `stdin_bytes`,
/// bounding BOTH `child.wait()` AND stdout/stderr/stdin pipe I/O under ONE single `timeout`.
///
/// Disarms [`ProcessGroupGuard`] ONLY after `child.wait()` AND all pipe I/O tasks complete.
/// On timeout, error, or future cancellation, kills the entire process group (`-pgid`),
/// aborts all I/O tasks, and reaps the child.
pub async fn run_process_capture_with_timeout(
    program: &str,
    args: &[String],
    cwd: Option<&Path>,
    stdin_bytes: Option<&[u8]>,
    display_cmd: &str,
    timeout: Duration,
    reported_timeout_secs: u64,
) -> Result<CapturedCommandOutput> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let started = Instant::now();
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| IosmuxError::spawn_failed(program, e))?;
    // Declare `pg_guard` AFTER `child` so on cancellation it drops BEFORE `child` is reaped.
    let mut pg_guard = ProcessGroupGuard::new(child.id());

    let child_stdin = if stdin_bytes.is_some() {
        Some(
            child
                .stdin
                .take()
                .ok_or_else(|| IosmuxError::CommandFailed {
                    cmd: display_cmd.to_string(),
                    stderr: format!("failed to capture {program} stdin pipe"),
                })?,
        )
    } else {
        None
    };

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(mut s) = stdout_pipe {
            let _ = s.read_to_end(&mut buf).await;
        }
        buf
    });
    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(mut s) = stderr_pipe {
            let _ = s.read_to_end(&mut buf).await;
        }
        buf
    });

    let mut abort_handles = vec![stdout_task.abort_handle(), stderr_task.abort_handle()];
    let write_task = if let (Some(mut stdin), Some(payload_slice)) = (child_stdin, stdin_bytes) {
        let payload = payload_slice.to_vec();
        let task = tokio::spawn(async move {
            let res = stdin.write_all(&payload).await;
            let _ = stdin.shutdown().await;
            drop(stdin);
            res
        });
        abort_handles.push(task.abort_handle());
        Some(task)
    } else {
        None
    };
    let mut io_guard = AbortTasksGuard::new(abort_handles);

    let completed = tokio::time::timeout(timeout, async {
        let (stdout, stderr, stdin_write_result) = tokio::join!(stdout_task, stderr_task, async {
            match write_task {
                Some(task) => Some(task.await.unwrap_or(Ok(()))),
                None => None,
            }
        });
        let status = child.wait().await?;
        Ok::<_, std::io::Error>((
            status,
            stdout.unwrap_or_default(),
            stderr.unwrap_or_default(),
            stdin_write_result,
        ))
    })
    .await;

    match completed {
        Ok(Ok((status, stdout, stderr, stdin_write_result))) => {
            pg_guard.disarm();
            io_guard.disarm();
            Ok(CapturedCommandOutput {
                status,
                stdout,
                stderr,
                stdin_write_result,
                elapsed_ms: started.elapsed().as_millis() as u64,
            })
        }
        Ok(Err(e)) => {
            pg_guard.kill_now();
            io_guard.abort_all();
            let _ = child.kill().await;
            let _ = child.wait().await;
            Err(IosmuxError::Io(e))
        }
        Err(_) => {
            pg_guard.kill_now();
            io_guard.abort_all();
            let _ = child.kill().await;
            let _ = child.wait().await;
            Err(IosmuxError::Timeout {
                cmd: display_cmd.to_string(),
                timeout_secs: reported_timeout_secs,
            })
        }
    }
}

async fn run_external_with_timeout(
    program: &str,
    args: &[String],
    cwd: Option<&Path>,
    timeout: Duration,
    reported_timeout_secs: u64,
) -> Result<ExternalToolOutput> {
    let cmd_desc = format!("{} {}", program, args.join(" "));
    let out = run_process_capture_with_timeout(
        program,
        args,
        cwd,
        None,
        &cmd_desc,
        timeout,
        reported_timeout_secs,
    )
    .await?;
    Ok(ExternalToolOutput {
        ok: out.status.success(),
        command: cmd_desc,
        exit_code: out.status.code().unwrap_or(-1),
        elapsed_ms: out.elapsed_ms,
        stdout: String::from_utf8_lossy(&out.stdout).to_string(),
        stderr: String::from_utf8_lossy(&out.stderr).to_string(),
    })
}

async fn run_external(
    program: &str,
    args: &[String],
    cwd: Option<&Path>,
    timeout_secs: u64,
) -> Result<ExternalToolOutput> {
    let eff_timeout_secs = timeout_secs.max(5);
    run_external_with_timeout(
        program,
        args,
        cwd,
        Duration::from_secs(eff_timeout_secs),
        eff_timeout_secs,
    )
    .await
}

/// Execute `xtool` (`xtool-org/xtool`) for Linux-native SwiftPM iOS app builds & deploys.
pub async fn run_xtool(
    bin: Option<&str>,
    args: &[String],
    cwd: Option<&Path>,
    timeout_secs: Option<u64>,
) -> Result<ExternalToolOutput> {
    let prog = bin.filter(|s| !s.trim().is_empty()).unwrap_or("xtool");
    run_external(prog, args, cwd, timeout_secs.unwrap_or(300)).await
}

/// Execute `argent` (`software-mansion/argent`) CLI out-of-process.
pub async fn run_argent(
    bin: Option<&str>,
    args: &[String],
    cwd: Option<&Path>,
    timeout_secs: Option<u64>,
) -> Result<ExternalToolOutput> {
    let prog = bin.filter(|s| !s.trim().is_empty()).unwrap_or("argent");
    run_external(prog, args, cwd, timeout_secs.unwrap_or(120)).await
}

/// Run an arbitrary argv vector synchronously (locally or over SSH when `ssh_host` is provided).
pub async fn run_command_vec(
    cmd: &[String],
    cwd: Option<&Path>,
    ssh_host: Option<&str>,
    timeout_secs: u64,
) -> Result<ExternalToolOutput> {
    let (prog, rest) = cmd
        .split_first()
        .ok_or_else(|| IosmuxError::Config("cannot execute empty command vector".into()))?;
    if let Some(raw_host) = ssh_host.filter(|s| !s.trim().is_empty()) {
        let host = crate::shell::validate_ssh_host(raw_host)?;
        let remote_cmd = build_remote_shell_cmdline(cmd, cwd);
        let control_dir = crate::shell::ensure_ssh_control_dir();
        let ssh_args = crate::shell::build_ssh_multiplex_args(
            &control_dir,
            host,
            &remote_cmd,
            crate::shell::DEFAULT_SSH_CONNECT_TIMEOUT_SECS,
        );
        run_external("ssh", &ssh_args, None, timeout_secs).await
    } else {
        run_external(prog, rest, cwd, timeout_secs).await
    }
}

/// Spawn a long-running preview/proxy server in the background (locally or via SSH),
/// redirecting stdout/stderr to `log_path` and returning its PID and metadata.
pub fn spawn_background_command(
    backend: &str,
    cmd: &[String],
    url: Option<String>,
    log_path: Option<&Path>,
    cwd: Option<&Path>,
    ssh_host: Option<&str>,
) -> Result<SpawnedProcessInfo> {
    let (prog, rest) = cmd
        .split_first()
        .ok_or_else(|| IosmuxError::Config("cannot spawn empty command vector".into()))?;
    let resolved_log = match log_path {
        Some(p) => p.to_path_buf(),
        None => {
            let safe_backend: String = backend
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            std::env::temp_dir().join(format!("iosmux-{safe_backend}-{ts}.log"))
        }
    };
    if let Some(parent) = resolved_log.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let stdout_file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&resolved_log)
        .map_err(IosmuxError::Io)?;
    let stderr_file = stdout_file.try_clone().map_err(IosmuxError::Io)?;

    let mut std_cmd = if let Some(host) = ssh_host.filter(|s| !s.trim().is_empty()) {
        let mut c = std::process::Command::new("ssh");
        c.args([
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            "--",
            host,
            &build_remote_shell_cmdline(cmd, cwd),
        ]);
        c
    } else {
        let mut c = std::process::Command::new(prog);
        c.args(rest);
        if let Some(dir) = cwd {
            c.current_dir(dir);
        }
        c
    };

    std_cmd
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file));

    let child = std_cmd
        .spawn()
        .map_err(|e| IosmuxError::spawn_failed(prog, e))?;

    Ok(SpawnedProcessInfo {
        backend: backend.to_string(),
        command: cmd.to_vec(),
        pid: child.id(),
        url,
        log_path: resolved_log.display().to_string(),
        ssh_host: ssh_host.map(str::to_string),
    })
}

/// Perform a minimal zero-dependency HTTP/1.0 GET against a loopback endpoint (`127.0.0.1:<port><path>`).
pub async fn probe_http_get_text(port: u16, path: &str, timeout_secs: u64) -> Result<String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let eff_timeout_secs = timeout_secs.max(2);
    let fut = async {
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
        let req =
            format!("GET {path} HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await?;
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await?;
        let text = String::from_utf8_lossy(&buf);
        let body = text
            .split_once("\r\n\r\n")
            .map(|(_, b)| b)
            .unwrap_or(&text)
            .trim()
            .to_string();
        Ok::<String, std::io::Error>(body)
    };
    tokio::time::timeout(Duration::from_secs(eff_timeout_secs), fut)
        .await
        .map_err(|_| IosmuxError::Timeout {
            cmd: format!("GET http://127.0.0.1:{port}{path}"),
            timeout_secs: eff_timeout_secs,
        })?
        .map_err(IosmuxError::Io)
}

fn build_remote_shell_cmdline(cmd: &[String], cwd: Option<&Path>) -> String {
    let escaped: Vec<String> = cmd.iter().map(|a| crate::shell::shell_escape(a)).collect();
    let joined = escaped.join(" ");
    let prefix = "export PATH=\"/usr/local/bin:$HOME/.local/bin:$HOME/go/bin:$PATH\"; ";
    match cwd {
        Some(dir) => format!(
            "{prefix}cd {} && {joined}",
            crate::shell::shell_escape(&dir.display().to_string())
        ),
        None => format!("{prefix}{joined}"),
    }
}

/// Build the launch command for `peek` (`kimikr/peek` Linux -> iPhone SwiftUI live preview).
pub fn build_peek_command(
    action: &str,
    project_dir: Option<&str>,
    extra_args: &[String],
) -> Vec<String> {
    let mut cmd = vec!["peek".to_string(), action.to_string()];
    if let Some(dir) = project_dir.filter(|s| !s.trim().is_empty()) {
        cmd.push(dir.to_string());
    }
    cmd.extend(extra_args.iter().cloned());
    cmd
}

/// Build the CLI command for `simless` (`abacusai/simless` simulator-free headless SwiftUI renderer & test runner).
/// Note: `simless` operates on `.simless.json` in the working directory, so pass `cwd` to [`run_command_vec`] / [`spawn_background_command`].
pub fn build_simless_command(action: &str, extra_args: &[String]) -> Vec<String> {
    let trimmed = action.trim();
    let act = if trimmed.is_empty() {
        "status"
    } else {
        trimmed
    };
    let mut cmd = vec!["simless".to_string()];
    // Support two-word subcommands such as `"test ui"` or `"skill install"`.
    for part in act.split_whitespace() {
        cmd.push(part.to_string());
    }
    cmd.extend(extra_args.iter().cloned());
    cmd
}

/// Return the 3-tier preview ladder classification (`tier_id`, `description`) for an `iosmux preview` backend.
pub fn preview_tier_info(backend: &str) -> (&'static str, &'static str) {
    match backend {
        "simless" => (
            "tier0-simless",
            "~2s, ~30 MB simulator-free AX tree + PNG + hot-reload (Apple Silicon Mac)",
        ),
        "xcode-mcp" => (
            "tier1-apple-preview",
            "Pixel-exact Apple Xcode 26.3+/27.2+ headless MCP RenderPreview (`swiftui-preview-cli` / `xcrun mcpbridge`)",
        ),
        "prefire" => (
            "tier1-apple-preview",
            "Pixel-exact `#Preview`/`@Previewable` MCP renderer & snapshot generator (`BarredEwe/Prefire`)",
        ),
        "peek" => (
            "tier2-linux-device",
            "Linux -> real iPhone 1-2s signed `.dylib` `#Preview` hot-reload (`kimikr/peek`)",
        ),
        "serve-sim" | "tapflow" | "x86sim-hub" | "webkit" => (
            "tier2-live-sim",
            "Full simulator live streaming / WebKit CDP inspection",
        ),
        _ => ("custom", "Custom preview backend"),
    }
}

/// Build the CLI command for Tier 1 Apple Xcode 26.3+/27.2+ headless MCP `#Preview` rendering
/// via `swiftui-preview-cli` (default) or raw `xcrun mcpbridge` (`cli_bin = Some("mcpbridge" | "xcrun")`).
pub fn build_xcode_mcp_preview_command(
    file: Option<&str>,
    device: Option<&str>,
    variant: Option<&str>,
    out: Option<&str>,
    cli_bin: Option<&str>,
    extra_args: &[String],
) -> Vec<String> {
    let bin = cli_bin
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("swiftui-preview-cli");
    if bin.eq_ignore_ascii_case("mcpbridge") || bin.eq_ignore_ascii_case("xcrun") {
        let mut cmd = vec!["xcrun".to_string(), "mcpbridge".to_string()];
        cmd.extend(extra_args.iter().cloned());
        return cmd;
    }
    let mut cmd = vec![bin.to_string()];
    if let Some(f) = file.map(str::trim).filter(|s| !s.is_empty()) {
        cmd.push("--file".to_string());
        cmd.push(f.to_string());
    }
    if let Some(d) = device.map(str::trim).filter(|s| !s.is_empty()) {
        cmd.push("--device".to_string());
        cmd.push(d.to_string());
    }
    if let Some(v) = variant.map(str::trim).filter(|s| !s.is_empty()) {
        cmd.push("--variant".to_string());
        cmd.push(v.to_string());
    }
    if let Some(o) = out.map(str::trim).filter(|s| !s.is_empty()) {
        cmd.push("--out".to_string());
        cmd.push(o.to_string());
    }
    cmd.extend(extra_args.iter().cloned());
    cmd
}

/// Build the CLI command for Tier 1 `prefire` (`BarredEwe/Prefire` `#Preview` MCP server & snapshot generator).
/// Defaults to `prefire mcp` when `action` is empty.
pub fn build_prefire_command(action: &str, extra_args: &[String]) -> Vec<String> {
    let trimmed = action.trim();
    let act = if trimmed.is_empty() { "mcp" } else { trimmed };
    let mut cmd = vec!["prefire".to_string()];
    for part in act.split_whitespace() {
        cmd.push(part.to_string());
    }
    cmd.extend(extra_args.iter().cloned());
    cmd
}

/// Build the launch command for `serve-sim` (`EvanBacon/serve-sim` 60fps browser simulator stream).
pub fn build_serve_sim_command(port: u16, udid: Option<&str>) -> Vec<String> {
    let mut cmd = vec![
        "serve-sim".to_string(),
        "--port".to_string(),
        port.to_string(),
    ];
    if let Some(u) = udid.filter(|s| !s.trim().is_empty()) {
        cmd.push(u.to_string());
    }
    cmd
}

/// Build the launch command for `tapflow` (`jo-duchan/tapflow` self-hosted simulator streaming).
pub fn build_tapflow_command(_port: u16) -> Vec<String> {
    vec![
        "tapflow".to_string(),
        "start".to_string(),
        "--platform".to_string(),
        "ios".to_string(),
    ]
}

/// Build the launch command for `ios_webkit_debug_proxy` (Safari & WKWebView CDP debugging).
pub fn build_webkit_proxy_command(
    listen_port: u16,
    inspector_start_port: u16,
    inspector_end_port: u16,
    udid: Option<&str>,
) -> Vec<String> {
    let mut cmd = vec!["ios_webkit_debug_proxy".to_string(), "-c".to_string()];
    let mapping = match udid.filter(|s| !s.trim().is_empty()) {
        Some(u) => format!("{u}:{inspector_start_port}-{inspector_end_port}"),
        None => format!("null:{listen_port},:{inspector_start_port}-{inspector_end_port}"),
    };
    cmd.push(mapping);
    cmd
}

/// Planned remediation action generated by `iosmux doctor --fix`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EcosystemFixAction {
    pub tool_id: String,
    pub binary: String,
    pub host: String,
    pub auto_installable: bool,
    pub command: Option<String>,
    pub reason: String,
    pub install_hint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EcosystemFixExecution {
    pub tool_id: String,
    pub host: String,
    pub command: String,
    pub ok: bool,
    pub exit_code: i32,
    pub elapsed_ms: u64,
    pub summary: String,
}

/// Generate an OS-aware install plan for missing tools in an [`EcosystemReport`].
/// Filters by optional `only_tools` list and skips tools already available locally or remotely.
pub fn plan_ecosystem_installs(
    report: &EcosystemReport,
    local_os: &str,
    only_tools: &[String],
) -> Vec<EcosystemFixAction> {
    let is_linux = local_os.eq_ignore_ascii_case("linux");
    let is_macos = local_os.eq_ignore_ascii_case("macos");
    let has_remote_mac = report.probed_hosts.iter().any(|h| h != "local");

    let mut actions = Vec::new();
    for probe in &report.tools {
        if !only_tools.is_empty()
            && !only_tools.iter().any(|f| {
                f.eq_ignore_ascii_case(&probe.spec.id) || f.eq_ignore_ascii_case(&probe.spec.binary)
            })
        {
            continue;
        }
        if probe.available_anywhere() {
            continue;
        }

        let supports_linux = probe.spec.platforms.iter().any(|p| p.starts_with("linux"));
        let supports_macos = probe.spec.platforms.iter().any(|p| p.starts_with("macos"));
        let macos_only = supports_macos && !supports_linux;

        // Skip Apple Silicon / macOS-only tools when running on Linux without a remote Mac, or mark as remote-host target.
        let target_host = if is_linux && macos_only {
            if has_remote_mac {
                report
                    .probed_hosts
                    .iter()
                    .find(|h| h.as_str() != "local")
                    .cloned()
                    .unwrap_or_else(|| "macbox".into())
            } else {
                continue;
            }
        } else if !supports_linux && !supports_macos {
            continue;
        } else {
            "local".to_string()
        };

        let cmd = match (probe.spec.id.as_str(), is_linux, is_macos, target_host.as_str()) {
            ("simbox", _, _, "local") => Some("uv tool install simbox==0.2.2".to_string()),
            ("pymobiledevice3", _, _, "local") => Some("uv tool install pymobiledevice3".to_string()),
            ("mitmdump", _, _, "local") => Some("uv tool install mitmproxy".to_string()),
            ("agent-iphone", _, _, "local") => Some("cargo install agent-iphone".to_string()),
            ("isideload", _, _, "local") => Some("cargo install isideload".to_string()),
            ("rxctools", _, _, "local") => Some("cargo install rxctools".to_string()),
            ("go-ios", _, _, "local") => Some("npm i -g go-ios".to_string()),
            ("argent", _, _, "local") => Some("npm i -g @swmansion/argent".to_string()),
            ("peek", true, _, "local") => Some(
                "curl -fsSL https://raw.githubusercontent.com/kimikr/peek/main/scripts/install.sh | sh".to_string(),
            ),
            ("zsign", true, _, "local") => Some(
                "set -eu; tmp=$(mktemp -d); trap 'rm -rf \"$tmp\"' EXIT; \
ver=$(curl -fsSL https://api.github.com/repos/zhlynn/zsign/releases/latest | sed -n 's/.*\"tag_name\": *\"\\([^\"]*\\)\".*/\\1/p' | head -n1); \
test -n \"$ver\"; \
case \"$(uname -m)\" in x86_64) asset=\"zsign-linux-musl-static.tar.gz\";; aarch64|arm64) asset=\"zsign-linux-aarch64.tar.gz\";; *) echo \"unsupported arch: $(uname -m)\" >&2; exit 1;; esac; \
base=\"https://github.com/zhlynn/zsign/releases/download/$ver\"; \
curl -fsSL \"$base/$asset\" -o \"$tmp/$asset\"; \
curl -fsSL \"$base/SHA256SUMS.txt\" -o \"$tmp/SHA256SUMS.txt\"; \
line=$(grep -F \"  $asset\" \"$tmp/SHA256SUMS.txt\" || grep -F \" $asset\" \"$tmp/SHA256SUMS.txt\"); \
test -n \"$line\"; \
(cd \"$tmp\" && printf '%s\\n' \"$line\" | sha256sum -c -); \
tar -xzf \"$tmp/$asset\" -C \"$tmp\"; \
bin=$(find \"$tmp\" -maxdepth 2 -type f \\( -name 'zsign' -o -name 'zsign-musl' \\) | head -n1); \
test -n \"$bin\"; \
mkdir -p \"$HOME/.local/bin\"; \
install -m 0755 \"$bin\" \"$HOME/.local/bin/zsign\"".to_string(),
            ),
            ("zsign", _, true, "local") => Some(
                "set -eu; tmp=$(mktemp -d); trap 'rm -rf \"$tmp\"' EXIT; \
ver=$(curl -fsSL https://api.github.com/repos/zhlynn/zsign/releases/latest | sed -n 's/.*\"tag_name\": *\"\\([^\"]*\\)\".*/\\1/p' | head -n1); \
test -n \"$ver\"; \
case \"$(uname -m)\" in arm64|aarch64) asset=\"zsign-macos-arm64.tar.gz\";; x86_64) asset=\"zsign-macos-x86_64.tar.gz\";; *) echo \"unsupported arch: $(uname -m)\" >&2; exit 1;; esac; \
base=\"https://github.com/zhlynn/zsign/releases/download/$ver\"; \
curl -fsSL \"$base/$asset\" -o \"$tmp/$asset\"; \
curl -fsSL \"$base/SHA256SUMS.txt\" -o \"$tmp/SHA256SUMS.txt\"; \
line=$(grep -F \"  $asset\" \"$tmp/SHA256SUMS.txt\" || grep -F \" $asset\" \"$tmp/SHA256SUMS.txt\"); \
test -n \"$line\"; \
(cd \"$tmp\" && printf '%s\\n' \"$line\" | shasum -a 256 -c -); \
tar -xzf \"$tmp/$asset\" -C \"$tmp\"; \
bin=$(find \"$tmp\" -maxdepth 2 -type f -name 'zsign' | head -n1); \
test -n \"$bin\"; \
mkdir -p \"$HOME/.local/bin\"; \
install -m 0755 \"$bin\" \"$HOME/.local/bin/zsign\"".to_string(),
            ),
            ("simslim", _, _, host) if host != "local" || is_macos => {
                Some("brew install MobAI-App/tap/simslim".to_string())
            }
            ("axe", _, _, host) if host != "local" || is_macos => {
                Some("brew install cameroncooke/axe/axe".to_string())
            }
            ("prefire", _, _, host) if host != "local" || is_macos => {
                Some("brew install barredewe/prefire/prefire".to_string())
            }
            ("serve-sim", _, _, host) if host != "local" || is_macos => {
                Some("npm i -g serve-sim".to_string())
            }
            ("tapflow", _, _, host) if host != "local" || is_macos => {
                Some("npm i -g tapflow".to_string())
            }
            ("ios-webkit-debug-proxy", _, true, "local") => {
                Some("brew install ios-webkit-debug-proxy".to_string())
            }
            _ => None,
        };

        actions.push(EcosystemFixAction {
            tool_id: probe.spec.id.clone(),
            binary: probe.spec.binary.clone(),
            host: target_host,
            auto_installable: cmd.is_some(),
            command: cmd,
            reason: format!("`{}` not found in PATH", probe.spec.binary),
            install_hint: probe.spec.install_hint.clone(),
        });
    }
    actions
}

/// Execute all auto-installable [`EcosystemFixAction`] items (locally or via SSH when `host != "local"`).
pub async fn apply_ecosystem_installs(
    actions: &[EcosystemFixAction],
    hosts: &HashMap<String, HostConfig>,
) -> Vec<EcosystemFixExecution> {
    let mut results = Vec::new();
    for act in actions {
        let Some(ref cmd_str) = act.command else {
            continue;
        };
        let ssh_target = if act.host == "local" {
            None
        } else {
            hosts
                .get(&act.host)
                .filter(|h| h.transport == HostTransport::Ssh)
                .and_then(|h| h.ssh_target.as_deref())
        };
        let cmd_vec = vec!["/bin/sh".to_string(), "-lc".to_string(), cmd_str.clone()];
        match run_command_vec(&cmd_vec, None, ssh_target, 300).await {
            Ok(out) => {
                let tail = if out.ok {
                    out.stdout
                        .lines()
                        .last()
                        .unwrap_or("installed")
                        .trim()
                        .to_string()
                } else {
                    out.stderr
                        .lines()
                        .last()
                        .or_else(|| out.stdout.lines().last())
                        .unwrap_or("install failed")
                        .trim()
                        .to_string()
                };
                results.push(EcosystemFixExecution {
                    tool_id: act.tool_id.clone(),
                    host: act.host.clone(),
                    command: cmd_str.clone(),
                    ok: out.ok,
                    exit_code: out.exit_code,
                    elapsed_ms: out.elapsed_ms,
                    summary: tail,
                });
            }
            Err(e) => {
                let (exit_code, elapsed_ms, summary) = match &e {
                    IosmuxError::Timeout { timeout_secs, .. } => (
                        124,
                        timeout_secs.saturating_mul(1000),
                        format!("timed out after {timeout_secs}s: {e}"),
                    ),
                    _ => (-1, 0, e.to_string()),
                };
                results.push(EcosystemFixExecution {
                    tool_id: act.tool_id.clone(),
                    host: act.host.clone(),
                    command: cmd_str.clone(),
                    ok: false,
                    exit_code,
                    elapsed_ms,
                    summary,
                });
            }
        }
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecosystem_catalog_contains_key_2026_tools() {
        let ids: Vec<String> = ecosystem_catalog().into_iter().map(|t| t.id).collect();
        for required in [
            "x86sim",
            "simbox",
            "xtool",
            "peek",
            "simless",
            "swiftui-preview-cli",
            "prefire",
            "simslim",
            "serve-sim",
            "tapflow",
            "ios-webkit-debug-proxy",
            "maestro-runner",
            "go-ios",
            "reloc",
            "argent",
            "lume",
            "agent-sim",
        ] {
            assert!(
                ids.iter().any(|id| id == required),
                "missing ecosystem tool `{required}`"
            );
        }
    }

    #[test]
    fn preview_and_webkit_command_builders() {
        assert_eq!(
            build_peek_command("dev", Some("./MyApp"), &["--language".into(), "ko".into()]),
            vec!["peek", "dev", "./MyApp", "--language", "ko"]
        );
        assert_eq!(
            build_simless_command(
                "render",
                &["Settings".into(), "--png".into(), "out/".into()]
            ),
            vec!["simless", "render", "Settings", "--png", "out/"]
        );
        assert_eq!(
            build_simless_command("test ui", &["--device".into(), "iphone".into()]),
            vec!["simless", "test", "ui", "--device", "iphone"]
        );
        assert_eq!(
            build_xcode_mcp_preview_command(
                Some("Sources/HomeView.swift"),
                Some("iPhone 17 Pro"),
                Some("Color Scheme=Dark Appearance"),
                Some("/tmp/home.png"),
                None,
                &[],
            ),
            vec![
                "swiftui-preview-cli",
                "--file",
                "Sources/HomeView.swift",
                "--device",
                "iPhone 17 Pro",
                "--variant",
                "Color Scheme=Dark Appearance",
                "--out",
                "/tmp/home.png",
            ]
        );
        assert_eq!(
            build_xcode_mcp_preview_command(None, None, None, None, Some("mcpbridge"), &[]),
            vec!["xcrun", "mcpbridge"]
        );
        assert_eq!(build_prefire_command("", &[]), vec!["prefire", "mcp"]);
        assert_eq!(
            build_prefire_command("tests", &["--target".into(), "MyAppTests".into()]),
            vec!["prefire", "tests", "--target", "MyAppTests"]
        );
        assert_eq!(preview_tier_info("simless").0, "tier0-simless");
        assert_eq!(preview_tier_info("xcode-mcp").0, "tier1-apple-preview");
        assert_eq!(preview_tier_info("prefire").0, "tier1-apple-preview");
        assert_eq!(preview_tier_info("peek").0, "tier2-linux-device");
        assert_eq!(
            build_serve_sim_command(3200, Some("UDID-1")),
            vec!["serve-sim", "--port", "3200", "UDID-1"]
        );
        assert_eq!(
            build_tapflow_command(4000),
            vec!["tapflow", "start", "--platform", "ios"]
        );
        assert_eq!(
            build_webkit_proxy_command(9221, 9222, 9322, None),
            vec!["ios_webkit_debug_proxy", "-c", "null:9221,:9222-9322"]
        );
    }

    #[test]
    fn probe_ecosystem_counts_are_consistent() {
        let rep = probe_ecosystem();
        assert_eq!(rep.total, rep.tools.len());
        assert_eq!(
            rep.installed_count,
            rep.tools.iter().filter(|t| t.installed).count()
        );
    }

    #[test]
    fn plans_os_aware_ecosystem_installs_for_missing_tools() {
        let fake_tools: Vec<EcosystemToolProbe> = ecosystem_catalog()
            .into_iter()
            .map(|spec| EcosystemToolProbe {
                spec,
                installed: false,
                resolved_path: None,
                remote_paths: BTreeMap::new(),
            })
            .collect();
        let report = EcosystemReport {
            total: fake_tools.len(),
            installed_count: 0,
            available_anywhere_count: 0,
            probed_hosts: vec!["local".into(), "macbox".into()],
            tools: fake_tools,
        };
        let plan = plan_ecosystem_installs(&report, "linux", &["simbox".into(), "simslim".into()]);
        assert_eq!(plan.len(), 2);
        let sb = plan.iter().find(|a| a.tool_id == "simbox").unwrap();
        assert_eq!(sb.host, "local");
        assert!(sb.auto_installable);
        let ss = plan.iter().find(|a| a.tool_id == "simslim").unwrap();
        assert_eq!(ss.host, "macbox");
        assert!(ss.auto_installable);

        let rust_plan = plan_ecosystem_installs(&report, "linux", &["agent-iphone".into()]);
        assert_eq!(rust_plan.len(), 1);
        assert_eq!(
            rust_plan[0].command.as_deref(),
            Some("cargo install agent-iphone")
        );

        let zsign_linux = plan_ecosystem_installs(&report, "linux", &["zsign".into()]);
        assert_eq!(zsign_linux.len(), 1);
        assert_eq!(zsign_linux[0].host, "local");
        assert!(zsign_linux[0].auto_installable);
        assert!(
            zsign_linux[0]
                .command
                .as_deref()
                .unwrap()
                .contains("SHA256SUMS.txt")
        );

        let zsign_macos = plan_ecosystem_installs(&report, "macos", &["zsign".into()]);
        assert_eq!(zsign_macos.len(), 1);
        assert!(zsign_macos[0].auto_installable);
        assert!(
            zsign_macos[0]
                .command
                .as_deref()
                .unwrap()
                .contains("zsign-macos-arm64.tar.gz")
        );
        assert!(
            zsign_macos[0]
                .command
                .as_deref()
                .unwrap()
                .contains("zsign-macos-x86_64.tar.gz")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn timeout_kills_entire_process_group() {
        let pid_file = std::env::temp_dir().join(format!(
            "iosmux-ecosystem-pgkill-{}.pid",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&pid_file);
        let script = format!("sleep 60 & echo $! > '{}'; wait", pid_file.display());
        let args = vec!["-c".to_string(), script];

        let err = run_external_with_timeout("/bin/sh", &args, None, Duration::from_millis(1000), 1)
            .await
            .unwrap_err();
        assert!(matches!(err, IosmuxError::Timeout { .. }));

        let raw_pid = std::fs::read_to_string(&pid_file).expect("grandchild pid written");
        let grandchild_pid: libc::pid_t = raw_pid.trim().parse().expect("valid grandchild pid");
        let _ = std::fs::remove_file(&pid_file);

        let deadline = Instant::now() + Duration::from_millis(500);
        let mut dead = false;
        while Instant::now() < deadline {
            // SAFETY: signal 0 checks process liveness without delivering a signal.
            if unsafe { libc::kill(grandchild_pid, 0) } != 0 {
                dead = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        if !dead {
            // Best-effort cleanup so a failing test never leaks a background sleep.
            unsafe {
                libc::kill(grandchild_pid, libc::SIGKILL);
            }
        }
        assert!(
            dead,
            "grandchild process {grandchild_pid} survived timeout after process-group kill"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn timeout_bounds_pipe_reads_when_grandchild_holds_stdio_open() {
        let pid_file = std::env::temp_dir().join(format!(
            "iosmux-ecosystem-pipe-timeout-{}.pid",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&pid_file);
        // Shell exits immediately after printing `built`, while background `sleep 25`
        // keeps stdout/stderr open. Timeout must still fire promptly and kill the group.
        let script = format!("sleep 25 & echo $! > '{}'; echo built", pid_file.display());
        let args = vec!["-c".to_string(), script];

        let started = Instant::now();
        let err = run_external_with_timeout("/bin/sh", &args, None, Duration::from_secs(1), 1)
            .await
            .unwrap_err();
        let elapsed = started.elapsed();

        assert!(matches!(err, IosmuxError::Timeout { .. }));
        assert!(
            elapsed < Duration::from_secs(3),
            "expected prompt timeout (<3s) instead of waiting for background grandchild, took {elapsed:?}"
        );

        let raw_pid = std::fs::read_to_string(&pid_file).expect("grandchild pid written");
        let grandchild_pid: libc::pid_t = raw_pid.trim().parse().expect("valid grandchild pid");
        let _ = std::fs::remove_file(&pid_file);

        let deadline = Instant::now() + Duration::from_millis(500);
        let mut dead = false;
        while Instant::now() < deadline {
            // SAFETY: signal 0 checks process liveness without delivering a signal.
            if unsafe { libc::kill(grandchild_pid, 0) } != 0 {
                dead = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        if !dead {
            unsafe {
                libc::kill(grandchild_pid, libc::SIGKILL);
            }
        }
        assert!(
            dead,
            "background grandchild {grandchild_pid} holding stdout/stderr open survived timeout"
        );
    }
}
