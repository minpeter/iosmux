//! CLI argument definitions (`clap` structs, subcommands, and value enums).

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use iosmux_core::{Appearance, DEFAULT_MIN_FREE_RAM_PCT, DEFAULT_TAPFLOW_PORT, ScrollDir};

#[derive(Parser, Debug)]
#[command(
    name = "iosmux",
    version,
    about = "Unified Rust iOS device multiplexer, 2-phase host guard, parallel QA gate, and MCP server"
)]
pub struct Cli {
    /// Path to config TOML (auto-discovers: $IOSMUX_CONFIG -> ./iosmux.local.toml -> ./iosmux.toml -> ~/.config/iosmux/config.toml -> ./iosmux.example.toml)
    #[arg(short, long, global = true)]
    pub config: Option<PathBuf>,

    /// Emit machine-readable JSON output
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Auto-discover local x86sim, USB iPhones, macbox simulators, and vphone sockets to generate iosmux.local.toml
    Init {
        /// Output config file path
        #[arg(short, long, default_value = "iosmux.local.toml")]
        out: PathBuf,

        /// Overwrite existing config file
        #[arg(long)]
        force: bool,
    },

    /// List configured iOS devices and capabilities
    Devices {
        /// Include devices marked `enabled = false`
        #[arg(long)]
        all: bool,
    },

    /// Run live concurrent health checks across configured drivers (plus optional `--fix` self-healing ecosystem planner/installer)
    Doctor(Box<DoctorArgs>),

    /// Route an app target (.ipa, .app, Git URL, or bundle ID) to the best driver(s)
    Route {
        /// Target path, Git URL, or bundle ID
        target: String,

        /// Filter by form factors (comma-separated: iphone,ipad)
        #[arg(long, value_delimiter = ',')]
        form_factors: Vec<String>,

        /// Explicit device IDs to restrict routing to
        #[arg(long = "driver", value_delimiter = ',')]
        driver_override: Vec<String>,

        /// Require native Accessibility tree support
        #[arg(long)]
        require_native_ax: bool,

        /// Probe live device health concurrently before ranking candidates
        #[arg(long)]
        live: bool,
    },

    /// Execute a unified IosDriver action on one or more comma-separated device IDs (parallel fan-out)
    Exec {
        /// Configured device ID or ad-hoc `sim:<host>:<udid>[@iphone|@ipad|@watch|@vision|@tv|@duo]` (comma-separated for parallel fan-out)
        device_id: String,

        /// Optional override for simulator agent-device wrapper binary
        #[arg(long)]
        ad_cmd: Option<String>,

        /// Wait up to N seconds in the fair FIFO lease queue if the device is held by another agent (0 = fail immediately)
        #[arg(long = "wait-lease", default_value_t = 0, global = true)]
        wait_lease: u64,

        #[command(subcommand)]
        action: ExecAction,
    },

    /// Run a Phase A exclusive build on a host (cross-process flock + auto simctl shutdown + build_jobs injection)
    Build(Box<BuildArgs>),

    /// First-class `xcodebuild archive` (and optional `-exportArchive`) serialized under Phase A build lock
    Archive(Box<ArchiveArgs>),

    /// Inspect or clear host 2-phase, slot, upload, cold-boot, and remote SSH locks
    Lock {
        #[command(subcommand)]
        action: LockAction,
    },

    /// Manage ephemeral APFS CoW cloned macOS simulators (`xcrun simctl clone`)
    Ephemeral {
        #[command(subcommand)]
        action: EphemeralAction,
    },

    /// Manage host VM/runtime provisioning & lifecycle (Proxmox VE, macbox KVM/QMP, Tart, QEMU, Custom)
    Host {
        #[command(subcommand)]
        action: HostAction,
    },

    /// Cross-driver TTL device lease pool (prevents multi-agent / CI collisions across all lanes)
    Lease {
        #[command(subcommand)]
        action: LeaseAction,
    },

    /// Inspect Mach-O slices, analyze `.app`/`.ipa` bundle size, pack/unpack `.app` <-> `.ipa`, and re-sign with `zsign`/`codesign`
    Artifact {
        #[command(subcommand)]
        action: ArtifactAction,
    },

    /// Self-hosted physical farm & legacy protocol bridges (usbip, uhubctl, netmuxd, pymobiledevice3, devicectl, WDA, idb)
    Farm {
        #[command(subcommand)]
        action: FarmAction,
    },

    /// Per-lane mitmproxy (mitmdump) sidecar for deterministic API mocking and HAR/flow capture
    Proxy {
        #[command(subcommand)]
        action: ProxyAction,
    },

    /// Bidirectional Maestro YAML <-> iosmux Flow TOML converter
    Maestro {
        #[command(subcommand)]
        action: MaestroAction,
    },

    /// Simbox (`anshpay/simbox`) execution & deterministic verification bridge (status, setup, start/stop, snap, fork, verify, diff, sweep, replay)
    Simbox {
        /// Optional explicit `simbox` binary path
        #[arg(long)]
        bin: Option<String>,
        #[command(subcommand)]
        action: SimboxAction,
    },

    /// Manage local `x86sim` devices, snapshots, runtimes, Watch/Phone pairing, and warm pools
    X86sim {
        #[command(subcommand)]
        action: X86simAction,
    },

    /// Linux-native SwiftPM iOS app builder & deployer via `xtool` (`xtool-org/xtool`, no Mac required)
    Xtool {
        #[arg(long)]
        bin: Option<String>,
        #[arg(long)]
        cwd: Option<PathBuf>,
        #[command(subcommand)]
        action: XtoolAction,
    },

    /// Live SwiftUI preview & browser streaming launchers (`peek`, `simless`, `serve-sim`, `tapflow`, `x86sim` Hub)
    Preview {
        /// Execute the preview/check command synchronously (e.g. `peek doctor`, `peek build`)
        #[arg(long)]
        run: bool,
        /// Spawn the preview/streaming server in the background and return PID + log path
        #[arg(long)]
        background: bool,
        /// Optional log file path when `--background` is set
        #[arg(long)]
        log: Option<PathBuf>,
        /// Optional SSH host (e.g. `macbox`) to execute or spawn the preview tool remotely
        #[arg(long)]
        ssh: Option<String>,
        /// Timeout in seconds for synchronous `--run` commands
        #[arg(long, default_value_t = 300)]
        timeout: u64,
        #[command(subcommand)]
        action: PreviewAction,
    },

    /// Safari / WKWebView Chrome DevTools Protocol (CDP) bridge via `ios_webkit_debug_proxy`
    Webkit {
        #[arg(long, default_value_t = 9221)]
        listen_port: u16,
        #[arg(long, default_value_t = 9222)]
        inspector_start: u16,
        #[arg(long, default_value_t = 9322)]
        inspector_end: u16,
        #[arg(long)]
        udid: Option<String>,
        /// Spawn `ios_webkit_debug_proxy` in the background and return PID + DevTools index URL
        #[arg(long)]
        run: bool,
        /// Optional log file path when `--run` is set
        #[arg(long)]
        log: Option<PathBuf>,
        /// Optional SSH host to launch `ios_webkit_debug_proxy` remotely
        #[arg(long)]
        ssh: Option<String>,
        /// Query `http://127.0.0.1:<listen_port>/json` after starting (or against an existing proxy)
        #[arg(long)]
        probe: bool,
    },

    /// Probe all 27+ Apple/iOS/watchOS/visionOS open-source ecosystem tools across local + configured SSH hosts
    Ecosystem,

    /// Unified managed background service & auto SSH `-L` tunnel registry (`serve-sim`, `tapflow`, `peek`, `webkit`, `x86sim-hub`)
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },

    /// One-shot organic dev loop: build/inspect (including transparent remote Mac incremental `xcodebuild` bridge) -> route -> auto-lease -> deploy/open -> settle -> AX (+ optional preview)
    Dev(Box<DevArgs>),

    /// Automated delta-debugging (`ddmin`) minimal failing UI flow reproducer
    Shrink(Box<ShrinkArgs>),

    /// End-to-end Linux/macOS artifact signing & distribution pipeline (inspect -> pack .ipa -> zsign/codesign -> USB or TestFlight)
    Ship(Box<ShipArgs>),

    /// Launch built-in zero-dependency single-binary local Web Mission Control UI
    Ui {
        /// Bind interface (default `127.0.0.1`)
        #[arg(long, default_value = "127.0.0.1")]
        bind: String,
        /// HTTP listen port (default `7777`)
        #[arg(long, default_value_t = 7777)]
        port: u16,
        /// Environment variable containing a Bearer token required on `/api/*` requests
        #[arg(long)]
        bearer_token_env: Option<String>,
        /// Explicitly allow unauthenticated non-loopback binds (e.g. `--bind 0.0.0.0`)
        #[arg(long)]
        allow_insecure_remote: bool,
        /// Additional allowed `Host`/`Origin` hostnames when fronted by a reverse proxy on loopback (repeatable or comma-separated; also reads `IOSMUX_UI_ALLOWED_HOSTS`)
        #[arg(long = "allowed-host", value_delimiter = ',')]
        allowed_hosts: Vec<String>,
    },

    /// Shard and run `xcodebuild test-without-building` across simulator destinations
    Xctest(Box<XctestArgs>),

    /// Launch or inspect live display streaming (`x86sim serve` / `agent-iphone serve-mirror`)
    Stream {
        /// Configured device ID
        device_id: String,

        /// Streaming port override
        #[arg(long)]
        port: Option<u16>,

        /// Print the streaming command without executing it
        #[arg(long)]
        print_only: bool,
    },

    /// Live status dashboard showing device health, host phase locks, and x86sim host density
    Watch {
        /// Refresh interval in seconds
        #[arg(long, default_value_t = 3)]
        interval: u64,

        /// Stop after N refreshes (0 = run until Ctrl-C)
        #[arg(long, default_value_t = 0)]
        iterations: u32,

        /// Include disabled devices
        #[arg(long)]
        all: bool,
    },

    /// Run rayon-parallel QA audit (and optional atomic --fix) on a capture manifest JSON
    Qa {
        /// Path to manifest JSON (e.g. pilot-manifest.json)
        manifest: PathBuf,

        /// Atomically prune rejected screens in-place
        #[arg(long)]
        fix: bool,

        /// Skip writing `.pre-iosmux-qa.json` backup before modifying (backup is ON by default with --fix)
        #[arg(long)]
        no_backup: bool,
    },

    /// Run a reproducible micro-benchmark suite on a running device (zero-copy RGB, PNG, SoM JPEG, AX, wait-still, optional pause/resume, or zero-SDK cold launch TTID/TTFD)
    Bench {
        /// Device ID from config (e.g. x86sim-local)
        device_id: String,

        /// Number of screenshot (or cold launch) iterations
        #[arg(long, default_value_t = 5)]
        shots: usize,

        /// Also benchmark park (pause) -> prepare (resume) round-trip
        #[arg(long)]
        with_resume: bool,

        /// Run Zero-SDK Cold Launch TTID/TTFD benchmark for this bundle ID instead of frame microbench
        #[arg(long)]
        launch: Option<String>,
    },

    /// Pure-Rust pixel-accurate visual regression diff between two screenshots (auto-masks status bar)
    Diff {
        /// Baseline PNG/JPEG/WebP image path
        baseline: PathBuf,
        /// Current screenshot path to compare against baseline
        current: PathBuf,
        /// Optional path to write highlighted magenta diff overlay PNG
        #[arg(long)]
        diff_out: Option<PathBuf>,
        /// Max per-channel RGB tolerance before a pixel counts as changed
        #[arg(long, default_value_t = 8)]
        tolerance: u8,
        /// Max changed pixel percentage before returning failure exit status
        #[arg(long, default_value_t = 0.2)]
        threshold: f64,
        /// Disable automatic top 6% status-bar masking
        #[arg(long)]
        no_mask_status_bar: bool,
        /// Additional mask rectangles in `x,y,w,h` pixel format (repeatable)
        #[arg(long = "mask")]
        masks: Vec<String>,
        /// Resize candidate frame to match baseline dimensions before diffing (ideal for Figma mockups)
        #[arg(long)]
        resize_to_baseline: bool,
    },

    /// Automated iOS QA Matrix Runner: sweeps Light/Dark x Dynamic Type x Orientation, captures PNG+SoM+AX, runs HIG accessibility audit & Dark Mode contrast check
    Matrix(Box<MatrixArgs>),

    /// Autonomous exploratory iOS app crawler (AX + perceptual dHash state graph + HIG + WCAG contrast + Mermaid graph)
    Crawl(Box<CrawlArgs>),

    /// Generate a self-contained interactive dark-mode HTML QA dashboard from a matrix, crawl, or flow-trace JSON report
    Report {
        /// Path to matrix-report.json, crawl-report.json, or flow-trace.json
        input: PathBuf,
        /// Output HTML path (defaults to <input>.html)
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Compile a recorded MCP session (`iosmux mcp --record <session.jsonl>`) into a clean declarative `flow.toml`
    CompileFlow {
        /// Path to recorded session JSONL file
        session: PathBuf,
        /// Flow name (defaults to session file stem)
        #[arg(long)]
        name: Option<String>,
        /// Output .toml path (prints to stdout if omitted)
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Capture a correlated full-stack iOS telemetry snapshot (app RAM/CPU, crashes, FPS/jank, HTTP 4xx/5xx, HIG audit, WCAG contrast & screen health)
    Trace {
        /// Device ID from config (e.g. x86sim-local)
        device_id: String,
        /// Optional app bundle ID to inspect
        bundle_id: Option<String>,
        /// FPS sampling window in seconds (0 disables FPS sampling)
        #[arg(long, default_value_t = 1.5)]
        fps_secs: f64,
    },

    /// Execute a declarative TOML/JSON UI test flow with retries, variable overrides, failure artifacts, and JUnit XML output
    Run {
        /// Device ID(s) from config or ad-hoc `sim:<host>:<udid>` targets (comma-separated for parallel fleet execution gated by host `max_concurrent_sims`)
        device_id: String,
        /// Path to declarative .toml or .json flow file
        flow: PathBuf,
        /// Variable override in KEY=VALUE form (repeatable)
        #[arg(long = "var")]
        vars: Vec<String>,
        /// Optional directory for failure screenshots & AX dumps
        #[arg(long)]
        artifacts: Option<PathBuf>,
        /// Optional path to write CI-standard JUnit XML report
        #[arg(long)]
        junit: Option<PathBuf>,
        /// Wait up to N seconds in the fair FIFO lease queue if a target device is busy (0 = fail immediately)
        #[arg(long = "wait-lease", default_value_t = 0)]
        wait_lease: u64,
    },

    /// Start the JSON-RPC 2.0 MCP server (stdio by default, or Streamable HTTP via `--http`)
    Mcp(Box<McpArgs>),

    /// Aggregate opt-in `agent-trajectory/v1` session telemetry, latency, error rates, and token savings
    Usage {
        /// Trajectory root director(ies) to scan (defaults to IOSMUX_TRAJECTORY_DIR, AGENT_IPHONE_TRAJECTORY_DIR, ~/.local/share/{iosmux,agent-iphone}/trajectories)
        #[arg(long = "dir")]
        dirs: Vec<PathBuf>,
        /// Lookback window in days (`0` = all time)
        #[arg(long, default_value_t = 7)]
        days: u32,
    },

    /// Start a persistent newline-delimited JSON stdio daemon bound to one device (zero per-command startup overhead)
    Serve {
        /// Device ID from config (e.g. x86sim-local or macbox-slim)
        device_id: String,
    },
}

#[derive(Args, Debug)]
pub struct DoctorArgs {
    /// Include disabled devices
    #[arg(long)]
    pub all: bool,

    /// Run fast local host, kernel, runtime-drift, and toolchain preflight checks only (skips live SSH/USB device probes)
    #[arg(long)]
    pub preflight: bool,

    /// Exit non-zero if any required host/toolchain requirement fails or an enabled device is unavailable
    #[arg(long)]
    pub strict: bool,

    /// Inspect missing ecosystem tools and generate an OS-aware install plan (dry-run by default)
    #[arg(long)]
    pub fix: bool,

    /// Execute auto-installable remediation commands from `--fix` (without this flag, `--fix` only prints the plan)
    #[arg(long)]
    pub apply: bool,

    /// Optional comma-separated tool IDs/binaries to restrict `--fix` to (e.g. `zsign,simbox,go-ios`)
    #[arg(long, value_delimiter = ',')]
    pub tools: Vec<String>,

    /// Scan recent booted iOS Simulator error logs for disabled-daemon failures (`simslim_except` / `x86sim --needs` hints)
    #[arg(long)]
    pub diagnose_logs: bool,
}

#[derive(Args, Debug)]
pub struct BuildArgs {
    /// Host name from `[hosts.<name>]`
    #[arg(long)]
    pub host: String,

    /// Shell command to execute inside the Phase A exclusive lock
    #[arg(long)]
    pub cmd: String,

    /// Skip automatic `xcrun simctl shutdown all` before building
    #[arg(long)]
    pub skip_sim_shutdown: bool,

    /// Build command timeout in seconds (defaults to host `build_timeout_secs` or 600s)
    #[arg(long)]
    pub timeout_secs: Option<u64>,

    /// Phase A lock acquisition deadline in seconds (defaults to host `lock_timeout_secs` or 300s)
    #[arg(long)]
    pub lock_timeout_secs: Option<u64>,
}

#[derive(Args, Debug)]
pub struct ShrinkArgs {
    /// Device ID from config (e.g. `x86sim-local` or `sim-iphone`)
    pub device_id: String,
    /// Path to failing declarative `.toml` or `.json` flow file
    pub flow: PathBuf,
    /// Optional output path to write the minimized `.toml` flow
    #[arg(short, long)]
    pub out: Option<PathBuf>,
    /// Number of leading setup steps (e.g. `open`) to always keep
    #[arg(long, default_value_t = 1)]
    pub keep_prefix: usize,
    /// Maximum candidate replay attempts
    #[arg(long, default_value_t = 40)]
    pub max_attempts: usize,
    /// Optional bundle ID to terminate before every candidate replay
    #[arg(long)]
    pub reset_bundle_id: Option<String>,
    /// Variable override in KEY=VALUE form (repeatable)
    #[arg(long = "var")]
    pub vars: Vec<String>,
}

#[derive(Args, Debug)]
pub struct MatrixArgs {
    /// Device ID from config (e.g. x86sim-local)
    pub device_id: String,
    /// App bundle ID to open and audit (e.g. com.apple.Preferences)
    pub bundle_id: String,
    /// Output directory for screenshots, SoM overlays, and matrix-report.json
    #[arg(long, default_value = "./iosmux-matrix")]
    pub out_dir: PathBuf,
    /// Comma-separated appearances (`light,dark`)
    #[arg(long, value_delimiter = ',', default_values_t = vec!["light".to_string(), "dark".to_string()])]
    pub appearances: Vec<String>,
    /// Comma-separated Dynamic Type sizes (`large,accessibility-extra-large`)
    #[arg(long, value_delimiter = ',', default_values_t = vec!["large".to_string(), "accessibility-extra-large".to_string()])]
    pub sizes: Vec<String>,
    /// Comma-separated orientations (`portrait` or `portrait,landscape-left`)
    #[arg(long, value_delimiter = ',', default_values_t = vec!["portrait".to_string()])]
    pub orientations: Vec<String>,
}

#[derive(Args, Debug)]
pub struct CrawlArgs {
    /// Device ID from config (e.g. x86sim-local)
    pub device_id: String,
    /// App bundle ID to explore (e.g. com.apple.Preferences)
    pub bundle_id: String,
    /// Output directory for screenshots, SoM overlays, crawl-report.json, and crawl-graph.mmd
    #[arg(long, default_value = "./iosmux-crawl")]
    pub out_dir: PathBuf,
    /// Maximum exploration actions
    #[arg(long, default_value_t = 12)]
    pub max_steps: usize,
    /// Maximum unique screens to capture
    #[arg(long, default_value_t = 10)]
    pub max_screens: usize,
    /// Allow tapping potentially destructive controls (default: false)
    #[arg(long)]
    pub allow_destructive: bool,
}

#[derive(Args, Debug)]
pub struct ArchiveArgs {
    /// Path to `.xcodeproj`, `.xcworkspace`, or project directory
    pub project: PathBuf,

    /// Target macOS host from `[hosts.*]` (defaults to `macbox`, first SSH host, or `local`)
    #[arg(long)]
    pub host: Option<String>,

    /// Output `.xcarchive` path
    #[arg(short, long, default_value = "build/App.xcarchive")]
    pub out: PathBuf,

    /// Xcode scheme name (auto-discovered via `xcodebuild -list -json` when omitted)
    #[arg(long)]
    pub scheme: Option<String>,

    /// Build configuration (`Release` by default for archives)
    #[arg(long, default_value = "Release")]
    pub configuration: String,

    /// Apple SDK (`iphoneos` by default for archives)
    #[arg(long, default_value = "iphoneos")]
    pub sdk: String,

    /// Optional `-destination` (defaults to `generic/platform=iOS`)
    #[arg(long)]
    pub destination: Option<String>,

    /// Optional `ExportOptions.plist` path to also run `xcodebuild -exportArchive`
    #[arg(long)]
    pub export_options_plist: Option<PathBuf>,

    /// Optional output directory for `-exportArchive` `.ipa` export
    #[arg(long)]
    pub export_path: Option<PathBuf>,

    /// Override Phase A lock acquisition deadline in seconds
    #[arg(long)]
    pub lock_timeout_secs: Option<u64>,

    /// Override `xcodebuild archive` timeout in seconds
    #[arg(long)]
    pub timeout_secs: Option<u64>,

    /// Skip automatic `xcrun simctl shutdown all` before archiving
    #[arg(long)]
    pub skip_sim_shutdown: bool,

    /// Extra raw `xcodebuild` arguments (repeatable)
    #[arg(long = "extra-arg")]
    pub extra_args: Vec<String>,

    /// Execute archive (without `--execute`, runs safe dry-run plan)
    #[arg(long)]
    pub execute: bool,
}

#[derive(Args, Debug)]
pub struct DevArgs {
    /// SwiftPM/xtool directory, `.xcodeproj`/`.xcworkspace` dir, `.app`, `.ipa`, or bundle ID
    pub target: String,
    /// Optional explicit target device ID (omitting auto-routes via TaskRouter)
    #[arg(long)]
    pub device: Option<String>,
    /// Optional comma-separated form factors for routing (e.g. `iphone`, `watch`, `vision`)
    #[arg(long, value_delimiter = ',')]
    pub form_factors: Vec<String>,
    /// Execution mode (`run`, `preview`, `plan`)
    #[arg(long, default_value = "run")]
    pub mode: String,
    /// Optional managed preview/stream backend to launch (`serve-sim`, `tapflow`, `peek`, `webkit`, `x86sim-hub`)
    #[arg(long)]
    pub preview: Option<String>,
    /// Skip automatic TTL lease acquisition
    #[arg(long)]
    pub no_lease: bool,
    /// Optional macOS build host from `[hosts.*]` for `.xcodeproj`/`.xcworkspace` (defaults to `macbox` or first SSH host)
    #[arg(long)]
    pub build_host: Option<String>,
    /// Xcode build backend (`auto` prefers local Linux `paron` with remote `xcodebuild` fallback; `paron`; `xcodebuild`)
    #[arg(long, default_value = "auto")]
    pub build_backend: String,
    /// Optional Xcode scheme name (auto-discovered via `-list` when omitted)
    #[arg(long)]
    pub scheme: Option<String>,
    /// Xcode build configuration (`Debug` or `Release`, default `Debug`)
    #[arg(long)]
    pub configuration: Option<String>,
    /// Apple SDK (`iphonesimulator`, `iphoneos`, `watchsimulator`, `xrsimulator`, `appletvsimulator`)
    #[arg(long)]
    pub sdk: Option<String>,
    /// Optional explicit `xcodebuild -destination` string
    #[arg(long)]
    pub destination: Option<String>,
    /// Wait up to N seconds in the fair FIFO lease queue when matching devices (or --device) are busy
    #[arg(long)]
    pub wait_secs: Option<u64>,
    /// Provision a fresh ephemeral `xcrun simctl clone` simulator on this `[hosts.*]` host
    #[arg(long)]
    pub ephemeral_host: Option<String>,
    /// Optional template simulator UDID for `--ephemeral-host` (defaults to host `ephemeral_template_udid`)
    #[arg(long)]
    pub ephemeral_template: Option<String>,
    /// Keep the cloned ephemeral simulator alive after `iosmux dev` completes (default: auto-checkin)
    #[arg(long)]
    pub keep_ephemeral: bool,
}

#[derive(Args, Debug)]
pub struct ShipArgs {
    /// Input `.app` bundle or `.ipa` archive
    pub artifact: PathBuf,
    /// Optional output `.ipa` path
    #[arg(short, long)]
    pub out: Option<PathBuf>,
    /// Optional PKCS#12 certificate `.p12` path for `zsign`
    #[arg(long)]
    pub p12: Option<PathBuf>,
    /// Environment variable name holding `.p12` password (never written to logs/JSON)
    #[arg(long)]
    pub p12_password_env: Option<String>,
    /// Optional `.mobileprovision` path for `zsign`
    #[arg(long)]
    pub profile: Option<PathBuf>,
    /// Optional CFBundleIdentifier override during re-signing
    #[arg(long)]
    pub bundle_id: Option<String>,
    /// Optional macOS `codesign` identity (uses Apple `codesign` instead of `zsign`)
    #[arg(long)]
    pub codesign_identity: Option<String>,
    /// Install signed `.ipa` onto a physical USB iOS device (`xtool`/`go-ios`/`agent-iphone`)
    #[arg(long)]
    pub usb: bool,
    /// Optional physical device UDID when `--usb` is set
    #[arg(long)]
    pub usb_udid: Option<String>,
    /// Optional configured `iosmux` device ID for USB destination auto-lease enforcement
    #[arg(long)]
    pub device: Option<String>,
    /// Upload/validate signed `.ipa` for App Store Connect / TestFlight (`xcrun altool`)
    #[arg(long)]
    pub testflight: bool,
    /// Optional logical host name from `[hosts.*]` for phase/upload locking (and remote SSH TestFlight upload)
    #[arg(long)]
    pub host: Option<String>,
    /// Optional SSH macOS host (e.g. `macbox`) for remote `xcrun altool` upload
    #[arg(long)]
    pub ssh: Option<String>,
    /// Host phase lock strategy (`auto` | `build` | `upload` | `none`)
    #[arg(long, default_value = "auto")]
    pub lock_phase: String,
    /// Optional host lock acquisition deadline in seconds
    #[arg(long)]
    pub lock_timeout_secs: Option<u64>,
    /// App Store Connect API Key ID (`--apiKey`)
    #[arg(long)]
    pub api_key: Option<String>,
    /// App Store Connect API Issuer UUID (`--apiIssuer`)
    #[arg(long)]
    pub api_issuer: Option<String>,
    /// Execute mutations (pack/re-sign/install/upload). Without `--execute`, runs safe inspection + dry-run plan.
    #[arg(long)]
    pub execute: bool,
}

#[derive(Args, Debug)]
pub struct XctestArgs {
    /// Host name from `[hosts.*]` (e.g. `macbox`)
    #[arg(long)]
    pub host: String,
    /// Path to `.xctestrun` file on the macOS host
    #[arg(long)]
    pub xctestrun: String,
    /// Comma-separated simulator device IDs (e.g. `sim-iphone,sim-ipad`)
    #[arg(long, value_delimiter = ',')]
    pub devices: Vec<String>,
    /// Optional `-only-testing` targets to shard round-robin across devices
    #[arg(long = "only-testing", value_delimiter = ',')]
    pub only_testing: Vec<String>,
    /// Optional remote result bundle directory
    #[arg(long)]
    pub result_dir: Option<String>,
    /// Print shard commands without executing
    #[arg(long)]
    pub dry_run: bool,
    /// Per-shard `xcodebuild test-without-building` timeout in seconds (defaults to host `xctest_timeout_secs` or 900s)
    #[arg(long)]
    pub timeout_secs: Option<u64>,
    /// Wait up to N seconds in the FIFO lease queue when a target device is busy
    #[arg(long)]
    pub wait_secs: Option<u64>,
    /// Skip automatic TTL device lease acquisition on target devices
    #[arg(long)]
    pub no_auto_lease: bool,
}

#[derive(Args, Debug)]
pub struct McpArgs {
    /// Tool disclosure profile (`agent` = 15 core organic tools [default], `full` = all 49 tools)
    #[arg(long, default_value = "agent")]
    pub profile: String,
    /// Optional JSONL file path to record successful action tool calls for `iosmux compile-flow`
    #[arg(long)]
    pub record: Option<PathBuf>,
    /// Optional comma-separated tool groups to disclose (`core,qa,system,flow,session`, overrides `--profile`)
    #[arg(long, value_delimiter = ',')]
    pub tool_groups: Vec<String>,
    /// Strictly opt-in `agent-trajectory/v1` session directory (or set both IOSMUX_TRAJECTORY_CAPTURE=1 and IOSMUX_TRAJECTORY_DIR)
    #[arg(long)]
    pub trajectory_dir: Option<PathBuf>,
    /// Serve Streamable HTTP MCP on this bind address (e.g. `127.0.0.1:8931`); omit for stdio transport
    #[arg(long)]
    pub http: Option<String>,
    /// Environment variable name holding the HTTP `Authorization: Bearer` token (never logged)
    #[arg(long)]
    pub bearer_token_env: Option<String>,
    /// Explicitly allow binding `--http` on a non-loopback address without a bearer token
    #[arg(long)]
    pub allow_insecure_remote: bool,
    /// Idle timeout in seconds before evicting inactive HTTP MCP sessions and releasing their leases
    #[arg(long, default_value_t = 1800)]
    pub session_idle_timeout_secs: u64,
}

#[derive(Subcommand, Debug)]
pub enum X86simAction {
    /// Provision and manage local x86sim devices (`list`, `models`, `create`, `delete`, `prune`)
    Device {
        /// Path to x86sim binary (defaults to configured x86sim device binary or `x86sim`)
        #[arg(long)]
        binary: Option<String>,
        #[command(subcommand)]
        action: DeviceAction,
    },
    /// Manage x86sim reflink saved device snapshots (`list`, `save`, `restore`, `delete`)
    Saved {
        /// Path to x86sim binary (defaults to configured x86sim device binary or `x86sim`)
        #[arg(long)]
        binary: Option<String>,
        #[command(subcommand)]
        action: SavedAction,
    },
    /// Manage multi-OS Apple simulator runtimes (`ios`, `watchos`, `xros`/`visionos`, `tvos`) via `x86sim`
    Runtime {
        /// Optional explicit `x86sim` binary path
        #[arg(long)]
        binary: Option<String>,
        #[command(subcommand)]
        action: RuntimeAction,
    },
    /// Pair an Apple Watch simulator with an iPhone simulator (`x86sim pair <WATCH> <PHONE>` or `x86sim pair status`)
    Pair {
        /// Watch simulator name/UDID, or `status` to inspect existing pairings
        watch: String,
        /// iPhone simulator name/UDID (required when pairing; omit for `status`)
        phone: Option<String>,
        /// Optional explicit `x86sim` binary path
        #[arg(long)]
        binary: Option<String>,
    },
    /// Manage x86sim warm simulator pools (`status`, `up`, `take`, `release`, `down`, `ksm`)
    Pool {
        /// Pool name (default: "pool")
        #[arg(long, default_value = "pool")]
        pool: String,
        /// Explicit x86sim binary path (defaults to configured x86sim device binary or `x86sim`)
        #[arg(long)]
        binary: Option<String>,
        #[command(subcommand)]
        action: PoolAction,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum SavedAction {
    /// List saved reflink device states
    List {
        #[arg(long)]
        sizes: bool,
    },
    /// Save a stopped device's state under NAME
    Save {
        phone: String,
        name: String,
        #[arg(long)]
        replace: bool,
    },
    /// Restore a saved state NAME into a new device NEW_PHONE
    Restore {
        name: String,
        new_phone: String,
        #[arg(long)]
        replace: bool,
    },
    /// Delete a saved state NAME
    Delete { name: String },
}

#[derive(Subcommand, Debug, Clone)]
pub enum DeviceAction {
    /// List provisioned x86sim devices with state & OS
    List,
    /// List supported ARM64 device models (iPhone, iPad, Apple TV, Apple Watch)
    Models,
    /// Create a new x86sim device
    Create {
        name: String,
        #[arg(long)]
        model: Option<String>,
    },
    /// Delete an x86sim device
    Delete {
        name: String,
        #[arg(long)]
        stop: bool,
    },
    /// Prune orphaned LaunchAngels/workdirs/sockets
    Prune {
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum ExecAction {
    /// Boot/resume device, apply simslim auto, 0.01x animation drag, 9:41 status bar
    Prepare,
    /// Install a .app or .ipa artifact
    Install { target: String },
    /// Launch an installed app by bundle ID (supports optional launch args, env vars, and terminate-existing)
    Open {
        bundle_id: String,
        /// Optional launch argument passed to the app (repeatable; hyphenated values like `-AppleLanguages` allowed)
        #[arg(long = "arg", allow_hyphen_values = true)]
        args: Vec<String>,
        /// Optional launch environment variable in `KEY=VALUE` form (repeatable)
        #[arg(long = "env")]
        env: Vec<String>,
        /// Terminate any running instance of the app before launching
        #[arg(long)]
        terminate_existing: bool,
    },
    /// Terminate an app by bundle ID
    Terminate { bundle_id: String },
    /// Capture normalized Accessibility tree snapshot
    Ax {
        /// Show all nodes (disables default 60-node truncation)
        #[arg(long)]
        all: bool,
        /// Maximum nodes to print in compact mode
        #[arg(long, default_value_t = 60)]
        limit: usize,
        /// Only show clickable/interactive elements
        #[arg(long)]
        interactive: bool,
        /// Only show iPad SplitView detail-pane nodes (`x >= split_view_detail_x_ratio * width`)
        #[arg(long)]
        split_detail: bool,
    },
    /// Tap at point coordinates (x, y)
    Tap { x: f32, y: f32 },
    /// Tap an element by `@eN` reference ID
    TapRef { ref_id: String },
    /// Tap an element by visible text label
    TapText { label: String },
    /// Type text into the focused input field
    Type {
        text: String,
        /// Treat text as secret (never echoed in logs/errors)
        #[arg(long)]
        secret: bool,
    },
    /// Press a hardware or navigation key (`home`, `back`, `enter`, `escape`, `delete`, `tab`)
    Key { key: String },
    /// Scroll in a direction
    Scroll {
        direction: ScrollDirArg,
        #[arg(long, default_value_t = 0.55)]
        ratio: f32,
    },
    /// Open a URL or deep link on the device
    OpenUrl { url: String },
    /// Wait until UI animations settle
    WaitStill {
        #[arg(default_value_t = 10)]
        timeout_secs: u32,
    },
    /// Poll compact AX tree until a label/text appears (or disappears with --gone)
    WaitFor {
        text: String,
        #[arg(long)]
        gone: bool,
        #[arg(long, default_value_t = 15)]
        timeout: u64,
        #[arg(long, default_value_t = 300)]
        poll_ms: u64,
    },
    /// Assert expected/forbidden UI text or screen identity on the live AX tree
    Assert {
        #[arg(long = "contains")]
        contains: Vec<String>,
        #[arg(long = "not-contains")]
        not_contains: Vec<String>,
        #[arg(long)]
        screen_id: Option<String>,
    },
    /// Fetch recent app or device logs
    Logs {
        bundle_id: Option<String>,
        #[arg(long, default_value_t = 80)]
        lines: usize,
    },
    /// Recover a wedged SpringBoard/backboardd/tunnel without full reboot
    Recover,
    /// Capture screenshot to file path (pass --annotate for Set-of-Mark @eN overlay)
    Screenshot {
        out: PathBuf,
        /// Draw Set-of-Mark (@eN) bounding boxes and labels onto the saved image
        #[arg(long)]
        annotate: bool,
    },
    /// Switch Light / Dark appearance
    Appearance { mode: AppearanceArg },
    /// Long-press a target (`@eN`, label text, or `x,y`)
    LongPress {
        target: String,
        #[arg(long, default_value_t = 800)]
        ms: u64,
    },
    /// Rotate device (`portrait`, `portrait-upside-down`, `landscape-left`, `landscape-right`)
    Rotate { orientation: String },
    /// Trigger hardware button/event (`shake`, `memory-warning`, `app-switcher`, `lock`, `volume-up`, `volume-down`, `siri`, `action`, `wallet`, `mute`)
    Hardware { action: String },
    /// Set iOS Dynamic Type (`extra-small` .. `accessibility-extra-extra-extra-large`, `increment`, `decrement`)
    ContentSize { size: String },
    /// Toggle accessibility display/motion settings
    A11y {
        #[arg(long)]
        increase_contrast: Option<bool>,
        #[arg(long)]
        reduce_transparency: Option<bool>,
        #[arg(long)]
        reduce_motion: Option<bool>,
    },
    /// Override or clear the iOS status bar
    StatusBar {
        #[arg(long)]
        clear: bool,
        #[arg(long)]
        time: Option<String>,
        #[arg(long)]
        data_network: Option<String>,
        #[arg(long)]
        wifi_bars: Option<u8>,
        #[arg(long)]
        cellular_bars: Option<u8>,
        #[arg(long)]
        battery_level: Option<u8>,
        #[arg(long)]
        battery_state: Option<String>,
        #[arg(long)]
        operator_name: Option<String>,
    },
    /// Grant, revoke, or reset iOS TCC privacy permission (`grant|revoke|reset <service> [bundle_id]`)
    Privacy {
        action: String,
        service: String,
        bundle_id: Option<String>,
    },
    /// Simulate Face ID / Touch ID / Optic ID (`enroll|unenroll|match|nomatch`)
    Biometric {
        action: String,
        #[arg(long, default_value = "face")]
        kind: String,
    },
    /// Send a simulated APNs push notification (`<bundle_id> <json_payload>`)
    Push {
        bundle_id: String,
        payload_json: String,
    },
    /// Set or clear simulated GPS location (`--set lat,lon` | `--clear` | `--scenario NAME`)
    Location {
        #[arg(long)]
        set: Option<String>,
        #[arg(long)]
        clear: bool,
        #[arg(long)]
        scenario: Option<String>,
    },
    /// Write text to the device pasteboard
    ClipboardSet { text: String },
    /// Read text from the device pasteboard
    ClipboardGet,
    /// Inspect or handle an active iOS system alert (`status`, `dismiss`, `accept`, `tap`)
    Alert {
        #[arg(default_value = "status")]
        action: String,
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        confirm_risky: bool,
    },
    /// Perform a native iOS accessibility action (`activate`, `increment`, `decrement`, `scroll_to_visible`, `show_menu`, `magic_tap`)
    AxAction {
        /// Target selector (`@eN`, `id:...`, `role:label`, or plain text)
        target: String,
        #[arg(default_value = "activate")]
        action: String,
    },
    /// List installed applications
    ListApps,
    /// Uninstall an installed application by bundle ID
    Uninstall { bundle_id: String },
    /// Inspect runtime state (PID, state, memory, CPU) of running app(s)
    AppState { bundle_id: Option<String> },
    /// List recent crash reports
    Crashes {
        bundle_id: Option<String>,
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Run Apple HIG + VoiceOver accessibility audit on the current screen
    Audit {
        #[arg(long)]
        dynamic_type: bool,
    },
    /// Profile real-time zero-copy FPS, frame-gap percentiles, and jank (>33ms)
    Fps {
        #[arg(long, default_value_t = 3.0)]
        secs: f64,
    },
    /// Clone a stopped device to a new name
    Clone { new_name: String },
    /// Erase a stopped device back to factory defaults
    Erase,
    /// Park device cleanly (x86sim cgroup v2 pause / simctl shutdown / QEMU QMP stop)
    Park,
    /// Read an app's sandbox UserDefaults plist (entire dict or one key)
    DefaultsRead {
        bundle_id: String,
        #[arg(long)]
        key: Option<String>,
    },
    /// Write a key in an app's sandbox UserDefaults (`--value-type string|int|float|bool`)
    DefaultsWrite {
        bundle_id: String,
        key: String,
        value: String,
        #[arg(long)]
        value_type: Option<String>,
    },
    /// Delete a key from an app's sandbox UserDefaults
    DefaultsDelete { bundle_id: String, key: String },
    /// Install & trust a Root CA certificate (.pem / .cer / .der) in the device keychain
    TrustCert { cert: PathBuf },
    /// Hit-test a coordinate `(x, y)` in screen points and return the deepest non-occluded AX element
    ElementAt { x: f32, y: f32 },
    /// Induce a network/thermal/low-power condition (`network_3g`, `network_lte`, `network_very_bad`, `network_loss100`, `thermal_serious`, `low_power_on`, `reset`)
    Condition { condition: String },
    /// Perform a standard iOS system edge swipe (`control_center`, `notification_center`, `back_edge`, `home_indicator`)
    EdgeSwipe { edge: String },
    /// Press a hardware keyboard combo/chord (e.g. `cmd+a`, `shift+tab`)
    KeyCombo { combo: String },
    /// Hard-stop device and release all RAM (even when x86sim park_mode = "pause")
    Stop,
}

#[derive(Subcommand, Debug)]
pub enum HostAction {
    /// List configured `[hosts.*]` entries and their provisioning provider
    List,
    /// Probe live status (VM/container state + SSH readiness) for one or all hosts
    Status {
        /// Optional host name (probes all configured hosts if omitted)
        host: Option<String>,
    },
    /// Start or resume a host VM/runtime and optionally wait for SSH readiness
    Up {
        host: String,
        /// Return immediately without waiting for SSH readiness
        #[arg(long)]
        no_wait: bool,
    },
    /// Fast-park (pause/suspend) a host VM/runtime to save CPU while keeping state
    Park { host: String },
    /// Shut down a host VM/runtime
    Stop {
        host: String,
        #[arg(long)]
        force: bool,
    },
    /// Create a named snapshot (Proxmox `qm snapshot`, QMP `savevm`, Tart APFS clone, or custom hook)
    Snapshot { host: String, name: String },
    /// Roll back a host VM/runtime to a named snapshot
    Rollback { host: String, name: String },
    /// Clone a new VM from the host's golden template (`template_vmid` / `template_image`)
    Clone { host: String, new_id: String },
    /// Destroy a provisioned host VM/runtime (requires `--yes`)
    Destroy {
        host: String,
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum LeaseAction {
    /// List active non-expired leases across all drivers
    List,
    /// Acquire an exclusive TTL lease on a specific device or first free matching device
    Acquire {
        /// Specific device ID (omit to auto-select first free matching device)
        #[arg(long)]
        device: Option<String>,
        /// Filter by driver (`sim`, `x86sim`, `vphone`, `usb`) when auto-selecting
        #[arg(long)]
        driver: Option<String>,
        /// Filter by device kind substring (`iphone`, `ipad`, `vphone`, `x86sim`)
        #[arg(long)]
        kind: Option<String>,
        /// Owner tag (e.g. agent thread ID or CI job ID)
        #[arg(long, default_value = "cli")]
        owner: String,
        /// Lease duration in seconds (10..=86400)
        #[arg(long, default_value_t = 900)]
        ttl: u64,
        /// Wait up to N seconds in the fair FIFO lease queue if target device(s) are busy
        #[arg(long)]
        wait_secs: Option<u64>,
        /// Optional owner PID for dead-PID reaping (default: none — detached TTL lease surviving CLI exit)
        #[arg(long)]
        pid: Option<u32>,
        /// Optional note explaining the reservation
        #[arg(long)]
        note: Option<String>,
    },
    /// Renew an active lease by device ID or lease ID
    Renew {
        target: String,
        #[arg(long)]
        owner: Option<String>,
        #[arg(long, default_value_t = 900)]
        ttl: u64,
    },
    /// Release an active lease by device ID or lease ID
    Release {
        target: String,
        #[arg(long)]
        owner: Option<String>,
        #[arg(long)]
        force: bool,
    },
    /// Prune expired leases
    Prune,
}

#[derive(Subcommand, Debug)]
pub enum LockAction {
    /// Inspect active local and remote SSH host locks (Phase A, Phase B slots, Upload, ColdBoot, holders)
    Status {
        /// Optional host name from `[hosts.*]` (inspects all configured hosts if omitted)
        #[arg(long)]
        host: Option<String>,
    },
    /// Clear stale local lock metadata (and stale or all remote SSH leases)
    Break {
        /// Optional host name from `[hosts.*]` (clears across all configured hosts if omitted)
        #[arg(long)]
        host: Option<String>,
        /// Only clear stale/expired locks (on remote SSH hosts, omitting `--stale-only` force-clears all remote leases)
        #[arg(long)]
        stale_only: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum EphemeralAction {
    /// Clone and check out a fresh ephemeral simulator on a configured host
    Checkout {
        /// Host name from `[hosts.*]` (e.g. `macbox`)
        #[arg(long)]
        host: String,
        /// Template simulator UDID (defaults to `[hosts.<host>].ephemeral_template_udid`)
        #[arg(long)]
        template_udid: Option<String>,
        /// Owner tag (defaults to `IOSMUX_LEASE_OWNER` or `iosmux-cli:<pid>`)
        #[arg(long)]
        owner: Option<String>,
        /// Lease TTL in seconds (default: 1800)
        #[arg(long, default_value_t = iosmux_driver_sim::ephemeral::DEFAULT_EPHEMERAL_TTL_SECS)]
        ttl_secs: u64,
        /// Max concurrent ephemeral clones on this host (defaults to host `max_ephemeral_clones` or 4)
        #[arg(long)]
        max_clones: Option<usize>,
        /// Boot the cloned simulator immediately after cloning
        #[arg(long)]
        boot: bool,
        /// Simulator device kind (`iphone_sim`, `ipad_sim`, `watch_sim`, `vision_sim`, `tv_sim`, `duo_sim`)
        #[arg(long, default_value = "iphone_sim")]
        kind: String,
        /// Optional owner PID for dead-PID reaping (default: none — TTL-governed so clone survives CLI exit)
        #[arg(long)]
        pid: Option<u32>,
        /// Also reconcile untracked `iosmux-ephemeral-*` clones before checking capacity
        #[arg(long)]
        reconcile_orphans: bool,
        /// Prefer reusing a warm idle clone that already has this bundle ID installed
        #[arg(long)]
        app_affinity: Option<String>,
        /// Keep checked-out clone warm for this many seconds after checkin (overrides host `warm_idle_secs`)
        #[arg(long)]
        warm_idle_secs: Option<u64>,
    },
    /// Shut down and delete (or park warm) a checked-out ephemeral simulator clone
    Checkin {
        /// Host name from `[hosts.*]` (inferred from registry record if omitted)
        #[arg(long)]
        host: Option<String>,
        /// Cloned simulator UDID to check in
        udid: String,
        /// Expected owner (omit or pass `--force` to bypass owner check)
        #[arg(long)]
        owner: Option<String>,
        /// Force check-in regardless of owner
        #[arg(long)]
        force: bool,
        /// Record installed bundle IDs on this clone for warm-pool `--app-affinity` reuse (repeatable)
        #[arg(long = "installed-app")]
        installed_apps: Vec<String>,
        /// Override warm-idle TTL in seconds (`0` forces immediate shutdown + delete)
        #[arg(long)]
        warm_idle_secs: Option<u64>,
    },
    /// List tracked ephemeral simulator clones
    List {
        /// Optional host name filter
        #[arg(long)]
        host: Option<String>,
    },
    /// Reap expired / dead-PID ephemeral clones (and optionally reconcile untracked orphans)
    Gc {
        /// Host name from `[hosts.*]` (reaps across all configured hosts if omitted)
        #[arg(long)]
        host: Option<String>,
        /// Also delete untracked `iosmux-ephemeral-*` simulators reported by `xcrun simctl list devices -j`
        #[arg(long)]
        reconcile_orphans: bool,
    },
    /// Evict `WarmIdle` clones on a host (oldest first) to reclaim RAM or drain the warm pool
    EvictWarm {
        /// Host name from `[hosts.*]`
        #[arg(long)]
        host: String,
        /// Maximum number of warm idle clones to evict (omit to drain all)
        #[arg(long)]
        max_evict: Option<usize>,
    },
}

#[derive(clap::Args, Debug)]
pub struct ArtifactResignArgs {
    pub input: PathBuf,
    #[arg(short, long)]
    pub output: PathBuf,
    #[arg(long)]
    pub p12: Option<PathBuf>,
    /// Optional password env var name (preferred) or literal password for `.p12`
    #[arg(long)]
    pub p12_password_env: Option<String>,
    #[arg(long)]
    pub mobileprovision: Option<PathBuf>,
    #[arg(long)]
    pub bundle_id: Option<String>,
    #[arg(long)]
    pub bundle_name: Option<String>,
    #[arg(long)]
    pub codesign_identity: Option<String>,
    #[arg(long)]
    pub zsign_bin: Option<String>,
    /// Signing backend (`auto`, `codesign`, `rxc`, `zsign`; default: `auto`)
    #[arg(long, default_value = "auto")]
    pub backend: String,
    /// Optional path to `rxc` binary (from `software-mansion-labs/rxctools`)
    #[arg(long)]
    pub rxc_bin: Option<String>,
}

#[derive(Subcommand, Debug)]
pub enum ArtifactAction {
    /// Inspect Mach-O architectures, encryption flag, and per-lane compatibility (`sim`/`x86sim`/`vphone`/`usb`)
    Inspect { path: PathBuf },
    /// Inspect a local `.app` bundle or `.ipa` archive (binary/framework/asset size breakdown, Info.plist, URL schemes, TCC keys)
    Size {
        /// Path to `.app` directory or `.ipa` file
        path: PathBuf,
    },
    /// Pack a `.app` directory into a `Payload/*.app` `.ipa`
    Pack { app_dir: PathBuf, out_ipa: PathBuf },
    /// Unpack an `.ipa` archive into a directory and print the extracted `.app` path
    Unpack { ipa: PathBuf, out_dir: PathBuf },
    /// Re-sign an `.ipa` or `.app` (`auto`, `codesign`, pure-Rust `rxc`, or `zsign`)
    Resign(Box<ArtifactResignArgs>),
}

#[derive(Subcommand, Debug)]
pub enum FarmAction {
    /// USB/IP remote physical device passthrough (`list-local`, `list-remote`, `ports`, `bind`, `attach`, `detach`)
    Usbip {
        #[command(subcommand)]
        action: UsbipAction,
    },
    /// Smart USB hub power-cycle recovery via `uhubctl`
    Uhubctl {
        #[arg(long)]
        ssh_host: Option<String>,
        #[command(subcommand)]
        action: UhubctlAction,
    },
    /// Print or inspect `netmuxd` remote TCP usbmuxd bridge invocation
    Netmuxd {
        #[arg(long, default_value = "0.0.0.0")]
        host: String,
        #[arg(long, default_value_t = 27015)]
        port: u16,
        #[arg(long)]
        disable_unix: bool,
    },
    /// `pymobiledevice3` utilities (`list`, `mount-ddi`, `crashes`, `recovery`, `remotepairing-host`)
    Pmd3 {
        #[arg(long)]
        bin: Option<String>,
        #[command(subcommand)]
        action: Pmd3Action,
    },
    /// Federated `pymobiledevice3 remote tunneld` (`v11.83.2+` multi-host `--upstream` circuit-breaker)
    Tunneld {
        /// Listen host (default `127.0.0.1`)
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// Listen port (default `49151`)
        #[arg(long, default_value_t = 49151)]
        port: u16,
        /// Repeatable upstream `tunneld` URL(s) (e.g. `http://100.64.0.10:49151`)
        #[arg(long = "upstream")]
        upstream: Vec<String>,
        /// Execute `pymobiledevice3 remote tunneld` instead of printing the command
        #[arg(long)]
        run: bool,
        /// Optional `pymobiledevice3` binary override
        #[arg(long)]
        bin: Option<String>,
    },
    /// Mount or replace DeveloperDiskImage (`pymobiledevice3 mounter auto-mount [--replace]`)
    Ddi {
        /// Optional physical device UDID
        #[arg(long)]
        udid: Option<String>,
        /// Replace an already-mounted DDI (e.g. upgrade to Xcode 27.3 `27C47` / multi-platform DDIs)
        #[arg(long)]
        replace: bool,
        /// Print the command without executing it
        #[arg(long)]
        print_only: bool,
        /// Optional `pymobiledevice3` binary override
        #[arg(long)]
        bin: Option<String>,
    },
    /// On-device CoreDevice MP4 screen recording (`v11.79.0+`) and `dtscreencaptured` orphan cleanup
    ScreenRecord {
        /// Output MP4 path (required unless `--cleanup` is set)
        #[arg(short, long)]
        out: Option<String>,
        /// Optional physical device UDID
        #[arg(long)]
        udid: Option<String>,
        /// Optional recording duration in seconds
        #[arg(long)]
        duration_secs: Option<u64>,
        /// Optional video codec (e.g. `h264`, `hevc`)
        #[arg(long)]
        codec: Option<String>,
        /// Release an orphaned `dtscreencaptured` session (`developer dvt pkill dtscreencaptured`)
        #[arg(long)]
        cleanup: bool,
        /// Execute the command instead of printing it
        #[arg(long)]
        run: bool,
        /// Optional `pymobiledevice3` binary override
        #[arg(long)]
        bin: Option<String>,
    },
    /// Battery temperature, 1 Hz power monitor, and StandBy state probes (`pymobiledevice3 v11.74.0+`)
    ThermalStandby {
        /// Optional physical device UDID
        #[arg(long)]
        udid: Option<String>,
        /// Execute the single-shot battery temperature snapshot now
        #[arg(long)]
        run: bool,
        /// Optional `pymobiledevice3` binary override
        #[arg(long)]
        bin: Option<String>,
    },
    /// `pymobiledevice3 webinspector cdp` Chrome DevTools Protocol bridge (`v11.77.4+` GHSA-37x3-57cr-78rg hardened)
    WebinspectorCdp {
        /// Optional physical device UDID
        #[arg(long)]
        udid: Option<String>,
        /// Bind host IP or `localhost` (avoid foreign Origin / DNS-rebinding hosts)
        #[arg(long)]
        host: Option<String>,
        /// Optional CDP listen port
        #[arg(long)]
        port: Option<u16>,
        /// Execute `pymobiledevice3 webinspector cdp` instead of printing the command
        #[arg(long)]
        run: bool,
        /// Optional `pymobiledevice3` binary override
        #[arg(long)]
        bin: Option<String>,
    },
    /// Virtual GPS backend matrix & dispatcher (DVT/CoreDevice + `GeoPort` priority; `Reloc` discontinued on iOS 27.4)
    Gps {
        /// Optional action (`status`, `set`, `start`, `clear`, `stop`, `route`, `favorite`)
        #[arg(long)]
        action: Option<String>,
        /// Latitude (-90.0..=90.0)
        #[arg(long, allow_hyphen_values = true)]
        lat: Option<f64>,
        /// Longitude (-180.0..=180.0)
        #[arg(long, allow_hyphen_values = true)]
        lon: Option<f64>,
        /// Optional physical device UDID (for DVT/pymobiledevice3 commands)
        #[arg(long)]
        udid: Option<String>,
        /// Optional backend selector (`dvt`, `pmd3`, `geoport`, `reloc`)
        #[arg(long)]
        backend: Option<String>,
        /// Optional configured iosmux device ID to dispatch `geoport://` or `reloc://` via `open_url`
        #[arg(long)]
        device: Option<String>,
    },
    /// Apple official `xcrun devicectl` CoreDevice bridge over macOS host (SSH or local)
    Devicectl {
        #[arg(long)]
        host: Option<String>,
        #[command(subcommand)]
        action: DevicectlAction,
    },
    /// Legacy WebDriverAgent (WDA) HTTP client fallback for iOS 15-18 physical devices
    Wda {
        /// WDA HTTP endpoint (e.g. `http://127.0.0.1:8100`)
        #[arg(long, default_value = "http://127.0.0.1:8100")]
        endpoint: String,
        #[command(subcommand)]
        action: WdaAction,
    },
    /// `go-ios` (`danielpaulus/go-ios`) cross-platform Go iOS bridge (`list`, `launch`, `location`, `tunnel-cmd`)
    GoIos {
        #[arg(long)]
        bin: Option<String>,
        #[command(subcommand)]
        action: GoIosAction,
    },
    /// `maestro-runner` (`devicelab-dev/maestro-runner`) 100% OSS Go Maestro test runner
    MaestroRunner {
        flow: String,
        #[arg(long)]
        udid: Option<String>,
        #[arg(long)]
        platform: Option<String>,
        /// Repeatable `NAME=VALUE` launch environment pairs passed via `--launch-env`
        #[arg(long = "launch-env")]
        launch_env: Vec<String>,
        #[arg(long)]
        bin: Option<String>,
        /// Optional SSH host (e.g. `macbox`) to execute `maestro-runner` remotely
        #[arg(long)]
        host: Option<String>,
    },
    /// Legacy `Reloc` (`Reukix/Reloc`) URL-scheme dispatcher (DISCONTINUED & broken on iOS 27.4 beta; prefer `iosmux farm gps`)
    Reloc {
        #[arg(long, default_value = "start")]
        action: String,
        #[arg(long, allow_hyphen_values = true)]
        lat: Option<f64>,
        #[arg(long, allow_hyphen_values = true)]
        lon: Option<f64>,
        /// Optional configured iosmux device ID to dispatch `open_url(reloc://...)` immediately
        #[arg(long)]
        device: Option<String>,
    },
    /// Facebook `idb` CLI bridge over macOS host (SSH or local)
    Idb {
        #[arg(long)]
        host: Option<String>,
        #[command(subcommand)]
        action: IdbAction,
    },
}

#[derive(Subcommand, Debug)]
pub enum UsbipAction {
    ListLocal,
    ListRemote { host: String },
    Ports,
    Bind { busid: String },
    Attach { host: String, busid: String },
    Detach { port: u16 },
}

#[derive(Subcommand, Debug)]
pub enum UhubctlAction {
    List,
    Cycle {
        location: String,
        port: u8,
        #[arg(long, default_value_t = 2)]
        delay: u8,
    },
    Off {
        location: String,
        port: u8,
    },
    On {
        location: String,
        port: u8,
    },
}

#[derive(Subcommand, Debug)]
pub enum Pmd3Action {
    List,
    MountDdi {
        #[arg(long)]
        udid: Option<String>,
        /// Replace an already-mounted DeveloperDiskImage (`--replace`)
        #[arg(long)]
        replace: bool,
    },
    /// Print validated rootless `--remotepairing-host <ip[:port]>` flags for VPN/Tailscale CoreDevice access
    RemotepairingHost {
        /// Remote pairing `host` or `host:port` (e.g. `100.64.0.22:49151`)
        host_port: String,
    },
    Crashes {
        #[arg(long)]
        udid: Option<String>,
        #[arg(short, long, default_value = "./ios-crashes")]
        out_dir: PathBuf,
    },
    Recovery,
}

#[derive(Subcommand, Debug)]
pub enum DevicectlAction {
    List,
    Install { device: String, app: String },
    Launch { device: String, bundle_id: String },
}

#[derive(Subcommand, Debug)]
pub enum WdaAction {
    Status,
    Tap { x: f32, y: f32 },
    Home,
    Source,
    Screenshot { out: PathBuf },
}

#[derive(Subcommand, Debug)]
pub enum IdbAction {
    List,
    Tap { udid: String, x: i32, y: i32 },
}

#[derive(Subcommand, Debug)]
pub enum GoIosAction {
    List,
    Launch {
        bundle_id: String,
        #[arg(long)]
        udid: Option<String>,
    },
    Location {
        lat: f64,
        lon: f64,
        #[arg(long)]
        udid: Option<String>,
    },
    TunnelCmd,
}

#[derive(Subcommand, Debug)]
pub enum SimboxAction {
    Status,
    Doctor {
        #[arg(long)]
        profile: Option<String>,
    },
    Setup {
        #[arg(default_value = "iphone")]
        device: String,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        dev: bool,
        #[arg(short, long)]
        yes: bool,
    },
    Start {
        device: String,
        #[arg(long, default_value_t = 360)]
        timeout: u64,
        #[arg(long)]
        ignore_load_limit: bool,
    },
    Stop {
        device: String,
    },
    /// Snapshot a simulator state directory into a content-addressed `simbox` world digest
    Snap {
        dir: String,
        /// Optional deterministic epoch timestamp in milliseconds (`--epoch-ms`)
        #[arg(long)]
        epoch_ms: Option<u64>,
    },
    /// Fork a `simbox` world digest under an optional human-readable label
    Fork {
        digest: String,
        /// Optional human-readable fork label (`--label`)
        #[arg(long)]
        label: Option<String>,
    },
    /// Verify a `.simspec` contract against a world digest (and optional `--before` baseline / `--spec-sha256`)
    Verify {
        #[arg(long)]
        spec: String,
        #[arg(long)]
        world: String,
        /// Optional baseline world digest (`--before`)
        #[arg(long)]
        before: Option<String>,
        /// Optional expected SHA-256 hex digest of the spec (`--spec-sha256`)
        #[arg(long)]
        spec_sha256: Option<String>,
    },
    Diff {
        world_a: String,
        world_b: String,
    },
    /// Run fault/chaos injection against a world (`simbox chaos <world>`)
    Chaos {
        world: String,
        #[arg(long)]
        profile: Option<String>,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Check behavioural equivalence between two worlds (`simbox equiv <world_a> <world_b>`)
    Equiv {
        world_a: String,
        world_b: String,
        #[arg(long)]
        spec: Option<String>,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Minimize a failing trace/world against a `.simspec` (`simbox shrink`)
    Shrink {
        #[arg(long)]
        spec: String,
        #[arg(long)]
        world: String,
        #[arg(long)]
        trace: Option<String>,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Bisect regressions between known-good and known-bad worlds (`simbox bisect`)
    Bisect {
        #[arg(long)]
        spec: String,
        #[arg(long)]
        good: String,
        #[arg(long)]
        bad: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Recover orphaned simbox staging workspaces (`simbox recover-staging`)
    RecoverStaging {
        #[arg(long)]
        dry_run: bool,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Replay a `.simtrace` or motion/sensor script (`simbox play`)
    Play {
        trace_or_script: String,
        #[arg(long)]
        device: Option<String>,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Simbox multi-platform simulator driver management (`probe|devices|capture|restore|reconcile`)
    Driver {
        /// Sub-action: `probe`, `devices`, `capture`, `restore`, or `reconcile`
        action: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Pass-through arbitrary `simbox` subcommand arguments (e.g. `iosmux simbox raw -- sweep ...`)
    Raw {
        #[arg(long)]
        ignore_load_limit: bool,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum RuntimeAction {
    /// List available Apple 27.x / 26.x runtimes (`all`, `ios`, `watchos`, `xros`, `tvos`)
    List {
        #[arg(default_value = "all")]
        platform: String,
    },
    /// Fetch and unpack a runtime build ID without a Mac or Apple ID (e.g. `24S118`, `24N120`)
    Fetch { build: String },
}

#[derive(Subcommand, Debug)]
pub enum ServiceAction {
    /// Start a managed background service (`serve-sim`, `tapflow`, `peek`, `webkit`, `x86sim-hub`) with auto SSH `-L` tunnel
    Start {
        /// Service backend (`serve-sim`, `tapflow`, `peek`, `webkit`, `x86sim-hub`)
        backend: String,
        /// Optional custom service ID (defaults to `<backend>-<port>`)
        #[arg(long)]
        id: Option<String>,
        /// Optional configured device ID to auto-infer `ssh` host and `udid`
        #[arg(long)]
        device: Option<String>,
        /// Local loopback port exposed on this host
        #[arg(long)]
        port: Option<u16>,
        /// Optional remote port on `--ssh` host (defaults to `--port`)
        #[arg(long)]
        remote_port: Option<u16>,
        /// Target simulator or device UDID
        #[arg(long)]
        udid: Option<String>,
        /// Project directory (used by `peek`)
        #[arg(long)]
        dir: Option<String>,
        /// Remote SSH host (e.g. `macbox`); opens an automatic SSH `-L` tunnel unless `--no-tunnel` is set
        #[arg(long)]
        ssh: Option<String>,
        /// Disable automatic SSH `-L` local port forwarding
        #[arg(long)]
        no_tunnel: bool,
        /// Optional explicit log file path
        #[arg(long)]
        log: Option<PathBuf>,
        /// Extra arguments passed through to the backend
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// List registered managed services and their live PID / SSH tunnel status
    List {
        /// Remove exited services from the registry
        #[arg(long)]
        prune: bool,
    },
    /// Stop one managed service by ID, or `all` to stop everything and close SSH tunnels
    Stop { id: String },
    /// Show recent log lines for a managed service (local or over SSH)
    Logs {
        id: String,
        #[arg(long, default_value_t = 60)]
        tail: usize,
    },
    /// HTTP-probe a managed service's local loopback URL (`/` or `/json`)
    Probe {
        id: String,
        #[arg(long)]
        path: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum XtoolAction {
    Status,
    Raw {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum PreviewAction {
    /// Linux -> real iPhone live SwiftUI preview command (`kimikr/peek`)
    Peek {
        #[arg(default_value = "dev")]
        action: String,
        #[arg(long)]
        dir: Option<String>,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Tier 0: Simulator-free headless SwiftUI renderer, ~2s hot-reload & test runner (`abacusai/simless`, Apple Silicon Mac)
    Simless {
        /// Simless subcommand (`init`, `up`, `render`, `reload`, `test`, `calibrate`, `status`, `doctor`, `down`, `clean`)
        #[arg(default_value = "status")]
        action: String,
        /// App repository directory containing `.simless.json` / `.xcodeproj`
        #[arg(long)]
        dir: Option<String>,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Tier 1: Pixel-exact Apple Xcode 26.3+/27.3+ headless MCP `#Preview` renderer (`mcpbridge` / `swiftui-preview-cli` or `xcode-mcp-kit`)
    XcodeMcp {
        /// Preview action (`render`, `status`, or `info`; default `render`)
        #[arg(long, default_value = "render")]
        action: String,
        /// Path to `.xcworkspace` or `.xcodeproj` (auto-discovered in `--dir`/CWD when omitted)
        #[arg(long)]
        project: Option<String>,
        /// Swift file containing `#Preview` (required for `render`; optional for `status`/`info`)
        #[arg(long)]
        file: Option<String>,
        /// Target device name (e.g. `iPhone 17 Pro`)
        #[arg(long)]
        device: Option<String>,
        /// Preview variant (e.g. `Color Scheme=Dark Appearance`)
        #[arg(long)]
        variant: Option<String>,
        /// Output PNG path
        #[arg(long)]
        out: Option<String>,
        /// Xcode MCP backend (`mcpbridge` [default] or `xcode-mcp-kit`)
        #[arg(long, default_value = "mcpbridge")]
        backend: String,
        /// Optional wrapper binary override (e.g. `swiftui-preview-cli`, `xcode-mcp-kit`, or raw `mcpbridge`)
        #[arg(long)]
        bin: Option<String>,
        /// Project working directory
        #[arg(long)]
        dir: Option<String>,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Tier 1: `#Preview`/`@Previewable` MCP renderer & snapshot generator (`BarredEwe/Prefire`)
    Prefire {
        /// Prefire subcommand (`mcp`, `tests`, `playbooks`, `--version`)
        #[arg(default_value = "mcp")]
        action: String,
        /// Project working directory
        #[arg(long)]
        dir: Option<String>,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// 60fps browser simulator streaming command (`EvanBacon/serve-sim`, Apple Silicon macOS only)
    ServeSim {
        #[arg(long, default_value_t = 3200)]
        port: u16,
        #[arg(long)]
        udid: Option<String>,
    },
    /// Self-hosted team simulator streaming command (`jo-duchan/tapflow`, default port 4000)
    Tapflow {
        #[arg(long, default_value_t = DEFAULT_TAPFLOW_PORT)]
        port: u16,
    },
    /// Local `x86sim` browser Hub URL & serve command (`http://127.0.0.1:7380`)
    Hub {
        #[arg(long, default_value_t = 7380)]
        port: u16,
    },
}

#[derive(Subcommand, Debug)]
pub enum ProxyAction {
    /// Start a per-lane `mitmdump` sidecar with optional mock rules JSON, chaos injection, HTTP/3 control, & HAR/flow capture
    Start {
        lane: String,
        #[arg(long, default_value_t = 8899)]
        port: u16,
        #[arg(long, default_value = "127.0.0.1")]
        listen_host: String,
        /// Optional JSON file containing an array of ProxyMockRule objects
        #[arg(long)]
        rules: Option<PathBuf>,
        /// Inline quick-mock URL pattern (e.g. `/api/v1/feed`)
        #[arg(long)]
        mock_url: Option<String>,
        #[arg(long, default_value_t = 200)]
        mock_status: u16,
        #[arg(long, default_value = "{}")]
        mock_body: String,
        #[arg(long, default_value_t = 0)]
        mock_delay_ms: u64,
        /// Optional random latency jitter in milliseconds (`0..=jitter_ms`) for inline `--mock-url`
        #[arg(long)]
        jitter_ms: Option<u64>,
        /// Optional probability in `[0.0, 1.0]` of dropping/killing matching inline `--mock-url` flows
        #[arg(long)]
        drop_probability: Option<f64>,
        /// Deterministically reset/kill matching inline `--mock-url` connections (`flow.kill()`)
        #[arg(long)]
        reset_connection: bool,
        /// Optional path to save mitmproxy flow dump (`-w`)
        #[arg(long)]
        record: Option<PathBuf>,
        /// Optional HAR output path (`--set hardump=<path>`)
        #[arg(long)]
        hardump: Option<PathBuf>,
        /// Explicitly enable HTTP/3 QUIC in mitmdump (`--set http3=true`)
        #[arg(long, conflicts_with = "no_http3")]
        http3: bool,
        /// Disable HTTP/3 QUIC (`--set http3=false`) & strip `Alt-Svc` so iOS URLSession hits HTTP mocks
        #[arg(long = "no-http3", conflicts_with = "http3")]
        no_http3: bool,
    },
    /// Stop a running proxy sidecar for `lane`
    Stop { lane: String },
    /// List active/known proxy sidecars
    Status,
}

#[derive(Subcommand, Debug)]
pub enum MaestroAction {
    /// Convert a Maestro `.yaml` flow into an `iosmux` `.toml` flow
    Import {
        input_yaml: PathBuf,
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Convert an `iosmux` `.toml`/`.json` flow into a Maestro `.yaml` flow
    Export {
        input_flow: PathBuf,
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
}

#[derive(Subcommand, Debug)]
pub enum PoolAction {
    /// Show current pool members and lease state
    Status,
    /// Boot/clone N warm pool members (defaults to lean preset + cgroup freeze, guarded by cold-boot lock & RAM gate)
    Up {
        count: u32,
        #[arg(long, default_value = "lean")]
        preset: String,
        #[arg(long, default_value = "on")]
        freeze: String,
        /// Minimum free/available host RAM % required before starting pool members (0 disables gate)
        #[arg(long, default_value_t = DEFAULT_MIN_FREE_RAM_PCT)]
        min_free_ram_pct: u8,
        /// Skip the cross-process serialized cold-boot lock on this host
        #[arg(long)]
        no_boot_lock: bool,
    },
    /// Lease one free pool member
    Take {
        #[arg(long, default_value_t = 1800)]
        ttl: u64,
        #[arg(long, default_value = "apps")]
        reset: String,
        #[arg(long, value_delimiter = ',')]
        needs: Vec<String>,
    },
    /// Release a leased pool member
    Release {
        phone: String,
        #[arg(long, default_value = "apps")]
        reset: String,
    },
    /// Stop all pool members
    Down {
        #[arg(long)]
        delete: bool,
    },
    /// Tune KSM scanning mode (`idle` | `on` | `off`)
    Ksm { mode: String },
}

#[derive(Copy, Clone, Debug, ValueEnum)]
pub enum ScrollDirArg {
    Up,
    Down,
    Left,
    Right,
}

impl From<ScrollDirArg> for ScrollDir {
    fn from(v: ScrollDirArg) -> Self {
        match v {
            ScrollDirArg::Up => ScrollDir::Up,
            ScrollDirArg::Down => ScrollDir::Down,
            ScrollDirArg::Left => ScrollDir::Left,
            ScrollDirArg::Right => ScrollDir::Right,
        }
    }
}

#[derive(Copy, Clone, Debug, ValueEnum)]
pub enum AppearanceArg {
    Light,
    Dark,
}

impl From<AppearanceArg> for Appearance {
    fn from(v: AppearanceArg) -> Self {
        match v {
            AppearanceArg::Light => Appearance::Light,
            AppearanceArg::Dark => Appearance::Dark,
        }
    }
}
