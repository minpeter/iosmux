mod ui;

use std::collections::HashMap;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use image::codecs::jpeg::JpegEncoder;
use image::{ExtendedColorType, ImageEncoder};
use iosmux_core::lease::{DEFAULT_AUTO_LEASE_TTL_SECS, LeaseHeartbeatGuard};
use iosmux_core::{
    A11ySettings, AppArtifact, Appearance, ArchiveOptions, BiometricAction, BiometricKind,
    BuildPermit, CrawlPermit, DEFAULT_MIN_FREE_RAM_PCT, DevLoopMode, DevLoopReport, DeviceConfig,
    DeviceKind, DeviceOrientation, DiffMask, DynamicTypeSize, HardwareAction, HealthReport,
    HealthStatus, HostConfig, HostPhaseManager, HostTransport, IosDriver, IosmuxConfig,
    IosmuxError, KeyAction, LeaseManager, LocationSpec, PreflightSeverity, PreflightStatus,
    PrivacyAction, ProxyMockRule, ProxyStartSpec, RemoteHostLock, ResignOptions, RgbFrame,
    RouteRequest, ScrollDir, ServiceBackend, ServiceStartSpec, ShipDestination, ShipLockPhase,
    ShipOptions, ShrinkOptions, StatusBarSpec, TapTarget, TaskRouter, VisualDiffOptions,
    apply_ecosystem_installs, build_peek_command, build_prefire_command, build_serve_sim_command,
    build_simless_command, build_tapflow_command, build_webkit_proxy_command,
    build_xcode_mcp_preview_command, build_xctest_command, classify_dev_target, compare_rgb_frames,
    downscale_rgb, evaluate_memory_gate, export_maestro_yaml, import_maestro_yaml,
    inspect_artifact_for_lanes, list_managed_services, list_proxy_sidecars, load_flow_file,
    load_mock_rules_file, pack_app_to_ipa, parse_xctest_counts, plan_ecosystem_installs,
    plan_xctest_shards, preview_tier_info, probe_ecosystem_multi_host, probe_host_preflight,
    probe_http_get_text, probe_managed_service, read_local_linux_memory, read_managed_service_logs,
    render_flow_toml, render_som_overlay, resign_artifact, resolve_config_path,
    resolve_remote_build_options, run_archive_pipeline, run_argent, run_command_vec,
    run_dev_build_stage_with_options, run_ship_pipeline, run_xtool, shrink_flow_on_driver,
    simbox_diff, simbox_doctor, simbox_exec, simbox_fork, simbox_setup, simbox_snap, simbox_start,
    simbox_status, simbox_stop, simbox_verify, spawn_background_command, start_managed_service,
    start_proxy_sidecar, stop_managed_service, stop_proxy_sidecar, unpack_ipa_to_app,
};
use iosmux_driver_fleet::FleetDriver;
use iosmux_driver_sim::{
    EphemeralCheckoutSpec, EphemeralSimPool, SimDriver, run_host_shell_with_timeout_secs,
    shutdown_all_simulators,
};
use iosmux_driver_usb::UsbDriver;
use iosmux_driver_vphone::VphoneDriver;
use iosmux_driver_x86sim::{X86SimDriver, classify_x86sim_device_kind};
use iosmux_farm::{
    WdaClient, devicectl_install_app, devicectl_launch_app, devicectl_list_devices, go_ios_launch,
    go_ios_list, go_ios_set_location, go_ios_tunnel_command, idb_list_targets, idb_tap,
    maestro_runner_exec_on, netmuxd_command, pmd3_detect_recovery, pmd3_list_devices,
    pmd3_mount_ddi, pmd3_pull_crashes, reloc_url_scheme, uhubctl_list, uhubctl_power_action,
    usbip_attach, usbip_bind, usbip_detach, usbip_list_local, usbip_list_remote, usbip_ports,
};
use iosmux_host::{HostState, build_host_provider};
use iosmux_mcp::{HttpMcpOptions, McpProfile, McpServer};
use serde_json::{Value, json};
use tokio::process::Command;
use tokio::task::JoinSet;

#[derive(Parser, Debug)]
#[command(
    name = "iosmux",
    version,
    about = "Unified Rust iOS device multiplexer, 2-phase host guard, parallel QA gate, and MCP server"
)]
struct Cli {
    /// Path to config TOML (auto-discovers: $IOSMUX_CONFIG -> ./iosmux.local.toml -> ./iosmux.toml -> ~/.config/iosmux/config.toml -> ./iosmux.example.toml)
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,

    /// Emit machine-readable JSON output
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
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
        /// Configured device ID (or comma-separated IDs like `x86sim-local,sim-iphone`)
        device_id: String,

        /// Optional override for simulator agent-device wrapper binary
        #[arg(long)]
        ad_cmd: Option<String>,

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

    /// Inspect Mach-O slices, pack/unpack .app <-> .ipa, and re-sign with zsign / codesign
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

    /// Manage multi-OS Apple simulator runtimes (`ios`, `watchos`, `xros`/`visionos`, `tvos`) via `x86sim`
    Runtime {
        /// Optional explicit `x86sim` binary path
        #[arg(long)]
        binary: Option<String>,
        #[command(subcommand)]
        action: RuntimeAction,
    },

    /// Pair an Apple Watch simulator with an iPhone simulator (`x86sim pair <WATCH> <PHONE>`)
    Pair {
        watch: String,
        phone: String,
        #[arg(long)]
        binary: Option<String>,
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

    /// Execute `argent` (`software-mansion/argent`) CLI out-of-process (`doctor`, `tools`, `run`, `e2e`, ...)
    Argent {
        #[arg(long)]
        bin: Option<String>,
        #[arg(long)]
        cwd: Option<PathBuf>,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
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
    },

    /// Shard and run `xcodebuild test-without-building` across simulator destinations
    Xctest(Box<XctestArgs>),

    /// Manage x86sim warm simulator pools (status, up, take, release, down, ksm)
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

    /// Inspect a local `.app` bundle or `.ipa` archive (binary/framework/asset size breakdown, Info.plist, URL schemes, TCC keys)
    InspectApp {
        /// Path to `.app` directory or `.ipa` file
        path: PathBuf,
    },

    /// Automated iOS QA Matrix Runner: sweeps Light/Dark x Dynamic Type x Orientation, captures PNG+SoM+AX, runs HIG accessibility audit & Dark Mode contrast check
    Matrix(Box<MatrixArgs>),

    /// Autonomous exploratory iOS app crawler (AX + perceptual dHash state graph + HIG + WCAG contrast + Mermaid graph)
    Crawl(Box<CrawlArgs>),

    /// Manage x86sim reflink saved device snapshots (`list`, `save`, `restore`, `delete`)
    Saved {
        /// Path to x86sim binary (default: `x86sim`)
        #[arg(long, default_value = "x86sim")]
        binary: String,
        #[command(subcommand)]
        action: SavedAction,
    },

    /// Provision and manage local x86sim devices (`list`, `models`, `create`, `delete`, `prune`)
    Device {
        /// Path to x86sim binary (default: `x86sim`)
        #[arg(long, default_value = "x86sim")]
        binary: String,
        #[command(subcommand)]
        action: DeviceAction,
    },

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
        /// Device ID(s) from config (comma-separated for parallel fleet execution, e.g. x86sim-local,macbox-slim)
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
struct DoctorArgs {
    /// Include disabled devices
    #[arg(long)]
    all: bool,

    /// Run fast local host, kernel, runtime-drift, and toolchain preflight checks only (skips live SSH/USB device probes)
    #[arg(long)]
    preflight: bool,

    /// Exit non-zero if any required host/toolchain requirement fails or an enabled device is unavailable
    #[arg(long)]
    strict: bool,

    /// Inspect missing ecosystem tools and generate an OS-aware install plan (dry-run by default)
    #[arg(long)]
    fix: bool,

    /// Execute auto-installable remediation commands from `--fix` (without this flag, `--fix` only prints the plan)
    #[arg(long)]
    apply: bool,

    /// Optional comma-separated tool IDs/binaries to restrict `--fix` to (e.g. `zsign,simbox,go-ios`)
    #[arg(long, value_delimiter = ',')]
    tools: Vec<String>,

    /// Scan recent booted iOS Simulator error logs for disabled-daemon failures (`simslim_except` / `x86sim --needs` hints)
    #[arg(long)]
    diagnose_logs: bool,
}

#[derive(Args, Debug)]
struct BuildArgs {
    /// Host name from `[hosts.<name>]`
    #[arg(long)]
    host: String,

    /// Shell command to execute inside the Phase A exclusive lock
    #[arg(long)]
    cmd: String,

    /// Skip automatic `xcrun simctl shutdown all` before building
    #[arg(long)]
    skip_sim_shutdown: bool,

    /// Build command timeout in seconds (defaults to host `build_timeout_secs` or 600s)
    #[arg(long)]
    timeout_secs: Option<u64>,

    /// Phase A lock acquisition deadline in seconds (defaults to host `lock_timeout_secs` or 300s)
    #[arg(long)]
    lock_timeout_secs: Option<u64>,
}

#[derive(Args, Debug)]
struct ShrinkArgs {
    /// Device ID from config (e.g. `x86sim-local` or `sim-iphone`)
    device_id: String,
    /// Path to failing declarative `.toml` or `.json` flow file
    flow: PathBuf,
    /// Optional output path to write the minimized `.toml` flow
    #[arg(short, long)]
    out: Option<PathBuf>,
    /// Number of leading setup steps (e.g. `open`) to always keep
    #[arg(long, default_value_t = 1)]
    keep_prefix: usize,
    /// Maximum candidate replay attempts
    #[arg(long, default_value_t = 40)]
    max_attempts: usize,
    /// Optional bundle ID to terminate before every candidate replay
    #[arg(long)]
    reset_bundle_id: Option<String>,
    /// Variable override in KEY=VALUE form (repeatable)
    #[arg(long = "var")]
    vars: Vec<String>,
}

#[derive(Args, Debug)]
struct MatrixArgs {
    /// Device ID from config (e.g. x86sim-local)
    device_id: String,
    /// App bundle ID to open and audit (e.g. com.apple.Preferences)
    bundle_id: String,
    /// Output directory for screenshots, SoM overlays, and matrix-report.json
    #[arg(long, default_value = "./iosmux-matrix")]
    out_dir: PathBuf,
    /// Comma-separated appearances (`light,dark`)
    #[arg(long, value_delimiter = ',', default_values_t = vec!["light".to_string(), "dark".to_string()])]
    appearances: Vec<String>,
    /// Comma-separated Dynamic Type sizes (`large,accessibility-extra-large`)
    #[arg(long, value_delimiter = ',', default_values_t = vec!["large".to_string(), "accessibility-extra-large".to_string()])]
    sizes: Vec<String>,
    /// Comma-separated orientations (`portrait` or `portrait,landscape-left`)
    #[arg(long, value_delimiter = ',', default_values_t = vec!["portrait".to_string()])]
    orientations: Vec<String>,
}

#[derive(Args, Debug)]
struct CrawlArgs {
    /// Device ID from config (e.g. x86sim-local)
    device_id: String,
    /// App bundle ID to explore (e.g. com.apple.Preferences)
    bundle_id: String,
    /// Output directory for screenshots, SoM overlays, crawl-report.json, and crawl-graph.mmd
    #[arg(long, default_value = "./iosmux-crawl")]
    out_dir: PathBuf,
    /// Maximum exploration actions
    #[arg(long, default_value_t = 12)]
    max_steps: usize,
    /// Maximum unique screens to capture
    #[arg(long, default_value_t = 10)]
    max_screens: usize,
    /// Allow tapping potentially destructive controls (default: false)
    #[arg(long)]
    allow_destructive: bool,
}

#[derive(Args, Debug)]
struct ArchiveArgs {
    /// Path to `.xcodeproj`, `.xcworkspace`, or project directory
    project: PathBuf,

    /// Target macOS host from `[hosts.*]` (defaults to `macbox`, first SSH host, or `local`)
    #[arg(long)]
    host: Option<String>,

    /// Output `.xcarchive` path
    #[arg(short, long, default_value = "build/App.xcarchive")]
    out: PathBuf,

    /// Xcode scheme name (auto-discovered via `xcodebuild -list -json` when omitted)
    #[arg(long)]
    scheme: Option<String>,

    /// Build configuration (`Release` by default for archives)
    #[arg(long, default_value = "Release")]
    configuration: String,

    /// Apple SDK (`iphoneos` by default for archives)
    #[arg(long, default_value = "iphoneos")]
    sdk: String,

    /// Optional `-destination` (defaults to `generic/platform=iOS`)
    #[arg(long)]
    destination: Option<String>,

    /// Optional `ExportOptions.plist` path to also run `xcodebuild -exportArchive`
    #[arg(long)]
    export_options_plist: Option<PathBuf>,

    /// Optional output directory for `-exportArchive` `.ipa` export
    #[arg(long)]
    export_path: Option<PathBuf>,

    /// Override Phase A lock acquisition deadline in seconds
    #[arg(long)]
    lock_timeout_secs: Option<u64>,

    /// Override `xcodebuild archive` timeout in seconds
    #[arg(long)]
    timeout_secs: Option<u64>,

    /// Skip automatic `xcrun simctl shutdown all` before archiving
    #[arg(long)]
    skip_sim_shutdown: bool,

    /// Extra raw `xcodebuild` arguments (repeatable)
    #[arg(long = "extra-arg")]
    extra_args: Vec<String>,

    /// Execute archive (without `--execute`, runs safe dry-run plan)
    #[arg(long)]
    execute: bool,
}

#[derive(Args, Debug)]
struct DevArgs {
    /// SwiftPM/xtool directory, `.xcodeproj`/`.xcworkspace` dir, `.app`, `.ipa`, or bundle ID
    target: String,
    /// Optional explicit target device ID (omitting auto-routes via TaskRouter)
    #[arg(long)]
    device: Option<String>,
    /// Optional comma-separated form factors for routing (e.g. `iphone`, `watch`, `vision`)
    #[arg(long, value_delimiter = ',')]
    form_factors: Vec<String>,
    /// Execution mode (`run`, `preview`, `plan`)
    #[arg(long, default_value = "run")]
    mode: String,
    /// Optional managed preview/stream backend to launch (`serve-sim`, `tapflow`, `peek`, `webkit`, `x86sim-hub`)
    #[arg(long)]
    preview: Option<String>,
    /// Skip automatic TTL lease acquisition
    #[arg(long)]
    no_lease: bool,
    /// Optional macOS build host from `[hosts.*]` for `.xcodeproj`/`.xcworkspace` (defaults to `macbox` or first SSH host)
    #[arg(long)]
    build_host: Option<String>,
    /// Optional Xcode scheme name (auto-discovered via `xcodebuild -list -json` when omitted)
    #[arg(long)]
    scheme: Option<String>,
    /// Xcode build configuration (`Debug` or `Release`, default `Debug`)
    #[arg(long)]
    configuration: Option<String>,
    /// Apple SDK (`iphonesimulator`, `iphoneos`, `watchsimulator`, `xrsimulator`, `appletvsimulator`)
    #[arg(long)]
    sdk: Option<String>,
    /// Optional explicit `xcodebuild -destination` string
    #[arg(long)]
    destination: Option<String>,
    /// Wait up to N seconds in the fair FIFO lease queue when matching devices (or --device) are busy
    #[arg(long)]
    wait_secs: Option<u64>,
    /// Provision a fresh ephemeral `xcrun simctl clone` simulator on this `[hosts.*]` host
    #[arg(long)]
    ephemeral_host: Option<String>,
    /// Optional template simulator UDID for `--ephemeral-host` (defaults to host `ephemeral_template_udid`)
    #[arg(long)]
    ephemeral_template: Option<String>,
    /// Keep the cloned ephemeral simulator alive after `iosmux dev` completes (default: auto-checkin)
    #[arg(long)]
    keep_ephemeral: bool,
}

#[derive(Args, Debug)]
struct ShipArgs {
    /// Input `.app` bundle or `.ipa` archive
    artifact: PathBuf,
    /// Optional output `.ipa` path
    #[arg(short, long)]
    out: Option<PathBuf>,
    /// Optional PKCS#12 certificate `.p12` path for `zsign`
    #[arg(long)]
    p12: Option<PathBuf>,
    /// Environment variable name holding `.p12` password (never written to logs/JSON)
    #[arg(long)]
    p12_password_env: Option<String>,
    /// Optional `.mobileprovision` path for `zsign`
    #[arg(long)]
    profile: Option<PathBuf>,
    /// Optional CFBundleIdentifier override during re-signing
    #[arg(long)]
    bundle_id: Option<String>,
    /// Optional macOS `codesign` identity (uses Apple `codesign` instead of `zsign`)
    #[arg(long)]
    codesign_identity: Option<String>,
    /// Install signed `.ipa` onto a physical USB iOS device (`xtool`/`go-ios`/`agent-iphone`)
    #[arg(long)]
    usb: bool,
    /// Optional physical device UDID when `--usb` is set
    #[arg(long)]
    usb_udid: Option<String>,
    /// Optional configured `iosmux` device ID for USB destination auto-lease enforcement
    #[arg(long)]
    device: Option<String>,
    /// Upload/validate signed `.ipa` for App Store Connect / TestFlight (`xcrun altool`)
    #[arg(long)]
    testflight: bool,
    /// Optional logical host name from `[hosts.*]` for phase/upload locking (and remote SSH TestFlight upload)
    #[arg(long)]
    host: Option<String>,
    /// Optional SSH macOS host (e.g. `macbox`) for remote `xcrun altool` upload
    #[arg(long)]
    ssh: Option<String>,
    /// Host phase lock strategy (`auto` | `build` | `upload` | `none`)
    #[arg(long, default_value = "auto")]
    lock_phase: String,
    /// Optional host lock acquisition deadline in seconds
    #[arg(long)]
    lock_timeout_secs: Option<u64>,
    /// App Store Connect API Key ID (`--apiKey`)
    #[arg(long)]
    api_key: Option<String>,
    /// App Store Connect API Issuer UUID (`--apiIssuer`)
    #[arg(long)]
    api_issuer: Option<String>,
    /// Execute mutations (pack/re-sign/install/upload). Without `--execute`, runs safe inspection + dry-run plan.
    #[arg(long)]
    execute: bool,
}

#[derive(Args, Debug)]
struct XctestArgs {
    /// Host name from `[hosts.*]` (e.g. `macbox`)
    #[arg(long)]
    host: String,
    /// Path to `.xctestrun` file on the macOS host
    #[arg(long)]
    xctestrun: String,
    /// Comma-separated simulator device IDs (e.g. `sim-iphone,sim-ipad`)
    #[arg(long, value_delimiter = ',')]
    devices: Vec<String>,
    /// Optional `-only-testing` targets to shard round-robin across devices
    #[arg(long = "only-testing", value_delimiter = ',')]
    only_testing: Vec<String>,
    /// Optional remote result bundle directory
    #[arg(long)]
    result_dir: Option<String>,
    /// Print shard commands without executing
    #[arg(long)]
    dry_run: bool,
    /// Per-shard `xcodebuild test-without-building` timeout in seconds (defaults to host `xctest_timeout_secs` or 900s)
    #[arg(long)]
    timeout_secs: Option<u64>,
    /// Wait up to N seconds in the FIFO lease queue when a target device is busy
    #[arg(long)]
    wait_secs: Option<u64>,
    /// Skip automatic TTL device lease acquisition on target devices
    #[arg(long)]
    no_auto_lease: bool,
}

#[derive(Args, Debug)]
struct McpArgs {
    /// Tool disclosure profile (`agent` = 15 core organic tools [default], `full` = all 49 tools)
    #[arg(long, default_value = "agent")]
    profile: String,
    /// Optional JSONL file path to record successful action tool calls for `iosmux compile-flow`
    #[arg(long)]
    record: Option<PathBuf>,
    /// Optional comma-separated tool groups to disclose (`core,qa,system,flow,session`, overrides `--profile`)
    #[arg(long, value_delimiter = ',')]
    tool_groups: Vec<String>,
    /// Strictly opt-in `agent-trajectory/v1` session directory (or set both IOSMUX_TRAJECTORY_CAPTURE=1 and IOSMUX_TRAJECTORY_DIR)
    #[arg(long)]
    trajectory_dir: Option<PathBuf>,
    /// Serve Streamable HTTP MCP on this bind address (e.g. `127.0.0.1:8931`); omit for stdio transport
    #[arg(long)]
    http: Option<String>,
    /// Environment variable name holding the HTTP `Authorization: Bearer` token (never logged)
    #[arg(long)]
    bearer_token_env: Option<String>,
    /// Explicitly allow binding `--http` on a non-loopback address without a bearer token
    #[arg(long)]
    allow_insecure_remote: bool,
    /// Idle timeout in seconds before evicting inactive HTTP MCP sessions and releasing their leases
    #[arg(long, default_value_t = 1800)]
    session_idle_timeout_secs: u64,
}

#[derive(Subcommand, Debug, Clone)]
enum SavedAction {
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
enum DeviceAction {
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
enum ExecAction {
    /// Boot/resume device, apply simslim auto, 0.01x animation drag, 9:41 status bar
    Prepare,
    /// Install a .app or .ipa artifact
    Install {
        target: String,
    },
    /// Launch an installed app by bundle ID
    Open {
        bundle_id: String,
    },
    /// Terminate an app by bundle ID
    Terminate {
        bundle_id: String,
    },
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
    Tap {
        x: f32,
        y: f32,
    },
    /// Tap an element by `@eN` reference ID
    TapRef {
        ref_id: String,
    },
    /// Tap an element by visible text label
    TapText {
        label: String,
    },
    /// Type text into the focused input field
    Type {
        text: String,
        /// Treat text as secret (never echoed in logs/errors)
        #[arg(long)]
        secret: bool,
    },
    /// Press a hardware or navigation key (`home`, `back`, `enter`, `escape`, `delete`, `tab`)
    Key {
        key: String,
    },
    /// Scroll in a direction
    Scroll {
        direction: ScrollDirArg,
        #[arg(long, default_value_t = 0.55)]
        ratio: f32,
    },
    /// Open a URL or deep link on the device
    OpenUrl {
        url: String,
    },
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
    Appearance {
        mode: AppearanceArg,
    },
    /// Long-press a target (`@eN`, label text, or `x,y`)
    LongPress {
        target: String,
        #[arg(long, default_value_t = 800)]
        ms: u64,
    },
    /// Rotate device (`portrait`, `portrait-upside-down`, `landscape-left`, `landscape-right`)
    Rotate {
        orientation: String,
    },
    /// Trigger hardware button/event (`shake`, `memory-warning`, `app-switcher`, `lock`, `volume-up`, `volume-down`, `siri`, `action`, `wallet`, `mute`)
    Hardware {
        action: String,
    },
    /// Set iOS Dynamic Type (`extra-small` .. `accessibility-extra-extra-extra-large`, `increment`, `decrement`)
    ContentSize {
        size: String,
    },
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
    ClipboardSet {
        text: String,
    },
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
    Uninstall {
        bundle_id: String,
    },
    /// Inspect runtime state (PID, state, memory, CPU) of running app(s)
    AppState {
        bundle_id: Option<String>,
    },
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
    Clone {
        new_name: String,
    },
    /// Erase a stopped device back to factory defaults
    Erase,
    /// Park device cleanly (x86sim cgroup v2 pause / simctl shutdown / QEMU QMP stop)
    Park,
    /// Hard-stop device and release all RAM (even when x86sim park_mode = "pause")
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
    DefaultsDelete {
        bundle_id: String,
        key: String,
    },
    /// Install & trust a Root CA certificate (.pem / .cer / .der) in the device keychain
    TrustCert {
        cert: PathBuf,
    },
    /// Hit-test a coordinate `(x, y)` in screen points and return the deepest non-occluded AX element
    ElementAt {
        x: f32,
        y: f32,
    },
    /// Induce a network/thermal/low-power condition (`network_3g`, `network_lte`, `network_very_bad`, `network_loss100`, `thermal_serious`, `low_power_on`, `reset`)
    Condition {
        condition: String,
    },
    /// Perform a standard iOS system edge swipe (`control_center`, `notification_center`, `back_edge`, `home_indicator`)
    EdgeSwipe {
        edge: String,
    },
    /// Press a hardware keyboard combo/chord (e.g. `cmd+a`, `shift+tab`)
    KeyCombo {
        combo: String,
    },
    Stop,
}

#[derive(Subcommand, Debug)]
enum HostAction {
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
enum LeaseAction {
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
enum LockAction {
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
enum EphemeralAction {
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
    },
    /// Shut down and delete a checked-out ephemeral simulator clone
    Checkin {
        /// Host name from `[hosts.*]` (inferred from registry record if omitted)
        #[arg(long)]
        host: Option<String>,
        /// Cloned simulator UDID to shut down and delete
        udid: String,
        /// Expected owner (omit or pass `--force` to bypass owner check)
        #[arg(long)]
        owner: Option<String>,
        /// Force check-in regardless of owner
        #[arg(long)]
        force: bool,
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
}

#[derive(Subcommand, Debug)]
enum ArtifactAction {
    /// Inspect Mach-O architectures, encryption flag, and per-lane compatibility (`sim`/`x86sim`/`vphone`/`usb`)
    Inspect { path: PathBuf },
    /// Pack a `.app` directory into a `Payload/*.app` `.ipa`
    Pack { app_dir: PathBuf, out_ipa: PathBuf },
    /// Unpack an `.ipa` archive into a directory and print the extracted `.app` path
    Unpack { ipa: PathBuf, out_dir: PathBuf },
    /// Re-sign an `.ipa` (using `zsign`) or `.app` (using macOS `codesign`)
    Resign {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
        #[arg(long)]
        p12: Option<PathBuf>,
        /// Optional password env var name (preferred) or literal password for `.p12`
        #[arg(long)]
        p12_password_env: Option<String>,
        #[arg(long)]
        mobileprovision: Option<PathBuf>,
        #[arg(long)]
        bundle_id: Option<String>,
        #[arg(long)]
        bundle_name: Option<String>,
        #[arg(long)]
        codesign_identity: Option<String>,
        #[arg(long)]
        zsign_bin: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
enum FarmAction {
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
    /// `pymobiledevice3` utilities (`list`, `mount-ddi`, `crashes`, `recovery`)
    Pmd3 {
        #[arg(long)]
        bin: Option<String>,
        #[command(subcommand)]
        action: Pmd3Action,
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
        #[arg(long)]
        bin: Option<String>,
        /// Optional SSH host (e.g. `macbox`) to execute `maestro-runner` remotely
        #[arg(long)]
        host: Option<String>,
    },
    /// `Reloc` (`Reukix/Reloc`) on-device iOS virtual GPS URL-scheme dispatcher (`reloc://start|stop|route|favorite`)
    Reloc {
        #[arg(long, default_value = "start")]
        action: String,
        #[arg(long)]
        lat: Option<f64>,
        #[arg(long)]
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
enum UsbipAction {
    ListLocal,
    ListRemote { host: String },
    Ports,
    Bind { busid: String },
    Attach { host: String, busid: String },
    Detach { port: u16 },
}

#[derive(Subcommand, Debug)]
enum UhubctlAction {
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
enum Pmd3Action {
    List,
    MountDdi {
        #[arg(long)]
        udid: Option<String>,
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
enum DevicectlAction {
    List,
    Install { device: String, app: String },
    Launch { device: String, bundle_id: String },
}

#[derive(Subcommand, Debug)]
enum WdaAction {
    Status,
    Tap { x: f32, y: f32 },
    Home,
    Source,
    Screenshot { out: PathBuf },
}

#[derive(Subcommand, Debug)]
enum IdbAction {
    List,
    Tap { udid: String, x: i32, y: i32 },
}

#[derive(Subcommand, Debug)]
enum GoIosAction {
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
enum SimboxAction {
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
    Snap {
        dir: String,
        #[arg(long)]
        out: String,
    },
    Fork {
        world: String,
        #[arg(long)]
        out: String,
    },
    Verify {
        #[arg(long)]
        spec: String,
        #[arg(long)]
        world: String,
    },
    Diff {
        world_a: String,
        world_b: String,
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
enum RuntimeAction {
    /// List available Apple 27.x / 26.x runtimes (`all`, `ios`, `watchos`, `xros`, `tvos`)
    List {
        #[arg(default_value = "all")]
        platform: String,
    },
    /// Fetch and unpack a runtime build ID without a Mac or Apple ID (e.g. `24S118`, `24N120`)
    Fetch { build: String },
}

#[derive(Subcommand, Debug)]
enum ServiceAction {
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
enum XtoolAction {
    Status,
    Raw {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

#[derive(Subcommand, Debug)]
enum PreviewAction {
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
    /// Tier 1: Pixel-exact Apple Xcode 26.3+/27.2+ headless MCP `#Preview` renderer (`swiftui-preview-cli` or `xcrun mcpbridge`)
    XcodeMcp {
        /// Swift file containing `#Preview` (passed as `--file` to `swiftui-preview-cli`)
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
        /// Wrapper binary (`swiftui-preview-cli` by default, or `mcpbridge` for raw `xcrun mcpbridge`)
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
    /// 60fps browser simulator streaming command (`EvanBacon/serve-sim`)
    ServeSim {
        #[arg(long, default_value_t = 3200)]
        port: u16,
        #[arg(long)]
        udid: Option<String>,
    },
    /// Self-hosted team simulator streaming command (`jo-duchan/tapflow`)
    Tapflow {
        #[arg(long, default_value_t = 8080)]
        port: u16,
    },
    /// Local `x86sim` browser Hub URL & serve command (`http://127.0.0.1:7380`)
    Hub {
        #[arg(long, default_value_t = 7380)]
        port: u16,
    },
}

#[derive(Subcommand, Debug)]
enum ProxyAction {
    /// Start a per-lane `mitmdump` sidecar with optional mock rules JSON & flow capture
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
        /// Optional path to save mitmproxy flow dump (`-w`)
        #[arg(long)]
        record: Option<PathBuf>,
    },
    /// Stop a running proxy sidecar for `lane`
    Stop { lane: String },
    /// List active/known proxy sidecars
    Status,
}

#[derive(Subcommand, Debug)]
enum MaestroAction {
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
enum PoolAction {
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
enum ScrollDirArg {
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
enum AppearanceArg {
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

fn load_config(explicit: Option<&Path>) -> Result<(IosmuxConfig, Option<PathBuf>)> {
    if let Some(p) = resolve_config_path(explicit) {
        let cfg = IosmuxConfig::from_file(&p)
            .with_context(|| format!("failed to load config from {}", p.display()))?;
        return Ok((cfg, Some(p)));
    }
    Ok((IosmuxConfig::default(), None))
}

fn build_driver(dev: &DeviceConfig, cfg: &IosmuxConfig) -> Result<Arc<dyn IosDriver>> {
    let raw: Arc<dyn IosDriver> = match dev.driver.as_str() {
        "sim" => {
            let host = dev
                .host
                .as_deref()
                .and_then(|h| cfg.hosts.get(h))
                .cloned()
                .unwrap_or_else(HostConfig::default);
            Arc::new(SimDriver::new(dev.clone(), host))
        }
        "x86sim" => Arc::new(X86SimDriver::new(dev.clone())),
        "fleet" => Arc::new(FleetDriver::new(dev.clone())),
        "vphone" => Arc::new(VphoneDriver::new(dev.clone())),
        "usb" => Arc::new(UsbDriver::new(dev.clone())),
        other => bail!("unknown driver `{other}` for device `{}`", dev.id),
    };
    Ok(Arc::new(iosmux_core::ResilientDriver::wrap(
        raw,
        iosmux_core::ResilienceConfig::default(),
    )))
}

fn build_drivers(cfg: &IosmuxConfig, include_disabled: bool) -> Result<Vec<Arc<dyn IosDriver>>> {
    let mut out = Vec::new();
    for dev in &cfg.devices {
        if !include_disabled && !dev.enabled {
            continue;
        }
        out.push(build_driver(dev, cfg)?);
    }
    Ok(out)
}

async fn run_doctor_reports(drivers: &[Arc<dyn IosDriver>]) -> Result<Vec<HealthReport>> {
    let mut set: JoinSet<(usize, Result<HealthReport>)> = JoinSet::new();
    for (idx, drv) in drivers.iter().enumerate() {
        let drv = Arc::clone(drv);
        set.spawn(async move {
            let rep = drv.health_check().await.map_err(anyhow::Error::from);
            (idx, rep)
        });
    }
    let mut reports: Vec<(usize, HealthReport)> = Vec::new();
    while let Some(res) = set.join_next().await {
        let (idx, rep) = res?;
        reports.push((idx, rep?));
    }
    reports.sort_by_key(|(idx, _)| *idx);
    Ok(reports.into_iter().map(|(_, r)| r).collect())
}

fn exec_action_is_read_only(action: &ExecAction) -> bool {
    match action {
        ExecAction::Ax { .. }
        | ExecAction::WaitStill { .. }
        | ExecAction::WaitFor { .. }
        | ExecAction::Assert { .. }
        | ExecAction::Logs { .. }
        | ExecAction::Screenshot { .. }
        | ExecAction::ClipboardGet
        | ExecAction::ListApps
        | ExecAction::AppState { .. }
        | ExecAction::Crashes { .. }
        | ExecAction::Audit { .. }
        | ExecAction::Fps { .. }
        | ExecAction::DefaultsRead { .. }
        | ExecAction::ElementAt { .. } => true,
        ExecAction::Alert { action, .. } => action.eq_ignore_ascii_case("status"),
        ExecAction::Prepare
        | ExecAction::Install { .. }
        | ExecAction::Open { .. }
        | ExecAction::Terminate { .. }
        | ExecAction::Tap { .. }
        | ExecAction::TapRef { .. }
        | ExecAction::TapText { .. }
        | ExecAction::Type { .. }
        | ExecAction::Key { .. }
        | ExecAction::Scroll { .. }
        | ExecAction::OpenUrl { .. }
        | ExecAction::Recover
        | ExecAction::Appearance { .. }
        | ExecAction::LongPress { .. }
        | ExecAction::Rotate { .. }
        | ExecAction::Hardware { .. }
        | ExecAction::ContentSize { .. }
        | ExecAction::A11y { .. }
        | ExecAction::StatusBar { .. }
        | ExecAction::Privacy { .. }
        | ExecAction::Biometric { .. }
        | ExecAction::Push { .. }
        | ExecAction::Location { .. }
        | ExecAction::ClipboardSet { .. }
        | ExecAction::AxAction { .. }
        | ExecAction::Uninstall { .. }
        | ExecAction::Clone { .. }
        | ExecAction::Erase
        | ExecAction::Park
        | ExecAction::DefaultsWrite { .. }
        | ExecAction::DefaultsDelete { .. }
        | ExecAction::TrustCert { .. }
        | ExecAction::Condition { .. }
        | ExecAction::EdgeSwipe { .. }
        | ExecAction::KeyCombo { .. }
        | ExecAction::Stop => false,
    }
}

fn exec_action_label(action: &ExecAction) -> &'static str {
    match action {
        ExecAction::Prepare => "prepare",
        ExecAction::Install { .. } => "install",
        ExecAction::Open { .. } => "open",
        ExecAction::Terminate { .. } => "terminate",
        ExecAction::Ax { .. } => "ax",
        ExecAction::Tap { .. } => "tap",
        ExecAction::TapRef { .. } => "tap_ref",
        ExecAction::TapText { .. } => "tap_text",
        ExecAction::Type { .. } => "type",
        ExecAction::Key { .. } => "key",
        ExecAction::Scroll { .. } => "scroll",
        ExecAction::OpenUrl { .. } => "open_url",
        ExecAction::WaitStill { .. } => "wait_still",
        ExecAction::WaitFor { .. } => "wait_for",
        ExecAction::Assert { .. } => "assert",
        ExecAction::Logs { .. } => "logs",
        ExecAction::Recover => "recover",
        ExecAction::Screenshot { .. } => "screenshot",
        ExecAction::Appearance { .. } => "appearance",
        ExecAction::LongPress { .. } => "long_press",
        ExecAction::Rotate { .. } => "rotate",
        ExecAction::Hardware { .. } => "hardware",
        ExecAction::ContentSize { .. } => "content_size",
        ExecAction::A11y { .. } => "a11y",
        ExecAction::StatusBar { .. } => "status_bar",
        ExecAction::Privacy { .. } => "privacy",
        ExecAction::Biometric { .. } => "biometric",
        ExecAction::Push { .. } => "push",
        ExecAction::Location { .. } => "location",
        ExecAction::ClipboardSet { .. } => "clipboard_set",
        ExecAction::ClipboardGet => "clipboard_get",
        ExecAction::Alert { .. } => "alert",
        ExecAction::AxAction { .. } => "ax_action",
        ExecAction::ListApps => "list_apps",
        ExecAction::Uninstall { .. } => "uninstall",
        ExecAction::AppState { .. } => "app_state",
        ExecAction::Crashes { .. } => "crashes",
        ExecAction::Audit { .. } => "audit",
        ExecAction::Fps { .. } => "fps",
        ExecAction::Clone { .. } => "clone",
        ExecAction::Erase => "erase",
        ExecAction::Park => "park",
        ExecAction::DefaultsRead { .. } => "defaults_read",
        ExecAction::DefaultsWrite { .. } => "defaults_write",
        ExecAction::DefaultsDelete { .. } => "defaults_delete",
        ExecAction::TrustCert { .. } => "trust_cert",
        ExecAction::ElementAt { .. } => "element_at",
        ExecAction::Condition { .. } => "condition",
        ExecAction::EdgeSwipe { .. } => "edge_swipe",
        ExecAction::KeyCombo { .. } => "key_combo",
        ExecAction::Stop => "stop",
    }
}

fn parse_ephemeral_device_kind(raw: &str) -> Result<DeviceKind> {
    match raw.trim().to_ascii_lowercase().replace('-', "_").as_str() {
        "iphone" | "iphone_sim" => Ok(DeviceKind::IphoneSim),
        "ipad" | "ipad_sim" => Ok(DeviceKind::IpadSim),
        "watch" | "watch_sim" => Ok(DeviceKind::WatchSim),
        "vision" | "vision_sim" | "xros" => Ok(DeviceKind::VisionSim),
        "tv" | "tv_sim" => Ok(DeviceKind::TvSim),
        "duo" | "duo_sim" => Ok(DeviceKind::DuoSim),
        other => bail!(
            "unsupported ephemeral simulator kind `{other}` (expected iphone_sim|ipad_sim|watch_sim|vision_sim|tv_sim|duo_sim)"
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_cli_ephemeral_checkout_spec(
    template_udid: String,
    owner: String,
    ttl_secs: u64,
    max_clones: usize,
    boot: bool,
    kind: DeviceKind,
    reconcile_orphans: bool,
    pid: Option<u32>,
) -> EphemeralCheckoutSpec {
    let mut spec = EphemeralCheckoutSpec::new(template_udid, owner);
    spec.ttl_secs = ttl_secs;
    spec.max_clones = max_clones;
    spec.boot = boot;
    spec.kind = kind;
    spec.reconcile_orphans = reconcile_orphans;
    // Detached by default so manual `iosmux ephemeral checkout` survives short-lived CLI exit.
    spec.pid = pid;
    spec
}

fn build_dev_ephemeral_checkout_spec(
    template_udid: String,
    owner: String,
    max_clones: usize,
    keep_ephemeral: bool,
    has_preview: bool,
) -> EphemeralCheckoutSpec {
    let mut spec = EphemeralCheckoutSpec::new(template_udid, owner);
    spec.max_clones = max_clones;
    spec.boot = false;
    if keep_ephemeral || has_preview {
        // Clone intentionally outlives `iosmux dev` exit; keep it TTL-governed instead of reaping on CLI exit.
        spec.pid = None;
    }
    spec
}

fn resolve_bearer_token_from_env(env_name: &str) -> Result<String> {
    let key = env_name.trim();
    if key.is_empty() {
        bail!("--bearer-token-env name must not be empty");
    }
    let val = std::env::var(key)
        .with_context(|| format!("--bearer-token-env `{key}` is not set in environment"))?;
    let trimmed = val.trim().to_string();
    if trimmed.is_empty() {
        bail!("--bearer-token-env `{key}` is empty");
    }
    Ok(trimmed)
}

#[allow(clippy::too_many_arguments)]
fn resolve_archive_options(
    cfg: &IosmuxConfig,
    phase_mgr: &HostPhaseManager,
    project: PathBuf,
    host: Option<String>,
    out: PathBuf,
    scheme: Option<String>,
    configuration: String,
    sdk: String,
    destination: Option<String>,
    export_options_plist: Option<PathBuf>,
    export_path: Option<PathBuf>,
    lock_timeout_secs: Option<u64>,
    timeout_secs: Option<u64>,
    skip_sim_shutdown: bool,
    extra_args: Vec<String>,
    execute: bool,
) -> Result<ArchiveOptions> {
    let mut opts = if let Some(hname) = host {
        if let Some(hcfg) = cfg.hosts.get(&hname) {
            ArchiveOptions::from_host_config(project, out, hname, hcfg)
        } else if hname == "local" {
            ArchiveOptions {
                project_path: project,
                archive_path: out,
                host_name: "local".into(),
                ..Default::default()
            }
        } else {
            bail!("archive host `{hname}` not found in [hosts.*]");
        }
    } else if let Some(hcfg) = cfg.hosts.get("macbox") {
        ArchiveOptions::from_host_config(project, out, "macbox", hcfg)
    } else {
        let mut names: Vec<&String> = cfg.hosts.keys().collect();
        names.sort();
        if let Some((hname, hcfg)) = names.into_iter().find_map(|n| {
            cfg.hosts
                .get(n)
                .filter(|h| h.transport == HostTransport::Ssh && h.ssh_target.is_some())
                .map(|h| (n.clone(), h))
        }) {
            ArchiveOptions::from_host_config(project, out, hname, hcfg)
        } else {
            ArchiveOptions {
                project_path: project,
                archive_path: out,
                host_name: "local".into(),
                ..Default::default()
            }
        }
    };

    opts.scheme = scheme;
    opts.configuration = configuration;
    opts.sdk = sdk;
    if destination.is_some() {
        opts.destination = destination;
    }
    opts.export_options_plist = export_options_plist;
    opts.export_path = export_path;
    if lock_timeout_secs.is_some() {
        opts.lock_timeout_secs = lock_timeout_secs;
    }
    if timeout_secs.is_some() {
        opts.build_timeout_secs = timeout_secs;
    }
    if skip_sim_shutdown {
        opts.enforce_two_phase = false;
    }
    opts.extra_args = extra_args;
    opts.execute = execute;
    opts.phase_manager = Some(phase_mgr.clone());
    opts.session_id = std::env::var("IOSMUX_LEASE_OWNER")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    Ok(opts)
}

fn canonical_xctest_lease_order(devices: &[String]) -> Vec<String> {
    let mut unique_devs = devices.to_vec();
    unique_devs.sort();
    unique_devs.dedup();
    unique_devs
}

fn dev_heartbeat_max_idle_secs(host_lock_timeout_secs: u64, dev_timeout_secs: u64) -> u64 {
    host_lock_timeout_secs
        .saturating_add(dev_timeout_secs)
        .max(300)
}

fn xctest_heartbeat_max_idle_secs(
    wait_secs: u64,
    host_lock_timeout_secs: u64,
    xctest_timeout_secs: u64,
) -> u64 {
    wait_secs
        .saturating_add(host_lock_timeout_secs)
        .saturating_add(xctest_timeout_secs)
        .max(300)
}

trait RemoteLockPermit: Send {
    fn host_name(&self) -> &str;
    fn is_remote_lock_lost(&self) -> bool;
    fn wait_remote_lock_lost(&self) -> impl std::future::Future<Output = ()> + Send;
    fn release_permit(self) -> impl std::future::Future<Output = iosmux_core::Result<()>> + Send;
}

impl RemoteLockPermit for BuildPermit {
    fn host_name(&self) -> &str {
        &self.host
    }

    fn is_remote_lock_lost(&self) -> bool {
        BuildPermit::is_remote_lock_lost(self)
    }

    fn wait_remote_lock_lost(&self) -> impl std::future::Future<Output = ()> + Send {
        BuildPermit::wait_remote_lock_lost(self)
    }

    fn release_permit(self) -> impl std::future::Future<Output = iosmux_core::Result<()>> + Send {
        BuildPermit::release(self)
    }
}

impl RemoteLockPermit for CrawlPermit {
    fn host_name(&self) -> &str {
        &self.host
    }

    fn is_remote_lock_lost(&self) -> bool {
        CrawlPermit::is_remote_lock_lost(self)
    }

    fn wait_remote_lock_lost(&self) -> impl std::future::Future<Output = ()> + Send {
        CrawlPermit::wait_remote_lock_lost(self)
    }

    fn release_permit(self) -> impl std::future::Future<Output = iosmux_core::Result<()>> + Send {
        CrawlPermit::release(self)
    }
}

async fn run_with_permit<P, T, F>(permit: P, op: &str, fut: F) -> Result<T>
where
    P: RemoteLockPermit,
    F: std::future::Future<Output = Result<T>>,
{
    let host = permit.host_name().to_string();
    let res = if permit.is_remote_lock_lost() {
        Err(IosmuxError::PhaseViolation {
            host: host.clone(),
            detail: format!("remote host lock lost on `{host}` before executing `{op}`"),
        }
        .into())
    } else {
        tokio::select! {
            biased;
            _ = permit.wait_remote_lock_lost() => {
                Err(IosmuxError::PhaseViolation {
                    host: host.clone(),
                    detail: format!("remote host lock lost on `{host}` during `{op}`"),
                }
                .into())
            }
            out = fut => {
                if permit.is_remote_lock_lost() {
                    Err(IosmuxError::PhaseViolation {
                        host: host.clone(),
                        detail: format!("remote host lock lost on `{host}` during `{op}`"),
                    }
                    .into())
                } else {
                    out
                }
            }
        }
    };
    let _ = permit.release_permit().await;
    res
}

async fn run_with_optional_crawl_permit<T, F>(
    permit: Option<CrawlPermit>,
    op: &str,
    fut: F,
) -> Result<T>
where
    F: std::future::Future<Output = Result<T>>,
{
    match permit {
        Some(p) => run_with_permit(p, op, fut).await,
        None => fut.await,
    }
}

async fn exec_single_device(
    dev: &DeviceConfig,
    cfg: &IosmuxConfig,
    phase_mgr: &HostPhaseManager,
    action: &ExecAction,
    json_mode: bool,
) -> Result<Value> {
    let drv = build_driver(dev, cfg)?;
    let action_label = exec_action_label(action);
    let crawl_host = drv.host_name().and_then(|h| {
        cfg.hosts
            .get(h)
            .filter(|hc| hc.enforce_two_phase)
            .map(|hc| (h.to_string(), hc.effective_lock_timeout_secs()))
    });

    let lease_mgr = LeaseManager::default_store();
    let (transient_lease_owner, acquired_lease) = if !exec_action_is_read_only(action) {
        let owner = LeaseManager::default_owner("iosmux-cli");
        let already_held = lease_mgr.list().ok().is_some_and(|leases| {
            leases
                .iter()
                .any(|l| l.device_id == dev.id && l.owner == owner)
        });
        let acquired = lease_mgr.ensure_auto_lease(
            &dev.id,
            &owner,
            DEFAULT_AUTO_LEASE_TTL_SECS,
            Some(format!("cli:exec:{action_label}")),
        )?;
        let to_release = if !already_held && acquired.is_some() {
            Some(owner)
        } else {
            None
        };
        (to_release, acquired)
    } else {
        (None, None)
    };

    let heartbeat_max_idle_secs = crawl_host
        .as_ref()
        .map(|(_, secs)| *secs)
        .unwrap_or(0)
        .max(dev.timeout_secs)
        .max(DEFAULT_AUTO_LEASE_TTL_SECS * 2);
    let heartbeat = acquired_lease.as_ref().map(|lease| {
        LeaseHeartbeatGuard::start(
            lease_mgr.clone(),
            lease.device_id.clone(),
            lease.owner.clone(),
            lease.fencing_token,
            DEFAULT_AUTO_LEASE_TTL_SECS,
            heartbeat_max_idle_secs,
        )
    });

    let exec_res: Result<Value> = async {
        if let Some(ref hb) = heartbeat {
            hb.pulse();
        }
        let crawl_permit = if let Some((ref h, lock_timeout_secs)) = crawl_host {
            Some(
                phase_mgr
                    .guard_for(h)
                    .acquire_crawl_for_op(
                        &format!("exec:{action_label}"),
                        Duration::from_secs(lock_timeout_secs),
                    )
                    .await?,
            )
        } else {
            None
        };
        if let Some(ref hb) = heartbeat {
            hb.pulse();
        }

        let op_ctx = format!("exec:{action_label} on `{}`", dev.id);
        run_with_optional_crawl_permit(crawl_permit, &op_ctx, async {
            if let Some(ref lease) = acquired_lease {
                lease_mgr.verify_fencing(&dev.id, &lease.owner, lease.fencing_token)?;
            }
            exec_single_device_action(drv.as_ref(), dev, action, json_mode).await
        })
        .await
    }
    .await;

    if let Some(hb) = heartbeat {
        hb.stop();
    }
    if let Some(ref owner) = transient_lease_owner {
        let _ = lease_mgr.release(&dev.id, Some(owner), false);
    }

    exec_res
}

async fn exec_single_device_action(
    drv: &dyn IosDriver,
    dev: &DeviceConfig,
    action: &ExecAction,
    json_mode: bool,
) -> Result<Value> {
    let device_id = dev.id.as_str();
    match action {
        ExecAction::Prepare => {
            drv.prepare().await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "prepare" }))
        }
        ExecAction::Install { target } => {
            let bid = drv.install(&AppArtifact::parse(target)).await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "install", "bundle_id": bid }))
        }
        ExecAction::Open { bundle_id } => {
            drv.open(bundle_id).await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "open", "bundle_id": bundle_id }),
            )
        }
        ExecAction::Terminate { bundle_id } => {
            drv.terminate(bundle_id).await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "terminate", "bundle_id": bundle_id }),
            )
        }
        ExecAction::Ax {
            all,
            limit,
            interactive,
            split_detail,
        } => {
            let mut snap = drv.snapshot_ax().await?;
            if *split_detail {
                let cutoff = snap.point_width * dev.split_view_detail_x_ratio;
                snap.nodes.retain(|n| n.frame.x >= cutoff);
                snap = snap.finalize();
            }
            if json_mode {
                Ok(serde_json::to_value(&snap)?)
            } else {
                let max_nodes = if *all { None } else { Some(*limit) };
                Ok(json!({
                    "device_id": device_id,
                    "compact": snap.to_compact_text(*interactive, max_nodes),
                    "rev": snap.rev,
                    "nodes": snap.nodes.len(),
                }))
            }
        }
        ExecAction::Tap { x, y } => {
            drv.tap(*x, *y).await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "tap", "x": x, "y": y }))
        }
        ExecAction::TapRef { ref_id } => {
            drv.tap_target(&TapTarget::Ref {
                ref_id: ref_id.clone(),
            })
            .await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "tap_ref", "ref_id": ref_id }))
        }
        ExecAction::TapText { label } => {
            drv.tap_target(&TapTarget::Text {
                query: label.clone(),
            })
            .await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "tap_text", "label": label }))
        }
        ExecAction::Type { text, secret } => {
            drv.type_text(text, *secret).await?;
            Ok(json!({
                "ok": true,
                "device_id": device_id,
                "action": "type",
                "chars": text.chars().count(),
                "secret": secret,
            }))
        }
        ExecAction::Key { key } => {
            let k = KeyAction::parse(key);
            drv.press_key(&k).await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "key", "key": k }))
        }
        ExecAction::Scroll { direction, ratio } => {
            let d: ScrollDir = (*direction).into();
            drv.scroll(d, *ratio).await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "scroll", "direction": d, "ratio": ratio }),
            )
        }
        ExecAction::OpenUrl { url } => {
            drv.open_url(url).await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "open_url", "url": url }))
        }
        ExecAction::WaitStill { timeout_secs } => {
            let res = drv.wait_still(*timeout_secs).await?;
            Ok(serde_json::to_value(res)?)
        }
        ExecAction::WaitFor {
            text,
            gone,
            timeout,
            poll_ms,
        } => {
            let start = Instant::now();
            let deadline = start + Duration::from_secs((*timeout).max(1));
            let needle = text.to_ascii_lowercase();
            loop {
                let snap = drv.snapshot_ax().await?;
                let found = snap.nodes.iter().find(|n| {
                    n.label.to_ascii_lowercase().contains(&needle)
                        || n.value
                            .as_deref()
                            .is_some_and(|v| v.to_ascii_lowercase().contains(&needle))
                });
                let matched = if *gone {
                    found.is_none()
                } else {
                    found.is_some()
                };
                if matched {
                    return Ok(json!({
                        "ok": true,
                        "matched": true,
                        "gone": gone,
                        "device_id": device_id,
                        "elapsed_ms": start.elapsed().as_millis() as u64,
                        "rev": snap.rev,
                        "screen_identity": snap.screen_identity,
                    }));
                }
                if Instant::now() >= deadline {
                    bail!(
                        "wait-for `{text}` (gone={gone}) timed out after {timeout}s on `{device_id}` (last screen: {})",
                        snap.screen_identity
                    );
                }
                tokio::time::sleep(Duration::from_millis((*poll_ms).clamp(50, 5000))).await;
            }
        }
        ExecAction::Assert {
            contains,
            not_contains,
            screen_id,
        } => {
            let snap = drv.snapshot_ax().await?;
            let mut failures: Vec<String> = Vec::new();
            for needle in contains {
                let nl = needle.to_ascii_lowercase();
                let present = snap.nodes.iter().any(|n| {
                    n.label.to_ascii_lowercase().contains(&nl)
                        || n.value
                            .as_deref()
                            .is_some_and(|v| v.to_ascii_lowercase().contains(&nl))
                });
                if !present {
                    failures.push(format!("missing expected text: \"{needle}\""));
                }
            }
            for needle in not_contains {
                let nl = needle.to_ascii_lowercase();
                let present = snap.nodes.iter().any(|n| {
                    n.label.to_ascii_lowercase().contains(&nl)
                        || n.value
                            .as_deref()
                            .is_some_and(|v| v.to_ascii_lowercase().contains(&nl))
                });
                if present {
                    failures.push(format!("unexpected text present: \"{needle}\""));
                }
            }
            if let Some(sid) = screen_id
                && !snap
                    .screen_identity
                    .to_ascii_lowercase()
                    .contains(&sid.to_ascii_lowercase())
            {
                failures.push(format!(
                    "screen_identity `{}` did not match `{sid}`",
                    snap.screen_identity
                ));
            }
            if !failures.is_empty() {
                bail!(
                    "UI assertion failed on `{device_id}` ({}): {}",
                    snap.screen_identity,
                    failures.join("; ")
                );
            }
            Ok(json!({
                "ok": true,
                "passed": true,
                "device_id": device_id,
                "rev": snap.rev,
                "screen_identity": snap.screen_identity,
            }))
        }
        ExecAction::Logs { bundle_id, lines } => {
            let text = drv.logs(bundle_id.as_deref(), *lines).await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "logs", "logs": text }))
        }
        ExecAction::Recover => {
            let res = drv.recover().await?;
            Ok(serde_json::to_value(res)?)
        }
        ExecAction::Screenshot { out, annotate } => {
            if *annotate {
                let (snap_res, rgb_res) = tokio::join!(drv.snapshot_ax(), drv.screenshot_rgb());
                let snap = snap_res?;
                let frame = if let Ok(Some(rgb_frame)) = rgb_res {
                    rgb_frame
                } else {
                    let meta = drv.screenshot(out).await?;
                    let img = image::open(&meta.path)?.to_rgb8();
                    iosmux_core::RgbFrame {
                        width: img.width(),
                        height: img.height(),
                        rgb: img.into_raw(),
                    }
                };
                let mut annotated = frame.rgb;
                render_som_overlay(frame.width, frame.height, &mut annotated, &snap, false);
                if let Some(parent) = out.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)?;
                }
                let is_png = out
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("png"));
                if is_png {
                    use image::ImageEncoder;
                    use image::codecs::png::{CompressionType, FilterType, PngEncoder};
                    let file = std::fs::File::create(out)?;
                    let writer = std::io::BufWriter::new(file);
                    let enc = PngEncoder::new_with_quality(
                        writer,
                        CompressionType::Fast,
                        FilterType::Sub,
                    );
                    enc.write_image(
                        &annotated,
                        frame.width,
                        frame.height,
                        image::ExtendedColorType::Rgb8,
                    )?;
                } else {
                    let img = image::RgbImage::from_raw(frame.width, frame.height, annotated)
                        .context("invalid RGB buffer for annotated screenshot")?;
                    img.save(out)?;
                }
                let bytes = std::fs::metadata(out)?.len();
                Ok(json!({
                    "path": out,
                    "width": frame.width,
                    "height": frame.height,
                    "bytes": bytes,
                    "annotated": true,
                    "nodes": snap.nodes.len(),
                }))
            } else {
                let meta = drv.screenshot(out).await?;
                Ok(serde_json::to_value(meta)?)
            }
        }
        ExecAction::Appearance { mode } => {
            let m: Appearance = (*mode).into();
            drv.set_appearance(m).await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "appearance", "mode": m }))
        }
        ExecAction::LongPress { target, ms } => {
            let tgt = if target.starts_with('@') {
                TapTarget::Ref {
                    ref_id: target.clone(),
                }
            } else if let Some((xs, ys)) = target.split_once(',')
                && let (Ok(x), Ok(y)) = (xs.trim().parse::<f32>(), ys.trim().parse::<f32>())
            {
                TapTarget::Point { x, y }
            } else {
                TapTarget::Text {
                    query: target.clone(),
                }
            };
            drv.long_press(&tgt, *ms).await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "long_press", "target": target, "ms": ms }),
            )
        }
        ExecAction::Rotate { orientation } => {
            let o = DeviceOrientation::parse_str(orientation)
                .with_context(|| format!("invalid orientation `{orientation}`"))?;
            drv.set_orientation(o).await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "rotate", "orientation": o }))
        }
        ExecAction::Hardware { action } => {
            let hw = HardwareAction::parse_str(action)
                .with_context(|| format!("invalid hardware action `{action}`"))?;
            drv.hardware_action(hw).await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "hardware", "hardware_action": hw }),
            )
        }
        ExecAction::ContentSize { size } => {
            let cs = DynamicTypeSize::parse_str(size)
                .with_context(|| format!("invalid Dynamic Type size `{size}`"))?;
            drv.set_content_size(cs).await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "content_size", "size": cs.as_simctl_arg() }),
            )
        }
        ExecAction::A11y {
            increase_contrast,
            reduce_transparency,
            reduce_motion,
        } => {
            let settings = A11ySettings {
                increase_contrast: *increase_contrast,
                reduce_transparency: *reduce_transparency,
                reduce_motion: *reduce_motion,
            };
            drv.set_a11y_settings(&settings).await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "a11y", "settings": settings }),
            )
        }
        ExecAction::StatusBar {
            clear,
            time,
            data_network,
            wifi_bars,
            cellular_bars,
            battery_level,
            battery_state,
            operator_name,
        } => {
            let spec = StatusBarSpec {
                clear: *clear,
                time: time.clone(),
                data_network: data_network.clone(),
                wifi_bars: *wifi_bars,
                cellular_bars: *cellular_bars,
                battery_state: battery_state.clone(),
                battery_level: *battery_level,
                operator_name: operator_name.clone(),
            };
            drv.set_status_bar(&spec).await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "status_bar", "spec": spec }))
        }
        ExecAction::Privacy {
            action,
            service,
            bundle_id,
        } => {
            let act = PrivacyAction::parse_str(action).with_context(|| {
                format!("invalid privacy action `{action}` (use grant|revoke|reset)")
            })?;
            drv.privacy(act, service, bundle_id.as_deref()).await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "privacy", "privacy_action": act, "service": service, "bundle_id": bundle_id }),
            )
        }
        ExecAction::Biometric { action, kind } => {
            let act = BiometricAction::parse_str(action).with_context(|| {
                format!("invalid biometric action `{action}` (use enroll|unenroll|match|nomatch)")
            })?;
            let k = BiometricKind::parse_str(kind).with_context(|| {
                format!("invalid biometric kind `{kind}` (use face|touch|optic)")
            })?;
            drv.biometric(act, k).await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "biometric", "biometric_action": act, "kind": k }),
            )
        }
        ExecAction::Push {
            bundle_id,
            payload_json,
        } => {
            let payload: Value = serde_json::from_str(payload_json)
                .with_context(|| "invalid JSON for `push` payload")?;
            drv.push_notification(bundle_id, &payload).await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "push", "bundle_id": bundle_id }),
            )
        }
        ExecAction::Location {
            set,
            clear,
            scenario,
        } => {
            let spec = if *clear {
                LocationSpec::Clear
            } else if let Some(sc) = scenario {
                LocationSpec::Scenario { name: sc.clone() }
            } else if let Some(coords) = set {
                let (la, lo) = coords
                    .split_once(',')
                    .with_context(|| format!("invalid lat,lon `{coords}`"))?;
                let lat: f64 = la.trim().parse().context("invalid latitude")?;
                let lon: f64 = lo.trim().parse().context("invalid longitude")?;
                LocationSpec::Point { lat, lon }
            } else {
                bail!("location requires --set <lat,lon>, --scenario <name>, or --clear");
            };
            drv.set_location(&spec).await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "location", "spec": spec }))
        }
        ExecAction::ClipboardSet { text } => {
            drv.clipboard_set(text).await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "clipboard_set", "chars": text.chars().count() }),
            )
        }
        ExecAction::ClipboardGet => {
            let text = drv.clipboard_get().await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "clipboard_get", "text": text }),
            )
        }
        ExecAction::Alert {
            action,
            label,
            confirm_risky,
        } => {
            let res = drv
                .handle_alert(action, label.as_deref(), *confirm_risky)
                .await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "alert", "result": res }))
        }
        ExecAction::AxAction { target, action } => {
            let parsed_target = if target.trim().starts_with('@') {
                TapTarget::Ref {
                    ref_id: target.trim().to_string(),
                }
            } else {
                TapTarget::Text {
                    query: target.trim().to_string(),
                }
            };
            let res = drv.ax_action(&parsed_target, action).await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "ax_action", "result": res }))
        }
        ExecAction::ListApps => {
            let apps = drv.list_apps().await?;
            Ok(json!({ "ok": true, "device_id": device_id, "count": apps.len(), "apps": apps }))
        }
        ExecAction::Uninstall { bundle_id } => {
            drv.uninstall(bundle_id).await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "uninstall", "bundle_id": bundle_id }),
            )
        }
        ExecAction::AppState { bundle_id } => {
            let st = drv.app_state(bundle_id.as_deref()).await?;
            Ok(json!({ "ok": true, "device_id": device_id, "state": st }))
        }
        ExecAction::Crashes { bundle_id, limit } => {
            let cr = drv.crashes(bundle_id.as_deref(), *limit).await?;
            Ok(json!({ "ok": true, "device_id": device_id, "crashes": cr }))
        }
        ExecAction::Audit { dynamic_type } => {
            let rep = drv.ax_audit(*dynamic_type).await?;
            Ok(serde_json::to_value(rep)?)
        }
        ExecAction::Fps { secs } => {
            let rep = drv.profile_fps(*secs).await?;
            Ok(serde_json::to_value(rep)?)
        }
        ExecAction::Clone { new_name } => {
            let created = drv.clone_device(new_name).await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "clone", "created": created }))
        }
        ExecAction::Erase => {
            drv.erase_device().await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "erase" }))
        }
        ExecAction::Park => {
            drv.park().await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "park" }))
        }
        ExecAction::DefaultsRead { bundle_id, key } => {
            let val = drv.defaults_read(bundle_id, key.as_deref()).await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "defaults_read", "defaults": val }),
            )
        }
        ExecAction::DefaultsWrite {
            bundle_id,
            key,
            value,
            value_type,
        } => {
            drv.defaults_write(bundle_id, key, value, value_type.as_deref())
                .await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "defaults_write", "bundle_id": bundle_id, "key": key }),
            )
        }
        ExecAction::DefaultsDelete { bundle_id, key } => {
            drv.defaults_delete(bundle_id, key).await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "defaults_delete", "bundle_id": bundle_id, "key": key }),
            )
        }
        ExecAction::TrustCert { cert } => {
            drv.trust_cert(cert).await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "trust_cert", "cert": cert }))
        }
        ExecAction::ElementAt { x, y } => {
            let snap = drv.snapshot_ax().await?;
            let node = snap.node_at_point(*x, *y).cloned();
            Ok(json!({
                "ok": true,
                "device_id": device_id,
                "action": "element_at",
                "x": x,
                "y": y,
                "found": node.is_some(),
                "node": node,
            }))
        }
        ExecAction::Condition { condition } => {
            let cond = iosmux_core::DeviceCondition::parse_str(condition).with_context(|| {
                format!("invalid condition `{condition}` (use network_3g|network_lte|network_very_bad|network_loss100|network_wifi|thermal_fair|thermal_serious|thermal_critical|low_power_on|low_power_off|reset)")
            })?;
            drv.set_condition(cond).await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "condition", "condition": cond.as_str() }),
            )
        }
        ExecAction::EdgeSwipe { edge } => {
            let kind = iosmux_core::EdgeSwipeKind::parse_str(edge).with_context(|| {
                format!("invalid edge swipe `{edge}` (use control_center|notification_center|back_edge|home_indicator)")
            })?;
            drv.edge_swipe(kind).await?;
            Ok(
                json!({ "ok": true, "device_id": device_id, "action": "edge_swipe", "edge": kind.as_str() }),
            )
        }
        ExecAction::KeyCombo { combo } => {
            let keys: Vec<String> = combo
                .split('+')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            drv.key_combo(&keys).await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "key_combo", "keys": keys }))
        }
        ExecAction::Stop => {
            drv.force_stop().await?;
            Ok(json!({ "ok": true, "device_id": device_id, "action": "stop" }))
        }
    }
}

async fn run_init(out: &Path, force: bool, json_mode: bool) -> Result<()> {
    if out.exists() && !force {
        bail!(
            "{} already exists; pass --force to overwrite",
            out.display()
        );
    }

    let mut sections = vec![
        "# Generated by `iosmux init`".to_string(),
        "# Review and customize device IDs, UDIDs, and host tuning as needed.".to_string(),
        String::new(),
    ];
    let mut discovered = Vec::new();

    // 1. Probe macbox SSH host (2s fast check)
    let macbox_ok = tokio::time::timeout(
        Duration::from_secs(3),
        Command::new("ssh")
            .args([
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=2",
                "macbox",
                "echo ok",
            ])
            .output(),
    )
    .await
    .ok()
    .and_then(std::result::Result::ok)
    .map(|o| o.status.success())
    .unwrap_or(false);

    if macbox_ok {
        let home = std::env::var("HOME").unwrap_or_default();
        let default_qmp =
            format!("{home}/.local/share/macbox/home/.local/share/reims-ctl/vms/mac/qmp.sock");
        let has_qmp = !home.is_empty() && Path::new(&default_qmp).exists();
        let has_docker_macbox = tokio::time::timeout(
            Duration::from_secs(3),
            Command::new("docker")
                .args(["inspect", "-f", "{{.State.Status}}", "macbox"])
                .output(),
        )
        .await
        .ok()
        .and_then(std::result::Result::ok)
        .map(|o| o.status.success())
        .unwrap_or(false);

        let mut host_block = String::from(
            r#"[hosts.macbox]
transport = "ssh"
ssh_target = "macbox"
"#,
        );
        if has_docker_macbox || has_qmp {
            host_block.push_str("provider = \"macbox\"\ncontainer_name = \"macbox\"\n");
            if has_qmp {
                host_block.push_str(&format!("qmp_socket = \"{default_qmp}\"\n"));
            }
        }
        host_block.push_str(
            r#"memory_budget_gb = 16
enforce_two_phase = true
build_jobs = 2
max_concurrent_sims = 2
simslim_mode = "auto"
simslim_except = ["pim", "apps", "search"]
animation_drag_coefficient = 0.01
"#,
        );
        sections.push(host_block);
        discovered.push(if has_docker_macbox || has_qmp {
            "host:macbox (ssh reachable, provider=macbox KVM/QMP)".to_string()
        } else {
            "host:macbox (ssh reachable)".to_string()
        });

        // Auto-discover available iPhone & iPad simulators on macbox
        if let Ok(Ok(sim_out)) = tokio::time::timeout(
            Duration::from_secs(6),
            Command::new("ssh")
                .args([
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "ConnectTimeout=3",
                    "macbox",
                    "xcrun simctl list devices available -j",
                ])
                .output(),
        )
        .await
            && sim_out.status.success()
            && let Ok(v) = serde_json::from_slice::<Value>(&sim_out.stdout)
            && let Some(dev_map) = v.get("devices").and_then(Value::as_object)
        {
            let mut found_iphone: Option<(String, String)> = None;
            let mut found_ipad: Option<(String, String)> = None;
            for (runtime, arr) in dev_map {
                if !runtime.contains("iOS") {
                    continue;
                }
                if let Some(list) = arr.as_array() {
                    for item in list {
                        let name = item.get("name").and_then(Value::as_str).unwrap_or("");
                        let udid = item.get("udid").and_then(Value::as_str).unwrap_or("");
                        if udid.is_empty() {
                            continue;
                        }
                        if name.contains("iPhone") && found_iphone.is_none() {
                            found_iphone = Some((name.to_string(), udid.to_string()));
                        } else if name.contains("iPad") && found_ipad.is_none() {
                            found_ipad = Some((name.to_string(), udid.to_string()));
                        }
                    }
                }
            }
            if let Some((name, udid)) = found_iphone {
                sections.push(format!(
                    r#"[[devices]]
id = "sim-iphone"
driver = "sim"
host = "macbox"
kind = "iphone_sim"
udid = "{udid}"
pixel_density = 2
agent_device_cmd = "agent-device"
sim_backend = "agent-device"
timeout_secs = 90
enabled = true
"#
                ));
                discovered.push(format!("sim-iphone ({name}, {udid})"));
            }
            if let Some((name, udid)) = found_ipad {
                sections.push(format!(
                    r#"[[devices]]
id = "sim-ipad"
driver = "sim"
host = "macbox"
kind = "ipad_sim"
udid = "{udid}"
pixel_density = 1
agent_device_cmd = "agent-device"
sim_backend = "agent-device"
split_view_detail_x_ratio = 0.34
split_view_min_diff = 0.65
timeout_secs = 90
enabled = true
"#
                ));
                discovered.push(format!("sim-ipad ({name}, {udid})"));
            }
        }
    }

    // 2. Probe local x86sim devices (multi-OS: iPhone, iPad, Watch, Vision Pro, Apple TV, Duo)
    if let Ok(Ok(out_x)) = tokio::time::timeout(
        Duration::from_secs(5),
        Command::new("x86sim").args(["device", "list"]).output(),
    )
    .await
        && out_x.status.success()
    {
        let text = String::from_utf8_lossy(&out_x.stdout);
        let mut x86_entries: Vec<(String, String, iosmux_core::DeviceKind)> = Vec::new();
        for l in text.lines() {
            let t = l.trim();
            if t.is_empty() || t.starts_with("NAME") || t.starts_with('-') {
                continue;
            }
            let Some(raw) = t.split_whitespace().next() else {
                continue;
            };
            let clean = raw.strip_prefix("device-a64-").unwrap_or(raw);
            let name = if clean.is_empty() { "default" } else { clean };
            let kind = classify_x86sim_device_kind(t, t);
            x86_entries.push((name.to_string(), t.to_string(), kind));
        }
        if x86_entries.is_empty() {
            x86_entries.push((
                "default".to_string(),
                "iPhone".to_string(),
                iosmux_core::DeviceKind::X86Sim,
            ));
        }
        let mut ios_count = 0usize;
        let mut watch_count = 0usize;
        let mut vision_count = 0usize;
        let mut tv_count = 0usize;
        let mut duo_count = 0usize;
        let mut next_port: u16 = 7070;
        for (name, _line, kind) in x86_entries {
            let (dev_id, kind_str, density) = match kind {
                iosmux_core::DeviceKind::X86SimWatch => {
                    watch_count += 1;
                    let id = if watch_count == 1 {
                        "x86sim-watch".to_string()
                    } else {
                        format!("x86sim-watch-{watch_count}")
                    };
                    (id, "x86sim_watch", 2)
                }
                iosmux_core::DeviceKind::X86SimVision => {
                    vision_count += 1;
                    let id = if vision_count == 1 {
                        "x86sim-vision".to_string()
                    } else {
                        format!("x86sim-vision-{vision_count}")
                    };
                    (id, "x86sim_vision", 2)
                }
                iosmux_core::DeviceKind::X86SimTv => {
                    tv_count += 1;
                    let id = if tv_count == 1 {
                        "x86sim-tv".to_string()
                    } else {
                        format!("x86sim-tv-{tv_count}")
                    };
                    (id, "x86sim_tv", 2)
                }
                iosmux_core::DeviceKind::X86SimDuo => {
                    duo_count += 1;
                    let id = if duo_count == 1 {
                        "x86sim-duo".to_string()
                    } else {
                        format!("x86sim-duo-{duo_count}")
                    };
                    (id, "x86sim_duo", 3)
                }
                _ => {
                    ios_count += 1;
                    if ios_count > 1 {
                        continue; // keep primary iOS x86sim device clean; extras can be added manually
                    }
                    ("x86sim-local".to_string(), "x86sim", 3)
                }
            };
            let stream_port = next_port;
            next_port += 1;
            sections.push(format!(
                r#"[[devices]]
id = "{dev_id}"
driver = "x86sim"
kind = "{kind_str}"
udid = "{name}"
pixel_density = {density}
binary = "x86sim"
fidelity = "fast"
park_mode = "pause"
simfb_max_inflight = 1
darling_rpc_spin = 256
simfb_surface_lock = false
simfb_copy_threads = 4
io_boot_max = "400M"
max_uptime_secs = 82800
ignore_load_limit = true
timeout_secs = 90
stream_port = {stream_port}
enabled = true
"#
            ));
            discovered.push(format!("{dev_id} ({name}, {kind_str})"));
        }
    }

    // 3. Probe physical USB / saved Wi-Fi iOS devices via agent-iphone
    let mut seen_usb_udids = std::collections::HashSet::<String>::new();
    let mut usb_phone_count = 0usize;
    let mut usb_ipad_count = 0usize;
    if let Ok(Ok(out_u)) = tokio::time::timeout(
        Duration::from_secs(5),
        Command::new("agent-iphone").arg("devices").output(),
    )
    .await
        && out_u.status.success()
        && let Ok(v) = serde_json::from_slice::<Value>(&out_u.stdout)
        && let Some(arr) = v.get("devices").and_then(Value::as_array)
    {
        for d in arr {
            let udid = d
                .get("udid")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or_default();
            if udid.is_empty() || !seen_usb_udids.insert(udid.to_ascii_lowercase()) {
                continue;
            }
            let is_ipad = d
                .get("product_type")
                .or_else(|| d.get("name"))
                .and_then(Value::as_str)
                .is_some_and(|s| s.to_ascii_lowercase().contains("ipad"));
            let (kind_str, dev_id) = if is_ipad {
                usb_ipad_count += 1;
                let id = if usb_ipad_count == 1 {
                    "usb-ipad".to_string()
                } else {
                    format!("usb-ipad-{usb_ipad_count}")
                };
                ("physical_ipad", id)
            } else {
                usb_phone_count += 1;
                let id = if usb_phone_count == 1 {
                    "usb-iphone".to_string()
                } else {
                    format!("usb-iphone-{usb_phone_count}")
                };
                ("physical_iphone", id)
            };
            sections.push(format!(
                r#"[[devices]]
id = "{dev_id}"
driver = "usb"
kind = "{kind_str}"
udid = "{udid}"
agent_iphone_cmd = "agent-iphone"
prefer_zero_wda_ios27 = true
timeout_secs = 90
enabled = true
"#
            ));
            discovered.push(format!("{dev_id} ({udid})"));
        }
    }

    // 3b. Probe online Tailscale iOS peers reachable via agent-iphone --tailnet-ip
    if let Ok(Ok(ts_out)) = tokio::time::timeout(
        Duration::from_secs(2),
        Command::new("tailscale")
            .args(["status", "--json"])
            .output(),
    )
    .await
        && ts_out.status.success()
        && let Ok(ts_val) = serde_json::from_slice::<Value>(&ts_out.stdout)
        && let Some(peers) = ts_val.get("Peer").and_then(Value::as_object)
    {
        let mut ios_ips = Vec::new();
        for peer in peers.values() {
            let os = peer.get("OS").and_then(Value::as_str).unwrap_or_default();
            if !os.eq_ignore_ascii_case("ios") {
                continue;
            }
            if let Some(ip) = peer
                .get("TailscaleIPs")
                .and_then(Value::as_array)
                .and_then(|arr| arr.iter().find_map(Value::as_str))
            {
                ios_ips.push(ip.to_string());
            }
        }
        let mut ts_set = tokio::task::JoinSet::new();
        for ip in ios_ips {
            ts_set.spawn(async move {
                let res = tokio::time::timeout(
                    Duration::from_millis(3000),
                    Command::new("agent-iphone")
                        .args(["--tailnet-ip", &ip, "status"])
                        .output(),
                )
                .await;
                (ip, res)
            });
        }
        let mut ts_results = Vec::new();
        while let Some(joined) = ts_set.join_next().await {
            if let Ok(item) = joined {
                ts_results.push(item);
            }
        }
        ts_results.sort_by(|a, b| a.0.cmp(&b.0));
        let mut ts_phone_count = 0usize;
        let mut ts_ipad_count = 0usize;
        for (ip, probe) in ts_results {
            if let Ok(Ok(out)) = probe
                && out.status.success()
                && let Ok(v) = serde_json::from_slice::<Value>(&out.stdout)
                && v.get("connected").and_then(Value::as_bool) == Some(true)
            {
                let udid = v
                    .get("udid")
                    .or_else(|| v.pointer("/device/udid"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or_default();
                if udid.is_empty() || !seen_usb_udids.insert(udid.to_ascii_lowercase()) {
                    continue;
                }
                let is_ipad = v
                    .get("product_type")
                    .or_else(|| v.get("device_class"))
                    .and_then(Value::as_str)
                    .is_some_and(|s| {
                        let low = s.to_ascii_lowercase();
                        low.contains("ipad") || low.contains("i_pad")
                    });
                let (kind_str, dev_id) = if is_ipad {
                    ts_ipad_count += 1;
                    let id = if ts_ipad_count == 1 {
                        "tailnet-ipad".to_string()
                    } else {
                        format!("tailnet-ipad-{ts_ipad_count}")
                    };
                    ("physical_ipad", id)
                } else {
                    ts_phone_count += 1;
                    let id = if ts_phone_count == 1 {
                        "tailnet-iphone".to_string()
                    } else {
                        format!("tailnet-iphone-{ts_phone_count}")
                    };
                    ("physical_iphone", id)
                };
                sections.push(format!(
                    r#"[[devices]]
id = "{dev_id}"
driver = "usb"
kind = "{kind_str}"
udid = "{udid}"
device_ip = "{ip}"
agent_iphone_cmd = "agent-iphone"
prefer_zero_wda_ios27 = true
timeout_secs = 90
enabled = true
"#
                ));
                discovered.push(format!("{dev_id} ({udid} @ {ip})"));
            }
        }
    }

    // 4. Probe local vphone QMP socket (env override -> XDG -> system default)
    let vphone_candidates: Vec<PathBuf> = [
        std::env::var("IOSMUX_VPHONE_QMP_SOCKET")
            .ok()
            .map(PathBuf::from),
        std::env::var("HOME")
            .ok()
            .map(|h| PathBuf::from(h).join(".local/share/vphone/qmp.sock")),
        Some(PathBuf::from("/var/lib/vphone/qmp.sock")),
    ]
    .into_iter()
    .flatten()
    .collect();
    if let Some(vphone_sock) = vphone_candidates.into_iter().find(|p| p.exists()) {
        let sock_str = vphone_sock.display().to_string();
        sections.push(format!(
            r#"[[devices]]
id = "vphone-local"
driver = "vphone"
kind = "vphone"
qmp_socket = "{sock_str}"
vphone_cli = "vphone-cli"
pregrant_tcc = true
park_with_qmp_stop = true
timeout_secs = 90
enabled = true
"#
        ));
        discovered.push(format!("vphone-local ({sock_str})"));
    }

    sections.push(
        r#"[qa]
min_body_std = 3.0
near_dup_l1_threshold = 1.0
same_text_l1_threshold = 3.5
cross_mode_l1_threshold = 0.8
reject_os_popups = true
"#
        .to_string(),
    );

    let content = sections.join("\n");
    std::fs::write(out, &content).with_context(|| format!("failed to write {}", out.display()))?;

    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "path": out,
                "discovered": discovered,
            }))?
        );
    } else {
        println!(
            "Wrote {} with {} discovered entries:",
            out.display(),
            discovered.len()
        );
        for d in &discovered {
            println!("  - {d}");
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();

    if let Commands::Init { out, force } = &cli.command {
        return run_init(out, *force, cli.json).await;
    }

    if let Commands::Usage { dirs, days } = &cli.command {
        let roots = if dirs.is_empty() {
            iosmux_core::default_usage_roots()
        } else {
            dirs.clone()
        };
        let report = iosmux_core::aggregate_usage(&roots, *days);
        if cli.json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            print_usage_human(&report);
        }
        return Ok(());
    }

    if let Commands::Saved { binary, action } = &cli.command {
        let cfg_stub: DeviceConfig = serde_json::from_value(json!({
            "id": "x86sim-saved",
            "driver": "x86sim",
            "kind": "x86sim",
            "binary": binary,
        }))?;
        let drv = X86SimDriver::new(cfg_stub);
        let val = match action {
            SavedAction::List { sizes } => {
                let items = drv.saved_list(*sizes).await?;
                json!({ "count": items.len(), "saved": items })
            }
            SavedAction::Save {
                phone,
                name,
                replace,
            } => drv.saved_save(phone, name, *replace).await?,
            SavedAction::Restore {
                name,
                new_phone,
                replace,
            } => drv.saved_restore(name, new_phone, *replace).await?,
            SavedAction::Delete { name } => drv.saved_delete(name).await?,
        };
        println!("{}", serde_json::to_string_pretty(&val)?);
        return Ok(());
    }

    if let Commands::Device { binary, action } = &cli.command {
        let cfg_stub: DeviceConfig = serde_json::from_value(json!({
            "id": "x86sim-device",
            "driver": "x86sim",
            "kind": "x86sim",
            "binary": binary,
        }))?;
        let drv = X86SimDriver::new(cfg_stub);
        let val = match action {
            DeviceAction::List => drv.device_list().await?,
            DeviceAction::Models => drv.device_models().await?,
            DeviceAction::Create { name, model } => {
                drv.device_create(name, model.as_deref()).await?
            }
            DeviceAction::Delete { name, stop } => drv.device_delete(name, *stop).await?,
            DeviceAction::Prune { dry_run } => drv.device_prune(*dry_run).await?,
        };
        println!("{}", serde_json::to_string_pretty(&val)?);
        return Ok(());
    }

    if let Commands::CompileFlow { session, name, out } = &cli.command {
        let actions = iosmux_core::load_recorded_session_jsonl(session)?;
        let flow_name = name.clone().unwrap_or_else(|| {
            session
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("recorded-flow")
                .to_string()
        });
        let spec = iosmux_core::compile_session_to_flow(&flow_name, &actions);
        let toml_text = iosmux_core::render_flow_toml(&spec)?;
        if let Some(out_path) = out {
            if let Some(parent) = out_path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(out_path, &toml_text)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "session": session,
                        "flow_name": spec.name,
                        "steps": spec.steps.len(),
                        "out": out_path,
                    }))?
                );
            } else {
                println!(
                    "Compiled {} recorded action(s) -> {} flow step(s): {}",
                    actions.len(),
                    spec.steps.len(),
                    out_path.display()
                );
            }
        } else if cli.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "flow_name": spec.name,
                    "steps": spec.steps.len(),
                    "toml": toml_text,
                }))?
            );
        } else {
            print!("{toml_text}");
        }
        return Ok(());
    }

    if let Commands::Report { input, out } = &cli.command {
        let raw = std::fs::read_to_string(input)
            .with_context(|| format!("failed to read {}", input.display()))?;
        let val: Value = serde_json::from_str(&raw)
            .with_context(|| format!("invalid JSON in {}", input.display()))?;
        let html = if val.get("flow_name").is_some() && val.get("steps").is_some() {
            let trace: iosmux_core::FlowRunReport = serde_json::from_value(val)?;
            iosmux_core::render_flow_trace_html(&trace)
        } else if val.get("screens").is_some() && val.get("transitions").is_some() {
            let crawl: iosmux_core::CrawlReport = serde_json::from_value(val)?;
            iosmux_core::render_crawl_html(&crawl)
        } else {
            iosmux_core::render_matrix_html(&val)
        };
        let out_path = out.clone().unwrap_or_else(|| input.with_extension("html"));
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&out_path, &html)?;
        if cli.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "input": input,
                    "html": out_path,
                    "bytes": html.len(),
                }))?
            );
        } else {
            println!(
                "Wrote self-contained HTML QA dashboard ({} KB): {}",
                html.len() / 1024,
                out_path.display()
            );
        }
        return Ok(());
    }

    if let Commands::InspectApp { path } = &cli.command {
        let rep = iosmux_core::inspect_app_artifact(path)?;
        if cli.json {
            println!("{}", serde_json::to_string_pretty(&rep)?);
        } else {
            println!("=== iosmux inspect-app ({}) ===", rep.artifact_kind);
            println!("Path           : {}", rep.artifact_path);
            println!(
                "Bundle ID      : {}",
                rep.bundle_id.as_deref().unwrap_or("-")
            );
            println!(
                "Version        : {} (build {}, min iOS {})",
                rep.short_version.as_deref().unwrap_or("-"),
                rep.build_version.as_deref().unwrap_or("-"),
                rep.minimum_os_version.as_deref().unwrap_or("-")
            );
            println!(
                "Total Size     : {:.2} MB ({} files)",
                rep.total_bytes as f64 / (1024.0 * 1024.0),
                rep.file_count
            );
            println!(
                "Breakdown      : exec={} KB · frameworks={} KB · assets={} KB · l10n={} KB · other={} KB",
                rep.breakdown.executable_bytes / 1024,
                rep.breakdown.frameworks_bytes / 1024,
                rep.breakdown.assets_car_bytes / 1024,
                rep.breakdown.localizations_bytes / 1024,
                rep.breakdown.other_bytes / 1024
            );
            if !rep.url_schemes.is_empty() {
                println!("URL Schemes    : {}", rep.url_schemes.join(", "));
            }
            if !rep.tcc_permissions.is_empty() {
                println!(
                    "TCC Keys ({})  : {}",
                    rep.tcc_permissions.len(),
                    rep.tcc_permissions
                        .keys()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            if !rep.largest_files.is_empty() {
                println!("Largest Files  :");
                for f in rep.largest_files.iter().take(5) {
                    println!(
                        "  - {:<44} {:>8} KB [{}]",
                        f.path,
                        f.bytes / 1024,
                        f.category
                    );
                }
            }
        }
        return Ok(());
    }

    if let Commands::Diff {
        baseline,
        current,
        diff_out,
        tolerance,
        threshold,
        no_mask_status_bar,
        masks,
        resize_to_baseline,
    } = &cli.command
    {
        let base_img = image::open(baseline)
            .with_context(|| format!("failed to open baseline {}", baseline.display()))?
            .to_rgb8();
        let cur_img = image::open(current)
            .with_context(|| format!("failed to open current {}", current.display()))?
            .to_rgb8();
        let parsed_masks: Vec<DiffMask> = masks
            .iter()
            .map(|s| {
                DiffMask::parse(s)
                    .with_context(|| format!("invalid --mask `{s}` (expected x,y,w,h)"))
            })
            .collect::<Result<Vec<_>>>()?;
        let opts = VisualDiffOptions {
            tolerance: *tolerance,
            threshold_pct: *threshold,
            mask_status_bar: !*no_mask_status_bar,
            masks: parsed_masks,
            resize_to_baseline: *resize_to_baseline,
        };
        let (report, overlay) = compare_rgb_frames(
            &RgbFrame {
                width: base_img.width(),
                height: base_img.height(),
                rgb: base_img.into_raw(),
            },
            &RgbFrame {
                width: cur_img.width(),
                height: cur_img.height(),
                rgb: cur_img.into_raw(),
            },
            &opts,
            diff_out.is_some(),
        );
        if let (Some(out), Some(ov)) = (diff_out, overlay) {
            if let Some(parent) = out.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            let img = image::RgbImage::from_raw(ov.width, ov.height, ov.rgb)
                .context("invalid diff RGB buffer")?;
            img.save(out)?;
        }
        if cli.json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            println!(
                "Diff {}: changed={} / {} px ({:.3}% <= {:.3}%), mean_l1={:.2}, max_ch={}",
                if report.passed { "PASS" } else { "FAIL" },
                report.changed_pixels,
                report.compared_pixels,
                report.changed_pct,
                report.threshold_pct,
                report.mean_l1,
                report.max_channel_diff
            );
            if let Some(bb) = report.diff_bbox {
                println!("Changed bbox: x={} y={} w={} h={}", bb.x, bb.y, bb.w, bb.h);
            }
        }
        if !report.passed {
            std::process::exit(1);
        }
        return Ok(());
    }

    let (cfg, cfg_path) = load_config(cli.config.as_deref())?;
    let phase_mgr = HostPhaseManager::from_config(&cfg);

    match cli.command {
        Commands::Init { .. }
        | Commands::Usage { .. }
        | Commands::Diff { .. }
        | Commands::InspectApp { .. }
        | Commands::Report { .. }
        | Commands::CompileFlow { .. }
        | Commands::Saved { .. }
        | Commands::Device { .. } => unreachable!(),

        Commands::Devices { all } => {
            let drivers = build_drivers(&cfg, all)?;
            if cli.json {
                let rows: Vec<_> = drivers
                    .iter()
                    .map(|d| {
                        json!({
                            "id": d.id(),
                            "kind": d.kind(),
                            "host": d.host_name(),
                            "capabilities": d.capabilities(),
                        })
                    })
                    .collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "config": cfg_path,
                        "devices": rows,
                    }))?
                );
            } else if drivers.is_empty() {
                println!(
                    "No enabled devices configured (config: {}). Run `iosmux init` or pass --all.",
                    cfg_path
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "<none>".into())
                );
            } else {
                if let Some(p) = &cfg_path {
                    eprintln!("[config: {}]", p.display());
                }
                println!(
                    "{:<18} {:<16} {:<10} {:<6} {:<6} {:<6} {:<8}",
                    "ID", "KIND", "HOST", "SRC", "IPA", "AX", "ZERO-WDA"
                );
                println!("{}", "-".repeat(78));
                for d in &drivers {
                    let c = d.capabilities();
                    println!(
                        "{:<18} {:<16} {:<10} {:<6} {:<6} {:<6} {:<8}",
                        d.id(),
                        format!("{:?}", d.kind()),
                        d.host_name().unwrap_or("-"),
                        yes_no(c.supports_source_build),
                        yes_no(c.supports_arm64_ipa),
                        yes_no(c.native_ax_tree),
                        yes_no(c.zero_wda),
                    );
                }
            }
        }

        Commands::Doctor(args) => {
            let DoctorArgs {
                all,
                preflight: preflight_only,
                strict,
                fix,
                apply,
                tools,
                diagnose_logs,
            } = *args;
            let cfg_for_preflight = cfg.clone();
            let preflight_task =
                tokio::task::spawn_blocking(move || probe_host_preflight(&cfg_for_preflight, all));
            let local_memory = read_local_linux_memory();

            let (reports, host_locks, daemon_diagnoses) = if preflight_only {
                (Vec::new(), Vec::new(), None)
            } else {
                let drivers = build_drivers(&cfg, all)?;
                let reports = run_doctor_reports(&drivers).await?;
                let mut host_names: Vec<&String> = cfg.hosts.keys().collect();
                host_names.sort();
                let host_locks: Vec<_> = host_names
                    .into_iter()
                    .map(|h| {
                        let inspection = phase_mgr.inspect_host_locks(h).ok();
                        let phase_state = inspection
                            .as_ref()
                            .map(|i| i.phase_state.clone())
                            .unwrap_or_else(|| {
                                phase_mgr.probe_host_lock_local(h).state.to_string()
                            });
                        let cold_boot_state = inspection
                            .as_ref()
                            .map(|i| i.cold_boot_state.clone())
                            .unwrap_or_else(|| {
                                HostPhaseManager::probe_cold_boot_lock(h).state.to_string()
                            });
                        let upload_state = inspection
                            .as_ref()
                            .map(|i| i.upload_state.clone())
                            .unwrap_or_else(|| {
                                phase_mgr.probe_upload_lock_local(h).state.to_string()
                            });
                        let active_crawl_slots = inspection
                            .as_ref()
                            .map(|i| i.active_crawl_slots.clone())
                            .unwrap_or_default();
                        let max_sims = cfg
                            .hosts
                            .get(h)
                            .map(|hc| hc.max_concurrent_sims)
                            .unwrap_or(2);
                        json!({
                            "host": h,
                            "lock_state": phase_state,
                            "upload_lock": upload_state,
                            "cold_boot_lock": cold_boot_state,
                            "active_crawl_slots": active_crawl_slots,
                            "max_concurrent_sims": max_sims,
                            "remote_lock": cfg.hosts.get(h).is_some_and(HostConfig::uses_remote_lock),
                            "locks": inspection.map(|i| i.locks).unwrap_or_default(),
                        })
                    })
                    .collect();

                let daemon_diagnoses = if diagnose_logs {
                    let mut diags = Vec::new();
                    for dev in &cfg.devices {
                        if dev.driver != "sim" || (!all && !dev.enabled) {
                            continue;
                        }
                        let host = dev
                            .host
                            .as_deref()
                            .and_then(|h| cfg.hosts.get(h))
                            .cloned()
                            .unwrap_or_default();
                        let sim_drv = SimDriver::new(dev.clone(), host);
                        match sim_drv.diagnose_disabled_daemons(120).await {
                            Ok(d) => diags.push(json!({
                                "device_id": dev.id,
                                "diagnosis": d,
                            })),
                            Err(e) => diags.push(json!({
                                "device_id": dev.id,
                                "error": e.to_string(),
                            })),
                        }
                    }
                    Some(diags)
                } else {
                    None
                };

                (reports, host_locks, daemon_diagnoses)
            };

            let preflight_report = preflight_task.await.context("host preflight task failed")?;

            let (fix_plan, host_fix_plan, fix_results) = if fix {
                let eco = probe_ecosystem_multi_host(&cfg.hosts).await;
                let plan = plan_ecosystem_installs(&eco, std::env::consts::OS, &tools);
                let host_plan = if tools.is_empty() {
                    preflight_report.host_remediation_actions()
                } else {
                    Vec::new()
                };
                let results = if apply {
                    apply_ecosystem_installs(&plan, &cfg.hosts).await
                } else {
                    Vec::new()
                };
                (Some(plan), Some(host_plan), Some(results))
            } else {
                (None, None, None)
            };

            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "config": cfg_path,
                        "local_memory": local_memory,
                        "preflight": preflight_report,
                        "host_locks": host_locks,
                        "reports": reports,
                        "daemon_diagnoses": daemon_diagnoses,
                        "fix_plan": fix_plan,
                        "host_fix_plan": host_fix_plan,
                        "fix_results": fix_results,
                    }))?
                );
            } else {
                if let Some(p) = &cfg_path {
                    eprintln!("[config: {}]", p.display());
                }
                if let Some(ref mem) = local_memory {
                    println!(
                        "Local Host RAM: {:.1}% available ({}/{} MiB)\n",
                        mem.free_pct,
                        mem.available_mb(),
                        mem.total_mb()
                    );
                }
                if !preflight_only {
                    println!("{:<18} {:<14} {:<13} SUMMARY", "DEVICE", "KIND", "STATUS");
                    println!("{}", "-".repeat(84));
                    for r in &reports {
                        let badge = match r.status {
                            HealthStatus::Ready => "READY",
                            HealthStatus::Parked => "PARKED",
                            HealthStatus::Degraded => "DEGRADED",
                            HealthStatus::Unavailable => "UNAVAILABLE",
                        };
                        println!(
                            "{:<18} {:<14} {:<13} {}",
                            r.device_id,
                            format!("{:?}", r.kind),
                            badge,
                            r.summary
                        );
                        for detail in &r.details {
                            println!("  └─ {detail}");
                        }
                    }
                }
                println!(
                    "{}Host & Toolchain Requirements ({} ok, {} warn, {} missing):",
                    if preflight_only { "" } else { "\n" },
                    preflight_report.ok_count,
                    preflight_report.warn_count,
                    preflight_report.missing_count,
                );
                for chk in &preflight_report.checks {
                    let badge = match chk.status {
                        PreflightStatus::Ok => "OK     ",
                        PreflightStatus::Warn => "WARN   ",
                        PreflightStatus::Missing => "MISSING",
                    };
                    let sev_tag = if chk.status == PreflightStatus::Ok {
                        String::new()
                    } else {
                        let label = match chk.severity {
                            PreflightSeverity::Required => "required",
                            PreflightSeverity::Recommended => "recommended",
                            PreflightSeverity::Optional => "optional",
                        };
                        format!(" [{label}]")
                    };
                    println!("  [{badge}] {:<27} {}{sev_tag}", chk.id, chk.current);
                    if let Some(ref impact) = chk.impact {
                        println!("            impact: {impact}");
                    }
                    if let Some(ref fix_cmd) = chk.remediation {
                        println!("            fix   : {fix_cmd}");
                    }
                }
                if !fix {
                    let fixable = preflight_report.missing_fixable_tool_ids();
                    if !fixable.is_empty() {
                        println!(
                            "  Hint: auto-install missing tool(s) with `iosmux doctor --fix --tools {} --apply` (omit `--apply` for dry-run)",
                            fixable.join(",")
                        );
                    }
                }
                if !host_locks.is_empty() {
                    println!("\nHost 2-Phase, Slot, Upload & Cold-Boot Locks:");
                    for hl in &host_locks {
                        let slots = hl["active_crawl_slots"]
                            .as_array()
                            .map(|a| a.len())
                            .unwrap_or(0);
                        let max_sims = hl["max_concurrent_sims"].as_u64().unwrap_or(2);
                        println!(
                            "  - {:<14} phase={:<14} slots={}/{} upload={:<9} cold_boot={:<12} remote_lock={}",
                            hl["host"].as_str().unwrap_or("-"),
                            hl["lock_state"].as_str().unwrap_or("-"),
                            slots,
                            max_sims,
                            hl["upload_lock"].as_str().unwrap_or("-"),
                            hl["cold_boot_lock"].as_str().unwrap_or("-"),
                            hl["remote_lock"].as_bool().unwrap_or(false),
                        );
                    }
                }
                if let Some(ref diags) = daemon_diagnoses {
                    println!("\nDisabled-Daemon Log Diagnosis (last 120s):");
                    if diags.is_empty() {
                        println!("  No enabled `sim` devices configured.");
                    } else {
                        for entry in diags {
                            let did = entry["device_id"].as_str().unwrap_or("-");
                            if let Some(err) = entry["error"].as_str() {
                                println!("  - {did}: error ({err})");
                            } else {
                                let sum = entry["diagnosis"]["summary"].as_str().unwrap_or("ok");
                                println!("  - {did}: {sum}");
                                if let Some(arr) = entry["diagnosis"]["findings"].as_array() {
                                    for f in arr {
                                        println!(
                                            "      • [{}] {}",
                                            f["service_group"].as_str().unwrap_or("-"),
                                            f["remediation"].as_str().unwrap_or("-")
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
                if let Some(ref plan) = fix_plan {
                    println!(
                        "\nEcosystem Remediation Plan ({} missing tools{}):",
                        plan.len(),
                        if apply {
                            ", APPLIED"
                        } else {
                            ", dry-run — pass --apply to install"
                        }
                    );
                    if plan.is_empty() {
                        println!(
                            "  All relevant ecosystem tools for `{}` are already available!",
                            std::env::consts::OS
                        );
                    } else {
                        for act in plan {
                            let mode = if act.auto_installable {
                                "AUTO"
                            } else {
                                "MANUAL"
                            };
                            println!(
                                "  [{mode:<6}] {:<22} host={:<8} -> {}",
                                act.tool_id,
                                act.host,
                                act.command.as_deref().unwrap_or(&act.install_hint)
                            );
                        }
                    }
                }
                if let Some(ref host_plan) = host_fix_plan
                    && !host_plan.is_empty()
                {
                    println!(
                        "\nHost & Runtime Remediation Plan ({} manual action(s) — not auto-applied):",
                        host_plan.len()
                    );
                    for act in host_plan {
                        println!("  [MANUAL] {:<27} -> {}", act.check_id, act.remediation);
                    }
                }
                if let Some(ref execs) = fix_results
                    && !execs.is_empty()
                {
                    println!("\nApplied Install Results:");
                    for ex in execs {
                        println!(
                            "  [{}] {:<22} host={:<8} ({}ms) {}",
                            if ex.ok { "OK" } else { "FAIL" },
                            ex.tool_id,
                            ex.host,
                            ex.elapsed_ms,
                            ex.summary
                        );
                    }
                }
            }

            if strict {
                let unavailable_devices: Vec<&str> = reports
                    .iter()
                    .filter(|r| r.status == HealthStatus::Unavailable)
                    .map(|r| r.device_id.as_str())
                    .collect();
                if preflight_report.has_required_failures() || !unavailable_devices.is_empty() {
                    bail!(
                        "doctor --strict failed: {} required preflight failure(s), {} unavailable device(s){}",
                        preflight_report.required_failures,
                        unavailable_devices.len(),
                        if unavailable_devices.is_empty() {
                            String::new()
                        } else {
                            format!(" ({})", unavailable_devices.join(", "))
                        }
                    );
                }
            }
        }

        Commands::Route {
            target,
            form_factors,
            driver_override,
            require_native_ax,
            live,
        } => {
            let drivers = build_drivers(&cfg, false)?;
            let router = TaskRouter::new(drivers.clone());
            let req = RouteRequest {
                artifact: Some(AppArtifact::parse(&target)),
                form_factors,
                driver_override,
                require_native_ax,
            };
            let dec = if live {
                let mut health = HashMap::new();
                for rep in run_doctor_reports(&drivers).await? {
                    health.insert(rep.device_id.clone(), rep);
                }
                router.route_with_health(&req, &health)?
            } else {
                router.route(&req)?
            };

            if cli.json {
                println!("{}", serde_json::to_string_pretty(&dec)?);
            } else {
                println!("Target : {}", dec.target);
                println!("Lane   : {}", dec.lane);
                println!("Selected (ranked):");
                for (i, c) in dec.selected.iter().enumerate() {
                    println!(
                        "  {}. {:<16} ({:?})  score={:<3}  [{}]",
                        i + 1,
                        c.device_id,
                        c.kind,
                        c.score,
                        c.reasons.join(", ")
                    );
                }
                if !dec.rejected.is_empty() {
                    println!("Rejected:");
                    for (id, reason) in &dec.rejected {
                        println!("  - {:<16}: {reason}", id);
                    }
                }
            }
        }

        Commands::Exec {
            device_id,
            ad_cmd,
            action,
        } => {
            let ids: Vec<String> = device_id
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if ids.is_empty() {
                bail!("empty device_id");
            }
            let valid_ids: Vec<&str> = cfg.devices.iter().map(|d| d.id.as_str()).collect();
            let mut targets = Vec::new();
            for id in &ids {
                let mut dev = cfg
                    .devices
                    .iter()
                    .find(|d| d.id == *id)
                    .cloned()
                    .with_context(|| {
                        format!(
                            "device `{id}` not found in {} (available: [{}])",
                            cfg_path
                                .as_ref()
                                .map(|p| p.display().to_string())
                                .unwrap_or_else(|| "<none>".into()),
                            valid_ids.join(", ")
                        )
                    })?;
                if let Some(cmd) = &ad_cmd {
                    dev.agent_device_cmd = Some(cmd.clone());
                }
                targets.push(dev);
            }

            if targets.len() == 1 {
                let val =
                    exec_single_device(&targets[0], &cfg, &phase_mgr, &action, cli.json).await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&val)?);
                } else {
                    print_exec_human(&targets[0].id, &action, &val);
                }
            } else {
                // Parallel multi-device fan-out via JoinSet!
                let cfg_arc = Arc::new(cfg.clone());
                let mut set: JoinSet<(usize, String, Result<Value>)> = JoinSet::new();
                for (idx, dev) in targets.into_iter().enumerate() {
                    let c = Arc::clone(&cfg_arc);
                    let pm = phase_mgr.clone();
                    let act = action.clone();
                    let jm = cli.json;
                    set.spawn(async move {
                        let id = dev.id.clone();
                        let res = exec_single_device(&dev, &c, &pm, &act, jm).await;
                        (idx, id, res)
                    });
                }
                let mut rows = Vec::new();
                while let Some(joined) = set.join_next().await {
                    rows.push(joined?);
                }
                rows.sort_by_key(|(idx, _, _)| *idx);

                let mut failed = false;
                if cli.json {
                    let arr: Vec<Value> = rows
                        .into_iter()
                        .map(|(_, id, res)| match res {
                            Ok(v) => json!({ "device_id": id, "ok": true, "result": v }),
                            Err(e) => {
                                failed = true;
                                json!({ "device_id": id, "ok": false, "error": e.to_string() })
                            }
                        })
                        .collect();
                    println!("{}", serde_json::to_string_pretty(&arr)?);
                } else {
                    for (_, id, res) in rows {
                        match res {
                            Ok(v) => print_exec_human(&id, &action, &v),
                            Err(e) => {
                                failed = true;
                                eprintln!("[{id}] ERROR: {e}");
                            }
                        }
                    }
                }
                if failed {
                    bail!("one or more devices failed during parallel exec");
                }
            }
        }

        Commands::Build(args) => {
            let BuildArgs {
                host,
                cmd,
                skip_sim_shutdown,
                timeout_secs,
                lock_timeout_secs,
            } = *args;
            let host_cfg = cfg
                .hosts
                .get(&host)
                .cloned()
                .with_context(|| format!("host `{host}` not found in config"))?;
            let effective_timeout = timeout_secs
                .unwrap_or_else(|| host_cfg.effective_build_timeout_secs())
                .max(1);
            let effective_lock_timeout = lock_timeout_secs
                .unwrap_or_else(|| host_cfg.effective_lock_timeout_secs())
                .max(1);
            let guard = phase_mgr.guard_for(&host);
            let permit = guard
                .acquire_build_for_op("build", Duration::from_secs(effective_lock_timeout))
                .await?;
            let out = run_with_permit(permit, "build", async {
                if host_cfg.enforce_two_phase && !skip_sim_shutdown {
                    eprintln!(
                        "[iosmux phase-a] shutting down simulators on `{host}` before build..."
                    );
                    shutdown_all_simulators(&host_cfg).await?;
                }
                let jobs = host_cfg.build_jobs;
                let wrapped =
                    format!("export IOSMUX_BUILD_JOBS={jobs} XCODEBUILD_JOBS={jobs}; {cmd}");
                Ok(
                    run_host_shell_with_timeout_secs(&host_cfg, &wrapped, effective_timeout)
                        .await?,
                )
            })
            .await?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "host": host,
                        "build_jobs": host_cfg.build_jobs,
                        "timeout_secs": effective_timeout,
                        "lock_timeout_secs": effective_lock_timeout,
                        "output": out,
                    }))?
                );
            } else {
                print!("{out}");
            }
        }

        Commands::Archive(args) => {
            let ArchiveArgs {
                project,
                host,
                out,
                scheme,
                configuration,
                sdk,
                destination,
                export_options_plist,
                export_path,
                lock_timeout_secs,
                timeout_secs,
                skip_sim_shutdown,
                extra_args,
                execute,
            } = *args;
            let opts = resolve_archive_options(
                &cfg,
                &phase_mgr,
                project,
                host,
                out,
                scheme,
                configuration,
                sdk,
                destination,
                export_options_plist,
                export_path,
                lock_timeout_secs,
                timeout_secs,
                skip_sim_shutdown,
                extra_args,
                execute,
            )?;
            let rep = run_archive_pipeline(&opts).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "iosmux archive [{}] archive={} ok={} ({}ms)",
                    if rep.dry_run { "DRY-RUN" } else { "EXECUTE" },
                    rep.archive_path,
                    rep.ok,
                    rep.elapsed_ms
                );
                if let Some(ref s) = rep.scheme {
                    println!("  scheme: {s}");
                }
                if let Some(ref exp) = rep.export_path {
                    println!("  export: {exp}");
                }
                if let Some(ref lk) = rep.host_lock {
                    println!(
                        "  lock  : host={} phase={} acquired={}{}",
                        lk.host,
                        lk.phase,
                        lk.acquired,
                        lk.remote_lock_id
                            .as_deref()
                            .map(|id| format!(" remote_lock_id={id}"))
                            .unwrap_or_default()
                    );
                }
                for st in &rep.stages {
                    println!(
                        "  [{}] {:<16} {}",
                        if st.ok {
                            if st.executed { "DONE" } else { "PLAN" }
                        } else {
                            "FAIL"
                        },
                        st.stage,
                        st.detail
                    );
                    if let Some(ref c) = st.command {
                        println!("       cmd: {c}");
                    }
                }
            }
            if !rep.ok {
                bail!("iosmux archive reported one or more failing stages");
            }
        }

        Commands::Lock { action } => {
            let resolve_hosts = |explicit: Option<String>| -> Vec<String> {
                if let Some(h) = explicit {
                    vec![h]
                } else {
                    let mut names: Vec<String> = cfg.hosts.keys().cloned().collect();
                    names.sort();
                    if names.is_empty() {
                        names.push("local".into());
                    }
                    names
                }
            };
            match action {
                LockAction::Status { host } => {
                    let host_list = resolve_hosts(host);
                    let mut entries = Vec::with_capacity(host_list.len());
                    for h in host_list {
                        let local = phase_mgr.inspect_host_locks(&h)?;
                        let hcfg = cfg.hosts.get(&h);
                        let remote_enabled = hcfg.is_some_and(HostConfig::uses_remote_lock);
                        let max_sims = hcfg.map(|c| c.max_concurrent_sims).unwrap_or(2);
                        let (remote_leases, remote_error) = if remote_enabled
                            && let Some(ssh) = hcfg.and_then(|c| c.ssh_target.as_deref())
                        {
                            match RemoteHostLock::for_ssh(&h, ssh).inspect().await {
                                Ok(leases) => (Some(leases), None),
                                Err(e) => (None, Some(e.to_string())),
                            }
                        } else {
                            (None, None)
                        };
                        entries.push(json!({
                            "host": h,
                            "max_concurrent_sims": max_sims,
                            "remote_lock_enabled": remote_enabled,
                            "local": local,
                            "remote_leases": remote_leases,
                            "remote_error": remote_error,
                        }));
                    }
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&entries)?);
                    } else {
                        for e in &entries {
                            let h = e["host"].as_str().unwrap_or("-");
                            let local = &e["local"];
                            let slots = local["active_crawl_slots"]
                                .as_array()
                                .map(|a| {
                                    a.iter()
                                        .filter_map(Value::as_u64)
                                        .map(|n| n.to_string())
                                        .collect::<Vec<_>>()
                                        .join(",")
                                })
                                .unwrap_or_default();
                            let max_sims = e["max_concurrent_sims"].as_u64().unwrap_or(2);
                            println!(
                                "Host `{h}`: phase={} slots=[{}]/{} upload={} cold_boot={} remote_lock={}",
                                local["phase_state"].as_str().unwrap_or("-"),
                                slots,
                                max_sims,
                                local["upload_state"].as_str().unwrap_or("-"),
                                local["cold_boot_state"].as_str().unwrap_or("-"),
                                e["remote_lock_enabled"].as_bool().unwrap_or(false),
                            );
                            if let Some(locks) = local["locks"].as_array() {
                                for lf in locks {
                                    let active = lf["active_flock"].as_bool().unwrap_or(false);
                                    let stale = lf["stale"].as_bool().unwrap_or(false);
                                    let holder_desc = if let Some(hd) = lf["holder"].as_object() {
                                        format!(
                                            "pid={} host={} op={} phase={}{}",
                                            hd.get("pid").and_then(Value::as_u64).unwrap_or(0),
                                            hd.get("host").and_then(Value::as_str).unwrap_or("-"),
                                            hd.get("op").and_then(Value::as_str).unwrap_or("-"),
                                            hd.get("phase").and_then(Value::as_str).unwrap_or("-"),
                                            hd.get("slot")
                                                .and_then(Value::as_u64)
                                                .map(|s| format!(" slot={s}"))
                                                .unwrap_or_default()
                                        )
                                    } else {
                                        "no metadata".to_string()
                                    };
                                    println!(
                                        "  local  {:<10} active={:<5} stale={:<5} ({holder_desc})",
                                        lf["lock_name"].as_str().unwrap_or("-"),
                                        active,
                                        stale
                                    );
                                }
                            }
                            if let Some(rleases) = e["remote_leases"].as_array() {
                                if rleases.is_empty() {
                                    println!("  remote (idle)");
                                } else {
                                    for rl in rleases {
                                        println!(
                                            "  remote phase={:<9} op={:<12} client={} pid={} lock_id={} expires={}",
                                            rl["phase"].as_str().unwrap_or("-"),
                                            rl["op"].as_str().unwrap_or("-"),
                                            rl["client_host"].as_str().unwrap_or("-"),
                                            rl["pid"].as_u64().unwrap_or(0),
                                            rl["lock_id"].as_str().unwrap_or("-"),
                                            rl["expires_at"].as_str().unwrap_or("-"),
                                        );
                                    }
                                }
                            } else if let Some(err) = e["remote_error"].as_str() {
                                println!("  remote ERROR: {err}");
                            }
                        }
                    }
                }
                LockAction::Break { host, stale_only } => {
                    let host_list = resolve_hosts(host);
                    let mut reports = Vec::with_capacity(host_list.len());
                    for h in host_list {
                        let local = phase_mgr.break_stale_locks(&h)?;
                        let hcfg = cfg.hosts.get(&h);
                        let remote_enabled = hcfg.is_some_and(HostConfig::uses_remote_lock);
                        let (remote_removed, remote_error) = if remote_enabled
                            && let Some(ssh) = hcfg.and_then(|c| c.ssh_target.as_deref())
                        {
                            match RemoteHostLock::for_ssh(&h, ssh)
                                .break_stale(!stale_only)
                                .await
                            {
                                Ok(n) => (Some(n), None),
                                Err(e) => (None, Some(e.to_string())),
                            }
                        } else {
                            (None, None)
                        };
                        reports.push(json!({
                            "host": h,
                            "stale_only": stale_only,
                            "local": local,
                            "remote_removed": remote_removed,
                            "remote_error": remote_error,
                        }));
                    }
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&reports)?);
                    } else {
                        for r in &reports {
                            let h = r["host"].as_str().unwrap_or("-");
                            let cleared = r["local"]["cleared_files"]
                                .as_array()
                                .map(Vec::len)
                                .unwrap_or(0);
                            let skipped = r["local"]["skipped_active_files"]
                                .as_array()
                                .map(Vec::len)
                                .unwrap_or(0);
                            let remote_str = if let Some(n) = r["remote_removed"].as_u64() {
                                format!(
                                    " remote_removed={n}{}",
                                    if stale_only {
                                        " (stale-only)"
                                    } else {
                                        " (force-all)"
                                    }
                                )
                            } else if let Some(err) = r["remote_error"].as_str() {
                                format!(" remote_error={err}")
                            } else {
                                String::new()
                            };
                            println!(
                                "Host `{h}`: local_cleared={cleared} local_active_skipped={skipped}{remote_str}"
                            );
                        }
                    }
                }
            }
        }

        Commands::Ephemeral { action } => {
            let pool = EphemeralSimPool::default_store();
            match action {
                EphemeralAction::Checkout {
                    host,
                    template_udid,
                    owner,
                    ttl_secs,
                    max_clones,
                    boot,
                    kind,
                    pid,
                    reconcile_orphans,
                } => {
                    let hcfg = cfg
                        .hosts
                        .get(&host)
                        .with_context(|| format!("unknown host `{host}` in [hosts.*]"))?;
                    let resolved_template = template_udid
                        .or_else(|| hcfg.ephemeral_template_udid.clone())
                        .with_context(|| {
                            format!(
                                "missing --template-udid and `[hosts.{host}].ephemeral_template_udid` is not set"
                            )
                        })?;
                    let resolved_max = max_clones
                        .or(hcfg.max_ephemeral_clones)
                        .unwrap_or(iosmux_driver_sim::ephemeral::DEFAULT_MAX_CLONES);
                    let resolved_owner =
                        owner.unwrap_or_else(|| LeaseManager::default_owner("iosmux-cli"));
                    let parsed_kind = parse_ephemeral_device_kind(&kind)?;
                    let spec = build_cli_ephemeral_checkout_spec(
                        resolved_template,
                        resolved_owner,
                        ttl_secs,
                        resolved_max,
                        boot,
                        parsed_kind,
                        reconcile_orphans,
                        pid,
                    );

                    let (record, device_cfg) = pool.checkout(&host, hcfg, &spec).await?;
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "record": record,
                                "device": device_cfg,
                            }))?
                        );
                    } else {
                        println!(
                            "[EPHEMERAL] udid={} name={} host={} owner={} expires={} device_id={}",
                            record.clone_udid,
                            record.name,
                            record.host_name,
                            record.owner,
                            record.expires_at.to_rfc3339(),
                            device_cfg.id
                        );
                    }
                }
                EphemeralAction::Checkin {
                    host,
                    udid,
                    owner,
                    force,
                } => {
                    let host_name = match host {
                        Some(h) => h,
                        None => pool
                            .list(None)?
                            .into_iter()
                            .find(|r| r.clone_udid == udid)
                            .map(|r| r.host_name)
                            .with_context(|| {
                                format!(
                                    "ephemeral simulator `{udid}` not found in registry; pass `--host <name>`"
                                )
                            })?,
                    };
                    let hcfg = cfg
                        .hosts
                        .get(&host_name)
                        .with_context(|| format!("unknown host `{host_name}` in [hosts.*]"))?;
                    let expected_owner = if force { None } else { owner.as_deref() };
                    let removed = pool.checkin(hcfg, &udid, expected_owner).await?;
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "ok": true,
                                "removed": removed,
                                "udid": udid,
                                "host": host_name,
                            }))?
                        );
                    } else if removed {
                        println!("[CHECKED IN] {udid} (host={host_name})");
                    } else {
                        println!("No tracked ephemeral simulator `{udid}` found.");
                    }
                }
                EphemeralAction::List { host } => {
                    let records = pool.list(host.as_deref())?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&records)?);
                    } else if records.is_empty() {
                        println!("No active ephemeral simulators.");
                    } else {
                        let now_secs = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs() as i64)
                            .unwrap_or(0);
                        println!(
                            "{:<38} {:<24} {:<12} {:<18} {:<8} {:<10} TEMPLATE",
                            "CLONE_UDID", "NAME", "HOST", "OWNER", "PID", "REMAINING"
                        );
                        for r in &records {
                            let pid_s = r.pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into());
                            let remaining = (r.expires_at.timestamp() - now_secs).max(0);
                            println!(
                                "{:<38} {:<24} {:<12} {:<18} {:<8} {:<10} {}",
                                r.clone_udid,
                                r.name,
                                r.host_name,
                                r.owner,
                                pid_s,
                                format!("{remaining}s"),
                                r.template_udid
                            );
                        }
                    }
                }
                EphemeralAction::Gc {
                    host,
                    reconcile_orphans,
                } => {
                    let host_names: Vec<String> = if let Some(h) = host {
                        if !cfg.hosts.contains_key(&h) {
                            bail!("unknown host `{h}` in [hosts.*]");
                        }
                        vec![h]
                    } else {
                        let mut names: Vec<String> = cfg.hosts.keys().cloned().collect();
                        names.sort();
                        names
                    };
                    let mut reports = Vec::with_capacity(host_names.len());
                    for h in host_names {
                        if let Some(hcfg) = cfg.hosts.get(&h) {
                            reports.push(
                                pool.gc_stale_with_options(&h, hcfg, reconcile_orphans)
                                    .await?,
                            );
                        }
                    }
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&reports)?);
                    } else if reports.is_empty() {
                        println!("No configured hosts to GC.");
                    } else {
                        for r in &reports {
                            println!(
                                "Host `{}`: reaped={} (expired={}, dead_pid={}, orphans={}) remaining_active={} errors={}",
                                r.host_name,
                                r.total_reaped(),
                                r.reaped_expired.len(),
                                r.reaped_dead_pid.len(),
                                r.reaped_orphans.len(),
                                r.remaining_active,
                                r.delete_errors.len()
                            );
                        }
                    }
                }
            }
        }

        Commands::Host { action } => {
            let get_host = |name: &str| -> Result<&HostConfig> {
                cfg.hosts
                    .get(name)
                    .with_context(|| format!("unknown host `{name}` in [hosts.*]"))
            };
            match action {
                HostAction::List => {
                    let mut names: Vec<&String> = cfg.hosts.keys().collect();
                    names.sort();
                    if cli.json {
                        let items: Vec<Value> = names
                            .iter()
                            .filter_map(|n| {
                                cfg.hosts.get(*n).map(|h| {
                                    json!({
                                        "host_id": n,
                                        "provider": h.provider,
                                        "transport": h.transport,
                                        "ssh_target": h.ssh_target,
                                        "provider_ssh_target": h.provider_ssh_target,
                                        "vmid": h.vmid,
                                        "vm_name": h.vm_name,
                                        "qmp_socket": h.qmp_socket,
                                        "memory_budget_gb": h.memory_budget_gb,
                                        "enforce_two_phase": h.enforce_two_phase,
                                    })
                                })
                            })
                            .collect();
                        println!("{}", serde_json::to_string_pretty(&items)?);
                    } else if names.is_empty() {
                        println!("No [hosts.*] configured.");
                    } else {
                        println!(
                            "{:<16} {:<10} {:<8} {:<18} {:<6} 2-PHASE",
                            "HOST", "PROVIDER", "TRANS", "SSH_TARGET", "RAM"
                        );
                        for n in names {
                            if let Some(h) = cfg.hosts.get(n) {
                                println!(
                                    "{:<16} {:<10} {:<8} {:<18} {:<6} {}",
                                    n,
                                    format!("{:?}", h.provider).to_ascii_lowercase(),
                                    format!("{:?}", h.transport).to_ascii_lowercase(),
                                    h.ssh_target.as_deref().unwrap_or("-"),
                                    format!("{}GB", h.memory_budget_gb),
                                    h.enforce_two_phase
                                );
                            }
                        }
                    }
                }
                HostAction::Status { host } => {
                    let mut target_names: Vec<String> = match host {
                        Some(h) => {
                            let _ = get_host(&h)?;
                            vec![h]
                        }
                        None => {
                            let mut ns: Vec<String> = cfg.hosts.keys().cloned().collect();
                            ns.sort();
                            ns
                        }
                    };
                    let mut join_set = JoinSet::new();
                    for name in target_names.drain(..) {
                        if let Some(hcfg) = cfg.hosts.get(&name).cloned() {
                            join_set.spawn(async move {
                                let prov = build_host_provider(&name, &hcfg);
                                prov.status().await
                            });
                        }
                    }
                    let mut reports = Vec::new();
                    while let Some(res) = join_set.join_next().await {
                        reports.push(res.context("host status task panicked")??);
                    }
                    reports.sort_by(|a, b| a.host_id.cmp(&b.host_id));
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&reports)?);
                    } else if reports.is_empty() {
                        println!("No [hosts.*] configured.");
                    } else {
                        for r in &reports {
                            let ssh_str = match r.ssh_ready {
                                Some(true) => "ssh=ok",
                                Some(false) => "ssh=down",
                                None => "ssh=n/a",
                            };
                            let icon = match r.state {
                                HostState::Running => "OK",
                                HostState::Paused => "PAUSED",
                                HostState::Stopped => "STOPPED",
                                HostState::Unknown => "UNKNOWN",
                            };
                            println!(
                                "[{icon:<7}] {:<14} ({:?}, {ssh_str}, {}ms) — {}",
                                r.host_id, r.provider, r.latency_ms, r.detail
                            );
                        }
                    }
                }
                HostAction::Up { host, no_wait } => {
                    let prov = build_host_provider(&host, get_host(&host)?);
                    let res = prov.up(!no_wait).await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!(
                            "[OK] {} {} ({}ms): {}",
                            res.host_id, res.action, res.elapsed_ms, res.detail
                        );
                    }
                }
                HostAction::Park { host } => {
                    let prov = build_host_provider(&host, get_host(&host)?);
                    let res = prov.park().await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!(
                            "[OK] {} {} ({}ms): {}",
                            res.host_id, res.action, res.elapsed_ms, res.detail
                        );
                    }
                }
                HostAction::Stop { host, force } => {
                    let prov = build_host_provider(&host, get_host(&host)?);
                    let res = prov.stop(force).await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!(
                            "[OK] {} {} ({}ms): {}",
                            res.host_id, res.action, res.elapsed_ms, res.detail
                        );
                    }
                }
                HostAction::Snapshot { host, name } => {
                    let prov = build_host_provider(&host, get_host(&host)?);
                    let res = prov.snapshot(&name).await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!(
                            "[OK] {} {} ({}ms): {}",
                            res.host_id, res.action, res.elapsed_ms, res.detail
                        );
                    }
                }
                HostAction::Rollback { host, name } => {
                    let prov = build_host_provider(&host, get_host(&host)?);
                    let res = prov.rollback(&name).await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!(
                            "[OK] {} {} ({}ms): {}",
                            res.host_id, res.action, res.elapsed_ms, res.detail
                        );
                    }
                }
                HostAction::Clone { host, new_id } => {
                    let prov = build_host_provider(&host, get_host(&host)?);
                    let res = prov.clone_from_template(&new_id).await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!(
                            "[OK] {} {} ({}ms): {}",
                            res.host_id, res.action, res.elapsed_ms, res.detail
                        );
                    }
                }
                HostAction::Destroy { host, yes } => {
                    if !yes {
                        bail!("refusing to destroy host `{host}` without `--yes`");
                    }
                    let prov = build_host_provider(&host, get_host(&host)?);
                    let res = prov.destroy().await?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&res)?);
                    } else {
                        println!(
                            "[OK] {} {} ({}ms): {}",
                            res.host_id, res.action, res.elapsed_ms, res.detail
                        );
                    }
                }
            }
        }

        Commands::Lease { action } => {
            let mgr = LeaseManager::default_store();
            match action {
                LeaseAction::List => {
                    let leases = mgr.list()?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&leases)?);
                    } else if leases.is_empty() {
                        println!("No active device leases.");
                    } else {
                        println!(
                            "{:<18} {:<14} {:<18} {:<8} {:<14} {:<6} {:<10} {:<20} NOTE",
                            "LEASE_ID",
                            "DEVICE",
                            "OWNER",
                            "PID",
                            "HOST",
                            "TOKEN",
                            "REMAINING",
                            "HEARTBEAT"
                        );
                        for l in &leases {
                            let pid_s = l.pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into());
                            let host_s = l.host.as_deref().unwrap_or("-");
                            let hb_s = l
                                .last_heartbeat_at
                                .map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string())
                                .unwrap_or_else(|| "-".into());
                            println!(
                                "{:<18} {:<14} {:<18} {:<8} {:<14} {:<6} {:<10} {:<20} {}",
                                l.lease_id,
                                l.device_id,
                                l.owner,
                                pid_s,
                                host_s,
                                l.fencing_token,
                                format!("{}s", l.remaining_secs_now()),
                                hb_s,
                                l.note.as_deref().unwrap_or("-")
                            );
                        }
                    }
                }
                LeaseAction::Acquire {
                    device,
                    driver,
                    kind,
                    owner,
                    ttl,
                    wait_secs,
                    pid,
                    note,
                } => {
                    let lease = if let Some(dev_id) = device {
                        if !cfg.devices.iter().any(|d| d.id == dev_id) {
                            bail!("unknown device `{dev_id}` in config");
                        }
                        if let Some(wait) = wait_secs {
                            mgr.acquire_wait_with_pid(&dev_id, &owner, ttl, note, wait, pid)
                                .await?
                        } else {
                            mgr.acquire_with_pid(&dev_id, &owner, ttl, note, pid)?
                        }
                    } else if let Some(wait) = wait_secs {
                        let candidates: Vec<String> = cfg
                            .devices
                            .iter()
                            .filter(|d| d.enabled)
                            .filter(|d| {
                                driver
                                    .as_deref()
                                    .is_none_or(|f| d.driver.eq_ignore_ascii_case(f))
                            })
                            .filter(|d| {
                                kind.as_deref().is_none_or(|k| {
                                    let ks = format!("{:?}", d.kind).to_ascii_lowercase();
                                    ks.contains(&k.to_ascii_lowercase())
                                })
                            })
                            .map(|d| d.id.clone())
                            .collect();
                        mgr.acquire_matching_wait_with_pid(
                            &candidates,
                            &owner,
                            ttl,
                            note,
                            wait,
                            pid,
                        )
                        .await?
                    } else {
                        mgr.acquire_matching_with_pid(
                            &cfg.devices,
                            driver.as_deref(),
                            kind.as_deref(),
                            &owner,
                            ttl,
                            note,
                            pid,
                        )?
                    };
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&lease)?);
                    } else {
                        let pid_s = lease
                            .pid
                            .map(|p| p.to_string())
                            .unwrap_or_else(|| "-".into());
                        println!(
                            "[LEASED] {} -> device={} owner={} pid={} token={} expires={}",
                            lease.lease_id,
                            lease.device_id,
                            lease.owner,
                            pid_s,
                            lease.fencing_token,
                            lease.expires_at
                        );
                    }
                }
                LeaseAction::Renew { target, owner, ttl } => {
                    let lease = mgr.renew(&target, owner.as_deref(), ttl)?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&lease)?);
                    } else {
                        println!(
                            "[RENEWED] {} -> device={} expires={}",
                            lease.lease_id, lease.device_id, lease.expires_at
                        );
                    }
                }
                LeaseAction::Release {
                    target,
                    owner,
                    force,
                } => {
                    let lease = mgr.release(&target, owner.as_deref(), force)?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&lease)?);
                    } else {
                        println!(
                            "[RELEASED] {} (device={}, owner={})",
                            lease.lease_id, lease.device_id, lease.owner
                        );
                    }
                }
                LeaseAction::Prune => {
                    let n = mgr.prune()?;
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&json!({ "pruned": n }))?);
                    } else {
                        println!("Pruned {n} expired lease(s).");
                    }
                }
            }
        }

        Commands::Artifact { action } => match action {
            ArtifactAction::Inspect { path } => {
                let rep = inspect_artifact_for_lanes(&path)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    println!(
                        "Artifact: {} (format={}, bundle_id={})",
                        rep.path,
                        rep.format,
                        rep.bundle_id.as_deref().unwrap_or("-")
                    );
                    if let Some(ref m) = rep.macho {
                        println!(
                            "Mach-O: archs={:?} fat={} platform={:?} encrypted={:?}",
                            m.architectures, m.is_fat, m.platform, m.encrypted
                        );
                    }
                    for lane in &rep.lanes {
                        let tag = if lane.compatible { "OK  " } else { "NO  " };
                        println!("  [{tag}] {:<8} — {}", lane.lane, lane.reason);
                        if let Some(ref hint) = lane.suggested_action {
                            println!("           hint: {hint}");
                        }
                    }
                }
            }
            ArtifactAction::Pack { app_dir, out_ipa } => {
                let packed = pack_app_to_ipa(&app_dir, &out_ipa).await?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(
                            &json!({ "ipa": packed.display().to_string() })
                        )?
                    );
                } else {
                    println!("[OK] packed {}", packed.display());
                }
            }
            ArtifactAction::Unpack { ipa, out_dir } => {
                let app = unpack_ipa_to_app(&ipa, &out_dir).await?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({ "app": app.display().to_string() }))?
                    );
                } else {
                    println!("[OK] unpacked {}", app.display());
                }
            }
            ArtifactAction::Resign {
                input,
                output,
                p12,
                p12_password_env,
                mobileprovision,
                bundle_id,
                bundle_name,
                codesign_identity,
                zsign_bin,
            } => {
                let p12_password = p12_password_env.map(|key| std::env::var(&key).unwrap_or(key));
                let res = resign_artifact(&ResignOptions {
                    input_path: input,
                    output_path: output,
                    p12_path: p12,
                    p12_password,
                    mobileprovision_path: mobileprovision,
                    bundle_id_override: bundle_id,
                    bundle_name_override: bundle_name,
                    codesign_identity,
                    zsign_bin,
                })
                .await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                } else {
                    println!("[OK] resigned via {} -> {}", res.tool, res.output_path);
                }
            }
        },

        Commands::Farm { action } => {
            let print_farm = |res: iosmux_farm::FarmCommandResult| -> Result<()> {
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                } else {
                    let tag = if res.ok { "OK" } else { "ERR" };
                    println!("[{tag}] {} ({}ms)", res.tool, res.elapsed_ms);
                    if !res.stdout.is_empty() {
                        println!("{}", res.stdout);
                    }
                    if !res.stderr.is_empty() {
                        eprintln!("{}", res.stderr);
                    }
                }
                Ok(())
            };
            match action {
                FarmAction::Usbip { action } => {
                    let res = match action {
                        UsbipAction::ListLocal => usbip_list_local().await?,
                        UsbipAction::ListRemote { host } => usbip_list_remote(&host).await?,
                        UsbipAction::Ports => usbip_ports().await?,
                        UsbipAction::Bind { busid } => usbip_bind(&busid).await?,
                        UsbipAction::Attach { host, busid } => usbip_attach(&host, &busid).await?,
                        UsbipAction::Detach { port } => usbip_detach(port).await?,
                    };
                    print_farm(res)?;
                }
                FarmAction::Uhubctl { ssh_host, action } => {
                    let res = match action {
                        UhubctlAction::List => uhubctl_list(ssh_host.as_deref()).await?,
                        UhubctlAction::Cycle {
                            location,
                            port,
                            delay,
                        } => {
                            uhubctl_power_action(
                                ssh_host.as_deref(),
                                &location,
                                port,
                                "cycle",
                                delay,
                            )
                            .await?
                        }
                        UhubctlAction::Off { location, port } => {
                            uhubctl_power_action(ssh_host.as_deref(), &location, port, "off", 0)
                                .await?
                        }
                        UhubctlAction::On { location, port } => {
                            uhubctl_power_action(ssh_host.as_deref(), &location, port, "on", 0)
                                .await?
                        }
                    };
                    print_farm(res)?;
                }
                FarmAction::Netmuxd {
                    host,
                    port,
                    disable_unix,
                } => {
                    let args = netmuxd_command(&host, port, disable_unix);
                    let cmd_str = format!("netmuxd {}", args.join(" "));
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(
                                &json!({ "command": cmd_str, "args": args })
                            )?
                        );
                    } else {
                        println!("{cmd_str}");
                    }
                }
                FarmAction::Pmd3 { bin, action } => {
                    let res = match action {
                        Pmd3Action::List => pmd3_list_devices(bin.as_deref()).await?,
                        Pmd3Action::MountDdi { udid } => {
                            pmd3_mount_ddi(bin.as_deref(), udid.as_deref()).await?
                        }
                        Pmd3Action::Crashes { udid, out_dir } => {
                            pmd3_pull_crashes(bin.as_deref(), udid.as_deref(), &out_dir).await?
                        }
                        Pmd3Action::Recovery => pmd3_detect_recovery(bin.as_deref()).await?,
                    };
                    print_farm(res)?;
                }
                FarmAction::Devicectl { host, action } => {
                    let ssh_target = host
                        .as_deref()
                        .and_then(|h| cfg.hosts.get(h).and_then(|hc| hc.ssh_target.as_deref()))
                        .or(host.as_deref());
                    let res = match action {
                        DevicectlAction::List => devicectl_list_devices(ssh_target).await?,
                        DevicectlAction::Install { device, app } => {
                            devicectl_install_app(ssh_target, &device, &app).await?
                        }
                        DevicectlAction::Launch { device, bundle_id } => {
                            devicectl_launch_app(ssh_target, &device, &bundle_id).await?
                        }
                    };
                    print_farm(res)?;
                }
                FarmAction::Wda { endpoint, action } => {
                    let client = WdaClient::from_endpoint(&endpoint)?;
                    match action {
                        WdaAction::Status => {
                            let val = client.status().await?;
                            println!("{}", serde_json::to_string_pretty(&val)?);
                        }
                        WdaAction::Tap { x, y } => {
                            let val = client.tap(x, y).await?;
                            println!("{}", serde_json::to_string_pretty(&val)?);
                        }
                        WdaAction::Home => {
                            let val = client.home().await?;
                            println!("{}", serde_json::to_string_pretty(&val)?);
                        }
                        WdaAction::Source => {
                            let val = client.source_json().await?;
                            println!("{}", serde_json::to_string_pretty(&val)?);
                        }
                        WdaAction::Screenshot { out } => {
                            let bytes = client.screenshot_png(&out).await?;
                            if cli.json {
                                println!(
                                    "{}",
                                    serde_json::to_string_pretty(
                                        &json!({ "path": out.display().to_string(), "bytes": bytes })
                                    )?
                                );
                            } else {
                                println!(
                                    "[OK] WDA screenshot saved to {} ({bytes} bytes)",
                                    out.display()
                                );
                            }
                        }
                    }
                }
                FarmAction::Idb { host, action } => {
                    let ssh_target = host
                        .as_deref()
                        .and_then(|h| cfg.hosts.get(h).and_then(|hc| hc.ssh_target.as_deref()))
                        .or(host.as_deref());
                    let res = match action {
                        IdbAction::List => idb_list_targets(ssh_target).await?,
                        IdbAction::Tap { udid, x, y } => idb_tap(ssh_target, &udid, x, y).await?,
                    };
                    print_farm(res)?;
                }
                FarmAction::GoIos { bin, action } => match action {
                    GoIosAction::List => print_farm(go_ios_list(bin.as_deref()).await?)?,
                    GoIosAction::Launch { bundle_id, udid } => {
                        print_farm(
                            go_ios_launch(bin.as_deref(), udid.as_deref(), &bundle_id).await?,
                        )?;
                    }
                    GoIosAction::Location { lat, lon, udid } => {
                        print_farm(
                            go_ios_set_location(bin.as_deref(), udid.as_deref(), lat, lon).await?,
                        )?;
                    }
                    GoIosAction::TunnelCmd => {
                        let cmd = go_ios_tunnel_command(bin.as_deref());
                        if cli.json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&json!({ "command": cmd }))?
                            );
                        } else {
                            println!("{}", cmd.join(" "));
                        }
                    }
                },
                FarmAction::MaestroRunner {
                    flow,
                    udid,
                    platform,
                    bin,
                    host,
                } => {
                    let res = maestro_runner_exec_on(
                        host.as_deref(),
                        bin.as_deref(),
                        &flow,
                        udid.as_deref(),
                        platform.as_deref(),
                    )
                    .await?;
                    print_farm(res)?;
                }
                FarmAction::Reloc {
                    action,
                    lat,
                    lon,
                    device,
                } => {
                    let url = reloc_url_scheme(&action, lat, lon);
                    if let Some(dev_id) = device.as_deref() {
                        let (cfg, _) = load_config(cli.config.as_deref())?;
                        let dev = cfg
                            .devices
                            .iter()
                            .find(|d| d.id == dev_id)
                            .with_context(|| format!("unknown device `{dev_id}`"))?;
                        let drv = build_driver(dev, &cfg)?;
                        drv.open_url(&url).await?;
                        if cli.json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&json!({
                                    "ok": true,
                                    "device": dev_id,
                                    "url": url,
                                }))?
                            );
                        } else {
                            println!("dispatched {url} -> {dev_id}");
                        }
                    } else if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "url": url,
                                "note": "Reloc is an on-device iOS app; pass --device <id> to dispatch via open_url",
                            }))?
                        );
                    } else {
                        println!("{url}");
                    }
                }
            }
        }

        Commands::Proxy { action } => match action {
            ProxyAction::Start {
                lane,
                port,
                listen_host,
                rules,
                mock_url,
                mock_status,
                mock_body,
                mock_delay_ms,
                record,
            } => {
                let mut rule_list = match rules {
                    Some(p) => load_mock_rules_file(&p)?,
                    None => Vec::new(),
                };
                if let Some(pat) = mock_url {
                    rule_list.push(ProxyMockRule {
                        url_pattern: pat,
                        method: None,
                        status: mock_status,
                        headers: Default::default(),
                        body: mock_body,
                        delay_ms: mock_delay_ms,
                    });
                }
                let sess = start_proxy_sidecar(&ProxyStartSpec {
                    lane,
                    port,
                    listen_host: Some(listen_host),
                    rules: rule_list,
                    record_flows_path: record,
                    mitmdump_bin: None,
                })
                .await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&sess)?);
                } else {
                    println!(
                        "[OK] proxy `{}` listening on {}:{} (pid={}, rules={})",
                        sess.lane, sess.host, sess.port, sess.pid, sess.rules_count
                    );
                }
            }
            ProxyAction::Stop { lane } => {
                let stopped = stop_proxy_sidecar(&lane)?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({ "lane": lane, "stopped": stopped }))?
                    );
                } else if stopped {
                    println!("[OK] stopped proxy `{lane}`");
                } else {
                    println!("No proxy running for `{lane}`.");
                }
            }
            ProxyAction::Status => {
                let list = list_proxy_sidecars()?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&list)?);
                } else if list.is_empty() {
                    println!("No proxy sidecars registered.");
                } else {
                    for s in &list {
                        let st = if s.alive { "RUNNING" } else { "DEAD   " };
                        println!(
                            "[{st}] {:<14} {}:{} pid={} rules={} addon={}",
                            s.lane, s.host, s.port, s.pid, s.rules_count, s.addon_path
                        );
                    }
                }
            }
        },

        Commands::Maestro { action } => match action {
            MaestroAction::Import { input_yaml, out } => {
                let raw = std::fs::read_to_string(&input_yaml)?;
                let name = input_yaml
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("maestro-flow");
                let spec = import_maestro_yaml(name, &raw)?;
                let toml_out = render_flow_toml(&spec)?;
                if let Some(p) = out {
                    std::fs::write(&p, &toml_out)?;
                    println!(
                        "[OK] imported {} step(s) -> {}",
                        spec.steps.len(),
                        p.display()
                    );
                } else if cli.json {
                    println!("{}", serde_json::to_string_pretty(&spec)?);
                } else {
                    print!("{toml_out}");
                }
            }
            MaestroAction::Export { input_flow, out } => {
                let spec = load_flow_file(&input_flow)?;
                let yaml_out = export_maestro_yaml(&spec);
                if let Some(p) = out {
                    std::fs::write(&p, &yaml_out)?;
                    println!(
                        "[OK] exported {} step(s) -> {}",
                        spec.steps.len(),
                        p.display()
                    );
                } else {
                    print!("{yaml_out}");
                }
            }
        },

        Commands::Simbox { bin, action } => {
            let res = match action {
                SimboxAction::Status => simbox_status(bin.as_deref()).await?,
                SimboxAction::Doctor { profile } => {
                    simbox_doctor(bin.as_deref(), profile.as_deref(), cli.json).await?
                }
                SimboxAction::Setup {
                    device,
                    dry_run,
                    dev,
                    yes,
                } => simbox_setup(bin.as_deref(), &device, dry_run, dev, yes).await?,
                SimboxAction::Start {
                    device,
                    timeout,
                    ignore_load_limit,
                } => simbox_start(bin.as_deref(), &device, timeout, ignore_load_limit).await?,
                SimboxAction::Stop { device } => simbox_stop(bin.as_deref(), &device).await?,
                SimboxAction::Snap { dir, out } => simbox_snap(bin.as_deref(), &dir, &out).await?,
                SimboxAction::Fork { world, out } => {
                    simbox_fork(bin.as_deref(), &world, &out).await?
                }
                SimboxAction::Verify { spec, world } => {
                    simbox_verify(bin.as_deref(), &spec, &world).await?
                }
                SimboxAction::Diff { world_a, world_b } => {
                    simbox_diff(bin.as_deref(), &world_a, &world_b).await?
                }
                SimboxAction::Raw {
                    ignore_load_limit,
                    args,
                } => simbox_exec(bin.as_deref(), &args, ignore_load_limit, Some(300)).await?,
            };
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                if !res.stdout.trim().is_empty() {
                    print!("{}", res.stdout);
                }
                if !res.stderr.trim().is_empty() {
                    eprint!("{}", res.stderr);
                }
                if !res.ok {
                    bail!("{} exited with code {}", res.command, res.exit_code);
                }
            }
        }

        Commands::Runtime { binary, action } => {
            let dcfg = DeviceConfig {
                id: "x86sim-runtime".into(),
                driver: "x86sim".into(),
                kind: iosmux_core::DeviceKind::X86Sim,
                enabled: true,
                host: None,
                udid: None,
                pixel_density: 2,
                agent_device_cmd: None,
                sim_backend: Default::default(),
                split_view_detail_x_ratio: 0.34,
                split_view_min_diff: 0.65,
                timeout_secs: 90,
                stream_port: None,
                binary: binary.or_else(|| {
                    cfg.devices
                        .iter()
                        .find(|d| d.driver == "x86sim")
                        .and_then(|d| d.binary.clone())
                }),
                park_mode: Default::default(),
                fidelity: Default::default(),
                simfb_max_inflight: 1,
                darling_rpc_spin: 256,
                simfb_surface_lock: false,
                simfb_copy_threads: 4,
                io_boot_max: "400M".into(),
                max_uptime_secs: 82800,
                darling_max_mem_mb: 256,
                x86sim_pool: None,
                x86sim_pool_needs: Vec::new(),
                x86sim_features_preset: None,
                ignore_load_limit: false,
                disable_shared_jitcache_autosave: None,
                qmp_socket: None,
                vphone_cli: None,
                pregrant_tcc: true,
                park_with_qmp_stop: true,
                agent_iphone_cmd: None,
                agent_iphone_socket: None,
                agent_iphone_runtime_dir: None,
                bridge_control_lock: false,
                device_ip: None,
                prefer_zero_wda_ios27: true,
                fleet_url: None,
                fleet_id: None,
                fleet_token: None,
                fleet_token_env: None,
                fleet_owner: None,
                fleet_bundle_id: None,
                fleet_ttl_secs: 300,
                fleet_prefer_tier: None,
                fleet_allow_insecure_http: false,
            };
            let drv = X86SimDriver::new(dcfg);
            let val = match action {
                RuntimeAction::List { platform } => drv.runtime_list(Some(&platform)).await?,
                RuntimeAction::Fetch { build } => drv.runtime_fetch(&build).await?,
            };
            println!("{}", serde_json::to_string_pretty(&val)?);
        }

        Commands::Pair {
            watch,
            phone,
            binary,
        } => {
            let dcfg = DeviceConfig {
                id: "x86sim-pair".into(),
                driver: "x86sim".into(),
                kind: iosmux_core::DeviceKind::X86SimWatch,
                enabled: true,
                host: None,
                udid: Some(watch.clone()),
                pixel_density: 2,
                agent_device_cmd: None,
                sim_backend: Default::default(),
                split_view_detail_x_ratio: 0.34,
                split_view_min_diff: 0.65,
                timeout_secs: 90,
                stream_port: None,
                binary,
                park_mode: Default::default(),
                fidelity: Default::default(),
                simfb_max_inflight: 1,
                darling_rpc_spin: 256,
                simfb_surface_lock: false,
                simfb_copy_threads: 4,
                io_boot_max: "400M".into(),
                max_uptime_secs: 82800,
                darling_max_mem_mb: 256,
                x86sim_pool: None,
                x86sim_pool_needs: Vec::new(),
                x86sim_features_preset: None,
                ignore_load_limit: true,
                disable_shared_jitcache_autosave: None,
                qmp_socket: None,
                vphone_cli: None,
                pregrant_tcc: true,
                park_with_qmp_stop: true,
                agent_iphone_cmd: None,
                agent_iphone_socket: None,
                agent_iphone_runtime_dir: None,
                bridge_control_lock: false,
                device_ip: None,
                prefer_zero_wda_ios27: true,
                fleet_url: None,
                fleet_id: None,
                fleet_token: None,
                fleet_token_env: None,
                fleet_owner: None,
                fleet_bundle_id: None,
                fleet_ttl_secs: 300,
                fleet_prefer_tier: None,
                fleet_allow_insecure_http: false,
            };
            let drv = X86SimDriver::new(dcfg);
            let val = drv.pair_watch(&watch, &phone).await?;
            println!("{}", serde_json::to_string_pretty(&val)?);
        }

        Commands::Xtool { bin, cwd, action } => {
            let args = match action {
                XtoolAction::Status => vec!["--version".to_string()],
                XtoolAction::Raw { args } => args,
            };
            let res = run_xtool(bin.as_deref(), &args, cwd.as_deref(), Some(300)).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                if !res.stdout.trim().is_empty() {
                    print!("{}", res.stdout);
                }
                if !res.stderr.trim().is_empty() {
                    eprint!("{}", res.stderr);
                }
                if !res.ok {
                    bail!("{} exited with code {}", res.command, res.exit_code);
                }
            }
        }

        Commands::Preview {
            run,
            background,
            log,
            ssh,
            timeout,
            action,
        } => {
            let (backend, cmd, url, cwd) = match action {
                PreviewAction::Peek { action, dir, args } => (
                    "peek",
                    build_peek_command(&action, dir.as_deref(), &args),
                    None,
                    None,
                ),
                PreviewAction::Simless { action, dir, args } => (
                    "simless",
                    build_simless_command(&action, &args),
                    None,
                    dir.map(PathBuf::from),
                ),
                PreviewAction::XcodeMcp {
                    file,
                    device,
                    variant,
                    out,
                    bin,
                    dir,
                    args,
                } => (
                    "xcode-mcp",
                    build_xcode_mcp_preview_command(
                        file.as_deref(),
                        device.as_deref(),
                        variant.as_deref(),
                        out.as_deref(),
                        bin.as_deref(),
                        &args,
                    ),
                    None,
                    dir.map(PathBuf::from),
                ),
                PreviewAction::Prefire { action, dir, args } => (
                    "prefire",
                    build_prefire_command(&action, &args),
                    None,
                    dir.map(PathBuf::from),
                ),
                PreviewAction::ServeSim { port, udid } => (
                    "serve-sim",
                    build_serve_sim_command(port, udid.as_deref()),
                    Some(format!("http://127.0.0.1:{port}")),
                    None,
                ),
                PreviewAction::Tapflow { port } => (
                    "tapflow",
                    build_tapflow_command(port),
                    Some(format!("http://127.0.0.1:{port}")),
                    None,
                ),
                PreviewAction::Hub { port } => (
                    "x86sim-hub",
                    vec![
                        "x86sim".into(),
                        "serve".into(),
                        "run".into(),
                        "--listen".into(),
                        format!("127.0.0.1:{port}"),
                    ],
                    Some(format!("http://127.0.0.1:{port}/")),
                    None,
                ),
            };
            if background {
                let info = spawn_background_command(
                    backend,
                    &cmd,
                    url.clone(),
                    log.as_deref(),
                    cwd.as_deref(),
                    ssh.as_deref(),
                )?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&info)?);
                } else {
                    println!("started: {backend} (pid={})", info.pid);
                    if let Some(u) = &info.url {
                        println!("url:     {u}");
                    }
                    println!("log:     {}", info.log_path);
                    println!("command: {}", info.command.join(" "));
                }
            } else if run {
                let res = run_command_vec(&cmd, cwd.as_deref(), ssh.as_deref(), timeout).await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                } else {
                    if !res.stdout.is_empty() {
                        print!("{}", res.stdout);
                    }
                    if !res.stderr.is_empty() {
                        eprint!("{}", res.stderr);
                    }
                }
                if !res.ok {
                    std::process::exit(res.exit_code.max(1));
                }
            } else if cli.json {
                let (tier, tier_note) = preview_tier_info(backend);
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "backend": backend,
                        "tier": tier,
                        "tier_note": tier_note,
                        "command": cmd,
                        "url": url,
                        "cwd": cwd.as_ref().map(|p| p.display().to_string()),
                        "ssh_host": ssh,
                    }))?
                );
            } else {
                let (tier, tier_note) = preview_tier_info(backend);
                println!("backend: {backend} ({tier}: {tier_note})");
                if let Some(u) = url {
                    println!("url:     {u}");
                }
                if let Some(d) = &cwd {
                    println!("cwd:     {}", d.display());
                }
                if let Some(h) = ssh {
                    println!("ssh:     {h}");
                }
                println!("command: {}", cmd.join(" "));
            }
        }

        Commands::Webkit {
            listen_port,
            inspector_start,
            inspector_end,
            udid,
            run,
            log,
            ssh,
            probe,
        } => {
            let cmd = build_webkit_proxy_command(
                listen_port,
                inspector_start,
                inspector_end,
                udid.as_deref(),
            );
            let index_url = format!("http://127.0.0.1:{listen_port}/json");
            let spawned = if run {
                let info = spawn_background_command(
                    "webkit",
                    &cmd,
                    Some(index_url.clone()),
                    log.as_deref(),
                    None,
                    ssh.as_deref(),
                )?;
                if probe && ssh.is_none() {
                    tokio::time::sleep(Duration::from_millis(1200)).await;
                }
                Some(info)
            } else {
                None
            };
            let probed = if probe && ssh.is_none() {
                match probe_http_get_text(listen_port, "/json", 5).await {
                    Ok(body) => Some(serde_json::from_str::<Value>(&body).unwrap_or(json!(body))),
                    Err(e) => Some(json!({ "error": e.to_string() })),
                }
            } else {
                None
            };
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "command": cmd,
                        "devtools_index_url": index_url,
                        "spawned": spawned,
                        "devices": probed,
                    }))?
                );
            } else {
                if let Some(info) = &spawned {
                    println!("started: ios_webkit_debug_proxy (pid={})", info.pid);
                    println!("log:     {}", info.log_path);
                }
                println!("devtools_index: {index_url}");
                println!("command:        {}", cmd.join(" "));
                if let Some(devs) = &probed {
                    println!("devices:        {}", serde_json::to_string_pretty(devs)?);
                }
            }
        }

        Commands::Argent { bin, cwd, args } => {
            let effective = if args.is_empty() {
                vec!["--version".to_string()]
            } else {
                args
            };
            let res = run_argent(bin.as_deref(), &effective, cwd.as_deref(), Some(120)).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                if !res.stdout.is_empty() {
                    print!("{}", res.stdout);
                }
                if !res.stderr.is_empty() {
                    eprint!("{}", res.stderr);
                }
            }
            if !res.ok {
                std::process::exit(res.exit_code.max(1));
            }
        }

        Commands::Ecosystem => {
            let rep = probe_ecosystem_multi_host(&cfg.hosts).await;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "iosmux ecosystem probe: {}/{} local | {}/{} available across hosts ({})\n",
                    rep.installed_count,
                    rep.total,
                    rep.available_anywhere_count,
                    rep.total,
                    rep.probed_hosts.join(", ")
                );
                for t in &rep.tools {
                    let badge = if t.installed {
                        "OK  "
                    } else if !t.remote_paths.is_empty() {
                        "REM "
                    } else {
                        "MISS"
                    };
                    let mut loc_parts = Vec::new();
                    if let Some(p) = t.resolved_path.as_deref() {
                        loc_parts.push(p.to_string());
                    }
                    for (host, rpath) in &t.remote_paths {
                        loc_parts.push(format!("[{host}: {rpath}]"));
                    }
                    let loc = if loc_parts.is_empty() {
                        t.spec.install_hint.clone()
                    } else {
                        loc_parts.join("  ")
                    };
                    println!(
                        "[{badge}] {:<24} ({:<22}) -> {}",
                        t.spec.id,
                        format!("{:?}", t.spec.category),
                        loc
                    );
                }
            }
        }

        Commands::Service { action } => match action {
            ServiceAction::Start {
                backend,
                id,
                device,
                port,
                remote_port,
                udid,
                dir,
                ssh,
                no_tunnel,
                log,
                args,
            } => {
                let parsed_backend = ServiceBackend::parse_str(&backend).with_context(|| {
                    format!(
                        "unknown service backend `{backend}` (use serve-sim|tapflow|peek|webkit|x86sim-hub)"
                    )
                })?;
                let mut resolved_ssh = ssh;
                let mut resolved_udid = udid;
                let mut resolved_port = port;
                if let Some(dev_id) = device.as_deref()
                    && let Some(dcfg) = cfg.devices.iter().find(|d| d.id == dev_id)
                {
                    if resolved_udid.is_none() {
                        resolved_udid = dcfg.udid.clone();
                    }
                    if resolved_port.is_none() {
                        resolved_port = dcfg.stream_port;
                    }
                    if resolved_ssh.is_none()
                        && let Some(ref hname) = dcfg.host
                        && let Some(hcfg) = cfg.hosts.get(hname)
                        && hcfg.transport == HostTransport::Ssh
                    {
                        resolved_ssh = hcfg.ssh_target.clone();
                    }
                }
                let spec = ServiceStartSpec {
                    backend: parsed_backend,
                    id,
                    port: resolved_port,
                    remote_port,
                    udid: resolved_udid,
                    project_dir: dir,
                    ssh_host: resolved_ssh,
                    extra_args: args,
                    log_path: log,
                    no_tunnel,
                };
                let svc = start_managed_service(None, &spec).await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&svc)?);
                } else {
                    println!(
                        "Started service `{}` ({}) pid={}{}",
                        svc.id,
                        svc.backend.as_str(),
                        svc.pid,
                        svc.tunnel_pid
                            .map(|tp| format!(" tunnel_pid={tp}"))
                            .unwrap_or_default()
                    );
                    if let Some(ref url) = svc.url {
                        println!("  URL: {url}");
                    }
                    println!("  Log: {}", svc.log_path);
                }
            }
            ServiceAction::List { prune } => {
                let items = list_managed_services(None, prune)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&items)?);
                } else if items.is_empty() {
                    println!("No managed services registered.");
                } else {
                    for s in &items {
                        let status = if s.alive { "UP  " } else { "DEAD" };
                        let loc = s.ssh_host.as_deref().unwrap_or("local");
                        let tunnel = s
                            .tunnel_pid
                            .map(|tp| format!(" tunnel={tp}"))
                            .unwrap_or_default();
                        println!(
                            "[{status}] {:<20} {:<10} host={:<8} pid={}{} url={}",
                            s.id,
                            s.backend.as_str(),
                            loc,
                            s.pid,
                            tunnel,
                            s.url.as_deref().unwrap_or("-")
                        );
                    }
                }
            }
            ServiceAction::Stop { id } => {
                let stopped = stop_managed_service(None, &id).await?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({ "ok": true, "stopped": stopped }))?
                    );
                } else {
                    println!(
                        "Stopped {} service(s): {}",
                        stopped.len(),
                        stopped.join(", ")
                    );
                }
            }
            ServiceAction::Logs { id, tail } => {
                let text = read_managed_service_logs(None, &id, tail).await?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({ "id": id, "logs": text }))?
                    );
                } else {
                    print!("{text}");
                    if !text.ends_with('\n') {
                        println!();
                    }
                }
            }
            ServiceAction::Probe { id, path } => {
                let body = probe_managed_service(None, &id, path.as_deref()).await?;
                if cli.json {
                    let parsed =
                        serde_json::from_str::<Value>(&body).unwrap_or_else(|_| json!(body));
                    println!(
                        "{}",
                        serde_json::to_string_pretty(
                            &json!({ "ok": true, "id": id, "body": parsed })
                        )?
                    );
                } else {
                    println!("{body}");
                }
            }
        },

        Commands::Dev(args) => {
            let DevArgs {
                target,
                device,
                form_factors,
                mode,
                preview,
                no_lease,
                build_host,
                scheme,
                configuration,
                sdk,
                destination,
                wait_secs,
                ephemeral_host,
                ephemeral_template,
                keep_ephemeral,
            } = *args;
            if device.is_some() && ephemeral_host.is_some() {
                bail!("`--device` and `--ephemeral-host` cannot be combined");
            }
            let started = Instant::now();
            let parsed_mode = DevLoopMode::parse_str(&mode)
                .with_context(|| format!("unknown dev mode `{mode}` (use run|preview|plan)"))?;
            let kind = classify_dev_target(&target);
            let mut remote_opts = resolve_remote_build_options(
                &cfg,
                build_host.as_deref(),
                scheme,
                configuration,
                sdk,
                destination,
            )?;
            if let Some(ref mut ro) = remote_opts {
                if ro.host_config.is_none()
                    && let Some(hc) = cfg.hosts.get(&ro.host_name)
                {
                    ro.host_config = Some(hc.clone());
                }
                if ro.session_id.is_none() {
                    ro.session_id = std::env::var("IOSMUX_LEASE_OWNER")
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty());
                }
            }
            let (build_stage, artifact_report, built_artifact) = run_dev_build_stage_with_options(
                &target,
                &kind,
                parsed_mode,
                remote_opts.as_ref(),
                Some(&phase_mgr),
            )
            .await?;
            let build_ok = build_stage.as_ref().map(|b| b.ok).unwrap_or(true);

            let report = if parsed_mode == DevLoopMode::Plan
                || parsed_mode == DevLoopMode::Preview
                || !build_ok
            {
                let preview_service = if parsed_mode == DevLoopMode::Preview && preview.is_some() {
                    let spec = ServiceStartSpec {
                        backend: ServiceBackend::Peek,
                        id: None,
                        port: None,
                        remote_port: None,
                        udid: None,
                        project_dir: Some(target.clone()),
                        ssh_host: None,
                        extra_args: vec![],
                        log_path: None,
                        no_tunnel: false,
                    };
                    start_managed_service(None, &spec).await.ok()
                } else {
                    None
                };
                DevLoopReport {
                    ok: build_ok,
                    mode: parsed_mode,
                    target: target.clone(),
                    target_kind: kind,
                    device_id: device.clone(),
                    lane: None,
                    lease: None,
                    build_stage,
                    artifact_report,
                    bundle_id: None,
                    ax_compact: None,
                    preview_service,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    notes: if !build_ok {
                        vec!["build stage failed before device deploy".into()]
                    } else {
                        vec![format!("completed in `{parsed_mode:?}` mode")]
                    },
                }
            } else if let Some(artifact) = built_artifact {
                let lease_mgr = LeaseManager::default_store();
                let owner = LeaseManager::default_owner("iosmux-cli");
                let active_leases = lease_mgr.list().unwrap_or_default();
                let already_held_set: std::collections::HashSet<String> = active_leases
                    .iter()
                    .filter(|l| l.owner == owner)
                    .map(|l| l.device_id.clone())
                    .collect();
                let use_lease = !no_lease && LeaseManager::auto_lease_enabled();
                let mut notes: Vec<String> = Vec::new();
                let mut ephemeral_checkout: Option<(
                    String,
                    HostConfig,
                    iosmux_driver_sim::EphemeralSimRecord,
                    DeviceConfig,
                )> = None;

                let (device_id, drv, lease) = if let Some(ref eph_host) = ephemeral_host {
                    let hcfg = cfg.hosts.get(eph_host).cloned().with_context(|| {
                        format!("ephemeral host `{eph_host}` not found in [hosts.*]")
                    })?;
                    let template_udid = ephemeral_template
                        .clone()
                        .or_else(|| hcfg.ephemeral_template_udid.clone())
                        .with_context(|| {
                            format!(
                                "missing --ephemeral-template and `[hosts.{eph_host}].ephemeral_template_udid` is not set"
                            )
                        })?;
                    let spec = build_dev_ephemeral_checkout_spec(
                        template_udid,
                        owner.clone(),
                        hcfg.max_ephemeral_clones
                            .unwrap_or(iosmux_driver_sim::ephemeral::DEFAULT_MAX_CLONES),
                        keep_ephemeral,
                        preview.is_some(),
                    );
                    let (rec, dev_cfg) = EphemeralSimPool::default_store()
                        .checkout(eph_host, &hcfg, &spec)
                        .await?;
                    let dev_id = dev_cfg.id.clone();
                    let d = build_driver(&dev_cfg, &cfg)?;
                    notes.push(format!(
                        "provisioned ephemeral simulator `{}` on host `{eph_host}` (udid={})",
                        rec.name, rec.clone_udid
                    ));
                    ephemeral_checkout = Some((eph_host.clone(), hcfg, rec, dev_cfg));
                    (dev_id, d, None)
                } else {
                    let drivers = build_drivers(&cfg, false)?;
                    let router = TaskRouter::new(drivers);
                    if let Some(explicit) = device.as_deref() {
                        let d = router
                            .find(explicit)
                            .with_context(|| format!("device `{explicit}` not found"))?;
                        let acquired = if use_lease {
                            if let Some(w) = wait_secs.filter(|&w| w > 0) {
                                Some(
                                    lease_mgr
                                        .acquire_wait(
                                            explicit,
                                            &owner,
                                            DEFAULT_AUTO_LEASE_TTL_SECS,
                                            Some("cli:dev".into()),
                                            w,
                                        )
                                        .await?,
                                )
                            } else {
                                lease_mgr.ensure_auto_lease(
                                    explicit,
                                    &owner,
                                    DEFAULT_AUTO_LEASE_TTL_SECS,
                                    Some("cli:dev".into()),
                                )?
                            }
                        } else {
                            None
                        };
                        (explicit.to_string(), d, acquired)
                    } else {
                        let req = RouteRequest {
                            artifact: Some(artifact.clone()),
                            form_factors,
                            driver_override: vec![],
                            require_native_ax: false,
                        };
                        match router.route_with_leases(&req, &active_leases, Some(&owner)) {
                            Ok(dec) => {
                                if !use_lease {
                                    let chosen = dec
                                        .selected
                                        .first()
                                        .context("TaskRouter selected no eligible device")?
                                        .device_id
                                        .clone();
                                    let d = router.find(&chosen).with_context(|| {
                                        format!("routed device `{chosen}` missing")
                                    })?;
                                    (chosen, d, None)
                                } else {
                                    let mut picked: Option<(
                                        String,
                                        Arc<dyn IosDriver>,
                                        Option<iosmux_core::DeviceLease>,
                                    )> = None;
                                    let mut last_err: Option<IosmuxError> = None;
                                    for cand in &dec.selected {
                                        match lease_mgr.ensure_auto_lease(
                                            &cand.device_id,
                                            &owner,
                                            DEFAULT_AUTO_LEASE_TTL_SECS,
                                            Some("cli:dev".into()),
                                        ) {
                                            Ok(l) => {
                                                let d = router.find(&cand.device_id).with_context(
                                                    || {
                                                        format!(
                                                            "routed device `{}` missing",
                                                            cand.device_id
                                                        )
                                                    },
                                                )?;
                                                picked = Some((cand.device_id.clone(), d, l));
                                                break;
                                            }
                                            Err(e @ IosmuxError::PhaseViolation { .. }) => {
                                                last_err = Some(e);
                                            }
                                            Err(e) => return Err(e.into()),
                                        }
                                    }
                                    if let Some(found) = picked {
                                        found
                                    } else if let Some(w) = wait_secs.filter(|&w| w > 0) {
                                        let all_dec = router.route(&req)?;
                                        let candidates: Vec<String> = all_dec
                                            .selected
                                            .into_iter()
                                            .map(|c| c.device_id)
                                            .collect();
                                        let waited = lease_mgr
                                            .acquire_matching_wait(
                                                &candidates,
                                                &owner,
                                                DEFAULT_AUTO_LEASE_TTL_SECS,
                                                Some("cli:dev".into()),
                                                w,
                                            )
                                            .await?;
                                        let chosen = waited.device_id.clone();
                                        let d = router.find(&chosen).with_context(|| {
                                            format!("routed device `{chosen}` missing")
                                        })?;
                                        (chosen, d, Some(waited))
                                    } else {
                                        return Err(last_err
                                            .map(anyhow::Error::from)
                                            .unwrap_or_else(|| {
                                                anyhow::anyhow!(
                                                    "TaskRouter selected no eligible device"
                                                )
                                            }));
                                    }
                                }
                            }
                            Err(IosmuxError::PhaseViolation { .. })
                                if use_lease && wait_secs.unwrap_or(0) > 0 =>
                            {
                                let all_dec = router.route(&req)?;
                                let candidates: Vec<String> =
                                    all_dec.selected.into_iter().map(|c| c.device_id).collect();
                                let waited = lease_mgr
                                    .acquire_matching_wait(
                                        &candidates,
                                        &owner,
                                        DEFAULT_AUTO_LEASE_TTL_SECS,
                                        Some("cli:dev".into()),
                                        wait_secs.unwrap_or(0),
                                    )
                                    .await?;
                                let chosen = waited.device_id.clone();
                                let d = router
                                    .find(&chosen)
                                    .with_context(|| format!("routed device `{chosen}` missing"))?;
                                (chosen, d, Some(waited))
                            }
                            Err(e) => return Err(e.into()),
                        }
                    }
                };

                let crawl_host = drv.host_name().and_then(|h| {
                    cfg.hosts
                        .get(h)
                        .filter(|hc| hc.enforce_two_phase)
                        .map(|hc| (h.to_string(), hc.effective_lock_timeout_secs()))
                });
                let host_lock_timeout_secs =
                    crawl_host.as_ref().map(|(_, secs)| *secs).unwrap_or(0);
                let dev_timeout_secs = cfg
                    .devices
                    .iter()
                    .find(|d| d.id == device_id)
                    .or_else(|| ephemeral_checkout.as_ref().map(|(_, _, _, d)| d))
                    .map(|d| d.timeout_secs)
                    .unwrap_or(0);
                let heartbeat_max_idle_secs =
                    dev_heartbeat_max_idle_secs(host_lock_timeout_secs, dev_timeout_secs);

                let heartbeat = lease.as_ref().map(|l| {
                    let hb = LeaseHeartbeatGuard::start(
                        lease_mgr.clone(),
                        l.device_id.clone(),
                        l.owner.clone(),
                        l.fencing_token,
                        DEFAULT_AUTO_LEASE_TTL_SECS,
                        heartbeat_max_idle_secs,
                    );
                    hb.pulse();
                    hb
                });

                let dev_exec_res: Result<(String, Option<String>)> = async {
                    let crawl_permit = if let Some((ref h, lock_timeout_secs)) = crawl_host {
                        Some(
                            phase_mgr
                                .guard_for(h)
                                .acquire_crawl_for_op("dev", Duration::from_secs(lock_timeout_secs))
                                .await?,
                        )
                    } else {
                        None
                    };
                    if let Some(ref hb) = heartbeat {
                        hb.pulse();
                    }

                    let op_ctx = format!("dev on `{device_id}`");
                    run_with_optional_crawl_permit(crawl_permit, &op_ctx, async {
                        if let Some(ref l) = lease {
                            lease_mgr.verify_fencing(&device_id, &l.owner, l.fencing_token)?;
                        }
                        drv.prepare().await?;
                        if let Some(ref hb) = heartbeat {
                            hb.pulse();
                        }
                        let bundle_id = match &artifact {
                            AppArtifact::BundleId { id } => id.clone(),
                            _ => drv.install(&artifact).await?,
                        };
                        if let Some(ref hb) = heartbeat {
                            hb.pulse();
                        }
                        drv.open(&bundle_id).await?;
                        if let Some(ref hb) = heartbeat {
                            hb.pulse();
                        }
                        let _ = drv.wait_still(5).await;
                        if let Some(ref hb) = heartbeat {
                            hb.pulse();
                        }
                        let ax_compact = drv
                            .snapshot_ax()
                            .await
                            .ok()
                            .map(|s| s.to_compact_text(false, Some(60)));
                        Ok((bundle_id, ax_compact))
                    })
                    .await
                }
                .await;

                if let Some(ref hb) = heartbeat {
                    hb.stop();
                }

                // Release transient one-shot CLI lease immediately when `iosmux dev` completes
                // (preserving any pre-existing explicit lease held by the same owner).
                if let Some(ref l) = lease
                    && !already_held_set.contains(&l.device_id)
                {
                    let _ = lease_mgr.release(&l.device_id, Some(&l.owner), false);
                }

                // Always clean up ephemeral clone on error; on success, clean up unless kept or streaming.
                let mut ephemeral_dev_cfg_for_preview: Option<DeviceConfig> = None;
                if let Some((eph_host, hcfg, rec, dev_cfg)) = ephemeral_checkout {
                    if dev_exec_res.is_err() || (!keep_ephemeral && preview.is_none()) {
                        let _ = EphemeralSimPool::default_store()
                            .checkin(&hcfg, &rec.clone_udid, Some(&rec.owner))
                            .await;
                        notes.push(format!(
                            "checked in ephemeral simulator `{}` on `{eph_host}`",
                            rec.clone_udid
                        ));
                    } else {
                        notes.push(format!(
                            "ephemeral simulator `{}` kept alive on `{eph_host}`; release with `iosmux ephemeral checkin --host {eph_host} {}`",
                            rec.clone_udid, rec.clone_udid
                        ));
                        ephemeral_dev_cfg_for_preview = Some(dev_cfg);
                    }
                }

                let (bundle_id, ax_compact) = dev_exec_res?;

                let preview_service = if let Some(ref prev_name) = preview {
                    if let Some(backend) = ServiceBackend::parse_str(prev_name) {
                        let dcfg = cfg
                            .devices
                            .iter()
                            .find(|d| d.id == device_id)
                            .or(ephemeral_dev_cfg_for_preview.as_ref());
                        let ssh_host = dcfg
                            .and_then(|d| d.host.as_ref())
                            .and_then(|h| cfg.hosts.get(h))
                            .filter(|h| h.transport == HostTransport::Ssh)
                            .and_then(|h| h.ssh_target.clone());
                        let spec = ServiceStartSpec {
                            backend,
                            id: None,
                            port: dcfg.and_then(|d| d.stream_port),
                            remote_port: None,
                            udid: dcfg.and_then(|d| d.udid.clone()),
                            project_dir: None,
                            ssh_host,
                            extra_args: vec![],
                            log_path: None,
                            no_tunnel: false,
                        };
                        start_managed_service(None, &spec).await.ok()
                    } else {
                        None
                    }
                } else {
                    None
                };

                let lane = cfg
                    .devices
                    .iter()
                    .find(|d| d.id == device_id)
                    .or(ephemeral_dev_cfg_for_preview.as_ref())
                    .map(|d| d.driver.clone());
                DevLoopReport {
                    ok: true,
                    mode: parsed_mode,
                    target: target.clone(),
                    target_kind: kind,
                    device_id: Some(device_id),
                    lane,
                    lease,
                    build_stage,
                    artifact_report,
                    bundle_id: Some(bundle_id),
                    ax_compact,
                    preview_service,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    notes,
                }
            } else {
                DevLoopReport {
                    ok: true,
                    mode: parsed_mode,
                    target: target.clone(),
                    target_kind: kind,
                    device_id: device,
                    lane: None,
                    lease: None,
                    build_stage,
                    artifact_report,
                    bundle_id: None,
                    ax_compact: None,
                    preview_service: None,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    notes: vec!["build completed without installable .app/.ipa".into()],
                }
            };

            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "iosmux dev [{:?}] target={} ({:?}) ok={} ({}ms)",
                    report.mode, report.target, report.target_kind, report.ok, report.elapsed_ms
                );
                if let Some(ref b) = report.build_stage {
                    println!(
                        "  build: {} ok={} ({}ms) -> {}",
                        b.tool, b.ok, b.elapsed_ms, b.summary
                    );
                }
                if let Some(ref dev_id) = report.device_id {
                    println!(
                        "  device: {dev_id} (lane={}, bundle={})",
                        report.lane.as_deref().unwrap_or("-"),
                        report.bundle_id.as_deref().unwrap_or("-")
                    );
                }
                if let Some(ref svc) = report.preview_service {
                    println!(
                        "  preview: {} -> {}",
                        svc.id,
                        svc.url.as_deref().unwrap_or("-")
                    );
                }
                if let Some(ref ax) = report.ax_compact {
                    println!("\n{ax}");
                }
            }
            if !report.ok {
                std::process::exit(1);
            }
        }

        Commands::Xctest(args) => {
            let XctestArgs {
                host,
                xctestrun,
                devices,
                only_testing,
                result_dir,
                dry_run,
                timeout_secs,
                wait_secs,
                no_auto_lease,
            } = *args;
            let hcfg = cfg
                .hosts
                .get(&host)
                .with_context(|| format!("unknown host `{host}` in [hosts.*]"))?;
            let effective_timeout = timeout_secs
                .unwrap_or_else(|| hcfg.effective_xctest_timeout_secs())
                .max(1);
            let effective_lock_timeout = hcfg.effective_lock_timeout_secs().max(1);
            let mut dests = Vec::new();
            for dev_id in &devices {
                let dcfg = cfg
                    .devices
                    .iter()
                    .find(|d| d.id == *dev_id)
                    .with_context(|| format!("unknown device `{dev_id}`"))?;
                let udid = dcfg
                    .udid
                    .clone()
                    .with_context(|| format!("device `{dev_id}` has no UDID"))?;
                dests.push((dev_id.clone(), udid));
            }
            let shards =
                plan_xctest_shards(&dests, &xctestrun, &only_testing, result_dir.as_deref())?;
            if dry_run {
                let cmds: Vec<Value> = shards
                    .iter()
                    .map(|s| {
                        json!({
                            "device_id": s.device_id,
                            "udid": s.udid,
                            "only_testing": s.only_testing,
                            "timeout_secs": effective_timeout,
                            "command": build_xctest_command(s),
                        })
                    })
                    .collect();
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&cmds)?);
                } else {
                    for s in &shards {
                        println!("[{}] {}", s.device_id, build_xctest_command(s));
                    }
                }
            } else {
                // Acquire auto-leases for every unique target device before spawning shards,
                // starting progress-gated heartbeats immediately and releasing transient leases
                // cleanly even if a later acquisition or shard fails.
                let lease_mgr = LeaseManager::default_store();
                let lease_owner = LeaseManager::default_owner("iosmux-cli-xctest");
                let mut transient_leased_devices: Vec<String> = Vec::new();
                let mut acquired_leases: HashMap<String, iosmux_core::DeviceLease> = HashMap::new();
                let mut heartbeats: HashMap<String, Arc<LeaseHeartbeatGuard>> = HashMap::new();
                if !no_auto_lease && LeaseManager::auto_lease_enabled() {
                    let lease_ttl = DEFAULT_AUTO_LEASE_TTL_SECS;
                    let max_idle_secs = xctest_heartbeat_max_idle_secs(
                        wait_secs.unwrap_or(0),
                        effective_lock_timeout,
                        effective_timeout,
                    );
                    let already_held: std::collections::HashSet<String> = lease_mgr
                        .list()
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|l| l.owner == lease_owner)
                        .map(|l| l.device_id)
                        .collect();
                    let unique_devs = canonical_xctest_lease_order(&devices);
                    for dev_id in unique_devs {
                        let acq_res = if let Some(w) = wait_secs.filter(|&w| w > 0) {
                            lease_mgr
                                .acquire_wait(
                                    &dev_id,
                                    &lease_owner,
                                    lease_ttl,
                                    Some(format!("cli:xctest:{host}")),
                                    w,
                                )
                                .await
                                .map(Some)
                        } else {
                            lease_mgr.ensure_auto_lease(
                                &dev_id,
                                &lease_owner,
                                lease_ttl,
                                Some(format!("cli:xctest:{host}")),
                            )
                        };
                        match acq_res {
                            Ok(Some(acquired_lease)) => {
                                let hb = Arc::new(LeaseHeartbeatGuard::start(
                                    lease_mgr.clone(),
                                    acquired_lease.device_id.clone(),
                                    acquired_lease.owner.clone(),
                                    acquired_lease.fencing_token,
                                    lease_ttl,
                                    max_idle_secs,
                                ));
                                hb.pulse();
                                for prev_hb in heartbeats.values() {
                                    prev_hb.pulse();
                                }
                                heartbeats.insert(dev_id.clone(), hb);
                                acquired_leases.insert(dev_id.clone(), acquired_lease);
                                if !already_held.contains(&dev_id) {
                                    transient_leased_devices.push(dev_id);
                                }
                            }
                            Ok(None) => {}
                            Err(e) => {
                                for hb in heartbeats.values() {
                                    hb.stop();
                                }
                                heartbeats.clear();
                                for prev in &transient_leased_devices {
                                    let _ = lease_mgr.release(prev, Some(&lease_owner), false);
                                }
                                return Err(e.into());
                            }
                        }
                    }
                }

                let mut set = JoinSet::new();
                for shard in shards {
                    let hcfg_c = hcfg.clone();
                    let pm = phase_mgr.clone();
                    let host_c = host.clone();
                    let lease_mgr_c = lease_mgr.clone();
                    let shard_lease = acquired_leases.get(&shard.device_id).cloned();
                    let shard_hb = heartbeats.get(&shard.device_id).cloned();
                    set.spawn(async move {
                        let started = Instant::now();
                        let cmd = build_xctest_command(&shard);
                        if let Some(ref hb) = shard_hb {
                            hb.pulse();
                        }
                        let crawl_permit = if hcfg_c.enforce_two_phase {
                            match pm
                                .guard_for(&host_c)
                                .acquire_crawl_for_op(
                                    "xctest",
                                    Duration::from_secs(effective_lock_timeout),
                                )
                                .await
                            {
                                Ok(p) => Some(p),
                                Err(e) => {
                                    return iosmux_core::XctestShardReport {
                                        device_id: shard.device_id,
                                        udid: shard.udid,
                                        passed: false,
                                        tests_run: 0,
                                        failures: 1,
                                        elapsed_ms: started.elapsed().as_millis() as u64,
                                        command: cmd,
                                        summary: e.to_string(),
                                    };
                                }
                            }
                        } else {
                            None
                        };
                        if let Some(ref hb) = shard_hb {
                            hb.pulse();
                        }

                        let op_ctx = format!("xctest on `{}`", shard.device_id);
                        let res: Result<String> =
                            run_with_optional_crawl_permit(crawl_permit, &op_ctx, async {
                                if let Some(ref lease) = shard_lease {
                                    lease_mgr_c.verify_fencing(
                                        &shard.device_id,
                                        &lease.owner,
                                        lease.fencing_token,
                                    )?;
                                }
                                Ok(run_host_shell_with_timeout_secs(
                                    &hcfg_c,
                                    &cmd,
                                    effective_timeout,
                                )
                                .await?)
                            })
                            .await;
                        let (passed, summary, tests_run, failures) = match res {
                            Ok(out) => {
                                let (r, f) = parse_xctest_counts(&out);
                                (
                                    f == 0,
                                    out.lines()
                                        .rev()
                                        .take(6)
                                        .collect::<Vec<_>>()
                                        .into_iter()
                                        .rev()
                                        .collect::<Vec<_>>()
                                        .join("\n"),
                                    r,
                                    f,
                                )
                            }
                            Err(e) => (false, e.to_string(), 0, 1),
                        };
                        iosmux_core::XctestShardReport {
                            device_id: shard.device_id,
                            udid: shard.udid,
                            passed,
                            tests_run,
                            failures,
                            elapsed_ms: started.elapsed().as_millis() as u64,
                            command: cmd,
                            summary,
                        }
                    });
                }
                let mut reports = Vec::new();
                let mut join_err: Option<anyhow::Error> = None;
                while let Some(r) = set.join_next().await {
                    match r {
                        Ok(rep) => reports.push(rep),
                        Err(e) => {
                            if join_err.is_none() {
                                join_err = Some(anyhow::anyhow!("xctest shard task panicked: {e}"));
                            }
                        }
                    }
                }
                for hb in heartbeats.values() {
                    hb.stop();
                }
                heartbeats.clear();
                for dev_id in &transient_leased_devices {
                    let _ = lease_mgr.release(dev_id, Some(&lease_owner), false);
                }
                if let Some(err) = join_err {
                    return Err(err);
                }
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&reports)?);
                } else {
                    for r in &reports {
                        let tag = if r.passed { "PASS" } else { "FAIL" };
                        println!(
                            "[{tag}] {} ({}ms): tests={} failures={}",
                            r.device_id, r.elapsed_ms, r.tests_run, r.failures
                        );
                    }
                }
                if reports.iter().any(|r| !r.passed) {
                    bail!("one or more xctest shards failed");
                }
            }
        }

        Commands::Pool {
            pool,
            binary,
            action,
        } => {
            let bin = binary
                .or_else(|| {
                    cfg.devices
                        .iter()
                        .find(|d| d.driver == "x86sim")
                        .and_then(|d| d.binary.clone())
                })
                .unwrap_or_else(|| "x86sim".into());
            let mut args = vec!["pool".to_string(), "--pool".into(), pool];
            let mut _cold_boot_permit = None;
            match action {
                PoolAction::Status => {
                    args.push("status".into());
                    if cli.json {
                        args.push("--json".into());
                    }
                }
                PoolAction::Up {
                    count,
                    preset,
                    freeze,
                    min_free_ram_pct,
                    no_boot_lock,
                } => {
                    if min_free_ram_pct > 0
                        && let Some(mem) = read_local_linux_memory()
                    {
                        let gate = evaluate_memory_gate(&mem, min_free_ram_pct);
                        if !gate.allowed {
                            bail!("`iosmux pool up` blocked: {}", gate.reason);
                        }
                    }
                    if !no_boot_lock {
                        _cold_boot_permit =
                            Some(HostPhaseManager::acquire_cold_boot_lock("local").await?);
                    }
                    args.extend([
                        "up".into(),
                        count.to_string(),
                        "--preset".into(),
                        preset,
                        "--freeze".into(),
                        freeze,
                    ]);
                }
                PoolAction::Take { ttl, reset, needs } => {
                    args.extend([
                        "take".into(),
                        "--ttl".into(),
                        ttl.to_string(),
                        "--reset".into(),
                        reset,
                    ]);
                    if !needs.is_empty() {
                        args.extend(["--needs".into(), needs.join(",")]);
                    }
                    if cli.json {
                        args.push("--json".into());
                    }
                }
                PoolAction::Release { phone, reset } => {
                    args.extend(["release".into(), phone, "--reset".into(), reset]);
                }
                PoolAction::Down { delete } => {
                    args.push("down".into());
                    if delete {
                        args.push("--delete".into());
                    }
                }
                PoolAction::Ksm { mode } => {
                    args.extend(["ksm".into(), mode]);
                }
            }
            let cmd_res = Command::new(&bin)
                .args(&args)
                .output()
                .await
                .with_context(|| format!("failed to run `{bin} {}`", args.join(" ")));
            if let Some(permit) = _cold_boot_permit.take() {
                let _ = permit.release().await;
            }
            let out = cmd_res?;
            if !out.status.success() {
                bail!(
                    "`{bin} {}` failed: {}",
                    args.join(" "),
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            print!("{}", String::from_utf8_lossy(&out.stdout));
        }

        Commands::Stream {
            device_id,
            port,
            print_only,
        } => {
            let dev = cfg
                .devices
                .iter()
                .find(|d| d.id == device_id)
                .cloned()
                .with_context(|| format!("device `{device_id}` not found in config"))?;
            let effective_port = port.or(dev.stream_port);
            let drv = build_driver(&dev, &cfg)?;
            let cmd_vec = drv.stream_command(effective_port)?;
            if print_only || cli.json {
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "device_id": device_id,
                            "command": cmd_vec,
                            "port": effective_port,
                        }))?
                    );
                } else {
                    println!("{}", cmd_vec.join(" "));
                }
            } else {
                eprintln!("[iosmux stream] launching: {}", cmd_vec.join(" "));
                let status = Command::new(&cmd_vec[0])
                    .args(&cmd_vec[1..])
                    .status()
                    .await
                    .with_context(|| format!("failed to start stream `{}`", cmd_vec[0]))?;
                if !status.success() {
                    bail!("stream process exited with {status}");
                }
            }
        }

        Commands::Watch {
            interval,
            iterations,
            all,
        } => {
            let drivers = build_drivers(&cfg, all)?;
            let mut tick = 0u32;
            loop {
                tick += 1;
                let reports = run_doctor_reports(&drivers).await?;
                let mut host_names: Vec<&String> = cfg.hosts.keys().collect();
                host_names.sort();
                let locks: Vec<Value> = host_names
                    .into_iter()
                    .map(|h| {
                        let inspection = phase_mgr.inspect_host_locks(h).ok();
                        let state = inspection
                            .as_ref()
                            .map(|i| i.phase_state.clone())
                            .unwrap_or_else(|| {
                                phase_mgr.probe_host_lock_local(h).state.to_string()
                            });
                        let upload_state = inspection
                            .as_ref()
                            .map(|i| i.upload_state.clone())
                            .unwrap_or_else(|| {
                                phase_mgr.probe_upload_lock_local(h).state.to_string()
                            });
                        let cold_boot_state = inspection
                            .as_ref()
                            .map(|i| i.cold_boot_state.clone())
                            .unwrap_or_else(|| {
                                HostPhaseManager::probe_cold_boot_lock(h).state.to_string()
                            });
                        let active_crawl_slots = inspection
                            .as_ref()
                            .map(|i| i.active_crawl_slots.clone())
                            .unwrap_or_default();
                        let max_sims = cfg
                            .hosts
                            .get(h)
                            .map(|hc| hc.max_concurrent_sims)
                            .unwrap_or(2);
                        json!({
                            "host": h,
                            "state": state,
                            "upload_state": upload_state,
                            "cold_boot_state": cold_boot_state,
                            "active_crawl_slots": active_crawl_slots,
                            "max_concurrent_sims": max_sims,
                        })
                    })
                    .collect();

                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string(&json!({
                            "tick": tick,
                            "reports": reports,
                            "host_locks": locks,
                        }))?
                    );
                } else {
                    if tick > 1 {
                        print!("\x1b[2J\x1b[H");
                    }
                    println!("=== iosmux watch (tick {tick}, interval {interval}s) ===");
                    println!("{:<18} {:<14} {:<13} SUMMARY", "DEVICE", "KIND", "STATUS");
                    println!("{}", "-".repeat(84));
                    for r in &reports {
                        println!(
                            "{:<18} {:<14} {:<13} {}",
                            r.device_id,
                            format!("{:?}", r.kind),
                            format!("{:?}", r.status).to_uppercase(),
                            r.summary
                        );
                    }
                    if !locks.is_empty() {
                        let summary: Vec<String> = locks
                            .iter()
                            .map(|l| {
                                let slots = l["active_crawl_slots"]
                                    .as_array()
                                    .map(Vec::len)
                                    .unwrap_or(0);
                                let max_sims = l["max_concurrent_sims"].as_u64().unwrap_or(2);
                                format!(
                                    "{}={} (slots {}/{}, upload={}, boot={})",
                                    l["host"].as_str().unwrap_or("-"),
                                    l["state"].as_str().unwrap_or("-"),
                                    slots,
                                    max_sims,
                                    l["upload_state"].as_str().unwrap_or("-"),
                                    l["cold_boot_state"].as_str().unwrap_or("-"),
                                )
                            })
                            .collect();
                        println!("Host locks: {}", summary.join(" | "));
                    }
                }

                if iterations > 0 && tick >= iterations {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(interval.max(1))).await;
            }
        }

        Commands::Qa {
            manifest,
            fix,
            no_backup,
        } => {
            let backup = !no_backup;
            let report = iosmux_qa::audit_manifest(&manifest, &cfg.qa, fix, backup)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("=== iosmux QA Report ===");
                println!("Manifest       : {}", report.manifest_path);
                println!("Elapsed        : {} ms", report.elapsed_ms);
                println!(
                    "Screens        : {} raw -> {} clean ({} removed)",
                    report.raw_screens, report.clean_screens, report.removed_screens
                );
                println!("Apps w/screens : {}", report.apps_with_screens);
                println!("Missing icons  : {}", report.missing_icons);
                println!("Applied fix    : {} (backup={})", report.fixed, backup);
                if !report.by_device.is_empty() {
                    println!("By device      : {:?}", report.by_device);
                }
                if !report.by_mode.is_empty() {
                    println!("By mode        : {:?}", report.by_mode);
                }
                if !report.by_reason.is_empty() {
                    println!("Reject reasons :");
                    for (k, v) in &report.by_reason {
                        println!("  - {:<24} {}", k, v);
                    }
                }
                if !report.sample_findings.is_empty() {
                    println!(
                        "Sample findings (showing up to {}):",
                        report.sample_findings.len().min(15)
                    );
                    for f in report.sample_findings.iter().take(15) {
                        println!("  - {}/{}: {}", f.slug, f.screen_id, f.reason);
                    }
                }
            }
        }

        Commands::Bench {
            device_id,
            shots,
            with_resume,
            launch,
        } => {
            let dev = cfg
                .devices
                .iter()
                .find(|d| d.id == device_id)
                .cloned()
                .with_context(|| format!("device `{device_id}` not found in config"))?;
            let drv = build_driver(&dev, &cfg)?;
            let n = shots.max(1);

            if let Some(bundle_id) = launch {
                let rep = iosmux_core::measure_cold_launch(drv.as_ref(), &bundle_id, n, 20).await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                } else {
                    println!("=== iosmux bench --launch ({device_id}, {bundle_id}, {n} runs) ===");
                    println!(
                        "TTID (Initial Display) : p50={} ms (min={} ms, max={} ms)",
                        rep.ttid_p50_ms
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "-".into()),
                        rep.ttid_min_ms
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "-".into()),
                        rep.ttid_max_ms
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "-".into()),
                    );
                    println!(
                        "TTFD (Full Display)    : p50={} ms (min={} ms, max={} ms)",
                        rep.ttfd_p50_ms
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "-".into()),
                        rep.ttfd_min_ms
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "-".into()),
                        rep.ttfd_max_ms
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "-".into()),
                    );
                }
                return Ok(());
            }

            let t_ax = Instant::now();
            let snap = drv.snapshot_ax().await?;
            let ax_ms = t_ax.elapsed().as_millis() as u64;

            let mut rgb_times = Vec::new();
            let mut som_jpeg_times = Vec::new();
            let mut jpeg_bytes = 0usize;
            for _ in 0..n {
                let t0 = Instant::now();
                if let Some(frame) = drv.screenshot_rgb().await? {
                    let rgb_ms = t0.elapsed().as_millis() as u64;
                    rgb_times.push(rgb_ms);

                    let t_som = Instant::now();
                    let (dw, dh, mut scaled) =
                        downscale_rgb(frame.width, frame.height, &frame.rgb, 720);
                    render_som_overlay(dw, dh, &mut scaled, &snap, false);
                    let mut buf = Cursor::new(Vec::with_capacity((dw as usize * dh as usize) / 4));
                    JpegEncoder::new_with_quality(&mut buf, 80)
                        .write_image(&scaled, dw, dh, ExtendedColorType::Rgb8)
                        .context("jpeg encode failed")?;
                    jpeg_bytes = buf.get_ref().len();
                    som_jpeg_times.push(t0.elapsed().as_millis() as u64);
                    let _ = t_som;
                }
            }

            let mut png_times = Vec::with_capacity(n);
            let mut png_bytes = 0u64;
            let mut png_dims = (0u32, 0u32);
            let tmp_png =
                std::env::temp_dir().join(format!("iosmux-bench-{}.png", std::process::id()));
            for _ in 0..n {
                let t0 = Instant::now();
                let meta = drv.screenshot(&tmp_png).await?;
                png_times.push(t0.elapsed().as_millis() as u64);
                png_bytes = meta.bytes;
                png_dims = (meta.width, meta.height);
            }
            let _ = std::fs::remove_file(&tmp_png);

            let t_ws = Instant::now();
            let ws_ms = drv
                .wait_still(5)
                .await
                .ok()
                .map(|_| t_ws.elapsed().as_millis() as u64);

            let (park_ms, resume_ms) = if with_resume {
                let tp = Instant::now();
                drv.park().await?;
                let p_ms = tp.elapsed().as_millis() as u64;
                tokio::time::sleep(Duration::from_millis(300)).await;
                let tr = Instant::now();
                drv.prepare().await?;
                let r_ms = tr.elapsed().as_millis() as u64;
                (Some(p_ms), Some(r_ms))
            } else {
                (None, None)
            };

            let avg = |xs: &[u64]| -> Option<f64> {
                if xs.is_empty() {
                    None
                } else {
                    Some((xs.iter().sum::<u64>() as f64) / (xs.len() as f64))
                }
            };

            let report = json!({
                "device_id": device_id,
                "shots": n,
                "ax_snapshot_ms": ax_ms,
                "ax_nodes": snap.nodes.len(),
                "screen_identity": snap.screen_identity,
                "screenshot_rgb_ms": {
                    "samples": rgb_times,
                    "min": rgb_times.iter().min(),
                    "avg": avg(&rgb_times),
                },
                "screenshot_som_jpeg_ms": {
                    "samples": som_jpeg_times,
                    "min": som_jpeg_times.iter().min(),
                    "avg": avg(&som_jpeg_times),
                    "jpeg_bytes": jpeg_bytes,
                },
                "screenshot_png_ms": {
                    "samples": png_times,
                    "min": png_times.iter().min(),
                    "avg": avg(&png_times),
                    "width": png_dims.0,
                    "height": png_dims.1,
                    "png_bytes": png_bytes,
                },
                "wait_still_ms": ws_ms,
                "park_ms": park_ms,
                "resume_ms": resume_ms,
            });

            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("=== iosmux bench ({device_id}, {n} shots) ===");
                println!(
                    "AX snapshot       : {ax_ms} ms ({} nodes · {})",
                    snap.nodes.len(),
                    snap.screen_identity
                );
                if let Some(a) = avg(&rgb_times) {
                    println!(
                        "Zero-copy RGB SHM : avg {a:.1} ms (min {} ms)",
                        rgb_times.iter().min().copied().unwrap_or(0)
                    );
                }
                if let Some(a) = avg(&som_jpeg_times) {
                    println!(
                        "Zero-copy SoM JPG : avg {a:.1} ms (min {} ms, {} KB)",
                        som_jpeg_times.iter().min().copied().unwrap_or(0),
                        jpeg_bytes / 1024
                    );
                }
                if let Some(a) = avg(&png_times) {
                    println!(
                        "Zero-copy PNG     : avg {a:.1} ms (min {} ms, {}x{}, {} KB)",
                        png_times.iter().min().copied().unwrap_or(0),
                        png_dims.0,
                        png_dims.1,
                        png_bytes / 1024
                    );
                }
                if let Some(w) = ws_ms {
                    println!("wait_still        : {w} ms");
                }
                if let (Some(p), Some(r)) = (park_ms, resume_ms) {
                    println!("park / resume     : {p} ms / {r} ms");
                }
            }
        }

        Commands::Matrix(args) => {
            let MatrixArgs {
                device_id,
                bundle_id,
                out_dir,
                appearances,
                sizes,
                orientations,
            } = *args;
            let ids: Vec<String> = device_id
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect();
            if ids.is_empty() {
                bail!("at least one device ID is required");
            }
            let dev_cfgs: Vec<DeviceConfig> = ids
                .iter()
                .map(|id| {
                    cfg.devices
                        .iter()
                        .find(|d| d.id == *id)
                        .cloned()
                        .with_context(|| format!("device `{id}` not found in config"))
                })
                .collect::<Result<Vec<_>>>()?;

            let multi = dev_cfgs.len() > 1;
            let mut tasks = Vec::with_capacity(dev_cfgs.len());
            for dev in dev_cfgs {
                let drv = build_driver(&dev, &cfg)?;
                let target_dir = if multi {
                    out_dir.join(&dev.id)
                } else {
                    out_dir.clone()
                };
                let b = bundle_id.clone();
                let app_list = appearances.clone();
                let size_list = sizes.clone();
                let orient_list = orientations.clone();
                let id_str = dev.id.clone();
                tasks.push(tokio::spawn(async move {
                    run_matrix_for_device(
                        drv,
                        &id_str,
                        &b,
                        &target_dir,
                        &app_list,
                        &size_list,
                        &orient_list,
                    )
                    .await
                }));
            }

            let mut reports = Vec::with_capacity(tasks.len());
            for t in tasks {
                reports.push(t.await.context("matrix task panicked")??);
            }

            if multi {
                let combined = json!({
                    "bundle_id": bundle_id,
                    "devices": reports.len(),
                    "reports": reports,
                });
                std::fs::create_dir_all(&out_dir)?;
                std::fs::write(
                    out_dir.join("matrix-fleet-report.json"),
                    serde_json::to_string_pretty(&combined)?,
                )?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&combined)?);
                } else {
                    for r in &reports {
                        print_matrix_human(r);
                    }
                }
            } else {
                let report = &reports[0];
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(report)?);
                } else {
                    print_matrix_human(report);
                }
            }
        }

        Commands::Crawl(args) => {
            let CrawlArgs {
                device_id,
                bundle_id,
                out_dir,
                max_steps,
                max_screens,
                allow_destructive,
            } = *args;
            let dev = cfg
                .devices
                .iter()
                .find(|d| d.id == device_id)
                .cloned()
                .with_context(|| format!("device `{device_id}` not found in config"))?;
            let drv = build_driver(&dev, &cfg)?;
            let opts = iosmux_core::CrawlOptions {
                bundle_id,
                out_dir: out_dir.clone(),
                max_steps,
                max_screens,
                allow_destructive,
                ..iosmux_core::CrawlOptions::default()
            };
            let report = iosmux_core::crawl_app(drv.as_ref(), &opts).await?;
            let html_path = out_dir.join("crawl-report.html");
            let _ = std::fs::write(&html_path, iosmux_core::render_crawl_html(&report));
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Crawl finished in {:.1}s: {} unique screens, {} steps, {} HIG errors, {} contrast failures, {} exits",
                    report.elapsed_ms as f64 / 1000.0,
                    report.unique_screens,
                    report.steps_executed,
                    report.total_a11y_errors,
                    report.total_contrast_failures,
                    report.unexpected_exits
                );
                println!("Report: {}", out_dir.join("crawl-report.json").display());
                println!("Graph : {}", out_dir.join("crawl-graph.mmd").display());
            }
        }

        Commands::Trace {
            device_id,
            bundle_id,
            fps_secs,
        } => {
            let dev = cfg
                .devices
                .iter()
                .find(|d| d.id == device_id)
                .cloned()
                .with_context(|| format!("device `{device_id}` not found in config"))?;
            let drv = build_driver(&dev, &cfg)?;
            let snap = iosmux_core::capture_telemetry_snapshot(
                drv.as_ref(),
                bundle_id.as_deref(),
                fps_secs,
            )
            .await;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&snap)?);
            } else {
                println!(
                    "=== iosmux trace ({device_id}) · http_err={} · contrast_fail={} · alerts={} ===",
                    snap.network_http_errors,
                    snap.contrast_findings.len(),
                    snap.alerts.len()
                );
                if let Some(ref f) = snap.fps {
                    println!(
                        "  FPS: {:.1} fps ({} frames, p50={:.1}ms, p90={:.1}ms, jank>33ms={})",
                        f.delivered_fps,
                        f.frames_delivered,
                        f.gap_p50_ms,
                        f.gap_p90_ms,
                        f.jank_frames_over_33ms
                    );
                }
                if let Some(ref h) = snap.screen_health {
                    println!(
                        "  Screen: dHash={} luma_std={:.1} blank={} spinner={}",
                        h.dhash_hex, h.body_luma_std, h.likely_blank, h.likely_loading_spinner
                    );
                }
                for a in &snap.alerts {
                    println!("  [ALERT] {a}");
                }
            }
        }

        Commands::Shrink(args) => {
            let ShrinkArgs {
                device_id,
                flow,
                out,
                keep_prefix,
                max_attempts,
                reset_bundle_id,
                vars,
            } = *args;
            let spec = load_flow_file(&flow)?;
            let mut overrides = std::collections::BTreeMap::new();
            for kv in &vars {
                let (k, v) = kv
                    .split_once('=')
                    .with_context(|| format!("invalid --var `{kv}` (expected KEY=VALUE)"))?;
                overrides.insert(k.trim().to_string(), v.to_string());
            }
            let dev = cfg
                .devices
                .iter()
                .find(|d| d.id == device_id)
                .cloned()
                .with_context(|| format!("device `{device_id}` not found in config"))?;
            let drv = build_driver(&dev, &cfg)?;
            let opts = ShrinkOptions {
                keep_prefix,
                max_attempts,
                reset_bundle_id,
            };
            let report = shrink_flow_on_driver(drv.as_ref(), &spec, &overrides, &opts).await;
            if let Some(ref out_path) = out {
                if let Some(parent) = out_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(out_path, &report.minimal_toml)?;
            }
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Shrink `{}`: {} -> {} steps (still_fails={}, attempts={})",
                    report.flow_name,
                    report.original_steps,
                    report.minimal_steps,
                    report.still_fails,
                    report.attempts
                );
                if let Some(ref p) = out {
                    println!("Wrote minimized flow -> {}", p.display());
                } else {
                    println!("\n{}", report.minimal_toml);
                }
            }
        }

        Commands::Ship(args) => {
            let ShipArgs {
                artifact,
                out,
                p12,
                p12_password_env,
                profile,
                bundle_id,
                codesign_identity,
                usb,
                usb_udid,
                device,
                testflight,
                host,
                ssh,
                lock_phase,
                lock_timeout_secs,
                api_key,
                api_issuer,
                execute,
            } = *args;
            let parsed_lock_phase = ShipLockPhase::parse_str(&lock_phase).with_context(|| {
                format!("invalid --lock-phase `{lock_phase}` (expected auto|build|upload|none)")
            })?;
            let (resolved_host_name, resolved_host_config) = if let Some(ref hname) = host {
                if let Some(hc) = cfg.hosts.get(hname) {
                    (Some(hname.clone()), Some(hc.clone()))
                } else if hname == "local" {
                    (Some("local".to_string()), None)
                } else {
                    bail!("ship host `{hname}` not found in [hosts.*]");
                }
            } else if let Some(ref ssh_val) = ssh {
                if let Some((name, hc)) = cfg.hosts.iter().find(|(k, h)| {
                    k.as_str() == ssh_val || h.ssh_target.as_deref() == Some(ssh_val)
                }) {
                    (Some(name.clone()), Some(hc.clone()))
                } else {
                    (Some(ssh_val.clone()), None)
                }
            } else if testflight {
                cfg.hosts
                    .get("macbox")
                    .map(|hc| (Some("macbox".to_string()), Some(hc.clone())))
                    .unwrap_or((None, None))
            } else {
                (None, None)
            };

            let inferred_usb_udid = usb_udid.or_else(|| {
                device
                    .as_deref()
                    .and_then(|id| cfg.devices.iter().find(|d| d.id == id))
                    .and_then(|d| d.udid.clone())
            });
            let destination = if testflight {
                let inferred_ssh = ssh.or_else(|| {
                    resolved_host_config
                        .as_ref()
                        .filter(|h| h.transport == HostTransport::Ssh)
                        .and_then(|h| h.ssh_target.clone())
                });
                ShipDestination::TestFlight {
                    ssh_host: inferred_ssh,
                    api_key_id: api_key,
                    api_issuer,
                }
            } else if usb || inferred_usb_udid.is_some() || device.is_some() {
                ShipDestination::Usb {
                    udid: inferred_usb_udid,
                }
            } else {
                ShipDestination::LocalIpa
            };
            let lease_owner = device
                .as_ref()
                .map(|_| LeaseManager::default_owner("iosmux-ship"));
            let opts = ShipOptions {
                input: artifact,
                output_ipa: out,
                p12_path: p12,
                p12_password_env,
                mobileprovision_path: profile,
                bundle_id_override: bundle_id,
                codesign_identity,
                destination,
                execute,
                lock_phase: parsed_lock_phase,
                host_name: resolved_host_name,
                host_config: resolved_host_config,
                phase_manager: Some(phase_mgr.clone()),
                lock_timeout_secs,
                device_id: device,
                lease_owner,
                ..ShipOptions::default()
            };
            let rep = run_ship_pipeline(&opts).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "iosmux ship [{}] input={} ok={}",
                    if rep.dry_run { "DRY-RUN" } else { "EXECUTE" },
                    rep.input,
                    rep.ok
                );
                if let Some(ref lk) = rep.host_lock {
                    println!(
                        "  lock  : host={} phase={} acquired={}{}",
                        lk.host,
                        lk.phase,
                        lk.acquired,
                        lk.remote_lock_id
                            .as_deref()
                            .map(|id| format!(" remote_lock_id={id}"))
                            .unwrap_or_default()
                    );
                }
                if let Some(ref dl) = rep.device_lease {
                    println!(
                        "  lease : {} device={} owner={} token={}",
                        dl.lease_id, dl.device_id, dl.owner, dl.fencing_token
                    );
                }
                for st in &rep.stages {
                    println!(
                        "  [{}] {:<20} {}",
                        if st.ok {
                            if st.executed { "DONE" } else { "PLAN" }
                        } else {
                            "FAIL"
                        },
                        st.stage,
                        st.detail
                    );
                    if let Some(ref c) = st.command {
                        println!("       cmd: {c}");
                    }
                }
                for n in &rep.next_steps {
                    println!("  -> {n}");
                }
            }
            if !rep.ok {
                bail!("iosmux ship reported one or more failing stages");
            }
        }

        Commands::Ui { bind, port } => {
            let drivers = build_drivers(&cfg, false)?;
            ui::serve_mission_control_ui(&bind, port, cfg, drivers).await?;
        }

        Commands::Run {
            device_id,
            flow,
            vars,
            artifacts,
            junit,
        } => {
            let spec = iosmux_core::load_flow_file(&flow)?;
            let mut overrides = std::collections::BTreeMap::new();
            for kv in &vars {
                let (k, v) = kv
                    .split_once('=')
                    .with_context(|| format!("invalid --var `{kv}` (expected KEY=VALUE)"))?;
                overrides.insert(k.trim().to_string(), v.to_string());
            }
            let ids: Vec<String> = device_id
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect();
            if ids.is_empty() {
                bail!("at least one device ID is required");
            }
            let dev_cfgs: Vec<DeviceConfig> = ids
                .iter()
                .map(|id| {
                    cfg.devices
                        .iter()
                        .find(|d| d.id == *id)
                        .cloned()
                        .with_context(|| format!("device `{id}` not found in config"))
                })
                .collect::<Result<Vec<_>>>()?;

            let mut tasks = Vec::with_capacity(dev_cfgs.len());
            for dev in dev_cfgs {
                let drv = build_driver(&dev, &cfg)?;
                let spec_c = spec.clone();
                let ov_c = overrides.clone();
                let art_dir = artifacts.as_ref().map(|base| {
                    if ids.len() > 1 {
                        base.join(&dev.id)
                    } else {
                        base.clone()
                    }
                });
                tasks.push(tokio::spawn(async move {
                    iosmux_core::run_flow(drv.as_ref(), &spec_c, &ov_c, art_dir.as_deref()).await
                }));
            }

            let mut reports = Vec::with_capacity(tasks.len());
            for t in tasks {
                reports.push(t.await.context("flow task panicked")?);
            }

            if let Some(junit_path) = junit {
                if let Some(parent) = junit_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&junit_path, iosmux_core::render_junit_xml(&reports))?;
            }

            let all_passed = reports.iter().all(|r| r.passed);
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "passed": all_passed,
                        "flow": spec.name,
                        "devices": reports.len(),
                        "reports": reports,
                    }))?
                );
            } else {
                for r in &reports {
                    println!(
                        "Flow `{}` on `{}`: {} ({}/{} passed in {:.2}s)",
                        r.flow_name,
                        r.device_id,
                        if r.passed { "PASS" } else { "FAIL" },
                        r.passed_steps,
                        r.total_steps,
                        r.elapsed_ms as f64 / 1000.0
                    );
                    for s in &r.steps {
                        if !s.passed {
                            println!(
                                "  [FAIL] step {} ({}): {}",
                                s.index,
                                s.name,
                                s.error.as_deref().unwrap_or("")
                            );
                        }
                    }
                }
            }
            if !all_passed {
                std::process::exit(1);
            }
        }

        Commands::Mcp(args) => {
            let McpArgs {
                profile,
                record,
                tool_groups,
                trajectory_dir,
                http,
                bearer_token_env,
                allow_insecure_remote,
                session_idle_timeout_secs,
            } = *args;
            let parsed_profile = McpProfile::parse(&profile).map_err(anyhow::Error::msg)?;
            let drivers = build_drivers(&cfg, false)?;
            let router = Arc::new(TaskRouter::new(drivers));
            let mut srv = McpServer::new(cfg, router).with_profile(parsed_profile);
            if let Some(rec_path) = record {
                srv = srv.with_record_path(rec_path);
            }
            if !tool_groups.is_empty() {
                srv = srv.with_tool_groups(tool_groups);
            }
            let traj_cfg = iosmux_core::TrajectoryConfig::resolve(trajectory_dir.as_deref());
            if traj_cfg.is_some() {
                let owner = LeaseManager::default_owner("iosmux-mcp");
                let collector = iosmux_core::TrajectoryCollector::new(traj_cfg, "mcp", &owner);
                srv = srv.with_trajectory(collector);
            }
            if let Some(bind) = http {
                let bearer_token = match bearer_token_env.as_deref() {
                    Some(env_name) => Some(resolve_bearer_token_from_env(env_name)?),
                    None => None,
                };
                let opts = HttpMcpOptions {
                    bind,
                    bearer_token,
                    allow_insecure_remote,
                    session_idle_timeout_secs: session_idle_timeout_secs.max(1),
                };
                srv.run_http(opts).await?;
            } else {
                srv.run_stdio().await?;
            }
        }

        Commands::Serve { device_id } => {
            let dev = cfg
                .devices
                .iter()
                .find(|d| d.id == device_id)
                .cloned()
                .with_context(|| format!("device `{device_id}` not found in config"))?;
            let drv = build_driver(&dev, &cfg)?;
            run_persistent_serve_daemon(&device_id, drv).await?;
        }
    }

    Ok(())
}

fn print_usage_human(report: &iosmux_core::UsageReport) {
    let window = if report.days == 0 {
        "all time".to_string()
    } else {
        format!("last {}d", report.days)
    };
    println!("iosmux usage ({window})");
    if report.scanned_roots.is_empty() {
        println!(
            "  no trajectory directories found (enable capture with `iosmux mcp --trajectory-dir <DIR>` or IOSMUX_TRAJECTORY_CAPTURE=1 + IOSMUX_TRAJECTORY_DIR=<DIR>)"
        );
        return;
    }
    println!("  roots:      {}", report.scanned_roots.join(", "));
    println!(
        "  sessions:   {}   calls: {}   errors: {} ({:.1}%)",
        report.sessions, report.total_calls, report.total_errors, report.error_rate_pct
    );
    println!(
        "  latency:    avg {:.1}ms   p95 {}ms   total {}ms",
        report.avg_duration_ms, report.p95_duration_ms, report.total_duration_ms
    );
    println!(
        "  efficiency: screenshots {} (dedup {})   short-circuits {}   est. tokens saved ~{}",
        report.screenshots_captured,
        report.deduplicated_screenshots,
        report.unchanged_short_circuits,
        report.estimated_tokens_saved
    );
    if !report.by_tool.is_empty() {
        println!("\n  top tools:");
        for row in report.by_tool.iter().take(12) {
            println!(
                "    {:<24} calls={:<5} err={:<4} avg={:>6.1}ms  p95={:>5}ms",
                row.tool, row.calls, row.errors, row.avg_ms, row.p95_ms
            );
        }
    }
    if !report.by_device.is_empty() {
        println!("\n  by device:");
        for row in &report.by_device {
            let drv = row.driver.as_deref().unwrap_or("-");
            println!(
                "    {:<24} driver={:<12} calls={:<5} err={:<4} total={}ms",
                row.device_id, drv, row.calls, row.errors, row.total_ms
            );
        }
    }
}

fn print_exec_human(device_id: &str, action: &ExecAction, val: &Value) {
    match action {
        ExecAction::Ax { .. } => {
            if let Some(c) = val.get("compact").and_then(Value::as_str) {
                println!("[{device_id}] {c}");
            } else {
                println!("{}", serde_json::to_string_pretty(val).unwrap_or_default());
            }
        }
        ExecAction::Logs { .. } => {
            if let Some(l) = val.get("logs").and_then(Value::as_str) {
                println!("{l}");
            }
        }
        ExecAction::Screenshot { .. } => {
            println!(
                "[{device_id}] Captured {} ({}x{}, {} bytes)",
                val["path"].as_str().unwrap_or("-"),
                val["width"].as_u64().unwrap_or(0),
                val["height"].as_u64().unwrap_or(0),
                val["bytes"].as_u64().unwrap_or(0),
            );
        }
        ExecAction::WaitStill { .. } => {
            println!(
                "[{device_id}] settled={} moved={} elapsed={}ms ({})",
                val["settled"].as_bool().unwrap_or(false),
                val["moved"].as_bool().unwrap_or(false),
                val["elapsed_ms"].as_u64().unwrap_or(0),
                val["detail"].as_str().unwrap_or(""),
            );
        }
        ExecAction::Recover => {
            println!(
                "[{device_id}] recovered={} method={} elapsed={}ms ({})",
                val["recovered"].as_bool().unwrap_or(false),
                val["method"].as_str().unwrap_or("-"),
                val["elapsed_ms"].as_u64().unwrap_or(0),
                val["detail"].as_str().unwrap_or(""),
            );
        }
        _ => {
            println!("[{device_id}] OK: {}", val);
        }
    }
}

fn yes_no(v: bool) -> &'static str {
    if v { "yes" } else { "-" }
}

async fn run_matrix_for_device(
    drv: Arc<dyn IosDriver>,
    device_id: &str,
    bundle_id: &str,
    out_dir: &Path,
    appearances: &[String],
    sizes: &[String],
    orientations: &[String],
) -> Result<Value> {
    std::fs::create_dir_all(out_dir)?;
    drv.open(bundle_id).await?;
    let _ = drv.wait_still(5).await;

    let mut cells = Vec::new();
    let mut light_frames: HashMap<(String, String), RgbFrame> = HashMap::new();
    let mut dark_mode_checks = Vec::new();
    let t0 = Instant::now();

    for orient_str in orientations {
        let orient = DeviceOrientation::parse_str(orient_str)
            .with_context(|| format!("invalid orientation `{orient_str}`"))?;
        let _ = drv.set_orientation(orient).await;

        for size_str in sizes {
            let cs = DynamicTypeSize::parse_str(size_str)
                .with_context(|| format!("invalid Dynamic Type size `{size_str}`"))?;
            let _ = drv.set_content_size(cs).await;

            for app_str in appearances {
                let mode = match app_str.to_ascii_lowercase().as_str() {
                    "light" => Appearance::Light,
                    "dark" => Appearance::Dark,
                    other => bail!("invalid appearance `{other}`"),
                };
                drv.set_appearance(mode).await?;
                tokio::time::sleep(Duration::from_millis(250)).await;
                let _ = drv.wait_still(4).await;

                let slug = format!(
                    "{}_{}_{}",
                    orient_str.to_ascii_lowercase(),
                    cs.as_simctl_arg(),
                    app_str.to_ascii_lowercase()
                );
                let raw_path = out_dir.join(format!("{slug}.png"));
                let som_path = out_dir.join(format!("{slug}_som.png"));

                let (snap_res, rgb_res) = tokio::join!(drv.snapshot_ax(), drv.screenshot_rgb());
                let snap = snap_res?;
                let audit = iosmux_core::audit_ax_snapshot(&snap);

                let frame = if let Ok(Some(f)) = rgb_res {
                    use image::codecs::png::{CompressionType, FilterType, PngEncoder};
                    let file = std::fs::File::create(&raw_path)?;
                    PngEncoder::new_with_quality(
                        std::io::BufWriter::new(file),
                        CompressionType::Fast,
                        FilterType::Sub,
                    )
                    .write_image(
                        &f.rgb,
                        f.width,
                        f.height,
                        ExtendedColorType::Rgb8,
                    )?;
                    f
                } else {
                    let meta = drv.screenshot(&raw_path).await?;
                    let img = image::open(&meta.path)?.to_rgb8();
                    RgbFrame {
                        width: img.width(),
                        height: img.height(),
                        rgb: img.into_raw(),
                    }
                };

                let mut som_rgb = frame.rgb.clone();
                render_som_overlay(frame.width, frame.height, &mut som_rgb, &snap, false);
                {
                    use image::codecs::png::{CompressionType, FilterType, PngEncoder};
                    let file = std::fs::File::create(&som_path)?;
                    PngEncoder::new_with_quality(
                        std::io::BufWriter::new(file),
                        CompressionType::Fast,
                        FilterType::Sub,
                    )
                    .write_image(
                        &som_rgb,
                        frame.width,
                        frame.height,
                        ExtendedColorType::Rgb8,
                    )?;
                }

                let health =
                    iosmux_core::analyze_screen_health(frame.width, frame.height, &frame.rgb);
                let contrast_findings = iosmux_core::estimate_ax_contrast(
                    frame.width,
                    frame.height,
                    &frame.rgb,
                    &snap,
                    4.5,
                );

                let key = (orient_str.clone(), cs.as_simctl_arg().to_string());
                if matches!(mode, Appearance::Light) {
                    light_frames.insert(key, frame);
                } else if let Some(light_f) = light_frames.get(&key) {
                    let (diff_rep, _) = compare_rgb_frames(
                        light_f,
                        &frame,
                        &VisualDiffOptions {
                            tolerance: 12,
                            threshold_pct: 5.0,
                            mask_status_bar: true,
                            masks: vec![],
                            resize_to_baseline: false,
                        },
                        false,
                    );
                    dark_mode_checks.push(json!({
                        "orientation": orient_str,
                        "content_size": cs.as_simctl_arg(),
                        "changed_pct": diff_rep.changed_pct,
                        "mean_l1": diff_rep.mean_l1,
                        "dark_mode_adapted": diff_rep.changed_pct >= 5.0,
                    }));
                }

                cells.push(json!({
                    "cell": slug,
                    "appearance": app_str,
                    "content_size": cs.as_simctl_arg(),
                    "orientation": orient_str,
                    "rev": snap.rev,
                    "dhash_hex": health.dhash_hex,
                    "body_luma_std": health.body_luma_std,
                    "likely_blank": health.likely_blank,
                    "likely_loading_spinner": health.likely_loading_spinner,
                    "screen_identity": snap.screen_identity,
                    "nodes": snap.nodes.len(),
                    "raw_png": raw_path,
                    "som_png": som_path,
                    "a11y_passed": audit.passed,
                    "a11y_errors": audit.error_count,
                    "a11y_warnings": audit.warning_count,
                    "a11y_issues": audit.issues,
                    "contrast_failures": contrast_findings.len(),
                    "contrast_findings": contrast_findings,
                }));
            }
        }
    }

    let telemetry =
        iosmux_core::capture_telemetry_snapshot(drv.as_ref(), Some(bundle_id), 0.0).await;

    let _ = drv.set_appearance(Appearance::Light).await;
    let _ = drv.set_content_size(DynamicTypeSize::Large).await;
    let _ = drv.set_orientation(DeviceOrientation::Portrait).await;

    let report = json!({
        "device_id": device_id,
        "bundle_id": bundle_id,
        "elapsed_ms": t0.elapsed().as_millis() as u64,
        "total_cells": cells.len(),
        "cells": cells,
        "dark_mode_checks": dark_mode_checks,
        "telemetry": telemetry,
        "report_path": out_dir.join("matrix-report.json"),
        "html_path": out_dir.join("matrix-report.html"),
    });
    std::fs::write(
        out_dir.join("matrix-report.json"),
        serde_json::to_string_pretty(&report)?,
    )?;
    let _ = std::fs::write(
        out_dir.join("matrix-report.html"),
        iosmux_core::render_matrix_html(&report),
    );
    Ok(report)
}

fn print_matrix_human(report: &Value) {
    let device_id = report["device_id"].as_str().unwrap_or("");
    let bundle_id = report["bundle_id"].as_str().unwrap_or("");
    println!(
        "=== iosmux matrix ({device_id} · {bundle_id}) completed {} cells in {} ms ===",
        report["total_cells"], report["elapsed_ms"]
    );
    if let Some(arr) = report["cells"].as_array() {
        for c in arr {
            println!(
                "  - {:<38} nodes={:<3} a11y_err={} a11y_warn={}",
                c["cell"].as_str().unwrap_or(""),
                c["nodes"],
                c["a11y_errors"],
                c["a11y_warnings"]
            );
        }
    }
    if let Some(dm) = report["dark_mode_checks"].as_array() {
        for d in dm {
            println!(
                "  [DarkMode {} / {}] changed={:.1}% (adapted={})",
                d["orientation"].as_str().unwrap_or(""),
                d["content_size"].as_str().unwrap_or(""),
                d["changed_pct"].as_f64().unwrap_or(0.0),
                d["dark_mode_adapted"]
            );
        }
    }
    if let Some(p) = report["report_path"].as_str() {
        println!("Report saved: {p}");
    }
}

/// Persistent single-device NDJSON stdio daemon (`iosmux serve <device_id>`).
/// Eliminates per-command process startup & config parsing overhead for high-frequency scripts.
async fn run_persistent_serve_daemon(device_id: &str, drv: Arc<dyn IosDriver>) -> Result<()> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let mut stdout = tokio::io::stdout();
    let ready = json!({
        "ready": true,
        "device_id": device_id,
        "kind": drv.kind(),
        "version": env!("CARGO_PKG_VERSION"),
    });
    stdout
        .write_all(format!("{}\n", serde_json::to_string(&ready)?).as_bytes())
        .await?;
    stdout.flush().await?;

    let mut reader = BufReader::new(tokio::io::stdin());
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err = json!({ "ok": false, "error": format!("invalid JSON: {e}") });
                stdout
                    .write_all(format!("{}\n", serde_json::to_string(&err)?).as_bytes())
                    .await?;
                stdout.flush().await?;
                continue;
            }
        };
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let op = req
            .get("op")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        if op == "quit" || op == "exit" {
            let bye = json!({ "id": id, "ok": true, "quit": true });
            stdout
                .write_all(format!("{}\n", serde_json::to_string(&bye)?).as_bytes())
                .await?;
            stdout.flush().await?;
            break;
        }

        let t0 = Instant::now();
        let res = dispatch_serve_op(drv.as_ref(), &op, &req).await;
        let elapsed_ms = t0.elapsed().as_millis() as u64;
        let reply = match res {
            Ok(val) => json!({ "id": id, "ok": true, "elapsed_ms": elapsed_ms, "result": val }),
            Err(e) => {
                json!({ "id": id, "ok": false, "elapsed_ms": elapsed_ms, "error": e.to_string() })
            }
        };
        stdout
            .write_all(format!("{}\n", serde_json::to_string(&reply)?).as_bytes())
            .await?;
        stdout.flush().await?;
    }
    Ok(())
}

async fn dispatch_serve_op(drv: &dyn IosDriver, op: &str, req: &Value) -> Result<Value> {
    match op {
        "ping" => Ok(json!({ "pong": true, "device_id": drv.id() })),
        "health" => Ok(serde_json::to_value(drv.health_check().await?)?),
        "prepare" => {
            drv.prepare().await?;
            Ok(json!({ "prepared": true }))
        }
        "open" => {
            let bid = req
                .get("bundle_id")
                .and_then(Value::as_str)
                .context("`open` requires `bundle_id`")?;
            drv.open(bid).await?;
            Ok(json!({ "opened": bid }))
        }
        "terminate" => {
            let bid = req
                .get("bundle_id")
                .and_then(Value::as_str)
                .context("`terminate` requires `bundle_id`")?;
            drv.terminate(bid).await?;
            Ok(json!({ "terminated": bid }))
        }
        "ax" => {
            let snap = drv.snapshot_ax().await?;
            if req.get("format").and_then(Value::as_str) == Some("json") {
                Ok(serde_json::to_value(snap)?)
            } else {
                let interactive = req
                    .get("interactive")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let max_nodes = req
                    .get("max_nodes")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize);
                Ok(json!({
                    "rev": snap.rev,
                    "screen_identity": snap.screen_identity,
                    "nodes": snap.nodes.len(),
                    "compact": snap.to_compact_text(interactive, max_nodes),
                }))
            }
        }
        "element_at" => {
            let x = req.get("x").and_then(Value::as_f64).context("missing x")? as f32;
            let y = req.get("y").and_then(Value::as_f64).context("missing y")? as f32;
            let snap = drv.snapshot_ax().await?;
            Ok(json!({ "node": snap.node_at_point(x, y) }))
        }
        "tap" => {
            let target = if let Some(r) = req.get("ref_id").and_then(Value::as_str) {
                TapTarget::Ref {
                    ref_id: r.to_string(),
                }
            } else if let Some(t) = req.get("text").and_then(Value::as_str) {
                TapTarget::Text {
                    query: t.to_string(),
                }
            } else {
                let x = req
                    .get("x")
                    .and_then(Value::as_f64)
                    .context("missing tap target")? as f32;
                let y = req.get("y").and_then(Value::as_f64).context("missing y")? as f32;
                TapTarget::Point { x, y }
            };
            drv.tap_target(&target).await?;
            Ok(json!({ "tapped": target }))
        }
        "type" => {
            let txt = req
                .get("text")
                .and_then(Value::as_str)
                .context("`type` requires `text`")?;
            let secret = req.get("secret").and_then(Value::as_bool).unwrap_or(false);
            drv.type_text(txt, secret).await?;
            Ok(json!({ "chars": txt.chars().count(), "secret": secret }))
        }
        "key" => {
            let k = req
                .get("key")
                .and_then(Value::as_str)
                .context("`key` requires `key`")?;
            drv.press_key(&KeyAction::parse(k)).await?;
            Ok(json!({ "key": k }))
        }
        "key_combo" => {
            let raw = req
                .get("combo")
                .or_else(|| req.get("key"))
                .and_then(Value::as_str)
                .context("`key_combo` requires `combo`")?;
            let keys: Vec<String> = raw
                .split('+')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            drv.key_combo(&keys).await?;
            Ok(json!({ "keys": keys }))
        }
        "scroll" => {
            let dir = match req
                .get("direction")
                .and_then(Value::as_str)
                .unwrap_or("down")
                .to_ascii_lowercase()
                .as_str()
            {
                "up" => ScrollDir::Up,
                "left" => ScrollDir::Left,
                "right" => ScrollDir::Right,
                _ => ScrollDir::Down,
            };
            let ratio = req.get("ratio").and_then(Value::as_f64).unwrap_or(0.55) as f32;
            drv.scroll(dir, ratio).await?;
            Ok(json!({ "direction": dir, "ratio": ratio }))
        }
        "edge_swipe" => {
            let e = req
                .get("edge")
                .and_then(Value::as_str)
                .context("`edge_swipe` requires `edge`")?;
            let kind = iosmux_core::EdgeSwipeKind::parse_str(e)
                .with_context(|| format!("invalid edge `{e}`"))?;
            drv.edge_swipe(kind).await?;
            Ok(json!({ "edge": kind.as_str() }))
        }
        "screenshot" => {
            let out = req
                .get("out")
                .and_then(Value::as_str)
                .context("`screenshot` requires `out` path")?;
            let meta = drv.screenshot(Path::new(out)).await?;
            Ok(serde_json::to_value(meta)?)
        }
        "wait_still" => {
            let secs = req
                .get("timeout_secs")
                .and_then(Value::as_u64)
                .unwrap_or(10) as u32;
            Ok(serde_json::to_value(drv.wait_still(secs).await?)?)
        }
        "appearance" => {
            let mode = match req
                .get("mode")
                .and_then(Value::as_str)
                .unwrap_or("light")
                .to_ascii_lowercase()
                .as_str()
            {
                "dark" => Appearance::Dark,
                _ => Appearance::Light,
            };
            drv.set_appearance(mode).await?;
            Ok(json!({ "mode": mode }))
        }
        "condition" => {
            let c = req
                .get("condition")
                .and_then(Value::as_str)
                .context("`condition` requires `condition`")?;
            let cond = iosmux_core::DeviceCondition::parse_str(c)
                .with_context(|| format!("invalid condition `{c}`"))?;
            drv.set_condition(cond).await?;
            Ok(json!({ "condition": cond.as_str() }))
        }
        "defaults_read" => {
            let bid = req
                .get("bundle_id")
                .and_then(Value::as_str)
                .context("`defaults_read` requires `bundle_id`")?;
            let key = req.get("key").and_then(Value::as_str);
            Ok(drv.defaults_read(bid, key).await?)
        }
        "audit" => Ok(serde_json::to_value(drv.ax_audit(false).await?)?),
        "park" => {
            drv.park().await?;
            Ok(json!({ "parked": true }))
        }
        other => bail!("unknown serve op `{other}`"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lease_acquire_defaults_to_detached_pid_and_honors_explicit_pid() {
        let detached = Cli::try_parse_from([
            "iosmux", "lease", "acquire", "--driver", "sim", "--owner", "agent-1",
        ])
        .unwrap();
        match detached.command {
            Commands::Lease {
                action: LeaseAction::Acquire { pid, .. },
            } => assert!(pid.is_none()),
            other => panic!("unexpected command: {other:?}"),
        }

        let pinned = Cli::try_parse_from([
            "iosmux",
            "lease",
            "acquire",
            "--device",
            "sim-iphone",
            "--owner",
            "agent-2",
            "--pid",
            "9876",
        ])
        .unwrap();
        match pinned.command {
            Commands::Lease {
                action: LeaseAction::Acquire { pid, .. },
            } => assert_eq!(pid, Some(9876)),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn canonicalizes_xctest_multi_device_lease_order() {
        let a = canonical_xctest_lease_order(&[
            "sim-2".into(),
            "sim-1".into(),
            "sim-2".into(),
            "sim-0".into(),
        ]);
        let b = canonical_xctest_lease_order(&["sim-0".into(), "sim-1".into(), "sim-2".into()]);
        assert_eq!(a, vec!["sim-0", "sim-1", "sim-2"]);
        assert_eq!(a, b);
    }

    #[test]
    fn heartbeat_max_idle_covers_crawl_wait_and_action_budgets() {
        assert_eq!(dev_heartbeat_max_idle_secs(0, 90), 300);
        assert_eq!(dev_heartbeat_max_idle_secs(300, 90), 390);
        assert_eq!(dev_heartbeat_max_idle_secs(600, 120), 720);
        assert_eq!(xctest_heartbeat_max_idle_secs(0, 300, 900), 1200);
        assert_eq!(xctest_heartbeat_max_idle_secs(120, 300, 900), 1320);
        assert_eq!(xctest_heartbeat_max_idle_secs(0, 10, 60), 300);
    }

    #[tokio::test]
    async fn run_with_permit_races_remote_lock_loss_and_always_releases() {
        use std::sync::atomic::{AtomicBool, Ordering};

        struct FakeRemotePermit {
            host: String,
            lost: Arc<AtomicBool>,
            rx: tokio::sync::watch::Receiver<bool>,
            released: Arc<AtomicBool>,
        }

        impl RemoteLockPermit for FakeRemotePermit {
            fn host_name(&self) -> &str {
                &self.host
            }

            fn is_remote_lock_lost(&self) -> bool {
                self.lost.load(Ordering::Acquire)
            }

            fn wait_remote_lock_lost(&self) -> impl std::future::Future<Output = ()> + Send {
                let lost = Arc::clone(&self.lost);
                let mut rx = self.rx.clone();
                async move {
                    loop {
                        if *rx.borrow_and_update() || lost.load(Ordering::Acquire) {
                            return;
                        }
                        if rx.changed().await.is_err() {
                            if lost.load(Ordering::Acquire) {
                                return;
                            }
                            std::future::pending::<()>().await;
                        }
                    }
                }
            }

            fn release_permit(
                self,
            ) -> impl std::future::Future<Output = iosmux_core::Result<()>> + Send {
                let released = Arc::clone(&self.released);
                async move {
                    released.store(true, Ordering::Release);
                    Ok(())
                }
            }
        }

        // 1. Pre-lost lock fails closed before polling body and still releases permit.
        let (tx1, rx1) = tokio::sync::watch::channel(true);
        let _keep_tx1 = tx1;
        let released1 = Arc::new(AtomicBool::new(false));
        let body_polled = Arc::new(AtomicBool::new(false));
        let p1 = FakeRemotePermit {
            host: "macbox".into(),
            lost: Arc::new(AtomicBool::new(true)),
            rx: rx1,
            released: Arc::clone(&released1),
        };
        let polled_c = Arc::clone(&body_polled);
        let err1 = run_with_permit(p1, "build", async move {
            polled_c.store(true, Ordering::Release);
            Ok::<_, anyhow::Error>(())
        })
        .await
        .unwrap_err();
        assert!(!body_polled.load(Ordering::Acquire));
        assert!(released1.load(Ordering::Acquire));
        assert!(
            err1.downcast_ref::<IosmuxError>()
                .is_some_and(|e| matches!(e, IosmuxError::PhaseViolation { .. }))
        );
        assert!(
            err1.to_string()
                .contains("remote host lock lost on `macbox`")
        );

        // 2. Mid-flight lock loss cancels and drops the running future immediately and releases.
        let (tx2, rx2) = tokio::sync::watch::channel(false);
        let lost2 = Arc::new(AtomicBool::new(false));
        let released2 = Arc::new(AtomicBool::new(false));
        let dropped2 = Arc::new(AtomicBool::new(false));
        struct DropFlag(Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let p2 = FakeRemotePermit {
            host: "macbox".into(),
            lost: Arc::clone(&lost2),
            rx: rx2,
            released: Arc::clone(&released2),
        };
        let lost2_bg = Arc::clone(&lost2);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            lost2_bg.store(true, Ordering::Release);
            let _ = tx2.send(true);
        });
        let dropped2_c = Arc::clone(&dropped2);
        let err2 = tokio::time::timeout(
            Duration::from_secs(2),
            run_with_permit(p2, "xctest on `sim-1`", async move {
                let _guard = DropFlag(dropped2_c);
                std::future::pending::<Result<()>>().await
            }),
        )
        .await
        .expect("mid-flight remote lock loss must cancel promptly")
        .unwrap_err();
        assert!(dropped2.load(Ordering::Acquire));
        assert!(released2.load(Ordering::Acquire));
        assert!(
            err2.downcast_ref::<IosmuxError>()
                .is_some_and(|e| matches!(e, IosmuxError::PhaseViolation { .. }))
        );
        assert!(
            err2.to_string()
                .contains("remote host lock lost on `macbox`")
        );

        // 3. Normal success and body errors both unconditionally release the permit.
        let (_tx3, rx3) = tokio::sync::watch::channel(false);
        let released3 = Arc::new(AtomicBool::new(false));
        let p3 = FakeRemotePermit {
            host: "macbox".into(),
            lost: Arc::new(AtomicBool::new(false)),
            rx: rx3,
            released: Arc::clone(&released3),
        };
        let val = run_with_permit(p3, "dev on `sim-1`", async { Ok::<_, anyhow::Error>(42) })
            .await
            .unwrap();
        assert_eq!(val, 42);
        assert!(released3.load(Ordering::Acquire));

        let (_tx4, rx4) = tokio::sync::watch::channel(false);
        let released4 = Arc::new(AtomicBool::new(false));
        let p4 = FakeRemotePermit {
            host: "macbox".into(),
            lost: Arc::new(AtomicBool::new(false)),
            rx: rx4,
            released: Arc::clone(&released4),
        };
        let err4 = run_with_permit(p4, "exec:tap on `sim-1`", async {
            Err::<(), _>(anyhow::anyhow!("boom"))
        })
        .await
        .unwrap_err();
        assert!(err4.to_string().contains("boom"));
        assert!(released4.load(Ordering::Acquire));
    }

    #[test]
    fn classifies_exec_actions_read_only_vs_mutating() {
        assert!(exec_action_is_read_only(&ExecAction::Ax {
            all: false,
            limit: 60,
            interactive: false,
            split_detail: false,
        }));
        assert!(exec_action_is_read_only(&ExecAction::Screenshot {
            out: PathBuf::from("out.png"),
            annotate: false,
        }));
        assert!(exec_action_is_read_only(&ExecAction::Logs {
            bundle_id: None,
            lines: 50,
        }));
        assert!(exec_action_is_read_only(&ExecAction::ListApps));
        assert!(exec_action_is_read_only(&ExecAction::Alert {
            action: "status".into(),
            label: None,
            confirm_risky: false,
        }));
        assert!(!exec_action_is_read_only(&ExecAction::Alert {
            action: "dismiss".into(),
            label: None,
            confirm_risky: false,
        }));
        assert!(!exec_action_is_read_only(&ExecAction::Tap {
            x: 10.0,
            y: 20.0
        }));
        assert!(!exec_action_is_read_only(&ExecAction::Open {
            bundle_id: "com.apple.Preferences".into()
        }));
        assert!(!exec_action_is_read_only(&ExecAction::DefaultsWrite {
            bundle_id: "com.example.app".into(),
            key: "k".into(),
            value: "v".into(),
            value_type: None,
        }));
    }

    #[test]
    fn resolves_ephemeral_kind_archive_options_and_example_toml() {
        assert_eq!(
            parse_ephemeral_device_kind("iphone_sim").unwrap(),
            DeviceKind::IphoneSim
        );
        assert_eq!(
            parse_ephemeral_device_kind("ipad-sim").unwrap(),
            DeviceKind::IpadSim
        );
        assert_eq!(
            parse_ephemeral_device_kind("vision").unwrap(),
            DeviceKind::VisionSim
        );
        assert!(parse_ephemeral_device_kind("usb").is_err());

        let example_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("iosmux.example.toml");
        let cfg = IosmuxConfig::from_file(&example_path).unwrap();
        let macbox = cfg
            .hosts
            .get("macbox")
            .expect("macbox host in example toml");
        assert!(macbox.uses_remote_lock());
        assert_eq!(macbox.effective_lock_timeout_secs(), 300);
        assert_eq!(macbox.effective_build_timeout_secs(), 600);
        assert_eq!(macbox.effective_xctest_timeout_secs(), 900);

        let mgr = HostPhaseManager::from_config(&cfg);
        let opts = resolve_archive_options(
            &cfg,
            &mgr,
            PathBuf::from("./App.xcodeproj"),
            Some("macbox".into()),
            PathBuf::from("./build/App.xcarchive"),
            Some("App".into()),
            "Release".into(),
            "iphoneos".into(),
            None,
            None,
            None,
            Some(180),
            Some(900),
            false,
            vec![],
            false,
        )
        .unwrap();
        assert_eq!(opts.host_name, "macbox");
        assert_eq!(opts.ssh_target.as_deref(), Some("macbox"));
        assert_eq!(opts.lock_timeout_secs, Some(180));
        assert_eq!(opts.build_timeout_secs, Some(900));
        assert!(opts.host_config.is_some());
        assert!(opts.phase_manager.is_some());

        let missing_err = resolve_bearer_token_from_env("IOSMUX_TEST_MISSING_ENV_VAR_999")
            .unwrap_err()
            .to_string();
        assert!(missing_err.contains("IOSMUX_TEST_MISSING_ENV_VAR_999"));

        // Ephemeral checkout spec PID lifecycle semantics (detached by default for manual CLI
        // and for kept/streaming `iosmux dev` clones; PID-bound for ephemeral auto-checkin runs).
        let cli_detached = build_cli_ephemeral_checkout_spec(
            "11111111-2222-3333-4444-555555555555".into(),
            "agent-1".into(),
            1800,
            4,
            false,
            DeviceKind::IphoneSim,
            false,
            None,
        );
        assert_eq!(cli_detached.pid, None);

        let cli_pinned = build_cli_ephemeral_checkout_spec(
            "11111111-2222-3333-4444-555555555555".into(),
            "agent-1".into(),
            1800,
            4,
            true,
            DeviceKind::IpadSim,
            true,
            Some(4242),
        );
        assert_eq!(cli_pinned.pid, Some(4242));

        let dev_keep = build_dev_ephemeral_checkout_spec(
            "11111111-2222-3333-4444-555555555555".into(),
            "agent-1".into(),
            4,
            true,
            false,
        );
        assert_eq!(dev_keep.pid, None);

        let dev_preview = build_dev_ephemeral_checkout_spec(
            "11111111-2222-3333-4444-555555555555".into(),
            "agent-1".into(),
            4,
            false,
            true,
        );
        assert_eq!(dev_preview.pid, None);

        let dev_auto_checkin = build_dev_ephemeral_checkout_spec(
            "11111111-2222-3333-4444-555555555555".into(),
            "agent-1".into(),
            4,
            false,
            false,
        );
        assert_eq!(dev_auto_checkin.pid, Some(std::process::id()));
    }
}
