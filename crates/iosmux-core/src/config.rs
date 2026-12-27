use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{IosmuxError, Result};
use crate::types::DeviceKind;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IosmuxConfig {
    #[serde(default)]
    pub hosts: HashMap<String, HostConfig>,
    #[serde(default)]
    pub devices: Vec<DeviceConfig>,
    #[serde(default)]
    pub qa: QaConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HostTransport {
    #[default]
    Local,
    Ssh,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SimslimMode {
    #[default]
    Auto,
    Manual,
    Off,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HostProviderKind {
    /// Pre-provisioned bare-metal or static SSH/local host (health/SSH probe only).
    #[default]
    Static,
    /// Proxmox VE node managing a macOS KVM (OpenCore) or Linux x86sim/vphone VM via `qm`.
    Proxmox,
    /// Local Docker + KVM `macbox` / `reims-ctl` macOS VM (Docker container + QMP socket).
    Macbox,
    /// Apple Silicon macOS Virtualization.framework VM managed via Cirrus Labs `tart` CLI.
    Tart,
    /// Apple Silicon macOS/Linux VM managed via `trycua/lume` CLI (`lume ls/run/stop/clone/delete`).
    Lume,
    /// GPU-less Linux macOS/iOS simulator VM managed via `Developing-Gamer/agent-sim`.
    AgentSim,
    /// Local or remote QEMU VM managed directly via QMP socket (+ optional launch command).
    Qemu,
    /// Generic shell-hook provider for Corellium, AWS EC2 Mac, Orka, Lume, UTM, Scaleway, etc.
    Custom,
}

pub const DEFAULT_LOCK_TIMEOUT_SECS: u64 = 300;
pub const DEFAULT_BUILD_TIMEOUT_SECS: u64 = 600;
pub const DEFAULT_XCTEST_TIMEOUT_SECS: u64 = 900;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostConfig {
    #[serde(default)]
    pub transport: HostTransport,
    #[serde(default)]
    pub ssh_target: Option<String>,
    /// Optional host infrastructure provider (`static`, `proxmox`, `macbox`, `tart`, `qemu`, `custom`).
    #[serde(default)]
    pub provider: HostProviderKind,
    /// Optional SSH target for the hypervisor/host manager (e.g., `root@pve01` or Apple Silicon host running `tart`).
    /// When omitted, provider commands run locally.
    #[serde(default)]
    pub provider_ssh_target: Option<String>,
    /// Proxmox VE node name (informational / pvesh context).
    #[serde(default)]
    pub pve_node: Option<String>,
    /// Proxmox VMID managed by this host entry.
    #[serde(default)]
    pub vmid: Option<u32>,
    /// Optional Proxmox golden template VMID for `iosmux host clone`.
    #[serde(default)]
    pub template_vmid: Option<u32>,
    /// Whether `iosmux host park` on Proxmox suspends RAM to disk (`qm suspend --todisk 1`) vs paused-in-RAM.
    #[serde(default)]
    pub park_to_disk: bool,
    /// Default snapshot name used when none is explicitly passed.
    #[serde(default)]
    pub default_snapshot: Option<String>,
    /// Docker container name for `provider = "macbox"` (default: `"macbox"`).
    #[serde(default)]
    pub container_name: Option<String>,
    /// QEMU Machine Protocol (QMP) Unix socket path for `macbox` or `qemu` providers.
    #[serde(default)]
    pub qmp_socket: Option<String>,
    /// VM name for `tart` (or display label for `qemu`).
    #[serde(default)]
    pub vm_name: Option<String>,
    /// Template image for `tart clone` (e.g. `ghcr.io/cirruslabs/macos-sequoia-xcode:latest`).
    #[serde(default)]
    pub template_image: Option<String>,
    /// Optional cold-start launch command for `qemu` when the QMP socket is not yet running.
    #[serde(default)]
    pub launch_cmd: Option<String>,
    /// Custom shell hooks for `provider = "custom"` (supports `{host}`, `{snapshot}`, `{new_id}` placeholders).
    #[serde(default)]
    pub status_cmd: Option<String>,
    #[serde(default)]
    pub up_cmd: Option<String>,
    #[serde(default)]
    pub park_cmd: Option<String>,
    #[serde(default)]
    pub stop_cmd: Option<String>,
    #[serde(default)]
    pub snapshot_cmd: Option<String>,
    #[serde(default)]
    pub rollback_cmd: Option<String>,
    #[serde(default)]
    pub clone_cmd: Option<String>,
    #[serde(default)]
    pub destroy_cmd: Option<String>,
    /// Timeout in seconds when waiting for SSH readiness after `host up`.
    #[serde(default = "default_boot_timeout_secs")]
    pub boot_timeout_secs: u64,
    #[serde(default = "default_memory_budget")]
    pub memory_budget_gb: u32,
    #[serde(default = "default_true")]
    pub enforce_two_phase: bool,
    #[serde(default = "default_build_jobs")]
    pub build_jobs: u32,
    #[serde(default = "default_max_concurrent_sims")]
    pub max_concurrent_sims: usize,
    #[serde(default)]
    pub simslim_mode: SimslimMode,
    #[serde(default = "default_simslim_except")]
    pub simslim_except: Vec<String>,
    #[serde(default = "default_anim_drag")]
    pub animation_drag_coefficient: f32,
    /// Minimum free/available host RAM percentage required before cold-booting a simulator (0 disables gate).
    #[serde(default = "default_min_free_ram_pct")]
    pub min_free_ram_pct: u8,
    /// Minimum free host disk space in GiB required before remote `xcodebuild`/`archive` builds
    /// or ephemeral simulator clones (`0` disables gate, default `5`).
    #[serde(default = "default_min_free_disk_gb")]
    pub min_free_disk_gb: u32,
    /// Serialize cold simulator boots on this host via cross-process lock to prevent boot storms.
    #[serde(default = "default_true")]
    pub serialize_cold_boots: bool,
    /// Deadline in seconds when waiting for host phase/slot/upload/cold-boot locks (default 300s).
    #[serde(default)]
    pub lock_timeout_secs: Option<u64>,
    /// Enable authoritative remote Mac lock over SSH (default: `true` for SSH hosts with `enforce_two_phase = true`, `false` otherwise).
    #[serde(default)]
    pub remote_lock: Option<bool>,
    /// Timeout in seconds for `xcodebuild` / archive shell commands on this host (default 600s).
    #[serde(default)]
    pub build_timeout_secs: Option<u64>,
    /// Timeout in seconds for `xcodebuild test` / XCTest invocations on this host (default 900s).
    #[serde(default)]
    pub xctest_timeout_secs: Option<u64>,
    /// Optional `simslim --profile <file.json>` path for custom daemon slimming profiles.
    #[serde(default)]
    pub simslim_profile: Option<String>,
    /// Optional idle TTL in seconds for warm ephemeral simulator clone pool retention.
    #[serde(default)]
    pub warm_idle_secs: Option<u64>,
    /// Optional simulator template UDID used to clone ephemeral per-agent simulators (`xcrun simctl clone`).
    #[serde(default)]
    pub ephemeral_template_udid: Option<String>,
    /// Optional cap on concurrently cloned ephemeral simulators on this host.
    #[serde(default)]
    pub max_ephemeral_clones: Option<usize>,
}

impl HostConfig {
    /// Whether this host should engage the authoritative remote Mac lock over SSH.
    /// Defaults to `true` for `HostTransport::Ssh` when `enforce_two_phase` is enabled, `false` otherwise.
    pub fn uses_remote_lock(&self) -> bool {
        self.remote_lock
            .unwrap_or(self.transport == HostTransport::Ssh && self.enforce_two_phase)
    }

    /// Effective deadline in seconds when waiting for host locks (default 300s).
    pub fn effective_lock_timeout_secs(&self) -> u64 {
        self.lock_timeout_secs
            .unwrap_or(DEFAULT_LOCK_TIMEOUT_SECS)
            .max(1)
    }

    /// Effective timeout in seconds for `xcodebuild` builds/archives on this host (default 600s).
    pub fn effective_build_timeout_secs(&self) -> u64 {
        self.build_timeout_secs
            .unwrap_or(DEFAULT_BUILD_TIMEOUT_SECS)
            .max(1)
    }

    /// Effective timeout in seconds for XCTest runs on this host (default 900s).
    pub fn effective_xctest_timeout_secs(&self) -> u64 {
        self.xctest_timeout_secs
            .unwrap_or(DEFAULT_XCTEST_TIMEOUT_SECS)
            .max(1)
    }
}

impl Default for HostConfig {
    fn default() -> Self {
        Self {
            transport: HostTransport::Local,
            ssh_target: None,
            provider: HostProviderKind::Static,
            provider_ssh_target: None,
            pve_node: None,
            vmid: None,
            template_vmid: None,
            park_to_disk: false,
            default_snapshot: None,
            container_name: None,
            qmp_socket: None,
            vm_name: None,
            template_image: None,
            launch_cmd: None,
            status_cmd: None,
            up_cmd: None,
            park_cmd: None,
            stop_cmd: None,
            snapshot_cmd: None,
            rollback_cmd: None,
            clone_cmd: None,
            destroy_cmd: None,
            boot_timeout_secs: default_boot_timeout_secs(),
            memory_budget_gb: default_memory_budget(),
            enforce_two_phase: true,
            build_jobs: default_build_jobs(),
            max_concurrent_sims: default_max_concurrent_sims(),
            simslim_mode: SimslimMode::Auto,
            simslim_except: default_simslim_except(),
            animation_drag_coefficient: default_anim_drag(),
            min_free_ram_pct: default_min_free_ram_pct(),
            min_free_disk_gb: default_min_free_disk_gb(),
            serialize_cold_boots: true,
            lock_timeout_secs: None,
            remote_lock: None,
            build_timeout_secs: None,
            xctest_timeout_secs: None,
            simslim_profile: None,
            warm_idle_secs: None,
            ephemeral_template_udid: None,
            max_ephemeral_clones: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SimBackend {
    /// Automatically pick the best available simulator UI backend on the host
    /// (`axe` -> `sim-use` -> `agent-device` -> `baguette`) with runtime fallback.
    Auto,
    #[default]
    AgentDevice,
    Baguette,
    SimUse,
    Axe,
}

impl SimBackend {
    /// Ordered preference list when resolving `SimBackend::Auto`.
    pub const AUTO_CHAIN: [SimBackend; 4] = [
        SimBackend::Axe,
        SimBackend::SimUse,
        SimBackend::AgentDevice,
        SimBackend::Baguette,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum X86SimParkMode {
    /// Freeze running phone with cgroup v2 (`0%` CPU, `~0.15s` instant resume).
    #[default]
    Pause,
    /// Fully stop the phone (`x86sim stop`, releases all RAM).
    Stop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum X86SimFidelity {
    /// Render 3x devices at 2x with reduced transparency/motion (recommended on Polaris/iGPUs).
    #[default]
    Fast,
    /// Native 3x Retina scale and full Liquid Glass effects.
    High,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct DeviceConfig {
    pub id: String,
    pub driver: String,
    pub kind: DeviceKind,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub udid: Option<String>,
    #[serde(default = "default_pixel_density")]
    pub pixel_density: u8,
    #[serde(default)]
    pub agent_device_cmd: Option<String>,
    #[serde(default)]
    pub sim_backend: SimBackend,
    #[serde(default = "default_split_x")]
    pub split_view_detail_x_ratio: f32,
    #[serde(default = "default_split_diff")]
    pub split_view_min_diff: f32,
    /// Per-command subprocess timeout in seconds (prevents hung drivers/QMP/SSH).
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    /// Optional port hint for `iosmux stream <device>`.
    #[serde(default)]
    pub stream_port: Option<u16>,
    // x86sim fields
    #[serde(default)]
    pub binary: Option<String>,
    #[serde(default)]
    pub park_mode: X86SimParkMode,
    #[serde(default)]
    pub fidelity: X86SimFidelity,
    #[serde(default = "default_simfb_max_inflight")]
    pub simfb_max_inflight: u8,
    #[serde(default = "default_darling_rpc_spin")]
    pub darling_rpc_spin: u32,
    #[serde(default)]
    pub simfb_surface_lock: bool,
    #[serde(default = "default_simfb_copy_threads")]
    pub simfb_copy_threads: u8,
    #[serde(default = "default_io_boot_max")]
    pub io_boot_max: String,
    /// Auto-rotate long-lived x86sim instances before upstream's 24h timeout (#763).
    #[serde(default = "default_max_uptime_secs")]
    pub max_uptime_secs: u64,
    /// Auto-rotate long-lived `darlingserver` instances whose PSS + SwapPss exceeds this MiB limit (`0` disables).
    #[serde(default = "default_darling_max_mem_mb")]
    pub darling_max_mem_mb: u64,
    /// Optional x86sim pool name for dynamic lease checkout (`x86sim pool take`).
    #[serde(default)]
    pub x86sim_pool: Option<String>,
    /// Optional capability tags for `x86sim pool take --needs ...` (e.g. `["safari", "assets"]`).
    #[serde(default)]
    pub x86sim_pool_needs: Vec<String>,
    /// Optional `x86sim aot features preset` applied before cold boot (`full` | `lean` | `minimal`).
    #[serde(default)]
    pub x86sim_features_preset: Option<String>,
    /// Bypass `x86sim` host load-average guard (`X86SIM_MAX_LOAD=0`) on busy multi-agent workstations.
    #[serde(default)]
    pub ignore_load_limit: bool,
    /// Override shared JIT cache background autosave protection
    /// (`X86SIM_A64_JITCACHE_AUTOSAVE=0`, `X86SIM_A64_AOT_LIVE=0`).
    ///
    /// - `None` (default / auto): probes installed `x86sim --version`; enforces the guard on
    ///   `< 0.19.1` (or unparseable versions) to prevent cross-PID-namespace `.tmp.<getpid()>`
    ///   cache corruption (`x86sim/x86sim#843`), and allows live JIT/AOT autosave on `>= 0.19.1`
    ///   (fixed upstream in `x86sim/x86sim#844` + `x86sim/dynarmic#19` / `#851`).
    /// - `Some(true)`: always enforce the guard regardless of `x86sim` version.
    /// - `Some(false)`: always disable the guard regardless of `x86sim` version.
    ///
    /// Explicit `X86SIM_A64_JITCACHE_AUTOSAVE` / `X86SIM_A64_AOT_LIVE` environment variables
    /// always take precedence over this setting.
    #[serde(default)]
    pub disable_shared_jitcache_autosave: Option<bool>,
    // vphone fields
    #[serde(default)]
    pub qmp_socket: Option<String>,
    #[serde(default)]
    pub vphone_cli: Option<String>,
    /// Optional `VphoneDriver` transport selector (e.g. `"vphone-sock"`/`"macos"` for macOS `vphone.sock`
    /// vs `"vphone-linux"`/`"qmp"` for Linux `vphone-linux`).
    #[serde(default)]
    pub vphone_transport: Option<String>,
    /// Explicit macOS `vphone.sock` Unix domain socket path for `VphoneDriver`.
    #[serde(default)]
    pub vphone_socket: Option<String>,
    #[serde(default = "default_true")]
    pub pregrant_tcc: bool,
    #[serde(default = "default_true")]
    pub park_with_qmp_stop: bool,
    // usb fields
    #[serde(default)]
    pub agent_iphone_cmd: Option<String>,
    /// Explicit `agent-iphone` daemon Unix socket path (overrides env/XDG discovery,
    /// e.g. `"/run/user/1000/agent-iphone-ipad/daemon.sock"` for `agent-iphone@ipad.service`).
    #[serde(default)]
    pub agent_iphone_socket: Option<String>,
    /// Explicit `agent-iphone` runtime directory containing `daemon.sock` (e.g.
    /// `"/run/user/1000/agent-iphone-ipad"`). Propagated as `AGENT_IPHONE_RUNTIME_DIR`.
    #[serde(default)]
    pub agent_iphone_runtime_dir: Option<String>,
    /// Controls whether `UsbDriver` acquires/renews/releases the `agent-iphone` daemon
    /// `control_lock` (preserving `keep_awake`) and attaches `session_key` / `AGENT_IPHONE_SESSION`.
    ///
    /// - `None` (default): enabled (`true`) automatically for USB/CoreDevice physical devices so
    ///   `agent-iphone >= 0.4.33` (`lock_policy = "strict"` by default) works out of the box,
    ///   and `false` for non-USB drivers.
    /// - `Some(true)`: always bridge control locks.
    /// - `Some(false)`: explicitly opt out of bridging control locks.
    #[serde(default)]
    pub bridge_control_lock: Option<bool>,
    /// Direct IP address for a Wi-Fi LAN (`--wifi-host`) or Tailscale WAN (`--tailnet-ip`) iOS device.
    #[serde(default)]
    pub device_ip: Option<String>,
    #[serde(default = "default_true")]
    pub prefer_zero_wda_ios27: bool,
    // cf-do-fleet remote coordinator fields (`driver = "fleet"`)
    /// Base URL of the `FleetCoordinatorDO` Worker (e.g. `https://fleet.example.workers.dev`).
    #[serde(default)]
    pub fleet_url: Option<String>,
    /// Coordinator fleet namespace (`x-fleet-id` header, default `"global-fleet"`).
    #[serde(default)]
    pub fleet_id: Option<String>,
    /// Literal `FLEET_API_TOKEN` (prefer `fleet_token_env` so secrets stay out of `iosmux.toml`).
    #[serde(default, skip_serializing)]
    pub fleet_token: Option<String>,
    /// Environment variable holding `FLEET_API_TOKEN` (default tries `IOSMUX_FLEET_TOKEN`, `FLEET_API_TOKEN`).
    #[serde(default)]
    pub fleet_token_env: Option<String>,
    /// Lease owner label sent to `POST /leases/acquire`.
    #[serde(default)]
    pub fleet_owner: Option<String>,
    /// Optional warm-slot affinity bundle ID sent to `POST /leases/acquire`.
    #[serde(default)]
    pub fleet_bundle_id: Option<String>,
    /// Requested fleet lease TTL in seconds (default `300`, allowed `30..=3600`).
    #[serde(default = "default_fleet_ttl_secs")]
    pub fleet_ttl_secs: u64,
    /// Optional tier preference (`"bare-metal"` or `"cf-container"`).
    #[serde(default)]
    pub fleet_prefer_tier: Option<String>,
    /// Allow non-loopback plain `http://` coordinator URLs (default `false`; loopback `http://127.0.0.1` is always allowed).
    #[serde(default)]
    pub fleet_allow_insecure_http: bool,
}

impl std::fmt::Debug for DeviceConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceConfig")
            .field("id", &self.id)
            .field("driver", &self.driver)
            .field("kind", &self.kind)
            .field("enabled", &self.enabled)
            .field("host", &self.host)
            .field("udid", &self.udid)
            .field("pixel_density", &self.pixel_density)
            .field("agent_device_cmd", &self.agent_device_cmd)
            .field("sim_backend", &self.sim_backend)
            .field("split_view_detail_x_ratio", &self.split_view_detail_x_ratio)
            .field("split_view_min_diff", &self.split_view_min_diff)
            .field("timeout_secs", &self.timeout_secs)
            .field("stream_port", &self.stream_port)
            .field("binary", &self.binary)
            .field("park_mode", &self.park_mode)
            .field("fidelity", &self.fidelity)
            .field("simfb_max_inflight", &self.simfb_max_inflight)
            .field("darling_rpc_spin", &self.darling_rpc_spin)
            .field("simfb_surface_lock", &self.simfb_surface_lock)
            .field("simfb_copy_threads", &self.simfb_copy_threads)
            .field("io_boot_max", &self.io_boot_max)
            .field("max_uptime_secs", &self.max_uptime_secs)
            .field("darling_max_mem_mb", &self.darling_max_mem_mb)
            .field("x86sim_pool", &self.x86sim_pool)
            .field("x86sim_pool_needs", &self.x86sim_pool_needs)
            .field("x86sim_features_preset", &self.x86sim_features_preset)
            .field("ignore_load_limit", &self.ignore_load_limit)
            .field(
                "disable_shared_jitcache_autosave",
                &self.disable_shared_jitcache_autosave,
            )
            .field("qmp_socket", &self.qmp_socket)
            .field("vphone_cli", &self.vphone_cli)
            .field("vphone_transport", &self.vphone_transport)
            .field("vphone_socket", &self.vphone_socket)
            .field("pregrant_tcc", &self.pregrant_tcc)
            .field("park_with_qmp_stop", &self.park_with_qmp_stop)
            .field("agent_iphone_cmd", &self.agent_iphone_cmd)
            .field("agent_iphone_socket", &self.agent_iphone_socket)
            .field("agent_iphone_runtime_dir", &self.agent_iphone_runtime_dir)
            .field("bridge_control_lock", &self.bridge_control_lock)
            .field("device_ip", &self.device_ip)
            .field("prefer_zero_wda_ios27", &self.prefer_zero_wda_ios27)
            .field("fleet_url", &self.fleet_url)
            .field("fleet_id", &self.fleet_id)
            .field(
                "fleet_token",
                &self.fleet_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("fleet_token_env", &self.fleet_token_env)
            .field("fleet_owner", &self.fleet_owner)
            .field("fleet_bundle_id", &self.fleet_bundle_id)
            .field("fleet_ttl_secs", &self.fleet_ttl_secs)
            .field("fleet_prefer_tier", &self.fleet_prefer_tier)
            .field("fleet_allow_insecure_http", &self.fleet_allow_insecure_http)
            .finish()
    }
}

impl DeviceConfig {
    /// Whether `agent-iphone` daemon `control_lock` bridging is active for this device.
    ///
    /// Defaults to `true` for USB / CoreDevice physical iOS devices (`driver == "usb"` or
    /// `PhysicalIphone` / `PhysicalIpad`) when `bridge_control_lock` is omitted (`None`),
    /// matching `agent-iphone >= 0.4.33`'s `lock_policy = "strict"` default. Explicit
    /// `Some(false)` still opts out cleanly.
    pub fn effective_bridge_control_lock(&self) -> bool {
        match self.bridge_control_lock {
            Some(v) => v,
            None => {
                self.driver.eq_ignore_ascii_case("usb")
                    || matches!(
                        self.kind,
                        DeviceKind::PhysicalIphone | DeviceKind::PhysicalIpad
                    )
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QaConfig {
    #[serde(default = "default_min_body_std")]
    pub min_body_std: f32,
    #[serde(default = "default_near_dup_l1")]
    pub near_dup_l1_threshold: f32,
    #[serde(default = "default_same_text_l1")]
    pub same_text_l1_threshold: f32,
    #[serde(default = "default_cross_mode_l1")]
    pub cross_mode_l1_threshold: f32,
    #[serde(default = "default_true")]
    pub reject_os_popups: bool,
    #[serde(default = "default_true")]
    pub reject_loading_spinners: bool,
}

impl Default for QaConfig {
    fn default() -> Self {
        Self {
            min_body_std: default_min_body_std(),
            near_dup_l1_threshold: default_near_dup_l1(),
            same_text_l1_threshold: default_same_text_l1(),
            cross_mode_l1_threshold: default_cross_mode_l1(),
            reject_os_popups: true,
            reject_loading_spinners: true,
        }
    }
}

fn default_memory_budget() -> u32 {
    16
}
fn default_boot_timeout_secs() -> u64 {
    180
}
fn default_build_jobs() -> u32 {
    2
}
fn default_max_concurrent_sims() -> usize {
    2
}
fn default_simslim_except() -> Vec<String> {
    vec!["pim".into(), "apps".into(), "search".into()]
}
fn default_anim_drag() -> f32 {
    0.01
}
fn default_min_free_ram_pct() -> u8 {
    crate::sim_guard::DEFAULT_MIN_FREE_RAM_PCT
}
fn default_min_free_disk_gb() -> u32 {
    crate::sim_guard::DEFAULT_MIN_FREE_DISK_GB
}
fn default_true() -> bool {
    true
}
fn default_pixel_density() -> u8 {
    2
}
fn default_split_x() -> f32 {
    0.34
}
fn default_split_diff() -> f32 {
    0.65
}
fn default_timeout_secs() -> u64 {
    90
}
fn default_min_body_std() -> f32 {
    3.0
}
fn default_near_dup_l1() -> f32 {
    1.0
}
fn default_same_text_l1() -> f32 {
    3.5
}
fn default_cross_mode_l1() -> f32 {
    0.8
}
fn default_simfb_max_inflight() -> u8 {
    1
}
fn default_darling_rpc_spin() -> u32 {
    256
}
fn default_simfb_copy_threads() -> u8 {
    4
}
fn default_io_boot_max() -> String {
    "400M".into()
}
fn default_max_uptime_secs() -> u64 {
    82_800 // 23h (< upstream 86400s timeout in x86sim#763)
}
fn default_darling_max_mem_mb() -> u64 {
    256
}
fn default_fleet_ttl_secs() -> u64 {
    300
}

/// Resolve config path in priority order:
/// 1. explicit CLI flag (`--config`)
/// 2. `$IOSMUX_CONFIG` environment variable
/// 3. `./iosmux.local.toml`
/// 4. `./iosmux.toml`
/// 5. `$XDG_CONFIG_HOME/iosmux/config.toml` (or `~/.config/iosmux/config.toml`)
/// 6. `./iosmux.example.toml`
pub fn resolve_config_path(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }
    if let Ok(env_p) = std::env::var("IOSMUX_CONFIG")
        && !env_p.trim().is_empty()
    {
        return Some(PathBuf::from(env_p));
    }
    for local in ["iosmux.local.toml", "iosmux.toml"] {
        let p = PathBuf::from(local);
        if p.exists() {
            return Some(p);
        }
    }
    let xdg = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")));
    if let Some(cfg_dir) = xdg {
        let p = cfg_dir.join("iosmux").join("config.toml");
        if p.exists() {
            return Some(p);
        }
    }
    let example = PathBuf::from("iosmux.example.toml");
    if example.exists() {
        return Some(example);
    }
    None
}

impl IosmuxConfig {
    pub fn from_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        let cfg: Self = toml::from_str(&raw).map_err(|e| IosmuxError::Config(e.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        for (name, host) in &self.hosts {
            if host.transport == HostTransport::Ssh
                && host
                    .ssh_target
                    .as_deref()
                    .is_none_or(|s| s.trim().is_empty())
            {
                return Err(IosmuxError::Config(format!(
                    "host `{name}` uses ssh transport without `ssh_target`"
                )));
            }
            if host
                .simslim_except
                .iter()
                .any(|s| s.eq_ignore_ascii_case("photos"))
            {
                return Err(IosmuxError::Config(format!(
                    "host `{name}` includes `photos` in `simslim_except` — forbidden due to Photos daemon RAM blowup on 16 GB VMs; use `simslim_mode = \"auto\"` instead"
                )));
            }
            if host.build_jobs == 0 {
                return Err(IosmuxError::Config(format!(
                    "host `{name}` has invalid `build_jobs = 0`"
                )));
            }
            if host.max_concurrent_sims == 0 {
                return Err(IosmuxError::Config(format!(
                    "host `{name}` has invalid `max_concurrent_sims = 0` (expected >= 1)"
                )));
            }
            if host.boot_timeout_secs == 0 {
                return Err(IosmuxError::Config(format!(
                    "host `{name}` has invalid `boot_timeout_secs = 0` (expected >= 1)"
                )));
            }
            if host.min_free_ram_pct > 95 {
                return Err(IosmuxError::Config(format!(
                    "host `{name}` has invalid `min_free_ram_pct = {}` (expected 0..=95)",
                    host.min_free_ram_pct
                )));
            }
            if host.lock_timeout_secs == Some(0) {
                return Err(IosmuxError::Config(format!(
                    "host `{name}` has invalid `lock_timeout_secs = 0` (expected >= 1)"
                )));
            }
            if host.build_timeout_secs == Some(0) {
                return Err(IosmuxError::Config(format!(
                    "host `{name}` has invalid `build_timeout_secs = 0` (expected >= 1)"
                )));
            }
            if host.xctest_timeout_secs == Some(0) {
                return Err(IosmuxError::Config(format!(
                    "host `{name}` has invalid `xctest_timeout_secs = 0` (expected >= 1)"
                )));
            }
            if host.remote_lock == Some(true)
                && host
                    .ssh_target
                    .as_deref()
                    .is_none_or(|s| s.trim().is_empty())
            {
                return Err(IosmuxError::Config(format!(
                    "host `{name}` enables `remote_lock = true` without `ssh_target`"
                )));
            }
            match host.provider {
                HostProviderKind::Proxmox
                    if host.vmid.is_none() && host.template_vmid.is_none() =>
                {
                    return Err(IosmuxError::Config(format!(
                        "host `{name}` uses provider `proxmox` without `vmid` or `template_vmid`"
                    )));
                }
                HostProviderKind::Tart
                    if host.vm_name.as_deref().is_none_or(|s| s.trim().is_empty()) =>
                {
                    return Err(IosmuxError::Config(format!(
                        "host `{name}` uses provider `tart` without `vm_name`"
                    )));
                }
                HostProviderKind::Qemu
                    if host
                        .qmp_socket
                        .as_deref()
                        .is_none_or(|s| s.trim().is_empty())
                        && host
                            .launch_cmd
                            .as_deref()
                            .is_none_or(|s| s.trim().is_empty()) =>
                {
                    return Err(IosmuxError::Config(format!(
                        "host `{name}` uses provider `qemu` without `qmp_socket` or `launch_cmd`"
                    )));
                }
                _ => {}
            }
        }
        let mut seen = std::collections::HashSet::new();
        for dev in &self.devices {
            if dev.id.trim().is_empty() {
                return Err(IosmuxError::Config(
                    "device entry has empty `id`".to_string(),
                ));
            }
            if dev.timeout_secs == 0 {
                return Err(IosmuxError::Config(format!(
                    "device `{}` has invalid `timeout_secs = 0` (expected >= 1)",
                    dev.id
                )));
            }
            if !seen.insert(dev.id.as_str()) {
                return Err(IosmuxError::Config(format!(
                    "duplicate device id `{}`",
                    dev.id
                )));
            }
            if let Some(h) = &dev.host
                && !self.hosts.contains_key(h)
            {
                return Err(IosmuxError::Config(format!(
                    "device `{}` references unknown host `{h}`",
                    dev.id
                )));
            }
            if let Some(preset) = dev
                .x86sim_features_preset
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && !matches!(preset, "full" | "lean" | "minimal")
            {
                return Err(IosmuxError::Config(format!(
                    "device `{}` has invalid `x86sim_features_preset = \"{preset}\"` (expected `full`, `lean`, or `minimal`)",
                    dev.id
                )));
            }
            if dev.driver == "fleet" {
                let raw_url = dev
                    .fleet_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        IosmuxError::Config(format!(
                            "device `{}` uses driver `fleet` without `fleet_url`",
                            dev.id
                        ))
                    })?;
                validate_fleet_coordinator_url(&dev.id, raw_url, dev.fleet_allow_insecure_http)?;
                if !(30..=3600).contains(&dev.fleet_ttl_secs) {
                    return Err(IosmuxError::Config(format!(
                        "device `{}` has invalid `fleet_ttl_secs = {}` (expected 30..=3600)",
                        dev.id, dev.fleet_ttl_secs
                    )));
                }
                if let Some(tier) = dev
                    .fleet_prefer_tier
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    && !matches!(tier, "bare-metal" | "cf-container")
                {
                    return Err(IosmuxError::Config(format!(
                        "device `{}` has invalid `fleet_prefer_tier = \"{tier}\"` (expected `bare-metal` or `cf-container`)",
                        dev.id
                    )));
                }
                if let Some(fid) = dev
                    .fleet_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    && (fid.len() > 64
                        || !fid
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')))
                {
                    return Err(IosmuxError::Config(format!(
                        "device `{}` has invalid `fleet_id = \"{fid}\"` (expected 1..=64 ASCII [A-Za-z0-9._-])",
                        dev.id
                    )));
                }
            }
        }
        Ok(())
    }

    /// Resolve a device ID from `self.devices` or an ad-hoc remote/local simulator target
    /// (`sim:<host>:<udid>` or `sim:<host>:<udid>@<iphone|ipad|watch|vision|tv|duo>`).
    ///
    /// Exact matches in `[[devices]]` always take precedence. Ad-hoc targets allow running
    /// multi-form-factor simulator captures, `trust-cert`, or declarative flows across any
    /// available simulator UDID on a configured `[hosts.<name>]` without hardcoding every
    /// UDID in `iosmux.local.toml`.
    pub fn resolve_device(&self, id: &str) -> Result<DeviceConfig> {
        let trimmed = id.trim();
        if let Some(dev) = self.devices.iter().find(|d| d.id == trimmed) {
            return Ok(dev.clone());
        }
        if let Some((host_name, udid, kind_hint)) = parse_adhoc_sim_target(trimmed)? {
            if !self.hosts.contains_key(host_name) {
                let mut host_names: Vec<&str> = self.hosts.keys().map(String::as_str).collect();
                host_names.sort();
                return Err(IosmuxError::DeviceNotFound(format!(
                    "ad-hoc simulator target `{trimmed}` references unknown host `{host_name}` (configured hosts: [{}])",
                    host_names.join(", ")
                )));
            }
            let kind = kind_hint.unwrap_or(DeviceKind::IphoneSim);
            let pixel_density = match kind {
                DeviceKind::IpadSim => 2,
                DeviceKind::WatchSim | DeviceKind::VisionSim | DeviceKind::TvSim => 2,
                _ => 3,
            };
            let mut dev = if let Some(template) = self
                .devices
                .iter()
                .find(|d| d.driver == "sim" && d.host.as_deref() == Some(host_name))
            {
                template.clone()
            } else {
                serde_json::from_value(serde_json::json!({
                    "id": trimmed,
                    "driver": "sim",
                    "kind": kind,
                    "host": host_name,
                    "udid": udid,
                    "pixel_density": pixel_density,
                    "sim_backend": "auto",
                    "enabled": true,
                }))
                .map_err(|e| {
                    IosmuxError::Config(format!("failed to synthesize ad-hoc sim config: {e}"))
                })?
            };
            dev.id = trimmed.to_string();
            dev.driver = "sim".to_string();
            dev.host = Some(host_name.to_string());
            dev.udid = Some(udid.to_string());
            dev.kind = kind;
            dev.pixel_density = pixel_density;
            dev.stream_port = None;
            dev.enabled = true;
            return Ok(dev);
        }

        let valid_ids: Vec<&str> = self.devices.iter().map(|d| d.id.as_str()).collect();
        let hint = if !self.hosts.is_empty() {
            "; or use `sim:<host>:<udid>` for an ad-hoc simulator on a configured host"
        } else {
            ""
        };
        Err(IosmuxError::DeviceNotFound(format!(
            "device `{trimmed}` not found in config (available: [{}]{hint})",
            valid_ids.join(", ")
        )))
    }
}

/// Parse an ad-hoc simulator device specification:
/// `sim:<host>:<udid>` or `sim:<host>:<udid>@<iphone|ipad|watch|vision|tv|duo>`.
///
/// Returns `Ok(None)` when `raw` does not start with `sim:`, `Ok(Some(...))` on a valid
/// ad-hoc target, or `Err(IosmuxError::Config)` when a `sim:...` string is malformed or
/// contains unsafe characters.
pub fn parse_adhoc_sim_target(raw: &str) -> Result<Option<(&str, &str, Option<DeviceKind>)>> {
    let Some(rest) = raw.strip_prefix("sim:") else {
        return Ok(None);
    };
    let Some((host, udid_and_hint)) = rest.split_once(':') else {
        return Err(IosmuxError::Config(format!(
            "invalid ad-hoc simulator target `{raw}` (expected `sim:<host>:<udid>` or `sim:<host>:<udid>@ipad`)"
        )));
    };
    if host.is_empty()
        || host.len() > 64
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(IosmuxError::Config(format!(
            "invalid host `{host}` in ad-hoc simulator target `{raw}`"
        )));
    }
    let (udid, kind_hint) = if let Some((u, hint)) = udid_and_hint.split_once('@') {
        let parsed = match hint.trim().to_ascii_lowercase().as_str() {
            "iphone" | "iphone_sim" => DeviceKind::IphoneSim,
            "ipad" | "ipad_sim" => DeviceKind::IpadSim,
            "watch" | "watch_sim" => DeviceKind::WatchSim,
            "vision" | "vision_sim" | "xros" => DeviceKind::VisionSim,
            "tv" | "tv_sim" => DeviceKind::TvSim,
            "duo" | "duo_sim" => DeviceKind::DuoSim,
            other => {
                return Err(IosmuxError::Config(format!(
                    "unsupported form-factor hint `@{other}` in `{raw}` (expected iphone|ipad|watch|vision|tv|duo)"
                )));
            }
        };
        (u, Some(parsed))
    } else {
        (udid_and_hint, None)
    };
    let valid_udid = !udid.is_empty()
        && udid.len() <= 64
        && udid.as_bytes()[0].is_ascii_alphanumeric()
        && udid.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if !valid_udid {
        return Err(IosmuxError::Config(format!(
            "invalid simulator UDID `{udid}` in ad-hoc target `{raw}` (expected 1..=64 ASCII [A-Za-z0-9-])"
        )));
    }
    Ok(Some((host, udid, kind_hint)))
}

/// Validate a `FleetCoordinatorDO` base URL (`https://`, or loopback `http://`, or `http://` when explicitly opted in).
pub fn validate_fleet_coordinator_url(
    device_id: &str,
    raw_url: &str,
    allow_insecure_http: bool,
) -> Result<()> {
    let trimmed = raw_url.trim();
    let (scheme, rest) = trimmed.split_once("://").ok_or_else(|| {
        IosmuxError::Config(format!(
            "device `{device_id}` has invalid `fleet_url` (missing http:// or https:// scheme)"
        ))
    })?;
    let scheme_lower = scheme.to_ascii_lowercase();
    if scheme_lower != "https" && scheme_lower != "http" {
        return Err(IosmuxError::Config(format!(
            "device `{device_id}` has unsupported `fleet_url` scheme `{scheme}` (expected https or http)"
        )));
    }
    if trimmed
        .bytes()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        || trimmed.contains('\\')
    {
        return Err(IosmuxError::Config(format!(
            "device `{device_id}` has invalid `fleet_url` containing whitespace, control chars, or backslashes"
        )));
    }
    if rest.contains('?') || rest.contains('#') {
        return Err(IosmuxError::Config(format!(
            "device `{device_id}` `fleet_url` must be a base URL without query or fragment"
        )));
    }
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(IosmuxError::Config(format!(
            "device `{device_id}` has invalid `fleet_url` authority (empty or embedded credentials forbidden)"
        )));
    }

    let validate_port = |port_str: &str| -> Result<()> {
        if port_str.is_empty()
            || !port_str.bytes().all(|b| b.is_ascii_digit())
            || port_str.parse::<u16>().ok().is_none_or(|p| p == 0)
        {
            return Err(IosmuxError::Config(format!(
                "device `{device_id}` has invalid port `{port_str}` in `fleet_url`"
            )));
        }
        Ok(())
    };

    let is_loopback = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((ipv6_str, after)) = bracketed.split_once(']') else {
            return Err(IosmuxError::Config(format!(
                "device `{device_id}` has malformed bracketed IPv6 host in `fleet_url`"
            )));
        };
        if !after.is_empty() {
            let Some(port_str) = after.strip_prefix(':') else {
                return Err(IosmuxError::Config(format!(
                    "device `{device_id}` has unexpected trailing authority characters after `]` in `fleet_url`"
                )));
            };
            validate_port(port_str)?;
        }
        let ip = ipv6_str.parse::<std::net::Ipv6Addr>().map_err(|_| {
            IosmuxError::Config(format!(
                "device `{device_id}` has invalid IPv6 address `{ipv6_str}` in `fleet_url`"
            ))
        })?;
        ip.is_loopback()
    } else {
        if authority.contains('[') || authority.contains(']') {
            return Err(IosmuxError::Config(format!(
                "device `{device_id}` has malformed brackets in `fleet_url` authority"
            )));
        }
        let host_part = if let Some((h, port_str)) = authority.split_once(':') {
            if port_str.contains(':') {
                return Err(IosmuxError::Config(format!(
                    "device `{device_id}` has unbracketed IPv6 or extra `:` in `fleet_url` authority"
                )));
            }
            validate_port(port_str)?;
            h
        } else {
            authority
        };
        if host_part.is_empty()
            || host_part.starts_with('.')
            || host_part.contains("..")
            || !host_part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        {
            return Err(IosmuxError::Config(format!(
                "device `{device_id}` has invalid host `{host_part}` in `fleet_url`"
            )));
        }
        let host_lower = host_part.to_ascii_lowercase();
        host_lower == "localhost"
            || host_part
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    };

    if scheme_lower == "http" && !is_loopback && !allow_insecure_http {
        return Err(IosmuxError::Config(format!(
            "device `{device_id}` refuses non-loopback plain `http://` fleet_url `{trimmed}`; use `https://` or set `fleet_allow_insecure_http = true`"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_photos_in_simslim_except() {
        let raw = r#"
[hosts.macbox]
transport = "ssh"
ssh_target = "macbox"
simslim_except = ["pim", "photos"]
"#;
        let cfg: IosmuxConfig = toml::from_str(raw).unwrap();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn parses_example_config_cleanly() {
        let raw = include_str!("../../../iosmux.example.toml");
        let cfg: IosmuxConfig = toml::from_str(raw).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.devices.len(), 5);
    }

    #[test]
    fn validates_x86sim_features_preset() {
        let ok_raw = r#"
[[devices]]
id = "x86-min"
driver = "x86sim"
kind = "x86sim"
udid = "bench"
x86sim_features_preset = "minimal"
"#;
        let ok_cfg: IosmuxConfig = toml::from_str(ok_raw).unwrap();
        ok_cfg.validate().unwrap();
        assert_eq!(
            ok_cfg.devices[0].x86sim_features_preset.as_deref(),
            Some("minimal")
        );

        let bad_raw = r#"
[[devices]]
id = "x86-bad"
driver = "x86sim"
kind = "x86sim"
udid = "bench"
x86sim_features_preset = "ultra"
"#;
        let bad_cfg: IosmuxConfig = toml::from_str(bad_raw).unwrap();
        assert!(bad_cfg.validate().is_err());
    }

    #[test]
    fn validates_darling_max_mem_mb_default_and_override() {
        let default_raw = r#"
[[devices]]
id = "x86-default"
driver = "x86sim"
kind = "x86sim"
udid = "bench"
"#;
        let default_cfg: IosmuxConfig = toml::from_str(default_raw).unwrap();
        default_cfg.validate().unwrap();
        assert_eq!(default_cfg.devices[0].darling_max_mem_mb, 256);

        let override_raw = r#"
[[devices]]
id = "x86-custom"
driver = "x86sim"
kind = "x86sim"
udid = "bench"
darling_max_mem_mb = 512

[[devices]]
id = "x86-disabled"
driver = "x86sim"
kind = "x86sim"
udid = "bench2"
darling_max_mem_mb = 0
"#;
        let override_cfg: IosmuxConfig = toml::from_str(override_raw).unwrap();
        override_cfg.validate().unwrap();
        assert_eq!(override_cfg.devices[0].darling_max_mem_mb, 512);
        assert_eq!(override_cfg.devices[1].darling_max_mem_mb, 0);
    }

    #[test]
    fn validates_disable_shared_jitcache_autosave_default_and_override() {
        let default_raw = r#"
[[devices]]
id = "x86-default"
driver = "x86sim"
kind = "x86sim"
udid = "bench"
"#;
        let default_cfg: IosmuxConfig = toml::from_str(default_raw).unwrap();
        default_cfg.validate().unwrap();
        assert_eq!(
            default_cfg.devices[0].disable_shared_jitcache_autosave,
            None
        );

        let explicit_true_raw = r#"
[[devices]]
id = "x86-force-on"
driver = "x86sim"
kind = "x86sim"
udid = "bench"
disable_shared_jitcache_autosave = true
"#;
        let explicit_true_cfg: IosmuxConfig = toml::from_str(explicit_true_raw).unwrap();
        explicit_true_cfg.validate().unwrap();
        assert_eq!(
            explicit_true_cfg.devices[0].disable_shared_jitcache_autosave,
            Some(true)
        );

        let override_raw = r#"
[[devices]]
id = "x86-opt-out"
driver = "x86sim"
kind = "x86sim"
udid = "bench"
disable_shared_jitcache_autosave = false
"#;
        let override_cfg: IosmuxConfig = toml::from_str(override_raw).unwrap();
        override_cfg.validate().unwrap();
        assert_eq!(
            override_cfg.devices[0].disable_shared_jitcache_autosave,
            Some(false)
        );
    }

    #[test]
    fn validates_host_min_free_ram_pct() {
        let ok_raw = r#"
[hosts.macbox]
transport = "ssh"
ssh_target = "macbox"
min_free_ram_pct = 20
serialize_cold_boots = true
"#;
        let ok_cfg: IosmuxConfig = toml::from_str(ok_raw).unwrap();
        ok_cfg.validate().unwrap();
        assert_eq!(ok_cfg.hosts["macbox"].min_free_ram_pct, 20);
        assert!(ok_cfg.hosts["macbox"].serialize_cold_boots);

        let bad_raw = r#"
[hosts.macbox]
transport = "ssh"
ssh_target = "macbox"
min_free_ram_pct = 99
"#;
        let bad_cfg: IosmuxConfig = toml::from_str(bad_raw).unwrap();
        assert!(bad_cfg.validate().is_err());
    }

    #[test]
    fn validates_fleet_driver_config() {
        let ok_raw = r#"
[[devices]]
id = "fleet-1"
driver = "fleet"
kind = "x86sim"
fleet_url = "https://fleet.example.workers.dev"
fleet_id = "prod-fleet"
fleet_token_env = "FLEET_API_TOKEN"
fleet_ttl_secs = 600
fleet_prefer_tier = "bare-metal"

[[devices]]
id = "fleet-local"
driver = "fleet"
kind = "x86sim"
fleet_url = "http://127.0.0.1:8787"
"#;
        let ok_cfg: IosmuxConfig = toml::from_str(ok_raw).unwrap();
        ok_cfg.validate().unwrap();
        assert_eq!(ok_cfg.devices[0].fleet_ttl_secs, 600);
        assert_eq!(ok_cfg.devices[1].fleet_ttl_secs, 300);

        // Non-loopback plain http without opt-in MUST fail closed.
        let insecure_raw = r#"
[[devices]]
id = "fleet-insecure"
driver = "fleet"
kind = "x86sim"
fleet_url = "http://fleet.internal.example:8787"
"#;
        let insecure_cfg: IosmuxConfig = toml::from_str(insecure_raw).unwrap();
        assert!(insecure_cfg.validate().is_err());

        // Missing fleet_url MUST fail closed.
        let missing_raw = r#"
[[devices]]
id = "fleet-missing"
driver = "fleet"
kind = "x86sim"
"#;
        let missing_cfg: IosmuxConfig = toml::from_str(missing_raw).unwrap();
        assert!(missing_cfg.validate().is_err());

        // Invalid tier MUST fail closed.
        let bad_tier_raw = r#"
[[devices]]
id = "fleet-bad-tier"
driver = "fleet"
kind = "x86sim"
fleet_url = "https://fleet.example.workers.dev"
fleet_prefer_tier = "ec2"
"#;
        let bad_tier_cfg: IosmuxConfig = toml::from_str(bad_tier_raw).unwrap();
        assert!(bad_tier_cfg.validate().is_err());

        // Loopback spoofing, malformed authority, backslashes, credentials, and query/fragment MUST fail closed (H1).
        for bad_url in [
            "http://127.0.0.1.attacker.tld",
            "http://127.evil.com:8787",
            "http://[::1]attacker.tld",
            "http://127.0.0.1\\attacker.com",
            "http://user:pass@127.0.0.1:8787",
            "http://127.0.0.1:8787?leak=1",
            "http://127.0.0.1:8787#frag",
            "http://[::1]:0",
        ] {
            assert!(
                validate_fleet_coordinator_url("fleet-spoof", bad_url, false).is_err(),
                "expected URL to fail closed: {bad_url}"
            );
        }
        // Genuine loopback URLs MUST pass.
        for good_url in [
            "http://127.0.0.1:8787",
            "http://127.0.0.2:9000/v1",
            "http://localhost:8787",
            "http://[::1]:8787",
            "https://fleet.example.workers.dev",
        ] {
            assert!(
                validate_fleet_coordinator_url("fleet-ok", good_url, false).is_ok(),
                "expected valid URL to pass: {good_url}"
            );
        }

        // DeviceConfig Debug & Serialize MUST NOT leak `fleet_token` (L3).
        let secret_raw = r#"
[[devices]]
id = "fleet-secret"
driver = "fleet"
kind = "x86sim"
fleet_url = "https://fleet.example.workers.dev"
fleet_token = "SUPER_SECRET_FLEET_TOKEN_42"
"#;
        let secret_cfg: IosmuxConfig = toml::from_str(secret_raw).unwrap();
        let dbg = format!("{:?}", secret_cfg.devices[0]);
        assert!(!dbg.contains("SUPER_SECRET_FLEET_TOKEN_42"));
        assert!(dbg.contains("[REDACTED]"));
        let serialized = serde_json::to_string(&secret_cfg.devices[0]).unwrap();
        assert!(!serialized.contains("SUPER_SECRET_FLEET_TOKEN_42"));
    }

    #[test]
    fn host_config_defaults_remote_lock_timeouts_and_ephemeral_fields() {
        let ssh_default: IosmuxConfig = toml::from_str(
            r#"
[hosts.macbox]
transport = "ssh"
ssh_target = "macbox"

[hosts.macbox_no_2p]
transport = "ssh"
ssh_target = "macbox"
enforce_two_phase = false

[hosts.macbox_opt_out]
transport = "ssh"
ssh_target = "macbox"
remote_lock = false
lock_timeout_secs = 120
build_timeout_secs = 900
xctest_timeout_secs = 1200
ephemeral_template_udid = "11111111-2222-3333-4444-555555555555"
max_ephemeral_clones = 4

[hosts.local_mac]
transport = "local"
"#,
        )
        .unwrap();
        ssh_default.validate().unwrap();

        let macbox = &ssh_default.hosts["macbox"];
        assert!(macbox.uses_remote_lock());
        assert_eq!(macbox.effective_lock_timeout_secs(), 300);
        assert_eq!(macbox.effective_build_timeout_secs(), 600);
        assert_eq!(macbox.effective_xctest_timeout_secs(), 900);
        assert_eq!(macbox.ephemeral_template_udid, None);
        assert_eq!(macbox.max_ephemeral_clones, None);

        assert!(!ssh_default.hosts["macbox_no_2p"].uses_remote_lock());
        assert!(!ssh_default.hosts["local_mac"].uses_remote_lock());

        let opt_out = &ssh_default.hosts["macbox_opt_out"];
        assert!(!opt_out.uses_remote_lock());
        assert_eq!(opt_out.effective_lock_timeout_secs(), 120);
        assert_eq!(opt_out.effective_build_timeout_secs(), 900);
        assert_eq!(opt_out.effective_xctest_timeout_secs(), 1200);
        assert_eq!(
            opt_out.ephemeral_template_udid.as_deref(),
            Some("11111111-2222-3333-4444-555555555555")
        );
        assert_eq!(opt_out.max_ephemeral_clones, Some(4));

        // Zero timeouts, zero concurrency, empty ssh_target/device id, and remote_lock=true without ssh_target must fail closed.
        for bad in [
            "[hosts.bad]\nlock_timeout_secs = 0\n",
            "[hosts.bad]\nbuild_timeout_secs = 0\n",
            "[hosts.bad]\nxctest_timeout_secs = 0\n",
            "[hosts.bad]\ntransport = \"local\"\nremote_lock = true\n",
            "[hosts.bad]\ntransport = \"ssh\"\nssh_target = \"   \"\n",
            "[hosts.bad]\nmax_concurrent_sims = 0\n",
            "[hosts.bad]\nboot_timeout_secs = 0\n",
            "[[devices]]\nid = \"   \"\ndriver = \"x86sim\"\nkind = \"x86sim\"\n",
            "[[devices]]\nid = \"dev-zero-timeout\"\ndriver = \"x86sim\"\nkind = \"x86sim\"\ntimeout_secs = 0\n",
        ] {
            let cfg: IosmuxConfig = toml::from_str(bad).unwrap();
            assert!(cfg.validate().is_err(), "expected invalid config: {bad}");
        }
    }

    #[test]
    fn v015_bridge_control_lock_simslim_profile_warm_idle_and_vphone_fields() {
        let raw = r#"
[hosts.macbox]
transport = "ssh"
ssh_target = "macbox"
simslim_profile = "/etc/iosmux/simslim-ci.json"
warm_idle_secs = 600

[[devices]]
id = "usb-default"
driver = "usb"
kind = "physical_iphone"

[[devices]]
id = "usb-opt-out"
driver = "usb"
kind = "physical_ipad"
bridge_control_lock = false

[[devices]]
id = "sim-default"
driver = "sim"
kind = "iphone_sim"
host = "macbox"

[[devices]]
id = "vphone-mac"
driver = "vphone"
kind = "vphone"
vphone_transport = "vphone-sock"
vphone_socket = "/tmp/vphone.sock"
"#;
        let cfg: IosmuxConfig = toml::from_str(raw).unwrap();
        cfg.validate().unwrap();

        let macbox = &cfg.hosts["macbox"];
        assert_eq!(
            macbox.simslim_profile.as_deref(),
            Some("/etc/iosmux/simslim-ci.json")
        );
        assert_eq!(macbox.warm_idle_secs, Some(600));
        assert_eq!(
            macbox.min_free_disk_gb,
            crate::sim_guard::DEFAULT_MIN_FREE_DISK_GB
        );

        // USB device without bridge_control_lock defaults to true for agent-iphone >= 0.4.33 strict mode.
        assert_eq!(cfg.devices[0].bridge_control_lock, None);
        assert!(cfg.devices[0].effective_bridge_control_lock());

        // Explicit bridge_control_lock = false still opts out cleanly.
        assert_eq!(cfg.devices[1].bridge_control_lock, Some(false));
        assert!(!cfg.devices[1].effective_bridge_control_lock());

        // Non-USB simulator defaults to false.
        assert_eq!(cfg.devices[2].bridge_control_lock, None);
        assert!(!cfg.devices[2].effective_bridge_control_lock());

        // Vphone transport + socket fields deserialize cleanly.
        assert_eq!(
            cfg.devices[3].vphone_transport.as_deref(),
            Some("vphone-sock")
        );
        assert_eq!(
            cfg.devices[3].vphone_socket.as_deref(),
            Some("/tmp/vphone.sock")
        );
    }

    #[test]
    fn resolves_configured_and_adhoc_sim_targets_safely() {
        let raw = r#"
[hosts.macbox]
transport = "ssh"
ssh_target = "macbox"

[[devices]]
id = "sim-iphone"
driver = "sim"
kind = "iphone_sim"
host = "macbox"
udid = "11111111-2222-3333-4444-555555555555"
sim_backend = "agent-device"
agent_device_cmd = "agent-device"
timeout_secs = 120
"#;
        let cfg: IosmuxConfig = toml::from_str(raw).unwrap();

        // Exact configured device wins
        let exact = cfg.resolve_device("sim-iphone").unwrap();
        assert_eq!(
            exact.udid.as_deref(),
            Some("11111111-2222-3333-4444-555555555555")
        );

        // Ad-hoc iPhone simulator inherits host's backend & timeout
        let adhoc = cfg
            .resolve_device("sim:macbox:AAAAAAAA-1111-2222-3333-444444444444")
            .unwrap();
        assert_eq!(adhoc.id, "sim:macbox:AAAAAAAA-1111-2222-3333-444444444444");
        assert_eq!(adhoc.driver, "sim");
        assert_eq!(adhoc.host.as_deref(), Some("macbox"));
        assert_eq!(
            adhoc.udid.as_deref(),
            Some("AAAAAAAA-1111-2222-3333-444444444444")
        );
        assert_eq!(adhoc.kind, DeviceKind::IphoneSim);
        assert_eq!(adhoc.sim_backend, SimBackend::AgentDevice);
        assert_eq!(adhoc.timeout_secs, 120);

        // Optional @ipad form-factor hint
        let adhoc_ipad = cfg
            .resolve_device("sim:macbox:BBBBBBBB-1111-2222-3333-444444444444@ipad")
            .unwrap();
        assert_eq!(adhoc_ipad.kind, DeviceKind::IpadSim);
        assert_eq!(
            adhoc_ipad.udid.as_deref(),
            Some("BBBBBBBB-1111-2222-3333-444444444444")
        );
        assert_eq!(adhoc_ipad.pixel_density, 2);

        // Unknown host & shell-injection UDIDs rejected
        assert!(cfg.resolve_device("sim:missing:1111-2222").is_err());
        assert!(cfg.resolve_device("sim:macbox:bad;rm -rf /").is_err());
        assert!(cfg.resolve_device("sim:macbox:1111@bogus").is_err());
        assert!(cfg.resolve_device("sim:macbox").is_err());
    }
}
