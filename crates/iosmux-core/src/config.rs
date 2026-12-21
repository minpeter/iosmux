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

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    /// Optional x86sim pool name for dynamic lease checkout (`x86sim pool take`).
    #[serde(default)]
    pub x86sim_pool: Option<String>,
    /// Optional capability tags for `x86sim pool take --needs ...` (e.g. `["safari", "assets"]`).
    #[serde(default)]
    pub x86sim_pool_needs: Vec<String>,
    /// Bypass `x86sim` host load-average guard (`X86SIM_MAX_LOAD=0`) on busy multi-agent workstations.
    #[serde(default)]
    pub ignore_load_limit: bool,
    // vphone fields
    #[serde(default)]
    pub qmp_socket: Option<String>,
    #[serde(default)]
    pub vphone_cli: Option<String>,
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
    /// When `true`, `prepare()` acquires and `park()` releases the `agent-iphone` daemon
    /// `control_lock` (preserving `keep_awake`) to coordinate with standalone `agent-iphone` clients.
    #[serde(default)]
    pub bridge_control_lock: bool,
    /// Direct IP address for a Wi-Fi LAN (`--wifi-host`) or Tailscale WAN (`--tailnet-ip`) iOS device.
    #[serde(default)]
    pub device_ip: Option<String>,
    #[serde(default = "default_true")]
    pub prefer_zero_wda_ios27: bool,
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
            if host.transport == HostTransport::Ssh && host.ssh_target.is_none() {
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
        }
        Ok(())
    }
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
}
