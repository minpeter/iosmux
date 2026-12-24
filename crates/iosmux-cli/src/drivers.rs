//! Driver registry construction, host/device configuration resolution,
//! remote-lock permit racing, and shared formatting helpers.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use iosmux_core::{
    ArchiveOptions, BuildPermit, CrawlPermit, DeviceConfig, DeviceKind, HealthReport, HostConfig,
    HostPhaseManager, HostTransport, IosDriver, IosmuxConfig, IosmuxError, resolve_config_path,
};
use iosmux_driver_fleet::FleetDriver;
use iosmux_driver_sim::{EphemeralCheckoutSpec, SimDriver};
use iosmux_driver_usb::UsbDriver;
use iosmux_driver_vphone::VphoneDriver;
use iosmux_driver_x86sim::X86SimDriver;
use tokio::task::JoinSet;

/// Quote a string as a valid TOML basic string literal.
pub fn toml_quote(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| format!("{s:?}"))
}

/// Resolve the `x86sim` binary path from an explicit CLI override, configured `x86sim` device, or `"x86sim"`.
pub fn resolve_x86sim_binary(explicit: Option<String>, cfg: &IosmuxConfig) -> String {
    explicit
        .or_else(|| {
            cfg.devices
                .iter()
                .find(|d| d.driver == "x86sim")
                .and_then(|d| d.binary.clone())
        })
        .unwrap_or_else(|| "x86sim".into())
}

pub fn load_config(explicit: Option<&Path>) -> Result<(IosmuxConfig, Option<PathBuf>)> {
    if let Some(p) = resolve_config_path(explicit) {
        let cfg = IosmuxConfig::from_file(&p)
            .with_context(|| format!("failed to load config from {}", p.display()))?;
        return Ok((cfg, Some(p)));
    }
    Ok((IosmuxConfig::default(), None))
}

pub fn build_driver(dev: &DeviceConfig, cfg: &IosmuxConfig) -> Result<Arc<dyn IosDriver>> {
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

pub fn build_drivers(
    cfg: &IosmuxConfig,
    include_disabled: bool,
) -> Result<Vec<Arc<dyn IosDriver>>> {
    let mut out = Vec::new();
    for dev in &cfg.devices {
        if !include_disabled && !dev.enabled {
            continue;
        }
        out.push(build_driver(dev, cfg)?);
    }
    Ok(out)
}

pub async fn run_doctor_reports(drivers: &[Arc<dyn IosDriver>]) -> Result<Vec<HealthReport>> {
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

pub fn parse_ephemeral_device_kind(raw: &str) -> Result<DeviceKind> {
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
pub fn build_cli_ephemeral_checkout_spec(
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

pub fn build_dev_ephemeral_checkout_spec(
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

pub fn resolve_bearer_token_from_env(env_name: &str) -> Result<String> {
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
pub fn resolve_archive_options(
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

pub fn canonical_xctest_lease_order(devices: &[String]) -> Vec<String> {
    let mut unique_devs = devices.to_vec();
    unique_devs.sort();
    unique_devs.dedup();
    unique_devs
}

pub fn dev_heartbeat_max_idle_secs(host_lock_timeout_secs: u64, dev_timeout_secs: u64) -> u64 {
    host_lock_timeout_secs
        .saturating_add(dev_timeout_secs)
        .max(300)
}

pub fn xctest_heartbeat_max_idle_secs(
    wait_secs: u64,
    host_lock_timeout_secs: u64,
    xctest_timeout_secs: u64,
) -> u64 {
    wait_secs
        .saturating_add(host_lock_timeout_secs)
        .saturating_add(xctest_timeout_secs)
        .max(300)
}

pub trait RemoteLockPermit: Send {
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

pub async fn run_with_permit<P, T, F>(permit: P, op: &str, fut: F) -> Result<T>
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

pub async fn run_with_optional_crawl_permit<T, F>(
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

pub fn yes_no(v: bool) -> &'static str {
    if v { "yes" } else { "-" }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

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
