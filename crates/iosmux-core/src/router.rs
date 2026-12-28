use std::collections::HashMap;
use std::sync::Arc;

use chrono::Utc;

use crate::driver::IosDriver;
use crate::error::{IosmuxError, Result};
use crate::lease::DeviceLease;
use crate::types::{
    AppArtifact, DeviceKind, HealthReport, HealthStatus, RouteCandidate, RouteDecision,
    RouteRequest,
};

/// Small affinity bonus so an agent sticks to a simulator/device it already leases.
const SAME_OWNER_LEASE_AFFINITY_BONUS: i32 = 15;

pub struct TaskRouter {
    drivers: Vec<Arc<dyn IosDriver>>,
}

impl TaskRouter {
    pub fn new(drivers: Vec<Arc<dyn IosDriver>>) -> Self {
        Self { drivers }
    }

    pub fn drivers(&self) -> &[Arc<dyn IosDriver>] {
        &self.drivers
    }

    pub fn find(&self, id: &str) -> Option<Arc<dyn IosDriver>> {
        self.drivers.iter().find(|d| d.id() == id).cloned()
    }

    pub fn route(&self, req: &RouteRequest) -> Result<RouteDecision> {
        self.route_with_health(req, &HashMap::new())
    }

    /// Route a target while optionally factoring in live device health reports.
    /// Unavailable devices are heavily penalized (or rejected if healthy alternatives exist).
    pub fn route_with_health(
        &self,
        req: &RouteRequest,
        health: &HashMap<String, HealthReport>,
    ) -> Result<RouteDecision> {
        self.route_with_health_and_leases(req, health, &[], None)
    }

    /// Route a target while respecting active device leases.
    ///
    /// Devices actively leased by another owner are excluded from selection (and recorded in
    /// `RouteDecision::rejected`), while devices already leased by `caller_owner` receive a small
    /// affinity bonus. If all eligible devices are leased by other owners, returns
    /// `IosmuxError::PhaseViolation` detailing the current lease holders.
    pub fn route_with_leases(
        &self,
        req: &RouteRequest,
        active_leases: &[DeviceLease],
        caller_owner: Option<&str>,
    ) -> Result<RouteDecision> {
        self.route_with_health_and_leases(req, &HashMap::new(), active_leases, caller_owner)
    }

    /// Route a target while factoring in both live device health reports and active device leases.
    pub fn route_with_health_and_leases(
        &self,
        req: &RouteRequest,
        health: &HashMap<String, HealthReport>,
        active_leases: &[DeviceLease],
        caller_owner: Option<&str>,
    ) -> Result<RouteDecision> {
        let artifact = req.artifact.clone().unwrap_or(AppArtifact::BundleId {
            id: "com.apple.Preferences".into(),
        });

        let lane = match &artifact {
            AppArtifact::IpaFile { .. } => "ipa_lane",
            AppArtifact::SourceRepo { .. } | AppArtifact::AppBundle { .. } => "fast_sim_lane",
            AppArtifact::BundleId { id } if id.starts_with("com.apple.") => "fast_sim_lane",
            AppArtifact::BundleId { .. } => "hybrid_lane",
        }
        .to_string();

        let now = Utc::now();
        let caller = caller_owner.map(str::trim).filter(|s| !s.is_empty());
        let active_lease_map: HashMap<&str, &DeviceLease> = active_leases
            .iter()
            .filter(|lease| !lease.is_stale(now))
            .map(|lease| (lease.device_id.as_str(), lease))
            .collect();

        let mut candidates = Vec::new();
        let mut rejected = Vec::new();
        let mut leased_out: Vec<(String, String, i64)> = Vec::new();

        for drv in &self.drivers {
            let id = drv.id().to_string();
            let kind = drv.kind();
            let caps = drv.capabilities();

            if !req.driver_override.is_empty() && !req.driver_override.iter().any(|o| o == &id) {
                rejected.push((id, "filtered by --driver override".into()));
                continue;
            }

            if !req.form_factors.is_empty() {
                let ff_match = req.form_factors.iter().any(|ff| {
                    match ff.trim().to_ascii_lowercase().as_str() {
                        "ipad" | "ipados" => kind.is_ipad(),
                        "watch" | "watchos" => kind.is_watch(),
                        "vision" | "visionos" | "xros" => kind.is_vision(),
                        "tv" | "tvos" => kind.is_tv(),
                        "duo" | "foldable" => kind.is_duo(),
                        "iphone" | "ios" => matches!(
                            kind,
                            DeviceKind::IphoneSim
                                | DeviceKind::X86Sim
                                | DeviceKind::Vphone
                                | DeviceKind::PhysicalIphone
                        ),
                        _ => false,
                    }
                });
                if !ff_match {
                    rejected.push((
                        id,
                        format!(
                            "form factor mismatch ({kind:?}; requested {:?})",
                            req.form_factors
                        ),
                    ));
                    continue;
                }
            }

            if req.require_native_ax && !caps.native_ax_tree {
                rejected.push((id, "native AX required but unavailable".into()));
                continue;
            }

            // Artifact compatibility check
            match &artifact {
                AppArtifact::IpaFile { .. } if !caps.supports_arm64_ipa => {
                    rejected.push((id, "cannot execute ARM64 .ipa binary".into()));
                    continue;
                }
                AppArtifact::SourceRepo { .. } if !caps.supports_source_build => {
                    rejected.push((id, "does not support Xcode source build".into()));
                    continue;
                }
                AppArtifact::AppBundle { .. } if !caps.supports_simulator_app => {
                    rejected.push((id, "does not support simulator .app bundle".into()));
                    continue;
                }
                _ => {}
            }

            // Lease isolation check: exclude devices actively leased by another owner,
            // while recording affinity for devices already leased by `caller_owner`.
            let mut same_owner_lease: Option<&DeviceLease> = None;
            if let Some(lease) = active_lease_map.get(id.as_str()).copied() {
                if caller.is_some_and(|c| c == lease.owner) {
                    same_owner_lease = Some(lease);
                } else {
                    let rem = lease.remaining_secs(now);
                    rejected.push((
                        id.clone(),
                        format!(
                            "skipped: leased by `{}` ({rem}s remaining, lease_id={})",
                            lease.owner, lease.lease_id
                        ),
                    ));
                    leased_out.push((id, lease.owner.clone(), rem));
                    continue;
                }
            }

            // Score eligible driver by quality & speed signals
            let mut score = 0;
            let mut reasons = Vec::new();

            if let Some(lease) = same_owner_lease {
                score += SAME_OWNER_LEASE_AFFINITY_BONUS;
                reasons.push(format!(
                    "lease affinity: already leased by `{}`",
                    lease.owner
                ));
            }

            match &artifact {
                AppArtifact::IpaFile { .. } => match kind {
                    DeviceKind::PhysicalIphone | DeviceKind::PhysicalIpad => {
                        score += 100;
                        reasons.push("native A-series silicon + real .ipa".into());
                    }
                    DeviceKind::MacCatalystIpa => {
                        score += 85;
                        reasons.push("Apple Silicon PlayCover/Catalyst native .ipa".into());
                    }
                    DeviceKind::X86Sim
                    | DeviceKind::X86SimWatch
                    | DeviceKind::X86SimVision
                    | DeviceKind::X86SimTv
                    | DeviceKind::X86SimDuo => {
                        score += 75;
                        reasons.push("x86sim ARM64-to-x86_64 AOT .ipa translation".into());
                    }
                    DeviceKind::Vphone => {
                        score += 60;
                        reasons.push("QEMU vresearch101 ARM64 .ipa runtime".into());
                    }
                    _ => score += 20,
                },
                AppArtifact::SourceRepo { .. }
                | AppArtifact::AppBundle { .. }
                | AppArtifact::BundleId { .. } => match kind {
                    DeviceKind::IphoneSim
                    | DeviceKind::IpadSim
                    | DeviceKind::WatchSim
                    | DeviceKind::VisionSim
                    | DeviceKind::TvSim
                    | DeviceKind::DuoSim => {
                        score += 100;
                        reasons.push("macbox/macOS Simulator (fast KVM / native)".into());
                    }
                    DeviceKind::X86Sim
                    | DeviceKind::X86SimWatch
                    | DeviceKind::X86SimVision
                    | DeviceKind::X86SimTv
                    | DeviceKind::X86SimDuo => {
                        score += 95;
                        reasons.push(format!(
                            "Linux VM-less x86sim {} 27.2 Simulator",
                            kind.platform()
                        ));
                    }
                    DeviceKind::PhysicalIphone | DeviceKind::PhysicalIpad => {
                        score += 70;
                        reasons.push("physical device fallback".into());
                    }
                    DeviceKind::Vphone => {
                        score += 40;
                        reasons.push("vphone fallback".into());
                    }
                    DeviceKind::MacCatalystIpa => score += 50,
                },
            }

            if caps.native_ax_tree {
                score += 20;
                reasons.push("native AX tree".into());
            }
            if caps.zero_wda {
                score += 15;
                reasons.push("zero-WDA fast path".into());
            }
            if caps.deterministic_status_bar {
                score += 10;
                reasons.push("9:41 status bar".into());
            }
            if caps.instant_appearance {
                score += 10;
                reasons.push("instant Light/Dark".into());
            }
            if caps.split_view {
                score += 5;
                reasons.push("iPad SplitView".into());
            }

            // Live health adjustment
            if let Some(rep) = health.get(&id) {
                match rep.status {
                    HealthStatus::Ready => {
                        score += 20;
                        reasons.push("live: ready".into());
                    }
                    HealthStatus::Parked => {
                        score += 10;
                        reasons.push("live: parked".into());
                    }
                    HealthStatus::Degraded => {
                        score -= 30;
                        reasons.push(format!("live: degraded ({})", rep.summary));
                    }
                    HealthStatus::Unavailable => {
                        score -= 120;
                        reasons.push(format!("live: unavailable ({})", rep.summary));
                    }
                }
            }

            candidates.push(RouteCandidate {
                device_id: id,
                kind,
                score,
                reasons,
            });
        }

        candidates.sort_by(|a, b| b.score.cmp(&a.score).then(a.device_id.cmp(&b.device_id)));

        if candidates.is_empty() {
            if !leased_out.is_empty() {
                let holders = leased_out
                    .iter()
                    .map(|(dev, owner, rem)| {
                        format!("{dev} (leased by `{owner}`, {rem}s remaining)")
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(IosmuxError::PhaseViolation {
                    host: "router".to_string(),
                    detail: format!(
                        "all {} eligible device(s) for `{}` are currently leased by other owners: {holders}; wait for release or use the lease wait queue",
                        leased_out.len(),
                        artifact.describe()
                    ),
                });
            }
            return Err(IosmuxError::NoEligibleDriver {
                target: artifact.describe(),
                reason: rejected
                    .iter()
                    .map(|(d, r)| format!("{d}: {r}"))
                    .collect::<Vec<_>>()
                    .join("; "),
            });
        }

        Ok(RouteDecision {
            target: artifact.describe(),
            lane,
            selected: candidates,
            rejected,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{
        Appearance, AxSnapshot, DriverCapabilities, FrameMeta, HealthReport, ScrollDir,
    };
    use async_trait::async_trait;
    use chrono::Utc;
    use std::path::Path;

    struct DummyDriver {
        id: String,
        kind: DeviceKind,
        caps: DriverCapabilities,
    }

    #[async_trait]
    impl IosDriver for DummyDriver {
        fn id(&self) -> &str {
            &self.id
        }
        fn kind(&self) -> DeviceKind {
            self.kind
        }
        fn capabilities(&self) -> DriverCapabilities {
            self.caps.clone()
        }
        async fn health_check(&self) -> Result<HealthReport> {
            unimplemented!()
        }
        async fn prepare(&self) -> Result<()> {
            Ok(())
        }
        async fn install(&self, _: &AppArtifact) -> Result<String> {
            unimplemented!()
        }
        async fn open(&self, _: &str) -> Result<()> {
            Ok(())
        }
        async fn terminate(&self, _: &str) -> Result<()> {
            Ok(())
        }
        async fn snapshot_ax(&self) -> Result<AxSnapshot> {
            unimplemented!()
        }
        async fn screenshot(&self, _: &Path) -> Result<FrameMeta> {
            unimplemented!()
        }
        async fn tap(&self, _: f32, _: f32) -> Result<()> {
            Ok(())
        }
        async fn scroll(&self, _: ScrollDir, _: f32) -> Result<()> {
            Ok(())
        }
        async fn set_appearance(&self, _: Appearance) -> Result<()> {
            Ok(())
        }
        async fn park(&self) -> Result<()> {
            Ok(())
        }
    }

    fn sample_router() -> TaskRouter {
        let sim = Arc::new(DummyDriver {
            id: "sim-iphone".into(),
            kind: DeviceKind::IphoneSim,
            caps: DriverCapabilities {
                supports_source_build: true,
                supports_simulator_app: true,
                native_ax_tree: true,
                instant_appearance: true,
                deterministic_status_bar: true,
                ..Default::default()
            },
        });
        let vphone = Arc::new(DummyDriver {
            id: "vphone-local".into(),
            kind: DeviceKind::Vphone,
            caps: DriverCapabilities {
                supports_arm64_ipa: true,
                native_ax_tree: true,
                fast_resume: true,
                ..Default::default()
            },
        });
        let usb = Arc::new(DummyDriver {
            id: "usb-iphone".into(),
            kind: DeviceKind::PhysicalIphone,
            caps: DriverCapabilities {
                supports_arm64_ipa: true,
                native_ax_tree: true,
                zero_wda: true,
                ..Default::default()
            },
        });
        TaskRouter::new(vec![sim, vphone, usb])
    }

    #[test]
    fn routes_ipa_to_usb_first_then_vphone_and_rejects_sim() {
        let r = sample_router();
        let dec = r
            .route(&RouteRequest {
                artifact: Some(AppArtifact::parse("./Instagram.ipa")),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(dec.lane, "ipa_lane");
        assert_eq!(dec.selected[0].device_id, "usb-iphone");
        assert_eq!(dec.selected[1].device_id, "vphone-local");
        assert!(dec.rejected.iter().any(|(id, _)| id == "sim-iphone"));
    }

    #[test]
    fn live_health_demotes_unavailable_usb_behind_ready_vphone() {
        let r = sample_router();
        let mut health = HashMap::new();
        health.insert(
            "usb-iphone".into(),
            HealthReport {
                device_id: "usb-iphone".into(),
                kind: DeviceKind::PhysicalIphone,
                status: HealthStatus::Unavailable,
                summary: "unplugged".into(),
                details: vec![],
                checked_at: Utc::now(),
            },
        );
        health.insert(
            "vphone-local".into(),
            HealthReport {
                device_id: "vphone-local".into(),
                kind: DeviceKind::Vphone,
                status: HealthStatus::Ready,
                summary: "running".into(),
                details: vec![],
                checked_at: Utc::now(),
            },
        );
        let dec = r
            .route_with_health(
                &RouteRequest {
                    artifact: Some(AppArtifact::parse("./Instagram.ipa")),
                    ..Default::default()
                },
                &health,
            )
            .unwrap();
        assert_eq!(dec.selected[0].device_id, "vphone-local");
    }

    #[test]
    fn routes_git_repo_to_sim_and_rejects_vphone() {
        let r = sample_router();
        let dec = r
            .route(&RouteRequest {
                artifact: Some(AppArtifact::parse("https://github.com/user/SwiftUIApp")),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(dec.lane, "fast_sim_lane");
        assert_eq!(dec.selected[0].device_id, "sim-iphone");
        assert!(dec.rejected.iter().any(|(id, _)| id == "vphone-local"));
    }

    fn two_sim_router() -> TaskRouter {
        let caps = DriverCapabilities {
            supports_source_build: true,
            supports_simulator_app: true,
            native_ax_tree: true,
            instant_appearance: true,
            deterministic_status_bar: true,
            ..Default::default()
        };
        let sim_a = Arc::new(DummyDriver {
            id: "sim-a".into(),
            kind: DeviceKind::IphoneSim,
            caps: caps.clone(),
        });
        let sim_b = Arc::new(DummyDriver {
            id: "sim-b".into(),
            kind: DeviceKind::IphoneSim,
            caps,
        });
        TaskRouter::new(vec![sim_a, sim_b])
    }

    fn make_lease(device_id: &str, owner: &str, ttl_secs: i64) -> DeviceLease {
        let now = Utc::now();
        DeviceLease {
            lease_id: format!("lease-{device_id}-{owner}"),
            device_id: device_id.into(),
            owner: owner.into(),
            acquired_at: now.to_rfc3339(),
            expires_at: (now + chrono::Duration::seconds(ttl_secs)).to_rfc3339(),
            note: None,
            pid: Some(std::process::id()),
            host: Some(crate::sessions::local_hostname()),
            proc_start_ticks: crate::sessions::read_local_process_start_ticks(std::process::id()),
            fencing_token: 1,
            last_heartbeat_at: Some(now),
        }
    }

    #[test]
    fn route_with_leases_skips_other_owner_and_prefers_caller_affinity() {
        let router = two_sim_router();
        let req = RouteRequest {
            artifact: Some(AppArtifact::parse("https://github.com/user/SwiftUIApp")),
            ..Default::default()
        };

        // 1. sim-a leased by agent-other -> router skips sim-a with clear note and selects sim-b.
        let leases = vec![make_lease("sim-a", "agent-other", 300)];
        let dec = router
            .route_with_leases(&req, &leases, Some("agent-me"))
            .unwrap();
        assert_eq!(dec.selected.len(), 1);
        assert_eq!(dec.selected[0].device_id, "sim-b");
        let skipped = dec
            .rejected
            .iter()
            .find(|(id, _)| id == "sim-a")
            .expect("sim-a should be recorded in rejected");
        assert!(skipped.1.contains("agent-other"), "note={}", skipped.1);

        // 2. sim-b already leased by agent-me (even though sim-a sorts alphabetically first):
        //    affinity bonus makes sim-b win over unleased sim-a!
        let own_leases = vec![make_lease("sim-b", "agent-me", 300)];
        let dec2 = router
            .route_with_leases(&req, &own_leases, Some("agent-me"))
            .unwrap();
        assert_eq!(dec2.selected.len(), 2);
        assert_eq!(dec2.selected[0].device_id, "sim-b");
        assert!(dec2.selected[0].score > dec2.selected[1].score);
        assert!(
            dec2.selected[0]
                .reasons
                .iter()
                .any(|r| r.contains("lease affinity") && r.contains("agent-me"))
        );

        // 3. Expired lease does NOT exclude sim-a.
        let expired = vec![make_lease("sim-a", "agent-other", -10)];
        let dec3 = router
            .route_with_leases(&req, &expired, Some("agent-me"))
            .unwrap();
        assert_eq!(dec3.selected.len(), 2);
        assert_eq!(dec3.selected[0].device_id, "sim-a");
    }

    #[test]
    fn route_with_leases_returns_phase_violation_when_all_eligible_are_leased() {
        let router = two_sim_router();
        let req = RouteRequest {
            artifact: Some(AppArtifact::parse("https://github.com/user/SwiftUIApp")),
            ..Default::default()
        };
        let leases = vec![
            make_lease("sim-a", "agent-1", 300),
            make_lease("sim-b", "agent-2", 300),
        ];

        let err = router
            .route_with_leases(&req, &leases, Some("agent-3"))
            .unwrap_err();
        match err {
            IosmuxError::PhaseViolation { host, detail } => {
                assert_eq!(host, "router");
                assert!(detail.contains("sim-a"), "detail={detail}");
                assert!(detail.contains("agent-1"), "detail={detail}");
                assert!(detail.contains("sim-b"), "detail={detail}");
                assert!(detail.contains("agent-2"), "detail={detail}");
            }
            other => panic!(
                "expected PhaseViolation when all eligible devices are leased, got {other:?}"
            ),
        }

        // Health + leases combined: small affinity bonus must not override an Unavailable device.
        let own_lease = vec![make_lease("sim-a", "agent-me", 300)];
        let mut health = HashMap::new();
        health.insert(
            "sim-a".into(),
            HealthReport {
                device_id: "sim-a".into(),
                kind: DeviceKind::IphoneSim,
                status: HealthStatus::Unavailable,
                summary: "boot failed".into(),
                details: vec![],
                checked_at: Utc::now(),
            },
        );
        health.insert(
            "sim-b".into(),
            HealthReport {
                device_id: "sim-b".into(),
                kind: DeviceKind::IphoneSim,
                status: HealthStatus::Ready,
                summary: "booted".into(),
                details: vec![],
                checked_at: Utc::now(),
            },
        );
        let dec = router
            .route_with_health_and_leases(&req, &health, &own_lease, Some("agent-me"))
            .unwrap();
        assert_eq!(dec.selected[0].device_id, "sim-b");
    }

    #[test]
    fn iphone_form_factor_excludes_catalyst_and_duo_devices() {
        let caps = DriverCapabilities {
            supports_source_build: true,
            supports_simulator_app: true,
            supports_arm64_ipa: true,
            native_ax_tree: true,
            ..Default::default()
        };
        let router = TaskRouter::new(vec![
            Arc::new(DummyDriver {
                id: "iphone-sim".into(),
                kind: DeviceKind::IphoneSim,
                caps: caps.clone(),
            }),
            Arc::new(DummyDriver {
                id: "catalyst".into(),
                kind: DeviceKind::MacCatalystIpa,
                caps: caps.clone(),
            }),
            Arc::new(DummyDriver {
                id: "duo-sim".into(),
                kind: DeviceKind::DuoSim,
                caps: caps.clone(),
            }),
            Arc::new(DummyDriver {
                id: "x86-duo".into(),
                kind: DeviceKind::X86SimDuo,
                caps,
            }),
        ]);

        let dec = router
            .route(&RouteRequest {
                artifact: Some(AppArtifact::BundleId {
                    id: "com.apple.Preferences".into(),
                }),
                form_factors: vec!["iphone".into()],
                ..Default::default()
            })
            .unwrap();
        let selected_ids: Vec<&str> = dec.selected.iter().map(|c| c.device_id.as_str()).collect();
        assert_eq!(selected_ids, vec!["iphone-sim"]);
        for excluded in ["catalyst", "duo-sim", "x86-duo"] {
            assert!(
                dec.rejected.iter().any(|(id, _)| id == excluded),
                "expected `{excluded}` to be rejected for `iphone` form factor"
            );
        }
    }

    #[test]
    fn unknown_form_factor_does_not_match_any_device() {
        let router = two_sim_router();
        let err = router
            .route(&RouteRequest {
                artifact: Some(AppArtifact::BundleId {
                    id: "com.apple.Preferences".into(),
                }),
                form_factors: vec!["android".into()],
                ..Default::default()
            })
            .expect_err("unknown form factor must not match devices");
        assert!(
            matches!(err, IosmuxError::NoEligibleDriver { .. }),
            "expected NoEligibleDriver, got {err:?}"
        );
    }
}
