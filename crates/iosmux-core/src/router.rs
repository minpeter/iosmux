use std::collections::HashMap;
use std::sync::Arc;

use crate::driver::IosDriver;
use crate::error::{IosmuxError, Result};
use crate::types::{
    AppArtifact, DeviceKind, HealthReport, HealthStatus, RouteCandidate, RouteDecision,
    RouteRequest,
};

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

        let mut candidates = Vec::new();
        let mut rejected = Vec::new();

        for drv in &self.drivers {
            let id = drv.id().to_string();
            let kind = drv.kind();
            let caps = drv.capabilities();

            if !req.driver_override.is_empty() && !req.driver_override.iter().any(|o| o == &id) {
                rejected.push((id, "filtered by --driver override".into()));
                continue;
            }

            if !req.form_factors.is_empty() {
                let ff_match =
                    req.form_factors
                        .iter()
                        .any(|ff| match ff.to_ascii_lowercase().as_str() {
                            "ipad" | "ipados" => kind.is_ipad(),
                            "watch" | "watchos" => kind.is_watch(),
                            "vision" | "visionos" | "xros" => kind.is_vision(),
                            "tv" | "tvos" => kind.is_tv(),
                            "duo" | "foldable" => kind.is_duo(),
                            "iphone" | "ios" => {
                                !kind.is_ipad()
                                    && !kind.is_watch()
                                    && !kind.is_vision()
                                    && !kind.is_tv()
                            }
                            _ => true,
                        });
                if !ff_match {
                    rejected.push((id, format!("form factor mismatch ({kind:?})")));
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

            // Score eligible driver by quality & speed signals
            let mut score = 0;
            let mut reasons = Vec::new();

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
}
