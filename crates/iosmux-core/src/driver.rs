use std::path::{Path, PathBuf};

use async_trait::async_trait;
use serde_json::Value;

use crate::audit::{AxAuditReport, audit_ax_snapshot};
use crate::error::{IosmuxError, Result};
use crate::types::{
    A11ySettings, AppArtifact, Appearance, AxSnapshot, BiometricAction, BiometricKind,
    DeviceCondition, DeviceKind, DeviceOrientation, DriverCapabilities, DynamicTypeSize,
    EdgeSwipeKind, FpsProfileReport, FrameMeta, HardwareAction, HealthReport, InstalledApp,
    KeyAction, LaunchOptions, LocationSpec, NetworkAction, PrivacyAction, RecordAction,
    RecoverResult, ResolvedTapTarget, RgbFrame, ScrollDir, SensorAction, SettleResult,
    StatusBarSpec, TapTarget,
};

/// Unified asynchronous interface implemented by every iOS execution backend
/// (macbox/macOS Simulator, Linux x86sim, vphone-linux, physical USB iPhone/iPad).
#[async_trait]
pub trait IosDriver: Send + Sync {
    fn id(&self) -> &str;
    fn kind(&self) -> DeviceKind;
    fn host_name(&self) -> Option<&str> {
        None
    }
    fn capabilities(&self) -> DriverCapabilities;

    async fn health_check(&self) -> Result<HealthReport>;
    async fn prepare(&self) -> Result<()>;

    async fn install(&self, artifact: &AppArtifact) -> Result<String>;
    async fn open(&self, bundle_id: &str) -> Result<()>;
    async fn terminate(&self, bundle_id: &str) -> Result<()>;

    async fn snapshot_ax(&self) -> Result<AxSnapshot>;
    async fn screenshot(&self, out_path: &Path) -> Result<FrameMeta>;

    /// Fast in-memory RGB24 frame capture (e.g. zero-copy `SIMFB` SHM) avoiding disk PNG round-trips.
    /// Drivers without direct SHM access return `Ok(None)` so callers fall back to `screenshot()`.
    async fn screenshot_rgb(&self) -> Result<Option<RgbFrame>> {
        Ok(None)
    }

    /// Optional pre-encoded JPEG fast-path for drivers whose backend already produces a hardware-
    /// or daemon-resized JPEG bounded by `max_dim` pixels at `quality` (1..=100), avoiding an
    /// unnecessary JPEG decode + RGB downscale + lossy JPEG re-encode cycle in UI/MJPEG handlers.
    /// Drivers without native sized-JPEG capture return `Ok(None)` to fall back to `screenshot_rgb()`.
    async fn screenshot_jpeg(&self, _max_dim: u32, _quality: u8) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }

    async fn tap(&self, x: f32, y: f32) -> Result<()>;
    async fn scroll(&self, dir: ScrollDir, distance_ratio: f32) -> Result<()>;
    async fn set_appearance(&self, mode: Appearance) -> Result<()>;

    async fn park(&self) -> Result<()>;

    /// Fully stop the simulator/device to reclaim memory (distinct from `park()` when `park_mode = pause`).
    async fn force_stop(&self) -> Result<()> {
        self.park().await
    }

    /// Lifecycle hook invoked after an `iosmux` device lease is acquired so drivers backed by an
    /// external lock manager (e.g. `agent-iphone` `control_lock`) can coordinate exclusive control.
    async fn on_lease_acquired(&self, _owner: &str, _ttl_secs: u64, _reason: &str) -> Result<()> {
        Ok(())
    }

    /// Lifecycle hook invoked when an active `iosmux` device lease is renewed.
    async fn on_lease_renewed(&self, _owner: &str, _ttl_secs: u64) -> Result<()> {
        Ok(())
    }

    /// Lifecycle hook invoked when an `iosmux` device lease is released.
    async fn on_lease_released(&self, _owner: &str) -> Result<()> {
        Ok(())
    }

    /// Semantic tap by `@eN` ref, visible label, or raw point.
    /// Default implementation resolves refs/labels via `snapshot_ax()` and checks occlusion.
    async fn tap_target(&self, target: &TapTarget) -> Result<()> {
        match target {
            TapTarget::Point { x, y } => self.tap(*x, *y).await,
            TapTarget::Ref { .. } | TapTarget::Text { .. } => {
                let snap = self.snapshot_ax().await?;
                let cmd = format!("{}:tap_target", self.id());
                let node = snap.resolve_target_checked(target, &cmd)?;
                if node.occluded {
                    return Err(IosmuxError::CommandFailed {
                        cmd: format!("{}:tap_target", self.id()),
                        stderr: format!(
                            "target \"{}\" is occluded by {}",
                            node.label,
                            node.under.as_deref().unwrap_or("an overlapping overlay")
                        ),
                    });
                }
                let (x, y) = node.tap_point();
                self.tap(x, y).await
            }
        }
    }

    /// Semantic tap returning a concrete [`ResolvedTapTarget`] receipt with the resolved
    /// screen coordinates, matched AX node bounds, and source provenance.
    ///
    /// Drivers that resolve targets internally should override this method (and delegate
    /// `tap_target` to it). The default implementation calls `tap_target` for compatibility
    /// with drivers/mocks that only override `tap_target`.
    async fn tap_target_resolved(&self, target: &TapTarget) -> Result<Option<ResolvedTapTarget>> {
        self.tap_target(target).await?;
        match target {
            TapTarget::Point { x, y } => Ok(Some(ResolvedTapTarget::from_point(*x, *y))),
            TapTarget::Ref { .. } | TapTarget::Text { .. } => Ok(None),
        }
    }

    /// Type text into the focused input field. When `secret` is true, drivers must never log/echo `text`.
    async fn type_text(&self, _text: &str, _secret: bool) -> Result<()> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "type_text".into(),
        })
    }

    /// Trigger a hardware/navigation key (`Home`, `Back`, `Enter`, `Escape`, `Delete`, ...).
    async fn press_key(&self, _key: &KeyAction) -> Result<()> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "press_key".into(),
        })
    }

    /// Open a URL or deep link on the target device.
    async fn open_url(&self, _url: &str) -> Result<()> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "open_url".into(),
        })
    }

    /// Wait until the UI stops animating/changing (visual or AX settling).
    async fn wait_still(&self, _timeout_secs: u32) -> Result<SettleResult> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "wait_still".into(),
        })
    }

    /// Retrieve recent device or app logs.
    async fn logs(&self, _bundle_id: Option<&str>, _lines: usize) -> Result<String> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "logs".into(),
        })
    }

    /// Recover a wedged SpringBoard/backboardd/tunnel without a full reboot if supported.
    async fn recover(&self) -> Result<RecoverResult> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "recover".into(),
        })
    }

    /// Return the out-of-process command line to start live display streaming for this device.
    fn stream_command(&self, _port: Option<u16>) -> Result<Vec<String>> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "stream".into(),
        })
    }

    // -------------------------------------------------------------------------
    // Rich Gestures & Hardware Controls
    // -------------------------------------------------------------------------

    /// Long-press a semantic target or coordinate for `duration_ms` milliseconds.
    async fn long_press(&self, _target: &TapTarget, _duration_ms: u64) -> Result<()> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "long_press".into(),
        })
    }

    /// Drag from one target/coordinate to another (hold to lift, move, drop).
    async fn drag(
        &self,
        _from: &TapTarget,
        _to: &TapTarget,
        _hold_ms: u64,
        _duration_ms: u64,
    ) -> Result<()> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "drag".into(),
        })
    }

    /// Two-finger pinch/zoom centered at `(cx, cy)` from radius `r1` to `r2`.
    async fn pinch(&self, _cx: f32, _cy: f32, _r1: f32, _r2: f32, _duration_ms: u64) -> Result<()> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "pinch".into(),
        })
    }

    /// Set a slider, switch, stepper, segmented control, or picker wheel to `value`.
    async fn set_value(&self, _target: &TapTarget, _value: &str) -> Result<()> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "set_value".into(),
        })
    }

    /// Fill multiple form fields in a single operation (default falls back to `tap_target` + `type_text`).
    async fn fill_form(&self, fields: &[(String, String)], submit: bool) -> Result<()> {
        for (target_label, value) in fields {
            let (target, is_secret) = if target_label.starts_with('@') {
                let target = TapTarget::Ref {
                    ref_id: target_label.clone(),
                };
                let secret_from_ax = match self.snapshot_ax().await {
                    Ok(snap) => snap.resolve_target(&target).is_some_and(|node| {
                        node.is_secure
                            || crate::types::is_secure_role_or_label(&node.role, &node.label)
                    }),
                    Err(_) => false,
                };
                (target, secret_from_ax)
            } else {
                (
                    TapTarget::Text {
                        query: target_label.clone(),
                    },
                    crate::types::is_secure_role_or_label("", target_label),
                )
            };
            self.tap_target(&target).await?;
            self.type_text(value, is_secret).await?;
        }
        if submit {
            self.press_key(&KeyAction::Enter).await?;
        }
        Ok(())
    }

    /// Rotate the device to a target orientation (`portrait`, `landscape_left`, ...).
    async fn set_orientation(&self, _orientation: DeviceOrientation) -> Result<()> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "set_orientation".into(),
        })
    }

    /// Trigger a hardware button or device event (`shake`, `memory_warning`, `appswitcher`, `lock`, ...).
    async fn hardware_action(&self, _action: HardwareAction) -> Result<()> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "hardware_action".into(),
        })
    }

    // -------------------------------------------------------------------------
    // iOS System Environment, Accessibility & Localization
    // -------------------------------------------------------------------------

    /// Set iOS Dynamic Type (`UIContentSizeCategory`).
    async fn set_content_size(&self, _size: DynamicTypeSize) -> Result<()> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "set_content_size".into(),
        })
    }

    /// Toggle visual accessibility settings (`increase_contrast`, `reduce_transparency`, `reduce_motion`).
    async fn set_a11y_settings(&self, _settings: &A11ySettings) -> Result<()> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "set_a11y_settings".into(),
        })
    }

    /// Set device language order, locale, and/or timezone.
    async fn set_locale(
        &self,
        _language: Option<&str>,
        _locale: Option<&str>,
        _timezone: Option<&str>,
    ) -> Result<()> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "set_locale".into(),
        })
    }

    /// Override or clear the iOS status bar (time, Wi-Fi/cellular bars, battery).
    async fn set_status_bar(&self, _spec: &StatusBarSpec) -> Result<()> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "set_status_bar".into(),
        })
    }

    // -------------------------------------------------------------------------
    // Security, Permissions (TCC), Biometrics & Push Notifications
    // -------------------------------------------------------------------------

    /// Grant, revoke, or reset an iOS TCC privacy permission (`camera`, `photos`, `location`, `all`, ...).
    async fn privacy(
        &self,
        _action: PrivacyAction,
        _service: &str,
        _bundle_id: Option<&str>,
    ) -> Result<()> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "privacy".into(),
        })
    }

    /// Simulate Face ID / Touch ID / Optic ID enrollment or match / non-match attempt.
    async fn biometric(&self, _action: BiometricAction, _kind: BiometricKind) -> Result<()> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "biometric".into(),
        })
    }

    /// Deliver a simulated APNs push notification (including silent `content-available` background pushes).
    async fn push_notification(&self, _bundle_id: &str, _payload: &Value) -> Result<()> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "push_notification".into(),
        })
    }

    /// Reset all keychain items on the device.
    async fn keychain_reset(&self) -> Result<()> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "keychain_reset".into(),
        })
    }

    // -------------------------------------------------------------------------
    // GPS Location, Pasteboard, Media & File Transfer
    // -------------------------------------------------------------------------

    /// Pin a simulated GPS point, scenario, waypoint route, or clear location simulation.
    async fn set_location(&self, _spec: &LocationSpec) -> Result<()> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "set_location".into(),
        })
    }

    /// Write text to the iOS device pasteboard.
    async fn clipboard_set(&self, _text: &str) -> Result<()> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "clipboard_set".into(),
        })
    }

    /// Read text from the iOS device pasteboard.
    async fn clipboard_get(&self) -> Result<String> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "clipboard_get".into(),
        })
    }

    /// Inject photos, videos, or contacts into the device Photos library (`addmedia`).
    async fn add_media(&self, _paths: &[PathBuf]) -> Result<()> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "add_media".into(),
        })
    }

    /// Upload a local file onto the device (Files app / CoreDevice container).
    async fn file_push(&self, _local: &Path, _remote: &str) -> Result<()> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "file_push".into(),
        })
    }

    /// Download a file from the device to a local path.
    async fn file_pull(&self, _remote: &str, _local: &Path) -> Result<()> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "file_pull".into(),
        })
    }

    // -------------------------------------------------------------------------
    // App Lifecycle, Diagnostics, Accessibility Audit, Perf, Network & Sensors
    // -------------------------------------------------------------------------

    /// Uninstall an application by bundle ID.
    async fn uninstall(&self, _bundle_id: &str) -> Result<()> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "uninstall".into(),
        })
    }

    /// Enumerate installed applications on the device.
    async fn list_apps(&self) -> Result<Vec<InstalledApp>> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "list_apps".into(),
        })
    }

    /// Inspect runtime state (PID, foreground/background, memory, CPU) of one or all running apps.
    async fn app_state(&self, _bundle_id: Option<&str>) -> Result<Value> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "app_state".into(),
        })
    }

    /// Launch an application with custom launch arguments and environment variables.
    /// Defaults to plain `open(bundle_id)` when options are empty.
    async fn launch_app(&self, bundle_id: &str, opts: &LaunchOptions) -> Result<()> {
        if !opts.args.is_empty() || !opts.env.is_empty() {
            return Err(IosmuxError::Unsupported {
                driver: self.id().into(),
                op: "launch_app (args/env)".into(),
            });
        }
        if opts.terminate_running {
            let _ = self.terminate(bundle_id).await;
        }
        self.open(bundle_id).await
    }

    /// List recent crash reports (`.ips`/`.crash`) for a process/bundle or the entire device.
    async fn crashes(&self, _process_or_bundle: Option<&str>, _limit: usize) -> Result<Value> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "crashes".into(),
        })
    }

    /// Run an iOS accessibility audit (HIG 44pt targets, VoiceOver labels, duplicates, occlusions).
    /// Default implementation runs `iosmux-core`'s pure-Rust audit over `snapshot_ax()` so every driver supports it.
    async fn ax_audit(&self, _dynamic_type: bool) -> Result<AxAuditReport> {
        let snap = self.snapshot_ax().await?;
        Ok(audit_ax_snapshot(&snap))
    }

    /// Control background screen video recording (`start`, `stop`, `status`, `clip`).
    async fn record_video(&self, _action: &RecordAction) -> Result<Value> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "record_video".into(),
        })
    }

    /// Profile real-time frame delivery, FPS, frame-gap percentiles, and jank (>33ms).
    async fn profile_fps(&self, _duration_secs: f64) -> Result<FpsProfileReport> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "profile_fps".into(),
        })
    }

    /// Zero-proxy URLSession network capture & HTTP response mocking.
    async fn network_ctl(&self, _action: &NetworkAction) -> Result<Value> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "network_ctl".into(),
        })
    }

    /// Virtual hardware sensors (Camera, CoreMotion, CoreNFC, CoreBluetooth BLE, BGTask, Audio, Haptics).
    async fn sensor_ctl(&self, _action: &SensorAction) -> Result<Value> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "sensor_ctl".into(),
        })
    }

    /// Clone a stopped device into a new device instance (returns new device name/UDID).
    async fn clone_device(&self, _new_name: &str) -> Result<String> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "clone_device".into(),
        })
    }

    /// Erase a stopped device back to factory state (`simctl erase` / `x86sim erase`).
    async fn erase_device(&self) -> Result<()> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "erase_device".into(),
        })
    }

    // -------------------------------------------------------------------------
    // App Sandbox UserDefaults & Root CA Certificate Trust (Round 23)
    // -------------------------------------------------------------------------

    /// Read an app's sandbox `UserDefaults` plist (entire dict as JSON, or one `key`).
    async fn defaults_read(&self, _bundle_id: &str, _key: Option<&str>) -> Result<Value> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "defaults_read".into(),
        })
    }

    /// Write a key in an app's sandbox `UserDefaults` (`value_type`: `string`, `int`, `float`, `bool`).
    async fn defaults_write(
        &self,
        _bundle_id: &str,
        _key: &str,
        _value: &str,
        _value_type: Option<&str>,
    ) -> Result<()> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "defaults_write".into(),
        })
    }

    /// Delete a key from an app's sandbox `UserDefaults`.
    async fn defaults_delete(&self, _bundle_id: &str, _key: &str) -> Result<()> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "defaults_delete".into(),
        })
    }

    /// Install and trust a custom Root CA certificate (`.pem` / `.cer` / `.der`) in the device keychain.
    async fn trust_cert(&self, _cert_path: &Path) -> Result<()> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "trust_cert".into(),
        })
    }

    // -------------------------------------------------------------------------
    // Device Condition Inducer, System Edge Swipes & Key Combos (Round 24)
    // -------------------------------------------------------------------------

    /// Induce a network, thermal, or low-power device condition (`reset` restores normal state).
    async fn set_condition(&self, _cond: DeviceCondition) -> Result<()> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "set_condition".into(),
        })
    }

    /// Perform a standard iOS system edge swipe (`control_center`, `notification_center`, `back_edge`, `home_indicator`).
    /// Default implementation computes exact edge coordinates from `snapshot_ax()` and dispatches `drag()`.
    async fn edge_swipe(&self, edge: EdgeSwipeKind) -> Result<()> {
        let (w, h) = self
            .snapshot_ax()
            .await
            .ok()
            .filter(|s| s.point_width > 50.0 && s.point_height > 50.0)
            .map(|s| (s.point_width, s.point_height))
            .unwrap_or((393.0, 852.0));
        let (from, to) = match edge {
            EdgeSwipeKind::ControlCenter => (
                TapTarget::Point {
                    x: w * 0.88,
                    y: 12.0,
                },
                TapTarget::Point {
                    x: w * 0.88,
                    y: h * 0.55,
                },
            ),
            EdgeSwipeKind::NotificationCenter => (
                TapTarget::Point {
                    x: w * 0.45,
                    y: 12.0,
                },
                TapTarget::Point {
                    x: w * 0.45,
                    y: h * 0.65,
                },
            ),
            EdgeSwipeKind::BackEdge => (
                TapTarget::Point {
                    x: 4.0,
                    y: h * 0.50,
                },
                TapTarget::Point {
                    x: w * 0.72,
                    y: h * 0.50,
                },
            ),
            EdgeSwipeKind::HomeIndicator => (
                TapTarget::Point {
                    x: w * 0.50,
                    y: (h - 8.0).max(10.0),
                },
                TapTarget::Point {
                    x: w * 0.50,
                    y: h * 0.35,
                },
            ),
        };
        self.drag(&from, &to, 40, 220).await
    }

    /// Press a hardware keyboard chord/combo (e.g. `["cmd", "a"]` or `["shift", "tab"]`).
    async fn key_combo(&self, keys: &[String]) -> Result<()> {
        let combo: Vec<String> = keys
            .iter()
            .map(|k| k.trim().to_ascii_lowercase())
            .filter(|k| !k.is_empty())
            .collect();
        if combo.is_empty() {
            return Err(IosmuxError::Config(
                "key_combo requires at least one key".into(),
            ));
        }
        self.press_key(&KeyAction::Named(combo.join("+"))).await
    }

    /// Inspect or handle an active iOS system alert / permission dialog
    /// (`action`: `"status"`, `"dismiss"`, `"accept"`, or `"tap"`).
    ///
    /// Default implementation inspects `snapshot_ax()` so every driver supports alert detection
    /// and handling consistently without driver-specific boilerplate.
    async fn handle_alert(
        &self,
        action: &str,
        label: Option<&str>,
        confirm_risky: bool,
    ) -> Result<Value> {
        let act = action.trim().to_ascii_lowercase();
        if !matches!(act.as_str(), "status" | "accept" | "dismiss" | "tap") {
            return Err(IosmuxError::Config(format!(
                "invalid handle_alert action `{action}` (expected status, accept, dismiss, or tap)"
            )));
        }

        let snap = self.snapshot_ax().await?;
        let detected = detect_ax_alert(&snap);
        let buttons_json: Vec<Value> = detected
            .buttons
            .iter()
            .map(|b| {
                serde_json::json!({
                    "ref": b.ref_id,
                    "label": b.label,
                    "x": b.x,
                    "y": b.y,
                })
            })
            .collect();

        if act == "status" {
            return Ok(serde_json::json!({
                "present": detected.present,
                "title": detected.title,
                "buttons": buttons_json,
                "source": "ax_tree",
            }));
        }

        if !detected.present || detected.buttons.is_empty() {
            return Ok(serde_json::json!({
                "present": detected.present,
                "handled": false,
                "action": act,
                "title": detected.title,
                "buttons": [],
                "source": "ax_tree",
            }));
        }

        let chosen = match act.as_str() {
            "tap" => {
                let wanted = label
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        IosmuxError::Config(
                            "handle_alert action `tap` requires a non-empty `label`".into(),
                        )
                    })?;
                let wanted_l = wanted.to_ascii_lowercase();
                detected
                    .buttons
                    .iter()
                    .find(|b| b.label.eq_ignore_ascii_case(wanted))
                    .or_else(|| {
                        detected
                            .buttons
                            .iter()
                            .find(|b| b.label.to_ascii_lowercase().contains(&wanted_l))
                    })
                    .cloned()
                    .ok_or_else(|| IosmuxError::CommandFailed {
                        cmd: format!("{}:handle_alert(tap)", self.id()),
                        stderr: format!(
                            "alert button `{wanted}` not found (available: {})",
                            detected
                                .buttons
                                .iter()
                                .map(|b| b.label.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                    })?
            }
            "accept" => pick_alert_button(&detected.buttons, true).ok_or_else(|| {
                IosmuxError::CommandFailed {
                    cmd: format!("{}:handle_alert(accept)", self.id()),
                    stderr: "could not identify an accept button on the active alert".into(),
                }
            })?,
            "dismiss" => pick_alert_button(&detected.buttons, false).ok_or_else(|| {
                IosmuxError::CommandFailed {
                    cmd: format!("{}:handle_alert(dismiss)", self.id()),
                    stderr: "could not identify a dismiss button on the active alert".into(),
                }
            })?,
            _ => unreachable!(),
        };

        let is_safe_dismiss =
            act == "dismiss" || is_alert_label_in_set(&chosen.label, ALERT_DISMISS_LABELS);
        let button_is_risky = contains_risky_alert_keyword(&chosen.label);
        let context_is_risky = !is_safe_dismiss
            && (detected
                .title
                .as_deref()
                .is_some_and(contains_risky_alert_keyword)
                || detected
                    .body
                    .as_deref()
                    .is_some_and(contains_risky_alert_keyword));
        if !confirm_risky && (button_is_risky || context_is_risky) {
            return Err(IosmuxError::Config(format!(
                "refusing to tap potentially destructive/purchase alert button \"{}\" without confirm_risky=true",
                chosen.label
            )));
        }

        self.tap_target(&TapTarget::Point {
            x: chosen.x,
            y: chosen.y,
        })
        .await?;

        Ok(serde_json::json!({
            "present": true,
            "handled": true,
            "action": act,
            "title": detected.title,
            "tapped": {
                "ref": chosen.ref_id,
                "label": chosen.label,
                "x": chosen.x,
                "y": chosen.y,
            },
            "buttons": buttons_json,
            "source": "ax_tree",
        }))
    }

    /// Invoke a native iOS accessibility action directly on a target UI element
    /// (`activate`, `increment`, `decrement`, `scroll_to_visible`, `show_menu`, `magic_tap`).
    async fn ax_action(&self, _target: &TapTarget, _action: &str) -> Result<Value> {
        Err(IosmuxError::Unsupported {
            driver: self.id().into(),
            op: "ax_action".into(),
        })
    }
}

#[derive(Debug, Clone)]
struct AlertButtonCandidate {
    ref_id: String,
    label: String,
    x: f32,
    y: f32,
}

#[derive(Debug, Clone)]
struct DetectedAxAlert {
    present: bool,
    title: Option<String>,
    body: Option<String>,
    buttons: Vec<AlertButtonCandidate>,
}

const ALERT_ACCEPT_LABELS: &[&str] = &[
    "allow while using app",
    "allow while using",
    "allow once",
    "allow full access",
    "allow paste",
    "always allow",
    "allow tracking",
    "allow",
    "ok",
    "continue",
    "confirm",
    "trust",
    "agree",
    "accept",
    "yes",
    "open",
    "enable",
    "done",
    "허용",
    "앱을 사용하는 동안 허용",
    "한 번 허용",
    "붙여넣기 허용",
    "확인",
    "계속",
];

const ALERT_DISMISS_LABELS: &[&str] = &[
    "don't allow paste",
    "dont allow paste",
    "don’t allow paste",
    "don't allow",
    "dont allow",
    "don’t allow",
    "ask app not to track",
    "not now",
    "maybe later",
    "cancel",
    "dismiss",
    "close",
    "decline",
    "deny",
    "no",
    "later",
    "skip",
    "stay",
    "keep",
    "허용 안 함",
    "붙여넣기 허용 안 함",
    "취소",
    "닫기",
    "나중에",
];

const RISKY_ALERT_ASCII_KEYWORDS: &[&str] = &[
    "erase",
    "delete",
    "reset",
    "remove",
    "wipe",
    "format",
    "uninstall",
    "purchase",
    "buy",
    "pay",
    "subscribe",
    "checkout",
    "sign out",
    "log out",
];

const RISKY_ALERT_CJK_KEYWORDS: &[&str] = &[
    "삭제",
    "초기화",
    "결제",
    "구독",
    "구매",
    "탈퇴",
    "제거",
    "로그아웃",
];

fn normalize_alert_text(raw: &str) -> String {
    raw.trim().replace('’', "'").to_ascii_lowercase()
}

/// Match `phrase` against `haystack` on word/whitespace boundaries (for ASCII) or exact/token
/// boundaries, preventing substring collisions such as `"notifications"` matching `"no"`.
fn contains_whole_phrase(haystack: &str, phrase: &str) -> bool {
    let h = normalize_alert_text(haystack);
    let p = normalize_alert_text(phrase);
    if h == p {
        return true;
    }
    if p.is_empty() {
        return false;
    }
    // Non-ASCII phrases (e.g. Korean) match exact or space-delimited runs.
    if !p.is_ascii() {
        return h == p || h.split_whitespace().any(|w| w == p);
    }
    let hb = h.as_bytes();
    let pb = p.as_bytes();
    if pb.len() > hb.len() {
        return false;
    }
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'\'';
    let mut i = 0;
    while i + pb.len() <= hb.len() {
        if &hb[i..i + pb.len()] == pb {
            let left_ok = i == 0 || !is_word(hb[i - 1]);
            let right_ok = i + pb.len() == hb.len() || !is_word(hb[i + pb.len()]);
            if left_ok && right_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn contains_risky_alert_keyword(text: &str) -> bool {
    let norm = normalize_alert_text(text);
    if RISKY_ALERT_CJK_KEYWORDS.iter().any(|kw| norm.contains(kw)) {
        return true;
    }
    RISKY_ALERT_ASCII_KEYWORDS
        .iter()
        .any(|kw| contains_whole_phrase(&norm, kw))
}

fn is_alert_label_in_set(label: &str, set: &[&str]) -> bool {
    let norm = normalize_alert_text(label);
    set.iter().any(|wanted| {
        let w = normalize_alert_text(wanted);
        norm == w || contains_whole_phrase(&norm, &w)
    })
}

fn alert_container_priority(role: &str) -> Option<u8> {
    match crate::types::normalize_ax_role(role).as_str() {
        "alert" | "dialog" => Some(0),
        "sheet" => Some(1),
        "popover" => Some(2),
        _ => None,
    }
}

fn is_alert_button_node(node: &crate::types::AxNode) -> bool {
    if !node.clickable || node.label.trim().is_empty() {
        return false;
    }
    let r = crate::types::normalize_ax_role(&node.role);
    r == "button" || r.ends_with("button")
}

fn is_permission_specific_label(label: &str) -> bool {
    let norm = normalize_alert_text(label);
    [
        "allow while using",
        "allow once",
        "allow full access",
        "allow paste",
        "don't allow",
        "dont allow",
        "always allow",
        "allow tracking",
        "ask app not to track",
        "allow",
        "허용",
        "허용 안 함",
        "앱을 사용하는 동안 허용",
        "한 번 허용",
        "붙여넣기 허용",
    ]
    .iter()
    .any(|kw| contains_whole_phrase(&norm, kw) || (!kw.is_ascii() && norm.contains(kw)))
}

fn detect_ax_alert(snap: &AxSnapshot) -> DetectedAxAlert {
    // Prefer `alert`/`dialog` over `sheet` over `popover` so an alert presented atop a sheet wins.
    let container = snap
        .nodes
        .iter()
        .filter_map(|n| alert_container_priority(&n.role).map(|prio| (prio, n)))
        .min_by_key(|(prio, _)| *prio)
        .map(|(_, n)| n);

    if let Some(alert_node) = container {
        let mut buttons = Vec::new();
        let mut static_texts = Vec::new();
        let has_bounds = alert_node.frame.w > 1.0 && alert_node.frame.h > 1.0;
        let pad = 8.0;
        let node_inside = |n: &crate::types::AxNode| -> bool {
            if !has_bounds {
                return true;
            }
            let (cx, cy) = n.tap_point();
            cx >= alert_node.frame.x - pad
                && cx <= alert_node.frame.x + alert_node.frame.w + pad
                && cy >= alert_node.frame.y - pad
                && cy <= alert_node.frame.y + alert_node.frame.h + pad
        };
        for (i, n) in snap.nodes.iter().enumerate() {
            if is_alert_button_node(n) {
                if !node_inside(n) {
                    continue;
                }
                let (x, y) = n.tap_point();
                buttons.push(AlertButtonCandidate {
                    ref_id: n.display_ref(i),
                    label: n.label.trim().to_string(),
                    x,
                    y,
                });
            } else if !n.clickable
                && !n.label.trim().is_empty()
                && !std::ptr::eq(n, alert_node)
                && node_inside(n)
            {
                static_texts.push(n.label.trim().to_string());
            }
        }
        let title = if !alert_node.label.trim().is_empty() {
            Some(alert_node.label.trim().to_string())
        } else {
            static_texts.first().cloned()
        };
        let body = if !static_texts.is_empty() {
            Some(static_texts.join(" "))
        } else {
            None
        };
        return DetectedAxAlert {
            present: true,
            title,
            body,
            buttons,
        };
    }

    // Flat AX fallback (when a backend omits the enclosing AXAlert container): require EITHER a
    // permission-specific system label OR SpringBoard as the frontmost app with >=2 known alert
    // buttons so ordinary app editors (e.g. Cancel + Done) are never mistaken for system alerts.
    let mut known_alert_buttons = Vec::new();
    for (i, n) in snap.nodes.iter().enumerate() {
        if !is_alert_button_node(n) {
            continue;
        }
        if is_alert_label_in_set(&n.label, ALERT_ACCEPT_LABELS)
            || is_alert_label_in_set(&n.label, ALERT_DISMISS_LABELS)
        {
            let (x, y) = n.tap_point();
            known_alert_buttons.push(AlertButtonCandidate {
                ref_id: n.display_ref(i),
                label: n.label.trim().to_string(),
                x,
                y,
            });
        }
    }

    let has_permission_label = known_alert_buttons
        .iter()
        .any(|b| is_permission_specific_label(&b.label));
    let is_springboard = snap
        .front_bundle_id
        .as_deref()
        .is_some_and(|b| b.eq_ignore_ascii_case("com.apple.springboard"));
    if has_permission_label || (is_springboard && known_alert_buttons.len() >= 2) {
        return DetectedAxAlert {
            present: true,
            title: None,
            body: None,
            buttons: known_alert_buttons,
        };
    }

    DetectedAxAlert {
        present: false,
        title: None,
        body: None,
        buttons: Vec::new(),
    }
}

fn pick_alert_button(
    buttons: &[AlertButtonCandidate],
    accept: bool,
) -> Option<AlertButtonCandidate> {
    let (primary, opposite) = if accept {
        (ALERT_ACCEPT_LABELS, ALERT_DISMISS_LABELS)
    } else {
        (ALERT_DISMISS_LABELS, ALERT_ACCEPT_LABELS)
    };
    let matches_opposite = |label: &str| is_alert_label_in_set(label, opposite);

    // Pass 1: exact normalized match against priority list (skipping opposite polarity labels).
    for wanted in primary {
        let w = normalize_alert_text(wanted);
        if let Some(found) = buttons.iter().find(|b| normalize_alert_text(&b.label) == w) {
            return Some(found.clone());
        }
    }
    // Pass 2: whole-word/phrase match excluding opposite polarity labels so e.g.
    // "Don't Allow Paste" is never picked for accept and "Enable Notifications" never matches "no".
    for wanted in primary {
        if let Some(found) = buttons
            .iter()
            .find(|b| !matches_opposite(&b.label) && contains_whole_phrase(&b.label, wanted))
        {
            return Some(found.clone());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{AxNode, AxSource, HealthStatus, RectF32};
    use std::sync::Mutex;

    struct DefaultDriverMock {
        typed: Mutex<Vec<(String, bool)>>,
        terminated: Mutex<Vec<String>>,
        opened: Mutex<Vec<String>>,
        fail_enter: bool,
    }

    #[async_trait]
    impl IosDriver for DefaultDriverMock {
        fn id(&self) -> &str {
            "mock-default"
        }
        fn kind(&self) -> DeviceKind {
            DeviceKind::X86Sim
        }
        fn capabilities(&self) -> DriverCapabilities {
            DriverCapabilities::default()
        }
        async fn health_check(&self) -> Result<HealthReport> {
            Ok(HealthReport {
                device_id: "mock-default".into(),
                kind: DeviceKind::X86Sim,
                status: HealthStatus::Ready,
                summary: "ok".into(),
                details: vec![],
                checked_at: chrono::Utc::now(),
            })
        }
        async fn prepare(&self) -> Result<()> {
            Ok(())
        }
        async fn install(&self, _: &AppArtifact) -> Result<String> {
            Ok("com.test".into())
        }
        async fn open(&self, bundle_id: &str) -> Result<()> {
            self.opened.lock().unwrap().push(bundle_id.to_string());
            Ok(())
        }
        async fn terminate(&self, bundle_id: &str) -> Result<()> {
            self.terminated.lock().unwrap().push(bundle_id.to_string());
            Ok(())
        }
        async fn snapshot_ax(&self) -> Result<AxSnapshot> {
            Ok(AxSnapshot {
                source: AxSource::X86Sim,
                point_width: 393.0,
                point_height: 852.0,
                front_bundle_id: Some("com.test".into()),
                rev: String::new(),
                screen_identity: String::new(),
                nodes: vec![
                    AxNode {
                        id: "email".into(),
                        ref_id: Some("@e1".into()),
                        role: "TextField".into(),
                        label: "Email".into(),
                        clickable: true,
                        frame: RectF32 {
                            x: 16.0,
                            y: 120.0,
                            w: 360.0,
                            h: 44.0,
                        },
                        ..Default::default()
                    },
                    AxNode {
                        id: "pw".into(),
                        ref_id: Some("@e2".into()),
                        role: "SecureTextField".into(),
                        label: "Password".into(),
                        clickable: true,
                        frame: RectF32 {
                            x: 16.0,
                            y: 180.0,
                            w: 360.0,
                            h: 44.0,
                        },
                        ..Default::default()
                    },
                ],
            }
            .finalize())
        }
        async fn screenshot(&self, out_path: &Path) -> Result<FrameMeta> {
            Ok(FrameMeta {
                path: out_path.to_path_buf(),
                width: 1,
                height: 1,
                bytes: 0,
                captured_at: chrono::Utc::now(),
            })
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
        async fn type_text(&self, text: &str, secret: bool) -> Result<()> {
            self.typed.lock().unwrap().push((text.to_string(), secret));
            Ok(())
        }
        async fn press_key(&self, key: &KeyAction) -> Result<()> {
            if self.fail_enter && *key == KeyAction::Enter {
                return Err(IosmuxError::Unsupported {
                    driver: self.id().into(),
                    op: "press_key".into(),
                });
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn default_launch_app_rejects_args_or_env_and_supports_terminate_fallback() {
        let drv = DefaultDriverMock {
            typed: Mutex::new(vec![]),
            terminated: Mutex::new(vec![]),
            opened: Mutex::new(vec![]),
            fail_enter: false,
        };

        let mut with_args = LaunchOptions::default();
        with_args.args.push("--uitesting".into());
        assert!(matches!(
            drv.launch_app("com.test", &with_args).await,
            Err(IosmuxError::Unsupported { ref op, .. }) if op == "launch_app (args/env)"
        ));

        let mut with_env = LaunchOptions::default();
        with_env.env.insert("FOO".into(), "1".into());
        assert!(matches!(
            drv.launch_app("com.test", &with_env).await,
            Err(IosmuxError::Unsupported { ref op, .. }) if op == "launch_app (args/env)"
        ));

        let term_only = LaunchOptions {
            terminate_running: true,
            ..Default::default()
        };
        drv.launch_app("com.test", &term_only).await.unwrap();
        assert_eq!(drv.terminated.lock().unwrap().as_slice(), ["com.test"]);
        assert_eq!(drv.opened.lock().unwrap().as_slice(), ["com.test"]);
    }

    #[tokio::test]
    async fn default_fill_form_marks_secure_ref_fields_secret_and_propagates_submit_error() {
        let drv = DefaultDriverMock {
            typed: Mutex::new(vec![]),
            terminated: Mutex::new(vec![]),
            opened: Mutex::new(vec![]),
            fail_enter: true,
        };

        let fields = vec![
            ("@e1".to_string(), "user@example.com".to_string()),
            ("@e2".to_string(), "hunter2".to_string()),
        ];
        let err = drv.fill_form(&fields, true).await.unwrap_err();
        assert!(matches!(err, IosmuxError::Unsupported { ref op, .. } if op == "press_key"));

        let typed = drv.typed.lock().unwrap();
        assert_eq!(
            typed.as_slice(),
            [
                ("user@example.com".to_string(), false),
                ("hunter2".to_string(), true),
            ]
        );
    }

    struct EdgeSwipeDimMock {
        point_width: f32,
        point_height: f32,
        drags: Mutex<Vec<(TapTarget, TapTarget)>>,
    }

    #[async_trait]
    impl IosDriver for EdgeSwipeDimMock {
        fn id(&self) -> &str {
            "edge-mock"
        }
        fn kind(&self) -> DeviceKind {
            DeviceKind::IphoneSim
        }
        fn capabilities(&self) -> DriverCapabilities {
            DriverCapabilities::default()
        }
        async fn health_check(&self) -> Result<HealthReport> {
            Ok(HealthReport {
                device_id: "edge-mock".into(),
                kind: DeviceKind::IphoneSim,
                status: HealthStatus::Ready,
                summary: "ok".into(),
                details: vec![],
                checked_at: chrono::Utc::now(),
            })
        }
        async fn prepare(&self) -> Result<()> {
            Ok(())
        }
        async fn install(&self, _: &AppArtifact) -> Result<String> {
            Ok("com.test".into())
        }
        async fn open(&self, _: &str) -> Result<()> {
            Ok(())
        }
        async fn terminate(&self, _: &str) -> Result<()> {
            Ok(())
        }
        async fn snapshot_ax(&self) -> Result<AxSnapshot> {
            Ok(AxSnapshot {
                source: AxSource::Axe,
                point_width: self.point_width,
                point_height: self.point_height,
                front_bundle_id: None,
                rev: String::new(),
                screen_identity: String::new(),
                nodes: vec![],
            }
            .finalize())
        }
        async fn screenshot(&self, out_path: &Path) -> Result<FrameMeta> {
            Ok(FrameMeta {
                path: out_path.to_path_buf(),
                width: 1,
                height: 1,
                bytes: 0,
                captured_at: chrono::Utc::now(),
            })
        }
        async fn tap(&self, _: f32, _: f32) -> Result<()> {
            Ok(())
        }
        async fn drag(&self, from: &TapTarget, to: &TapTarget, _: u64, _: u64) -> Result<()> {
            self.drags.lock().unwrap().push((from.clone(), to.clone()));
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

    #[tokio::test]
    async fn default_edge_swipe_replaces_invalid_dimensions_atomically_as_pair() {
        // Landscape width valid (852) but height corrupted (0) -> must fall back atomically to (393, 852),
        // NOT mix into an 852x852 square.
        let drv = EdgeSwipeDimMock {
            point_width: 852.0,
            point_height: 0.0,
            drags: Mutex::new(vec![]),
        };
        drv.edge_swipe(EdgeSwipeKind::ControlCenter).await.unwrap();
        {
            let drags = drv.drags.lock().unwrap();
            assert_eq!(drags.len(), 1);
            match (&drags[0].0, &drags[0].1) {
                (TapTarget::Point { x: x1, y: y1 }, TapTarget::Point { x: x2, y: y2 }) => {
                    assert!((x1 - 393.0 * 0.88).abs() < 0.1, "got x1={x1}");
                    assert!((y1 - 12.0).abs() < 0.1);
                    assert!((x2 - 393.0 * 0.88).abs() < 0.1, "got x2={x2}");
                    assert!((y2 - 852.0 * 0.55).abs() < 0.1, "got y2={y2}");
                }
                other => panic!("expected point drag, got {other:?}"),
            }
        }

        // Valid landscape iPad dimensions (1024x768) preserved intact.
        let ipad = EdgeSwipeDimMock {
            point_width: 1024.0,
            point_height: 768.0,
            drags: Mutex::new(vec![]),
        };
        ipad.edge_swipe(EdgeSwipeKind::ControlCenter).await.unwrap();
        let ipad_drags = ipad.drags.lock().unwrap();
        match (&ipad_drags[0].0, &ipad_drags[0].1) {
            (TapTarget::Point { x: x1, .. }, TapTarget::Point { y: y2, .. }) => {
                assert!((x1 - 1024.0 * 0.88).abs() < 0.1, "got x1={x1}");
                assert!((y2 - 768.0 * 0.55).abs() < 0.1, "got y2={y2}");
            }
            other => panic!("expected point drag, got {other:?}"),
        }
    }

    struct AlertMockDriver {
        snap: AxSnapshot,
        taps: Mutex<Vec<(f32, f32)>>,
    }

    #[async_trait]
    impl IosDriver for AlertMockDriver {
        fn id(&self) -> &str {
            "alert-mock"
        }
        fn kind(&self) -> DeviceKind {
            DeviceKind::IphoneSim
        }
        fn capabilities(&self) -> DriverCapabilities {
            DriverCapabilities::default()
        }
        async fn health_check(&self) -> Result<HealthReport> {
            Ok(HealthReport::unavailable(
                "alert-mock",
                DeviceKind::IphoneSim,
                "ok",
            ))
        }
        async fn prepare(&self) -> Result<()> {
            Ok(())
        }
        async fn install(&self, _: &AppArtifact) -> Result<String> {
            Ok("com.test".into())
        }
        async fn open(&self, _: &str) -> Result<()> {
            Ok(())
        }
        async fn terminate(&self, _: &str) -> Result<()> {
            Ok(())
        }
        async fn snapshot_ax(&self) -> Result<AxSnapshot> {
            Ok(self.snap.clone())
        }
        async fn screenshot(&self, out_path: &Path) -> Result<FrameMeta> {
            Ok(FrameMeta {
                path: out_path.to_path_buf(),
                width: 1,
                height: 1,
                bytes: 0,
                captured_at: chrono::Utc::now(),
            })
        }
        async fn tap(&self, x: f32, y: f32) -> Result<()> {
            self.taps.lock().unwrap().push((x, y));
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

    #[tokio::test]
    async fn default_handle_alert_detects_handles_and_guards_risky_buttons() {
        let perm_snap = AxSnapshot {
            source: AxSource::Axe,
            point_width: 393.0,
            point_height: 852.0,
            front_bundle_id: Some("com.apple.springboard".into()),
            rev: String::new(),
            screen_identity: String::new(),
            nodes: vec![
                AxNode {
                    id: "alert".into(),
                    role: "AXAlert".into(),
                    label: "Allow \"Demo\" to use your location?".into(),
                    clickable: false,
                    frame: RectF32 {
                        x: 60.0,
                        y: 300.0,
                        w: 273.0,
                        h: 220.0,
                    },
                    ..Default::default()
                },
                AxNode {
                    id: "btn_allow".into(),
                    ref_id: Some("@e1".into()),
                    role: "AXButton".into(),
                    label: "Allow While Using App".into(),
                    clickable: true,
                    frame: RectF32 {
                        x: 70.0,
                        y: 380.0,
                        w: 253.0,
                        h: 44.0,
                    },
                    ..Default::default()
                },
                AxNode {
                    id: "btn_deny".into(),
                    ref_id: Some("@e2".into()),
                    role: "AXButton".into(),
                    label: "Don't Allow".into(),
                    clickable: true,
                    frame: RectF32 {
                        x: 70.0,
                        y: 440.0,
                        w: 253.0,
                        h: 44.0,
                    },
                    ..Default::default()
                },
            ],
        }
        .finalize();

        let drv = AlertMockDriver {
            snap: perm_snap,
            taps: Mutex::new(vec![]),
        };

        let status = drv.handle_alert("status", None, false).await.unwrap();
        assert_eq!(status["present"], true);
        assert_eq!(status["buttons"].as_array().unwrap().len(), 2);

        let accepted = drv.handle_alert("accept", None, false).await.unwrap();
        assert_eq!(accepted["handled"], true);
        assert_eq!(accepted["tapped"]["label"], "Allow While Using App");

        let dismissed = drv.handle_alert("dismiss", None, false).await.unwrap();
        assert_eq!(dismissed["handled"], true);
        assert_eq!(dismissed["tapped"]["label"], "Don't Allow");

        assert_eq!(drv.taps.lock().unwrap().len(), 2);

        // Risky destructive alert button requires confirm_risky=true.
        let risky_snap = AxSnapshot {
            source: AxSource::Axe,
            point_width: 393.0,
            point_height: 852.0,
            front_bundle_id: None,
            rev: String::new(),
            screen_identity: String::new(),
            nodes: vec![
                AxNode {
                    id: "alert".into(),
                    role: "AXAlert".into(),
                    label: "Delete Account?".into(),
                    clickable: false,
                    frame: RectF32 {
                        x: 60.0,
                        y: 300.0,
                        w: 273.0,
                        h: 180.0,
                    },
                    ..Default::default()
                },
                AxNode {
                    id: "btn_cancel".into(),
                    role: "AXButton".into(),
                    label: "Cancel".into(),
                    clickable: true,
                    frame: RectF32 {
                        x: 70.0,
                        y: 420.0,
                        w: 120.0,
                        h: 44.0,
                    },
                    ..Default::default()
                },
                AxNode {
                    id: "btn_delete".into(),
                    role: "AXButton".into(),
                    label: "Delete".into(),
                    clickable: true,
                    frame: RectF32 {
                        x: 200.0,
                        y: 420.0,
                        w: 120.0,
                        h: 44.0,
                    },
                    ..Default::default()
                },
            ],
        }
        .finalize();
        let risky_drv = AlertMockDriver {
            snap: risky_snap,
            taps: Mutex::new(vec![]),
        };
        assert!(
            risky_drv
                .handle_alert("tap", Some("Delete"), false)
                .await
                .is_err()
        );
        assert!(risky_drv.taps.lock().unwrap().is_empty());

        let confirmed = risky_drv
            .handle_alert("tap", Some("Delete"), true)
            .await
            .unwrap();
        assert_eq!(confirmed["handled"], true);
        assert_eq!(confirmed["tapped"]["label"], "Delete");
        assert_eq!(risky_drv.taps.lock().unwrap().len(), 1);

        // Regression H1: whole-word + polarity exclusion prevents opposite-button taps.
        let paste_btns = vec![
            AlertButtonCandidate {
                ref_id: "@e1".into(),
                label: "Don't Allow Paste".into(),
                x: 100.0,
                y: 400.0,
            },
            AlertButtonCandidate {
                ref_id: "@e2".into(),
                label: "Allow Paste".into(),
                x: 250.0,
                y: 400.0,
            },
        ];
        assert_eq!(
            pick_alert_button(&paste_btns, true).unwrap().label,
            "Allow Paste"
        );
        assert_eq!(
            pick_alert_button(&paste_btns, false).unwrap().label,
            "Don't Allow Paste"
        );

        let notif_btns = vec![
            AlertButtonCandidate {
                ref_id: "@e1".into(),
                label: "Enable Notifications".into(),
                x: 100.0,
                y: 400.0,
            },
            AlertButtonCandidate {
                ref_id: "@e2".into(),
                label: "Maybe Later".into(),
                x: 250.0,
                y: 400.0,
            },
        ];
        assert_eq!(
            pick_alert_button(&notif_btns, false).unwrap().label,
            "Maybe Later"
        );
        assert_eq!(
            pick_alert_button(&notif_btns, true).unwrap().label,
            "Enable Notifications"
        );

        let signout_btns = vec![
            AlertButtonCandidate {
                ref_id: "@e1".into(),
                label: "Sign Out".into(),
                x: 100.0,
                y: 400.0,
            },
            AlertButtonCandidate {
                ref_id: "@e2".into(),
                label: "Stay".into(),
                x: 250.0,
                y: 400.0,
            },
        ];
        assert_eq!(
            pick_alert_button(&signout_btns, false).unwrap().label,
            "Stay"
        );
        assert!(
            pick_alert_button(&signout_btns, true).is_none(),
            "unknown accept button must return None instead of blindly tapping first/last"
        );

        // Regression H2: risky alert title blocks generic "Confirm" button, and Korean substring "삭제하기" is caught.
        let title_risky_snap = AxSnapshot {
            source: AxSource::Axe,
            point_width: 393.0,
            point_height: 852.0,
            front_bundle_id: None,
            rev: String::new(),
            screen_identity: String::new(),
            nodes: vec![
                AxNode {
                    id: "alert".into(),
                    role: "AXAlert".into(),
                    label: "Delete Account?".into(),
                    clickable: false,
                    frame: RectF32 {
                        x: 60.0,
                        y: 300.0,
                        w: 273.0,
                        h: 180.0,
                    },
                    ..Default::default()
                },
                AxNode {
                    id: "btn_cancel".into(),
                    role: "AXButton".into(),
                    label: "Cancel".into(),
                    clickable: true,
                    frame: RectF32 {
                        x: 70.0,
                        y: 420.0,
                        w: 120.0,
                        h: 44.0,
                    },
                    ..Default::default()
                },
                AxNode {
                    id: "btn_confirm".into(),
                    role: "AXButton".into(),
                    label: "Confirm".into(),
                    clickable: true,
                    frame: RectF32 {
                        x: 200.0,
                        y: 420.0,
                        w: 120.0,
                        h: 44.0,
                    },
                    ..Default::default()
                },
            ],
        }
        .finalize();
        let title_risky_drv = AlertMockDriver {
            snap: title_risky_snap,
            taps: Mutex::new(vec![]),
        };
        assert!(
            title_risky_drv
                .handle_alert("accept", None, false)
                .await
                .is_err(),
            "Confirm on a Delete Account alert must require confirm_risky=true"
        );
        assert!(
            title_risky_drv
                .handle_alert("dismiss", None, false)
                .await
                .is_ok(),
            "Cancel on a Delete Account alert must remain safe without confirm_risky"
        );
        assert!(contains_risky_alert_keyword("삭제하기"));
        assert!(contains_risky_alert_keyword("계정 탈퇴"));

        // Regression H3: ordinary editor screen with Cancel + Done must NOT be classified as a system alert.
        let editor_snap = AxSnapshot {
            source: AxSource::Axe,
            point_width: 393.0,
            point_height: 852.0,
            front_bundle_id: Some("com.example.Notes".into()),
            rev: String::new(),
            screen_identity: String::new(),
            nodes: vec![
                AxNode {
                    id: "nav_cancel".into(),
                    role: "AXButton".into(),
                    label: "Cancel".into(),
                    clickable: true,
                    frame: RectF32 {
                        x: 16.0,
                        y: 60.0,
                        w: 70.0,
                        h: 36.0,
                    },
                    ..Default::default()
                },
                AxNode {
                    id: "nav_done".into(),
                    role: "AXButton".into(),
                    label: "Done".into(),
                    clickable: true,
                    frame: RectF32 {
                        x: 310.0,
                        y: 60.0,
                        w: 67.0,
                        h: 36.0,
                    },
                    ..Default::default()
                },
            ],
        }
        .finalize();
        let editor_drv = AlertMockDriver {
            snap: editor_snap,
            taps: Mutex::new(vec![]),
        };
        let editor_status = editor_drv
            .handle_alert("status", None, false)
            .await
            .unwrap();
        assert_eq!(editor_status["present"], false);

        // Regression L6: empty-button AXAlert still reports present=true, handled=false.
        let empty_alert_snap = AxSnapshot {
            source: AxSource::Axe,
            point_width: 393.0,
            point_height: 852.0,
            front_bundle_id: None,
            rev: String::new(),
            screen_identity: String::new(),
            nodes: vec![AxNode {
                id: "alert".into(),
                role: "AXAlert".into(),
                label: "Updating...".into(),
                clickable: false,
                frame: RectF32 {
                    x: 60.0,
                    y: 300.0,
                    w: 273.0,
                    h: 120.0,
                },
                ..Default::default()
            }],
        }
        .finalize();
        let empty_drv = AlertMockDriver {
            snap: empty_alert_snap,
            taps: Mutex::new(vec![]),
        };
        let empty_act = empty_drv
            .handle_alert("dismiss", None, false)
            .await
            .unwrap();
        assert_eq!(empty_act["present"], true);
        assert_eq!(empty_act["handled"], false);
    }
}
