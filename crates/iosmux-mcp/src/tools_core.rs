use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use iosmux_core::{
    A11ySettings, AppArtifact, Appearance, BiometricAction, BiometricKind, DeviceOrientation,
    DynamicTypeSize, HardwareAction, IosDriver, KeyAction, LaunchOptions, NetworkAction,
    PrivacyAction, RecordAction, RouteRequest, ScreenClipRect, SensorAction, StatusBarSpec,
    TapTarget, base64,
};
use serde_json::{Value, json};

use crate::server::{
    HeartbeatPulsingDriver, McpProfile, McpServer, ToolMutationKind, ToolOutput,
    capture_inline_image_for_mcp_with_clip_full, classify_tool_mutation, detect_image_mime,
    encode_path_image_for_mcp_full_async, fence_untrusted_text, matching_enabled_device_ids,
    parse_location_spec, parse_scroll_dir, parse_tap_target_from_obj, string_array,
    temp_screenshot_path,
};
use crate::session::sanitize_session_id;

impl McpServer {
    pub(crate) async fn devices_tool(
        &self,
        session_id: &str,
        args: Value,
    ) -> Result<ToolOutput, String> {
        let action = args
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("devices")
            .to_ascii_lowercase();
        match action.as_str() {
            "devices" | "list" => {
                let list: Vec<Value> = self
                    .router
                    .drivers()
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
                Ok(ToolOutput::json_val(&json!({ "devices": list })))
            }
            "doctor" => {
                let cfg_clone = self.config.clone();
                let preflight_task = tokio::task::spawn_blocking(move || {
                    iosmux_core::probe_host_preflight(&cfg_clone, false)
                });
                let reports = self.run_doctor().await;
                let preflight = preflight_task.await.ok();
                let vals: Vec<Value> = reports
                    .into_iter()
                    .map(|r| match r {
                        Ok(rep) => serde_json::to_value(rep).unwrap_or(Value::Null),
                        Err(err) => json!({ "error": err }),
                    })
                    .collect();
                Ok(ToolOutput::json_val(&json!({
                    "reports": vals,
                    "preflight": preflight,
                })))
            }
            "ecosystem" => {
                let rep = iosmux_core::probe_ecosystem_multi_host(&self.config.hosts).await;
                Ok(ToolOutput::json_val(
                    &serde_json::to_value(rep).unwrap_or(Value::Null),
                ))
            }
            "route" => {
                let target = args
                    .get("target")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "`action=\"route\"` requires `target`".to_string())?;
                let req = RouteRequest {
                    artifact: Some(AppArtifact::parse(target)),
                    form_factors: string_array(&args, "form_factors"),
                    driver_override: string_array(&args, "driver_override"),
                    require_native_ax: args
                        .get("require_native_ax")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                };
                let live_health = args
                    .get("live_health")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let owner = self.sessions.lease_owner_for(session_id).await;
                let active_leases = self.lease_manager().list().unwrap_or_default();
                let dec = if live_health {
                    let mut map = HashMap::new();
                    for rep in self.run_doctor().await.into_iter().flatten() {
                        map.insert(rep.device_id.clone(), rep);
                    }
                    self.router
                        .route_with_health_and_leases(&req, &map, &active_leases, Some(&owner))
                        .map_err(|e| e.to_string())?
                } else {
                    self.router
                        .route_with_leases(&req, &active_leases, Some(&owner))
                        .map_err(|e| e.to_string())?
                };
                Ok(ToolOutput::json_val(
                    &serde_json::to_value(dec).map_err(|e| e.to_string())?,
                ))
            }
            other => Err(format!(
                "unsupported iosmux_devices action `{other}` (use devices|doctor|route|ecosystem)"
            )),
        }
    }

    pub(crate) async fn session_tool(
        &self,
        session_id: &str,
        args: Value,
        strict_http_session: bool,
        has_self_in_flight: bool,
    ) -> Result<ToolOutput, String> {
        let effective_sid = if let Some(raw_sid) = args.get("session_id").and_then(Value::as_str) {
            let parsed = sanitize_session_id(raw_sid)
                .ok_or_else(|| format!("invalid session_id `{raw_sid}`"))?;
            if parsed != session_id {
                if strict_http_session {
                    return Err(format!(
                        "cannot override HTTP Mcp-Session-Id `{session_id}` with `{parsed}`"
                    ));
                }
                return Err(format!(
                    "conflicting session IDs: request is bound to `{session_id}`, cannot target `{parsed}`"
                ));
            }
            parsed
        } else {
            session_id.to_string()
        };

        let action = args
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("get")
            .to_ascii_lowercase();
        let default_owner = self.sessions.lease_owner_for(&effective_sid).await;
        match action.as_str() {
            "release" => {
                let rep = if has_self_in_flight && effective_sid == session_id {
                    self.release_session_with_residual(&effective_sid, 1).await
                } else {
                    self.release_session(&effective_sid).await
                };
                return Ok(ToolOutput::json_val(&json!({
                    "ok": true,
                    "session_id": rep.session_id,
                    "owner": rep.owner,
                    "existed": rep.existed,
                    "released_devices": rep.released_devices,
                    "checked_in_ephemeral_clones": rep.checked_in_ephemeral_clones,
                })));
            }
            "lease_list" => {
                let leases = self.lease_manager().list().map_err(|e| e.to_string())?;
                return Ok(ToolOutput::json_val(
                    &json!({ "ok": true, "leases": leases }),
                ));
            }
            "lease_acquire" => {
                let mgr = self.lease_manager();
                let explicit_owner = args
                    .get("owner")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if strict_http_session
                    && let Some(other) = explicit_owner
                    && other != default_owner
                {
                    return Err(format!(
                        "conflict: HTTP session `{effective_sid}` cannot acquire lease as another owner `{other}` (session owner is `{default_owner}`)"
                    ));
                }
                let owner = explicit_owner
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| default_owner.clone());
                let expected_session = if owner == default_owner {
                    Some(self.sessions.require_active_session(&effective_sid).await?)
                } else {
                    None
                };
                let ttl_secs = args.get("ttl_secs").and_then(Value::as_u64).unwrap_or(600);
                let wait_secs = args
                    .get("wait_secs")
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
                    .clamp(0, 3600);
                let note = args
                    .get("note")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                let lease = if let Some(dev_id) = args.get("device_id").and_then(Value::as_str) {
                    if wait_secs > 0 {
                        mgr.acquire_wait(dev_id, &owner, ttl_secs, note, wait_secs)
                            .await
                    } else {
                        mgr.acquire(dev_id, &owner, ttl_secs, note)
                    }
                } else {
                    let driver = args.get("driver").and_then(Value::as_str);
                    let kind = args.get("kind").and_then(Value::as_str);
                    if wait_secs > 0 {
                        let candidates = matching_enabled_device_ids(&self.config, driver, kind);
                        mgr.acquire_matching_wait(&candidates, &owner, ttl_secs, note, wait_secs)
                            .await
                    } else {
                        mgr.acquire_matching(
                            &self.config.devices,
                            driver,
                            kind,
                            &owner,
                            ttl_secs,
                            note,
                        )
                    }
                }
                .map_err(|e| e.to_string())?;
                if let Err(err) = self
                    .notify_driver_lease_acquired(
                        &lease.device_id,
                        &lease.owner,
                        ttl_secs,
                        lease.note.as_deref().unwrap_or("mcp:lease_acquire"),
                    )
                    .await
                {
                    let _ = mgr.release_if_fencing_matches(
                        &lease.device_id,
                        &lease.owner,
                        lease.fencing_token,
                    );
                    return Err(err);
                }
                if lease.owner == default_owner {
                    self.sessions
                        .record_lease_if_active(
                            &effective_sid,
                            expected_session.as_ref(),
                            &lease.device_id,
                            &lease.owner,
                            lease.fencing_token,
                        )
                        .await?;
                }
                return Ok(ToolOutput::json_val(&json!({ "ok": true, "lease": lease })));
            }
            "lease_release" => {
                let mgr = self.lease_manager();
                let target = args
                    .get("device_id")
                    .or_else(|| args.get("target"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        "`lease_release` requires `device_id` or `target`".to_string()
                    })?;
                let force = args.get("force").and_then(Value::as_bool).unwrap_or(false);
                let explicit_owner = args
                    .get("owner")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if strict_http_session
                    && !force
                    && let Some(other) = explicit_owner
                    && other != default_owner
                {
                    return Err(format!(
                        "conflict: HTTP session `{effective_sid}` cannot release lease owned by `{other}` without `force: true`"
                    ));
                }
                let effective_owner = if force && explicit_owner.is_none() {
                    None
                } else {
                    Some(explicit_owner.unwrap_or(default_owner.as_str()))
                };
                if !force && effective_owner == Some(default_owner.as_str()) {
                    self.sessions.require_active_session(&effective_sid).await?;
                }
                let released = mgr
                    .release(target, effective_owner, force)
                    .map_err(|e| e.to_string())?;
                self.notify_driver_lease_released(&released.device_id, &released.owner)
                    .await;
                if released.owner == default_owner
                    && let Some(sess) = self.sessions.get_bound_session(&effective_sid)
                {
                    sess.lock().await.clear_lease(&released.device_id);
                }
                return Ok(ToolOutput::json_val(
                    &json!({ "ok": true, "released": released }),
                ));
            }
            _ => {}
        }

        let session_arc = self.sessions.require_active_session(&effective_sid).await?;
        let mut guard = session_arc.lock().await;
        if guard.closing {
            return Err(format!("session `{effective_sid}` is closed or expired"));
        }
        guard.touch();
        match action.as_str() {
            "get" => {}
            "set" => {
                if let Some(did) = args
                    .get("device_id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if self.find_or_build_driver(did).is_none() {
                        let valid: Vec<&str> =
                            self.router.drivers().iter().map(|d| d.id()).collect();
                        return Err(format!(
                            "device `{did}` not found; available devices: [{}] (ad-hoc simulator syntax: `sim:<host>:<udid>`)",
                            valid.join(", ")
                        ));
                    }
                    guard.device_id = Some(did.to_string());
                }
                if let Some(bid) = args
                    .get("bundle_id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    guard.bundle_id = Some(bid.to_string());
                }
                if let Some(rp) = args
                    .get("record_path")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    guard.record_path = Some(PathBuf::from(rp));
                }
            }
            "clear" => {
                guard.device_id = None;
                guard.bundle_id = None;
                guard.record_path = None;
                guard.last_snapshots.clear();
                guard.ax_unchanged_streak.clear();
                guard.last_screenshots.clear();
                guard.last_image_revs.clear();
                guard.last_observation_ids.clear();
            }
            "tool_groups" => {
                const VALID_GROUPS: &[&str] =
                    &["agent", "core", "qa", "flow", "system", "session", "all"];
                let req_groups: Vec<String> = string_array(&args, "tool_groups")
                    .into_iter()
                    .map(|g| g.trim().to_ascii_lowercase())
                    .filter(|g| !g.is_empty())
                    .collect();
                for g in &req_groups {
                    if !VALID_GROUPS.contains(&g.as_str()) {
                        return Err(format!(
                            "invalid tool group `{g}` (expected one of: {})",
                            VALID_GROUPS.join(", ")
                        ));
                    }
                }
                let mode = args
                    .get("tool_groups_mode")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_ascii_lowercase())
                    .unwrap_or_else(|| {
                        if req_groups.is_empty() {
                            "get".into()
                        } else {
                            "set".into()
                        }
                    });
                let before_tools =
                    self.enabled_tool_names_for_groups(guard.dynamic_tool_groups.as_deref());

                if let Some(static_allow) = self.static_tool_groups()
                    && matches!(mode.as_str(), "add" | "set")
                {
                    let allow_all = static_allow.iter().any(|g| g == "all");
                    if !allow_all {
                        for g in &req_groups {
                            if g == "all" || !static_allow.iter().any(|a| a == g) {
                                return Err(format!(
                                    "permission denied: tool group `{g}` is outside the server's static allowlist [{}]",
                                    static_allow.join(", ")
                                ));
                            }
                        }
                    }
                }

                match mode.as_str() {
                    "get" => {}
                    "reset" => {
                        guard.dynamic_tool_groups = None;
                    }
                    "set" => {
                        if req_groups.is_empty() {
                            return Err(
                                "`tool_groups` with mode=\"set\" requires a non-empty `tool_groups` array"
                                    .into(),
                            );
                        }
                        let mut next = req_groups;
                        next.sort();
                        next.dedup();
                        guard.dynamic_tool_groups = Some(next);
                    }
                    "add" => {
                        if req_groups.is_empty() {
                            return Err(
                                "`tool_groups` with mode=\"add\" requires a non-empty `tool_groups` array"
                                    .into(),
                            );
                        }
                        let mut next = guard.dynamic_tool_groups.clone().unwrap_or_else(|| {
                            if let Some(st) = self.static_tool_groups() {
                                st.to_vec()
                            } else if self.profile() == McpProfile::Agent {
                                vec!["agent".into()]
                            } else {
                                vec!["all".into()]
                            }
                        });
                        for g in req_groups {
                            if !next.iter().any(|cur| cur == &g) {
                                next.push(g);
                            }
                        }
                        next.sort();
                        next.dedup();
                        guard.dynamic_tool_groups = Some(next);
                    }
                    "remove" => {
                        if req_groups.is_empty() {
                            return Err(
                                "`tool_groups` with mode=\"remove\" requires a non-empty `tool_groups` array"
                                    .into(),
                            );
                        }
                        let mut next = guard.dynamic_tool_groups.clone().unwrap_or_else(|| {
                            if let Some(st) = self.static_tool_groups() {
                                st.to_vec()
                            } else if self.profile() == McpProfile::Agent {
                                vec!["agent".into()]
                            } else {
                                vec![
                                    "core".into(),
                                    "qa".into(),
                                    "flow".into(),
                                    "system".into(),
                                    "session".into(),
                                ]
                            }
                        });
                        if req_groups.iter().any(|g| g == "all") {
                            next.clear();
                        } else {
                            if next.iter().any(|g| g == "all") {
                                next = vec![
                                    "core".into(),
                                    "qa".into(),
                                    "flow".into(),
                                    "system".into(),
                                    "session".into(),
                                ];
                            }
                            let has_agent_only = next.iter().any(|g| g == "agent")
                                && req_groups
                                    .iter()
                                    .any(|r| r != "agent" && !next.iter().any(|cur| cur == r));
                            if has_agent_only {
                                return Err(
                                    "cannot remove individual groups from the composite `agent` preset; use tool_groups_mode=\"set\" with explicit groups or tool_groups_mode=\"reset\""
                                        .into(),
                                );
                            }
                            next.retain(|g| !req_groups.iter().any(|r| r == g));
                        }
                        guard.dynamic_tool_groups = Some(next);
                    }
                    other => {
                        return Err(format!(
                            "invalid tool_groups_mode `{other}` (expected get|add|remove|set|reset)"
                        ));
                    }
                }

                let after_tools =
                    self.enabled_tool_names_for_groups(guard.dynamic_tool_groups.as_deref());
                let changed = before_tools != after_tools;
                let active_groups = guard.dynamic_tool_groups.clone().unwrap_or_else(|| {
                    if let Some(st) = self.static_tool_groups() {
                        st.to_vec()
                    } else if self.profile() == McpProfile::Agent {
                        vec!["agent".into()]
                    } else {
                        vec!["all".into()]
                    }
                });
                let payload = json!({
                    "ok": true,
                    "session_id": guard.session_id,
                    "mode": mode,
                    "active_groups": active_groups,
                    "enabled_tool_count": after_tools.len(),
                    "tools_list_changed": changed,
                    "enabled_tools": after_tools,
                });
                return Ok(ToolOutput::json_val(&payload).with_tools_list_changed(changed));
            }
            other => {
                return Err(format!(
                    "unknown iosmux_session action `{other}` (use get|set|clear|release|lease_list|lease_acquire|lease_release|tool_groups)"
                ));
            }
        }
        let mut payload = json!({
            "ok": true,
            "session_id": guard.session_id,
            "owner": default_owner,
            "device_id": guard.device_id,
            "bundle_id": guard.bundle_id,
            "record_path": guard.record_path.as_ref().map(|p| p.display().to_string()),
        });
        if guard.trajectory.is_enabled()
            && let Some(obj) = payload.as_object_mut()
        {
            obj.insert(
                "trajectory".into(),
                serde_json::to_value(guard.trajectory.status()).unwrap_or(Value::Null),
            );
        }
        Ok(ToolOutput::json_val(&payload))
    }

    pub(crate) async fn defaults_tool(
        &self,
        session_id: &str,
        args: Value,
    ) -> Result<ToolOutput, String> {
        let (device_id, drv) = self.resolve_driver(session_id, &args).await?;
        let verify_lease =
            classify_tool_mutation("iosmux_defaults", &args) == ToolMutationKind::MutatingDevice;
        self.with_crawl_permit(session_id, &device_id, &drv, verify_lease, async {
            let bundle_id = self
                .resolve_bundle_id(session_id, &args)
                .await
                .ok_or_else(|| {
                    "`iosmux_defaults` requires `bundle_id` (or set via `iosmux_session`)"
                        .to_string()
                })?;
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("read")
                .to_ascii_lowercase();
            match action.as_str() {
                "read" => {
                    let key = args.get("key").and_then(Value::as_str);
                    let val = drv
                        .defaults_read(&bundle_id, key)
                        .await
                        .map_err(|e| e.to_string())?;
                    Ok(ToolOutput::json_val(&json!({
                        "ok": true,
                        "device_id": device_id,
                        "bundle_id": bundle_id,
                        "defaults": val,
                    })))
                }
                "write" => {
                    let key = args
                        .get("key")
                        .and_then(Value::as_str)
                        .ok_or_else(|| "`iosmux_defaults` write requires `key`".to_string())?;
                    let value = args
                        .get("value")
                        .and_then(Value::as_str)
                        .ok_or_else(|| "`iosmux_defaults` write requires `value`".to_string())?;
                    let value_type = args.get("value_type").and_then(Value::as_str);
                    drv.defaults_write(&bundle_id, key, value, value_type)
                        .await
                        .map_err(|e| e.to_string())?;
                    Ok(ToolOutput::json_val(&json!({
                        "ok": true,
                        "device_id": device_id,
                        "bundle_id": bundle_id,
                        "action": "write",
                        "key": key,
                    })))
                }
                "delete" => {
                    let key = args
                        .get("key")
                        .and_then(Value::as_str)
                        .ok_or_else(|| "`iosmux_defaults` delete requires `key`".to_string())?;
                    drv.defaults_delete(&bundle_id, key)
                        .await
                        .map_err(|e| e.to_string())?;
                    Ok(ToolOutput::json_val(&json!({
                        "ok": true,
                        "device_id": device_id,
                        "bundle_id": bundle_id,
                        "action": "delete",
                        "key": key,
                    })))
                }
                other => Err(format!(
                    "unknown iosmux_defaults action `{other}` (use read|write|delete)"
                )),
            }
        })
        .await
    }

    pub(crate) async fn condition_tool(
        &self,
        session_id: &str,
        args: Value,
    ) -> Result<ToolOutput, String> {
        let (device_id, drv) = self.resolve_driver(session_id, &args).await?;
        self.with_crawl_permit(session_id, &device_id, &drv, true, async {
            let raw = args
                .get("condition")
                .and_then(Value::as_str)
                .ok_or_else(|| "`iosmux_condition` requires `condition`".to_string())?;
            let cond = iosmux_core::DeviceCondition::parse_str(raw)
                .ok_or_else(|| format!("invalid condition `{raw}`"))?;
            drv.set_condition(cond).await.map_err(|e| e.to_string())?;
            Ok(ToolOutput::json_val(&json!({
                "ok": true,
                "device_id": device_id,
                "condition": cond.as_str(),
            })))
        })
        .await
    }

    pub(crate) async fn observe_tool(
        &self,
        session_id: &str,
        args: Value,
    ) -> Result<ToolOutput, String> {
        let (device_id, drv) = self.resolve_driver(session_id, &args).await?;
        self.with_crawl_permit(session_id, &device_id, &drv, false, async {
            let diff_flag = args.get("diff").and_then(Value::as_bool).unwrap_or(false);
            let format = args
                .get("format")
                .and_then(Value::as_str)
                .unwrap_or(if diff_flag { "diff" } else { "compact" });
            let interactive_only = args
                .get("interactive_only")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let max_nodes = args
                .get("max_nodes")
                .and_then(Value::as_u64)
                .map(|n| n as usize);
            let include_image = args
                .get("include_image")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let annotate = args
                .get("annotate")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let force_full = args
                .get("force_full")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let dedup_image = args
                .get("dedup_image")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let max_dim = args.get("max_dim").and_then(Value::as_u64).unwrap_or(720) as u32;
            let clip = if let Some(cval) = args.get("clip").filter(|v| !v.is_null()) {
                let x = cval
                    .get("x")
                    .and_then(Value::as_f64)
                    .ok_or_else(|| "`clip.x` must be a number".to_string())?
                    as f32;
                let y = cval
                    .get("y")
                    .and_then(Value::as_f64)
                    .ok_or_else(|| "`clip.y` must be a number".to_string())?
                    as f32;
                let w = cval
                    .get("width")
                    .and_then(Value::as_f64)
                    .ok_or_else(|| "`clip.width` must be a number".to_string())?
                    as f32;
                let h = cval
                    .get("height")
                    .and_then(Value::as_f64)
                    .ok_or_else(|| "`clip.height` must be a number".to_string())?
                    as f32;
                Some(ScreenClipRect::validated(x, y, w, h).map_err(|e| e.to_string())?)
            } else {
                None
            };

            let snap = drv.snapshot_ax().await.map_err(|e| e.to_string())?;
            let (prev_obs_id, _, prev_img_sha) = self
                .sessions
                .current_observation_state(session_id, &device_id)
                .await;
            let bypass_short_circuit = force_full || format == "json" || clip.is_some();
            let (prev, ax_short_circuit, forced_full_refresh) = self
                .sessions
                .plan_observe_snapshot(
                    session_id,
                    &device_id,
                    &snap,
                    bypass_short_circuit,
                    include_image,
                )
                .await;

            // Short-circuit unchanged screens before capturing/encoding an image (saves latency &
            // vision tokens) unless `format == "json"`, `force_full == true`, a specific `clip`
            // region was requested, an image is needed for an empty/un-imaged rev, or the
            // compaction-safe streak/TTL cap triggered a full refresh.
            if ax_short_circuit {
                self.sessions
                    .record_ax_short_circuit(session_id, &device_id)
                    .await;
                let rev_before = prev
                    .as_ref()
                    .map(|p| p.rev.clone())
                    .filter(|r| !r.is_empty());
                let rev_after = (!snap.rev.is_empty()).then(|| snap.rev.clone());
                let mut out = ToolOutput::text(format!(
                    "The screen did not change. (rev {} · id {})",
                    snap.rev, snap.screen_identity
                ))
                .with_trajectory_ax(snap.clone())
                .with_trajectory_pairing(
                    rev_before,
                    rev_after,
                    Some(false),
                    prev_obs_id.clone(),
                    prev_obs_id,
                );
                if include_image && let Some(sha) = prev_img_sha {
                    out = out.with_trajectory_dedup_sha256(sha);
                }
                return Ok(out);
            }

            let rev_before = prev
                .as_ref()
                .map(|p| p.rev.clone())
                .filter(|r| !r.is_empty());
            let rev_after = (!snap.rev.is_empty()).then(|| snap.rev.clone());
            let screen_changed = prev.as_ref().map(|p| {
                p.screen_identity != snap.screen_identity
                    || (!p.rev.is_empty() && !snap.rev.is_empty() && p.rev != snap.rev)
            });

            let text = match format {
                "json" => serde_json::to_string(&snap).map_err(|e| e.to_string())?,
                "diff" => fence_untrusted_text(
                    "ax_diff",
                    &match prev {
                        Some(p) if !force_full && !forced_full_refresh => snap.diff_against(&p),
                        _ => snap.to_compact_text(interactive_only, max_nodes),
                    },
                ),
                _ => fence_untrusted_text("ax", &snap.to_compact_text(interactive_only, max_nodes)),
            };

            let mut trusted_notes: Vec<String> = Vec::new();
            if snap.nodes.is_empty() {
                trusted_notes.push(
                    "[hint] Accessibility tree is empty (possible Canvas/WebView/Metal/loading screen). Retry with include_image=true or inspect front app state."
                        .to_string(),
                );
            }

            if include_image {
                let som = annotate.then_some((&snap, interactive_only));
                let captured = capture_inline_image_for_mcp_with_clip_full(
                    &drv,
                    &device_id,
                    max_dim,
                    som,
                    clip,
                    (snap.point_width, snap.point_height),
                )
                .await?;
                let params_sig = format!(
                    "md={max_dim};an={annotate};io={interactive_only};cl={:?}",
                    captured.cmap.clip
                );
                let mut out = if let Some(cached_id) = self
                    .sessions
                    .check_screenshot_dedup(
                        session_id,
                        &device_id,
                        &captured.digest,
                        captured.cmap.image_width,
                        captured.cmap.image_height,
                        &params_sig,
                        dedup_image,
                        force_full,
                    )
                    .await
                {
                    trusted_notes.push(format!(
                        "[unchanged_screenshot: {cached_id} ({}x{}px; pass force_full=true or dedup_image=false to re-send image)]",
                        captured.cmap.image_width, captured.cmap.image_height
                    ));
                    let mut out = ToolOutput::text(text);
                    if !trusted_notes.is_empty() {
                        out = out.with_extra_text(trusted_notes.join("\n"));
                    }
                    if self.sessions.is_trajectory_enabled(session_id).await {
                        if let Ok(bytes) = base64::decode(&captured.b64) {
                            out = out.with_trajectory_image(bytes, captured.mime);
                        } else {
                            out = out.with_trajectory_dedup_sha256(captured.digest);
                        }
                    }
                    out
                } else {
                    trusted_notes.insert(0, captured.cmap.format_header());
                    ToolOutput::text_and_image(text, captured.b64, captured.mime)
                        .with_extra_text(trusted_notes.join("\n"))
                };
                if let Some((clean_bytes, clean_mime)) = captured.clean_image {
                    out = out.with_trajectory_clean_image(clean_bytes, clean_mime);
                }
                let obs_id = self
                    .sessions
                    .commit_observe_snapshot(session_id, &device_id, &snap, true)
                    .await;
                Ok(out.with_trajectory_ax(snap).with_trajectory_pairing(
                    rev_before,
                    rev_after,
                    screen_changed,
                    prev_obs_id,
                    obs_id,
                ))
            } else {
                let obs_id = self
                    .sessions
                    .commit_observe_snapshot(session_id, &device_id, &snap, false)
                    .await;
                let mut out = ToolOutput::text(text);
                if !trusted_notes.is_empty() {
                    out = out.with_extra_text(trusted_notes.join("\n"));
                }
                Ok(out.with_trajectory_ax(snap).with_trajectory_pairing(
                    rev_before,
                    rev_after,
                    screen_changed,
                    prev_obs_id,
                    obs_id,
                ))
            }
        })
        .await
    }

    pub(crate) async fn tap_tool(
        &self,
        session_id: &str,
        args: Value,
    ) -> Result<ToolOutput, String> {
        let (device_id, drv) = self.resolve_driver(session_id, &args).await?;
        self.with_crawl_permit(session_id, &device_id, &drv, true, async {
            let target = if let Some(r) = args.get("ref_id").and_then(Value::as_str) {
                TapTarget::Ref {
                    ref_id: r.to_string(),
                }
            } else if let Some(t) = args.get("text").and_then(Value::as_str) {
                TapTarget::Text {
                    query: t.to_string(),
                }
            } else {
                let x = args.get("x").and_then(Value::as_f64).ok_or_else(|| {
                    "`iosmux_tap` requires `ref_id`, `text`, or numeric `x` & `y`".to_string()
                })? as f32;
                let y = args
                    .get("y")
                    .and_then(Value::as_f64)
                    .ok_or_else(|| "`iosmux_tap` requires numeric `y` with `x`".to_string())?
                    as f32;
                TapTarget::Point { x, y }
            };

            let cached_fallback = self
                .resolve_cached_tap_target(session_id, &device_id, &target)
                .await;
            let driver_receipt = drv
                .tap_target_resolved(&target)
                .await
                .map_err(|e| e.to_string())?;
            let resolved_target = driver_receipt.or(cached_fallback);

            let settle = args.get("settle").and_then(Value::as_bool).unwrap_or(false);
            let return_diff = args
                .get("return_diff")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let mut base_payload = json!({
                "ok": true,
                "device_id": device_id,
                "target": target,
            });
            if let Some(ref receipt) = resolved_target
                && let Ok(val) = serde_json::to_value(receipt)
                && let Some(obj) = base_payload.as_object_mut()
            {
                obj.insert("resolved_target".into(), val);
            }
            let mut out = self
                .post_action_settle_and_diff(
                    session_id,
                    &device_id,
                    &drv,
                    settle,
                    return_diff,
                    None,
                    base_payload,
                )
                .await;
            if let Some(receipt) = resolved_target {
                out = out.with_trajectory_resolved_target(receipt);
            }
            Ok(out)
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn post_action_settle_and_diff(
        &self,
        session_id: &str,
        device_id: &str,
        drv: &Arc<dyn IosDriver>,
        settle: bool,
        return_diff: bool,
        secret_to_scrub: Option<&str>,
        mut base_payload: Value,
    ) -> ToolOutput {
        if settle {
            let _ = drv.wait_still(5).await;
        }
        if return_diff {
            match drv.snapshot_ax().await {
                Ok(snap) => {
                    let (prev_obs_id, _, _) = self
                        .sessions
                        .current_observation_state(session_id, device_id)
                        .await;
                    let (prev, obs_id) = self
                        .sessions
                        .record_snapshot_with_observation_if_active(session_id, device_id, &snap)
                        .await;
                    let rev_before = prev
                        .as_ref()
                        .map(|p| p.rev.clone())
                        .filter(|r| !r.is_empty());
                    let rev_after = (!snap.rev.is_empty()).then(|| snap.rev.clone());
                    let screen_changed = prev.as_ref().map(|p| {
                        p.screen_identity != snap.screen_identity
                            || (!p.rev.is_empty() && !snap.rev.is_empty() && p.rev != snap.rev)
                    });
                    let mut diff = match prev {
                        Some(p) => snap.diff_against(&p),
                        None => snap.to_compact_text(false, Some(60)),
                    };
                    if let Some(secret) = secret_to_scrub
                        && !secret.is_empty()
                    {
                        diff = iosmux_core::scrub_secret(&diff, secret);
                    }
                    return ToolOutput::text(fence_untrusted_text("ax_diff", &diff))
                        .with_trajectory_ax(snap)
                        .with_trajectory_pairing(
                            rev_before,
                            rev_after,
                            screen_changed,
                            prev_obs_id,
                            obs_id,
                        );
                }
                Err(e) => {
                    // The device mutation already succeeded; return ok=true with `diff_error`
                    // instead of failing the tool call so agents do not double-apply input.
                    let mut err_txt = e.to_string();
                    if let Some(secret) = secret_to_scrub
                        && !secret.is_empty()
                    {
                        err_txt = iosmux_core::scrub_secret(&err_txt, secret);
                    }
                    if let Some(obj) = base_payload.as_object_mut() {
                        obj.insert(
                            "diff_error".into(),
                            Value::String(crate::validator::sanitize_error_text(&err_txt)),
                        );
                    }
                }
            }
        }
        ToolOutput::json_val(&base_payload)
    }

    pub(crate) async fn type_tool(
        &self,
        session_id: &str,
        args: Value,
    ) -> Result<ToolOutput, String> {
        let (device_id, drv) = self.resolve_driver(session_id, &args).await?;
        self.with_crawl_permit(session_id, &device_id, &drv, true, async {
            let text = args
                .get("text")
                .and_then(Value::as_str)
                .ok_or_else(|| "`iosmux_type` requires `text`".to_string())?;
            let secret = args.get("secret").and_then(Value::as_bool).unwrap_or(false);
            if secret {
                self.remember_session_secret(session_id, text).await;
            }
            drv.type_text(text, secret).await.map_err(|e| {
                if secret {
                    iosmux_core::scrub_secret_in_error(e, text).to_string()
                } else {
                    e.to_string()
                }
            })?;
            let settle = args.get("settle").and_then(Value::as_bool).unwrap_or(false);
            let return_diff = args
                .get("return_diff")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            Ok(self
                .post_action_settle_and_diff(
                    session_id,
                    &device_id,
                    &drv,
                    settle,
                    return_diff,
                    secret.then_some(text),
                    json!({
                        "ok": true,
                        "device_id": device_id,
                        "chars": text.chars().count(),
                        "secret": secret,
                    }),
                )
                .await)
        })
        .await
    }

    pub(crate) async fn key_tool(
        &self,
        session_id: &str,
        args: Value,
    ) -> Result<ToolOutput, String> {
        let (device_id, drv) = self.resolve_driver(session_id, &args).await?;
        self.with_crawl_permit(session_id, &device_id, &drv, true, async {
            let raw = args
                .get("key")
                .and_then(Value::as_str)
                .ok_or_else(|| "`iosmux_key` requires `key`".to_string())?;
            let key = KeyAction::parse(raw);
            drv.press_key(&key).await.map_err(|e| e.to_string())?;
            let settle = args.get("settle").and_then(Value::as_bool).unwrap_or(false);
            let return_diff = args
                .get("return_diff")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            Ok(self
                .post_action_settle_and_diff(
                    session_id,
                    &device_id,
                    &drv,
                    settle,
                    return_diff,
                    None,
                    json!({
                        "ok": true,
                        "device_id": device_id,
                        "key": key,
                    }),
                )
                .await)
        })
        .await
    }

    pub(crate) async fn scroll_tool(
        &self,
        session_id: &str,
        args: Value,
    ) -> Result<ToolOutput, String> {
        let (device_id, drv) = self.resolve_driver(session_id, &args).await?;
        self.with_crawl_permit(session_id, &device_id, &drv, true, async {
            let dir = parse_scroll_dir(
                args.get("direction")
                    .and_then(Value::as_str)
                    .unwrap_or("down"),
            )?;
            let ratio = args.get("ratio").and_then(Value::as_f64).unwrap_or(0.55) as f32;
            drv.scroll(dir, ratio).await.map_err(|e| e.to_string())?;
            let settle = args.get("settle").and_then(Value::as_bool).unwrap_or(false);
            let return_diff = args
                .get("return_diff")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            Ok(self
                .post_action_settle_and_diff(
                    session_id,
                    &device_id,
                    &drv,
                    settle,
                    return_diff,
                    None,
                    json!({
                        "ok": true,
                        "device_id": device_id,
                        "direction": dir,
                        "ratio": ratio,
                    }),
                )
                .await)
        })
        .await
    }

    pub(crate) async fn open_url_tool(
        &self,
        session_id: &str,
        args: Value,
    ) -> Result<ToolOutput, String> {
        let (device_id, drv) = self.resolve_driver(session_id, &args).await?;
        self.with_crawl_permit(session_id, &device_id, &drv, true, async {
            let url = args
                .get("url")
                .and_then(Value::as_str)
                .ok_or_else(|| "`iosmux_open_url` requires `url`".to_string())?;
            drv.open_url(url).await.map_err(|e| e.to_string())?;
            Ok(ToolOutput::json_val(&json!({
                "ok": true,
                "device_id": device_id,
                "url": url,
            })))
        })
        .await
    }

    pub(crate) async fn wait_still_tool(
        &self,
        session_id: &str,
        args: Value,
    ) -> Result<ToolOutput, String> {
        let (device_id, drv) = self.resolve_driver(session_id, &args).await?;
        self.with_crawl_permit(session_id, &device_id, &drv, false, async {
            let timeout_secs = args
                .get("timeout_secs")
                .and_then(Value::as_u64)
                .unwrap_or(10) as u32;
            let res = drv
                .wait_still(timeout_secs)
                .await
                .map_err(|e| e.to_string())?;
            Ok(ToolOutput::json_val(
                &serde_json::to_value(res).map_err(|e| e.to_string())?,
            ))
        })
        .await
    }

    pub(crate) async fn logs_tool(
        &self,
        session_id: &str,
        args: Value,
    ) -> Result<ToolOutput, String> {
        let (device_id, drv) = self.resolve_driver(session_id, &args).await?;
        self.with_crawl_permit(session_id, &device_id, &drv, false, async {
            let bundle_id = args.get("bundle_id").and_then(Value::as_str);
            let lines = args.get("lines").and_then(Value::as_u64).unwrap_or(80) as usize;
            let out = drv
                .logs(bundle_id, lines)
                .await
                .map_err(|e| e.to_string())?;
            Ok(ToolOutput::text(fence_untrusted_text("syslog", &out)))
        })
        .await
    }

    pub(crate) async fn recover_tool(
        &self,
        session_id: &str,
        args: Value,
    ) -> Result<ToolOutput, String> {
        let (device_id, drv) = self.resolve_driver(session_id, &args).await?;
        self.with_crawl_permit(session_id, &device_id, &drv, true, async {
            let res = drv.recover().await.map_err(|e| e.to_string())?;
            Ok(ToolOutput::json_val(
                &serde_json::to_value(res).map_err(|e| e.to_string())?,
            ))
        })
        .await
    }

    pub(crate) async fn wait_for_tool(
        &self,
        session_id: &str,
        args: Value,
    ) -> Result<ToolOutput, String> {
        let (device_id, drv) = self.resolve_driver(session_id, &args).await?;
        self.with_crawl_permit(
            session_id,
            &device_id,
            &drv,
            false,
            self.wait_for_tool_inner(session_id, device_id.clone(), Arc::clone(&drv), args),
        )
        .await
    }

    async fn wait_for_tool_inner(
        &self,
        session_id: &str,
        device_id: String,
        drv: Arc<dyn IosDriver>,
        args: Value,
    ) -> Result<ToolOutput, String> {
        let text_q = args
            .get("text")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let screen_q = args
            .get("screen_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        if text_q.is_none() && screen_q.is_none() {
            return Err("`iosmux_wait_for` requires `text` or `screen_id`".into());
        }
        let gone = args.get("gone").and_then(Value::as_bool).unwrap_or(false);
        let timeout_secs = args
            .get("timeout_secs")
            .and_then(Value::as_u64)
            .unwrap_or(15)
            .clamp(1, 120);
        let poll_ms = args
            .get("poll_ms")
            .and_then(Value::as_u64)
            .unwrap_or(300)
            .clamp(50, 5000);

        let start = Instant::now();
        let deadline = start + Duration::from_secs(timeout_secs);
        let mut polls = 0usize;
        let mut blind_reads = 0usize;

        let last_snap = loop {
            polls += 1;
            let snap = drv.snapshot_ax().await.map_err(|e| e.to_string())?;
            let is_blind = snap.nodes.is_empty();
            if is_blind {
                blind_reads += 1;
            }

            let text_present = text_q.as_deref().map(|q| {
                let ql = q.to_ascii_lowercase();
                snap.nodes.iter().find(|n| {
                    n.label.to_ascii_lowercase().contains(&ql)
                        || (!n.is_secure
                            && n.value
                                .as_deref()
                                .is_some_and(|v| v.to_ascii_lowercase().contains(&ql)))
                })
            });
            let screen_present = screen_q.as_deref().map(|q| {
                snap.screen_identity
                    .to_ascii_lowercase()
                    .contains(&q.to_ascii_lowercase())
            });

            // Blind-read guard: an empty AX tree must NEVER satisfy `gone=true`, preventing
            // false-positive disappearance checks during transient blank/loading frames.
            let condition_met = if gone && is_blind {
                false
            } else {
                match (text_present, screen_present) {
                    (Some(node_opt), Some(scr)) => {
                        if gone {
                            node_opt.is_none() && !scr
                        } else {
                            node_opt.is_some() && scr
                        }
                    }
                    (Some(node_opt), None) => {
                        if gone {
                            node_opt.is_none()
                        } else {
                            node_opt.is_some()
                        }
                    }
                    (None, Some(scr)) => {
                        if gone {
                            !scr
                        } else {
                            scr
                        }
                    }
                    (None, None) => false,
                }
            };

            if condition_met {
                let matched_node = text_present.flatten().map(|n| {
                    json!({
                        "ref_id": n.ref_id,
                        "role": n.role,
                        "label": n.label,
                        "occluded": n.occluded,
                        "tap_point": n.tap_point(),
                    })
                });
                let (prev_obs_id, _, _) = self
                    .sessions
                    .current_observation_state(session_id, &device_id)
                    .await;
                let (prev, obs_id) = self
                    .sessions
                    .record_snapshot_with_observation_if_active(session_id, &device_id, &snap)
                    .await;
                let rev_before = prev
                    .as_ref()
                    .map(|p| p.rev.clone())
                    .filter(|r| !r.is_empty());
                let rev_after = (!snap.rev.is_empty()).then(|| snap.rev.clone());
                let screen_changed = prev.as_ref().map(|p| {
                    p.screen_identity != snap.screen_identity
                        || (!p.rev.is_empty() && !snap.rev.is_empty() && p.rev != snap.rev)
                });
                return Ok(ToolOutput::json_val(&json!({
                    "matched": true,
                    "gone": gone,
                    "device_id": device_id,
                    "elapsed_ms": start.elapsed().as_millis() as u64,
                    "polls": polls,
                    "blind_reads": blind_reads,
                    "rev": snap.rev,
                    "screen_identity": snap.screen_identity,
                    "matched_node": matched_node,
                }))
                .with_trajectory_ax(snap)
                .with_trajectory_pairing(
                    rev_before,
                    rev_after,
                    screen_changed,
                    prev_obs_id,
                    obs_id,
                ));
            }

            if Instant::now() >= deadline {
                break snap;
            }
            tokio::time::sleep(Duration::from_millis(poll_ms)).await;
        };

        let mut visible_sample: Vec<String> = Vec::new();
        for n in &last_snap.nodes {
            if visible_sample.len() >= 12 {
                break;
            }
            let raw_candidate = if !n.label.trim().is_empty() {
                n.label.trim()
            } else if !n.is_secure
                && let Some(v) = n.value.as_deref().map(str::trim).filter(|v| !v.is_empty())
            {
                v
            } else {
                continue;
            };
            let mut truncated: String = raw_candidate.chars().take(80).collect();
            if raw_candidate.chars().count() > 80 {
                truncated.push_str("...");
            }
            let fenced = fence_untrusted_text("ax_label", &truncated);
            if !visible_sample.iter().any(|existing| existing == &fenced) {
                visible_sample.push(fenced);
            }
        }
        let (last_screen_id_raw, last_rev, node_count) = (
            last_snap.screen_identity.clone(),
            last_snap.rev.clone(),
            last_snap.nodes.len(),
        );
        let last_screen_id = fence_untrusted_text(
            "ax_screen",
            &last_screen_id_raw.chars().take(120).collect::<String>(),
        );

        let hint = if blind_reads == polls && polls > 0 {
            "All AX polls returned 0 nodes (blind read). Call `iosmux_observe` with include_image=true or check whether the app/simulator is still loading."
        } else if gone {
            "Target element/screen remained visible (or AX tree was empty) until timeout. Call `iosmux_observe` to inspect current screen state."
        } else {
            "Target text/screen did not appear. Inspect `details.visible_sample` or call `iosmux_observe` to verify the active screen."
        };

        // Never echo raw `text_q` into timeout messages or structured diagnostics so callers
        // waiting on OTPs/tokens/passwords cannot leak query secrets into errors or trajectories.
        let text_len = text_q.as_deref().map(|s| s.chars().count());
        let screen_len = screen_q.as_deref().map(|s| s.chars().count());
        let msg = format!(
            "wait_for timed out after {timeout_secs}s on `{device_id}` after {polls} polls (blind_reads={blind_reads}, has_text={}, text_len={:?}, has_screen_id={}, gone={gone}, rev={last_rev})",
            text_q.is_some(),
            text_len,
            screen_q.is_some(),
        );
        let diag = json!({
            "timed_out": true,
            "message": msg,
            "device_id": device_id,
            "elapsed_ms": start.elapsed().as_millis() as u64,
            "polls": polls,
            "blind_reads": blind_reads,
            "gone": gone,
            "query": {
                "has_text": text_q.is_some(),
                "text_len": text_len,
                "has_screen_id": screen_q.is_some(),
                "screen_id_len": screen_len,
            },
            "last_screen_identity": last_screen_id,
            "last_rev": last_rev,
            "node_count": node_count,
            "visible_sample": visible_sample,
            "hint": hint,
        });
        Err(serde_json::to_string(&diag).unwrap_or(msg))
    }

    pub(crate) async fn assert_tool(
        &self,
        session_id: &str,
        args: Value,
    ) -> Result<ToolOutput, String> {
        let (device_id, drv) = self.resolve_driver(session_id, &args).await?;
        self.with_crawl_permit(
            session_id,
            &device_id,
            &drv,
            false,
            self.assert_tool_inner(session_id, device_id.clone(), Arc::clone(&drv), args),
        )
        .await
    }

    async fn assert_tool_inner(
        &self,
        session_id: &str,
        device_id: String,
        drv: Arc<dyn IosDriver>,
        args: Value,
    ) -> Result<ToolOutput, String> {
        let contains = string_array(&args, "contains");
        let not_contains = string_array(&args, "not_contains");
        let not_occluded = string_array(&args, "not_occluded");
        let screen_id = args
            .get("screen_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let strict = args.get("strict").and_then(Value::as_bool).unwrap_or(true);

        let snap = drv.snapshot_ax().await.map_err(|e| e.to_string())?;
        let (prev_obs_id, _, _) = self
            .sessions
            .current_observation_state(session_id, &device_id)
            .await;
        let (prev, obs_id) = self
            .sessions
            .record_snapshot_with_observation_if_active(session_id, &device_id, &snap)
            .await;
        let rev_before = prev
            .as_ref()
            .map(|p| p.rev.clone())
            .filter(|r| !r.is_empty());
        let rev_after = (!snap.rev.is_empty()).then(|| snap.rev.clone());
        let screen_changed = prev.as_ref().map(|p| {
            p.screen_identity != snap.screen_identity
                || (!p.rev.is_empty() && !snap.rev.is_empty() && p.rev != snap.rev)
        });

        let mut failures: Vec<String> = Vec::new();
        for needle in &contains {
            let nl = needle.to_ascii_lowercase();
            let found = snap.nodes.iter().any(|n| {
                n.label.to_ascii_lowercase().contains(&nl)
                    || n.value
                        .as_deref()
                        .is_some_and(|v| v.to_ascii_lowercase().contains(&nl))
            });
            if !found {
                failures.push(format!("missing expected text: \"{needle}\""));
            }
        }
        for needle in &not_contains {
            let nl = needle.to_ascii_lowercase();
            let found = snap.nodes.iter().any(|n| {
                n.label.to_ascii_lowercase().contains(&nl)
                    || n.value
                        .as_deref()
                        .is_some_and(|v| v.to_ascii_lowercase().contains(&nl))
            });
            if found {
                failures.push(format!("unexpected text present: \"{needle}\""));
            }
        }
        for needle in &not_occluded {
            let nl = needle.to_ascii_lowercase();
            match snap
                .nodes
                .iter()
                .find(|n| n.label.to_ascii_lowercase().contains(&nl))
            {
                None => failures.push(format!("not_occluded target missing: \"{needle}\"")),
                Some(n) if n.occluded => failures.push(format!(
                    "target \"{needle}\" is occluded by {}",
                    n.under.as_deref().unwrap_or("overlay")
                )),
                Some(_) => {}
            }
        }
        if let Some(expected_sid) = screen_id
            && !snap
                .screen_identity
                .to_ascii_lowercase()
                .contains(&expected_sid.to_ascii_lowercase())
        {
            failures.push(format!(
                "screen_identity `{}` did not match expected `{expected_sid}`",
                snap.screen_identity
            ));
        }

        let passed = failures.is_empty();
        let report = json!({
            "passed": passed,
            "device_id": device_id,
            "rev": snap.rev,
            "screen_identity": snap.screen_identity,
            "node_count": snap.nodes.len(),
            "failures": failures,
        });

        if !passed && strict {
            return Err(serde_json::to_string(&report).unwrap_or_else(|_| report.to_string()));
        }
        Ok(ToolOutput::json_val(&report)
            .with_trajectory_ax(snap)
            .with_trajectory_pairing(rev_before, rev_after, screen_changed, prev_obs_id, obs_id))
    }

    pub(crate) async fn batch_tool(
        &self,
        session_id: &str,
        args: Value,
    ) -> Result<ToolOutput, String> {
        let (device_id, drv) = self.resolve_driver(session_id, &args).await?;
        self.with_crawl_permit(session_id, &device_id, &drv, true, async {
            let steps = args
                .get("steps")
                .and_then(Value::as_array)
                .ok_or_else(|| "`iosmux_batch` requires a `steps` array".to_string())?;
            let continue_on_error = args
                .get("continue_on_error")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let final_observe = args
                .get("final_observe")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let include_image = args
                .get("include_image")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let annotate = args
                .get("annotate")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let max_dim = args.get("max_dim").and_then(Value::as_u64).unwrap_or(720) as u32;

            let t0 = Instant::now();
            let mut step_logs: Vec<Value> = Vec::with_capacity(steps.len());

            for (idx, step) in steps.iter().enumerate() {
                self.sessions
                    .pulse_device_heartbeat(session_id, &device_id)
                    .await?;
                let op = step
                    .get("op")
                    .or_else(|| step.get("action"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| format!("batch step #{idx} missing `op`"))?;
                let st0 = Instant::now();

                let res: Result<Value, String> = match op {
                    "open" => {
                        let bid = step
                            .get("bundle_id")
                            .and_then(Value::as_str)
                            .ok_or_else(|| format!("step #{idx} `open` missing `bundle_id`"))?;
                        drv.open(bid)
                            .await
                            .map(|()| json!({ "bundle_id": bid }))
                            .map_err(|e| e.to_string())
                    }
                    "terminate" => {
                        let bid =
                            step.get("bundle_id")
                                .and_then(Value::as_str)
                                .ok_or_else(|| {
                                    format!("step #{idx} `terminate` missing `bundle_id`")
                                })?;
                        drv.terminate(bid)
                            .await
                            .map(|()| json!({ "bundle_id": bid }))
                            .map_err(|e| e.to_string())
                    }
                    "tap" => {
                        let target = if let Some(r) = step.get("ref_id").and_then(Value::as_str) {
                            TapTarget::Ref {
                                ref_id: r.to_string(),
                            }
                        } else if let Some(t) = step.get("text").and_then(Value::as_str) {
                            TapTarget::Text {
                                query: t.to_string(),
                            }
                        } else if let (Some(x), Some(y)) = (
                            step.get("x").and_then(Value::as_f64),
                            step.get("y").and_then(Value::as_f64),
                        ) {
                            TapTarget::Point {
                                x: x as f32,
                                y: y as f32,
                            }
                        } else {
                            return Err(format!(
                                "step #{idx} `tap` requires `ref_id`, `text`, or `x`+`y`"
                            ));
                        };
                        let cached_fallback = self
                            .resolve_cached_tap_target(session_id, &device_id, &target)
                            .await;
                        drv.tap_target_resolved(&target)
                            .await
                            .map(|driver_receipt| {
                                let resolved = driver_receipt.or(cached_fallback);
                                let mut detail = json!({ "target": target });
                                if let Some(receipt) = resolved
                                    && let Ok(val) = serde_json::to_value(receipt)
                                    && let Some(obj) = detail.as_object_mut()
                                {
                                    obj.insert("resolved_target".into(), val);
                                }
                                detail
                            })
                            .map_err(|e| e.to_string())
                    }
                    "type" => {
                        let text = step
                            .get("text")
                            .and_then(Value::as_str)
                            .ok_or_else(|| format!("step #{idx} `type` missing `text`"))?;
                        let secret = step.get("secret").and_then(Value::as_bool).unwrap_or(false);
                        drv.type_text(text, secret)
                            .await
                            .map(|()| json!({ "chars": text.chars().count(), "secret": secret }))
                            .map_err(|e| e.to_string())
                    }
                    "key" => {
                        let raw = step
                            .get("key")
                            .and_then(Value::as_str)
                            .ok_or_else(|| format!("step #{idx} `key` missing `key`"))?;
                        let key = KeyAction::parse(raw);
                        drv.press_key(&key)
                            .await
                            .map(|()| json!({ "key": key }))
                            .map_err(|e| e.to_string())
                    }
                    "scroll" => {
                        let dir = parse_scroll_dir(
                            step.get("direction")
                                .and_then(Value::as_str)
                                .unwrap_or("down"),
                        )?;
                        let ratio =
                            step.get("ratio").and_then(Value::as_f64).unwrap_or(0.55) as f32;
                        drv.scroll(dir, ratio)
                            .await
                            .map(|()| json!({ "direction": dir, "ratio": ratio }))
                            .map_err(|e| e.to_string())
                    }
                    "open_url" => {
                        let url = step
                            .get("url")
                            .and_then(Value::as_str)
                            .ok_or_else(|| format!("step #{idx} `open_url` missing `url`"))?;
                        drv.open_url(url)
                            .await
                            .map(|()| json!({ "url": url }))
                            .map_err(|e| e.to_string())
                    }
                    "wait_still" => {
                        let secs = step
                            .get("timeout_secs")
                            .and_then(Value::as_u64)
                            .unwrap_or(5) as u32;
                        drv.wait_still(secs)
                            .await
                            .map(|r| serde_json::to_value(r).unwrap_or(Value::Null))
                            .map_err(|e| e.to_string())
                    }
                    "wait_for" => {
                        let mut wf_args = step.clone();
                        if let Some(obj) = wf_args.as_object_mut() {
                            obj.insert("device_id".into(), json!(device_id));
                        }
                        self.wait_for_tool_inner(
                            session_id,
                            device_id.clone(),
                            Arc::clone(&drv),
                            wf_args,
                        )
                        .await
                        .map(|out| {
                            let txt = out
                                .content
                                .first()
                                .and_then(|c| c.get("text"))
                                .and_then(Value::as_str)
                                .unwrap_or("{}");
                            serde_json::from_str(txt).unwrap_or(json!({ "ok": true }))
                        })
                    }
                    "assert" => {
                        let mut a_args = step.clone();
                        if let Some(obj) = a_args.as_object_mut() {
                            obj.insert("device_id".into(), json!(device_id));
                        }
                        self.assert_tool_inner(
                            session_id,
                            device_id.clone(),
                            Arc::clone(&drv),
                            a_args,
                        )
                        .await
                        .map(|out| {
                            let txt = out
                                .content
                                .first()
                                .and_then(|c| c.get("text"))
                                .and_then(Value::as_str)
                                .unwrap_or("{}");
                            serde_json::from_str(txt).unwrap_or(json!({ "passed": true }))
                        })
                    }
                    "appearance" => {
                        let mode = match step
                            .get("mode")
                            .and_then(Value::as_str)
                            .unwrap_or("light")
                            .to_ascii_lowercase()
                            .as_str()
                        {
                            "dark" => Appearance::Dark,
                            _ => Appearance::Light,
                        };
                        drv.set_appearance(mode)
                            .await
                            .map(|()| json!({ "mode": mode }))
                            .map_err(|e| e.to_string())
                    }
                    "sleep" => {
                        let ms = step
                            .get("ms")
                            .and_then(Value::as_u64)
                            .unwrap_or(250)
                            .min(10_000);
                        tokio::time::sleep(Duration::from_millis(ms)).await;
                        Ok(json!({ "slept_ms": ms }))
                    }
                    "long_press" => {
                        let tgt = parse_tap_target_from_obj(step)?;
                        let ms = step
                            .get("duration_ms")
                            .and_then(Value::as_u64)
                            .unwrap_or(800);
                        drv.long_press(&tgt, ms)
                            .await
                            .map(|()| json!({ "duration_ms": ms }))
                            .map_err(|e| e.to_string())
                    }
                    "rotate" => {
                        let s = step
                            .get("orientation")
                            .and_then(Value::as_str)
                            .ok_or_else(|| format!("step #{idx} `rotate` missing `orientation`"))?;
                        let orient = DeviceOrientation::parse_str(s)
                            .ok_or_else(|| format!("step #{idx} invalid orientation `{s}`"))?;
                        drv.set_orientation(orient)
                            .await
                            .map(|()| json!({ "orientation": orient }))
                            .map_err(|e| e.to_string())
                    }
                    "hardware" => {
                        let s = step
                            .get("hardware_action")
                            .or_else(|| step.get("button"))
                            .and_then(Value::as_str)
                            .ok_or_else(|| {
                                format!("step #{idx} `hardware` missing `hardware_action`")
                            })?;
                        let hw = HardwareAction::parse_str(s)
                            .ok_or_else(|| format!("step #{idx} invalid hardware_action `{s}`"))?;
                        drv.hardware_action(hw)
                            .await
                            .map(|()| json!({ "hardware_action": hw }))
                            .map_err(|e| e.to_string())
                    }
                    "content_size" => {
                        let s = step
                            .get("size")
                            .or_else(|| step.get("content_size"))
                            .and_then(Value::as_str)
                            .ok_or_else(|| format!("step #{idx} `content_size` missing `size`"))?;
                        let sz = DynamicTypeSize::parse_str(s)
                            .ok_or_else(|| format!("step #{idx} invalid content_size `{s}`"))?;
                        drv.set_content_size(sz)
                            .await
                            .map(|()| json!({ "content_size": sz.as_simctl_arg() }))
                            .map_err(|e| e.to_string())
                    }
                    "location" => {
                        let spec = parse_location_spec(step)?;
                        drv.set_location(&spec)
                            .await
                            .map(|()| json!({ "location": spec }))
                            .map_err(|e| e.to_string())
                    }
                    "privacy" => {
                        let act = step
                            .get("privacy_action")
                            .or_else(|| step.get("mode"))
                            .and_then(Value::as_str)
                            .and_then(PrivacyAction::parse_str)
                            .ok_or_else(|| {
                                format!("step #{idx} `privacy` missing `privacy_action`")
                            })?;
                        let svc = step
                            .get("service")
                            .and_then(Value::as_str)
                            .ok_or_else(|| format!("step #{idx} `privacy` missing `service`"))?;
                        let bid = step.get("bundle_id").and_then(Value::as_str);
                        drv.privacy(act, svc, bid)
                            .await
                            .map(|()| json!({ "action": act, "service": svc }))
                            .map_err(|e| e.to_string())
                    }
                    "biometric" => {
                        let act = step
                            .get("biometric_action")
                            .or_else(|| step.get("mode"))
                            .and_then(Value::as_str)
                            .and_then(BiometricAction::parse_str)
                            .ok_or_else(|| {
                                format!("step #{idx} `biometric` missing `biometric_action`")
                            })?;
                        let kind = step
                            .get("biometric_kind")
                            .and_then(Value::as_str)
                            .and_then(BiometricKind::parse_str)
                            .unwrap_or(BiometricKind::Face);
                        drv.biometric(act, kind)
                            .await
                            .map(|()| json!({ "biometric_action": act, "biometric_kind": kind }))
                            .map_err(|e| e.to_string())
                    }
                    "clipboard_set" => {
                        let text = step
                            .get("text")
                            .and_then(Value::as_str)
                            .ok_or_else(|| format!("step #{idx} `clipboard_set` missing `text`"))?;
                        drv.clipboard_set(text)
                            .await
                            .map(|()| json!({ "chars": text.chars().count() }))
                            .map_err(|e| e.to_string())
                    }
                    other => Err(format!("unsupported batch step op `{other}`")),
                };

                let elapsed_ms = st0.elapsed().as_millis() as u64;
                match res {
                    Ok(detail) => {
                        step_logs.push(json!({
                            "step": idx,
                            "op": op,
                            "ok": true,
                            "elapsed_ms": elapsed_ms,
                            "detail": detail,
                        }));
                    }
                    Err(err) => {
                        step_logs.push(json!({
                            "step": idx,
                            "op": op,
                            "ok": false,
                            "elapsed_ms": elapsed_ms,
                            "error": err,
                        }));
                        if !continue_on_error {
                            return Err(serde_json::to_string(&json!({
                                "ok": false,
                                "device_id": device_id,
                                "failed_step": idx,
                                "total_ms": t0.elapsed().as_millis() as u64,
                                "steps": step_logs,
                            }))
                            .unwrap_or(err));
                        }
                    }
                }
            }

            let mut summary = json!({
                "ok": step_logs.iter().all(|s| s["ok"].as_bool().unwrap_or(false)),
                "device_id": device_id,
                "total_ms": t0.elapsed().as_millis() as u64,
                "steps": step_logs,
            });

            if final_observe || include_image {
                self.sessions
                    .pulse_device_heartbeat(session_id, &device_id)
                    .await?;
                let snap = drv.snapshot_ax().await.map_err(|e| e.to_string())?;
                let (prev_obs_id, _, _) = self
                    .sessions
                    .current_observation_state(session_id, &device_id)
                    .await;
                let (prev, obs_id) = self
                    .sessions
                    .record_snapshot_with_observation_if_active(session_id, &device_id, &snap)
                    .await;
                let rev_before = prev
                    .as_ref()
                    .map(|p| p.rev.clone())
                    .filter(|r| !r.is_empty());
                let rev_after = (!snap.rev.is_empty()).then(|| snap.rev.clone());
                let screen_changed = prev.as_ref().map(|p| {
                    p.screen_identity != snap.screen_identity
                        || (!p.rev.is_empty() && !snap.rev.is_empty() && p.rev != snap.rev)
                });
                if final_observe {
                    summary["final_observe"] = json!(fence_untrusted_text(
                        "ax",
                        &snap.to_compact_text(false, Some(60))
                    ));
                    summary["rev"] = json!(snap.rev);
                    summary["screen_identity"] = json!(snap.screen_identity);
                }
                let summary_text = serde_json::to_string(&summary).unwrap_or_default();
                let out = if include_image {
                    let som = annotate.then_some((&snap, false));
                    let captured = capture_inline_image_for_mcp_with_clip_full(
                        &drv,
                        &device_id,
                        max_dim,
                        som,
                        None,
                        (snap.point_width, snap.point_height),
                    )
                    .await?;
                    let mut out =
                        ToolOutput::text_and_image(summary_text, captured.b64, captured.mime);
                    if let Some((clean_bytes, clean_mime)) = captured.clean_image {
                        out = out.with_trajectory_clean_image(clean_bytes, clean_mime);
                    }
                    out
                } else {
                    ToolOutput::text(summary_text)
                };
                return Ok(out.with_trajectory_ax(snap).with_trajectory_pairing(
                    rev_before,
                    rev_after,
                    screen_changed,
                    prev_obs_id,
                    obs_id,
                ));
            }

            let summary_text = serde_json::to_string(&summary).unwrap_or_default();
            Ok(ToolOutput::text(summary_text))
        })
        .await
    }

    pub(crate) async fn gesture_tool(
        &self,
        session_id: &str,
        args: Value,
    ) -> Result<ToolOutput, String> {
        let (device_id, drv) = self.resolve_driver(session_id, &args).await?;
        self.with_crawl_permit(session_id, &device_id, &drv, true, async {
        let action = args
            .get("action")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                "`iosmux_gesture` requires `action` (long_press|drag|pinch|set_value|fill_form|rotate|hardware)"
                    .to_string()
            })?;

        match action {
            "long_press" => {
                let target = parse_tap_target_from_obj(&args)?;
                let duration_ms = args
                    .get("duration_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or(800);
                drv.long_press(&target, duration_ms)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(&json!({
                    "ok": true, "device_id": device_id, "action": "long_press", "duration_ms": duration_ms
                })))
            }
            "drag" => {
                let from_obj = args
                    .get("from")
                    .ok_or_else(|| "`drag` requires `from` object".to_string())?;
                let to_obj = args
                    .get("to")
                    .ok_or_else(|| "`drag` requires `to` object".to_string())?;
                let from = parse_tap_target_from_obj(from_obj)?;
                let to = parse_tap_target_from_obj(to_obj)?;
                let hold_ms = args.get("hold_ms").and_then(Value::as_u64).unwrap_or(500);
                let duration_ms = args
                    .get("duration_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or(400);
                drv.drag(&from, &to, hold_ms, duration_ms)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(&json!({
                    "ok": true, "device_id": device_id, "action": "drag"
                })))
            }
            "pinch" => {
                let cx = args
                    .get("cx")
                    .and_then(Value::as_f64)
                    .ok_or_else(|| "`pinch` requires `cx`, `cy`, `r1`, `r2`".to_string())?
                    as f32;
                let cy = args
                    .get("cy")
                    .and_then(Value::as_f64)
                    .ok_or_else(|| "`pinch` requires `cy`".to_string())?
                    as f32;
                let r1 = args
                    .get("r1")
                    .and_then(Value::as_f64)
                    .ok_or_else(|| "`pinch` requires `r1`".to_string())?
                    as f32;
                let r2 = args
                    .get("r2")
                    .and_then(Value::as_f64)
                    .ok_or_else(|| "`pinch` requires `r2`".to_string())?
                    as f32;
                let duration_ms = args
                    .get("duration_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or(400);
                drv.pinch(cx, cy, r1, r2, duration_ms)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(&json!({
                    "ok": true, "device_id": device_id, "action": "pinch", "cx": cx, "cy": cy, "r1": r1, "r2": r2
                })))
            }
            "set_value" => {
                let target = parse_tap_target_from_obj(&args)?;
                let value = args
                    .get("value")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "`set_value` requires `value` string".to_string())?;
                let explicit_secret = args.get("secret").and_then(Value::as_bool).unwrap_or(false);
                let is_secret = explicit_secret
                    || self
                        .is_tap_target_secure(session_id, &device_id, &target)
                        .await;
                if is_secret {
                    self.remember_session_secret(session_id, value).await;
                }
                drv.set_value(&target, value).await.map_err(|e| {
                    if is_secret {
                        iosmux_core::scrub_secret_in_error(e, value).to_string()
                    } else {
                        e.to_string()
                    }
                })?;
                let echoed_value = if is_secret { "[REDACTED]" } else { value };
                Ok(ToolOutput::json_val(&json!({
                    "ok": true,
                    "device_id": device_id,
                    "action": "set_value",
                    "value": echoed_value,
                    "secret": is_secret
                })))
            }
            "fill_form" => {
                let fields_obj =
                    args.get("fields")
                        .and_then(Value::as_object)
                        .ok_or_else(|| {
                            "`fill_form` requires `fields` object mapping target -> value"
                                .to_string()
                        })?;
                let fields: Vec<(String, String)> = fields_obj
                    .iter()
                    .map(|(k, v)| {
                        let s = v
                            .as_str()
                            .map(ToOwned::to_owned)
                            .unwrap_or_else(|| v.to_string());
                        (k.clone(), s)
                    })
                    .collect();
                let explicit_secret = args.get("secret").and_then(Value::as_bool).unwrap_or(false);
                let mut sensitive_values: Vec<String> = Vec::new();
                for (k, v) in &fields {
                    if explicit_secret
                        || self.is_field_target_secure(session_id, &device_id, k).await
                    {
                        self.remember_session_secret(session_id, v).await;
                        if !v.is_empty() {
                            sensitive_values.push(v.clone());
                        }
                    }
                }
                let submit = args.get("submit").and_then(Value::as_bool).unwrap_or(false);
                drv.fill_form(&fields, submit).await.map_err(|mut e| {
                    for secret in &sensitive_values {
                        e = iosmux_core::scrub_secret_in_error(e, secret);
                    }
                    e.to_string()
                })?;
                Ok(ToolOutput::json_val(&json!({
                    "ok": true, "device_id": device_id, "action": "fill_form", "fields": fields.len(), "submit": submit
                })))
            }
            "rotate" => {
                let orient_str = args
                    .get("orientation")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        "`rotate` requires `orientation` (portrait|portrait_upside_down|landscape_left|landscape_right)"
                            .to_string()
                    })?;
                let orient = DeviceOrientation::parse_str(orient_str)
                    .ok_or_else(|| format!("invalid orientation `{orient_str}`"))?;
                drv.set_orientation(orient)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(&json!({
                    "ok": true, "device_id": device_id, "action": "rotate", "orientation": orient
                })))
            }
            "hardware" => {
                let hw_str = args
                    .get("hardware_action")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        "`hardware` requires `hardware_action` (shake|memory_warning|app_switcher|lock|side|volume_up|volume_down|siri|action_button|wallet|mute)"
                            .to_string()
                    })?;
                let hw = HardwareAction::parse_str(hw_str)
                    .ok_or_else(|| format!("invalid hardware_action `{hw_str}`"))?;
                drv.hardware_action(hw).await.map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(&json!({
                    "ok": true, "device_id": device_id, "action": "hardware", "hardware_action": hw
                })))
            }
            other => Err(format!("unsupported gesture action `{other}`")),
        }
        })
        .await
    }

    pub(crate) async fn env_tool(
        &self,
        session_id: &str,
        args: Value,
    ) -> Result<ToolOutput, String> {
        let (device_id, drv) = self.resolve_driver(session_id, &args).await?;
        self.with_crawl_permit(session_id, &device_id, &drv, true, async {
            let mut applied: Vec<String> = Vec::new();

            if let Some(m) = args.get("appearance").and_then(Value::as_str) {
                let mode = match m.to_ascii_lowercase().as_str() {
                    "light" => Appearance::Light,
                    "dark" => Appearance::Dark,
                    _ => return Err(format!("invalid appearance `{m}`")),
                };
                drv.set_appearance(mode).await.map_err(|e| e.to_string())?;
                applied.push(format!("appearance={m}"));
            }

            if let Some(cs) = args.get("content_size").and_then(Value::as_str) {
                let size = DynamicTypeSize::parse_str(cs)
                    .ok_or_else(|| format!("invalid content_size `{cs}`"))?;
                drv.set_content_size(size)
                    .await
                    .map_err(|e| e.to_string())?;
                applied.push(format!("content_size={}", size.as_simctl_arg()));
            }

            let a11y = A11ySettings {
                increase_contrast: args.get("increase_contrast").and_then(Value::as_bool),
                reduce_transparency: args.get("reduce_transparency").and_then(Value::as_bool),
                reduce_motion: args.get("reduce_motion").and_then(Value::as_bool),
            };
            if a11y.increase_contrast.is_some()
                || a11y.reduce_transparency.is_some()
                || a11y.reduce_motion.is_some()
            {
                drv.set_a11y_settings(&a11y)
                    .await
                    .map_err(|e| e.to_string())?;
                applied.push("a11y_settings".into());
            }

            let lang = args.get("language").and_then(Value::as_str);
            let loc = args.get("locale").and_then(Value::as_str);
            let tz = args.get("timezone").and_then(Value::as_str);
            if lang.is_some() || loc.is_some() || tz.is_some() {
                drv.set_locale(lang, loc, tz)
                    .await
                    .map_err(|e| e.to_string())?;
                applied.push("locale".into());
            }

            if let Some(sb_val) = args.get("status_bar") {
                let spec: StatusBarSpec = serde_json::from_value(sb_val.clone())
                    .map_err(|e| format!("invalid status_bar spec: {e}"))?;
                drv.set_status_bar(&spec).await.map_err(|e| e.to_string())?;
                applied.push(if spec.clear {
                    "status_bar=clear".into()
                } else {
                    "status_bar=override".into()
                });
            }

            if let Some(loc_val) = args.get("location") {
                let spec = parse_location_spec(loc_val)?;
                drv.set_location(&spec).await.map_err(|e| e.to_string())?;
                applied.push("location".into());
            }

            if let Some(privs) = args.get("privacy").and_then(Value::as_array) {
                for p in privs {
                    let act = p
                        .get("action")
                        .and_then(Value::as_str)
                        .and_then(PrivacyAction::parse_str)
                        .ok_or_else(|| {
                            "privacy item requires `action` (grant|revoke|reset)".to_string()
                        })?;
                    let svc = p
                        .get("service")
                        .and_then(Value::as_str)
                        .ok_or_else(|| "privacy item requires `service`".to_string())?;
                    let bid = p.get("bundle_id").and_then(Value::as_str);
                    drv.privacy(act, svc, bid)
                        .await
                        .map_err(|e| e.to_string())?;
                    applied.push(format!("privacy:{}:{svc}", act.as_str()));
                }
            }

            if args
                .get("keychain_reset")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                drv.keychain_reset().await.map_err(|e| e.to_string())?;
                applied.push("keychain_reset".into());
            }

            Ok(ToolOutput::json_val(&json!({
                "ok": true,
                "device_id": device_id,
                "applied": applied,
            })))
        })
        .await
    }

    pub(crate) async fn system_tool(
        &self,
        session_id: &str,
        args: Value,
    ) -> Result<ToolOutput, String> {
        let (device_id, drv) = self.resolve_driver(session_id, &args).await?;
        let verify_lease =
            classify_tool_mutation("iosmux_system", &args) == ToolMutationKind::MutatingDevice;
        self.with_crawl_permit(session_id, &device_id, &drv, verify_lease, async {
        let action = args
            .get("action")
            .and_then(Value::as_str)
            .ok_or_else(|| "`iosmux_system` requires `action`".to_string())?;

        match action {
            "biometric" => {
                let act = args
                    .get("biometric_action")
                    .and_then(Value::as_str)
                    .and_then(BiometricAction::parse_str)
                    .ok_or_else(|| {
                        "`biometric` requires `biometric_action` (enroll|unenroll|match|nomatch)"
                            .to_string()
                    })?;
                let kind = args
                    .get("biometric_kind")
                    .and_then(Value::as_str)
                    .and_then(BiometricKind::parse_str)
                    .unwrap_or(BiometricKind::Face);
                drv.biometric(act, kind).await.map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(&json!({
                    "ok": true, "device_id": device_id, "action": "biometric", "biometric_action": act, "biometric_kind": kind
                })))
            }
            "push_notification" => {
                let bid = args
                    .get("bundle_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "`push_notification` requires `bundle_id`".to_string())?;
                let payload = args.get("payload").ok_or_else(|| {
                    "`push_notification` requires `payload` JSON object".to_string()
                })?;
                drv.push_notification(bid, payload)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(&json!({
                    "ok": true, "device_id": device_id, "action": "push_notification", "bundle_id": bid
                })))
            }
            "clipboard_set" => {
                let text = args
                    .get("text")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "`clipboard_set` requires `text`".to_string())?;
                drv.clipboard_set(text).await.map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(&json!({
                    "ok": true, "device_id": device_id, "action": "clipboard_set", "chars": text.chars().count()
                })))
            }
            "clipboard_get" => {
                let text = drv.clipboard_get().await.map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(&json!({
                    "ok": true, "device_id": device_id, "action": "clipboard_get", "text": text
                })))
            }
            "add_media" => {
                let paths: Vec<PathBuf> = string_array(&args, "paths")
                    .into_iter()
                    .map(PathBuf::from)
                    .collect();
                if paths.is_empty() {
                    return Err("`add_media` requires non-empty `paths` array".into());
                }
                drv.add_media(&paths).await.map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(&json!({
                    "ok": true, "device_id": device_id, "action": "add_media", "count": paths.len()
                })))
            }
            "file_push" => {
                let local = args
                    .get("local_path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "`file_push` requires `local_path`".to_string())?;
                let remote = args
                    .get("remote_path")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                drv.file_push(Path::new(local), remote)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(&json!({
                    "ok": true, "device_id": device_id, "action": "file_push", "local_path": local, "remote_path": remote
                })))
            }
            "file_pull" => {
                let remote = args
                    .get("remote_path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "`file_pull` requires `remote_path`".to_string())?;
                let local = args
                    .get("local_path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "`file_pull` requires `local_path`".to_string())?;
                drv.file_pull(remote, Path::new(local))
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(&json!({
                    "ok": true, "device_id": device_id, "action": "file_pull", "remote_path": remote, "local_path": local
                })))
            }
            "uninstall" => {
                let bid = args
                    .get("bundle_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "`uninstall` requires `bundle_id`".to_string())?;
                drv.uninstall(bid).await.map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(&json!({
                    "ok": true, "device_id": device_id, "action": "uninstall", "bundle_id": bid
                })))
            }
            "list_apps" => {
                let apps = drv.list_apps().await.map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(&json!({
                    "ok": true, "device_id": device_id, "count": apps.len(), "apps": apps
                })))
            }
            "app_state" => {
                let bid = args.get("bundle_id").and_then(Value::as_str);
                let state = drv.app_state(bid).await.map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(&json!({
                    "ok": true, "device_id": device_id, "state": state
                })))
            }
            "launch_app" => {
                let bid = args
                    .get("bundle_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "`launch_app` requires `bundle_id`".to_string())?;
                let mut env_map = BTreeMap::new();
                if let Some(obj) = args.get("env").and_then(Value::as_object) {
                    for (k, v) in obj {
                        let s = v
                            .as_str()
                            .map(ToOwned::to_owned)
                            .unwrap_or_else(|| v.to_string());
                        env_map.insert(k.clone(), s);
                    }
                }
                let opts = LaunchOptions {
                    args: string_array(&args, "launch_args"),
                    env: env_map,
                    terminate_running: args
                        .get("terminate_running")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                };
                drv.launch_app(bid, &opts)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(&json!({
                    "ok": true, "device_id": device_id, "action": "launch_app", "bundle_id": bid
                })))
            }
            "crashes" => {
                let proc_or_bid = args.get("bundle_id").and_then(Value::as_str);
                let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(20) as usize;
                let res = drv
                    .crashes(proc_or_bid, limit)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(&json!({
                    "ok": true, "device_id": device_id, "crashes": res
                })))
            }
            "record_video" => {
                let rec_action = args
                    .get("record_action")
                    .and_then(Value::as_str)
                    .unwrap_or("status");
                let act = match rec_action {
                    "start" => {
                        let out =
                            args.get("out_path")
                                .and_then(Value::as_str)
                                .ok_or_else(|| {
                                    "`record_video` start requires `out_path`".to_string()
                                })?;
                        RecordAction::Start {
                            out_path: PathBuf::from(out),
                            max_secs: args
                                .get("max_secs")
                                .and_then(Value::as_u64)
                                .map(|n| n as u32),
                        }
                    }
                    "stop" => RecordAction::Stop,
                    "status" => RecordAction::Status,
                    "clip" => {
                        let out = args
                            .get("out_path")
                            .and_then(Value::as_str)
                            .ok_or_else(|| "`record_video` clip requires `out_path`".to_string())?;
                        let secs = args.get("seconds").and_then(Value::as_u64).unwrap_or(5) as u32;
                        RecordAction::Clip {
                            out_path: PathBuf::from(out),
                            seconds: secs,
                        }
                    }
                    other => return Err(format!("invalid record_action `{other}`")),
                };
                let res = drv.record_video(&act).await.map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(&res))
            }
            other => Err(format!("unsupported system action `{other}`")),
        }
        })
        .await
    }

    pub(crate) async fn network_tool(
        &self,
        session_id: &str,
        args: Value,
    ) -> Result<ToolOutput, String> {
        let (device_id, drv) = self.resolve_driver(session_id, &args).await?;
        let verify_lease =
            classify_tool_mutation("iosmux_network", &args) == ToolMutationKind::MutatingDevice;
        self.with_crawl_permit(session_id, &device_id, &drv, verify_lease, async {
            let act: NetworkAction =
                serde_json::from_value(args).map_err(|e| format!("invalid network action: {e}"))?;
            let res = drv.network_ctl(&act).await.map_err(|e| e.to_string())?;
            Ok(ToolOutput::json_val(&res))
        })
        .await
    }

    pub(crate) async fn sensors_tool(
        &self,
        session_id: &str,
        args: Value,
    ) -> Result<ToolOutput, String> {
        let (device_id, drv) = self.resolve_driver(session_id, &args).await?;
        let verify_lease =
            classify_tool_mutation("iosmux_sensors", &args) == ToolMutationKind::MutatingDevice;
        self.with_crawl_permit(session_id, &device_id, &drv, verify_lease, async {
            let act: SensorAction =
                serde_json::from_value(args).map_err(|e| format!("invalid sensor action: {e}"))?;
            let res = drv.sensor_ctl(&act).await.map_err(|e| e.to_string())?;
            Ok(ToolOutput::json_val(&res))
        })
        .await
    }

    pub(crate) async fn flow_tool(
        &self,
        session_id: &str,
        args: Value,
    ) -> Result<ToolOutput, String> {
        let (device_id, drv) = self.resolve_driver(session_id, &args).await?;
        self.with_crawl_permit(session_id, &device_id, &drv, true, async {
            let spec: iosmux_core::FlowSpec =
                if let Some(path) = args.get("flow_path").and_then(Value::as_str) {
                    iosmux_core::load_flow_file(Path::new(path)).map_err(|e| e.to_string())?
                } else if let Some(inline) = args.get("flow") {
                    serde_json::from_value(inline.clone())
                        .map_err(|e| format!("invalid flow spec: {e}"))?
                } else {
                    return Err("`iosmux_flow` requires either `flow_path` or inline `flow`".into());
                };
            let mut vars = BTreeMap::new();
            if let Some(obj) = args.get("vars").and_then(Value::as_object) {
                for (k, v) in obj {
                    if let Some(s) = v.as_str() {
                        vars.insert(k.clone(), s.to_string());
                    } else {
                        vars.insert(k.clone(), v.to_string());
                    }
                }
            }
            let hb = self
                .sessions
                .device_heartbeat_guard(session_id, &device_id)
                .await;
            let pulsing_drv = HeartbeatPulsingDriver::new(Arc::clone(&drv), hb);
            if args.get("shrink").and_then(Value::as_bool).unwrap_or(false) {
                let opts = iosmux_core::ShrinkOptions {
                    keep_prefix: args.get("keep_prefix").and_then(Value::as_u64).unwrap_or(1)
                        as usize,
                    max_attempts: args
                        .get("max_attempts")
                        .and_then(Value::as_u64)
                        .unwrap_or(40) as usize,
                    reset_bundle_id: args
                        .get("reset_bundle_id")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                };
                let report =
                    iosmux_core::shrink_flow_on_driver(&pulsing_drv, &spec, &vars, &opts).await;
                self.sessions
                    .pulse_device_heartbeat(session_id, &device_id)
                    .await?;
                if let Some(out_toml) = args.get("out_toml").and_then(Value::as_str) {
                    tokio::fs::write(out_toml, &report.minimal_toml)
                        .await
                        .map_err(|e| {
                            format!("failed to write minimized flow TOML `{out_toml}`: {e}")
                        })?;
                }
                let val = serde_json::to_value(&report).map_err(|e| e.to_string())?;
                return Ok(ToolOutput::json_val(&val));
            }
            let art_dir = args
                .get("artifacts_dir")
                .and_then(Value::as_str)
                .map(PathBuf::from);
            let report =
                iosmux_core::run_flow(&pulsing_drv, &spec, &vars, art_dir.as_deref()).await;
            self.sessions
                .pulse_device_heartbeat(session_id, &device_id)
                .await?;
            if let Some(junit_path) = args.get("junit_path").and_then(Value::as_str) {
                let xml = iosmux_core::render_junit_xml(std::slice::from_ref(&report));
                tokio::fs::write(junit_path, xml)
                    .await
                    .map_err(|e| format!("failed to write JUnit XML `{junit_path}`: {e}"))?;
            }
            let val = serde_json::to_value(&report).map_err(|e| e.to_string())?;
            if report.passed {
                let mut out = ToolOutput::json_val(&val);
                if self.sessions.is_trajectory_enabled(session_id).await {
                    let mut seen_paths: HashSet<PathBuf> = HashSet::new();
                    let mut candidate_paths: Vec<PathBuf> = Vec::new();
                    for step_res in &report.steps {
                        for opt in [
                            &step_res.before_screenshot,
                            &step_res.after_screenshot,
                            &step_res.failure_screenshot,
                        ] {
                            if let Some(p) = opt
                                && seen_paths.insert(p.clone())
                            {
                                candidate_paths.push(p.clone());
                            }
                        }
                    }
                    let mut merged_vars = spec.vars.clone();
                    merged_vars.extend(vars.clone());
                    for step_spec in &spec.steps {
                        if step_spec.op == "screenshot" {
                            let p = if let Some(ref raw) = step_spec.out_path {
                                PathBuf::from(iosmux_core::interpolate_vars(raw, &merged_vars))
                            } else if let Some(ref dir) = art_dir {
                                dir.join("flow-shot.png")
                            } else {
                                continue;
                            };
                            if seen_paths.insert(p.clone()) {
                                candidate_paths.push(p);
                            }
                        }
                    }
                    for path in candidate_paths {
                        if let Ok(bytes) = tokio::fs::read(&path).await
                            && !bytes.is_empty()
                        {
                            let mime = detect_image_mime(&bytes, &path);
                            out = out.with_trajectory_image(bytes, mime);
                        }
                    }
                    if let Some(last_screen_id) = report
                        .steps
                        .iter()
                        .rev()
                        .find_map(|s| s.screen_identity.as_deref())
                    {
                        let prev_screen_id =
                            self.sessions.get_bound_session(session_id).map(|sess| {
                                let dev = device_id.clone();
                                async move {
                                    sess.lock()
                                        .await
                                        .last_snapshots
                                        .get(&dev)
                                        .map(|s| s.screen_identity.clone())
                                }
                            });
                        if let Some(fut) = prev_screen_id
                            && let Some(prev_sid) = fut.await
                        {
                            out.trajectory.screen_changed = Some(prev_sid != last_screen_id);
                        }
                    }
                }
                Ok(out)
            } else {
                Err(serde_json::to_string(&val).unwrap_or_else(|_| val.to_string()))
            }
        })
        .await
    }

    pub(crate) async fn exec_tool(
        &self,
        session_id: &str,
        args: Value,
    ) -> Result<ToolOutput, String> {
        let action = args
            .get("action")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing required argument `action`".to_string())?;

        // Delegate BEFORE acquiring a `CrawlPermit` so delegated tools never double-acquire
        // a Phase B slot (which would self-deadlock on `max_concurrent_sims = 1`).
        match action {
            "tap" => return self.tap_tool(session_id, args).await,
            "type" => return self.type_tool(session_id, args).await,
            "key" => return self.key_tool(session_id, args).await,
            "scroll" => return self.scroll_tool(session_id, args).await,
            "open_url" => return self.open_url_tool(session_id, args).await,
            "wait_still" => return self.wait_still_tool(session_id, args).await,
            "logs" => return self.logs_tool(session_id, args).await,
            "recover" => return self.recover_tool(session_id, args).await,
            _ => {}
        }

        let (device_id, drv) = self.resolve_driver(session_id, &args).await?;
        let verify_lease =
            classify_tool_mutation("iosmux_exec", &args) == ToolMutationKind::MutatingDevice;
        self.with_crawl_permit(session_id, &device_id, &drv, verify_lease, async {
            match action {
                "prepare" => {
                    drv.prepare().await.map_err(|e| e.to_string())?;
                    Ok(ToolOutput::json_val(&json!({
                        "ok": true, "device_id": device_id, "action": "prepare"
                    })))
                }
                "install" => {
                    let target = args.get("target").and_then(Value::as_str).ok_or_else(|| {
                        "`install` requires `target` (.app or .ipa path)".to_string()
                    })?;
                    let bid = drv
                        .install(&AppArtifact::parse(target))
                        .await
                        .map_err(|e| e.to_string())?;
                    Ok(ToolOutput::json_val(&json!({
                        "ok": true, "device_id": device_id, "bundle_id": bid
                    })))
                }
                "open" => {
                    let bundle_id = args
                        .get("bundle_id")
                        .and_then(Value::as_str)
                        .ok_or_else(|| "`open` requires `bundle_id`".to_string())?;
                    let launch_args = string_array(&args, "launch_args");
                    let mut env_map = BTreeMap::new();
                    if let Some(obj) = args.get("env").and_then(Value::as_object) {
                        for (k, v) in obj {
                            let s = v
                                .as_str()
                                .map(ToOwned::to_owned)
                                .unwrap_or_else(|| v.to_string());
                            env_map.insert(k.clone(), s);
                        }
                    }
                    let terminate_existing = args
                        .get("terminate_existing")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    if launch_args.is_empty() && env_map.is_empty() && !terminate_existing {
                        drv.open(bundle_id).await.map_err(|e| e.to_string())?;
                    } else {
                        let opts = LaunchOptions {
                            args: launch_args,
                            env: env_map,
                            terminate_running: terminate_existing,
                        };
                        drv.launch_app(bundle_id, &opts)
                            .await
                            .map_err(|e| e.to_string())?;
                    }
                    Ok(ToolOutput::json_val(&json!({
                        "ok": true, "device_id": device_id, "bundle_id": bundle_id
                    })))
                }
                "trust_cert" => {
                    let cert = args.get("target").and_then(Value::as_str).ok_or_else(|| {
                        "`trust_cert` requires `target` (path to .pem/.cer/.der root CA certificate)"
                            .to_string()
                    })?;
                    drv.trust_cert(Path::new(cert))
                        .await
                        .map_err(|e| e.to_string())?;
                    Ok(ToolOutput::json_val(&json!({
                        "ok": true, "device_id": device_id, "action": "trust_cert", "cert": cert
                    })))
                }
                "terminate" => {
                    let bundle_id = args
                        .get("bundle_id")
                        .and_then(Value::as_str)
                        .ok_or_else(|| "`terminate` requires `bundle_id`".to_string())?;
                    drv.terminate(bundle_id).await.map_err(|e| e.to_string())?;
                    Ok(ToolOutput::json_val(&json!({
                        "ok": true, "device_id": device_id, "bundle_id": bundle_id
                    })))
                }
                "ax" => {
                    let format = args
                        .get("format")
                        .and_then(Value::as_str)
                        .unwrap_or("compact");
                    let snap = drv.snapshot_ax().await.map_err(|e| e.to_string())?;
                    let (prev_obs_id, _, _) = self
                        .sessions
                        .current_observation_state(session_id, &device_id)
                        .await;
                    let (prev, obs_id) = self
                        .sessions
                        .record_snapshot_with_observation_if_active(session_id, &device_id, &snap)
                        .await;
                    let rev_before = prev
                        .as_ref()
                        .map(|p| p.rev.clone())
                        .filter(|r| !r.is_empty());
                    let rev_after = (!snap.rev.is_empty()).then(|| snap.rev.clone());
                    let screen_changed = prev.as_ref().map(|p| {
                        p.screen_identity != snap.screen_identity
                            || (!p.rev.is_empty() && !snap.rev.is_empty() && p.rev != snap.rev)
                    });
                    let out = match format {
                        "json" => ToolOutput::json_val(
                            &serde_json::to_value(&snap).map_err(|e| e.to_string())?,
                        ),
                        "diff" => ToolOutput::text(fence_untrusted_text(
                            "ax_diff",
                            &match prev {
                                Some(p) => snap.diff_against(&p),
                                None => snap.to_compact_text(false, Some(80)),
                            },
                        )),
                        _ => ToolOutput::text(fence_untrusted_text(
                            "ax",
                            &snap.to_compact_text(false, Some(80)),
                        )),
                    };
                    Ok(out.with_trajectory_ax(snap).with_trajectory_pairing(
                        rev_before,
                        rev_after,
                        screen_changed,
                        prev_obs_id,
                        obs_id,
                    ))
                }
                "screenshot" => {
                    let explicit = args.get("out_path").and_then(Value::as_str);
                    let include_image = args
                        .get("include_image")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    let annotate = args
                        .get("annotate")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let max_dim = args.get("max_dim").and_then(Value::as_u64).unwrap_or(720) as u32;

                    // Zero-disk-I/O fast path when no explicit `out_path` is requested!
                    if explicit.is_none() && include_image {
                        let snap_opt = if annotate {
                            drv.snapshot_ax().await.ok()
                        } else {
                            None
                        };
                        let som = snap_opt.as_ref().map(|s| (s, false));
                        let point_size = snap_opt
                            .as_ref()
                            .map(|s| (s.point_width, s.point_height))
                            .unwrap_or((402.0, 874.0));
                        let captured = capture_inline_image_for_mcp_with_clip_full(
                            &drv, &device_id, max_dim, som, None, point_size,
                        )
                        .await?;
                        let meta_json = serde_json::to_string(&json!({
                            "device_id": device_id,
                            "width": captured.cmap.image_width,
                            "height": captured.cmap.image_height,
                            "annotated": annotate && snap_opt.is_some(),
                            "zero_copy_mem": true,
                        }))
                        .unwrap_or_default();
                        let mut out =
                            ToolOutput::text_and_image(meta_json, captured.b64, captured.mime);
                        if let Some((clean_bytes, clean_mime)) = captured.clean_image {
                            out = out.with_trajectory_clean_image(clean_bytes, clean_mime);
                        }
                        return Ok(out);
                    }

                    let out_path = explicit
                        .map(PathBuf::from)
                        .unwrap_or_else(|| temp_screenshot_path(&device_id));
                    let meta = drv.screenshot(&out_path).await.map_err(|e| e.to_string())?;
                    let meta_json = serde_json::to_string(&meta).map_err(|e| e.to_string())?;

                    if include_image && meta.path.exists() {
                        let snap_opt = if annotate {
                            drv.snapshot_ax().await.ok()
                        } else {
                            None
                        };
                        let som = snap_opt.as_ref().map(|s| (s, false));
                        let captured =
                            encode_path_image_for_mcp_full_async(meta.path.clone(), max_dim, som)
                                .await?;
                        if explicit.is_none() {
                            let _ = tokio::fs::remove_file(&out_path).await;
                        }
                        let mut out =
                            ToolOutput::text_and_image(meta_json, captured.b64, captured.mime);
                        if let Some((clean_bytes, clean_mime)) = captured.clean_image {
                            out = out.with_trajectory_clean_image(clean_bytes, clean_mime);
                        }
                        Ok(out)
                    } else {
                        let mut out = ToolOutput::text(meta_json);
                        if meta.path.exists()
                            && self.sessions.is_trajectory_enabled(session_id).await
                            && let Ok(bytes) = tokio::fs::read(&meta.path).await
                            && !bytes.is_empty()
                        {
                            let mime = detect_image_mime(&bytes, &meta.path);
                            out = out.with_trajectory_image(bytes, mime);
                        }
                        Ok(out)
                    }
                }
                "appearance" => {
                    let mode = match args
                        .get("mode")
                        .and_then(Value::as_str)
                        .ok_or_else(|| "`appearance` requires `mode` (light|dark)".to_string())?
                        .to_ascii_lowercase()
                        .as_str()
                    {
                        "light" => Appearance::Light,
                        "dark" => Appearance::Dark,
                        other => return Err(format!("invalid appearance `{other}`")),
                    };
                    drv.set_appearance(mode).await.map_err(|e| e.to_string())?;
                    Ok(ToolOutput::json_val(&json!({ "ok": true, "mode": mode })))
                }
                "park" => {
                    drv.park().await.map_err(|e| e.to_string())?;
                    Ok(ToolOutput::json_val(&json!({
                        "ok": true, "device_id": device_id, "action": "park"
                    })))
                }
                "stop" => {
                    drv.force_stop().await.map_err(|e| e.to_string())?;
                    Ok(ToolOutput::json_val(&json!({
                        "ok": true, "device_id": device_id, "action": "stop"
                    })))
                }
                "clipboard_get" => {
                    let text = drv.clipboard_get().await.map_err(|e| e.to_string())?;
                    Ok(ToolOutput::json_val(&json!({
                        "ok": true, "device_id": device_id, "text": text
                    })))
                }
                "clipboard_set" => {
                    let text = args
                        .get("text")
                        .and_then(Value::as_str)
                        .ok_or_else(|| "`clipboard_set` requires `text`".to_string())?;
                    drv.clipboard_set(text).await.map_err(|e| e.to_string())?;
                    Ok(ToolOutput::json_val(&json!({
                        "ok": true, "device_id": device_id, "chars": text.chars().count()
                    })))
                }
                "alert" => {
                    let alert_action = args
                        .get("alert_action")
                        .and_then(Value::as_str)
                        .unwrap_or("status");
                    let label = args.get("label").and_then(Value::as_str);
                    let confirm_risky = args
                        .get("confirm_risky")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let mut res = drv
                        .handle_alert(alert_action, label, confirm_risky)
                        .await
                        .map_err(|e| fence_untrusted_text("alert_error", &e.to_string()))?;
                    fence_alert_json_strings(&mut res);
                    Ok(ToolOutput::json_val(&res))
                }
                "ax_action" => {
                    let target = parse_tap_target_from_obj(&args)?;
                    let ax_action = args
                        .get("ax_action")
                        .and_then(Value::as_str)
                        .unwrap_or("activate");
                    let res = drv
                        .ax_action(&target, ax_action)
                        .await
                        .map_err(|e| e.to_string())?;
                    Ok(ToolOutput::json_val(&res))
                }
                other => Err(format!("unsupported exec action `{other}`")),
            }
        })
        .await
    }
}

/// Fence untrusted on-screen alert text (`title`, `buttons[*].label`, `tapped.label`)
/// before returning alert inspection/action payloads to the LLM.
fn fence_alert_json_strings(val: &mut Value) {
    fn fence_field(obj: &mut serde_json::Map<String, Value>, key: &str) {
        if let Some(raw) = obj.get(key).and_then(Value::as_str).map(ToOwned::to_owned) {
            let mut truncated: String = raw.chars().take(120).collect();
            if raw.chars().count() > 120 {
                truncated.push_str("...");
            }
            obj.insert(
                key.to_string(),
                Value::String(fence_untrusted_text("alert", &truncated)),
            );
        }
    }

    let Some(root) = val.as_object_mut() else {
        return;
    };
    fence_field(root, "title");
    if let Some(tapped) = root.get_mut("tapped").and_then(Value::as_object_mut) {
        fence_field(tapped, "label");
    }
    if let Some(buttons) = root.get_mut("buttons").and_then(Value::as_array_mut) {
        for btn in buttons {
            if let Some(obj) = btn.as_object_mut() {
                fence_field(obj, "label");
            }
        }
    }
}
