use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use iosmux_core::lease::{DEFAULT_AUTO_LEASE_TTL_SECS, LeaseHeartbeatGuard};
use iosmux_core::{
    AppArtifact, ArchiveOptions, IosmuxError, LeaseManager, RemoteHostLock, RouteRequest,
    ShipLockPhase,
};
use iosmux_driver_sim::EphemeralCheckoutSpec;
use iosmux_driver_sim::ephemeral::{DEFAULT_EPHEMERAL_TTL_SECS, DEFAULT_MAX_CLONES};
use serde_json::{Value, json};
use tokio::process::Command;
use tokio::sync::Mutex;
use tokio::task::JoinSet;

use crate::server::{
    DeviceMutationGuard, McpServer, ToolOutput, capture_inline_image_for_mcp, fence_untrusted_text,
    matching_enabled_device_ids, string_array,
};
use crate::session;

impl McpServer {
    pub(crate) async fn doctor_tool(&self) -> Result<ToolOutput, String> {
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
        let host_locks: Vec<Value> = self
            .config
            .hosts
            .keys()
            .map(|h| match self.phase_manager.inspect_host_locks(h) {
                Ok(insp) => json!({
                    "host": insp.host,
                    "lock_state": insp.phase_state,
                    "cold_boot_lock": insp.cold_boot_state,
                    "upload_lock": insp.upload_state,
                    "active_crawl_slots": insp.active_crawl_slots,
                }),
                Err(_) => {
                    let phase = self.phase_manager.probe_host_lock_local(h);
                    let boot = iosmux_core::HostPhaseManager::probe_cold_boot_lock(h);
                    json!({
                        "host": phase.host,
                        "lock_state": phase.state,
                        "cold_boot_lock": boot.state,
                    })
                }
            })
            .collect();
        let local_memory = iosmux_core::read_local_linux_memory();
        Ok(ToolOutput::json_val(&json!({
            "reports": vals,
            "host_locks": host_locks,
            "local_memory": local_memory,
            "preflight": preflight,
        })))
    }

    pub(crate) async fn ecosystem_tool(&self) -> Result<ToolOutput, String> {
        let rep = iosmux_core::probe_ecosystem_multi_host(&self.config.hosts).await;
        Ok(ToolOutput::json_val(
            &serde_json::to_value(rep).unwrap_or(Value::Null),
        ))
    }

    pub(crate) async fn route_tool(
        &self,
        session_id: &str,
        args: Value,
    ) -> Result<ToolOutput, String> {
        let target = args
            .get("target")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing required argument `target`".to_string())?;
        let form_factors = string_array(&args, "form_factors");
        let driver_override = string_array(&args, "driver_override");
        let require_native_ax = args
            .get("require_native_ax")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let live_health = args
            .get("live_health")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let req = RouteRequest {
            artifact: Some(AppArtifact::parse(target)),
            form_factors,
            driver_override,
            require_native_ax,
        };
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

    pub(crate) async fn host_status_tool(&self, args: Value) -> Result<ToolOutput, String> {
        let target_host = args.get("host").and_then(Value::as_str);
        let mut names: Vec<String> = match target_host {
            Some(h) => {
                if !self.config.hosts.contains_key(h) {
                    return Err(format!("unknown host `{h}`"));
                }
                vec![h.to_string()]
            }
            None => {
                let mut ks: Vec<String> = self.config.hosts.keys().cloned().collect();
                ks.sort();
                ks
            }
        };
        let mut set = JoinSet::new();
        for name in names.drain(..) {
            if let Some(hcfg) = self.config.hosts.get(&name).cloned() {
                set.spawn(async move {
                    let prov = iosmux_host::build_host_provider(&name, &hcfg);
                    prov.status().await
                });
            }
        }
        let mut reports = Vec::new();
        while let Some(res) = set.join_next().await {
            match res {
                Ok(Ok(rep)) => reports.push(serde_json::to_value(rep).unwrap_or(Value::Null)),
                Ok(Err(err)) => reports.push(json!({ "error": err.to_string() })),
                Err(err) => reports.push(json!({ "error": format!("task join error: {err}") })),
            }
        }
        Ok(ToolOutput::json_val(&json!({ "hosts": reports })))
    }

    pub(crate) async fn host_lifecycle_tool(&self, args: Value) -> Result<ToolOutput, String> {
        let host = args
            .get("host")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing required argument `host`".to_string())?;
        let action = args
            .get("action")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing required argument `action`".to_string())?;
        let hcfg = self
            .config
            .hosts
            .get(host)
            .ok_or_else(|| format!("unknown host `{host}`"))?;
        if action == "lock_status" {
            let local = self
                .phase_manager
                .inspect_host_locks(host)
                .map_err(|e| e.to_string())?;
            let (remote_locks, remote_error) = if hcfg.uses_remote_lock()
                && let Some(ref ssh) = hcfg.ssh_target
            {
                match RemoteHostLock::for_ssh(host, ssh).inspect().await {
                    Ok(locks) => (Some(locks), None),
                    Err(e) => (None, Some(e.to_string())),
                }
            } else {
                (None, None)
            };
            return Ok(ToolOutput::json_val(&json!({
                "ok": true,
                "host": host,
                "local": local,
                "remote_locks": remote_locks,
                "remote_error": remote_error,
            })));
        }
        if action == "lock_break" {
            let force = args.get("force").and_then(Value::as_bool).unwrap_or(false);
            let local = self
                .phase_manager
                .break_stale_locks(host)
                .map_err(|e| e.to_string())?;
            let (remote_cleared, remote_error) = if hcfg.uses_remote_lock()
                && let Some(ref ssh) = hcfg.ssh_target
            {
                match RemoteHostLock::for_ssh(host, ssh).break_stale(force).await {
                    Ok(n) => (Some(n), None),
                    Err(e) => (None, Some(e.to_string())),
                }
            } else {
                (None, None)
            };
            return Ok(ToolOutput::json_val(&json!({
                "ok": true,
                "host": host,
                "force": force,
                "local": local,
                "remote_cleared": remote_cleared,
                "remote_error": remote_error,
            })));
        }
        let prov = iosmux_host::build_host_provider(host, hcfg);
        let res = match action {
            "up" => {
                let wait_ssh = args
                    .get("wait_ssh")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                prov.up(wait_ssh).await
            }
            "park" => prov.park().await,
            "stop" => {
                let force = args
                    .get("force")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                prov.stop(force).await
            }
            "snapshot" => {
                let name = args
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "snapshot requires `name`".to_string())?;
                prov.snapshot(name).await
            }
            "rollback" => {
                let name = args
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "rollback requires `name`".to_string())?;
                prov.rollback(name).await
            }
            "clone" => {
                let new_id = args
                    .get("new_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "clone requires `new_id`".to_string())?;
                prov.clone_from_template(new_id).await
            }
            other => {
                return Err(format!(
                    "unsupported host lifecycle action `{other}` (use up|park|stop|snapshot|rollback|clone|lock_status|lock_break)"
                ));
            }
        }
        .map_err(|e| e.to_string())?;
        Ok(ToolOutput::json_val(
            &serde_json::to_value(res).unwrap_or(Value::Null),
        ))
    }

    pub(crate) async fn lease_tool(
        &self,
        session_id: &str,
        args: Value,
        strict_http_session: bool,
    ) -> Result<ToolOutput, String> {
        let action = args.get("action").and_then(Value::as_str).unwrap_or("list");
        let mgr = self.lease_manager();
        let default_owner = self.sessions.lease_owner_for(session_id).await;
        match action {
            "list" => {
                let leases = mgr.list().map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(&json!({ "leases": leases })))
            }
            "prune" => {
                let pruned = mgr.prune().map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(&json!({ "pruned": pruned })))
            }
            "acquire" => {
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
                        "conflict: HTTP session `{session_id}` cannot acquire lease as another owner `{other}` (session owner is `{default_owner}`)"
                    ));
                }
                let owner = explicit_owner
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| default_owner.clone());
                let expected_session = if owner == default_owner {
                    Some(self.sessions.require_active_session(session_id).await?)
                } else {
                    None
                };
                let ttl = args.get("ttl_secs").and_then(Value::as_u64).unwrap_or(900);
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
                        mgr.acquire_wait(dev_id, &owner, ttl, note, wait_secs).await
                    } else {
                        mgr.acquire(dev_id, &owner, ttl, note)
                    }
                } else {
                    let driver = args.get("driver").and_then(Value::as_str);
                    let kind = args.get("kind").and_then(Value::as_str);
                    if wait_secs > 0 {
                        let candidates = matching_enabled_device_ids(&self.config, driver, kind);
                        mgr.acquire_matching_wait(&candidates, &owner, ttl, note, wait_secs)
                            .await
                    } else {
                        mgr.acquire_matching(&self.config.devices, driver, kind, &owner, ttl, note)
                    }
                }
                .map_err(|e| e.to_string())?;
                if let Err(err) = self
                    .notify_driver_lease_acquired(
                        &lease.device_id,
                        &lease.owner,
                        ttl,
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
                            session_id,
                            expected_session.as_ref(),
                            &lease.device_id,
                            &lease.owner,
                            lease.fencing_token,
                        )
                        .await?;
                }
                Ok(ToolOutput::json_val(
                    &serde_json::to_value(lease).unwrap_or(Value::Null),
                ))
            }
            "renew" => {
                let target = args
                    .get("target")
                    .or_else(|| args.get("device_id"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| "renew requires `target` or `device_id`".to_string())?;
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
                        "conflict: HTTP session `{session_id}` cannot renew lease owned by `{other}` (session owner is `{default_owner}`)"
                    ));
                }
                let effective_owner = explicit_owner.unwrap_or(default_owner.as_str());
                let expected_session = if effective_owner == default_owner {
                    Some(self.sessions.require_active_session(session_id).await?)
                } else {
                    None
                };
                let ttl = args.get("ttl_secs").and_then(Value::as_u64).unwrap_or(900);
                let lease = mgr
                    .renew(target, Some(effective_owner), ttl)
                    .map_err(|e| e.to_string())?;
                self.notify_driver_lease_renewed(&lease.device_id, &lease.owner, ttl)
                    .await?;
                if lease.owner == default_owner {
                    self.sessions
                        .record_lease_if_active(
                            session_id,
                            expected_session.as_ref(),
                            &lease.device_id,
                            &lease.owner,
                            lease.fencing_token,
                        )
                        .await?;
                }
                Ok(ToolOutput::json_val(
                    &serde_json::to_value(lease).unwrap_or(Value::Null),
                ))
            }
            "release" => {
                let target = args
                    .get("target")
                    .or_else(|| args.get("device_id"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| "release requires `target` or `device_id`".to_string())?;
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
                        "conflict: HTTP session `{session_id}` cannot release lease owned by `{other}` without `force: true`"
                    ));
                }
                let effective_owner = if force && explicit_owner.is_none() {
                    None
                } else {
                    Some(explicit_owner.unwrap_or(default_owner.as_str()))
                };
                if !force && effective_owner == Some(default_owner.as_str()) {
                    self.sessions.require_active_session(session_id).await?;
                }
                let lease = mgr
                    .release(target, effective_owner, force)
                    .map_err(|e| e.to_string())?;
                self.notify_driver_lease_released(&lease.device_id, &lease.owner)
                    .await;
                if lease.owner == default_owner
                    && let Some(sess) = self.sessions.get_bound_session(session_id)
                {
                    sess.lock().await.clear_lease(&lease.device_id);
                }
                Ok(ToolOutput::json_val(
                    &serde_json::to_value(lease).unwrap_or(Value::Null),
                ))
            }
            other => Err(format!(
                "unsupported lease action `{other}` (use list|acquire|renew|release|prune)"
            )),
        }
    }

    pub(crate) async fn artifact_tool(
        &self,
        session_id: &str,
        args: Value,
        _mutation_guard: Option<&DeviceMutationGuard>,
    ) -> Result<ToolOutput, String> {
        let action = args
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("inspect");
        let path = args
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing required argument `path`".to_string())?;
        match action {
            "inspect" => {
                let rep = iosmux_core::inspect_artifact_for_lanes(Path::new(path))
                    .map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(
                    &serde_json::to_value(rep).unwrap_or(Value::Null),
                ))
            }
            "pack" => {
                let out_path = args
                    .get("out_path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "pack requires `out_path`".to_string())?;
                let packed = iosmux_core::pack_app_to_ipa(Path::new(path), Path::new(out_path))
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(
                    &json!({ "ipa": packed.display().to_string() }),
                ))
            }
            "unpack" => {
                let out_path = args
                    .get("out_path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "unpack requires `out_path`".to_string())?;
                let app = iosmux_core::unpack_ipa_to_app(Path::new(path), Path::new(out_path))
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(
                    &json!({ "app": app.display().to_string() }),
                ))
            }
            "ship" => {
                let dest_str = args
                    .get("destination")
                    .and_then(Value::as_str)
                    .unwrap_or("local");
                let ssh_host_arg = args
                    .get("ssh_host")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                let destination = match dest_str {
                    "usb" => iosmux_core::ShipDestination::Usb {
                        udid: args
                            .get("udid")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned),
                    },
                    "testflight" => iosmux_core::ShipDestination::TestFlight {
                        ssh_host: ssh_host_arg.clone(),
                        api_key_id: args
                            .get("api_key")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned),
                        api_issuer: args
                            .get("api_issuer")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned),
                    },
                    _ => iosmux_core::ShipDestination::LocalIpa,
                };
                let lock_phase = match args.get("lock_phase").and_then(Value::as_str) {
                    Some(raw) => ShipLockPhase::parse_str(raw).ok_or_else(|| {
                        format!("invalid lock_phase `{raw}` (use auto|build|upload|none)")
                    })?,
                    None => ShipLockPhase::Auto,
                };
                let host_name = args
                    .get("host")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
                    .or_else(|| {
                        ssh_host_arg.as_deref().and_then(|target| {
                            self.config
                                .hosts
                                .iter()
                                .find(|(k, h)| {
                                    k.as_str() == target || h.ssh_target.as_deref() == Some(target)
                                })
                                .map(|(k, _)| k.clone())
                        })
                    });
                let host_config = host_name
                    .as_deref()
                    .and_then(|h| self.config.hosts.get(h).cloned());
                let execute = args
                    .get("execute")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let ship_device_id = args
                    .get("device_id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned);

                struct ShipHeartbeatGuard {
                    hb: Arc<LeaseHeartbeatGuard>,
                    session: Arc<Mutex<session::SessionState>>,
                    device_id: String,
                }
                impl Drop for ShipHeartbeatGuard {
                    fn drop(&mut self) {
                        self.hb.stop();
                        if let Ok(mut st) = self.session.try_lock() {
                            st.clear_heartbeat(&self.device_id, Some(&self.hb));
                        } else {
                            let hb = Arc::clone(&self.hb);
                            let sess = Arc::clone(&self.session);
                            let dev = self.device_id.clone();
                            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                                rt.spawn(async move {
                                    let mut st = sess.lock().await;
                                    st.clear_heartbeat(&dev, Some(&hb));
                                });
                            }
                        }
                    }
                }

                let mut _ship_adhoc_lock: Option<tokio::sync::OwnedMutexGuard<()>> = None;
                let mut _ship_hb_guard: Option<ShipHeartbeatGuard> = None;
                let (ship_owner, enforce_device_lease, lease_fencing_token) = if execute
                    && matches!(destination, iosmux_core::ShipDestination::Usb { .. })
                    && let Some(ref dev_id) = ship_device_id
                {
                    if _mutation_guard.is_none() {
                        _ship_adhoc_lock = Some(
                            self.sessions
                                .device_mutation_lock(dev_id)
                                .lock_owned()
                                .await,
                        );
                    }
                    let expected_session = self.sessions.require_active_session(session_id).await?;
                    let owner = expected_session.lock().await.lease_owner.clone();
                    if self.auto_lease && LeaseManager::auto_lease_enabled() {
                        let guarded_token = _mutation_guard
                            .as_ref()
                            .and_then(|g| g.lease.as_ref())
                            .map(|l| l.fencing_token);
                        if let Some(tok) = guarded_token {
                            (owner, true, Some(tok))
                        } else {
                            // Unconfigured ad-hoc USB device_id: `_mutation_guard` acquired
                            // no lease/heartbeat, so always run fenced auto-lease + renewal
                            // + heartbeat here (passing any prior `existing_token` so idle
                            // expiry recovers cleanly and force-release clears the stale
                            // token instead of wedging the session).
                            let existing_token =
                                expected_session.lock().await.fencing_token(dev_id);
                            let mgr = self.lease_manager().clone();
                            let dev = dev_id.clone();
                            let own = owner.clone();
                            let acquired = match tokio::task::spawn_blocking(move || {
                                mgr.ensure_auto_lease_fenced(
                                    &dev,
                                    &own,
                                    existing_token,
                                    300,
                                    Some("ship:usb".into()),
                                )
                            })
                            .await
                            .map_err(|e| format!("ship lease task error: {e}"))?
                            {
                                Ok(opt) => opt,
                                Err(err) => {
                                    if existing_token.is_some()
                                        && matches!(err, IosmuxError::PhaseViolation { .. })
                                    {
                                        expected_session.lock().await.clear_fencing_token(dev_id);
                                    }
                                    return Err(err.to_string());
                                }
                            };
                            if let Some(lease) = acquired {
                                self.sessions
                                    .record_lease_if_active(
                                        session_id,
                                        Some(&expected_session),
                                        dev_id,
                                        &owner,
                                        lease.fencing_token,
                                    )
                                    .await?;
                                let current_matches = self
                                    .sessions
                                    .get_existing_session(session_id)
                                    .is_some_and(|cur| Arc::ptr_eq(&cur, &expected_session));
                                let mut st = expected_session.lock().await;
                                if !current_matches || st.closing {
                                    let already_tracked =
                                        current_matches && st.leased_devices.contains(dev_id);
                                    drop(st);
                                    if !already_tracked {
                                        let _ = self.lease_manager().release_if_fencing_matches(
                                            dev_id,
                                            &owner,
                                            lease.fencing_token,
                                        );
                                    }
                                    return Err(format!(
                                        "session `{session_id}` is closed or expired"
                                    ));
                                }
                                let hb = Arc::new(LeaseHeartbeatGuard::start(
                                    self.lease_manager().clone(),
                                    dev_id.clone(),
                                    owner.clone(),
                                    lease.fencing_token,
                                    300,
                                    self.device_heartbeat_max_idle_secs(dev_id),
                                ));
                                hb.pulse();
                                st.register_heartbeat(dev_id, Arc::clone(&hb));
                                drop(st);
                                _ship_hb_guard = Some(ShipHeartbeatGuard {
                                    hb,
                                    session: Arc::clone(&expected_session),
                                    device_id: dev_id.clone(),
                                });
                                (owner, true, Some(lease.fencing_token))
                            } else {
                                (owner, false, None)
                            }
                        }
                    } else {
                        (owner, false, None)
                    }
                } else {
                    (
                        self.sessions.lease_owner_for(session_id).await,
                        self.auto_lease,
                        None,
                    )
                };

                let opts = iosmux_core::ShipOptions {
                    input: PathBuf::from(path),
                    output_ipa: args
                        .get("out_path")
                        .and_then(Value::as_str)
                        .map(PathBuf::from),
                    p12_path: args
                        .get("p12_path")
                        .and_then(Value::as_str)
                        .map(PathBuf::from),
                    p12_password_env: args
                        .get("p12_password_env")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                    mobileprovision_path: args
                        .get("profile_path")
                        .and_then(Value::as_str)
                        .map(PathBuf::from),
                    bundle_id_override: args
                        .get("bundle_id")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                    codesign_identity: args
                        .get("codesign_identity")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                    destination,
                    execute,
                    lock_phase,
                    host_name,
                    host_config,
                    phase_manager: Some(self.phase_manager.clone()),
                    lock_timeout_secs: args.get("lock_timeout_secs").and_then(Value::as_u64),
                    device_id: ship_device_id,
                    lease_owner: Some(ship_owner),
                    enforce_device_lease,
                    lease_fencing_token,
                };
                let rep = match iosmux_core::run_ship_pipeline_with_lease_manager(
                    &opts,
                    self.lease_manager(),
                )
                .await
                {
                    Ok(r) => r,
                    Err(err) => {
                        if lease_fencing_token.is_some()
                            && let Some(ref dev_id) = opts.device_id
                            && matches!(
                                &err,
                                IosmuxError::PhaseViolation { host, .. } if host == dev_id
                            )
                            && let Some(sess) = self.sessions.get_bound_session(session_id)
                        {
                            sess.lock().await.clear_fencing_token(dev_id);
                        }
                        return Err(err.to_string());
                    }
                };
                Ok(ToolOutput::json_val(
                    &serde_json::to_value(rep).unwrap_or(Value::Null),
                ))
            }
            "archive" => {
                let archive_path = args
                    .get("out_path")
                    .and_then(Value::as_str)
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("build/App.xcarchive"));
                let host_arg = args.get("host").and_then(Value::as_str);
                let mut opts = if let Some(hname) = host_arg {
                    if let Some(hcfg) = self.config.hosts.get(hname) {
                        ArchiveOptions::from_host_config(
                            PathBuf::from(path),
                            archive_path,
                            hname,
                            hcfg,
                        )
                    } else {
                        ArchiveOptions {
                            project_path: PathBuf::from(path),
                            archive_path,
                            host_name: hname.to_string(),
                            ssh_target: args
                                .get("ssh_host")
                                .and_then(Value::as_str)
                                .map(ToOwned::to_owned),
                            ..ArchiveOptions::default()
                        }
                    }
                } else {
                    ArchiveOptions {
                        project_path: PathBuf::from(path),
                        archive_path,
                        ssh_target: args
                            .get("ssh_host")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned),
                        ..ArchiveOptions::default()
                    }
                };
                if let Some(s) = args.get("scheme").and_then(Value::as_str) {
                    opts.scheme = Some(s.to_string());
                }
                if let Some(c) = args.get("configuration").and_then(Value::as_str) {
                    opts.configuration = c.to_string();
                }
                if let Some(sdk) = args.get("sdk").and_then(Value::as_str) {
                    opts.sdk = sdk.to_string();
                }
                if let Some(dest) = args.get("archive_destination").and_then(Value::as_str) {
                    opts.destination = Some(dest.to_string());
                }
                if let Some(plist) = args.get("export_options_plist").and_then(Value::as_str) {
                    opts.export_options_plist = Some(PathBuf::from(plist));
                }
                if let Some(exp) = args.get("export_path").and_then(Value::as_str) {
                    opts.export_path = Some(PathBuf::from(exp));
                }
                if let Some(lt) = args.get("lock_timeout_secs").and_then(Value::as_u64) {
                    opts.lock_timeout_secs = Some(lt);
                }
                if let Some(bt) = args.get("build_timeout_secs").and_then(Value::as_u64) {
                    opts.build_timeout_secs = Some(bt);
                }
                opts.execute = args
                    .get("execute")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                opts.phase_manager = Some(self.phase_manager.clone());
                opts.session_id = Some(session_id.to_string());
                let rep = iosmux_core::run_archive_pipeline(&opts)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(
                    &serde_json::to_value(rep).unwrap_or(Value::Null),
                ))
            }
            other => Err(format!(
                "unsupported artifact action `{other}` (use inspect|pack|unpack|ship|archive)"
            )),
        }
    }

    pub(crate) async fn farm_tool(&self, args: Value) -> Result<ToolOutput, String> {
        let action = args
            .get("action")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing required argument `action`".to_string())?;
        match action {
            "usbip_list" => {
                let res = iosmux_farm::usbip_list_local()
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(
                    &serde_json::to_value(res).unwrap_or(Value::Null),
                ))
            }
            "usbip_ports" => {
                let res = iosmux_farm::usbip_ports()
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(
                    &serde_json::to_value(res).unwrap_or(Value::Null),
                ))
            }
            "pmd3_list" => {
                let res = iosmux_farm::pmd3_list_devices(None)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(
                    &serde_json::to_value(res).unwrap_or(Value::Null),
                ))
            }
            "pmd3_mount_ddi" => {
                let udid = args.get("udid").and_then(Value::as_str);
                let res = iosmux_farm::pmd3_mount_ddi(None, udid)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(
                    &serde_json::to_value(res).unwrap_or(Value::Null),
                ))
            }
            "uhubctl_list" => {
                let ssh_host = args.get("ssh_host").and_then(Value::as_str);
                let res = iosmux_farm::uhubctl_list(ssh_host)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(
                    &serde_json::to_value(res).unwrap_or(Value::Null),
                ))
            }
            "devicectl_list" => {
                let host = args.get("host").and_then(Value::as_str);
                let ssh_target = host
                    .and_then(|h| {
                        self.config
                            .hosts
                            .get(h)
                            .and_then(|hc| hc.ssh_target.as_deref())
                    })
                    .or(host);
                let res = iosmux_farm::devicectl_list_devices(ssh_target)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(
                    &serde_json::to_value(res).unwrap_or(Value::Null),
                ))
            }
            "wda_status" => {
                let endpoint = args
                    .get("endpoint")
                    .and_then(Value::as_str)
                    .unwrap_or("http://127.0.0.1:8100");
                let client =
                    iosmux_farm::WdaClient::from_endpoint(endpoint).map_err(|e| e.to_string())?;
                let st = client.status().await.map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(&st))
            }
            "go_ios_list" => {
                let res = iosmux_farm::go_ios_list(None)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(
                    &serde_json::to_value(res).unwrap_or(Value::Null),
                ))
            }
            "maestro_runner" => {
                let flow = args
                    .get("flow_path")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "maestro_runner requires `flow_path`".to_string())?;
                let udid = args.get("udid").and_then(Value::as_str);
                let platform = args.get("platform").and_then(Value::as_str);
                let res = iosmux_farm::maestro_runner_exec(None, flow, udid, platform)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(
                    &serde_json::to_value(res).unwrap_or(Value::Null),
                ))
            }
            other => Err(format!(
                "unsupported farm action `{other}` (use usbip_list|usbip_ports|pmd3_list|pmd3_mount_ddi|uhubctl_list|devicectl_list|wda_status|go_ios_list|maestro_runner)"
            )),
        }
    }

    pub(crate) async fn proxy_tool(&self, args: Value) -> Result<ToolOutput, String> {
        let action = args
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("status");
        match action {
            "status" => {
                let list = iosmux_core::list_proxy_sidecars().map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(&json!({ "proxies": list })))
            }
            "stop" => {
                let lane = args
                    .get("lane")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "stop requires `lane`".to_string())?;
                let stopped = iosmux_core::stop_proxy_sidecar(lane).map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(
                    &json!({ "lane": lane, "stopped": stopped }),
                ))
            }
            "start" => {
                let lane = args
                    .get("lane")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "start requires `lane`".to_string())?;
                let port = args.get("port").and_then(Value::as_u64).unwrap_or(8899) as u16;
                let rules: Vec<iosmux_core::ProxyMockRule> = match args.get("rules") {
                    Some(v) => serde_json::from_value(v.clone())
                        .map_err(|e| format!("invalid `rules` for iosmux_proxy: {e}"))?,
                    None => Vec::new(),
                };
                let record = args
                    .get("record_flows_path")
                    .and_then(Value::as_str)
                    .map(PathBuf::from);
                let hardump_path = args
                    .get("hardump_path")
                    .and_then(Value::as_str)
                    .map(PathBuf::from);
                let http3 = args.get("http3").and_then(Value::as_bool);
                let sess = iosmux_core::start_proxy_sidecar(&iosmux_core::ProxyStartSpec {
                    lane: lane.to_string(),
                    port,
                    listen_host: args
                        .get("listen_host")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                    rules,
                    record_flows_path: record,
                    mitmdump_bin: None,
                    hardump_path,
                    http3,
                })
                .await
                .map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(
                    &serde_json::to_value(sess).unwrap_or(Value::Null),
                ))
            }
            other => Err(format!(
                "unsupported proxy action `{other}` (use status|start|stop)"
            )),
        }
    }

    pub(crate) async fn service_tool(&self, args: Value) -> Result<ToolOutput, String> {
        let action = args
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("list")
            .to_ascii_lowercase();
        match action.as_str() {
            "list" => {
                let prune_dead = args
                    .get("prune_dead")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let items = iosmux_core::list_managed_services(None, prune_dead)
                    .map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(&json!({ "services": items })))
            }
            "start" => {
                let backend_str = args
                    .get("backend")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "`iosmux_service` start requires `backend` (serve-sim|tapflow|peek|webkit|x86sim-hub)".to_string())?;
                let backend = iosmux_core::ServiceBackend::parse_str(backend_str).ok_or_else(
                    || {
                        format!(
                            "unknown service backend `{backend_str}` (use serve-sim|tapflow|peek|webkit|x86sim-hub)"
                        )
                    },
                )?;

                // Auto-infer ssh_host and udid from `device_id` when omitted!
                let mut ssh_host = args
                    .get("ssh_host")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                let mut udid = args
                    .get("udid")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                if let Some(dev_id) = args.get("device_id").and_then(Value::as_str)
                    && let Ok(dcfg) = self.config.resolve_device(dev_id)
                {
                    if udid.is_none() {
                        udid = dcfg.udid.clone();
                    }
                    if ssh_host.is_none()
                        && let Some(ref hname) = dcfg.host
                        && let Some(hcfg) = self.config.hosts.get(hname)
                        && hcfg.transport == iosmux_core::HostTransport::Ssh
                    {
                        ssh_host = hcfg.ssh_target.clone();
                    }
                }

                let spec = iosmux_core::ServiceStartSpec {
                    backend,
                    id: args
                        .get("id")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                    port: args.get("port").and_then(Value::as_u64).map(|p| p as u16),
                    remote_port: args
                        .get("remote_port")
                        .and_then(Value::as_u64)
                        .map(|p| p as u16),
                    udid,
                    project_dir: args
                        .get("dir")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                    ssh_host,
                    extra_args: string_array(&args, "args"),
                    log_path: args
                        .get("log_path")
                        .and_then(Value::as_str)
                        .map(PathBuf::from),
                    no_tunnel: args
                        .get("no_tunnel")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                };
                let svc = iosmux_core::start_managed_service(None, &spec)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(&json!({ "ok": true, "service": svc })))
            }
            "stop" => {
                let id = args
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "`iosmux_service` stop requires `id` (or `all`)".to_string())?;
                let stopped = iosmux_core::stop_managed_service(None, id)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(
                    &json!({ "ok": true, "stopped": stopped }),
                ))
            }
            "logs" => {
                let id = args
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "`iosmux_service` logs requires `id`".to_string())?;
                let tail = args.get("tail").and_then(Value::as_u64).unwrap_or(80) as usize;
                let text = iosmux_core::read_managed_service_logs(None, id, tail)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(ToolOutput::text(fence_untrusted_text(
                    "service_logs",
                    &text,
                )))
            }
            "probe" => {
                let id = args
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "`iosmux_service` probe requires `id`".to_string())?;
                let path = args.get("path").and_then(Value::as_str);
                let body = iosmux_core::probe_managed_service(None, id, path)
                    .await
                    .map_err(|e| e.to_string())?;
                let parsed = serde_json::from_str::<Value>(&body).unwrap_or_else(|_| json!(body));
                Ok(ToolOutput::json_val(
                    &json!({ "ok": true, "id": id, "body": parsed }),
                ))
            }
            other => Err(format!(
                "unsupported iosmux_service action `{other}` (use start|list|stop|logs|probe)"
            )),
        }
    }

    pub(crate) async fn dev_tool(
        &self,
        session_id: &str,
        args: Value,
    ) -> Result<ToolOutput, String> {
        let timeout_secs = args
            .get("timeout_secs")
            .and_then(Value::as_u64)
            .unwrap_or(300)
            .clamp(5, 3600);
        tokio::time::timeout(
            Duration::from_secs(timeout_secs),
            self.dev_tool_inner(session_id, args),
        )
        .await
        .map_err(|_| format!("iosmux_dev timed out after {timeout_secs}s"))?
    }

    pub(crate) async fn dev_tool_inner(
        &self,
        session_id: &str,
        args: Value,
    ) -> Result<ToolOutput, String> {
        let started = Instant::now();
        let target = args.get("target").and_then(Value::as_str).ok_or_else(|| {
            "`iosmux_dev` requires `target` (SwiftPM/xtool dir, .app, .ipa, or bundle_id)"
                .to_string()
        })?;
        let mode_str = args.get("mode").and_then(Value::as_str).unwrap_or("run");
        let mode = iosmux_core::DevLoopMode::parse_str(mode_str)
            .ok_or_else(|| format!("unknown dev mode `{mode_str}` (use run|preview|plan)"))?;
        let backend_str = args
            .get("build_backend")
            .and_then(Value::as_str)
            .unwrap_or("auto");
        let build_backend = iosmux_core::BuildBackend::parse_str(backend_str).ok_or_else(|| {
            format!("unknown build_backend `{backend_str}` (use auto|paron|xcodebuild)")
        })?;
        let include_image = args
            .get("include_image")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let max_dim = args.get("max_dim").and_then(Value::as_u64).unwrap_or(720) as u32;
        let wait_secs = args
            .get("wait_secs")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .clamp(0, 3600);
        let form_factors = string_array(&args, "form_factors");
        let explicit_build_host = args.get("build_host").and_then(Value::as_str);
        let explicit_device = args
            .get("device_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let scheme = args
            .get("scheme")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let configuration = args
            .get("configuration")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let sdk = args
            .get("sdk")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let destination = args
            .get("destination")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let effective_sdk = sdk.as_deref().unwrap_or("iphonesimulator").to_string();

        let kind = iosmux_core::classify_dev_target(target);
        let paron_opts = iosmux_core::ParonBuildOptions::from_dev_args(
            scheme.clone(),
            configuration.clone(),
            Some(effective_sdk.clone()),
            destination.clone(),
            Some(session_id.to_string()),
        );
        let mut remote_opts = iosmux_core::resolve_remote_build_options(
            &self.config,
            explicit_build_host,
            scheme,
            configuration,
            sdk,
            destination.clone(),
        )
        .map_err(|e| e.to_string())?;
        if let Some(ref mut ro) = remote_opts {
            ro.session_id = Some(session_id.to_string());
        }
        let xcode_decision = (kind == iosmux_core::DevTargetKind::XcodeProject).then(|| {
            iosmux_core::decide_xcode_build_backend_local(
                build_backend,
                &self.config,
                explicit_build_host,
                None,
                explicit_device,
                &form_factors,
                &effective_sdk,
                destination.as_deref(),
                remote_opts.is_some(),
            )
        });
        let outcome = iosmux_core::run_dev_build_stage_with_backend(
            target,
            &kind,
            mode,
            xcode_decision.as_ref(),
            Some(&paron_opts),
            remote_opts.as_ref(),
            Some(&self.phase_manager),
        )
        .await
        .map_err(|e| e.to_string())?;
        let build_stage = outcome.build_stage;
        let artifact_report = outcome.artifact_report;
        let built_artifact = outcome.artifact;
        let used_paron = outcome.used_paron;
        let build_notes = outcome.notes;
        let build_ok = build_stage.as_ref().map(|b| b.ok).unwrap_or(true);

        // Plan or preview-build-only mode returns without mutating any device.
        if mode == iosmux_core::DevLoopMode::Plan || mode == iosmux_core::DevLoopMode::Preview {
            let (preview_service, preview_error) = if mode == iosmux_core::DevLoopMode::Preview
                && args
                    .get("start_preview")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            {
                let spec = iosmux_core::ServiceStartSpec {
                    backend: iosmux_core::ServiceBackend::Peek,
                    id: None,
                    port: None,
                    remote_port: None,
                    udid: None,
                    project_dir: Some(target.to_string()),
                    ssh_host: None,
                    extra_args: vec![],
                    log_path: None,
                    no_tunnel: false,
                };
                match iosmux_core::start_managed_service(None, &spec).await {
                    Ok(svc) => (Some(svc), None),
                    Err(e) => (None, Some(e.to_string())),
                }
            } else {
                (None, None)
            };
            let mut notes = vec![format!("completed in `{mode:?}` mode")];
            notes.extend(build_notes);
            if let Some(ref pe) = preview_error {
                notes.push(format!("preview service failed to start: {pe}"));
            }
            let report = iosmux_core::DevLoopReport {
                ok: build_ok,
                mode,
                target: target.to_string(),
                target_kind: kind,
                device_id: args
                    .get("device_id")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                lane: None,
                lease: None,
                build_stage,
                artifact_report,
                bundle_id: None,
                ax_compact: None,
                preview_service,
                elapsed_ms: started.elapsed().as_millis() as u64,
                notes,
            };
            let mut report_val = serde_json::to_value(report).unwrap_or(Value::Null);
            if let Some(pe) = preview_error
                && let Some(obj) = report_val.as_object_mut()
            {
                obj.insert("preview_error".into(), Value::String(pe));
            }
            if !build_ok {
                return Err(
                    serde_json::to_string(&report_val).unwrap_or_else(|_| report_val.to_string())
                );
            }
            return Ok(ToolOutput::json_val(&report_val));
        }

        if !build_ok {
            let mut notes = vec!["build stage failed before device deploy".into()];
            notes.extend(build_notes);
            let report = iosmux_core::DevLoopReport {
                ok: false,
                mode,
                target: target.to_string(),
                target_kind: kind,
                device_id: None,
                lane: None,
                lease: None,
                build_stage,
                artifact_report,
                bundle_id: None,
                ax_compact: None,
                preview_service: None,
                elapsed_ms: started.elapsed().as_millis() as u64,
                notes,
            };
            let report_val = serde_json::to_value(report).unwrap_or(Value::Null);
            return Err(
                serde_json::to_string(&report_val).unwrap_or_else(|_| report_val.to_string())
            );
        }

        let Some(artifact) = built_artifact else {
            let mut notes = vec![
                "build stage completed without installable .app/.ipa (use mode=\"preview\" with start_preview=true for SwiftUI #Preview)".into(),
            ];
            notes.extend(build_notes);
            let report = iosmux_core::DevLoopReport {
                ok: true,
                mode,
                target: target.to_string(),
                target_kind: kind,
                device_id: args
                    .get("device_id")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                lane: None,
                lease: None,
                build_stage,
                artifact_report,
                bundle_id: None,
                ax_compact: None,
                preview_service: None,
                elapsed_ms: started.elapsed().as_millis() as u64,
                notes,
            };
            return Ok(ToolOutput::json_val(
                &serde_json::to_value(report).unwrap_or(Value::Null),
            ));
        };

        // Select device and acquire its `DeviceMutationGuard` ONLY AFTER the build stage has
        // succeeded, so a >300s `xcodebuild` never holds a device idle or expires its lease
        // mid-build (even when `device_id` was explicitly supplied). First verify the session
        // was not closed or removed while the build was running.
        let expected_session = self.sessions.require_active_session(session_id).await?;
        let owner = expected_session.lock().await.lease_owner.clone();
        let (device_id, drv, device_guard, lease) = if let Some(explicit) = args
            .get("device_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let d = self
                .find_or_build_driver(explicit)
                .ok_or_else(|| format!("device `{explicit}` not found"))?;
            let guard = self
                .acquire_device_mutation_guard(session_id, explicit, "dev", wait_secs)
                .await?;
            let l = guard.lease.clone();
            (explicit.to_string(), d, guard, l)
        } else {
            let driver_override = if used_paron {
                iosmux_core::preferred_driver_override_for_paron_artifact(
                    &self.config,
                    &effective_sdk,
                    &form_factors,
                )
            } else {
                vec![]
            };
            let req = RouteRequest {
                artifact: Some(artifact.clone()),
                form_factors,
                driver_override,
                require_native_ax: false,
            };
            let active_leases = self.lease_manager().list().unwrap_or_default();
            let mut picked = None;
            let mut last_err: Option<String> = None;

            match self
                .router
                .route_with_leases(&req, &active_leases, Some(&owner))
            {
                Ok(dec) => {
                    // Try every eligible candidate in priority order so a TOCTOU lease race
                    // on candidate #0 falls through cleanly to candidate #1..N.
                    for cand in &dec.selected {
                        match self
                            .acquire_device_mutation_guard(session_id, &cand.device_id, "dev", 0)
                            .await
                        {
                            Ok(guard) => {
                                let d = self.router.find(&cand.device_id).ok_or_else(|| {
                                    format!("routed device `{}` missing", cand.device_id)
                                })?;
                                let l = guard.lease.clone();
                                picked = Some((cand.device_id.clone(), d, guard, l));
                                break;
                            }
                            Err(err) => {
                                if !self.sessions.has_active_session(session_id).await {
                                    return Err(err);
                                }
                                last_err = Some(err);
                            }
                        }
                    }
                    if picked.is_none() && last_err.is_none() {
                        last_err = Some("TaskRouter selected no eligible device".to_string());
                    }
                }
                Err(route_err) => {
                    last_err = Some(route_err.to_string());
                }
            }

            if let Some(found) = picked {
                found
            } else if wait_secs > 0 && self.auto_lease && LeaseManager::auto_lease_enabled() {
                self.sessions.require_active_session(session_id).await?;
                // All eligible devices are currently leased (either before routing or via TOCTOU):
                // gather all artifact/form-factor eligible device IDs in priority order and wait
                // in the FIFO lease queue.
                let fallback_err = last_err
                    .unwrap_or_else(|| "TaskRouter selected no eligible device".to_string());
                let unleased_dec = self.router.route(&req).map_err(|_| fallback_err.clone())?;
                let mut candidate_ids: Vec<String> = Vec::new();
                for cand in &unleased_dec.selected {
                    if !candidate_ids.iter().any(|c| c == &cand.device_id) {
                        candidate_ids.push(cand.device_id.clone());
                    }
                }
                if candidate_ids.is_empty() {
                    return Err(fallback_err);
                }
                let waited_lease = self
                    .lease_manager()
                    .acquire_matching_wait(
                        &candidate_ids,
                        &owner,
                        DEFAULT_AUTO_LEASE_TTL_SECS,
                        Some("mcp:dev".into()),
                        wait_secs,
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                let chosen = waited_lease.device_id;
                let waited_token = waited_lease.fencing_token;
                self.sessions
                    .record_lease_if_active(
                        session_id,
                        Some(&expected_session),
                        &chosen,
                        &owner,
                        waited_token,
                    )
                    .await?;
                let d = match self.router.find(&chosen) {
                    Some(d) => d,
                    None => {
                        self.sessions
                            .release_orphan_lease_if_unheld(
                                session_id,
                                Some(&expected_session),
                                &chosen,
                                &owner,
                                waited_token,
                            )
                            .await;
                        return Err(format!("routed device `{chosen}` missing"));
                    }
                };
                let guard = match self
                    .acquire_device_mutation_guard(session_id, &chosen, "dev", 0)
                    .await
                {
                    Ok(g) => g,
                    Err(err) => {
                        self.sessions
                            .release_orphan_lease_if_unheld(
                                session_id,
                                Some(&expected_session),
                                &chosen,
                                &owner,
                                waited_token,
                            )
                            .await;
                        return Err(err);
                    }
                };
                let l = guard.lease.clone();
                (chosen, d, guard, l)
            } else {
                return Err(last_err
                    .unwrap_or_else(|| "TaskRouter selected no eligible device".to_string()));
            }
        };

        let (bundle_id, snap, inline_image) = self
            .with_crawl_permit(session_id, &device_id, &drv, true, async {
                self.sessions.require_active_session(session_id).await?;
                device_guard.pulse_or_clear().await?;
                drv.prepare().await.map_err(|e| e.to_string())?;

                self.sessions.require_active_session(session_id).await?;
                device_guard.pulse_or_clear().await?;
                let bundle_id = match &artifact {
                    AppArtifact::BundleId { id } => id.clone(),
                    _ => drv.install(&artifact).await.map_err(|e| e.to_string())?,
                };

                self.sessions.require_active_session(session_id).await?;
                device_guard.pulse_or_clear().await?;
                drv.open(&bundle_id).await.map_err(|e| e.to_string())?;

                device_guard.pulse_or_clear().await?;
                let _ = drv.wait_still(5).await;

                device_guard.pulse_or_clear().await?;
                let snap = drv.snapshot_ax().await.ok();

                let inline_image = if include_image {
                    device_guard.pulse_or_clear().await?;
                    capture_inline_image_for_mcp(&drv, &device_id, max_dim, None)
                        .await
                        .ok()
                } else {
                    None
                };

                Ok((bundle_id, snap, inline_image))
            })
            .await?;
        let ax_compact = snap
            .as_ref()
            .map(|s| fence_untrusted_text("ax", &s.to_compact_text(false, Some(60))));

        // Update ONLY this session's isolated `last_snapshots`, `device_id`, and `bundle_id`.
        let mut dev_obs_id: Option<String> = None;
        if let Some(sess_arc) = self.sessions.get_bound_session(session_id)
            && Arc::ptr_eq(&sess_arc, &expected_session)
        {
            let mut sguard = sess_arc.lock().await;
            if !sguard.closing {
                if let Some(ref s) = snap {
                    sguard.last_snapshots.insert(device_id.clone(), s.clone());
                    dev_obs_id = Some(sguard.issue_observation_id(&device_id, &s.rev));
                }
                sguard.device_id = Some(device_id.clone());
                sguard.bundle_id = Some(bundle_id.clone());
            }
        }

        // Optional managed preview/stream service
        let (preview_service, preview_error) = if let Some(prev_val) = args.get("preview") {
            let chosen_backend = match prev_val {
                Value::Bool(true) => Some(if drv.host_name().is_some() {
                    iosmux_core::ServiceBackend::ServeSim
                } else {
                    iosmux_core::ServiceBackend::X86SimHub
                }),
                Value::String(s) if !s.trim().is_empty() => {
                    iosmux_core::ServiceBackend::parse_str(s)
                }
                _ => None,
            };
            if let Some(backend) = chosen_backend {
                let dcfg = self.config.resolve_device(&device_id).ok();
                let ssh_host = dcfg
                    .as_ref()
                    .and_then(|d| d.host.as_ref())
                    .and_then(|h| self.config.hosts.get(h))
                    .filter(|h| h.transport == iosmux_core::HostTransport::Ssh)
                    .and_then(|h| h.ssh_target.clone());
                let spec = iosmux_core::ServiceStartSpec {
                    backend,
                    id: None,
                    port: dcfg.as_ref().and_then(|d| d.stream_port),
                    remote_port: None,
                    udid: dcfg.as_ref().and_then(|d| d.udid.clone()),
                    project_dir: None,
                    ssh_host,
                    extra_args: vec![],
                    log_path: None,
                    no_tunnel: false,
                };
                match iosmux_core::start_managed_service(None, &spec).await {
                    Ok(svc) => (Some(svc), None),
                    Err(e) => (None, Some(e.to_string())),
                }
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };

        let lane = self
            .config
            .devices
            .iter()
            .find(|d| d.id == device_id)
            .map(|d| d.driver.clone());
        let mut notes = vec!["session defaults updated to active device_id + bundle_id".into()];
        notes.extend(build_notes);
        if let Some(ref pe) = preview_error {
            notes.push(format!("preview service failed to start: {pe}"));
        }
        let report = iosmux_core::DevLoopReport {
            ok: true,
            mode,
            target: target.to_string(),
            target_kind: kind,
            device_id: Some(device_id.clone()),
            lane,
            lease,
            build_stage,
            artifact_report,
            bundle_id: Some(bundle_id),
            ax_compact,
            preview_service,
            elapsed_ms: started.elapsed().as_millis() as u64,
            notes,
        };
        let mut report_val = serde_json::to_value(&report).unwrap_or_else(|_| json!({}));
        if let Some(pe) = preview_error
            && let Some(obj) = report_val.as_object_mut()
        {
            obj.insert("preview_error".into(), Value::String(pe));
        }
        let text = serde_json::to_string(&report_val).unwrap_or_else(|_| "{}".into());

        drop(device_guard);
        let mut out = if let Some((b64, mime, _, _)) = inline_image {
            ToolOutput::text_and_image(text, b64, mime)
        } else {
            ToolOutput::text(text)
        };
        if let Some(s) = snap {
            let rev_after = (!s.rev.is_empty()).then(|| s.rev.clone());
            out = out
                .with_trajectory_ax(s)
                .with_trajectory_pairing(None, rev_after, None, None, dev_obs_id);
        }
        Ok(out)
    }

    pub(crate) async fn xtool_tool(&self, args: Value) -> Result<ToolOutput, String> {
        let action = args
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("status");
        let cwd = args.get("cwd").and_then(Value::as_str).map(PathBuf::from);
        let x_args = match action {
            "status" => vec!["--version".to_string()],
            "raw" => string_array(&args, "args"),
            other => {
                let mut v = vec![other.to_string()];
                v.extend(string_array(&args, "args"));
                v
            }
        };
        let res = iosmux_core::run_xtool(None, &x_args, cwd.as_deref(), Some(300))
            .await
            .map_err(|e| e.to_string())?;
        Ok(ToolOutput::json_val(
            &serde_json::to_value(res).unwrap_or(Value::Null),
        ))
    }

    pub(crate) async fn preview_tool(&self, args: Value) -> Result<ToolOutput, String> {
        let backend = args
            .get("backend")
            .and_then(Value::as_str)
            .unwrap_or("x86sim-hub");
        let port = args.get("port").and_then(Value::as_u64).unwrap_or(7380) as u16;
        let udid = args.get("udid").and_then(Value::as_str);
        let dir = args.get("dir").and_then(Value::as_str);
        let ssh_host = args.get("ssh_host").and_then(Value::as_str);
        let log_path = args
            .get("log_path")
            .and_then(Value::as_str)
            .map(PathBuf::from);
        let run_now = args.get("run").and_then(Value::as_bool).unwrap_or(false);
        let background = args
            .get("background")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let probe = args.get("probe").and_then(Value::as_bool).unwrap_or(false);
        let timeout_secs = args
            .get("timeout_secs")
            .and_then(Value::as_u64)
            .unwrap_or(180);
        let extra = string_array(&args, "args");
        let (cmd, url, cwd) = match backend {
            "peek" => (
                iosmux_core::build_peek_command(
                    args.get("peek_action")
                        .and_then(Value::as_str)
                        .unwrap_or("dev"),
                    dir,
                    &extra,
                ),
                None,
                None,
            ),
            "simless" => (
                iosmux_core::build_simless_command(
                    args.get("simless_action")
                        .and_then(Value::as_str)
                        .unwrap_or("status"),
                    &extra,
                ),
                None,
                dir.map(PathBuf::from),
            ),
            "xcode-mcp" => (
                iosmux_core::build_xcode_mcp_preview_command(
                    args.get("preview_file").and_then(Value::as_str),
                    args.get("preview_device").and_then(Value::as_str),
                    args.get("preview_variant").and_then(Value::as_str),
                    args.get("preview_out").and_then(Value::as_str),
                    args.get("xcode_mcp_bin").and_then(Value::as_str),
                    &extra,
                ),
                None,
                dir.map(PathBuf::from),
            ),
            "prefire" => (
                iosmux_core::build_prefire_command(
                    args.get("prefire_action")
                        .and_then(Value::as_str)
                        .unwrap_or("mcp"),
                    &extra,
                ),
                None,
                dir.map(PathBuf::from),
            ),
            "serve-sim" => (
                iosmux_core::build_serve_sim_command(port, udid),
                Some(format!("http://127.0.0.1:{port}")),
                None,
            ),
            "tapflow" => (
                iosmux_core::build_tapflow_command(port),
                Some(format!("http://127.0.0.1:{port}")),
                None,
            ),
            "webkit" => {
                let port_start = port.checked_add(1).ok_or_else(|| {
                    format!("invalid webkit port `{port}`: port range overflows u16")
                })?;
                let port_end = port.checked_add(100).ok_or_else(|| {
                    format!(
                        "invalid webkit port `{port}`: must be <= 65435 so port + 100 does not overflow"
                    )
                })?;
                (
                    iosmux_core::build_webkit_proxy_command(port, port_start, port_end, udid),
                    Some(format!("http://127.0.0.1:{port}/json")),
                    None,
                )
            }
            _ => (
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
            let info = iosmux_core::spawn_background_command(
                backend,
                &cmd,
                url.clone(),
                log_path.as_deref(),
                cwd.as_deref(),
                ssh_host,
            )
            .map_err(|e| e.to_string())?;
            let probed = if probe && backend == "webkit" && ssh_host.is_none() {
                tokio::time::sleep(Duration::from_millis(1200)).await;
                iosmux_core::probe_http_get_text(port, "/json", 5)
                    .await
                    .ok()
                    .map(|b| serde_json::from_str::<Value>(&b).unwrap_or(json!(b)))
            } else {
                None
            };
            Ok(ToolOutput::json_val(&json!({
                "mode": "background",
                "spawned": info,
                "probe": probed,
            })))
        } else if run_now {
            let res = iosmux_core::run_command_vec(&cmd, cwd.as_deref(), ssh_host, timeout_secs)
                .await
                .map_err(|e| e.to_string())?;
            Ok(ToolOutput::json_val(
                &serde_json::to_value(res).unwrap_or(Value::Null),
            ))
        } else {
            let (tier, tier_note) = iosmux_core::preview_tier_info(backend);
            Ok(ToolOutput::json_val(&json!({
                "mode": "plan",
                "backend": backend,
                "tier": tier,
                "tier_note": tier_note,
                "command": cmd,
                "url": url,
                "cwd": cwd.as_ref().map(|p| p.display().to_string()),
                "ssh_host": ssh_host,
            })))
        }
    }

    pub(crate) async fn runtime_tool(&self, args: Value) -> Result<ToolOutput, String> {
        let action = args.get("action").and_then(Value::as_str).unwrap_or("list");
        let x86_bin = self
            .config
            .devices
            .iter()
            .find(|d| d.driver == "x86sim")
            .and_then(|d| d.binary.clone());
        let drv = iosmux_driver_x86sim::X86SimDriver::new(iosmux_core::DeviceConfig {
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
            binary: x86_bin,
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
            vphone_transport: None,
            vphone_socket: None,
            pregrant_tcc: true,
            park_with_qmp_stop: true,
            agent_iphone_cmd: None,
            agent_iphone_socket: None,
            agent_iphone_runtime_dir: None,
            bridge_control_lock: Some(false),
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
        });
        let val = match action {
            "list" => {
                let plat = args
                    .get("platform")
                    .and_then(Value::as_str)
                    .unwrap_or("all");
                drv.runtime_list(Some(plat)).await
            }
            "fetch" => {
                let build = args
                    .get("build")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "fetch requires `build`".to_string())?;
                drv.runtime_fetch(build).await
            }
            "pair" => {
                let watch = args
                    .get("watch")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "pair requires `watch`".to_string())?;
                let phone = args
                    .get("phone")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "pair requires `phone`".to_string())?;
                drv.pair_watch(watch, phone).await
            }
            other => {
                return Err(format!(
                    "unsupported runtime action `{other}` (use list|fetch|pair)"
                ));
            }
        }
        .map_err(|e| e.to_string())?;
        Ok(ToolOutput::json_val(&val))
    }

    pub(crate) async fn pool_tool(
        &self,
        session_id: &str,
        args: Value,
        strict_http_session: bool,
    ) -> Result<ToolOutput, String> {
        let action = args.get("action").and_then(Value::as_str).ok_or_else(|| {
            "`iosmux_pool` requires `action` (status|up|take|release|down|ksm|ephemeral_checkout|ephemeral_checkin|ephemeral_list|ephemeral_gc)".to_string()
        })?;
        let default_owner = self.sessions.lease_owner_for(session_id).await;

        // Ephemeral macOS Simulator CoW clone pool actions
        match action {
            "ephemeral_list" => {
                let host = args.get("host").and_then(Value::as_str);
                let records = self.ephemeral_pool.list(host).map_err(|e| e.to_string())?;
                return Ok(ToolOutput::json_val(&json!({
                    "ok": true,
                    "count": records.len(),
                    "records": records,
                })));
            }
            "ephemeral_checkout" => {
                let host = args
                    .get("host")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "`ephemeral_checkout` requires `host`".to_string())?;
                let hcfg = self
                    .config
                    .hosts
                    .get(host)
                    .ok_or_else(|| format!("unknown host `{host}`"))?;
                let template_udid = args
                    .get("template_udid")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        hcfg.ephemeral_template_udid
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    })
                    .ok_or_else(|| {
                        format!(
                            "`ephemeral_checkout` requires `template_udid` (or configure `hosts.{host}.ephemeral_template_udid`)"
                        )
                    })?;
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
                        "conflict: HTTP session `{session_id}` cannot checkout ephemeral simulator lease as another owner `{other}` (session owner is `{default_owner}`)"
                    ));
                }
                let owner = explicit_owner
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| default_owner.clone());
                let expected_session = if owner == default_owner {
                    Some(self.sessions.require_active_session(session_id).await?)
                } else {
                    None
                };
                let mut spec = EphemeralCheckoutSpec::new(template_udid, owner);
                spec.ttl_secs = args
                    .get("ttl")
                    .and_then(Value::as_u64)
                    .unwrap_or(DEFAULT_EPHEMERAL_TTL_SECS);
                let host_cap = hcfg.max_ephemeral_clones;
                let default_max = host_cap.unwrap_or(DEFAULT_MAX_CLONES);
                let requested_max = args
                    .get("max_clones")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize)
                    .unwrap_or(default_max);
                spec.max_clones = match host_cap {
                    Some(cap) => requested_max.min(cap),
                    None => requested_max,
                };
                spec.boot = args.get("boot").and_then(Value::as_bool).unwrap_or(false);
                spec.reconcile_orphans = args
                    .get("reconcile_orphans")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                spec.app_affinity = args
                    .get("app_affinity")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned);
                spec.warm_idle_secs = args.get("warm_idle_secs").and_then(Value::as_u64);
                let (record, device_config) = self
                    .ephemeral_pool
                    .checkout(host, hcfg, &spec)
                    .await
                    .map_err(|e| e.to_string())?;
                if record.owner == default_owner {
                    let keep_res = match (
                        self.sessions.get_bound_session(session_id),
                        expected_session.as_ref(),
                    ) {
                        (Some(sess_arc), Some(exp)) if Arc::ptr_eq(&sess_arc, exp) => {
                            let mut st = sess_arc.lock().await;
                            if st.closing {
                                Err(format!("session `{session_id}` is closed or expired"))
                            } else {
                                st.record_ephemeral_clone(host, &record.clone_udid);
                                Ok(())
                            }
                        }
                        (Some(sess_arc), None) => {
                            let mut st = sess_arc.lock().await;
                            if st.closing {
                                Err(format!("session `{session_id}` is closed or expired"))
                            } else {
                                st.record_ephemeral_clone(host, &record.clone_udid);
                                Ok(())
                            }
                        }
                        _ => Err(format!("session `{session_id}` is closed or expired")),
                    };
                    if let Err(err) = keep_res {
                        let _ = self
                            .ephemeral_pool
                            .checkin(hcfg, &record.clone_udid, Some(&record.owner))
                            .await;
                        return Err(err);
                    }
                }
                return Ok(ToolOutput::json_val(&json!({
                    "ok": true,
                    "record": record,
                    "device_config": device_config,
                })));
            }
            "ephemeral_checkin" => {
                let host = args
                    .get("host")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "`ephemeral_checkin` requires `host`".to_string())?;
                let clone_udid = args
                    .get("clone_udid")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "`ephemeral_checkin` requires `clone_udid`".to_string())?;
                let hcfg = self
                    .config
                    .hosts
                    .get(host)
                    .ok_or_else(|| format!("unknown host `{host}`"))?;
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
                        "conflict: HTTP session `{session_id}` cannot checkin ephemeral simulator lease owned by `{other}` without `force: true`"
                    ));
                }
                let effective_owner = if force {
                    None
                } else {
                    Some(explicit_owner.unwrap_or(default_owner.as_str()))
                };
                if !force && effective_owner == Some(default_owner.as_str()) {
                    self.sessions.require_active_session(session_id).await?;
                }
                let installed_apps: Vec<String> = args
                    .get("installed_apps")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToOwned::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                let warm_idle_secs = args.get("warm_idle_secs").and_then(Value::as_u64);
                let removed = self
                    .ephemeral_pool
                    .checkin_with_options(
                        hcfg,
                        clone_udid,
                        effective_owner,
                        &installed_apps,
                        warm_idle_secs,
                    )
                    .await
                    .map_err(|e| match e {
                        IosmuxError::PhaseViolation { .. } => {
                            format!(
                                "conflict: ephemeral simulator lease owned by another session: {e}"
                            )
                        }
                        other => other.to_string(),
                    })?;
                if removed && let Some(sess_arc) = self.sessions.get_bound_session(session_id) {
                    sess_arc
                        .lock()
                        .await
                        .remove_ephemeral_clone(host, clone_udid);
                }
                return Ok(ToolOutput::json_val(&json!({
                    "ok": true,
                    "host": host,
                    "clone_udid": clone_udid,
                    "removed": removed,
                })));
            }
            "ephemeral_evict_warm" => {
                let host = args
                    .get("host")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "`ephemeral_evict_warm` requires `host`".to_string())?;
                let hcfg = self
                    .config
                    .hosts
                    .get(host)
                    .ok_or_else(|| format!("unknown host `{host}`"))?;
                let max_evict = args
                    .get("max_evict")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize);
                let evicted = self
                    .ephemeral_pool
                    .evict_warm_idle(host, hcfg, max_evict)
                    .await
                    .map_err(|e| e.to_string())?;
                return Ok(ToolOutput::json_val(&json!({
                    "ok": true,
                    "host": host,
                    "evicted": evicted,
                })));
            }
            "ephemeral_gc" => {
                let host = args
                    .get("host")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "`ephemeral_gc` requires `host`".to_string())?;
                let hcfg = self
                    .config
                    .hosts
                    .get(host)
                    .ok_or_else(|| format!("unknown host `{host}`"))?;
                let reconcile = args
                    .get("reconcile_orphans")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let report = self
                    .ephemeral_pool
                    .gc_stale_with_options(host, hcfg, reconcile)
                    .await
                    .map_err(|e| e.to_string())?;
                return Ok(ToolOutput::json_val(&json!({
                    "ok": true,
                    "report": report,
                })));
            }
            _ => {}
        }

        let pool = args
            .get("pool")
            .and_then(Value::as_str)
            .unwrap_or("default");
        let bin = self
            .config
            .devices
            .iter()
            .find(|d| d.driver == "x86sim")
            .and_then(|d| d.binary.as_deref())
            .unwrap_or("x86sim");

        let mut cli_args: Vec<String> = vec!["pool".into(), "--pool".into(), pool.into()];
        let cold_boot_permit = if action == "up" {
            Some(
                self.phase_manager
                    .guard_for("local")
                    .acquire_cold_boot()
                    .await
                    .map_err(|e| e.to_string())?,
            )
        } else {
            None
        };

        let res = async {
            if let Some(ref p) = cold_boot_permit
                && p.is_remote_lock_lost()
            {
                return Err(format!(
                    "phase violation: remote cold_boot lock lost on `{}` before `iosmux_pool up`",
                    p.host
                ));
            }
            match action {
                "status" => cli_args.extend(["status".into(), "--json".into()]),
                "up" => {
                    let min_free = args
                        .get("min_free_ram_pct")
                        .and_then(Value::as_u64)
                        .unwrap_or(u64::from(iosmux_core::DEFAULT_MIN_FREE_RAM_PCT))
                        .min(95) as u8;
                    if min_free > 0
                        && let Some(mem) = iosmux_core::read_local_linux_memory()
                    {
                        let gate = iosmux_core::evaluate_memory_gate(&mem, min_free);
                        if !gate.allowed {
                            return Err(format!("`iosmux_pool up` blocked: {}", gate.reason));
                        }
                    }
                    let count = args.get("count").and_then(Value::as_u64).unwrap_or(2);
                    let preset = args.get("preset").and_then(Value::as_str).unwrap_or("fast");
                    let freeze = args.get("freeze").and_then(Value::as_str).unwrap_or("auto");
                    cli_args.extend([
                        "up".into(),
                        count.to_string(),
                        "--preset".into(),
                        preset.into(),
                        "--freeze".into(),
                        freeze.into(),
                    ]);
                }
                "take" => {
                    let ttl = args.get("ttl").and_then(Value::as_u64).unwrap_or(900);
                    let reset = args.get("reset").and_then(Value::as_str).unwrap_or("auto");
                    cli_args.extend([
                        "take".into(),
                        "--ttl".into(),
                        ttl.to_string(),
                        "--reset".into(),
                        reset.into(),
                        "--json".into(),
                    ]);
                    let needs = string_array(&args, "needs");
                    if !needs.is_empty() {
                        cli_args.extend(["--needs".into(), needs.join(",")]);
                    }
                }
                "release" => {
                    let phone = args
                        .get("phone")
                        .and_then(Value::as_str)
                        .ok_or_else(|| "`pool release` requires `phone`".to_string())?;
                    let reset = args.get("reset").and_then(Value::as_str).unwrap_or("auto");
                    cli_args.extend([
                        "release".into(),
                        phone.into(),
                        "--reset".into(),
                        reset.into(),
                    ]);
                }
                "down" => {
                    cli_args.push("down".into());
                    if args.get("delete").and_then(Value::as_bool).unwrap_or(false) {
                        cli_args.push("--delete".into());
                    }
                }
                "ksm" => {
                    let mode = args.get("mode").and_then(Value::as_str).unwrap_or("status");
                    cli_args.extend(["ksm".into(), mode.into()]);
                }
                other => return Err(format!("unsupported pool action `{other}`")),
            }

            let cmd_fut = async {
                let out = tokio::time::timeout(
                    Duration::from_secs(120),
                    Command::new(bin)
                        .args(&cli_args)
                        .kill_on_drop(true)
                        .output(),
                )
                .await
                .map_err(|_| format!("`{bin} {}` timed out", cli_args.join(" ")))?
                .map_err(|e| format!("failed to spawn `{bin}`: {e}"))?;

                if !out.status.success() {
                    return Err(format!(
                        "`{bin} {}` failed: {}",
                        cli_args.join(" "),
                        String::from_utf8_lossy(&out.stderr).trim()
                    ));
                }
                Ok(ToolOutput::text(
                    String::from_utf8_lossy(&out.stdout).into_owned(),
                ))
            };

            if let Some(ref p) = cold_boot_permit {
                tokio::select! {
                    biased;
                    _ = p.wait_remote_lock_lost() => Err(format!(
                        "phase violation: remote cold_boot lock lost on `{}` during `iosmux_pool up`",
                        p.host
                    )),
                    out = cmd_fut => out,
                }
            } else {
                cmd_fut.await
            }
        }
        .await;

        if let Some(p) = cold_boot_permit {
            let _ = p.release().await;
        }
        res
    }

    pub(crate) async fn build_tool(&self, args: Value) -> Result<ToolOutput, String> {
        let host = args
            .get("host")
            .and_then(Value::as_str)
            .ok_or_else(|| "`iosmux_build` requires `host`".to_string())?;
        let cmd = args
            .get("cmd")
            .and_then(Value::as_str)
            .ok_or_else(|| "`iosmux_build` requires `cmd`".to_string())?;
        let skip_sim_shutdown = args
            .get("skip_sim_shutdown")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let host_cfg = self
            .config
            .hosts
            .get(host)
            .cloned()
            .ok_or_else(|| format!("host `{host}` not found in config"))?;

        let lock_timeout_secs = args
            .get("lock_timeout_secs")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| host_cfg.effective_lock_timeout_secs())
            .clamp(1, 3600);
        let build_timeout_secs = args
            .get("timeout_secs")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| host_cfg.effective_build_timeout_secs())
            .clamp(1, 7200);

        let guard = self.phase_manager.guard_for(host);
        let permit = guard
            .acquire_build_for_op("mcp:build", Duration::from_secs(lock_timeout_secs))
            .await
            .map_err(|e| e.to_string())?;
        let res = async {
            if permit.is_remote_lock_lost() {
                return Err(format!(
                    "phase violation: remote build lock lost on `{host}` before starting build"
                ));
            }
            let build_fut = async {
                if host_cfg.min_free_disk_gb > 0
                    && let Ok(disk_out) = iosmux_driver_sim::run_host_shell_with_timeout_secs(
                        &host_cfg,
                        iosmux_core::POSIX_DISK_PROBE_SHELL,
                        15,
                    )
                    .await
                    && let Some(disk) = iosmux_core::parse_df_disk_probe(&disk_out)
                {
                    let gate = iosmux_core::evaluate_disk_gate(&disk, host_cfg.min_free_disk_gb);
                    if !gate.allowed {
                        return Err(format!(
                            "build on `{host}` blocked by host disk headroom gate: {}",
                            gate.reason
                        ));
                    }
                }
                if host_cfg.enforce_two_phase && !skip_sim_shutdown {
                    iosmux_driver_sim::shutdown_all_simulators(&host_cfg)
                        .await
                        .map_err(|e| e.to_string())?;
                }

                let jobs = host_cfg.build_jobs;
                let wrapped =
                    format!("export IOSMUX_BUILD_JOBS={jobs} XCODEBUILD_JOBS={jobs}; {cmd}");
                let output = iosmux_driver_sim::run_host_shell_with_timeout_secs(
                    &host_cfg,
                    &wrapped,
                    build_timeout_secs,
                )
                .await
                .map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(&json!({
                    "ok": true,
                    "host": host,
                    "build_jobs": jobs,
                    "build_timeout_secs": build_timeout_secs,
                    "output": output,
                })))
            };
            tokio::select! {
                biased;
                _ = permit.wait_remote_lock_lost() => Err(format!(
                    "phase violation: remote build lock lost on `{host}` during build"
                )),
                out = build_fut => out,
            }
        }
        .await;
        let _ = permit.release().await;
        res
    }

    pub(crate) async fn saved_tool(&self, args: Value) -> Result<ToolOutput, String> {
        let action = args
            .get("action")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                "`iosmux_saved` requires `action` (list|save|restore|delete|device_list|device_prune)".to_string()
            })?;
        let x86_cfg: iosmux_core::DeviceConfig = self
            .config
            .devices
            .iter()
            .find(|d| d.driver == "x86sim")
            .cloned()
            .unwrap_or_else(|| {
                serde_json::from_value(json!({
                    "id": "x86sim",
                    "driver": "x86sim",
                    "binary": "x86sim",
                }))
                .expect("default x86sim DeviceConfig")
            });
        let x86 = iosmux_driver_x86sim::X86SimDriver::new(x86_cfg);
        match action {
            "list" => {
                let sizes = args.get("sizes").and_then(Value::as_bool).unwrap_or(true);
                let items = x86.saved_list(sizes).await.map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(&json!({ "saved": items })))
            }
            "save" => {
                let name = args
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "`saved save` requires `name`".to_string())?;
                let phone = args
                    .get("phone")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "`saved save` requires `phone`".to_string())?;
                let force = args.get("force").and_then(Value::as_bool).unwrap_or(false);
                let val = x86
                    .saved_save(phone, name, force)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(&val))
            }
            "restore" => {
                let name = args
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "`saved restore` requires `name`".to_string())?;
                let phone = args
                    .get("phone")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "`saved restore` requires `phone`".to_string())?;
                let force = args.get("force").and_then(Value::as_bool).unwrap_or(false);
                let val = x86
                    .saved_restore(name, phone, force)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(&val))
            }
            "delete" => {
                let name = args
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "`saved delete` requires `name`".to_string())?;
                let val = x86.saved_delete(name).await.map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(&val))
            }
            "device_list" => {
                let val = x86.device_list().await.map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(&val))
            }
            "device_prune" => {
                let dry_run = args.get("dry_run").and_then(Value::as_bool).unwrap_or(true);
                let val = x86.device_prune(dry_run).await.map_err(|e| e.to_string())?;
                Ok(ToolOutput::json_val(&val))
            }
            other => Err(format!("unsupported saved action `{other}`")),
        }
    }
}
