pub mod simfb;

use std::cmp::Ordering;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime};

use async_trait::async_trait;
use chrono::Utc;
use iosmux_core::{
    A11ySettings, AppArtifact, Appearance, AxAuditReport, AxNode, AxSnapshot, AxSource,
    BiometricAction, BiometricKind, DeviceConfig, DeviceKind, DeviceOrientation,
    DriverCapabilities, DynamicTypeSize, FpsProfileReport, FrameMeta, HardwareAction, HealthReport,
    HealthStatus, InstalledApp, IosDriver, IosmuxError, KeyAction, LaunchOptions, LocationSpec,
    NetworkAction, PoolLease, PrivacyAction, RecordAction, RecoverResult, RectF32, Result,
    RgbFrame, SavedStateInfo, ScrollDir, SensorAction, SettleResult, StatusBarSpec, TapTarget,
    X86SimFidelity, X86SimParkMode, X86SimVersion, audit_ax_snapshot,
    detect_x86sim_version_with_env, should_disable_shared_jitcache_autosave,
};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

/// Process-isolated adapter for Linux x86_64 VM-less `x86sim` iOS 27.x Simulators
/// (ARM64->x86_64 AOT binary translation + Darling userns + Metal-to-Vulkan `mtlvk`).
///
/// Communicates strictly over external CLI/IPC and out-of-process SHM so `iosmux`
/// stays 100% MIT-licensed without statically linking GPL-3.0 code.
/// Upstream `x86sim`: https://github.com/x86sim/x86sim
pub struct X86SimDriver {
    cfg: DeviceConfig,
    resolved_bin: OnceLock<String>,
    detected_version: OnceLock<Option<X86SimVersion>>,
}

#[derive(Debug, Clone)]
struct PhoneRuntimeInfo {
    state: String,
    uptime_secs: Option<u64>,
}

impl X86SimDriver {
    pub fn new(cfg: DeviceConfig) -> Self {
        Self {
            cfg,
            resolved_bin: OnceLock::new(),
            detected_version: OnceLock::new(),
        }
    }

    fn configured_bin(&self) -> &str {
        self.cfg.binary.as_deref().unwrap_or("x86sim")
    }

    fn bin(&self) -> &str {
        self.resolved_bin
            .get_or_init(|| resolve_preferred_x86sim_binary(self.cfg.binary.as_deref()))
    }

    /// Detect the installed `x86sim` version via `<bin> --version` (cached once per driver).
    pub fn detected_version(&self) -> Option<&X86SimVersion> {
        self.detected_version
            .get_or_init(|| {
                let bin = self.bin();
                let mut extra_env: Vec<(&str, std::ffi::OsString)> = Vec::new();
                if let Some(ctx) = raw_launcher_context(Path::new(bin)) {
                    if std::env::var_os("X86SIM_ROOT").is_none() {
                        extra_env.push(("X86SIM_ROOT", ctx.x86sim_root.into_os_string()));
                    }
                    if std::env::var_os("X86SIM_APP").is_none() {
                        extra_env.push(("X86SIM_APP", ctx.app_version_dir.into_os_string()));
                    }
                    if std::env::var_os("X86SIM_VERSION").is_none() {
                        extra_env.push(("X86SIM_VERSION", ctx.version.into()));
                    }
                }
                let env_refs: Vec<(&str, &std::ffi::OsStr)> =
                    extra_env.iter().map(|(k, v)| (*k, v.as_os_str())).collect();
                detect_x86sim_version_with_env(bin, &env_refs)
            })
            .as_ref()
    }

    fn phone_name(&self) -> Option<&str> {
        self.cfg.udid.as_deref().filter(|s| !s.is_empty())
    }

    fn command_timeout(&self) -> Duration {
        Duration::from_secs(self.cfg.timeout_secs.max(10))
    }

    fn pool_name<'a>(&'a self, override_pool: Option<&'a str>) -> &'a str {
        override_pool
            .filter(|s| !s.trim().is_empty())
            .or(self
                .cfg
                .x86sim_pool
                .as_deref()
                .filter(|s| !s.trim().is_empty()))
            .unwrap_or("pool")
    }

    /// Build Linux x86_64 performance tuning env vars for a given detected `x86sim` version.
    pub fn tuned_env_pairs_for_version(
        &self,
        detected_version: Option<&X86SimVersion>,
    ) -> Vec<(&'static str, String)> {
        let mut pairs = vec![
            (
                "SIMFB_MAX_INFLIGHT",
                self.cfg.simfb_max_inflight.max(1).to_string(),
            ),
            ("DARLING_RPC_SPIN", self.cfg.darling_rpc_spin.to_string()),
            (
                "SIMFB_SURFACE_LOCK",
                if self.cfg.simfb_surface_lock {
                    "1"
                } else {
                    "0"
                }
                .to_string(),
            ),
            (
                "SIMFB_COPY_THREADS",
                self.cfg.simfb_copy_threads.max(1).to_string(),
            ),
            ("X86SIM_IO_BOOT_MAX", self.cfg.io_boot_max.clone()),
            ("X86SIM_IO_TEST_MAX", self.cfg.io_boot_max.clone()),
        ];
        if self.cfg.ignore_load_limit {
            pairs.push(("X86SIM_MAX_LOAD", "0".to_string()));
        }
        if should_disable_shared_jitcache_autosave(
            self.cfg.disable_shared_jitcache_autosave,
            detected_version,
        ) {
            // Version-aware guard for `x86sim < 0.19.1` (or unparseable / explicit `true`):
            // prevents cross-PID-namespace `.tmp.<getpid()>` shared JIT/AOT cache corruption
            // (`x86sim/x86sim#843`, fixed upstream in `v0.19.1` via `#844` + `dynarmic#19` / `#851`)
            // while keeping read-only `.aot`/`.bin` cache loads fast.
            pairs.push(("X86SIM_A64_JITCACHE_AUTOSAVE", "0".to_string()));
            pairs.push(("X86SIM_A64_AOT_LIVE", "0".to_string()));
        }
        pairs
    }

    /// Build Linux x86_64 performance tuning env vars (Polaris/RDNA Vulkan + Darling RPC + I/O cap).
    pub fn tuned_env_pairs(&self) -> Vec<(&'static str, String)> {
        let version = if self.cfg.disable_shared_jitcache_autosave.is_some() {
            None
        } else {
            self.detected_version()
        };
        self.tuned_env_pairs_for_version(version)
    }

    async fn run_cli_raw(
        &self,
        args: &[&str],
        timeout: Duration,
        stdin_bytes: Option<&[u8]>,
        cmd_desc: &str,
    ) -> Result<Output> {
        let bin = self.bin();
        let mut cmd = Command::new(bin);
        cmd.args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(if stdin_bytes.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .kill_on_drop(true);
        if let Some(ctx) = raw_launcher_context(Path::new(bin)) {
            // Upstream x86sim >= 0.19.0 (#812) auto-discovers its data dir from payload copies,
            // but we retain X86SIM_ROOT / X86SIM_APP / X86SIM_VERSION / X86SIM_SCRATCH fallbacks
            // for < 0.19.0 compatibility and consistent AppRun parity.
            if std::env::var_os("X86SIM_ROOT").is_none() {
                cmd.env("X86SIM_ROOT", &ctx.x86sim_root);
            }
            if std::env::var_os("X86SIM_APP").is_none() {
                cmd.env("X86SIM_APP", &ctx.app_version_dir);
            }
            if std::env::var_os("X86SIM_VERSION").is_none() {
                cmd.env("X86SIM_VERSION", &ctx.version);
            }
            if std::env::var_os("X86SIM_SCRATCH").is_none()
                && let Some(scratch) = default_x86sim_scratch_dir()
            {
                cmd.env("X86SIM_SCRATCH", scratch);
            }
            if ctx.app_bin_dir.is_dir()
                && let Some(new_path) = prepend_dir_to_path(&ctx.app_bin_dir)
            {
                cmd.env("PATH", new_path);
            }
        }
        for (k, v) in self.tuned_env_pairs() {
            if matches!(k, "X86SIM_A64_JITCACHE_AUTOSAVE" | "X86SIM_A64_AOT_LIVE")
                && std::env::var_os(k).is_some()
            {
                continue;
            }
            cmd.env(k, v);
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| IosmuxError::spawn_failed(self.bin(), e))?;

        let fut = async {
            if let Some(bytes) = stdin_bytes
                && let Some(mut stdin) = child.stdin.take()
            {
                if let Err(e) = stdin.write_all(bytes).await
                    && e.kind() != std::io::ErrorKind::BrokenPipe
                {
                    return Err(e);
                }
                if let Err(e) = stdin.shutdown().await
                    && e.kind() != std::io::ErrorKind::BrokenPipe
                {
                    return Err(e);
                }
            }
            child.wait_with_output().await
        };

        let out =
            tokio::time::timeout(timeout, fut)
                .await
                .map_err(|_| IosmuxError::Timeout {
                    cmd: cmd_desc.to_string(),
                    timeout_secs: timeout.as_secs(),
                })??;
        Ok(out)
    }

    async fn run_cli_with_timeout(&self, args: &[&str], timeout: Duration) -> Result<String> {
        let cmd_desc = format!("{} {}", self.bin(), args.join(" "));
        let out = self.run_cli_raw(args, timeout, None, &cmd_desc).await?;
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(IosmuxError::command_failed_with_output(
                cmd_desc, out.status, &stdout, &stderr,
            ));
        }
        Ok(stdout)
    }

    async fn run_cli(&self, args: &[&str]) -> Result<String> {
        self.run_cli_with_timeout(args, self.command_timeout())
            .await
    }

    async fn run_phone_cli_with_timeout(&self, args: &[&str], timeout: Duration) -> Result<String> {
        let mut full: Vec<&str> = Vec::with_capacity(args.len() + 2);
        if let Some(p) = self.phone_name() {
            full.push("--phone");
            full.push(p);
        }
        full.extend_from_slice(args);
        self.run_cli_with_timeout(&full, timeout).await
    }

    async fn run_phone_cli_stdin(&self, args: &[&str], stdin_bytes: &[u8]) -> Result<String> {
        let mut full: Vec<&str> = Vec::with_capacity(args.len() + 2);
        if let Some(p) = self.phone_name() {
            full.push("--phone");
            full.push(p);
        }
        full.extend_from_slice(args);
        let cmd_desc = format!("{} {}", self.bin(), full.join(" "));
        let out = self
            .run_cli_raw(&full, self.command_timeout(), Some(stdin_bytes), &cmd_desc)
            .await?;
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(IosmuxError::command_failed_with_output(
                cmd_desc, out.status, &stdout, &stderr,
            ));
        }
        Ok(stdout)
    }

    async fn run_phone_cli(&self, args: &[&str]) -> Result<String> {
        self.run_phone_cli_with_timeout(args, self.command_timeout())
            .await
    }

    /// Execute a CLI command and parse stdout JSON even if the command exits non-zero
    /// (for example `x86sim check --json --no-aot` exits 1 when a host check fails while
    /// still emitting full structured JSON including device states).
    pub async fn run_cli_json_tolerant(&self, args: &[&str]) -> Result<Value> {
        let cmd_desc = format!("{} {}", self.bin(), args.join(" "));
        let out = self
            .run_cli_raw(args, self.command_timeout(), None, &cmd_desc)
            .await?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        match parse_json_tolerant(&stdout, &cmd_desc) {
            Ok(val) => Ok(val),
            Err(parse_err) => {
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    Err(IosmuxError::command_failed_with_output(
                        cmd_desc, out.status, &stdout, &stderr,
                    ))
                } else {
                    Err(parse_err)
                }
            }
        }
    }

    async fn query_phone_info(&self) -> Option<PhoneRuntimeInfo> {
        let parsed = self
            .run_cli_json_tolerant(&["check", "--json", "--no-aot"])
            .await
            .ok()?;
        extract_phone_runtime_info(&parsed, self.phone_name())
    }

    async fn query_phone_state(&self) -> Option<String> {
        self.query_phone_info().await.map(|i| i.state)
    }

    // -------------------------------------------------------------------------
    // Pool management helpers (public async methods for CLI / MCP)
    // -------------------------------------------------------------------------

    /// Query `x86sim pool status --pool <pool> --json`.
    pub async fn pool_status(&self, pool: Option<&str>) -> Result<Value> {
        let pool_name = self.pool_name(pool);
        match self
            .run_cli_json_tolerant(&["pool", "status", "--pool", pool_name, "--json"])
            .await
        {
            Ok(v) => Ok(v),
            Err(_) => {
                let raw = self
                    .run_cli(&["pool", "status", "--pool", pool_name])
                    .await?;
                Ok(json!({ "pool": pool_name, "raw": raw.trim() }))
            }
        }
    }

    /// Bring up a pool of `count` devices (`x86sim pool up`).
    pub async fn pool_up(
        &self,
        count: usize,
        preset: Option<&str>,
        pool: Option<&str>,
        freeze: bool,
    ) -> Result<String> {
        let pool_name = self.pool_name(pool);
        let count_str = count.max(1).to_string();
        let freeze_str = if freeze { "on" } else { "off" };
        let mut args: Vec<&str> = vec![
            "pool", "up", &count_str, "--pool", pool_name, "--freeze", freeze_str,
        ];
        if let Some(p) = preset.filter(|s| !s.trim().is_empty()) {
            args.push("--preset");
            args.push(p);
        }
        let timeout = self.command_timeout().max(Duration::from_secs(300));
        self.run_cli_with_timeout(&args, timeout).await
    }

    /// Checkout a phone lease from a pool (`x86sim pool take`).
    pub async fn pool_take(
        &self,
        pool: Option<&str>,
        ttl_secs: u64,
        reset: Option<&str>,
        needs: &[String],
    ) -> Result<PoolLease> {
        let pool_name = self.pool_name(pool);
        let ttl_str = ttl_secs.max(60).to_string();
        let effective_needs: &[String] = if needs.is_empty() {
            &self.cfg.x86sim_pool_needs
        } else {
            needs
        };
        let needs_joined = effective_needs.join(",");
        let mut args: Vec<&str> = vec![
            "pool", "take", "--pool", pool_name, "--ttl", &ttl_str, "--json",
        ];
        if let Some(r) = reset.filter(|s| !s.trim().is_empty()) {
            args.push("--reset");
            args.push(r);
        }
        if !needs_joined.is_empty() {
            args.push("--needs");
            args.push(&needs_joined);
        }
        let raw = self.run_cli(&args).await?;
        let phone = if let Ok(v) = parse_json_tolerant(&raw, "x86sim pool take") {
            v.get("name")
                .or_else(|| v.get("phone"))
                .or_else(|| v.get("id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
        } else {
            None
        }
        .or_else(|| {
            raw.lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .map(ToString::to_string)
        })
        .ok_or_else(|| IosmuxError::Parse {
            context: "x86sim pool take".into(),
            detail: "pool take returned empty phone name".into(),
        })?;

        Ok(PoolLease {
            pool: pool_name.to_string(),
            phone,
            ttl_secs: ttl_secs.max(60),
            frozen: false,
        })
    }

    /// Return a leased phone to the pool (`x86sim pool release`).
    pub async fn pool_release(
        &self,
        phone: &str,
        pool: Option<&str>,
        reset: Option<&str>,
    ) -> Result<String> {
        let pool_name = self.pool_name(pool);
        let mut args: Vec<&str> = vec!["pool", "release", phone, "--pool", pool_name];
        if let Some(r) = reset.filter(|s| !s.trim().is_empty()) {
            args.push("--reset");
            args.push(r);
        }
        self.run_cli(&args).await
    }

    /// Stop (and optionally delete) all phones in a pool (`x86sim pool down`).
    pub async fn pool_down(&self, pool: Option<&str>, delete: bool) -> Result<String> {
        let pool_name = self.pool_name(pool);
        let mut args: Vec<&str> = vec!["pool", "down", "--pool", pool_name];
        if delete {
            args.push("--delete");
        }
        self.run_cli(&args).await
    }

    /// Query or toggle Kernel Same-page Merging for pools (`x86sim pool ksm [mode]`).
    pub async fn pool_ksm(&self, mode: Option<&str>) -> Result<String> {
        let mut args: Vec<&str> = vec!["pool", "ksm"];
        if let Some(m) = mode.filter(|s| !s.trim().is_empty()) {
            args.push(m);
        }
        self.run_cli(&args).await
    }

    // -------------------------------------------------------------------------
    // Reflink Saved States (`x86sim saved`) & Device Provisioning (`x86sim device`)
    // -------------------------------------------------------------------------

    /// List saved reflink device states (`x86sim saved list --json`).
    pub async fn saved_list(&self, include_sizes: bool) -> Result<Vec<SavedStateInfo>> {
        let mut args: Vec<&str> = vec!["saved", "list", "--json"];
        if include_sizes {
            args.push("--sizes");
        }
        let val = self.run_cli_json_tolerant(&args).await?;
        Ok(parse_x86sim_saved_list(&val))
    }

    /// Save a stopped phone's state as a named reflink snapshot (`x86sim saved save`).
    pub async fn saved_save(&self, phone: &str, name: &str, replace: bool) -> Result<Value> {
        let mut args: Vec<&str> = vec!["saved", "save", phone, name];
        if replace {
            args.push("--replace");
        }
        let timeout = self.command_timeout().max(Duration::from_secs(180));
        let raw = self.run_cli_with_timeout(&args, timeout).await?;
        Ok(
            parse_json_tolerant(&raw, "x86sim saved save").unwrap_or_else(
                |_| json!({ "ok": true, "phone": phone, "saved": name, "raw": raw.trim() }),
            ),
        )
    }

    /// Restore a saved snapshot into a new phone (`x86sim saved restore`).
    pub async fn saved_restore(
        &self,
        saved_name: &str,
        new_phone: &str,
        replace: bool,
    ) -> Result<Value> {
        let mut args: Vec<&str> = vec!["saved", "restore", saved_name, new_phone];
        if replace {
            args.push("--replace");
        }
        let timeout = self.command_timeout().max(Duration::from_secs(180));
        let raw = self.run_cli_with_timeout(&args, timeout).await?;
        Ok(parse_json_tolerant(&raw, "x86sim saved restore")
            .unwrap_or_else(|_| json!({ "ok": true, "saved": saved_name, "phone": new_phone, "raw": raw.trim() })))
    }

    /// Delete a saved reflink snapshot (`x86sim saved delete`).
    pub async fn saved_delete(&self, name: &str) -> Result<Value> {
        let raw = self.run_cli(&["saved", "delete", name]).await?;
        Ok(json!({ "ok": true, "deleted": name, "raw": raw.trim() }))
    }

    /// List all provisioned `x86sim` devices (`x86sim device list --json`).
    pub async fn device_list(&self) -> Result<Value> {
        self.run_cli_json_tolerant(&["device", "list", "--json"])
            .await
    }

    /// List available ARM64 device models (`x86sim device models`).
    pub async fn device_models(&self) -> Result<Value> {
        let raw = self.run_cli(&["device", "models"]).await?;
        let models: Vec<String> = raw
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        Ok(json!({ "count": models.len(), "models": models }))
    }

    /// Provision a new `x86sim` device (`x86sim device create`).
    pub async fn device_create(&self, name: &str, model: Option<&str>) -> Result<Value> {
        let mut args: Vec<&str> = vec!["device", "create"];
        if let Some(m) = model.filter(|s| !s.trim().is_empty()) {
            args.extend(["--model", m]);
        }
        args.push(name);
        let timeout = self.command_timeout().max(Duration::from_secs(180));
        let raw = self.run_cli_with_timeout(&args, timeout).await?;
        Ok(json!({ "ok": true, "name": name, "model": model, "path": raw.trim() }))
    }

    /// Delete an `x86sim` device (`x86sim device delete`).
    pub async fn device_delete(&self, name: &str, stop_first: bool) -> Result<Value> {
        let mut args: Vec<&str> = vec!["device", "delete", name, "--json"];
        if stop_first {
            args.push("--stop");
        }
        let raw = self.run_cli(&args).await?;
        Ok(parse_json_tolerant(&raw, "x86sim device delete")
            .unwrap_or_else(|_| json!({ "ok": true, "deleted": name, "raw": raw.trim() })))
    }

    /// Prune orphaned `x86sim` LaunchAngels/workdirs/sockets (`x86sim device prune`).
    pub async fn device_prune(&self, dry_run: bool) -> Result<Value> {
        let mut args: Vec<&str> = vec!["device", "prune", "--json"];
        if dry_run {
            args.push("--dry-run");
        }
        let raw = self.run_cli(&args).await?;
        Ok(parse_json_tolerant(&raw, "x86sim device prune")
            .unwrap_or_else(|_| json!({ "ok": true, "dry_run": dry_run, "raw": raw.trim() })))
    }

    /// List available Apple 27.x / 26.x simulator runtimes (`ios`, `watchos`, `xros`, `tvos`, `all`).
    pub async fn runtime_list(&self, platform: Option<&str>) -> Result<Value> {
        let plat = platform.filter(|s| !s.trim().is_empty()).unwrap_or("all");
        let raw = self.run_cli(&["runtime", "list", plat, "--json"]).await?;
        Ok(parse_json_tolerant(&raw, "x86sim runtime list")
            .unwrap_or_else(|_| json!({ "platform": plat, "raw": raw.trim() })))
    }

    /// Download and extract an Apple simulator runtime build without a Mac or Apple ID (`x86sim runtime fetch <BUILD>`).
    pub async fn runtime_fetch(&self, build: &str) -> Result<Value> {
        let timeout = Duration::from_secs(3600);
        let raw = self
            .run_cli_with_timeout(&["runtime", "fetch", build], timeout)
            .await?;
        Ok(json!({ "ok": true, "build": build, "raw": raw.trim() }))
    }

    /// Pair an Apple Watch simulator with an iPhone simulator (`x86sim pair <WATCH> <PHONE>`).
    pub async fn pair_watch(&self, watch: &str, phone: &str) -> Result<Value> {
        let raw = self.run_cli(&["pair", watch, phone]).await?;
        Ok(json!({ "ok": true, "watch": watch, "phone": phone, "raw": raw.trim() }))
    }
}

/// Infer the specific `DeviceKind` for an `x86sim` device from its OS/model strings.
pub fn classify_x86sim_device_kind(os_or_platform: &str, model: &str) -> DeviceKind {
    let os_l = os_or_platform.to_ascii_lowercase();
    let model_l = model.to_ascii_lowercase();
    if os_l.contains("watch") || model_l.contains("watch") {
        DeviceKind::X86SimWatch
    } else if os_l.contains("vision") || os_l.contains("xros") || model_l.contains("vision") {
        DeviceKind::X86SimVision
    } else if os_l.contains("tvos") || model_l.contains("apple tv") {
        DeviceKind::X86SimTv
    } else if model_l.contains("duo") || model_l.contains("fold") {
        DeviceKind::X86SimDuo
    } else {
        DeviceKind::X86Sim
    }
}

#[async_trait]
impl IosDriver for X86SimDriver {
    fn id(&self) -> &str {
        &self.cfg.id
    }

    fn kind(&self) -> DeviceKind {
        self.cfg.kind
    }

    fn capabilities(&self) -> DriverCapabilities {
        DriverCapabilities {
            supports_source_build: false,
            supports_arm64_ipa: true, // x86sim converts decrypted ARM64 .ipa -> simulator .app
            supports_simulator_app: true,
            native_ax_tree: true,
            instant_appearance: true,
            deterministic_status_bar: true,
            fast_resume: true,
            split_view: false,
            zero_wda: true,
        }
    }

    async fn health_check(&self) -> Result<HealthReport> {
        let binary_detail = format_binary_detail(self.bin());
        let parsed = match self
            .run_cli_json_tolerant(&["check", "--json", "--no-aot"])
            .await
        {
            Ok(v) => v,
            Err(err) => {
                return Ok(HealthReport {
                    device_id: self.cfg.id.clone(),
                    kind: self.cfg.kind,
                    status: HealthStatus::Unavailable,
                    summary: format!(
                        "`{}` not found or check failed (Linux x86_64 VM-less iOS 27.x lane)",
                        self.bin()
                    ),
                    details: vec![
                        binary_detail,
                        err.to_string(),
                        "install: https://github.com/x86sim/x86sim".into(),
                    ],
                    checked_at: Utc::now(),
                });
            }
        };

        let ready = parsed
            .get("ready")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let udmabuf_rw = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/udmabuf")
            .is_ok();

        let detected_ver = self.detected_version();
        let jitcache_guard_on = should_disable_shared_jitcache_autosave(
            self.cfg.disable_shared_jitcache_autosave,
            detected_ver,
        );
        let jitcache_guard_label = match (self.cfg.disable_shared_jitcache_autosave, detected_ver) {
            (Some(true), _) => "on (explicit)".to_string(),
            (Some(false), _) => "off (explicit)".to_string(),
            (None, Some(v)) if !jitcache_guard_on => format!("off (auto, x86sim {v} >= 0.19.1)"),
            (None, Some(v)) => format!("on (auto, x86sim {v} < 0.19.1)"),
            (None, None) => "on (auto, version unknown)".to_string(),
        };

        let mut details = vec![
            "mode=process-isolated CLI + zero-copy SIMFB SHM (MIT-clean)".into(),
            binary_detail,
            format!(
                "x86sim_version={}, jitcache_autosave_guard={jitcache_guard_label}",
                detected_ver
                    .map(ToString::to_string)
                    .unwrap_or_else(|| "unknown".into()),
            ),
            format!(
                "tuning=fidelity:{:?}, park:{:?}, inflight:{}, rpc_spin:{}, io_boot:{}, max_uptime:{}s, darling_max_mem:{}MiB, udmabuf_rw:{}",
                self.cfg.fidelity,
                self.cfg.park_mode,
                self.cfg.simfb_max_inflight,
                self.cfg.darling_rpc_spin,
                self.cfg.io_boot_max,
                self.cfg.max_uptime_secs,
                self.cfg.darling_max_mem_mb,
                udmabuf_rw,
            ),
        ];

        // Host-density inspection via `x86sim limits --json` (falling back to embedded `check.limits`).
        let limits_json = match self.run_cli_json_tolerant(&["limits", "--json"]).await {
            Ok(v) => Some(v),
            Err(_) => parsed.get("limits").cloned(),
        };
        if let Some(lim) = limits_json.as_ref() {
            let devices = lim
                .pointer("/usage/devices")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let mem_avail = lim
                .pointer("/usage/mem_available_mb")
                .and_then(Value::as_u64);
            let device_swap = lim.pointer("/limits/device_swap").and_then(Value::as_bool);
            let swap_why = lim
                .pointer("/limits/device_swap_why")
                .and_then(Value::as_str)
                .unwrap_or("");
            let can_boot = lim.get("can_boot").and_then(Value::as_bool);

            let mut parts = vec![format!("devices={devices}")];
            if let Some(mb) = mem_avail {
                parts.push(format!("mem_available_mb={mb}"));
            }
            if let Some(sw) = device_swap {
                if swap_why.is_empty() {
                    parts.push(format!("device_swap={sw}"));
                } else {
                    parts.push(format!("device_swap={sw} ({swap_why})"));
                }
            }
            if let Some(cb) = can_boot {
                if !cb
                    && let Some(reasons) = lim.get("reasons").and_then(Value::as_array)
                    && !reasons.is_empty()
                {
                    let rs: Vec<&str> = reasons.iter().filter_map(Value::as_str).collect();
                    parts.push(format!("can_boot=false ({})", rs.join("; ")));
                } else {
                    parts.push(format!("can_boot={cb}"));
                }
            }
            details.push(format!("host_density={}", parts.join(", ")));
        }

        // Inspect `/run/user/<uid>/x86sim*/mtlvk*.state` for udmabuf / mirrored buffer metrics.
        for mtlvk in inspect_mtlvk_state_files() {
            details.push(mtlvk);
        }

        if let Some(checks) = parsed.get("checks").and_then(Value::as_array) {
            for c in checks {
                let name = c.get("name").and_then(Value::as_str).unwrap_or("");
                let level = c.get("level").and_then(Value::as_str).unwrap_or("ok");
                let detail = c.get("detail").and_then(Value::as_str).unwrap_or("");
                if matches!(
                    name,
                    "GPU for phones" | "GPU buffers (AMD)" | "Darling" | "Apple's simulator parts"
                ) && !detail.is_empty()
                {
                    details.push(format!("{name}={detail}"));
                } else if !matches!(level, "ok" | "info" | "warn") && !detail.is_empty() {
                    details.push(format!("check_fail[{name}]={detail}"));
                }
            }
        }

        let target_phone = self.phone_name();
        let matched = find_matched_phone(&parsed, target_phone);
        let runtime_info = extract_phone_runtime_info(&parsed, target_phone);

        let (mut status, mut summary) = if let Some(p) = matched {
            let name = p.get("name").and_then(Value::as_str).unwrap_or("phone");
            let model = p.get("model").and_then(Value::as_str).unwrap_or("iPhone");
            let os = p.get("os").and_then(Value::as_str).unwrap_or("iOS 27.x");
            let state = p.get("state").and_then(Value::as_str).unwrap_or("off");
            let st = if !ready {
                HealthStatus::Degraded
            } else {
                match state.to_ascii_lowercase().as_str() {
                    "booted" | "running" | "on" => HealthStatus::Ready,
                    "off" | "paused" | "stopped" => HealthStatus::Parked,
                    _ => HealthStatus::Degraded,
                }
            };
            let suffix = if ready { "" } else { " (host check degraded)" };
            (st, format!("{name} ({model}, {os}) state={state}{suffix}"))
        } else if !ready {
            (
                HealthStatus::Degraded,
                "x86sim host checks not ready".to_string(),
            )
        } else {
            (
                HealthStatus::Parked,
                "x86sim ready (no device created yet)".to_string(),
            )
        };

        // Enforce `darlingserver` memory bloat watchdog (PSS + SwapPss via `/proc/<pid>/smaps_rollup`).
        if let Some(phone) = target_phone
            && let Some((ds_pid, mem_mb)) = inspect_darlingserver_mem_mb(phone)
        {
            let limit = self.cfg.darling_max_mem_mb;
            details.push(format!(
                "darlingserver_mem={mem_mb} MiB (limit={limit} MiB)"
            ));
            if limit > 0 && mem_mb > limit {
                details.push(format!(
                    "WARN: darlingserver memory bloat ({mem_mb} MiB > limit {limit} MiB, pid={ds_pid}); will auto-rotate on next prepare()"
                ));
                if status == HealthStatus::Ready {
                    status = HealthStatus::Degraded;
                    summary = format!(
                        "{summary}; darlingserver memory bloat ({mem_mb} MiB > {limit} MiB)"
                    );
                }
            }
        }

        // Enforce 23h `max_uptime_secs` watchdog (`x86sim#763`).
        if let Some(info) = runtime_info
            && let Some(uptime) = info.uptime_secs
        {
            details.push(format!(
                "uptime_secs={uptime} (max_uptime_secs={})",
                self.cfg.max_uptime_secs
            ));
            if self.cfg.max_uptime_secs > 0 && uptime >= self.cfg.max_uptime_secs {
                status = HealthStatus::Degraded;
                let notice = format!(
                    "rotation required: uptime {uptime}s >= max_uptime_secs {}s (x86sim#763)",
                    self.cfg.max_uptime_secs
                );
                summary = format!("{summary}; {notice}");
                details.push(notice);
            }
        }

        // Surface stale `x86sim-jetsam` mark file buildup (read-only diagnostic; pruned automatically on prepare/park).
        if let Some(phone) = self.phone_name()
            && let Some(scratch) = resolve_x86sim_scratch_dir()
        {
            let mark_count = count_jetsam_mark_files(phone, &scratch);
            if mark_count > 0 {
                details.push(format!("jetsam_mark_files={mark_count}"));
                if mark_count >= 500 {
                    details.push(format!(
                        "stale jetsam marks detected ({mark_count} files; will auto-prune on prepare/park)"
                    ));
                }
            }
        }

        // Advisory Linux kernel inotify limit check (each x86sim device consumes ~52-70 instances).
        #[cfg(target_os = "linux")]
        if let Some(max_inst) = read_linux_inotify_max_user_instances()
            && let Some(warn) = format_inotify_instance_warning(max_inst)
        {
            details.push(warn);
        }

        Ok(HealthReport {
            device_id: self.cfg.id.clone(),
            kind: self.cfg.kind,
            status,
            summary,
            details,
            checked_at: Utc::now(),
        })
    }

    async fn prepare(&self) -> Result<()> {
        let phone = self.phone_name().ok_or_else(|| {
            IosmuxError::Config(format!(
                "x86sim `{}` missing `udid` (phone name)",
                self.cfg.id
            ))
        })?;

        let info = self.query_phone_info().await;
        let mut state = info
            .as_ref()
            .map(|i| i.state.clone())
            .unwrap_or_else(|| "off".into());

        // Auto-rotate long-lived instances before upstream's 24h ceiling (`x86sim#763`).
        let needs_rotation = self.cfg.max_uptime_secs > 0
            && info
                .as_ref()
                .and_then(|i| i.uptime_secs)
                .is_some_and(|u| u >= self.cfg.max_uptime_secs);
        if needs_rotation && matches!(state.as_str(), "booted" | "running" | "on" | "paused") {
            let _ = self.run_cli(&["stop", phone]).await;
            state = "off".into();
        }

        // Auto-rotate bloated `darlingserver` instances before resuming/reusing so the next boot starts fresh.
        let needs_darling_rotation = self.cfg.darling_max_mem_mb > 0
            && matches!(
                state.as_str(),
                "booted" | "running" | "on" | "paused" | "frozen"
            )
            && inspect_darlingserver_mem_mb(phone)
                .is_some_and(|(_, mem_mb)| mem_mb > self.cfg.darling_max_mem_mb);
        if needs_darling_rotation {
            let _ = self.force_stop().await;
            state = "off".into();
        }

        match state.as_str() {
            "booted" | "running" | "on" | "paused" | "frozen" => {
                // Live-PID-aware, openat/unlinkat TOCTOU-safe stale jetsam mark GC (>120s dead marks)
                // drops stock `x86sim ctl jetsam` syscall rate by ~99% with zero downtime.
                // Fails closed if live guest PIDs cannot be enumerated from cgroup v2.
                let _ = prune_stale_jetsam_marks_for_state(phone, Duration::from_secs(120), true);
                // `x86sim check --json --no-aot` can report a cgroup-paused device as
                // `booted`/`on`. Calling `x86sim resume <phone>` is idempotent (~30ms no-op
                // if already running, ~140ms cgroup v2 thaw if paused).
                let _ = self.run_cli(&["resume", phone]).await;
                if matches!(state.as_str(), "paused" | "frozen") {
                    for delay_ms in [150u64, 250, 400, 500, 500] {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        if let Some(st) = self.query_phone_state().await
                            && matches!(st.as_str(), "booted" | "running" | "on")
                        {
                            break;
                        }
                    }
                }
                // Warm-probe SpringBoard/CoreSimulatorBridge IPC (~200ms) so follow-up
                // `launch`/`open` never races a just-thawed bridge.
                let _ = self
                    .run_phone_cli_with_timeout(&["snapshot", "--compact"], Duration::from_secs(5))
                    .await;
                return Ok(());
            }
            _ => {
                // Stopped simulator: prune all dead jetsam marks before cold boot.
                let _ = prune_stale_jetsam_marks(phone, Duration::ZERO);
                let fidelity = match self.cfg.fidelity {
                    X86SimFidelity::Fast => "fast",
                    X86SimFidelity::High => "high",
                };
                let _ = self.run_phone_cli(&["fidelity", fidelity]).await;
                if let Some(preset) = self
                    .cfg
                    .x86sim_features_preset
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let _ = self
                        .run_cli(&["aot", "--device", phone, "features", "preset", preset])
                        .await;
                }
                let start_timeout = self.command_timeout().max(Duration::from_secs(90));
                self.run_cli_with_timeout(&["start", phone, "--wait", "45"], start_timeout)
                    .await?;
                let wait_home_secs = self.cfg.timeout_secs.max(120);
                let wait_home_arg = wait_home_secs.to_string();
                let wait_timeout = Duration::from_secs(wait_home_secs + 30);
                if let Err(err) = self
                    .run_phone_cli_with_timeout(&["wait", "home", &wait_home_arg], wait_timeout)
                    .await
                {
                    // On occasional cold boots SpringBoard renders Home Screen (`seq > 0`)
                    // while its AX daemon stalls naming icons. Self-heal once via SpringBoard kickstart.
                    let msg = err.to_string();
                    if msg.contains("accessibility") || msg.contains("SpringBoard") {
                        let _ = self
                            .run_cli_with_timeout(
                                &["recover", phone, "--service", "springboard", "--wait", "45"],
                                Duration::from_secs(60),
                            )
                            .await;
                        self.run_phone_cli_with_timeout(&["wait", "home", "60"], wait_timeout)
                            .await?;
                    } else {
                        return Err(err);
                    }
                }
            }
        }

        // Apply deterministic status bar once on fresh cold boot.
        let _ = self
            .run_phone_cli(&[
                "status_bar",
                "override",
                "--time",
                "9:41",
                "--dataNetwork",
                "wifi",
                "--wifiBars",
                "3",
                "--batteryState",
                "charged",
                "--batteryLevel",
                "100",
            ])
            .await;
        Ok(())
    }

    async fn install(&self, artifact: &AppArtifact) -> Result<String> {
        match artifact {
            AppArtifact::BundleId { id } => Ok(id.clone()),
            AppArtifact::AppBundle { path } | AppArtifact::IpaFile { path } => {
                let p = path.to_string_lossy();
                let out = self.run_phone_cli(&["install", &p]).await?;
                Ok(extract_bundle_id(&out, path))
            }
            _ => Err(IosmuxError::Unsupported {
                driver: self.cfg.id.clone(),
                op: format!("install({})", artifact.describe()),
            }),
        }
    }

    async fn open(&self, bundle_id: &str) -> Result<()> {
        let launch_timeout = self.command_timeout().min(Duration::from_secs(25));
        // `--terminate-running-process` prevents FrontBoard from hanging when re-launching an
        // already-frontmost app (especially after cgroup v2 `pause`/`resume`).
        let launch_res = self
            .run_phone_cli_with_timeout(
                &["launch", "--terminate-running-process", bundle_id],
                launch_timeout,
            )
            .await;
        match launch_res {
            Ok(_) => {}
            Err(IosmuxError::Timeout { .. }) => {
                // Reset active FrontBoard scene (`terminate` + `home`), then retry; if that fails,
                // force SpringBoard recovery (`recover --service springboard`) and retry once more.
                let _ = self
                    .run_phone_cli_with_timeout(&["terminate", bundle_id], Duration::from_secs(8))
                    .await;
                let _ = self
                    .run_phone_cli_with_timeout(&["home"], Duration::from_secs(8))
                    .await;
                if self
                    .run_phone_cli_with_timeout(&["launch", bundle_id], launch_timeout)
                    .await
                    .is_err()
                {
                    if let Some(phone) = self.phone_name() {
                        let _ = self
                            .run_cli_with_timeout(
                                &["recover", phone, "--service", "springboard", "--wait", "30"],
                                Duration::from_secs(40),
                            )
                            .await;
                    }
                    self.run_phone_cli_with_timeout(&["launch", bundle_id], launch_timeout)
                        .await?;
                }
            }
            Err(IosmuxError::CommandFailed { stderr, .. })
                if stderr.contains("unknown")
                    || stderr.contains("unrecognized")
                    || stderr.contains("usage:") =>
            {
                // Fallback for older x86sim binaries without `--terminate-running-process`.
                self.run_phone_cli_with_timeout(&["launch", bundle_id], launch_timeout)
                    .await?;
            }
            Err(e) => return Err(e),
        }
        // Wait briefly for the launched app's initial UI frame so follow-up AX/tap won't race SpringBoard.
        let _ = self
            .run_phone_cli_with_timeout(&["wait", "app", "4"], Duration::from_secs(6))
            .await;
        Ok(())
    }

    async fn terminate(&self, bundle_id: &str) -> Result<()> {
        let _ = self.run_phone_cli(&["terminate", bundle_id]).await;
        Ok(())
    }

    async fn snapshot_ax(&self) -> Result<AxSnapshot> {
        let raw = self.run_phone_cli(&["snapshot", "--compact"]).await?;
        parse_x86sim_snapshot(&raw)
    }

    async fn screenshot(&self, out_path: &Path) -> Result<FrameMeta> {
        // Fast zero-subprocess path (~15ms) directly from SIMFB v1/v2/v3 SHM ring.
        let phone = self.phone_name().unwrap_or("").to_string();
        let out_buf = out_path.to_path_buf();
        if let Ok(Some(meta)) =
            tokio::task::spawn_blocking(move || simfb::capture_png(&phone, &out_buf)).await
        {
            return Ok(meta);
        }

        // Fallback to CLI screenshot + real PNG dimension inspection.
        let p = out_path.to_string_lossy();
        self.run_phone_cli(&["screenshot", &p]).await?;
        let (width, height) = image::image_dimensions(out_path).unwrap_or((0, 0));
        let bytes = std::fs::metadata(out_path).map(|m| m.len()).unwrap_or(0);
        Ok(FrameMeta {
            path: out_path.to_path_buf(),
            width,
            height,
            bytes,
            captured_at: Utc::now(),
        })
    }

    async fn screenshot_rgb(&self) -> Result<Option<RgbFrame>> {
        let phone = self.phone_name().unwrap_or("").to_string();
        let res = tokio::task::spawn_blocking(move || simfb::capture_rgb(&phone)).await;
        Ok(res.ok().flatten())
    }

    async fn tap(&self, x: f32, y: f32) -> Result<()> {
        let scale = match self.cfg.fidelity {
            X86SimFidelity::Fast => self.cfg.pixel_density.clamp(1, 2) as f32,
            X86SimFidelity::High => self.cfg.pixel_density.max(1) as f32,
        };
        let px = (x * scale).round() as i32;
        let py = (y * scale).round() as i32;
        self.run_phone_cli(&["tap", &px.to_string(), &py.to_string()])
            .await?;
        Ok(())
    }

    async fn tap_target(&self, target: &TapTarget) -> Result<()> {
        match target {
            TapTarget::Point { x, y } => self.tap(*x, *y).await,
            TapTarget::Ref { ref_id } => {
                let normalized = if !ref_id.starts_with('@')
                    && ref_id.starts_with('e')
                    && ref_id[1..].chars().all(|c| c.is_ascii_digit())
                {
                    format!("@{ref_id}")
                } else {
                    ref_id.clone()
                };
                // `--after none` avoids a redundant post-tap settle + full AX re-snapshot (~2-3s speedup).
                match self
                    .run_phone_cli(&["tap", &normalized, "--after", "none"])
                    .await
                {
                    Ok(_) => Ok(()),
                    Err(IosmuxError::CommandFailed { stderr, .. })
                        if stderr.contains("unknown")
                            || stderr.contains("unrecognized")
                            || stderr.contains("usage:") =>
                    {
                        self.run_phone_cli(&["tap", &normalized]).await?;
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            }
            TapTarget::Text { query } => {
                // Structured CSS-like selectors (`id:...`, `#...`, `role:...`, `button:...`,
                // `text~=...`) are resolved via our unified `Selector` engine on `snapshot_ax()`,
                // while plain text queries keep the single-command `x86sim tap` fast path.
                if !matches!(
                    iosmux_core::Selector::parse(query),
                    iosmux_core::Selector::Text(_)
                ) {
                    let snap = self.snapshot_ax().await?;
                    let node = snap.find_first_selector(query).ok_or_else(|| {
                        IosmuxError::CommandFailed {
                            cmd: format!("{}:tap_target", self.cfg.id),
                            stderr: format!("selector `{query}` not found in current AX tree"),
                        }
                    })?;
                    if node.occluded {
                        return Err(IosmuxError::CommandFailed {
                            cmd: format!("{}:tap_target", self.cfg.id),
                            stderr: format!(
                                "target \"{}\" is occluded by {}",
                                node.label,
                                node.under.as_deref().unwrap_or("an overlapping overlay")
                            ),
                        });
                    }
                    let (x, y) = node.tap_point();
                    return self.tap(x, y).await;
                }
                match self.run_phone_cli(&["tap", query, "--after", "none"]).await {
                    Ok(_) => Ok(()),
                    Err(IosmuxError::CommandFailed { stderr, .. })
                        if stderr.contains("unknown")
                            || stderr.contains("unrecognized")
                            || stderr.contains("usage:") =>
                    {
                        self.run_phone_cli(&["tap", query]).await?;
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            }
        }
    }

    async fn type_text(&self, text: &str, secret: bool) -> Result<()> {
        let mut stdin_args: Vec<&str> = Vec::with_capacity(4);
        if let Some(p) = self.phone_name() {
            stdin_args.push("--phone");
            stdin_args.push(p);
        }
        stdin_args.push("type");
        stdin_args.push("--stdin");

        let cmd_desc = if secret {
            format!("{} type --stdin [REDACTED]", self.bin())
        } else {
            format!("{} {}", self.bin(), stdin_args.join(" "))
        };

        let out = self
            .run_cli_raw(
                &stdin_args,
                self.command_timeout(),
                Some(text.as_bytes()),
                &cmd_desc,
            )
            .await?;

        if out.status.success() {
            return Ok(());
        }

        // Only fall back to positional `type <text>` when NOT secret!
        if !secret {
            return self.run_phone_cli(&["type", text]).await.map(|_| ());
        }

        let raw_stdout = String::from_utf8_lossy(&out.stdout);
        let raw_stderr = String::from_utf8_lossy(&out.stderr);
        let safe_stdout = if text.is_empty() {
            raw_stdout.into_owned()
        } else {
            raw_stdout.replace(text, "[REDACTED]")
        };
        let safe_stderr = if text.is_empty() {
            raw_stderr.into_owned()
        } else {
            raw_stderr.replace(text, "[REDACTED]")
        };
        Err(IosmuxError::command_failed_with_output(
            cmd_desc,
            out.status,
            &safe_stdout,
            &safe_stderr,
        ))
    }

    async fn press_key(&self, key: &KeyAction) -> Result<()> {
        match key {
            KeyAction::Home => {
                self.run_phone_cli(&["home"]).await?;
            }
            KeyAction::Back => {
                if self.run_phone_cli(&["key", "escape"]).await.is_err() {
                    self.run_phone_cli(&["swipe", "back"]).await?;
                }
            }
            KeyAction::Enter => {
                self.run_phone_cli(&["key", "return"]).await?;
            }
            KeyAction::Escape => {
                self.run_phone_cli(&["key", "escape"]).await?;
            }
            KeyAction::Delete => {
                self.run_phone_cli(&["key", "delete"]).await?;
            }
            KeyAction::Tab => {
                self.run_phone_cli(&["key", "tab"]).await?;
            }
            KeyAction::Named(k) => {
                self.run_phone_cli(&["key", k]).await?;
            }
        }
        Ok(())
    }

    async fn open_url(&self, url: &str) -> Result<()> {
        self.run_phone_cli(&["openurl", url]).await?;
        Ok(())
    }

    async fn wait_still(&self, timeout_secs: u32) -> Result<SettleResult> {
        let secs = timeout_secs.max(1);
        // Zero-subprocess fast path directly over the `SIMFB` SHM ring (~260 ms vs ~800 ms CLI).
        let phone = self.phone_name().unwrap_or("").to_string();
        if let Ok(Some(res)) =
            tokio::task::spawn_blocking(move || simfb::wait_still_shm(&phone, secs)).await
        {
            return Ok(res);
        }

        let start = Instant::now();
        let secs_str = secs.to_string();
        let cli_timeout = self
            .command_timeout()
            .max(Duration::from_secs(secs as u64 + 15));
        let raw = self
            .run_phone_cli_with_timeout(&["wait", "still", &secs_str], cli_timeout)
            .await?;
        let wall_ms = start.elapsed().as_millis() as u64;
        Ok(parse_wait_still_output(&raw, wall_ms))
    }

    async fn logs(&self, bundle_id: Option<&str>, lines: usize) -> Result<String> {
        match bundle_id.filter(|s| !s.trim().is_empty()) {
            Some(bid) => {
                let n = lines.max(1).to_string();
                self.run_phone_cli(&["logs", bid, "--lines", &n]).await
            }
            None => self.run_phone_cli(&["logs"]).await,
        }
    }

    async fn recover(&self) -> Result<RecoverResult> {
        let phone = self.phone_name().ok_or_else(|| {
            IosmuxError::Config(format!(
                "x86sim `{}` missing `udid` (phone name)",
                self.cfg.id
            ))
        })?;
        let start = Instant::now();
        let timeout = self.command_timeout().max(Duration::from_secs(135));
        let out = self
            .run_cli_with_timeout(&["recover", phone], timeout)
            .await?;
        Ok(RecoverResult {
            recovered: true,
            method: "x86sim-recover".into(),
            elapsed_ms: start.elapsed().as_millis() as u64,
            detail: out.trim().to_string(),
        })
    }

    fn stream_command(&self, port: Option<u16>) -> Result<Vec<String>> {
        let p = port.or(self.cfg.stream_port).unwrap_or(7380);
        Ok(vec![
            self.configured_bin().to_string(),
            "serve".into(),
            "--listen".into(),
            format!("127.0.0.1:{p}"),
        ])
    }

    async fn scroll(&self, dir: ScrollDir, distance_ratio: f32) -> Result<()> {
        let d = match dir {
            ScrollDir::Down => "down",
            ScrollDir::Up => "up",
            ScrollDir::Left => "left",
            ScrollDir::Right => "right",
        };
        let screens = format!("{distance_ratio:.2}");
        self.run_phone_cli(&["scroll", d, &screens]).await?;
        Ok(())
    }

    async fn set_appearance(&self, mode: Appearance) -> Result<()> {
        let m = match mode {
            Appearance::Light => "light",
            Appearance::Dark => "dark",
        };
        self.run_phone_cli(&["ui", "appearance", m]).await?;
        Ok(())
    }

    async fn park(&self) -> Result<()> {
        if let Some(phone) = self.phone_name() {
            match self.cfg.park_mode {
                X86SimParkMode::Pause => {
                    // Fallback to stop if device isn't in a pausable state
                    let paused_ok = self.run_cli(&["pause", phone]).await.is_ok();
                    if !paused_ok {
                        let _ = self.run_cli(&["stop", phone]).await;
                    }
                    let _ = prune_stale_jetsam_marks_for_state(
                        phone,
                        if paused_ok {
                            Duration::from_secs(120)
                        } else {
                            Duration::ZERO
                        },
                        paused_ok,
                    );
                }
                X86SimParkMode::Stop => {
                    let _ = self.run_cli(&["stop", phone]).await;
                    let _ = prune_stale_jetsam_marks_for_state(phone, Duration::ZERO, false);
                }
            }
        }
        Ok(())
    }

    async fn force_stop(&self) -> Result<()> {
        if let Some(phone) = self.phone_name() {
            self.run_cli(&["stop", phone]).await?;
            let _ = prune_stale_jetsam_marks_for_state(phone, Duration::ZERO, false);
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Rich Gestures & Hardware Controls
    // -------------------------------------------------------------------------

    async fn long_press(&self, target: &TapTarget, duration_ms: u64) -> Result<()> {
        let ms = duration_ms.clamp(100, 10_000).to_string();
        match target {
            TapTarget::Ref { ref_id } => {
                self.run_phone_cli(&["long-press", ref_id, "--ms", &ms, "--after", "none"])
                    .await?;
            }
            TapTarget::Text { query } => {
                self.run_phone_cli(&["long-press", query, "--ms", &ms, "--after", "none"])
                    .await?;
            }
            TapTarget::Point { x, y } => {
                let pt = format!("{x:.0},{y:.0}");
                self.run_phone_cli(&["long-press", &pt, "--ms", &ms, "--after", "none"])
                    .await?;
            }
        }
        Ok(())
    }

    async fn drag(
        &self,
        from: &TapTarget,
        to: &TapTarget,
        hold_ms: u64,
        duration_ms: u64,
    ) -> Result<()> {
        let fmt_target = |t: &TapTarget| -> String {
            match t {
                TapTarget::Ref { ref_id } => ref_id.clone(),
                TapTarget::Text { query } => query.clone(),
                TapTarget::Point { x, y } => format!("{x:.0},{y:.0}"),
            }
        };
        let f = fmt_target(from);
        let t = fmt_target(to);
        let hold = hold_ms.clamp(50, 5000).to_string();
        let dur = duration_ms.clamp(50, 5000).to_string();
        self.run_phone_cli(&["drag", &f, &t, "--hold", &hold, "--ms", &dur])
            .await?;
        Ok(())
    }

    async fn pinch(&self, cx: f32, cy: f32, r1: f32, r2: f32, duration_ms: u64) -> Result<()> {
        let scale = self.cfg.pixel_density.max(1) as f32;
        let cx_px = format!("{:.0}", cx * scale);
        let cy_px = format!("{:.0}", cy * scale);
        let r1_px = format!("{:.0}", r1 * scale);
        let r2_px = format!("{:.0}", r2 * scale);
        let dur = duration_ms.clamp(50, 5000).to_string();
        self.run_phone_cli(&["pinch", &cx_px, &cy_px, &r1_px, &r2_px, &dur])
            .await?;
        Ok(())
    }

    async fn set_value(&self, target: &TapTarget, value: &str) -> Result<()> {
        let tgt = match target {
            TapTarget::Ref { ref_id } => ref_id.clone(),
            TapTarget::Text { query } => query.clone(),
            TapTarget::Point { x, y } => format!("{x:.0},{y:.0}"),
        };
        self.run_phone_cli(&["set-value", &tgt, value]).await?;
        Ok(())
    }

    async fn fill_form(&self, fields: &[(String, String)], submit: bool) -> Result<()> {
        if fields.is_empty() {
            return Ok(());
        }
        let mut args: Vec<String> = vec!["fill".into()];
        for (k, v) in fields {
            args.push(format!("{k}={v}"));
        }
        if submit {
            args.push("--submit".into());
        }
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.run_phone_cli(&refs).await?;
        Ok(())
    }

    async fn set_orientation(&self, orientation: DeviceOrientation) -> Result<()> {
        self.run_phone_cli(&["orientation", orientation.as_sim_arg()])
            .await?;
        Ok(())
    }

    async fn hardware_action(&self, action: HardwareAction) -> Result<()> {
        match action {
            HardwareAction::Shake => {
                self.run_phone_cli(&["shake"]).await?;
            }
            HardwareAction::MemoryWarning => {
                self.run_phone_cli(&["memwarn"]).await?;
            }
            HardwareAction::AppSwitcher => {
                self.run_phone_cli(&["appswitcher"]).await?;
            }
            HardwareAction::Lock => {
                self.run_phone_cli(&["button", "lock"]).await?;
            }
            HardwareAction::Side => {
                self.run_phone_cli(&["button", "side"]).await?;
            }
            HardwareAction::VolumeUp => {
                self.run_phone_cli(&["button", "volup"]).await?;
            }
            HardwareAction::VolumeDown => {
                self.run_phone_cli(&["button", "voldown"]).await?;
            }
            HardwareAction::Siri => {
                self.run_phone_cli(&["button", "siri"]).await?;
            }
            HardwareAction::ActionButton => {
                self.run_phone_cli(&["button", "action"]).await?;
            }
            HardwareAction::Wallet => {
                self.run_phone_cli(&["button", "wallet"]).await?;
            }
            HardwareAction::Mute => {
                self.run_phone_cli(&["button", "mute"]).await?;
            }
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // iOS System Environment, Accessibility & Localization
    // -------------------------------------------------------------------------

    async fn set_content_size(&self, size: DynamicTypeSize) -> Result<()> {
        self.run_phone_cli(&["ui", "content_size", size.as_simctl_arg()])
            .await?;
        Ok(())
    }

    async fn set_a11y_settings(&self, settings: &A11ySettings) -> Result<()> {
        if let Some(v) = settings.increase_contrast {
            self.run_phone_cli(&[
                "ui",
                "increase_contrast",
                if v { "enabled" } else { "disabled" },
            ])
            .await?;
        }
        if let Some(v) = settings.reduce_transparency {
            self.run_phone_cli(&[
                "ui",
                "reduce_transparency",
                if v { "enabled" } else { "disabled" },
            ])
            .await?;
        }
        if let Some(v) = settings.reduce_motion {
            self.run_phone_cli(&[
                "ui",
                "reduce_motion",
                if v { "enabled" } else { "disabled" },
            ])
            .await?;
        }
        Ok(())
    }

    async fn set_locale(
        &self,
        language: Option<&str>,
        locale: Option<&str>,
        timezone: Option<&str>,
    ) -> Result<()> {
        if language.is_some() || locale.is_some() {
            let mut args: Vec<&str> = vec!["locale"];
            if let Some(lang) = language.filter(|s| !s.trim().is_empty()) {
                args.extend(["--language", lang]);
            }
            if let Some(loc) = locale.filter(|s| !s.trim().is_empty()) {
                args.extend(["--locale", loc]);
            }
            self.run_phone_cli(&args).await?;
        }
        if let Some(tz) = timezone.filter(|s| !s.trim().is_empty()) {
            self.run_phone_cli(&["timezone", tz]).await?;
        }
        Ok(())
    }

    async fn set_status_bar(&self, spec: &StatusBarSpec) -> Result<()> {
        if spec.clear {
            self.run_phone_cli(&["status_bar", "clear"]).await?;
            return Ok(());
        }
        let mut args: Vec<String> = vec!["status_bar".into(), "override".into()];
        if let Some(t) = &spec.time {
            args.extend(["--time".into(), t.clone()]);
        }
        if let Some(dn) = &spec.data_network {
            args.extend(["--dataNetwork".into(), dn.clone()]);
        }
        if let Some(w) = spec.wifi_bars {
            args.extend(["--wifiBars".into(), w.min(3).to_string()]);
        }
        if let Some(c) = spec.cellular_bars {
            args.extend(["--cellularBars".into(), c.min(4).to_string()]);
        }
        if let Some(bs) = &spec.battery_state {
            args.extend(["--batteryState".into(), bs.clone()]);
        }
        if let Some(bl) = spec.battery_level {
            args.extend(["--batteryLevel".into(), bl.min(100).to_string()]);
        }
        if let Some(op) = &spec.operator_name {
            args.extend(["--operatorName".into(), op.clone()]);
        }
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.run_phone_cli(&refs).await?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Security, Permissions (TCC), Biometrics & Push Notifications
    // -------------------------------------------------------------------------

    async fn privacy(
        &self,
        action: PrivacyAction,
        service: &str,
        bundle_id: Option<&str>,
    ) -> Result<()> {
        let mut args = vec!["privacy", action.as_str(), service];
        if let Some(bid) = bundle_id.filter(|s| !s.trim().is_empty()) {
            args.push(bid);
        }
        self.run_phone_cli(&args).await?;
        Ok(())
    }

    async fn biometric(&self, action: BiometricAction, kind: BiometricKind) -> Result<()> {
        self.run_phone_cli(&["biometric", action.as_str(), kind.as_str()])
            .await?;
        Ok(())
    }

    async fn push_notification(&self, bundle_id: &str, payload: &Value) -> Result<()> {
        let body = serde_json::to_vec(payload).map_err(|e| IosmuxError::Parse {
            context: "push_notification payload".into(),
            detail: e.to_string(),
        })?;
        self.run_phone_cli_stdin(&["push", bundle_id, "-"], &body)
            .await?;
        Ok(())
    }

    async fn keychain_reset(&self) -> Result<()> {
        self.run_phone_cli(&["keychain", "reset"]).await?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // GPS Location, Pasteboard, Media & File Transfer
    // -------------------------------------------------------------------------

    async fn set_location(&self, spec: &LocationSpec) -> Result<()> {
        match spec {
            LocationSpec::Point { lat, lon } => {
                let coords = format!("{lat:.6},{lon:.6}");
                self.run_phone_cli(&["location", "set", &coords]).await?;
            }
            LocationSpec::Clear => {
                self.run_phone_cli(&["location", "clear"]).await?;
            }
            LocationSpec::Scenario { name } => {
                self.run_phone_cli(&["location", "run", name]).await?;
            }
            LocationSpec::Route {
                waypoints,
                speed_mps,
                interval_secs,
            } => {
                if waypoints.len() < 2 {
                    return Err(IosmuxError::Config(
                        "location route requires at least 2 waypoints".into(),
                    ));
                }
                let mut args: Vec<String> = vec!["location".into(), "start".into()];
                if let Some(s) = speed_mps {
                    args.push(format!("--speed={s:.2}"));
                }
                if let Some(i) = interval_secs {
                    args.push(format!("--interval={i:.2}"));
                }
                for (lat, lon) in waypoints {
                    args.push(format!("{lat:.6},{lon:.6}"));
                }
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                self.run_phone_cli(&refs).await?;
            }
        }
        Ok(())
    }

    async fn clipboard_set(&self, text: &str) -> Result<()> {
        self.run_phone_cli_stdin(&["pbcopy"], text.as_bytes())
            .await?;
        Ok(())
    }

    async fn clipboard_get(&self) -> Result<String> {
        self.run_phone_cli(&["pbpaste"]).await
    }

    async fn add_media(&self, paths: &[PathBuf]) -> Result<()> {
        if paths.is_empty() {
            return Ok(());
        }
        let mut args: Vec<String> = vec!["addmedia".into()];
        for p in paths {
            args.push(p.to_string_lossy().into_owned());
        }
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.run_phone_cli(&refs).await?;
        Ok(())
    }

    async fn file_push(&self, local: &Path, remote: &str) -> Result<()> {
        let local_str = local.to_string_lossy().into_owned();
        let phone = self.phone_name().unwrap_or("default");
        if remote.trim().is_empty() || remote == "/" {
            self.run_cli(&["documents", phone, "add", &local_str])
                .await?;
        } else {
            self.run_cli(&["documents", phone, "add", &local_str, "--folder", remote])
                .await?;
        }
        Ok(())
    }

    async fn file_pull(&self, remote: &str, local: &Path) -> Result<()> {
        // Resolve On My iPhone Files container via `x86sim device path` or copy directly when path exists.
        let phone = self.phone_name().unwrap_or("default");
        let dev_path = self.run_cli(&["device", "path", phone]).await?;
        let base = PathBuf::from(dev_path.trim());
        let rel = remote.trim_start_matches('/');
        let candidates = [
            base.join("data/Containers/Shared/AppGroup").join(rel),
            base.join("data").join(rel),
            PathBuf::from(remote),
        ];
        for cand in candidates {
            if cand.is_file() {
                if let Some(parent) = local.parent()
                    && !parent.as_os_str().is_empty()
                {
                    tokio::fs::create_dir_all(parent).await?;
                }
                tokio::fs::copy(&cand, local).await?;
                return Ok(());
            }
        }
        Err(IosmuxError::CommandFailed {
            cmd: format!("x86sim:file_pull({remote})"),
            stderr: format!("remote file `{remote}` not found under {}", base.display()),
        })
    }

    // -------------------------------------------------------------------------
    // App Lifecycle, Diagnostics, Accessibility Audit, Perf, Network & Sensors
    // -------------------------------------------------------------------------

    async fn uninstall(&self, bundle_id: &str) -> Result<()> {
        self.run_phone_cli(&["uninstall", bundle_id]).await?;
        Ok(())
    }

    async fn list_apps(&self) -> Result<Vec<InstalledApp>> {
        let raw = self.run_phone_cli(&["listapps", "--json"]).await?;
        let val = parse_json_tolerant(&raw, "x86sim listapps")?;
        Ok(parse_x86sim_listapps(&val))
    }

    async fn app_state(&self, bundle_id: Option<&str>) -> Result<Value> {
        let raw = match bundle_id.filter(|s| !s.trim().is_empty()) {
            Some(bid) => self.run_phone_cli(&["app-state", bid]).await?,
            None => self.run_phone_cli(&["app-state"]).await?,
        };
        Ok(parse_json_tolerant(&raw, "x86sim app-state")
            .unwrap_or_else(|_| json!({ "raw": raw.trim() })))
    }

    async fn launch_app(&self, bundle_id: &str, opts: &LaunchOptions) -> Result<()> {
        let mut args: Vec<String> = vec!["launch".into()];
        if opts.terminate_running {
            args.push("--terminate-running-process".into());
        }
        for (k, v) in &opts.env {
            args.push("--env".into());
            args.push(format!("{k}={v}"));
        }
        args.push(bundle_id.to_string());
        args.extend(opts.args.iter().cloned());
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.run_phone_cli(&refs).await?;
        Ok(())
    }

    async fn crashes(&self, process_or_bundle: Option<&str>, limit: usize) -> Result<Value> {
        let n = limit.max(1).to_string();
        let raw = match process_or_bundle.filter(|s| !s.trim().is_empty()) {
            Some(bid) => self.run_phone_cli(&["logs", bid, "--lines", &n]).await?,
            None => self.run_phone_cli(&["logs"]).await?,
        };
        Ok(json!({
            "source": "x86sim_logs",
            "target": process_or_bundle,
            "raw": raw.trim(),
        }))
    }

    async fn ax_audit(&self, dynamic_type: bool) -> Result<AxAuditReport> {
        let snap = self.snapshot_ax().await?;
        let mut report = audit_ax_snapshot(&snap);
        let phone = self.phone_name().unwrap_or("default");
        let mut args: Vec<&str> = vec!["ax-audit", phone, "--json"];
        if dynamic_type {
            args.push("--dynamic-type");
        }
        if let Ok(raw) = self.run_cli(&args).await
            && let Ok(native) = parse_json_tolerant(&raw, "x86sim ax-audit")
        {
            report.source = "x86sim+iosmux-core".into();
            merge_x86sim_audit_findings(&mut report, &native);
            report.native_raw = Some(native);
        }
        Ok(report)
    }

    async fn record_video(&self, action: &RecordAction) -> Result<Value> {
        let phone = self.phone_name().unwrap_or("default");
        let raw = match action {
            RecordAction::Start { out_path, max_secs } => {
                let p = out_path.to_string_lossy().into_owned();
                let mut args: Vec<String> = vec!["record".into(), phone.into(), "start".into(), p];
                if let Some(m) = max_secs {
                    args.extend(["--max".into(), m.to_string()]);
                }
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                self.run_cli(&refs).await?
            }
            RecordAction::Stop => self.run_cli(&["record", phone, "stop"]).await?,
            RecordAction::Status => self.run_cli(&["record", phone, "status"]).await?,
            RecordAction::Clip { out_path, seconds } => {
                let p = out_path.to_string_lossy().into_owned();
                let s = (*seconds).clamp(1, 300).to_string();
                self.run_phone_cli(&["io", "recordVideo", "--secs", &s, &p])
                    .await?
            }
        };
        Ok(parse_json_tolerant(&raw, "x86sim record")
            .unwrap_or_else(|_| json!({ "ok": true, "raw": raw.trim() })))
    }

    async fn profile_fps(&self, duration_secs: f64) -> Result<FpsProfileReport> {
        let phone = self.phone_name().unwrap_or("").to_string();
        let res =
            tokio::task::spawn_blocking(move || simfb::profile_fps_shm(&phone, duration_secs))
                .await
                .map_err(|e| IosmuxError::CommandFailed {
                    cmd: "simfb:profile_fps".into(),
                    stderr: e.to_string(),
                })?;
        res.ok_or_else(|| IosmuxError::CommandFailed {
            cmd: "simfb:profile_fps".into(),
            stderr: "SIMFB shared-memory ring unavailable (is the simulator booted?)".into(),
        })
    }

    async fn network_ctl(&self, action: &NetworkAction) -> Result<Value> {
        let phone = self.phone_name().unwrap_or("default");
        let raw = match action {
            NetworkAction::Capture {
                bundle_id,
                enable,
                relaunch,
            } => {
                let mut args = vec![
                    "net",
                    phone,
                    "capture",
                    bundle_id.as_str(),
                    if *enable { "on" } else { "off" },
                ];
                if *relaunch {
                    args.push("--relaunch");
                }
                self.run_cli(&args).await?
            }
            NetworkAction::Log { bundle_id, filter } => {
                let mut args: Vec<&str> = vec!["net", phone, "log"];
                if let Some(bid) = bundle_id.as_deref().filter(|s| !s.trim().is_empty()) {
                    args.push(bid);
                }
                if let Some(f) = filter.as_deref().filter(|s| !s.trim().is_empty()) {
                    args.extend(["--filter", f]);
                }
                self.run_cli(&args).await?
            }
            NetworkAction::Clear => self.run_cli(&["net", phone, "clear"]).await?,
            NetworkAction::MockAdd {
                url,
                status,
                body,
                body_file,
                latency_ms,
                fail,
            } => {
                let mut args: Vec<String> = vec![
                    "net".into(),
                    phone.into(),
                    "mock".into(),
                    "add".into(),
                    url.clone(),
                ];
                if let Some(st) = status {
                    args.extend(["--status".into(), st.to_string()]);
                }
                if let Some(b) = body {
                    args.extend(["--body".into(), b.clone()]);
                }
                if let Some(bf) = body_file {
                    args.extend(["--body-file".into(), bf.to_string_lossy().into_owned()]);
                }
                if let Some(lat) = latency_ms {
                    args.extend(["--latency".into(), lat.to_string()]);
                }
                if let Some(fl) = fail {
                    args.extend(["--fail".into(), fl.clone()]);
                }
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                self.run_cli(&refs).await?
            }
            NetworkAction::MockList => self.run_cli(&["net", phone, "mock", "list"]).await?,
            NetworkAction::MockRemove { id } => {
                self.run_cli(&["net", phone, "mock", "remove", id]).await?
            }
            NetworkAction::MockClear => self.run_cli(&["net", phone, "mock", "clear"]).await?,
        };
        Ok(parse_json_tolerant(&raw, "x86sim net")
            .unwrap_or_else(|_| json!({ "ok": true, "raw": raw.trim() })))
    }

    async fn sensor_ctl(&self, action: &SensorAction) -> Result<Value> {
        let phone = self.phone_name().unwrap_or("default");
        let raw = match action {
            SensorAction::Camera { mode, source } => {
                let mut args: Vec<&str> = vec!["camera", phone, mode.as_str()];
                if let Some(s) = source.as_deref().filter(|s| !s.trim().is_empty()) {
                    args.push(s);
                }
                self.run_cli(&args).await?
            }
            SensorAction::Motion {
                mode,
                preset,
                attitude,
                gravity,
                file,
            } => {
                let mut args: Vec<String> = vec!["motion".into(), mode.clone()];
                if let Some(p) = preset {
                    args.push(p.clone());
                }
                if let Some(a) = attitude {
                    args.extend(["--attitude".into(), a.clone()]);
                }
                if let Some(g) = gravity {
                    args.extend(["--gravity".into(), g.clone()]);
                }
                if let Some(f) = file {
                    args.push(f.to_string_lossy().into_owned());
                }
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                self.run_phone_cli(&refs).await?
            }
            SensorAction::Nfc { mode, file } => {
                let mut args: Vec<String> = vec!["nfc".into(), phone.into(), mode.clone()];
                if let Some(f) = file {
                    args.push(f.to_string_lossy().into_owned());
                }
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                self.run_cli(&refs).await?
            }
            SensorAction::Bluetooth {
                mode,
                file,
                name,
                characteristic,
                value,
            } => {
                let mut args: Vec<String> = vec!["bluetooth".into(), phone.into(), mode.clone()];
                if let Some(f) = file {
                    args.push(f.to_string_lossy().into_owned());
                }
                if let Some(n) = name {
                    args.push(n.clone());
                }
                if let Some(c) = characteristic {
                    args.push(c.clone());
                }
                if let Some(v) = value {
                    args.push(v.clone());
                }
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                self.run_cli(&refs).await?
            }
            SensorAction::BgTask {
                bundle_id,
                identifier,
                expire,
            } => {
                let mut args: Vec<&str> = vec!["bgtask", bundle_id.as_str()];
                if let Some(id) = identifier.as_deref().filter(|s| !s.trim().is_empty()) {
                    args.push(id);
                }
                if *expire {
                    args.push("--expire");
                }
                self.run_phone_cli(&args).await?
            }
            SensorAction::AudioRecord { out_path, secs } => {
                let s = (*secs).clamp(1, 300).to_string();
                let p = out_path.to_string_lossy().into_owned();
                self.run_cli(&["audio", phone, "record", "--secs", &s, "--json", &p])
                    .await?
            }
            SensorAction::Haptics { mode } => {
                let mut args = vec!["haptics", phone, mode.as_str()];
                if mode == "log" {
                    args.push("--json");
                }
                self.run_cli(&args).await?
            }
        };
        Ok(parse_json_tolerant(&raw, "x86sim sensor")
            .unwrap_or_else(|_| json!({ "ok": true, "raw": raw.trim() })))
    }

    async fn clone_device(&self, new_name: &str) -> Result<String> {
        let timeout = self.command_timeout().max(Duration::from_secs(180));
        let phone = self.phone_name();
        let out = match phone {
            Some(p) => {
                self.run_cli_with_timeout(&["--phone", p, "clone", new_name], timeout)
                    .await?
            }
            None => {
                self.run_cli_with_timeout(&["clone", new_name], timeout)
                    .await?
            }
        };
        let trimmed = out.trim();
        Ok(if trimmed.is_empty() {
            new_name.to_string()
        } else {
            trimmed.to_string()
        })
    }

    async fn erase_device(&self) -> Result<()> {
        self.run_phone_cli(&["erase"]).await?;
        Ok(())
    }

    async fn defaults_read(&self, bundle_id: &str, key: Option<&str>) -> Result<Value> {
        let bid = bundle_id.trim();
        if bid.is_empty() {
            return Err(IosmuxError::Config(
                "defaults_read requires non-empty bundle_id".into(),
            ));
        }
        let container = self
            .run_phone_cli(&["get_app_container", bid, "data"])
            .await?;
        let container_dir = container.trim();
        let plist_path = PathBuf::from(container_dir)
            .join("Library")
            .join("Preferences")
            .join(format!("{bid}.plist"));
        if !plist_path.is_file() {
            return Ok(json!({
                "bundle_id": bid,
                "plist_path": plist_path,
                "exists": false,
                "values": {},
            }));
        }
        let raw_bytes = tokio::fs::read(&plist_path).await?;
        if let Ok(text) = std::str::from_utf8(&raw_bytes)
            && text.contains("<plist")
        {
            let map = parse_simple_xml_plist_map(text);
            if let Some(k) = key {
                return Ok(json!({
                    "bundle_id": bid,
                    "plist_path": plist_path,
                    "key": k,
                    "value": map.get(k),
                }));
            }
            return Ok(json!({
                "bundle_id": bid,
                "plist_path": plist_path,
                "format": "xml",
                "values": map,
            }));
        }
        Ok(json!({
            "bundle_id": bid,
            "plist_path": plist_path,
            "format": "binary_plist",
            "bytes": raw_bytes.len(),
        }))
    }

    async fn set_condition(&self, cond: iosmux_core::DeviceCondition) -> Result<()> {
        use iosmux_core::DeviceCondition;
        match cond {
            DeviceCondition::Reset | DeviceCondition::NetworkWifi => {
                let _ = self.network_ctl(&NetworkAction::MockClear).await;
                let _ = self
                    .set_status_bar(&StatusBarSpec {
                        clear: true,
                        ..StatusBarSpec::default()
                    })
                    .await;
                Ok(())
            }
            DeviceCondition::NetworkLoss100 => {
                let _ = self.network_ctl(&NetworkAction::MockClear).await;
                self.network_ctl(&NetworkAction::MockAdd {
                    url: "https://*".into(),
                    status: None,
                    body: None,
                    body_file: None,
                    latency_ms: None,
                    fail: Some("drop".into()),
                })
                .await?;
                let _ = self
                    .set_status_bar(&StatusBarSpec {
                        wifi_bars: Some(0),
                        cellular_bars: Some(0),
                        ..StatusBarSpec::default()
                    })
                    .await;
                Ok(())
            }
            DeviceCondition::NetworkVeryBad => {
                let _ = self.network_ctl(&NetworkAction::MockClear).await;
                self.network_ctl(&NetworkAction::MockAdd {
                    url: "https://*".into(),
                    status: None,
                    body: None,
                    body_file: None,
                    latency_ms: Some(1200),
                    fail: None,
                })
                .await?;
                let _ = self
                    .set_status_bar(&StatusBarSpec {
                        data_network: Some("3g".into()),
                        cellular_bars: Some(1),
                        ..StatusBarSpec::default()
                    })
                    .await;
                Ok(())
            }
            DeviceCondition::Network3G => {
                let _ = self.network_ctl(&NetworkAction::MockClear).await;
                self.network_ctl(&NetworkAction::MockAdd {
                    url: "https://*".into(),
                    status: None,
                    body: None,
                    body_file: None,
                    latency_ms: Some(250),
                    fail: None,
                })
                .await?;
                let _ = self
                    .set_status_bar(&StatusBarSpec {
                        data_network: Some("3g".into()),
                        cellular_bars: Some(2),
                        ..StatusBarSpec::default()
                    })
                    .await;
                Ok(())
            }
            DeviceCondition::NetworkLte => {
                let _ = self.network_ctl(&NetworkAction::MockClear).await;
                self.network_ctl(&NetworkAction::MockAdd {
                    url: "https://*".into(),
                    status: None,
                    body: None,
                    body_file: None,
                    latency_ms: Some(60),
                    fail: None,
                })
                .await?;
                let _ = self
                    .set_status_bar(&StatusBarSpec {
                        data_network: Some("lte".into()),
                        cellular_bars: Some(3),
                        ..StatusBarSpec::default()
                    })
                    .await;
                Ok(())
            }
            other => Err(IosmuxError::Unsupported {
                driver: self.id().into(),
                op: format!("set_condition({})", other.as_str()),
            }),
        }
    }
}

fn parse_simple_xml_plist_map(xml: &str) -> serde_json::Map<String, Value> {
    let mut map = serde_json::Map::new();
    let mut cursor = xml;
    while let Some(ks) = cursor.find("<key>") {
        let after = &cursor[ks + 5..];
        let Some(ke) = after.find("</key>") else {
            break;
        };
        let key = after[..ke].trim().to_string();
        let rest = &after[ke + 6..];
        let next_key = rest.find("<key>").unwrap_or(rest.len());
        let win = rest[..next_key].trim();
        if let Some(ss) = win.find("<string>")
            && let Some(se) = win[ss + 8..].find("</string>")
        {
            map.insert(
                key,
                Value::String(win[ss + 8..ss + 8 + se].trim().to_string()),
            );
        } else if let Some(is) = win.find("<integer>")
            && let Some(ie) = win[is + 9..].find("</integer>")
            && let Ok(n) = win[is + 9..is + 9 + ie].trim().parse::<i64>()
        {
            map.insert(key, json!(n));
        } else if let Some(rs) = win.find("<real>")
            && let Some(re) = win[rs + 6..].find("</real>")
            && let Ok(f) = win[rs + 6..rs + 6 + re].trim().parse::<f64>()
        {
            map.insert(key, json!(f));
        } else if win.contains("<true/>") {
            map.insert(key, json!(true));
        } else if win.contains("<false/>") {
            map.insert(key, json!(false));
        }
        cursor = rest;
    }
    map
}

/// Parse `x86sim saved list --json` output into typed `SavedStateInfo` entries.
pub fn parse_x86sim_saved_list(val: &Value) -> Vec<SavedStateInfo> {
    let arr = val
        .get("saved")
        .and_then(Value::as_array)
        .or_else(|| val.as_array());
    let Some(items) = arr else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| {
            let name = item
                .get("name")
                .or_else(|| item.get("id"))
                .and_then(Value::as_str)?
                .to_string();
            Some(SavedStateInfo {
                name,
                from: item
                    .get("from")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                model: item
                    .get("model")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                runtime: item
                    .get("runtime")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                home_reached: item
                    .get("home_reached")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                size_mb: item.get("size_mb").and_then(Value::as_u64),
                path: item
                    .get("path")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
            })
        })
        .collect()
}

fn parse_x86sim_listapps(val: &Value) -> Vec<InstalledApp> {
    let mut apps = Vec::new();
    if let Some(arr) = val.as_array() {
        for item in arr {
            let bundle_id = item
                .get("bundle_id")
                .or_else(|| item.get("CFBundleIdentifier"))
                .or_else(|| item.get("id"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if bundle_id.is_empty() {
                continue;
            }
            apps.push(InstalledApp {
                bundle_id,
                name: item
                    .get("name")
                    .or_else(|| item.get("CFBundleDisplayName"))
                    .or_else(|| item.get("CFBundleName"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                app_type: item
                    .get("type")
                    .or_else(|| item.get("ApplicationType"))
                    .and_then(Value::as_str)
                    .unwrap_or("User")
                    .to_string(),
                version: item
                    .get("version")
                    .or_else(|| item.get("CFBundleShortVersionString"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                bundle_path: item
                    .get("path")
                    .or_else(|| item.get("Path"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
            });
        }
    } else if let Some(map) = val.as_object() {
        if let Some(apps_val) = map.get("apps")
            && (apps_val.is_array() || apps_val.is_object())
        {
            return parse_x86sim_listapps(apps_val);
        }
        for (k, item) in map {
            if !item.is_object() {
                continue;
            }
            apps.push(InstalledApp {
                bundle_id: item
                    .get("bundle_id")
                    .or_else(|| item.get("bundleId"))
                    .or_else(|| item.get("CFBundleIdentifier"))
                    .and_then(Value::as_str)
                    .unwrap_or(k)
                    .to_string(),
                name: item
                    .get("name")
                    .or_else(|| item.get("display_name"))
                    .or_else(|| item.get("CFBundleDisplayName"))
                    .or_else(|| item.get("CFBundleName"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                app_type: item
                    .get("type")
                    .or_else(|| item.get("ApplicationType"))
                    .and_then(Value::as_str)
                    .unwrap_or("User")
                    .to_string(),
                version: item
                    .get("version")
                    .or_else(|| item.get("CFBundleShortVersionString"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                bundle_path: item
                    .get("path")
                    .or_else(|| item.get("Path"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
            });
        }
    }
    apps.sort_by(|a, b| a.bundle_id.cmp(&b.bundle_id));
    apps
}

/// Merge structured findings emitted by `x86sim ax-audit --json` into our unified `AxAuditReport`
/// while avoiding duplicate issues for the same `(ref_id, rule)` pair.
fn merge_x86sim_audit_findings(report: &mut AxAuditReport, native: &Value) {
    let Some(findings) = native.get("findings").and_then(Value::as_array) else {
        return;
    };
    for f in findings {
        let rule = f
            .get("rule")
            .and_then(Value::as_str)
            .unwrap_or("x86sim_audit")
            .to_string();
        let ref_id = f.get("ref").and_then(Value::as_str).map(|r| {
            if r.starts_with('@') {
                r.to_string()
            } else {
                format!("@{r}")
            }
        });
        let sev = match f
            .get("severity")
            .and_then(Value::as_str)
            .unwrap_or("warning")
            .to_ascii_lowercase()
            .as_str()
        {
            "error" | "critical" | "high" => iosmux_core::AuditSeverity::Error,
            "info" | "note" => iosmux_core::AuditSeverity::Info,
            _ => iosmux_core::AuditSeverity::Warning,
        };
        let label = f
            .get("label")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let role = f
            .get("role")
            .and_then(Value::as_str)
            .unwrap_or("element")
            .to_string();
        let msg = f
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let frame = f
            .get("frame")
            .and_then(Value::as_array)
            .filter(|a| a.len() >= 4)
            .map(|a| RectF32 {
                x: a[0].as_f64().unwrap_or(0.0) as f32,
                y: a[1].as_f64().unwrap_or(0.0) as f32,
                w: a[2].as_f64().unwrap_or(0.0) as f32,
                h: a[3].as_f64().unwrap_or(0.0) as f32,
            });

        let dup = report.issues.iter().any(|existing| {
            existing.ref_id == ref_id
                && (existing.rule == rule
                    || (existing.rule == "touch_target_small" && rule == "hit-region")
                    || (existing.rule == "missing_label" && rule == "missing-label")
                    || (existing.rule == "duplicate_interactive_label"
                        && rule == "duplicate-label"))
        });
        if dup {
            continue;
        }
        report.issues.push(iosmux_core::AxAuditIssue {
            severity: sev,
            rule,
            ref_id,
            role,
            label,
            frame: frame.unwrap_or_default(),
            message: msg,
        });
    }
    report.error_count = report
        .issues
        .iter()
        .filter(|i| i.severity == iosmux_core::AuditSeverity::Error)
        .count();
    report.warning_count = report
        .issues
        .iter()
        .filter(|i| i.severity == iosmux_core::AuditSeverity::Warning)
        .count();
    report.passed = report.error_count == 0;
}

/// Parse JSON from command stdout even when surrounded by warning lines or trailing text.
pub fn parse_json_tolerant(raw: &str, context: &str) -> Result<Value> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(IosmuxError::Parse {
            context: context.to_string(),
            detail: "empty output".into(),
        });
    }
    if let Ok(v) = serde_json::from_str::<Value>(trimmed)
        && (v.is_object() || v.is_array())
    {
        return Ok(v);
    }

    let first_obj = trimmed.find('{');
    let first_arr = trimmed.find('[');
    let start = match (first_obj, first_arr) {
        (Some(a), Some(b)) => a.min(b),
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => {
            return Err(IosmuxError::Parse {
                context: context.to_string(),
                detail: format!(
                    "no JSON object/array found in output: {}",
                    trimmed.chars().take(160).collect::<String>()
                ),
            });
        }
    };

    let candidate = &trimmed[start..];
    if let Ok(v) = serde_json::from_str::<Value>(candidate)
        && (v.is_object() || v.is_array())
    {
        return Ok(v);
    }

    let mut stream = serde_json::Deserializer::from_str(candidate).into_iter::<Value>();
    if let Some(Ok(v)) = stream.next()
        && (v.is_object() || v.is_array())
    {
        return Ok(v);
    }

    Err(IosmuxError::Parse {
        context: context.to_string(),
        detail: format!(
            "failed to parse JSON payload: {}",
            candidate.chars().take(160).collect::<String>()
        ),
    })
}

fn find_matched_phone<'a>(parsed: &'a Value, target_phone: Option<&str>) -> Option<&'a Value> {
    let phones = parsed.get("phones")?.as_array()?;
    if let Some(tp) = target_phone {
        phones
            .iter()
            .find(|p| p.get("name").and_then(Value::as_str) == Some(tp))
    } else {
        phones.first()
    }
}

fn extract_phone_runtime_info(
    parsed: &Value,
    target_phone: Option<&str>,
) -> Option<PhoneRuntimeInfo> {
    let matched = find_matched_phone(parsed, target_phone)?;
    let state = matched
        .get("state")
        .and_then(Value::as_str)?
        .to_ascii_lowercase();
    let phone_name = matched.get("name").and_then(Value::as_str);

    let mut pid = matched
        .get("pid")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok());

    if pid.is_none()
        && let Some(pname) = phone_name
        && let Some(running) = parsed
            .pointer("/limits/usage/running")
            .and_then(Value::as_array)
    {
        for entry in running {
            if entry.get("name").and_then(Value::as_str) == Some(pname)
                && let Some(p) = entry
                    .get("pid")
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok())
            {
                pid = Some(p);
                break;
            }
        }
    }

    let uptime_secs = matched
        .get("uptime_secs")
        .or_else(|| matched.get("uptime"))
        .and_then(Value::as_u64)
        .or_else(|| pid.and_then(process_uptime_secs));

    Some(PhoneRuntimeInfo { state, uptime_secs })
}

/// Resolve the preferred `x86sim` binary path, bypassing AppImage FUSE mount/unmount
/// overhead (~363 ms/call) when an extracted raw launcher exists under
/// `<XDG_DATA_HOME or $HOME/.local/share>/x86sim/app/<version>/tools/launcher/target/release/x86sim`.
///
/// Explicit non-AppImage custom paths (e.g. `/custom/path/x86sim` or test mock scripts)
/// are returned unchanged.
pub fn resolve_preferred_x86sim_binary(configured: Option<&str>) -> String {
    let raw = configured
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("x86sim");
    let raw_path = Path::new(raw);

    let lookup_path = if raw_path.components().count() == 1 {
        find_executable_in_path(raw).unwrap_or_else(|| raw_path.to_path_buf())
    } else {
        raw_path.to_path_buf()
    };

    if let Some(data_home) = xdg_data_home()
        && let Some(launcher) = resolve_raw_launcher_from_paths(&lookup_path, &data_home)
    {
        return launcher.to_string_lossy().into_owned();
    }

    raw.to_string()
}

/// Pure, testable resolver mapping an AppImage path (or bare `"x86sim"`) to its extracted
/// raw launcher binary under `<data_home>/x86sim/app/<version>/tools/launcher/target/release/x86sim`.
///
/// Returns `None` for explicit non-AppImage paths or when no executable raw launcher exists.
pub fn resolve_raw_launcher_from_paths(
    configured_path: &Path,
    data_home: &Path,
) -> Option<PathBuf> {
    let resolved =
        std::fs::canonicalize(configured_path).unwrap_or_else(|_| configured_path.to_path_buf());
    let is_bare_x86sim = configured_path == Path::new("x86sim");
    let is_appimage = is_appimage_path(&resolved) || is_appimage_path(configured_path);

    if !is_bare_x86sim && !is_appimage {
        return None;
    }

    let app_root = data_home.join("x86sim").join("app");
    if !app_root.is_dir() {
        return None;
    }

    let entries = std::fs::read_dir(&app_root).ok()?;
    let mut candidates: Vec<(String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let ver_path = entry.path();
        if !ver_path.is_dir() {
            continue;
        }
        let ver_name = entry.file_name().to_string_lossy().into_owned();
        let launcher = ver_path.join("tools/launcher/target/release/x86sim");
        if is_executable_file(&launcher) {
            candidates.push((ver_name, launcher));
        }
    }

    if candidates.is_empty() {
        return None;
    }

    // Prefer the version directory matching the AppImage filename when present.
    if is_appimage {
        let appimage_name = resolved
            .file_name()
            .or_else(|| configured_path.file_name())
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if let Some(ver) = extract_version_from_appimage_name(appimage_name)
            && let Some((_, path)) = candidates.iter().find(|(name, _)| name == &ver)
        {
            return Some(path.clone());
        }
        let appimage_lower = appimage_name.to_ascii_lowercase();
        if let Some((_, path)) = candidates
            .iter()
            .filter(|(name, _)| {
                !name.is_empty() && appimage_lower.contains(&name.to_ascii_lowercase())
            })
            .max_by(|(a, _), (b, _)| {
                a.len()
                    .cmp(&b.len())
                    .then_with(|| compare_version_names(a, b))
            })
        {
            return Some(path.clone());
        }
    }

    // Fallback: highest semver (falling back to lexicographic) executable version directory.
    candidates.sort_by(|(a, _), (b, _)| compare_version_names(a, b));
    candidates.pop().map(|(_, path)| path)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RawLauncherContext {
    x86sim_root: PathBuf,
    app_version_dir: PathBuf,
    app_bin_dir: PathBuf,
    version: String,
}

/// Extract `<x86sim_root>`, `<app_version_dir>`, `<version>`, and `<app_version_dir>/bin`
/// from a raw launcher path shaped like `<x86sim_root>/app/<version>/tools/launcher/target/release/x86sim`.
fn raw_launcher_context(bin: &Path) -> Option<RawLauncherContext> {
    if bin.file_name()?.to_str()? != "x86sim" {
        return None;
    }
    let release_dir = bin.parent()?;
    if release_dir.file_name()?.to_str()? != "release" {
        return None;
    }
    let target_dir = release_dir.parent()?;
    if target_dir.file_name()?.to_str()? != "target" {
        return None;
    }
    let launcher_dir = target_dir.parent()?;
    if launcher_dir.file_name()?.to_str()? != "launcher" {
        return None;
    }
    let tools_dir = launcher_dir.parent()?;
    if tools_dir.file_name()?.to_str()? != "tools" {
        return None;
    }
    let version_dir = tools_dir.parent()?;
    let version = version_dir.file_name()?.to_str()?.to_string();
    let app_dir = version_dir.parent()?;
    if app_dir.file_name()?.to_str()? != "app" {
        return None;
    }
    let x86sim_root = app_dir.parent()?;
    Some(RawLauncherContext {
        x86sim_root: x86sim_root.to_path_buf(),
        app_version_dir: version_dir.to_path_buf(),
        app_bin_dir: version_dir.join("bin"),
        version,
    })
}

fn format_binary_detail(bin: &str) -> String {
    let path = Path::new(bin);
    if raw_launcher_context(path).is_some() {
        return format!("binary={bin} (raw-launcher)");
    }
    let resolved = if path.components().count() == 1 {
        find_executable_in_path(bin).unwrap_or_else(|| path.to_path_buf())
    } else {
        path.to_path_buf()
    };
    let canon = std::fs::canonicalize(&resolved).unwrap_or(resolved);
    if is_appimage_path(&canon) || is_appimage_path(path) {
        format!("binary={bin} (AppImage)")
    } else {
        format!("binary={bin}")
    }
}

fn xdg_data_home() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME")
        && !xdg.is_empty()
    {
        return Some(PathBuf::from(xdg));
    }
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(|h| PathBuf::from(h).join(".local").join("share"))
}

fn default_x86sim_scratch_dir() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME")
        && !xdg.is_empty()
    {
        return Some(PathBuf::from(xdg).join("x86sim"));
    }
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(|h| PathBuf::from(h).join(".cache").join("x86sim"))
}

fn prepend_dir_to_path(dir: &Path) -> Option<std::ffi::OsString> {
    let existing = std::env::var_os("PATH").unwrap_or_default();
    let mut paths: Vec<PathBuf> = std::env::split_paths(&existing).collect();
    if paths.iter().any(|p| p == dir) {
        return None;
    }
    paths.insert(0, dir.to_path_buf());
    std::env::join_paths(paths).ok()
}

fn find_executable_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn is_appimage_path(path: &Path) -> bool {
    path.file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|name| name.to_ascii_lowercase().ends_with(".appimage"))
}

fn extract_version_from_appimage_name(filename: &str) -> Option<String> {
    let lower = filename.to_ascii_lowercase();
    let stem = if lower.ends_with(".appimage") {
        &filename[..filename.len() - ".appimage".len()]
    } else {
        filename
    };
    for part in stem.split(['-', '_']) {
        let trimmed = part.strip_prefix('v').unwrap_or(part);
        if trimmed.contains('.')
            && trimmed
                .split('.')
                .all(|seg| !seg.is_empty() && seg.chars().all(|c| c.is_ascii_digit()))
        {
            return Some(trimmed.to_string());
        }
    }
    None
}

fn parse_version_tuple(name: &str) -> Option<Vec<u64>> {
    let trimmed = name.trim();
    let trimmed = trimmed.strip_prefix('v').unwrap_or(trimmed);
    let core = trimmed.split(['-', '+']).next()?;
    let parts: Vec<u64> = core
        .split('.')
        .map(|p| p.parse::<u64>().ok())
        .collect::<Option<Vec<_>>>()?;
    if parts.is_empty() { None } else { Some(parts) }
}

fn compare_version_names(a: &str, b: &str) -> Ordering {
    match (parse_version_tuple(a), parse_version_tuple(b)) {
        (Some(va), Some(vb)) => va
            .cmp(&vb)
            .then_with(|| {
                let a_stable = !a.contains('-');
                let b_stable = !b.contains('-');
                a_stable.cmp(&b_stable)
            })
            .then_with(|| a.cmp(b)),
        (Some(_), None) => Ordering::Greater,
        (None, Some(_)) => Ordering::Less,
        (None, None) => a.cmp(b),
    }
}

/// Parse total proportional memory (`(Pss + SwapPss) / 1024` MiB) from Linux `/proc/<pid>/smaps_rollup`.
pub fn parse_smaps_rollup_total_mem_mb(raw: &str) -> Option<u64> {
    let mut pss_kb: Option<u64> = None;
    let mut swap_pss_kb: Option<u64> = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Pss:") {
            if let Some(kb) = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
            {
                pss_kb = Some(kb);
            }
        } else if let Some(rest) = trimmed.strip_prefix("SwapPss:")
            && let Some(kb) = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
        {
            swap_pss_kb = Some(kb);
        }
    }
    if pss_kb.is_none() && swap_pss_kb.is_none() {
        return None;
    }
    Some(pss_kb.unwrap_or(0).saturating_add(swap_pss_kb.unwrap_or(0)) / 1024)
}

fn cmdline_matches_darlingserver(cmdline_bytes: &[u8], device_name: &str) -> bool {
    let dev = device_name.trim();
    if dev.is_empty() || cmdline_bytes.is_empty() {
        return false;
    }
    let mut args = cmdline_bytes
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s));

    let Some(arg0) = args.next() else {
        return false;
    };
    let is_darlingserver = Path::new(arg0.as_ref())
        .file_name()
        .and_then(|n| n.to_str())
        == Some("darlingserver");
    if !is_darlingserver {
        return false;
    }

    let prefix_name = format!("a64prefix-{dev}");
    let prefix_segment = format!("/{prefix_name}/");
    let prefix_suffix = format!("/{prefix_name}");
    let dev_segment = format!("/{dev}/");
    let dev_suffix = format!("/{dev}");

    args.any(|arg| {
        let trimmed = arg.trim_end_matches('/');
        trimmed == prefix_name
            || trimmed.ends_with(&prefix_suffix)
            || trimmed.contains(&prefix_segment)
            || trimmed.ends_with(&dev_suffix)
            || trimmed.contains(&dev_segment)
    })
}

/// Inspect Linux `/proc` for a running `darlingserver` matching `device_name`
/// (`a64prefix-<device_name>` or `/<device_name>`), returning `(pid, total_mem_mb)`
/// where `total_mem_mb = (Pss + SwapPss) / 1024` from `/proc/<pid>/smaps_rollup`.
pub fn inspect_darlingserver_mem_mb(device_name: &str) -> Option<(u32, u64)> {
    if device_name.trim().is_empty() {
        return None;
    }
    let entries = std::fs::read_dir("/proc").ok()?;
    let mut best: Option<(u32, u64)> = None;
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(pid_str) = fname.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        let proc_dir = entry.path();
        let Ok(cmdline) = std::fs::read(proc_dir.join("cmdline")) else {
            continue;
        };
        if !cmdline_matches_darlingserver(&cmdline, device_name) {
            continue;
        }
        let Ok(smaps) = std::fs::read_to_string(proc_dir.join("smaps_rollup")) else {
            continue;
        };
        if let Some(mem_mb) = parse_smaps_rollup_total_mem_mb(&smaps)
            && best.is_none_or(|(_, prev_mb)| mem_mb > prev_mb)
        {
            best = Some((pid, mem_mb));
        }
    }
    best
}

/// Summary of symlink-safe stale `x86sim-{jetsam,suspended}` PID mark pruning.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JetsamMarkPruneReport {
    pub scanned_files: usize,
    pub pruned_files: usize,
    pub skipped_symlinks: usize,
    pub skipped_live_pids: usize,
    pub reclaimed_bytes: u64,
}

fn is_safe_phone_segment(phone: &str) -> bool {
    !phone.is_empty()
        && !phone.contains('/')
        && !phone.contains('\\')
        && !phone.contains("..")
        && !phone.contains('\0')
        && phone != "."
}

fn resolve_x86sim_scratch_dir() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("X86SIM_SCRATCH")
        && !explicit.trim().is_empty()
    {
        return Some(PathBuf::from(explicit));
    }
    default_x86sim_scratch_dir()
}

/// Format an advisory warning when Linux `fs.inotify.max_user_instances` is too low for
/// high-density multi-device `x86sim` pools (~52-70 instances per device).
pub fn format_inotify_instance_warning(max_instances: u64) -> Option<String> {
    if max_instances < 4096 {
        Some(format!(
            "WARN: fs.inotify.max_user_instances={max_instances} (< 4096; multi-sim waves hit EMFILE around ~17-20 devices; raise via `sudo sysctl -w fs.inotify.max_user_instances=8192`)"
        ))
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
fn read_linux_inotify_max_user_instances() -> Option<u64> {
    std::fs::read_to_string("/proc/sys/fs/inotify/max_user_instances")
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
}

/// Read-only count of numeric mark files under `<scratch>/a64prefix-<phone>/private/var/run/x86sim-{jetsam,suspended}`.
pub fn count_jetsam_mark_files(phone: &str, scratch_dir: &Path) -> usize {
    if !is_safe_phone_segment(phone) {
        return 0;
    }
    let prefix_dir = scratch_dir.join(format!("a64prefix-{phone}"));
    let run_base = prefix_dir.join("private").join("var").join("run");
    for ancestor in [
        prefix_dir.as_path(),
        &prefix_dir.join("private"),
        &prefix_dir.join("private").join("var"),
        run_base.as_path(),
    ] {
        let Ok(meta) = std::fs::symlink_metadata(ancestor) else {
            return 0;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return 0;
        }
    }
    let mut total = 0usize;
    for sub in ["x86sim-jetsam", "x86sim-suspended"] {
        let dir = run_base.join(sub);
        let Ok(meta) = std::fs::symlink_metadata(&dir) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                if entry
                    .file_name()
                    .to_str()
                    .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
                {
                    total += 1;
                }
            }
        }
    }
    total
}

#[derive(Debug, PartialEq, Eq)]
enum LiveGuestPidState {
    /// Confirmed no live `.init.pid` process in `proc_dir`.
    Stopped,
    /// Confirmed running simulator with non-empty live guest Darwin PID set from cgroup v2.
    Live(std::collections::HashSet<String>),
    /// Unable to confirm live guest PIDs (fail closed: do NOT delete any marks).
    Unknown,
}

fn collect_cgroup_procs_recursive(
    dir: &Path,
    depth: usize,
    out_pids: &mut Vec<String>,
) -> std::io::Result<()> {
    if depth > 16 {
        return Ok(());
    }
    let meta = std::fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "cgroup path is not a regular directory",
        ));
    }
    let procs_path = dir.join("cgroup.procs");
    let procs_meta = std::fs::symlink_metadata(&procs_path)?;
    if procs_meta.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "cgroup.procs is a symlink",
        ));
    }
    let cg_procs = std::fs::read_to_string(&procs_path)?;
    for lpid in cg_procs.split_whitespace() {
        if !lpid.is_empty() && lpid.bytes().all(|b| b.is_ascii_digit()) {
            out_pids.push(lpid.to_string());
        }
    }
    for entry in std::fs::read_dir(dir)?.flatten() {
        let child = entry.path();
        let Ok(child_meta) = std::fs::symlink_metadata(&child) else {
            continue;
        };
        if child_meta.file_type().is_symlink() || !child_meta.is_dir() {
            continue;
        }
        let _ = collect_cgroup_procs_recursive(&child, depth + 1, out_pids);
    }
    Ok(())
}

fn discover_live_guest_darwin_pids(
    prefix_dir: &Path,
    proc_dir: &Path,
    cgroup_root: &Path,
) -> LiveGuestPidState {
    let init_pid_path = prefix_dir.join(".init.pid");
    let meta = match std::fs::symlink_metadata(&init_pid_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return LiveGuestPidState::Stopped,
        Err(_) => return LiveGuestPidState::Unknown,
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return LiveGuestPidState::Unknown;
    }
    let Ok(init_pid_raw) = std::fs::read_to_string(&init_pid_path) else {
        return LiveGuestPidState::Unknown;
    };
    let init_pid = init_pid_raw.trim();
    if init_pid.is_empty() || !init_pid.bytes().all(|b| b.is_ascii_digit()) {
        return LiveGuestPidState::Unknown;
    }

    let init_proc_dir = proc_dir.join(init_pid);
    match std::fs::symlink_metadata(&init_proc_dir) {
        Ok(m) if m.is_dir() => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return LiveGuestPidState::Stopped,
        _ => return LiveGuestPidState::Unknown,
    }

    let cg_raw = match std::fs::read_to_string(init_proc_dir.join("cgroup")) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if matches!(
                std::fs::symlink_metadata(&init_proc_dir),
                Err(e2) if e2.kind() == std::io::ErrorKind::NotFound
            ) {
                return LiveGuestPidState::Stopped;
            }
            return LiveGuestPidState::Unknown;
        }
        Err(_) => return LiveGuestPidState::Unknown,
    };
    let Some(cg_rel) = cg_raw
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains(".."))
    else {
        return LiveGuestPidState::Unknown;
    };

    let cg_dir = cgroup_root.join(cg_rel.trim_start_matches('/'));
    let mut host_pids = Vec::new();
    if collect_cgroup_procs_recursive(&cg_dir, 0, &mut host_pids).is_err() {
        return LiveGuestPidState::Unknown;
    }

    let mut live = std::collections::HashSet::new();
    for lpid in host_pids {
        let Ok(status) = std::fs::read_to_string(proc_dir.join(&lpid).join("status")) else {
            continue;
        };
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("NSpid:") {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                if parts.len() >= 2
                    && let Some(&dpid) = parts.last()
                    && dpid.bytes().all(|b| b.is_ascii_digit())
                {
                    live.insert(dpid.to_string());
                }
                break;
            }
        }
    }

    if live.is_empty() {
        // `.init.pid` is alive in `/proc`, yet we enumerated 0 guest Darwin PIDs; fail closed.
        return LiveGuestPidState::Unknown;
    }
    LiveGuestPidState::Live(live)
}

#[cfg(unix)]
struct OwnedDirFd(libc::c_int);

#[cfg(unix)]
impl Drop for OwnedDirFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: `self.0` is an exclusively owned file descriptor opened by us.
            unsafe {
                libc::close(self.0);
            }
        }
    }
}

#[cfg(unix)]
fn is_symlink_at(parent_fd: libc::c_int, name: &str) -> bool {
    let Ok(c_name) = std::ffi::CString::new(name) else {
        return false;
    };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `parent_fd` is a valid open directory FD and `c_name` is NUL-terminated.
    let rc = unsafe {
        libc::fstatat(
            parent_fd,
            c_name.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    rc == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFLNK
}

#[cfg(unix)]
fn open_dir_nofollow(parent_fd: libc::c_int, name: &str) -> std::io::Result<OwnedDirFd> {
    let c_name = std::ffi::CString::new(name)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in name"))?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `c_name` is a valid NUL-terminated C string; `openat` returns `-1` on error.
    let fd = unsafe { libc::openat(parent_fd, c_name.as_ptr(), flags) };
    if fd < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(OwnedDirFd(fd))
    }
}

#[cfg(unix)]
fn open_root_dir(path: &Path) -> std::io::Result<OwnedDirFd> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path"))?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
    // SAFETY: `c_path` is a valid NUL-terminated C string.
    let fd = unsafe { libc::open(c_path.as_ptr(), flags) };
    if fd < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(OwnedDirFd(fd))
    }
}

#[cfg(unix)]
fn prune_marks_in_pinned_dir(
    sub_fd: libc::c_int,
    live_dpids: &std::collections::HashSet<String>,
    min_age: Duration,
    now_secs: i64,
    report: &mut JetsamMarkPruneReport,
) {
    // Duplicate FD so `fdopendir` + `closedir` takes ownership of the dup without closing `sub_fd`.
    // SAFETY: `sub_fd` is a valid open directory FD.
    let dup_fd = unsafe { libc::fcntl(sub_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return;
    }
    // SAFETY: `dup_fd` is a freshly duplicated directory FD owned by `fdopendir`.
    let dirp = unsafe { libc::fdopendir(dup_fd) };
    if dirp.is_null() {
        // SAFETY: `fdopendir` failed, so we still own `dup_fd`.
        unsafe {
            libc::close(dup_fd);
        }
        return;
    }

    let mut names = Vec::new();
    loop {
        // SAFETY: `dirp` is a valid `DIR*` owned exclusively by this function.
        let dent = unsafe { libc::readdir(dirp) };
        if dent.is_null() {
            break;
        }
        // SAFETY: `d_name` in `dirent` is NUL-terminated.
        let c_name = unsafe { std::ffi::CStr::from_ptr((*dent).d_name.as_ptr()) };
        let Ok(name) = c_name.to_str() else {
            continue;
        };
        if !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit()) {
            names.push(name.to_string());
        }
    }
    // SAFETY: closes `dirp` and its owned `dup_fd`.
    unsafe {
        libc::closedir(dirp);
    }

    let min_age_secs = min_age.as_secs().min(i64::MAX as u64) as i64;
    for name in names {
        report.scanned_files += 1;
        if live_dpids.contains(&name) {
            report.skipped_live_pids += 1;
            continue;
        }
        let Ok(c_name) = std::ffi::CString::new(name.as_str()) else {
            continue;
        };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `sub_fd` is pinned to the verified directory inode; `AT_SYMLINK_NOFOLLOW` prevents symlink traversal.
        let rc =
            unsafe { libc::fstatat(sub_fd, c_name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
        if rc != 0 {
            continue;
        }
        let ftype = st.st_mode & libc::S_IFMT;
        if ftype == libc::S_IFLNK {
            report.skipped_symlinks += 1;
            continue;
        }
        if ftype != libc::S_IFREG {
            continue;
        }
        if !min_age.is_zero() {
            let age_secs = now_secs.saturating_sub(st.st_mtime);
            if age_secs < min_age_secs {
                continue;
            }
        }
        // SAFETY: `unlinkat` operates relative to the pinned `sub_fd` inode, immune to parent directory symlink swaps.
        if unsafe { libc::unlinkat(sub_fd, c_name.as_ptr(), 0) } == 0 {
            report.pruned_files += 1;
            if st.st_size > 0 {
                report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(st.st_size as u64);
            }
        }
    }
}

/// Live-PID-aware, `openat`/`fstatat`/`unlinkat` TOCTOU-safe pruner for stale
/// `x86sim-{jetsam,suspended}` PID mark files.
///
/// Security invariants:
/// - Fails closed whenever live guest Darwin PIDs cannot be confirmed for a running prefix
///   (or when `require_live_pids == true` and `.init.pid` / cgroup v2 enumeration yields none).
/// - Opens every directory component under `scratch_dir` with `O_DIRECTORY | O_NOFOLLOW` and
///   unlinks via `unlinkat(sub_fd, name, 0)`, eliminating guest-side symlink swap TOCTOU races.
pub fn prune_stale_jetsam_marks_in_scratch_with_cgroup(
    phone: &str,
    scratch_dir: &Path,
    proc_dir: &Path,
    cgroup_root: &Path,
    min_age: Duration,
    require_live_pids: bool,
) -> JetsamMarkPruneReport {
    let mut report = JetsamMarkPruneReport::default();
    if !is_safe_phone_segment(phone) {
        return report;
    }

    let prefix_dir = scratch_dir.join(format!("a64prefix-{phone}"));
    let live_dpids = match discover_live_guest_darwin_pids(&prefix_dir, proc_dir, cgroup_root) {
        LiveGuestPidState::Live(set) => set,
        LiveGuestPidState::Stopped => {
            if require_live_pids {
                // Caller asserted the simulator is running/paused, yet `.init.pid` was missing/dead.
                // Fail closed rather than assuming all marks are stale.
                return report;
            }
            std::collections::HashSet::new()
        }
        LiveGuestPidState::Unknown => {
            // Fail closed: cannot prove which guest PIDs are alive.
            return report;
        }
    };

    #[cfg(unix)]
    {
        let Ok(root_fd) = open_root_dir(scratch_dir) else {
            return report;
        };
        let mut cur_fd = root_fd;
        for component in [
            format!("a64prefix-{phone}"),
            "private".into(),
            "var".into(),
            "run".into(),
        ] {
            match open_dir_nofollow(cur_fd.0, &component) {
                Ok(next) => cur_fd = next,
                Err(e) => {
                    if e.raw_os_error() == Some(libc::ELOOP) || is_symlink_at(cur_fd.0, &component)
                    {
                        report.skipped_symlinks += 1;
                    }
                    return report;
                }
            }
        }
        let now_secs = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        for sub in ["x86sim-jetsam", "x86sim-suspended"] {
            match open_dir_nofollow(cur_fd.0, sub) {
                Ok(sub_fd) => {
                    prune_marks_in_pinned_dir(
                        sub_fd.0,
                        &live_dpids,
                        min_age,
                        now_secs,
                        &mut report,
                    );
                }
                Err(e) => {
                    if e.raw_os_error() == Some(libc::ELOOP) || is_symlink_at(cur_fd.0, sub) {
                        report.skipped_symlinks += 1;
                    }
                }
            }
        }
        report
    }

    #[cfg(not(unix))]
    {
        let _ = (live_dpids, min_age);
        report
    }
}

/// Live-PID-aware, symlink-safe pruner for stale `x86sim-{jetsam,suspended}` PID mark files.
pub fn prune_stale_jetsam_marks_in_scratch(
    phone: &str,
    scratch_dir: &Path,
    proc_dir: &Path,
    min_age: Duration,
) -> JetsamMarkPruneReport {
    prune_stale_jetsam_marks_in_scratch_with_cgroup(
        phone,
        scratch_dir,
        proc_dir,
        Path::new("/sys/fs/cgroup"),
        min_age,
        false,
    )
}

/// Prune stale dead-PID `x86sim-{jetsam,suspended}` marks for `phone` in the default scratch directory,
/// optionally requiring live cgroup v2 PID confirmation (`require_live_pids = true` for running/paused sims).
pub fn prune_stale_jetsam_marks_for_state(
    phone: &str,
    min_age: Duration,
    require_live_pids: bool,
) -> JetsamMarkPruneReport {
    let Some(scratch) = resolve_x86sim_scratch_dir() else {
        return JetsamMarkPruneReport::default();
    };
    prune_stale_jetsam_marks_in_scratch_with_cgroup(
        phone,
        &scratch,
        Path::new("/proc"),
        Path::new("/sys/fs/cgroup"),
        min_age,
        require_live_pids,
    )
}

/// Prune stale dead-PID `x86sim-{jetsam,suspended}` marks for `phone` in the default scratch directory.
pub fn prune_stale_jetsam_marks(phone: &str, min_age: Duration) -> JetsamMarkPruneReport {
    prune_stale_jetsam_marks_for_state(phone, min_age, false)
}

/// Compute Linux process uptime in seconds from `/proc/<pid>/stat` + `/proc/uptime`,
/// falling back to `/proc/<pid>` mtime vs current wall clock.
fn process_uptime_secs(pid: u32) -> Option<u64> {
    if pid == 0 {
        return None;
    }
    let stat_path = format!("/proc/{pid}/stat");
    if let (Ok(stat), Ok(up_raw)) = (
        std::fs::read_to_string(&stat_path),
        std::fs::read_to_string("/proc/uptime"),
    ) && let Some(sys_up) = up_raw
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<f64>().ok())
    {
        // SAFETY: `sysconf(_SC_CLK_TCK)` is thread-safe and has no preconditions.
        let tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        let clk_tck = if tck > 0 { tck as f64 } else { 100.0 };
        if let Some(secs) = parse_proc_stat_uptime(&stat, sys_up, clk_tck) {
            return Some(secs);
        }
    }

    let proc_dir = format!("/proc/{pid}");
    let meta = std::fs::metadata(proc_dir).ok()?;
    let modified = meta.modified().ok()?;
    SystemTime::now()
        .duration_since(modified)
        .ok()
        .map(|d| d.as_secs())
}

/// Parse `/proc/<pid>/stat` field 22 (`starttime`) into process uptime in seconds.
pub fn parse_proc_stat_uptime(
    stat_content: &str,
    system_uptime_secs: f64,
    clk_tck: f64,
) -> Option<u64> {
    if clk_tck <= 0.0 {
        return None;
    }
    let rparen = stat_content.rfind(')')?;
    let after = stat_content.get(rparen + 1..)?;
    // Field 3 (state) is index 0 after ')'; field 22 (starttime) is index 19.
    let starttime_ticks: u64 = after.split_whitespace().nth(19)?.parse().ok()?;
    let start_secs = starttime_ticks as f64 / clk_tck;
    let uptime = (system_uptime_secs - start_secs).max(0.0);
    Some(uptime.floor() as u64)
}

/// Inspect `/run/user/<uid>/x86sim*/mtlvk*.state` (and `$XDG_RUNTIME_DIR`) when present.
fn inspect_mtlvk_state_files() -> Vec<String> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    // SAFETY: `geteuid` has no preconditions.
    let uid = unsafe { libc::geteuid() };
    dirs.push(PathBuf::from(format!("/run/user/{uid}")));
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR")
        && !xdg.trim().is_empty()
    {
        let p = PathBuf::from(xdg.trim());
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    }

    let mut out = Vec::new();
    for base in dirs {
        let Ok(entries) = std::fs::read_dir(&base) else {
            continue;
        };
        for entry in entries.flatten() {
            let dir_name = entry.file_name();
            let dir_str = dir_name.to_string_lossy();
            if !dir_str.starts_with("x86sim") || !entry.path().is_dir() {
                continue;
            }
            let Ok(sub_entries) = std::fs::read_dir(entry.path()) else {
                continue;
            };
            for sub in sub_entries.flatten() {
                let fname = sub.file_name();
                let fstr = fname.to_string_lossy();
                if fstr.starts_with("mtlvk")
                    && fstr.ends_with(".state")
                    && let Ok(content) = std::fs::read_to_string(sub.path())
                    && let Some(summary) = parse_mtlvk_state_content(&content)
                {
                    out.push(format!("mtlvk_state[{dir_str}/{fstr}]={summary}"));
                }
            }
        }
    }
    out
}

/// Parse `mtlvk*.state` (JSON or key=value lines) extracting `udmabuf` and `mirrored` counters.
pub fn parse_mtlvk_state_content(content: &str) -> Option<String> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        let mut parts = Vec::new();
        if let Some(u) = v.get("udmabuf") {
            parts.push(format!("udmabuf={u}"));
        }
        if let Some(m) = v.get("mirrored") {
            parts.push(format!("mirrored={m}"));
        }
        if !parts.is_empty() {
            return Some(parts.join(", "));
        }
    }

    let mut parts = Vec::new();
    for token in trimmed.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
        let t = token.trim();
        if t.is_empty() {
            continue;
        }
        if let Some((k, v)) = t.split_once('=').or_else(|| t.split_once(':')) {
            let kl = k.trim().to_ascii_lowercase();
            if kl.contains("udmabuf") || kl.contains("mirrored") {
                parts.push(format!("{}={}", k.trim(), v.trim().trim_matches('"')));
            }
        }
    }

    if parts.is_empty() {
        None
    } else {
        Some(parts.join(", "))
    }
}

pub fn parse_wait_still_output(raw: &str, wall_ms: u64) -> SettleResult {
    let trimmed = raw.trim();
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        let settled = v
            .get("settled")
            .or_else(|| v.get("still"))
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let elapsed_ms = v
            .get("elapsed_ms")
            .and_then(Value::as_u64)
            .unwrap_or(wall_ms);
        let moved = v
            .get("moved")
            .and_then(Value::as_bool)
            .unwrap_or(elapsed_ms > 250);
        return SettleResult {
            moved,
            settled,
            elapsed_ms,
            detail: trimmed.to_string(),
        };
    }

    let lower = trimmed.to_ascii_lowercase();
    let settled = !lower.contains("still changing")
        && !lower.contains("timed out")
        && !lower.contains("not settled");
    let elapsed_ms = extract_duration_ms(&lower).unwrap_or(wall_ms);
    let moved = if lower.contains("already still")
        || lower.contains("did not move")
        || lower.contains("nothing moved")
        || lower.contains("was still")
    {
        false
    } else {
        elapsed_ms > 250 || !settled
    };

    SettleResult {
        moved,
        settled,
        elapsed_ms,
        detail: trimmed.to_string(),
    }
}

fn extract_duration_ms(lower: &str) -> Option<u64> {
    let tokens: Vec<&str> = lower.split_whitespace().collect();
    for (i, tok) in tokens.iter().enumerate() {
        let clean = tok.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.');
        if let Some(num) = clean.strip_suffix("ms")
            && let Ok(v) = num.parse::<f64>()
        {
            return Some(v.round() as u64);
        }
        if let Some(num) = clean.strip_suffix('s')
            && !num.is_empty()
            && let Ok(v) = num.parse::<f64>()
        {
            return Some((v * 1000.0).round() as u64);
        }
        if let Ok(v) = clean.parse::<f64>()
            && let Some(next) = tokens.get(i + 1)
        {
            let unit = next.trim_matches(|c: char| !c.is_ascii_alphabetic());
            if unit == "ms" {
                return Some(v.round() as u64);
            }
            if unit == "s" || unit == "sec" || unit == "secs" {
                return Some((v * 1000.0).round() as u64);
            }
        }
    }
    None
}

/// Extract clean bundle ID from `x86sim install` stdout or fallback to `.app/Info.plist`.
pub fn extract_bundle_id(stdout: &str, artifact_path: &Path) -> String {
    let trimmed = stdout.trim();
    if let Ok(v) = serde_json::from_str::<Value>(trimmed)
        && let Some(bid) = v
            .get("bundle_id")
            .or_else(|| v.get("bundleId"))
            .or_else(|| v.get("CFBundleIdentifier"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        return bid.to_string();
    }

    // Look for explicit key/value or reverse-DNS token in stdout lines.
    for line in trimmed.lines().rev() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        if let Some((_, rhs)) = l
            .split_once("bundle_id=")
            .or_else(|| l.split_once("bundle id:"))
            && let Some(tok) = rhs.split_whitespace().next()
        {
            let clean = tok.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ')' | '('));
            if is_probable_bundle_id(clean) {
                return clean.to_string();
            }
        }
        for tok in l.split_whitespace().rev() {
            let clean = tok.trim_matches(|c: char| {
                matches!(c, '"' | '\'' | ',' | ';' | ':' | '(' | ')' | '[' | ']')
            });
            if is_probable_bundle_id(clean) {
                return clean.to_string();
            }
        }
    }

    // Fallback: inspect `<path>/Info.plist` for XML `CFBundleIdentifier`.
    if let Some(bid) = read_bundle_id_from_app_plist(artifact_path) {
        return bid;
    }

    trimmed
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| {
            artifact_path
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default()
        })
}

fn is_probable_bundle_id(token: &str) -> bool {
    if token.len() < 3 || token.contains('/') || token.contains('\\') || token.contains('=') {
        return false;
    }
    let lower = token.to_ascii_lowercase();
    if lower.ends_with(".app")
        || lower.ends_with(".ipa")
        || lower.ends_with(".zip")
        || lower.ends_with(".plist")
        || lower.ends_with(".xcarchive")
        || lower.ends_with(".png")
    {
        return false;
    }
    let mut parts = token.split('.');
    let Some(first) = parts.next() else {
        return false;
    };
    let rest: Vec<&str> = parts.collect();
    if rest.is_empty() || first.is_empty() {
        return false;
    }
    if !first.chars().all(|c| c.is_ascii_alphabetic() || c == '-') {
        return false;
    }
    rest.iter().all(|p| {
        !p.is_empty()
            && p.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    })
}

fn read_bundle_id_from_app_plist(artifact_path: &Path) -> Option<String> {
    let plist_path = if artifact_path.is_dir() {
        artifact_path.join("Info.plist")
    } else {
        return None;
    };
    let raw = std::fs::read_to_string(plist_path).ok()?;
    let key_idx = raw.find("<key>CFBundleIdentifier</key>")?;
    let after = &raw[key_idx + "<key>CFBundleIdentifier</key>".len()..];
    let str_start = after.find("<string>")? + "<string>".len();
    let after_start = &after[str_start..];
    let str_end = after_start.find("</string>")?;
    let bid = after_start[..str_end].trim();
    if bid.is_empty() {
        None
    } else {
        Some(bid.to_string())
    }
}

/// Parse `x86sim snapshot --compact` output in EITHER JSON format OR `x86sim v0.18.0+`
/// compact text format, returning `Err(IosmuxError::Parse)` on unrecognized garbage.
/// Always calls `.finalize()` so `rev`, `screen_identity`, and secret redaction are populated.
pub fn parse_x86sim_snapshot(raw: &str) -> Result<AxSnapshot> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(IosmuxError::Parse {
            context: "x86sim snapshot".into(),
            detail: "empty snapshot output".into(),
        });
    }

    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return parse_x86sim_snapshot_json(trimmed);
    }

    parse_x86sim_snapshot_compact_text(trimmed)
}

fn parse_x86sim_snapshot_json(trimmed: &str) -> Result<AxSnapshot> {
    let v: Value = serde_json::from_str(trimmed).map_err(|e| IosmuxError::Parse {
        context: "x86sim snapshot json".into(),
        detail: e.to_string(),
    })?;

    let elements = if let Some(arr) = v.as_array() {
        arr.clone()
    } else {
        v.get("elements")
            .or_else(|| v.get("nodes"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };

    let mut nodes = Vec::with_capacity(elements.len());
    for (i, el) in elements.iter().enumerate() {
        let ref_id = el
            .get("ref")
            .or_else(|| el.get("ref_id"))
            .and_then(Value::as_str)
            .map(|r| {
                if r.starts_with('@') {
                    r.to_string()
                } else {
                    format!("@{r}")
                }
            })
            .or_else(|| Some(format!("@e{}", i + 1)));
        let id = el
            .get("id")
            .or_else(|| el.get("identifier"))
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .or_else(|| ref_id.clone())
            .unwrap_or_else(|| format!("@e{}", i + 1));
        let is_ocr = el.get("ocr").and_then(Value::as_bool).unwrap_or(false)
            || el
                .get("layer")
                .and_then(Value::as_str)
                .is_some_and(|s| s.eq_ignore_ascii_case("ocr"))
            || el
                .get("source")
                .and_then(Value::as_str)
                .is_some_and(|s| s.eq_ignore_ascii_case("ocr"));
        let role = if is_ocr {
            "ocr".to_string()
        } else {
            el.get("role")
                .or_else(|| el.get("type"))
                .and_then(Value::as_str)
                .unwrap_or("element")
                .to_string()
        };
        let label = el
            .get("label")
            .or_else(|| el.get("title"))
            .or_else(|| el.get("text"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let value = el.get("value").and_then(|val| match val {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            Value::Bool(b) => Some(b.to_string()),
            _ => None,
        });
        let frame = parse_frame(el);
        let activation_point = parse_activation_point(el);
        let occluded = el
            .get("occluded")
            .or_else(|| el.get("covered"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let under = el
            .get("under")
            .or_else(|| el.get("covered_by"))
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let is_secure = el
            .get("is_secure")
            .or_else(|| el.get("secure"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let hidden_content_below = el
            .get("hidden_content_below")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let clickable = el
            .get("actionable")
            .or_else(|| el.get("clickable"))
            .and_then(Value::as_bool)
            .unwrap_or_else(|| role_is_clickable(&role));

        nodes.push(AxNode {
            id,
            ref_id,
            role,
            label,
            value,
            clickable,
            frame,
            hidden_content_below,
            occluded: occluded || under.is_some(),
            under,
            activation_point,
            is_secure,
        });
    }

    let pw = v
        .get("screen")
        .and_then(|s| s.get("width"))
        .or_else(|| v.get("point_width"))
        .or_else(|| v.get("width"))
        .and_then(Value::as_f64)
        .unwrap_or(402.0) as f32;
    let ph = v
        .get("screen")
        .and_then(|s| s.get("height"))
        .or_else(|| v.get("point_height"))
        .or_else(|| v.get("height"))
        .and_then(Value::as_f64)
        .unwrap_or(874.0) as f32;
    let front_bundle_id = v
        .get("front_bundle_id")
        .or_else(|| v.get("front"))
        .or_else(|| v.get("bundle_id"))
        .and_then(Value::as_str)
        .or_else(|| {
            v.get("app").and_then(|a| {
                a.as_str().or_else(|| {
                    a.get("bundle_id")
                        .or_else(|| a.get("bundleId"))
                        .and_then(Value::as_str)
                })
            })
        })
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "-")
        .map(ToString::to_string);

    Ok(AxSnapshot {
        source: AxSource::X86Sim,
        point_width: pw,
        point_height: ph,
        front_bundle_id,
        rev: String::new(),
        screen_identity: String::new(),
        nodes,
    }
    .finalize())
}

fn parse_x86sim_snapshot_compact_text(trimmed: &str) -> Result<AxSnapshot> {
    let mut point_width: f32 = 402.0;
    let mut point_height: f32 = 874.0;
    let mut front_bundle_id: Option<String> = None;
    let mut saw_header = false;
    let mut nodes: Vec<AxNode> = Vec::new();

    for raw_line in trimmed.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        if let Some((w, h, front)) = parse_compact_header_line(line) {
            saw_header = true;
            if let Some(pw) = w {
                point_width = pw;
            }
            if let Some(ph) = h {
                point_height = ph;
            }
            if front.is_some() {
                front_bundle_id = front;
            }
            continue;
        }

        if let Some(node) = parse_compact_element_line(line) {
            nodes.push(node);
        }
    }

    if nodes.is_empty() && !saw_header {
        return Err(IosmuxError::Parse {
            context: "x86sim snapshot".into(),
            detail: format!(
                "unrecognized snapshot output (0 nodes, no header): {}",
                trimmed.chars().take(160).collect::<String>()
            ),
        });
    }

    Ok(AxSnapshot {
        source: AxSource::X86Sim,
        point_width,
        point_height,
        front_bundle_id,
        rev: String::new(),
        screen_identity: String::new(),
        nodes,
    }
    .finalize())
}

/// Parse a header line such as:
/// `device bench-ocr · 402x874 pt · front com.apple.Preferences`
/// or `screen 402x874 pt · front com.apple.Preferences`
fn parse_compact_header_line(line: &str) -> Option<(Option<f32>, Option<f32>, Option<String>)> {
    let is_header = line.starts_with("device ")
        || line.starts_with("screen ")
        || (line.contains(" pt") && (line.contains('·') || line.contains("front ")));
    if !is_header {
        return None;
    }

    let mut width = None;
    let mut height = None;
    let mut front = None;

    for segment in line.split(['·', '|']) {
        let seg = segment.trim();
        if let Some((w, h)) = extract_dims_from_segment(seg) {
            width = Some(w);
            height = Some(h);
        }
        if let Some(rest) = seg.strip_prefix("front ") {
            let bundle = rest
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | '"'));
            if !bundle.is_empty() && bundle != "-" {
                front = Some(bundle.to_string());
            }
        }
    }

    Some((width, height, front))
}

fn extract_dims_from_segment(seg: &str) -> Option<(f32, f32)> {
    for tok in seg.split_whitespace() {
        if let Some((w_s, h_s)) = tok.split_once('x').or_else(|| tok.split_once('×'))
            && let (Ok(w), Ok(h)) = (w_s.parse::<f32>(), h_s.parse::<f32>())
            && w > 0.0
            && h > 0.0
        {
            return Some((w, h));
        }
    }
    None
}

/// Parse a compact element line such as:
/// `@e6 button "General" id=com.apple.settings.general [covered] (201,338)`
fn parse_compact_element_line(line: &str) -> Option<AxNode> {
    let (ref_id, role, mut rest) = if line.starts_with('@') {
        let (r, after_ref) = split_first_ws(line)?;
        let (role_tok, after_role) = split_first_ws(after_ref.trim_start())?;
        (Some(r.to_string()), role_tok.to_string(), after_role.trim())
    } else {
        let after_ocr = line.strip_prefix("[ocr]")?;
        (None, "ocr".to_string(), after_ocr.trim())
    };

    // Extract trailing coordinate `(x,y)` or `(x, y)` or `(x,y pt)`.
    let mut activation_point = None;
    if let Some((before_pt, pt)) = strip_trailing_point(rest) {
        activation_point = Some(pt);
        rest = before_pt.trim();
    }

    let mut label = String::new();
    let mut id = String::new();
    let mut value: Option<String> = None;
    let mut occluded = false;
    let mut under: Option<String> = None;
    let mut is_secure = false;
    let mut hidden_content_below = false;
    let mut explicit_clickable: Option<bool> = None;

    let bytes = rest.as_bytes();
    let mut idx = 0usize;
    let mut saw_label = false;

    while idx < bytes.len() {
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx >= bytes.len() {
            break;
        }

        let slice = &rest[idx..];
        if slice.starts_with('"') {
            if let Some((quoted, consumed)) = parse_quoted_str(slice) {
                if !saw_label {
                    label = quoted;
                    saw_label = true;
                }
                idx += consumed;
                continue;
            }
        } else if slice.starts_with('[')
            && let Some(end_rel) = slice.find(']')
        {
            let bracket_content = &slice[1..end_rel];
            parse_bracket_flags(
                bracket_content,
                &mut occluded,
                &mut under,
                &mut is_secure,
                &mut hidden_content_below,
                &mut explicit_clickable,
            );
            idx += end_rel + 1;
            continue;
        }

        // Key=value tokens (`id=...`, `val=...`, `value=...`, `under=...`) or bare words.
        if let Some(after_id) = slice.strip_prefix("id=") {
            let (v, consumed) = parse_kv_value(after_id);
            id = v;
            idx += "id=".len() + consumed;
            continue;
        }
        if let Some(after_val) = slice
            .strip_prefix("value=")
            .or_else(|| slice.strip_prefix("val="))
        {
            let prefix_len = if slice.starts_with("value=") { 6 } else { 4 };
            let (v, consumed) = parse_kv_value(after_val);
            if !v.is_empty() {
                value = Some(v);
            }
            idx += prefix_len + consumed;
            continue;
        }
        if let Some(after_under) = slice.strip_prefix("under=") {
            let (v, consumed) = parse_kv_value(after_under);
            if !v.is_empty() {
                occluded = true;
                under = Some(v);
            }
            idx += "under=".len() + consumed;
            continue;
        }

        // Skip unrecognized token safely.
        let step = slice
            .find(char::is_whitespace)
            .unwrap_or(slice.len())
            .max(1);
        idx += step;
    }

    if id.is_empty() {
        id = ref_id.clone().unwrap_or_default();
    }

    let frame = match activation_point {
        Some((cx, cy)) => RectF32 {
            x: cx,
            y: cy,
            w: 0.0,
            h: 0.0,
        },
        None => RectF32::default(),
    };

    let clickable = explicit_clickable.unwrap_or_else(|| role_is_clickable(&role));

    Some(AxNode {
        id,
        ref_id,
        role,
        label,
        value,
        clickable,
        frame,
        hidden_content_below,
        occluded: occluded || under.is_some(),
        under,
        activation_point,
        is_secure,
    })
}

fn split_first_ws(s: &str) -> Option<(&str, &str)> {
    let trimmed = s.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.find(char::is_whitespace) {
        Some(pos) => Some((&trimmed[..pos], &trimmed[pos..])),
        None => Some((trimmed, "")),
    }
}

fn parse_quoted_str(s: &str) -> Option<(String, usize)> {
    let mut chars = s.char_indices();
    let (_, first) = chars.next()?;
    if first != '"' {
        return None;
    }
    let mut out = String::new();
    let mut escaped = false;
    for (i, ch) in chars {
        if escaped {
            out.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Some((out, i + 1));
        } else {
            out.push(ch);
        }
    }
    Some((out, s.len()))
}

fn parse_kv_value(s: &str) -> (String, usize) {
    if s.starts_with('"')
        && let Some((quoted, consumed)) = parse_quoted_str(s)
    {
        return (quoted, consumed);
    }
    let end = s
        .find(|c: char| c.is_whitespace() || c == '[' || c == '(')
        .unwrap_or(s.len());
    (s[..end].to_string(), end)
}

fn parse_bracket_flags(
    content: &str,
    occluded: &mut bool,
    under: &mut Option<String>,
    is_secure: &mut bool,
    hidden_content_below: &mut bool,
    explicit_clickable: &mut Option<bool>,
) {
    for raw_part in content.split(',') {
        let part = raw_part.trim();
        if part.is_empty() {
            continue;
        }
        let lower = part.to_ascii_lowercase();
        if lower == "covered" || lower == "occluded" {
            *occluded = true;
        } else if let Some(u) = part
            .strip_prefix("covered:")
            .or_else(|| part.strip_prefix("covered="))
            .or_else(|| part.strip_prefix("covered by "))
            .or_else(|| part.strip_prefix("under:"))
            .or_else(|| part.strip_prefix("under="))
        {
            *occluded = true;
            let trimmed_u = u.trim();
            if !trimmed_u.is_empty() {
                *under = Some(trimmed_u.to_string());
            }
        } else if lower == "secure" {
            *is_secure = true;
        } else if lower == "more-below" || lower == "hidden-below" {
            *hidden_content_below = true;
        } else if lower == "disabled" {
            *explicit_clickable = Some(false);
        } else if lower == "actionable" || lower == "clickable" {
            *explicit_clickable = Some(true);
        }
    }
}

fn strip_trailing_point(s: &str) -> Option<(&str, (f32, f32))> {
    let trimmed = s.trim_end();
    if !trimmed.ends_with(')') {
        return None;
    }
    let open = trimmed.rfind('(')?;
    let inside = &trimmed[open + 1..trimmed.len() - 1];
    let cleaned = inside
        .trim()
        .trim_end_matches("points")
        .trim_end_matches("pt")
        .trim();
    let (x_s, y_s) = cleaned.split_once(',')?;
    let x = x_s.trim().parse::<f32>().ok()?;
    let y = y_s.trim().parse::<f32>().ok()?;
    Some((&trimmed[..open], (x, y)))
}

fn role_is_clickable(role: &str) -> bool {
    matches!(
        role.to_ascii_lowercase().as_str(),
        "button"
            | "cell"
            | "tab"
            | "link"
            | "switch"
            | "icon"
            | "textfield"
            | "securetextfield"
            | "searchfield"
            | "slider"
            | "stepper"
            | "segmentedcontrol"
            | "checkbox"
            | "menuitem"
            | "control"
            | "toggle"
            | "picker"
    )
}

fn parse_activation_point(el: &Value) -> Option<(f32, f32)> {
    let pt = el
        .get("activation_point")
        .or_else(|| el.get("activationPoint"))
        .or_else(|| el.get("center"))?;
    if let Some(arr) = pt.as_array()
        && arr.len() >= 2
    {
        return Some((arr[0].as_f64()? as f32, arr[1].as_f64()? as f32));
    }
    if let (Some(x), Some(y)) = (
        pt.get("x").and_then(Value::as_f64),
        pt.get("y").and_then(Value::as_f64),
    ) {
        return Some((x as f32, y as f32));
    }
    None
}

fn parse_frame(el: &Value) -> RectF32 {
    if let Some(f) = el.get("frame") {
        if let Some(arr) = f.as_array()
            && arr.len() >= 4
        {
            return RectF32 {
                x: arr[0].as_f64().unwrap_or(0.0) as f32,
                y: arr[1].as_f64().unwrap_or(0.0) as f32,
                w: arr[2].as_f64().unwrap_or(0.0) as f32,
                h: arr[3].as_f64().unwrap_or(0.0) as f32,
            };
        }
        return RectF32 {
            x: f.get("x").and_then(Value::as_f64).unwrap_or(0.0) as f32,
            y: f.get("y").and_then(Value::as_f64).unwrap_or(0.0) as f32,
            w: f.get("width")
                .or_else(|| f.get("w"))
                .and_then(Value::as_f64)
                .unwrap_or(0.0) as f32,
            h: f.get("height")
                .or_else(|| f.get("h"))
                .and_then(Value::as_f64)
                .unwrap_or(0.0) as f32,
        };
    }
    RectF32 {
        x: el.get("x").and_then(Value::as_f64).unwrap_or(0.0) as f32,
        y: el.get("y").and_then(Value::as_f64).unwrap_or(0.0) as f32,
        w: el.get("w").and_then(Value::as_f64).unwrap_or(0.0) as f32,
        h: el.get("h").and_then(Value::as_f64).unwrap_or(0.0) as f32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_device_config(binary: &str) -> DeviceConfig {
        toml::from_str(&format!(
            r#"
id = "x86sim-local"
driver = "x86sim"
kind = "x86sim"
udid = "bench-ocr"
binary = "{binary}"
fidelity = "fast"
park_mode = "pause"
simfb_max_inflight = 1
darling_rpc_spin = 256
io_boot_max = "400M"
max_uptime_secs = 82800
"#
        ))
        .unwrap()
    }

    #[test]
    fn parses_compact_text_snapshot_with_header_refs_covered_and_points() {
        let raw = r#"
device bench-ocr · 402x874 pt · front com.apple.Preferences
@e1 heading "Settings" (201,64)
@e6 button "General" id=com.apple.settings.general [covered] (201,338)
@e7 secureTextField "Password" val="super-secret" id=pw.field [covered:Alert] (201,420)
"#;
        let snap = parse_x86sim_snapshot(raw).expect("compact text should parse");
        assert_eq!(snap.source, AxSource::X86Sim);
        assert_eq!(snap.point_width, 402.0);
        assert_eq!(snap.point_height, 874.0);
        assert_eq!(
            snap.front_bundle_id.as_deref(),
            Some("com.apple.Preferences")
        );
        assert_eq!(snap.rev.len(), 16);
        assert_eq!(snap.screen_identity, "com.apple.Preferences|Settings");
        assert_eq!(snap.nodes.len(), 3);

        let general = &snap.nodes[1];
        assert_eq!(general.ref_id.as_deref(), Some("@e6"));
        assert_eq!(general.role, "button");
        assert_eq!(general.label, "General");
        assert_eq!(general.id, "com.apple.settings.general");
        assert!(general.clickable);
        assert!(general.occluded);
        assert_eq!(general.under, None);
        assert_eq!(general.activation_point, Some((201.0, 338.0)));
        assert_eq!(general.frame.center(), (201.0, 338.0));

        let pw = &snap.nodes[2];
        assert_eq!(pw.ref_id.as_deref(), Some("@e7"));
        assert!(pw.is_secure);
        assert_eq!(pw.value.as_deref(), Some("[REDACTED]"));
        assert!(pw.occluded);
        assert_eq!(pw.under.as_deref(), Some("Alert"));
        assert_eq!(pw.activation_point, Some((201.0, 420.0)));
    }

    #[test]
    fn parses_compact_snapshot_json() {
        let raw = r#"{"screen":{"width":402,"height":874},"front":"com.apple.Preferences","elements":[{"ref":"@e6","role":"button","label":"General","id":"com.apple.settings.general","frame":[16,120,370,44],"covered":true,"under":"Sheet"}]}"#;
        let snap = parse_x86sim_snapshot(raw).expect("json snapshot should parse");
        assert_eq!(snap.source, AxSource::X86Sim);
        assert_eq!(snap.point_width, 402.0);
        assert_eq!(snap.point_height, 874.0);
        assert_eq!(
            snap.front_bundle_id.as_deref(),
            Some("com.apple.Preferences")
        );
        assert_eq!(snap.rev.len(), 16);
        assert_eq!(snap.nodes.len(), 1);
        assert_eq!(snap.nodes[0].ref_id.as_deref(), Some("@e6"));
        assert_eq!(snap.nodes[0].id, "com.apple.settings.general");
        assert_eq!(snap.nodes[0].label, "General");
        assert!(snap.nodes[0].clickable);
        assert!(snap.nodes[0].occluded);
        assert_eq!(snap.nodes[0].under.as_deref(), Some("Sheet"));
        assert_eq!(snap.nodes[0].frame.w, 370.0);
    }

    #[test]
    fn rejects_garbage_and_empty_snapshot_output() {
        assert!(matches!(
            parse_x86sim_snapshot(""),
            Err(IosmuxError::Parse { .. })
        ));
        assert!(matches!(
            parse_x86sim_snapshot("error: simulator disconnected\nsomething unexpected"),
            Err(IosmuxError::Parse { .. })
        ));
        assert!(matches!(
            parse_x86sim_snapshot("{not valid json"),
            Err(IosmuxError::Parse { .. })
        ));
        // Valid header with 0 elements should succeed.
        let empty_screen =
            parse_x86sim_snapshot("device bench-ocr · 402x874 pt · front com.apple.springboard")
                .expect("valid header with 0 nodes should parse");
        assert_eq!(empty_screen.nodes.len(), 0);
        assert_eq!(
            empty_screen.front_bundle_id.as_deref(),
            Some("com.apple.springboard")
        );
    }

    #[tokio::test]
    async fn check_exit_1_tolerant_json_parsing() {
        // Simulates `x86sim check --json --no-aot` exiting with code 1 when one host check fails
        // while stdout still contains valid JSON with device states.
        let drv = X86SimDriver::new(test_device_config("/bin/sh"));
        let val = drv
            .run_cli_json_tolerant(&[
                "-c",
                r#"printf 'warning: optional tool missing\n{"ready":false,"phones":[{"name":"bench-ocr","state":"paused"}]}\n'; exit 1"#,
            ])
            .await
            .expect("exit-1 with valid JSON stdout must succeed");

        assert_eq!(val.get("ready").and_then(Value::as_bool), Some(false));
        let info = extract_phone_runtime_info(&val, Some("bench-ocr")).unwrap();
        assert_eq!(info.state, "paused");
    }

    #[test]
    fn parses_proc_stat_uptime_and_mtlvk_state() {
        // Field 2 has spaces and parentheses; field 22 (index 19 after ')') = 10000 ticks (=100s)
        let stat =
            "12345 (x86sim (a64)) S 1 12345 12345 0 -1 4194304 10 0 0 0 5 2 0 0 20 0 4 0 10000 0 0";
        let up = parse_proc_stat_uptime(stat, 85_000.0, 100.0).unwrap();
        assert_eq!(up, 84_900);

        assert_eq!(
            parse_mtlvk_state_content(r#"{"udmabuf":true,"mirrored":0}"#).as_deref(),
            Some("udmabuf=true, mirrored=0")
        );
        assert_eq!(
            parse_mtlvk_state_content("udmabuf=1 mirrored=0\n").as_deref(),
            Some("udmabuf=1, mirrored=0")
        );
    }

    #[test]
    fn extracts_clean_bundle_id_from_stdout_and_plist() {
        let out =
            "Converting ARM64 IPA...\nInstalling...\nInstalled com.example.MyApp successfully\n";
        assert_eq!(
            extract_bundle_id(out, Path::new("/tmp/MyApp.ipa")),
            "com.example.MyApp"
        );

        let app_dir =
            std::env::temp_dir().join(format!("iosmux-test-app-{}.app", std::process::id()));
        std::fs::create_dir_all(&app_dir).unwrap();
        std::fs::write(
            app_dir.join("Info.plist"),
            r#"<?xml version="1.0"?><plist><dict><key>CFBundleIdentifier</key><string>com.example.FromPlist</string></dict></plist>"#,
        )
        .unwrap();
        assert_eq!(extract_bundle_id("ok\n", &app_dir), "com.example.FromPlist");
        let _ = std::fs::remove_dir_all(&app_dir);
    }

    #[test]
    fn tuned_env_sets_polaris_and_io_knobs() {
        let drv = X86SimDriver::new(test_device_config("x86sim"));
        let envs = drv.tuned_env_pairs();
        assert!(envs.contains(&("SIMFB_MAX_INFLIGHT", "1".into())));
        assert!(envs.contains(&("DARLING_RPC_SPIN", "256".into())));
        assert!(envs.contains(&("SIMFB_SURFACE_LOCK", "0".into())));
        assert!(envs.contains(&("SIMFB_COPY_THREADS", "4".into())));
        assert!(envs.contains(&("X86SIM_IO_BOOT_MAX", "400M".into())));
        assert!(envs.contains(&("X86SIM_IO_TEST_MAX", "400M".into())));

        assert_eq!(
            drv.stream_command(None).unwrap(),
            vec!["x86sim", "serve", "--listen", "127.0.0.1:7380"]
        );
        assert_eq!(
            drv.stream_command(Some(8088)).unwrap(),
            vec!["x86sim", "serve", "--listen", "127.0.0.1:8088"]
        );
    }

    #[tokio::test]
    async fn secret_type_text_never_leaks_value_on_error() {
        let drv = X86SimDriver::new(test_device_config("false"));
        let err = drv
            .type_text("top-secret-password-999", true)
            .await
            .expect_err("false should fail");
        let msg = err.to_string();
        assert!(!msg.contains("top-secret-password-999"));
        assert!(msg.contains("[REDACTED]"));
    }

    #[test]
    fn parses_wait_still_text_and_json() {
        let ok = parse_wait_still_output("still after 420 ms", 450);
        assert!(ok.settled);
        assert!(ok.moved);
        assert_eq!(ok.elapsed_ms, 420);

        let changing = parse_wait_still_output("still changing after 10s", 10_010);
        assert!(!changing.settled);
        assert!(changing.moved);
        assert_eq!(changing.elapsed_ms, 10_000);

        let nothing_moved =
            parse_wait_still_output("the screen was still (nothing moved in 0.6 s)", 610);
        assert!(nothing_moved.settled);
        assert!(!nothing_moved.moved);
        assert_eq!(nothing_moved.elapsed_ms, 600);

        let js = parse_wait_still_output(r#"{"settled":true,"moved":false,"elapsed_ms":120}"#, 150);
        assert!(js.settled);
        assert!(!js.moved);
        assert_eq!(js.elapsed_ms, 120);
    }

    #[test]
    fn parses_listapps_wrapped_object_and_merges_native_audit() {
        let wrapped = json!({
            "apps": {
                "com.apple.Preferences": {
                    "CFBundleDisplayName": "Settings",
                    "ApplicationType": "System",
                    "CFBundleShortVersionString": "1.0"
                },
                "com.example.App": {
                    "name": "Example",
                    "type": "User"
                }
            }
        });
        let apps = parse_x86sim_listapps(&wrapped);
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[0].bundle_id, "com.apple.Preferences");
        assert_eq!(apps[0].name, "Settings");
        assert_eq!(apps[1].bundle_id, "com.example.App");
        assert_eq!(apps[1].name, "Example");

        assert_eq!(
            DeviceOrientation::parse_str("landscape-left"),
            Some(DeviceOrientation::LandscapeLeft)
        );
        assert_eq!(
            DeviceOrientation::parse_str("portrait-upside-down"),
            Some(DeviceOrientation::PortraitUpsideDown)
        );

        let mut rep = AxAuditReport {
            source: "iosmux-core".into(),
            screen_identity: "test".into(),
            rev: "abc".into(),
            total_nodes: 2,
            interactive_nodes: 1,
            error_count: 0,
            warning_count: 0,
            passed: true,
            issues: vec![],
            native_raw: None,
        };
        let native = json!({
            "findings": [
                {
                    "ref": "e29",
                    "rule": "hit-region",
                    "severity": "warning",
                    "role": "adjustable",
                    "label": "Search",
                    "frame": [161.0, 703.8, 80.0, 30.0],
                    "message": "touch target 80 x 30 pt is smaller than 44 x 44 pt"
                }
            ]
        });
        merge_x86sim_audit_findings(&mut rep, &native);
        assert_eq!(rep.issues.len(), 1);
        assert_eq!(rep.warning_count, 1);
        assert_eq!(rep.issues[0].ref_id.as_deref(), Some("@e29"));
    }

    #[test]
    fn parses_x86sim_saved_list_json() {
        let raw = json!({
            "schema": 1,
            "saved": [
                {
                    "name": "bench-base",
                    "from": "pilot-iphone",
                    "model": "iPhone 17 Pro",
                    "runtime": "ios-27.2-24B8117-arm64",
                    "home_reached": true,
                    "size_mb": 2024,
                    "path": "/tmp/saved/bench-base"
                }
            ]
        });
        let list = parse_x86sim_saved_list(&raw);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "bench-base");
        assert_eq!(list[0].size_mb, Some(2024));
        assert!(list[0].home_reached);
    }

    #[test]
    fn classifies_multi_os_x86sim_device_kinds_and_load_limit_env() {
        assert_eq!(
            classify_x86sim_device_kind("watchos-27.2", "Apple Watch Ultra 4"),
            DeviceKind::X86SimWatch
        );
        assert_eq!(
            classify_x86sim_device_kind("xros-27.2", "Apple Vision Pro"),
            DeviceKind::X86SimVision
        );
        assert_eq!(
            classify_x86sim_device_kind("tvos-27.2", "Apple TV 4K"),
            DeviceKind::X86SimTv
        );
        assert_eq!(
            classify_x86sim_device_kind("ios-27.2", "iPhone Duo"),
            DeviceKind::X86SimDuo
        );
        assert_eq!(
            classify_x86sim_device_kind("ios-27.2", "iPhone 17 Pro"),
            DeviceKind::X86Sim
        );

        let mut cfg: DeviceConfig = serde_json::from_value(json!({
            "id": "x86sim-watch",
            "driver": "x86sim",
            "kind": "x86sim_watch",
            "udid": "watch",
            "ignore_load_limit": false
        }))
        .expect("valid DeviceConfig");
        let drv_default = X86SimDriver::new(cfg.clone());
        assert!(
            !drv_default
                .tuned_env_pairs()
                .iter()
                .any(|(k, _)| *k == "X86SIM_MAX_LOAD")
        );

        cfg.ignore_load_limit = true;
        let drv_override = X86SimDriver::new(cfg.clone());
        let v18 = iosmux_core::parse_x86sim_version("0.18.0").unwrap();
        let v19_0 = iosmux_core::parse_x86sim_version("0.19.0").unwrap();
        let v19_1_rc = iosmux_core::parse_x86sim_version("0.19.1-rc1").unwrap();
        let v19_1 = iosmux_core::parse_x86sim_version("0.19.1").unwrap();
        let v20 = iosmux_core::parse_x86sim_version("0.20.0").unwrap();

        assert!(
            drv_override
                .tuned_env_pairs_for_version(Some(&v18))
                .iter()
                .any(|(k, v)| *k == "X86SIM_MAX_LOAD" && v == "0")
        );

        // Auto (None): guard ON for < 0.19.1, 0.19.1-rc1, and unparseable/unknown versions (#843).
        for ver in [None, Some(&v18), Some(&v19_0), Some(&v19_1_rc)] {
            let pairs = drv_override.tuned_env_pairs_for_version(ver);
            assert!(
                pairs
                    .iter()
                    .any(|(k, v)| *k == "X86SIM_A64_JITCACHE_AUTOSAVE" && v == "0"),
                "expected guard ON for version {ver:?}"
            );
            assert!(
                pairs
                    .iter()
                    .any(|(k, v)| *k == "X86SIM_A64_AOT_LIVE" && v == "0"),
                "expected AOT_LIVE guard ON for version {ver:?}"
            );
        }

        // Auto (None): live autosave allowed on >= 0.19.1 (#844 + dynarmic#19 / #851).
        for ver in [Some(&v19_1), Some(&v20)] {
            let pairs = drv_override.tuned_env_pairs_for_version(ver);
            assert!(
                !pairs
                    .iter()
                    .any(|(k, _)| *k == "X86SIM_A64_JITCACHE_AUTOSAVE"
                        || *k == "X86SIM_A64_AOT_LIVE"),
                "expected live autosave allowed for version {ver:?}"
            );
        }

        // Explicit Some(true): always guards, even on >= 0.19.1.
        let mut cfg_force_on = cfg.clone();
        cfg_force_on.disable_shared_jitcache_autosave = Some(true);
        let drv_force_on = X86SimDriver::new(cfg_force_on);
        assert!(
            drv_force_on
                .tuned_env_pairs_for_version(Some(&v19_1))
                .iter()
                .any(|(k, v)| *k == "X86SIM_A64_JITCACHE_AUTOSAVE" && v == "0")
        );
        assert!(
            drv_force_on
                .tuned_env_pairs_for_version(Some(&v20))
                .iter()
                .any(|(k, v)| *k == "X86SIM_A64_AOT_LIVE" && v == "0")
        );

        // Explicit Some(false): always disables guard, even on < 0.19.1 or unknown.
        cfg.disable_shared_jitcache_autosave = Some(false);
        let drv_opt_out = X86SimDriver::new(cfg);
        assert!(
            !drv_opt_out
                .tuned_env_pairs_for_version(Some(&v18))
                .iter()
                .any(|(k, _)| *k == "X86SIM_A64_JITCACHE_AUTOSAVE" || *k == "X86SIM_A64_AOT_LIVE")
        );
        assert!(
            !drv_opt_out
                .tuned_env_pairs_for_version(None)
                .iter()
                .any(|(k, _)| *k == "X86SIM_A64_JITCACHE_AUTOSAVE" || *k == "X86SIM_A64_AOT_LIVE")
        );

        assert!(format_inotify_instance_warning(1024).is_some());
        assert!(format_inotify_instance_warning(4096).is_none());
        assert!(format_inotify_instance_warning(8192).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn auto_detects_installed_x86sim_version_for_jitcache_guard() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "iosmux-x86sim-ver-probe-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let make_fake_x86sim = |name: &str, banner: &str| -> PathBuf {
            let p = root.join(name);
            let script = format!("#!/bin/sh\necho '{}'\n", banner.replace('\'', "'\\''"));
            std::fs::write(&p, script).unwrap();
            let mut perms = std::fs::metadata(&p).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&p, perms).unwrap();
            p
        };

        let cases = [
            ("v018", "x86Sim 0.18.0 (Darling abc, userns mode)", true),
            ("v0190", "x86Sim 0.19.0 (Darling abc, userns mode)", true),
            (
                "v0191rc1",
                "x86Sim 0.19.1-rc1 (Darling abc, userns mode)",
                true,
            ),
            ("v0191", "x86Sim 0.19.1 (Darling abc, userns mode)", false),
            ("v0200", "x86Sim 0.20.0 (Darling abc, userns mode)", false),
            ("garbage", "x86Sim unknown-dev-build", true),
        ];

        for (name, banner, expect_guard) in cases {
            let bin = make_fake_x86sim(name, banner);
            let cfg: DeviceConfig = serde_json::from_value(json!({
                "id": format!("x86-{name}"),
                "driver": "x86sim",
                "kind": "x86sim",
                "udid": "phone",
                "binary": bin.to_string_lossy(),
            }))
            .unwrap();
            let drv = X86SimDriver::new(cfg);
            let pairs = drv.tuned_env_pairs();
            assert_eq!(
                pairs
                    .iter()
                    .any(|(k, v)| *k == "X86SIM_A64_JITCACHE_AUTOSAVE" && v == "0"),
                expect_guard,
                "JITCACHE_AUTOSAVE mismatch for {name} ({banner})"
            );
            assert_eq!(
                pairs
                    .iter()
                    .any(|(k, v)| *k == "X86SIM_A64_AOT_LIVE" && v == "0"),
                expect_guard,
                "AOT_LIVE mismatch for {name} ({banner})"
            );
        }

        // Verify explicit override wins over probed version in end-to-end driver.
        let bin_191 = root.join("v0191");
        let cfg_force_true: DeviceConfig = serde_json::from_value(json!({
            "id": "x86-force-true",
            "driver": "x86sim",
            "kind": "x86sim",
            "udid": "phone",
            "binary": bin_191.to_string_lossy(),
            "disable_shared_jitcache_autosave": true,
        }))
        .unwrap();
        assert!(
            X86SimDriver::new(cfg_force_true)
                .tuned_env_pairs()
                .iter()
                .any(|(k, v)| *k == "X86SIM_A64_JITCACHE_AUTOSAVE" && v == "0")
        );

        let bin_180 = root.join("v018");
        let cfg_force_false: DeviceConfig = serde_json::from_value(json!({
            "id": "x86-force-false",
            "driver": "x86sim",
            "kind": "x86sim",
            "udid": "phone",
            "binary": bin_180.to_string_lossy(),
            "disable_shared_jitcache_autosave": false,
        }))
        .unwrap();
        assert!(
            !X86SimDriver::new(cfg_force_false)
                .tuned_env_pairs()
                .iter()
                .any(|(k, _)| *k == "X86SIM_A64_JITCACHE_AUTOSAVE" || *k == "X86SIM_A64_AOT_LIVE")
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    fn make_executable_file(path: &Path) {
        use std::os::unix::fs::PermissionsExt;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, "#!/bin/sh\nexit 0\n").unwrap();
        let mut perms = std::fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(path, perms).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn resolve_raw_launcher_matches_appimage_version_and_highest_semver() {
        let root = std::env::temp_dir().join(format!(
            "iosmux-x86sim-launcher-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let data_home = root.join("share");
        let opt_dir = root.join("opt");
        let bin_dir = root.join("bin");
        std::fs::create_dir_all(&opt_dir).unwrap();
        std::fs::create_dir_all(&bin_dir).unwrap();

        let launcher_0_2 = data_home.join("x86sim/app/0.2.0/tools/launcher/target/release/x86sim");
        let launcher_0_12 =
            data_home.join("x86sim/app/0.12.9/tools/launcher/target/release/x86sim");
        let launcher_0_18_rc =
            data_home.join("x86sim/app/0.18.0-rc1/tools/launcher/target/release/x86sim");
        let launcher_0_18 =
            data_home.join("x86sim/app/0.18.0/tools/launcher/target/release/x86sim");
        let launcher_0_19_nonexec =
            data_home.join("x86sim/app/0.19.0/tools/launcher/target/release/x86sim");

        make_executable_file(&launcher_0_2);
        make_executable_file(&launcher_0_12);
        make_executable_file(&launcher_0_18_rc);
        make_executable_file(&launcher_0_18);
        // Non-executable 0.19.0 must be skipped.
        std::fs::create_dir_all(launcher_0_19_nonexec.parent().unwrap()).unwrap();
        std::fs::write(&launcher_0_19_nonexec, "not executable").unwrap();

        // Symlink `~/.local/bin/x86sim -> .../x86sim-0.12.9-x86_64.AppImage` matches exact version 0.12.9.
        let appimage_0_12 = opt_dir.join("x86sim-0.12.9-x86_64.AppImage");
        make_executable_file(&appimage_0_12);
        let symlink_0_12 = bin_dir.join("x86sim");
        std::os::unix::fs::symlink(&appimage_0_12, &symlink_0_12).unwrap();

        let resolved_exact = resolve_raw_launcher_from_paths(&symlink_0_12, &data_home)
            .expect("AppImage symlink should resolve to matching raw launcher");
        assert_eq!(resolved_exact, launcher_0_12);

        // Bare `"x86sim"` selects highest executable semver (0.18.0 > 0.18.0-rc1 > 0.12.9 > 0.2.0),
        // skipping non-executable 0.19.0.
        let resolved_bare = resolve_raw_launcher_from_paths(Path::new("x86sim"), &data_home)
            .expect("bare x86sim should resolve to highest executable raw launcher");
        assert_eq!(resolved_bare, launcher_0_18);

        // AppImage with unversioned filename falls back to highest executable version.
        let unversioned_appimage = opt_dir.join("x86sim-latest.appimage");
        make_executable_file(&unversioned_appimage);
        let resolved_fallback_ver =
            resolve_raw_launcher_from_paths(&unversioned_appimage, &data_home)
                .expect("unversioned AppImage should pick highest executable version");
        assert_eq!(resolved_fallback_ver, launcher_0_18);

        // Verify raw_launcher_context + format_binary_detail labeling.
        let ctx = raw_launcher_context(&resolved_bare).expect("context should parse");
        assert_eq!(ctx.x86sim_root, data_home.join("x86sim"));
        assert_eq!(ctx.app_bin_dir, data_home.join("x86sim/app/0.18.0/bin"));
        assert!(format_binary_detail(&resolved_bare.to_string_lossy()).ends_with("(raw-launcher)"));
        assert!(format_binary_detail(&symlink_0_12.to_string_lossy()).ends_with("(AppImage)"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn resolve_raw_launcher_preserves_custom_scripts_and_handles_missing_launcher() {
        let root = std::env::temp_dir().join(format!(
            "iosmux-x86sim-launcher-custom-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let data_home = root.join("share");
        let mock_script = root.join("custom/mock-x86sim.sh");
        let custom_x86sim = root.join("custom/x86sim");
        let launcher_0_18 =
            data_home.join("x86sim/app/0.18.0/tools/launcher/target/release/x86sim");

        make_executable_file(&mock_script);
        make_executable_file(&custom_x86sim);
        make_executable_file(&launcher_0_18);

        // Explicit non-AppImage custom paths and mock scripts MUST NEVER be overridden.
        assert_eq!(
            resolve_raw_launcher_from_paths(&mock_script, &data_home),
            None
        );
        assert_eq!(
            resolve_raw_launcher_from_paths(&custom_x86sim, &data_home),
            None
        );
        assert_eq!(
            resolve_preferred_x86sim_binary(Some(&mock_script.to_string_lossy())),
            mock_script.to_string_lossy()
        );
        assert_eq!(
            resolve_preferred_x86sim_binary(Some(&custom_x86sim.to_string_lossy())),
            custom_x86sim.to_string_lossy()
        );
        assert_eq!(resolve_preferred_x86sim_binary(Some("/bin/sh")), "/bin/sh");

        // Missing raw launcher falls back cleanly to None (preserving AppImage path).
        let empty_data_home = root.join("empty-share");
        let appimage = root.join("x86sim-0.18.0-x86_64.AppImage");
        make_executable_file(&appimage);
        assert_eq!(
            resolve_raw_launcher_from_paths(&appimage, &empty_data_home),
            None
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn parses_smaps_rollup_total_mem_mb_and_matches_darlingserver_cmdline() {
        let bloated = "\
5d4a0b4d0000-7ffe33e17000 ---p 00000000 00:00 0                          [rollup]
Rss:               13448 kB
Pss:                4581 kB
Pss_Dirty:          3932 kB
Pss_Anon:           3920 kB
Swap:             556652 kB
SwapPss:          556120 kB
Locked:                0 kB
";
        assert_eq!(parse_smaps_rollup_total_mem_mb(bloated), Some(547));

        let fresh = "\
Rss:               12000 kB
Pss:                9011 kB
Swap:                  0 kB
SwapPss:               0 kB
";
        assert_eq!(parse_smaps_rollup_total_mem_mb(fresh), Some(8));

        // Pss without SwapPss still computes cleanly.
        assert_eq!(parse_smaps_rollup_total_mem_mb("Pss: 20480 kB\n"), Some(20));
        // Empty or unrelated content returns None.
        assert_eq!(parse_smaps_rollup_total_mem_mb(""), None);
        assert_eq!(
            parse_smaps_rollup_total_mem_mb("Rss: 10000 kB\nSwap: 20000 kB\n"),
            None
        );

        // Cmdline matching checks argv[0] basename == darlingserver and exact device path segment.
        let cmd_match = [
            "darlingserver",
            "/home/minpeter/.cache/x86sim/a64prefix-bench-ocr",
            "0",
            "0",
            "4",
            "0",
            "",
        ]
        .join("\0");
        assert!(cmdline_matches_darlingserver(
            cmd_match.as_bytes(),
            "bench-ocr"
        ));
        assert!(!cmdline_matches_darlingserver(
            cmd_match.as_bytes(),
            "bench"
        ));
        assert!(!cmdline_matches_darlingserver(
            cmd_match.as_bytes(),
            "watch"
        ));

        let cmd_slash = [
            "/opt/darling/libexec/darlingserver",
            "/var/lib/x86sim/bench-ocr",
            "0",
            "",
        ]
        .join("\0");
        assert!(cmdline_matches_darlingserver(
            cmd_slash.as_bytes(),
            "bench-ocr"
        ));

        let cmd_shell_wrapper =
            b"bash\0-c\0darlingserver /home/minpeter/.cache/x86sim/a64prefix-bench-ocr\0";
        assert!(!cmdline_matches_darlingserver(
            cmd_shell_wrapper,
            "bench-ocr"
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn health_check_surfaces_resolved_binary_without_overriding_mock_script() {
        use std::os::unix::fs::PermissionsExt;

        let dir =
            std::env::temp_dir().join(format!("iosmux-x86sim-health-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mock = dir.join("mock-x86sim.sh");
        std::fs::write(
            &mock,
            r#"#!/bin/sh
if [ "$1" = "check" ]; then
  printf '{"ready":true,"phones":[{"name":"unit-test-phone-nonexistent","model":"iPhone 17 Pro","os":"iOS 27.2","state":"booted"}]}\n'
  exit 0
fi
if [ "$1" = "limits" ]; then
  printf '{"can_boot":true,"usage":{"devices":1,"mem_available_mb":32000}}\n'
  exit 0
fi
exit 0
"#,
        )
        .unwrap();
        let mut perms = std::fs::metadata(&mock).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&mock, perms).unwrap();

        let mock_str = mock.to_string_lossy().into_owned();
        let mut cfg = test_device_config(&mock_str);
        cfg.udid = Some("unit-test-phone-nonexistent".into());
        let drv = X86SimDriver::new(cfg);

        assert_eq!(drv.bin(), mock_str);
        let rep = drv
            .health_check()
            .await
            .expect("health_check should succeed");
        assert_eq!(rep.status, HealthStatus::Ready);
        assert!(
            rep.details
                .iter()
                .any(|d| d == &format!("binary={mock_str}")),
            "expected binary detail in {:?}",
            rep.details
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_stale_jetsam_marks_unlinks_dead_files_and_skips_symlinks_and_traversal() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!(
            "iosmux-x86sim-jetsam-prune-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let mark_dir = root
            .join("a64prefix-testphone")
            .join("private")
            .join("var")
            .join("run")
            .join("x86sim-jetsam");
        let empty_proc = root.join("empty-proc");
        let victim = root.join("victim-do-not-delete.txt");
        std::fs::create_dir_all(&mark_dir).unwrap();
        std::fs::create_dir_all(&empty_proc).unwrap();
        std::fs::write(&victim, "keep-me").unwrap();

        let dead_mark = mark_dir.join("1001");
        let non_numeric = mark_dir.join("notes.txt");
        let symlink_mark = mark_dir.join("2002");
        std::fs::write(&dead_mark, "0 0 0 0\n").unwrap();
        std::fs::write(&non_numeric, "ignore").unwrap();
        symlink(&victim, &symlink_mark).unwrap();

        assert_eq!(count_jetsam_mark_files("testphone", &root), 2);

        // Fresh file MUST NOT be pruned when min_age = 120s.
        let r_fresh = prune_stale_jetsam_marks_in_scratch(
            "testphone",
            &root,
            &empty_proc,
            Duration::from_secs(120),
        );
        assert_eq!(r_fresh.pruned_files, 0);
        assert_eq!(r_fresh.skipped_symlinks, 1);
        assert!(dead_mark.exists());

        // With min_age = 0 (stopped/rotated), dead numeric mark is pruned, symlink & non-numeric kept!
        let r_zero =
            prune_stale_jetsam_marks_in_scratch("testphone", &root, &empty_proc, Duration::ZERO);
        assert_eq!(r_zero.pruned_files, 1);
        assert_eq!(r_zero.skipped_symlinks, 1);
        assert!(!dead_mark.exists());
        assert!(non_numeric.exists());
        assert!(symlink_mark.symlink_metadata().is_ok());
        assert!(victim.exists());

        // Path traversal phone name MUST be rejected cleanly.
        let r_bad =
            prune_stale_jetsam_marks_in_scratch("../escape", &root, &empty_proc, Duration::ZERO);
        assert_eq!(r_bad.pruned_files, 0);

        // Fail closed when `require_live_pids = true` and `.init.pid` is absent (H5).
        let mark_live_req = mark_dir.join("3003");
        std::fs::write(&mark_live_req, "0 0 0 0\n").unwrap();
        let r_req = prune_stale_jetsam_marks_in_scratch_with_cgroup(
            "testphone",
            &root,
            &empty_proc,
            &root.join("cg"),
            Duration::ZERO,
            true,
        );
        assert_eq!(r_req.pruned_files, 0);
        assert!(mark_live_req.exists());

        // Fail closed when `.init.pid` is alive in proc_dir but cgroup v2 is missing/unreadable (H5).
        let prefix_dir = root.join("a64prefix-testphone");
        std::fs::write(prefix_dir.join(".init.pid"), "5555\n").unwrap();
        std::fs::create_dir_all(empty_proc.join("5555")).unwrap();
        std::fs::write(
            empty_proc.join("5555").join("cgroup"),
            "1:name=systemd:/foo\n",
        )
        .unwrap();
        let r_cg_miss = prune_stale_jetsam_marks_in_scratch_with_cgroup(
            "testphone",
            &root,
            &empty_proc,
            &root.join("cg"),
            Duration::ZERO,
            false,
        );
        assert_eq!(r_cg_miss.pruned_files, 0);
        assert!(mark_live_req.exists());

        // Live guest PIDs discovered recursively in nested child cgroup MUST be protected, while dead PIDs are pruned (H5).
        let cg_root = root.join("cg");
        let cg_leaf = cg_root.join("sim.slice").join("child.scope");
        std::fs::create_dir_all(&cg_leaf).unwrap();
        std::fs::write(empty_proc.join("5555").join("cgroup"), "0::/sim.slice\n").unwrap();
        std::fs::write(cg_root.join("sim.slice").join("cgroup.procs"), "5555\n").unwrap();
        std::fs::write(cg_leaf.join("cgroup.procs"), "5556\n").unwrap();
        std::fs::write(
            empty_proc.join("5555").join("status"),
            "Name:\tlaunchd\nNSpid:\t5555\t1\n",
        )
        .unwrap();
        std::fs::create_dir_all(empty_proc.join("5556")).unwrap();
        std::fs::write(
            empty_proc.join("5556").join("status"),
            "Name:\tSpringBoard\nNSpid:\t5556\t42\n",
        )
        .unwrap();
        let live_mark = mark_dir.join("42");
        std::fs::write(&live_mark, "0 0 0 0\n").unwrap();
        let r_live = prune_stale_jetsam_marks_in_scratch_with_cgroup(
            "testphone",
            &root,
            &empty_proc,
            &cg_root,
            Duration::ZERO,
            true,
        );
        assert_eq!(r_live.pruned_files, 1); // 3003 pruned
        assert_eq!(r_live.skipped_live_pids, 1); // 42 protected from nested child cgroup!
        assert!(live_mark.exists());
        assert!(!mark_live_req.exists());

        // Symlinked `x86sim-suspended` directory MUST be rejected via O_NOFOLLOW (H6).
        let victim_dir = root.join("victim-dir");
        std::fs::create_dir_all(&victim_dir).unwrap();
        let victim_num = victim_dir.join("9999");
        std::fs::write(&victim_num, "do-not-delete").unwrap();
        let susp_link = prefix_dir
            .join("private")
            .join("var")
            .join("run")
            .join("x86sim-suspended");
        symlink(&victim_dir, &susp_link).unwrap();
        let r_link_dir = prune_stale_jetsam_marks_in_scratch_with_cgroup(
            "testphone",
            &root,
            &empty_proc,
            &cg_root,
            Duration::ZERO,
            true,
        );
        assert!(r_link_dir.skipped_symlinks >= 2);
        assert!(victim_num.exists());

        let _ = std::fs::remove_dir_all(&root);
    }
}
