pub mod artifact;
pub mod audit;
pub mod base64;
pub mod config;
pub mod crawler;
pub mod devloop;
pub mod diff;
pub mod driver;
pub mod ecosystem;
pub mod error;
pub mod flow;
pub mod http_util;
pub mod inspect;
pub mod launch;
pub mod lease;
pub mod maestro;
pub mod phase_lock;
pub mod preflight;
pub mod proxy;
pub mod remote_lock;
pub mod report;
pub mod resilience;
pub mod router;
pub mod selector;
pub mod sessions;
pub mod shell;
pub mod ship;
pub mod shrink;
pub mod sim_guard;
pub mod simbox;
pub mod som;
pub mod telemetry;
pub mod trajectory;
pub mod types;
pub mod vision;
pub mod x86sim_version;
pub mod xctest;

pub use artifact::{
    ArtifactPipelineReport, LaneCompatibility, MachoAnalysis, ProvisioningProfileInfo,
    ResignOptions, ResignResult, SignBackend, analyze_macho_bytes, analyze_macho_file,
    build_rxc_sign_args, inspect_artifact_for_lanes, pack_app_to_ipa, parse_mobileprovision_bytes,
    resign_artifact, resign_artifact_with_backend, unpack_ipa_to_app,
};
pub use audit::{AuditSeverity, AxAuditIssue, AxAuditReport, audit_ax_snapshot};
pub use config::{
    DEFAULT_BUILD_TIMEOUT_SECS, DEFAULT_LOCK_TIMEOUT_SECS, DEFAULT_XCTEST_TIMEOUT_SECS,
    DeviceConfig, HostConfig, HostProviderKind, HostTransport, IosmuxConfig, QaConfig, SimBackend,
    SimslimMode, X86SimFidelity, X86SimParkMode, parse_adhoc_sim_target, resolve_config_path,
};
pub use crawler::{
    CrawlOptions, CrawlReport, CrawlTransition, CrawledScreen, crawl_app, is_destructive_label,
    render_mermaid_graph,
};
pub use devloop::{
    BuildBackend, DevBuildOutcome, DevBuildStage, DevLoopMode, DevLoopReport, DevTargetKind,
    ParonBuildOptions, RemoteBuildOptions, SelectedXcodeBackend, XcodeBuildDecision,
    build_paron_xcodebuild_command, build_rsync_push_command, classify_dev_target,
    decide_xcode_build_backend, decide_xcode_build_backend_local,
    default_local_paron_derived_data_dir, extract_default_scheme_from_list_json,
    extract_default_scheme_from_list_text, is_paron_supported_sdk,
    preferred_driver_override_for_paron_artifact, project_build_slug, remote_build_slug,
    resolve_remote_build_options, resolve_remote_staging_paths, resolve_xcode_project_layout,
    run_dev_build_stage, run_dev_build_stage_with_backend, run_dev_build_stage_with_options,
    run_paron_xcodebuild_bridge, run_remote_xcodebuild_bridge, summarize_xcodebuild_errors,
};
pub use diff::{
    DiffMask, VisualDiffOptions, VisualDiffReport, compare_rgb_frames, resize_rgb_bilinear,
};
pub use driver::IosDriver;
pub use ecosystem::{
    DEFAULT_TAPFLOW_PORT, EcosystemCategory, EcosystemFixAction, EcosystemFixExecution,
    EcosystemReport, EcosystemToolProbe, EcosystemToolSpec, ExternalToolOutput,
    MIN_SAFE_MITMPROXY_VERSION, SpawnedProcessInfo, apply_ecosystem_installs, build_peek_command,
    build_prefire_command, build_serve_sim_command, build_simless_command, build_tapflow_command,
    build_webkit_proxy_command, build_xcode_mcp_preview_command,
    build_xcode_mcp_preview_command_v2, ecosystem_catalog, find_binary_in_path,
    mitmproxy_version_warning, parse_mitmproxy_version, plan_ecosystem_installs, preview_tier_info,
    probe_ecosystem, probe_ecosystem_multi_host, probe_http_get_text, run_argent, run_command_vec,
    run_xtool, spawn_background_command,
};
pub use error::{IosmuxError, Result};
pub use flow::{
    FlowRunReport, FlowSpec, FlowStep, FlowStepResult, RecordedAction, compile_session_to_flow,
    interpolate_vars, load_flow_file, load_recorded_session_jsonl, render_flow_toml,
    render_junit_xml, run_flow, sanitize_device_id_for_path,
};
pub use inspect::{
    AppCategoryBreakdown, AppFileEntry, AppInspectionReport, inspect_app_artifact,
    validate_zip_entries_safe, validate_zip_file_safe,
};
pub use launch::{LaunchBenchReport, LaunchSample, measure_cold_launch};
pub use lease::{DeviceLease, LeaseManager};
pub use maestro::{export_maestro_yaml, import_maestro_yaml};
pub use phase_lock::{
    BuildPermit, ColdBootPermit, CrawlPermit, HostLockFileStatus, HostLockInspection,
    HostLockProbe, HostPhaseGuard, HostPhaseManager, LockHolderInfo, StaleLockCleanupReport,
    UploadPermit, break_stale_locks, default_lock_dir, inspect_host_locks,
};
pub use preflight::{
    HostPreflightProbe, HostPreflightReport, HostRemediationAction, LinuxSwapSummary,
    MIN_RECOMMENDED_INOTIFY_INSTANCES, MIN_RECOMMENDED_INOTIFY_WATCHES, ParonReadiness,
    PreflightCategory, PreflightCheck, PreflightSeverity, PreflightStatus, RunningX86SimProcess,
    STUCK_X86SIM_BOOT_SECS, TARGET_INOTIFY_INSTANCES, X86SimScopeInspection,
    check_macos_coresimulator_permissions, check_mitmdump_version, check_xtool_rsvg_convert,
    collect_local_preflight_probe, compute_process_age_secs, detect_paron_local_readiness,
    detect_paron_readiness_with, detect_paron_readiness_with_cache, evaluate_host_preflight,
    extract_x86sim_version_from_argv0, format_stale_jetsam_mark_diagnostic, parse_linux_swaps,
    parse_x86sim_proc_cmdline, parse_x86sim_scope_pid, probe_host_preflight,
    scan_running_x86sim_processes, scan_x86sim_systemd_scopes, should_warn_stale_jetsam_marks,
};
pub use proxy::{
    ProxyMockRule, ProxySession, ProxyStartSpec, build_mitmdump_args, generate_mitm_addon_py,
    generate_mitm_addon_py_with_options, list_proxy_sidecars, load_mock_rules_file,
    start_proxy_sidecar, stop_proxy_sidecar,
};
pub use remote_lock::{
    DEFAULT_REMOTE_HEARTBEAT_INTERVAL_SECS, DEFAULT_REMOTE_LEASE_TTL_SECS,
    DEFAULT_REMOTE_LOCK_BASE_DIR, InMemoryRemoteLockTransport, RemoteAcquireOutcome,
    RemoteAcquireRequest, RemoteHostLock, RemoteLockLease, RemoteLockMetadata, RemoteLockPhase,
    RemoteLockTransport, SshRemoteLockTransport, sanitize_lock_segment,
};
pub use report::{
    escape_html, inline_jpeg_data_uri, render_crawl_html, render_flow_trace_html,
    render_matrix_html, render_multi_flow_html, render_report_auto,
};
pub use resilience::{ResilienceConfig, ResilienceMetrics, ResilientDriver, is_transient_error};
pub use router::TaskRouter;
pub use selector::{
    Selector, SpatialRelation, glob_match_ci, node_at_point, scroll_to_target,
    scroll_to_target_inside,
};
pub use sessions::{
    ManagedService, ServiceBackend, ServiceStartSpec, build_service_command_and_url,
    default_service_registry_path, is_local_pid_alive, list_managed_services,
    probe_managed_service, read_managed_service_logs, start_managed_service, stop_managed_service,
};
pub use shell::{
    DEFAULT_SSH_CONNECT_TIMEOUT_SECS, DEFAULT_SSH_CONTROL_PERSIST, build_ssh_multiplex_args,
    build_ssh_multiplex_base_args, ensure_ssh_control_dir, is_ssh_mux_error_stderr,
    is_transient_ssh_stderr, reset_ssh_control_master, resolve_ssh_control_dir, scrub_secret,
    scrub_secret_in_error, shell_escape, ssh_control_path, validate_ssh_host,
};
pub use ship::{
    ArchiveOptions, ArchiveReport, ShipDestination, ShipHostLockInfo, ShipLockPhase, ShipOptions,
    ShipReport, ShipStageResult, build_archive_command, build_export_archive_command,
    build_testflight_upload_command, build_usb_install_command,
    build_usb_install_command_with_lookup, run_archive_pipeline, run_ship_pipeline,
    run_ship_pipeline_with_lease_manager,
};
pub use shrink::{
    ShrinkOptions, ShrinkReport, ddmin_indices, shrink_flow_on_driver, shrink_flow_with_predicate,
};
pub use sim_guard::{
    DEFAULT_MIN_FREE_DISK_GB, DEFAULT_MIN_FREE_RAM_PCT, DaemonLogDiagnosis, DaemonMissingFinding,
    DiskGateResult, DyldCacheHealth, DyldCacheStatus, HostDiskSnapshot, HostMemorySnapshot,
    MACOS_DYLD_CACHE_FILES_PROBE_SHELL, MACOS_DYLD_CACHE_PROBE_SHELL, MACOS_MEMORY_PROBE_SHELL,
    MemoryGateResult, POSIX_DISK_PROBE_SHELL, SimslimAutoReport, SimslimAutoWakeup,
    analyze_dyld_shared_cache_probe, build_macos_dyld_cache_probe_shell,
    build_posix_disk_probe_shell, build_simslim_auto_report_command, diagnose_disabled_daemon_logs,
    evaluate_disk_gate, evaluate_memory_gate, parse_df_disk_probe, parse_linux_meminfo,
    parse_macos_memory_probe, parse_simslim_auto_report, read_local_linux_memory,
};
pub use simbox::{
    SimboxCommandResult, build_bisect_args, build_chaos_args, build_driver_args, build_equiv_args,
    build_fork_args, build_play_args, build_recover_staging_args, build_setup_args,
    build_shrink_args, build_simbox_env, build_simbox_env_for_version, build_snap_args,
    build_verify_args, extract_json_tolerant, resolve_simbox_bin, simbox_bisect, simbox_chaos,
    simbox_diff, simbox_doctor, simbox_driver, simbox_equiv, simbox_exec, simbox_fork,
    simbox_fork_digest, simbox_play, simbox_recover_staging, simbox_setup, simbox_shrink,
    simbox_snap, simbox_snap_world, simbox_start, simbox_status, simbox_stop, simbox_verify,
    simbox_verify_with_options,
};
pub use som::{
    ImageCoordinateMap, ScreenClipRect, crop_rgb_by_points, downscale_rgb, render_som_overlay,
    render_som_overlay_clipped,
};
pub use telemetry::{TelemetrySnapshot, capture_telemetry_snapshot, extract_http_error_count};
pub use trajectory::{
    DeviceUsageStats, TRAJECTORY_CAPTURE_ENV, TRAJECTORY_DIR_ENV, TRAJECTORY_SCHEMA_VERSION,
    TRAJECTORY_TRACE_ID_ENV, ToolUsageStats, TrajectoryArtifactRef, TrajectoryCollector,
    TrajectoryConfig, TrajectoryEnableSource, TrajectoryEnvironment, TrajectoryLockInfo,
    TrajectoryManifest, TrajectoryRecordInput, TrajectoryStatus, TrajectoryStep, TrajectorySummary,
    UsageReport, aggregate_usage, default_usage_roots, is_sensitive_key, is_strict_true,
    is_substantive_trajectory_step, sanitize_json_value, sanitize_json_value_with_secrets,
    scrub_text_secrets, sha256_hex, usage_summary_json,
};
pub use types::{
    A11ySettings, AppArtifact, Appearance, AxNode, AxSnapshot, AxSource, BiometricAction,
    BiometricKind, DeviceCondition, DeviceKind, DeviceOrientation, DriverCapabilities,
    DynamicTypeSize, EdgeSwipeKind, FpsProfileReport, FrameMeta, HardwareAction, HealthReport,
    HealthStatus, InstalledApp, KeyAction, LaunchOptions, LocationSpec, NetworkAction, PoolLease,
    PrivacyAction, RecordAction, RecoverResult, RectF32, ResolvedTapTarget, RgbFrame,
    RouteCandidate, RouteDecision, RouteRequest, SavedStateInfo, ScrollDir, SensorAction,
    SettleResult, StatusBarSpec, TapTarget, is_secure_role_or_label, redact_secret_value,
};
pub use vision::{
    ContrastFinding, ScreenHealthHeuristic, analyze_screen_health, dhash64, estimate_ax_contrast,
    format_dhash, hamming_distance, srgb_relative_luminance,
};
pub use x86sim_version::{
    PIDNS_JITCACHE_FIX_MIN_VERSION, RECOMMENDED_MIN_VERSION, X86SimVersion,
    detect_default_x86sim_version, detect_x86sim_version_with_env, parse_x86sim_version,
    should_disable_shared_jitcache_autosave,
};
pub use xctest::{
    TestRunSummary, XccovCoverageReport, XccovFileCoverage, XccovTargetCoverage, XctestShardReport,
    XctestShardSpec, build_xccov_report_command, build_xcresulttool_summary_command,
    build_xctest_command, parse_test_run_summary, parse_xccov_report_json,
    parse_xcresulttool_summary_json, parse_xctest_counts, plan_xctest_shards,
    wrap_xctest_with_cleanup_trap,
};
