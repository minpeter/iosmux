mod cli;
mod cmd_device;
mod cmd_ops;
mod cmd_qa;
mod drivers;
mod ui;

use std::time::Duration;

use anyhow::Result;
use clap::Parser;
use iosmux_core::HostPhaseManager;

use crate::cli::{Cli, Commands};
use crate::drivers::load_config;

const WORKER_THREADS_CURRENT_THREAD: usize = 1;
const WORKER_THREADS_LIGHT: usize = 2;
const WORKER_THREADS_SERVER: usize = 4;
const MAX_BLOCKING_THREADS_LIGHT: usize = 16;
const MAX_BLOCKING_THREADS_SERVER: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuntimeFlavor {
    CurrentThread,
    MultiThread,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RuntimeProfile {
    flavor: RuntimeFlavor,
    worker_cap: usize,
    max_blocking_threads: usize,
}

/// Select a right-sized Tokio runtime flavor & worker pool per subcommand so long-lived
/// stdio MCP servers stay single-threaded (cutting idle OS thread / PSS overhead) while
/// HTTP/UI/multi-device orchestration commands retain bounded multi-threaded pools.
fn runtime_profile_for(cmd: &Commands) -> RuntimeProfile {
    match cmd {
        Commands::Ui { .. }
        | Commands::Doctor(_)
        | Commands::Route { .. }
        | Commands::Exec { .. }
        | Commands::Watch { .. }
        | Commands::Run { .. }
        | Commands::Matrix(_)
        | Commands::Crawl(_)
        | Commands::Xctest(_)
        | Commands::Dev(_)
        | Commands::Shrink(_)
        | Commands::Ecosystem => RuntimeProfile {
            flavor: RuntimeFlavor::MultiThread,
            worker_cap: WORKER_THREADS_SERVER,
            max_blocking_threads: MAX_BLOCKING_THREADS_SERVER,
        },
        Commands::Mcp(args) if args.http.is_some() => RuntimeProfile {
            flavor: RuntimeFlavor::MultiThread,
            worker_cap: WORKER_THREADS_SERVER,
            max_blocking_threads: MAX_BLOCKING_THREADS_SERVER,
        },
        Commands::Mcp(_) => RuntimeProfile {
            flavor: RuntimeFlavor::CurrentThread,
            worker_cap: WORKER_THREADS_CURRENT_THREAD,
            max_blocking_threads: MAX_BLOCKING_THREADS_LIGHT,
        },
        _ => RuntimeProfile {
            flavor: RuntimeFlavor::MultiThread,
            worker_cap: WORKER_THREADS_LIGHT,
            max_blocking_threads: MAX_BLOCKING_THREADS_LIGHT,
        },
    }
}

fn resolve_worker_threads(
    default_cap: usize,
    env_override: Option<&str>,
    avail_cpus: usize,
) -> usize {
    if let Some(raw) = env_override
        && let Ok(parsed) = raw.trim().parse::<usize>()
        && parsed >= 1
    {
        return parsed;
    }
    default_cap.min(avail_cpus.max(1)).max(1)
}

fn resolve_runtime_plan(
    profile: RuntimeProfile,
    env_override: Option<&str>,
    avail_cpus: usize,
) -> (RuntimeFlavor, usize) {
    let workers = resolve_worker_threads(profile.worker_cap, env_override, avail_cpus);
    let flavor = match profile.flavor {
        RuntimeFlavor::CurrentThread if workers == 1 => RuntimeFlavor::CurrentThread,
        _ => RuntimeFlavor::MultiThread,
    };
    (flavor, workers)
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    let json_mode = cli.json;

    // Pure synchronous fast-path commands: skip Tokio runtime initialization completely.
    match &cli.command {
        Commands::Usage { dirs, days } => return cmd_ops::cmd_usage(dirs, *days, json_mode),
        Commands::CompileFlow { session, name, out } => {
            return cmd_qa::cmd_compile_flow(session, name.as_deref(), out.as_deref(), json_mode);
        }
        Commands::Report { input, out } => {
            return cmd_qa::cmd_report(input, out.as_deref(), json_mode);
        }
        Commands::Diff {
            baseline,
            current,
            diff_out,
            tolerance,
            threshold,
            no_mask_status_bar,
            masks,
            resize_to_baseline,
        } => {
            return cmd_qa::cmd_diff(
                baseline,
                current,
                diff_out.as_deref(),
                *tolerance,
                *threshold,
                *no_mask_status_bar,
                masks,
                *resize_to_baseline,
                json_mode,
            );
        }
        _ => {}
    }

    let profile = runtime_profile_for(&cli.command);
    let avail_cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let env_workers = std::env::var("TOKIO_WORKER_THREADS").ok();
    let (flavor, worker_threads) =
        resolve_runtime_plan(profile, env_workers.as_deref(), avail_cpus);

    let rt = match flavor {
        RuntimeFlavor::CurrentThread => tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(profile.max_blocking_threads)
            .thread_keep_alive(Duration::from_secs(10))
            .enable_all()
            .build()?,
        RuntimeFlavor::MultiThread => tokio::runtime::Builder::new_multi_thread()
            .worker_threads(worker_threads)
            .max_blocking_threads(profile.max_blocking_threads)
            .thread_keep_alive(Duration::from_secs(10))
            .enable_all()
            .build()?,
    };

    rt.block_on(run_async(cli))
}

async fn run_async(cli: Cli) -> Result<()> {
    let json_mode = cli.json;

    if let Commands::Init { out, force } = &cli.command {
        return cmd_ops::cmd_init(out, *force, json_mode).await;
    }

    let (cfg, cfg_path) = load_config(cli.config.as_deref())?;
    let phase_mgr = HostPhaseManager::from_config(&cfg);

    match cli.command {
        Commands::Init { .. }
        | Commands::Usage { .. }
        | Commands::Diff { .. }
        | Commands::Report { .. }
        | Commands::CompileFlow { .. } => unreachable!(),

        // Device, health, streaming, preview, and `x86sim` subcommands
        Commands::Devices { all } => {
            cmd_device::cmd_devices(&cfg, cfg_path.as_deref(), all, json_mode).await
        }
        Commands::Doctor(args) => {
            cmd_device::cmd_doctor(&cfg, cfg_path.as_deref(), &phase_mgr, args, json_mode).await
        }
        Commands::Route {
            target,
            form_factors,
            driver_override,
            require_native_ax,
            live,
        } => {
            cmd_device::cmd_route(
                &cfg,
                target,
                form_factors,
                driver_override,
                require_native_ax,
                live,
                json_mode,
            )
            .await
        }
        Commands::Exec {
            device_id,
            ad_cmd,
            wait_lease,
            action,
        } => {
            cmd_device::cmd_exec(
                &cfg,
                cfg_path.as_deref(),
                &phase_mgr,
                device_id,
                action,
                cmd_device::ExecOptions {
                    ad_cmd,
                    wait_lease,
                    json_mode,
                },
            )
            .await
        }
        Commands::X86sim { action } => cmd_device::cmd_x86sim(&cfg, action, json_mode).await,
        Commands::Preview {
            run,
            background,
            log,
            ssh,
            timeout,
            action,
        } => cmd_device::cmd_preview(run, background, log, ssh, timeout, action, json_mode).await,
        Commands::Webkit {
            listen_port,
            inspector_start,
            inspector_end,
            udid,
            run,
            log,
            ssh,
            probe,
        } => {
            cmd_device::cmd_webkit(
                listen_port,
                inspector_start,
                inspector_end,
                udid,
                run,
                log,
                ssh,
                probe,
                json_mode,
            )
            .await
        }
        Commands::Stream {
            device_id,
            port,
            print_only,
        } => cmd_device::cmd_stream(&cfg, device_id, port, print_only, json_mode).await,
        Commands::Watch {
            interval,
            iterations,
            all,
        } => cmd_device::cmd_watch(&cfg, &phase_mgr, interval, iterations, all, json_mode).await,
        Commands::Bench {
            device_id,
            shots,
            with_resume,
            launch,
        } => cmd_device::cmd_bench(&cfg, device_id, shots, with_resume, launch, json_mode).await,

        // QA, flows, matrix, crawl, shrink, Maestro, XCTest, and Simbox subcommands
        Commands::Run {
            device_id,
            flow,
            vars,
            artifacts,
            junit,
            wait_lease,
        } => {
            cmd_qa::cmd_run(
                &cfg, &phase_mgr, device_id, flow, vars, artifacts, junit, wait_lease, json_mode,
            )
            .await
        }
        Commands::Matrix(args) => cmd_qa::cmd_matrix(&cfg, args, json_mode).await,
        Commands::Crawl(args) => cmd_qa::cmd_crawl(&cfg, args, json_mode).await,
        Commands::Qa {
            manifest,
            fix,
            no_backup,
        } => cmd_qa::cmd_qa(&cfg, manifest, fix, no_backup, json_mode).await,
        Commands::Trace {
            device_id,
            bundle_id,
            fps_secs,
        } => cmd_qa::cmd_trace(&cfg, device_id, bundle_id, fps_secs, json_mode).await,
        Commands::Shrink(args) => cmd_qa::cmd_shrink(&cfg, args, json_mode).await,
        Commands::Maestro { action } => cmd_qa::cmd_maestro(action, json_mode).await,
        Commands::Xctest(args) => cmd_qa::cmd_xctest(&cfg, &phase_mgr, args, json_mode).await,
        Commands::Simbox { bin, action } => cmd_qa::cmd_simbox(bin, action, json_mode).await,

        // Ops, build, archive, dev loop, ship, artifact, locks, leases, services, UI, MCP, serve
        Commands::Build(args) => cmd_ops::cmd_build(&cfg, &phase_mgr, args, json_mode).await,
        Commands::Archive(args) => cmd_ops::cmd_archive(&cfg, &phase_mgr, args, json_mode).await,
        Commands::Dev(args) => cmd_ops::cmd_dev(&cfg, &phase_mgr, args, json_mode).await,
        Commands::Ship(args) => cmd_ops::cmd_ship(&cfg, &phase_mgr, args, json_mode).await,
        Commands::Artifact { action } => cmd_ops::cmd_artifact(action, json_mode).await,
        Commands::Lock { action } => cmd_ops::cmd_lock(&cfg, &phase_mgr, action, json_mode).await,
        Commands::Ephemeral { action } => cmd_ops::cmd_ephemeral(&cfg, action, json_mode).await,
        Commands::Host { action } => cmd_ops::cmd_host(&cfg, action, json_mode).await,
        Commands::Lease { action } => cmd_ops::cmd_lease(&cfg, action, json_mode).await,
        Commands::Farm { action } => cmd_ops::cmd_farm(&cfg, action, json_mode).await,
        Commands::Proxy { action } => cmd_ops::cmd_proxy(action, json_mode).await,
        Commands::Service { action } => cmd_ops::cmd_service(&cfg, action, json_mode).await,
        Commands::Xtool { bin, cwd, action } => {
            cmd_ops::cmd_xtool(bin, cwd, action, json_mode).await
        }
        Commands::Ecosystem => cmd_ops::cmd_ecosystem(&cfg, json_mode).await,
        Commands::Ui {
            bind,
            port,
            bearer_token_env,
            allow_insecure_remote,
            allowed_hosts,
        } => {
            cmd_ops::cmd_ui(
                cfg,
                bind,
                port,
                bearer_token_env,
                allow_insecure_remote,
                allowed_hosts,
            )
            .await
        }
        Commands::Mcp(args) => cmd_ops::cmd_mcp(cfg, args).await,
        Commands::Serve { device_id } => cmd_ops::cmd_serve(&cfg, device_id).await,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::cli::{
        ArtifactAction, DeviceAction, FarmAction, LeaseAction, Pmd3Action, PoolAction,
        PreviewAction, ProxyAction, RuntimeAction, SavedAction, SimboxAction, X86simAction,
    };

    #[test]
    fn lease_acquire_defaults_to_detached_pid_and_honors_explicit_pid() {
        let detached = Cli::try_parse_from([
            "iosmux", "lease", "acquire", "--driver", "sim", "--owner", "agent-1",
        ])
        .unwrap();
        match detached.command {
            Commands::Lease {
                action: LeaseAction::Acquire { pid, .. },
            } => assert!(pid.is_none()),
            other => panic!("unexpected command: {other:?}"),
        }

        let pinned = Cli::try_parse_from([
            "iosmux",
            "lease",
            "acquire",
            "--device",
            "sim-iphone",
            "--owner",
            "agent-2",
            "--pid",
            "9876",
        ])
        .unwrap();
        match pinned.command {
            Commands::Lease {
                action: LeaseAction::Acquire { pid, .. },
            } => assert_eq!(pid, Some(9876)),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn parses_consolidated_x86sim_and_artifact_size_subcommands() {
        match Cli::try_parse_from(["iosmux", "x86sim", "pool", "status"])
            .unwrap()
            .command
        {
            Commands::X86sim {
                action:
                    X86simAction::Pool {
                        pool,
                        action: PoolAction::Status,
                        ..
                    },
            } => assert_eq!(pool, "pool"),
            other => panic!("unexpected command: {other:?}"),
        }

        match Cli::try_parse_from(["iosmux", "x86sim", "device", "list"])
            .unwrap()
            .command
        {
            Commands::X86sim {
                action:
                    X86simAction::Device {
                        action: DeviceAction::List,
                        ..
                    },
            } => {}
            other => panic!("unexpected command: {other:?}"),
        }

        match Cli::try_parse_from(["iosmux", "x86sim", "runtime", "list"])
            .unwrap()
            .command
        {
            Commands::X86sim {
                action:
                    X86simAction::Runtime {
                        action: RuntimeAction::List { platform },
                        ..
                    },
            } => assert_eq!(platform, "all"),
            other => panic!("unexpected command: {other:?}"),
        }

        match Cli::try_parse_from(["iosmux", "x86sim", "saved", "list"])
            .unwrap()
            .command
        {
            Commands::X86sim {
                action:
                    X86simAction::Saved {
                        action: SavedAction::List { sizes },
                        ..
                    },
            } => assert!(!sizes),
            other => panic!("unexpected command: {other:?}"),
        }

        match Cli::try_parse_from(["iosmux", "x86sim", "pair", "status"])
            .unwrap()
            .command
        {
            Commands::X86sim {
                action: X86simAction::Pair { watch, phone, .. },
            } => {
                assert_eq!(watch, "status");
                assert!(phone.is_none());
            }
            other => panic!("unexpected command: {other:?}"),
        }

        match Cli::try_parse_from(["iosmux", "x86sim", "pair", "watch-1", "iphone-1"])
            .unwrap()
            .command
        {
            Commands::X86sim {
                action: X86simAction::Pair { watch, phone, .. },
            } => {
                assert_eq!(watch, "watch-1");
                assert_eq!(phone.as_deref(), Some("iphone-1"));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        match Cli::try_parse_from(["iosmux", "artifact", "size", "/tmp/App.app"])
            .unwrap()
            .command
        {
            Commands::Artifact {
                action: ArtifactAction::Size { path },
            } => assert_eq!(path, PathBuf::from("/tmp/App.app")),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn removed_top_level_subcommands_fail_to_parse() {
        assert!(Cli::try_parse_from(["iosmux", "device", "list"]).is_err());
        assert!(Cli::try_parse_from(["iosmux", "inspect-app", "/tmp/App.app"]).is_err());
        assert!(Cli::try_parse_from(["iosmux", "argent", "doctor"]).is_err());
        assert!(Cli::try_parse_from(["iosmux", "pool", "status"]).is_err());
        assert!(Cli::try_parse_from(["iosmux", "saved", "list"]).is_err());
        assert!(Cli::try_parse_from(["iosmux", "runtime", "list"]).is_err());
        assert!(Cli::try_parse_from(["iosmux", "pair", "w", "p"]).is_err());
    }

    #[test]
    fn exec_wait_lease_parses_before_after_device_and_after_subcommand() {
        for argv in [
            [
                "iosmux",
                "exec",
                "--wait-lease",
                "30",
                "sim-iphone",
                "scroll",
                "down",
            ],
            [
                "iosmux",
                "exec",
                "sim-iphone",
                "--wait-lease",
                "30",
                "scroll",
                "down",
            ],
            [
                "iosmux",
                "exec",
                "sim-iphone",
                "scroll",
                "down",
                "--wait-lease",
                "30",
            ],
        ] {
            match Cli::try_parse_from(argv).unwrap().command {
                Commands::Exec {
                    device_id,
                    wait_lease,
                    ..
                } => {
                    assert_eq!(device_id, "sim-iphone");
                    assert_eq!(wait_lease, 30);
                }
                other => panic!("unexpected command for {argv:?}: {other:?}"),
            }
        }
    }

    #[test]
    fn runtime_profile_caps_worker_threads_by_subcommand_and_honors_env_override() {
        let stdio_mcp = Cli::try_parse_from(["iosmux", "mcp"]).unwrap();
        let stdio_profile = runtime_profile_for(&stdio_mcp.command);
        assert_eq!(
            stdio_profile,
            RuntimeProfile {
                flavor: RuntimeFlavor::CurrentThread,
                worker_cap: WORKER_THREADS_CURRENT_THREAD,
                max_blocking_threads: MAX_BLOCKING_THREADS_LIGHT,
            }
        );
        assert_eq!(
            resolve_runtime_plan(stdio_profile, None, 24),
            (RuntimeFlavor::CurrentThread, 1)
        );
        assert_eq!(
            resolve_runtime_plan(stdio_profile, Some("1"), 24),
            (RuntimeFlavor::CurrentThread, 1)
        );
        assert_eq!(
            resolve_runtime_plan(stdio_profile, Some("4"), 24),
            (RuntimeFlavor::MultiThread, 4)
        );

        let http_mcp = Cli::try_parse_from(["iosmux", "mcp", "--http", "127.0.0.1:7788"]).unwrap();
        assert_eq!(
            runtime_profile_for(&http_mcp.command),
            RuntimeProfile {
                flavor: RuntimeFlavor::MultiThread,
                worker_cap: WORKER_THREADS_SERVER,
                max_blocking_threads: MAX_BLOCKING_THREADS_SERVER,
            }
        );

        let ui_cmd = Cli::try_parse_from(["iosmux", "ui"]).unwrap();
        assert_eq!(
            runtime_profile_for(&ui_cmd.command),
            RuntimeProfile {
                flavor: RuntimeFlavor::MultiThread,
                worker_cap: WORKER_THREADS_SERVER,
                max_blocking_threads: MAX_BLOCKING_THREADS_SERVER,
            }
        );

        let serve_cmd = Cli::try_parse_from(["iosmux", "serve", "sim-iphone"]).unwrap();
        assert_eq!(
            runtime_profile_for(&serve_cmd.command).worker_cap,
            WORKER_THREADS_LIGHT
        );

        assert_eq!(resolve_worker_threads(2, None, 24), 2);
        assert_eq!(resolve_worker_threads(4, None, 24), 4);
        assert_eq!(resolve_worker_threads(4, None, 2), 2);
        assert_eq!(resolve_worker_threads(4, None, 0), 1);
        assert_eq!(resolve_worker_threads(2, Some("6"), 24), 6);
        assert_eq!(resolve_worker_threads(2, Some(" 8 "), 24), 8);
        assert_eq!(resolve_worker_threads(2, Some("0"), 24), 2);
        assert_eq!(resolve_worker_threads(2, Some("not-a-num"), 24), 2);
    }

    #[test]
    fn parses_v015_preview_simbox_proxy_and_farm_cli_upgrades() {
        // Preview tapflow defaults to port 4000 (not 8080).
        match Cli::try_parse_from(["iosmux", "preview", "tapflow"])
            .unwrap()
            .command
        {
            Commands::Preview {
                action: PreviewAction::Tapflow { port },
                ..
            } => assert_eq!(port, 4000),
            other => panic!("unexpected command: {other:?}"),
        }

        // Preview xcode-mcp supports --action, --project, --backend.
        match Cli::try_parse_from([
            "iosmux",
            "preview",
            "xcode-mcp",
            "--action",
            "status",
            "--project",
            "Demo.xcworkspace",
            "--backend",
            "xcode-mcp-kit",
        ])
        .unwrap()
        .command
        {
            Commands::Preview {
                action:
                    PreviewAction::XcodeMcp {
                        action,
                        project,
                        backend,
                        file,
                        ..
                    },
                ..
            } => {
                assert_eq!(action, "status");
                assert_eq!(project.as_deref(), Some("Demo.xcworkspace"));
                assert_eq!(backend, "xcode-mcp-kit");
                assert!(file.is_none());
            }
            other => panic!("unexpected command: {other:?}"),
        }

        // Simbox snap/fork no longer accept invalid `--out` and wire v0.5.0 subcommands.
        assert!(Cli::try_parse_from(["iosmux", "simbox", "snap", "/tmp", "--out", "w"]).is_err());
        assert!(
            Cli::try_parse_from(["iosmux", "simbox", "fork", "sha256:abc", "--out", "w"]).is_err()
        );
        match Cli::try_parse_from([
            "iosmux",
            "simbox",
            "snap",
            "/tmp/app",
            "--epoch-ms",
            "1700000000000",
        ])
        .unwrap()
        .command
        {
            Commands::Simbox {
                action: SimboxAction::Snap { dir, epoch_ms },
                ..
            } => {
                assert_eq!(dir, "/tmp/app");
                assert_eq!(epoch_ms, Some(1_700_000_000_000));
            }
            other => panic!("unexpected command: {other:?}"),
        }
        match Cli::try_parse_from([
            "iosmux",
            "simbox",
            "verify",
            "--spec",
            "spec.yaml",
            "--world",
            "sha256:after",
            "--before",
            "sha256:before",
            "--spec-sha256",
            "deadbeef",
        ])
        .unwrap()
        .command
        {
            Commands::Simbox {
                action:
                    SimboxAction::Verify {
                        before,
                        spec_sha256,
                        ..
                    },
                ..
            } => {
                assert_eq!(before.as_deref(), Some("sha256:before"));
                assert_eq!(spec_sha256.as_deref(), Some("deadbeef"));
            }
            other => panic!("unexpected command: {other:?}"),
        }
        for sub in [
            vec!["iosmux", "simbox", "chaos", "sha256:a"],
            vec![
                "iosmux", "simbox", "equiv", "sha256:a", "sha256:b", "--spec", "s.yaml",
            ],
            vec![
                "iosmux", "simbox", "shrink", "--spec", "s.yaml", "--world", "sha256:a",
            ],
            vec![
                "iosmux", "simbox", "bisect", "--spec", "s.yaml", "--good", "g", "--bad", "b",
            ],
            vec!["iosmux", "simbox", "recover-staging", "--dry-run"],
            vec![
                "iosmux",
                "simbox",
                "play",
                "trace.json",
                "--device",
                "sim-1",
            ],
            vec!["iosmux", "simbox", "driver", "probe"],
        ] {
            assert!(
                Cli::try_parse_from(sub.clone()).is_ok(),
                "failed to parse {sub:?}"
            );
        }

        // Proxy start wires jitter, drop-probability, reset-connection, hardump, http3/no-http3.
        match Cli::try_parse_from([
            "iosmux",
            "proxy",
            "start",
            "sim-iphone",
            "--mock-url",
            "*/api/*",
            "--jitter-ms",
            "150",
            "--drop-probability",
            "0.25",
            "--reset-connection",
            "--hardump",
            "/tmp/cap.har",
            "--no-http3",
        ])
        .unwrap()
        .command
        {
            Commands::Proxy {
                action:
                    ProxyAction::Start {
                        jitter_ms,
                        drop_probability,
                        reset_connection,
                        hardump,
                        http3,
                        no_http3,
                        ..
                    },
            } => {
                assert_eq!(jitter_ms, Some(150));
                assert_eq!(drop_probability, Some(0.25));
                assert!(reset_connection);
                assert_eq!(hardump, Some(PathBuf::from("/tmp/cap.har")));
                assert!(!http3);
                assert!(no_http3);
            }
            other => panic!("unexpected command: {other:?}"),
        }
        // --http3 and --no-http3 conflict.
        assert!(
            Cli::try_parse_from([
                "iosmux",
                "proxy",
                "start",
                "sim-iphone",
                "--http3",
                "--no-http3",
            ])
            .is_err()
        );

        // Farm subcommands: tunneld, ddi, screen-record, thermal-standby, webinspector-cdp, gps, maestro-runner, pmd3.
        match Cli::try_parse_from([
            "iosmux",
            "farm",
            "tunneld",
            "--upstream",
            "10.0.0.2:49151",
            "--upstream",
            "10.0.0.3:49151",
        ])
        .unwrap()
        .command
        {
            Commands::Farm {
                action: FarmAction::Tunneld { upstream, .. },
            } => assert_eq!(upstream, vec!["10.0.0.2:49151", "10.0.0.3:49151"]),
            other => panic!("unexpected command: {other:?}"),
        }
        match Cli::try_parse_from([
            "iosmux",
            "farm",
            "pmd3",
            "mount-ddi",
            "--replace",
            "--udid",
            "00008130-001",
        ])
        .unwrap()
        .command
        {
            Commands::Farm {
                action:
                    FarmAction::Pmd3 {
                        action: Pmd3Action::MountDdi { udid, replace },
                        ..
                    },
            } => {
                assert!(replace);
                assert_eq!(udid.as_deref(), Some("00008130-001"));
            }
            other => panic!("unexpected command: {other:?}"),
        }
        match Cli::try_parse_from([
            "iosmux",
            "farm",
            "maestro-runner",
            "login.yaml",
            "--launch-env",
            "ENV=staging",
            "--launch-env",
            "MOCK=1",
        ])
        .unwrap()
        .command
        {
            Commands::Farm {
                action: FarmAction::MaestroRunner { launch_env, .. },
            } => assert_eq!(launch_env, vec!["ENV=staging", "MOCK=1"]),
            other => panic!("unexpected command: {other:?}"),
        }
        for sub in [
            vec!["iosmux", "farm", "ddi", "--replace"],
            vec!["iosmux", "farm", "screen-record", "--out", "/tmp/rec.mp4"],
            vec!["iosmux", "farm", "screen-record", "--cleanup"],
            vec!["iosmux", "farm", "thermal-standby"],
            vec!["iosmux", "farm", "webinspector-cdp", "--port", "9222"],
            vec!["iosmux", "farm", "gps"],
            vec![
                "iosmux",
                "farm",
                "gps",
                "--backend",
                "dvt",
                "--lat",
                "37.5665",
                "--lon",
                "126.978",
            ],
            vec![
                "iosmux",
                "farm",
                "pmd3",
                "remotepairing-host",
                "100.64.0.10:50000",
            ],
        ] {
            assert!(
                Cli::try_parse_from(sub.clone()).is_ok(),
                "failed to parse {sub:?}"
            );
        }
    }

    #[test]
    fn parses_exec_open_launch_opts_and_run_wait_lease_with_adhoc_targets() {
        match Cli::try_parse_from([
            "iosmux",
            "exec",
            "sim:macbox:AAAAAAAA-1111-2222-3333-444444444444@iphone",
            "open",
            "com.example.storybook",
            "--arg",
            "-capture",
            "--env",
            "STORY=home",
            "--env",
            "MOCK=1",
            "--terminate-existing",
        ])
        .unwrap()
        .command
        {
            Commands::Exec {
                device_id,
                action:
                    crate::cli::ExecAction::Open {
                        bundle_id,
                        args,
                        env,
                        terminate_existing,
                    },
                ..
            } => {
                assert_eq!(
                    device_id,
                    "sim:macbox:AAAAAAAA-1111-2222-3333-444444444444@iphone"
                );
                assert_eq!(bundle_id, "com.example.storybook");
                assert_eq!(args, vec!["-capture"]);
                assert_eq!(env, vec!["STORY=home", "MOCK=1"]);
                assert!(terminate_existing);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        match Cli::try_parse_from([
            "iosmux",
            "run",
            "sim:macbox:11111111-2222-3333-4444-555555555555,sim:macbox:22222222-3333-4444-5555-666666666666",
            "storybook.toml",
            "--wait-lease",
            "45",
        ])
        .unwrap()
        .command
        {
            Commands::Run {
                device_id,
                flow,
                wait_lease,
                ..
            } => {
                assert!(device_id.contains("sim:macbox:11111111"));
                assert_eq!(flow, PathBuf::from("storybook.toml"));
                assert_eq!(wait_lease, 45);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }
}
