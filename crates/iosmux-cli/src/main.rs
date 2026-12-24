mod cli;
mod cmd_device;
mod cmd_ops;
mod cmd_qa;
mod drivers;
mod ui;

use anyhow::Result;
use clap::Parser;
use iosmux_core::HostPhaseManager;

use crate::cli::{Cli, Commands};
use crate::drivers::load_config;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    let json_mode = cli.json;

    // Fast-path commands that never require loading an `iosmux.toml` config.
    match &cli.command {
        Commands::Init { out, force } => return cmd_ops::cmd_init(out, *force, json_mode).await,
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
        } => cmd_qa::cmd_run(&cfg, device_id, flow, vars, artifacts, junit, json_mode).await,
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
        ArtifactAction, DeviceAction, LeaseAction, PoolAction, RuntimeAction, SavedAction,
        X86simAction,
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
}
