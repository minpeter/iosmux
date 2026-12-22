//! Minimal CLI helper to export canonical `iosmux-mcp` `tools/list` JSON and
//! validate tool call arguments against `iosmux-mcp`'s actual runtime validator.
//!
//! Usage:
//!   cargo run -p iosmux-mcp --example schema_cli -- export [agent|full]
//!   echo '{"direction":"down"}' | cargo run -p iosmux-mcp --example schema_cli -- validate iosmux_scroll

use std::io::Read;
use std::sync::Arc;

use iosmux_core::{IosmuxConfig, TaskRouter};
use iosmux_mcp::schema::canonical_json_string;
use iosmux_mcp::{McpProfile, McpServer};
use serde_json::Value;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("export");
    let router = Arc::new(TaskRouter::new(vec![]));

    match cmd {
        "export" => {
            let profile = args
                .get(2)
                .map(String::as_str)
                .and_then(|s| McpProfile::parse(s).ok())
                .unwrap_or(McpProfile::Full);
            let srv = McpServer::new(IosmuxConfig::default(), router).with_profile(profile);
            println!("{}", canonical_json_string(&srv.export_tools_json()));
        }
        "validate" => {
            let Some(tool_name) = args.get(2) else {
                eprintln!("usage: schema_cli validate <tool_name>");
                std::process::exit(2);
            };
            let mut buf = String::new();
            std::io::stdin().read_to_string(&mut buf).unwrap_or(0);
            let parsed: Value = match serde_json::from_str(buf.trim()) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("invalid JSON arguments: {e}");
                    std::process::exit(1);
                }
            };
            let srv = McpServer::new(IosmuxConfig::default(), router);
            match srv.validate_tool_call(tool_name, &parsed) {
                Ok(()) => println!(r#"{{"valid":true}}"#),
                Err(err) => {
                    println!("{}", err.to_mcp_json_string());
                    std::process::exit(1);
                }
            }
        }
        other => {
            eprintln!("unknown subcommand `{other}` (use export|validate)");
            std::process::exit(2);
        }
    }
}
