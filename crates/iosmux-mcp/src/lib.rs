// Required by `serde_json::json!` macro expansion in `schema.rs`.
#![recursion_limit = "512"]

pub mod http;
pub mod schema;
pub mod session;
pub mod validator;

mod resources;
mod server;
mod tools_core;
mod tools_ops;
mod tools_qa;

#[cfg(test)]
mod tests;

pub use http::{HttpMcpHandle, HttpMcpOptions};
pub use server::{
    AGENT_CORE_TOOLS, McpProfile, McpServer, ToolMutationKind, classify_tool_mutation,
};
pub use session::{
    DEFAULT_SESSION_ID, SessionRegistry, SessionReleaseReport, SessionState, generate_session_id,
    sanitize_session_id, session_lease_owner, trajectory_dir_name_for_session,
};
