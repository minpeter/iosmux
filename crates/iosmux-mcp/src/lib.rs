// Required by `serde_json::json!` macro expansion in `schema.rs`.
#![recursion_limit = "512"]

pub mod http;
pub mod schema;
pub mod session;
pub mod tasks;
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
    AGENT_CORE_TOOLS, MCP_PROTOCOL_VERSION_2025_11_25, MCP_PROTOCOL_VERSION_2026_07_28, McpProfile,
    McpServer, RequestMetaContext, ToolMutationKind, classify_tool_mutation,
    current_request_meta_context,
};
pub use session::{
    DEFAULT_SESSION_ID, SessionRegistry, SessionReleaseReport, SessionState, generate_session_id,
    sanitize_session_id, session_lease_owner, trajectory_dir_name_for_session,
};
pub use tasks::{ASYNC_TASK_TOOLS, MAX_RETAINED_TASKS, TaskRegistry, TaskStatus};
