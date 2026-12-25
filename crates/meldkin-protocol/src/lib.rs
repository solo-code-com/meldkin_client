//! Shared wire protocol types between `meldkin-relay` and `meldkin-desktop`.

pub mod envelope;
pub mod jsonrpc;
pub mod mcp;
pub mod skill;

pub use envelope::{WsMessage, SCOPE_INBOX, SCOPE_READ};
pub use jsonrpc::{
    JsonRpcError, JsonRpcId, JsonRpcRequest, JsonRpcResponse, ERR_DEVICE_OFFLINE,
    ERR_GATEWAY_TIMEOUT, ERR_INTERNAL_ERROR, ERR_INVALID_PARAMS, ERR_INVALID_REQUEST,
    ERR_METHOD_NOT_FOUND, ERR_PARSE_ERROR, ERR_SCOPE_DENIED, JSONRPC_VERSION,
};
pub use mcp::{
    all_tools, find_tool, is_inbox_tool, required_scope, ToolDefinition, ALL_TOOL_NAMES,
};
pub use skill::{SkillInstructionsResponse, SkillManifest, SkillSummary, SkillTier};
