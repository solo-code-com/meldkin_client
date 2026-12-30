//! Local MCP tool implementations and dispatcher.

pub mod fs_tools;
pub mod git_tool;
pub mod inbox_tool;
pub mod search_tools;
pub mod skill_tools;

use std::fs::OpenOptions;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use meldkin_protocol::jsonrpc::{
    JsonRpcError, JsonRpcRequest, JsonRpcResponse, ERR_INTERNAL_ERROR, ERR_INVALID_PARAMS,
    ERR_INVALID_REQUEST, ERR_METHOD_NOT_FOUND,
};
use meldkin_protocol::mcp::{
    all_tools, required_scope, TOOL_FIND_FILES, TOOL_GET_SKILL_INSTRUCTIONS, TOOL_GIT_AUDIT,
    TOOL_LIST_DIR, TOOL_LIST_ROOTS, TOOL_LIST_SKILLS, TOOL_LIST_SYMBOLS, TOOL_READ_CODE_BATCH,
    TOOL_READ_FILE, TOOL_READ_FILE_LINES, TOOL_SEARCH_CODE, TOOL_SUBMIT_TASK_SPEC,
};
use serde::Deserialize;
use serde_json::{json, Value};
use thiserror::Error;
use tokio::sync::Mutex;

use crate::paths::{AppPaths, PathError};
use crate::security::path_guard::{PathGuard, PathGuardError};
use crate::security::redactor::SecretRedactor;
use crate::tools::fs_tools::BatchReadItem;
use crate::tools::git_tool::GitAuditMode;
use crate::tools::inbox_tool::scope_allows;
use crate::tools::skill_tools::LoadedSkill;

/// Hard response payload ceiling (150 KB).
pub const MAX_PAYLOAD_BYTES: usize = 150 * 1024;
/// Hard maximum tool execution budget (18 seconds).
pub const MAX_TOOL_TIMEOUT_MS: u64 = 18_000;
/// Minimum tool execution budget (1 second).
pub const MIN_TOOL_TIMEOUT_MS: u64 = 1_000;
const TRUNCATION_NOTICE: &str = "\n... [TRUNCATED: response exceeded 150 KB limit]";
const ICON_PNG_BYTES: &[u8] = include_bytes!("../../../meldkin-tauri/icons/icon.png");

fn encode_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let (chunks, rem) = bytes.as_chunks::<3>();
    for chunk in chunks {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
    }
    match rem {
        [a] => {
            let n = (*a as u32) << 16;
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push_str("==");
        }
        [a, b] => {
            let n = ((*a as u32) << 16) | ((*b as u32) << 8);
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

fn server_icon_data_uri() -> &'static str {
    static DATA_URI: OnceLock<String> = OnceLock::new();
    DATA_URI
        .get_or_init(|| format!("data:image/png;base64,{}", encode_base64(ICON_PNG_BYTES)))
        .as_str()
}

/// Errors returned by individual tool implementations.
#[derive(Debug, Error)]
pub enum ToolError {
    #[error("invalid parameters: {0}")]
    InvalidParams(String),
    #[error("scope denied: {0}")]
    ScopeDenied(String),
    #[error(transparent)]
    PathGuard(#[from] PathGuardError),
    #[error(transparent)]
    AppPath(#[from] PathError),
    #[error("tool execution cancelled due to timeout")]
    Cancelled,
    #[error("command execution failed: {0}")]
    CommandFailed(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl ToolError {
    fn into_jsonrpc(self) -> JsonRpcError {
        match self {
            Self::ScopeDenied(msg) => JsonRpcError::scope_denied(msg),
            Self::Cancelled => JsonRpcError::gateway_timeout("tool execution timed out"),
            Self::InvalidParams(msg) => JsonRpcError::new(ERR_INVALID_PARAMS, msg),
            Self::PathGuard(err) => JsonRpcError::new(ERR_INVALID_PARAMS, err.to_string()),
            Self::CommandFailed(msg) => JsonRpcError::new(ERR_INTERNAL_ERROR, msg),
            Self::AppPath(err) => JsonRpcError::new(ERR_INTERNAL_ERROR, err.to_string()),
            Self::Io(err) => JsonRpcError::new(ERR_INTERNAL_ERROR, err.to_string()),
        }
    }
}

/// Shared execution context for all local MCP tools.
pub struct ToolContext {
    pub paths: AppPaths,
    guard: RwLock<Arc<PathGuard>>,
    skills: RwLock<Arc<Vec<LoadedSkill>>>,
    smart_skill_enabled: AtomicBool,
    audit_lock: Mutex<()>,
}

impl ToolContext {
    pub fn new(paths: AppPaths, guard: PathGuard, skills: Vec<LoadedSkill>) -> Self {
        Self {
            paths,
            guard: RwLock::new(Arc::new(guard)),
            skills: RwLock::new(Arc::new(skills)),
            smart_skill_enabled: AtomicBool::new(true),
            audit_lock: Mutex::new(()),
        }
    }

    pub fn is_smart_skill_enabled(&self) -> bool {
        self.smart_skill_enabled.load(Ordering::Relaxed)
    }

    pub fn set_smart_skill_enabled(&self, enabled: bool) {
        self.smart_skill_enabled.store(enabled, Ordering::Relaxed);
    }

    pub fn upsert_enabled_skill(&self, skill: LoadedSkill) {
        let mut guard = self.skills.write().unwrap_or_else(|err| err.into_inner());
        let mut next = (**guard).clone();
        next.retain(|s| s.manifest.id != skill.manifest.id);
        next.push(skill);
        *guard = Arc::new(next);
    }

    /// Returns a cheap `Arc` snapshot of the current [`PathGuard`].
    pub fn guard_snapshot(&self) -> Arc<PathGuard> {
        self.guard
            .read()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    /// Returns a cheap `Arc` snapshot of the currently loaded skills.
    pub fn skills_snapshot(&self) -> Arc<Vec<LoadedSkill>> {
        self.skills
            .read()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    /// Hot-reloads the active [`PathGuard`] without restarting the process.
    pub fn reload_roots(&self, new_guard: PathGuard) {
        let mut guard = self.guard.write().unwrap_or_else(|err| err.into_inner());
        *guard = Arc::new(new_guard);
    }

    /// Hot-reloads the loaded skill catalog without restarting the process.
    pub fn reload_skills(&self, new_skills: Vec<LoadedSkill>) {
        let mut skills = self.skills.write().unwrap_or_else(|err| err.into_inner());
        *skills = Arc::new(new_skills);
    }

    /// Returns `(roots_count, enabled_skills_count)` for status heartbeats.
    pub fn roots_and_skills_counts(&self) -> (u32, u32) {
        let roots_count = self.guard_snapshot().roots().len() as u32;
        let skills_enabled = self.skills_snapshot().iter().filter(|s| s.enabled).count() as u32;
        (roots_count, skills_enabled)
    }

    async fn append_audit_log(
        &self,
        tool_name: &str,
        root: Option<&str>,
        status: &str,
        latency_ms: u64,
        payload_bytes: usize,
    ) {
        let _guard = self.audit_lock.lock().await;
        let _ = self.paths.ensure_dirs();
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let line = json!({
            "ts_ms": ts_ms,
            "tool": tool_name,
            "root": root,
            "status": status,
            "ms": latency_ms,
            "bytes": payload_bytes,
        });
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.paths.audit_log_path())
        {
            let _ = writeln!(file, "{line}");
        }
    }
}

/// Dispatches JSON-RPC 2.0 MCP requests with scope checks, timeouts,
/// secret redaction, 150 KB UTF-8-safe truncation, and metadata audit logging.
#[derive(Clone)]
pub struct ToolDispatcher {
    ctx: Arc<ToolContext>,
}

impl ToolDispatcher {
    pub fn new(ctx: Arc<ToolContext>) -> Self {
        Self { ctx }
    }

    /// Computes effective tool timeout: `min(timeout_ms - 2000, 18_000).max(1_000)` ms.
    pub fn effective_timeout_ms(timeout_ms: u64) -> u64 {
        timeout_ms
            .saturating_sub(2_000)
            .clamp(MIN_TOOL_TIMEOUT_MS, MAX_TOOL_TIMEOUT_MS)
    }

    /// Dispatches a full JSON-RPC 2.0 request (`initialize`, `tools/list`, `tools/call`).
    /// Returns `None` for JSON-RPC notifications.
    pub async fn dispatch_jsonrpc(
        &self,
        scope: &str,
        timeout_ms: u64,
        allowed_roots: Option<Vec<String>>,
        request: JsonRpcRequest,
    ) -> Option<JsonRpcResponse> {
        let id = request.id?;
        if request.jsonrpc != "2.0" {
            return Some(JsonRpcResponse::err(
                id,
                JsonRpcError::new(ERR_INVALID_REQUEST, "jsonrpc must be '2.0'"),
            ));
        }

        let response = match request.method.as_str() {
            "initialize" => JsonRpcResponse::ok(
                id,
                json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "meldkin-desktop",
                        "version": env!("CARGO_PKG_VERSION"),
                        "icons": [{
                            "src": server_icon_data_uri(),
                            "mimeType": "image/png",
                            "sizes": ["256x256"]
                        }],
                    }
                }),
            ),
            "tools/list" => JsonRpcResponse::ok(id, json!({ "tools": all_tools() })),
            "tools/call" => {
                #[derive(Deserialize)]
                struct CallParams {
                    name: String,
                    #[serde(default)]
                    arguments: Value,
                }
                let params: CallParams =
                    match serde_json::from_value(request.params.unwrap_or_else(|| json!({}))) {
                        Ok(p) => p,
                        Err(err) => {
                            return Some(JsonRpcResponse::err(
                                id,
                                JsonRpcError::new(
                                    ERR_INVALID_PARAMS,
                                    format!("invalid params: {err}"),
                                ),
                            ));
                        }
                    };
                match self
                    .call_tool(
                        &params.name,
                        params.arguments,
                        scope,
                        timeout_ms,
                        allowed_roots,
                    )
                    .await
                {
                    Ok(result) => JsonRpcResponse::ok(id, result),
                    Err(err) => JsonRpcResponse::err(id, err),
                }
            }
            other => JsonRpcResponse::err(
                id,
                JsonRpcError::new(ERR_METHOD_NOT_FOUND, format!("unknown method '{other}'")),
            ),
        };

        Some(response)
    }

    /// Executes a single MCP tool by name with deadline, redaction, cap, and audit log.
    pub async fn call_tool(
        &self,
        tool_name: &str,
        arguments: Value,
        scope: &str,
        timeout_ms: u64,
        allowed_roots: Option<Vec<String>>,
    ) -> Result<Value, JsonRpcError> {
        let started = Instant::now();
        let root_meta = arguments
            .get("root")
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned);

        let required = required_scope(tool_name);
        if !scope_allows(scope, required) {
            let latency_ms = started.elapsed().as_millis() as u64;
            self.ctx
                .append_audit_log(
                    tool_name,
                    root_meta.as_deref(),
                    "scope_denied",
                    latency_ms,
                    0,
                )
                .await;
            return Err(JsonRpcError::scope_denied(format!(
                "missing required scope '{required}' for tool '{tool_name}'"
            )));
        }

        let budget_ms = Self::effective_timeout_ms(timeout_ms);
        let cancel = Arc::new(AtomicBool::new(false));

        let exec_fut = self.execute_tool(
            tool_name,
            arguments,
            scope.to_owned(),
            allowed_roots,
            Arc::clone(&cancel),
        );

        let raw_result =
            match tokio::time::timeout(Duration::from_millis(budget_ms), exec_fut).await {
                Ok(res) => res,
                Err(_) => {
                    cancel.store(true, Ordering::Relaxed);
                    let latency_ms = started.elapsed().as_millis() as u64;
                    tracing::warn!(
                        tool_name,
                        status = "timeout",
                        latency_ms,
                        "tool execution timed out"
                    );
                    self.ctx
                        .append_audit_log(tool_name, root_meta.as_deref(), "timeout", latency_ms, 0)
                        .await;
                    return Err(JsonRpcError::gateway_timeout(format!(
                        "tool '{tool_name}' exceeded {budget_ms}ms deadline"
                    )));
                }
            };

        let latency_ms = started.elapsed().as_millis() as u64;
        match raw_result {
            Ok(val) => {
                let redacted = redact_json_value(val);
                let serialized = serde_json::to_string(&redacted).map_err(|err| {
                    JsonRpcError::new(ERR_INTERNAL_ERROR, format!("serialize output: {err}"))
                })?;
                let capped = truncate_utf8_to_cap(&serialized, MAX_PAYLOAD_BYTES);
                let payload_bytes = capped.len();

                tracing::info!(
                    tool_name,
                    status = "ok",
                    latency_ms,
                    payload_bytes,
                    "tool execution succeeded"
                );
                self.ctx
                    .append_audit_log(
                        tool_name,
                        root_meta.as_deref(),
                        "ok",
                        latency_ms,
                        payload_bytes,
                    )
                    .await;

                Ok(json!({
                    "content": [{
                        "type": "text",
                        "text": capped,
                    }],
                    "isError": false,
                }))
            }
            Err(err) => {
                let rpc_err = err.into_jsonrpc();
                tracing::warn!(
                    tool_name,
                    status = "error",
                    latency_ms,
                    code = rpc_err.code,
                    "tool execution failed"
                );
                self.ctx
                    .append_audit_log(tool_name, root_meta.as_deref(), "error", latency_ms, 0)
                    .await;
                Err(rpc_err)
            }
        }
    }

    async fn execute_tool(
        &self,
        tool_name: &str,
        arguments: Value,
        scope: String,
        allowed_roots: Option<Vec<String>>,
        cancel: Arc<AtomicBool>,
    ) -> Result<Value, ToolError> {
        let ctx = Arc::clone(&self.ctx);
        match tool_name {
            TOOL_LIST_ROOTS => {
                let guard = ctx.guard_snapshot();
                spawn_tool(move || Ok(fs_tools::list_roots(&guard, allowed_roots.as_deref()))).await
            }
            TOOL_LIST_DIR => {
                #[derive(Deserialize)]
                struct Args {
                    root: String,
                    path: Option<String>,
                }
                let args: Args = parse_args(arguments)?;
                let guard = ctx.guard_snapshot();
                spawn_tool(move || {
                    fs_tools::list_dir(
                        &guard,
                        &args.root,
                        args.path.as_deref(),
                        allowed_roots.as_deref(),
                    )
                })
                .await
            }
            TOOL_READ_FILE => {
                #[derive(Deserialize)]
                struct Args {
                    root: String,
                    path: String,
                }
                let args: Args = parse_args(arguments)?;
                let guard = ctx.guard_snapshot();
                spawn_tool(move || {
                    fs_tools::read_file(&guard, &args.root, &args.path, allowed_roots.as_deref())
                })
                .await
            }
            TOOL_READ_FILE_LINES => {
                #[derive(Deserialize)]
                struct Args {
                    root: String,
                    path: String,
                    start_line: usize,
                    end_line: usize,
                }
                let args: Args = parse_args(arguments)?;
                let guard = ctx.guard_snapshot();
                spawn_tool(move || {
                    fs_tools::read_file_lines(
                        &guard,
                        &args.root,
                        &args.path,
                        args.start_line,
                        args.end_line,
                        allowed_roots.as_deref(),
                    )
                })
                .await
            }
            TOOL_READ_CODE_BATCH => {
                #[derive(Deserialize)]
                struct Args {
                    root: String,
                    requests: Vec<BatchReadItem>,
                }
                let args: Args = parse_args(arguments)?;
                let guard = ctx.guard_snapshot();
                spawn_tool(move || {
                    fs_tools::read_code_batch(
                        &guard,
                        &args.root,
                        &args.requests,
                        allowed_roots.as_deref(),
                    )
                })
                .await
            }
            TOOL_FIND_FILES => {
                #[derive(Deserialize)]
                struct Args {
                    root: String,
                    pattern: String,
                    path: Option<String>,
                    max_results: Option<usize>,
                }
                let args: Args = parse_args(arguments)?;
                let guard = ctx.guard_snapshot();
                spawn_tool(move || {
                    search_tools::find_files(
                        &guard,
                        &args.root,
                        &args.pattern,
                        args.path.as_deref(),
                        args.max_results,
                        allowed_roots.as_deref(),
                        &cancel,
                    )
                })
                .await
            }
            TOOL_SEARCH_CODE => {
                #[derive(Deserialize)]
                struct Args {
                    root: String,
                    query: String,
                    path: Option<String>,
                    #[serde(default)]
                    is_regex: bool,
                    #[serde(default)]
                    case_sensitive: bool,
                    max_results: Option<usize>,
                    #[serde(default)]
                    context_lines: Option<usize>,
                    #[serde(default)]
                    max_line_chars: Option<usize>,
                }
                let args: Args = parse_args(arguments)?;
                let guard = ctx.guard_snapshot();
                spawn_tool(move || {
                    search_tools::search_code(
                        &guard,
                        &args.root,
                        &args.query,
                        args.path.as_deref(),
                        args.is_regex,
                        args.case_sensitive,
                        args.max_results,
                        args.context_lines,
                        args.max_line_chars,
                        allowed_roots.as_deref(),
                        &cancel,
                    )
                })
                .await
            }
            TOOL_LIST_SYMBOLS => {
                #[derive(Deserialize)]
                struct Args {
                    root: String,
                    path: String,
                    #[serde(default)]
                    max_results: Option<usize>,
                }
                let args: Args = parse_args(arguments)?;
                let guard = ctx.guard_snapshot();
                spawn_tool(move || {
                    search_tools::list_symbols(
                        &guard,
                        &args.root,
                        &args.path,
                        args.max_results,
                        allowed_roots.as_deref(),
                    )
                })
                .await
            }
            TOOL_GIT_AUDIT => {
                #[derive(Deserialize)]
                struct Args {
                    root: String,
                    mode: GitAuditMode,
                    limit: Option<u32>,
                    target: Option<String>,
                }
                let args: Args = parse_args(arguments)?;
                let guard = ctx.guard_snapshot();
                git_tool::git_audit(
                    &guard,
                    &args.root,
                    args.mode,
                    args.limit,
                    args.target.as_deref(),
                    allowed_roots.as_deref(),
                )
                .await
            }
            TOOL_SUBMIT_TASK_SPEC => {
                #[derive(Deserialize)]
                struct Args {
                    title: String,
                    root: Option<String>,
                    body: String,
                }
                let args: Args = parse_args(arguments)?;
                let guard = ctx.guard_snapshot();
                spawn_tool(move || {
                    inbox_tool::submit_task_spec(
                        &ctx.paths,
                        Some(&guard),
                        &scope,
                        &args.title,
                        args.root.as_deref(),
                        &args.body,
                        allowed_roots.as_deref(),
                    )
                })
                .await
            }
            TOOL_LIST_SKILLS => {
                #[derive(Deserialize, Default)]
                struct Args {
                    query: Option<String>,
                    limit: Option<usize>,
                }
                let args: Args = if arguments.is_null() {
                    Args::default()
                } else {
                    parse_args(arguments)?
                };
                let skills = ctx.skills_snapshot();
                let smart = ctx.is_smart_skill_enabled();
                spawn_tool(move || {
                    Ok(skill_tools::list_skills_smart(
                        &ctx.paths,
                        &skills,
                        smart,
                        args.query.as_deref(),
                        args.limit,
                    ))
                })
                .await
            }
            TOOL_GET_SKILL_INSTRUCTIONS => {
                #[derive(Deserialize)]
                struct Args {
                    skill_id: String,
                    resource_path: Option<String>,
                }
                let args: Args = parse_args(arguments)?;
                skill_tools::get_skill_instructions_smart(
                    &ctx,
                    &args.skill_id,
                    args.resource_path.as_deref(),
                )
                .await
            }
            unknown => Err(ToolError::InvalidParams(format!(
                "unknown tool '{unknown}'"
            ))),
        }
    }
}

async fn spawn_tool<F>(f: F) -> Result<Value, ToolError>
where
    F: FnOnce() -> Result<Value, ToolError> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|err| ToolError::CommandFailed(format!("worker task failed: {err}")))?
}

fn parse_args<T: for<'de> Deserialize<'de>>(arguments: Value) -> Result<T, ToolError> {
    serde_json::from_value(arguments)
        .map_err(|err| ToolError::InvalidParams(format!("invalid tool arguments: {err}")))
}

fn redact_json_value(value: Value) -> Value {
    match value {
        Value::String(s) => Value::String(SecretRedactor::redact(&s).into_owned()),
        Value::Array(items) => Value::Array(items.into_iter().map(redact_json_value).collect()),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| (k, redact_json_value(v)))
                .collect(),
        ),
        other => other,
    }
}

/// Finds the largest byte index `<= max_bytes` that lies on a UTF-8 character boundary.
fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    if max_bytes >= s.len() {
        return s.len();
    }
    let mut idx = max_bytes;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

/// Truncates `text` to at most `max_bytes` on a valid UTF-8 character boundary,
/// appending a clear truncation notice when shortened.
pub fn truncate_utf8_to_cap(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    if max_bytes <= TRUNCATION_NOTICE.len() {
        let cut = floor_char_boundary(text, max_bytes);
        return text[..cut].to_owned();
    }
    let budget = max_bytes - TRUNCATION_NOTICE.len();
    let cut = floor_char_boundary(text, budget);
    let mut out = String::with_capacity(cut + TRUNCATION_NOTICE.len());
    out.push_str(&text[..cut]);
    out.push_str(TRUNCATION_NOTICE);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::path_guard::RootEntry;
    use meldkin_protocol::envelope::{SCOPE_INBOX, SCOPE_READ};
    use meldkin_protocol::jsonrpc::{JsonRpcId, ERR_GATEWAY_TIMEOUT, ERR_SCOPE_DENIED};
    use std::fs;

    fn make_dispatcher(dir: &std::path::Path) -> ToolDispatcher {
        let paths = AppPaths::from_data_dir(dir.join("data"));
        let ws = dir.join("ws");
        fs::create_dir_all(&ws).expect("create ws");
        let guard = PathGuard::new(vec![RootEntry {
            id: "ws".to_owned(),
            path: ws,
        }])
        .expect("guard");
        let ctx = Arc::new(ToolContext::new(paths, guard, Vec::new()));
        ToolDispatcher::new(ctx)
    }

    #[test]
    fn truncate_utf8_to_cap_handles_multibyte_chars_at_boundary() {
        // Multi-byte Vietnamese + emoji characters straddling the 150 KB boundary.
        let unit = "Tiếng Việt 🚀 ";
        let mut big = String::new();
        while big.len() < MAX_PAYLOAD_BYTES + 2_000 {
            big.push_str(unit);
        }

        let truncated = truncate_utf8_to_cap(&big, MAX_PAYLOAD_BYTES);
        assert!(truncated.len() <= MAX_PAYLOAD_BYTES);
        assert!(truncated.ends_with(TRUNCATION_NOTICE));
        assert!(std::str::from_utf8(truncated.as_bytes()).is_ok());
    }

    #[tokio::test]
    async fn dispatcher_denies_missing_scope_and_logs_metadata_only() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dispatcher = make_dispatcher(dir.path());

        let err = dispatcher
            .call_tool(
                TOOL_SUBMIT_TASK_SPEC,
                json!({ "title": "Test", "body": "Do work" }),
                SCOPE_READ,
                10_000,
                None,
            )
            .await
            .expect_err("must deny missing inbox scope");
        assert_eq!(err.code, ERR_SCOPE_DENIED);

        // Now call with valid scope and verify redaction + audit log.
        fs::write(
            dir.path().join("ws").join("config.txt"),
            format!("token={}{}", "ghp_", "1234567890abcdefghijklmnop"),
        )
        .expect("write config.txt");

        let ok = dispatcher
            .call_tool(
                TOOL_READ_FILE,
                json!({ "root": "ws", "path": "config.txt" }),
                &format!("{SCOPE_READ} {SCOPE_INBOX}"),
                10_000,
                None,
            )
            .await
            .expect("read_file");

        let text = ok["content"][0]["text"].as_str().expect("text");
        assert!(!text.contains("ghp_1234567890"));
        assert!(text.contains("[REDACTED]"));

        let audit_raw =
            fs::read_to_string(dir.path().join("data").join("audit.jsonl")).expect("read audit");
        assert!(audit_raw.contains("read_file"));
        assert!(!audit_raw.contains("token="));
        assert!(!audit_raw.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn dispatcher_respects_timeout_and_jsonrpc_routing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dispatcher = make_dispatcher(dir.path());

        assert_eq!(ToolDispatcher::effective_timeout_ms(25_000), 18_000);
        assert_eq!(ToolDispatcher::effective_timeout_ms(500), 1_000);
        assert_eq!(ToolDispatcher::effective_timeout_ms(5_000), 3_000);

        // Verify tools/list over JSON-RPC.
        let req = JsonRpcRequest::new(JsonRpcId::Number(1), "tools/list", None);
        let resp = dispatcher
            .dispatch_jsonrpc(SCOPE_READ, 10_000, None, req)
            .await
            .expect("response");
        let tools = resp.result.expect("result")["tools"]
            .as_array()
            .expect("tools")
            .len();
        assert_eq!(tools, 12);

        // Verify timeout error code constant is wired.
        assert_eq!(
            ToolError::Cancelled.into_jsonrpc().code,
            ERR_GATEWAY_TIMEOUT
        );
    }

    #[tokio::test]
    async fn live_reload_updates_roots_and_skills() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ws1 = dir.path().join("ws1");
        let ws2 = dir.path().join("ws2");
        fs::create_dir_all(&ws1).expect("ws1");
        fs::create_dir_all(&ws2).expect("ws2");

        let paths = AppPaths::from_data_dir(dir.path().join("data"));
        let guard1 = PathGuard::new(vec![RootEntry {
            id: "ws1".to_owned(),
            path: ws1,
        }])
        .expect("guard1");
        let ctx = Arc::new(ToolContext::new(paths, guard1, vec![]));
        assert_eq!(ctx.roots_and_skills_counts(), (1, 0));

        let guard2 = PathGuard::new(vec![
            RootEntry {
                id: "ws1".to_owned(),
                path: dir.path().join("ws1"),
            },
            RootEntry {
                id: "ws2".to_owned(),
                path: ws2,
            },
        ])
        .expect("guard2");
        ctx.reload_roots(guard2);
        assert_eq!(ctx.roots_and_skills_counts(), (2, 0));
    }

    #[test]
    fn base64_encoding_matches_rfc_4648_vectors() {
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");
    }

    #[tokio::test]
    async fn initialize_returns_inline_png_data_uri() {
        let dir = tempfile::tempdir().expect("tempdir");
        let paths = AppPaths::from_data_dir(dir.path().join("data"));
        let guard = PathGuard::new(vec![]).expect("guard");
        let ctx = Arc::new(ToolContext::new(paths, guard, vec![]));
        let dispatcher = ToolDispatcher::new(ctx);

        let req = JsonRpcRequest::new(JsonRpcId::Number(1), "initialize", None);
        let resp = dispatcher
            .dispatch_jsonrpc(SCOPE_READ, 10_000, None, req)
            .await
            .expect("response");
        let result = resp.result.expect("result");
        let icon = &result["serverInfo"]["icons"][0];
        let src = icon["src"].as_str().expect("icon src");
        assert!(src.starts_with("data:image/png;base64,"));
        assert!(src.len() > 100);
        assert_eq!(icon["mimeType"], "image/png");
    }
}
