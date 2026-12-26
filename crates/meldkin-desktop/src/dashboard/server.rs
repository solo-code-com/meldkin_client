//! Embedded Axum local dashboard bound strictly to `127.0.0.1`.

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::{Path as AxumPath, Request, State};
use axum::http::header::{CONTENT_TYPE, HOST};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{delete, get, post};
use axum::{Form, Json, Router};
use rand::RngCore;
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::config::{ConfigError, ConfigUpdate, StateStore, DEFAULT_MCP_ENDPOINT};
use crate::relay_client::{KillSwitch, RelayConnectionState};
use crate::skill_packs;
use crate::updater;

/// Default local dashboard port (`127.0.0.1:18099`).
pub const DEFAULT_DASHBOARD_PORT: u16 = 18099;
const TOKEN_HEADER: &str = "x-dashboard-token";
const TOKEN_PLACEHOLDER: &str = "__MELDKIN_DASHBOARD_TOKEN__";
const MAX_AUDIT_LINES: usize = 100;

#[derive(RustEmbed)]
#[folder = "src/dashboard/assets"]
struct DashboardAssets;

/// Resolves dashboard port from `MELDKIN_DASHBOARD_PORT`, defaulting to `18099`.
pub fn resolve_dashboard_port() -> u16 {
    std::env::var("MELDKIN_DASHBOARD_PORT")
        .ok()
        .and_then(|v| v.parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(DEFAULT_DASHBOARD_PORT)
}

/// Generates a random 256-bit hex token for `x-dashboard-token` authentication.
pub fn generate_dashboard_token() -> String {
    let mut bytes = [0_u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[derive(Debug, Clone)]
pub struct PendingPair {
    pub state: String,
    pub expires_at: std::time::Instant,
}

/// Shared state passed to all dashboard handlers and middleware.
#[derive(Clone)]
pub struct DashboardState {
    pub store: Arc<StateStore>,
    pub kill_switch: KillSwitch,
    pub relay_state_rx: watch::Receiver<RelayConnectionState>,
    pub port: u16,
    pub token: String,
    pub pending_pair: Arc<std::sync::Mutex<Option<PendingPair>>>,
    pub shutdown_tx: Option<watch::Sender<bool>>,
}

impl DashboardState {
    pub fn new(
        store: Arc<StateStore>,
        kill_switch: KillSwitch,
        relay_state_rx: watch::Receiver<RelayConnectionState>,
        port: u16,
    ) -> Self {
        Self {
            store,
            kill_switch,
            relay_state_rx,
            port,
            token: generate_dashboard_token(),
            pending_pair: Arc::new(std::sync::Mutex::new(None)),
            shutdown_tx: None,
        }
    }

    /// Attaches a shutdown channel so update installation can exit the app cleanly.
    pub fn with_shutdown_tx(mut self, shutdown_tx: watch::Sender<bool>) -> Self {
        self.shutdown_tx = Some(shutdown_tx);
        self
    }
}

/// Builds the Axum router with Host-header DNS rebinding protection and token auth.
pub fn build_router(state: DashboardState) -> Router {
    let api_routes = Router::new()
        .route("/status", get(get_status))
        .route("/kill-switch", post(post_kill_switch))
        .route("/config", get(get_config).post(post_config))
        .route("/feedback", post(post_feedback))
        .route("/pair/start", post(post_pair_start))
        .route("/update/status", get(get_update_status))
        .route("/update/apply", post(post_update_apply))
        .route("/roots", get(get_roots).post(post_roots))
        .route("/roots/browse", post(post_browse_root))
        .route("/roots/{id}", delete(delete_root))
        .route("/skills", get(get_skills))
        .route("/skills/toggle", post(post_toggle_skill))
        .route("/skills/smart", post(post_toggle_smart_skill))
        .route(
            "/skills/packs",
            get(get_skill_packs).post(post_import_skill_pack),
        )
        .route("/skills/packs/{id}", delete(delete_skill_pack))
        .route("/modules", get(get_modules))
        .route(
            "/project-memory/{root_id}",
            get(get_project_memory).post(post_project_memory),
        )
        .route("/audit", get(get_audit))
        .route("/inbox", get(get_inbox))
        .route("/inbox/clear-done", post(post_clear_done_inbox))
        .route(
            "/inbox/{name}",
            get(get_inbox_item).delete(delete_inbox_item),
        )
        .route("/inbox/{name}/status", post(post_inbox_status))
        .layer(middleware::from_fn_with_state(state.clone(), token_guard));

    Router::new()
        .route("/", get(serve_index))
        .route("/assets/styles.css", get(serve_css))
        .route("/assets/i18n.js", get(serve_i18n_js))
        .route("/assets/app.js", get(serve_js))
        .route("/pair/callback", post(post_pair_callback))
        .nest("/api", api_routes)
        .layer(middleware::from_fn_with_state(state.clone(), host_guard))
        .with_state(state)
}

/// Binds to `127.0.0.1:<port>` and serves the dashboard until `shutdown_rx` becomes `true`.
pub async fn serve(
    state: DashboardState,
    shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, state.port));
    let listener = TcpListener::bind(addr).await?;
    serve_with_listener(listener, state, shutdown_rx).await
}

/// Serves the dashboard on an already-bound `TcpListener` until `shutdown_rx` becomes `true`.
pub async fn serve_with_listener(
    listener: TcpListener,
    state: DashboardState,
    mut shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let router = build_router(state);

    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            while !*shutdown_rx.borrow() {
                if shutdown_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await
}

fn is_allowed_host(host: &str, port: u16) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    lower == format!("127.0.0.1:{port}")
        || lower == format!("localhost:{port}")
        || lower == format!("[::1]:{port}")
}

async fn host_guard(State(state): State<DashboardState>, req: Request, next: Next) -> Response {
    let host_ok = req
        .headers()
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|h| is_allowed_host(h, state.port));

    if !host_ok {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "forbidden Host header" })),
        )
            .into_response();
    }
    next.run(req).await
}

async fn token_guard(State(state): State<DashboardState>, req: Request, next: Next) -> Response {
    let provided = req
        .headers()
        .get(TOKEN_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();

    let expected = state.token.as_bytes();
    let authorized =
        provided.len() == expected.len() && bool::from(provided.as_bytes().ct_eq(expected));

    if !authorized {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid or missing x-dashboard-token" })),
        )
            .into_response();
    }
    next.run(req).await
}

async fn serve_index(State(state): State<DashboardState>) -> Response {
    let Some(file) = DashboardAssets::get("index.html") else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let html = String::from_utf8_lossy(&file.data).replace(TOKEN_PLACEHOLDER, &state.token);
    Html(html).into_response()
}

async fn serve_css() -> Response {
    serve_embedded_asset("styles.css", "text/css; charset=utf-8")
}

async fn serve_i18n_js() -> Response {
    serve_embedded_asset("i18n.js", "application/javascript; charset=utf-8")
}

async fn serve_js() -> Response {
    serve_embedded_asset("app.js", "application/javascript; charset=utf-8")
}

fn serve_embedded_asset(name: &str, content_type: &'static str) -> Response {
    let Some(file) = DashboardAssets::get(name) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut resp = Response::new(axum::body::Body::from(file.data.into_owned()));
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    resp
}

#[derive(Serialize)]
struct StatusResponse {
    connection_state: RelayConnectionState,
    killed: bool,
    endpoint_url: &'static str,
    roots_count: u32,
    skills_enabled: u32,
}

async fn get_status(State(state): State<DashboardState>) -> Json<StatusResponse> {
    let connection_state = *state.relay_state_rx.borrow();
    let (roots_count, skills_enabled) = state.store.tool_context().roots_and_skills_counts();
    Json(StatusResponse {
        connection_state,
        killed: state.kill_switch.is_killed(),
        endpoint_url: DEFAULT_MCP_ENDPOINT,
        roots_count,
        skills_enabled,
    })
}

#[derive(Deserialize)]
struct KillSwitchBody {
    killed: bool,
}

async fn post_kill_switch(
    State(state): State<DashboardState>,
    Json(body): Json<KillSwitchBody>,
) -> Json<Value> {
    state.kill_switch.set_killed(body.killed);
    Json(json!({ "killed": body.killed }))
}

async fn get_config(State(state): State<DashboardState>) -> Json<Value> {
    Json(json!(state.store.config_view()))
}

async fn post_config(
    State(state): State<DashboardState>,
    Json(update): Json<ConfigUpdate>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let view = state
        .store
        .update_config(update)
        .map_err(config_err_to_http)?;
    Ok(Json(json!(view)))
}

#[derive(Deserialize)]
struct SubmitFeedbackBody {
    category: String,
    title: String,
    message: String,
}

async fn post_feedback(
    State(state): State<DashboardState>,
    Json(body): Json<SubmitFeedbackBody>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let category = body.category.trim().to_ascii_lowercase();
    if category != "feature" && category != "bug" {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Category must be 'feature' or 'bug'." })),
        ));
    }
    let title = body.title.trim();
    if !(5..=120).contains(&title.chars().count()) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Title must be between 5 and 120 characters." })),
        ));
    }
    let message = body.message.trim();
    if !(15..=2000).contains(&message.chars().count()) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Description must be between 15 and 2000 characters." })),
        ));
    }

    let cfg = state.store.config_snapshot();
    let url = format!("{}/api/feedback", relay_http_base(&cfg.relay_url));
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(12))
        .build()
        .map_err(|err| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("failed to create HTTP client: {err}") })),
            )
        })?;

    let mut req = client.post(&url).json(&json!({
        "category": category,
        "title": title,
        "message": message,
        "app_version": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
    }));

    let tok = cfg.device_token.trim();
    if !tok.is_empty() {
        req = req.bearer_auth(tok).header("x-device-id", &cfg.device_id);
    }

    let resp = req.send().await.map_err(|err| {
        (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": format!("failed to reach relay: {err}") })),
        )
    })?;

    let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let payload: Value = resp
        .json()
        .await
        .unwrap_or_else(|_| json!({ "error": "unexpected relay response" }));
    if status.is_success() {
        Ok(Json(payload))
    } else {
        Err((status, Json(payload)))
    }
}

#[derive(Serialize)]
struct RootDto {
    id: String,
    path: String,
}

async fn get_roots(State(state): State<DashboardState>) -> Json<Value> {
    let roots: Vec<RootDto> = state
        .store
        .list_roots()
        .into_iter()
        .map(|r| RootDto {
            id: r.id,
            path: r.path.to_string_lossy().into_owned(),
        })
        .collect();
    Json(json!({ "roots": roots }))
}

#[derive(Deserialize)]
struct AddRootBody {
    id: String,
    path: PathBuf,
}

async fn post_roots(
    State(state): State<DashboardState>,
    Json(body): Json<AddRootBody>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let roots = state
        .store
        .add_root(body.id, body.path)
        .map_err(config_err_to_http)?;
    let dtos: Vec<RootDto> = roots
        .into_iter()
        .map(|r| RootDto {
            id: r.id,
            path: r.path.to_string_lossy().into_owned(),
        })
        .collect();
    Ok(Json(json!({ "roots": dtos })))
}

async fn delete_root(
    State(state): State<DashboardState>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let roots = state.store.remove_root(&id).map_err(config_err_to_http)?;
    let dtos: Vec<RootDto> = roots
        .into_iter()
        .map(|r| RootDto {
            id: r.id,
            path: r.path.to_string_lossy().into_owned(),
        })
        .collect();
    Ok(Json(json!({ "roots": dtos })))
}

async fn post_browse_root() -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let selected = tokio::task::spawn_blocking(pick_folder_native)
        .await
        .map_err(|err| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("folder picker task failed: {err}") })),
            )
        })?
        .map_err(|msg| (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))))?;

    let Some(path) = selected else {
        return Ok(Json(json!({ "cancelled": true, "path": "" })));
    };
    if !path.is_dir() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(
                json!({ "error": format!("selected path is not a directory: {}", path.display()) }),
            ),
        ));
    }
    Ok(Json(json!({
        "cancelled": false,
        "path": path.to_string_lossy().into_owned(),
    })))
}

#[derive(Debug, Deserialize)]
struct PairCallbackForm {
    state: String,
    device_token: String,
}

async fn post_pair_start(State(state): State<DashboardState>) -> Json<Value> {
    let pair_state = generate_dashboard_token();
    {
        let mut slot = state.pending_pair.lock().unwrap_or_else(|e| e.into_inner());
        *slot = Some(PendingPair {
            state: pair_state.clone(),
            expires_at: std::time::Instant::now() + std::time::Duration::from_secs(300),
        });
    }
    let cfg = state.store.config_snapshot();
    let base = relay_http_base(&cfg.relay_url);
    let callback = format!("http://127.0.0.1:{}/pair/callback", state.port);
    let url = format!(
        "{base}/account/pair?device_id={}&device_name={}&callback={}&state={}",
        url_encode_component(&cfg.device_id),
        url_encode_component(&cfg.device_name),
        url_encode_component(&callback),
        url_encode_component(&pair_state),
    );
    Json(json!({ "url": url }))
}

async fn post_pair_callback(
    State(state): State<DashboardState>,
    Form(form): Form<PairCallbackForm>,
) -> Response {
    let req_state = form.state.trim();
    let check = {
        let mut slot = state.pending_pair.lock().unwrap_or_else(|e| e.into_inner());
        match slot.as_ref() {
            None => Err((StatusCode::BAD_REQUEST, "no pending pairing session")),
            Some(p) if std::time::Instant::now() > p.expires_at => {
                *slot = None;
                Err((StatusCode::BAD_REQUEST, "pairing session expired"))
            }
            Some(p)
                if p.state.len() != req_state.len()
                    || !bool::from(p.state.as_bytes().ct_eq(req_state.as_bytes())) =>
            {
                // Preserve pending pairing state when a mismatched/forged callback arrives.
                Err((StatusCode::FORBIDDEN, "invalid pairing state"))
            }
            Some(_) => {
                *slot = None;
                Ok(())
            }
        }
    };
    if let Err((status, msg)) = check {
        return (status, msg).into_response();
    }

    let token = form.device_token.trim();
    if token.is_empty() || token.len() > 256 {
        return (StatusCode::BAD_REQUEST, "invalid device_token").into_response();
    }

    if let Err(err) = state.store.update_config(ConfigUpdate {
        device_token: Some(token.to_owned()),
        ..Default::default()
    }) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("failed to save device token: {err}"),
        )
            .into_response();
    }
    Redirect::to("/?paired=1").into_response()
}

async fn get_update_status() -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let info = updater::check_for_update()
        .await
        .map_err(|err| (StatusCode::BAD_GATEWAY, Json(json!({ "error": err }))))?;
    Ok(Json(json!(info)))
}

async fn post_update_apply(
    State(state): State<DashboardState>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let (info, path, status) = updater::download_and_launch_update()
        .await
        .map_err(|err| (StatusCode::BAD_GATEWAY, Json(json!({ "error": err }))))?;

    if status == updater::UpdateApplyStatus::InstallerLaunched {
        if let Some(tx) = state.shutdown_tx.clone() {
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                let _ = tx.send(true);
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                std::process::exit(0);
            });
        }
    }

    Ok(Json(json!({
        "ok": true,
        "status": status,
        "latest_version": info.latest_version,
        "asset_name": info.asset_name,
        "launched_path": path.to_string_lossy().into_owned(),
    })))
}

#[derive(Debug, Deserialize)]
struct SmartSkillReq {
    enabled: bool,
}

#[derive(Debug, Deserialize)]
struct ImportPackReq {
    repo_url: String,
}

async fn get_skill_packs(State(state): State<DashboardState>) -> Json<Value> {
    let cfg = state.store.config_snapshot();
    let packs = skill_packs::list_packs(state.store.paths());
    let indexed_total = skill_packs::total_indexed_skills(state.store.paths());
    Json(json!({
        "smart_skill_enabled": cfg.smart_skill_enabled,
        "packs": packs,
        "indexed_total": indexed_total,
    }))
}

async fn post_toggle_smart_skill(
    State(state): State<DashboardState>,
    Json(req): Json<SmartSkillReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let view = state
        .store
        .update_config(ConfigUpdate {
            smart_skill_enabled: Some(req.enabled),
            ..Default::default()
        })
        .map_err(config_err_to_http)?;
    Ok(Json(
        json!({ "smart_skill_enabled": view.smart_skill_enabled }),
    ))
}

async fn post_import_skill_pack(
    State(state): State<DashboardState>,
    Json(req): Json<ImportPackReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let existing_local_ids: std::collections::HashSet<String> = state
        .store
        .tool_context()
        .skills_snapshot()
        .iter()
        .map(|s| s.manifest.id.clone())
        .collect();
    let entry =
        skill_packs::import_github_pack(state.store.paths(), &req.repo_url, &existing_local_ids)
            .await
            .map_err(|msg| (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))))?;
    state.store.refresh_skills_from_disk();
    Ok(Json(json!({ "pack": entry })))
}

async fn delete_skill_pack(
    State(state): State<DashboardState>,
    AxumPath(id): AxumPath<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let removed = skill_packs::remove_pack(state.store.paths(), &id)
        .map_err(|msg| (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))))?;
    if !removed {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "skill pack not found" })),
        ));
    }
    state.store.refresh_skills_from_disk();
    Ok(Json(json!({ "removed": true })))
}

fn relay_http_base(relay_ws_url: &str) -> String {
    let trimmed = relay_ws_url.trim().trim_end_matches('/');
    let without_ws_path = trimmed.strip_suffix("/ws/client").unwrap_or(trimmed);
    if let Some(rest) = without_ws_path.strip_prefix("wss://") {
        format!("https://{rest}")
    } else if let Some(rest) = without_ws_path.strip_prefix("ws://") {
        format!("http://{rest}")
    } else {
        without_ws_path.to_owned()
    }
}

fn url_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                use std::fmt::Write;
                let _ = write!(out, "%{b:02X}");
            }
        }
    }
    out
}

#[cfg(target_os = "windows")]
fn pick_folder_native() -> Result<Option<PathBuf>, String> {
    use std::process::Command;

    let script = concat!(
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; ",
        "Add-Type -AssemblyName System.Windows.Forms; ",
        "$dlg = New-Object System.Windows.Forms.FolderBrowserDialog; ",
        "$dlg.Description = 'Select a workspace folder for Meldkin'; ",
        "$dlg.UseDescriptionForTitle = $true; ",
        "$dlg.ShowNewFolderButton = $false; ",
        "if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { ",
        "Write-Output $dlg.SelectedPath ",
        "}"
    );
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-STA", "-Command", script])
        .output()
        .map_err(|err| format!("failed to launch Windows folder picker: {err}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!("folder picker failed: {}", stderr.trim()));
    }
    let trimmed = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(PathBuf::from(trimmed)))
    }
}

#[cfg(target_os = "macos")]
fn pick_folder_native() -> Result<Option<PathBuf>, String> {
    use std::process::Command;

    let out = Command::new("osascript")
        .args([
            "-e",
            "POSIX path of (choose folder with prompt \"Select a workspace folder for Meldkin\")",
        ])
        .output()
        .map_err(|err| format!("failed to launch macOS folder picker: {err}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if stderr.contains("-128") {
            return Ok(None);
        }
        return Err(format!("folder picker failed: {}", stderr.trim()));
    }
    let trimmed = String::from_utf8_lossy(&out.stdout)
        .trim()
        .trim_end_matches('/')
        .to_owned();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(PathBuf::from(trimmed)))
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn pick_folder_native() -> Result<Option<PathBuf>, String> {
    use std::process::Command;

    let out = Command::new("zenity")
        .args([
            "--file-selection",
            "--directory",
            "--title=Select a workspace folder for Meldkin",
        ])
        .output();
    let out = match out {
        Ok(res) => res,
        Err(_) => Command::new("kdialog")
            .args(["--getexistingdirectory", "."])
            .output()
            .map_err(|_| {
                "no native folder picker found (install zenity or kdialog, or paste the path)"
                    .to_owned()
            })?,
    };
    if !out.status.success() {
        return Ok(None);
    }
    let trimmed = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(PathBuf::from(trimmed)))
    }
}

#[derive(Serialize)]
struct SkillDto {
    id: String,
    name: String,
    category: Option<String>,
    tier: meldkin_protocol::skill::SkillTier,
    references_count: usize,
    enabled: bool,
    installed: bool,
}

fn build_skill_dtos(state: &DashboardState) -> Vec<SkillDto> {
    let skills = state.store.tool_context().skills_snapshot();
    let mut seen = std::collections::HashSet::new();
    let mut dtos: Vec<SkillDto> = skills
        .iter()
        .map(|s| {
            seen.insert(s.manifest.id.clone());
            SkillDto {
                id: s.manifest.id.clone(),
                name: s.manifest.name.clone(),
                category: s.manifest.category.clone(),
                tier: s.manifest.tier,
                references_count: s.available_resources.len(),
                enabled: s.enabled,
                installed: true,
            }
        })
        .collect();

    for pack_skill in skill_packs::list_all_indexed_skills(state.store.paths()) {
        if seen.insert(pack_skill.id.clone()) {
            dtos.push(SkillDto {
                id: pack_skill.id,
                name: pack_skill.name,
                category: Some(pack_skill.category),
                tier: meldkin_protocol::skill::SkillTier::Free,
                references_count: 0,
                enabled: false,
                installed: false,
            });
        }
    }
    dtos
}

async fn get_skills(State(state): State<DashboardState>) -> Json<Value> {
    let dtos = build_skill_dtos(&state);
    Json(json!({ "skills": dtos }))
}

#[derive(Deserialize)]
struct ToggleSkillBody {
    #[serde(alias = "id")]
    skill_id: String,
    enabled: bool,
}

async fn post_toggle_skill(
    State(state): State<DashboardState>,
    Json(body): Json<ToggleSkillBody>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if body.enabled {
        let already_local = state
            .store
            .tool_context()
            .skills_snapshot()
            .iter()
            .any(|s| s.manifest.id == body.skill_id);
        if !already_local {
            skill_packs::fetch_skill_from_packs(state.store.paths(), &body.skill_id)
                .await
                .map_err(|msg| (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))))?;
            state.store.refresh_skills_from_disk();
        }
    }

    state
        .store
        .toggle_skill(&body.skill_id, body.enabled)
        .map_err(config_err_to_http)?;
    let dtos = build_skill_dtos(&state);
    Ok(Json(json!({ "skills": dtos })))
}

#[derive(Serialize)]
struct ModuleDto {
    id: &'static str,
    name: &'static str,
    status: &'static str,
    tier: &'static str,
    description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    skills_enabled: Option<u32>,
}

async fn get_modules(State(state): State<DashboardState>) -> Json<Value> {
    let (_, skills_enabled) = state.store.tool_context().roots_and_skills_counts();
    let modules = vec![
        ModuleDto {
            id: "workspace-core",
            name: "Workspace & Git Tools",
            status: "active",
            tier: "free",
            description: "9 read-only workspace/git tools + isolated inbox/ task spec writer."
                .to_owned(),
            skills_enabled: None,
        },
        ModuleDto {
            id: "local-skills",
            name: "Local Skill Catalog",
            status: "active",
            tier: "free",
            description: format!(
                "SKILL.md frontmatter & references/ discovery ({skills_enabled} enabled)."
            ),
            skills_enabled: Some(skills_enabled),
        },
        ModuleDto {
            id: "project-memory",
            name: "Project Memory (v1)",
            status: "active",
            tier: "free",
            description:
                "Manual per-root work handoff (current work, next step, decisions, verification) with Git staleness check and Markdown copy."
                    .to_owned(),
            skills_enabled: None,
        },
        ModuleDto {
            id: "safe-db-explorer",
            name: "Safe DB Explorer",
            status: "coming_soon",
            tier: "pro",
            description: "Read-only SQLite/Postgres inspection with automatic PII masking."
                .to_owned(),
            skills_enabled: None,
        },
    ];
    Json(json!({ "modules": modules }))
}

async fn get_audit(State(state): State<DashboardState>) -> Json<Value> {
    let path = state.store.paths().audit_log_path();
    let Ok(raw) = fs::read_to_string(path) else {
        return Json(json!({ "entries": [] }));
    };
    let mut entries: Vec<Value> = raw
        .lines()
        .rev()
        .take(MAX_AUDIT_LINES)
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .collect();
    entries.reverse();
    Json(json!({ "entries": entries }))
}

#[derive(Debug, Deserialize)]
struct InboxStatusRequest {
    status: crate::tools::inbox_tool::InboxItemStatus,
}

async fn get_inbox(State(state): State<DashboardState>) -> Json<Value> {
    let paths = state.store.paths();
    let inbox_dir = paths.inbox_dir();
    let Ok(entries) = fs::read_dir(&inbox_dir) else {
        return Json(json!({ "files": [] }));
    };
    let status_map = crate::tools::inbox_tool::load_inbox_state(paths);
    let mut files: Vec<(String, crate::tools::inbox_tool::InboxItemStatus)> = entries
        .flatten()
        .filter_map(|entry| {
            let ft = entry.file_type().ok()?;
            if ft.is_symlink() || !ft.is_file() {
                return None;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if crate::tools::inbox_tool::is_valid_inbox_filename(&name) {
                let status = status_map.get(&name).copied().unwrap_or_default();
                Some((name, status))
            } else {
                None
            }
        })
        .collect();
    files.sort_by(|a, b| b.0.cmp(&a.0));
    let items: Vec<Value> = files
        .into_iter()
        .map(|(name, status)| json!({ "name": name, "status": status }))
        .collect();
    Json(json!({ "files": items }))
}

fn resolve_inbox_target(
    state: &DashboardState,
    name: &str,
) -> Result<std::path::PathBuf, (StatusCode, Json<Value>)> {
    if !crate::tools::inbox_tool::is_valid_inbox_filename(name) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid inbox filename" })),
        ));
    }

    let inbox_dir = state.store.paths().inbox_dir();
    let canonical_dir = fs::canonicalize(&inbox_dir).map_err(|_| {
        (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "inbox directory not found" })),
        )
    })?;
    let target = canonical_dir.join(name);
    let canonical_target = fs::canonicalize(&target).map_err(|_| {
        (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "inbox file not found" })),
        )
    })?;
    if !canonical_target.starts_with(&canonical_dir) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "path escapes inbox directory" })),
        ));
    }
    Ok(canonical_target)
}

async fn get_inbox_item(
    State(state): State<DashboardState>,
    AxumPath(name): AxumPath<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let canonical_target = resolve_inbox_target(&state, &name)?;
    let content = fs::read_to_string(&canonical_target).map_err(|err| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("failed to read inbox file: {err}") })),
        )
    })?;
    let status = crate::tools::inbox_tool::load_inbox_state(state.store.paths())
        .get(&name)
        .copied()
        .unwrap_or_default();
    Ok(Json(
        json!({ "name": name, "status": status, "content": content }),
    ))
}

async fn post_inbox_status(
    State(state): State<DashboardState>,
    AxumPath(name): AxumPath<String>,
    Json(req): Json<InboxStatusRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let _ = resolve_inbox_target(&state, &name)?;
    let paths = state.store.paths();
    let mut status_map = crate::tools::inbox_tool::load_inbox_state(paths);
    status_map.insert(name.clone(), req.status);
    crate::tools::inbox_tool::save_inbox_state(paths, &status_map).map_err(|err| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("failed to save inbox state: {err}") })),
        )
    })?;
    Ok(Json(json!({ "name": name, "status": req.status })))
}

async fn delete_inbox_item(
    State(state): State<DashboardState>,
    AxumPath(name): AxumPath<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let canonical_target = resolve_inbox_target(&state, &name)?;
    fs::remove_file(&canonical_target).map_err(|err| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("failed to delete inbox file: {err}") })),
        )
    })?;
    let paths = state.store.paths();
    let mut status_map = crate::tools::inbox_tool::load_inbox_state(paths);
    if status_map.remove(&name).is_some() {
        crate::tools::inbox_tool::save_inbox_state(paths, &status_map).map_err(|err| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("failed to update inbox state: {err}") })),
            )
        })?;
    }
    Ok(Json(json!({ "deleted": name })))
}

async fn post_clear_done_inbox(
    State(state): State<DashboardState>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let paths = state.store.paths();
    let inbox_dir = paths.inbox_dir();
    let mut status_map = crate::tools::inbox_tool::load_inbox_state(paths);
    let mut deleted = 0usize;

    if let Ok(canonical_dir) = fs::canonicalize(&inbox_dir) {
        if let Ok(entries) = fs::read_dir(&canonical_dir) {
            for entry in entries.flatten() {
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() || !ft.is_file() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                if !crate::tools::inbox_tool::is_valid_inbox_filename(&name) {
                    continue;
                }
                if status_map.get(&name).copied()
                    == Some(crate::tools::inbox_tool::InboxItemStatus::Done)
                {
                    if let Ok(canonical_target) = fs::canonicalize(entry.path()) {
                        if canonical_target.starts_with(&canonical_dir)
                            && fs::remove_file(&canonical_target).is_ok()
                        {
                            status_map.remove(&name);
                            deleted += 1;
                        }
                    }
                }
            }
        }
    }

    // Prune any stale keys for files no longer present in inbox_dir.
    status_map.retain(|name, _| inbox_dir.join(name).is_file());
    crate::tools::inbox_tool::save_inbox_state(paths, &status_map).map_err(|err| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("failed to update inbox state: {err}") })),
        )
    })?;

    Ok(Json(json!({ "deleted": deleted })))
}

fn resolve_authorized_root(
    state: &DashboardState,
    root_id: &str,
) -> Result<PathBuf, (StatusCode, Json<Value>)> {
    let entry = state
        .store
        .list_roots()
        .into_iter()
        .find(|r| r.id == root_id)
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": format!("root '{root_id}' is not in allowed roots") })),
            )
        })?;
    fs::canonicalize(&entry.path).map_err(|_| {
        (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("root directory '{}' is unavailable", entry.id) })),
        )
    })
}

async fn get_project_memory(
    State(state): State<DashboardState>,
    AxumPath(root_id): AxumPath<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let canonical_root = resolve_authorized_root(&state, &root_id)?;
    let paths = state.store.paths().clone();
    let view = tokio::task::spawn_blocking(move || {
        crate::project_memory::load_project_memory(&paths, &root_id, &canonical_root)
    })
    .await
    .map_err(|err| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("project memory task failed: {err}") })),
        )
    })?;
    let val = serde_json::to_value(view).map_err(|err| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("serialization failed: {err}") })),
        )
    })?;
    Ok(Json(val))
}

async fn post_project_memory(
    State(state): State<DashboardState>,
    AxumPath(root_id): AxumPath<String>,
    Json(input): Json<crate::project_memory::ProjectMemoryInput>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let canonical_root = resolve_authorized_root(&state, &root_id)?;
    let paths = state.store.paths().clone();
    let view = tokio::task::spawn_blocking(move || {
        crate::project_memory::save_project_memory(&paths, &root_id, &canonical_root, input)
    })
    .await
    .map_err(|err| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("project memory task failed: {err}") })),
        )
    })?
    .map_err(|err| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("failed to save project memory: {err}") })),
        )
    })?;
    let val = serde_json::to_value(view).map_err(|err| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("serialization failed: {err}") })),
        )
    })?;
    Ok(Json(val))
}

fn config_err_to_http(err: ConfigError) -> (StatusCode, Json<Value>) {
    let status = match &err {
        ConfigError::Invalid(_) | ConfigError::PathGuard(_) => StatusCode::BAD_REQUEST,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, Json(json!({ "error": err.to_string() })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::AppPaths;
    use axum::body::{to_bytes, Body};
    use axum::http::Method;
    use tower::ServiceExt;

    fn make_test_state(dir: &std::path::Path) -> DashboardState {
        let paths = AppPaths::from_data_dir(dir.join("data"));
        let store = StateStore::load_or_init(paths).expect("store");
        let kill_switch = KillSwitch::new(false);
        let (_tx, rx) = watch::channel(RelayConnectionState::Unconfigured);
        DashboardState::new(store, kill_switch, rx, DEFAULT_DASHBOARD_PORT)
    }

    #[tokio::test]
    async fn host_guard_blocks_dns_rebinding_and_allows_localhost() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = make_test_state(tmp.path());
        let app = build_router(state.clone());

        let evil_req = Request::builder()
            .uri("/")
            .header(HOST, "evil.example:18099")
            .body(Body::empty())
            .expect("req");
        let evil_resp = app.clone().oneshot(evil_req).await.expect("resp");
        assert_eq!(evil_resp.status(), StatusCode::FORBIDDEN);

        let ok_req = Request::builder()
            .uri("/")
            .header(HOST, "127.0.0.1:18099")
            .body(Body::empty())
            .expect("req");
        let ok_resp = app.oneshot(ok_req).await.expect("resp");
        assert_eq!(ok_resp.status(), StatusCode::OK);
        let bytes = to_bytes(ok_resp.into_body(), 1024 * 1024)
            .await
            .expect("body");
        let html = String::from_utf8(bytes.to_vec()).expect("utf8");
        assert!(html.contains(&state.token));
    }

    #[tokio::test]
    async fn api_requires_constant_time_dashboard_token() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = make_test_state(tmp.path());
        let app = build_router(state.clone());

        let no_token = Request::builder()
            .uri("/api/status")
            .header(HOST, "localhost:18099")
            .body(Body::empty())
            .expect("req");
        assert_eq!(
            app.clone().oneshot(no_token).await.expect("resp").status(),
            StatusCode::UNAUTHORIZED
        );

        let wrong_token = Request::builder()
            .uri("/api/status")
            .header(HOST, "localhost:18099")
            .header(TOKEN_HEADER, "wrong-token")
            .body(Body::empty())
            .expect("req");
        assert_eq!(
            app.clone()
                .oneshot(wrong_token)
                .await
                .expect("resp")
                .status(),
            StatusCode::UNAUTHORIZED
        );

        let ok_req = Request::builder()
            .uri("/api/status")
            .header(HOST, "localhost:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .body(Body::empty())
            .expect("req");
        assert_eq!(
            app.oneshot(ok_req).await.expect("resp").status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn config_api_redacts_token_and_inbox_blocks_traversal() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = make_test_state(tmp.path());
        let app = build_router(state.clone());

        // Set token via POST /api/config.
        let post_req = Request::builder()
            .method(Method::POST)
            .uri("/api/config")
            .header(HOST, "127.0.0.1:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"device_token":"tok_abc_4321"}"#))
            .expect("req");
        let post_resp = app.clone().oneshot(post_req).await.expect("resp");
        assert_eq!(post_resp.status(), StatusCode::OK);

        // GET /api/config must not expose raw token.
        let get_req = Request::builder()
            .uri("/api/config")
            .header(HOST, "127.0.0.1:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .body(Body::empty())
            .expect("req");
        let get_resp = app.clone().oneshot(get_req).await.expect("resp");
        let body = to_bytes(get_resp.into_body(), 1024 * 1024)
            .await
            .expect("body");
        let raw = String::from_utf8(body.to_vec()).expect("utf8");
        assert!(!raw.contains("tok_abc_4321"));
        assert!(raw.contains("...4321"));

        // Write valid inbox file and verify read + traversal rejection.
        fs::write(
            state.store.paths().inbox_dir().join("task-1.md"),
            "# Task 1\n",
        )
        .expect("write inbox");

        let bad_inbox = Request::builder()
            .uri("/api/inbox/..%2Fconfig.json")
            .header(HOST, "127.0.0.1:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .body(Body::empty())
            .expect("req");
        assert_eq!(
            app.clone().oneshot(bad_inbox).await.expect("resp").status(),
            StatusCode::BAD_REQUEST
        );

        let good_inbox = Request::builder()
            .uri("/api/inbox/task-1.md")
            .header(HOST, "127.0.0.1:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .body(Body::empty())
            .expect("req");
        assert_eq!(
            app.oneshot(good_inbox).await.expect("resp").status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn modules_api_returns_four_modules_with_dynamic_skills_count() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let catalog = tmp.path().join("skills");
        let skill_dir = catalog.join("demo-mod-skill");
        fs::create_dir_all(&skill_dir).expect("skill_dir");
        fs::write(
            skill_dir.join("SKILL.md"),
            "---\nname: Demo\ndescription: Test\n---\n\nBody.\n",
        )
        .expect("SKILL.md");

        let state = make_test_state(tmp.path());
        state
            .store
            .update_config(ConfigUpdate {
                skill_catalog_dirs: Some(vec![catalog]),
                ..Default::default()
            })
            .expect("set catalog");
        state
            .store
            .toggle_skill("demo-mod-skill", true)
            .expect("enable skill");

        let app = build_router(state.clone());
        let req = Request::builder()
            .uri("/api/modules")
            .header(HOST, "127.0.0.1:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .body(Body::empty())
            .expect("req");
        let resp = app.oneshot(req).await.expect("resp");
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.expect("body");
        let val: Value = serde_json::from_slice(&bytes).expect("json");
        let modules = val["modules"].as_array().expect("modules array");
        assert_eq!(modules.len(), 4);
        assert_eq!(modules[0]["id"], "workspace-core");
        assert_eq!(modules[0]["status"], "active");
        assert_eq!(modules[1]["id"], "local-skills");
        assert_eq!(modules[1]["skills_enabled"], 1);
        assert_eq!(modules[2]["id"], "project-memory");
        assert_eq!(modules[2]["status"], "active");
        assert_eq!(modules[2]["tier"], "free");
        assert_eq!(modules[3]["status"], "coming_soon");
        assert_eq!(modules[3]["tier"], "pro");
    }

    #[tokio::test]
    async fn project_memory_api_requires_token_validates_root_and_persists() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root_a = tmp.path().join("repo-a");
        let root_b = tmp.path().join("repo-b");
        fs::create_dir_all(&root_a).expect("root_a");
        fs::create_dir_all(&root_b).expect("root_b");

        let state = make_test_state(tmp.path());
        state
            .store
            .add_root("proj".to_owned(), root_a.clone())
            .expect("add root");
        let app = build_router(state.clone());

        // Missing token -> 401.
        let unauth = Request::builder()
            .uri("/api/project-memory/proj")
            .header(HOST, "127.0.0.1:18099")
            .body(Body::empty())
            .expect("req");
        assert_eq!(
            app.clone().oneshot(unauth).await.expect("resp").status(),
            StatusCode::UNAUTHORIZED
        );

        // Unknown root -> 404.
        let missing_root = Request::builder()
            .uri("/api/project-memory/unknown")
            .header(HOST, "127.0.0.1:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .body(Body::empty())
            .expect("req");
        assert_eq!(
            app.clone()
                .oneshot(missing_root)
                .await
                .expect("resp")
                .status(),
            StatusCode::NOT_FOUND
        );

        // Save memory -> 200 and returns Markdown handoff.
        let save_req = Request::builder()
            .method(Method::POST)
            .uri("/api/project-memory/proj")
            .header(HOST, "127.0.0.1:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"current_work":"Port Project Memory","next_step":"Run tests","decisions_constraints":"Keep 12 MCP tools","verification":"cargo test --workspace"}"#,
            ))
            .expect("req");
        let save_resp = app.clone().oneshot(save_req).await.expect("resp");
        assert_eq!(save_resp.status(), StatusCode::OK);
        let save_val: Value = serde_json::from_slice(
            &to_bytes(save_resp.into_body(), 1024 * 1024)
                .await
                .expect("body"),
        )
        .expect("json");
        assert_eq!(save_val["exists"], true);
        let saved_md = save_val["markdown"].as_str().expect("markdown").to_owned();
        assert!(saved_md.contains("Port Project Memory"));

        // GET reloads persisted state and identical Markdown.
        let get_req = Request::builder()
            .uri("/api/project-memory/proj")
            .header(HOST, "127.0.0.1:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .body(Body::empty())
            .expect("req");
        let get_resp = app.clone().oneshot(get_req).await.expect("resp");
        assert_eq!(get_resp.status(), StatusCode::OK);
        let get_val: Value = serde_json::from_slice(
            &to_bytes(get_resp.into_body(), 1024 * 1024)
                .await
                .expect("body"),
        )
        .expect("json");
        assert_eq!(get_val["markdown"], saved_md);

        // Remove root -> 404; re-add same root_id for repo-b -> fresh empty memory.
        state.store.remove_root("proj").expect("remove");
        let removed_req = Request::builder()
            .uri("/api/project-memory/proj")
            .header(HOST, "127.0.0.1:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .body(Body::empty())
            .expect("req");
        assert_eq!(
            app.clone()
                .oneshot(removed_req)
                .await
                .expect("resp")
                .status(),
            StatusCode::NOT_FOUND
        );

        state
            .store
            .add_root("proj".to_owned(), root_b)
            .expect("re-add");
        let reused_req = Request::builder()
            .uri("/api/project-memory/proj")
            .header(HOST, "127.0.0.1:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .body(Body::empty())
            .expect("req");
        let reused_resp = app.oneshot(reused_req).await.expect("resp");
        let reused_val: Value = serde_json::from_slice(
            &to_bytes(reused_resp.into_body(), 1024 * 1024)
                .await
                .expect("body"),
        )
        .expect("json");
        assert_eq!(reused_val["exists"], false);
        assert_eq!(reused_val["record"]["current_work"], "");
    }

    #[tokio::test]
    async fn inbox_lifecycle_status_delete_and_clear_done_prune_state() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = make_test_state(tmp.path());
        let inbox_dir = state.store.paths().inbox_dir();
        fs::write(inbox_dir.join("1000-a.md"), "# Task A\n").expect("write a");
        fs::write(inbox_dir.join("2000-b.md"), "# Task B\n").expect("write b");

        let app = build_router(state.clone());

        // Mark 1000-a.md as done.
        let mark_done = Request::builder()
            .method(Method::POST)
            .uri("/api/inbox/1000-a.md/status")
            .header(HOST, "127.0.0.1:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .header("content-type", "application/json")
            .body(Body::from(r#"{"status":"done"}"#))
            .expect("req");
        assert_eq!(
            app.clone().oneshot(mark_done).await.expect("resp").status(),
            StatusCode::OK
        );

        // GET /api/inbox returns status per item.
        let list_req = Request::builder()
            .uri("/api/inbox")
            .header(HOST, "127.0.0.1:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .body(Body::empty())
            .expect("req");
        let list_resp = app.clone().oneshot(list_req).await.expect("resp");
        let list_val: Value = serde_json::from_slice(
            &to_bytes(list_resp.into_body(), 1024 * 1024)
                .await
                .expect("body"),
        )
        .expect("json");
        let files = list_val["files"].as_array().expect("files");
        assert_eq!(files.len(), 2);
        assert_eq!(files[0]["name"], "2000-b.md");
        assert_eq!(files[0]["status"], "pending");
        assert_eq!(files[1]["name"], "1000-a.md");
        assert_eq!(files[1]["status"], "done");

        // Clear done removes 1000-a.md and prunes inbox_state.json.
        let clear_req = Request::builder()
            .method(Method::POST)
            .uri("/api/inbox/clear-done")
            .header(HOST, "127.0.0.1:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .body(Body::empty())
            .expect("req");
        let clear_resp = app.clone().oneshot(clear_req).await.expect("resp");
        assert_eq!(clear_resp.status(), StatusCode::OK);
        let clear_val: Value = serde_json::from_slice(
            &to_bytes(clear_resp.into_body(), 1024 * 1024)
                .await
                .expect("body"),
        )
        .expect("json");
        assert_eq!(clear_val["deleted"], 1);
        assert!(!inbox_dir.join("1000-a.md").exists());
        assert!(
            !crate::tools::inbox_tool::load_inbox_state(state.store.paths())
                .contains_key("1000-a.md")
        );

        // Delete 2000-b.md directly.
        let del_req = Request::builder()
            .method(Method::DELETE)
            .uri("/api/inbox/2000-b.md")
            .header(HOST, "127.0.0.1:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .body(Body::empty())
            .expect("req");
        assert_eq!(
            app.oneshot(del_req).await.expect("resp").status(),
            StatusCode::OK
        );
        assert!(!inbox_dir.join("2000-b.md").exists());
    }

    #[tokio::test]
    async fn embedded_assets_are_offline_and_free_of_inner_html() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = make_test_state(tmp.path());
        let app = build_router(state.clone());

        let index_req = Request::builder()
            .uri("/")
            .header(HOST, "127.0.0.1:18099")
            .body(Body::empty())
            .expect("req");
        let index_resp = app.clone().oneshot(index_req).await.expect("resp");
        assert_eq!(index_resp.status(), StatusCode::OK);
        let html = String::from_utf8(
            to_bytes(index_resp.into_body(), 1024 * 1024)
                .await
                .expect("body")
                .to_vec(),
        )
        .expect("utf8");
        assert!(html.contains(&state.token));
        assert!(!html.contains("cdn.tailwindcss.com"));
        assert!(!html.contains("fonts.googleapis.com"));

        let js_req = Request::builder()
            .uri("/assets/app.js")
            .header(HOST, "127.0.0.1:18099")
            .body(Body::empty())
            .expect("req");
        let js_resp = app.clone().oneshot(js_req).await.expect("resp");
        assert_eq!(js_resp.status(), StatusCode::OK);
        let js = String::from_utf8(
            to_bytes(js_resp.into_body(), 1024 * 1024)
                .await
                .expect("body")
                .to_vec(),
        )
        .expect("utf8");
        assert!(!js.contains("innerHTML"));

        let i18n_req = Request::builder()
            .uri("/assets/i18n.js")
            .header(HOST, "127.0.0.1:18099")
            .body(Body::empty())
            .expect("req");
        let i18n_resp = app.oneshot(i18n_req).await.expect("resp");
        assert_eq!(i18n_resp.status(), StatusCode::OK);
        let i18n_js = String::from_utf8(
            to_bytes(i18n_resp.into_body(), 1024 * 1024)
                .await
                .expect("body")
                .to_vec(),
        )
        .expect("utf8");
        assert!(!i18n_js.contains("innerHTML"));
    }

    #[tokio::test]
    async fn roots_browse_enforces_host_and_token_guards() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = make_test_state(tmp.path());
        let app = build_router(state.clone());

        let no_token = Request::builder()
            .method(Method::POST)
            .uri("/api/roots/browse")
            .header(HOST, "127.0.0.1:18099")
            .body(Body::empty())
            .expect("req");
        assert_eq!(
            app.clone().oneshot(no_token).await.expect("resp").status(),
            StatusCode::UNAUTHORIZED
        );

        let bad_host = Request::builder()
            .method(Method::POST)
            .uri("/api/roots/browse")
            .header(HOST, "evil.example.com:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .body(Body::empty())
            .expect("req");
        assert_eq!(
            app.oneshot(bad_host).await.expect("resp").status(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn pair_start_and_callback_validate_state_and_persist_token() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = make_test_state(tmp.path());
        let app = build_router(state.clone());

        let start_req = Request::builder()
            .method(Method::POST)
            .uri("/api/pair/start")
            .header(HOST, "127.0.0.1:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .body(Body::empty())
            .expect("req");
        let start_resp = app.clone().oneshot(start_req).await.expect("resp");
        assert_eq!(start_resp.status(), StatusCode::OK);
        let body: Value = serde_json::from_slice(
            &to_bytes(start_resp.into_body(), 64 * 1024)
                .await
                .expect("body"),
        )
        .expect("json");
        let url = body["url"].as_str().expect("url");
        assert!(url.contains("/account/pair?"));
        let pair_state = url.split("state=").nth(1).expect("state param").to_owned();

        // Wrong state must be rejected WITHOUT destroying the valid pending pairing session.
        let bad_cb = Request::builder()
            .method(Method::POST)
            .uri("/pair/callback")
            .header(HOST, "127.0.0.1:18099")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("state=wrongstate&device_token=tok-123"))
            .expect("req");
        assert_eq!(
            app.clone().oneshot(bad_cb).await.expect("resp").status(),
            StatusCode::FORBIDDEN
        );

        let ok_cb = Request::builder()
            .method(Method::POST)
            .uri("/pair/callback")
            .header(HOST, "127.0.0.1:18099")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "state={pair_state}&device_token=paired-secret-token-xyz"
            )))
            .expect("req3");
        let ok_resp = app.oneshot(ok_cb).await.expect("resp3");
        assert_eq!(ok_resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            state.store.config_snapshot().device_token,
            "paired-secret-token-xyz"
        );
    }

    #[tokio::test]
    async fn update_routes_enforce_host_and_token_guards() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = make_test_state(tmp.path());
        let app = build_router(state.clone());

        let no_token = Request::builder()
            .uri("/api/update/status")
            .header(HOST, "127.0.0.1:18099")
            .body(Body::empty())
            .expect("req");
        assert_eq!(
            app.clone().oneshot(no_token).await.expect("resp").status(),
            StatusCode::UNAUTHORIZED
        );

        let bad_host = Request::builder()
            .method(Method::POST)
            .uri("/api/update/apply")
            .header(HOST, "evil.example:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .body(Body::empty())
            .expect("req");
        assert_eq!(
            app.oneshot(bad_host).await.expect("resp").status(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn skill_pack_and_smart_routes_enforce_guards_and_toggle() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = make_test_state(tmp.path());
        let app = build_router(state.clone());

        let no_token = Request::builder()
            .uri("/api/skills/packs")
            .header(HOST, "127.0.0.1:18099")
            .body(Body::empty())
            .expect("req");
        assert_eq!(
            app.clone().oneshot(no_token).await.expect("resp").status(),
            StatusCode::UNAUTHORIZED
        );

        let toggle_req = Request::builder()
            .method(Method::POST)
            .uri("/api/skills/smart")
            .header(HOST, "127.0.0.1:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"enabled":false}"#))
            .expect("req2");
        let toggle_resp = app.clone().oneshot(toggle_req).await.expect("resp2");
        assert_eq!(toggle_resp.status(), StatusCode::OK);
        assert!(!state.store.config_snapshot().smart_skill_enabled);

        let packs_req = Request::builder()
            .uri("/api/skills/packs")
            .header(HOST, "127.0.0.1:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .body(Body::empty())
            .expect("req3");
        let packs_resp = app.oneshot(packs_req).await.expect("resp3");
        assert_eq!(packs_resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn feedback_route_enforces_guards_and_validates_payload() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = make_test_state(tmp.path());
        let app = build_router(state.clone());

        let no_token = Request::builder()
            .method(Method::POST)
            .uri("/api/feedback")
            .header(HOST, "127.0.0.1:18099")
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"category":"bug","title":"Valid title","message":"Valid detailed description here."}"#,
            ))
            .expect("req");
        assert_eq!(
            app.clone().oneshot(no_token).await.expect("resp").status(),
            StatusCode::UNAUTHORIZED
        );

        let bad_payload = Request::builder()
            .method(Method::POST)
            .uri("/api/feedback")
            .header(HOST, "127.0.0.1:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"category":"other","title":"Hi","message":"Short"}"#,
            ))
            .expect("req2");
        assert_eq!(
            app.oneshot(bad_payload).await.expect("resp2").status(),
            StatusCode::BAD_REQUEST
        );
    }
}
