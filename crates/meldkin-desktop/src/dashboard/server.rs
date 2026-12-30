//! Embedded Axum local dashboard bound strictly to `127.0.0.1`.

use std::convert::Infallible;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{Path as AxumPath, Request, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, HOST, ORIGIN};
use axum::http::{HeaderValue, Method, StatusCode};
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
    pub relay_url: String,
    pub device_id: String,
    pub prev_token: String,
    pub token_epoch: u64,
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
        .route("/events", get(get_events))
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
        .layer(middleware::from_fn_with_state(state.clone(), origin_guard))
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

fn is_allowed_origin(origin: &str, port: u16) -> bool {
    let lower = origin.trim().to_ascii_lowercase();
    lower == format!("http://127.0.0.1:{port}")
        || lower == format!("http://localhost:{port}")
        || lower == format!("http://[::1]:{port}")
}

fn forbidden_origin_response() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({ "error": "forbidden origin" })),
    )
        .into_response()
}

async fn origin_guard(State(state): State<DashboardState>, req: Request, next: Next) -> Response {
    if !matches!(
        *req.method(),
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) {
        return next.run(req).await;
    }

    if let Some(origin) = req.headers().get(ORIGIN) {
        let origin_ok = origin
            .to_str()
            .ok()
            .is_some_and(|o| is_allowed_origin(o, state.port));
        if !origin_ok {
            return forbidden_origin_response();
        }
    } else if let Some(sfs) = req.headers().get("sec-fetch-site") {
        let sfs_ok = sfs.to_str().ok().is_some_and(|s| {
            let trimmed = s.trim();
            trimmed.eq_ignore_ascii_case("same-origin") || trimmed.eq_ignore_ascii_case("none")
        });
        if !sfs_ok {
            return forbidden_origin_response();
        }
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
    roots_revision: u64,
    config_revision: u64,
    skills_enabled: u32,
}

fn status_snapshot(state: &DashboardState) -> StatusResponse {
    let connection_state = *state.relay_state_rx.borrow();
    let (roots_count, skills_enabled) = state.store.tool_context().roots_and_skills_counts();
    StatusResponse {
        connection_state,
        killed: state.kill_switch.is_killed(),
        endpoint_url: DEFAULT_MCP_ENDPOINT,
        roots_count,
        roots_revision: state.store.roots_revision(),
        config_revision: state.store.config_revision(),
        skills_enabled,
    }
}

async fn get_status(State(state): State<DashboardState>) -> Json<StatusResponse> {
    Json(status_snapshot(&state))
}

async fn get_events(State(state): State<DashboardState>) -> Response {
    let config_rx = state.store.subscribe_config();
    let sse_stream = futures_util::stream::unfold(
        (state, config_rx, true),
        |(state, mut config_rx, is_first)| async move {
            if !is_first {
                tokio::select! {
                    res = config_rx.changed() => {
                        if res.is_err() {
                            // Avoid busy-looping if the config watch sender is dropped.
                            tokio::time::sleep(Duration::from_secs(2)).await;
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                }
            }
            let payload =
                serde_json::to_string(&status_snapshot(&state)).unwrap_or_else(|_| "{}".to_owned());
            let frame = format!("event: status\ndata: {payload}\n\n");
            Some((
                Ok::<Bytes, Infallible>(Bytes::from(frame)),
                (state, config_rx, false),
            ))
        },
    );

    let mut resp = Response::new(Body::from_stream(sse_stream));
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream; charset=utf-8"),
    );
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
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
    #[serde(default)]
    pair_id: String,
}

#[derive(Debug, Default, Deserialize)]
struct PairStartRequest {
    #[serde(default)]
    open_browser: bool,
}

async fn post_pair_start(State(state): State<DashboardState>, body: Bytes) -> Json<Value> {
    let req = serde_json::from_slice::<PairStartRequest>(&body).unwrap_or_default();
    let pair_state = generate_dashboard_token();
    let cfg = state.store.config_snapshot();
    let token_epoch = state.store.token_epoch();
    {
        let mut slot = state.pending_pair.lock().unwrap_or_else(|e| e.into_inner());
        *slot = Some(PendingPair {
            state: pair_state.clone(),
            relay_url: cfg.relay_url.clone(),
            device_id: cfg.device_id.clone(),
            prev_token: cfg.device_token.clone(),
            token_epoch,
            expires_at: std::time::Instant::now() + std::time::Duration::from_secs(300),
        });
    }
    let base = relay_http_base(&cfg.relay_url);
    let callback = format!("http://127.0.0.1:{}/pair/callback", state.port);
    let url = format!(
        "{base}/account/pair?device_id={}&device_name={}&callback={}&pair_v=2&state={}",
        url_encode_component(&cfg.device_id),
        url_encode_component(&cfg.device_name),
        url_encode_component(&callback),
        url_encode_component(&pair_state),
    );
    let opened = if req.open_browser && !cfg!(test) {
        let url_clone = url.clone();
        tokio::task::spawn_blocking(move || crate::open_url_in_browser(&url_clone))
            .await
            .unwrap_or(false)
    } else {
        false
    };
    Json(json!({ "url": url, "opened": opened }))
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
            Some(p) => {
                let captured = p.clone();
                *slot = None;
                Ok(captured)
            }
        }
    };
    let pending = match check {
        Ok(p) => p,
        Err((status, msg)) => return (status, msg).into_response(),
    };

    let token = form.device_token.trim();
    if token.is_empty() || token.len() > 256 {
        return (StatusCode::BAD_REQUEST, "invalid device_token").into_response();
    }

    let pair_id = form.pair_id.trim();
    let recovery = match state.store.stage_pair_callback(
        &pending.relay_url,
        &pending.device_id,
        &pending.prev_token,
        pending.token_epoch,
        pair_id,
        token,
    ) {
        Ok(crate::config::StageCallbackOutcome::ConfigChanged) => {
            return (
                StatusCode::CONFLICT,
                "relay URL, device, or token changed during pairing; please start pairing again",
            )
                .into_response();
        }
        Ok(crate::config::StageCallbackOutcome::LegacyCommitted) => {
            return Redirect::to("/?paired=1").into_response();
        }
        Ok(crate::config::StageCallbackOutcome::Staged(rec)) => rec,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to stage pairing recovery: {err}"),
            )
                .into_response();
        }
    };

    let confirm_url = format!(
        "{}/account/pair/confirm",
        relay_http_base(&pending.relay_url)
    );
    let mut kill_rx = state.kill_switch.subscribe();
    let mut config_rx = state.store.subscribe_config();
    let _ = config_rx.borrow_and_update();
    let mut pair_recovery_rx = state.store.subscribe_pair_recovery();
    let _ = pair_recovery_rx.borrow_and_update();
    let (_fallback_tx, fallback_rx) = watch::channel(false);
    let mut shutdown_rx = state
        .shutdown_tx
        .as_ref()
        .map(|tx| tx.subscribe())
        .unwrap_or(fallback_rx);

    match confirm_pairing_with_retry(
        &state.store,
        &recovery,
        &confirm_url,
        pair_id,
        &pending.device_id,
        token,
        &mut kill_rx,
        &mut config_rx,
        &mut pair_recovery_rx,
        &mut shutdown_rx,
    )
    .await
    {
        ConfirmOutcome::Confirmed => {
            match state
                .store
                .apply_pending_pair_resolution(&recovery, crate::config::PairResolution::Confirm)
            {
                Ok(true) => Redirect::to("/?paired=1").into_response(),
                Ok(false) => (
                    StatusCode::CONFLICT,
                    "pairing was superseded by a newer attempt",
                )
                    .into_response(),
                Err(err) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("failed to save device token: {err}"),
                )
                    .into_response(),
            }
        }
        ConfirmOutcome::DefinitiveReject(status, msg) => {
            let resolution = if status == StatusCode::FORBIDDEN {
                crate::config::PairResolution::Revoke
            } else {
                crate::config::PairResolution::Rollback
            };
            let _ = state
                .store
                .apply_pending_pair_resolution(&recovery, resolution);
            (status, msg).into_response()
        }
        ConfirmOutcome::Cancelled => (
            StatusCode::ACCEPTED,
            "Pairing confirmation paused; pending recovery preserved.",
        )
            .into_response(),
        ConfirmOutcome::Unknown => {
            // Outcome is unknown (timeout / 429 / 5xx): keep `prev_token` active on any live WS
            // and keep `pending_pair_recovery.json` for background reconciliation.
            let store = Arc::clone(&state.store);
            let expected = recovery;
            let mut kill_rx = state.kill_switch.subscribe();
            let mut config_rx = state.store.subscribe_config();
            let (_fallback_tx, fallback_rx) = watch::channel(false);
            let mut shutdown_rx = state
                .shutdown_tx
                .as_ref()
                .map(|tx| tx.subscribe())
                .unwrap_or(fallback_rx);
            tokio::spawn(async move {
                let _ = config_rx.borrow_and_update();
                let mut pair_recovery_rx = store.subscribe_pair_recovery();
                let _ = pair_recovery_rx.borrow_and_update();
                for delay_secs in [2_u64, 5, 10, 20, 30] {
                    if *shutdown_rx.borrow() || *kill_rx.borrow() {
                        break;
                    }
                    if store.load_pending_pair_recovery().as_ref() != Some(&expected) {
                        break;
                    }
                    tokio::select! {
                        _ = tokio::time::sleep(std::time::Duration::from_secs(delay_secs)) => {}
                        _ = shutdown_rx.changed() => break,
                        _ = kill_rx.changed() => break,
                        _ = config_rx.changed() => break,
                        _ = pair_recovery_rx.changed() => break,
                    }
                    if *shutdown_rx.borrow() || *kill_rx.borrow() {
                        break;
                    }
                    if store.load_pending_pair_recovery().as_ref() != Some(&expected) {
                        break;
                    }
                    if crate::relay_client::reconcile_pending_pair_recovery_cancellable(
                        &store,
                        &mut kill_rx,
                        &mut config_rx,
                        &mut shutdown_rx,
                        None,
                    )
                    .await
                        != crate::relay_client::RecoveryOutcome::StillPending
                    {
                        break;
                    }
                }
            });
            (
                StatusCode::ACCEPTED,
                "Pairing pending confirmation with Meldkin Relay; existing connection preserved.",
            )
                .into_response()
        }
    }
}

enum ConfirmOutcome {
    Confirmed,
    DefinitiveReject(StatusCode, String),
    Unknown,
    Cancelled,
}

#[allow(clippy::too_many_arguments)]
async fn confirm_pairing_with_retry(
    store: &StateStore,
    expected: &crate::config::PendingPairRecovery,
    confirm_url: &str,
    pair_id: &str,
    device_id: &str,
    device_token: &str,
    kill_rx: &mut watch::Receiver<bool>,
    config_rx: &mut watch::Receiver<u64>,
    pair_recovery_rx: &mut watch::Receiver<u64>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> ConfirmOutcome {
    for attempt in 0..3_u64 {
        if *shutdown_rx.borrow()
            || *kill_rx.borrow()
            || store.load_pending_pair_recovery().as_ref() != Some(expected)
        {
            return ConfirmOutcome::Cancelled;
        }
        if attempt > 0 {
            let sleep_fut = tokio::time::sleep(std::time::Duration::from_millis(250 * attempt));
            tokio::select! {
                _ = sleep_fut => {}
                _ = shutdown_rx.changed() => return ConfirmOutcome::Cancelled,
                _ = kill_rx.changed() => return ConfirmOutcome::Cancelled,
                _ = config_rx.changed() => return ConfirmOutcome::Cancelled,
                _ = pair_recovery_rx.changed() => return ConfirmOutcome::Cancelled,
            }
            if *shutdown_rx.borrow()
                || *kill_rx.borrow()
                || store.load_pending_pair_recovery().as_ref() != Some(expected)
            {
                return ConfirmOutcome::Cancelled;
            }
        }

        let confirm_res = tokio::select! {
            res = crate::relay_client::confirm_pairing_once(
                confirm_url,
                pair_id,
                device_id,
                device_token,
                std::time::Duration::from_secs(8),
            ) => Some(res),
            _ = shutdown_rx.changed() => None,
            _ = kill_rx.changed() => None,
            _ = config_rx.changed() => None,
            _ = pair_recovery_rx.changed() => None,
        };

        let Some(res) = confirm_res else {
            return ConfirmOutcome::Cancelled;
        };

        if *shutdown_rx.borrow()
            || *kill_rx.borrow()
            || store.load_pending_pair_recovery().as_ref() != Some(expected)
        {
            return ConfirmOutcome::Cancelled;
        }

        match res {
            Ok(()) => return ConfirmOutcome::Confirmed,
            Err((Some(status), msg))
                if crate::relay_client::is_definitive_pairing_rejection(status) =>
            {
                let axum_status =
                    StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_REQUEST);
                return ConfirmOutcome::DefinitiveReject(axum_status, msg);
            }
            Err(_) => {}
        }
    }

    ConfirmOutcome::Unknown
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

    #[tokio::test]
    async fn pair_callback_rolls_back_on_relay_confirm_failure_and_commits_on_success() {
        use std::sync::atomic::{AtomicU8, Ordering};

        // 0 = 410 Gone (definitive reject), 1 = 500 (lost response / unknown), 2 = 200 OK, 3 = 403 Revoked
        let mode = Arc::new(AtomicU8::new(0));
        let mode_clone = Arc::clone(&mode);

        let mock_relay = Router::new().route(
            "/account/pair/confirm",
            post(move || {
                let m = mode_clone.load(Ordering::SeqCst);
                async move {
                    match m {
                        0 => (
                            StatusCode::GONE,
                            Json(json!({ "error": "pairing session expired" })),
                        ),
                        1 => (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(json!({ "error": "transient error / lost response" })),
                        ),
                        2 => (StatusCode::OK, Json(json!({ "status": "confirmed" }))),
                        _ => (
                            StatusCode::FORBIDDEN,
                            Json(json!({ "error": "device is revoked" })),
                        ),
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            axum::serve(listener, mock_relay).await.expect("serve");
        });

        let tmp = tempfile::tempdir().expect("tempdir");
        let state = make_test_state(tmp.path());
        state
            .store
            .update_config(ConfigUpdate {
                relay_url: Some(format!("ws://{addr}/ws/client")),
                device_token: Some("existing-live-token".to_owned()),
                ..Default::default()
            })
            .expect("set initial config");

        let mut cfg_rx = state.store.subscribe_config();
        let initial_ver = *cfg_rx.borrow_and_update();
        let app = build_router(state.clone());

        // 1. Definitive 410 rejection -> rolls back to existing-live-token, clears recovery, does NOT bump config_tx.
        let start1 = Request::builder()
            .method(Method::POST)
            .uri("/api/pair/start")
            .header(HOST, "127.0.0.1:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .body(Body::empty())
            .unwrap();
        let start1_resp = app.clone().oneshot(start1).await.unwrap();
        let start1_json: Value =
            serde_json::from_slice(&to_bytes(start1_resp.into_body(), 64 * 1024).await.unwrap())
                .unwrap();
        let pair_state1 = start1_json["url"]
            .as_str()
            .unwrap()
            .split("state=")
            .nth(1)
            .unwrap()
            .to_owned();

        let fail_cb = Request::builder()
            .method(Method::POST)
            .uri("/pair/callback")
            .header(HOST, "127.0.0.1:18099")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "state={pair_state1}&device_token=unconfirmed-new-tok&pair_id=pair-1"
            )))
            .unwrap();
        let fail_resp = app.clone().oneshot(fail_cb).await.unwrap();
        assert_eq!(fail_resp.status(), StatusCode::GONE);
        assert_eq!(
            state.store.config_snapshot().device_token,
            "existing-live-token"
        );
        assert!(state.store.load_pending_pair_recovery().is_none());
        assert_eq!(*cfg_rx.borrow(), initial_ver);

        // 2. Confirm returns 429 Too Many Requests (or 500) -> treated as Unknown/StillPending:
        //    keeps existing-live-token in config.json (does NOT bump config_tx / kick live WS)
        //    and keeps durable pending_pair_recovery.json on disk.
        mode.store(1, Ordering::SeqCst);
        let start2 = Request::builder()
            .method(Method::POST)
            .uri("/api/pair/start")
            .header(HOST, "127.0.0.1:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .body(Body::empty())
            .unwrap();
        let start2_resp = app.clone().oneshot(start2).await.unwrap();
        let start2_json: Value =
            serde_json::from_slice(&to_bytes(start2_resp.into_body(), 64 * 1024).await.unwrap())
                .unwrap();
        let pair_state2 = start2_json["url"]
            .as_str()
            .unwrap()
            .split("state=")
            .nth(1)
            .unwrap()
            .to_owned();

        let unknown_cb = Request::builder()
            .method(Method::POST)
            .uri("/pair/callback")
            .header(HOST, "127.0.0.1:18099")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "state={pair_state2}&device_token=confirmed-but-lost-tok&pair_id=pair-2"
            )))
            .unwrap();
        let unknown_resp = app.clone().oneshot(unknown_cb).await.unwrap();
        assert_eq!(unknown_resp.status(), StatusCode::ACCEPTED);
        assert_eq!(
            state.store.config_snapshot().device_token,
            "existing-live-token"
        );
        assert_eq!(*cfg_rx.borrow(), initial_ver);
        assert!(state.store.load_pending_pair_recovery().is_some());

        // Simulate Desktop restart by reloading StateStore from disk, then reconciling once Relay responds 200 OK.
        mode.store(2, Ordering::SeqCst);
        let restarted_store =
            StateStore::load_or_init(state.store.paths().clone()).expect("reload store");
        let outcome = crate::relay_client::reconcile_pending_pair_recovery(&restarted_store).await;
        assert_eq!(outcome, crate::relay_client::RecoveryOutcome::Confirmed);
        assert_eq!(
            restarted_store.config_snapshot().device_token,
            "confirmed-but-lost-tok"
        );
        assert!(restarted_store.load_pending_pair_recovery().is_none());

        // 3. Restart recovery when device was revoked (403) -> clears token and clears pending recovery.
        mode.store(3, Ordering::SeqCst);
        let rev_sample = uuid::Uuid::new_v4().to_string();
        restarted_store
            .save_pending_pair_recovery(&crate::config::PendingPairRecovery {
                pair_id: "pair-rev".to_owned(),
                device_id: restarted_store.config_snapshot().device_id,
                relay_url: format!("ws://{addr}/ws/client"),
                new_token: rev_sample,
                prev_token: restarted_store.config_snapshot().device_token,
            })
            .expect("save rev recovery");
        let rev_outcome =
            crate::relay_client::reconcile_pending_pair_recovery(&restarted_store).await;
        assert_eq!(rev_outcome, crate::relay_client::RecoveryOutcome::Revoked);
        assert!(restarted_store.config_snapshot().device_token.is_empty());
        assert!(restarted_store.load_pending_pair_recovery().is_none());
    }

    #[tokio::test]
    async fn pair_recovery_preserves_file_on_write_error_ignores_stale_and_allows_ws_on_429() {
        use axum::extract::ws::WebSocketUpgrade;
        use std::sync::atomic::{AtomicU16, Ordering};

        let confirm_status = Arc::new(AtomicU16::new(429));
        let confirm_status_clone = Arc::clone(&confirm_status);

        let mock_app = Router::new()
            .route(
                "/account/pair/confirm",
                post(move || {
                    let code = confirm_status_clone.load(Ordering::SeqCst);
                    async move {
                        let st =
                            StatusCode::from_u16(code).unwrap_or(StatusCode::TOO_MANY_REQUESTS);
                        (st, Json(json!({ "status": "mock" })))
                    }
                }),
            )
            .route(
                "/ws/client",
                get(|ws: WebSocketUpgrade| async move {
                    ws.on_upgrade(|mut socket| async move {
                        let _ = socket.recv().await;
                    })
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            axum::serve(listener, mock_app).await.expect("serve");
        });

        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = crate::paths::AppPaths::from_data_dir(tmp.path().join("data"));
        let store = StateStore::load_or_init(paths.clone()).expect("init");
        let ws_url = format!("ws://{addr}/ws/client");
        let live_cred = uuid::Uuid::new_v4().to_string();
        let next_cred = uuid::Uuid::new_v4().to_string();
        store
            .update_config(ConfigUpdate {
                relay_url: Some(ws_url.clone()),
                device_token: Some(live_cred.clone()),
                ..Default::default()
            })
            .expect("set config");

        let rec1 = crate::config::PendingPairRecovery {
            pair_id: "pair-stale-1".to_owned(),
            device_id: store.config_snapshot().device_id,
            relay_url: ws_url.clone(),
            new_token: next_cred.clone(),
            prev_token: live_cred.clone(),
        };
        store.save_pending_pair_recovery(&rec1).expect("save rec1");

        // 1. While confirm returns 429, relay_client::run still connects WS using existing credential.
        assert!(!crate::relay_client::is_definitive_pairing_rejection(
            reqwest::StatusCode::TOO_MANY_REQUESTS
        ));
        let (state_tx, mut state_rx) =
            tokio::sync::watch::channel(crate::relay_client::RelayConnectionState::Unconfigured);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let dispatcher = crate::tools::ToolDispatcher::new(store.tool_context());
        let kill_switch = crate::relay_client::KillSwitch::new(false);
        let client_handle = tokio::spawn(crate::relay_client::run(
            Arc::clone(&store),
            dispatcher,
            kill_switch,
            state_tx,
            shutdown_rx,
        ));
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if *state_rx.borrow() == crate::relay_client::RelayConnectionState::Online {
                    break;
                }
                state_rx.changed().await.expect("state");
            }
        })
        .await
        .expect("WS should reach Online despite 429 on /account/pair/confirm");
        let _ = shutdown_tx.send(true);
        let _ = client_handle.await;

        // 2. Stale response for rec1 must NOT overwrite or delete newer rec2.
        let rec2 = crate::config::PendingPairRecovery {
            pair_id: "pair-newer-2".to_owned(),
            device_id: store.config_snapshot().device_id,
            relay_url: ws_url.clone(),
            new_token: uuid::Uuid::new_v4().to_string(),
            prev_token: live_cred.clone(),
        };
        store.save_pending_pair_recovery(&rec2).expect("save rec2");
        assert!(!store
            .apply_pending_pair_resolution(&rec1, crate::config::PairResolution::Confirm)
            .expect("stale check"));
        assert_eq!(store.load_pending_pair_recovery().as_ref(), Some(&rec2));
        assert_eq!(store.config_snapshot().device_token, live_cred);

        // 3. Disk write failure during Confirm must preserve pending_pair_recovery.json for retry.
        // On Windows, marking config.json read-only blocks atomic replace; on POSIX, atomic rename
        // is gated by write permission on the parent directory (data_dir).
        confirm_status.store(200, Ordering::SeqCst);
        #[cfg(windows)]
        let (perm_target, orig_perms) = {
            let p = paths.config_path();
            let orig = std::fs::metadata(&p).unwrap().permissions();
            let mut ro = orig.clone();
            ro.set_readonly(true);
            std::fs::set_permissions(&p, ro).unwrap();
            (p, orig)
        };
        #[cfg(unix)]
        let (perm_target, orig_perms) = {
            use std::os::unix::fs::PermissionsExt;
            let p = paths.data_dir().to_path_buf();
            let orig = std::fs::metadata(&p).unwrap().permissions();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o555)).unwrap();
            (p, orig)
        };

        let err_outcome = crate::relay_client::reconcile_pending_pair_recovery(&store).await;
        // Restore original permissions immediately before asserting so tempdir cleanup always succeeds.
        std::fs::set_permissions(&perm_target, orig_perms).unwrap();

        assert_eq!(
            err_outcome,
            crate::relay_client::RecoveryOutcome::StillPending
        );
        assert_eq!(store.load_pending_pair_recovery().as_ref(), Some(&rec2));

        // Once writable again, retry succeeds and clears pending_pair_recovery.json.
        let ok_outcome = crate::relay_client::reconcile_pending_pair_recovery(&store).await;
        assert_eq!(ok_outcome, crate::relay_client::RecoveryOutcome::Confirmed);
        assert!(store.load_pending_pair_recovery().is_none());
        assert_eq!(store.config_snapshot().device_token, rec2.new_token);

        // 4. If user changes relay_url or clears/replaces token via update_config while pairing is pending,
        //    an old recovery resolution must NOT overwrite the newer config.
        let stale_after_cfg_change = crate::config::PendingPairRecovery {
            pair_id: "pair-cfg-race".to_owned(),
            device_id: store.config_snapshot().device_id,
            relay_url: ws_url.clone(),
            new_token: uuid::Uuid::new_v4().to_string(),
            prev_token: rec2.new_token.clone(),
        };
        store
            .save_pending_pair_recovery(&stale_after_cfg_change)
            .expect("save rec");
        let manual_tok = uuid::Uuid::new_v4().to_string();
        store
            .update_config(ConfigUpdate {
                relay_url: Some("wss://other.relay.example/ws/client".to_owned()),
                device_token: Some(manual_tok.clone()),
                ..Default::default()
            })
            .expect("update_config");
        assert!(store.load_pending_pair_recovery().is_none());
        assert!(!store
            .apply_pending_pair_resolution(
                &stale_after_cfg_change,
                crate::config::PairResolution::Confirm
            )
            .expect("must not apply stale resolution"));
        assert_eq!(store.config_snapshot().device_token, manual_tok);
    }

    #[tokio::test]
    async fn pair_callback_rejects_when_relay_changes_after_pair_start() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let relay_b_hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&relay_b_hits);

        let mock_relay_b = Router::new().route(
            "/account/pair/confirm",
            post(move || {
                hits_clone.fetch_add(1, Ordering::SeqCst);
                async move { (StatusCode::OK, Json(json!({ "status": "confirmed" }))) }
            }),
        );
        let listener_b = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr_b = listener_b.local_addr().expect("addr");
        tokio::spawn(async move {
            axum::serve(listener_b, mock_relay_b).await.expect("serve");
        });

        let tmp = tempfile::tempdir().expect("tempdir");
        let state = make_test_state(tmp.path());
        let tok_keep = uuid::Uuid::new_v4().to_string();
        state
            .store
            .update_config(ConfigUpdate {
                relay_url: Some("wss://relay-a.example/ws/client".to_owned()),
                device_token: Some(tok_keep.clone()),
                ..Default::default()
            })
            .expect("init config");

        let app = build_router(state.clone());
        let start = Request::builder()
            .method(Method::POST)
            .uri("/api/pair/start")
            .header(HOST, "127.0.0.1:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .body(Body::empty())
            .unwrap();
        let start_resp = app.clone().oneshot(start).await.unwrap();
        let start_json: Value =
            serde_json::from_slice(&to_bytes(start_resp.into_body(), 64 * 1024).await.unwrap())
                .unwrap();
        let pair_state = start_json["url"]
            .as_str()
            .unwrap()
            .split("state=")
            .nth(1)
            .unwrap()
            .to_owned();

        // Switch config to Relay B before callback from Relay A arrives.
        let relay_b_ws = format!("ws://{addr_b}/ws/client");
        state
            .store
            .update_config(ConfigUpdate {
                relay_url: Some(relay_b_ws.clone()),
                ..Default::default()
            })
            .expect("switch to relay B");

        let cb = Request::builder()
            .method(Method::POST)
            .uri("/pair/callback")
            .header(HOST, "127.0.0.1:18099")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "state={pair_state}&device_token=relay-a-tok&pair_id=pair-a"
            )))
            .unwrap();
        let cb_resp = app.clone().oneshot(cb).await.unwrap();
        assert_eq!(cb_resp.status(), StatusCode::CONFLICT);
        assert_eq!(relay_b_hits.load(Ordering::SeqCst), 0);
        assert_eq!(state.store.config_snapshot().relay_url, relay_b_ws);
        assert_eq!(state.store.config_snapshot().device_token, tok_keep);

        // Normal flow when config stays on Relay B succeeds and confirms against Relay B.
        let start2 = Request::builder()
            .method(Method::POST)
            .uri("/api/pair/start")
            .header(HOST, "127.0.0.1:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .body(Body::empty())
            .unwrap();
        let start2_resp = app.clone().oneshot(start2).await.unwrap();
        let start2_json: Value =
            serde_json::from_slice(&to_bytes(start2_resp.into_body(), 64 * 1024).await.unwrap())
                .unwrap();
        let pair_state2 = start2_json["url"]
            .as_str()
            .unwrap()
            .split("state=")
            .nth(1)
            .unwrap()
            .to_owned();

        let new_b_tok = uuid::Uuid::new_v4().to_string();
        let cb2 = Request::builder()
            .method(Method::POST)
            .uri("/pair/callback")
            .header(HOST, "127.0.0.1:18099")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "state={pair_state2}&device_token={new_b_tok}&pair_id=pair-b"
            )))
            .unwrap();
        let cb2_resp = app.oneshot(cb2).await.unwrap();
        assert_eq!(cb2_resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(relay_b_hits.load(Ordering::SeqCst), 1);
        assert_eq!(state.store.config_snapshot().device_token, new_b_tok);
    }

    #[tokio::test]
    async fn relay_client_auto_retries_pending_first_pairing_on_restart_and_connects() {
        use axum::extract::ws::WebSocketUpgrade;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_clone = Arc::clone(&attempts);

        let mock_app = Router::new()
            .route(
                "/account/pair/confirm",
                post(move || {
                    let n = attempts_clone.fetch_add(1, Ordering::SeqCst);
                    async move {
                        if n == 0 {
                            (
                                StatusCode::SERVICE_UNAVAILABLE,
                                Json(json!({ "error": "temporary 503" })),
                            )
                        } else {
                            (StatusCode::OK, Json(json!({ "status": "confirmed" })))
                        }
                    }
                }),
            )
            .route(
                "/ws/client",
                get(|ws: WebSocketUpgrade| async move {
                    ws.on_upgrade(|mut socket| async move {
                        let _ = socket.recv().await;
                    })
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            axum::serve(listener, mock_app).await.expect("serve");
        });

        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = crate::paths::AppPaths::from_data_dir(tmp.path().join("data"));
        let ws_url = format!("ws://{addr}/ws/client");
        let new_tok = uuid::Uuid::new_v4().to_string();
        {
            let init_store = StateStore::load_or_init(paths.clone()).expect("init");
            init_store
                .update_config(ConfigUpdate {
                    relay_url: Some(ws_url.clone()),
                    clear_token: true,
                    ..Default::default()
                })
                .expect("clear token");
            init_store
                .save_pending_pair_recovery(&crate::config::PendingPairRecovery {
                    pair_id: "pair-first-restart".to_owned(),
                    device_id: init_store.config_snapshot().device_id,
                    relay_url: ws_url,
                    new_token: new_tok.clone(),
                    prev_token: String::new(),
                })
                .expect("save pending");
        }

        // Simulate fresh Desktop restart from disk with empty device_token + pending recovery.
        let store = StateStore::load_or_init(paths).expect("reload");
        assert!(store.config_snapshot().device_token.is_empty());
        assert!(store.load_pending_pair_recovery().is_some());

        let (state_tx, mut state_rx) =
            tokio::sync::watch::channel(crate::relay_client::RelayConnectionState::Unconfigured);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let dispatcher = crate::tools::ToolDispatcher::new(store.tool_context());
        let kill_switch = crate::relay_client::KillSwitch::new(false);
        let client_handle = tokio::spawn(crate::relay_client::run(
            Arc::clone(&store),
            dispatcher,
            kill_switch,
            state_tx,
            shutdown_rx,
        ));

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if *state_rx.borrow() == crate::relay_client::RelayConnectionState::Online {
                    break;
                }
                state_rx.changed().await.expect("state");
            }
        })
        .await
        .expect("relay_client should auto-retry confirm and connect WebSocket");

        let _ = shutdown_tx.send(true);
        let _ = client_handle.await;

        assert!(attempts.load(Ordering::SeqCst) >= 2);
        assert_eq!(store.config_snapshot().device_token, new_tok);
        assert!(store.load_pending_pair_recovery().is_none());
    }

    #[tokio::test]
    async fn pair_callback_rejects_when_token_replaced_or_cleared_on_same_relay() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let confirm_hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&confirm_hits);

        let mock_relay = Router::new().route(
            "/account/pair/confirm",
            post(move || {
                hits_clone.fetch_add(1, Ordering::SeqCst);
                async move { (StatusCode::OK, Json(json!({ "status": "confirmed" }))) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            axum::serve(listener, mock_relay).await.expect("serve");
        });

        let tmp = tempfile::tempdir().expect("tempdir");
        let state = make_test_state(tmp.path());
        let tok_initial = uuid::Uuid::new_v4().to_string();
        state
            .store
            .update_config(ConfigUpdate {
                relay_url: Some(format!("ws://{addr}/ws/client")),
                device_token: Some(tok_initial),
                ..Default::default()
            })
            .expect("init config");
        let app = build_router(state.clone());

        // 1. Replace token on the same relay while pairing is pending -> callback rejected with 409.
        let start1 = Request::builder()
            .method(Method::POST)
            .uri("/api/pair/start")
            .header(HOST, "127.0.0.1:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .body(Body::empty())
            .unwrap();
        let start1_json: Value = serde_json::from_slice(
            &to_bytes(
                app.clone().oneshot(start1).await.unwrap().into_body(),
                64 * 1024,
            )
            .await
            .unwrap(),
        )
        .unwrap();
        let pair_state1 = start1_json["url"]
            .as_str()
            .unwrap()
            .split("state=")
            .nth(1)
            .unwrap()
            .to_owned();

        let tok_manual = uuid::Uuid::new_v4().to_string();
        state
            .store
            .update_config(ConfigUpdate {
                device_token: Some(tok_manual.clone()),
                ..Default::default()
            })
            .expect("replace token");

        let cb1 = Request::builder()
            .method(Method::POST)
            .uri("/pair/callback")
            .header(HOST, "127.0.0.1:18099")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "state={pair_state1}&device_token=stale-tok-1&pair_id=pair-1"
            )))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(cb1).await.unwrap().status(),
            StatusCode::CONFLICT
        );
        assert_eq!(confirm_hits.load(Ordering::SeqCst), 0);
        assert!(state.store.load_pending_pair_recovery().is_none());
        assert_eq!(state.store.config_snapshot().device_token, tok_manual);

        // 2. Clear token on the same relay while pairing is pending -> legacy callback (no pair_id) also rejected 409.
        let start2 = Request::builder()
            .method(Method::POST)
            .uri("/api/pair/start")
            .header(HOST, "127.0.0.1:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .body(Body::empty())
            .unwrap();
        let start2_json: Value = serde_json::from_slice(
            &to_bytes(
                app.clone().oneshot(start2).await.unwrap().into_body(),
                64 * 1024,
            )
            .await
            .unwrap(),
        )
        .unwrap();
        let pair_state2 = start2_json["url"]
            .as_str()
            .unwrap()
            .split("state=")
            .nth(1)
            .unwrap()
            .to_owned();

        state
            .store
            .update_config(ConfigUpdate {
                clear_token: true,
                ..Default::default()
            })
            .expect("clear token");

        let cb2 = Request::builder()
            .method(Method::POST)
            .uri("/pair/callback")
            .header(HOST, "127.0.0.1:18099")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "state={pair_state2}&device_token=stale-legacy-tok"
            )))
            .unwrap();
        assert_eq!(
            app.clone().oneshot(cb2).await.unwrap().status(),
            StatusCode::CONFLICT
        );
        assert!(state.store.config_snapshot().device_token.is_empty());

        // 3. Normal flow when config is unchanged succeeds.
        let start3 = Request::builder()
            .method(Method::POST)
            .uri("/api/pair/start")
            .header(HOST, "127.0.0.1:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .body(Body::empty())
            .unwrap();
        let start3_json: Value = serde_json::from_slice(
            &to_bytes(
                app.clone().oneshot(start3).await.unwrap().into_body(),
                64 * 1024,
            )
            .await
            .unwrap(),
        )
        .unwrap();
        let pair_state3 = start3_json["url"]
            .as_str()
            .unwrap()
            .split("state=")
            .nth(1)
            .unwrap()
            .to_owned();

        let tok_ok = uuid::Uuid::new_v4().to_string();
        let cb3 = Request::builder()
            .method(Method::POST)
            .uri("/pair/callback")
            .header(HOST, "127.0.0.1:18099")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "state={pair_state3}&device_token={tok_ok}&pair_id=pair-3"
            )))
            .unwrap();
        assert_eq!(
            app.oneshot(cb3).await.unwrap().status(),
            StatusCode::SEE_OTHER
        );
        assert_eq!(confirm_hits.load(Ordering::SeqCst), 1);
        assert_eq!(state.store.config_snapshot().device_token, tok_ok);
    }

    #[tokio::test]
    async fn relay_client_retries_confirm_while_ws_online_with_old_token_then_switches_to_new_token(
    ) {
        use axum::extract::ws::WebSocketUpgrade;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_clone = Arc::clone(&attempts);
        let ws_tokens: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let ws_tokens_clone = Arc::clone(&ws_tokens);

        let mock_app = Router::new()
            .route(
                "/account/pair/confirm",
                post(move || {
                    let n = attempts_clone.fetch_add(1, Ordering::SeqCst);
                    async move {
                        if n == 0 {
                            (
                                StatusCode::SERVICE_UNAVAILABLE,
                                Json(json!({ "error": "temporary 503" })),
                            )
                        } else {
                            (StatusCode::OK, Json(json!({ "status": "confirmed" })))
                        }
                    }
                }),
            )
            .route(
                "/ws/client",
                get(
                    move |headers: axum::http::HeaderMap, ws: WebSocketUpgrade| {
                        let log = Arc::clone(&ws_tokens_clone);
                        let auth = headers
                            .get(axum::http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        log.lock().unwrap().push(auth);
                        async move {
                            ws.on_upgrade(|mut socket| async move {
                                while socket.recv().await.is_some() {}
                            })
                        }
                    },
                ),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            axum::serve(listener, mock_app).await.expect("serve");
        });

        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = crate::paths::AppPaths::from_data_dir(tmp.path().join("data"));
        let ws_url = format!("ws://{addr}/ws/client");
        let old_tok = uuid::Uuid::new_v4().to_string();
        let new_tok = uuid::Uuid::new_v4().to_string();
        {
            let init_store = StateStore::load_or_init(paths.clone()).expect("init");
            init_store
                .update_config(ConfigUpdate {
                    relay_url: Some(ws_url.clone()),
                    device_token: Some(old_tok.clone()),
                    ..Default::default()
                })
                .expect("set old token");
            init_store
                .save_pending_pair_recovery(&crate::config::PendingPairRecovery {
                    pair_id: "pair-re-online".to_owned(),
                    device_id: init_store.config_snapshot().device_id,
                    relay_url: ws_url,
                    new_token: new_tok.clone(),
                    prev_token: old_tok.clone(),
                })
                .expect("save pending");
        }

        let store = StateStore::load_or_init(paths).expect("reload");
        let (state_tx, mut state_rx) =
            tokio::sync::watch::channel(crate::relay_client::RelayConnectionState::Unconfigured);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let dispatcher = crate::tools::ToolDispatcher::new(store.tool_context());
        let kill_switch = crate::relay_client::KillSwitch::new(false);
        let client_handle = tokio::spawn(crate::relay_client::run(
            Arc::clone(&store),
            dispatcher,
            kill_switch,
            state_tx,
            shutdown_rx,
        ));

        // 1. Desktop reaches Online using old_tok while confirm 503 kept pending recovery alive.
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            loop {
                if *state_rx.borrow() == crate::relay_client::RelayConnectionState::Online {
                    break;
                }
                state_rx.changed().await.expect("state");
            }
        })
        .await
        .expect("must connect WS with old_tok");

        // 2. While WS is Online, reconciler retries confirm, succeeds, persists new_tok,
        //    clears recovery, and triggers reconnect with new_tok.
        let expected_new_auth = format!("Bearer {new_tok}");
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if ws_tokens
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|a| a == &expected_new_auth)
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("WS must reconnect with new_tok after background confirm succeeds");

        let _ = shutdown_tx.send(true);
        let _ = client_handle.await;

        assert!(attempts.load(Ordering::SeqCst) >= 2);
        assert_eq!(store.config_snapshot().device_token, new_tok);
        assert!(store.load_pending_pair_recovery().is_none());
        let seen = ws_tokens.lock().unwrap();
        assert!(seen.iter().any(|a| a == &format!("Bearer {old_tok}")));
        assert!(seen.iter().any(|a| a == &expected_new_auth));
    }

    #[tokio::test]
    async fn kill_switch_cancels_inflight_confirm_and_resumes_when_re_enabled() {
        use axum::extract::ws::WebSocketUpgrade;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let confirm_count = Arc::new(AtomicUsize::new(0));
        let confirm_count_clone = Arc::clone(&confirm_count);

        let (arrived_tx, arrived_rx) = tokio::sync::oneshot::channel::<()>();
        let arrived_tx = Arc::new(std::sync::Mutex::new(Some(arrived_tx)));
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let release_rx = Arc::new(tokio::sync::Mutex::new(Some(release_rx)));

        let ws_tokens: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let ws_tokens_clone = Arc::clone(&ws_tokens);

        let mock_app = Router::new()
            .route(
                "/account/pair/confirm",
                post(move || {
                    let n = confirm_count_clone.fetch_add(1, Ordering::SeqCst);
                    let arrived = Arc::clone(&arrived_tx);
                    let release = Arc::clone(&release_rx);
                    async move {
                        if n == 0 {
                            if let Some(tx) = arrived.lock().unwrap().take() {
                                let _ = tx.send(());
                            }
                            if let Some(rx) = release.lock().await.take() {
                                let _ = rx.await;
                            }
                            (StatusCode::OK, Json(json!({ "status": "confirmed" })))
                        } else {
                            (
                                StatusCode::OK,
                                Json(json!({ "status": "already_confirmed" })),
                            )
                        }
                    }
                }),
            )
            .route(
                "/ws/client",
                get(
                    move |headers: axum::http::HeaderMap, ws: WebSocketUpgrade| {
                        let log = Arc::clone(&ws_tokens_clone);
                        let auth = headers
                            .get(axum::http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        log.lock().unwrap().push(auth);
                        async move {
                            ws.on_upgrade(|mut socket| async move {
                                while socket.recv().await.is_some() {}
                            })
                        }
                    },
                ),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            axum::serve(listener, mock_app).await.expect("serve");
        });

        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = crate::paths::AppPaths::from_data_dir(tmp.path().join("data"));
        let ws_url = format!("ws://{addr}/ws/client");
        let old_tok = uuid::Uuid::new_v4().to_string();
        let new_tok = uuid::Uuid::new_v4().to_string();
        {
            let init_store = StateStore::load_or_init(paths.clone()).expect("init");
            init_store
                .update_config(ConfigUpdate {
                    relay_url: Some(ws_url.clone()),
                    device_token: Some(old_tok.clone()),
                    ..Default::default()
                })
                .expect("set old token");
            init_store
                .save_pending_pair_recovery(&crate::config::PendingPairRecovery {
                    pair_id: "pair-kill-cancel".to_owned(),
                    device_id: init_store.config_snapshot().device_id,
                    relay_url: ws_url,
                    new_token: new_tok.clone(),
                    prev_token: old_tok.clone(),
                })
                .expect("save pending");
        }

        let store = StateStore::load_or_init(paths).expect("reload");
        let (state_tx, mut state_rx) =
            tokio::sync::watch::channel(crate::relay_client::RelayConnectionState::Unconfigured);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let dispatcher = crate::tools::ToolDispatcher::new(store.tool_context());
        let kill_switch = crate::relay_client::KillSwitch::new(false);
        let client_handle = tokio::spawn(crate::relay_client::run(
            Arc::clone(&store),
            dispatcher,
            kill_switch.clone(),
            state_tx,
            shutdown_rx,
        ));

        // 1. Wait for confirm request to arrive at mock relay, then enable Kill Switch immediately.
        tokio::time::timeout(std::time::Duration::from_secs(3), arrived_rx)
            .await
            .expect("confirm request should reach mock relay")
            .expect("arrived");

        let started_kill = std::time::Instant::now();
        kill_switch.set_killed(true);

        // Task must transition to Killed well before the 8s HTTP timeout.
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                if *state_rx.borrow() == crate::relay_client::RelayConnectionState::Killed {
                    break;
                }
                state_rx.changed().await.expect("state");
            }
        })
        .await
        .expect("Kill Switch should cancel in-flight confirm immediately");
        assert!(started_kill.elapsed() < std::time::Duration::from_secs(2));

        // Release the held late HTTP response; local token and recovery record must stay untouched.
        let _ = release_tx.send(());
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert_eq!(store.config_snapshot().device_token, old_tok);
        assert!(store.load_pending_pair_recovery().is_some());

        // 2. Disable Kill Switch: relay returns `already_confirmed`, Desktop saves new_tok,
        //    clears recovery, and connects WS using new_tok.
        kill_switch.set_killed(false);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if *state_rx.borrow() == crate::relay_client::RelayConnectionState::Online
                    && ws_tokens
                        .lock()
                        .unwrap()
                        .iter()
                        .any(|a| a == &format!("Bearer {new_tok}"))
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(30)).await;
            }
        })
        .await
        .expect("Desktop should resume, confirm already_confirmed, and connect WS with new_tok");

        let _ = shutdown_tx.send(true);
        let _ = client_handle.await;

        assert!(confirm_count.load(Ordering::SeqCst) >= 2);
        assert_eq!(store.config_snapshot().device_token, new_tok);
        assert!(store.load_pending_pair_recovery().is_none());
    }

    #[tokio::test]
    async fn pair_callback_cancels_inflight_confirm_on_kill_switch_and_recovers_after_resume() {
        use axum::extract::ws::WebSocketUpgrade;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let confirm_count = Arc::new(AtomicUsize::new(0));
        let confirm_count_clone = Arc::clone(&confirm_count);

        let (arrived_tx, arrived_rx) = tokio::sync::oneshot::channel::<()>();
        let arrived_tx = Arc::new(std::sync::Mutex::new(Some(arrived_tx)));
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let release_rx = Arc::new(tokio::sync::Mutex::new(Some(release_rx)));

        let ws_tokens: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let ws_tokens_clone = Arc::clone(&ws_tokens);

        let mock_app = Router::new()
            .route(
                "/account/pair/confirm",
                post(move || {
                    let n = confirm_count_clone.fetch_add(1, Ordering::SeqCst);
                    let arrived = Arc::clone(&arrived_tx);
                    let release = Arc::clone(&release_rx);
                    async move {
                        if n == 0 {
                            if let Some(tx) = arrived.lock().unwrap().take() {
                                let _ = tx.send(());
                            }
                            if let Some(rx) = release.lock().await.take() {
                                let _ = rx.await;
                            }
                            (StatusCode::OK, Json(json!({ "status": "confirmed" })))
                        } else {
                            (
                                StatusCode::OK,
                                Json(json!({ "status": "already_confirmed" })),
                            )
                        }
                    }
                }),
            )
            .route(
                "/ws/client",
                get(
                    move |headers: axum::http::HeaderMap, ws: WebSocketUpgrade| {
                        let log = Arc::clone(&ws_tokens_clone);
                        let auth = headers
                            .get(axum::http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        log.lock().unwrap().push(auth);
                        async move {
                            ws.on_upgrade(|mut socket| async move {
                                while socket.recv().await.is_some() {}
                            })
                        }
                    },
                ),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            axum::serve(listener, mock_app).await.expect("serve");
        });

        let tmp = tempfile::tempdir().expect("tempdir");
        let state = make_test_state(tmp.path());
        let ws_url = format!("ws://{addr}/ws/client");
        let old_tok = uuid::Uuid::new_v4().to_string();
        let new_tok = uuid::Uuid::new_v4().to_string();
        state
            .store
            .update_config(ConfigUpdate {
                relay_url: Some(ws_url),
                device_token: Some(old_tok.clone()),
                ..Default::default()
            })
            .expect("set old token");

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (state_tx, _state_rx) =
            tokio::sync::watch::channel(crate::relay_client::RelayConnectionState::Unconfigured);
        let state = state.with_shutdown_tx(shutdown_tx.clone());
        let dispatcher = crate::tools::ToolDispatcher::new(state.store.tool_context());
        let client_handle = tokio::spawn(crate::relay_client::run(
            Arc::clone(&state.store),
            dispatcher,
            state.kill_switch.clone(),
            state_tx,
            shutdown_rx,
        ));

        let app = build_router(state.clone());
        let start = Request::builder()
            .method(Method::POST)
            .uri("/api/pair/start")
            .header(HOST, "127.0.0.1:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .body(Body::empty())
            .unwrap();
        let start_json: Value = serde_json::from_slice(
            &to_bytes(
                app.clone().oneshot(start).await.unwrap().into_body(),
                64 * 1024,
            )
            .await
            .unwrap(),
        )
        .unwrap();
        let pair_state = start_json["url"]
            .as_str()
            .unwrap()
            .split("state=")
            .nth(1)
            .unwrap()
            .to_owned();

        let cb_req = Request::builder()
            .method(Method::POST)
            .uri("/pair/callback")
            .header(HOST, "127.0.0.1:18099")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "state={pair_state}&device_token={new_tok}&pair_id=pair-cb-kill"
            )))
            .unwrap();
        let cb_task = tokio::spawn(async move { app.oneshot(cb_req).await.unwrap() });

        // 1. Wait for /pair/callback's confirm request to reach mock relay, then enable Kill Switch.
        tokio::time::timeout(std::time::Duration::from_secs(3), arrived_rx)
            .await
            .expect("callback confirm should reach mock relay")
            .expect("arrived");

        let started_kill = std::time::Instant::now();
        state.kill_switch.set_killed(true);

        let cb_resp = tokio::time::timeout(std::time::Duration::from_secs(2), cb_task)
            .await
            .expect("callback must finish before 8s HTTP timeout")
            .expect("cb join");
        assert!(started_kill.elapsed() < std::time::Duration::from_secs(2));
        assert_eq!(cb_resp.status(), StatusCode::ACCEPTED);

        // Release late HTTP response; local token must remain old_tok, recovery intact, no extra confirm from callback.
        let _ = release_tx.send(());
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        assert_eq!(confirm_count.load(Ordering::SeqCst), 1);
        assert_eq!(state.store.config_snapshot().device_token, old_tok);
        assert!(state.store.load_pending_pair_recovery().is_some());

        // 2. Disable Kill Switch: relay_client resumes, confirms already_confirmed, saves new_tok,
        //    clears recovery, and reconnects WS with new_tok.
        state.kill_switch.set_killed(false);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if ws_tokens
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|a| a == &format!("Bearer {new_tok}"))
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(30)).await;
            }
        })
        .await
        .expect("Desktop should confirm already_confirmed and reconnect WS with new_tok");

        let _ = shutdown_tx.send(true);
        let _ = client_handle.await;

        assert!(confirm_count.load(Ordering::SeqCst) >= 2);
        assert_eq!(state.store.config_snapshot().device_token, new_tok);
        assert!(state.store.load_pending_pair_recovery().is_none());
    }

    #[tokio::test]
    async fn pair_callback_cancels_old_confirm_immediately_when_newer_pairing_stages() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let a_hits = Arc::new(AtomicUsize::new(0));
        let b_hits = Arc::new(AtomicUsize::new(0));
        let a_hits_clone = Arc::clone(&a_hits);
        let b_hits_clone = Arc::clone(&b_hits);

        let (arrived_tx, arrived_rx) = tokio::sync::oneshot::channel::<()>();
        let arrived_tx = Arc::new(std::sync::Mutex::new(Some(arrived_tx)));
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let release_rx = Arc::new(tokio::sync::Mutex::new(Some(release_rx)));

        let mock_relay = Router::new().route(
            "/account/pair/confirm",
            post(move |Json(body): Json<Value>| {
                let a_cnt = Arc::clone(&a_hits_clone);
                let b_cnt = Arc::clone(&b_hits_clone);
                let arrived = Arc::clone(&arrived_tx);
                let release = Arc::clone(&release_rx);
                async move {
                    let pid = body["pair_id"].as_str().unwrap_or("");
                    if pid == "pair-A" {
                        let n = a_cnt.fetch_add(1, Ordering::SeqCst);
                        if n == 0 {
                            if let Some(tx) = arrived.lock().unwrap().take() {
                                let _ = tx.send(());
                            }
                            if let Some(rx) = release.lock().await.take() {
                                let _ = rx.await;
                            }
                        }
                        (StatusCode::OK, Json(json!({ "status": "confirmed" })))
                    } else {
                        b_cnt.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::OK, Json(json!({ "status": "confirmed" })))
                    }
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            axum::serve(listener, mock_relay).await.expect("serve");
        });

        let tmp = tempfile::tempdir().expect("tempdir");
        let state = make_test_state(tmp.path());
        let old_tok = uuid::Uuid::new_v4().to_string();
        let tok_a = uuid::Uuid::new_v4().to_string();
        let tok_b = uuid::Uuid::new_v4().to_string();
        state
            .store
            .update_config(ConfigUpdate {
                relay_url: Some(format!("ws://{addr}/ws/client")),
                device_token: Some(old_tok.clone()),
                ..Default::default()
            })
            .expect("init config");

        let app = build_router(state.clone());

        // Start pairing A and send callback A.
        let start_a = Request::builder()
            .method(Method::POST)
            .uri("/api/pair/start")
            .header(HOST, "127.0.0.1:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .body(Body::empty())
            .unwrap();
        let start_a_json: Value = serde_json::from_slice(
            &to_bytes(
                app.clone().oneshot(start_a).await.unwrap().into_body(),
                64 * 1024,
            )
            .await
            .unwrap(),
        )
        .unwrap();
        let state_a = start_a_json["url"]
            .as_str()
            .unwrap()
            .split("state=")
            .nth(1)
            .unwrap()
            .to_owned();

        let cb_a_req = Request::builder()
            .method(Method::POST)
            .uri("/pair/callback")
            .header(HOST, "127.0.0.1:18099")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "state={state_a}&device_token={tok_a}&pair_id=pair-A"
            )))
            .unwrap();
        let app_a = app.clone();
        let cb_a_task = tokio::spawn(async move { app_a.oneshot(cb_a_req).await.unwrap() });

        // Wait until A's confirm request is in-flight at mock relay.
        tokio::time::timeout(std::time::Duration::from_secs(3), arrived_rx)
            .await
            .expect("pair-A confirm should reach mock relay")
            .expect("arrived");

        // Stage newer pairing B while A is still waiting for HTTP response.
        let start_b = Request::builder()
            .method(Method::POST)
            .uri("/api/pair/start")
            .header(HOST, "127.0.0.1:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .body(Body::empty())
            .unwrap();
        let start_b_json: Value = serde_json::from_slice(
            &to_bytes(
                app.clone().oneshot(start_b).await.unwrap().into_body(),
                64 * 1024,
            )
            .await
            .unwrap(),
        )
        .unwrap();
        let state_b = start_b_json["url"]
            .as_str()
            .unwrap()
            .split("state=")
            .nth(1)
            .unwrap()
            .to_owned();

        let rec_b = crate::config::PendingPairRecovery {
            pair_id: "pair-B".to_owned(),
            device_id: state.store.config_snapshot().device_id,
            relay_url: format!("ws://{addr}/ws/client"),
            new_token: tok_b.clone(),
            prev_token: old_tok.clone(),
        };
        state
            .store
            .save_pending_pair_recovery(&rec_b)
            .expect("save rec_b");

        // A must finish within 2s (before release_tx is sent).
        let cb_a_resp = tokio::time::timeout(std::time::Duration::from_secs(2), cb_a_task)
            .await
            .expect("callback A must cancel immediately when B is staged")
            .expect("join A");
        assert_eq!(cb_a_resp.status(), StatusCode::ACCEPTED);

        // Release A's late response; A must not retry, must not save tok_a, and must not delete rec_b.
        let _ = release_tx.send(());
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        assert_eq!(a_hits.load(Ordering::SeqCst), 1);
        assert_eq!(state.store.config_snapshot().device_token, old_tok);
        assert_eq!(
            state.store.load_pending_pair_recovery().as_ref(),
            Some(&rec_b)
        );

        // Now B completes callback and confirms -> Desktop saves tok_b.
        let cb_b_req = Request::builder()
            .method(Method::POST)
            .uri("/pair/callback")
            .header(HOST, "127.0.0.1:18099")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "state={state_b}&device_token={tok_b}&pair_id=pair-B"
            )))
            .unwrap();
        let cb_b_resp = app.oneshot(cb_b_req).await.unwrap();
        assert_eq!(cb_b_resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(b_hits.load(Ordering::SeqCst), 1);
        assert_eq!(state.store.config_snapshot().device_token, tok_b);
        assert!(state.store.load_pending_pair_recovery().is_none());
    }

    #[tokio::test]
    async fn status_revisions_increment_on_same_count_root_replace_and_config_update() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = crate::paths::AppPaths::from_data_dir(tmp.path().join("data"));
        let store = StateStore::load_or_init(paths).expect("init");
        let root_a = tmp.path().join("root-a");
        let root_b = tmp.path().join("root-b");
        std::fs::create_dir_all(&root_a).unwrap();
        std::fs::create_dir_all(&root_b).unwrap();

        let (_tx, rx) = tokio::sync::watch::channel(RelayConnectionState::Offline);
        let state = DashboardState::new(Arc::clone(&store), KillSwitch::new(false), rx, 18099);
        let app = build_router(state.clone());

        let fetch_status = |router: Router, tok: String| async move {
            let req = Request::builder()
                .method(Method::GET)
                .uri("/api/status")
                .header(HOST, "127.0.0.1:18099")
                .header(TOKEN_HEADER, tok)
                .body(Body::empty())
                .unwrap();
            let resp = router.oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let bytes = to_bytes(resp.into_body(), 16 * 1024).await.unwrap();
            serde_json::from_slice::<Value>(&bytes).unwrap()
        };

        let s0 = fetch_status(app.clone(), state.token.clone()).await;
        assert_eq!(s0["roots_count"], 0);
        assert_eq!(s0["roots_revision"], 0);
        let cfg_rev0 = s0["config_revision"].as_u64().unwrap();

        store.add_root("a".to_owned(), root_a).unwrap();
        let s1 = fetch_status(app.clone(), state.token.clone()).await;
        assert_eq!(s1["roots_count"], 1);
        assert_eq!(s1["roots_revision"], 1);

        // Replace 1 root with another: count remains 1, yet roots_revision increments twice.
        store.remove_root("a").unwrap();
        store.add_root("b".to_owned(), root_b).unwrap();
        let s2 = fetch_status(app.clone(), state.token.clone()).await;
        assert_eq!(s2["roots_count"], 1);
        assert_eq!(s2["roots_revision"], 3);

        store
            .update_config(ConfigUpdate {
                device_name: Some("updated-name".to_owned()),
                ..Default::default()
            })
            .unwrap();
        let s3 = fetch_status(app, state.token.clone()).await;
        assert!(s3["config_revision"].as_u64().unwrap() > cfg_rev0);
    }

    #[tokio::test]
    async fn origin_guard_enforces_origin_and_sec_fetch_site_on_unsafe_methods() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = make_test_state(tmp.path());
        let app = build_router(state.clone());

        // 1. POST /api/config with valid token and evil Origin -> 403.
        let evil_origin_req = Request::builder()
            .method(Method::POST)
            .uri("/api/config")
            .header(HOST, format!("127.0.0.1:{}", state.port))
            .header(TOKEN_HEADER, state.token.as_str())
            .header(ORIGIN, "http://evil.example")
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"device_token":"tok_abc_4321"}"#))
            .expect("req");
        let evil_origin_resp = app.clone().oneshot(evil_origin_req).await.expect("resp");
        assert_eq!(evil_origin_resp.status(), StatusCode::FORBIDDEN);
        let evil_body = to_bytes(evil_origin_resp.into_body(), 16 * 1024)
            .await
            .expect("body");
        let evil_json: Value = serde_json::from_slice(&evil_body).expect("json");
        assert_eq!(evil_json["error"], "forbidden origin");

        // 2a. POST /api/config with valid token and allowed Origin -> 200.
        let ok_origin_req = Request::builder()
            .method(Method::POST)
            .uri("/api/config")
            .header(HOST, format!("127.0.0.1:{}", state.port))
            .header(TOKEN_HEADER, state.token.as_str())
            .header(ORIGIN, format!("http://127.0.0.1:{}", state.port))
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"device_token":"tok_abc_4321"}"#))
            .expect("req");
        let ok_origin_resp = app.clone().oneshot(ok_origin_req).await.expect("resp");
        assert_eq!(ok_origin_resp.status(), StatusCode::OK);

        // 2b. POST /api/config with valid token and uppercase Origin -> 200.
        let upper_origin_req = Request::builder()
            .method(Method::POST)
            .uri("/api/config")
            .header(HOST, format!("127.0.0.1:{}", state.port))
            .header(TOKEN_HEADER, state.token.as_str())
            .header(ORIGIN, format!("http://LOCALHOST:{}", state.port))
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"device_token":"tok_abc_4321"}"#))
            .expect("req");
        let upper_origin_resp = app.clone().oneshot(upper_origin_req).await.expect("resp");
        assert_eq!(upper_origin_resp.status(), StatusCode::OK);

        // 3a. POST /api/config with valid token, no Origin, Sec-Fetch-Site: cross-site -> 403.
        let cross_site_req = Request::builder()
            .method(Method::POST)
            .uri("/api/config")
            .header(HOST, format!("127.0.0.1:{}", state.port))
            .header(TOKEN_HEADER, state.token.as_str())
            .header("sec-fetch-site", "cross-site")
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"device_token":"tok_abc_4321"}"#))
            .expect("req");
        let cross_site_resp = app.clone().oneshot(cross_site_req).await.expect("resp");
        assert_eq!(cross_site_resp.status(), StatusCode::FORBIDDEN);
        let cross_body = to_bytes(cross_site_resp.into_body(), 16 * 1024)
            .await
            .expect("body");
        let cross_json: Value = serde_json::from_slice(&cross_body).expect("json");
        assert_eq!(cross_json["error"], "forbidden origin");

        // 3b. POST /api/config with valid token, no Origin, Sec-Fetch-Site: same-site -> 403.
        let same_site_req = Request::builder()
            .method(Method::POST)
            .uri("/api/config")
            .header(HOST, format!("127.0.0.1:{}", state.port))
            .header(TOKEN_HEADER, state.token.as_str())
            .header("sec-fetch-site", "same-site")
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"device_token":"tok_abc_4321"}"#))
            .expect("req");
        let same_site_resp = app.clone().oneshot(same_site_req).await.expect("resp");
        assert_eq!(same_site_resp.status(), StatusCode::FORBIDDEN);
        let same_site_body = to_bytes(same_site_resp.into_body(), 16 * 1024)
            .await
            .expect("body");
        let same_site_json: Value = serde_json::from_slice(&same_site_body).expect("json");
        assert_eq!(same_site_json["error"], "forbidden origin");

        // 3c. POST /api/config with valid token, no Origin, Sec-Fetch-Site: same-origin -> 200.
        let same_origin_req = Request::builder()
            .method(Method::POST)
            .uri("/api/config")
            .header(HOST, format!("127.0.0.1:{}", state.port))
            .header(TOKEN_HEADER, state.token.as_str())
            .header("sec-fetch-site", "same-origin")
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"device_token":"tok_abc_4321"}"#))
            .expect("req");
        let same_origin_resp = app.clone().oneshot(same_origin_req).await.expect("resp");
        assert_eq!(same_origin_resp.status(), StatusCode::OK);

        // 3d. POST /api/config with valid token, no Origin and no Sec-Fetch-Site -> 200.
        let no_headers_req = Request::builder()
            .method(Method::POST)
            .uri("/api/config")
            .header(HOST, format!("127.0.0.1:{}", state.port))
            .header(TOKEN_HEADER, state.token.as_str())
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"device_token":"tok_abc_4321"}"#))
            .expect("req");
        let no_headers_resp = app.oneshot(no_headers_req).await.expect("resp");
        assert_eq!(no_headers_resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn events_sse_requires_token_and_emits_initial_status_frame() {
        use futures_util::StreamExt;

        let tmp = tempfile::tempdir().expect("tempdir");
        let state = make_test_state(tmp.path());
        let app = build_router(state.clone());

        let unauth_req = Request::builder()
            .method(Method::GET)
            .uri("/api/events")
            .header(HOST, "127.0.0.1:18099")
            .body(Body::empty())
            .expect("req");
        let unauth_resp = app.clone().oneshot(unauth_req).await.expect("resp");
        assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

        let ok_req = Request::builder()
            .method(Method::GET)
            .uri("/api/events")
            .header(HOST, "127.0.0.1:18099")
            .header(TOKEN_HEADER, state.token.as_str())
            .body(Body::empty())
            .expect("req");
        let resp = app.oneshot(ok_req).await.expect("resp");
        assert_eq!(resp.status(), StatusCode::OK);

        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            content_type.starts_with("text/event-stream"),
            "unexpected content-type: {content_type}"
        );

        let mut stream = resp.into_body().into_data_stream();
        let first_chunk = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .expect("timed out waiting for initial SSE chunk")
            .expect("stream ended before first chunk")
            .expect("chunk error");
        let text = String::from_utf8(first_chunk.to_vec()).expect("utf8");
        assert!(text.contains("event: status"), "missing event line: {text}");
        assert!(text.contains("data: "), "missing data line: {text}");
    }
}
