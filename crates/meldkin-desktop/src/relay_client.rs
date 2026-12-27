//! Outbound WebSocket client connecting `meldkin-desktop` to `meldkin-relay`.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use meldkin_protocol::envelope::{
    DeviceRootSummary, WsMessage, MAX_DEVICE_STATUS_ROOTS, MAX_ROOT_ID_BYTES, MAX_ROOT_LABEL_BYTES,
};
use meldkin_protocol::jsonrpc::{JsonRpcRequest, ERR_INTERNAL_ERROR, ERR_INVALID_REQUEST};
use rand::Rng;
use serde::Serialize;
use serde_json::Value;
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::{HeaderName, HeaderValue, AUTHORIZATION};
use tokio_tungstenite::tungstenite::Message;

use crate::config::{PairResolution, StateStore};
use crate::tools::ToolDispatcher;

/// Minimum reconnect backoff (1 second).
pub const MIN_BACKOFF_MS: u64 = 1_000;
/// Maximum reconnect backoff (60 seconds).
pub const MAX_BACKOFF_MS: u64 = 60_000;
/// Minimum uptime before a connection is considered stable and resets backoff.
pub const STABLE_CONNECTION_SECS: u64 = 5;

static RUSTLS_INIT: OnceLock<()> = OnceLock::new();

fn ensure_rustls_provider() {
    RUSTLS_INIT.get_or_init(|| {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Current lifecycle state of the outbound relay connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayConnectionState {
    Unconfigured,
    Offline,
    Connecting,
    Online,
    Killed,
}

/// Shared kill switch controlled by the local dashboard.
#[derive(Clone)]
pub struct KillSwitch {
    tx: watch::Sender<bool>,
}

impl KillSwitch {
    pub fn new(initial_killed: bool) -> Self {
        let (tx, _) = watch::channel(initial_killed);
        Self { tx }
    }

    pub fn set_killed(&self, killed: bool) {
        let _ = self.tx.send(killed);
    }

    pub fn is_killed(&self) -> bool {
        *self.tx.borrow()
    }

    pub fn subscribe(&self) -> watch::Receiver<bool> {
        self.tx.subscribe()
    }
}

impl Default for KillSwitch {
    fn default() -> Self {
        Self::new(false)
    }
}

/// Outcome of reconciling a persisted `pending_pair_recovery.json` record with the relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryOutcome {
    NoPending,
    Confirmed,
    RolledBack,
    Revoked,
    Superseded,
    StillPending,
    Cancelled,
}

/// Returns `true` only for definitive 4xx rejections proving the pairing did not take effect.
/// Transient statuses like `429 Too Many Requests` and `408 Request Timeout` return `false`.
pub fn is_definitive_pairing_rejection(status: reqwest::StatusCode) -> bool {
    matches!(
        status,
        reqwest::StatusCode::BAD_REQUEST
            | reqwest::StatusCode::UNAUTHORIZED
            | reqwest::StatusCode::FORBIDDEN
            | reqwest::StatusCode::NOT_FOUND
            | reqwest::StatusCode::CONFLICT
            | reqwest::StatusCode::GONE
    )
}

/// Converts a `ws://` or `wss://` relay URL into its HTTP(S) origin base.
pub fn relay_http_base_url(ws_url: &str) -> String {
    let trimmed = ws_url.trim().trim_end_matches('/');
    let http = if let Some(rest) = trimmed.strip_prefix("wss://") {
        format!("https://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("ws://") {
        format!("http://{rest}")
    } else {
        trimmed.to_owned()
    };
    http.strip_suffix("/ws/client").unwrap_or(&http).to_owned()
}

/// Sends a single `/account/pair/confirm` request to the relay.
pub async fn confirm_pairing_once(
    confirm_url: &str,
    pair_id: &str,
    device_id: &str,
    device_token: &str,
    timeout: Duration,
) -> Result<(), (Option<reqwest::StatusCode>, String)> {
    let client = reqwest::Client::builder()
        .timeout(timeout)
        .build()
        .map_err(|err| (None, format!("failed to build HTTP client: {err}")))?;

    match client
        .post(confirm_url)
        .json(&serde_json::json!({
            "pair_id": pair_id,
            "device_id": device_id,
            "device_token": device_token,
        }))
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => Ok(()),
        Ok(resp) => {
            let status = resp.status();
            Err((
                Some(status),
                format!("relay rejected pairing confirmation ({status})"),
            ))
        }
        Err(err) => Err((None, format!("failed to confirm pairing with relay: {err}"))),
    }
}

/// Reconciles any persisted `pending_pair_recovery.json` record with the relay.
/// Only rolls back to `prev_token` when the relay returns a definitive 4xx rejection;
/// timeouts/5xx keep the recovery record intact for retry.
pub async fn reconcile_pending_pair_recovery(store: &StateStore) -> RecoveryOutcome {
    let (_k_tx, mut kill_rx) = watch::channel(false);
    let mut config_rx = store.subscribe_config();
    let (_s_tx, mut shutdown_rx) = watch::channel(false);
    reconcile_pending_pair_recovery_cancellable(
        store,
        &mut kill_rx,
        &mut config_rx,
        &mut shutdown_rx,
        None,
    )
    .await
}

/// Reconciles any persisted `pending_pair_recovery.json` record with the relay while watching
/// stop/reconfigure signals even during the in-flight HTTP confirm request.
pub async fn reconcile_pending_pair_recovery_cancellable(
    store: &StateStore,
    kill_rx: &mut watch::Receiver<bool>,
    config_rx: &mut watch::Receiver<u64>,
    shutdown_rx: &mut watch::Receiver<bool>,
    mut session_done_rx: Option<&mut watch::Receiver<bool>>,
) -> RecoveryOutcome {
    if *shutdown_rx.borrow()
        || *kill_rx.borrow()
        || session_done_rx.as_ref().is_some_and(|r| *r.borrow())
    {
        return RecoveryOutcome::Cancelled;
    }

    let mut pair_recovery_rx = store.subscribe_pair_recovery();
    let _ = pair_recovery_rx.borrow_and_update();

    let Some(rec) = store.load_pending_pair_recovery() else {
        return RecoveryOutcome::NoPending;
    };

    let confirm_url = format!(
        "{}/account/pair/confirm",
        relay_http_base_url(&rec.relay_url)
    );
    let confirm_res = tokio::select! {
        res = confirm_pairing_once(
            &confirm_url,
            &rec.pair_id,
            &rec.device_id,
            &rec.new_token,
            Duration::from_secs(8),
        ) => Some(res),
        _ = shutdown_rx.changed() => None,
        _ = kill_rx.changed() => None,
        _ = config_rx.changed() => None,
        _ = pair_recovery_rx.changed() => None,
        _ = async {
            match session_done_rx.as_deref_mut() {
                Some(rx) => {
                    let _ = rx.changed().await;
                }
                None => std::future::pending::<()>().await,
            }
        } => None,
    };

    let Some(res) = confirm_res else {
        return RecoveryOutcome::Cancelled;
    };

    if *shutdown_rx.borrow()
        || *kill_rx.borrow()
        || session_done_rx.as_ref().is_some_and(|r| *r.borrow())
        || store.load_pending_pair_recovery().as_ref() != Some(&rec)
    {
        return RecoveryOutcome::Cancelled;
    }

    match res {
        Ok(()) => match store.apply_pending_pair_resolution(&rec, PairResolution::Confirm) {
            Ok(true) => RecoveryOutcome::Confirmed,
            Ok(false) => RecoveryOutcome::Superseded,
            Err(_) => RecoveryOutcome::StillPending,
        },
        Err((Some(status), _)) if status == reqwest::StatusCode::FORBIDDEN => {
            match store.apply_pending_pair_resolution(&rec, PairResolution::Revoke) {
                Ok(true) => RecoveryOutcome::Revoked,
                Ok(false) => RecoveryOutcome::Superseded,
                Err(_) => RecoveryOutcome::StillPending,
            }
        }
        Err((Some(status), _)) if is_definitive_pairing_rejection(status) => {
            match store.apply_pending_pair_resolution(&rec, PairResolution::Rollback) {
                Ok(true) => RecoveryOutcome::RolledBack,
                Ok(false) => RecoveryOutcome::Superseded,
                Err(_) => RecoveryOutcome::StillPending,
            }
        }
        Err(_) => RecoveryOutcome::StillPending,
    }
}

fn spawn_pending_pair_reconciler(
    store: Arc<StateStore>,
    expected: crate::config::PendingPairRecovery,
    mut kill_rx: watch::Receiver<bool>,
    mut config_rx: watch::Receiver<u64>,
    mut shutdown_rx: watch::Receiver<bool>,
    mut session_done_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let _ = config_rx.borrow_and_update();
        let mut pair_recovery_rx = store.subscribe_pair_recovery();
        let _ = pair_recovery_rx.borrow_and_update();
        let mut retry_attempt: u32 = 0;
        loop {
            if *shutdown_rx.borrow() || *kill_rx.borrow() || *session_done_rx.borrow() {
                break;
            }
            if store.load_pending_pair_recovery().as_ref() != Some(&expected) {
                break;
            }
            let delay = next_backoff_ms(retry_attempt, &mut rand::thread_rng());
            retry_attempt = retry_attempt.saturating_add(1);
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(delay)) => {}
                _ = shutdown_rx.changed() => break,
                _ = kill_rx.changed() => break,
                _ = config_rx.changed() => break,
                _ = pair_recovery_rx.changed() => break,
                _ = session_done_rx.changed() => break,
            }
            if *shutdown_rx.borrow() || *kill_rx.borrow() || *session_done_rx.borrow() {
                break;
            }
            if store.load_pending_pair_recovery().as_ref() != Some(&expected) {
                break;
            }
            if reconcile_pending_pair_recovery_cancellable(
                &store,
                &mut kill_rx,
                &mut config_rx,
                &mut shutdown_rx,
                Some(&mut session_done_rx),
            )
            .await
                != RecoveryOutcome::StillPending
            {
                break;
            }
        }
    });
}

/// Computes Exponential Backoff + Full Jitter bounded in `[1_000, 60_000]` ms.
pub fn next_backoff_ms(attempt: u32, rng: &mut impl Rng) -> u64 {
    let shift = attempt.min(6);
    let exp = MIN_BACKOFF_MS
        .saturating_mul(1_u64 << shift)
        .min(MAX_BACKOFF_MS);
    rng.gen_range(MIN_BACKOFF_MS..=exp)
}

/// Runs the outbound WebSocket client loop until `shutdown_rx` becomes `true`.
pub async fn run(
    store: Arc<StateStore>,
    dispatcher: ToolDispatcher,
    kill_switch: KillSwitch,
    state_tx: watch::Sender<RelayConnectionState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    ensure_rustls_provider();

    let mut kill_rx = kill_switch.subscribe();
    let mut config_rx = store.subscribe_config();
    let mut status_rx = store.subscribe_status();
    let mut attempt: u32 = 0;

    loop {
        if *shutdown_rx.borrow() {
            let _ = state_tx.send(RelayConnectionState::Offline);
            break;
        }

        if *kill_rx.borrow() {
            let _ = state_tx.send(RelayConnectionState::Killed);
            attempt = 0;
            tokio::select! {
                _ = kill_rx.changed() => {}
                _ = shutdown_rx.changed() => {}
            }
            continue;
        }

        let _ = config_rx.borrow_and_update();
        let reconcile_outcome = reconcile_pending_pair_recovery_cancellable(
            &store,
            &mut kill_rx,
            &mut config_rx,
            &mut shutdown_rx,
            None,
        )
        .await;
        let still_pending = match reconcile_outcome {
            RecoveryOutcome::Cancelled => continue,
            RecoveryOutcome::StillPending => {
                // Keep any existing valid credential/WS usable while confirm outcome is unknown.
                tracing::debug!(
                    "pending pairing confirmation still pending; keeping existing credential"
                );
                true
            }
            RecoveryOutcome::Revoked => {
                tracing::warn!("device was revoked on relay during pending pairing recovery");
                false
            }
            RecoveryOutcome::NoPending
            | RecoveryOutcome::Confirmed
            | RecoveryOutcome::RolledBack
            | RecoveryOutcome::Superseded => false,
        };

        let cfg = store.config_snapshot();
        if cfg.device_token.trim().is_empty() {
            let _ = state_tx.send(RelayConnectionState::Unconfigured);
            if still_pending {
                let delay = next_backoff_ms(attempt, &mut rand::thread_rng());
                attempt = attempt.saturating_add(1);
                wait_backoff_or_wakeup(delay, &mut config_rx, &mut kill_rx, &mut shutdown_rx).await;
            } else {
                attempt = 0;
                tokio::select! {
                    _ = config_rx.changed() => {}
                    _ = kill_rx.changed() => {}
                    _ = shutdown_rx.changed() => {}
                }
            }
            continue;
        }

        let _ = state_tx.send(RelayConnectionState::Connecting);

        let request = match build_ws_request(&cfg.relay_url, &cfg.device_token, &cfg.device_id) {
            Ok(req) => req,
            Err(err) => {
                tracing::warn!(error = %err, "invalid relay WebSocket URL or headers");
                let _ = state_tx.send(RelayConnectionState::Offline);
                let delay = next_backoff_ms(attempt, &mut rand::thread_rng());
                attempt = attempt.saturating_add(1);
                wait_backoff_or_wakeup(delay, &mut config_rx, &mut kill_rx, &mut shutdown_rx).await;
                continue;
            }
        };

        let connect_result = tokio::select! {
            res = connect_async(request) => Some(res),
            _ = kill_rx.changed() => None,
            _ = config_rx.changed() => None,
            _ = shutdown_rx.changed() => None,
        };

        let Some(res) = connect_result else {
            continue;
        };

        match res {
            Ok((ws_stream, _)) => {
                let connected_at = tokio::time::Instant::now();
                let _ = state_tx.send(RelayConnectionState::Online);
                tracing::info!(relay_url = %cfg.relay_url, "connected to meldkin relay");

                let (_session_done_tx, session_done_rx) = watch::channel(false);
                if still_pending {
                    if let Some(expected) = store.load_pending_pair_recovery() {
                        spawn_pending_pair_reconciler(
                            Arc::clone(&store),
                            expected,
                            kill_switch.subscribe(),
                            store.subscribe_config(),
                            shutdown_rx.clone(),
                            session_done_rx,
                        );
                    }
                }

                let exit_reason = handle_connection(
                    ws_stream,
                    &store,
                    &dispatcher,
                    &mut config_rx,
                    &mut status_rx,
                    &mut kill_rx,
                    &mut shutdown_rx,
                )
                .await;
                let _ = _session_done_tx.send(true);

                if connected_at.elapsed() >= Duration::from_secs(STABLE_CONNECTION_SECS) {
                    attempt = 0;
                }

                match exit_reason {
                    ConnectionExit::Shutdown => {
                        let _ = state_tx.send(RelayConnectionState::Offline);
                        break;
                    }
                    ConnectionExit::Killed => {
                        let _ = state_tx.send(RelayConnectionState::Killed);
                    }
                    ConnectionExit::Reconfigure => {
                        attempt = 0;
                        let _ = state_tx.send(RelayConnectionState::Offline);
                    }
                    ConnectionExit::Disconnected => {
                        let _ = state_tx.send(RelayConnectionState::Offline);
                        let delay = next_backoff_ms(attempt, &mut rand::thread_rng());
                        attempt = attempt.saturating_add(1);
                        wait_backoff_or_wakeup(
                            delay,
                            &mut config_rx,
                            &mut kill_rx,
                            &mut shutdown_rx,
                        )
                        .await;
                    }
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, "relay WebSocket connection failed");
                let _ = state_tx.send(RelayConnectionState::Offline);
                let delay = next_backoff_ms(attempt, &mut rand::thread_rng());
                attempt = attempt.saturating_add(1);
                wait_backoff_or_wakeup(delay, &mut config_rx, &mut kill_rx, &mut shutdown_rx).await;
            }
        }
    }
}

fn build_ws_request(
    relay_url: &str,
    device_token: &str,
    device_id: &str,
) -> Result<tokio_tungstenite::tungstenite::http::Request<()>, String> {
    let mut req = relay_url
        .into_client_request()
        .map_err(|err| format!("invalid relay URL: {err}"))?;

    let auth_val = HeaderValue::from_str(&format!("Bearer {device_token}"))
        .map_err(|err| format!("invalid device_token header: {err}"))?;
    let device_val = HeaderValue::from_str(device_id)
        .map_err(|err| format!("invalid device_id header: {err}"))?;

    req.headers_mut().insert(AUTHORIZATION, auth_val);
    req.headers_mut()
        .insert(HeaderName::from_static("x-device-id"), device_val);
    Ok(req)
}

async fn wait_backoff_or_wakeup(
    delay_ms: u64,
    config_rx: &mut watch::Receiver<u64>,
    kill_rx: &mut watch::Receiver<bool>,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    tokio::select! {
        _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
        _ = config_rx.changed() => {}
        _ = kill_rx.changed() => {}
        _ = shutdown_rx.changed() => {}
    }
}

enum ConnectionExit {
    Disconnected,
    Reconfigure,
    Killed,
    Shutdown,
}

async fn handle_connection<S>(
    ws_stream: S,
    store: &Arc<StateStore>,
    dispatcher: &ToolDispatcher,
    config_rx: &mut watch::Receiver<u64>,
    status_rx: &mut watch::Receiver<u64>,
    kill_rx: &mut watch::Receiver<bool>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> ConnectionExit
where
    S: futures_util::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>>
        + futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error>
        + Unpin
        + Send
        + 'static,
{
    let (mut sink, mut stream) = ws_stream.split();
    let (out_tx, mut out_rx) = mpsc::channel::<Message>(64);

    // Send initial DeviceStatus snapshot immediately after connecting.
    send_device_status(&out_tx, store).await;

    let writer_handle = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            if sink.send(msg).await.is_err() {
                break;
            }
        }
        let _ = sink.close().await;
    });

    let exit_reason = loop {
        tokio::select! {
            frame = stream.next() => {
                match frame {
                    Some(Ok(Message::Text(text))) => {
                        handle_text_frame(&text, dispatcher, &out_tx);
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        let _ = out_tx.try_send(Message::Pong(payload));
                    }
                    Some(Ok(Message::Close(_))) | None => {
                        break ConnectionExit::Disconnected;
                    }
                    Some(Ok(_)) => {}
                    Some(Err(err)) => {
                        tracing::warn!(error = %err, "relay WebSocket read error");
                        break ConnectionExit::Disconnected;
                    }
                }
            }
            res = status_rx.changed() => {
                if res.is_ok() {
                    send_device_status(&out_tx, store).await;
                }
            }
            res = config_rx.changed() => {
                if res.is_ok() {
                    tracing::info!("configuration updated; reconnecting relay WebSocket");
                    let _ = out_tx.send(Message::Close(None)).await;
                    break ConnectionExit::Reconfigure;
                }
            }
            res = kill_rx.changed() => {
                if res.is_ok() && *kill_rx.borrow() {
                    tracing::info!("kill switch activated; closing relay WebSocket");
                    let _ = out_tx.send(Message::Close(None)).await;
                    break ConnectionExit::Killed;
                }
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    let _ = out_tx.send(Message::Close(None)).await;
                    break ConnectionExit::Shutdown;
                }
            }
        }
    };

    drop(out_tx);
    let _ = writer_handle.await;
    exit_reason
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

fn build_device_status_roots(store: &StateStore) -> Vec<DeviceRootSummary> {
    store
        .list_roots()
        .into_iter()
        .take(MAX_DEVICE_STATUS_ROOTS)
        .map(|r| {
            let label = r
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .map(|s| truncate_utf8_bytes(s, MAX_ROOT_LABEL_BYTES))
                .filter(|s| !s.is_empty());
            DeviceRootSummary {
                id: truncate_utf8_bytes(&r.id, MAX_ROOT_ID_BYTES),
                label,
            }
        })
        .collect()
}

async fn send_device_status(out_tx: &mpsc::Sender<Message>, store: &StateStore) {
    let cfg = store.config_snapshot();
    let (roots_count, skills_enabled) = store.tool_context().roots_and_skills_counts();
    let roots = build_device_status_roots(store);
    let status = WsMessage::DeviceStatus {
        device_name: cfg.device_name,
        roots_count,
        skills_enabled,
        roots: Some(roots),
    };
    if let Ok(json_str) = serde_json::to_string(&status) {
        let _ = out_tx.send(Message::Text(json_str.into())).await;
    }
}

fn handle_text_frame(text: &str, dispatcher: &ToolDispatcher, out_tx: &mpsc::Sender<Message>) {
    let ws_msg: WsMessage = match serde_json::from_str(text) {
        Ok(msg) => msg,
        Err(err) => {
            tracing::warn!(error = %err, "received malformed WsMessage frame");
            return;
        }
    };

    match ws_msg {
        WsMessage::Ping { ts } => {
            if let Ok(encoded) = serde_json::to_string(&WsMessage::Pong { ts }) {
                let _ = out_tx.try_send(Message::Text(encoded.into()));
            }
        }
        WsMessage::McpRequest {
            relay_req_id,
            timeout_ms,
            scope,
            allowed_roots,
            payload,
        } => {
            let dispatcher = dispatcher.clone();
            let out_tx = out_tx.clone();
            tokio::spawn(async move {
                let reply = match serde_json::from_value::<JsonRpcRequest>(payload) {
                    Ok(rpc_req) => {
                        let resp_payload = match dispatcher
                            .dispatch_jsonrpc(&scope, timeout_ms, allowed_roots, rpc_req)
                            .await
                        {
                            Some(resp) => match serde_json::to_value(resp) {
                                Ok(val) => val,
                                Err(err) => {
                                    return send_ws_error(
                                        &out_tx,
                                        Some(relay_req_id),
                                        ERR_INTERNAL_ERROR,
                                        format!("failed to serialize response: {err}"),
                                    )
                                    .await;
                                }
                            },
                            // Return Value::Null for JSON-RPC notifications so Relay PendingRequests never hangs.
                            None => Value::Null,
                        };
                        WsMessage::McpResponse {
                            relay_req_id,
                            payload: resp_payload,
                        }
                    }
                    Err(err) => WsMessage::Error {
                        relay_req_id: Some(relay_req_id),
                        code: ERR_INVALID_REQUEST,
                        message: format!("invalid JSON-RPC request payload: {err}"),
                    },
                };

                if let Ok(encoded) = serde_json::to_string(&reply) {
                    let _ = out_tx.send(Message::Text(encoded.into())).await;
                }
            });
        }
        WsMessage::Pong { .. } | WsMessage::DeviceStatus { .. } => {}
        WsMessage::Error {
            relay_req_id,
            code,
            message: _,
        } => {
            tracing::warn!(?relay_req_id, code, "received error frame from relay");
        }
        WsMessage::McpResponse { .. } => {}
    }
}

async fn send_ws_error(
    out_tx: &mpsc::Sender<Message>,
    relay_req_id: Option<uuid::Uuid>,
    code: i32,
    message: String,
) {
    let frame = WsMessage::Error {
        relay_req_id,
        code,
        message,
    };
    if let Ok(encoded) = serde_json::to_string(&frame) {
        let _ = out_tx.send(Message::Text(encoded.into())).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ConfigUpdate;
    use crate::paths::AppPaths;
    use meldkin_protocol::envelope::SCOPE_READ;
    use rand::SeedableRng;
    use serde_json::json;
    use tokio::net::TcpListener;
    use tokio_tungstenite::accept_hdr_async;
    use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
    use uuid::Uuid;

    #[test]
    fn backoff_full_jitter_stays_within_bounds() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);
        for attempt in 0..15 {
            let expected_cap = MIN_BACKOFF_MS
                .saturating_mul(1_u64 << attempt.min(6))
                .min(MAX_BACKOFF_MS);
            for _ in 0..25 {
                let d = next_backoff_ms(attempt, &mut rng);
                assert!(d >= MIN_BACKOFF_MS);
                assert!(d <= expected_cap);
            }
        }
    }

    #[tokio::test]
    async fn mock_ws_handles_mcp_request_ping_and_kill_switch() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let paths = AppPaths::from_data_dir(tmp.path().join("data"));
        let store = StateStore::load_or_init(paths).expect("load store");
        let dispatcher = ToolDispatcher::new(store.tool_context());

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let ws_url = format!("ws://{addr}/ws/client");

        store
            .update_config(ConfigUpdate {
                relay_url: Some(ws_url),
                device_token: Some("dev_tok_test_1234".to_owned()),
                ..Default::default()
            })
            .expect("update config");

        let kill_switch = KillSwitch::new(false);
        let (state_tx, mut state_rx) = watch::channel(RelayConnectionState::Offline);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let client_task = tokio::spawn(run(
            Arc::clone(&store),
            dispatcher,
            kill_switch.clone(),
            state_tx,
            shutdown_rx,
        ));

        let (tcp_stream, _) = listener.accept().await.expect("accept");
        let mut seen_auth = String::new();
        let mut seen_device_id = String::new();
        let ws_server = accept_hdr_async(tcp_stream, |req: &Request, resp: Response| {
            if let Some(v) = req.headers().get("authorization") {
                seen_auth = v.to_str().unwrap_or_default().to_owned();
            }
            if let Some(v) = req.headers().get("x-device-id") {
                seen_device_id = v.to_str().unwrap_or_default().to_owned();
            }
            Ok(resp)
        })
        .await
        .expect("ws handshake");

        assert_eq!(seen_auth, "Bearer dev_tok_test_1234");
        assert_eq!(seen_device_id, store.config_snapshot().device_id);

        let (mut srv_sink, mut srv_stream) = ws_server.split();

        // Expect initial DeviceStatus frame.
        let first_msg = srv_stream.next().await.expect("frame").expect("ok");
        let decoded: WsMessage =
            serde_json::from_str(first_msg.to_text().expect("text")).expect("parse");
        assert!(matches!(decoded, WsMessage::DeviceStatus { .. }));

        // Send Ping -> expect Pong.
        let ping_frame = serde_json::to_string(&WsMessage::Ping { ts: 999 }).expect("ser");
        srv_sink
            .send(Message::Text(ping_frame.into()))
            .await
            .expect("send ping");
        let pong_msg = srv_stream.next().await.expect("pong").expect("ok");
        let decoded_pong: WsMessage =
            serde_json::from_str(pong_msg.to_text().expect("text")).expect("parse");
        assert_eq!(decoded_pong, WsMessage::Pong { ts: 999 });

        // Send McpRequest(tools/list) -> expect McpResponse with 12 tools.
        let req_id = Uuid::new_v4();
        let mcp_req = WsMessage::McpRequest {
            relay_req_id: req_id,
            timeout_ms: 10_000,
            scope: SCOPE_READ.to_owned(),
            allowed_roots: None,
            payload: json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/list"
            }),
        };
        srv_sink
            .send(Message::Text(
                serde_json::to_string(&mcp_req).expect("ser").into(),
            ))
            .await
            .expect("send mcp_req");

        let resp_msg = srv_stream.next().await.expect("resp").expect("ok");
        let decoded_resp: WsMessage =
            serde_json::from_str(resp_msg.to_text().expect("text")).expect("parse");
        match decoded_resp {
            WsMessage::McpResponse {
                relay_req_id,
                payload,
            } => {
                assert_eq!(relay_req_id, req_id);
                assert_eq!(
                    payload["result"]["tools"].as_array().expect("tools").len(),
                    12
                );
            }
            other => panic!("unexpected WsMessage: {other:?}"),
        }

        // Send JSON-RPC notification -> expect McpResponse with Value::Null.
        let notif_id = Uuid::new_v4();
        let notif_req = WsMessage::McpRequest {
            relay_req_id: notif_id,
            timeout_ms: 10_000,
            scope: SCOPE_READ.to_owned(),
            allowed_roots: None,
            payload: json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }),
        };
        srv_sink
            .send(Message::Text(
                serde_json::to_string(&notif_req).expect("ser").into(),
            ))
            .await
            .expect("send notif");

        let notif_resp = srv_stream.next().await.expect("notif_resp").expect("ok");
        let decoded_notif: WsMessage =
            serde_json::from_str(notif_resp.to_text().expect("text")).expect("parse");
        assert_eq!(
            decoded_notif,
            WsMessage::McpResponse {
                relay_req_id: notif_id,
                payload: Value::Null,
            }
        );

        // Activate Kill Switch -> connection closes and state transitions to Killed.
        kill_switch.set_killed(true);
        tokio::time::timeout(Duration::from_secs(3), async {
            while *state_rx.borrow() != RelayConnectionState::Killed {
                state_rx.changed().await.expect("state changed");
            }
        })
        .await
        .expect("kill switch transitions to Killed");

        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(3), client_task).await;
    }
}
