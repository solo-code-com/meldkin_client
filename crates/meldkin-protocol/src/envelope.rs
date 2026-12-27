//! WebSocket envelope exchanged between `meldkin-relay` and `meldkin-desktop`.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

/// OAuth / MCP scope granting read-only workspace and skill access.
pub const SCOPE_READ: &str = "mcp:read";

/// OAuth / MCP scope granting isolated task spec writes into `DATA_DIR/inbox/`.
pub const SCOPE_INBOX: &str = "mcp:inbox";

/// Maximum number of root summaries accepted in a single `DeviceStatus` frame.
pub const MAX_DEVICE_STATUS_ROOTS: usize = 64;
/// Maximum UTF-8 byte length for a `DeviceRootSummary::id`.
pub const MAX_ROOT_ID_BYTES: usize = 64;
/// Maximum UTF-8 byte length for a `DeviceRootSummary::label`.
pub const MAX_ROOT_LABEL_BYTES: usize = 128;

/// Bounded root metadata reported by a Desktop Client in [`WsMessage::DeviceStatus`].
///
/// Never carries the full local filesystem path (zero-payload principle).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRootSummary {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Tagged WebSocket message frame exchanged between Relay and Desktop Client.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WsMessage {
    /// Forwarded MCP request from Relay to Desktop Client.
    ///
    /// `timeout_ms` is the remaining execution budget in milliseconds
    /// (relative duration, not a Unix timestamp) to avoid clock skew.
    McpRequest {
        relay_req_id: Uuid,
        timeout_ms: u64,
        scope: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        allowed_roots: Option<Vec<String>>,
        payload: Value,
    },
    /// MCP response returned from Desktop Client to Relay.
    McpResponse { relay_req_id: Uuid, payload: Value },
    /// Heartbeat ping with Unix timestamp in milliseconds.
    Ping { ts: i64 },
    /// Heartbeat pong echoing the ping timestamp.
    Pong { ts: i64 },
    /// Lightweight status snapshot sent by Desktop Client.
    DeviceStatus {
        device_name: String,
        roots_count: u32,
        skills_enabled: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        roots: Option<Vec<DeviceRootSummary>>,
    },
    /// Protocol- or request-level error frame.
    ///
    /// `relay_req_id` is `None` for connection-level errors.
    Error {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        relay_req_id: Option<Uuid>,
        code: i32,
        message: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jsonrpc::ERR_GATEWAY_TIMEOUT;
    use serde_json::json;

    #[test]
    fn mcp_request_round_trip_and_tag() {
        let req_id = Uuid::new_v4();
        let msg = WsMessage::McpRequest {
            relay_req_id: req_id,
            timeout_ms: 20_000,
            scope: SCOPE_READ.to_owned(),
            allowed_roots: Some(vec!["repo-a".to_owned()]),
            payload: json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
        };

        let value = serde_json::to_value(&msg).expect("serialize McpRequest");
        assert_eq!(value["type"], "mcp_request");
        assert_eq!(value["timeout_ms"], 20_000);
        assert!(value.get("deadline_ms").is_none());

        let decoded: WsMessage = serde_json::from_value(value).expect("deserialize McpRequest");
        assert_eq!(decoded, msg);
    }

    #[test]
    fn mcp_request_omits_none_allowed_roots() {
        let msg = WsMessage::McpRequest {
            relay_req_id: Uuid::new_v4(),
            timeout_ms: 15_000,
            scope: SCOPE_INBOX.to_owned(),
            allowed_roots: None,
            payload: json!({}),
        };

        let value = serde_json::to_value(&msg).expect("serialize");
        assert!(value.get("allowed_roots").is_none());

        let decoded: WsMessage = serde_json::from_value(value).expect("deserialize");
        assert_eq!(decoded, msg);
    }

    #[test]
    fn all_control_and_error_variants_round_trip() {
        let req_id = Uuid::new_v4();
        let messages = [
            (
                WsMessage::McpResponse {
                    relay_req_id: req_id,
                    payload: json!({ "jsonrpc": "2.0", "id": 1, "result": {} }),
                },
                "mcp_response",
            ),
            (WsMessage::Ping { ts: 1_700_000_000 }, "ping"),
            (WsMessage::Pong { ts: 1_700_000_000 }, "pong"),
            (
                WsMessage::DeviceStatus {
                    device_name: "workstation".to_owned(),
                    roots_count: 3,
                    skills_enabled: 2,
                    roots: Some(vec![DeviceRootSummary {
                        id: "meldkin".to_owned(),
                        label: Some("meldkin".to_owned()),
                    }]),
                },
                "device_status",
            ),
            (
                WsMessage::Error {
                    relay_req_id: None,
                    code: ERR_GATEWAY_TIMEOUT,
                    message: "connection error".to_owned(),
                },
                "error",
            ),
            (
                WsMessage::Error {
                    relay_req_id: Some(req_id),
                    code: ERR_GATEWAY_TIMEOUT,
                    message: "request error".to_owned(),
                },
                "error",
            ),
        ];

        for (msg, expected_tag) in messages {
            let value = serde_json::to_value(&msg).expect("serialize variant");
            assert_eq!(value["type"], expected_tag);
            let decoded: WsMessage = serde_json::from_value(value).expect("deserialize variant");
            assert_eq!(decoded, msg);
        }
    }

    #[test]
    fn device_status_distinguishes_legacy_none_from_empty_some() {
        let legacy_json = json!({
            "type": "device_status",
            "device_name": "legacy-pc",
            "roots_count": 2,
            "skills_enabled": 1
        });
        let legacy: WsMessage = serde_json::from_value(legacy_json).expect("legacy");
        assert!(matches!(
            legacy,
            WsMessage::DeviceStatus { roots: None, .. }
        ));

        let empty_json = json!({
            "type": "device_status",
            "device_name": "new-pc",
            "roots_count": 0,
            "skills_enabled": 1,
            "roots": []
        });
        let empty: WsMessage = serde_json::from_value(empty_json).expect("empty");
        assert!(matches!(
            empty,
            WsMessage::DeviceStatus {
                roots: Some(ref r),
                ..
            } if r.is_empty()
        ));
    }
}
