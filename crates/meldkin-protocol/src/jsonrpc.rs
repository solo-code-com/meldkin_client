//! JSON-RPC 2.0 wire types and Meldkin error codes.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// JSON-RPC protocol version string.
pub const JSONRPC_VERSION: &str = "2.0";

/// Standard JSON-RPC 2.0 error codes.
pub const ERR_PARSE_ERROR: i32 = -32700;
pub const ERR_INVALID_REQUEST: i32 = -32600;
pub const ERR_METHOD_NOT_FOUND: i32 = -32601;
pub const ERR_INVALID_PARAMS: i32 = -32602;
pub const ERR_INTERNAL_ERROR: i32 = -32603;

/// Meldkin application error codes.
pub const ERR_DEVICE_OFFLINE: i32 = -32001;
pub const ERR_GATEWAY_TIMEOUT: i32 = -32002;
pub const ERR_SCOPE_DENIED: i32 = -32003;

/// JSON-RPC request/response identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum JsonRpcId {
    String(String),
    Number(i64),
    Null,
}

/// JSON-RPC 2.0 request or notification.
///
/// `id` is omitted for notifications such as `notifications/initialized`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<JsonRpcId>,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

impl JsonRpcRequest {
    /// Creates a new JSON-RPC 2.0 request expecting a response.
    pub fn new(id: JsonRpcId, method: impl Into<String>, params: Option<Value>) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id: Some(id),
            method: method.into(),
            params,
        }
    }

    /// Creates a new JSON-RPC 2.0 notification (no `id`).
    pub fn notification(method: impl Into<String>, params: Option<Value>) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id: None,
            method: method.into(),
            params,
        }
    }

    /// Returns `true` when this message has no request identifier.
    pub fn is_notification(&self) -> bool {
        self.id.is_none()
    }
}

/// JSON-RPC 2.0 error object.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl JsonRpcError {
    /// Creates a JSON-RPC error object without extra data.
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    /// Creates a JSON-RPC error object with optional structured data.
    pub fn with_data(code: i32, message: impl Into<String>, data: Value) -> Self {
        Self {
            code,
            message: message.into(),
            data: Some(data),
        }
    }

    pub fn device_offline(message: impl Into<String>) -> Self {
        Self::new(ERR_DEVICE_OFFLINE, message)
    }

    pub fn gateway_timeout(message: impl Into<String>) -> Self {
        Self::new(ERR_GATEWAY_TIMEOUT, message)
    }

    pub fn scope_denied(message: impl Into<String>) -> Self {
        Self::new(ERR_SCOPE_DENIED, message)
    }
}

/// JSON-RPC 2.0 response envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: JsonRpcId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    /// Creates a success response.
    pub fn ok(id: JsonRpcId, result: Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id,
            result: Some(result),
            error: None,
        }
    }

    /// Creates an error response.
    pub fn err(id: JsonRpcId, error: JsonRpcError) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id,
            result: None,
            error: Some(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn request_round_trip_with_string_id() {
        let req = JsonRpcRequest::new(
            JsonRpcId::String("req-1".to_owned()),
            "tools/call",
            Some(json!({ "name": "list_roots" })),
        );
        let serialized = serde_json::to_string(&req).expect("serialize request");
        let decoded: JsonRpcRequest = serde_json::from_str(&serialized).expect("deserialize");
        assert_eq!(decoded, req);
        assert!(!decoded.is_notification());
    }

    #[test]
    fn notification_omits_id() {
        let req = JsonRpcRequest::notification("notifications/initialized", None);
        let value = serde_json::to_value(&req).expect("serialize notification");
        assert!(value.get("id").is_none());
        assert!(value.get("params").is_none());

        let decoded: JsonRpcRequest =
            serde_json::from_str(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
                .expect("deserialize notification");
        assert!(decoded.is_notification());
        assert_eq!(decoded.method, "notifications/initialized");
    }

    #[test]
    fn response_round_trip_with_meldkin_errors() {
        let cases = [
            (
                JsonRpcId::Number(7),
                JsonRpcError::device_offline("Device offline"),
                ERR_DEVICE_OFFLINE,
            ),
            (
                JsonRpcId::String("t-1".to_owned()),
                JsonRpcError::gateway_timeout("Timed out"),
                ERR_GATEWAY_TIMEOUT,
            ),
            (
                JsonRpcId::Null,
                JsonRpcError::scope_denied("Missing mcp:inbox"),
                ERR_SCOPE_DENIED,
            ),
        ];

        for (id, err, expected_code) in cases {
            let resp = JsonRpcResponse::err(id.clone(), err);
            let value = serde_json::to_value(&resp).expect("serialize error response");
            assert!(value.get("result").is_none());
            assert_eq!(value["error"]["code"], expected_code);

            let decoded: JsonRpcResponse = serde_json::from_value(value).expect("deserialize");
            assert_eq!(decoded.id, id);
            assert_eq!(decoded.error.expect("error").code, expected_code);
        }
    }

    #[test]
    fn success_response_omits_error_field() {
        let resp = JsonRpcResponse::ok(JsonRpcId::Number(1), json!({ "ok": true }));
        let value = serde_json::to_value(&resp).expect("serialize ok response");
        assert!(value.get("error").is_none());
        assert_eq!(value["result"]["ok"], true);
    }
}
