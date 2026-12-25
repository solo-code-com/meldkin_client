# Meldkin Wire Protocol (`meldkin-protocol`)

This document freezes the wire contract between `meldkin-desktop` and `meldkin-relay` so the desktop client remains independent of relay deployment internals.

## 1. WebSocket Handshake (`GET /ws/client`)

- **Required Request Headers:**
  - `Authorization: Bearer <device_token>`
  - `X-Device-Id: <device_id>`
- **Responses:**
  - `101 Switching Protocols`: Credentials verified (SHA-256 `token_hash` in SQLite).
  - `401 Unauthorized`: Missing, invalid, or revoked device credentials.
  - `409 Conflict`: Active device cap reached for this user (e.g. `max_active_devices_per_user = 1`); reconnecting with the same `device_id` replaces the previous session.

## 2. WebSocket Frame Envelope (`WsMessage`)

All text frames are JSON objects tagged by `"type"` (`snake_case`):

1. `mcp_request`:
   - `relay_req_id`: UUIDv4
   - `timeout_ms`: `u64` relative execution budget in milliseconds (Relay default `20_000`; Desktop clamps `timeout_ms.saturating_sub(2_000)` to `[1_000, 18_000]`)
   - `scope`: space-delimited OAuth scope string (`mcp:read`, `mcp:inbox`)
   - `allowed_roots`: optional `string[]` (omitted when `None`)
   - `payload`: JSON-RPC 2.0 request object (`"jsonrpc": "2.0"`)
2. `mcp_response`:
   - `relay_req_id`: UUIDv4
   - `payload`: JSON-RPC 2.0 response object, or `null` for JSON-RPC notifications
3. `ping`:
   - `ts`: Unix timestamp in milliseconds (`i64`)
4. `pong`:
   - `ts`: Echoed timestamp (`i64`)
5. `device_status`:
   - `device_name`: `string`
   - `roots_count`: `u32`
   - `skills_enabled`: `u32`
6. `error`:
   - `relay_req_id`: optional UUIDv4 (`None` for connection-level errors such as idle timeout or revocation)
   - `code`: `i32`
   - `message`: `string`

## 3. Standard & Meldkin Error Codes

| Code | Constant | Meaning |
| --- | --- | --- |
| `-32001` | `ERR_DEVICE_OFFLINE` | Target device is offline or disconnected |
| `-32002` | `ERR_GATEWAY_TIMEOUT` | Tool execution or relay round-trip timed out / idle timeout |
| `-32003` | `ERR_SCOPE_DENIED` | OAuth token lacks required scope (`mcp:read` / `mcp:inbox`) |
| `-32600` | `ERR_INVALID_REQUEST` | Invalid JSON-RPC body or `"jsonrpc" != "2.0"` |
| `-32601` | `ERR_METHOD_NOT_FOUND` | Unknown JSON-RPC method |
| `-32602` | `ERR_INVALID_PARAMS` | Invalid tool arguments or PathGuard rejection |
| `-32603` | `ERR_INTERNAL_ERROR` | Internal / serialization / rate-limit error |

## 4. MCP Streamable HTTP (`POST /mcp`)

- Missing/invalid/expired Bearer JWT -> `401 Unauthorized` with `WWW-Authenticate: Bearer resource_metadata="<BASE_URL>/.well-known/oauth-protected-resource"`.
- JSON-RPC notifications (no `"id"` field) or `McpResponse.payload == null` -> HTTP `202 Accepted` with empty body.
- Per-user rate limit exceeded -> HTTP `429 Too Many Requests` with `Retry-After: <seconds>`.
