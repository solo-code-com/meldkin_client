# Security Model — Meldkin Desktop Client

`meldkin-desktop` is open-source so you can audit every tool and security boundary before running it on your machine.

## Core Guarantees

1. **Zero-Payload Relay & Zero-Secret Logging**
   - The desktop client connects outbound over WSS (`rustls`) to `wss://mcp.meldkin.com/ws/client`.
   - Local audit logs (`audit.jsonl`) record metadata only (timestamp, tool name, root, status, latency, byte count) and never log file contents or `device_token`.
2. **PathGuard & Sensitive File Blocklist**
   - Every filesystem tool canonicalizes both the configured root and target path, rejecting path traversal (`..`), absolute escapes, and symlinks pointing outside allowed roots.
   - Sensitive files are always blocked regardless of root configuration (case-insensitive on Windows): `.env`, `.env.*`, `*.pem`, `*.key`, `id_rsa*`, `credentials.json`, `.ssh/*`, and `.git/*`.
3. **SecretRedactor**
   - Outgoing text responses are scanned locally before leaving your machine to mask common secret patterns (`-----BEGIN ... PRIVATE KEY-----`, `AKIA...`, `ghp_...`, `github_pat_...`, `AIza...`, `sk-...`, long `Bearer` tokens).
4. **Hardened `git_audit`**
   - Read-only whitelist (`status`, `log`, `diff`, `diff_stat`) with `-c core.fsmonitor=false -c core.quotepath=false -c core.pager=cat --no-pager --no-ext-diff --no-textconv`, flag-injection rejection (`target` starting with `-`), and sensitive diff pathspec excludes.
5. **Loopback-Only Local Dashboard (`127.0.0.1:18099`)**
   - Strictly bound to `127.0.0.1`, protected by `Host` header validation (anti-DNS-rebinding) and a per-run random 256-bit `x-dashboard-token` checked via constant-time comparison (`subtle::ConstantTimeEq`).
   - Includes a one-click **Kill Switch** to immediately close the WebSocket and pause reconnects.

## Reporting Vulnerabilities

Please report security issues privately via GitHub Security Advisories on `solo-code-com/meldkin_client`.
