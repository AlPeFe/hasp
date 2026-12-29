# Architecture

Hasp separates secret custody from AI agent execution. Agents communicate with Hasp through MCP stdio (`hasp mcp`) or the local Unix domain socket (`haspd`), while secrets remain decrypted only inside the broker process for the duration of a single authorized operation.

## System overview

```text
+--------------------+     MCP JSON-RPC 2.0      +------------------+
| AI Agent Runtime   | <------- (stdio) -------> | hasp mcp         |
| (T3/Hermes/Claude) |   env: HASP_TOKEN         | (thin MCP bridge)|
+--------------------+                           +--------+---------+
                                                          |
                                          Unix Socket (0660, <= 1 MiB)
                                          /run/hasp/hasp.sock
                                                          |
                                                          v
+--------------------+   Loopback HTTP + Token   +------------------+
| Admin Browser UI   | <---- 127.0.0.1:8443 ---> | haspd            |
| (src/Hasp.Web)     |   X-Hasp-Request: 1       |  - BrokerService |
+--------------------+                           |  - PolicyEngine  |
                                                 |  - HostPolicy    |
                                                 |  - SecretRedactor|
                                                 +----+--------+----+
                                                      |        |
                          +---------------------------+        +---------------------------+
                          |                                                                |
                          v                                                                v
              +------------------------+                                       +------------------------+
              | Encrypted Storage      |                                       | Outbound Target        |
              |  - vault.enc (AES-GCM) |                                       |  - HTTPS API (no 3xx)  |
              |  - master.key (0600)   |                                       |  - Child exec (env)    |
              |  - policy.json (0600)  |                                       |  <- scrubbed response  |
              |  - audit.jsonl (chain) |                                       +------------------------+
              +------------------------+
```

```mermaid
flowchart LR
    Agent["AI Agent (T3 / Hermes / Claude / Codex)"] -->|"MCP stdio + HASP_TOKEN"| Mcp["hasp mcp"]
    Mcp -->|"Unix Socket IPC"| Daemon["haspd BrokerService"]
    Browser["Admin Console (127.0.0.1)"] -->|"Bearer Token + X-Hasp-Request"| Web["Hasp.Web API"]
    Web --> Core["Hasp.Core"]
    Daemon --> Core
    Core --> Vault["vault.enc (AES-256-GCM)"]
    Core --> Policy["policy.json (SHA-256 tokens)"]
    Core --> Audit["audit.jsonl (SHA-256 chain)"]
    Daemon -->|"HostPolicy + no redirects"| Http["External APIs"]
    Daemon -->|"Env-only injection"| Exec["Subprocesses"]
```

## Module boundaries

| Project | Target | Responsibilities |
|---|---|---|
| `src/Hasp.Core` | `net10.0` | Pure BCL cryptography (`VaultCrypto`), encrypted vault store (`VaultStore`), profile and rate-limit engine (`PolicyEngine`), SSRF and host validator (`HostPolicy`), multi-encoding scrubber (`SecretRedactor`), hash-chained audit log (`AgenticAuditLog`), portable encrypted export/import (`VaultExporter`). Zero third-party NuGet dependencies. |
| `src/Hasp.Daemon` | `net10.0` | Unix domain socket IPC server (`haspd`), `BrokerService` execution of `list`, `http`, `exec`, `get`, and `audit_summary`, admin IPC methods, optional loopback hosting of `Hasp.Web`. |
| `src/Hasp.Cli` | `net10.0` | Human operator CLI (`init`, `set`, `list`, `rotate`, `rm`, `profile`, `audit`, `export`, `import`) and MCP JSON-RPC 2.0 stdio server (`hasp mcp`). |
| `src/Hasp.Web` | `net10.0` | Self-contained ASP.NET Core minimal API and embedded static SPA (`wwwroot/`) for secret metadata, profile tokens, hash-chained audit inspection, and encrypted backup/restore. |

## Unix socket IPC protocol

`haspd` listens on a Unix domain socket (`/run/hasp/hasp.sock` by default, POSIX mode `0660`). Messages are line-delimited JSON objects bounded to 1 MiB per line.

Request envelope:

```json
{
  "id": "req-1",
  "token": "hsp_t3_...",
  "method": "http",
  "params": {
    "method": "GET",
    "url": "https://api.example.internal/v1/status",
    "headers": {
      "Authorization": "Bearer {{secret:example_api_key}}"
    }
  }
}
```

Response envelope:

```json
{
  "id": "req-1",
  "ok": true,
  "result": {
    "status": 200,
    "headers": {},
    "body": "{\"status\":\"ok\"}",
    "redactions": 0,
    "durationMs": 42
  }
}
```

Authentication always occurs on the daemon side. `PolicyEngine` hashes the supplied `token` with SHA-256 and matches it in constant time against active `AgentProfile` entries. Revoked profiles or exceeded per-minute rate limits are rejected and written to `audit.jsonl`.

## MCP tool schemas

`hasp mcp` implements Model Context Protocol JSON-RPC 2.0 (`protocolVersion: "2024-11-05"`) over `stdin` and `stdout`, capping each input line at 1 MiB. It reads `HASP_TOKEN` from its environment and never logs token values.

1. `hasp_list`
   - Input: `{ "scope"?: string }`
   - Output: Array of `SecretMetadata` (`name`, `description`, `scopes`, `allowedHosts`, `allowRawRead`, `envVarName`, `tags`, `rotationCount`, `updatedAt`). Never returns `value`.
2. `hasp_http`
   - Input: `{ "method": string, "url": string, "headers"?: Record<string, string>, "body"?: string, "timeoutSeconds"?: number }`
   - Behavior: Finds every `{{secret:NAME}}` placeholder, verifies profile scope intersection and `HostPolicy.ValidateAsync(url, secret.AllowedHosts)`, sends the request with `AllowAutoRedirect = false` (max 30s timeout, max 512 KiB response), scrubs response headers and body with `SecretRedactor`, and logs the operation.
3. `hasp_exec`
   - Input: `{ "command": string, "args"?: string[], "secrets": string[], "timeoutSeconds"?: number }`
   - Behavior: Requires `profile.AllowExec == true`. Resolves each requested secret within profile scopes, strips `HASP_TOKEN`, `VAULT_TOKEN`, `HASP_ADMIN_TOKEN`, and passphrase variables from the child environment, spawns `command` with `UseShellExecute = false` and `ArgumentList`, injects secrets only as environment variables (`EnvVarName` or uppercase handle), scrubs `stdout` and `stderr`, enforces output cap and timeout, and logs the operation.
4. `hasp_get`
   - Input: `{ "name": string }`
   - Behavior: Returns raw secret value only when both `profile.AllowRawRead` and `secret.AllowRawRead` are `true`. Otherwise returns `DenyPolicy` and records the denied attempt.
5. `hasp_audit_summary`
   - Input: `{}`
   - Output: Per-agent event counts, denial breakdowns, redaction totals, and anomaly flags from `AgenticAuditLog.BuildAgenticSummary()`.

## Hash-chained audit log specification

Each line in `audit.jsonl` is an immutable `AuditEvent` JSON record:

```json
{
  "seq": 14,
  "timestamp": "2026-12-29T12:00:00Z",
  "agentProfile": "t3",
  "action": "http",
  "secretName": "github_token",
  "targetHost": "api.github.com",
  "decision": "Allow",
  "redactionsCount": 1,
  "durationMs": 84,
  "prevHash": "e3b0c442...",
  "entryHash": "9f86d081...",
  "note": ""
}
```

Chain calculation:

- Sequence 1 uses a fixed genesis `prevHash` (`0000...` 64 hex zeros).
- `entryHash = HEX(SHA256(prevHash + "|" + canonical_event_fields_without_entryHash))`.
- Verification replays the file from sequence 1 and checks sequential `seq` numbering, `prevHash` continuity, and exact `entryHash` recomputation. Any edit, truncation, insertion, or reordering fails verification with the exact offending sequence number.
- CSV export prefixes formula trigger characters (`=`, `+`, `-`, `@`, tab, carriage return) so audit files open safely in spreadsheets.

## Web console security model

`Hasp.Web` embeds static assets (`index.html`, `app.css`, `app.js`, `logo.svg`) with zero external fonts, scripts, or CDN calls.

- Default bind: `127.0.0.1` only. Non-loopback bindings are refused unless `--unsafe-allow-non-loopback` is passed explicitly.
- Headers on every response:
  - `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'`
  - `X-Content-Type-Options: nosniff`
  - `Referrer-Policy: no-referrer`
- Protection on all `/api/*` endpoints (including `/api/health`):
  - Requires `Authorization: Bearer <admin-token>` verified in constant time (`VaultCrypto.FixedTimeEqualsUtf8`).
  - Requires `X-Hasp-Request: 1` (blocks simple cross-origin form and fetch CSRF).
  - Returns `Cache-Control: no-store` so sensitive operational metadata is never cached by browsers.
