<p align="center">
  <img src="assets/banner.svg" alt="Hasp: Blind secret broker for AI agents" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/AlPeFe/hasp/actions/workflows/ci.yml"><img src="https://github.com/AlPeFe/hasp/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-000080?style=flat-square" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/.NET-10-512BD4?style=flat-square" alt=".NET 10" />
  <img src="https://img.shields.io/badge/Hasp.Core-0%20NuGet%20deps-008080?style=flat-square" alt="Zero NuGet dependencies in Core" />
</p>

# Hasp

**Blind secret broker for AI agents. Use secrets without seeing them.**

AI coding agents need API tokens and service credentials to test endpoints, open pull requests, and automate tasks. Pasting keys into chat or `.env` files puts reusable bearer credentials inside the model context window, provider logs, and prompt-injection reach.

Hasp isolates secret custody inside a local or home-hosted daemon (`haspd`) and exposes a scoped MCP server (`hasp mcp`) over Unix sockets or remote HTTPS (for example behind Cloudflare Tunnel and Cloudflare Access). Each secret can live in Hasp's local encrypted `vault.enc` (`AES-256-GCM`) or stay in **Bitwarden Free / Vaultwarden** via the `bw` CLI without copying passwords. Agents only ever see handles (`{{secret:github_token}}`), never plaintext values.

## Key Capabilities

- **Selectable storage per secret:** store values locally in `vault.enc` (`AES-256-GCM` + `PBKDF2-SHA512` 600k + `HKDF-SHA256`) or link existing items directly from **Bitwarden Free / Vaultwarden** (`bw://item/password`, `fields.<Name>`, `username`, `notes`, `totp`).
- **Host, HTTP method, and URL path rules:** enforce `allowed_hosts` with DNS pinning and SSRF blocking, restrict HTTP verbs (`--methods GET,POST`) and path globs (`--paths /repos/org/**`), reject `..` / `%2F` / `%5C` / `%25` parser bypasses, and block 3xx redirects.
- **Human approvals (`ask` and break-glass `ask_raw`):** require a human Approve/Deny click for sensitive blind calls, or allow one-time break-glass raw reads (`hasp_get`) with an explicit reason instead of leaving raw access permanently open.
- **Optional Telegram notifications:** toggle Telegram inline Approve/Deny buttons on or off at any time in Settings or CLI. Off by default with zero network traffic; bot tokens stay encrypted inside `vault.enc`.
- **Zero-chat secret intake (`hasp_request_secret`):** when an agent needs a missing credential, Hasp generates a single-use browser link (`/request/<token>`, 10-minute TTL) where you store it in `vault.enc` or link Bitwarden directly.
- **Multi-encoding redaction and anchored audit log:** scrubs raw, URL-encoded, Base64, and JSON-escaped leaks from responses and subprocess output. Logs every request in a SHA-256 hash chain (`audit.jsonl`) anchored inside `vault.enc` to catch truncation or full-log rebuilds.
- **Remote home-hosted access:** keep `haspd` bound to `127.0.0.1:8443` behind Cloudflare Tunnel + Cloudflare Access, and connect `hasp mcp` from any machine over HTTPS with Service Token headers.
- **Instant killswitch:** `hasp revoke --all` invalidates every active agent token in one command without deleting stored secrets.

## Web Console

<p align="center">
  <img src="assets/screenshot-secrets.png" alt="Hasp Web Console: Secrets view showing vault.enc and Bitwarden Free backends with method/path rules and approval badges" width="100%" />
</p>

<details>
<summary>More screenshots: Agentic Audit &amp; Settings (Bitwarden Free, Optional Telegram, Cloudflare URL)</summary>
<br />
<p align="center">
  <img src="assets/screenshot-audit.png" alt="Hasp Web Console: Agentic Audit hash-chain verification and per-agent stats" width="100%" />
</p>
<p align="center">
  <img src="assets/screenshot-settings.png" alt="Hasp Web Console: Bitwarden Free CLI, optional Telegram toggle, and Cloudflare Tunnel URL" width="100%" />
</p>
</details>

## Architecture

```mermaid
flowchart LR
    Agent["AI Agent (T3 / Hermes / Claude / Codex)"] -->|"MCP stdio + HASP_TOKEN"| Mcp["hasp mcp"]
    Mcp -->|"Unix Socket (local) or HTTPS + CF Access (remote)"| Daemon["haspd BrokerService"]
    Browser["Admin Console & /request/* (127.0.0.1 / CF Access)"] -->|"Bearer + X-Hasp-Request"| Web["Hasp.Web"]
    Web --> Core["Hasp.Core (0 NuGet deps)"]
    Daemon --> Core
    Core --> Vault["vault.enc (AES-256-GCM + Audit Anchor)"]
    Core --> BW["Bitwarden Free (bw CLI, optional)"]
    Core --> Audit["audit.jsonl (SHA-256 chain)"]
    Daemon -->|"Host + Method + Path + No 3xx"| Http["External APIs"]
    Daemon -.->|"Optional toggle"| Tg["Telegram Approve / Deny"]
```

## How Hasp Compares

| Capability | Hasp | fnox | OneCLI | Bitwarden Secrets (`bws`) | SOPS |
|---|---|---|---|---|---|
| Blind egress injection (agent never sees plaintext) | Yes (`hasp_http`) | Yes (`proxy run`) | Yes (gateway) | No | No |
| Local encrypted vault + Bitwarden Free side-by-side | Yes (`vault.enc` + `bw`) | Yes (~30 providers) | Yes (Pro/Cloud or self-host) | Cloud SaaS | Encrypted Git files |
| Per-secret host + HTTP method + path rules | Yes | Yes | Per-service / tool | No | No |
| Human approval (`ask`) + one-time raw break-glass | Yes (Web + optional Telegram) | Request flow only | Yes (3 min timeout) | No | No |
| One-time browser intake (`request_secret`) | Yes (`/request/<token>`) | Yes (`fnox mcp`) | No | No | No |
| Anchored SHA-256 audit log | Yes (anchored in `vault.enc`) | Plain request log | Cloud / DB logs | Cloud logs | No |
| Zero external database / Docker required | Yes (.NET 10 single solution) | Yes (single binary) | No (Docker + PGlite) | SaaS | Yes |

## Requirements

- [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0) (`net10.0`)
- Linux or macOS (hardened `systemd` unit included in [`deploy/haspd.service`](deploy/haspd.service))
- Optional: official Bitwarden CLI (`bw`) if you want to link items from Bitwarden Free or Vaultwarden

## Quickstart

### 1. Build

```bash
dotnet build Hasp.sln -c Release
```

### 2. Initialize a vault

Creates `vault.enc`, `master.key` (mode `0600`), and `policy.json`:

```bash
hasp init --dir ~/.local/share/hasp
```

### 3. Add secrets (Local `vault.enc` or Bitwarden Free)

Store a local secret via stdin or hidden TTY prompt (values are rejected as CLI flags):

```bash
printf '%s' 'ghp_example_token' | hasp set github_token \
  --dir ~/.local/share/hasp \
  --scopes shared,t3 \
  --hosts api.github.com \
  --methods GET,POST \
  --paths '/repos/acme/**' \
  --desc "GitHub PR and issue automation"
```

Or link an existing item from **Bitwarden Free / Vaultwarden** without copying its password into `vault.enc`:

```bash
# Store encrypted BW_SESSION in vault.enc (or pass BW_SESSION in haspd's environment)
bw unlock --raw | hasp bitwarden session --dir ~/.local/share/hasp

hasp set stripe_live \
  --dir ~/.local/share/hasp \
  --backend bitwarden \
  --bw-ref "bw://Stripe API/fields.API_KEY" \
  --scopes shared,t3 \
  --hosts api.stripe.com \
  --methods GET,POST \
  --paths '/v1/charges/**' \
  --require-approval \
  --allow-approval-raw-read
```

### 4. Create a scoped agent profile

```bash
hasp profile add t3 \
  --dir ~/.local/share/hasp \
  --scopes shared,t3 \
  --rpm 60
```

Save the one-time `HASP_TOKEN` printed to stdout. Hasp stores only its SHA-256 hash.

### 5. Run the daemon and Web Console

```bash
haspd \
  --dir ~/.local/share/hasp \
  --socket /run/hasp/hasp.sock \
  --ui-listen 127.0.0.1:8443
```

`haspd` refuses non-loopback `--ui-listen` bindings unless `--unsafe-allow-non-loopback` is passed explicitly, and sets `prctl(PR_SET_DUMPABLE, 0)` on Linux to block memory inspection.

## MCP Setup (Local or Home-Hosted via Cloudflare Access)

`hasp mcp` exposes seven JSON-RPC 2.0 tools:

| Tool | Purpose |
|---|---|
| `hasp_list` | List visible secret handles, backends, scopes, and host/method/path rules (never values) |
| `hasp_http` | Perform HTTP calls with server-side `{{secret:NAME}}` substitution, policy enforcement, and output redaction |
| `hasp_exec` | Run an allowlisted binary on the `haspd` host (`--allow-commands`) with env-only injection and scrubbed stdout/stderr |
| `hasp_local_exec` | Run a local binary on the calling host (for example `sqlcmd`, `ssh`, `psql`) using secrets leased over HTTPS from `haspd`, with env vars, ephemeral `0600` RAM files (`{{file:NAME}}`), shell blocking, and client-side redaction |
| `hasp_get` | Raw secret read: blocked by default unless both opt in or one-time human approval (`--allow-approval-raw-read`) is granted |
| `hasp_request_secret` | Generate a single-use browser link (`/request/<token>`) so the operator can store a missing secret without pasting it in chat |
| `hasp_audit_summary` | Inspect hash-chain status, request totals, redactions, and anomaly flags |

### Blind local CLI execution from remote hosts (`hasp run`)

When an office PC or remote laptop needs to authenticate to a private database or SSH host without exposing credentials to an LLM or writing `.env` files to disk, enable `--allow-local-exec` on both the secret and the agent profile (plus optional `--allow-commands sqlcmd,ssh`):

```bash
# Inject SQL credentials as env vars into local sqlcmd (homelab haspd does not need office network access)
hasp run --secret sql_user,sql_pwd -- sqlcmd -S sql.office.local -Q "SELECT @@VERSION"

# Materialize an SSH private key as an ephemeral 0600 file in /dev/shm and shred it on exit
hasp run --file-secret homelab_ssh_key -- ssh -i "{{file:homelab_ssh_key}}" user@host docker ps
```

To connect from any remote laptop or server to a home-hosted `haspd` behind **Cloudflare Tunnel + Cloudflare Access**:

```json
{
  "mcpServers": {
    "hasp": {
      "command": "hasp",
      "args": ["mcp"],
      "env": {
        "HASP_URL": "https://hasp.example.com",
        "HASP_TOKEN": "${HASP_TOKEN_LAPTOP}",
        "HASP_CF_ACCESS_CLIENT_ID": "${CF_ACCESS_CLIENT_ID}",
        "HASP_CF_ACCESS_CLIENT_SECRET": "${CF_ACCESS_CLIENT_SECRET}"
      }
    }
  }
}
```

Full client configs for T3 Code, Hermes, Claude Code, Codex, SSH, and Cloudflare Access are in [`deploy/mcp-configs.md`](deploy/mcp-configs.md).

## Audit, Backup, Optional Telegram, and Killswitch

```bash
# Inspect and verify the vault-anchored SHA-256 audit log
hasp audit tail --dir ~/.local/share/hasp
hasp audit verify --dir ~/.local/share/hasp
hasp audit summary --dir ~/.local/share/hasp
hasp audit export --dir ~/.local/share/hasp --format csv --out audit.csv

# Portable encrypted backup (.hasp.enc: PBKDF2-SHA512 600k + AES-256-GCM)
hasp export --dir ~/.local/share/hasp --out backup.hasp.enc
hasp import --dir ~/.local/share/hasp --in backup.hasp.enc

# Optional Telegram approvals (disabled by default)
hasp telegram enable --chat-id 123456789 --dir ~/.local/share/hasp
hasp telegram disable --dir ~/.local/share/hasp

# Emergency killswitch: revoke every active agent token immediately
hasp revoke --all --dir ~/.local/share/hasp
```

## Security and Architecture Docs

- [`SECURITY.md`](SECURITY.md): cryptographic primitives, threat model, zero-disclosure guarantees, and vulnerability reporting
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md): IPC protocol, MCP tool schemas, hash-chained audit format, and web console security headers
- [`deploy/haspd.service`](deploy/haspd.service): hardened `systemd` unit running under a dedicated `hasp` system user

## License

MIT. See [`LICENSE`](LICENSE).
