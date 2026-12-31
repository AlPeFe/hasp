<p align="left">
  <img src="src/Hasp.Web/wwwroot/logo.svg" alt="Hasp mark" width="40" height="40" />
</p>

# Hasp

**Blind secret broker for AI agents. Use secrets without seeing them.**

AI coding agents need API keys, registry tokens, and service credentials to test endpoints, open pull requests, and run deployment commands. Handing those tokens directly to an agent via `.env` files or environment dumps puts plaintext secrets inside the model context window and exposes them to prompt injection.

Hasp keeps encrypted credentials inside a local daemon (`haspd`) — or links items directly from **Bitwarden Free / Vaultwarden** via `bw` without duplicating passwords — and exposes a scoped MCP interface (`hasp mcp`) over local Unix sockets or remote HTTPS (for example behind **Cloudflare Tunnel + Cloudflare Access**). Agents reference secrets by handle (`{{secret:github_token}}` or env injection). Hasp enforces per-agent scopes, per-secret `allowed_hosts`, HTTP `allowed_methods` and `allowed_paths`, optional human approvals (for both blind use and one-time break-glass raw reads, with toggleable Telegram alerts), strips HTTP redirects, scrubs raw/URL/Base64/JSON-escaped leaks from outputs, and writes every action into a hash-chained audit log anchored inside `vault.enc`.

## How Hasp compares

| Capability | Hasp | SOPS | Bitwarden Secrets (`bws`) | Keyward | Infisical |
|---|---|---|---|---|---|
| Primary model | Blind broker for AI agents | Encrypted files in Git | Cloud secret vault CLI | Local secret proxy | Full secrets platform |
| Agent never sees plaintext | Yes (default) | No | No | Yes | Partial (CLI injects env) |
| Native MCP stdio server | Built in (`hasp mcp`) | No | No | Yes | External / plugin |
| Per-secret `allowed_hosts` + SSRF check | Built in, redirects blocked | No | No | Host rules | No |
| Multi-encoding output redaction | Raw, URL, Base64, JSON-escaped | No | No | Basic | No |
| Tamper-evident hash-chained audit | Built in (`audit.jsonl`) | No | Cloud logs | Logs | Cloud / DB logs |
| Encrypted portable backup (`.hasp.enc`) | Built in (PBKDF2-SHA512 + AES-GCM) | Native files | Export | No | Platform backup |
| Runtime dependencies | .NET 10 BCL only (0 third-party NuGet in Core) | Go + KMS/age | Cloud SaaS | Local runtime | Postgres + Redis + Node |

## Requirements

- .NET 10 SDK (`net10.0`)
- Linux or macOS (hardened `systemd` unit included in [`deploy/haspd.service`](deploy/haspd.service))

## Quickstart

Build the solution:

```bash
dotnet build Hasp.sln -c Release
```

Initialize a vault directory (creates `vault.enc`, `master.key` at mode `0600`, and `policy.json`):

```bash
hasp init --dir ~/.local/share/hasp
```

Store a local secret in `vault.enc` without putting its value in shell history or `argv`:

```bash
printf '%s' 'ghp_example_secret_value' | hasp set github_token \
  --dir ~/.local/share/hasp \
  --scopes shared,t3 \
  --hosts api.github.com \
  --methods GET,POST \
  --paths /repos/myorg/** \
  --desc "GitHub API token for issue and PR automation"
```

Or link an existing item directly from **Bitwarden Free / Vaultwarden** (`bw` CLI) without copying its password into `vault.enc`:

```bash
# Unlock Bitwarden once and store encrypted BW_SESSION in vault.enc (or pass BW_SESSION env)
bw unlock --raw | hasp bitwarden session --dir ~/.local/share/hasp

hasp set stripe_key \
  --dir ~/.local/share/hasp \
  --backend bitwarden \
  --bw-ref "bw://Stripe API/fields.API_KEY" \
  --scopes shared,t3 \
  --hosts api.stripe.com \
  --methods GET,POST \
  --require-approval \
  --allow-approval-raw-read
```

Create an agent profile and save the one-time token printed to stdout:

```bash
hasp profile add t3 \
  --dir ~/.local/share/hasp \
  --scopes shared,t3 \
  --allow-exec \
  --rpm 60
```

Start the broker daemon with the loopback admin web console:

```bash
haspd \
  --dir ~/.local/share/hasp \
  --socket /run/hasp/hasp.sock \
  --ui-listen 127.0.0.1:8443
```

`haspd` refuses any non-loopback `--ui-listen` address unless `--unsafe-allow-non-loopback` is passed explicitly.

## MCP setup for AI agents

Hasp includes a native MCP JSON-RPC 2.0 server (`hasp mcp`) that authenticates via `HASP_TOKEN` (over local Unix socket OR remote HTTPS via `HASP_URL` + optional Cloudflare Access Service Token) and exposes six tools:

- `hasp_list`: inspect visible secret handles, backend (`Local`/`Bitwarden`), scopes, and host/method/path rules (never values).
- `hasp_http`: perform an HTTP call with server-side `{{secret:NAME}}` substitution, `allowed_hosts` + `allowed_methods` + `allowed_paths` validation, optional human approval (`ask`), no auto-redirects, and response scrubbing.
- `hasp_exec`: execute an allowlisted binary via `ArgumentList` (no shell interpolation) with allowed secrets injected as child env vars and scrubbed stdout/stderr.
- `hasp_get`: raw secret read, denied by default unless both the agent profile and secret enable `allowRawRead`, OR the secret enables one-time human-approved break-glass reads (`--allow-approval-raw-read`).
- `hasp_request_secret`: generate a one-time browser URL (`/request/<token>`, 10-minute TTL) so the human can store a missing secret in `vault.enc` or link Bitwarden without ever pasting the secret into chat.
- `hasp_audit_summary`: inspect recent audit activity, redaction counts, and anomaly flags.

Optional Telegram notifications (with Approve/Deny buttons) are **off by default** and can be toggled on/off at any time in the Web UI (`Settings`) or via `hasp telegram enable|disable`.

Ready-to-use configuration snippets for T3 Code, Hermes, Claude Code, Codex, and **remote Cloudflare Tunnel + Cloudflare Access** live in [`deploy/mcp-configs.md`](deploy/mcp-configs.md).

## Agentic audit log

Every broker request is appended to `audit.jsonl` with a SHA-256 hash chain linking each sequence number to the previous entry.

```bash
# Tail recent agent activity
hasp audit tail --dir ~/.local/share/hasp

# Verify hash chain integrity (exits non-zero if any line was modified or deleted)
hasp audit verify --dir ~/.local/share/hasp

# Per-agent summary with anomaly flags (host-exfil denials, scope-probe bursts)
hasp audit summary --dir ~/.local/share/hasp

# Export audit log to JSON or formula-safe CSV
hasp audit export --dir ~/.local/share/hasp --format csv --out audit-export.csv
```

## Portable backup and export

Create a passphrase-encrypted `.hasp.enc` bundle (PBKDF2-HMAC-SHA512 600,000 iterations + AES-256-GCM):

```bash
hasp export --dir ~/.local/share/hasp --out backup.hasp.enc
```

Import an encrypted bundle into a new machine or vault:

```bash
hasp import --dir ~/.local/share/hasp --in backup.hasp.enc
```

Metadata-only JSON export is safe by default. Plaintext secret export requires explicit `--include-values`:

```bash
hasp export --dir ~/.local/share/hasp --format json --out metadata.json
```

## Threat model summary

- **Encryption at rest:** `vault.enc` uses AES-256-GCM with 96-bit random nonces, AAD format binding, and HKDF-SHA256 subkeys.
- **Exfiltration defense:** `hasp_http` checks `allowed_hosts`, rejects embedded credentials and private/link-local/metadata DNS targets (`127.0.0.0/8`, `169.254.0.0/16`, `::1`, `fe80::/10`), and disables HTTP redirects.
- **Leak scrubbing:** responses, `stdout`, and `stderr` are scanned for raw, URL-encoded, Base64, and JSON-escaped forms of active secrets before returning to the agent.
- **Hardened service deployment:** see [`deploy/haspd.service`](deploy/haspd.service), [`SECURITY.md`](SECURITY.md), and [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full specification.

## License

MIT. See [`LICENSE`](LICENSE).
