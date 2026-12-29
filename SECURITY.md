# Security policy and specification

Hasp is a blind secret broker for AI coding agents. Its primary security goal is to let an agent perform authenticated HTTP calls and subprocess commands without receiving plaintext secrets in its prompt context, tool responses, or process arguments.

## Cryptographic specification

Hasp uses the .NET 10 Base Class Library (`System.Security.Cryptography`) with zero third-party cryptographic packages.

| Primitive | Algorithm and parameters | Purpose |
|---|---|---|
| Authenticated encryption | AES-256-GCM (256-bit key, 96-bit random nonce, 128-bit authentication tag) | Vault file (`vault.enc`) and portable encrypted exports (`.hasp.enc`) |
| Associated data (AAD) | Format version + purpose tag bound into GCM AAD | Prevents cross-context ciphertext substitution and format downgrade |
| Passphrase KDF | PBKDF2-HMAC-SHA512, 600,000 iterations, 32-byte random salt | Derives master keys in passphrase mode and encrypts `.hasp.enc` backups |
| Subkey derivation | HKDF-SHA256 | Derives independent subkeys for vault encryption, audit integrity, and export |
| Token storage | SHA-256 hash + constant-time comparison (`CryptographicOperations.FixedTimeEquals`) | Stores agent profile tokens without retaining plaintext tokens on disk |
| Audit chain | SHA-256 hash chain over `PrevHash` + canonical event JSON | Detects modification, deletion, insertion, or reordering in `audit.jsonl` |
| Memory hygiene | `CryptographicOperations.ZeroMemory` | Clears derived key material and transient plaintext buffers after use |

### Storage and file permissions

- `vault.enc`, `master.key`, `policy.json`, and `audit.jsonl` are written atomically using temporary files with POSIX mode `0600`, flushed to disk (`fsync`), and moved into place.
- The `haspd` Unix domain socket sets mode `0660` after binding and clears stale socket paths before listening.
- `hasp set` and `hasp rotate` read secret values from stdin or hidden TTY prompts so values never appear in shell history or process `argv`.

## Threat model

### Threats Hasp mitigates

1. **Prompt injection attempting secret exfiltration.** A malicious repository file or web response tricks an agent into sending an API token to an attacker endpoint. `hasp_http` enforces per-secret `allowed_hosts`, rejects embedded URL credentials, blocks non-HTTP(S) schemes, resolves DNS and blocks loopback, link-local, and cloud metadata IP ranges (`127.0.0.0/8`, `169.254.0.0/16`, `::1`, `fe80::/10`) unless explicitly allowlisted by literal IP, and disables HTTP auto-redirects so a `302` from an allowed host cannot carry secrets to a third-party domain.
2. **Accidental secret echo into LLM context.** APIs or CLI tools often echo request headers, tokens, or error payloads. `SecretRedactor` scrubs raw values, URL-encoded forms, Base64 encodings, and JSON-escaped forms of all active secrets (length >= 4) from HTTP responses, `stdout`, and `stderr` before returning output to the agent.
3. **Cross-agent lateral access.** Each agent runtime receives a distinct token (`hsp_<prefix>_<random>`). `PolicyEngine` maps the token server-side to an `AgentProfile` and intersects its scopes with each secret's scopes. An agent with `[shared, t3]` cannot list or invoke `[hermes]` secrets.
4. **Shell injection during secret execution.** `hasp_exec` invokes binaries directly via `ProcessStartInfo.ArgumentList` with `UseShellExecute = false`. Secrets enter only as child process environment variables and never in `argv`.
5. **Silent audit tampering.** Every broker decision appends a hash-chained record to `audit.jsonl`. `hasp audit verify` and `GET /api/audit/verify` recompute the full chain and report the exact sequence number if any line changed.
6. **Unauthorized local web access and CSRF.** `Hasp.Web` binds strictly to `127.0.0.1` unless `--unsafe-allow-non-loopback` is passed explicitly. Every `/api/*` route requires an admin bearer token and the custom `X-Hasp-Request: 1` header. Responses set `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`.

### Threats outside Hasp's boundary

- **Root compromise on the host running `haspd`.** A root user can read `/var/lib/hasp/master.key` or inspect `haspd` process memory. Run `haspd` under its dedicated `hasp` system user with the hardened systemd unit in `deploy/haspd.service`.
- **Intentional exfiltration inside an authorized `hasp_exec` binary.** If you grant a profile `AllowExec = true` and allow it to run arbitrary scripts (such as `sh -c` or `python -c`), a script could transform a secret into an encoding not covered by `SecretRedactor` (for example hex or reversed text) or open its own outbound socket. Restrict `AllowExec` to profiles that genuinely need CLI injection, and prefer `hasp_http` whenever an HTTP API exists.
- **Explicit raw reads.** Enabling `AllowRawRead` on both a secret and a profile deliberately reveals the plaintext value through `hasp_get`. Both flags default to `false`.

## Zero-disclosure guarantees

- `GET /api/secrets`, `hasp list`, and `hasp_list` return `SecretMetadata` only. Secret values are not serialized into metadata structs or API responses.
- Default exports (`hasp export --format json` or UI metadata export) omit secret values. Plaintext value export requires explicit `--include-values` on the CLI. Portable encrypted backups (`.hasp.enc`) require a passphrase and never write plaintext to disk.
- Agent profile tokens are printed once at creation time. Only `TokenHashSha256` and a short `TokenPrefix` are persisted.

## Reporting a vulnerability

Do not open a public GitHub issue for security vulnerabilities.

Send a private report using GitHub Security Advisories for this repository, or email `security@example.internal` (replace with your maintainer contact before publishing a fork) with:

1. A description of the vulnerability and affected component (`Hasp.Core`, `Hasp.Daemon`, `Hasp.Cli`, or `Hasp.Web`).
2. Steps to reproduce or a minimal proof of concept.
3. Any suggested mitigation or patch.

Maintainers will acknowledge reports within 72 hours and coordinate a fix before public disclosure.
