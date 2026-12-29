# MCP client configuration

`hasp mcp` exposes Hasp over standard input and output using MCP JSON-RPC 2.0 (`protocolVersion: "2024-11-05"`). Each AI agent gets its own profile token (`HASP_TOKEN`), so the daemon resolves allowed scopes, host rules, and rate limits server-side. The agent never selects its own profile.

Before configuring a client, create a scoped profile and capture its one-time token:

```bash
hasp profile add t3 --scopes shared,t3 --allow-exec --rpm 60
hasp profile add hermes --scopes shared,hermes --rpm 30
hasp profile add claude --scopes shared,claude --rpm 60
hasp profile add codex --scopes shared,codex --allow-exec --rpm 60
```

## T3 Code

Add Hasp to your T3 Code MCP server configuration (`mcp.json` or workspace settings). Pass the profile token through the environment rather than command arguments.

```json
{
  "mcpServers": {
    "hasp": {
      "command": "hasp",
      "args": ["mcp", "--socket", "/run/hasp/hasp.sock"],
      "env": {
        "HASP_TOKEN": "${HASP_TOKEN_T3}"
      }
    }
  }
}
```

If you run `hasp` directly against a local vault directory without `haspd`, replace `--socket /run/hasp/hasp.sock` with `--dir /var/lib/hasp`.

## Hermes

Configure Hermes to spawn `hasp mcp` over stdio with a dedicated `hermes` profile token:

```yaml
mcp_servers:
  hasp:
    transport: stdio
    command: hasp
    args:
      - mcp
      - --socket
      - /run/hasp/hasp.sock
    env:
      HASP_TOKEN: "${HASP_TOKEN_HERMES}"
```

For remote homelab access over SSH without exposing `haspd` on the LAN, wrap the stdio transport over an SSH command to your host (for example `homelab.example.internal`):

```yaml
mcp_servers:
  hasp:
    transport: stdio
    command: ssh
    args:
      - -o
      - BatchMode=yes
      - hasp-client@homelab.example.internal
      - hasp
      - mcp
      - --socket
      - /run/hasp/hasp.sock
    env:
      HASP_TOKEN: "${HASP_TOKEN_HERMES}"
```

Ensure `SendEnv HASP_TOKEN` is permitted on the SSH client and `AcceptEnv HASP_TOKEN` is enabled on the remote `sshd_config`, or load the token from a `0600` file inside a forced SSH command wrapper.

## Claude Code

Register the MCP server with the Claude Code CLI or in `.mcp.json`:

```json
{
  "mcpServers": {
    "hasp": {
      "type": "stdio",
      "command": "hasp",
      "args": ["mcp", "--socket", "/run/hasp/hasp.sock"],
      "env": {
        "HASP_TOKEN": "${HASP_TOKEN_CLAUDE}"
      }
    }
  }
}
```

Or register it at user scope from the terminal:

```bash
claude mcp add hasp \
  -e HASP_TOKEN="$HASP_TOKEN_CLAUDE" \
  -- hasp mcp --socket /run/hasp/hasp.sock
```

## Codex

Add an MCP server block to `~/.codex/config.toml`:

```toml
[mcp_servers.hasp]
command = "hasp"
args = ["mcp", "--socket", "/run/hasp/hasp.sock"]

[mcp_servers.hasp.env]
HASP_TOKEN = "hsp_codex_replace_with_token"
```

Keep `~/.codex/config.toml` at mode `0600` if you store the token inline, or inject `HASP_TOKEN` from your shell environment when launching Codex.

## Available MCP tools

| Tool | Purpose | Secret exposure |
|---|---|---|
| `hasp_list` | List secret handles, scopes, and allowed hosts visible to the profile | None (metadata only) |
| `hasp_http` | Execute an HTTP request replacing `{{secret:NAME}}` placeholders server-side | Redacted in response headers and body |
| `hasp_exec` | Run a command with allowed secrets injected into process env vars only | Redacted in stdout and stderr |
| `hasp_get` | Read a raw secret value (denied by default unless both profile and secret opt in) | Explicit opt-in only |
| `hasp_audit_summary` | Return recent audit counts, redactions, and anomaly flags for the caller profile | None |
