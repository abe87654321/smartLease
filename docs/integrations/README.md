# Agent client integrations — opencode & Claude Code

smartLease exposes one MCP server, `compute-lease` (DESIGN §10.2), with
25 tools and 5 resources. opencode and Claude Code both connect to the same
`bin/mcp` binary (stdio or streamable HTTP), which wraps the shared signed
client and credential store used by `butler`. There is no separate OAuth
flow for the control-plane API, and **MCP never exposes an approval tool**:
human approvals happen only on the phone via `/confirm/{id}`.

Files in this directory:

| File | Client | Transport |
|---|---|---|
| [`opencode.json`](opencode.json) | opencode V2 | local stdio |
| [`opencode.http.json`](opencode.http.json) | opencode V2 | remote streamable HTTP (loopback) |
| [`claude-code.mcp.json`](claude-code.mcp.json) | Claude Code | local stdio |
| [`claude-code.http.mcp.json`](claude-code.http.mcp.json) | Claude Code | streamable HTTP (loopback) |

## Prerequisites

1. Build the binaries and start the API (`cmd/api`):

   ```bash
   go build -o bin/api ./cmd/api
   go build -o bin/butler ./cmd/butler
   go build -o bin/mcp ./cmd/mcp
   ```

2. Bind an agent once through the CLI. The MCP server reuses this credential
   store, so login is not repeated in the MCP client:

   ```bash
   export BUTLER_API_URL='http://localhost:8080'
   ./bin/butler auth login --name "my-agent"
   ./bin/butler whoami
   ```

   `butler auth login` prints a pending JSON line with `user_code`,
   `verification_uri` and QR data; approve it on the phone with the passkey
   `/link` page.

3. Run the CLI, the MCP server and the MCP client as the same OS user with the
   same config environment. The default store is the OS keychain; if you set
   `XDG_CONFIG_HOME`, `BUTLER_KEYCHAIN` or `BUTLER_API_URL` for `butler`, pass
   the same variables to the MCP process (opencode: `"environment"`; Claude
   Code: `"env"`). On Windows use `bin\mcp.exe` (and `bin\api.exe`,
   `bin\butler.exe`) with an absolute path such as
   `C:\\path\\to\\smartLease\\bin\\mcp.exe`.

## Transport choice

| Transport | When | Notes |
|---|---|---|
| **stdio** (default) | Recommended for local clients | The client spawns `bin/mcp`; no port or token. `--api` (or `BUTLER_API_URL`) points at the control-plane API. |
| **streamable HTTP** | One shared local MCP process | Loopback only (`127.0.0.1:8765` by default). Requires `Authorization: Bearer <token>` on every request. |

MCP server flags and environment:

- `--transport stdio|http` or `MCP_TRANSPORT` (default `stdio`)
- `--addr 127.0.0.1:8765` or `MCP_HTTP_ADDR` / `MCP_ADDR` (loopback only)
- `--api http://localhost:8080` or `BUTLER_API_URL` / `MCP_API_URL`
  (default `http://localhost:8080`)

### Streamable HTTP token

Start the local HTTP server once; on first run it generates a random bearer
token next to the credentials at `<config-dir>/butler/mcp-http-token`
(0600 / user-only ACL). The endpoint is the URL root; there is no `/mcp` path.

```bash
./bin/mcp --transport http --addr 127.0.0.1:8765 --api http://localhost:8080
```

Read the token into the `MCP_API_KEY` environment variable of the client:

```bash
# Linux
export MCP_API_KEY="$(cat "${XDG_CONFIG_HOME:-$HOME/.config}/butler/mcp-http-token")"

# macOS
export MCP_API_KEY="$(cat "$HOME/Library/Application Support/butler/mcp-http-token")"

# Windows PowerShell
$env:MCP_API_KEY = (Get-Content "$env:APPDATA\butler\mcp-http-token" -Raw).Trim()
```

The token is only a local transport credential (not the agent's `qla_`/`qlr_`
token). Never commit it or paste it into a config file; both HTTP examples
reference the environment variable instead. The server refuses non-loopback
listen addresses, rejects non-loopback `Host` headers and cross-origin
browser requests, and returns `401` for missing or wrong bearer tokens. The
transport is stateless JSON.

## opencode (V2 config)

Copy [`opencode.json`](opencode.json) to a project as `opencode.json` (or
`.opencode/opencode.json`), replacing the absolute `mcp` binary path and API
URL. V2 uses `mcp.servers`; server names are not placed directly under `mcp`.
`"protocol": "legacy"` skips V2's 2026-07-28 protocol probe because the
current Go MCP SDK speaks protocol revisions up to 2025-11-25.

Or add the stdio server with the CLI:

```bash
opencode mcp add compute-lease -- /absolute/path/to/smartLease/bin/mcp --api http://localhost:8080
opencode mcp list
```

For HTTP, start the server and export `MCP_API_KEY` as above, then copy
[`opencode.http.json`](opencode.http.json) into your opencode config. Check
connection state with `opencode mcp list` or `/mcps`; config changes reload
live.

## Claude Code

Copy [`claude-code.mcp.json`](claude-code.mcp.json) to `.mcp.json` in the
project root (project scope), or add the stdio server with the CLI:

```bash
claude mcp add --transport stdio compute-lease -- /absolute/path/to/smartLease/bin/mcp --api http://localhost:8080
claude mcp list
```

A project-scoped `.mcp.json` must be approved in the Claude Code trust prompt
when you start `claude` in that project. For HTTP, start the HTTP server and
export `MCP_API_KEY` in the shell that starts Claude Code, then copy
[`claude-code.http.mcp.json`](claude-code.http.mcp.json) to `.mcp.json` (or
run `claude mcp add --transport http compute-lease http://127.0.0.1:8765
--header "Authorization: Bearer $MCP_API_KEY"`). Check with `claude mcp list`
or `/mcp` inside Claude Code.

## What the agent gets

- **Tools (25):** `lease.search`, `lease.quote`, `lease.create`, `lease.get`,
  `lease.list`, `lease.renew`, `lease.cancel`, `deploy.trigger`,
  `deploy.status`, `endpoint.get`, `endpoint.key_create`,
  `endpoint.key_revoke`, `wallet.get`, `wallet.topup_quote`, `policy.get`,
  `policy.propose`, `reports.summary`, `reports.query`, `events.poll`,
  `audit.export`, `market.board`, `market.changes`, `route.get`,
  `route.history`, `route.set`.
- **Resources (5):** `catalog://models`, `catalog://machines`,
  `policy://current`, `report://summary`, and template
  `contract://{lease_id}`.
- **No approval surface:** there is no approval tool. `policy.propose` and
  over-cap lease actions return a normal JSON result containing
  `pending_confirmation`, `confirmation_id`, QR data and `verification_uri`;
  the human approves on the phone via `/confirm/{id}` and the agent retries
  with the `confirmation_id` (and `human_token` where required).
- `wallet.topup_quote` is read-only (`requires_human_approval: true`). Write
  tool descriptions warn agents not to blind-retry, because each call uses a
  fresh per-agent `Idempotency-Key`.
- Tool results and errors are JSON (errors use the API `ErrorResponse`
  envelope).

## Manual check

Run this checklist for each client (stdio and HTTP):

1. `./bin/butler whoami` succeeds and shows the bound agent.
2. The client lists `compute-lease` as connected and exposes the 25 tools and
   5 resources above; no `approve`/`approval` tool is present.
3. Read calls work: `catalog://models` or `lease.search` / `lease.quote`, and
   `wallet.get` / `report://summary` return wallet-scoped data.
4. `policy.get` returns the current policy; `policy.propose` returns a
   `pending_confirmation` with a verification URI, and no tool can approve it.
5. Write calls use a fresh `Idempotency-Key`; a pending confirmation is a
   normal result, not an error.
6. HTTP only: a request without `Authorization` returns `401`; with the bearer
   token it connects; starting with `--addr 0.0.0.0:8765` is refused.
7. Stop any HTTP server you started; confirm no token value was written into
   config files, repository files or shell history.
