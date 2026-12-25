# Ravn MCP Server

The Ravn MCP server (`ravn-mcp`) is a supported [Model Context
Protocol](https://modelcontextprotocol.io) bridge to the Ravn control plane. It
lets MCP-aware AI clients — Claude Code, Claude Desktop, and any other MCP host —
inspect your fleet (agents, events, topology, and remediation proposals) through
a small, audited tool surface.

It speaks JSON-RPC 2.0 over **stdio** by default, or over **Streamable HTTP**
with `--listen` (see [Setup: HTTP](#setup-http)), reuses the shared `ravn-core` types, and
calls the same HTTP API the portal uses. It is built from the Nix flake as the
`ravn-mcp` binary and the `ravn-mcp-image` OCI image. No release has been tagged
yet, and the release workflow does not build `ravn-mcp` (no issue yet).

> **It replaces the old prototypes.** Earlier `scripts/ravn-mcp.js` and
> `scripts/ravn_mcp_server.py` were throwaway experiments. They are gone; this
> crate (`crates/ravn-mcp`) is the one supported implementation.

---

## Doctrine: read-only by default

This is the central design rule, and it mirrors Ravn's broader remediation
doctrine (deterministic detection, human- or policy-approved actions, no LLM in
the action path):

- **Read-only by default.** Out of the box, the server exposes only tools that
  observe. It cannot change anything.
- **Mutations are opt-in and gated.** The two mutating tools are exposed *only*
  when you start the server with `--allow-mutations` **and** an admin-scoped
  token.
- **Never auto-executes.** Even with mutations enabled, a tool call only does
  what a human clicking a button in the portal would do: it asks the control
  plane to sign and enqueue a command for the agent to pull. The MCP server
  never executes a remediation itself, and there is no auto-approve path.

---

## Tools

### Read-only (always available)

| Tool | What it does |
| --- | --- |
| `list_agents` | All registered agents with status (`online`/`stale`/`offline`), host, labels, and last-seen time. Returns `{"agents": [...]}`. |
| `list_recent_events` | Deterministic detection events, newest first. Optional `limit` (1–500, default 50); optional filters `host`, `severity` (one or a comma list), `source`, `since` and `until` (RFC 3339) and `q` (text in the title or host; pass `since` with it). For older events pass `before_at` and `before_id`, the `occurred_at` and `id` of the last event of the previous page. Returns `{"events": [...]}`. |
| `get_event` | A single event by `id` (UUID), including payload and any LLM explanation. |
| `get_topology` | The fleet shaped for the topology diagram, optionally grouped by a label key (`group_by`, e.g. `env`). |
| `list_remediation_proposals` | Remediation records, newest first, by default only those awaiting a decision (`pending_only`, default `true`). Optional `limit` (1–500, default 100) and `before` (proposal ID cursor). Read-only — does **not** approve or reject. Returns `{"proposals": [...]}`. |
| `preview_remediation` | The exact steps, preconditions, verify check and rollback that approving proposal `id` would sign. Errors when the template changed since the proposal. Read-only — signs and runs nothing. Returns `{"preview": {...}}`; the resolved values carry event-derived text and come back marked untrusted. |
| `get_system_health` | The control plane's `/api/system/health` counters: kill switch active, inference configured, circuit-breaker trips, remediation outcomes by status, inference timeouts and command-channel errors since startup. No arguments. |
| `list_silences` | Operator silences and maintenance windows: active, scheduled and ended in the last 7 days. Returns `{"silences": [...]}`; each `reason` comes back marked untrusted. Events carry `silenced_by` when a silence quieted them. |

### Mutating (gated behind `--allow-mutations` + an admin or operator credential)

| Tool | What it does |
| --- | --- |
| `approve_remediation` | Approve a **pending** proposal by `id` with `confirm` (`{"action": "...", "host": "..."}`) matching the pending proposal: the control plane signs and enqueues the command, attributed to the supplied token. A proposal older than the control plane's limit (`RAVN_PROPOSAL_TTL_SECS`) is refused as expired. With `RAVN_SECOND_APPROVER_TIER` set (#245), a proposal at or above that tier needs two named OIDC users: a static token is refused (403), and a user's first approval queues nothing (relayed as `approved: false`). |
| `reject_remediation` | Reject a pending proposal by `id`. Records the rejection in the audit trail; no command is issued. |

Each tool carries honest MCP annotations (`readOnlyHint`, `destructiveHint`,
…) so clients can warn before invoking a state-changing tool.

---

## Configuration

The server is configured by flags or environment variables (a flag wins over its
env var, which wins over the default):

| Flag | Env var | Default | Meaning |
| --- | --- | --- | --- |
| `--url URL` | `RAVN_MCP_URL` | `http://127.0.0.1:8080` | Control-plane base URL. |
| `--token-file PATH` | `RAVN_MCP_TOKEN` | *(none)* | Bearer token for the control plane (`--token-file` reads and trims a file; `--token` was removed so tokens never appear in the process list). A viewer token is enough for the read tools; mutations need an admin token or an OIDC operator's token. |
| `--allow-mutations` | `RAVN_MCP_ALLOW_MUTATIONS` | off | Expose the approve/reject tools. Requires an admin or operator credential. |
| `--listen ADDR` | `RAVN_MCP_LISTEN` | *(stdio)* | Serve Streamable HTTP at `/mcp` instead of stdio. `ADDR` is `ip:port` (an IP address; host names such as `localhost` are refused), or a bare port meaning `127.0.0.1:<port>`. |
| `--http-tokens-file PATH` | `RAVN_MCP_HTTP_TOKENS_FILE` | *(none)* | The callers' tokens (see [Setup: HTTP](#setup-http)). Required with `--listen`. Unrelated to `--token-file`. |
| `--allowed-hosts LIST` | `RAVN_MCP_ALLOWED_HOSTS` | `localhost,127.0.0.1,::1` | Comma list of accepted `Host` names; other hosts get 403. Required when `ADDR` is not loopback. |
| `--allowed-origins LIST` | `RAVN_MCP_ALLOWED_ORIGINS` | *(none)* | Comma list of browser origins, each `scheme://host:port`. A request carrying any other `Origin` gets 403. |
| *(n/a)* | `RAVN_MCP_LOG` / `RUST_LOG` | `warn`; `info,rmcp=warn` with `--listen` | Tracing filter. Logs go to **stderr** so stdout stays clean for the protocol; over HTTP the default shows the audit lines. |

The bearer token maps to a role on the control plane via `RAVN_ADMIN_TOKEN` /
`RAVN_VIEWER_TOKEN` (or your portal OIDC groups). Safe (read) methods need a
viewer; approve and reject need an operator or admin (#245); other mutating
methods need admin. If the control plane has auth disabled, no
token is required.

---

## Setup: Claude Code

Register the server with the `claude mcp add` command (stdio, the default
transport; for HTTP see [Setup: HTTP](#setup-http)):

```bash
# Read-only (recommended default)
claude mcp add ravn \
  --env RAVN_MCP_URL=https://ravn.internal.example.com \
  --env RAVN_MCP_TOKEN=$RAVN_VIEWER_TOKEN \
  -- ravn-mcp
```

Or add it by hand to your MCP client config (`.mcp.json` at the project root for
Claude Code, or the global Claude Code / Claude Desktop config). A read-only
entry:

```json
{
  "mcpServers": {
    "ravn": {
      "command": "ravn-mcp",
      "args": [],
      "env": {
        "RAVN_MCP_URL": "https://ravn.internal.example.com",
        "RAVN_MCP_TOKEN": "<viewer-token>"
      }
    }
  }
}
```

To enable the gated mutating tools, add `--allow-mutations` and use an **admin**
token. Do this deliberately — it lets the assistant approve/reject remediations:

```json
{
  "mcpServers": {
    "ravn": {
      "command": "ravn-mcp",
      "args": ["--allow-mutations"],
      "env": {
        "RAVN_MCP_URL": "https://ravn.internal.example.com",
        "RAVN_MCP_TOKEN": "<admin-token>"
      }
    }
  }
}
```

If `ravn-mcp` is not on your `PATH`, use an absolute path for `command`, run it
from the flake (`nix run github:olafkfreund/ravn-agents#ravn-mcp -- --url …`), or
point at the container image entrypoint.

---

## Setup: other MCP clients

Any MCP host that launches a stdio server works the same way (hosts that
connect to a URL use [Setup: HTTP](#setup-http)): run `ravn-mcp` as
the server command, pass configuration through the environment, and let the host
drive the protocol. The server speaks MCP `2026-07-28` (stateless,
`server/discover`) and still serves the `initialize` handshake of `2025-11-25`
and earlier, answering with the version the client asked for.

You can sanity-check it by hand:

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"probe","version":"0"}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' \
  | ravn-mcp --url http://127.0.0.1:8080
```

You should see an `initialize` result followed by a `tools/list` result listing
the eight read-only tools.

---

## Setup: HTTP

With `--listen`, `ravn-mcp` serves MCP over Streamable HTTP at `/mcp`,
stateless (a fresh handler per request, JSON responses), for `2026-07-28`
clients and `2025-11-25` clients that send `initialize`. Every request needs a
bearer token from the tokens file, one caller per line:

```text
# NAME     SCOPE   TOKEN
laptop     read    <64 hex>
oncall     mutate  <64 hex>
```

- `read` sees and calls only the read tools. `mutate` also gets approve and
  reject, but only when the server runs with `--allow-mutations`; without it a
  `mutate` token acts as `read` (one startup warning says so).
- Tokens need at least 32 characters; names and tokens must be unique. Blank
  lines and lines starting with `#` are skipped. A bad line stops startup with
  its line number, never its content.

```bash
(umask 077; printf 'laptop read %s\n' "$(openssl rand -hex 32)" > /etc/ravn/mcp-tokens)
ravn-mcp --listen 8781 --http-tokens-file /etc/ravn/mcp-tokens \
  --url https://ravn.internal.example.com --token-file /etc/ravn/viewer-token

TOKEN=$(awk '$1 == "laptop" { print $3 }' /etc/ravn/mcp-tokens)
claude mcp add --transport http ravn http://127.0.0.1:8781/mcp \
  --header "Authorization: Bearer $TOKEN"
```

A bare port binds loopback. For remote use, put a TLS reverse proxy in front
(the listener is plain HTTP) and name the host it forwards:
`--listen 0.0.0.0:8781 --allowed-hosts mcp.example.com`. `ravn-mcp` refuses a
non-loopback address without `--allowed-hosts` and logs a warning about TLS.
Browser-based clients also need `--allowed-origins https://app.example.com:443`;
without it any request carrying an `Origin` header gets 403.

Each request logs an auth line at info or warn on stderr (an allowed approve
or reject adds a second), naming the token, never its value:

- `mcp http auth ok token=<name> scope=<Read|Mutate> peer=<addr>`
- `mcp http auth refused peer=<addr> reason=<missing|invalid>` (401 with
  `WWW-Authenticate: Bearer`)
- `mcp http origin refused peer=<addr>` (403)
- `mcp mutating call token=<name> tool=<tool> id=<proposal>` before an approve
  or reject goes to the control plane.

---

## Running from the flake

The binary ships with the Nix flake and as an OCI image:

```bash
# Run the binary from the flake
nix run github:olafkfreund/ravn-agents#ravn-mcp -- --url http://127.0.0.1:8080

# Or load the container image
docker load < $(nix build github:olafkfreund/ravn-agents#ravn-mcp-image --print-out-paths)
```

The image has no exposed port and defaults to stdio, so the client attaches to
the container's stdin/stdout. For HTTP, pass `--listen 0.0.0.0:PORT`,
`--allowed-hosts`, a mounted tokens file, and publish the port.

---

## Security notes

- **Prefer read-only.** Leave mutations off unless an assistant genuinely needs
  to drive approvals, and scope the token to exactly the role you intend.
- **Tokens are credentials.** Treat `RAVN_MCP_TOKEN` like any other secret;
  prefer your client's secret-injection over inlining it in committed config.
- **HTTP scopes.** A `read` token never mutates; a `mutate` token mutates only
  when the server also runs with `--allow-mutations`. Keep the tokens file
  `chmod 600`; `ravn-mcp` does not check its mode.
- **HTTP audit.** `mcp http auth ok`, `mcp http auth refused` and `mcp mutating
  call` are logged on stderr. The control plane sees `ravn-mcp`'s own token
  (`--token-file`) for every HTTP caller, so the caller's name is only in
  `ravn-mcp`'s log. There is no throttle on failed authentication.
- **No shell, no arbitrary actions.** The tool surface is fixed at compile time.
  There is no generic "run this" tool, by design — the only state changes
  possible are approve/reject of pre-authored, deterministic remediation
  proposals, and only when explicitly enabled.
- **Relayed text is untrusted.** In read results, text from monitored hosts (event
  titles, payloads, explanations, proposal parameters and rationales, action
  output) is wrapped in `<<untrusted>>…<</untrusted>>`, and the server
  instructions tell the model it is data. Every relayed string is capped at 1000
  characters and every list under those keys at 50 entries, both marked
  `…[truncated]`; host names, labels and ids are capped but not wrapped.
- **This lowers the risk of prompt injection; it does not remove it.** A model
  that obeys injected text can read the action and host from
  `list_remediation_proposals` and echo them in `confirm`. What `confirm` buys is
  that a wrong or invented id approves nothing, and your client's permission
  prompt shows the action and host (`params`, such as the unit name, are not
  echoed). The controls remain the human at that prompt, the read-only default
  and the actuator's own checks.
