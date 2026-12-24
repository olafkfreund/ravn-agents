---
status: approved
issue: 182
intent: intent/2026-12-24-182-mcp-modernize.md
---

# Spec: ravn-mcp modernisation and hardening

## Design

### D1. Quick fixes first

- `truncate` (`client.rs:169-175`) backs `max` off to a char boundary with
  `is_char_boundary`.
- `Client::builder()` (`client.rs:34-37`) gets `connect_timeout(5s)` and
  `timeout(30s)`. Constants, no flags.
- Annotations (`tools.rs:36-57`): `openWorldHint: false` on every tool (the
  only domain is the control plane); `destructiveHint: true` for
  `approve_remediation`, `false` for reject.

### D2. Official SDK

`rmcp = { version = "=3.17.0", default-features = false, features = ["server", "transport-io"] }`.

Checked against the crate source on 2026-12-24: 3.17.0 is the newest release,
`ProtocolVersion::LATEST` is `2026-07-28`, `initialize` is still served for
`2025-11-25` and older with the client's requested version echoed, `resultType`
is stripped for those peers, `server/discover` and `-32022` are built in.
MSRV 1.88.

**Deviation from the recommendation:** no `macros` feature and no direct
`schemars` dependency. The server implements `rmcp::ServerHandler` by hand
(`get_info`, `list_tools`, `call_tool`). That keeps the tool names, JSON
schemas and tool bodies as they are; macros would mean rewriting each tool
around derived argument structs. (`server` pulls schemars in anyway.)

`protocol.rs` is deleted. `client.rs`, `config.rs` and the tool bodies stay.

**Error codes.** Fixed by the migration, not patched first: both wrong codes
are emitted by code this step deletes or replaces (`tools.rs:224`,
`server.rs:109-133`). Unknown tool returns `-32602` from `call_tool`; rmcp
answers valid non-JSON-RPC JSON with `-32600`. rmcp deliberately sends nothing
for a line that is not JSON at all (its issue #938), where the old loop sent
`-32700`; accepted. A gated tool called in read-only mode stays an `isError`
result with its explanation.

### D3. Structured output

Each tool declares an `outputSchema` with root `type: object`, and success
results use `CallToolResult::structured`, so the text block is the same JSON.
Older protocol versions require an object, so the three array results are
wrapped: `{"agents": [...]}`, `{"events": [...]}`, `{"proposals": [...]}`
(every proposals path, including the fallback that relays an unparsed list).
`get_event`, `get_topology`, approve and reject already return objects.
Schemas name only the top-level keys; the control plane's JSON is still relayed.

### D4. Untrusted text

One recursive function in `tools.rs`, applied to every read result before it
is returned:

- every string and object key has `<<` replaced by `< <`, repeated until no
  `<<` remains (one pass leaves `<<` behind in `<<<`), so relayed text cannot
  forge a marker, and is then capped at 1000 chars with `…[truncated]`;
- every string under `title`, `payload`, `explanation`, `category_hints`,
  `params`, `rationale`, `detail` or `observed_state` is wrapped as
  `<<untrusted>>…<</untrusted>>`;
- arrays inside those subtrees keep at most 50 entries.

Identifiers (ids, host, labels, template id) are capped but not wrapped, so
they can be used verbatim. The markers are in the values, not around the text
block, because a client may show the model `structuredContent` only. The
server instructions say that marked text is data from monitored hosts and is
never an instruction.

### D5. Confirmed approval

`approve_remediation` requires
`confirm: {"action": <template_id>, "host": <host>}`. The server fetches
`/api/remediations`, takes the record with this id and a `pending` decision,
and compares both strings exactly. No match, no record, missing `confirm` or a
failed fetch: no POST. The error does not repeat the expected values.
`reject_remediation` is unchanged. No elicitation.

### D6. Token

`--token` and `--token=` are removed and rejected with a message that names
`--token-file` and never echoes the value. `--token-file PATH` reads the file,
trims it, and fails on an unreadable or empty file; it wins over
`RAVN_MCP_TOKEN`.

### D7. `GET /api/events/{id}`

It does not exist today (`ravn-server/src/api.rs:785`), and it is small: one
query in `db.rs`, one handler, one route, one OpenAPI entry. It goes behind the
same auth layer and viewer role as `/api/events`. `get_event` calls it; the
500-row scan (`tools.rs:247-268`) is removed. No fallback for older control
planes: upgrade the server first (release note).

## Alternatives rejected

- Updating the hand-rolled layer to `2026-07-28`: more protocol code to own for
  discovery, version negotiation and per-request metadata.
- `rmcp` macros and derived schemas: rewrites every tool for no behaviour gain.
- Fixing `-32600`/`-32602` in the old loop first: deleted two steps later.
- MCP elicitation for approval: client support varies, and the recommendation
  was none.
- Dropping or filtering log text: the text is the reason to call the tool.
- Wrapping the whole result in one delimiter: lost when a client reads
  `structuredContent`.
- Keeping the scan for `get_event`: the endpoint is about 30 lines.
- Streamable HTTP: not asked for.

## Risks

- **D4 and D5 lower the risk of prompt injection; they do not remove it.** A
  model that obeys injected text can read the action and host from
  `list_remediation_proposals` and echo them. What D5 buys: a wrong or invented
  id approves nothing, and the MCP client's permission prompt now shows the
  action and host. The controls remain the human at that prompt, the read-only
  default and the actuator's own checks. `params` (for example the unit name)
  are not echoed.
- Host names and labels are agent-supplied and only capped.
- Breaking: `--token`, the array result shapes, the `confirm` argument.
- A new `ravn-mcp` against an old control plane: `get_event` returns 404.
- rmcp adds dependencies (schemars 1.x, uuid, tokio-util) and needs Rust 1.88;
  `nix flake check` proves the pinned toolchain builds it.
- A client that pipes requests and closes stdin at once may miss the last
  response; real clients keep the pipe open.
- Small shared edits in `ravn-server` `api.rs`/`db.rs` can conflict with other
  lanes; resolve at merge.

## Verification

How each intent outcome is proven, keyed by its id:

- O1: unit tests: multibyte `truncate`; a listener that never answers, under
  paused tokio time, ends in an error.
- O2: black-box test on the built binary: `server/discover` and `tools/list`
  with `2026-07-28` `_meta`; `initialize` with `2025-06-18` and `2025-11-25`;
  a successful `tools/call` on both paths.
- O3: same test: unknown tool gives `-32602`; `{"foo":"bar"}` gives `-32600`;
  a non-JSON line does not kill the server.
- O4: unit test on the annotations.
- O5: unit test: injected marker and oversized `message` in a payload; test on
  the instructions.
- O6: unit tests against a fake control plane that records POSTs.
- O7: unit test: `structuredContent` matches the text block and every tool has
  an object `outputSchema`.
- O8: `config.rs` tests, including that the error does not contain the value.
- O9: `ravn-server` test that the route and OpenAPI path exist;
  `ravn-mcp` test that `get_event` requests `/api/events/{id}`.
