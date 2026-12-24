---
status: approved
issue: 182
author: olafkfreund
---

# Intent: ravn-mcp on MCP 2026-07-28, without the crash, the hang and the injection path

## Problem

`ravn-mcp` is the bridge an AI assistant uses to inspect the fleet and, when
mutations are enabled, to approve remediations. The 2026-12-24 MCP audit (#182)
found:

- It speaks only protocol `2025-06-18` through a hand-rolled JSON-RPC layer
  (`crates/ravn-mcp/src/protocol.rs:14`); the current spec is `2026-07-28`.
- A control-plane error body with multibyte text can panic the process
  (`client.rs:173`), and a hung control plane hangs it forever
  (`client.rs:34`, no timeout).
- `approve_remediation` is annotated as non-destructive and every tool as
  open-world (`tools.rs:36-57`).
- An unknown tool is reported as a tool error instead of a protocol error, and
  valid JSON that is not a JSON-RPC request is reported as a parse error.
- Event and journal text, which anyone who can write a log line controls, is
  handed to the model as-is. With mutations on, that text can steer the model
  to approve a remediation.
- `--token` puts the bearer token in the process list.
- `get_event` only finds events among the newest 500.

## Proposed outcome

- **O1.** ravn-mcp stays up on a multibyte control-plane error body, and a call to a control plane that never answers returns an error within 30 seconds.
- **O2.** A `2026-07-28` client can discover, list and call tools, and a client that still uses `initialize` (`2025-06-18`, `2025-11-25`) keeps working.
- **O3.** An unknown tool returns error `-32602`, and valid JSON that is not a JSON-RPC message returns `-32600`.
- **O4.** `approve_remediation` is annotated destructive and no tool is annotated open-world.
- **O5.** Event and log text reaches the model marked as untrusted data and length-capped, and the server instructions say so.
- **O6.** `approve_remediation` approves nothing unless the call names the pending proposal's action and host.
- **O7.** Every successful tool result carries structured content matching a declared output schema, with a text copy of the same JSON.
- **O8.** The token is never passed on the command line: it comes from `--token-file` or `RAVN_MCP_TOKEN`.
- **O9.** `get_event` returns any stored event by id, however old.

## Affected users and systems

- Operators who run `ravn-mcp` from Claude Code, Claude Desktop or another MCP
  client (stdio). Anyone using `--token` must change their configuration.
- `ravn-server`: one new read endpoint for O9.
- No host is deployed or restarted by this task.

## Constraints

- Read-only stays the default; nothing executes or auto-approves.
- No Streamable HTTP transport; stdio only.
- The new SDK dependency is pinned to an exact version.
- The mutating tools stay gated behind `--allow-mutations`.

## Open questions

None. The owner pre-approved intent, spec and plan and asked for the manager's
recommendations; they are recorded in the spec.

Out of scope, noted for a follow-up issue: `portal/src/pages/Settings.tsx:184-198`
still shows a config snippet for the removed `scripts/ravn_mcp_server.py`.
