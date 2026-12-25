---
status: approved
issue: 213
author: olafkfreund
---

# Intent: secrets are redacted before event text reaches a model, and Settings cards without a consumer go

Covers #213, from the gap research of 2026-12-25 (plan wave A).

## Problem

Event text goes to a language model exactly as it was captured.

- The agent builds its prompt from the event: journal messages, the last log
  lines of a failed unit, a configuration diff, update changes, Kubernetes
  messages. Nothing removes a password or token first. Reproduced on `main`
  (`cf84c2d`): a failed-unit event whose log holds a connection string and a
  bearer header, and a drift event whose diff holds `DB_PASSWORD=...`, produce
  prompts that carry all four fixture secrets. The periodic digest prompt
  carries a secret that sits in an event title.
- The control plane does the same for Kubernetes events, whose message is a
  line of a pod's log. Its inference client accepts an API key
  (`RAVN_INFERENCE_API_KEY`), so the endpoint can be a hosted service. A test
  that captures the request body on `main` finds the database password and the
  API token of the fixture in it.
- No code in the agent, the server or `ravn-core` redacts anything. The only
  "redact" hits are the settings-secret masking in `api.rs`.

Two cards of the portal's Settings page store input that nothing reads.

- **Inference Engine**: `inference_enabled`, `inference_endpoint` and
  `inference_model` are saved to `settings.json`. No code reads them. The
  server takes its endpoint from `RAVN_INFERENCE_*` and the agent from its own
  environment. An admin who turns the switch off, or points it at a local
  endpoint, changes nothing, and the card does not say so.
- **Infrastructure Resource MCP Lookups**: a list of commands kept in the
  browser's `localStorage`. The card says the agent uses them. Nothing reads
  the list.

The issue also lists the **Documentation & Wiki Sources** card as having no
consumer. That is not so: `scripts/knowledge-mcp.py` reads its fields from
`/api/settings`, or straight from `settings.json` when the API does not answer
(shown in the spec). The issue's check looked at the Rust crates only. One
defect of that path is older than this issue and stays out of it: since #169
the API masks the three credentials, so the script gets them only from the
file.

Four pages on `main` name #213 as an open gap: `SECURITY.md` ("event text
reaches the inference endpoint unredacted"), `docs/architecture.md` ("nothing
reads them yet"), `docs/roadmap.md` and `docs/feature-gap-review.md`. They are
true today and false once this is fixed.

## Proposed outcome

- **O1.** The prompts the agent sends to its model (one event, and the periodic digest) show `[REDACTED]` where the event held a token, a password, a key, a bearer or basic header, the credentials of a connection string, a password hash or a private key.
- **O2.** The request the control plane sends to its inference endpoint carries none of those secrets, whether the endpoint is local or hosted.
- **O3.** One deterministic redactor in `ravn-core` does this for the agent, the server and the eval harness; fixture secrets prove each rule, ordinary operations text passes through unchanged, and no committed prompt fixture changes.
- **O4.** Every Settings card that stores input has a consumer: the Inference Engine card and the Infrastructure Resource MCP Lookups card are gone, the API no longer stores the three `inference_*` fields, and the Documentation & Wiki Sources card works as before.
- **O5.** `SECURITY.md` and the upgrade notes say what is redacted, what is not, and which settings went away, and no page still lists #213 as an open gap.

## Affected users and systems

- Every agent (`ravnd`) with inference on, and every control plane with
  `RAVN_INFERENCE_ENDPOINT` set: their prompts change when an event holds a
  secret, and only then.
- The eval harness (`ravn-eval`), which benchmarks the agent's own prompt
  builder. Its corpus holds no secret, so its prompts and results do not change.
- Operators who read explanations: a model that sees `[REDACTED]` may mention it.
- Portal admins: two Settings cards disappear. Neither had an effect.
- All workspace crates depend on `ravn-core`, which gains the `regex` crate.
  It is already in `Cargo.lock` (1.12.3) and already compiled into the agent
  and the server.

## Constraints

- Deterministic regular expressions only: no entropy scoring, no model, no
  network call.
- No new dependency beyond `regex`, which is already in the tree. No new
  configuration option: redaction is always on, for local endpoints too.
- Over-redaction is the safe failure: a rule may hide a harmless value, it must
  not let a listed secret through. The redactor is still pattern matching: the
  documents call it best-effort and name what it does not catch.
- The stored event, the portal and the MCP server keep the original text. Only
  text sent to an inference endpoint is redacted.
- The system prompts do not change, so the eval harness's results stay
  comparable.
- No secret-shaped literal of a real vendor format is committed: tests build
  such tokens at run time.

## Open questions

None. The owner delegated the open decisions; the lead settled each with the
safest small option and recorded it in the spec:

- The Documentation & Wiki Sources card stays, because it has a consumer.
  Moving its three credentials out of the control plane would delete stored
  credentials on upgrade and break that consumer's documented setup; it is
  left for a separate issue.
- The Alert Routing card stays: it stores nothing and says "Not yet wired".
- The two dead cards are removed, not wired.
- The masked credentials that `scripts/knowledge-mcp.py` gets from the API
  (#169) are not fixed here; the manager files a separate issue.
