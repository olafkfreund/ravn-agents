---
status: approved
issue: 213
author: olafkfreund
intent: intent/2026-12-25-213-redact-inference.md
---

# Spec: one redactor in ravn-core for every prompt, and two dead Settings cards removed

## Root cause (proven)

Three functions turn an event into the text a model reads. None filters it,
and nothing between them and the HTTP request does.

| Function | File | Sent by |
|---|---|---|
| `build_user_prompt` | `crates/ravn-agent/src/inference.rs:136` | `InferenceClient::explain` (`main.rs:339`), and `ravn-eval` (`backend.rs:154`) |
| `build_digest_prompt` | `crates/ravn-agent/src/inference.rs:123` | `InferenceClient::digest` (`main.rs:398`) |
| `build_user_prompt` | `crates/ravn-server/src/inference.rs:99` | `InferenceClient::explain` (`ingest.rs:151`), with `bearer_auth` when `RAVN_INFERENCE_API_KEY` is set |

Evidence, on `main` (`cf84c2d`). The tree was exported with `git archive main`
into a scratch directory and only the two tests of plan steps 2 and 3 were
added; no other line differs from `main`.

- Agent. `cargo test --offline -p ravn-agent prompts_carry_no_fixture_secret` →

  ```text
  test inference::tests::prompts_carry_no_fixture_secret ... FAILED
  secrets in prompts: ["Fixture-Pw-213", "fixture213fixture213fixture213", "Fixture-Diff-213", "Fixture-Title-213"]
  test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 65 filtered out
  ```

  The four secrets sit in a failed unit's log lines (a connection string and a
  bearer header), a drift diff (`DB_PASSWORD=`) and an event title; the third
  prompt is the digest.

- Server, on the wire. The test starts a local HTTP endpoint, calls
  `InferenceClient::explain` with an API key and reads the request body:
  `cargo test --offline -p ravn-server request_body_carries_no_fixture_secret` →

  ```text
  test inference::tests::request_body_carries_no_fixture_secret ... FAILED
  left the control plane: ["Fixture-K8s-213", "Fixture-Tok-213"]
  test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 141 filtered out
  ```

- No redaction code exists: `grep -rniE "redact|scrub" crates --include=*.rs -c | grep -v ':0$'`
  prints `crates/ravn-server/src/api.rs:27` only (the settings mask).
- `regex` is in the tree: `cargo tree --offline -i regex` lists `regex v1.12.3`
  under `async-nats`, `jsonpath-rust` (a dependency of `kube-client`) and
  `utoipa-gen`. No workspace crate names it directly.

Settings cards:

- `grep -rnE "SystemSettings|read_settings_file|settings\.json" crates` finds
  the settings handlers and their tests in `api.rs`, and the lock in
  `state.rs` and `main.rs`. Nothing reads `inference_enabled`,
  `inference_endpoint` or `inference_model` from settings: the server reads
  `RAVN_INFERENCE_*` (`config.rs:466-482`), the agent its own environment
  (`config.rs:265-273`).
- The MCP list lives only in `localStorage["ravn_mcp_servers"]`
  (`portal/src/pages/Settings.tsx:55-65, 120-123`).
- `inference_enabled` and `inference_model` also appear in
  `ravn-core/src/heartbeat.rs`, `ravn-server/src/db.rs` and the agent's
  `config.rs`. Those are the heartbeat field and the agent's environment
  options, not the settings; they stay.
- The knowledge fields do have a consumer (`scripts/knowledge-mcp.py:19-76`).
  With a `settings.json` holding `backstage_token` and `notion_api_key`, the
  script was imported twice with `BACKSTAGE_TOKEN=from-env`:

  ```text
  file fallback: BACKSTAGE_TOKEN = Fixture-Bs-213 | NOTION_API_KEY = Fixture-No-213
  api answers: BACKSTAGE_TOKEN = __redacted__ | NOTION_API_KEY = __redacted__
  ```

  With no API to reach, it takes both credentials from the file. When the API
  answers as `GET /api/settings` has since #169 (`api.rs:1268`,
  `redact_settings`), it takes the mask `__redacted__` as the credential. The
  URLs, the user name, the directories and the `*_enabled` switches arrive
  either way.
- Pages on `main` that name #213 as open: `SECURITY.md:82-84`,
  `docs/architecture.md:180-183`, `docs/roadmap.md:21, 120-121, 127`,
  `docs/feature-gap-review.md:48, 93`, and their copies in `docs-techdocs/`.
- The branch was cut from `fbbc052`. `git diff --stat fbbc052 main` over the
  paths of this change lists five pages (`SECURITY.md`, `docs/architecture.md`,
  `docs/roadmap.md`, `docs/feature-gap-review.md`, `docs/upgrading.md`) and
  `docs-techdocs/`; `k8s/README.md` and the code this spec cites are the same
  on both.

## Design

### D1. One function in `ravn-core` (O3)

`crates/ravn-core/src/redact.rs` exports `pub fn redact(text: &str) -> String`,
re-exported as `ravn_core::redact`. `ravn-core` gains `regex = "1"`; the lock
file gains one line (the edge from `ravn-core`), no new package. The rules are
compiled once in a `std::sync::LazyLock`. Each match becomes `[REDACTED]`; the
key name, the URL scheme and host, and the header name stay, so the model
still sees what kind of thing was there. Running it twice gives the same text.

### D2. The rules (O1, O2, O3)

Applied in this order. `KEY` is `password|passwd|passphrase|secret|token|credential|api[_-]?key|access[_-]?key|private[_-]?key|account[_-]?key|[_.-]pwd`.

| # | Catches | Pattern | Becomes |
|---|---|---|---|
| 1 | PEM private key, a PGP `PRIVATE KEY BLOCK` too; with no END line, to the end of the text | `-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----(?s:.*?)(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----\|\z)` | `[REDACTED]` |
| 2 | Connection strings and URLs with credentials. First `user:password@`, where the password may hold `/` or `@` (to the last `@` before a space or a quote); then any other user part before the first `/` | `\b([A-Za-z][A-Za-z0-9+.-]*://)[^\s/:@"']*:[^\s"']*@`, then `\b([A-Za-z][A-Za-z0-9+.-]*://)[^/\s]+@` | `$1[REDACTED]@` |
| 3 | `Authorization` and `Proxy-Authorization` headers, any scheme. First a `Digest` value, which has several quoted parts (`nonce`, `response`), to the end of its line; then the one word of any other value | `(?i)\b((?:proxy-)?authorization["']?[ \t]*[:=][ \t]*["']?digest[ \t]+)[^\n]*`, then `(?i)\b((?:proxy-)?authorization["']?[ \t]*[:=][ \t]*["']?(?:(?:bearer\|basic\|digest\|token\|negotiate)[ \t]+)?)[^\s"',;]+` | `$1[REDACTED]` |
| 4 | A bare `Bearer` or `Basic` credential | `(?i)\b(bearer\|basic)[ \t]+[A-Za-z0-9._~+/=-]{16,}` | `$1 [REDACTED]` |
| 5 | `key=value`, `key: value`, `"key": "value"` where the key name contains `KEY` | `(?i)([\w.-]*(?:KEY)[\w.-]*["']?[ \t]*[:=][ \t]*)(?:"[^"\n]*"\|'[^'\n]*'\|[^\s"',;&]+)` | `$1[REDACTED]` |
| 6 | `--password value` and other long flags named by `KEY`; the value may be quoted and hold spaces | `(?i)(--[\w-]*(?:KEY)[\w-]*[ \t]+)(?:"[^"\n]*"\|'[^'\n]*'\|\S+)` | `$1[REDACTED]` |
| 7 | crypt(3) password hashes (`/etc/shadow`, htpasswd) | `\$(?:1\|2[aby]?\|5\|6\|y\|argon2(?:id\|i\|d))\$[./A-Za-z0-9$=,+-]{8,}` | `[REDACTED]` |
| 8 | Tokens with a known shape: AWS key id, GitHub, GitLab, Slack, `sk-`, Google API key, JWT | `\b(?:AKIA\|ASIA)[0-9A-Z]{16}\b`; `\b(?:gh[pousr]_[A-Za-z0-9]{36,}\|github_pat_[A-Za-z0-9_]{22,})`; `\bglpat-[A-Za-z0-9_-]{20,}`; `\bxox[abprs]-[A-Za-z0-9-]{10,}`; `\bsk-[A-Za-z0-9_-]{20,}`; `\bAIza[0-9A-Za-z_-]{35}`; `\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*` | `[REDACTED]` |

(`\|` in the table is a plain `|` in the pattern.) Rule 5 allows only spaces
and tabs around the separator, so a key name at the end of one prompt line
never swallows the next line. A bare `PWD=` (the working directory in sudo
logs) is not a key; `DB_PWD=` and `MYSQL_PWD=` are.

A prototype of these rules, run with the three tests of plan step 1: every
fixture secret redacted, each result stable on a second pass; 14 ordinary
lines unchanged (sshd `Failed password for root`, a PAM failure, a sudo line,
`secret "db-creds" not found`, an image digest, a pod UID, a probe failure);
and the five golden prompts of the agent unchanged
(`fixture_prompts_render_to_golden` passes, `git status --short
crates/ravn-agent/tests/fixtures` is empty).

Rule 2 was first one pattern, `://[^/\s@]+@`. A probe showed it leak:

```text
postgres://app:p@ss-213@db:5432/app   =>  postgres://[REDACTED]@ss-213@db:5432/app
postgres://app:pa/ss-213@db:5432/app  =>  postgres://app:pa/ss-213@db:5432/app
```

Generated passwords often hold `/` (base64), and a client that cannot parse
such a URL logs it. With the two patterns of the table both lines become
`postgres://[REDACTED]@db:5432/app`, the three tests still pass with four more
cases, and no committed fixture holds a URL with an `@`
(`grep -rnE '://[^[:space:]"]*@' crates/ravn-agent/tests crates/ravn-eval`
prints nothing). The price is over-redaction when a URL has `host:port` and an
`@` later in the same word:

```text
http://host:8080/api/users/bob@example.com         =>  http://[REDACTED]@example.com
docker://registry:5000/org/app@sha256:9f86d081...  =>  docker://[REDACTED]@sha256:9f86d081...
docker://ghcr.io/org/app@sha256:9f86d081...        =>  docker://ghcr.io/org/app@sha256:9f86d081...
```

An image reference without a scheme (`registry:5000/org/app@sha256:...`, the
form kubelet messages use) is not touched.

### D3. The agent (O1)

`build_user_prompt` and `build_digest_prompt` return `redact(&s)`, so every
field is covered, later ones too: host, title, message, log lines, diff,
changes. The diff is redacted before it is cut to 1500 bytes
(`truncate(&redact(diff), 1500)`): a cut can split a secret so that the piece
left no longer matches a rule. The callers and `ravn-eval` do not change; the
harness keeps benchmarking the production prompt.

### D4. The server (O2)

`build_user_prompt` returns `redact(&format!("{head}\n{detail}"))`. It is the
only event text in the request body of `explain`
(`crates/ravn-server/src/inference.rs:65-73`).

### D5. What does not change

- The system prompts: the eval harness benchmarks them verbatim, and its
  results stay comparable. The model is not told what `[REDACTED]` means.
- The stored event, the API, the portal and `ravn-mcp`: they keep the original
  text. This issue covers text Ravn sends to an inference endpoint.
- No option to turn redaction off, for local endpoints either.

### D6. Settings cards (O4)

- Remove the Inference Engine card (`Settings.tsx:346-390`) and its state, and
  the three fields from `SystemSettings` (`api.rs:1095-1133`) with their two
  default functions. A `settings.json` that still holds them loads as before
  (unknown keys are ignored) and loses them at the next save. They are not
  secrets, so nothing rewrites the file at startup.
- Remove the Infrastructure Resource MCP Lookups card (`Settings.tsx:608-693`)
  and its state. The page deletes `localStorage["ravn_mcp_servers"]` when it
  loads: the list could hold arguments a user typed, and no card is left to
  clear it.
- Keep the Documentation & Wiki Sources card unchanged: it has a consumer.
  That the consumer gets masked credentials from the API (#169) is a defect of
  its own; fixing it means a way to hand a secret to a script, which needs its
  own design. The manager files an issue.
- Keep the Alert Routing card: it stores nothing and is labelled "Not yet wired".
- Keep the Ravn MCP Server card: it is static help text.

### D7. Docs (O5)

Written against `main`, which the branch must contain first (it was cut from
`fbbc052`, before the pages below changed).

- `SECURITY.md`: one bullet after "Inference is off the detection hot path"
  with the rule list, the words best-effort, and what keeps the original text.
  In "Known gaps" the bullet that names #213 is replaced by one that says what
  the redactor does not catch and that the knowledge credentials are kept in
  `settings.json` for `scripts/knowledge-mcp.py`.
- `docs/upgrading.md`: a new first section for #213.
- `docs/architecture.md`: the Settings sentence that says "nothing reads them
  yet" names the cards that are left and their reader.
- `docs/roadmap.md` and `docs/feature-gap-review.md`: #213 is marked done, and
  "unused" is corrected for the knowledge credentials.
- `k8s/README.md` (the `RAVN_INFERENCE_*` table): one sentence.
- `docs-techdocs/` is regenerated.

## Alternatives rejected

- **Redact when the event is captured** (in the taps and `ravn-k8s`). It would
  also clean the stored event, but it changes what operators see in the portal
  and what detection and remediation match on, in every tap. Out of scope; the
  redactor is in `ravn-core` so that this stays possible.
- **Redact per field** in each `match` arm. More call sites, and a new payload
  field is unprotected until someone remembers. Redacting the assembled prompt
  cannot be forgotten.
- **Entropy or length heuristics** for unknown tokens. Not deterministic in
  effect, and operations text is full of hashes, UUIDs and container ids the
  model needs.
- **A hand-written scanner without `regex`.** Several times the code for the
  same rules; `regex` is already compiled into both binaries and runs in
  linear time.
- **A switch to disable redaction, or redaction for hosted endpoints only.**
  The agent cannot tell a hosted endpoint from a local one, and a switch is one
  more way to leak.
- **Tell the model about `[REDACTED]` in the system prompt.** Changes the text
  the eval results were measured with.
- **Wire the Inference Engine card** to the server's client. An endpoint that
  an API call can change at run time is a new way to send event text
  elsewhere; it needs its own design.
- **Remove the three credentials from the Documentation & Wiki Sources card**
  and delete them from `settings.json`. The issue assumed nothing reads them;
  `scripts/knowledge-mcp.py` does. Removing them deletes stored credentials on
  upgrade and breaks that script's documented setup. Since #169 they are
  masked on read and the file is `0600`. Left for a separate issue if the
  owner wants them out of the control plane.

## Risks

- **A secret no rule knows gets through.** Known gaps, each seen in a probe: a
  short flag (`mysql -pSecret`, `sshpass -p Secret`), a secret in a sentence
  (`password is Secret`), a secret with no key name and no known shape, a
  session cookie (`Cookie: session=...`), a signed-URL signature (`sig=...`),
  a quoted flag value whose closing quote is missing (only its first word is
  hidden),
  JSON escaped inside a JSON string (`\"password\":\"...\"`), and a secret
  cut by a bound that runs before the prompt is built
  (`crates/ravn-k8s/src/logs.rs:210` keeps 512 characters of a log line; a URL
  cut before its `@` does not match rule 2). `SECURITY.md` calls the redactor
  best-effort and lists these.
- **Over-redaction.** `max_tokens: 512`, `token_endpoint: https://...`,
  `secretKeyRef: name=db-creds` (the name is hidden), the user of
  `ssh://git@host`, a URL with `host:port` and a later `@` (D2), and the rest
  of a line after `Authorization: Digest` are hidden. The explanation loses a
  detail; nothing leaks.
- **An unterminated PEM block** hides the rest of that prompt.
- **A model may mention `[REDACTED]`** in an explanation.
- **Compile time and size.** `regex` is now built for every crate that uses
  `ravn-core`, `ravn-mcp` included.
- **Rollback of the settings change.** An older server writes the three
  `inference_*` defaults back at the next save. Nothing is lost.
- **Not fixed here, found on the way:** `truncate`
  (`crates/ravn-agent/src/inference.rs:253-259`) cuts at byte 1500 and panics
  when that byte is inside a multi-byte character (reproduced with a diff of
  `a` followed by 1000 `é`: `end byte index 1500 is not a char boundary`). The
  panic ends the explainer task. It needs its own issue.
- **Not fixed here either:** `scripts/knowledge-mcp.py` uses `__redacted__` as
  a credential when the API answers (shown above). Older than this issue (#169).
- **Merge with the other wave A branches.** #208, #210, #211, #212 and #215
  edit the same sentences of `docs/roadmap.md` and the same list in
  `SECURITY.md`. The docs step is written as "what the sentence must say", not
  as a line to paste.

## Verification

- O1: `cargo test -p ravn-agent prompts_carry_no_fixture_secret` passes (it
  fails on `main`, `cf84c2d`); `cargo test -p ravn-agent fixture_prompts_render_to_golden`
  passes with the five golden files unchanged.
- O2: `cargo test -p ravn-server request_body_carries_no_fixture_secret`
  passes (it fails on `main`, `cf84c2d`): the body a local endpoint received holds
  `[REDACTED]` and neither fixture secret.
- O3: `cargo test -p ravn-core redact` passes: at least one case per rule
  (rule 1 with a PGP block, rule 2 with `/` and `@` inside the password,
  rule 3 with a `Digest` header, rule 6 with a quoted value of two words), the
  ordinary lines unchanged, a second pass changes nothing.
  `grep -rn "Regex::new\|regex::" crates --include=*.rs` lists `redact.rs`
  only. `cargo test -p ravn-eval` passes.
- O4: `cd portal && pnpm build && pnpm test` passes;
  `grep -c "Inference Engine\|Infrastructure Resource MCP\|inferenceEndpoint\|setMcpServers" portal/src/pages/Settings.tsx`
  prints 0 (9 on `main`; `mcpServers` alone also names a key in the kept Ravn
  MCP Server card's example); `grep -c "<h3" portal/src/pages/Settings.tsx`
  prints 4 (6 on `main`) and
  `grep -c "<h3.*\(Documentation & Wiki Sources\|Alert Routing\|Model Context Protocol (MCP) Server\)" portal/src/pages/Settings.tsx`
  prints 3; `cargo test -p ravn-server settings` passes, with the legacy file's
  three `inference_*` keys absent from what `GET /api/settings` returns.
- O5: `grep -c "REDACTED" SECURITY.md docs/upgrading.md` prints at least 1 for
  each; `grep -rn "unredacted\|nothing reads them yet\|stored and unused\|unused connectors" SECURITY.md docs/architecture.md docs/roadmap.md docs/feature-gap-review.md`
  prints nothing (four hits on `main`);
  `scripts/techdocs-sync.sh && git status --short docs-techdocs` shows the
  regenerated copies and a second run changes nothing.
