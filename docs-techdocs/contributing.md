# Contributing to Ravn

Thanks for considering a contribution. Ravn is built in the open and welcomes
issues, ideas, docs, test fixtures and code.

## Ways to help

- **Code** — pick up a [`good first issue`](https://github.com/olafkfreund/ravn-agents/labels/good%20first%20issue)
  or anything under an open [epic](https://github.com/olafkfreund/ravn-agents/labels/epic).
- **Test fixtures** — real (sanitised) log snippets that should or shouldn't trigger
  an alert are gold. Drop them in `tests/fixtures/` with a short note.
- **Docs & devlog** — improve these docs, or share a deployment story on the blog.
- **Discussion** — design feedback in [Discussions](https://github.com/olafkfreund/ravn-agents/discussions)
  before large changes saves everyone time.

## Project layout

```
ravn-agents/
├── crates/
│   ├── ravn-core/     # shared types + event schema
│   ├── ravn-agent/    # ravnd: detection + local inference
│   └── ravn-server/   # control plane: ingestion, API, storage
├── portal/            # React + TS web UI
├── site/              # GitHub Pages site (plan + blog)
├── nix/               # flake + NixOS modules
└── docs/              # architecture, roadmap
```

## Dev setup

[devenv](https://devenv.sh) provides the full toolchain and the local services:

```bash
direnv allow         # or: devenv shell — Rust, Node/pnpm, NATS, Postgres, k3d, llama.cpp
devenv up            # Postgres (unix socket) + NATS on 127.0.0.1:14222
ravn-server-dev      # control plane on 127.0.0.1:8080 (cargo run -p ravn-server)
VITE_API_PROXY=http://127.0.0.1:8080 pnpm -C portal dev   # portal against it
```

The shell sets `DATABASE_URL`, `NATS_URL`, `RAVN_BIND=127.0.0.1:8080` and a
persistent `RAVN_COMMAND_KEY` under `.devenv/state`. `nix develop` also gives
the Rust toolchain if you prefer the plain flake shell.

**API auth.** On loopback the server runs without authentication. On any other
address it refuses to start unless you set `RAVN_ADMIN_TOKEN` /
`RAVN_VIEWER_TOKEN` (or their `_FILE` variants), configure OIDC, or set
`RAVN_INSECURE_NO_AUTH=1` for a throwaway dev stack. See
[docs/upgrading.md](docs/upgrading.md).

**Tests.** `cargo test --workspace` runs without services. Tests that need a
real Postgres are `#[ignore]`d; run them with `test-live` after `devenv up`.
`db-seed` loads mock events and remediations.

Without Nix:

- Rust (stable, via rustup) for the workspace: `cargo build`
- PostgreSQL 15+ and a NATS server for the control plane
- Node 20+ and pnpm for the portal: `cd portal && pnpm install && pnpm dev`
- A `llama-server` (llama.cpp) with a small GGUF model for agent inference

The fastest end-to-end loop is milestone **M0** (see [ROADMAP](docs/roadmap.md)):
agent emits an event → NATS → server persists → portal lists it.

## Pull requests

- Branch from `main`, keep PRs focused, reference the issue (`Closes #123`).
- Run `cargo clippy` and `cargo test` for the crates you touch, and
  `pnpm -C portal build` (type-check + build) for portal changes. Format the
  code you change; don't reformat untouched files in the same PR.
- Conventional-commit style messages (`feat:`, `fix:`, `docs:` …) are appreciated.
- New behaviour should come with a test or a fixture.

## Code of conduct

Be decent. We follow the [Contributor Covenant](https://www.contributor-covenant.org/).
Report concerns via a private message to the maintainers.
