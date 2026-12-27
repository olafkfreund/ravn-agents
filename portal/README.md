# Ravn Portal

Operator UI for the Ravn fleet — Vite + React + TypeScript, Tailwind, TanStack
Query, and a typed client generated from the control plane's OpenAPI spec.
Gruvbox theme with a light/dark toggle, matching the marketing site.

## Develop

```bash
pnpm install

# Point the dev proxy at your running control plane (use an uncommon port).
RAVN_BIND=127.0.0.1:18080 cargo run -p ravn-server   # in the repo root
VITE_API_PROXY=http://127.0.0.1:18080 pnpm dev        # http://localhost:5318
```

The Vite dev server (port 5318) proxies `/api`, `/health`, `/ready` and
`/openapi.json` to `VITE_API_PROXY` (default `http://127.0.0.1:8080`).

## Typed API client

`src/api/schema.d.ts` is generated from the server's OpenAPI document:

```bash
pnpm fetch:openapi   # curl $VITE_API_PROXY/openapi.json -> openapi.json
pnpm gen:api         # openapi-typescript openapi.json -> src/api/schema.d.ts
```

`src/lib/api.ts` wraps it with `openapi-fetch` for fully typed requests.

## Build

```bash
pnpm build           # tsc --noEmit && vite build  ->  dist/
```

## Showcase assets

`pnpm capture` drives a running portal with Playwright and writes the showcase
screenshots + a slideshow GIF to `docs/assets/img/`. Point it at a portal backed
by data (seed a demo scenario first):

```bash
BASE_URL=http://localhost:5318 pnpm capture
# NixOS: the bundled Chromium build may not match — pass a system Chrome:
CHROMIUM_PATH=$(which google-chrome-stable) BASE_URL=... pnpm capture
```

The GIF is stitched from the stills with ImageMagick (`magick`) when present.

## Remediation history

- Open **Details** on a pending or historical proposal to visit `/remediations/:id`. The record shows the triggering event, captured evidence and recent changes, the evaluated policy and actual decision, the issued steps, the agent result and the recurrence assessment. Pending records show a preview. Approval and rejection are available in the queue. Older proposals may lack a policy snapshot, runbook, retained event or command.
- Open **Execution outcomes** from Remediations. The API `GET /api/remediations/outcomes?days=7` accepts 1–90 days. PostgreSQL supplies the clock. The UTC window includes its start and excludes its end, using proposal creation time. Each agent result counts once. The success fraction measures successful command execution. Mean time to resolve uses successful results with a known, nonnegative time from proposal to finish. The table includes the duration sample count.
- **Knowledge** lists the local entries in the serving instance's `RAVN_KB_DIR`. The list is empty when the KB is disabled. `/knowledge/:id` displays the Markdown source as text. Use the opaque ID from `GET /api/knowledge` to read `GET /api/knowledge/{id}`.
- Open **Host timeline** from an agent to visit `/hosts/timeline?host=…`. The API filters by exact host. Config drift and updates appear as changes, alongside events and proposals. `GET /api/hosts/timeline` accepts a limit from 1 to 100 (default 50). For the next page send the three returned cursor fields together, `before_at`, `before_stream` and `before_id`. A null cursor marks the final page.
