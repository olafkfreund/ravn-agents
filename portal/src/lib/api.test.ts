import assert from "node:assert/strict";
import { test, type TestContext } from "node:test";
import {
  api,
  approveRemediation,
  capabilityText,
  getHostTimeline,
  getKnowledge,
  getOutcomes,
  getPromotionSuggestions,
  getRemediation,
  incidentErrorMessage,
  listIncidents,
  listKnowledge,
  nextBefore,
  nextEventCursor,
  previewErrorMessage,
  previewRemediation,
  rollbackText,
  safeRunbookUrl,
} from "./api.ts";

const page = (...ids: string[]) => ids.map((id) => ({ proposal: { id } }));

test("nextBefore stops on a short page and on a server that ignores paging", () => {
  assert.equal(nextBefore(page("a", "b"), 2), "b");
  assert.equal(nextBefore(page("c"), 2, "b"), undefined);
  assert.equal(nextBefore(page(), 2, "b"), undefined);
  assert.equal(nextBefore(page("a", "b", "c"), 2), undefined); // `limit` ignored
  assert.equal(nextBefore(page("a", "b"), 2, "b"), undefined); // `before` ignored
});

test("previewRemediation fetches the encoded id and names both 404 causes", async (t) => {
  const { fetch, sessionStorage } = globalThis;
  t.after(() => Object.assign(globalThis, { fetch, sessionStorage }));
  const seen: string[] = [];
  const store = new Map<string, string>();
  Object.assign(globalThis, {
    sessionStorage: { getItem: (k: string) => store.get(k) ?? null, setItem: () => {}, removeItem: () => {} },
  });
  const preview = {
    preconditions: [{ check: { capability: "unit_state", unit: "u" }, equals: "failed" }],
    steps: [{ capability: "restart_unit", unit: "nginx.service" }],
    verify: null,
    rollback: "none",
  };
  globalThis.fetch = async (input: string | URL | Request) => {
    seen.push(String(input));
    return seen.length === 1 ? new Response(JSON.stringify(preview)) : new Response("", { status: 404 });
  };
  assert.deepEqual(await previewRemediation("a/b"), preview);
  assert.deepEqual(seen, ["/api/remediations/a%2Fb/preview"]);
  assert.equal(capabilityText(preview.steps[0]), "restart_unit unit=nginx.service");
  const err = await previewRemediation("gone").catch((e: unknown) => e);
  assert.match(previewErrorMessage(err), /update ravn-server.*no longer exists/);
});

test("rollback preview names the approved Deployment and keeps legacy policies readable", () => {
  assert.equal(rollbackText("none"), "none");
  assert.equal(rollbackText("nix_generation"), "nix_generation");
  assert.equal(rollbackText({ previous_revision: { namespace: "payments", deployment: "web" } }),
    "Restore the pre-command pod template of Deployment payments/web if verification fails");
});

const events = (...ids: string[]) => ids.map((id) => ({ id, occurred_at: `t-${id}` }));

test("nextEventCursor stops on a short page and on a server that ignores the cursor", () => {
  assert.deepEqual(nextEventCursor(events("a", "b"), 2), { before_at: "t-b", before_id: "b" });
  assert.equal(nextEventCursor(events("c"), 2, { before_at: "t-b", before_id: "b" }), undefined);
  assert.equal(nextEventCursor(events(), 2), undefined);
  assert.equal(nextEventCursor(events("a", "b", "c"), 2), undefined); // `limit` ignored
  assert.equal(nextEventCursor(events("a", "b"), 2, { before_at: "t-b", before_id: "b" }), undefined); // cursor ignored
});

test("listIncidents asks for a status and incident errors name incidents", async (t) => {
  const { fetch, sessionStorage } = globalThis;
  t.after(() => Object.assign(globalThis, { fetch, sessionStorage }));
  const seen: string[] = [];
  Object.assign(globalThis, {
    sessionStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
  });
  globalThis.fetch = async (input: string | URL | Request) => {
    seen.push(String(input));
    return seen.length === 1 ? new Response("[]") : new Response("already resolved", { status: 409 });
  };
  assert.deepEqual(await listIncidents("active"), []);
  assert.deepEqual(seen, ["/api/incidents?status=active"]);
  const err = await listIncidents().catch((e: unknown) => e);
  assert.equal(seen[1], "/api/incidents");
  assert.equal(incidentErrorMessage(err), "already resolved");
});

test("approveRemediation reports a pending second approval", async (t) => {
  const { fetch, sessionStorage } = globalThis;
  t.after(() => Object.assign(globalThis, { fetch, sessionStorage }));
  Object.assign(globalThis, {
    sessionStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
  });
  const seen: string[] = [];
  const replies = [
    Response.json({ approved: false, awaiting_second_approver: true }, { status: 202 }),
    Response.json({ approved: true, command_id: "c" }),
  ];
  globalThis.fetch = async (input: string | URL | Request, init?: RequestInit) => {
    seen.push(`${init?.method} ${String(input)}`);
    return replies.shift()!;
  };
  assert.equal(await approveRemediation("p1"), true);
  assert.equal(await approveRemediation("p1"), false);
  assert.deepEqual(seen, ["POST /api/remediations/p1/approve", "POST /api/remediations/p1/approve"]);
});

function mockRead(t: TestContext, path: string, payload: unknown, errorStatus = 500) {
  const { sessionStorage } = globalThis;
  Object.assign(globalThis, { sessionStorage: { getItem: () => "test-token" } });
  let calls = 0;
  const mock = { onRequest({ request }: { request: Request }) {
    calls++;
    assert.equal(request.method, "GET");
    assert.equal(request.headers.get("Authorization"), "Bearer test-token");
    const url = new URL(request.url);
    assert.equal(url.pathname + url.search, path);
    return calls === 1 ? Response.json(payload) : new Response(null, { status: errorStatus });
  } };
  api.use(mock);
  t.after(() => {
    api.eject(mock);
    Object.assign(globalThis, { sessionStorage });
    assert.equal(calls, 2);
  });
}

test("getRemediation requests the encoded record and distinguishes a missing proposal", async t => {
  const record = { id: "p", decision: "pending", event: null, issued_steps: null };
  mockRead(t, "/api/remediations/a%2Fb", record, 404);
  assert.deepEqual(await getRemediation("a/b"), record);
  await assert.rejects(getRemediation("a/b"), /not found/);
});

test("safeRunbookUrl accepts absolute HTTP(S) without credentials or controls", () => {
  assert.equal(safeRunbookUrl("http://EXAMPLE.org"), "http://example.org/");
  assert.equal(safeRunbookUrl("https://example.org/a"), "https://example.org/a");
  for (const invalid of [null, "", "/local", "javascript:alert(1)", "data:text/html,test",
    "https://user:pass@host/", "https://@host", " https://host", "https://ho\nst",
    "http:example.org", "https:///example.org", "https://host\\@else"]) {
    assert.equal(safeRunbookUrl(invalid), undefined);
  }
});

test("listKnowledge returns an empty list and reports read failures", async t => {
  mockRead(t, "/api/knowledge", []);
  assert.deepEqual(await listKnowledge(), []);
  await assert.rejects(listKnowledge(), /Could not load/);
});

test("getKnowledge preserves literal Markdown and reports a missing ID", async t => {
  const detail = { id: "x", markdown: "<b>literal</b>" };
  mockRead(t, "/api/knowledge/x%2Fy", detail, 404);
  assert.deepEqual(await getKnowledge("x/y"), detail);
  await assert.rejects(getKnowledge("x/y"), /not found/);
});

test("getPromotionSuggestions reads an empty window and reports read failures", async t => {
  const result = { start: "2026-11-28T00:00:00Z", end: "2026-12-28T00:00:00Z", min_successes: 10, window_days: 30, suggestions: [] };
  mockRead(t, "/api/remediations/promotion-suggestions", result);
  assert.deepEqual(await getPromotionSuggestions(), result);
  await assert.rejects(getPromotionSuggestions(), /Could not load promotion suggestions/);
});

test("getOutcomes requests a proposal cohort and reports errors", async t => {
  const result = { overall: { total: 0, success_fraction: null }, templates: [] };
  mockRead(t, "/api/remediations/outcomes?days=30", result);
  assert.deepEqual(await getOutcomes(30), result);
  await assert.rejects(getOutcomes(30), /Could not load/);
});

test("getHostTimeline encodes the exact host and every server cursor field", async t => {
  const cursor = { before_at: "2026-01-01T00:00:00+00:00", before_id: "id", before_stream: "event" } as const;
  const page = { rows: [], next: null };
  mockRead(t, "/api/hosts/timeline?host=a%2Fb%20%26%20c&limit=1&before_at=2026-01-01T00%3A00%3A00%2B00%3A00&before_id=id&before_stream=event", page);
  assert.deepEqual(await getHostTimeline("a/b & c", cursor, 1), page);
  await assert.rejects(getHostTimeline("a/b & c", cursor, 1), /Could not load/);
});
