import assert from "node:assert/strict";
import { test } from "node:test";
import {
  approveRemediation,
  capabilityText,
  incidentErrorMessage,
  listIncidents,
  nextBefore,
  nextEventCursor,
  previewErrorMessage,
  previewRemediation,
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
