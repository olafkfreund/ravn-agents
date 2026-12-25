import assert from "node:assert/strict";
import { test } from "node:test";
import { nextBefore, nextEventCursor } from "./api.ts";

const page = (...ids: string[]) => ids.map((id) => ({ proposal: { id } }));

test("nextBefore stops on a short page and on a server that ignores paging", () => {
  assert.equal(nextBefore(page("a", "b"), 2), "b");
  assert.equal(nextBefore(page("c"), 2, "b"), undefined);
  assert.equal(nextBefore(page(), 2, "b"), undefined);
  assert.equal(nextBefore(page("a", "b", "c"), 2), undefined); // `limit` ignored
  assert.equal(nextBefore(page("a", "b"), 2, "b"), undefined); // `before` ignored
});

const events = (...ids: string[]) => ids.map((id) => ({ id, occurred_at: `t-${id}` }));

test("nextEventCursor stops on a short page and on a server that ignores the cursor", () => {
  assert.deepEqual(nextEventCursor(events("a", "b"), 2), { before_at: "t-b", before_id: "b" });
  assert.equal(nextEventCursor(events("c"), 2, { before_at: "t-b", before_id: "b" }), undefined);
  assert.equal(nextEventCursor(events(), 2), undefined);
  assert.equal(nextEventCursor(events("a", "b", "c"), 2), undefined); // `limit` ignored
  assert.equal(nextEventCursor(events("a", "b"), 2, { before_at: "t-b", before_id: "b" }), undefined); // cursor ignored
});
