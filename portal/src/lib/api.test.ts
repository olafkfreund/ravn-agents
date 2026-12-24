import assert from "node:assert/strict";
import { test } from "node:test";
import { nextBefore } from "./api.ts";

const page = (...ids: string[]) => ids.map((id) => ({ proposal: { id } }));

test("nextBefore stops on a short page and on a server that ignores paging", () => {
  assert.equal(nextBefore(page("a", "b"), 2), "b");
  assert.equal(nextBefore(page("c"), 2, "b"), undefined);
  assert.equal(nextBefore(page(), 2, "b"), undefined);
  assert.equal(nextBefore(page("a", "b", "c"), 2), undefined); // `limit` ignored
  assert.equal(nextBefore(page("a", "b"), 2, "b"), undefined); // `before` ignored
});
