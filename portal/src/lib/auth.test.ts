import { test } from "node:test";
import assert from "node:assert/strict";
import { authRequired, clearToken, getToken, logout, setToken } from "./auth.ts";

const store = new Map<string, string>();
const calls = { reload: 0, assign: [] as string[] };

Object.assign(globalThis, {
  sessionStorage: {
    getItem: (key: string) => store.get(key) ?? null,
    setItem: (key: string, value: string) => void store.set(key, value),
    removeItem: (key: string) => void store.delete(key),
  },
  window: {
    location: {
      reload: () => void calls.reload++,
      assign: (url: string) => void calls.assign.push(url),
    },
  },
});

test("authRequired covers OIDC and the static token", () => {
  assert.equal(authRequired({ enabled: false, tokenRequired: true }), true);
  assert.equal(authRequired({ enabled: true }), true);
  assert.equal(authRequired({ enabled: false }), false);
});

test("a rejected token is removed and reloads only once", () => {
  setToken("secret");
  assert.equal(getToken(), "secret");
  clearToken();
  assert.equal(getToken(), null);
  assert.equal(calls.reload, 1);
  clearToken();
  assert.equal(calls.reload, 1);
});

test("sign-out removes the token and returns to the root", () => {
  setToken("secret");
  logout();
  assert.equal(getToken(), null);
  assert.deepEqual(calls.assign, ["/"]);
});

// api.ts captures fetch and Request when it is imported, so stub them first.
let status = 200;
const NodeRequest = Request;
Object.assign(globalThis, {
  fetch: async () => Response.json({ role: "viewer" }, { status }),
  Request: class extends NodeRequest {
    constructor(url: string, init?: RequestInit) {
      super(new URL(url, "http://portal.test"), init);
    }
  },
});
const { api, getMe, listRemediations, TokenRejected } = await import("./api.ts");

test("getMe reports a rejected token and leaves dropping it to the caller", async () => {
  setToken("agent-token");
  for (status of [401, 403]) await assert.rejects(getMe(), TokenRejected);
  status = 500;
  await assert.rejects(getMe(), (e) => !(e instanceof TokenRejected));
  assert.equal(getToken(), "agent-token");
});

test("a 401 from any API call drops the token, a 403 keeps it", async () => {
  for (const call of [() => api.GET("/api/events"), listRemediations]) {
    setToken("secret");
    status = 403;
    await call().catch(() => {});
    assert.equal(getToken(), "secret");
    status = 401;
    await call().catch(() => {});
    assert.equal(getToken(), null);
  }
});
