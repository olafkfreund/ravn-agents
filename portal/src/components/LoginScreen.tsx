import { useState, type FormEvent } from "react";
import { useAuth } from "../lib/AuthContext";
import { setToken } from "../lib/auth";

/** Shown when the control plane requires user auth and nobody is signed in. */
export function LoginScreen() {
  const { login, oidc, error } = useAuth();
  const [value, setValue] = useState("");

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setToken(value.trim());
    window.location.reload();
  }

  return (
    <div className="grid min-h-dvh place-items-center bg-bg px-4">
      <div className="w-full max-w-sm rounded-2xl border border-line bg-surface p-8 shadow-xl">
        <div className="mb-6 flex items-center gap-3">
          <span className="grid h-10 w-10 place-items-center rounded-xl bg-sev-notice/15 font-display text-xl font-bold text-sev-notice">
            R
          </span>
          <div>
            <h1 className="font-display text-2xl font-bold tracking-tight">Ravn</h1>
            <p className="text-xs text-fg-dim">control plane</p>
          </div>
        </div>

        {oidc ? (
          <>
            <p className="mb-6 text-sm text-fg-dim">
              Sign in with your organization account to view the fleet.
            </p>

            <button
              type="button"
              onClick={login}
              className="w-full rounded-lg bg-sev-notice px-4 py-2.5 text-sm font-semibold text-bg transition
                         hover:opacity-90
                         focus:outline-none focus:ring-2 focus:ring-sev-notice/50"
            >
              Sign in with SSO
            </button>
          </>
        ) : (
          <>
            <p className="mb-6 text-sm text-fg-dim">
              Enter the control plane API token to view the fleet.
            </p>

            <form onSubmit={handleSubmit} className="space-y-4">
              <div>
                <label htmlFor="api-token" className="mb-1.5 block text-xs font-medium text-fg-dim">
                  API token
                </label>
                <input
                  id="api-token"
                  type="password"
                  autoComplete="off"
                  required
                  pattern=".*\S.*"
                  value={value}
                  onChange={(e) => setValue(e.target.value)}
                  className="w-full rounded-lg border border-line bg-bg px-3 py-2 text-sm text-fg
                             placeholder:text-fg-mute focus:outline-none focus:ring-2 focus:ring-sev-notice/50"
                />
              </div>

              <button
                type="submit"
                className="w-full rounded-lg bg-sev-notice px-4 py-2.5 text-sm font-semibold text-bg transition
                           hover:opacity-90
                           focus:outline-none focus:ring-2 focus:ring-sev-notice/50"
              >
                Sign in
              </button>
            </form>
          </>
        )}

        {error && (
          <p className="mt-4 rounded-lg border border-sev-error/40 bg-sev-error/10 px-3 py-2 text-xs text-sev-error">
            {error}
          </p>
        )}
      </div>
    </div>
  );
}
