import { useEffect, useState, type FormEvent } from "react";
import {
  createSilence,
  deleteSilence,
  getMe,
  listSilences,
  remediationErrorMessage,
  type Role,
  type Silence,
  type SilenceKind,
  type SilenceMatchers,
} from "../lib/api";

const INPUT =
  "w-full rounded-md border border-line bg-bg px-3 py-1.5 font-mono text-xs text-fg focus:border-accent focus-ring";
const LABEL = "block text-[10px] font-mono uppercase tracking-[0.14em] text-fg-mute mb-1";

/** Active, scheduled or ended, by the browser clock (display only). */
function state(s: Silence, now: number): string {
  if (Date.parse(s.ends_at) <= now) return "ended";
  return Date.parse(s.starts_at) > now ? "scheduled" : "active";
}

function matchersText(m: SilenceMatchers): string {
  const parts = Object.entries(m.labels ?? {}).map(([k, v]) => `${k}=${v}`);
  for (const key of ["host", "template", "source", "namespace"] as const) {
    if (m[key]) parts.unshift(`${key}=${m[key]}`);
  }
  return parts.join(" ");
}

/** `k=v, k2=v2` → labels; blank pairs are skipped. */
function parseLabels(text: string): Record<string, string> {
  const labels: Record<string, string> = {};
  for (const pair of text.split(",")) {
    const [k, ...v] = pair.split("=");
    if (k.trim()) labels[k.trim()] = v.join("=").trim();
  }
  return labels;
}

const EMPTY_FORM = {
  kind: "silence" as SilenceKind,
  host: "",
  labels: "",
  template: "",
  source: "",
  namespace: "",
  starts_at: "",
  ends_at: "",
  reason: "",
};

export function Silences() {
  const [role, setRole] = useState<Role | null>(null);
  const [silences, setSilences] = useState<Silence[]>([]);
  const [error, setError] = useState("");
  const [form, setForm] = useState(EMPTY_FORM);
  const [busy, setBusy] = useState(false);
  const isAdmin = role === "admin";
  const maintenance = form.kind === "maintenance";

  const reload = () =>
    listSilences()
      .then(setSilences)
      .catch((err) => setError(remediationErrorMessage(err)));

  useEffect(() => {
    getMe()
      .then(setRole)
      .catch((err) => console.error("Error fetching role:", err));
    reload();
  }, []);

  const set = (key: keyof typeof EMPTY_FORM) => (e: { target: { value: string } }) =>
    setForm({ ...form, [key]: e.target.value });

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    const matchers: SilenceMatchers = {};
    const labels = parseLabels(form.labels);
    if (form.host.trim()) matchers.host = form.host.trim();
    if (Object.keys(labels).length) matchers.labels = labels;
    if (!maintenance) {
      if (form.template.trim()) matchers.template = form.template.trim();
      if (form.source.trim()) matchers.source = form.source.trim();
      if (form.namespace.trim()) matchers.namespace = form.namespace.trim();
    }
    setBusy(true);
    setError("");
    try {
      await createSilence({
        kind: form.kind,
        matchers,
        starts_at: form.starts_at ? new Date(form.starts_at).toISOString() : undefined,
        ends_at: form.ends_at ? new Date(form.ends_at).toISOString() : "",
        reason: form.reason,
      });
      setForm(EMPTY_FORM);
      await reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleDelete(id: string) {
    setError("");
    try {
      await deleteSilence(id);
      await reload();
    } catch (err) {
      setError(remediationErrorMessage(err));
    }
  }

  const now = Date.now();
  return (
    <div className="space-y-6">
      <div className="space-y-1">
        <h2 className="font-display text-2xl font-bold tracking-tight">Silences</h2>
        <p className="text-sm text-fg-mute">
          Silences and maintenance windows quiet notifications and hold auto-remediation for approval on what they
          match. Events are still stored.
        </p>
      </div>

      {error && <p className="text-xs text-sev-error font-mono">{error}</p>}

      <div className="rounded-xl border border-line bg-surface shadow-card overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="font-mono uppercase tracking-[0.14em] text-[10px] text-fg-mute">
            <tr>
              {["State", "Kind", "Matches", "Start", "End", "Reason", "By", ""].map((h) => (
                <th key={h} className="px-3 py-2 font-normal">
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {silences.length === 0 && (
              <tr>
                <td colSpan={8} className="px-3 py-4 text-fg-mute">
                  No silences.
                </td>
              </tr>
            )}
            {silences.map((s) => (
              <tr key={s.id} className="border-t border-line">
                <td className="px-3 py-2 font-mono">{state(s, now)}</td>
                <td className="px-3 py-2 font-mono">{s.kind}</td>
                <td className="px-3 py-2 font-mono">{matchersText(s.matchers)}</td>
                <td className="px-3 py-2">{new Date(s.starts_at).toLocaleString()}</td>
                <td className="px-3 py-2">{new Date(s.ends_at).toLocaleString()}</td>
                <td className="px-3 py-2">{s.reason}</td>
                <td className="px-3 py-2 font-mono">{s.created_by}</td>
                <td className="px-3 py-2 text-right">
                  {isAdmin && (
                    <button
                      type="button"
                      onClick={() => handleDelete(s.id)}
                      className="rounded-lg border border-sev-error/40 bg-sev-error/10 px-2.5 py-1 font-mono text-xs text-sev-error hover:bg-sev-error/20"
                    >
                      Delete
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {isAdmin && (
        <form onSubmit={handleCreate} className="rounded-xl border border-line bg-surface p-5 shadow-card space-y-4">
          <h3 className="font-display text-lg font-bold">New silence</h3>
          <div className="grid grid-cols-2 gap-4">
            <div>
              <label className={LABEL} htmlFor="silence-kind">
                Kind
              </label>
              <select id="silence-kind" value={form.kind} onChange={set("kind")} className={INPUT}>
                <option value="silence">silence</option>
                <option value="maintenance">maintenance window (host and labels)</option>
              </select>
            </div>
            <div>
              <label className={LABEL} htmlFor="silence-host">
                Host (glob)
              </label>
              <input id="silence-host" value={form.host} onChange={set("host")} className={INPUT} placeholder="web-*" />
            </div>
            <div>
              <label className={LABEL} htmlFor="silence-labels">
                Labels (k=v, k=v)
              </label>
              <input
                id="silence-labels"
                value={form.labels}
                onChange={set("labels")}
                className={INPUT}
                placeholder="env=prod"
              />
            </div>
            {!maintenance &&
              (["template", "source", "namespace"] as const).map((key) => (
                <div key={key}>
                  <label className={LABEL} htmlFor={`silence-${key}`}>
                    {key} (glob)
                  </label>
                  <input id={`silence-${key}`} value={form[key]} onChange={set(key)} className={INPUT} />
                </div>
              ))}
            <div>
              <label className={LABEL} htmlFor="silence-start">
                Start (empty: now)
              </label>
              <input
                id="silence-start"
                type="datetime-local"
                value={form.starts_at}
                onChange={set("starts_at")}
                className={INPUT}
              />
            </div>
            <div>
              <label className={LABEL} htmlFor="silence-end">
                End (at most 7 days)
              </label>
              <input
                id="silence-end"
                type="datetime-local"
                required
                value={form.ends_at}
                onChange={set("ends_at")}
                className={INPUT}
              />
            </div>
          </div>
          <div>
            <label className={LABEL} htmlFor="silence-reason">
              Reason
            </label>
            <input id="silence-reason" required value={form.reason} onChange={set("reason")} className={INPUT} />
          </div>
          <button
            type="submit"
            disabled={busy}
            className="rounded-lg border border-accent/40 bg-accent/10 px-3 py-1.5 font-mono text-xs uppercase tracking-wider text-accent hover:bg-accent/20 disabled:opacity-40"
          >
            Create
          </button>
        </form>
      )}
    </div>
  );
}
