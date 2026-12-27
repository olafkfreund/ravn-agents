import { useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  acknowledgeIncident,
  getIncident,
  getMe,
  incidentErrorMessage,
  listIncidents,
  resolveIncident,
  type IncidentStatus,
} from "../lib/api";
import { absoluteTime, relativeTime, severityMeta, severityVar } from "../lib/format";

type Tab = IncidentStatus | "active" | "all";

const TABS: { id: Tab; label: string }[] = [
  { id: "active", label: "Active" },
  { id: "open", label: "Open" },
  { id: "acknowledged", label: "Acknowledged" },
  { id: "resolved", label: "Resolved" },
  { id: "all", label: "All" },
];

const STATUS_CLS: Record<IncidentStatus, string> = {
  open: "border-sev-error/40 bg-sev-error/10 text-sev-error",
  acknowledged: "border-sev-warning/40 bg-sev-warning/10 text-sev-warning",
  resolved: "border-sev-notice/40 bg-sev-notice/10 text-sev-notice",
};

/** Incidents (#252): events of one fault on one host, open until cleared or resolved. */
export function Incidents() {
  const qc = useQueryClient();
  const [tab, setTab] = useState<Tab>("active");
  const [selected, setSelected] = useState<string | null>(null);
  const roleQ = useQuery({ queryKey: ["me"], queryFn: getMe });
  const isAdmin = roleQ.data === "admin";
  const listQ = useQuery({
    queryKey: ["incidents", tab],
    queryFn: () => listIncidents(tab === "all" ? undefined : tab),
    refetchInterval: 15_000,
  });
  const detailQ = useQuery({
    queryKey: ["incidents", "detail", selected],
    queryFn: () => getIncident(selected as string),
    enabled: selected !== null,
    refetchInterval: 15_000,
  });
  const done = () => qc.invalidateQueries({ queryKey: ["incidents"] });
  const acknowledge = useMutation({ mutationFn: acknowledgeIncident, onSuccess: done });
  const resolve = useMutation({ mutationFn: resolveIncident, onSuccess: done });
  const busy = acknowledge.isPending || resolve.isPending;
  const actionError = acknowledge.error ?? resolve.error;
  const incidents = listQ.data ?? [];
  const detail = detailQ.data;

  return (
    <div className="space-y-6">
      <div>
        <h2 className="font-display text-2xl font-bold tracking-tight">Incidents</h2>
        <p className="text-sm text-fg-mute">
          Repeated events of one fault on one host, grouped. Cleared faults resolve themselves.
        </p>
      </div>

      <div className="flex w-fit gap-1 rounded-lg border border-line bg-surface-2 p-0.5" role="tablist">
        {TABS.map((t) => (
          <button
            key={t.id}
            role="tab"
            aria-selected={tab === t.id}
            onClick={() => setTab(t.id)}
            className={`rounded-md px-2.5 py-1 text-xs font-semibold transition-colors focus-ring ${
              tab === t.id ? "bg-surface text-fg shadow-sm" : "text-fg-mute hover:text-fg"
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {listQ.isLoading && <p className="text-muted">Loading…</p>}
      {listQ.error && (
        <div className="rounded-xl border border-sev-error/40 bg-sev-error/8 p-6 text-center text-sev-error">
          {incidentErrorMessage(listQ.error)}
        </div>
      )}
      {actionError && (
        <div className="rounded-lg border border-sev-error/40 bg-sev-error/10 px-3 py-2 text-sm text-sev-error">
          {incidentErrorMessage(actionError)}
        </div>
      )}
      {!isAdmin && roleQ.data && (
        <div className="rounded-lg border border-line bg-surface-2 px-3 py-2 text-sm text-fg-mute">
          You’re signed in as <span className="text-fg">viewer</span> — acknowledging and resolving
          requires the admin role.
        </div>
      )}

      {listQ.data && incidents.length === 0 && (
        <div className="rounded-xl border border-dashed border-line bg-surface p-10 text-center">
          <p className="text-3xl">✓</p>
          <p className="mt-2 font-display text-lg font-bold">No incidents here</p>
        </div>
      )}

      {incidents.length > 0 && (
        <div className="overflow-x-auto rounded-xl border border-line bg-surface shadow-card">
          <table className="w-full border-collapse text-sm">
            <thead>
              <tr className="border-b border-line text-left font-mono text-[10px] uppercase tracking-[0.14em] text-fg-mute">
                <th className="w-1" />
                <th className="px-4 py-2.5 font-medium">Status</th>
                <th className="px-4 py-2.5 font-medium">Severity</th>
                <th className="px-4 py-2.5 font-medium">Host</th>
                <th className="px-4 py-2.5 font-medium">Incident</th>
                <th className="px-4 py-2.5 text-right font-medium">Events</th>
                <th className="px-4 py-2.5 text-right font-medium">Opened</th>
                <th className="px-4 py-2.5 text-right font-medium">Last seen</th>
              </tr>
            </thead>
            <tbody>
              {incidents.map((i) => (
                <tr
                  key={i.id}
                  onClick={() => setSelected(i.id === selected ? null : i.id)}
                  className={`cursor-pointer border-b border-line-soft transition-colors last:border-0 ${
                    selected === i.id ? "bg-accent/8" : "hover:bg-surface-2"
                  }`}
                >
                  <td className="p-0">
                    <span className="block h-full w-1" style={{ background: severityVar(i.severity) }} />
                  </td>
                  <td className="px-4 py-3">
                    <span className={`rounded-full border px-2 py-0.5 font-mono text-[10px] uppercase tracking-wider ${STATUS_CLS[i.status]}`}>
                      {i.status}
                    </span>
                  </td>
                  <td className={`px-4 py-3 ${severityMeta(i.severity).text}`}>{severityMeta(i.severity).label}</td>
                  <td className="px-4 py-3 font-semibold">{i.host}</td>
                  <td className="px-4 py-3">
                    <button
                      type="button"
                      className="text-left font-medium text-fg hover:text-accent focus-ring"
                      aria-expanded={selected === i.id}
                    >
                      {i.title}
                    </button>
                  </td>
                  <td className="px-4 py-3 text-right font-mono">{i.event_count}</td>
                  <td className="px-4 py-3 text-right font-mono text-[11px] text-fg-mute" title={absoluteTime(i.opened_at)}>
                    {relativeTime(i.opened_at)}
                  </td>
                  <td className="px-4 py-3 text-right font-mono text-[11px] text-fg-mute" title={absoluteTime(i.last_seen_at)}>
                    {relativeTime(i.last_seen_at)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {selected && detailQ.error && (
        <div className="rounded-lg border border-sev-error/40 bg-sev-error/10 px-3 py-2 text-sm text-sev-error">
          {incidentErrorMessage(detailQ.error)}
        </div>
      )}
      {selected && detail && (
        <section className="space-y-4 rounded-xl border border-line bg-surface p-4 shadow-card">
          <div className="flex flex-wrap items-center gap-2">
            <span className={`rounded-full border px-2 py-0.5 font-mono text-[10px] uppercase tracking-wider ${STATUS_CLS[detail.incident.status]}`}>
              {detail.incident.status}
            </span>
            <span className="font-semibold">{detail.incident.title}</span>
            <span className="font-mono text-[11px] text-fg-mute">{detail.incident.key}</span>
          </div>
          <p className="text-xs text-fg-mute">
            {detail.incident.acknowledged_by && <>Acknowledged by {detail.incident.acknowledged_by}. </>}
            {detail.incident.resolved_by && <>Resolved by {detail.incident.resolved_by}.</>}
          </p>
          <div className="flex flex-wrap gap-2">
            <button
              onClick={() => acknowledge.mutate(detail.incident.id)}
              disabled={!isAdmin || busy || detail.incident.status !== "open"}
              className="rounded-lg border border-sev-warning/40 bg-sev-warning/10 px-3 py-1.5 text-sm font-semibold text-sev-warning transition-colors hover:bg-sev-warning/20 focus-ring disabled:cursor-not-allowed disabled:opacity-40"
            >
              Acknowledge
            </button>
            <button
              onClick={() => resolve.mutate(detail.incident.id)}
              disabled={!isAdmin || busy || detail.incident.status === "resolved"}
              className="rounded-lg border border-sev-notice/40 bg-sev-notice/10 px-3 py-1.5 text-sm font-semibold text-sev-notice transition-colors hover:bg-sev-notice/20 focus-ring disabled:cursor-not-allowed disabled:opacity-40"
            >
              Resolve
            </button>
          </div>

          <div>
            <h3 className="font-mono text-[11px] uppercase tracking-[0.14em] text-fg-mute">
              Events · {detail.events.length}
            </h3>
            <ul className="mt-2 space-y-1 text-sm">
              {detail.events.map((e) => (
                <li key={e.id} className="flex gap-3">
                  <span className="font-mono text-[11px] text-fg-mute" title={absoluteTime(e.occurred_at)}>
                    {relativeTime(e.occurred_at)}
                  </span>
                  <span className={severityMeta(e.severity).text}>{e.title}</span>
                </li>
              ))}
            </ul>
          </div>

          <div>
            <h3 className="font-mono text-[11px] uppercase tracking-[0.14em] text-fg-mute">
              Remediations · {detail.remediations.length}
            </h3>
            {detail.remediations.length === 0 && <p className="mt-2 text-sm text-fg-mute">None started.</p>}
            <ul className="mt-2 space-y-1 text-sm">
              {detail.remediations.map((r) => (
                <li key={r.proposal_id} className="flex gap-3">
                  <Link to={`/remediations/${r.proposal_id}`} className="font-mono text-accent hover:underline focus-ring">
                    {r.template_id}
                  </Link>
                  <span className="text-fg-dim">{r.decision_state}</span>
                  <span className="font-mono text-[11px] text-fg-mute" title={absoluteTime(r.proposal_created_at)}>
                    {relativeTime(r.proposal_created_at)}
                  </span>
                </li>
              ))}
            </ul>
          </div>
        </section>
      )}
    </div>
  );
}
