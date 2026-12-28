import { useQuery } from "@tanstack/react-query";
import { Link, useParams } from "react-router-dom";
import { EventContent } from "../components/EventDrawer";
import { capabilityText, getRemediation, listTransitions, previewErrorMessage, previewRemediation, remediationErrorMessage, rollbackText, safeRunbookUrl } from "../lib/api";
import { absoluteTime, relativeTime } from "../lib/format";

export function RunbookLink({ url }: { url?: string | null }) {
  const href = safeRunbookUrl(url);
  return href ? <a href={href} target="_blank" rel="noopener noreferrer" className="text-accent-2 underline">Runbook</a> : null;
}

export function RemediationRecord() {
  const { id = "" } = useParams();
  const record = useQuery({ queryKey: ["remediation", id], queryFn: () => getRemediation(id), retry: false, refetchInterval: 5000 });
  const r = record.data;
  const transitionsQ = useQuery({ queryKey: ["remediation-transitions", id, r?.updated_at], queryFn: () => listTransitions(id), enabled: !!r });
  const previewQ = useQuery({ queryKey: ["remediation-preview", id], queryFn: () => previewRemediation(id), enabled: r?.decision === "pending", retry: false });
  if (record.isError) return <p role="alert">{record.error.message}</p>;
  if (!r) return <p>Loading remediation…</p>;
  return (
    <article className="space-y-5">
      <Link to="/remediations" className="text-accent-2">← Remediations</Link>
      <header>
        <h2 className="font-display text-2xl font-bold">{r.host} · {r.template_id}@{r.template_version}</h2>
        <p className="font-mono text-xs text-fg-mute">{r.id} · Created {absoluteTime(r.created_at)}</p>
      </header>
      <section className="space-y-2 rounded-xl border border-line bg-surface p-4">
        <h3 className="font-semibold">Decision and rationale</h3>
        <p>{r.rationale}</p>
        <p>{r.risk_tier} risk · {r.policy_decision ? `Policy decision: ${r.policy_decision}` : "Policy decision not recorded"}</p>
        <p>Decision: {r.decision}{r.actor && ` by ${r.actor}`}{r.decision_at && ` · ${absoluteTime(r.decision_at)}`}</p>
        {r.rejection_reason && <p>{r.rejection_reason}</p>}
        <RunbookLink url={r.runbook_url} />
      </section>
      <section className="space-y-2 rounded-xl border border-line bg-surface p-4">
        <h3 className="font-semibold">Current state</h3>
        <p>Command: {r.command_state ?? (r.command_id ? "disposition unavailable" : "none issued")}{r.command_id && ` · ${r.command_id}`}</p>
        {r.expires_at && <p>Command expiry: {absoluteTime(r.expires_at)}</p>}
        <p>Reported execution: {r.result_status ?? "no agent result"}{r.finished_at && ` · ${absoluteTime(r.finished_at)}`}</p>
        {r.detail && <p>{r.detail}</p>}
        {r.observed_state && <p>Observed state: {r.observed_state}</p>}
        <p>Effectiveness: {r.effectiveness ?? "unknown"} · Updated {absoluteTime(r.updated_at)}</p>
      </section>
      <section className="rounded-xl border border-line bg-surface p-4">
        <h3 className="font-semibold">Triggering event</h3>
        {r.event ? <><p>{r.event.title}</p><EventContent event={r.event} /></> : <p>Event unavailable · {r.event_id}</p>}
      </section>
      <section>
        <h3 className="font-semibold">Issued steps</h3>
        {r.issued_steps ? <ol className="list-decimal pl-5 font-mono text-sm">
          {r.issued_steps.map((step, i) => <li key={i}>{capabilityText(step)}</li>)}
        </ol> : <p>{r.command_id ? "Historical command unavailable." : "No command issued."}</p>}
      </section>
      {r.decision === "pending" && (
        <div className="space-y-2 border-t border-line pt-4">
          <h4 className="font-mono text-[11px] uppercase tracking-[0.14em] text-fg-mute">
            Steps approval will sign
          </h4>
          {previewQ.isLoading && <p className="text-xs text-fg-mute">Loading steps…</p>}
          {previewQ.isError && (
            <p className="text-xs text-sev-error">{previewErrorMessage(previewQ.error)}</p>
          )}
          {previewQ.data && (
            <div className="space-y-2 font-mono text-[11px]">
              <ol className="list-decimal space-y-1 pl-5 text-fg">
                {previewQ.data.steps.map((s, i) => (
                  <li key={i} className="break-all">{capabilityText(s)}</li>
                ))}
              </ol>
              {previewQ.data.preconditions.map((c, i) => (
                <div key={i} className="break-all text-fg-mute">
                  before: {capabilityText(c.check)} = {c.equals}
                </div>
              ))}
              {previewQ.data.verify && (
                <div className="break-all text-fg-mute">
                  verify: {capabilityText(previewQ.data.verify.check)} = {previewQ.data.verify.equals} within{" "}
                  {previewQ.data.verify.timeout_s}s
                </div>
              )}
              <div className="text-fg-mute">rollback: {rollbackText(previewQ.data.rollback)}</div>
            </div>
          )}
        </div>
      )}

      <div className="space-y-2 border-t border-line pt-4">
        <h4 className="font-mono text-[11px] uppercase tracking-[0.14em] text-fg-mute">
          Transitions
        </h4>
        {transitionsQ.isLoading && <p className="text-xs text-fg-mute">Loading transitions…</p>}
        {transitionsQ.isError && (
          <p className="text-xs text-sev-error">{remediationErrorMessage(transitionsQ.error)}</p>
        )}
        {transitionsQ.data && transitionsQ.data.length === 0 && (
          <p className="text-xs text-fg-mute">No transitions recorded.</p>
        )}
        {transitionsQ.data && transitionsQ.data.length > 0 && (
          <ul className="space-y-2">
            {transitionsQ.data.map((t) => (
              <li key={t.id} className="rounded-lg border border-line bg-surface-2 p-2.5 text-xs space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono font-semibold text-fg">{t.kind}</span>
                  <span className="font-mono text-[11px] text-fg-mute" title={absoluteTime(t.at)}>
                    {relativeTime(t.at)}
                  </span>
                </div>
                <div className="font-mono text-[11px] text-fg-mute">actor: {t.actor}</div>
                {t.detail != null && <pre className="whitespace-pre-wrap break-words">{JSON.stringify(t.detail, null, 2)}</pre>}
              </li>
            ))}
          </ul>
        )}
      </div>
    </article>
  );
}
