import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { getPromotionSuggestions } from "../lib/api";

export function PromotionSuggestions() {
  const query = useQuery({ queryKey: ["promotion-suggestions"], queryFn: getPromotionSuggestions });
  const data = query.data;
  return (
    <section className="space-y-4">
      <Link className="text-accent-2" to="/remediations">← Remediations</Link>
      <h2 className="font-display text-2xl font-bold">Promotion suggestions</h2>
      {query.isError ? <p role="alert">{query.error.message}</p> : !data ? <p>Loading suggestions…</p> : (
        <>
          <p>At least {data.min_successes} verified successes in {data.window_days} days.
            {" "}Observed from <time>{data.start}</time> until <time>{data.end}</time> (exclusive, UTC).</p>
          {data.suggestions.length === 0 && <p>No scopes qualify in this window.</p>}
          {data.suggestions.map(s => (
            <article className="space-y-3 rounded-xl border border-line bg-surface p-4"
              key={JSON.stringify([s.template_id, s.template_version, s.tier, s.host, s.namespace])}>
              <h3 className="font-display text-lg font-bold">{s.template_id} · version {s.template_version}</h3>
              <p>Host <code>{s.host}</code> · {s.namespace === null ? "Non-workload event" : <>Namespace <code>{s.namespace}</code></>} · Tier {s.tier}</p>
              <p>{s.before_rule === null ? "Append to the policy." : `Insert before rule ${s.before_rule}.`}</p>
              <pre className="select-text overflow-x-auto rounded border border-line p-3"><code>{s.rule_toml}</code></pre>
              <details>
                <summary className="cursor-pointer">{s.successes} verified successes · Command records</summary>
                <ul className="mt-2 space-y-1">{s.evidence.map(e => (
                  <li key={e.command_id}><Link className="break-all font-mono text-sm text-accent-2 underline"
                    to={`/remediations/${e.proposal_id}`}>{e.command_id}</Link></li>
                ))}</ul>
              </details>
            </article>
          ))}
        </>
      )}
    </section>
  );
}
