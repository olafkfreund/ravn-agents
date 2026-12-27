import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { getOutcomes } from "../lib/api";

export function Outcomes() {
  const [days, setDays] = useState(7);
  const query = useQuery({ queryKey: ["outcomes", days], queryFn: () => getOutcomes(days) });
  const data = query.data;
  return (
    <section className="space-y-4">
      <Link className="text-accent-2" to="/remediations">← Remediations</Link>
      <h2 className="font-display text-2xl font-bold">Command execution outcomes</h2>
      <label>Proposal creation window{" "}
        <select className="rounded border border-line bg-surface p-1" value={days} onChange={e => setDays(Number(e.target.value))}>
          {[1, 7, 30, 90].map(d => <option key={d} value={d}>{d} {d === 1 ? "day" : "days"}</option>)}
        </select>
      </label>
      {query.isError ? <p role="alert">{query.error.message}</p> : !data ? <p>Loading outcomes…</p> : (
        <>
          <p className="text-sm text-fg-mute">Proposals created from {data.start} until {data.end} (exclusive, UTC). Only proposals with an agent result are counted.</p>
          {!data.overall.total && <p>No reported command results for this window.</p>}
          <div className="overflow-x-auto rounded-xl border border-line bg-surface">
            <table className="w-full text-left text-sm [&_th]:p-3 [&_td]:p-3">
              <thead><tr><th>Template</th><th>Succeeded / results</th><th>Execution success</th><th>Mean time to resolve</th><th>Duration samples</th></tr></thead>
              <tbody>{[data.overall, ...data.templates].map(r => <tr key={r.template_id == null ? "overall" : `template:${r.template_id}`} className="border-t border-line">
                <th scope="row">{r.template_id ?? "Overall"}</th><td>{r.succeeded} / {r.total}</td>
                <td>{r.success_fraction == null ? "Unavailable" : `${(r.success_fraction * 100).toLocaleString(undefined, { maximumFractionDigits: 1 })}%`}</td>
                <td>{r.mean_seconds == null ? "Unavailable" : `${r.mean_seconds.toLocaleString()} s`}</td><td>{r.duration_samples}</td>
              </tr>)}</tbody>
            </table>
          </div>
        </>
      )}
    </section>
  );
}
