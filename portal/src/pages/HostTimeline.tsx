import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { getHostTimeline, type TimelineCursor } from "../lib/api";
import { absoluteTime } from "../lib/format";

export function HostTimeline() {
  const [params] = useSearchParams();
  const host = params.get("host");
  return host ? <Timeline key={host} host={host} /> : <p role="alert">Select a host from the <Link to="/agents" className="underline">agent registry</Link>.</p>;
}

function Timeline({ host }: { host: string }) {
  const [cursor, setCursor] = useState<TimelineCursor>();
  const query = useQuery({ queryKey: ["host-timeline", host, cursor], queryFn: () => getHostTimeline(host, cursor) });
  const data = query.data;
  return (
    <section className="space-y-4">
      <Link className="text-accent-2" to="/agents">← Agents</Link>
      <h2 className="font-display text-2xl font-bold">Host timeline · {host}</h2>
      {query.isError ? <p role="alert">{query.error.message}</p> : !data ? <p>Loading history…</p> : (
        <>
          {data.rows.length === 0 && <p>No history for this host.</p>}
          <ol className="divide-y divide-line">{data.rows.map(r => <li key={`${r.kind}:${r.id}`} className="py-2">
            <p className="font-mono text-xs text-fg-mute">{absoluteTime(r.at)} · {r.kind} · {r.source ?? r.decision}</p>
            {r.kind === "proposal" ? <Link to={`/remediations/${r.id}`} className="text-accent-2 underline">{r.title}</Link> : <p>{r.title}</p>}
          </li>)}</ol>
          <div className="flex gap-4">
            {cursor && <button className="text-accent-2 underline" onClick={() => setCursor(undefined)}>Newest</button>}
            {data.next && <button className="text-accent-2 underline" onClick={() => setCursor(data.next ?? undefined)}>Older</button>}
          </div>
        </>
      )}
    </section>
  );
}
