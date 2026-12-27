import { useQuery } from "@tanstack/react-query";
import { Link, useParams } from "react-router-dom";
import { getKnowledge, listKnowledge } from "../lib/api";
import { absoluteTime } from "../lib/format";

export function Knowledge() {
  const { id } = useParams();
  return id ? <Entry id={id} /> : <EntryList />;
}

function Entry({ id }: { id: string }) {
  const entry = useQuery({ queryKey: ["knowledge", id], queryFn: () => getKnowledge(id), retry: false });
  return (
    <section className="space-y-4">
      <Link className="text-accent-2" to="/knowledge">← Knowledge</Link>
      <h2 className="font-display text-2xl font-bold">Knowledge entry</h2>
      {entry.isError && <p role="alert">{entry.error.message}</p>}
      {entry.isLoading && <p>Loading entry…</p>}
      {entry.data && <pre className="whitespace-pre-wrap break-words rounded-xl border border-line bg-surface p-4 text-sm">{entry.data.markdown}</pre>}
    </section>
  );
}

function EntryList() {
  const list = useQuery({ queryKey: ["knowledge"], queryFn: listKnowledge });
  return (
    <section className="space-y-4">
      <h2 className="font-display text-2xl font-bold">Knowledge</h2>
      {list.isError && <p role="alert">{list.error.message}</p>}
      {list.isLoading && <p>Loading entries…</p>}
      {list.data?.length === 0 && <p>No knowledge entries.</p>}
      {list.data && list.data.length > 0 && (
        <ul className="divide-y divide-line rounded-xl border border-line bg-surface">
          {list.data.map(item => <li key={item.id} className="p-4">
            <Link className="font-semibold text-accent-2 underline" to={`/knowledge/${item.id}`}>{item.fault_signature}</Link>
            <p className="text-sm text-fg-mute">{item.template_used} · Last seen {absoluteTime(item.last_seen)}</p>
          </li>)}
        </ul>
      )}
    </section>
  );
}
