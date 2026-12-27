import { useEffect } from "react";
import type { StoredEvent } from "../lib/api";
import { absoluteTime, severityMeta, severityVar, sourceLabel } from "../lib/format";
import { SilencedBadge } from "./EventsTable";

function Field({ label, value, mono = true }: { label: string; value: string; mono?: boolean }) {
  return (
    <div>
      <dt className="font-mono text-[10px] uppercase tracking-[0.14em] text-fg-mute">{label}</dt>
      <dd className={`mt-0.5 break-words text-sm text-fg-dim ${mono ? "font-mono" : ""}`}>{value}</dd>
    </div>
  );
}

/** One read-only check from `payload.evidence` (#251); the payload stays untyped. */
type EvidenceItem = { check: { kind: string; [field: string]: unknown }; ok: boolean; output: string; truncated?: boolean };

function evidenceLabel({ kind, ...fields }: EvidenceItem["check"]): string {
  const args = Object.values(fields).filter((v) => v !== null && v !== undefined);
  return [kind.replace(/_/g, " "), ...args].join(" ");
}

export function EventDrawer({ event, onClose }: { event: StoredEvent | null; onClose: () => void }) {
  useEffect(() => {
    if (!event) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [event, onClose]);

  if (!event) return null;
  const m = severityMeta(event.severity);
  const expl = (event.explanation ?? null) as unknown as {
    text?: string;
    suggested_check?: string;
    model?: string;
  } | null;
  const rawEvidence = (event.payload as { evidence?: unknown }).evidence;
  // Skip malformed items: any payload's `extra` can carry an `evidence` key.
  const evidence = Array.isArray(rawEvidence)
    ? (rawEvidence as EvidenceItem[]).filter((i) => typeof i?.check?.kind === "string" && typeof i.output === "string")
    : [];
  const changes = event.recent_changes as { at: string; kind: string; summary: string }[] | null | undefined;

  return (
    <div className="fixed inset-0 z-50">
      <div className="absolute inset-0 bg-black/50 backdrop-blur-sm animate-fade-in" onClick={onClose} />
      <aside
        className="absolute inset-y-0 right-0 flex w-full animate-slide-in flex-col border-l border-line bg-surface shadow-drawer sm:max-w-xl"
        role="dialog"
        aria-modal="true"
      >
        {/* Header */}
        <div className="flex items-start gap-3 border-b border-line p-5" style={{ borderTopColor: severityVar(event.severity) }}>
          <span className="mt-1 h-2.5 w-2.5 shrink-0 rounded-full" style={{ background: severityVar(event.severity) }} />
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2">
              <span className={`text-xs font-semibold uppercase tracking-wide ${m.text}`}>{m.label}</span>
              <span className="font-mono text-[11px] text-fg-mute">· {sourceLabel(event.source)}</span>
              <SilencedBadge by={event.silenced_by} />
            </div>
            <h2 className="mt-1 font-display text-xl font-bold leading-snug">{event.title}</h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close"
            className="grid h-8 w-8 shrink-0 place-items-center rounded-lg border border-line text-fg-dim hover:text-fg"
          >
            ✕
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 space-y-6 overflow-y-auto p-5">
          {/* Explanation — Ravn's differentiator */}
          <section className={`rounded-xl border p-4 ${expl?.text ? "border-accent-2/40 bg-accent-2/8" : "border-line bg-surface-2"}`}>
            <div className="mb-2 flex items-center gap-2">
              <span className="text-accent-2">✦</span>
              <h3 className="font-mono text-[11px] uppercase tracking-[0.16em] text-fg-dim">
                Explanation
              </h3>
            </div>
            {expl?.text ? (
              <>
                <p className="text-sm leading-relaxed text-fg">{expl.text}</p>
                {expl.suggested_check && (
                  <div className="mt-3">
                    <p className="font-mono text-[10px] uppercase tracking-wider text-fg-mute">Suggested check</p>
                    <pre className="mt-1 overflow-x-auto rounded-lg border border-line bg-bg p-3 font-mono text-xs text-accent-2">
{expl.suggested_check}</pre>
                  </div>
                )}
                {expl.model && <p className="mt-2 font-mono text-[10px] text-fg-mute">via {expl.model}</p>}
              </>
            ) : (
              <p className="text-sm leading-relaxed text-fg-mute">
                No explanation yet. Local inference attaches a plain-language summary and a suggested
                check once the model has processed this event — detection never waits on it.
              </p>
            )}
          </section>

          {/* Recent changes before a fault (#253) */}
          {Array.isArray(changes) && (
            <div>
              <p className="mb-1.5 font-mono text-[10px] uppercase tracking-[0.14em] text-fg-mute">Recent changes</p>
              {changes.length === 0 ? (
                <p className="text-sm text-fg-mute">No changes seen in the hour before.</p>
              ) : (
                <ul className="space-y-1 text-sm text-fg-dim">
                  {changes.map((c, i) => (
                    <li key={i} className="break-words">
                      <span className="font-mono text-xs text-fg-mute">{absoluteTime(c.at)}</span> · {c.kind} · {c.summary}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}

          {/* Metadata */}
          <dl className="grid grid-cols-2 gap-4">
            <Field label="Host" value={event.host} />
            <Field label="Source" value={sourceLabel(event.source)} />
            <Field label="Occurred" value={absoluteTime(event.occurred_at)} />
            <Field label="Received" value={absoluteTime(event.received_at)} />
            <Field label="Agent" value={event.agent_id} />
            <Field label="Event ID" value={event.id} />
          </dl>

          {event.category_hints.length > 0 && (
            <div>
              <p className="mb-1.5 font-mono text-[10px] uppercase tracking-[0.14em] text-fg-mute">Categories</p>
              <div className="flex flex-wrap gap-1.5">
                {event.category_hints.map((c) => (
                  <span key={c} className="rounded-full border border-line bg-surface-2 px-2 py-0.5 text-xs text-fg-dim">
                    {c}
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* Evidence (#251): output is rendered as text, never as HTML */}
          {evidence.length > 0 && (
            <section>
              <p className="mb-1.5 font-mono text-[10px] uppercase tracking-[0.14em] text-fg-mute">Evidence</p>
              <ul className="space-y-3">
                {evidence.map((item, i) => (
                  <li key={i}>
                    <p className="font-mono text-xs text-fg-dim">
                      {evidenceLabel(item.check)}{" "}
                      <span className={item.ok ? "text-fg-mute" : "text-sev-error"}>
                        {item.ok ? "ok" : "failed"}
                      </span>
                      {item.truncated && <span className="text-fg-mute"> (truncated)</span>}
                    </p>
                    <pre className="mt-1 overflow-x-auto rounded-lg border border-line bg-bg p-3 font-mono text-xs leading-relaxed text-fg-dim">
{item.output}</pre>
                  </li>
                ))}
              </ul>
            </section>
          )}

          {/* Raw payload */}
          <div>
            <p className="mb-1.5 font-mono text-[10px] uppercase tracking-[0.14em] text-fg-mute">Payload</p>
            <pre className="overflow-x-auto rounded-lg border border-line bg-bg p-3 font-mono text-xs leading-relaxed text-fg-dim">
{JSON.stringify(event.payload, null, 2)}</pre>
          </div>
        </div>
      </aside>
    </div>
  );
}
