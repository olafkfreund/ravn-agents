import createClient from "openapi-fetch";
import type { components, operations, paths } from "../api/schema";
import { clearToken, getToken } from "./auth.ts";

/** A persisted event, as returned by the control plane. */
export type StoredEvent = components["schemas"]["StoredEvent"];
/** A registered agent with status and labels. */
export type Agent = components["schemas"]["Agent"];
/** A grouping dimension (label key + values). */
export type CategoryDimension = components["schemas"]["CategoryDimension"];
/** The fleet shaped for the topology diagram. */
export type Topology = components["schemas"]["Topology"];
export type TopologyNode = components["schemas"]["TopologyNode"];

/** Typed control-plane client, generated from the server's OpenAPI spec.
 *  Uses the portal origin: in dev, Vite proxies /api to the backend; in prod the
 *  portal is served from the same origin as the API. */
export const api = createClient<paths>({ baseUrl: globalThis.location?.origin ?? "http://localhost" });

// Attach the user's bearer token (#26) to every API call, and drop it on 401
// so the app falls back to the login screen.
api.use({
  onRequest({ request }) {
    const token = getToken();
    if (token) request.headers.set("Authorization", `Bearer ${token}`);
    return request;
  },
  onResponse({ response }) {
    if (response.status === 401) clearToken();
    return response;
  },
});

/** API access role resolved by the control plane for the current user. */
export type Role = "admin" | "operator" | "viewer";

/** Raised when `/api/me` rejects the presented token (401 or 403). */
export class TokenRejected extends Error {
  constructor() {
    super("Token rejected");
    this.name = "TokenRejected";
  }
}

/** The caller's role from `/api/me` (admin when auth is disabled). */
export async function getMe(): Promise<Role> {
  const token = getToken();
  const res = await fetch("/api/me", {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  });
  if (res.status === 401 || res.status === 403) throw new TokenRejected();
  if (!res.ok) throw new Error("Failed to resolve role");
  const data = (await res.json()) as { role: Role };
  return data.role;
}

/** Server-side filters and cursor of `GET /api/events` (#236). */
export type EventFilters = NonNullable<operations["list_events"]["parameters"]["query"]>;
export type EventCursor = { before_at: string; before_id: string };

/** Fetch events, newest first, filtered on the server. */
export async function listEvents(limit = 100, filters: EventFilters = {}): Promise<StoredEvent[]> {
  const { data, error } = await api.GET("/api/events", {
    params: { query: { ...filters, limit } },
  });
  if (error) throw new Error("Failed to load events");
  return data ?? [];
}

/** Cursor of the next older page. Stops on a short page, and on a server
 *  that ignores the cursor (pre-#236), which returns the same page again. */
export function nextEventCursor(
  page: { occurred_at: string; id: string }[],
  size: number,
  prev?: EventCursor,
): EventCursor | undefined {
  const last = page.length === size ? page[size - 1] : undefined;
  return !last || last.id === prev?.before_id ? undefined : { before_at: last.occurred_at, before_id: last.id };
}

/** Fetch all registered agents. */
export async function listAgents(): Promise<Agent[]> {
  const { data, error } = await api.GET("/api/agents", {});
  if (error) throw new Error("Failed to load agents");
  return data ?? [];
}

/** Fetch grouping dimensions (label keys + values). */
export async function listCategories(): Promise<CategoryDimension[]> {
  const { data, error } = await api.GET("/api/categories", {});
  if (error) throw new Error("Failed to load categories");
  return data ?? [];
}

/** Replace an agent's labels (the category model). */
export async function setLabels(agentId: string, labels: Record<string, string>): Promise<void> {
  const { error } = await api.PUT("/api/agents/{id}/labels", {
    params: { path: { id: agentId } },
    body: labels,
  });
  if (error) throw new Error("Failed to save labels");
}

/** Fetch the topology view, optionally grouped by a label key. */
export async function getTopology(groupBy?: string): Promise<Topology> {
  const { data, error } = await api.GET("/api/topology", {
    params: { query: groupBy ? { group_by: groupBy } : {} },
  });
  if (error || !data) throw new Error("Failed to load topology");
  return data;
}

// ── Remediation (#115/#119) ────────────────────────────────────────────────
// These endpoints are not in the generated OpenAPI schema yet (the ravn-core
// types don't derive utoipa schemas), so they use plain fetch with local types.

export type RiskTier = "safe" | "guarded" | "dangerous";
export type ActionStatus =
  | "succeeded"
  | "precondition_failed"
  | "failed"
  | "rejected"
  | "frozen";

/** Who or what approved an action. */
export type ApprovalRef =
  | { kind: "policy_auto" }
  | { kind: "human"; user: string; approved_at: string };

/** The decision on a proposal (tagged by `decision`). */
export type Decision =
  | { decision: "pending" }
  | { decision: "approved"; by: ApprovalRef }
  | { decision: "rejected"; by: string; at: string; reason?: string | null }
  | { decision: "expired"; at: string };

export interface RemediationProposal {
  id: string;
  event_id: string;
  agent_id: string;
  host: string;
  template_id: string;
  template_version: number;
  risk_tier: RiskTier;
  params?: Record<string, string>;
  runbook_url?: string | null;
  policy_decision?: "auto" | "approve" | null;
  rationale: string;
  created_at: string;
}

export interface ActionResult {
  command_id: string;
  status: ActionStatus;
  detail?: string | null;
  observed_state?: string | null;
  finished_at: string;
}

/** The full lifecycle record of a remediation. */
export interface RemediationRecord {
  proposal: RemediationProposal;
  decision: Decision;
  command_id?: string | null;
  signature?: string | null;
  result?: ActionResult | null;
  /** #234: whether the fault stayed away for the soak window after a success. */
  effectiveness?: "soaking" | "effective" | "recurred" | null;
  updated_at: string;
}

/** Distinguishable failure reasons for the remediation API. */
export type RemediationErrorKind =
  | "unreachable"
  | "unauthorized"
  | "not_found"
  | "conflict"
  | "locked"
  | "server";

/** A failure talking to the remediation API, tagged with its cause. */
export class RemediationError extends Error {
  readonly kind: RemediationErrorKind;

  // No parameter property: the node test runner only strips types.
  constructor(kind: RemediationErrorKind, message: string) {
    super(message);
    this.kind = kind;
    this.name = "RemediationError";
  }
}

/** A user-facing message for a remediation API failure, by cause. */
export function remediationErrorMessage(error: unknown): string {
  const kind = error instanceof RemediationError ? error.kind : "unreachable";
  switch (kind) {
    case "not_found":
      return "This control plane has no remediation API. Update ravn-server — the /api/remediations endpoints ship with the self-healing loop (#115).";
    case "unauthorized":
      return "Not authorized to view remediations — sign in with an account that has access.";
    case "server":
      return "The control plane returned an error loading remediations.";
    case "conflict":
    case "locked":
      return error instanceof RemediationError && error.message
        ? error.message
        : "Action blocked by control plane state.";
    default:
      return "Couldn’t reach the control plane.";
  }
}

/** How long to wait for the control plane before giving up (ms). Bounds a hung
 *  request so the UI shows the actionable error instead of spinning forever. */
const REMEDIATION_TIMEOUT_MS = 8000;

/** Fetch a remediation endpoint with the bearer token, raising a typed
 *  RemediationError that distinguishes network / timeout / 401-403 / 404 / 5xx. */
async function remediationFetch(input: string, init?: RequestInit): Promise<Response> {
  const token = getToken();
  const headers = new Headers(init?.headers);
  if (token) headers.set("Authorization", `Bearer ${token}`);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REMEDIATION_TIMEOUT_MS);
  let res: Response;
  try {
    res = await fetch(input, { ...init, headers, signal: controller.signal });
  } catch {
    // Network failure or our timeout abort — either way, unreachable.
    throw new RemediationError("unreachable", "control plane unreachable or timed out");
  } finally {
    clearTimeout(timer);
  }
  if (res.status === 401 || res.status === 403) {
    if (res.status === 401) clearToken();
    throw new RemediationError("unauthorized", `unauthorized (${res.status})`);
  }
  if (res.status === 404) {
    throw new RemediationError("not_found", "remediation API not found (404)");
  }
  if (res.status === 409 || res.status === 423) {
    let msg = res.status === 423 ? "Remediation actions are frozen (423)" : "Remediation state conflict (409)";
    try {
      const text = await res.text();
      if (text) {
        try {
          const parsed = JSON.parse(text) as { error?: string; message?: string };
          msg = parsed.error || parsed.message || text;
        } catch {
          msg = text;
        }
      }
    } catch {
      // ignore body read error
    }
    throw new RemediationError(res.status === 423 ? "locked" : "conflict", msg);
  }
  if (!res.ok) {
    throw new RemediationError("server", `server error (${res.status})`);
  }
  return res;
}

/** List remediation records — pending proposals plus decided/executed history. */
export async function listRemediations(params?: {
  limit?: number;
  before?: string;
  pending?: boolean;
}): Promise<RemediationRecord[]> {
  const qs = new URLSearchParams();
  if (params?.limit !== undefined) qs.set("limit", String(params.limit));
  if (params?.before !== undefined) qs.set("before", params.before);
  if (params?.pending) qs.set("pending", "true");
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  const res = await remediationFetch(`/api/remediations${suffix}`);
  return (await res.json()) as RemediationRecord[];
}

/** `before` cursor for the next history page. Stops on a short page, and on a
 *  server that ignores `limit`/`before` (pre-#193), which returns more, or the
 *  same page again. */
export function nextBefore(
  page: { proposal: { id: string } }[],
  size: number,
  before?: string,
): string | undefined {
  const last = page.length === size ? page[size - 1].proposal.id : undefined;
  return last === before ? undefined : last;
}

/** Approve a pending remediation: signs a command and enqueues it for the agent.
 *  `true` when the approval was recorded and a second, different approver must
 *  approve before anything is queued (#245). */
export async function approveRemediation(id: string): Promise<boolean> {
  const res = await remediationFetch(`/api/remediations/${id}/approve`, { method: "POST" });
  const body = (await res.json()) as { awaiting_second_approver?: boolean };
  return body.awaiting_second_approver === true;
}

/** Reject a pending remediation. */
export async function rejectRemediation(id: string): Promise<void> {
  await remediationFetch(`/api/remediations/${id}/reject`, { method: "POST" });
}

export interface Transition {
  id: number;
  at: string;
  kind: string;
  actor: string;
  detail?: unknown;
}

export async function getRemediation(id: string) {
  const { data, response } = await api.GET("/api/remediations/{id}", { params: { path: { id } } });
  if (!data) throw new Error(response.status === 404 ? "Remediation not found." : "Could not load the remediation record.");
  return data;
}

export async function listKnowledge() {
  const { data } = await api.GET("/api/knowledge");
  if (!data) throw new Error("Could not load knowledge entries.");
  return data;
}

export async function getKnowledge(id: string) {
  const { data, response } = await api.GET("/api/knowledge/{id}", { params: { path: { id } } });
  if (!data) throw new Error(response.status === 404 ? "Knowledge entry not found." : "Could not load the knowledge entry.");
  return data;
}

export async function getPromotionSuggestions() {
  const { data } = await api.GET("/api/remediations/promotion-suggestions");
  if (!data) throw new Error("Could not load promotion suggestions.");
  return data;
}

export async function getOutcomes(days: number) {
  const { data } = await api.GET("/api/remediations/outcomes", { params: { query: { days } } });
  if (!data) throw new Error("Could not load remediation outcomes.");
  return data;
}

export type TimelineCursor = components["schemas"]["TimelineCursor"];

export async function getHostTimeline(host: string, cursor?: TimelineCursor, limit = 50) {
  const { data } = await api.GET("/api/hosts/timeline", { params: { query: { host, limit, ...cursor } } });
  if (!data) throw new Error("Could not load the host timeline.");
  return data;
}

export function safeRunbookUrl(raw?: string | null): string | undefined {
  if (!raw || raw !== raw.trim() || /[\p{Cc}\\]/u.test(raw)) return;
  const authority = /^https?:\/\/([^/?#]+)/i.exec(raw)?.[1];
  if (!authority || authority.includes("@")) return;
  try {
    const url = new URL(raw);
    if (url.hostname && !url.username && !url.password) return url.href;
  } catch { /* Invalid historical link. */ }
}

/** List append-only transitions for a remediation proposal. */
export async function listTransitions(id: string): Promise<Transition[]> {
  const res = await remediationFetch(`/api/remediations/${id}/transitions`);
  return (await res.json()) as Transition[];
}

/** One resolved check or step: a capability and its resolved arguments. */
export type ResolvedCapability = { capability: string } & Record<string, unknown>;

/** The exact actions approving a proposal would sign (#235). */
export interface StepPreview {
  preconditions: { check: ResolvedCapability; equals: string }[];
  steps: ResolvedCapability[];
  verify: { check: ResolvedCapability; equals: string; timeout_s: number } | null;
  rollback: "none" | "nix_generation" | { previous_revision: { namespace: string; deployment: string } };
}

export function rollbackText(policy: StepPreview["rollback"]): string {
  if (typeof policy === "string") return policy;
  const { namespace, deployment } = policy.previous_revision;
  return `Restore the pre-command pod template of Deployment ${namespace}/${deployment} if verification fails`;
}

/** The steps, checks and rollback approval would sign for a proposal. */
export async function previewRemediation(id: string): Promise<StepPreview> {
  const res = await remediationFetch(`/api/remediations/${encodeURIComponent(id)}/preview`);
  return (await res.json()) as StepPreview;
}

/** A user-facing message for a failed preview. A 404 is either an older
 *  server or a missing proposal; the response does not say which. */
export function previewErrorMessage(error: unknown): string {
  return error instanceof RemediationError && error.kind === "not_found"
    ? "No step preview: this control plane predates it (update ravn-server) or the proposal no longer exists."
    : remediationErrorMessage(error);
}

/** `capability key=value …`, for showing a resolved step as text. */
export function capabilityText({ capability, ...args }: ResolvedCapability): string {
  const pairs = Object.entries(args).map(([k, v]) => `${k}=${typeof v === "string" ? v : JSON.stringify(v)}`);
  return [capability, ...pairs].join(" ");
}

export interface ControlState {
  auto_remediation: boolean;
  freeze: boolean;
  version: number;
  updated_at: string;
  updated_by: string;
}

export interface ControlPatch {
  auto_remediation?: boolean;
  freeze?: boolean;
}

/** Fetch runtime control state (kill switch + freeze). */
export async function getControl(): Promise<ControlState> {
  const res = await remediationFetch("/api/control");
  return (await res.json()) as ControlState;
}

/** Update runtime control state (admin only). */
export async function putControl(patch: ControlPatch): Promise<ControlState> {
  const res = await remediationFetch("/api/control", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(patch),
  });
  return (await res.json()) as ControlState;
}

/** What an operator silence matches (#233); every present field must match. */
export interface SilenceMatchers {
  host?: string;
  labels?: Record<string, string>;
  template?: string;
  source?: string;
  namespace?: string;
}

export type SilenceKind = "silence" | "maintenance";

export interface Silence {
  id: string;
  kind: SilenceKind;
  matchers: SilenceMatchers;
  starts_at: string;
  ends_at: string;
  reason: string;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface SilenceSpec {
  kind: SilenceKind;
  matchers: SilenceMatchers;
  starts_at?: string;
  ends_at: string;
  reason: string;
}

/** Active, scheduled and recently ended silences and maintenance windows. */
export async function listSilences(): Promise<Silence[]> {
  const res = await remediationFetch("/api/silences");
  return (await res.json()) as Silence[];
}

/** Create a silence (admin only). A refused body throws the server's reason. */
export async function createSilence(spec: SilenceSpec): Promise<Silence> {
  const token = getToken();
  const res = await fetch("/api/silences", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: JSON.stringify(spec),
  });
  if (res.status === 401) clearToken();
  // remediationFetch drops the body of a 400 or 422, and here it is the reason.
  if (res.status === 400 || res.status === 422) throw new Error(await res.text());
  if (!res.ok) throw new Error(`could not create the silence (${res.status})`);
  return (await res.json()) as Silence;
}

/** Delete a silence (admin only). */
export async function deleteSilence(id: string): Promise<void> {
  await remediationFetch(`/api/silences/${encodeURIComponent(id)}`, { method: "DELETE" });
}

/** Fetch system settings with authentication. */
export async function getSettings(): Promise<Record<string, unknown>> {
  const res = await remediationFetch("/api/settings");
  return (await res.json()) as Record<string, unknown>;
}

/** Update system settings with authentication. */
export async function putSettings(payload: Record<string, unknown>): Promise<void> {
  await remediationFetch("/api/settings", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

// ── Incidents (#252) ───────────────────────────────────────────────────────
// Not in the OpenAPI schema, like the remediation endpoints.

export type IncidentStatus = "open" | "acknowledged" | "resolved";

export interface Incident {
  id: string;
  key: string;
  host: string;
  title: string;
  severity: string;
  status: IncidentStatus;
  opened_at: string;
  last_seen_at: string;
  event_count: number;
  acknowledged_at?: string | null;
  acknowledged_by?: string | null;
  resolved_at?: string | null;
  resolved_by?: string | null;
}

export interface IncidentRemediation {
  proposal_id: string;
  template_id: string;
  decision_state: string;
  proposal_created_at: string;
}

export interface IncidentDetail {
  incident: Incident;
  events: { id: string; occurred_at: string; severity: string; title: string }[];
  remediations: IncidentRemediation[];
}

/** List incidents, newest activity first; `active` means not resolved. */
export async function listIncidents(status?: IncidentStatus | "active"): Promise<Incident[]> {
  const res = await remediationFetch(`/api/incidents${status ? `?status=${status}` : ""}`);
  return (await res.json()) as Incident[];
}

export async function getIncident(id: string): Promise<IncidentDetail> {
  const res = await remediationFetch(`/api/incidents/${encodeURIComponent(id)}`);
  return (await res.json()) as IncidentDetail;
}

export async function acknowledgeIncident(id: string): Promise<void> {
  await remediationFetch(`/api/incidents/${encodeURIComponent(id)}/acknowledge`, { method: "POST" });
}

export async function resolveIncident(id: string): Promise<void> {
  await remediationFetch(`/api/incidents/${encodeURIComponent(id)}/resolve`, { method: "POST" });
}

/** A user-facing message for an incident API failure. */
export function incidentErrorMessage(error: unknown): string {
  const kind = error instanceof RemediationError ? error.kind : "unreachable";
  switch (kind) {
    case "conflict":
      return (error as RemediationError).message;
    case "not_found":
      return "Incident not found — it may have been removed, or this ravn-server predates incidents (#252).";
    case "unauthorized":
      return "Not authorized to view incidents — sign in with an account that has access.";
    case "server":
      return "The control plane returned an error loading incidents.";
    default:
      return "Couldn’t reach the control plane.";
  }
}

// ── System health / self-observability (#149) ──────────────────────────────

/** Self-observability snapshot from /api/system/health. */
export interface SystemHealth {
  kill_switch_active: boolean;
  inference_configured: boolean;
  circuit_breaker_trips_total: number;
  remediation_outcomes: Record<string, number>;
  inference_timeouts_total: number;
  command_channel_errors_total: number;
}

/** Fetch the system health snapshot. Returns null when the endpoint is absent
 *  (older control planes) so the caller can silently skip the banner. */
export async function getSystemHealth(): Promise<SystemHealth | null> {
  const token = getToken();
  try {
    const res = await fetch("/api/system/health", {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok) return null;
    return (await res.json()) as SystemHealth;
  } catch {
    return null;
  }
}
