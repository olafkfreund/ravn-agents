import { useState, useEffect } from "react";
import {
  getControl,
  getMe,
  getSettings,
  putControl,
  putSettings,
  type ControlState,
  type Role,
} from "../lib/api";

const REDACTED = "__redacted__";

export function Settings() {
  // Control State (GET/PUT /api/control)
  const [role, setRole] = useState<Role | null>(null);
  const [control, setControl] = useState<ControlState | null>(null);
  const [controlBusy, setControlBusy] = useState(false);
  const [confirmFreeze, setConfirmFreeze] = useState(false);
  const [controlError, setControlError] = useState("");
  const isAdmin = role === "admin";

  // Knowledge Connector Settings
  const [localRunbooksDir, setLocalRunbooksDir] = useState("");
  const [githubWikiDir, setGithubWikiDir] = useState("");
  const [backstageEnabled, setBackstageEnabled] = useState(false);
  const [backstageUrl, setBackstageUrl] = useState("");
  const [backstageToken, setBackstageToken] = useState("");
  const [confluenceEnabled, setConfluenceEnabled] = useState(false);
  const [confluenceUrl, setConfluenceUrl] = useState("");
  const [confluenceUser, setConfluenceUser] = useState("");
  const [confluenceToken, setConfluenceToken] = useState("");
  const [notionEnabled, setNotionEnabled] = useState(false);
  const [notionApiKey, setNotionApiKey] = useState("");
  const [redactedSecrets, setRedactedSecrets] = useState({
    backstage: false,
    confluence: false,
    notion: false,
  });

  const [savedMessage, setSavedMessage] = useState("");

  // Fetch role, control state, and settings from API on mount
  useEffect(() => {
    localStorage.removeItem("ravn_mcp_servers"); // #213: the card that wrote this list is gone

    getMe()
      .then(setRole)
      .catch((err) => console.error("Error fetching role:", err));

    getControl()
      .then(setControl)
      .catch((err) => console.error("Error fetching control state:", err));

    getSettings()
      .then((data: Record<string, unknown>) => {
        const k = data.knowledge as Record<string, unknown> | undefined;
        if (k) {
          setLocalRunbooksDir((k.local_runbooks_dir as string | undefined) ?? "");
          setGithubWikiDir((k.github_wiki_dir as string | undefined) ?? "");
          setBackstageEnabled((k.backstage_enabled as boolean | undefined) ?? false);
          setBackstageUrl((k.backstage_url as string | undefined) ?? "");
          const bsTok = (k.backstage_token as string | undefined) ?? "";
          setBackstageToken(bsTok === REDACTED ? "" : bsTok);
          setConfluenceEnabled((k.confluence_enabled as boolean | undefined) ?? false);
          setConfluenceUrl((k.confluence_url as string | undefined) ?? "");
          setConfluenceUser((k.confluence_user as string | undefined) ?? "");
          const cfTok = (k.confluence_token as string | undefined) ?? "";
          setConfluenceToken(cfTok === REDACTED ? "" : cfTok);
          setNotionEnabled((k.notion_enabled as boolean | undefined) ?? false);
          const nKey = (k.notion_api_key as string | undefined) ?? "";
          setNotionApiKey(nKey === REDACTED ? "" : nKey);
          setRedactedSecrets({
            backstage: bsTok === REDACTED,
            confluence: cfTok === REDACTED,
            notion: nKey === REDACTED,
          });
        }
      })
      .catch((err) => console.error("Error fetching settings:", err));
  }, []);

  const handleToggleAuto = async (next: boolean) => {
    if (!isAdmin || controlBusy) return;
    setControlBusy(true);
    setControlError("");
    try {
      const updated = await putControl({ auto_remediation: next });
      setControl(updated);
    } catch (err) {
      setControlError(err instanceof Error ? err.message : "Failed to update auto-remediation");
    } finally {
      setControlBusy(false);
    }
  };

  const handleConfirmFreeze = async (next: boolean) => {
    if (!isAdmin || controlBusy) return;
    setControlBusy(true);
    setControlError("");
    try {
      const updated = await putControl({ freeze: next });
      setControl(updated);
      setConfirmFreeze(false);
    } catch (err) {
      setControlError(err instanceof Error ? err.message : "Failed to update freeze state");
    } finally {
      setControlBusy(false);
    }
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    const payload = {
      knowledge: {
        local_runbooks_dir: localRunbooksDir,
        github_wiki_dir: githubWikiDir,
        backstage_enabled: backstageEnabled,
        backstage_url: backstageUrl,
        backstage_token: redactedSecrets.backstage && backstageToken === "" ? REDACTED : backstageToken,
        confluence_enabled: confluenceEnabled,
        confluence_url: confluenceUrl,
        confluence_user: confluenceUser,
        confluence_token: redactedSecrets.confluence && confluenceToken === "" ? REDACTED : confluenceToken,
        notion_enabled: notionEnabled,
        notion_api_key: redactedSecrets.notion && notionApiKey === "" ? REDACTED : notionApiKey,
      },
    };

    try {
      await putSettings(payload);
      setSavedMessage("Configuration saved successfully ✓");
    } catch {
      setSavedMessage("Error saving configuration ✗");
    }
    setTimeout(() => setSavedMessage(""), 3000);
  };

  // Client configuration from docs/mcp-server.md
  const mcpConfigCode = JSON.stringify(
    {
      mcpServers: {
        ravn: {
          command: "ravn-mcp",
          args: [],
          env: {
            RAVN_MCP_URL: "https://ravn.internal.example.com",
            RAVN_MCP_TOKEN: "<viewer-token>"
          }
        }
      }
    },
    null,
    2
  );

  return (
    <div className="space-y-6 max-w-4xl pb-12">
      <div>
        <h2 className="font-display text-2xl font-bold tracking-tight">System Settings</h2>
        <p className="text-sm text-fg-mute">Configure agent self-healing policy and knowledge sources.</p>
      </div>

      <form onSubmit={handleSave} className="space-y-6">
        {/* Auto-Remediation & Freeze Panel (GET/PUT /api/control) */}
        <div className="rounded-xl border border-line bg-surface p-5 shadow-card space-y-4">
          <div className="flex items-start justify-between">
            <div className="space-y-1">
              <h3 className="font-display text-lg font-bold">Auto-Remediation &amp; Freeze</h3>
              <p className="text-xs text-fg-mute">
                Runtime kill switch and emergency freeze. Changes apply immediately across all replicas.
              </p>
            </div>
            <label className={`relative inline-flex items-center select-none ${isAdmin && !controlBusy ? "cursor-pointer" : "cursor-not-allowed opacity-50"}`}>
              <input
                type="checkbox"
                checked={control?.auto_remediation ?? false}
                disabled={!isAdmin || controlBusy || !control}
                onChange={(e) => handleToggleAuto(e.target.checked)}
                className="sr-only peer"
              />
              <div className="w-11 h-6 bg-surface-2 peer-focus:outline-none rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-fg-mute after:border-line after:border after:rounded-full after:h-5 after:w-5 after:transition-all peer-checked:bg-accent peer-checked:after:bg-surface"></div>
            </label>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-line bg-surface-2 p-3">
            <div className="space-y-0.5">
              <div className="text-sm font-semibold text-fg">
                Emergency Freeze {control?.freeze ? "(Active)" : "(Inactive)"}
              </div>
              <p className="text-xs text-fg-mute">
                Blocks all remediation approvals and command deliveries until thawed.
              </p>
            </div>
            {!confirmFreeze ? (
              <button
                type="button"
                disabled={!isAdmin || controlBusy || !control}
                onClick={() => setConfirmFreeze(true)}
                className={`rounded-lg border px-3 py-1.5 font-mono text-xs uppercase tracking-wider transition-colors disabled:opacity-40 disabled:cursor-not-allowed ${
                  control?.freeze
                    ? "border-accent/40 bg-accent/10 text-accent hover:bg-accent/20"
                    : "border-sev-error/40 bg-sev-error/10 text-sev-error hover:bg-sev-error/20"
                }`}
              >
                {control?.freeze ? "Thaw" : "Freeze"}
              </button>
            ) : (
              <div className="flex items-center gap-2">
                <span className="text-xs text-fg-mute">
                  {control?.freeze ? "Confirm thaw?" : "Confirm freeze?"}
                </span>
                <button
                  type="button"
                  disabled={controlBusy}
                  onClick={() => handleConfirmFreeze(!(control?.freeze ?? false))}
                  className="rounded-lg border border-sev-error/40 bg-sev-error/15 px-2.5 py-1 font-mono text-xs text-sev-error hover:bg-sev-error/25"
                >
                  Confirm
                </button>
                <button
                  type="button"
                  disabled={controlBusy}
                  onClick={() => setConfirmFreeze(false)}
                  className="rounded-lg border border-line bg-surface px-2.5 py-1 font-mono text-xs text-fg-mute hover:text-fg"
                >
                  Cancel
                </button>
              </div>
            )}
          </div>

          {!isAdmin && role && (
            <p className="text-xs text-fg-mute">
              Signed in as <span className="text-fg font-mono">{role}</span> — admin role required to change runtime controls.
            </p>
          )}

          {controlError && (
            <p className="text-xs text-sev-error font-mono">{controlError}</p>
          )}

          {control && (
            <div className="text-[11px] font-mono text-fg-mute">
              Last updated by <span className="text-fg">{control.updated_by}</span> at{" "}
              <span className="text-fg">{new Date(control.updated_at).toLocaleString()}</span>
            </div>
          )}
        </div>

        {/* Documentation & Wiki Sources */}
        <div className="rounded-xl border border-line bg-surface p-5 shadow-card space-y-5">
          <div className="space-y-1">
            <h3 className="font-display text-lg font-bold">Documentation & Wiki Sources</h3>
            <p className="text-xs text-fg-mute">Configure file paths and credentials for Backstage, Confluence, Notion, and local runbooks.</p>
          </div>

          <div className="grid grid-cols-2 gap-4">
            <div>
              <label className="block text-[10px] font-mono uppercase tracking-[0.14em] text-fg-mute mb-1">
                Local Runbooks Directory
              </label>
              <input
                type="text"
                value={localRunbooksDir}
                onChange={(e) => setLocalRunbooksDir(e.target.value)}
                className="w-full rounded-md border border-line bg-bg px-3 py-1.5 font-mono text-xs text-fg focus:border-accent focus-ring"
                placeholder="/path/to/ravn-agents/runbooks"
              />
            </div>
            <div>
              <label className="block text-[10px] font-mono uppercase tracking-[0.14em] text-fg-mute mb-1">
                Local GitHub Wiki Directory
              </label>
              <input
                type="text"
                value={githubWikiDir}
                onChange={(e) => setGithubWikiDir(e.target.value)}
                className="w-full rounded-md border border-line bg-bg px-3 py-1.5 font-mono text-xs text-fg focus:border-accent focus-ring"
                placeholder="/path/to/ravn-agents/wiki"
              />
            </div>
          </div>

          <hr className="border-line-soft" />

          {/* Backstage Integration */}
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-sm">Backstage Software Catalog</span>
              <label className="relative inline-flex items-center cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={backstageEnabled}
                  onChange={(e) => setBackstageEnabled(e.target.checked)}
                  className="sr-only peer"
                />
                <div className="w-9 h-5 bg-surface-2 peer-focus:outline-none rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-fg-mute after:border-line after:border after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:bg-accent peer-checked:after:bg-surface"></div>
              </label>
            </div>
            {backstageEnabled && (
              <div className="grid grid-cols-2 gap-4 pl-4 border-l-2 border-line-soft">
                <div>
                  <label className="block text-[10px] font-mono uppercase tracking-[0.14em] text-fg-mute mb-1">Backstage URL</label>
                  <input
                    type="url"
                    value={backstageUrl}
                    onChange={(e) => setBackstageUrl(e.target.value)}
                    className="w-full rounded-md border border-line bg-bg px-3 py-1.5 font-mono text-xs text-fg focus:border-accent focus-ring"
                    placeholder="http://backstage.internal"
                  />
                </div>
                <div>
                  <label className="block text-[10px] font-mono uppercase tracking-[0.14em] text-fg-mute mb-1">API Token (Optional)</label>
                  <input
                    type="password"
                    value={backstageToken}
                    onChange={(e) => {
                      setBackstageToken(e.target.value);
                      setRedactedSecrets((s) => ({ ...s, backstage: false }));
                    }}
                    placeholder={redactedSecrets.backstage ? "unchanged" : "Bearer token"}
                    className="w-full rounded-md border border-line bg-bg px-3 py-1.5 font-mono text-xs text-fg focus:border-accent focus-ring"
                  />
                </div>
              </div>
            )}
          </div>

          <hr className="border-line-soft" />

          {/* Confluence Integration */}
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-sm">Confluence Cloud Spaces</span>
              <label className="relative inline-flex items-center cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={confluenceEnabled}
                  onChange={(e) => setConfluenceEnabled(e.target.checked)}
                  className="sr-only peer"
                />
                <div className="w-9 h-5 bg-surface-2 peer-focus:outline-none rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-fg-mute after:border-line after:border after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:bg-accent peer-checked:after:bg-surface"></div>
              </label>
            </div>
            {confluenceEnabled && (
              <div className="grid grid-cols-3 gap-4 pl-4 border-l-2 border-line-soft">
                <div>
                  <label className="block text-[10px] font-mono uppercase tracking-[0.14em] text-fg-mute mb-1">Confluence Site URL</label>
                  <input
                    type="url"
                    value={confluenceUrl}
                    onChange={(e) => setConfluenceUrl(e.target.value)}
                    className="w-full rounded-md border border-line bg-bg px-3 py-1.5 font-mono text-xs text-fg focus:border-accent focus-ring"
                    placeholder="https://org.atlassian.net/wiki"
                  />
                </div>
                <div>
                  <label className="block text-[10px] font-mono uppercase tracking-[0.14em] text-fg-mute mb-1">Username / Email</label>
                  <input
                    type="email"
                    value={confluenceUser}
                    onChange={(e) => setConfluenceUser(e.target.value)}
                    className="w-full rounded-md border border-line bg-bg px-3 py-1.5 font-mono text-xs text-fg focus:border-accent focus-ring"
                    placeholder="email@company.com"
                  />
                </div>
                <div>
                  <label className="block text-[10px] font-mono uppercase tracking-[0.14em] text-fg-mute mb-1">API Token</label>
                  <input
                    type="password"
                    value={confluenceToken}
                    onChange={(e) => {
                      setConfluenceToken(e.target.value);
                      setRedactedSecrets((s) => ({ ...s, confluence: false }));
                    }}
                    placeholder={redactedSecrets.confluence ? "unchanged" : "Atlassian API token"}
                    className="w-full rounded-md border border-line bg-bg px-3 py-1.5 font-mono text-xs text-fg focus:border-accent focus-ring"
                  />
                </div>
              </div>
            )}
          </div>

          <hr className="border-line-soft" />

          {/* Notion Integration */}
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-sm">Notion Workspace</span>
              <label className="relative inline-flex items-center cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={notionEnabled}
                  onChange={(e) => setNotionEnabled(e.target.checked)}
                  className="sr-only peer"
                />
                <div className="w-9 h-5 bg-surface-2 peer-focus:outline-none rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-fg-mute after:border-line after:border after:rounded-full after:h-4 after:w-4 after:transition-all peer-checked:bg-accent peer-checked:after:bg-surface"></div>
              </label>
            </div>
            {notionEnabled && (
              <div className="grid grid-cols-2 gap-4 pl-4 border-l-2 border-line-soft">
                <div className="col-span-2">
                  <label className="block text-[10px] font-mono uppercase tracking-[0.14em] text-fg-mute mb-1">Notion API Key</label>
                  <input
                    type="password"
                    value={notionApiKey}
                    onChange={(e) => {
                      setNotionApiKey(e.target.value);
                      setRedactedSecrets((s) => ({ ...s, notion: false }));
                    }}
                    placeholder={redactedSecrets.notion ? "unchanged" : "secret_notion..."}
                    className="w-full rounded-md border border-line bg-bg px-3 py-1.5 font-mono text-xs text-fg focus:border-accent focus-ring"
                  />
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Alert Routing — configured on the server (#231) */}
        <div className="rounded-xl border border-dashed border-line bg-surface p-5 shadow-card space-y-2 opacity-70">
          <div className="flex items-center gap-2">
            <h3 className="font-display text-lg font-bold">Alert Routing</h3>
            <span className="rounded bg-surface-2 border border-line px-1.5 py-0.5 font-mono text-[9px] font-bold text-fg-mute uppercase tracking-wider">Config file</span>
          </div>
          <p className="text-xs text-fg-mute">
            Use <code className="font-mono">RAVN_NOTIFY_FILE</code> on the server to route alerts to
            webhook, ntfy and Slack sinks by severity, kind and host. For Slack, set{" "}
            <code className="font-mono">url_file</code> and <code className="font-mono">portal_url</code>.
            Follow the link in a Slack proposal to approve or reject it in the portal. See{" "}
            <a href="https://github.com/olafkfreund/ravn-agents/blob/main/examples/notify.toml" className="text-accent hover:underline">examples/notify.toml</a>.
            Email is tracked in{" "}
            <a href="https://github.com/olafkfreund/ravn-agents/issues/239" className="text-accent hover:underline">#239</a>.
          </p>
        </div>

        {/* Action Bar */}
        <div className="flex items-center justify-between gap-4">
          {savedMessage && <span className="font-mono text-xs text-accent font-semibold">{savedMessage}</span>}
          <button
            type="submit"
            className="ml-auto rounded-lg bg-accent px-5 py-2 font-display text-sm font-bold text-surface hover:bg-accent-2 transition-colors focus-ring"
          >
            Save Configuration
          </button>
        </div>
      </form>

      {/* Ravn's Built-in MCP Server */}
      <div className="rounded-xl border border-line bg-surface p-5 shadow-card space-y-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <h3 className="font-display text-lg font-bold">Ravn Model Context Protocol (MCP) Server</h3>
          </div>
          <p className="text-xs text-fg-mute">Expose Ravn fleet telemetry, event logs, and remediations directly to external LLM clients (like Gemini Desktop or Claude CLI).</p>
        </div>

        <div className="space-y-3 font-sans text-xs leading-relaxed text-fg-dim">
          <p>
            Ravn's MCP server is the ravn-mcp binary. It works over stdin/stdout and is read-only by default, letting client applications query agent status and look up event details from your chat prompt. Instead of RAVN_MCP_TOKEN it can read the token with --token-file PATH. Approving or rejecting remediations needs --allow-mutations and an admin token.
          </p>
          <p className="font-semibold text-fg">Client Configuration JSON:</p>
          <pre className="p-3 bg-bg border border-line rounded-lg font-mono text-[10px] text-fg-dim overflow-x-auto select-all">
            {mcpConfigCode}
          </pre>
        </div>
      </div>
    </div>
  );
}
