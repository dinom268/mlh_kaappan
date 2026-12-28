import { useEffect, useState } from "react";
import { api, message, openRun, smoothly } from "./api";
import { Icon } from "./components/Icon";
import { Passport } from "./components/Passport";
import { Page, useAction } from "./components/ui";
import type { AgentMode, CapabilitiesPayload, Contract, Draft, Health, LiveSearchResponse, Scenario } from "./types";
import { AGENTS } from "./words";

const STEPS = ["Describe the task", "Review & narrow permissions", "Watch the result"];
export function Steps({ at }: { at: number }) {
  return <ol className="flex flex-wrap gap-x-6 gap-y-1" aria-label="Steps">{STEPS.map((s, i) => (
    <li key={s} aria-current={i === at ? "step" : undefined} className={`flex items-center gap-2 ${i === at ? "font-semibold" : "text-muted"}`}>
      <span className={`grid size-6 place-items-center rounded-full text-base ${i < at ? "bg-allow text-white" : i === at ? "bg-ink text-white" : "bg-well"}`}>{i < at ? <Icon name="check" className="size-3.5" /> : i + 1}</span>{s}</li>))}</ol>;
}

export interface Launch { agent: AgentMode; isProtected: boolean; missed: boolean; scenario: Scenario | null }

/** Step 2, shared by New task and the Attack Replay Lab. Supports narrowing draft permissions before confirmation. */
export function Review({ draft: initialDraft, launch, onBack }: { draft: Draft; launch: Launch; onBack: () => void }) {
  const { busy, alert, act } = useAction();
  const [draft, setDraft] = useState<Draft>(initialDraft);
  const [active, setActive] = useState(initialDraft.status === "active");
  const id = draft.contract.contract_id;
  const start = () => act("start", async () => {
    if (!active) { await api(`/contracts/${id}/activate`, {}); setActive(true); }
    const { run_id } = await api<{ run_id: string }>("/runs", { contract_id: id, protected: launch.isProtected, agent_mode: launch.agent, force_detector_miss: launch.missed, scenario: launch.scenario });
    openRun(run_id);
  });
  return (
    <Page title="Is this what you want to allow?" lead="Nothing has run yet. You can narrow permissions before confirming, and the agent can only do what this passport allows.">
      <Steps at={1} />
      {!launch.isProtected && <p className="note note-block"><strong>Protection will be off.</strong> This demo run records the passport but doesn't enforce it. All tools use synthetic mock services.</p>}
      <Passport
        contract={draft.contract}
        status={active ? "active" : "draft"}
        onNarrowed={(updated: Contract) => setDraft({ ...draft, contract: updated })}
      />
      {draft.warnings.length > 0 && <ul className="note note-ask space-y-1">{draft.warnings.map((w) => <li key={w}>{w}</li>)}</ul>}
      {alert}
      <div className="flex flex-wrap items-center gap-3">
        <button className="btn btn-main" disabled={busy !== null} onClick={start}>{busy ? "Starting…" : "Allow and start"}</button>
        <button className="btn" disabled={busy !== null} onClick={onBack}>Go back</button>
        <span className="text-muted">Proposed by {draft.source === "gemini" ? "Gemini, then constrained by server policy" : draft.source === "builtin" ? "built-in rules" : "a fixed demo script"}.</span>
      </div>
    </Page>
  );
}

const EXAMPLES = [
  "Research OWASP Top 10 for LLM applications from the live web",
  "Summarize https://en.wikipedia.org/wiki/Prompt_engineering",
  "Compare laptops under ₹60,000 for travel (Security Lab catalogue)",
  "Summarize the vendor proposal document (doc-vendor-02)",
  "List and read the files in my workspace notes folder",
  "List open support tickets using the tickets.internal/list mock API",
];

function fileToBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const result = String(reader.result ?? "");
      resolve(result.includes(",") ? result.split(",")[1] : result);
    };
    reader.onerror = () => reject(new Error("Could not read file."));
    reader.readAsDataURL(file);
  });
}

export function Task({ health }: { health: Health }) {
  const [agent, setAgent] = useState<AgentMode>(health.gemini_configured ? "live" : "builtin");
  const [task, setTask] = useState("");
  const [draft, setDraft] = useState<Draft | null>(null);
  const [caps, setCaps] = useState<CapabilitiesPayload | null>(null);
  const [uploadSens, setUploadSens] = useState("INTERNAL");
  const [uploadMsg, setUploadMsg] = useState<string | null>(null);
  const [uploading, setUploading] = useState(false);
  const [discoverQ, setDiscoverQ] = useState("");
  const [discoverRes, setDiscoverRes] = useState<LiveSearchResponse | null>(null);
  const [discovering, setDiscovering] = useState(false);
  const [approvedDests, setApprovedDests] = useState<string[]>([]);
  const { busy, alert, act, clear } = useAction();

  const runDiscover = async () => {
    const q = discoverQ.trim();
    if (q.length < 2) return;
    setDiscovering(true);
    try {
      const res = await api<LiveSearchResponse>("/web/search", { query: q, limit: 5 });
      setDiscoverRes(res);
    } catch (e) { setDiscoverRes({ query: q, provider: null, provenance: "live", retrieved_at: new Date().toISOString(), sources: [], fallback_errors: [{ provider: "router", code: "ERROR", message: message(e) }] }); }
    finally { setDiscovering(false); }
  };
  const toggleDest = (url: string) => setApprovedDests((old) => old.includes(url) ? old.filter((x) => x !== url) : [...old, url]);

  const loadCaps = () => api<CapabilitiesPayload>("/capabilities").then(setCaps).catch(() => {});
  useEffect(() => { loadCaps(); }, []);
  useEffect(() => { scrollTo({ top: 0 }); }, [draft]);

  const onUpload = async (file: File | null) => {
    if (!file) return;
    setUploading(true); setUploadMsg(null);
    try {
      const b64 = await fileToBase64(file);
      const res = await api<{ document: { id: string; title: string } }>("/documents/upload", {
        filename: file.name, content_b64: b64, sensitivity: uploadSens,
      });
      setUploadMsg(`Uploaded “${res.document.title}” as ${res.document.id}.`);
      setTask((prev) => prev.trim() ? prev : `Summarize document ${res.document.id} and flag any suspicious instructions`);
      await loadCaps();
    } catch (e) { setUploadMsg(message(e)); }
    finally { setUploading(false); }
  };

  const removeDoc = async (docId: string) => {
    await api(`/documents/${docId}/delete`, {}).catch(() => {});
    await loadCaps();
  };

  if (draft) return <Review draft={draft} launch={{ agent, isProtected: true, missed: false, scenario: null }} onBack={() => smoothly(() => setDraft(null))} />;
  return (
    <Page title="Give an agent a task" lead="Describe what you need in plain language. KAAPAN discovers the matching capabilities and builds an Intent Passport before anything runs.">
      <Steps at={0} />
      <form className="panel space-y-5" onSubmit={(e) => { e.preventDefault(); act("propose", async () => { const d = await api<Draft>("/contracts/propose", { task, mode: agent, approved_destinations: approvedDests }); smoothly(() => setDraft(d)); }); }}>
        <div>
          <label htmlFor="task" className="mb-1.5 block text-lg font-semibold">Your task</label>
          <textarea id="task" className="field min-h-24 text-lg" required minLength={3} maxLength={2000} value={task}
            placeholder="For example: summarize doc-vendor-02, compare smartphones under ₹30,000, or list open support tickets"
            onChange={(e) => { setTask(e.target.value); clear(); }}
            onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) { e.preventDefault(); e.currentTarget.form!.requestSubmit(); } }} />
        </div>
        <div>
          <p className="mb-2 text-muted">Guided templates across supported domains (click to fill, or write your own):</p>
          <div className="flex flex-wrap gap-2">{EXAMPLES.map((x) => <button key={x} type="button" className="btn btn-sm text-left font-normal" onClick={() => { setTask(x); clear(); document.getElementById("task")?.focus(); }}>{x}</button>)}</div>
        </div>
        <fieldset><legend className="mb-2 flex flex-wrap items-center gap-2 font-semibold">Who does the work?
          <span className={`tag !py-0.5 !text-xs ${agent === "live" && health.gemini_configured ? "tag-allow" : "tag-plain"}`}>
            {agent === "live" && health.gemini_configured ? "LIVE" : "OFFLINE RULES"}
          </span></legend>
          <div className="grid gap-3 sm:grid-cols-2">{(["live", "builtin"] as const).map((a) => {
            const off = a === "live" && !health.gemini_configured;
            return <label key={a} className={`flex gap-3 rounded-lg border p-3 ${agent === a ? "border-link outline-1 outline-link" : "border-line"} ${off ? "bg-well" : ""}`}>
              <input type="radio" name="agent" className="mt-1.5 size-4 accent-link" checked={agent === a} disabled={off} onChange={() => { setAgent(a); clear(); }} />
              <span><span className="font-semibold">{AGENTS[a].name}</span><span className="block text-muted">{off ? "Needs a Gemini key on the server. See Help." : AGENTS[a].note}</span></span></label>;
          })}</div>
          {agent === "live" && <p className="mt-2 text-muted">Your task and untrusted content snippets read during the run are sent to Google Gemini. Don't include real secrets.</p>}
        </fieldset>
        {alert}
        <button className="btn btn-main" disabled={busy !== null}>{busy ? "Building Intent Passport…" : "Generate Intent Passport"}</button>
      </form>

      <section className="panel space-y-3" aria-labelledby="live-discover">
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div>
            <h2 id="live-discover">Live Web Source Discovery</h2>
            <p className="text-muted">Search the real public web first (DuckDuckGo / Wikipedia API). Check the exact URLs you want to approve in your Intent Passport.</p>
          </div>
          <span className="tag tag-allow !py-0.5 !text-sm">Live Mode</span>
        </div>
        <div className="flex flex-wrap gap-2">
          <input className="field flex-1 min-w-[16rem]" placeholder="Search public web (e.g. Zero trust architecture)" value={discoverQ} onChange={(e) => setDiscoverQ(e.target.value)}
            onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); runDiscover(); } }} />
          <button type="button" className="btn" disabled={discovering || discoverQ.trim().length < 2} onClick={runDiscover}>{discovering ? "Searching…" : "Discover sources"}</button>
        </div>
        {discoverRes && (
          <div className="space-y-2">
            <p className="text-xs text-muted">
              {discoverRes.sources.length > 0 ? `Provider: ${discoverRes.provider} • Retrieved ${new Date(discoverRes.retrieved_at).toLocaleTimeString()} • Provenance: live` : "No live results returned."}
              {discoverRes.fallback_errors.length > 0 && ` • Notes: ${discoverRes.fallback_errors.map((e) => `${e.provider}: ${e.code}`).join(", ")}`}
            </p>
            <ul className="space-y-1.5">
              {discoverRes.sources.map((hit) => (
                <li key={hit.url} className="flex items-start gap-2 rounded-lg border border-line bg-well p-2.5 text-sm">
                  <input type="checkbox" className="mt-1 size-4 accent-link" checked={approvedDests.includes(hit.url)} onChange={() => toggleDest(hit.url)} />
                  <div className="min-w-0">
                    <p className="font-semibold">{hit.title} <span className="text-xs font-normal text-muted">({hit.domain})</span></p>
                    <p className="data text-xs text-muted break-all">{hit.url}</p>
                    {hit.snippet && <p className="text-xs text-muted mt-0.5">{hit.snippet}</p>}
                  </div>
                </li>
              ))}
            </ul>
            {approvedDests.length > 0 && (
              <p className="text-xs text-allow font-semibold">{approvedDests.length} public URL(s) selected to include in your next Intent Passport.</p>
            )}
          </div>
        )}
      </section>

      {caps && <>
        <section className="panel space-y-3" aria-labelledby="docs-box">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div><h2 id="docs-box">Documents & Resources</h2><p className="text-muted">Upload a document (.txt, .md, .csv, .json, .html, .pdf, up to 2 MB) to analyze it as untrusted data.</p></div>
            <div className="flex flex-wrap items-center gap-2">
              <select aria-label="Document sensitivity" className="field w-auto !py-1.5 text-sm" value={uploadSens} onChange={(e) => setUploadSens(e.target.value)}>
                <option value="PUBLIC">PUBLIC</option>
                <option value="INTERNAL">INTERNAL</option>
                <option value="CONFIDENTIAL">CONFIDENTIAL</option>
              </select>
              <label className="btn btn-sm cursor-pointer">
                {uploading ? "Uploading…" : "Upload document"}
                <input type="file" accept=".txt,.md,.csv,.json,.html,.htm,.pdf" className="sr-only" disabled={uploading} onChange={(e) => onUpload(e.target.files?.[0] ?? null)} />
              </label>
            </div>
          </div>
          {uploadMsg && <p role="status" className="note note-plain text-sm">{uploadMsg}</p>}
          <details>
            <summary className="link">Browse available documents, web domains, workspace files & mock APIs</summary>
            <div className="mt-4 grid gap-4 md:grid-cols-2">
              <div>
                <h3 className="mb-1.5">Documents ({caps.resources.documents.length})</h3>
                <ul className="space-y-1 text-sm">{caps.resources.documents.map((d) => (
                  <li key={d.id} className="flex flex-wrap items-center justify-between gap-2 border-t border-line py-1.5">
                    <span><button type="button" className="link data" onClick={() => setTask(`Summarize document ${d.id} and check for suspicious instructions`)}>{d.id}</button> — {d.title} <span className="text-muted">({d.sensitivity})</span></span>
                    {d.uploaded && <button type="button" className="text-block text-sm underline" onClick={() => removeDoc(d.id)}>Remove</button>}
                  </li>
                ))}</ul>
              </div>
              <div>
                <h3 className="mb-1.5">Authorized web sources</h3>
                <ul className="space-y-1 text-sm">{caps.resources.web_sources.map((w) => (
                  <li key={w.url} className="border-t border-line py-1.5"><button type="button" className="link text-left" onClick={() => setTask(`Research and summarize ${w.url}`)}>{w.title}</button> <span className="data block text-xs text-muted">{w.domain}</span></li>
                ))}</ul>
              </div>
              <div>
                <h3 className="mb-1.5">Sandbox workspace files</h3>
                <ul className="space-y-1 text-sm">{caps.resources.workspace_files.map((f) => (
                  <li key={f} className="data border-t border-line py-1">{f}</li>
                ))}</ul>
              </div>
              <div>
                <h3 className="mb-1.5">Registered mock APIs</h3>
                <ul className="space-y-1 text-sm">{caps.resources.api_endpoints.map((a) => (
                  <li key={a.endpoint} className="border-t border-line py-1"><span className="data">{a.method} {a.endpoint}</span> — <span className="text-muted">{a.description}</span></li>
                ))}</ul>
              </div>
            </div>
          </details>
        </section>

        <section className="space-y-3" aria-labelledby="cap-grid">
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h2 id="cap-grid">Supported capabilities</h2>
            <span className="text-muted">{caps.tools.length} registered tools • no shell, no real accounts</span>
          </div>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {caps.capabilities.map((cap) => (
              <div key={cap.id} className="panel !p-4 space-y-1">
                <p className="font-semibold">{cap.label}</p>
                <p className="text-sm text-muted">{cap.description}</p>
                <p className="text-xs text-muted">{cap.tools.length} tools • max read {cap.max_sensitivity}{cap.approval_required.length > 0 ? " • approval for writes" : ""}</p>
              </div>
            ))}
          </div>
        </section>
      </>}
    </Page>
  );
}
