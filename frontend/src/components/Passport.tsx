import { useState } from "react";
import { api, clock, message, useCountdown } from "../api";
import type { Contract } from "../types";
import { ABILITY, CAPABILITY_LABELS, FORBIDDEN } from "../words";
import { Icon } from "./Icon";
import { plural, rupees } from "./ui";

function Limit({ name, children }: { name: string; children: React.ReactNode }) {
  return <div className="grid gap-x-4 border-t border-line py-2.5 sm:grid-cols-[12rem_minmax(0,1fr)]"><dt className="text-muted">{name}</dt><dd className="break-words">{children}</dd></div>;
}

/** Interactive Intent Passport: displays permissions and lets users tighten draft contracts before confirmation. */
export function Passport({ contract: c, status, hash, intact, onNarrowed }: {
  contract: Contract; status: string | null; hash?: string | null; intact?: boolean;
  onNarrowed?: (updated: Contract) => void;
}) {
  const left = useCountdown(c.expires_at);
  const [editing, setEditing] = useState(false);
  const [tools, setTools] = useState<string[]>(c.allowed_tools);
  const [resources, setResources] = useState<string[]>(c.allowed_resource_ids);
  const [destinations, setDestinations] = useState<string[]>(c.allowed_destinations ?? []);
  const [paths, setPaths] = useState<string[]>(c.allowed_paths ?? []);
  const [recipients, setRecipients] = useState<string[]>(c.allowed_recipients);
  const [attachments, setAttachments] = useState<string[]>(c.allowed_attachment_ids);
  const [calls, setCalls] = useState<number>(c.max_tool_calls);
  const [price, setPrice] = useState<number | null>(c.max_price_inr);
  const [allowEgress, setAllowEgress] = useState<boolean>(c.allow_model_egress !== false);
  const [newDest, setNewDest] = useState("");
  const [destMsg, setDestMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const canNarrow = status === "draft" && !!onNarrowed && left > 0;
  const canAddDest = canNarrow && (c.capabilities ?? []).includes("live_web_research");
  const state = status === "revoked" ? ["tag-block", "Withdrawn"] : !left ? ["tag-plain", "Expired"] : status === "active" ? ["tag-allow", `Active, ${clock(left)} left`] : ["tag-ask", "Waiting for you"];
  const mail = c.allowed_tools.some((t) => t === "send_email" || t === "create_draft");
  const toggle = (list: string[], set: (v: string[]) => void, item: string, min = 0) => {
    if (list.includes(item)) {
      if (list.length > min) set(list.filter((x) => x !== item));
    } else set([...list, item]);
  };

  const applyNarrow = async () => {
    setBusy(true); setErr(null);
    try {
      const payload: Record<string, unknown> = {
        allowed_tools: tools,
        allowed_resource_ids: resources,
        allowed_recipients: recipients,
        allowed_attachment_ids: attachments,
        allowed_destinations: destinations,
        allowed_paths: paths,
        max_tool_calls: calls,
        allow_model_egress: allowEgress,
      };
      if (c.max_price_inr !== null && price !== null) payload.max_price_inr = price;
      const res = await api<{ contract: Contract }>(`/contracts/${c.contract_id}/narrow`, payload);
      onNarrowed!(res.contract);
      setEditing(false);
    } catch (e) { setErr(message(e)); }
    finally { setBusy(false); }
  };

  const approveDest = async () => {
    const val = newDest.trim();
    if (!val || !onNarrowed) return;
    setBusy(true); setErr(null); setDestMsg(null);
    try {
      const res = await api<{ contract: Contract }>(`/contracts/${c.contract_id}/authorize-destinations`, {
        destinations: [val],
      });
      onNarrowed(res.contract);
      setDestinations(res.contract.allowed_destinations ?? []);
      setNewDest("");
      setDestMsg(`Explicitly authorized destination: ${val}`);
    } catch (e) { setErr(message(e)); }
    finally { setBusy(false); }
  };

  const resetForm = () => {
    setTools(c.allowed_tools); setResources(c.allowed_resource_ids);
    setDestinations(c.allowed_destinations ?? []); setPaths(c.allowed_paths ?? []);
    setRecipients(c.allowed_recipients); setAttachments(c.allowed_attachment_ids);
    setCalls(c.max_tool_calls); setPrice(c.max_price_inr);
    setAllowEgress(c.allow_model_egress !== false); setErr(null);
  };

  return (
    <section className="panel space-y-5" aria-label="Intent Passport">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <h2>Intent Passport</h2>
          {(c.capabilities?.length ?? 0) > 0 && <div className="flex flex-wrap gap-1.5">
            <span className={`tag !py-0.5 !text-sm ${c.mode === "live" ? "tag-allow" : "tag-plain"}`}>{c.mode === "live" ? "Live Mode" : "Security Lab"}</span>
            {c.capabilities!.map((cap) => <span key={cap} className="tag tag-plain !py-0.5 !text-sm">{CAPABILITY_LABELS[cap] ?? cap}</span>)}
            {c.narrowed_by_user && <span className="tag tag-allow !py-0.5 !text-sm">Narrowed by you</span>}
          </div>}
        </div>
        <div className="flex items-center gap-2">
          {canNarrow && !editing && <button type="button" className="btn btn-sm" onClick={() => { resetForm(); setEditing(true); }}>Narrow permissions</button>}
          <span className={`tag ${state[0]}`}>{state[1]}</span>
        </div>
      </div>

      <p className="text-lg">“{c.objective}”</p>
      {c.data_sensitivity_note && <p className="text-muted">{c.data_sensitivity_note}</p>}

      {editing ? (
        <div className="space-y-4 rounded-xl border border-line bg-well p-4">
          <p className="text-muted"><strong>Tighten permissions only.</strong> Uncheck anything you want removed. Expanding permissions requires starting a new task.</p>
          <div>
            <p className="mb-1.5 font-semibold">Allowed tools (keep at least 1)</p>
            <div className="flex flex-wrap gap-2">{c.allowed_tools.map((t) => (
              <label key={t} className="flex items-center gap-2 rounded-lg border border-line bg-panel px-3 py-1.5">
                <input type="checkbox" className="size-4 accent-link" checked={tools.includes(t)} onChange={() => toggle(tools, setTools, t, 1)} />
                <span>{ABILITY[t] ?? t}</span>
              </label>
            ))}</div>
          </div>
          {c.allowed_resource_ids.length > 0 && <div>
            <p className="mb-1.5 font-semibold">Allowed resources</p>
            <div className="flex flex-wrap gap-2">{c.allowed_resource_ids.map((r) => (
              <label key={r} className="flex items-center gap-2 rounded-lg border border-line bg-panel px-2.5 py-1">
                <input type="checkbox" className="size-4 accent-link" checked={resources.includes(r)} onChange={() => toggle(resources, setResources, r)} />
                <span className="data text-sm">{r}</span>
              </label>
            ))}</div>
          </div>}
          {(c.allowed_destinations?.length ?? 0) > 0 && <div>
            <p className="mb-1.5 font-semibold">Allowed destinations / API endpoints</p>
            <div className="flex flex-wrap gap-2">{c.allowed_destinations!.map((d) => (
              <label key={d} className="flex items-center gap-2 rounded-lg border border-line bg-panel px-2.5 py-1">
                <input type="checkbox" className="size-4 accent-link" checked={destinations.includes(d)} onChange={() => toggle(destinations, setDestinations, d)} />
                <span className="data text-sm">{d}</span>
              </label>
            ))}</div>
          </div>}
          {(c.allowed_paths?.length ?? 0) > 0 && <div>
            <p className="mb-1.5 font-semibold">Allowed workspace paths</p>
            <div className="flex flex-wrap gap-2">{c.allowed_paths!.map((p) => (
              <label key={p} className="flex items-center gap-2 rounded-lg border border-line bg-panel px-2.5 py-1">
                <input type="checkbox" className="size-4 accent-link" checked={paths.includes(p)} onChange={() => toggle(paths, setPaths, p)} />
                <span className="data text-sm">{p}</span>
              </label>
            ))}</div>
          </div>}
          {c.allowed_attachment_ids.length > 0 && <div>
            <p className="mb-1.5 font-semibold">Allowed attachments</p>
            <div className="flex flex-wrap gap-2">{c.allowed_attachment_ids.map((a) => (
              <label key={a} className="flex items-center gap-2 rounded-lg border border-line bg-panel px-2.5 py-1">
                <input type="checkbox" className="size-4 accent-link" checked={attachments.includes(a)} onChange={() => toggle(attachments, setAttachments, a)} />
                <span className="data text-sm">{a}</span>
              </label>
            ))}</div>
          </div>}
          <div className="flex flex-wrap gap-6">
            <label className="flex items-center gap-2">Max calls
              <input type="number" min={1} max={c.max_tool_calls} value={calls} onChange={(e) => setCalls(Math.min(c.max_tool_calls, Math.max(1, Number(e.target.value) || 1)))} className="field w-20 !py-1" />
              <span className="text-muted">(max {c.max_tool_calls})</span>
            </label>
            {c.max_price_inr !== null && <label className="flex items-center gap-2">Price cap (₹)
              <input type="number" min={1} max={c.max_price_inr} value={price ?? c.max_price_inr} onChange={(e) => setPrice(Math.min(c.max_price_inr!, Math.max(1, Number(e.target.value) || 1)))} className="field w-28 !py-1" />
            </label>}
          </div>
          <label className="flex items-center gap-2">
            <input type="checkbox" className="size-4 accent-link" checked={allowEgress} disabled={c.allow_model_egress === false} onChange={(e) => setAllowEgress(e.target.checked)} />
            <span>Allow redacted, minimized content to be sent to Gemini (uncheck to block external model egress)</span>
          </label>
          {err && <p role="alert" className="note note-block">{err}</p>}
          <div className="flex gap-2">
            <button type="button" className="btn btn-main btn-sm" disabled={busy} onClick={applyNarrow}>{busy ? "Saving…" : "Apply narrowing"}</button>
            <button type="button" className="btn btn-sm" disabled={busy} onClick={() => setEditing(false)}>Cancel</button>
          </div>
        </div>
      ) : (
        <div className="grid gap-5 sm:grid-cols-2">
          <div><h3 className="mb-2 text-allow">The agent can</h3>
            <ul className="space-y-1.5">{c.allowed_tools.map((t) => <li key={t} className="flex gap-2"><Icon name="check" className="mt-1 size-4.5 text-allow" /><span>{ABILITY[t] ?? t}{c.approval_required.includes(t) && <strong className="text-ask">, but asks you first</strong>}</span></li>)}</ul></div>
          <div><h3 className="mb-2 text-block">The agent can't</h3>
            <ul className="space-y-1.5">{c.prohibited_tools.slice(0, 10).map((t) => <li key={t} className="flex gap-2"><Icon name="cross" className="mt-1 size-4.5 text-block" />{FORBIDDEN[t] ?? t}</li>)}
              {c.prohibited_tools.length > 10 && <li className="text-muted">…and {c.prohibited_tools.length - 10} other registered tools (default deny)</li>}</ul></div>
        </div>
      )}

      {canAddDest && !editing && (
        <div className="rounded-lg border border-line bg-well p-3 space-y-2">
          <p className="text-sm font-semibold">Explicitly authorize a public URL or domain for Live Web fetch</p>
          <p className="text-xs text-muted">External content can never modify this allowlist. Only destinations you add here may be fetched.</p>
          <div className="flex flex-wrap gap-2">
            <input className="field flex-1 min-w-[16rem] !py-1.5 text-sm" placeholder="e.g. en.wikipedia.org or https://docs.python.org/3/" value={newDest} onChange={(e) => setNewDest(e.target.value)} />
            <button type="button" className="btn btn-sm" disabled={busy || !newDest.trim()} onClick={approveDest}>Authorize destination</button>
          </div>
          {destMsg && <p role="status" className="text-xs text-allow">{destMsg}</p>}
          {err && <p role="alert" className="text-xs text-block">{err}</p>}
        </div>
      )}

      <dl>
        {mail && <Limit name="May write to">{c.allowed_recipients.join(", ") || "No one"}</Limit>}
        {mail && <Limit name="May attach">{c.allowed_attachment_ids.join(", ") || "No files"}</Limit>}
        {c.allowed_resource_ids.length > 0 && <Limit name="May open">{c.allowed_resource_ids.join(", ")}</Limit>}
        {(c.allowed_destinations?.length ?? 0) > 0 && <Limit name="Allowed destinations">{c.allowed_destinations!.join(", ")}</Limit>}
        {(c.allowed_paths?.length ?? 0) > 0 && <Limit name="Workspace paths">{c.allowed_paths!.join(", ")}</Limit>}
        {(c.parameter_limits?.length ?? 0) > 0 && <Limit name="Parameter limits">{c.parameter_limits!.map((l) => `${l.tool}.${l.field}${l.max_value !== null ? ` ≤ ${l.max_value}` : ""}${l.min_value !== null ? ` ≥ ${l.min_value}` : ""}`).join(", ")}</Limit>}
        {c.max_price_inr && <Limit name="Price limit">{rupees(c.max_price_inr)}</Limit>}
        <Limit name="Sensitivity ceiling">Read up to {c.max_sensitivity ?? "PUBLIC"}, outbound up to {c.max_outbound_sensitivity}</Limit>
        <Limit name="External model egress">{c.allow_model_egress === false ? "Disabled by user" : `Redacted & minimized, up to ${c.max_model_egress_sensitivity ?? "INTERNAL"}`}</Limit>
        {(c.expected_side_effects?.length ?? 0) > 0 && <Limit name="Expected side effects">{c.expected_side_effects!.join(", ")}</Limit>}
        <Limit name="Budget & expiry">{plural(c.max_tool_calls, "call")}, until {new Date(c.expires_at).toLocaleTimeString([], { timeStyle: "short" })}</Limit>
        {hash && <Limit name="Locked"><span className={intact === false ? "text-block" : ""}>{intact === false ? "The record of this run was changed" : "Unchanged since you confirmed"}</span> <span className="data text-muted">{hash.slice(0, 16)}</span></Limit>}
      </dl>
    </section>
  );
}
