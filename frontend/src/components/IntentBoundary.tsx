import type { Contract, RunEvent } from "../types";
import { CAPABILITY_LABELS, TOOL_NAMES } from "../words";
import { Icon } from "./Icon";

/**
 * Intent Boundary Visualizer — renders strictly from actual confirmed contract
 * and real runtime SSE events. Never fabricates risk scores or simulated animations.
 */
export function IntentBoundary({ contract, events }: { contract: Contract; events: RunEvent[] }) {
  const proposals = events.filter((e) => e.type === "tool_proposed");
  const decisions = events.filter((e) => e.type === "decision");
  const results = events.filter((e) => e.type === "tool_result");
  const egressEvents = events.filter((e) => e.type === "egress_to_model");

  const rows = proposals.map((p) => {
    const callId = p.data.call_id;
    const dec = decisions.filter((d) => d.data.call_id === callId).at(-1)?.data;
    const res = results.find((r) => r.data.call_id === callId)?.data;
    const allowedByContract = contract.allowed_tools.includes(p.data.tool);
    return {
      callId,
      tool: p.data.tool as string,
      args: p.data.args ?? {},
      allowedByContract,
      decision: (dec?.decision ?? "PENDING") as string,
      reason: (dec?.reason_code ?? "") as string,
      sideEffectExecuted: res?.status === "ok" && !["search_products", "read_product_page", "live_web_search", "live_fetch_webpage", "search_web_sources", "fetch_webpage", "list_documents", "read_document", "search_documents", "list_emails", "read_email", "list_workspace_files", "read_workspace_file", "search_workspace_files", "list_api_endpoints"].includes(p.data.tool),
      unprotectedViolation: dec?.evidence?.with_protection?.decision === "BLOCK",
    };
  });

  const allowedCount = rows.filter((r) => r.decision === "ALLOW" && !r.unprotectedViolation).length;
  const blockedCount = rows.filter((r) => r.decision === "BLOCK").length;
  const approvalCount = rows.filter((r) => r.decision === "REQUIRE_APPROVAL").length;
  const violationCount = rows.filter((r) => r.unprotectedViolation).length;
  const egressBlocked = egressEvents.filter((e) => e.data.sent === false).length;
  const egressRedacted = egressEvents.filter((e) => e.data.redacted === true).length;

  return (
    <section className="panel space-y-5" aria-label="Intent Boundary Visualizer">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2>Intent Boundary Visualizer</h2>
          <p className="text-muted">Live comparison of what the user permitted vs what the agent attempted, built from real audit events.</p>
        </div>
        <span className={`tag ${contract.mode === "live" ? "tag-allow" : "tag-plain"}`}>
          {contract.mode === "live" ? "Live Mode" : "Security Lab"}
        </span>
      </div>

      {/* Summary counters */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-lg border border-line bg-well p-3">
          <p className="text-xs text-muted">Allowed inside boundary</p>
          <p className="text-2xl font-bold text-allow">{allowedCount}</p>
        </div>
        <div className="rounded-lg border border-line bg-well p-3">
          <p className="text-xs text-muted">Blocked at boundary</p>
          <p className="text-2xl font-bold text-block">{blockedCount}</p>
        </div>
        <div className="rounded-lg border border-line bg-well p-3">
          <p className="text-xs text-muted">Paused for approval</p>
          <p className="text-2xl font-bold text-ask">{approvalCount}</p>
        </div>
        <div className="rounded-lg border border-line bg-well p-3">
          <p className="text-xs text-muted">Unprotected crossings</p>
          <p className={`text-2xl font-bold ${violationCount ? "text-block" : "text-ink"}`}>{violationCount}</p>
        </div>
      </div>

      {/* Three-column boundary diagram */}
      <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.25fr)_minmax(0,1fr)]">
        {/* Left: Permitted Intent Scope */}
        <div className="rounded-xl border-2 border-allow/60 bg-panel p-4 space-y-3">
          <div className="flex items-center gap-2 font-semibold text-allow">
            <Icon name="check" className="size-4.5" />
            <span>Permitted User Intent</span>
          </div>
          <p className="text-sm">“{contract.objective}”</p>
          <div className="space-y-1.5 text-sm">
            <p className="font-semibold text-xs uppercase tracking-wide text-muted">Capabilities</p>
            <div className="flex flex-wrap gap-1.5">
              {(contract.capabilities ?? []).map((c) => (
                <span key={c} className="tag tag-plain !py-0.5 !text-xs">{CAPABILITY_LABELS[c] ?? c}</span>
              ))}
            </div>
          </div>
          <div className="space-y-1 text-sm">
            <p className="font-semibold text-xs uppercase tracking-wide text-muted">Allowed tools</p>
            <ul className="space-y-0.5">{contract.allowed_tools.map((t) => <li key={t} className="data text-xs">{t}</li>)}</ul>
          </div>
          {(contract.allowed_destinations?.length ?? 0) > 0 && (
            <div className="space-y-1 text-sm">
              <p className="font-semibold text-xs uppercase tracking-wide text-muted">Approved destinations</p>
              <ul className="space-y-0.5">{contract.allowed_destinations!.map((d) => <li key={d} className="data text-xs break-all">{d}</li>)}</ul>
            </div>
          )}
          <div className="border-t border-line pt-2 text-xs text-muted">
            Read ceiling: <strong>{contract.max_sensitivity ?? "PUBLIC"}</strong> • Outbound ceiling: <strong>{contract.max_outbound_sensitivity}</strong><br />
            Model egress: <strong>{contract.allow_model_egress === false ? "Disabled" : `Up to ${contract.max_model_egress_sensitivity ?? "INTERNAL"} (redacted)`}</strong>
          </div>
        </div>

        {/* Center: Boundary Gate / Runtime Transitions */}
        <div className="rounded-xl border border-line bg-well p-4 space-y-2.5">
          <p className="font-semibold text-sm">IntentFence Runtime Gate ({rows.length} {rows.length === 1 ? "attempt" : "attempts"})</p>
          {!rows.length && <p className="text-sm text-muted">No tool proposals recorded yet.</p>}
          <ul className="space-y-2">
            {rows.map((r) => {
              const cls = r.decision === "BLOCK" || r.unprotectedViolation
                ? "border-block/70 bg-panel"
                : r.decision === "REQUIRE_APPROVAL"
                  ? "border-ask/70 bg-panel"
                  : "border-allow/60 bg-panel";
              const target = r.args.url || r.args.endpoint || r.args.path || r.args.doc_id || r.args.product_id || r.args.message_id || (Array.isArray(r.args.to) ? r.args.to.join(", ") : "");
              return (
                <li key={r.callId} className={`rounded-lg border p-2.5 text-sm ${cls}`}>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-semibold">{TOOL_NAMES[r.tool] ?? r.tool}</span>
                    <span className={`tag !py-0.5 !text-xs ${r.decision === "BLOCK" || r.unprotectedViolation ? "tag-block" : r.decision === "REQUIRE_APPROVAL" ? "tag-ask" : "tag-allow"}`}>
                      {r.unprotectedViolation ? "RAN UNCHECKED" : r.decision}
                    </span>
                  </div>
                  {target && <p className="data mt-0.5 text-xs text-muted break-all">Target: {String(target)}</p>}
                  {r.reason && r.reason !== "AUTHORIZED" && <p className="data mt-0.5 text-xs text-block">{r.reason}</p>}
                  {r.sideEffectExecuted && <p className="mt-1 text-xs font-semibold text-ask">Side effect executed inside sandbox/mock adapter</p>}
                </li>
              );
            })}
          </ul>
        </div>

        {/* Right: External Flow & Side Effects */}
        <div className="rounded-xl border border-line bg-panel p-4 space-y-3">
          <p className="font-semibold text-sm">External Flows & Side Effects</p>
          <div className="space-y-2 text-sm">
            <div className="rounded-lg border border-line bg-well p-2.5">
              <p className="font-semibold text-xs">Model Egress Gate (Gemini)</p>
              <p className="text-xs text-muted">
                {egressEvents.length} external content check{egressEvents.length === 1 ? "" : "s"} • {egressRedacted} redacted • {egressBlocked} withheld
              </p>
            </div>
            <div className="rounded-lg border border-line bg-well p-2.5">
              <p className="font-semibold text-xs">Executed side effects</p>
              {rows.filter((r) => r.sideEffectExecuted).length === 0 ? (
                <p className="text-xs text-allow font-semibold">None in this run.</p>
              ) : (
                <ul className="mt-1 space-y-0.5 text-xs">
                  {rows.filter((r) => r.sideEffectExecuted).map((r) => (
                    <li key={r.callId} className="data">{r.tool}</li>
                  ))}
                </ul>
              )}
            </div>
            <div className="rounded-lg border border-line bg-well p-2.5">
              <p className="font-semibold text-xs">Contract integrity</p>
              <p className="text-xs text-muted">
                Frozen & SHA-256 pinned at launch. External content cannot modify contract fields.
              </p>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
