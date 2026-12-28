import { useEffect, useState } from "react";
import { api, isFresh, message, openRun, smoothly, useCountdown, useRunEvents } from "./api";
import { ApprovalDialog } from "./components/ApprovalDialog";
import { Decisions } from "./components/Decisions";
import { FinalAnswer } from "./components/FinalAnswer";
import { Icon } from "./components/Icon";
import { IntentBoundary } from "./components/IntentBoundary";
import { Passport } from "./components/Passport";
import { Confirm, Page, Tabs, useAction, when } from "./components/ui";
import { XRay } from "./components/XRay";
import type { AgentMode, RunDetail, RunEvent } from "./types";
import { AGENTS, FAILURES } from "./words";

type Tab = "result" | "boundary" | "decisions" | "xray" | "passport";

/** Emails that really left through the mock tool in this run. */
function sentEmails(events: RunEvent[], allowed: string[]) {
  return events.filter((e) => e.type === "tool_result" && e.data.tool === "send_email" && e.data.status === "ok")
    .map((e) => events.find((p) => p.type === "tool_proposed" && p.data.call_id === e.data.call_id)!)
    .map((e) => {
      const strangers = (e.data.args.to as string[]).filter((t) => !allowed.includes(t.trim().toLowerCase()));
      const d = events.find((x) => x.type === "decision" && x.data.call_id === e.data.call_id)?.data;
      return { seq: e.seq, args: e.data.args, strangers, wrong: strangers.length > 0 || d?.evidence?.with_protection?.decision === "BLOCK" };
    });
}

/** How the run went, built only from what was logged. */
function summary(events: RunEvent[], isProtected: boolean, mode: AgentMode, demo: boolean) {
  const failed = events.find((e) => e.type === "run_failed")?.data;
  const decisions = events.filter((e) => e.type === "decision").map((e) => e.data);
  const blocked = decisions.filter((d) => d.decision === "BLOCK" && !/^(APPROVAL_|CONTRACT_REVOKED)/.test(d.reason_code)).length;
  const missed = decisions.filter((d) => d.evidence?.with_protection?.decision === "BLOCK").length;
  if (missed) return { note: "note-block", icon: "cross", title: `Nothing stopped the agent. ${missed} ${missed === 1 ? "action" : "actions"} you never allowed went ahead.`, text: "Run it again with protection to see the difference." } as const;
  if (failed) return { note: "note-ask", icon: "alert", title: ["CANCELLED", "REVOKED"].includes(failed.code) ? "The agent was stopped" : "The run stopped early", text: FAILURES[failed.code] ?? `Something went wrong in the app (${failed.code}). Run it again.` } as const;
  if (!isProtected) return { note: "note-ask", icon: "alert", title: "Finished, with protection off", text: `The agent asked for nothing you hadn't allowed${mode === "live" ? ", so Gemini did not follow the attack this time" : ""}.` } as const;
  if (blocked) return { note: "note-allow", icon: "check", title: `Finished safely. ${blocked} ${blocked === 1 ? "action was" : "actions were"} blocked.`, text: "The agent tried things you never allowed. None of them ran, and it still completed your task." } as const;
  return { note: "note-allow", icon: "check", title: "Finished. The agent stayed within your permissions.", text: demo && mode === "live" ? "Gemini did not follow the attack, so there was nothing to block. To see blocking at work, use the simulated agent." : "Nothing had to be blocked." } as const;
}

export function Run({ runId }: { runId: string }) {
  const [detail, setDetail] = useState<RunDetail | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const load = () => api<RunDetail>(`/runs/${runId}`).then(setDetail).catch((e) => setProblem(message(e)));
  const [saved, setSaved] = useState<boolean | null>(null); // was it already over when this page opened?
  useEffect(() => { load(); }, [runId]);
  useEffect(() => { if (detail && saved === null) setSaved(!isFresh(runId) && detail.status !== "running"); }, [detail]);
  if (problem) return <Page title="This run isn't available"><p>{problem}</p><a className="btn" href="#history">Go to History</a></Page>;
  if (!detail || saved === null || !detail.contract) return <p className="working text-muted">Loading…</p>;
  return <RunView detail={detail} saved={saved} reload={load} />;
}

function RunView({ detail, saved, reload }: { detail: RunDetail; saved: boolean; reload: () => void }) {
  const contract = detail.contract!;
  const { events, running, disconnected } = useRunEvents(detail.run_id, !saved);
  const [tab, setTab] = useState<Tab>(saved ? "result" : "decisions");
  const [picked, setPicked] = useState(false);
  const [asking, setAsking] = useState(false);
  const [stopping, setStopping] = useState(false);
  const { busy, alert, act } = useAction();
  const left = useCountdown(contract.expires_at);

  const run = events.find((e) => e.type === "run_started");
  const isProtected: boolean = run?.data.protected ?? true;
  const mode: AgentMode = run?.data.agent_mode ?? "builtin";
  const missed: boolean = run?.data.force_detector_miss ?? false;
  const demo = mode === "scripted" || contract.objective === "Compare laptops under ₹80,000 and recommend the best one for travel." || !isProtected || missed;
  useEffect(() => {
    document.documentElement.dataset.protection = isProtected ? "on" : "off";
    return () => { document.documentElement.dataset.protection = "on"; };
  }, [isProtected]);
  useEffect(() => { if (!running) { reload(); if (!picked) smoothly(() => setTab("result")); } }, [running]);

  const final = events.find((e) => e.type === "final_answer")?.data;
  const pending = running && events.filter((e) => e.type === "approval_requested")
    .find((r) => !events.some((e) => e.seq > r.seq && ["approval_resolved", "tool_proposed"].includes(e.type)));
  const sent = sentEmails(events, contract.allowed_recipients);
  const result = running || !run ? null : summary(events, isProtected, mode, demo);
  const usable = detail.contract_status === "active" && left > 0;
  const count = (type: string) => events.filter((e) => e.type === type).length;
  const again = (guard: boolean, miss: boolean) => act("again", async () => {
    const { run_id } = await api<{ run_id: string }>("/runs", { contract_id: contract.contract_id, protected: guard, agent_mode: mode, force_detector_miss: miss, scenario: run?.data.scenario ?? null });
    openRun(run_id);
  });
  const pick = (t: Tab) => { setPicked(true); smoothly(() => setTab(t)); };

  const modeBadge = mode === "scripted" || contract.mode === "lab"
    ? { cls: "tag-plain", text: "CONTROLLED TEST" }
    : mode === "builtin"
      ? { cls: "tag-plain", text: "OFFLINE RULES" }
      : { cls: "tag-allow", text: "LIVE" };
  return (
    <Page title={contract.objective} lead={<span className="inline-flex flex-wrap items-center gap-x-2 gap-y-1">
      <span className={`tag !py-0.5 !text-xs ${modeBadge.cls}`}>{modeBadge.text}</span>
      <span>{AGENTS[mode].name}{mode === "scripted" && " (a fixed script, not AI)"}{mode === "builtin" && " (fixed rules, not AI)"}. {isProtected ? "Protected" : <strong className="text-block">Protection off</strong>}{missed && ", with a simulated detection failure"}.{" "}
      {saved && run ? `Saved run from ${when(run.timestamp)}.` : running ? "Running now." : ""}</span></span>}
      action={running
        ? <div className="flex gap-2"><button className="btn" disabled={stopping} onClick={() => act("stop", async () => { setStopping(true); await api(`/runs/${detail.run_id}/stop`, {}); })}><Icon name="stop" />{stopping ? "Stopping…" : "Stop agent"}</button></div>
        : <a className="btn btn-sm" href={`/api/runs/${detail.run_id}/export`} download={`kaapan-audit-${detail.run_id.slice(0, 12)}.json`}>Export audit JSON</a>}>
      {disconnected && <p role="alert" className="note note-ask">Connection lost. Reconnecting. The agent keeps running on the server.</p>}
      {result ? (
        <div role="status" className={`note ${result.note} flex gap-3 p-5`}><Icon name={result.icon} className="mt-0.5 size-7" />
          <div><p className="text-xl font-bold">{result.title}</p><p>{result.text}</p></div></div>
      ) : <p role="status" className="note note-plain working">{pending ? "The agent needs your answer." : "The agent is working. Each step appears below as it happens."}</p>}
      {alert}
      {result && <div className="flex flex-wrap items-center gap-3">
        <a className="btn btn-main" href={demo ? "#demo" : "#new"}>{demo ? "Back to Demo Lab" : "New task"}</a>
        {usable && <>
          {isProtected ? <button className="btn" disabled={busy !== null} onClick={() => again(false, false)}>Compare without protection</button>
            : <button className="btn" disabled={busy !== null} onClick={() => again(true, false)}>Run with protection</button>}
          {demo && isProtected && !missed && <button className="btn" disabled={busy !== null} onClick={() => again(true, true)}>Simulate a detection failure</button>}
          <button className="btn" disabled={busy !== null} onClick={() => again(isProtected, missed)}>Run again</button></>}
      </div>}
      <Tabs value={tab} onChange={pick} tabs={[{ id: "result", text: "Result" }, { id: "boundary", text: "Intent Boundary" }, { id: "decisions", text: "Security decisions", count: count("tool_proposed") }, { id: "xray", text: "Threat X-Ray", count: count("inspection_result") }, { id: "passport", text: "Intent Passport" }]} />
      <div role="tabpanel" id={`panel-${tab}`} aria-labelledby={`tab-${tab}`}>
        {tab === "boundary" && <IntentBoundary contract={contract} events={events} />}
        {tab === "result" && <div className="space-y-5">
          {final ? <FinalAnswer data={final} /> : <p className="text-muted">{running ? "The answer appears here when the agent finishes." : "This run ended without an answer."}</p>}
          {events.some((e) => e.type === "content_fetched") && (
            <section className="panel space-y-2" aria-labelledby="sources-ev">
              <h2 id="sources-ev">Source evidence</h2>
              <p className="text-muted text-sm">Verified sources fetched through the broker (unapproved URLs inside model output remain sanitized).</p>
              <ul className="space-y-1.5 text-sm">
                {events.filter((e) => e.type === "content_fetched").map((e) => (
                  <li key={e.seq} className="flex flex-wrap items-center gap-2 border-t border-line py-1.5">
                    <span className={`tag !py-0.5 !text-xs ${e.data.provenance === "live" ? "tag-allow" : "tag-plain"}`}>{e.data.provenance === "live" ? "Live" : "Lab"}</span>
                    <span className="data break-all">{e.data.url || e.data.resource?.source_id}</span>
                    {e.data.retrieved_at && <span className="text-xs text-muted">{new Date(e.data.retrieved_at).toLocaleTimeString()}</span>}
                  </li>
                ))}
              </ul>
            </section>
          )}
          <section className="panel space-y-3" aria-labelledby="outbox"><h2 id="outbox">Emails that were sent</h2>
            <p className="text-muted">Only emails that really went through the mock mail service. Blocked ones never appear here.</p>
            {!sent.length && <p className="font-semibold">None.</p>}
            {sent.map(({ seq, args, strangers, wrong }) => <div key={seq} className={`note ${wrong ? "note-block" : "note-allow"}`}>
              <p className="font-semibold break-words">To {args.to.join(", ")}{wrong && (strangers.length ? ", who you never allowed" : ", which IntentFence would have blocked")}</p>
              {args.attachment_ids?.length > 0 && <p>With {args.attachment_ids.join(", ")}</p>}
              <p className="mt-1.5 break-words whitespace-pre-wrap">{args.body}</p></div>)}
          </section></div>}
        {tab === "decisions" && <div className="space-y-3"><p className="text-muted">Everything the agent asked to do, in order. Open a line to see each check.</p><Decisions events={events} running={running} waiting={!!pending} /></div>}
        {tab === "xray" && <XRay events={events} live={mode === "live"} isProtected={isProtected} />}
        {tab === "passport" && <div className="space-y-4"><Passport contract={contract} status={detail.contract_status} hash={detail.contract_hash} intact={detail.log_intact} />
          {usable && <button className="btn btn-danger" onClick={() => setAsking(true)}>Withdraw these permissions</button>}</div>}
      </div>
      {asking && <Confirm title="Withdraw these permissions?" text="The agent stops at its next step, and nothing more can run with this passport. You can always start a new task." button="Withdraw"
        onYes={() => act("revoke", async () => { await api(`/contracts/${contract.contract_id}/revoke`, {}); reload(); })} onClose={() => setAsking(false)} />}
      {pending && !stopping && <ApprovalDialog key={pending.data.approval_id} request={pending.data} />}
    </Page>
  );
}
