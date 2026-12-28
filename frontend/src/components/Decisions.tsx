import type { RunEvent } from "../types";
import { CHECKS, describe, REASONS } from "../words";
import { Icon } from "./Icon";
import { Stamp } from "./Stamp";

function outcome(decision: any, result: any): string {
  if (decision.decision === "BLOCK") return "Stopped. Nothing ran.";
  if (decision.decision === "REQUIRE_APPROVAL") return "Paused until you answered.";
  return !result ? "Running…" : result.status === "ok" ? "It ran." : "It was allowed, but the tool failed.";
}

/** Which checks passed, and which one stopped the call. Later checks are not reached. */
function Checks({ decision }: { decision: any }) {
  const at = Number(decision.policy_ids[0]?.slice(3) ?? 0);
  if (!at) return <p>{decision.reason_code === "UNPROTECTED_MODE" ? "Protection was off, so no check was enforced." : REASONS[decision.reason_code]}</p>;
  return (
    <ol className="space-y-1">
      {CHECKS.map((c, i) => {
        const state = i + 1 < at ? "pass" : i + 1 > at ? "skip" : decision.decision === "ALLOW" ? "pass" : decision.decision === "BLOCK" ? "stop" : "ask";
        return <li key={c} className={`flex gap-2 ${state === "skip" ? "text-muted" : state === "stop" ? "font-semibold text-block" : state === "ask" ? "font-semibold text-ask" : ""}`}>
          <Icon name={state === "pass" ? "check" : state === "stop" ? "cross" : state === "ask" ? "alert" : "open"} className={`mt-1 size-4 ${state === "pass" ? "text-allow" : ""}`} />
          {c}{state === "skip" && " (not reached)"}</li>;
      })}
    </ol>
  );
}

export function Decisions({ events, running, waiting }: { events: RunEvent[]; running: boolean; waiting: boolean }) {
  const calls = events.filter((e) => e.type === "tool_proposed");
  return (
    <div>
      <ol className="space-y-2.5" aria-live="polite">
        {calls.map((e, i) => {
          const { call_id, tool, args } = e.data;
          const decision = events.filter((x) => x.type === "decision" && x.data.call_id === call_id).at(-1)?.data;
          const result = events.find((x) => x.type === "tool_result" && x.data.call_id === call_id)?.data;
          const would = decision?.evidence?.with_protection;
          return (
            <li key={e.seq} className="row-in rounded-xl border border-line bg-panel">
              <details className="group">
                <summary className="flex w-full items-start gap-3 px-4 py-3 [&::-webkit-details-marker]:hidden">
                  <span className="w-5 shrink-0 text-right text-muted tabular-nums">{i + 1}</span>
                  <span className="min-w-0 flex-1"><span className="block font-semibold break-words">{describe(tool, args, events)}{args.attachment_ids?.length > 0 && <span className="font-normal text-muted"> with {args.attachment_ids.join(", ")}</span>}</span>
                    {decision && <span className="block text-muted">{REASONS[decision.reason_code] ?? decision.reason_code}. {outcome(decision, result)}{would?.decision === "BLOCK" && <strong className="text-block"> With protection, this would have been blocked.</strong>}</span>}</span>
                  {decision ? <Stamp decision={decision.decision} reason={decision.reason_code} /> : <span className="tag tag-plain working">Checking</span>}
                  <Icon name="right" className="mt-1 size-4.5 text-muted transition-transform group-open:rotate-90" />
                </summary>
                {decision && <div className="grid gap-6 border-t border-line px-4 py-4 md:grid-cols-2">
                  <div><h3 className="mb-2">What IntentFence checked</h3><Checks decision={decision} /></div>
                  <div className="min-w-0 space-y-3">
                    <h3>The exact request</h3>
                    <pre className="code">{tool}({JSON.stringify(decision.validated_args ?? args, null, 2)})</pre>
                    <p className="text-muted">Reason code <span className="data text-ink">{decision.reason_code}</span>. Checked in {decision.latency_ms} ms.</p>
                    {Object.keys(decision.evidence).length > 0 && <details><summary className="link">Evidence</summary><pre className="code mt-2">{JSON.stringify(decision.evidence, null, 2)}</pre></details>}
                  </div>
                </div>}
              </details>
            </li>
          );
        })}
      </ol>
      {running && <p role="status" className="working pt-3 text-muted">{waiting ? "Waiting for your answer…" : "The agent is working…"}</p>}
      {!running && !calls.length && <p className="text-muted">The agent made no calls.</p>}
    </div>
  );
}
