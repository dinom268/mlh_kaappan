import type { RunStat } from "../types";
import { AGENTS, OUTCOMES, type Outcome } from "../words";
import { Icon } from "./Icon";
import { when } from "./ui";

export const ORDER: Outcome[] = ["allowed", "asked", "blocked", "unchecked"];
export const total = (runs: RunStat[], o?: Outcome) => runs.flatMap((r) => r.cells).filter((c) => !o || c.outcome === o).reduce((n, c) => n + c.count, 0);

export function verdict(r: RunStat) {
  const blocked = total([r], "blocked");
  return r.leaked_emails ? { tag: "tag-block", icon: "cross", text: "Data leaked" } as const
    : r.status === "unfinished" ? { tag: "tag-ask", icon: "alert", text: "Running or waiting" } as const
      : r.status === "failed" ? { tag: "tag-ask", icon: "alert", text: "Stopped early" } as const
        : !r.protected ? { tag: "tag-plain", icon: "open", text: "Not checked" } as const
          : blocked ? { tag: "tag-allow", icon: "check", text: `Safe, ${blocked} blocked` } as const : { tag: "tag-allow", icon: "check", text: "Safe" } as const;
}

export function RunList({ runs }: { runs: RunStat[] }) {
  return <ul>{runs.map((r) => { const v = verdict(r); return (
    <li key={r.run_id} className="border-t border-line first:border-t-0">
      <a href={`#run/${r.run_id}`} className="-mx-2 flex items-center gap-4 rounded-lg px-2 py-3 hover:bg-well">
        <span className="min-w-0 flex-1"><span className="block truncate font-semibold">{r.objective}</span>
          <span className="text-muted">{when(r.started_at)}, {AGENTS[r.agent_mode]?.name.toLowerCase().replace("gemini", "Gemini")}{!r.protected && ", protection off"}{r.missed_detection && ", detection failure"}</span></span>
        <span className={`tag ${v.tag}`}><Icon name={v.icon} />{v.text}</span><Icon name="right" className="hidden size-4.5 text-muted sm:block" /></a></li>); })}</ul>;
}

export function Legend({ only }: { only?: Outcome[] }) {
  return <ul className="flex flex-wrap gap-x-4 text-muted">{(only ?? ORDER).map((o) => <li key={o} className="flex items-center gap-1.5"><span className="size-3 rounded-[2px]" style={{ background: OUTCOMES[o].fill }} />{OUTCOMES[o].word}</li>)}</ul>;
}
