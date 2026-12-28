import { useEffect, useState } from "react";
import { api, message } from "./api";
import { RunList, verdict } from "./components/RunList";
import { Page, plural, useAction } from "./components/ui";
import type { Stats, User } from "./types";

const FILTERS = { all: "All", blocked: "Something blocked", off: "Protection off", failed: "Stopped early" } as const;

export function History({ user }: { user: User }) {
  const [stats, setStats] = useState<Stats | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [text, setText] = useState("");
  const [filter, setFilter] = useState<keyof typeof FILTERS>("all");
  const [check, setCheck] = useState<{ entries: number; problems: string[]; intact: boolean } | null>(null);
  const { busy, alert, act } = useAction();
  useEffect(() => { api<Stats>("/stats").then(setStats).catch((e) => setError(message(e))); }, []);
  const runs = (stats?.runs ?? []).filter((r) => r.objective.toLowerCase().includes(text.trim().toLowerCase())
    && (filter === "all" || (filter === "off" ? !r.protected : filter === "failed" ? r.status === "failed" : verdict(r).text.includes("blocked"))));
  return (
    <Page title="History" lead="Every run you started. Open one to see its answer, its security decisions and its passport again.">
      {error && <p role="alert" className="note note-block">{error}</p>}
      {stats && !stats.runs.length && <div className="panel space-y-3"><p>No runs yet.</p><a className="btn btn-main" href="#new">Start your first task</a></div>}
      {stats && stats.runs.length > 0 && <section className="panel space-y-4" aria-label="Runs">
        <div className="flex flex-wrap gap-3"><input aria-label="Search your tasks" className="field max-w-sm" type="search" placeholder="Search your tasks" value={text} onChange={(e) => setText(e.target.value)} />
          <select aria-label="Show" className="field w-auto" value={filter} onChange={(e) => setFilter(e.target.value as keyof typeof FILTERS)}>{Object.entries(FILTERS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></div>
        {runs.length ? <RunList runs={runs} /> : <p className="text-muted">No run matches. <button className="link" onClick={() => { setText(""); setFilter("all"); }}>Show all</button></p>}
        {stats.truncated && <p className="text-muted">Showing the latest 200 runs.</p>}</section>}
      {user.role === "owner" && <section className="panel space-y-3" aria-labelledby="sig"><h2 id="sig">Has anyone changed the records?</h2>
        <p className="text-muted">Every finished run and account event is signed and linked to the one before it. This checks all of them, for everyone.</p>
        <button className="btn" disabled={busy !== null} onClick={() => act("check", async () => setCheck(await api("/history/verify")))}>{busy ? "Checking…" : "Check the signatures"}</button>{alert}
        {check && <div role="status" className={`note ${check.intact ? "note-allow" : "note-block"}`}>{check.intact ? <p><strong>All {plural(check.entries, "record")} match their signatures.</strong> Nothing was changed, removed or reordered.</p>
          : <><p><strong>The records were changed.</strong> Don't rely on them until you know why.</p><ul className="mt-1 list-disc pl-5">{check.problems.map((p) => <li key={p}>{p}</li>)}</ul></>}</div>}</section>}
    </Page>
  );
}
