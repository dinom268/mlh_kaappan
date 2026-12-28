import { useEffect, useState } from "react";
import { api, message } from "./api";
import { Icon } from "./components/Icon";
import { Legend, ORDER, RunList, total } from "./components/RunList";
import { Page, plural, useAction, when } from "./components/ui";
import type { AuditRow, GeminiLast, Health, Stats, User } from "./types";
import { describe, OUTCOMES, REASONS, TOOL_NAMES } from "./words";

const LAST: Record<string, string> = { ok: "answered", timeout: "did not answer in time", rate_limited: "hit its limit", unavailable: "failed", invalid_output: "could not be read" };
interface Check { role: string; model: string; ok: boolean; latency_ms: number; detail: string }

export function GeminiCard({ health, last, owner }: { health: Health; last: GeminiLast | null; owner: boolean }) {
  const [checks, setChecks] = useState<Check[] | null>(null);
  const { busy, alert, act } = useAction();
  return (
    <section className="panel space-y-3" aria-labelledby="gemini"><h2 id="gemini">Gemini</h2>
      {!health.gemini_configured ? <>
        <p><strong>Not connected.</strong> The built-in agent and the Demo Lab still work.</p>
        <ol className="list-decimal space-y-1 pl-5 text-muted"><li>Create a key at aistudio.google.com/apikey.</li><li>Copy <span className="data">.env.example</span> to <span className="data">.env</span> and paste it after <span className="data">GEMINI_API_KEY=</span></li><li>Restart KAAPAN.</li></ol></>
        : <>
          <p>{last ? <>The last call {LAST[last.status] ?? last.status}, {when(new Date(last.at * 1000).toISOString())}.</> : "A key is set, but Gemini has not been called since the last restart."}</p>
          {owner && <button className="btn" disabled={busy !== null} onClick={() => act("check", async () => setChecks((await api<{ results: Check[] }>("/gemini/verify", {})).results))}>{busy ? "Checking Gemini…" : "Run 5-part Gemini check"}</button>}
          {alert}
          {checks && <ul className="space-y-2" role="status">{checks.map((c) => <li key={c.role} className="flex gap-2"><Icon name={c.ok ? "check" : "cross"} className={`mt-1 size-4.5 ${c.ok ? "text-allow" : "text-block"}`} />
            <span><strong>{c.role}</strong> ({c.latency_ms} ms). {c.detail}<span className="data block text-muted">{c.model}</span></span></li>)}</ul>}</>}
    </section>
  );
}

function Start({ done, title, text, href, button }: { done: boolean; title: string; text: string; href: string; button: string }) {
  return <li className="flex flex-wrap items-center gap-x-4 gap-y-2 border-t border-line py-3.5 first:border-t-0">
    <span className={`grid size-7 place-items-center rounded-full ${done ? "bg-allow text-white" : "border-2 border-line"}`}>{done && <Icon name="check" />}<span className="sr-only">{done ? "Done" : "To do"}</span></span>
    <span className="min-w-48 flex-1"><span className="block font-semibold">{title}</span><span className="text-muted">{text}</span></span>{!done && <a className="btn" href={href}>{button}</a>}</li>;
}

export function Dashboard({ user, health, last }: { user: User; health: Health; last: GeminiLast | null }) {
  const [stats, setStats] = useState<Stats | null>(null);
  const [blocks, setBlocks] = useState<AuditRow[]>([]);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    const load = () => Promise.all([api<Stats>("/stats"), api<{ decisions: AuditRow[] }>("/audit")])
      .then(([s, a]) => { setStats(s); setBlocks(a.decisions.filter((d) => d.decision === "BLOCK").slice(0, 5)); setError(null); }).catch((e) => setError(message(e)));
    load();
    addEventListener("focus", load);
    return () => removeEventListener("focus", load);
  }, []);
  if (error) return <Page title="Dashboard"><p role="alert" className="note note-block">{error}</p></Page>;
  if (!stats) return <p className="working text-muted">Loading…</p>;
  const { runs } = stats, own = runs.some((r) => !r.scenario && r.protected), attack = runs.some((r) => r.scenario);
  const setup = !own || !attack || !user.two_step;
  const tools = [...new Set(runs.flatMap((r) => r.cells.map((c) => c.tool)))];
  const bar = (tool: string, o: (typeof ORDER)[number]) => runs.flatMap((r) => r.cells).filter((c) => c.tool === tool && c.outcome === o).reduce((n, c) => n + c.count, 0);
  const sum = (t: string) => ORDER.reduce((n, o) => n + bar(t, o), 0), most = Math.max(1, ...tools.map(sum));
  const guarded = runs.filter((r) => r.protected), open = runs.filter((r) => !r.protected);
  const leaks = (list: typeof runs) => list.reduce((n, r) => n + r.leaked_emails, 0);
  return (
    <Page title={`Hello, ${user.name.split(" ")[0]}`} lead="KAAPAN checks everything an AI agent tries to do against the permissions you gave it."
      action={<a className="btn btn-main" href="#new"><Icon name="plus" />New task</a>}>
      {setup && <section className="panel" aria-labelledby="start"><h2 id="start" className="mb-1">Get started</h2>
        <ol><Start done={own} title="Give an agent a task" text="Compare products, research webpages, analyze documents, reply to email, manage sandbox files or call mock APIs." href="#new" button="Start" />
          <Start done={attack} title="Watch an attack get blocked" text="Six safe cross-domain demos, with and without protection." href="#demo" button="Open Attack Lab" />
          <Start done={user.two_step} title="Secure your account" text="Two-step sign-in, so a stolen password isn't enough." href="#account" button="Set up" /></ol></section>}
      {runs.length > 0 && <dl className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        {[["Calls allowed", total(runs, "allowed")], ["Calls blocked", total(runs, "blocked")], ["Agents running now", stats.active_runs.length], ["Devices signed in", stats.sessions]].map(([k, v]) =>
          <div key={k} className="panel flex flex-col-reverse justify-end !p-4"><dt className="text-muted">{k}</dt><dd className="text-4xl font-bold">{v}</dd></div>)}</dl>}
      <div className={`grid items-start gap-6 ${runs.length ? "xl:grid-cols-[minmax(0,1fr)_24rem]" : ""}`}>
        <div className={runs.length ? "min-w-0 space-y-6" : "hidden"}>
          {runs.length > 0 && <section className="panel" aria-labelledby="latest"><div className="mb-2 flex items-baseline justify-between"><h2 id="latest">Latest runs</h2><a className="link" href="#history">See all</a></div><RunList runs={runs.slice(0, 5)} /></section>}
          {runs.length > 0 && <section className="panel space-y-4" aria-labelledby="calls"><div className="flex flex-wrap items-baseline justify-between gap-2"><h2 id="calls">What agents tried</h2><Legend only={ORDER.filter((o) => total(runs, o))} /></div>
            <ul className="space-y-3">{tools.map((t) => <li key={t}><p className="flex justify-between gap-3"><span>{TOOL_NAMES[t] ?? t}</span><span className="text-muted">{ORDER.filter((o) => bar(t, o)).map((o) => `${bar(t, o)} ${OUTCOMES[o].word.toLowerCase()}`).join(", ")}</span></p>
              <div aria-hidden className="mt-1 flex h-3 gap-0.5" style={{ width: `${(sum(t) / most) * 100}%` }}>{ORDER.filter((o) => bar(t, o)).map((o) => <span key={o} className="h-full min-w-1 rounded-[2px]" style={{ flexGrow: bar(t, o), background: OUTCOMES[o].fill }} />)}</div></li>)}</ul>
            {(guarded.length > 0 || open.length > 0) && <p className="border-t border-line pt-3">Emails that reached a stranger: <strong>{leaks(guarded)}</strong> in {plural(guarded.length, "protected run")}, <strong className={leaks(open) ? "text-block" : ""}>{leaks(open)}</strong> in {plural(open.length, "unprotected run")}.</p>}</section>}
        </div>
        <div className="space-y-6">
          <GeminiCard health={health} last={last} owner={user.role === "owner"} />
          {blocks.length > 0 && <section className="panel" aria-labelledby="recent"><h2 id="recent" className="mb-2">Recently blocked</h2><ul>{blocks.map((b) => <li key={b.id} className="border-t border-line py-2.5 first:border-t-0">
            <a className="link font-semibold break-words" href={`#run/${b.run_id}`}>{describe(b.tool, b.args_redacted, [])}</a><span className="block text-muted">{REASONS[b.reason_code] ?? b.reason_code}</span></li>)}</ul></section>}
        </div>
      </div>
    </Page>
  );
}
