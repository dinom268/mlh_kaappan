import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { Account } from "./Account";
import { api, message, smoothly } from "./api";
import { Benchmark } from "./Benchmark";
import { Icon } from "./components/Icon";
import { Confirm, plural } from "./components/ui";
import { Dashboard } from "./Dashboard";
import { Demo } from "./Demo";
import { Gate } from "./Gate";
import { Help } from "./Help";
import { History } from "./History";
import { People } from "./People";
import { Run } from "./Run";
import { Task } from "./Task";
import "./index.css";
import type { Health, Session, Status, User } from "./types";

const MENU = [
  { id: "home", text: "Dashboard", icon: "home" }, { id: "new", text: "New task", icon: "plus" }, { id: "demo", text: "Attack Lab", icon: "flask" },
  { id: "history", text: "History", icon: "list" }, { id: "benchmark", text: "Benchmark", icon: "chart" }, { id: "people", text: "People", icon: "people", owner: true },
  { id: "account", text: "Account", icon: "user" }, { id: "help", text: "Help", icon: "help" },
] as const;

/** "#run/r-123" is one run, "#join/token" an invite. */
const place = () => { const [page, detail] = location.hash.slice(1).split("/"); return { page: page || "home", detail: detail || null }; };

function App() {
  const [session, setSession] = useState<Session | null>(null);
  const [health, setHealth] = useState<Health | null>(null);
  const [status, setStatus] = useState<Status>({ active: [], gemini_last: null });
  const [error, setError] = useState<string | null>(null);
  const [at, setAt] = useState(place);
  const [menu, setMenu] = useState(false);
  const [asking, setAsking] = useState(false);
  const [stopped, setStopped] = useState<string | null>(null);
  const user = session?.user ?? null;

  useEffect(() => {
    api<Session>("/session").then(setSession).catch((e) => setError(message(e)));
    const move = () => smoothly(() => { setAt(place()); setMenu(false); setStopped(null); scrollTo({ top: 0, behavior: "instant" }); });
    const out = () => { setSession({ user: null }); setHealth(null); };
    addEventListener("hashchange", move);
    addEventListener("signed-out", out);
    return () => { removeEventListener("hashchange", move); removeEventListener("signed-out", out); };
  }, []);
  useEffect(() => {
    if (!user) return;
    api<Health>("/health").then(setHealth).catch((e) => setError(message(e)));
    const poll = () => { if (!document.hidden) api<Status>("/status").then(setStatus).catch(() => {}); };
    poll();
    const timer = setInterval(poll, 4000);
    return () => clearInterval(timer);
  }, [user?.id]);

  if (error) return <main className="grid min-h-dvh place-items-center p-6"><div className="max-w-md space-y-4"><h1>KAAPAN isn't answering</h1><p>{error}</p><button className="btn btn-main" onClick={() => location.reload()}>Try again</button></div></main>;
  if (!session) return null;
  if (!user) return <Gate session={session} link={at.detail ? { kind: at.page, token: at.detail } : null} onUser={(u) => smoothly(() => setSession({ user: u }))} />;
  if (!health) return <p className="working p-8 text-muted">Loading…</p>;

  const signOut = () => smoothly(() => { setSession({ user: null }); setHealth(null); history.replaceState(null, "", "#home"); setAt(place()); });
  const setUser = (u: User) => setSession({ user: u });
  const waiting = status.active.find((r) => r.waiting && !(at.page === "run" && at.detail === r.run_id));
  const known = at.page === "run" || MENU.some((m) => m.id === at.page && (!("owner" in m) || user.role === "owner"));
  return (
    <div className="lg:grid lg:grid-cols-[15rem_minmax(0,1fr)]">
      <a href="#main" className="btn btn-main sr-only z-10 focus:not-sr-only focus:absolute focus:m-3" onClick={(e) => { e.preventDefault(); document.getElementById("main")?.focus(); }}>Skip to content</a>
      <header className="bg-rail text-white lg:sticky lg:top-0 lg:flex lg:h-dvh lg:flex-col lg:p-4">
        <div className="flex items-center justify-between p-4 lg:px-3 lg:pt-2 lg:pb-6">
          <a href="#home" className="text-2xl font-extrabold" style={{ fontStretch: "115%" }}>KAAPAN</a>
          <button className="flex items-center gap-2 rounded-lg border border-white/50 px-3 py-1.5 font-semibold lg:hidden" aria-expanded={menu} aria-controls="menu" onClick={() => setMenu(!menu)}><Icon name="menu" className="size-5" />Menu</button>
        </div>
        <div id="menu" className={`${menu ? "flex" : "hidden"} flex-1 flex-col gap-4 px-4 pb-4 lg:flex lg:px-0 lg:pb-0`}>
          <nav aria-label="Main"><ul className="space-y-1">{MENU.filter((m) => !("owner" in m) || user.role === "owner").map((m) => (
            <li key={m.id}><a href={`#${m.id}`} aria-current={at.page === m.id ? "page" : undefined} onClick={() => setMenu(false)}
              className={`flex items-center gap-3 rounded-lg px-3 py-2 text-lg transition-colors focus-visible:outline-white ${at.page === m.id ? "bg-white font-semibold text-ink" : "hover:bg-white/15"}`}><Icon name={m.icon} className="size-5" />{m.text}</a></li>))}</ul></nav>
          <div className="mt-auto space-y-3">
            <p className="flex items-center gap-2 px-3"><span className={`size-2.5 rounded-full ${!health.gemini_configured ? "bg-white/40" : status.gemini_last && status.gemini_last.status !== "ok" ? "bg-[#ff9dbd]" : "bg-accent"}`} />
              Gemini: {!health.gemini_configured ? "not connected" : !status.gemini_last ? "key set, not used yet" : status.gemini_last.status === "ok" ? "working" : "last call failed"}</p>
            <button className="flex w-full items-center justify-center gap-2 rounded-lg border border-white/50 px-3 py-2 font-semibold transition-colors hover:bg-white hover:text-block focus-visible:outline-white" onClick={() => setAsking(true)}>
              <Icon name="stop" className="size-5" />Stop all agents{status.active.length > 0 && ` (${status.active.length})`}</button>
          </div>
        </div>
      </header>
      <main id="main" tabIndex={-1} className="mx-auto w-full max-w-6xl px-4 py-7 sm:px-8 lg:py-10">
        {waiting && <a href={`#run/${waiting.run_id}`} className="note note-ask mb-6 flex flex-wrap items-center justify-between gap-3 font-semibold"><span>An agent is waiting for your approval.</span><span className="btn btn-sm">Answer it</span></a>}
        {stopped && <p role="status" className="note note-allow mb-6">{stopped}</p>}
        {at.page === "home" && <Dashboard user={user} health={health} last={status.gemini_last ?? health.gemini_last} />}
        {at.page === "new" && <Task health={health} />}
        {at.page === "demo" && <Demo health={health} />}
        {at.page === "run" && at.detail && <Run key={at.detail} runId={at.detail} />}
        {at.page === "history" && <History user={user} />}
        {at.page === "benchmark" && <Benchmark owner={user.role === "owner"} health={health} />}
        {at.page === "people" && user.role === "owner" && <People user={user} />}
        {at.page === "account" && <Account user={user} retentionDays={health.retention_days} onUser={setUser} onSignOut={signOut} />}
        {at.page === "help" && <Help />}
        {!known && <div className="space-y-4"><h1>There is no such page</h1><a className="btn btn-main" href="#home">Go to the Dashboard</a></div>}
      </main>
      {asking && <Confirm title="Stop all your agents?" text="Every agent you started stops at its next step, and all permissions you gave are withdrawn. Other people's agents keep running." button="Stop all agents"
        onClose={() => setAsking(false)} onYes={() => api<{ revoked: number; stopped: number }>("/stop-everything", {}).then((r) => setStopped(`Done. ${plural(r.stopped, "agent")} stopped, ${plural(r.revoked, "passport")} withdrawn.`)).catch((e) => setStopped(`That didn't work: ${message(e)}`))} />}
    </div>
  );
}

createRoot(document.getElementById("root")!).render(<StrictMode><App /></StrictMode>);
