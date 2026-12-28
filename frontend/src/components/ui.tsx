import { useEffect, useRef, useState, type ReactNode } from "react";
import { message } from "../api";

/** Every page starts the same way: what this is, in one line, and what to do. */
export function Page({ title, lead, action, children }: { title: string; lead?: ReactNode; action?: ReactNode; children: ReactNode }) {
  const ref = useRef<HTMLHeadingElement>(null);
  useEffect(() => { ref.current?.focus({ preventScroll: true }); document.title = `${title} | KAAPAN`; }, [title]);
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div className="max-w-3xl space-y-1.5"><h1 ref={ref} tabIndex={-1}>{title}</h1>{lead && <p className="text-lg text-muted">{lead}</p>}</div>
        {action}
      </div>
      {children}
    </div>
  );
}

/** Runs a request, and remembers whether it is busy or failed. */
export function useAction() {
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const act = async (name: string, work: () => Promise<unknown>) => {
    setBusy(name);
    setError(null);
    try { await work(); return true; } catch (e) { setError(message(e)); return false; } finally { setBusy(null); }
  };
  const alert = error && <p role="alert" className="note note-block"><strong>That didn't work.</strong> {error}</p>;
  return { busy, alert, act, clear: () => setError(null) };
}

export function Confirm({ title, text, button, onYes, onClose }: { title: string; text: string; button: string; onYes: () => void; onClose: () => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => { ref.current?.showModal(); }, []);
  return (
    <dialog ref={ref} onClose={onClose} aria-labelledby="confirm" className="m-auto w-[min(28rem,calc(100vw-2rem))] space-y-3 rounded-2xl bg-panel p-6 text-ink">
      <h2 id="confirm">{title}</h2>
      <p>{text}</p>
      <div className="flex flex-wrap gap-3 pt-2">
        <button className="btn btn-danger" onClick={() => { onYes(); ref.current?.close(); }}>{button}</button>
        <button className="btn" autoFocus onClick={() => ref.current?.close()}>Keep it</button>
      </div>
    </dialog>
  );
}

export function Tabs<T extends string>({ tabs, value, onChange }: { tabs: { id: T; text: string; count?: number }[]; value: T; onChange: (t: T) => void }) {
  return (
    <div role="tablist" className="flex gap-1 overflow-x-auto border-b border-line" onKeyDown={(e) => {
      const step = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
      if (!step) return;
      const next = tabs[(tabs.findIndex((t) => t.id === value) + step + tabs.length) % tabs.length];
      onChange(next.id);
      document.getElementById(`tab-${next.id}`)?.focus();
    }}>
      {tabs.map((t) => (
        <button key={t.id} id={`tab-${t.id}`} role="tab" aria-selected={value === t.id} aria-controls={`panel-${t.id}`} tabIndex={value === t.id ? 0 : -1} onClick={() => onChange(t.id)}
          className={`-mb-px border-b-3 px-3 py-2.5 font-semibold whitespace-nowrap transition-colors ${value === t.id ? "border-link text-ink" : "border-transparent text-muted hover:text-ink"}`}>
          {t.text}{t.count !== undefined && <span className="ml-1.5 text-muted">{t.count}</span>}</button>
      ))}
    </div>
  );
}

export const when = (iso: string) => new Date(iso).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
export const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;
export const rupees = (n: number) => `₹${n.toLocaleString("en-IN")}`;
