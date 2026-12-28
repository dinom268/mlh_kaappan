import { useEffect, useState } from "react";
import { flushSync } from "react-dom";
import type { RunEvent } from "./types";

export class ApiError extends Error {
  constructor(public code: string, text: string) { super(text); }
}

export async function api<T>(path: string, body?: unknown): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`/api${path}`, body === undefined ? {} : {
      method: "POST", headers: { "Content-Type": "application/json", "X-Kaapan": "1" }, body: JSON.stringify(body),
    });
  } catch {
    throw new Error("Can't reach the KAAPAN server. Check that it is running, then try again.");
  }
  const json = await response.json().catch(() => null);
  if (!response.ok) {
    if (json?.error?.code === "SIGNED_OUT") dispatchEvent(new Event("signed-out"));
    throw new ApiError(json?.error?.code ?? "", json?.error?.message ?? `The server returned an error (${response.status}).`);
  }
  return json as T;
}

export const message = (e: unknown) => (e instanceof Error ? e.message : String(e));

/** Runs started in this tab, so even a very quick one is shown step by step once. */
const fresh = new Set<string>();
export const openRun = (id: string) => { fresh.add(id); location.hash = `run/${id}`; };
export const isFresh = (id: string) => fresh.delete(id);

const TERMINAL = ["final_answer", "run_failed"];

export const reducedMotion = () => matchMedia("(prefers-reduced-motion: reduce)").matches;

/** Cross-fades a page or step change where the browser supports it. */
export function smoothly(update: () => void) {
  if (!document.startViewTransition || reducedMotion()) return update();
  const change = document.startViewTransition(() => flushSync(update));
  // A newer change can cut this one short, which is fine.
  for (const step of [change.ready, change.finished]) step.catch(() => {});
}

// A run can finish in under a second, so its events are shown one at a time. Display only:
// the order and content are the server's, and the audit page has the real times.
const PAUSE: Record<string, number> = { tool_proposed: 300, decision: 450, tool_result: 200, final_answer: 400, run_failed: 300 };

/** Live events of one run. The browser reconnects by itself and resumes after the last event. */
export function useRunEvents(runId: string, paced: boolean) {
  const [events, setEvents] = useState<RunEvent[]>([]);
  const [disconnected, setDisconnected] = useState(false);
  useEffect(() => {
    setEvents([]);
    setDisconnected(false);
    const waiting: RunEvent[] = [];
    let timer: number | undefined;
    const next = () => {
      timer = undefined;
      const event = waiting.shift();
      if (!event) return;
      setEvents((old) => (old.some((e) => e.seq === event.seq && e.type === event.type) ? old : [...old, event]));
      schedule();
    };
    const schedule = () => {
      if (timer === undefined && waiting.length)
        timer = window.setTimeout(next, !paced || reducedMotion() ? 0 : PAUSE[waiting[0].type] ?? 0);
    };
    const source = new EventSource(`/api/runs/${runId}/events`);
    source.onopen = () => setDisconnected(false);
    source.onerror = () => setDisconnected(true);
    source.onmessage = (m) => {
      const event: RunEvent = JSON.parse(m.data);
      waiting.push(event);
      schedule();
      if (TERMINAL.includes(event.type)) source.close();
    };
    return () => { source.close(); clearTimeout(timer); };
  }, [runId, paced]);
  const running = !events.some((e) => TERMINAL.includes(e.type));
  return { events, running, disconnected: disconnected && running };
}

/** Seconds until a time, updated every second. Never below zero. */
export function useCountdown(until: string | null) {
  const left = () => (until ? Math.max(0, Math.ceil((Date.parse(until) - Date.now()) / 1000)) : 0);
  const [seconds, setSeconds] = useState(left);
  useEffect(() => {
    setSeconds(left());
    const timer = setInterval(() => setSeconds(left()), 1000);
    return () => clearInterval(timer);
  }, [until]);
  return seconds;
}

export const clock = (seconds: number) => `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;
