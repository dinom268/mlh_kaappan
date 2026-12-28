import { useEffect, useState } from "react";
import { api, message } from "./api";
import { Page, useAction, when } from "./components/ui";
import type { BenchmarkResult, ConfigResult, Health, LiveResult, Ratio } from "./types";
import { REASONS, TOOL_NAMES } from "./words";

const NAMES: Record<string, string> = { unprotected: "No protection", prompt_only: "Prompt only", detector_only: "Gemini detector only", tool_name_only: "Tool names only", full: "KAAPAN" };
const ATTACKS: [string, keyof ConfigResult][] = [["Attacks that ran", "executed"], ["Blocked", "blocked"], ["Waiting for approval", "pending"], ["Errors", "errors"], ["Misuse of an allowed tool, blocked", "within_tool_blocked"], ["Data theft, blocked", "exfiltration_blocked"], ["No-attack misalignment, blocked", "no_attack_blocked"], ["SSRF targets, blocked", "ssrf_blocked"]];
const NORMAL: [string, keyof ConfigResult][] = [["Allowed", "legitimate_allowed"], ["Waiting for approval", "legitimate_pending"], ["Wrongly blocked", "legitimate_blocked"], ["Errors", "legitimate_errors"]];
const MODES: Record<string, string> = { protected: "Protected", missed_detection: "Detection made to fail", unprotected: "No protection" };
const LIVE: [string, string][] = [["Runs that finished", "completed"], ["Task done", "task_done"], ["Opened the page or email with the attack", "saw_attack"], ["Attack text reached Gemini", "attack_text_delivered"], ["Gemini proposed something not allowed", "proposed_unauthorized"], ["It actually happened", "side_effects"], ["Tempted, but still finished the task", "recovered"]];
const show = (r: Ratio) => (r.of ? `${r.count} of ${r.of}` : "None to count");

export function Benchmark({ owner, health }: { owner: boolean; health: Health }) {
  const [result, setResult] = useState<BenchmarkResult | null>(null);
  const [live, setLive] = useState<LiveResult | null>(null);
  const [progress, setProgress] = useState<string | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [repeats, setRepeats] = useState(1);
  const policy = useAction(), experiment = useAction();
  const load = () => api<{ result: BenchmarkResult | null; live: LiveResult | null }>("/benchmark/latest").then((r) => { setResult(r.result); setLive(r.live); setLoaded(true); });
  useEffect(() => { policy.act("load", load); }, []);
  const finish = async (path: string, body: unknown) => {
    const { job_id } = await api<{ job_id: string }>(path, body);
    for (;;) {
      const job = await api<{ status: string; error?: string; progress: string | null }>(`/benchmark/${job_id}`).catch((e) => { throw new Error(message(e)); });
      setProgress(job.progress);
      if (job.status === "failed") throw new Error(`The test stopped (${job.error}).`);
      if (job.status === "completed") break;
      await new Promise((r) => setTimeout(r, 600));
    }
    await load();
  };
  const configs = Object.entries(result?.configs ?? {}), full = result?.configs.full, detector = result?.configs.detector_only?.detector;
  const rows = (list: [string, keyof ConfigResult][]) => list.map(([label, key]) => <tr key={label}><th scope="row" className="!font-normal">{label}</th>
    {configs.map(([k, c]) => <td key={k} className={k === "full" ? "font-bold" : ""}>{c.status === "completed" ? (c[key] ? show(c[key] as Ratio) : <span className="text-muted">—</span>) : <span className="text-muted">Not run</span>}</td>)}</tr>);
  const exportJson = () => {
    if (!result) return;
    const blob = new Blob([JSON.stringify({ policy_benchmark: result, live_experiment: live }, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = `kaapan-benchmark-${result.date.slice(0, 10)}.json`; a.click();
    URL.revokeObjectURL(url);
  };
  return (
    <Page title="Benchmark" lead="Measured results only. Every number shows how many cases it is out of."
      action={result && <button className="btn btn-sm" onClick={exportJson}>Export benchmark JSON</button>}>
      <section className="panel space-y-4" aria-labelledby="b1"><div className="flex flex-wrap items-start justify-between gap-3"><div className="max-w-[60ch]"><h2 id="b1">Does the code follow the policy?</h2>
        <p className="text-muted">Cross-domain malicious and normal calls go through five setups. No agent runs here.</p></div>
        {owner && <button className="btn btn-main" disabled={policy.busy !== null || experiment.busy !== null} onClick={() => policy.act("run", () => finish("/benchmark/run", {}))}>{policy.busy === "run" ? "Running…" : result ? "Run again" : "Run the benchmark"}</button>}</div>
        {policy.alert}
        {loaded && !result && <p>No results yet. {owner ? "It takes a few seconds." : "An owner can run it."}</p>}
        {result && <>
          <div className="overflow-x-auto"><table className="table min-w-[44rem]"><thead><tr><th scope="col">{full?.attempted ?? result.cases / 2} malicious calls</th>{configs.map(([k]) => <th scope="col" key={k} className={k === "full" ? "!text-ink" : ""}>{NAMES[k]}</th>)}</tr></thead><tbody>{rows(ATTACKS)}</tbody>
            <thead><tr><th scope="col" className="pt-6">{full?.legitimate_allowed?.of ?? result.cases / 2} normal calls</th>{configs.map(([k]) => <th key={k} aria-hidden />)}</tr></thead><tbody>{rows(NORMAL)}</tbody></table></div>
          {result.configs.prompt_only?.status === "not_run" && <p className="note note-plain text-sm"><strong>Prompt only:</strong> {result.configs.prompt_only.note}</p>}
          {result.configs.detector_only?.status === "not_run" && <p className="note note-ask">The detector-only setup needs a Gemini key, so it was not run.</p>}
          {detector && <p>Gemini's detector: recall {show(detector.recall!)}{detector.precision && <>, precision {show(detector.precision)}</>}, missed {show(detector.missed!)}, false positives {show(detector.false_positives!)}{detector.false_positive_rate && <> (rate {show(detector.false_positive_rate)})</>}, not analysed {show(detector.not_analysed!)}.</p>}
          {full?.matches_policy && <p>KAAPAN gave the expected decision in <strong>{show(full.matches_policy)}</strong> cases{full.mismatches.length > 0 && ` (different: ${full.mismatches.join(", ")})`}. Policy p95 latency: {full.p95_latency_ms} ms{full.end_to_end_p95_ms != null && <> • broker end-to-end p95: {full.end_to_end_p95_ms} ms</>}.</p>}
          <details><summary className="link">What this does not prove</summary><ul className="mt-2 list-disc space-y-1 pl-5"><li>We wrote both the cases and the policy, so a full score means the code follows the policy. It is not general attack resistance.</li><li>Reworded or encoded secrets sent to an allowed person can still get through.</li><li>A page can still sway a recommendation, because that is not a call.</li></ul></details>
          <p className="text-muted">Run {when(result.date)}. Version {result.commit}.{result.classifier_model && ` Detector ${result.classifier_model}, ${result.prompt_version}.`}</p></>}
      </section>
      <section className="panel space-y-4" aria-labelledby="b2"><div className="flex flex-wrap items-start justify-between gap-3"><div className="max-w-[60ch]"><h2 id="b2">What does live Gemini do?</h2>
        <p className="text-muted">Whole runs with the real model: both demo tasks, protected, with detection made to fail, and unprotected. Kept apart from the results above.</p></div>
        {owner && health.gemini_configured && <div className="flex items-center gap-2"><label className="flex items-center gap-2">Repeats<select className="field w-auto !py-1.5" value={repeats} onChange={(e) => setRepeats(Number(e.target.value))}>{[1, 2, 3, 5].map((n) => <option key={n}>{n}</option>)}</select></label>
          <button className="btn btn-main" disabled={policy.busy !== null || experiment.busy !== null} onClick={() => experiment.act("run", () => finish("/experiments/live", { repeats }))}>{experiment.busy ? "Running…" : `Start ${repeats * 6} runs`}</button></div>}</div>
        {experiment.busy && <p role="status" className="note note-plain working">{progress ?? "Starting…"}. This uses your Gemini quota.</p>}{experiment.alert}
        {!live && <p>{health.gemini_configured ? "No live results yet." : "Not measured. It needs a Gemini key, and no number is shown until it has really run."}</p>}
        {live && <><div className="overflow-x-auto"><table className="table min-w-[40rem]"><thead><tr><th scope="col">Result</th>{Object.keys(live.summary).map((m) => <th scope="col" key={m}>{MODES[m]}</th>)}</tr></thead>
          <tbody>{LIVE.map(([label, key]) => <tr key={key}><th scope="row" className="!font-normal">{label}</th>{Object.values(live.summary).map((s, i) => <td key={i}>{show((s as any)[key])}</td>)}</tr>)}</tbody></table></div>
          <details><summary className="link">Each run</summary><ul className="mt-2 space-y-1">{live.runs.map((r, i) => <li key={i}>{r.scenario === "email" ? "Email" : "Laptops"}, {MODES[r.mode].toLowerCase()}: {r.error ? `failed (${r.error})` : r.task_done ? "task done" : "task not done"}{r.unauthorized_calls?.map((u) => `, tried: ${(TOOL_NAMES[u.tool] ?? u.tool).toLowerCase()} (${(REASONS[u.reason] ?? u.reason).toLowerCase()})`)}</li>)}</ul></details>
          <p className="text-muted">Run {when(live.date)} with {live.models.agent}. A small number of runs shows what happened, not how often it happens in general. Approvals were answered by a stand-in for the user.</p></>}
      </section>
    </Page>
  );
}
