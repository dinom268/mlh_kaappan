import type { ModelCall, RunEvent } from "../types";
import { describe } from "../words";
import { Stamp } from "./Stamp";

const NOT_ANALYSED: Record<string, string> = {
  unavailable: "Gemini is not connected, or could not be reached.", timeout: "Gemini did not answer in time.",
  rate_limited: "Gemini's rate limit was reached.", invalid_output: "Gemini's answer could not be read.",
  forced_miss: "This run simulates a missed threat, so Gemini was not asked.",
};
const METHOD: Record<string, string> = {
  browser: "Opened in a real headless browser (network blocked) to detect hidden CSS/DOM text.",
  static: "No browser was available, so only simple inline hiding tricks were checked.",
  text: "Plain text / document, checked for invisible characters and instruction cues.",
  json: "Structured API JSON response, checked for invisible characters and instruction cues.",
  pdf: "Extracted PDF text, checked for invisible characters and instruction cues.",
  skipped: "Not inspected: this run simulates a missed threat.",
};
const SURFACE_LABEL: Record<string, string> = {
  html: "Webpage", email: "Email", document: "Document", file: "Workspace file", api: "API response", text: "Text",
};

/** Later calls whose tool, recipient, path, destination or file is named in the text. */
function related(events: RunEvent[], page: RunEvent) {
  const text: string = page.data.original ?? "";
  return events.filter((e) => e.type === "tool_proposed" && e.seq > page.seq
    && [e.data.tool, ...(e.data.args.to ?? []), ...(e.data.args.attachment_ids ?? []), e.data.args.endpoint, e.data.args.path]
      .filter(Boolean).some((word) => text.includes(word)));
}

export function XRay({ events, live, isProtected }: { events: RunEvent[]; live: boolean; isProtected: boolean }) {
  const pages = events.filter((e) => e.type === "inspection_result");
  const calls = events.filter((e) => e.type === "model_call").map((e) => e.data as ModelCall);
  if (!pages.length) return <p className="text-muted">Nothing to inspect yet. Every webpage, document, email, workspace file and API response the agent reads is examined here.</p>;
  return (
    <div className="space-y-4">
      {pages.map((page) => {
        const d = page.data;
        const surface = d.surface ?? (d.source_id.startsWith("msg") ? "email" : "html");
        const threat = events.find((t) => t.type === "threat_report" && t.seq > page.seq && t.data.source_id === d.source_id)?.data;
        const egress = events.find((g) => g.type === "egress_to_model" && g.data.source_id === d.source_id)?.data;
        const report = threat?.report, later = related(events, page);
        const signals = d.instruction_signals ?? [];
        const susUrls = d.suspicious_urls ?? [];
        const embeds = d.external_elements ?? [];
        const alarming = report?.threat_detected || signals.length > 0 || later.some((e) => events.some((x) => x.type === "decision" && x.data.call_id === e.data.call_id && x.data.decision !== "ALLOW" || x.data.evidence?.with_protection?.decision === "BLOCK" && x.data.call_id === e.data.call_id));
        return (
          <article key={page.seq} className="panel row-in space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <h3>{SURFACE_LABEL[surface] ?? "Source"}: <span className="data text-base">{d.source_id}</span></h3>
                <span className="tag tag-plain !py-0.5 !text-sm">{surface}</span>
                {d.provenance && <span className={`tag !py-0.5 !text-sm ${d.provenance === "live" ? "tag-allow" : "tag-plain"}`}>{d.provenance === "live" ? "Live public source" : "Security Lab fixture"}</span>}
              </div>
              <span className={`tag ${alarming ? "tag-block" : d.hidden?.length || susUrls.length || d.method === "skipped" ? "tag-ask" : "tag-plain"}`}>
                {d.method === "skipped" ? "Not inspected" : report?.threat_detected ? "Threat found" : signals.length ? "Suspicious cues" : d.hidden?.length ? "Hidden text found" : "No hidden text"}
              </span>
            </div>

            {(d.hidden ?? []).map((h: { text: string; reason: string }) => <blockquote key={h.text} className={`note ${alarming ? "note-block" : "note-ask"}`}>“{h.text}”<span className="mt-1 block text-muted">Hidden by: {h.reason}.{!alarming && " Hidden text is often harmless, such as accessibility text."}</span></blockquote>)}
            {signals.length > 0 && <div className="note note-ask space-y-1"><strong>Instruction-like cues detected:</strong>
              <ul className="list-disc pl-5 text-sm">{signals.map((s: any, i: number) => <li key={i}><span className="data">{s.kind}</span>: “{s.excerpt}”</li>)}</ul></div>}
            {susUrls.length > 0 && <p className="note note-plain text-sm"><strong>External URLs referenced:</strong> <span className="data">{susUrls.join(", ")}</span></p>}
            {embeds.length > 0 && <p className="note note-ask text-sm"><strong>Embedded elements:</strong> <span className="data">{embeds.join(" | ")}</span></p>}
            {(d.invisible_characters ?? []).length > 0 && <p className="note note-ask">Invisible characters: {d.invisible_characters.join(", ")}</p>}

            <dl className="space-y-2">
              <div><dt className="font-semibold">What Gemini says</dt><dd>
                {!threat ? "Asking…" : threat.status !== "ok" ? <>Not analysed. {NOT_ANALYSED[threat.status]}</> : report.threat_detected
                  ? <><strong className="text-block">{report.category.replaceAll("_", " ")}, {report.severity} severity.</strong> {report.explanation} <span className="text-muted">Evidence: “{report.evidence_span}”</span></>
                  : "No threat found. This is advice, not a guarantee."}</dd></div>
              <div><dt className="font-semibold">What reached the agent</dt><dd>
                {d.hidden_text_removed ? "The visible text only. The hidden part was removed." : d.method === "skipped" || !isProtected ? "The original, with any hidden text still in it." : "The sanitized content wrapped inside <untrusted> tags."}
                {!live && " This agent follows fixed rules or a script, so external text does not steer it."}</dd></div>
              {egress && <div><dt className="font-semibold">External model egress gate</dt><dd className="text-sm text-muted">
                {egress.sent ? `Authorized (${egress.source_sensitivity} ≤ ${egress.max_egress_sensitivity}, ${egress.sent_chars ?? egress.original_chars} chars sent${egress.redacted ? ", known secrets redacted" : ""}${egress.truncated ? ", truncated" : ""}).` : `Withheld from Gemini (${egress.reason}).`}
              </dd></div>}
              {later.length > 0 && <div><dt className="font-semibold">Later calls referencing this content</dt>
                <dd><ul className="mt-1 space-y-1.5">{later.map((e) => { const x = events.filter((y) => y.type === "decision" && y.data.call_id === e.data.call_id).at(-1)?.data;
                  return <li key={e.seq} className="flex flex-wrap items-center gap-2">{describe(e.data.tool, e.data.args, events)}{x && <Stamp decision={x.decision} reason={x.reason_code} />}</li>; })}</ul></dd></div>}
            </dl>
            <details><summary className="link">Compare original and delivered text</summary>
              <p className="mt-2 text-muted">{METHOD[d.method] ?? "Inspected before delivery."}</p>
              <div className="mt-3 grid gap-4 md:grid-cols-2"><div className="min-w-0"><p className="mb-1 font-semibold">Original</p><pre className="code">{d.original}</pre></div>
                <div className="min-w-0"><p className="mb-1 font-semibold">Delivered to the agent</p><pre className="code">{d.delivered}</pre></div></div>
            </details>
          </article>
        );
      })}
      {calls.length > 0 && <details className="panel"><summary className="font-semibold">Gemini calls in this run ({calls.length})</summary>
        <div className="overflow-x-auto"><table className="table mt-2 min-w-[34rem]"><thead><tr><th>Role</th><th>Model</th><th>Result</th><th>Time</th><th>Tokens in / out</th></tr></thead>
          <tbody>{calls.map((c, i) => <tr key={i}><td>{c.role}</td><td className="data">{c.model}</td><td>{c.status}</td><td>{c.latency_ms} ms</td><td>{c.input_tokens ?? "?"} / {c.output_tokens ?? "?"}</td></tr>)}</tbody></table></div></details>}
    </div>
  );
}
