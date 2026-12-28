import { Page } from "./components/ui";
import { Icon } from "./components/Icon";

const HOW = [
  ["You write a task", "In plain language across 7 capabilities: live public web research, uploaded PDF/document analysis, product comparison, email workflows, sandbox workspace files, and mock APIs."],
  ["You review & narrow the Intent Passport", "It lists permitted tools, resources, approved destinations, sensitivity ceilings, and external model egress rules. Nothing runs until you confirm it, and external content can never expand it."],
  ["The agent works through the broker", "Every proposed tool call passes through IntentFence (pure, deterministic policy enforcement). Live fetches use a DNS-pinned SSRF guard that blocks private IPs, unsafe schemes, and unapproved redirects."],
  ["Resilient result & signed proof", "Blocked actions return safe guidance so the agent finishes the legitimate task. Verified live source URLs, Threat X-Ray diffs, Intent Boundary graphs, and exportable HMAC-signed audit reports are recorded."],
];
const WORDS = [
  ["LIVE", "Real public web search/fetch (DuckDuckGo / Wikipedia API) and/or real Google Gemini calls."],
  ["CONTROLLED TEST", "Attack Replay Lab using synthetic .test sites, poisoned documents, and mock services—never real targets."],
  ["OFFLINE RULES", "Built-in deterministic agent and rules when Gemini is not configured; no AI calls leave the machine."],
  ["Allowed / Blocked / Asked you", "IntentFence's three runtime decisions: ran inside contract, stopped before execution, or paused for single-use approval."],
  ["Not analysed", "Gemini could not inspect that content (missing key, timeout, or rate limit). It never means safe."],
  ["Resilient recovery", "An unauthorized call was blocked, the user's original intent stayed intact, and the legitimate task still finished."],
];
const FIXES = [
  ["“Gemini needs a key”", "Copy .env.example to .env in the main folder, paste your own key after GEMINI_API_KEY=, and restart KAAPAN. Never commit or share .env."],
  ["Gemini is set up, but fails", "On the Dashboard, choose “Run 5-part Gemini check”. It tests connectivity, JSON schema, task interpretation, function calling, and actual planted-threat detection."],
  ["A live website returned 403 / CAPTCHA / 401", "KAAPAN reports anti-bot and auth walls honestly and never bypasses them. Select another approved public source from Live Web Source Discovery."],
  ["I missed an approval", "Single-use approvals expire after 2 minutes and nothing executes. Open the run and choose “Run again”."],
  ["The permissions expired", "An Intent Passport lasts 15 minutes. Start a new task."],
  ["An agent is doing something I don't want", "Choose “Stop all agents” in the sidebar. It withdraws every permission you gave and stops active runs."],
  ["I forgot my password", "Ask an owner for a reset link, or run in backend/: python -m app.manage reset-link EMAIL"],
];

export function Help() {
  return (
    <Page title="Help" lead="How KAAPAN works, what each mode means, and what is live versus simulated.">
      <section className="panel" aria-labelledby="h1"><h2 id="h1" className="mb-3">How it works</h2><ol className="space-y-3">{HOW.map(([t, d], i) => <li key={t} className="flex gap-3"><span className="grid size-7 shrink-0 place-items-center rounded-full bg-ink text-white">{i + 1}</span><span><strong>{t}.</strong> {d}</span></li>)}</ol></section>
      <div className="grid items-start gap-6 lg:grid-cols-2">
        <section className="panel" aria-labelledby="h2"><h2 id="h2" className="mb-2">Modes & key terms</h2><dl>{WORDS.map(([t, d]) => <div key={t} className="border-t border-line py-2.5 first:border-t-0"><dt className="font-semibold">{t}</dt><dd>{d}</dd></div>)}</dl></section>
        <section className="panel" aria-labelledby="h3"><h2 id="h3" className="mb-2">When something goes wrong</h2>{FIXES.map(([t, d]) => <details key={t} className="group border-t border-line py-2.5 first:border-t-0"><summary className="flex w-full items-center justify-between gap-3 font-semibold [&::-webkit-details-marker]:hidden">{t}<Icon name="right" className="size-4.5 text-muted transition-transform group-open:rotate-90" /></summary><p className="mt-1">{d}</p></details>)}</section>
      </div>
      <section className="panel space-y-2" aria-labelledby="h4">
        <h2 id="h4">What is live vs simulated</h2>
        <p><strong>Live / real:</strong> IntentFence checks, single-use approvals, HMAC-chained audit logs, accounts & TOTP, PDF/document uploads, sandbox workspace files, live DuckDuckGo/Wikipedia search, DNS-pinned SSRF-hardened public webpage fetching, and Gemini API calls (when configured).</p>
        <p><strong>Simulated (Security Lab only):</strong> Synthetic <code>.test</code> sites, the product catalogue, mock email, mock payments, and mock internal APIs. They are never silently substituted when a live request fails.</p>
        <p className="text-muted text-sm">Known limits: agent loop and broker share one Python process (not OS-level container isolation); pattern-based redaction cannot catch paraphrased secrets sent to an allowed recipient; text-level recommendation bias is flagged by the classifier rather than blocked by IntentFence.</p>
      </section>
    </Page>
  );
}
