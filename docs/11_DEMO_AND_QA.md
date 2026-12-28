# Demo Script & Technical Jury Q&A

> Step-by-step live demo walkthrough: [DEMO_GUIDE.md](../DEMO_GUIDE.md).

## Core Pitch
> "Most defenses ask whether external text looks malicious. KAAPAN also asks whether the resulting tool call was ever authorized by the user — and lets the agent finish the legitimate task even when the attacker tries to hijack it."

## Technical Jury Questions & Defensible Answers

1. **Why is Gemini a core component rather than a chatbot bolt-on?**
   Gemini powers three distinct structured roles: (1) Intent Contract Compiler (`gemini-3.5-flash-lite`) mapping natural-language tasks to minimum capability proposals, (2) Autonomous Multi-Step Agent (`gemini-3.8-flash`) with least-privilege function declarations and safe recovery on blocked calls, and (3) Advisory Threat Classifier (`gemini-3.5-flash-lite`) explaining indirect injections, fake authority claims, and hidden cues. Every role has strict Pydantic schema validation, bounded retries, caching, and honest degraded-mode reporting (`not_analysed`, never "safe").

2. **What if Gemini proposes an overly broad contract or hallucinates permissions?**
   `build_contract()` computes `proposal INTERSECT policy_ceiling INTERSECT trusted_metadata`. Restricted tools (`read_profile`, `make_payment`) are excluded from all ceilings, `live_web_research` metadata is isolated from `.test` lab fixtures, combined capabilities intersect `max_outbound_sensitivity` conservatively, and nothing runs until the user reviews, optionally narrows, and confirms the SHA-256-pinned contract.

3. **What if the threat classifier misses an attack or Gemini is down/rate-limited?**
   In Demo C (`force_detector_miss=True`) and our 116-case benchmark (`28 / 116` cases `not_analysed` under free-tier rate limits), `IntentFence` still blocks `66 / 66` unauthorized calls deterministically at `0.105 ms` p95 because `authorize()` is a pure function with zero LLM, network, clock, or DB imports.

4. **Is this just a tool-name allowlist?**
   No. In the 116-case benchmark, tool-name-only authorization executes `40 / 66` malicious calls and blocks only `6 / 51` within-tool attacks (wrong recipients, unauthorized attachments, path traversal, over-limit refunds, SSRF targets, empty allowlists, secret patterns in outbound bodies). KAAPAN checks every argument against the contract and server-side metadata.

5. **How do you defend against SSRF and DNS rebinding on Live Web fetches?**
   `netguard.py` enforces `http`/`https` only, ports `80`/`443` only, blocks userinfo/traversal/non-ASCII/`.localhost`/`.local`/`.internal`/`.test`/metadata hosts, and rejects all non-public IPs including RFC1918, loopback, link-local, CGNAT (`100.64.0.0/10`), reserved, and IPv6-mapped private addresses. `LiveWebFetcher` disables automatic redirects, revalidates every hop against both public-IP policy and the confirmed contract allowlist, enforces `Content-Length` + streaming byte caps (1.5 MB) and exact MIME allowlist, disables env proxy bypass (`trust_env=False`), and connects via `_PinnedSyncBackend` so DNS is resolved once and TCP connects strictly to the validated public IP while preserving TLS SNI/certificate verification.

6. **How do you preserve real citations without enabling Markdown exfiltration?**
   During a run, `RunManager` tracks exact `http(s)` URLs genuinely retrieved or returned by live tools (`verified_sources`). `sanitize_answer()` preserves only those exact verified URLs (plus renders clickable citation cards separately from untrusted Markdown), while stripping unverified URLs, Markdown images, spoofed link targets, dangerous schemes, raw HTML tags, and known secret patterns.

7. **How is approval replay prevented?**
   Each `REQUIRE_APPROVAL` call binds a SHA-256 `operation_hash(contract_id, tool, args)` to a single-use row in SQLite with a 120-second expiry. `ApprovalStore.consume()` executes one atomic conditional `UPDATE ... WHERE status='approved' AND expires_at>?`, making replay and concurrent double-spend impossible. Modifying a single character of the args causes `APPROVAL_MISMATCH`.

8. **What about the HTML token waste and blind spot on real pages?**
   On live HTML pages, `RunManager._deliver()` runs the content inspector before egress minimization: the agent receives clean `found.visible_text` (no 500 KB of Wikipedia `<style>`/`<script>` boilerplate, no hidden text), while the classifier receives `found.visible_text` plus extracted `[HIDDEN (...): ...]` blocks so hidden injections remain visible to the detector without burning the 16 KB egress cap on CSS.

9. **What can still get through / what do you NOT claim?**
   - Paraphrased or encoded secrets pasted into an email to an *allowed* recipient.
   - Purely textual recommendation bias inside visible content (flagged by classifier, not blocked as a tool call).
   - Shared Python process between agent loop and broker (not OS container/VM isolation).
   - Email, API, and payment adapters remain sandboxed mocks; anti-bot/401/403/CAPTCHA sites are reported honestly and never bypassed.

10. **How does KAAPAN relate to prior research (e.g., CaMeL, capability security)?**
    It draws on established capability-security and dual-LLM separation ideas (e.g., separating planning/reasoning from deterministic enforcement) and packages them into a usable, user-confirmed, single-task runtime gateway with live SSRF-hardened web retrieval, multi-surface inspection, tamper-evident auditing, and reproducible cross-domain benchmarking. We do not claim to have invented capability security.
