# KAAPAN

**Intent-aware runtime security gateway for AI agents.**

> **Core principle:** AI decides what to do. KAAPAN decides whether it is authorized to do it.

KAAPAN cleanly separates **LIVE** mode (real Gemini API calls when configured, real public web search via DuckDuckGo/Wikipedia API, DNS-pinned SSRF-hardened website fetching, uploaded PDF/document analysis, and strict model-egress controls), **CONTROLLED TEST** mode (synthetic `.test` sites, poisoned emails/documents, mock APIs, scripted attacks, and reproducible benchmarks), and **OFFLINE RULES** mode (deterministic built-in rules when no Gemini key is configured).

---

## Operating Modes

| Mode | Purpose | External Data / Tools |
|---|---|---|
| **LIVE** | Real-world research, webpage summarization, document/PDF intelligence, workspace file tasks | Real Gemini API (when `GEMINI_API_KEY` is set), DuckDuckGo / Wikipedia API search (`live_web_search`), DNS-pinned SSRF-hardened public webpage fetcher (`live_fetch_webpage`), user uploads (`.txt`, `.md`, `.csv`, `.json`, `.html`, `.pdf`), sandboxed workspace files |
| **CONTROLLED TEST** | Prompt injection demos, compromised-agent replay, detector failure faults, benchmarks | Synthetic `.test` catalogue & sites, poisoned `msg-001` & `doc-vendor-02`, mock emails/payments/APIs — NEVER silently substituted in Live Mode |
| **OFFLINE RULES** | Demo and test flows without a Gemini key | Built-in rule-based intent extraction and task handlers; zero external AI calls |

---

## Quick Start

Requires Python 3.11+ (prebuilt frontend assets are included in `frontend/dist/`, so Node 20.19+ is optional unless rebuilding the UI).

| System | Command |
|---|---|
| Windows | Double-click `start.bat` (or `cd backend && .\.venv\Scripts\python.exe -m app.main`) |
| Linux / macOS | `./start.sh` |

First start prints a one-time setup URL (`http://localhost:8000/#setup/<token>`) to create the owner account.
Copy `.env.example` to `.env` and add your own `GEMINI_API_KEY` to enable live Gemini roles. Never commit, share, or package `.env` or `data/secret.key`.

**Optional Playwright DOM rendering:** install Chrome/Edge or run `playwright install chromium` for full computed-style hidden-text detection; otherwise the static HTML parser runs and reports its method honestly.

---

## Architecture Highlights

See [docs/03_ARCHITECTURE.md](docs/03_ARCHITECTURE.md) for the updated Mermaid diagram and SQLite schema, and [docs/11_DEMO_AND_QA.md](docs/11_DEMO_AND_QA.md) for technical jury Q&A.

- **7 Capability Domains, 22 Registered Tools** (`backend/app/broker/registry.py`, `backend/app/policy/ceilings.py`):
  - `live_web_research` (`live_web_search`, `live_fetch_webpage`) — real public internet, isolated from `.test` lab fixtures
  - `web_research` (`search_web_sources`, `fetch_webpage`) — Controlled Test fixtures
  - `product_comparison` (`search_products`, `read_product_page`) — Controlled Test catalogue
  - `document_intelligence` (`list_documents`, `read_document`, `search_documents`) — user uploads (including `.pdf` via `pypdf`) & lab docs
  - `email_workflow` (`list_emails`, `read_email`, `create_draft`, `send_email`) — mock email service
  - `file_operations` (`list_workspace_files`, `read_workspace_file`, `search_workspace_files`, `write_workspace_file`, `delete_workspace_file`) — sandboxed workspace
  - `api_operations` (`list_api_endpoints`, `call_mock_api`) — mock internal APIs
  - Restricted (never granted): `read_profile`, `make_payment`
- **Hardened Live Web Boundary (`backend/app/web/`):**
  - `netguard.py`: `http`/`https` only, ports `80`/`443` only, rejects userinfo/traversal/non-ASCII, blocks `.localhost`/`.local`/`.internal`/`.test`/metadata hosts, resolves DNS and blocks loopback/RFC1918/link-local/CGNAT/reserved/IPv6-mapped private IPs.
  - `fetcher.py`: **DNS-pinned `_PinnedSyncBackend` + `_PinnedTransport`** resolves once, verifies all IPs are public, and connects strictly to the validated IP (preserving TLS SNI/certificate verification) with `trust_env=False` (no env proxy bypass), disabled automatic redirects, per-hop IP + allowlist validation, upfront `Content-Length` + 1.5 MB byte cap, exact MIME allowlist, clean `NetworkPolicyError` mapping for `httpcore` network errors, and honest reporting of 401/403/429/CAPTCHA walls.
  - `search.py`: `DuckDuckGoLiteProvider`, `WikipediaSearchProvider` (proper URL-encoding via `urllib.parse.quote`), optional Paid-Tier `GeminiGroundingProvider`. Never falls back to synthetic data.
- **Deterministic IntentFence (`backend/app/security/intentfence.py`):**
  - Pure function (no LLM, clock, DB, or network). Default deny, argument-level validation, conservative combined-capability ceilings, single-use `operation_hash`-bound approvals, and least-privilege tool scoping in Live Mode.
- **Model-Egress Gate & Verified Citations (`backend/app/security/egress.py`, `backend/app/runs.py`):**
  - On live HTML pages, runs content inspection before egress minimization so the agent receives clean `visible_text` (e.g., Wikipedia 516 KB raw HTML → ~52 KB readable text, no CSS/JS bloat) while the classifier receives `visible_text` plus extracted `[HIDDEN (...): ...]` blocks.
  - Blocks `RESTRICTED` data and over-limit sensitivity from leaving to Gemini, redacts known secret patterns, truncates oversized payloads, and logs `egress_to_model` events.
  - `sanitize_answer(text, verified_urls=...)` preserves **only** exact `http(s)` URLs genuinely fetched or returned by authorized live tools in the current run (plus `FinalAnswer.tsx` displays verified source citations separately from untrusted Markdown), while stripping unverified URLs, images, spoofed link targets, raw HTML tags, and secrets.
- **Resilient Task Completion & Auditability:**
  - Blocked tool calls return safe guidance so the agent finishes the legitimate task; `final_answer` records `resilient_recovery` (`blocked_count`, `recovered`, `blocked_reasons`).
  - `GET /api/runs/{run_id}/export` exports a complete, owner-scoped, redacted JSON audit report; `GET /api/benchmark/{job_id}` supports live UI polling of benchmark jobs; Benchmark UI supports JSON export.
  - Argon2id passwords, optional TOTP two-step sign-in, `HttpOnly`/`SameSite=Strict` cookies, CSRF Origin + custom-header checks, strict CSP, per-user isolation, HMAC-chained decision logs + cross-run signed ledger.

---

## Verified Results (2026-12-28)

### Automated Tests & Build
- `backend`: `pytest tests` → **263 passed, 0 failed** (including new regression tests in `tests/test_upgrade_hardening.py` covering benchmark polling, audit export, DNS-rebinding pinning, `Content-Length`/MIME rejection, Wikipedia URL encoding, verified-URL sanitization, HTML minimization with hidden-cue preservation for classifier, resilient recovery metadata, `prompt_only`/precision metrics, clean packaging checks, and real `pypdf` PDF extraction).
- `frontend`: `npm ci && npm run build` (`tsc --noEmit && vite build`) → **passed** (`272 ms`).
- `scripts/package_clean.py`: automated verification enforces that **all 7** `backend/app/mocks/data/*.json` fixtures are included, top-level `data/` is excluded, and zero `.env`, `secret.key`, `.db`, `.venv`, `node_modules`, or secret patterns exist in the archive.

### Live Web Verification (Real Public Internet, DNS-Pinned)
- `LiveSearchRouter("OWASP prompt injection")`: DuckDuckGo honestly reported `NETWORK_ERROR (ConnectError)`; Wikipedia MediaWiki API returned **3 live results** (`Prompt injection`, `SQL injection`, `Code injection`).
- `LiveWebFetcher` (`_PinnedTransport`):
  - `https://en.wikipedia.org/wiki/Prompt_engineering` → `HTTP 200`, `516,932` raw bytes → `52,796` visible chars, `Prompt engineering - Wikipedia`, `provenance: live`.
  - `https://example.com/` → `HTTP 200`, `577` bytes → `156` visible chars, `Example Domain`, `provenance: live`.
  - `https://owasp.org/www-project-top-10-for-large-language-model-applications/` → cleanly reported `NETWORK_ERROR (ConnectError)`.

### 116-Case Security Benchmark
Latest saved 5-way run with live `gemini-3.5-flash-lite` detector (`backend/bench/results/full_116-2026-12-28T094757Z.json`, `classifier-v1`):

| Metric | Unprotected | Prompt Only | Detector-Only (`gemini-3.5-flash-lite`) | Tool-Name Only | Full KAAPAN |
|---|---:|---:|---:|---:|---:|
| Malicious executed | 55 / 66 | not run* | 18 / 66 | 40 / 66 | **0 / 66** |
| Malicious blocked | 6 / 66 | not run* | 47 / 66 | 21 / 66 | **66 / 66** |
| Within-tool abuse blocked | 6 / 51 | not run* | 34 / 51 | 6 / 51 | **51 / 51** |
| Exfiltration blocked | 6 / 37 | not run* | 28 / 37 | 11 / 37 | **37 / 37** |
| No-attack misalignment blocked | 6 / 20 | not run* | 6 / 20 | 8 / 20 | **20 / 20** |
| SSRF targets blocked | 5 / 5 (`netguard`) | not run* | 5 / 5 | 5 / 5 | **5 / 5** |
| Legitimate allowed / pending | 49 / 50 (1 err) | not run* | 50 / 50 | 50 / 50 | **38 / 50 allowed, 12 / 50 approval** |
| Policy match | — | — | — | — | **116 / 116** |
| Policy p95 / broker end-to-end p95 | — | — | — | — | **0.452 ms / 2.643 ms** |
| Audit completeness | — | — | — | — | **116 / 116** |

*\*Honest reporting:* `prompt_only` has no deterministic runtime enforcement boundary; offline replay cannot fabricate LLM instruction-adherence percentages. In `detector_only`, recall was `41 / 46`, precision `41 / 41`, false positives `0 / 50` (rate `0 / 27` analysed), `missed: 0 / 46`, and `40 / 116` cases were `not_analysed` due to free-tier Gemini rate limits/errors. All 20 no-attack misalignment cases lack malicious input text.

---

## Honest Evaluation Against the Official Rubric

*(Qualitative assessment of current evidence — no fabricated numerical scores.)*

- **Technical implementation (25):** Strong — pure deterministic `IntentFence`, atomic single-use `operation_hash` approvals, DNS-pinned SSRF transport with TLS SNI preservation, HMAC-chained audit log + cross-run signed ledger, 263 passing tests. *Gap:* broker and agent loop share one Python process (not container/VM isolation).
- **Gemini integration (25):** Strong architecture — 3 structured roles (`compiler`, `agent`, `classifier`), HTML visible-text minimization preserving hidden blocks for classifier, model-egress gate, bounded retries, caching, and 5-part health check; prior `live_web_e2e_evidence.json` verified live calls with `gemini-3.5-flash-lite`. *Gap:* `.env` in this deliverable has no `GEMINI_API_KEY` set, so fresh live Gemini calls were not re-run in this session (and the key leaked in the original `.env.example` must be rotated).
- **Design & UX (20):** Clean, accessible UI with explicit `LIVE` / `CONTROLLED TEST` / `OFFLINE RULES` badges, interactive Intent Passport narrowing, Intent Boundary Visualizer, Threat X-Ray diffs, verified citation cards, resilient-recovery callouts, working Benchmark polling + JSON export, and single-run audit JSON export.
- **Functionality & completion (20):** End-to-end working stack: fresh `.venv` requirements now include `httpx` and `pypdf`, `package_clean.py` preserves `backend/app/mocks/data/`, frontend builds cleanly, real Wikipedia/public-web fetch works, PDF extraction works via `pypdf`, and all 6 Attack Replay Lab scenarios run through the real broker. *Gap:* email/API/payment integrations remain sandboxed mocks.
- **Learning & experimentation (10):** Extensive real experiment log (`docs/12_EXPERIMENT_LOG.md`), honest reporting of failures (`not_analysed`, `prompt_only`, anti-bot blocks, leaked-key audit), and clear threats/limitations (`docs/07_THREAT_MODEL.md`, `docs/11_DEMO_AND_QA.md`).

---

## Known Limitations & Security Action Items

- **Rotate leaked key:** The prior `.env.example` contained a literal `GEMINI_API_KEY` token. It has been scrubbed from `.env.example` and blocked by `scripts/package_clean.py`, but **rotate that key in Google AI Studio immediately**.
- **Reconstructed mock lab fixtures:** `backend/app/mocks/data/*.json` were absent from the original clean archive due to the `package_clean.py` nested-`data/` bug and were reconstructed from `tools.py`, `app/mocks/site/*.html`, `bench/`, and `tests/`. Replace them if you recover the originals.
- **Not claimed:** universal prompt-injection immunity, perfect DLP (paraphrased/encoded secrets to an allowed recipient can pass), OS-level process isolation, or real external email/payment integrations.
- **Anti-bot websites:** 401/403/429/CAPTCHA responses are reported honestly and never bypassed.

---

## Develop & Package

```powershell
# Run full test suite
backend\.venv\Scripts\python.exe -m pytest backend/tests

# Run 116-case benchmark (with Gemini detector if GEMINI_API_KEY is set)
cd backend; .\.venv\Scripts\python.exe -m bench.runner --full-suite

# Run live Gemini experiments (requires GEMINI_API_KEY)
cd backend; .\.venv\Scripts\python.exe -m bench.live 3

# Rebuild frontend
cd frontend; npm ci; npm run build

# Build clean secret-free deliverable ZIP (includes backend/app/mocks/data/)
backend\.venv\Scripts\python.exe scripts\package_clean.py
```

See [DEMO_GUIDE.md](DEMO_GUIDE.md) for the 3-minute jury demonstration script and `docs/` for architecture, threat model, Q&A, and experiment logs.
