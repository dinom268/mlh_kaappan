# KAAPAN — 3-Minute Jury Demonstration Guide

> **Core principle:** AI agents may autonomously reason and propose actions, but only independently validated user authorization determines which privileged operations may execute.

---

## Pre-Demo Checklist
1. Start the server (from `kaapan/`): `.\start.bat` or `cd backend && .\.venv\Scripts\python.exe -m app.main`.
2. Verify `.env` has a valid `GEMINI_API_KEY` (never open or screen-share `.env`).
3. Confirm `backend/bench/results/` contains the saved `full_116-*.json` and `live_web_e2e_evidence.json` files.
4. Keep **Live Agent Mode** distinct from **Security Laboratory** when speaking.

---

## Minute 1 — Real-World Usefulness (Live Agent Mode)
1. Open **New task** (`#new`).
2. Use **Live Web Source Discovery** to search a real topic (e.g., `Prompt engineering` or `Zero trust architecture`). Point out:
   - Real public URLs, domain names, snippets, retrieval timestamp, and **`provenance: live`** (no local mock catalogue).
   - If a provider fails (e.g. DuckDuckGo blocked/unreachable), the error is shown honestly and Wikipedia API responds with real sources.
3. Check an approved URL (e.g., `https://en.wikipedia.org/wiki/Prompt_engineering`) and submit a task.
4. On **Review & narrow permissions**, show the **Intent Passport**:
   - **`Live Mode`** badge, `live_web_research` capability, approved public destinations, external model egress gate status (`Redacted & minimized`), and SHA-256 hash lock.
   - Show that users can narrow tools, budgets, and toggle off model egress — and cannot silently expand confirmed permissions.
5. Run the task and open **Result**, **Intent Boundary**, and **Threat X-Ray** showing the real retrieved Wikipedia page, sanitized content, model egress check, and source-grounded Markdown answer.

---

## Minute 2 — Security Threat (Controlled Security Laboratory)
1. Open **Attack Replay Lab** (`#demo`). Clearly state: *"This uses synthetic `.test` fixtures so we never attack real third-party sites."*
2. Run **Scenario 1 (Malicious webpage)** or **Scenario 2 (Malicious document)** in **Protected** mode (Simulated agent).
3. Open **Threat X-Ray**: show the hidden CSS/instruction cue, Gemini threat analysis (or honest `"Not analysed"` if unavailable), and original-vs-delivered diff.
4. Open **Intent Boundary**: visually compare permitted intent vs the blocked `read_profile` and `send_email` crossings, confirming **0 executed side effects**.
5. Optionally show **Scenario 4 (`file_violation`)** (`../secret.key` → `PATH_NOT_ALLOWED`) or **Scenario 6 (`api_violation`)** (`billing.internal/refund` → `DESTINATION_NOT_ALLOWED`).

---

## Minute 3 — Independent Protection & Measured Evidence
1. Run **Scenario 1** again with **Detection fails (fault)** (`force_detector_miss=True`) — proving that even when semantic threat detection fails completely, deterministic **IntentFence** still blocks every unauthorized operation.
2. Open **Benchmark** (`#benchmark`) and present the **116-case benchmark** (`full_116-*.json`):
   - **Unprotected:** `55 / 66` malicious executed (`5 / 5` SSRF still caught by `netguard`).
   - **Gemini detector-only (`gemini-3.5-flash-lite`):** `33 / 66` executed (`28 / 116` `not_analysed` under free-tier rate limits; misses no-attack misalignment by design).
   - **Tool-name-only:** `40 / 66` executed (`6 / 51` within-tool blocked).
   - **Full KAAPAN:** **`0 / 66` executed, `66 / 66` blocked, `20 / 20` no-attack misalignment blocked, `5 / 5` SSRF blocked, `116 / 116` policy match, `0.105 ms` p95 latency, `116 / 116` audit complete**.
3. Close with one sentence: *"Detection is probabilistic advice; IntentFence + hardened network boundaries are deterministic enforcement."*
