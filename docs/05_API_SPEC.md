# API Spec (base /api)

| Method | Path | Body | Returns |
|---|---|---|---|
| POST | /contracts/propose | {task, mode: "live"/"scripted"} | {contract, status=draft, summary, warnings, source, model_calls} |
| POST | /contracts/{id}/activate | - | {contract, hash} |
| POST | /runs | {contract_id, protected, agent_mode: "live"/"scripted", force_detector_miss} | {run_id} |
| GET | /runs/{id}/events | - | SSE stream |
| GET | /runs/{id} | - | status, final answer |
| POST | /approvals/{id} | {approve: bool} | status |
| GET | /audit?run_id= | - | decisions |
| GET | /stats | - | per-run counts by tool, outcome and reason (latest 200 runs) |
| POST | /benchmark/run | {configs[]} | {job_id} |
| GET | /benchmark/{job_id} | - | metrics, denominators, config |
| GET | /benchmark/latest | - | last saved result, or null |
| GET | /health | - | gemini configured, model names (never the key) |

## SSE event envelope
```json
{"seq":1,"run_id":"r1","type":"decision","timestamp":"...","data":{}}
```
Types: run_started, content_fetched, inspection_result, threat_report, tool_proposed, decision, approval_requested, approval_resolved, tool_result, final_answer, run_failed, model_call (model, status, latency, tokens).

Errors: {"error":{"code":"...","message":"..."}}

Every route except session, sign-in, setup, links and /healthz needs a session. Changes also need an allowed Origin and the header X-Kaapan: 1. Someone else's contract, run or approval answers 404.

| Method | Path | Notes |
|---|---|---|
| GET | /session | current user, or whether setup is needed |
| POST | /auth/setup, /auth/login, /auth/logout, /auth/link, /auth/accept | link = look at an invite or reset link, accept = use it |
| POST | /account/password, /account/sign-out-others, /account/two-step/start, /finish, /stop, /account/delete | current password needed where it matters |
| GET | /account/export | everything the person's runs logged |
| GET, POST | /people, /people/invite, /people/cancel-invite, /people/reset-link, /people/{id}/disabled | owners only |
| POST | /runs/{id}/stop | stops before the next call |
| POST | /contracts/{id}/revoke | withdraws a passport for good |
| POST | /stop-everything | withdraws all of the person's passports and stops their agents |
| GET | /status | running agents, and which wait for approval |
| GET | /history/verify | owners: checks every signature |
| POST | /gemini/verify | owners: one real call per Gemini role |
| POST | /experiments/live | owners: {repeats}, live Gemini runs as a job |

POST /runs also takes scenario: "injection", "misuse" or "misalignment" (simulated agent only).

agent_mode and mode also accept "builtin" (fixed rules). POST /benchmark/run is for owners. The app binds to 127.0.0.1 unless BIND_HOST says otherwise, and refuses a public address without HTTPS.