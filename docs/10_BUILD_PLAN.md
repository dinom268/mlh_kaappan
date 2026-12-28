# Build Plan

M1 security core, M2 Gemini and intelligence, M3 frontend and demo. Branch per member; merge at each checkpoint.

| Time | M1 | M2 | M3 | Checkpoint |
|---|---|---|---|---|
| 0:00-0:30 | schemas.py, repo | Keys, quota check, one test call | Scaffold Vite, mock events | Schemas frozen |
| 0:30-2:00 | IntentFence + tests, broker | Compiler, mock tools, mock site | Task, contract card, timeline on mocks | authorize() tests pass |
| 2:00-3:30 | API, SSE, audit | Agent loop, classifier, inspector | Connect API, approval dialog | MVP flow works end to end |
| 3:30-4:45 | Approval, budgets | Scripted mode, Scenario B | Threat X-Ray, mode bar | Protected vs unprotected works |
| 4:45-5:45 | Provenance, egress, sanitizer | Benchmark cases and runner, forced miss | Benchmark page | Demo scenarios A, B, C |
| 5:45-6:45 | Bug fixes | Run benchmark, record | Polish states | Real metrics saved; freeze |
| 6:45-7:15 | Smoke tests | Live runs x5 | Backup recording | Clean-clone run |
| 7:15-8:00 | README, limitations | Experiment log | Slides, rehearsal | Two timed rehearsals |

## Definition of done per task
Tests pass, no key in diff, works on another member's laptop, docs updated if a contract changed.
