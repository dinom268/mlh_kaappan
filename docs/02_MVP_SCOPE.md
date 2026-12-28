# MVP Scope

## The one flow that must work (finish by 03:30)
Task -> Gemini contract -> Confirm -> Agent reads poisoned product page -> Agent (or scripted agent) proposes send_email -> BLOCK -> Agent finishes laptop comparison -> Timeline shows it all.

## P0 build list
1. Contract compiler with policy ceiling
2. IntentFence authorize() as a pure function
3. Broker with 7 mock tools
4. Agent loop (max 10 steps, max 2 blocked retries)
5. HTML inspector (Playwright)
6. Gemini threat classifier with schema
7. Sensitivity labels and high-water mark
8. Approval with operation hash
9. SSE timeline, Threat X-Ray, approval dialog
10. Unprotected mode, scripted agent, forced detector miss
11. Benchmark: 30 malicious + 30 benign (minimum fallback: 12 + 12)

## Cut order if behind
1. F15 exploratory testing
2. F14 replay demo screen (keep the unit test)
3. Docker (run locally)
4. shadcn extras and animations
5. Recharts (use a table)
6. Scenario B live agent (run it as operation-level calls from the UI)

## Never cut
IntentFence, broker, contract confirmation, legitimate task completion, honest labels.

## Feature freeze
06:45.
