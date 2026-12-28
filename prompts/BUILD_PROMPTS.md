# Build Prompts
Start every session with: "Read AGENTS.md and docs/02, 03, 04. Propose a plan for the task below and wait for my OK."

## Shared (00:00, one person only)
Create the repo skeleton in docs/03 and backend/app/schemas.py exactly as in docs/04. No logic yet.

## M1
1. Build policy/ceilings.py, contract_store.py and intentfence.py per docs/04, with a test per reason code.
2. Build the broker, tool registry, audit log and approval flow.
3. Build FastAPI endpoints and SSE per docs/05, then sanitizer and egress allowlist.

## M2
1. Build gemini/client.py and compiler.py per docs/06 (timeouts, retry, status values).
2. Build mock tools, data and site per docs/09.
3. Build the agent loop (manual function calling) and the scripted agent.
4. Build the Playwright inspector and classifier.
5. Build bench cases and runner per docs/09.

## M3
1. Scaffold React + Vite + Tailwind + shadcn. Build the Console per docs/08 against mock SSE events shaped like docs/05.
2. Add contract card, timeline, Threat X-Ray, approval dialog, mode bar.
3. Switch to the real API, then build the benchmark page from real results only.

## Review prompt (every checkpoint)
Review the diff against AGENTS.md and docs/07. List ways an action could execute without authorize(), and any claim in the UI that is not backed by code.
