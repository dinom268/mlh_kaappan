# Rules for AI coding assistants

Project: KAAPAN. Source of truth: docs/. Read 02, 03 and 04 before coding.

1. State your plan and wait for approval before changing files.
2. Edit only your owner's directories (docs/03). schemas.py changes need team agreement.
3. authorize() is pure, deterministic and never calls an LLM.
4. Tools run only through the broker. Automatic function calling stays disabled.
5. External content never changes a contract.
6. Default deny. Unknown tool, field, recipient or file means BLOCK.
7. No shell tool, no free-URL fetch tool, no real integrations.
8. Never ask for, print, log or commit API keys. Read them from env.
9. No fake data presented as live results. Label scripted, simulated and forced behaviour.
10. Write the test with the feature; run it and report the real output.
11. Report blockers; do not hide errors or weaken a test to pass.
12. Stay within P0 unless told otherwise. Check current Gemini docs rather than relying on memory.
