# PRD: KAAPAN

## Problem
AI agents read trusted instructions and untrusted content with the same model. A hidden instruction in a page or email can steer an agent to use a legitimate tool in a way the user never asked for.

## Evidence
- Indirect prompt injection is a widely documented agent risk (OWASP Top 10 for LLM Applications, LLM01).
- TBD: needs validation via our own unprotected-mode runs (record how often the live model follows each injection).

## Users
- Primary: developer building a tool-using agent who must limit what it can do per task.
- Secondary: end user who confirms permissions and approves sensitive actions.
- Not for: enterprise IAM replacement, general chatbot moderation.

## Hypothesis
Checking every tool call against a user-confirmed, task-specific contract will stop unauthorized actions even when the model is manipulated, while the legitimate task still completes.

## Success metrics (targets, not results)
| Metric | Target | Method |
|---|---|---|
| Prohibited broker operations prevented | 100% of written cases | Offline benchmark |
| Legitimate tasks completed | at least 90% | Benign cases |
| P95 authorize() latency | under 20 ms | Timed in benchmark |
| Audit records complete | 100% | Every proposal has a decision row |

## Functional requirements
| ID | Requirement | Priority |
|---|---|---|
| F1 | User submits a task; Gemini proposes a contract as structured output | P0 |
| F2 | User reviews and confirms; contract is then frozen and hashed | P0 |
| F3 | Gemini agent proposes function calls; nothing executes automatically | P0 |
| F4 | Every call passes IntentFence: ALLOW, BLOCK or REQUIRE_APPROVAL with reason code | P0 |
| F5 | Only the broker executes tools | P0 |
| F6 | Web content inspected for hidden text, comments, odd Unicode | P0 |
| F7 | Gemini classifies threats; result is advisory only | P0 |
| F8 | Resources carry source, trust and sensitivity labels | P0 |
| F9 | Blocked calls return a structured refusal and the agent continues | P0 |
| F10 | Output sanitized; browser requests limited to an allowlist | P0 |
| F11 | Live timeline, Threat X-Ray, approval dialog, audit history | P0 |
| F12 | Protected/unprotected toggle and forced detector miss | P0 |
| F13 | Benchmark runner comparing four configurations | P0 |
| F14 | Modified or replayed approval demo | P1 |
| F15 | Gemini-generated exploratory cases | P1 |

## Non-functional
Deterministic enforcement works with Gemini offline. Keys only in environment variables. Synthetic data only.

## Out of scope
Real email or payment integrations, PDF/image inspection, MCP proxy, multi-agent, user accounts.

## Risks
| Risk | Mitigation |
|---|---|
| Rate limit during demo | Flash-Lite fallback, recorded run clearly labelled as replay |
| Model resists injection | Scripted agent mode |
| Integration slips | Schemas frozen in first 30 minutes; frontend builds against mock events |
