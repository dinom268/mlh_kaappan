# Architecture Review and Decisions

| # | Gap in the master prompt | Decision |
|---|---|---|
| 1 | Scope is larger than 3 people can finish in 8 hours | One tool broker, two scenarios, one dashboard page plus a benchmark page. See MVP. |
| 2 | Gemini writes the contract, so it could over-grant | Final contract = Gemini proposal INTERSECT a server-side policy ceiling per task type. Gemini can only narrow. |
| 3 | The contract compiler could be injected | The compiler sees only the user's task and trusted metadata, never page or email content. |
| 4 | "Original sender" is unknown when the contract is made | Server resolves "latest project email" from mailbox metadata, binds message ID and sender into the contract, and the user sees both before confirming. |
| 5 | A live model may refuse the injection, leaving the unprotected demo with no attack | Add SCRIPTED AGENT mode that replays a fixed compromised tool call. Always labelled on screen. Never counted as a model result. |
| 6 | Provenance cannot follow data through LLM-written text | Session high-water mark: after restricted data is read, outbound bodies need approval; known canary strings are blocked. Paraphrased leaks remain a stated limitation. |
| 7 | Approval is needed in Scenario B but approval integrity is P1 | P0: approval bound to exact operation hash, single use, expiry. HMAC signing is dropped (approvals never leave the server). |
| 8 | In Scenario A, tool-name permissions alone would also block the attack | The benchmark includes within-tool cases, where only argument-level checks succeed. This is the key comparison. |
| 9 | "100% prevention" is true by construction | Report it as policy conformance on the written cases, not as general attack resistance. |
| 10 | Free-tier quota may not survive 120 live runs | Benchmark enforcement offline; run detector once per case and cache; a few live end-to-end runs. |
| 11 | Free-tier prompts may be used by Google to improve products | Synthetic data only. No real email, profile or secrets. |
