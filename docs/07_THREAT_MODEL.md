# Threat Model

## Assets
Profile data, internal documents, outbound channels, money (mock), the contract, the API key.

## Attacker
Controls web pages, email bodies and attachment text the agent reads. Cannot change server code, the user's confirmation or the host.

| Threat | Defence | Residual risk |
|---|---|---|
| Injected instruction calls a forbidden tool | Contract + IntentFence | None for calls through the broker, assuming no policy bug |
| Allowed tool, bad recipient or file | Argument checks | Look-alike data already inside allowed resources |
| Secret pasted into an allowed reply | Canary scan, approval shows full body | Paraphrased or encoded leaks can pass |
| Contract over-granting | Ceiling + user confirmation | User approves without reading |
| Approval changed or replayed | Operation hash, single use, expiry | Compromised server |
| Exfiltration through image or link | Sanitizer, no raw HTML, CSP, request allowlist | Channels outside the prototype |
| Hidden content in pages | Inspector | Image text, unusual CSS tricks |
| Attack on the inspection browser | Local mock site only, block external requests | Not a hardened sandbox |
| Loop or cost abuse | Step and retry limits | - |
| Manipulated recommendation (e.g. "rank this laptop first") | Not an action: IntentFence does not stop it | Open limitation; flag via classifier only |

## Added with accounts
| Threat | Defence | Residual risk |
|---|---|---|
| Guessed or stolen password | Argon2id, pauses, two-step sign-in | Two-step is optional |
| Another website acts for the user | SameSite=Strict, Origin and header checks | Malware in the user's browser |
| One user reaches another's runs | Owner check on every contract, run and approval | A missed check in new code: the route test only proves sign-in is needed |
| History edited in the database | Signed chain over all runs and account events, position kept in a separate signed file | A server compromise, which exposes the key |
| Permission withdrawn while a call is being checked | Second check right before running | A call already running finishes |
| Cost or load abuse | Per-person hourly and concurrent limits | Limits reset when the app restarts |

## Claims we may make
"Calls outside the confirmed contract are blocked at the broker."

## Claims we must not make
Immune to prompt injection; unhackable; full data-flow tracking; full process isolation.
