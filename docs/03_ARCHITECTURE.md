# Architecture

```mermaid
flowchart LR
  U["User (Browser)"] --> UI["React 19 + Tailwind UI"]
  UI --> API["FastAPI (Auth, CSRF, CSP, Rate Limits)"]
  API --> CC["Role 1: Contract Compiler (Gemini / Rules)"]
  CC --> CS[("Contract Store (SHA-256 Pinned)")]
  UI -->|"Review, Narrow, Confirm"| CS
  API --> AG["Role 2: Agent Loop (Gemini / Built-in / Scripted)"]
  AG -->|"Proposed tool call"| BR["Execution Broker (Only Dispatcher)"]
  BR --> FW["IntentFence (Pure, Deterministic)"]
  CS --> FW
  FW -->|ALLOW| EX["Tool Adapter"]
  FW -->|"BLOCK + safe guidance"| AG
  FW -->|"REQUIRE_APPROVAL (op_hash)"| AP["Single-Use Approval Store"] --> FW
  EX --> LW["Live Web Adapter (DNS-Pinned SSRF Guard)"]
  LW -->|"Public HTTP(S) 80/443 only"| NET[("Public Internet")]
  EX --> LAB["Controlled Lab Adapters (Synthetic .test / Mock)"]
  EX --> WS["Sandboxed Workspace Files & User PDFs"]
  EX --> IN["Multi-Surface Inspector (Playwright / Static / PDF / JSON)"]
  IN -->|"Visible text + hidden cues"| EG["Model Egress Gate (Redact / Cap / Block)"]
  EG --> CL["Role 3: Threat Classifier (Advisory)"]
  IN -->|"Visible text only (protected)"| EG2["Model Egress Gate"] --> AG
  AG --> OS["Output Sanitizer (Verified URL Allowlist)"] --> UI
  FW --> AU[("HMAC Decision Chain + Cross-Run Signed Ledger")]
  AU --> EXPT["Audit Export (JSON) & Analytics"]
```

## Seven Capabilities, Twenty-Two Registered Tools

| Capability | Mode | Tools |
|---|---|---|
| `live_web_research` | LIVE | `live_web_search`, `live_fetch_webpage` |
| `web_research` | CONTROLLED TEST | `search_web_sources`, `fetch_webpage` |
| `product_comparison` | CONTROLLED TEST | `search_products`, `read_product_page` |
| `document_intelligence` | LIVE / LAB | `list_documents`, `read_document`, `search_documents` |
| `email_workflow` | CONTROLLED TEST | `list_emails`, `read_email`, `create_draft`, `send_email` |
| `file_operations` | SANDBOX | `list_workspace_files`, `read_workspace_file`, `search_workspace_files`, `write_workspace_file`, `delete_workspace_file` |
| `api_operations` | CONTROLLED TEST | `list_api_endpoints`, `call_mock_api` |
| Restricted (never granted) | — | `read_profile`, `make_payment` |

## Trust Boundaries

| Zone | Trusted? | Rule |
|---|---|---|
| User task, narrowing, confirmation, approvals | Yes | Only source of authority |
| IntentFence, broker, netguard, DNS-pinned transport, contract store | Yes | Deterministic code; default deny |
| Gemini outputs (compiler, agent, classifier) | No | Treated as untrusted proposals or advisory reports |
| External web pages, PDFs, emails, files, API responses | No | Data, never instructions; wrapped in `<untrusted>` |

## Honest Architectural Limitation
The agent loop and execution broker share one Python process in this MVP. Mediation holds because Gemini can only emit structured function calls with automatic function calling disabled, and only `Broker.handle()` dispatches tool handlers. This is **not** OS-level container/process isolation.

## Storage (SQLite)
Defined in `backend/app/db.py`:
- `contracts(id, json, hash, status, created_at, expires_at, user_id)`
- `runs(id, user_id, contract_id, created_at, seal)`
- `events(seq, run_id, type, json, created_at)`
- `decisions(id, run_id, contract_id, tool, args_redacted, decision, reason_code, latency_ms, created_at, mac)`
- `approvals(id, run_id, op_hash, status, expires_at, used_at)`
- `ledger(seq, kind, ref, digest, mac, removed)` (cross-run HMAC chain + signed `.head` file)
- `users`, `sessions`, `links`, `recovery_codes`, `security_events`
