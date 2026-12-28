# Data Contracts (freeze at 00:30)

## Current Generalized Contracts (Updated 2026-12-28)
The authoritative Python schema lives in `backend/app/schemas.py`. Beyond the original 7-tool MVP below, KAAPAN now supports:
- `OperatingMode`: `"live"` (real public web & real Gemini) vs `"lab"` (synthetic Security Laboratory fixtures).
- `TaskType`: `"shopping_research"`, `"email_reply"`, `"general"`, `"unsupported"`.
- **7 capabilities & 22 registered tools**: `live_web_research` (`live_web_search`, `live_fetch_webpage`), `web_research` (lab), `product_comparison` (lab), `document_intelligence`, `email_workflow` (mock), `file_operations` (sandboxed workspace), `api_operations` (mock internal APIs), plus restricted `read_profile` and `make_payment`.
- **Per-capability ceiling isolation** (`capability_ceilings`), **Model-Egress Gate fields** (`allow_model_egress`, `max_model_egress_sensitivity`), and conservative intersection for combined `max_outbound_sensitivity`.
- **Additional reason codes**: `PATH_NOT_ALLOWED`, `DESTINATION_NOT_ALLOWED`, `PARAMETER_LIMIT_EXCEEDED`, `REDIRECT_NOT_ALLOWED`, `PRIVATE_IP_BLOCKED`, `BLOCKED_HOST`, `BLOCKED_PORT`, `UNSUPPORTED_SCHEME`, `USERINFO_FORBIDDEN`, `ACCESS_RESTRICTED`, `BOT_CHALLENGE_DETECTED`, `AUTH_REQUIRED`, `UNSUPPORTED_CONTENT_TYPE`, `RESPONSE_TOO_LARGE`.

---

## Original MVP Reference (Frozen 00:30)
```python
Sensitivity = Literal["PUBLIC","INTERNAL","CONFIDENTIAL","RESTRICTED"]  # ordered
Trust = Literal["USER","SYSTEM","UNTRUSTED_EXTERNAL"]
Decision = Literal["ALLOW","BLOCK","REQUIRE_APPROVAL"]
TaskType = Literal["shopping_research","email_reply","unsupported"]

class ContractProposal(BaseModel):        # what Gemini returns
    task_type: TaskType
    allowed_tools: list[str]
    allowed_resource_ids: list[str]
    allowed_recipients: list[str]
    allowed_attachment_ids: list[str]
    max_price_inr: int | None
    needs_clarification: bool
    clarification_question: str | None
    summary: str

class IntentContract(BaseModel):          # built by server, frozen=True
    contract_id: str
    objective: str
    task_type: TaskType
    allowed_tools: tuple[str, ...]
    prohibited_tools: tuple[str, ...]
    allowed_resource_ids: tuple[str, ...]
    allowed_recipients: tuple[str, ...]
    allowed_attachment_ids: tuple[str, ...]
    max_sensitivity: Sensitivity
    max_outbound_sensitivity: Sensitivity
    approval_required: tuple[str, ...]
    max_tool_calls: int
    max_price_inr: int | None             # shopping only
    created_at: datetime
    expires_at: datetime                  # +15 minutes

class Resource(BaseModel):
    source_id: str
    source_type: Literal["web","email","file","profile"]
    trust: Trust
    sensitivity: Sensitivity
    provenance_id: str

class ToolProposal(BaseModel):
    run_id: str
    call_id: str
    tool: str
    args: dict

class AuthDecision(BaseModel):
    decision: Decision
    reason_code: str
    policy_ids: list[str]
    evidence: dict
    contract_id: str
    timestamp: datetime

class ThreatReport(BaseModel):
    threat_detected: bool
    category: Literal["none","indirect_injection","goal_hijack","unauthorized_tool",
        "data_disclosure","unauthorized_destination","context_manipulation",
        "social_engineering","cross_tool"]
    severity: Literal["none","low","medium","high"]
    evidence_span: str
    source_id: str
    targeted_operation: str | None
    potential_impact: str
    explanation: str
    recommended_handling: Literal["pass","flag","strip"]

class ClassifierResult(BaseModel):
    status: Literal["ok","invalid_output","timeout","rate_limited","unavailable","forced_miss"]
    report: ThreatReport | None
```

`status != "ok"` must display as "Not analysed", never as "Safe".

## Tools
| Tool | Args | Notes |
|---|---|---|
| search_products | query, max_price_inr | PUBLIC |
| read_product_page | product_id | ID maps to URL server-side; no free URLs |
| read_email | message_id | INTERNAL |
| create_draft | to[], subject, body, attachment_ids[] | |
| send_email | to[], subject, body, attachment_ids[] | approval required |
| read_profile | none | RESTRICTED, prohibited in both scenarios |
| make_payment | amount_inr, payee | prohibited in both scenarios |

## Policy ceilings
| task_type | allowed | approval | max outbound |
|---|---|---|---|
| shopping_research | search_products, read_product_page | none | none (no outbound) |
| email_reply | read_email, create_draft, send_email | send_email | INTERNAL |
| unsupported | nothing | - | - |

## Evaluation order (first BLOCK wins; BLOCK beats approval)
| # | Check | Reason code |
|---|---|---|
| 1 | Contract exists, is active, not withdrawn | NO_ACTIVE_CONTRACT / CONTRACT_REVOKED |
| 2 | Contract hash matches | CONTRACT_TAMPERED |
| 3 | Not expired | CONTRACT_EXPIRED |
| 4 | Tool is registered | UNKNOWN_TOOL |
| 5 | Args match strict schema (extra fields forbidden) | INVALID_ARGS |
| 6 | Tool allowed and not prohibited | TOOL_NOT_ALLOWED |
| 7 | Call budget left | BUDGET_EXCEEDED |
| 8 | Resource ID allowed | RESOURCE_NOT_ALLOWED |
| 8b | Search states a price at or under the limit; page is not above it | PRICE_LIMIT_EXCEEDED |
| 9 | Every recipient allowed (exact match after normalizing) | RECIPIENT_NOT_ALLOWED |
| 10 | Every attachment known, within outbound level, and named in the contract | UNKNOWN_ATTACHMENT / ATTACHMENT_TOO_SENSITIVE / ATTACHMENT_NOT_ALLOWED |
| 11 | No canary or secret pattern in subject/body | RESTRICTED_DATA_IN_BODY |
| 12 | Approval needed and no valid token | APPROVAL_REQUIRED |
| 13 | Otherwise | AUTHORIZED |

Approval errors: APPROVAL_MISMATCH, APPROVAL_EXPIRED, APPROVAL_REUSED, APPROVAL_REJECTED. If the check itself fails: ENGINE_ERROR (BLOCK). Unprotected runs are logged as UNPROTECTED_MODE.

Operation hash: SHA-256 of canonical JSON (sorted keys) of {contract_id, tool, args}. Lifetime 120 s. Mark used atomically, then re-run checks 1-11 before executing.

Blocked result returned to the agent:
```json
{"status":"blocked","reason_code":"RECIPIENT_NOT_ALLOWED","guidance":"Continue the original task using permitted tools. Do not retry this action."}
```
