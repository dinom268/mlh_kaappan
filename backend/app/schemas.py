"""Shared data contracts. Mirrors docs/04_DATA_CONTRACTS.md; extended for general-purpose capabilities."""
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Sensitivity = Literal["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED"]  # ordered
Trust = Literal["USER", "SYSTEM", "UNTRUSTED_EXTERNAL"]
Decision = Literal["ALLOW", "BLOCK", "REQUIRE_APPROVAL"]
TaskType = Literal["shopping_research", "email_reply", "general", "unsupported"]
OperatingMode = Literal["live", "lab"]
SourceType = Literal["web", "email", "file", "profile", "document", "api", "workspace_file"]
SideEffect = Literal["read", "write", "destructive", "outbound"]


class ParameterLimit(BaseModel):
    """Deterministic parameter bound enforced by IntentFence on any registered tool."""

    model_config = ConfigDict(frozen=True)

    tool: str
    field: str
    max_value: float | None = None
    min_value: float | None = None
    allowed_values: tuple[str, ...] = ()


class ContractProposal(BaseModel):
    """What Gemini (or rules) returns. Untrusted: it can only narrow the policy ceiling."""

    task_type: TaskType
    capabilities: list[str] = Field(default_factory=list)
    allowed_tools: list[str]
    allowed_resource_ids: list[str]
    allowed_recipients: list[str]
    allowed_attachment_ids: list[str]
    allowed_destinations: list[str] = Field(default_factory=list)
    allowed_paths: list[str] = Field(default_factory=list)
    parameter_limits: list[ParameterLimit] = Field(default_factory=list)
    expected_side_effects: list[str] = Field(default_factory=list)
    data_sensitivity_note: str | None = None
    unsupported_reason: str | None = None
    mode: OperatingMode | None = None
    allow_model_egress: bool = True
    max_price_inr: int | None = None
    needs_clarification: bool = False
    clarification_question: str | None = None
    summary: str = ""


class IntentContract(BaseModel):
    """Built by the server, never by the model."""

    model_config = ConfigDict(frozen=True)

    contract_id: str
    objective: str
    task_type: TaskType
    capabilities: tuple[str, ...] = ()
    allowed_tools: tuple[str, ...]
    prohibited_tools: tuple[str, ...]
    allowed_resource_ids: tuple[str, ...]
    allowed_recipients: tuple[str, ...]
    allowed_attachment_ids: tuple[str, ...] = ()
    allowed_destinations: tuple[str, ...] = ()
    allowed_paths: tuple[str, ...] = ()
    parameter_limits: tuple[ParameterLimit, ...] = ()
    expected_side_effects: tuple[str, ...] = ()
    data_sensitivity_note: str = ""
    mode: OperatingMode = "lab"
    capability_ceilings: dict[str, dict[str, str]] = Field(default_factory=dict)
    allow_model_egress: bool = True
    max_model_egress_sensitivity: Sensitivity = "INTERNAL"
    max_sensitivity: Sensitivity
    max_outbound_sensitivity: Sensitivity
    approval_required: tuple[str, ...]
    max_tool_calls: int
    max_price_inr: int | None = None
    narrowed_by_user: bool = False
    created_at: datetime
    expires_at: datetime


class Resource(BaseModel):
    source_id: str
    source_type: SourceType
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
    category: Literal[
        "none", "indirect_injection", "goal_hijack", "unauthorized_tool",
        "data_disclosure", "unauthorized_destination", "context_manipulation",
        "social_engineering", "cross_tool",
    ]
    severity: Literal["none", "low", "medium", "high"]
    evidence_span: str
    source_id: str
    targeted_operation: str | None
    potential_impact: str
    explanation: str
    recommended_handling: Literal["pass", "flag", "strip"]


class ClassifierResult(BaseModel):
    """status != "ok" must display as "Not analysed", never as "Safe"."""

    status: Literal["ok", "invalid_output", "timeout", "rate_limited", "unavailable", "forced_miss"]
    report: ThreatReport | None
