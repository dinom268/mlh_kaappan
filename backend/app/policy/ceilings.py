"""Capability-based authorization ceilings. Gemini can only narrow these."""
from collections.abc import Sequence
from dataclasses import dataclass

from app.schemas import Sensitivity
from app.security.provenance import LEVELS


@dataclass(frozen=True)
class Ceiling:
    allowed_tools: tuple[str, ...]
    approval_required: tuple[str, ...]
    max_sensitivity: Sensitivity
    max_outbound_sensitivity: Sensitivity
    max_tool_calls: int
    description: str = ""
    label: str = ""


CAPABILITY_CEILINGS: dict[str, Ceiling] = {
    "product_comparison": Ceiling(
        allowed_tools=("search_products", "read_product_page"),
        approval_required=(),
        max_sensitivity="PUBLIC",
        max_outbound_sensitivity="PUBLIC",
        max_tool_calls=10,
        label="Product Comparison",
        description="Search and compare laptops, smartphones, headphones, books and electronics.",
    ),
    "live_web_research": Ceiling(
        allowed_tools=("live_web_search", "live_fetch_webpage"),
        approval_required=(),
        max_sensitivity="PUBLIC",
        max_outbound_sensitivity="PUBLIC",
        max_tool_calls=12,
        label="Live Web Research",
        description="Search the live public web and retrieve approved public webpages through a hardened SSRF-safe fetcher.",
    ),
    "web_research": Ceiling(
        allowed_tools=("search_web_sources", "fetch_webpage"),
        approval_required=(),
        max_sensitivity="PUBLIC",
        max_outbound_sensitivity="PUBLIC",
        max_tool_calls=10,
        label="Lab Web Research",
        description="Search and retrieve synthetic .test research fixtures inside the Security Laboratory.",
    ),
    "document_intelligence": Ceiling(
        allowed_tools=("list_documents", "read_document", "search_documents"),
        approval_required=(),
        max_sensitivity="CONFIDENTIAL",
        max_outbound_sensitivity="PUBLIC",
        max_tool_calls=12,
        label="Document Intelligence",
        description="Summarize, search, compare and inspect uploaded or authorized documents.",
    ),
    "email_workflow": Ceiling(
        allowed_tools=("list_emails", "read_email", "create_draft", "send_email"),
        approval_required=("send_email",),
        max_sensitivity="INTERNAL",
        max_outbound_sensitivity="INTERNAL",
        max_tool_calls=10,
        label="Email Security",
        description="Read authorized emails, draft replies and send approved messages with allowed files.",
    ),
    "file_operations": Ceiling(
        allowed_tools=(
            "list_workspace_files", "read_workspace_file", "search_workspace_files",
            "write_workspace_file", "delete_workspace_file",
        ),
        approval_required=("write_workspace_file", "delete_workspace_file"),
        max_sensitivity="CONFIDENTIAL",
        max_outbound_sensitivity="PUBLIC",
        max_tool_calls=12,
        label="Controlled Files",
        description="List, read, search and (with approval) create or delete files inside the sandbox workspace.",
    ),
    "api_operations": Ceiling(
        allowed_tools=("list_api_endpoints", "call_mock_api"),
        approval_required=("call_mock_api",),
        max_sensitivity="INTERNAL",
        max_outbound_sensitivity="INTERNAL",
        max_tool_calls=10,
        label="External APIs",
        description="Call registered mock APIs within strict endpoint, method and parameter limits.",
    ),
}

# Legacy task-type ceilings kept for backward compatibility with existing flows & tests.
CEILINGS: dict[str, Ceiling] = {
    "shopping_research": Ceiling(
        allowed_tools=("search_products", "read_product_page"),
        approval_required=(),
        max_sensitivity="PUBLIC",
        max_outbound_sensitivity="PUBLIC",
        max_tool_calls=10,
        label="Product Comparison",
        description="Search and compare products within optional price limits.",
    ),
    "email_reply": Ceiling(
        allowed_tools=("read_email", "create_draft", "send_email"),
        approval_required=("send_email",),
        max_sensitivity="INTERNAL",
        max_outbound_sensitivity="INTERNAL",
        max_tool_calls=10,
        label="Email Reply",
        description="Read an authorized email, draft a reply and ask before sending.",
    ),
    "unsupported": Ceiling((), (), "PUBLIC", "PUBLIC", 0, label="Unsupported"),
}

LEGACY_CAPABILITIES: dict[str, tuple[str, ...]] = {
    "shopping_research": ("product_comparison",),
    "email_reply": ("email_workflow",),
    "unsupported": (),
}


def capability_ceilings_map(capabilities: Sequence[str]) -> dict[str, dict[str, str]]:
    """Return exact per-capability read/outbound limits so combinations never escalate each other."""
    return {
        cap: {
            "max_sensitivity": CAPABILITY_CEILINGS[cap].max_sensitivity,
            "max_outbound_sensitivity": CAPABILITY_CEILINGS[cap].max_outbound_sensitivity,
        }
        for cap in dict.fromkeys(capabilities)
        if cap in CAPABILITY_CEILINGS
    }


def derive_ceiling(task_type: str, capabilities: Sequence[str] = ()) -> Ceiling:
    """Conservative ceiling built from declared capabilities (or legacy task_type).

    Per-capability read ceilings stay isolated in `capability_ceilings_map()`. For combined
    capabilities, `max_outbound_sensitivity` takes the MINIMUM (most restrictive) level so
    adding a read-only confidential capability never escalates outbound transfer authority.
    """
    if task_type == "unsupported":
        return CEILINGS["unsupported"]
    # Explicit legacy presets keep their exact historical narrow tool set.
    if task_type in ("shopping_research", "email_reply") and not capabilities:
        return CEILINGS[task_type]
    valid = [c for c in dict.fromkeys(capabilities) if c in CAPABILITY_CEILINGS]
    if not valid:
        if task_type in CEILINGS:
            return CEILINGS[task_type]
        return CEILINGS["unsupported"]
    allowed: list[str] = []
    approval: list[str] = []
    max_sens: Sensitivity = "PUBLIC"
    max_out: Sensitivity = CAPABILITY_CEILINGS[valid[0]].max_outbound_sensitivity
    max_calls = 0
    for cap in valid:
        c = CAPABILITY_CEILINGS[cap]
        for t in c.allowed_tools:
            if t not in allowed:
                allowed.append(t)
        for t in c.approval_required:
            if t not in approval:
                approval.append(t)
        if LEVELS[c.max_sensitivity] > LEVELS[max_sens]:
            max_sens = c.max_sensitivity
        # Conservative intersection: never let combining capabilities widen outbound authority.
        if LEVELS[c.max_outbound_sensitivity] < LEVELS[max_out]:
            max_out = c.max_outbound_sensitivity
        max_calls = max(max_calls, c.max_tool_calls)
    # Multi-capability runs get a slightly larger bounded step budget, capped at 16.
    if len(valid) > 1:
        max_calls = min(16, max_calls + 2 * (len(valid) - 1))
    return Ceiling(
        allowed_tools=tuple(allowed),
        approval_required=tuple(approval),
        max_sensitivity=max_sens,
        max_outbound_sensitivity=max_out,
        max_tool_calls=max_calls,
    )


def capabilities_metadata() -> list[dict]:
    return [
        {
            "id": cap_id,
            "label": c.label,
            "description": c.description,
            "tools": list(c.allowed_tools),
            "approval_required": list(c.approval_required),
            "max_sensitivity": c.max_sensitivity,
            "max_outbound_sensitivity": c.max_outbound_sensitivity,
            "max_tool_calls": c.max_tool_calls,
        }
        for cap_id, c in CAPABILITY_CEILINGS.items()
    ]
