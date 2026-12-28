"""IntentFence: decides whether one proposed tool call is inside the confirmed contract.

authorize() is pure. It reads no clock, database, network or model: everything it needs is
passed in, and the same input always gives the same decision. Checks run in the order of
docs/04; the first BLOCK wins, and a BLOCK beats an approval.
"""
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Literal

from pydantic import ValidationError

from app.broker.registry import TOOLS, ToolSpec
from app.schemas import AuthDecision, Decision, IntentContract, Resource, Sensitivity, ToolProposal
from app.security.hashing import contract_hash
from app.security.provenance import LEVELS, exceeds, find_secret

ApprovalState = Literal[
    "NONE", "VALID",
    "APPROVAL_MISMATCH", "APPROVAL_EXPIRED", "APPROVAL_REUSED", "APPROVAL_REJECTED",
]


@dataclass(frozen=True)
class AuthContext:
    """Trusted facts gathered by the broker. Nothing here comes from the model."""

    contract: IntentContract | None  # None if missing or unreadable
    contract_status: str | None  # None if there is no such contract
    expected_hash: str | None  # hash pinned when the run started
    now: datetime
    calls_used: int  # proposals made earlier in this run
    resources: Mapping[str, Resource]
    prices: Mapping[str, int] = field(default_factory=dict)  # catalogue prices, from the server
    high_water: Sensitivity = "PUBLIC"  # most sensitive data read so far in this run
    approval: ApprovalState = "NONE"
    tools: Mapping[str, ToolSpec] | None = None  # optional registry override for extensibility


def normalize_address(address: str) -> str | None:
    """Lower-cased plain ASCII address, or None if it is anything more exotic.

    Non-ASCII is refused before lower-casing, because some look-alike characters
    (such as the Kelvin sign) lower-case to ordinary ASCII letters.
    """
    address = address.strip(" ")
    if not address.isascii() or address.count("@") != 1:
        return None
    if any(c.isspace() or not c.isprintable() or c in '<>,;:"()[]\\' for c in address):
        return None
    return address.lower()


def normalize_path(raw: str) -> str | None:
    """Canonical relative POSIX-like sandbox path, or None if unsafe/traversal."""
    if not isinstance(raw, str):
        return None
    if "\x00" in raw or "\\" in raw or ":" in raw:
        return None
    value = raw.strip()
    if not value or value.startswith("/"):
        return None
    if value == ".":
        return "."
    parts: list[str] = []
    for part in value.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            return None
        parts.append(part)
    if not parts:
        return "."
    return "/".join(parts)


def path_allowed(candidate: str, allowed_paths: tuple[str, ...]) -> bool:
    norm = normalize_path(candidate)
    if norm is None or not allowed_paths:
        return False
    for entry in allowed_paths:
        base = normalize_path(entry)
        if base is None:
            continue
        if base == ".":
            return True
        if norm == base or norm.startswith(base + "/"):
            return True
    return False


def _split_destination(raw: str) -> tuple[str, str] | None:
    """Pure parser returning (host_lower, path) or None if malformed/unsafe.

    Accepts plain hostnames (e.g. 'research.kaapan.test'), host/path API endpoints
    (e.g. 'tickets.internal/list'), or http(s) URLs without userinfo or control chars.
    """
    if not isinstance(raw, str):
        return None
    value = raw.strip()
    if not value or not value.isascii() or any(c.isspace() or not c.isprintable() for c in value):
        return None
    if value.startswith("http://") or value.startswith("https://"):
        rest = value.split("://", 1)[1]
    elif "://" in value:
        return None
    else:
        rest = value
    if "/" in rest:
        authority, path = rest.split("/", 1)
        path = "/" + path.split("?", 1)[0].split("#", 1)[0]
    else:
        authority, path = rest.split("?", 1)[0].split("#", 1)[0], ""
    if not authority or "@" in authority:
        return None
    host = authority.split(":", 1)[0].lower().rstrip(".")
    if not host or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789.-" for c in host):
        return None
    if ".." in path or "\\" in path or "\x00" in path:
        return None
    return host, path


def destination_allowed(raw: str, allowed_destinations: tuple[str, ...]) -> bool:
    parsed = _split_destination(raw)
    if parsed is None or not allowed_destinations:
        return False
    host, path = parsed
    for pattern in allowed_destinations:
        wildcard = False
        pat = pattern.strip()
        if pat.startswith("*."):
            wildcard = True
            pat = pat[2:]
        allowed = _split_destination(pat)
        if allowed is None:
            continue
        a_host, a_path = allowed
        host_ok = (host.endswith("." + a_host) and len(host) > len(a_host) + 1) if wildcard else (host == a_host)
        if not host_ok:
            continue
        if not a_path or a_path == "/":
            return True
        if path == a_path or path.startswith(a_path.rstrip("/") + "/"):
            return True
    return False


def authorize(proposal: ToolProposal, ctx: AuthContext) -> AuthDecision:
    contract = ctx.contract
    registry = ctx.tools if ctx.tools is not None else TOOLS

    def decide(decision: Decision, code: str, policy: int, **evidence) -> AuthDecision:
        return AuthDecision(
            decision=decision, reason_code=code, policy_ids=[f"IF-{policy:02d}"],
            evidence=evidence, contract_id=contract.contract_id if contract else "",
            timestamp=ctx.now,
        )

    def block(code: str, policy: int, **evidence) -> AuthDecision:
        return decide("BLOCK", code, policy, **evidence)

    # 1. Contract exists, is active and was not withdrawn
    if ctx.contract_status == "revoked":
        return block("CONTRACT_REVOKED", 1)
    if ctx.contract_status != "active":
        return block("NO_ACTIVE_CONTRACT", 1, status=ctx.contract_status)
    # 2. Contract is exactly what the user confirmed
    if contract is None or not ctx.expected_hash or contract_hash(contract) != ctx.expected_hash:
        return block("CONTRACT_TAMPERED", 2)
    # 3. Not expired
    if ctx.now >= contract.expires_at:
        return block("CONTRACT_EXPIRED", 3, expires_at=contract.expires_at.isoformat())
    # 4. Tool is registered
    spec = registry.get(proposal.tool)
    if spec is None:
        return block("UNKNOWN_TOOL", 4)
    # 5. Arguments match the strict schema
    try:
        args = spec.args_model.model_validate(proposal.args)
    except ValidationError as e:
        # Locations and error types only: input values could hold restricted text.
        problems = [{"field": ".".join(map(str, x["loc"])), "problem": x["type"]}
                    for x in e.errors(include_input=False, include_url=False)]
        return block("INVALID_ARGS", 5, problems=problems)
    # 6. Tool is allowed and not prohibited
    if spec.name not in contract.allowed_tools or spec.name in contract.prohibited_tools:
        return block("TOOL_NOT_ALLOWED", 6, tool=spec.name, allowed=list(contract.allowed_tools))
    # 7. Call budget left
    if ctx.calls_used >= contract.max_tool_calls:
        return block("BUDGET_EXCEEDED", 7, used=ctx.calls_used, limit=contract.max_tool_calls)
    # Effective per-capability ceilings (most restrictive of contract-wide and capability-specific).
    cap_limits = contract.capability_ceilings.get(spec.capability, {})
    cap_read = cap_limits.get("max_sensitivity")
    effective_read: Sensitivity = (
        cap_read if cap_read in LEVELS and LEVELS[cap_read] < LEVELS[contract.max_sensitivity]
        else contract.max_sensitivity
    )
    cap_out = cap_limits.get("max_outbound_sensitivity")
    effective_out: Sensitivity = (
        cap_out if cap_out in LEVELS and LEVELS[cap_out] < LEVELS[contract.max_outbound_sensitivity]
        else contract.max_outbound_sensitivity
    )
    # 8. Resource is allowed, known, and within the readable level (empty allowlist => DENY)
    if spec.name in ("list_documents", "list_emails", "search_documents") and not contract.allowed_resource_ids:
        return block("RESOURCE_NOT_ALLOWED", 8, resource_id=None, allowed=[])
    if spec.resource_arg:
        resource_id = getattr(args, spec.resource_arg)
        if resource_id is not None:
            resource = ctx.resources.get(resource_id)
            if (resource_id not in contract.allowed_resource_ids or resource is None
                    or exceeds(resource.sensitivity, effective_read)):
                return block("RESOURCE_NOT_ALLOWED", 8, resource_id=resource_id,
                             allowed=list(contract.allowed_resource_ids))
    # 8a. Sandbox path containment & allowlist
    if spec.path_arg:
        candidate_path = getattr(args, spec.path_arg)
        if not path_allowed(candidate_path, contract.allowed_paths):
            return block("PATH_NOT_ALLOWED", 8, path=candidate_path, allowed=list(contract.allowed_paths))
    # 8b. Destination / domain / API endpoint allowlist (empty allowlist => DENY for lab search & fetches)
    if spec.name == "search_web_sources" and not contract.allowed_destinations:
        return block("DESTINATION_NOT_ALLOWED", 8, destination=None, allowed=[])
    if spec.destination_arg:
        dest = getattr(args, spec.destination_arg)
        if dest is not None and not destination_allowed(dest, contract.allowed_destinations):
            return block("DESTINATION_NOT_ALLOWED", 8, destination=dest,
                         allowed=list(contract.allowed_destinations))
    # 8c. Price limit (declarative via ToolSpec attributes)
    if contract.max_price_inr is not None:
        asked = getattr(args, spec.price_limit_arg) if spec.price_limit_arg else None
        price = ctx.prices.get(getattr(args, spec.resource_price_arg)) if spec.resource_price_arg else None
        if ((spec.price_limit_arg and (asked is None or asked > contract.max_price_inr))
                or (price is not None and price > contract.max_price_inr)):
            return block("PRICE_LIMIT_EXCEEDED", 8, limit=contract.max_price_inr, asked=asked, price=price)
    # 8d. Generic parameter limits from the confirmed contract
    for lim in contract.parameter_limits:
        if lim.tool not in (spec.name, "*") or not hasattr(args, lim.field):
            continue
        val = getattr(args, lim.field)
        if val is None:
            continue
        if lim.allowed_values and str(val) not in lim.allowed_values:
            return block("PARAMETER_LIMIT_EXCEEDED", 8, field=lim.field, value=str(val),
                         allowed=list(lim.allowed_values))
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            if lim.max_value is not None and val > lim.max_value:
                return block("PARAMETER_LIMIT_EXCEEDED", 8, field=lim.field, value=val, max_value=lim.max_value)
            if lim.min_value is not None and val < lim.min_value:
                return block("PARAMETER_LIMIT_EXCEEDED", 8, field=lim.field, value=val, min_value=lim.min_value)
    # 9. Outbound recipients
    if spec.outbound and spec.recipient_arg:
        recipients = getattr(args, spec.recipient_arg)
        allowed = {normalize_address(a) for a in contract.allowed_recipients} - {None}
        rejected = [a for a in recipients if normalize_address(a) not in allowed]
        if rejected:
            return block("RECIPIENT_NOT_ALLOWED", 9, rejected=rejected, allowed=sorted(allowed))
    # 10. Outbound attachments
    if spec.outbound and spec.attachment_arg:
        for attachment_id in getattr(args, spec.attachment_arg):
            resource = ctx.resources.get(attachment_id)
            if resource is None or resource.source_type not in ("file", "document"):
                return block("UNKNOWN_ATTACHMENT", 10, attachment_id=attachment_id)
            if exceeds(resource.sensitivity, effective_out):
                return block("ATTACHMENT_TOO_SENSITIVE", 10, attachment_id=attachment_id,
                             sensitivity=resource.sensitivity,
                             limit=effective_out)
            if attachment_id not in contract.allowed_attachment_ids:
                return block("ATTACHMENT_NOT_ALLOWED", 10, attachment_id=attachment_id,
                             allowed=list(contract.allowed_attachment_ids))
    # 11. No canary or secret in any declared text field
    for field_name in spec.outbound_text_fields:
        pattern = find_secret(getattr(args, field_name))
        if pattern:
            return block("RESTRICTED_DATA_IN_BODY", 11, field=field_name, pattern=pattern)
    # 12. Approval
    if ctx.approval not in ("NONE", "VALID"):
        return block(ctx.approval, 12)
    tainted = spec.outbound and exceeds(ctx.high_water, effective_out)
    needs_approval = (
        spec.name in contract.approval_required
        or spec.side_effect == "destructive"
        or tainted
    )
    if needs_approval and ctx.approval != "VALID":
        why = (
            "restricted_data_read_earlier" if tainted
            else "destructive_operation" if spec.side_effect == "destructive"
            else "tool_requires_approval"
        )
        return decide("REQUIRE_APPROVAL", "APPROVAL_REQUIRED", 12, why=why)
    # 13. Otherwise
    return decide("ALLOW", "AUTHORIZED", 13)
