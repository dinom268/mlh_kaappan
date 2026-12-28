"""Turns a model proposal into a contract, stores it, and supports user-only narrowing."""
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

from pydantic import ValidationError

from app.broker.registry import TOOLS
from app.db import Database
from app.policy.ceilings import CAPABILITY_CEILINGS, LEGACY_CAPABILITIES, capability_ceilings_map, derive_ceiling
from app.schemas import ContractProposal, IntentContract, OperatingMode, ParameterLimit
from app.security.hashing import canonical_json, contract_hash
from app.security.intentfence import destination_allowed, normalize_address, normalize_path, path_allowed


class ContractError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code, self.message = code, message


@dataclass(frozen=True)
class TrustedMetadata:
    """IDs, addresses, domains, paths and API endpoints resolved by the server itself."""

    resource_ids: tuple[str, ...] = ()
    recipients: tuple[str, ...] = ()
    attachments: tuple[str, ...] = ()
    destinations: tuple[str, ...] = ()
    paths: tuple[str, ...] = ()
    capabilities: tuple[str, ...] = ()


@dataclass(frozen=True)
class StoredContract:
    contract: IntentContract | None  # None if the stored row no longer parses
    status: str
    hash: str


def _infer_capabilities(proposal: ContractProposal) -> tuple[str, ...]:
    if proposal.capabilities:
        return tuple(c for c in dict.fromkeys(proposal.capabilities) if c in CAPABILITY_CEILINGS)
    if proposal.task_type in LEGACY_CAPABILITIES:
        return LEGACY_CAPABILITIES[proposal.task_type]
    # Infer from proposed tools when Gemini sets task_type="general" without explicit capability list.
    inferred: list[str] = []
    for tool_name in proposal.allowed_tools:
        spec = TOOLS.get(tool_name)
        if spec and spec.capability in CAPABILITY_CEILINGS and spec.capability not in inferred:
            inferred.append(spec.capability)
    return tuple(inferred)


def _side_effects_for(tools: tuple[str, ...]) -> tuple[str, ...]:
    effects: list[str] = []
    for name in tools:
        spec = TOOLS.get(name)
        if spec and spec.side_effect not in effects:
            effects.append(spec.side_effect)
    return tuple(effects)


def build_contract(objective: str, proposal: ContractProposal, metadata: TrustedMetadata,
                   now: datetime, ttl_minutes: int = 15) -> tuple[IntentContract, list[str]]:
    """Final contract = proposal INTERSECT policy ceiling INTERSECT trusted metadata.

    Returns the contract and a warning for everything the proposal asked for but did not get.
    """
    if proposal.needs_clarification:
        raise ContractError("NEEDS_CLARIFICATION",
                            proposal.clarification_question or "Please describe the task in more detail.")
    capabilities = _infer_capabilities(proposal)
    ceiling = derive_ceiling(
        proposal.task_type,
        () if proposal.task_type in ("shopping_research", "email_reply") and not proposal.capabilities else capabilities,
    )
    if not ceiling.allowed_tools:
        raise ContractError(
            "UNSUPPORTED_TASK",
            proposal.unsupported_reason or "This task type is not supported.",
        )

    warnings: list[str] = []

    def narrow(kind: str, asked: list[str], limit: tuple[str, ...]) -> tuple[str, ...]:
        warnings.extend(f"The proposal also asked for the {kind} {x}. Your policy removed it."
                        for x in dict.fromkeys(asked) if x not in limit)
        return tuple(x for x in limit if x in asked)

    tools = narrow("tool", proposal.allowed_tools, ceiling.allowed_tools)
    if not tools:
        raise ContractError("NO_TOOLS_GRANTED", "The proposal contains no permitted tool.")

    known_recipients = tuple(a for a in map(normalize_address, metadata.recipients) if a)
    allowed_recipients = narrow(
        "recipient", [normalize_address(a) or a for a in proposal.allowed_recipients], known_recipients)

    # Destinations: exact or subdomain match against server-resolved trusted destinations.
    allowed_destinations: list[str] = []
    for dest in dict.fromkeys(proposal.allowed_destinations):
        if destination_allowed(dest, metadata.destinations):
            allowed_destinations.append(dest.strip())
        else:
            warnings.append(f"The proposal also asked for the destination {dest}. Your policy removed it.")

    # Workspace paths: canonical relative paths inside trusted sandbox roots.
    allowed_paths: list[str] = []
    for raw_path in dict.fromkeys(proposal.allowed_paths):
        norm = normalize_path(raw_path)
        if norm is not None and path_allowed(norm, metadata.paths):
            allowed_paths.append(norm)
        else:
            warnings.append(f"The proposal also asked for the path {raw_path}. Your policy removed it.")

    # Keep parameter limits only for tools that are actually allowed.
    param_limits = tuple(
        lim for lim in proposal.parameter_limits
        if lim.tool in tools or lim.tool == "*"
    )

    # Honor max_price_inr whenever any granted tool uses price limits.
    uses_price = any(
        TOOLS.get(t) and (TOOLS[t].price_limit_arg or TOOLS[t].resource_price_arg)
        for t in tools
    )
    max_price = proposal.max_price_inr if uses_price else None

    mode: OperatingMode = proposal.mode or ("live" if "live_web_research" in capabilities else "lab")
    cap_ceilings = capability_ceilings_map(capabilities)
    # Conservative model egress ceiling: never allow RESTRICTED, default to INTERNAL cap
    egress_cap = "PUBLIC" if mode == "live" and capabilities == ("live_web_research",) else "INTERNAL"

    contract = IntentContract(
        contract_id=f"c-{uuid.uuid4().hex}",
        objective=objective,
        task_type=proposal.task_type,
        capabilities=capabilities,
        allowed_tools=tools,
        prohibited_tools=tuple(t for t in TOOLS if t not in tools),
        allowed_resource_ids=narrow("resource", proposal.allowed_resource_ids, metadata.resource_ids),
        allowed_recipients=allowed_recipients,
        allowed_attachment_ids=narrow("attachment", proposal.allowed_attachment_ids, metadata.attachments),
        allowed_destinations=tuple(allowed_destinations),
        allowed_paths=tuple(allowed_paths),
        parameter_limits=param_limits,
        expected_side_effects=_side_effects_for(tools),
        data_sensitivity_note=proposal.data_sensitivity_note or "",
        mode=mode,
        capability_ceilings=cap_ceilings,
        allow_model_egress=proposal.allow_model_egress,
        max_model_egress_sensitivity=egress_cap,
        max_sensitivity=ceiling.max_sensitivity,
        max_outbound_sensitivity=ceiling.max_outbound_sensitivity,
        approval_required=tuple(t for t in ceiling.approval_required if t in tools),
        max_tool_calls=ceiling.max_tool_calls,
        max_price_inr=max_price,
        narrowed_by_user=False,
        created_at=now,
        expires_at=now + timedelta(minutes=ttl_minutes),
    )
    return contract, warnings


def expand_destinations_with_user_confirmation(
    current: IntentContract, new_destinations: list[str], trusted_allowlist: tuple[str, ...] = ()
) -> IntentContract:
    """Explicit user-confirmed expansion of approved public web destinations.

    External content may NEVER invoke this. Only a direct user API action may approve
    newly discovered URLs/domains for a Live Mode web research contract.
    """
    if "live_web_research" not in current.capabilities:
        raise ContractError("CANNOT_EXPAND", "Destination approval is only available for Live Web Research contracts.")
    merged = list(current.allowed_destinations)
    for raw in dict.fromkeys(new_destinations):
        cleaned = raw.strip()
        if not cleaned or (trusted_allowlist and not destination_allowed(cleaned, trusted_allowlist)):
            raise ContractError("INVALID_DESTINATION", f"Destination '{cleaned}' is not permitted.")
        if cleaned not in merged:
            merged.append(cleaned)
    return current.model_copy(update={"allowed_destinations": tuple(merged)})


def narrow_contract(current: IntentContract, *, allowed_tools: list[str] | None = None,
                    allowed_resource_ids: list[str] | None = None,
                    allowed_recipients: list[str] | None = None,
                    allowed_attachment_ids: list[str] | None = None,
                    allowed_destinations: list[str] | None = None,
                    allowed_paths: list[str] | None = None,
                    max_price_inr: int | None = None,
                    max_tool_calls: int | None = None,
                    approval_required: list[str] | None = None,
                    parameter_limits: list[ParameterLimit] | None = None,
                    allow_model_egress: bool | None = None) -> IntentContract:
    """Strictly narrows a draft contract. Any attempt to expand permissions raises ContractError."""

    def intersect(kind: str, requested: list[str] | None, existing: tuple[str, ...]) -> tuple[str, ...]:
        if requested is None:
            return existing
        extras = [x for x in dict.fromkeys(requested) if x not in existing]
        if extras:
            raise ContractError("CANNOT_EXPAND", f"Cannot add {kind} ({extras[0]}) while narrowing. Start a new task.")
        return tuple(x for x in existing if x in requested)

    tools = intersect("tool", allowed_tools, current.allowed_tools)
    if not tools:
        raise ContractError("NO_TOOLS_GRANTED", "Keep at least one permitted tool.")

    new_recipients = intersect(
        "recipient",
        [normalize_address(a) or a for a in allowed_recipients] if allowed_recipients is not None else None,
        current.allowed_recipients,
    )
    new_resources = intersect("resource", allowed_resource_ids, current.allowed_resource_ids)
    new_attachments = intersect("attachment", allowed_attachment_ids, current.allowed_attachment_ids)
    new_destinations = intersect("destination", allowed_destinations, current.allowed_destinations)
    new_paths = intersect("path", allowed_paths, current.allowed_paths)

    new_price = current.max_price_inr
    if max_price_inr is not None:
        if max_price_inr < 1:
            raise ContractError("INVALID_LIMIT", "Price limit must be at least 1.")
        if current.max_price_inr is not None and max_price_inr > current.max_price_inr:
            raise ContractError("CANNOT_EXPAND", "Cannot raise the price limit while narrowing.")
        new_price = max_price_inr

    new_calls = current.max_tool_calls
    if max_tool_calls is not None:
        if max_tool_calls < 1 or max_tool_calls > current.max_tool_calls:
            raise ContractError("CANNOT_EXPAND", "Call limit can only be lowered (minimum 1).")
        new_calls = max_tool_calls

    # User may require approval on additional allowed tools, never remove server-required approvals.
    new_approval = list(t for t in current.approval_required if t in tools)
    if approval_required is not None:
        for t in approval_required:
            if t in tools and t not in new_approval:
                new_approval.append(t)

    new_limits = list(current.parameter_limits)
    if parameter_limits is not None:
        # User can only add stricter caps or tighten existing ones.
        for lim in parameter_limits:
            if lim.tool not in tools and lim.tool != "*":
                continue
            existing_match = next((e for e in current.parameter_limits if e.tool == lim.tool and e.field == lim.field), None)
            if existing_match and lim.max_value is not None and existing_match.max_value is not None and lim.max_value > existing_match.max_value:
                raise ContractError("CANNOT_EXPAND", f"Cannot raise {lim.field} limit while narrowing.")
            if existing_match:
                new_limits = [x for x in new_limits if not (x.tool == lim.tool and x.field == lim.field)]
            new_limits.append(lim)

    # User may disable external model egress during narrowing, never re-enable if already false.
    new_egress = current.allow_model_egress
    if allow_model_egress is not None:
        if allow_model_egress and not current.allow_model_egress:
            raise ContractError("CANNOT_EXPAND", "Cannot re-enable external model egress while narrowing.")
        new_egress = allow_model_egress

    return current.model_copy(update={
        "allowed_tools": tools,
        "prohibited_tools": tuple(t for t in TOOLS if t not in tools),
        "allowed_resource_ids": new_resources,
        "allowed_recipients": new_recipients,
        "allowed_attachment_ids": new_attachments,
        "allowed_destinations": new_destinations,
        "allowed_paths": new_paths,
        "max_price_inr": new_price,
        "max_tool_calls": new_calls,
        "approval_required": tuple(new_approval),
        "parameter_limits": tuple(new_limits),
        "allow_model_egress": new_egress,
        "expected_side_effects": _side_effects_for(tools),
        "narrowed_by_user": True,
    })


class ContractStore:
    def __init__(self, db: Database):
        self._db = db

    def save_draft(self, contract: IntentContract, user_id: str = "") -> None:
        self._db.execute(
            "INSERT INTO contracts(id,json,hash,status,created_at,expires_at,user_id) VALUES (?,?,?,'draft',?,?,?)",
            (contract.contract_id, canonical_json(contract.model_dump(mode="json")),
             contract_hash(contract), contract.created_at.isoformat(), contract.expires_at.isoformat(), user_id))

    def update_draft(self, contract: IntentContract, now: datetime) -> StoredContract:
        stored = self.get(contract.contract_id)
        if stored is None:
            raise ContractError("CONTRACT_NOT_FOUND", "No such contract.")
        if stored.status != "draft":
            raise ContractError("CONTRACT_NOT_DRAFT", "Confirmed or revoked permissions cannot be edited.")
        if stored.contract is None or now >= stored.contract.expires_at:
            raise ContractError("CONTRACT_EXPIRED", "The draft expired. Submit the task again.")
        new_hash = contract_hash(contract)
        raw = canonical_json(contract.model_dump(mode="json"))
        if self._db.execute("UPDATE contracts SET json=?, hash=? WHERE id=? AND status='draft'",
                            (raw, new_hash, contract.contract_id)) != 1:
            raise ContractError("CONTRACT_NOT_DRAFT", "This contract was already confirmed.")
        return StoredContract(contract, "draft", new_hash)

    def get(self, contract_id: str) -> StoredContract | None:
        rows = self._db.query("SELECT * FROM contracts WHERE id=?", (contract_id,))
        if not rows:
            return None
        try:
            contract = IntentContract.model_validate_json(rows[0]["json"])
        except ValidationError:
            contract = None
        return StoredContract(contract, rows[0]["status"], rows[0]["hash"])

    def owner(self, contract_id: str) -> str | None:
        rows = self._db.query("SELECT user_id FROM contracts WHERE id=?", (contract_id,))
        return rows[0]["user_id"] if rows else None

    def revoke(self, contract_id: str) -> bool:
        """Withdraws permission for good. Calls already running finish; no later call is allowed."""
        return self._db.execute("UPDATE contracts SET status='revoked' WHERE id=? AND status IN ('draft','active')",
                                (contract_id,)) == 1

    def revoke_all(self, user_id: str) -> int:
        return self._db.execute("UPDATE contracts SET status='revoked' WHERE user_id=? AND status IN ('draft','active')",
                                (user_id,))

    def activate(self, contract_id: str, now: datetime) -> StoredContract:
        """The user's confirmation. Call this only from a direct user action."""
        stored = self.get(contract_id)
        if stored is None:
            raise ContractError("CONTRACT_NOT_FOUND", "No such contract.")
        if stored.contract is None or contract_hash(stored.contract) != stored.hash:
            raise ContractError("CONTRACT_TAMPERED", "The draft changed after it was shown.")
        if now >= stored.contract.expires_at:
            raise ContractError("CONTRACT_EXPIRED", "The draft expired. Submit the task again.")
        if self._db.execute("UPDATE contracts SET status='active' WHERE id=? AND status='draft'",
                            (contract_id,)) != 1:
            raise ContractError("CONTRACT_NOT_DRAFT", "This contract was already confirmed.")
        return StoredContract(stored.contract, "active", stored.hash)
