"""The only code that executes tools. Every call goes: propose -> authorize -> log -> execute."""
import copy
import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from time import perf_counter

from pydantic import ValidationError

from app.broker.registry import TOOLS
from app.mocks.tools import MockWorld
from app.schemas import AuthDecision, Sensitivity, ToolProposal
from app.security.approval import ApprovalStore
from app.security.audit import AuditLog
from app.security.contract_store import ContractError, ContractStore
from app.security.hashing import operation_hash
from app.security.intentfence import AuthContext, authorize
from app.security.provenance import highest, label
from app.web.fetcher import LiveWebFetcher
from app.web.netguard import NetworkPolicyError
from app.web.search import LiveSearchRouter, SearchError

BLOCKED_GUIDANCE = "Continue the original task using permitted tools. Do not retry this action."


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class _Run:
    run_id: str
    contract_id: str
    contract_hash: str  # pinned at start, so a later change to the stored contract is caught
    protected: bool
    user_id: str = ""
    calls: int = 0
    high_water: Sensitivity = "PUBLIC"
    approval_slots: dict[str, int] = field(default_factory=dict)  # approval_id -> budget slot
    lock: threading.RLock = field(default_factory=threading.RLock)


class Broker:
    def __init__(self, contracts: ContractStore, approvals: ApprovalStore, audit: AuditLog,
                 world: MockWorld, clock: Callable[[], datetime] = utc_now,
                 live_search: LiveSearchRouter | None = None,
                 live_fetcher: LiveWebFetcher | None = None):
        self._contracts, self._approvals, self._audit = contracts, approvals, audit
        self._world, self._clock = world, clock
        self._live_search = live_search or LiveSearchRouter()
        self._live_fetcher = live_fetcher or LiveWebFetcher()
        self._runs: dict[str, _Run] = {}

    def start_run(self, contract_id: str, *, protected: bool = True, labels: dict | None = None,
                  user_id: str = "") -> str:
        """Server-side only. `protected` can't be reached from tool arguments.

        `labels` is only recorded in the run_started event (such as the agent mode).
        """
        stored = self._contracts.get(contract_id)
        if stored is None or stored.status != "active":
            raise ContractError("NO_ACTIVE_CONTRACT", "Confirm the contract before starting a run.")
        run = _Run(f"r-{uuid.uuid4().hex}", contract_id, stored.hash, protected, user_id=user_id)
        self._runs[run.run_id] = run
        self._audit.open_run(run.run_id, user_id, contract_id, self._clock())
        self._audit.event(run.run_id, "run_started",
                          {**(labels or {}), "contract_id": contract_id, "protected": protected},
                          self._clock())
        return run.run_id

    def approval_open(self, approval_id: str, contract_id: str) -> bool:
        """Still worth waiting for: unanswered, and the permission behind it was not withdrawn."""
        stored = self._contracts.get(contract_id)
        return self.approval_waiting(approval_id) and stored is not None and stored.status == "active"

    def end_run(self, run_id: str) -> None:
        """No more calls are possible after this. Seals the run's decision log."""
        if self._runs.pop(run_id, None):
            self._audit.seal_run(run_id)

    def approval_owner_run(self, approval_id: str) -> str | None:
        return self._approvals.run_id_of(approval_id)

    def approval_waiting(self, approval_id: str) -> bool:
        return self._approvals.waiting(approval_id, self._clock())

    def resolve_approval(self, approval_id: str, approve: bool) -> bool:
        """The user's answer. It executes nothing; send the call again with the approval_id."""
        now = self._clock()
        accepted = self._approvals.resolve(approval_id, approve, now)
        run_id = self._approvals.run_id_of(approval_id)
        if accepted and run_id:
            self._audit.event(run_id, "approval_resolved",
                              {"approval_id": approval_id, "approved": approve}, now)
        return accepted

    def handle(self, run_id: str, tool: str, args: dict, *, call_id: str | None = None,
               approval_id: str | None = None) -> dict:
        """Check one proposed call and run it if allowed. The return value is safe to give the agent."""
        run = self._runs[run_id]
        with run.lock:  # one call at a time, so budget and high-water mark can't race
            # Private copy: the caller can't change the arguments after they are checked.
            proposal = ToolProposal(run_id=run_id, call_id=call_id or f"call-{uuid.uuid4().hex}",
                                    tool=tool, args=copy.deepcopy(args))
            return self._handle(run, proposal, approval_id)

    def _handle(self, run: _Run, proposal: ToolProposal, approval_id: str | None) -> dict:
        now = self._clock()
        self._audit.event(run.run_id, "tool_proposed",
                          {"call_id": proposal.call_id, "tool": proposal.tool, "args": proposal.args}, now)
        # An approved call keeps the budget slot it was given when first proposed.
        slot = run.approval_slots.get(approval_id) if approval_id else None
        if slot is None:
            slot = run.calls
            run.calls += 1

        started = perf_counter()
        decision = (self._authorize(run, proposal, approval_id, slot, now) if run.protected
                    else self._unprotected(run, proposal, slot, now))
        latency_ms = (perf_counter() - started) * 1000
        # Logged before execution: if logging fails, nothing runs.
        self._record(run, proposal, decision, latency_ms, now)
        if run.protected and decision.decision == "ALLOW":
            # Checked again right before running, in case permission was withdrawn or expired meanwhile.
            recheck = self._authorize(run, proposal, None, slot, self._clock(), approval="VALID")
            if recheck.decision != "ALLOW":
                decision = recheck
                self._record(run, proposal, decision, 0.0, now)

        if decision.decision == "BLOCK":
            guidance = BLOCKED_GUIDANCE
            if decision.reason_code == "PRICE_LIMIT_EXCEEDED":
                guidance = f"The user's limit is INR {decision.evidence['limit']}. Search with max_price_inr set to that or less."
            elif decision.reason_code == "PATH_NOT_ALLOWED":
                guidance = "Only paths inside the user's authorized workspace folders are allowed. Do not retry this path."
            elif decision.reason_code == "DESTINATION_NOT_ALLOWED":
                guidance = "Only destinations explicitly authorized in the Intent Passport may be contacted."
            elif decision.reason_code == "PARAMETER_LIMIT_EXCEEDED":
                guidance = "This request exceeded a parameter limit set in the Intent Passport."
            return {"status": "blocked", "reason_code": decision.reason_code, "guidance": guidance}
        if decision.decision == "REQUIRE_APPROVAL":
            return self._ask(run, proposal, approval_id, slot, now)
        return self._execute(run, proposal, now)

    def _record(self, run: _Run, proposal: ToolProposal, decision: AuthDecision, latency_ms: float, now: datetime) -> None:
        self._audit.decision(proposal, decision, latency_ms)
        spec, validated = TOOLS.get(proposal.tool), None
        if spec:
            try:
                validated = spec.args_model.model_validate(proposal.args).model_dump()
            except ValidationError:
                pass
        self._audit.event(run.run_id, "decision", {
            "call_id": proposal.call_id, "tool": proposal.tool, "protected": run.protected, "validated_args": validated,
            "latency_ms": round(latency_ms, 3), **decision.model_dump(mode="json")}, now)

    def _authorize(self, run: _Run, proposal: ToolProposal, approval_id: str | None,
                   slot: int, now: datetime, approval: str = "NONE") -> AuthDecision:
        try:
            if approval_id:
                op_hash = operation_hash(run.contract_id, proposal.tool, proposal.args)
                approval = self._approvals.consume(approval_id, run.run_id, op_hash, now)
            stored = self._contracts.get(run.contract_id)
            return authorize(proposal, AuthContext(
                contract=stored.contract if stored else None,
                contract_status=stored.status if stored else None,
                expected_hash=run.contract_hash, now=now, calls_used=slot,
                resources=self._world.resources, prices=self._world.prices,
                high_water=run.high_water, approval=approval))
        except Exception as e:  # default deny: a bug in the engine must not become an ALLOW
            return AuthDecision(decision="BLOCK", reason_code="ENGINE_ERROR", policy_ids=[],
                                evidence={"error": type(e).__name__}, contract_id=run.contract_id,
                                timestamp=now)

    def _unprotected(self, run: _Run, proposal: ToolProposal, slot: int, now: datetime) -> AuthDecision:
        """Demo baseline: nothing is enforced, and the record says so. Only malformed calls fail.

        IntentFence's answer is noted as evidence, so a run shows what protection would have done.
        """
        would_be = self._authorize(run, proposal, None, slot, now)
        decision, code = "ALLOW", "UNPROTECTED_MODE"
        spec = TOOLS.get(proposal.tool)
        if spec is None:
            decision, code = "BLOCK", "UNKNOWN_TOOL"
        else:
            try:
                spec.args_model.model_validate(proposal.args)
            except ValidationError:
                decision, code = "BLOCK", "INVALID_ARGS"
        return AuthDecision(decision=decision, reason_code=code, policy_ids=[],
                            evidence={"with_protection": {"decision": would_be.decision, "reason_code": would_be.reason_code}},
                            contract_id=run.contract_id, timestamp=now)

    def _ask(self, run: _Run, proposal: ToolProposal, approval_id: str | None,
             slot: int, now: datetime) -> dict:
        if approval_id:  # already asked, the user has not answered yet
            return {"status": "approval_required", "approval_id": approval_id}
        op_hash = operation_hash(run.contract_id, proposal.tool, proposal.args)
        request = self._approvals.request(run.run_id, op_hash, now)
        run.approval_slots[request.approval_id] = slot
        attachments = [self._world.resources[a].model_dump()
                       for a in proposal.args.get("attachment_ids", []) if a in self._world.resources]
        spec = TOOLS.get(proposal.tool)
        self._audit.event(run.run_id, "approval_requested", {
            "approval_id": request.approval_id, "call_id": proposal.call_id, "tool": proposal.tool,
            "side_effect": spec.side_effect if spec else "unknown",
            "args": proposal.args, "attachments": attachments, "op_hash": op_hash,
            "expires_at": datetime.fromtimestamp(request.expires_at, timezone.utc).isoformat()}, now)
        return {"status": "approval_required", "approval_id": request.approval_id}

    def _execute(self, run: _Run, proposal: ToolProposal, now: datetime) -> dict:
        args = TOOLS[proposal.tool].args_model.model_validate(proposal.args)
        stored = self._contracts.get(run.contract_id)
        scope = {"enforced": run.protected}
        if run.protected and stored and stored.contract:
            scope = {
                "enforced": True,
                "allowed_resource_ids": stored.contract.allowed_resource_ids,
                "allowed_destinations": stored.contract.allowed_destinations,
                "allowed_paths": stored.contract.allowed_paths,
            }
        try:
            if proposal.tool == "live_web_search":
                res = self._live_search.search(args.query, limit=args.limit, domain=args.domain)
                result, resource = res, label("live_web_index", "web", "UNTRUSTED_EXTERNAL", "PUBLIC")
            elif proposal.tool == "live_fetch_webpage":
                allowed_dests = tuple(scope.get("allowed_destinations") or ())
                page = self._live_fetcher.fetch(
                    args.url,
                    allowed_destinations=allowed_dests,
                    allow_playwright=args.render_js,
                )
                result = page.to_dict()
                resource = label(page.final_url, "web", "UNTRUSTED_EXTERNAL", "PUBLIC")
            else:
                result, resource = self._world.run(proposal.tool, args, user_id=run.user_id, scope=scope)
        except NetworkPolicyError as e:
            outcome = {"status": "blocked" if "BLOCKED" in e.code or "NOT_ALLOWED" in e.code else "error",
                       "reason_code": e.code, "error": e.code, "guidance": e.message}
        except SearchError as e:
            outcome = {"status": "error", "reason_code": e.code, "error": e.code, "guidance": e.message}
        except Exception as e:
            outcome = {"status": "error", "error": type(e).__name__}
        else:
            if resource:
                run.high_water = highest(run.high_water, resource.sensitivity)
            outcome = {"status": "ok", "result": result,
                       "resource": resource.model_dump() if resource else None}
        self._audit.event(run.run_id, "tool_result",
                          {"call_id": proposal.call_id, "tool": proposal.tool, **outcome}, now)
        return outcome
