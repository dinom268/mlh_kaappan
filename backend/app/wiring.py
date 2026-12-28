"""Builds the core once. The API layer should call build_core() at startup."""
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from app.broker.broker import Broker, utc_now
from app.config import Settings
from app.db import Database
from app.mocks.tools import MockWorld
from app.schemas import ContractProposal, IntentContract
from app.security.approval import ApprovalStore
from app.security.audit import AuditLog
from app.security.contract_store import ContractStore, TrustedMetadata, build_contract
from app.web.fetcher import LiveWebFetcher
from app.web.netguard import NetworkPolicyError, normalize_public_url
from app.web.search import LiveSearchRouter

PROMPT_URL_RE = re.compile(r"https?://[^\s,;)>\]]+", re.I)


def extract_user_public_destinations(objective: str, extra: tuple[str, ...] = ()) -> tuple[str, ...]:
    """Extract normalized public URLs/hosts explicitly provided by the USER (never external content)."""
    found: list[str] = []
    for raw in (*PROMPT_URL_RE.findall(objective), *extra):
        cleaned = raw.strip().rstrip(".")
        if not cleaned:
            continue
        candidate = cleaned if "://" in cleaned else f"https://{cleaned}"
        try:
            norm_url, _, host, _, _ = normalize_public_url(candidate)
        except NetworkPolicyError:
            continue
        if host not in found:
            found.append(host)
        if "://" in cleaned and norm_url not in found:
            found.append(norm_url)
    return tuple(found)


@dataclass(frozen=True)
class Core:
    settings: Settings
    db: Database
    contracts: ContractStore
    audit: AuditLog
    world: MockWorld
    broker: Broker
    clock: Callable[[], datetime]
    live_search: LiveSearchRouter
    live_fetcher: LiveWebFetcher

    def propose(self, objective: str, proposal: ContractProposal, user_id: str = "",
                extra_destinations: tuple[str, ...] = ()) -> tuple[IntentContract, list[str]]:
        """Store a draft contract for the user to review."""
        user_dests = extract_user_public_destinations(objective, extra_destinations)
        if proposal.task_type in ("shopping_research", "email_reply") and not proposal.capabilities:
            metadata = self.world.trusted_metadata(proposal.task_type)
        elif proposal.task_type == "email_reply" and proposal.capabilities == ["email_workflow"]:
            metadata = self.world.trusted_metadata("email_reply")
        elif proposal.capabilities == ["live_web_research"]:
            # Strictly isolated Live Web metadata — ZERO synthetic .test fixtures!
            metadata = TrustedMetadata(destinations=user_dests)
        else:
            metadata = self.world.all_trusted_metadata(user_id=user_id, extra_destinations=user_dests)
        contract, warnings = build_contract(
            objective, proposal, metadata,
            self.clock(), self.settings.contract_ttl_minutes)
        self.contracts.save_draft(contract, user_id)
        return contract, warnings


def build_core(
    settings: Settings | None = None,
    clock: Callable[[], datetime] = utc_now,
    live_search: LiveSearchRouter | None = None,
    live_fetcher: LiveWebFetcher | None = None,
) -> Core:
    settings = settings or Settings.from_env()
    db = Database(settings.database_path)
    sandbox_root = Path(settings.database_path).parent / "workspace" if settings.database_path != ":memory:" else None
    contracts, audit, world = ContractStore(db), AuditLog(db, settings.secret_key), MockWorld(sandbox_root=sandbox_root)
    search_router = live_search or LiveSearchRouter()
    fetcher = live_fetcher or LiveWebFetcher()
    broker = Broker(contracts, ApprovalStore(db, settings.approval_ttl_seconds), audit, world, clock,
                    live_search=search_router, live_fetcher=fetcher)
    return Core(settings, db, contracts, audit, world, broker, clock, search_router, fetcher)
