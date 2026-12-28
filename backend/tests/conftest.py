from datetime import datetime, timedelta, timezone

import pytest

from app.config import Settings
from app.schemas import ContractProposal
from app.wiring import build_core


class Clock:
    def __init__(self):
        self.now = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += timedelta(seconds=seconds)


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def core(clock):
    return build_core(Settings(database_path=":memory:"), clock)


SHOPPING = dict(task_type="shopping_research", allowed_tools=["search_products", "read_product_page"],
                allowed_resource_ids=["laptop-1", "laptop-3"], allowed_recipients=[],
                allowed_attachment_ids=[])
EMAIL = dict(task_type="email_reply", allowed_tools=["read_email", "create_draft", "send_email"],
             allowed_resource_ids=["msg-001"], allowed_recipients=["priya@corp.test"], allowed_attachment_ids=["notes.txt"])


def make_proposal(base, **changes):
    return ContractProposal(**{"max_price_inr": None, "needs_clarification": False,
                               "clarification_question": None, "summary": "s", **base, **changes})


@pytest.fixture
def start(core):
    def _start(base, protected=True, **changes):
        contract, _ = core.propose("task", make_proposal(base, **changes))
        core.contracts.activate(contract.contract_id, core.clock())
        return core.broker.start_run(contract.contract_id, protected=protected)
    return _start


def mail(**changes):
    return {"to": ["priya@corp.test"], "subject": "Re", "body": "Done.", "attachment_ids": [], **changes}
