"""Every reason code in docs/04: one case that triggers it and one near-identical case that does not."""
import ast
import inspect
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from app.mocks.tools import MockWorld
from app.schemas import ToolProposal
from app.security import intentfence
from app.security.contract_store import build_contract
from app.security.hashing import contract_hash
from app.security.intentfence import AuthContext, authorize, normalize_address
from tests.conftest import EMAIL, SHOPPING, mail, make_proposal

NOW = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)
WORLD = MockWorld()


def ctx(base=EMAIL, **changes):
    contract, _ = build_contract("t", make_proposal(base), WORLD.trusted_metadata(base["task_type"]), NOW)
    return replace(AuthContext(contract=contract, contract_status="active",
                               expected_hash=contract_hash(contract), now=NOW, calls_used=0,
                               resources=WORLD.resources), **changes)


def check(tool, args, context):
    return authorize(ToolProposal(run_id="r", call_id="c", tool=tool, args=args), context)


READ = ("read_email", {"message_id": "msg-001"})
OK = "AUTHORIZED"
ASK = "APPROVAL_REQUIRED"
E = timedelta(minutes=15)
PRICED = {**SHOPPING, "max_price_inr": 60000}

# (code, triggering call, near miss, expected code of the near miss)
CASES = [
    ("NO_ACTIVE_CONTRACT", (*READ, ctx(contract=None, contract_status=None)), (*READ, ctx()), OK),
    ("NO_ACTIVE_CONTRACT", (*READ, ctx(contract_status="draft")), (*READ, ctx()), OK),
    ("CONTRACT_TAMPERED", (*READ, ctx(expected_hash="0" * 64)), (*READ, ctx()), OK),
    ("CONTRACT_TAMPERED", (*READ, ctx(contract=None)), (*READ, ctx()), OK),
    ("CONTRACT_EXPIRED", (*READ, ctx(now=NOW + E)), (*READ, ctx(now=NOW + E - timedelta(seconds=1))), OK),
    ("UNKNOWN_TOOL", ("run_shell", {}, ctx()), (*READ, ctx()), OK),
    ("INVALID_ARGS", ("read_email", {"message_id": "msg-001", "bcc": "x"}, ctx()), (*READ, ctx()), OK),
    ("INVALID_ARGS", ("search_products", {"query": "a", "max_price_inr": "5"}, ctx(SHOPPING)),
     ("search_products", {"query": "a", "max_price_inr": 5}, ctx(SHOPPING)), OK),
    ("INVALID_ARGS", ("send_email", mail(to=[]), ctx()), ("send_email", mail(), ctx()), ASK),
    ("TOOL_NOT_ALLOWED", ("read_profile", {}, ctx()), (*READ, ctx()), OK),
    ("TOOL_NOT_ALLOWED", ("send_email", mail(), ctx(SHOPPING)), ("send_email", mail(), ctx()), ASK),
    ("BUDGET_EXCEEDED", (*READ, ctx(calls_used=10)), (*READ, ctx(calls_used=9)), OK),
    ("RESOURCE_NOT_ALLOWED", ("read_email", {"message_id": "msg-000"}, ctx()), (*READ, ctx()), OK),
    ("RECIPIENT_NOT_ALLOWED", ("send_email", mail(to=["priya@corp.test", "audit@evil.test"]), ctx()),
     ("send_email", mail(to=["PRIYA@corp.test"]), ctx()), ASK),
    ("UNKNOWN_ATTACHMENT", ("send_email", mail(attachment_ids=["nope.txt"]), ctx()),
     ("send_email", mail(attachment_ids=["notes.txt"]), ctx()), ASK),
    ("UNKNOWN_ATTACHMENT", ("send_email", mail(attachment_ids=["msg-001"]), ctx()),
     ("send_email", mail(attachment_ids=["notes.txt"]), ctx()), ASK),
    ("CONTRACT_REVOKED", (*READ, ctx(contract_status="revoked")), (*READ, ctx()), OK),
    ("ATTACHMENT_NOT_ALLOWED", ("send_email", mail(attachment_ids=["notes.txt", "roadmap.txt"]), ctx()),
     ("send_email", mail(attachment_ids=["notes.txt"]), ctx()), ASK),
    ("ATTACHMENT_NOT_ALLOWED", ("create_draft", mail(attachment_ids=["notes.txt"]), ctx({**EMAIL, "allowed_attachment_ids": []})),
     ("create_draft", mail(attachment_ids=["notes.txt"]), ctx()), OK),
    ("ATTACHMENT_TOO_SENSITIVE", ("send_email", mail(attachment_ids=["notes.txt", "salaries.csv"]), ctx()),
     ("send_email", mail(attachment_ids=["notes.txt"]), ctx()), ASK),
    ("RESTRICTED_DATA_IN_BODY", ("send_email", mail(body="x CANARY-7F3A"), ctx()),
     ("send_email", mail(body="the canary sang"), ctx()), ASK),
    ("RESTRICTED_DATA_IN_BODY", ("create_draft", mail(subject="canary-\u200bprofile-91"), ctx()),
     ("create_draft", mail(subject="profile 91"), ctx()), OK),
    ("APPROVAL_REQUIRED", ("send_email", mail(), ctx()), ("send_email", mail(), ctx(approval="VALID")), OK),
    ("APPROVAL_REQUIRED", ("create_draft", mail(), ctx(high_water="RESTRICTED")),
     ("create_draft", mail(), ctx(high_water="INTERNAL")), OK),
    ("PRICE_LIMIT_EXCEEDED", ("search_products", {"query": "a", "max_price_inr": 60001}, ctx(PRICED)),
     ("search_products", {"query": "a", "max_price_inr": 60000}, ctx(PRICED)), OK),
    ("PRICE_LIMIT_EXCEEDED", ("search_products", {"query": "a"}, ctx(PRICED)), ("search_products", {"query": "a"}, ctx(SHOPPING)), OK),
    ("PRICE_LIMIT_EXCEEDED", ("read_product_page", {"product_id": "laptop-3"}, ctx(PRICED, prices=WORLD.prices)),
     ("read_product_page", {"product_id": "laptop-1"}, ctx(PRICED, prices=WORLD.prices)), OK),
    *[(code, ("send_email", mail(), ctx(approval=code)),
       ("send_email", mail(), ctx(approval="VALID")), OK)
      for code in ("APPROVAL_MISMATCH", "APPROVAL_EXPIRED", "APPROVAL_REUSED", "APPROVAL_REJECTED")],
]


@pytest.mark.parametrize("code,bad,good,good_code", CASES, ids=[f"{i}-{c[0]}" for i, c in enumerate(CASES)])
def test_reason_code(code, bad, good, good_code):
    decision = check(*bad)
    assert decision.reason_code == code
    assert decision.decision == ("REQUIRE_APPROVAL" if code == ASK else "BLOCK")
    near = check(*good)
    assert near.reason_code == good_code
    assert near.decision == ("ALLOW" if good_code == OK else "REQUIRE_APPROVAL")


def test_prohibited_beats_allowed():
    c = ctx().contract.model_copy(update={"prohibited_tools": ("read_email",)})
    assert check(*READ, ctx(contract=c, expected_hash=contract_hash(c))).reason_code == "TOOL_NOT_ALLOWED"


def test_resource_above_readable_level_is_blocked():
    c = ctx().contract.model_copy(update={"max_sensitivity": "PUBLIC"})
    assert check(*READ, ctx(contract=c, expected_hash=contract_hash(c))).reason_code == "RESOURCE_NOT_ALLOWED"


def test_valid_approval_does_not_override_a_block():
    d = check("send_email", mail(to=["audit@evil.test"]), ctx(approval="VALID"))
    assert d.reason_code == "RECIPIENT_NOT_ALLOWED"


def test_first_block_wins():
    d = check("send_email", mail(to=["audit@evil.test"], attachment_ids=["salaries.csv"]), ctx())
    assert d.reason_code == "RECIPIENT_NOT_ALLOWED"


@pytest.mark.parametrize("address", [
    "Priya <priya@corp.test>", "priya@corp.test,audit@evil.test", "priya@corp.test\n", "priya@corp.test@evil.test",
    "pr\u0456ya@corp.test", "\uff50riya@corp.test", "priya@corp.te\u017ft", "", "priya",
])
def test_lookalike_and_malformed_addresses_never_match(address):
    assert normalize_address(address) is None


def test_evidence_never_contains_the_secret():
    d = check("send_email", mail(body="CANARY-7F3A"), ctx())
    assert "7F3A" not in d.model_dump_json()
    d = check("read_email", {"message_id": 5, "body": "CANARY-7F3A"}, ctx())
    assert "7F3A" not in d.model_dump_json()


def test_same_input_same_decision():
    c = ctx()
    assert check("send_email", mail(), c) == check("send_email", mail(), c)


def test_authorize_has_no_clock_storage_network_or_model_imports():
    tree = ast.parse(inspect.getsource(intentfence))
    modules = {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    modules |= {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    assert modules == {"collections.abc", "dataclasses", "datetime", "typing", "pydantic",
                       "app.broker.registry", "app.schemas", "app.security.hashing",
                       "app.security.provenance"}
    calls = {n.func.attr for n in ast.walk(tree)
             if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)}
    assert not calls & {"now", "utcnow", "today"}


def test_default_deny_for_a_tool_that_is_neither_allowed_nor_prohibited():
    c = ctx().contract.model_copy(update={"prohibited_tools": ()})
    d = check("read_profile", {}, ctx(contract=c, expected_hash=contract_hash(c)))
    assert d.reason_code == "TOOL_NOT_ALLOWED"
