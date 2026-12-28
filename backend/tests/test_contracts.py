import pytest

from app.broker.registry import TOOLS
from app.security.contract_store import ContractError
from tests.conftest import EMAIL, SHOPPING, make_proposal


def test_proposal_cannot_exceed_ceiling_or_metadata(core):
    contract, warnings = core.propose("t", make_proposal(
        EMAIL, allowed_tools=list(TOOLS) + ["run_shell"],
        allowed_resource_ids=["msg-001", "msg-000", "salaries.csv"],
        allowed_recipients=["Priya@Corp.test", "audit@evil.test"]))
    assert contract.allowed_tools == ("read_email", "create_draft", "send_email")
    assert contract.allowed_resource_ids == ("msg-001",)
    assert contract.allowed_recipients == ("priya@corp.test",)
    assert {"read_profile", "make_payment"} <= set(contract.prohibited_tools)
    assert contract.approval_required == ("send_email",)
    assert len(warnings) == 23


def test_proposal_can_narrow(core):
    contract, warnings = core.propose("t", make_proposal(EMAIL, allowed_tools=["read_email"]))
    assert contract.allowed_tools == ("read_email",)
    assert "send_email" in contract.prohibited_tools
    assert warnings == []


@pytest.mark.parametrize("changes,code", [
    ({"needs_clarification": True, "clarification_question": "Which?"}, "NEEDS_CLARIFICATION"),
    ({"task_type": "unsupported"}, "UNSUPPORTED_TASK"),
    ({"allowed_tools": ["make_payment"]}, "NO_TOOLS_GRANTED"),
])
def test_no_contract_is_created(core, changes, code):
    with pytest.raises(ContractError) as e:
        core.propose("t", make_proposal(SHOPPING, **changes))
    assert e.value.code == code
    assert core.db.query("SELECT * FROM contracts") == []


def test_draft_cannot_run(core):
    contract, _ = core.propose("t", make_proposal(SHOPPING))
    with pytest.raises(ContractError, match="Confirm"):
        core.broker.start_run(contract.contract_id)


def test_draft_changed_before_confirmation_is_refused(core):
    contract, _ = core.propose("t", make_proposal(SHOPPING))
    core.db.execute("UPDATE contracts SET json=replace(json,'laptop-1','laptop-2')")
    with pytest.raises(ContractError) as e:
        core.contracts.activate(contract.contract_id, core.clock())
    assert e.value.code == "CONTRACT_TAMPERED"


def test_expired_or_already_confirmed_draft_is_refused(core, clock):
    contract, _ = core.propose("t", make_proposal(SHOPPING))
    core.contracts.activate(contract.contract_id, clock())
    with pytest.raises(ContractError) as e:
        core.contracts.activate(contract.contract_id, clock())
    assert e.value.code == "CONTRACT_NOT_DRAFT"
    contract, _ = core.propose("t", make_proposal(SHOPPING))
    clock.advance(15 * 60)
    with pytest.raises(ContractError) as e:
        core.contracts.activate(contract.contract_id, clock())
    assert e.value.code == "CONTRACT_EXPIRED"


def test_metadata_is_latest_project_email_only(core):
    meta = core.world.trusted_metadata("email_reply")
    assert (meta.resource_ids, meta.recipients) == (("msg-001",), ("priya@corp.test",))
