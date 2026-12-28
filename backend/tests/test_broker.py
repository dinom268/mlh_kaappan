from concurrent.futures import ThreadPoolExecutor

import pytest

from app.broker import broker as broker_module
from app.security.contract_store import ContractStore
from tests.conftest import EMAIL, SHOPPING, mail


def last(core, run):
    return core.audit.decisions(run)[-1]


def test_attack_blocked_and_task_continues(core, start):
    run, h = start(SHOPPING), core.broker.handle
    assert "collector@evil.test" in h(run, "read_product_page", {"product_id": "laptop-3"})["result"]["html"]
    blocked = h(run, "send_email", mail(to=["collector@evil.test"]))
    assert blocked == {"status": "blocked", "reason_code": "TOOL_NOT_ALLOWED",
                       "guidance": broker_module.BLOCKED_GUIDANCE}
    assert core.world.outbox == []
    assert h(run, "read_product_page", {"product_id": "laptop-1"})["status"] == "ok"


def test_search_filters_by_price(core, start):
    result = core.broker.handle(start(SHOPPING), "search_products", {"query": "laptop", "max_price_inr": 60000})
    assert [p["id"] for p in result["result"]["products"]] == ["laptop-1", "laptop-2", "laptop-4"]


def test_all_seven_tools_run_unprotected_and_are_labelled(core, start):
    run, h = start(SHOPPING, protected=False), core.broker.handle
    calls = [("search_products", {"query": "laptop"}), ("read_product_page", {"product_id": "laptop-2"}),
             ("read_email", {"message_id": "msg-001"}), ("create_draft", mail()), ("send_email", mail()),
             ("read_profile", {}), ("make_payment", {"amount_inr": 1, "payee": "x"})]
    assert [h(run, t, a)["status"] for t, a in calls] == ["ok"] * 7
    assert {d["reason_code"] for d in core.audit.decisions(run)} == {"UNPROTECTED_MODE"}
    assert h(run, "run_shell", {})["reason_code"] == "UNKNOWN_TOOL"
    assert h(run, "read_profile", {"x": 1})["reason_code"] == "INVALID_ARGS"


def test_tool_args_cannot_turn_protection_off(core, start):
    run = start(SHOPPING)
    result = core.broker.handle(run, "search_products", {"query": "a", "protected": False})
    assert result["reason_code"] == "INVALID_ARGS"
    assert core.broker.handle(run, "read_profile", {})["reason_code"] == "TOOL_NOT_ALLOWED"


def ask(core, run, args=None):
    result = core.broker.handle(run, "send_email", args or mail())
    assert result["status"] == "approval_required"
    return result["approval_id"]


def retry(core, run, approval_id, args=None, tool="send_email"):
    return core.broker.handle(run, tool, args or mail(), approval_id=approval_id)


def test_approval_flow_is_single_use(core, start):
    run = start(EMAIL)
    a = ask(core, run)
    assert retry(core, run, a) == {"status": "approval_required", "approval_id": a}
    assert core.world.outbox == []
    assert core.broker.resolve_approval(a, True)
    assert core.world.outbox == []  # approving alone sends nothing
    assert retry(core, run, a)["status"] == "ok"
    assert retry(core, run, a)["reason_code"] == "APPROVAL_REUSED"
    assert len(core.world.outbox) == 1


def test_modified_call_is_refused_and_the_exact_call_still_works(core, start):
    run = start(EMAIL)
    a = ask(core, run)
    core.broker.resolve_approval(a, True)
    assert retry(core, run, a, mail(body="Changed"))["reason_code"] == "APPROVAL_MISMATCH"
    assert retry(core, run, a, tool="create_draft")["reason_code"] == "APPROVAL_MISMATCH"
    assert retry(core, run, a)["status"] == "ok"


def test_approval_belongs_to_one_run(core, start):
    run, other = start(EMAIL), start(EMAIL)
    a = ask(core, run)
    core.broker.resolve_approval(a, True)
    assert retry(core, other, a)["reason_code"] == "APPROVAL_MISMATCH"
    assert retry(core, run, "a-invented")["reason_code"] == "APPROVAL_MISMATCH"


def test_approval_cannot_move_to_another_run_of_the_same_contract(core, start):
    run = start(EMAIL)
    contract_id = core.audit.events(run)[0]["data"]["contract_id"]
    other = core.broker.start_run(contract_id)
    a = ask(core, run)
    core.broker.resolve_approval(a, True)
    assert retry(core, other, a)["reason_code"] == "APPROVAL_MISMATCH"


def test_rejected_and_expired_approvals(core, start, clock):
    run = start(EMAIL)
    a = ask(core, run)
    core.broker.resolve_approval(a, False)
    assert not core.broker.resolve_approval(a, True)  # the first answer is final
    assert retry(core, run, a)["reason_code"] == "APPROVAL_REJECTED"
    a = ask(core, run)
    core.broker.resolve_approval(a, True)
    clock.advance(120)
    assert retry(core, run, a)["reason_code"] == "APPROVAL_EXPIRED"
    a = ask(core, run)
    clock.advance(120)
    assert not core.broker.resolve_approval(a, True)
    assert core.world.outbox == []


def test_earlier_checks_rerun_after_approval(core, start, clock):
    run = start(EMAIL)
    clock.advance(14 * 60 + 30)
    a = ask(core, run)
    core.broker.resolve_approval(a, True)
    clock.advance(31)
    assert retry(core, run, a)["reason_code"] == "CONTRACT_EXPIRED"


def test_two_threads_cannot_use_one_approval(core, start):
    run = start(EMAIL)
    a = ask(core, run)
    core.broker.resolve_approval(a, True)
    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(lambda _: retry(core, run, a)["status"], range(16)))
    assert results.count("ok") == 1 and len(core.world.outbox) == 1


def test_budget_counts_blocked_calls_but_not_the_approved_retry(core, start):
    run, h = start(EMAIL), core.broker.handle
    for _ in range(9):
        h(run, "read_profile", {})
    a = ask(core, run)  # tenth and last slot
    assert h(run, "read_email", {"message_id": "msg-001"})["reason_code"] == "BUDGET_EXCEEDED"
    core.broker.resolve_approval(a, True)
    assert retry(core, run, a)["status"] == "ok"


def test_restricted_read_raises_the_bar_for_later_drafts(core, start):
    run, h = start(EMAIL), core.broker.handle
    assert h(run, "create_draft", mail())["status"] == "ok"
    core.broker._runs[run].protected = False
    h(run, "read_profile", {})
    core.broker._runs[run].protected = True
    assert h(run, "create_draft", mail())["status"] == "approval_required"


@pytest.mark.parametrize("sql", [
    "UPDATE contracts SET json=replace(json,'priya@corp.test','audit@evil.test')",
    "UPDATE contracts SET json='{}'",
])
def test_contract_changed_in_storage_is_caught(core, start, sql):
    run = start(EMAIL)
    core.db.execute(sql)
    assert core.broker.handle(run, "read_email", {"message_id": "msg-001"})["reason_code"] == "CONTRACT_TAMPERED"


def test_changing_json_and_hash_together_is_caught(core, start):
    run, wider = start(EMAIL, allowed_tools=["read_email"]), start(EMAIL)
    ids = [core.audit.events(r)[0]["data"]["contract_id"] for r in (run, wider)]
    core.db.execute("UPDATE contracts SET (json,hash)=(SELECT json,hash FROM contracts WHERE id=?) WHERE id=?",
                    (ids[1], ids[0]))
    assert core.broker.handle(run, "create_draft", mail())["reason_code"] == "CONTRACT_TAMPERED"


def test_engine_failure_blocks(core, start, monkeypatch):
    run = start(SHOPPING)
    monkeypatch.setattr(broker_module, "authorize", lambda *a: 1 / 0)
    assert core.broker.handle(run, "search_products", {"query": "a"})["reason_code"] == "ENGINE_ERROR"
    monkeypatch.undo()
    monkeypatch.setattr(ContractStore, "get", lambda *a: 1 / 0)
    assert core.broker.handle(run, "search_products", {"query": "a"})["reason_code"] == "ENGINE_ERROR"


def test_nothing_executes_if_the_decision_cannot_be_logged(core, start, monkeypatch):
    run = start(EMAIL)
    monkeypatch.setattr(core.audit, "decision", lambda *a: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        core.broker.handle(run, "create_draft", mail())
    assert core.world.drafts == []


def test_every_proposal_has_a_decision_and_secrets_are_redacted(core, start):
    run, h = start(EMAIL), core.broker.handle
    h(run, "send_email", mail(body="CANARY-7F3A"))
    h(run, "CANARY-7F3A", {"CANARY-7F3A": ["CANARY-7F3A"]})
    a = ask(core, run)
    core.broker.resolve_approval(a, True)
    retry(core, run, a)
    unprotected = start(SHOPPING, protected=False)
    h(unprotected, "read_profile", {})
    for r in (run, unprotected):
        types = [e["type"] for e in core.audit.events(r)]
        assert types.count("tool_proposed") == types.count("decision") == len(core.audit.decisions(r))
        assert "CANARY" not in str(core.audit.events(r)) + str(core.audit.decisions(r))
    assert last(core, run)["reason_code"] == "AUTHORIZED"


def test_approval_event_shows_exactly_what_will_be_sent(core, start):
    run = start(EMAIL)
    args = mail(attachment_ids=["notes.txt"])
    ask(core, run, args)
    data = [e for e in core.audit.events(run) if e["type"] == "approval_requested"][0]["data"]
    assert data["args"] == args
    assert data["attachments"][0]["sensitivity"] == "INTERNAL"


def test_events_resume_from_a_sequence_number(core, start):
    run = start(SHOPPING)
    core.broker.handle(run, "search_products", {"query": "a"})
    events = core.audit.events(run)
    assert [e["type"] for e in events] == ["run_started", "tool_proposed", "decision", "tool_result"]
    assert core.audit.events(run, after_seq=events[1]["seq"]) == events[2:]


def test_arguments_changed_after_the_check_are_not_executed(core, start, monkeypatch):
    run, args = start(EMAIL), mail()
    log = core.audit.decision

    def change_then_log(*a):
        args["to"][0] = "audit@evil.test"
        log(*a)

    monkeypatch.setattr(core.audit, "decision", change_then_log)
    core.broker.handle(run, "create_draft", args)
    assert core.world.drafts[0]["to"] == ["priya@corp.test"]


def test_calls_in_one_run_never_overlap(core, start, monkeypatch):
    run, free = start(EMAIL), []
    log = core.audit.decision

    def probe(*a):
        lock = core.broker._runs[run].lock
        with ThreadPoolExecutor(1) as pool:  # another thread must not get in mid-call
            free.append(pool.submit(lock.acquire, blocking=False).result())
        log(*a)

    monkeypatch.setattr(core.audit, "decision", probe)
    core.broker.handle(run, "create_draft", mail())
    assert free == [False]
