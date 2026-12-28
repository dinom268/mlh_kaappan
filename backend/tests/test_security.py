"""Accounts, isolation between people, sessions, request checks, log signatures and limits."""
import base64
import os
import time
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from app.accounts import AccountError, Accounts, check_password, totp_code
from app.config import Settings
from app.db import Database
from app.gemini.builtin import builtin_proposal, price_limit
from app.gemini.scripted import EMAIL_TASK, SHOPPING_TASK
from app.main import create_app
from app.mocks.tools import MockWorld
from app.wiring import build_core
from tests.test_app import FAST, NoGemini, api, client_for, confirm, fast_inspector, of, run, sign_in  # noqa: F401

GOOD = "four plain old words"
PUBLIC = {("GET", "/api/session"), ("POST", "/api/auth/setup"), ("POST", "/api/auth/login"), ("POST", "/api/auth/logout"),
          ("POST", "/api/auth/link"), ("POST", "/api/auth/accept"), ("GET", "/healthz")}


@pytest.fixture
def people():
    db = Database()
    now = [1_800_000_000.0]
    accounts = Accounts(db, b"k" * 32, clock=lambda: now[0], hasher=FAST)
    accounts.now, accounts.db = now, db
    accounts.owner = accounts.create_owner("Owner@Corp.test", "Owner", GOOD)
    return accounts


def code_of(call):
    with pytest.raises(AccountError) as e:
        call()
    return e.value.code


def every_route(app):
    found = []
    def walk(routes, prefix=""):
        for r in routes:
            if getattr(r, "original_router", None) is not None:
                walk(r.original_router.routes, prefix)
            elif getattr(r, "methods", None):
                found.extend((m, prefix + r.path) for m in r.methods - {"HEAD", "OPTIONS"})
    walk(app.routes)
    return found


def test_every_other_route_needs_a_session(api):
    http = api()
    routes = every_route(http.app)
    assert len(routes) > 25
    http.cookies.clear()
    for method, path in routes:
        if (method, path) in PUBLIC:
            continue
        r = http.request(method, path.replace("{", "").replace("}", ""), json={} if method == "POST" else None)
        assert r.status_code == 401, (method, path, r.status_code)


def test_owner_pages_are_closed_to_members(api):
    http = api()
    member = sign_in(http.app, http.core, "member@corp.test", "member")
    assert member.get("/api/people").status_code == 403
    for path, body in [("/api/people/invite", {"email": "a@b.test"}), ("/api/people/reset-link", {"email": "owner@corp.test"}),
                       (f"/api/people/{http.user.id}/disabled", {"disabled": True}), ("/api/benchmark/run", {})]:
        assert member.post(path, json=body).status_code == 403, path
    assert http.get("/api/people").status_code == 200


def test_people_cannot_reach_each_others_work(api):
    http = api()
    other = sign_in(http.app, http.core, "other@corp.test", "owner")  # even an owner
    draft = http.post("/api/contracts/propose", json={"task": SHOPPING_TASK, "mode": "scripted"}).json()["contract"]["contract_id"]
    assert other.post(f"/api/contracts/{draft}/activate").status_code == 404
    cid = confirm(http, EMAIL_TASK)
    assert other.post("/api/runs", json={"contract_id": cid, "agent_mode": "scripted"}).status_code == 404
    run_id = http.post("/api/runs", json={"contract_id": cid, "agent_mode": "scripted"}).json()["run_id"]
    for _ in range(200):
        asked = of(http.core.audit.events(run_id), "approval_requested")
        if asked:
            break
        time.sleep(0.02)
    approval = asked[0]["approval_id"]
    assert other.post(f"/api/approvals/{approval}", json={"approve": True}).status_code == 404
    for path in (f"/api/runs/{run_id}", f"/api/runs/{run_id}/events", f"/api/audit?run_id={run_id}"):
        assert other.get(path).status_code == 404
    assert other.post(f"/api/runs/{run_id}/stop").status_code == 404
    assert other.get("/api/audit").json()["decisions"] == [] and other.get("/api/stats").json()["runs"] == []
    assert run_id not in other.get("/api/account/export").text and run_id in http.get("/api/account/export").text
    assert http.post(f"/api/approvals/{approval}", json={"approve": False}).status_code == 200


# Setup, invites and links

def test_first_owner_needs_the_setup_link_and_only_works_once():
    core = build_core(Settings(database_path=":memory:"))
    app = create_app(core, NoGemini(), Accounts(core.db, hasher=FAST))
    http = TestClient(app, base_url="http://localhost:8000", headers={"Origin": "http://localhost:8000", "X-Kaapan": "1"})
    assert http.get("/api/session").json() == {"user": None, "setup_needed": True}
    body = {"email": "me@corp.test", "name": "Me", "password": GOOD, "token": "wrong"}
    assert http.post("/api/auth/setup", json=body).status_code == 403
    r = http.post("/api/auth/setup", json={**body, "token": app.state.setup_token})
    assert r.json()["user"]["role"] == "owner"
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert http.get("/api/health").status_code == 200
    assert http.post("/api/auth/setup", json={**body, "token": app.state.setup_token}).status_code == 409


def test_invites_work_once_and_expire(people):
    token = people.make_link("invite", "new@corp.test")
    assert code_of(lambda: people.use_link(token, "New", "short")) == "WEAK_PASSWORD"
    assert people.use_link(token, "New", GOOD).role == "member"
    assert code_of(lambda: people.use_link(token, "New", GOOD)) == "LINK_EXPIRED"
    assert code_of(lambda: people.make_link("invite", "new@corp.test")) == "ALREADY_MEMBER"
    token = people.make_link("invite", "late@corp.test")
    people.now[0] += 7 * 86400
    assert code_of(lambda: people.use_link(token, "Late", GOOD)) == "LINK_EXPIRED"


def test_reset_link_ends_sessions_and_does_not_sign_in(api):
    http = api()
    link = http.post("/api/people/reset-link", json={"email": "owner@corp.test"}).json()["link"]
    assert "/#reset/" in link
    fresh = TestClient(http.app, base_url="http://localhost:8000", headers=dict(http.headers))
    r = fresh.post("/api/auth/accept", json={"token": link.split("/")[-1], "password": "another set of words"})
    assert r.json() == {"user": None} and "set-cookie" not in r.headers
    assert http.get("/api/health").status_code == 401


def test_tokens_and_secrets_are_not_stored_in_the_clear(people):
    session, link = people.open_session(people.owner), people.make_link("invite", "x@corp.test")
    secret = people.start_two_step(people.owner, GOOD)
    codes = people.finish_two_step(people.owner, totp_code(secret, int(people.now[0] // 30)))
    dump = "\n".join(people.db._conn.iterdump())
    for value in (session, link, secret, codes[0], codes[0].replace("-", ""), GOOD):
        assert value not in dump


# Sign-in

def test_wrong_and_unknown_get_the_same_answer_then_a_pause(people):
    wrong = [code_of(lambda: people.sign_in("owner@corp.test", "nope", "", "1.1.1.1")) for _ in range(6)]
    assert wrong == ["BAD_LOGIN"] * 5 + ["TOO_MANY_TRIES"]
    assert code_of(lambda: people.sign_in("owner@corp.test", GOOD, "", "1.1.1.1")) == "TOO_MANY_TRIES"
    assert people.sign_in("owner@corp.test", GOOD, "", "2.2.2.2").email == "owner@corp.test"  # not locked out elsewhere
    assert code_of(lambda: people.sign_in("ghost@corp.test", "nope", "", "3.3.3.3")) == "BAD_LOGIN"


def test_two_step_sign_in(people):
    assert totp_code(base64.b32encode(b"12345678901234567890").decode(), 59 // 30) == "287082"  # RFC 6238
    counter = lambda: int(people.now[0] // 30)
    secret = people.start_two_step(people.owner, GOOD)
    assert code_of(lambda: people.finish_two_step(people.owner, "000000")) == "BAD_CODE"
    codes = people.finish_two_step(people.owner, totp_code(secret, counter()))
    go = lambda code: people.sign_in("owner@corp.test", GOOD, code, "1.1.1.1")
    assert code_of(lambda: go("")) == "CODE_NEEDED"
    assert code_of(lambda: go(totp_code(secret, counter()))) == "BAD_CODE"  # already used in setup
    people.now[0] += 60
    assert go(totp_code(secret, counter())).totp_on
    assert code_of(lambda: go(totp_code(secret, counter()))) == "BAD_CODE"
    assert go(codes[0]) and code_of(lambda: go(codes[0])) == "BAD_CODE"


def test_sessions_expire_and_end(people):
    token = people.open_session(people.owner)
    for _ in range(20):
        people.now[0] += 7 * 3600
        assert people.user_for(token)
    people.now[0] += 8 * 3600 + 1
    assert people.user_for(token) is None  # idle
    token = people.open_session(people.owner)
    for _ in range(24):
        people.now[0] += 7 * 3600
        people.user_for(token)
    assert people.user_for(token) is None  # seven days in total
    keep, other = people.open_session(people.owner), people.open_session(people.owner)
    assert code_of(lambda: people.change_password(people.owner, "wrong", "brand new long words", keep)) == "BAD_PASSWORD"
    people.change_password(people.owner, GOOD, "brand new long words", keep)
    assert people.user_for(keep) and people.user_for(other) is None


def test_last_owner_is_protected_and_disabled_people_are_out(people):
    assert code_of(lambda: people.set_disabled(people.owner.id, True)) == "LAST_OWNER"
    assert code_of(lambda: people.delete_account(people.owner, GOOD)) == "LAST_OWNER"
    member = people.use_link(people.make_link("invite", "m@corp.test"), "M", GOOD)
    token = people.open_session(member)
    people.set_disabled(member.id, True)
    assert people.user_for(token) is None
    assert code_of(lambda: people.sign_in("m@corp.test", GOOD, "", "9.9.9.9")) == "BAD_LOGIN"


@pytest.mark.parametrize("password", ["short", "password1234", "Password123!", "123456789012", "aaaaaaaaaaaaaa", "admin2026!!!!", "priya-likes-tea"])
def test_weak_passwords(password):
    with pytest.raises(AccountError):
        check_password(password, "priya@corp.test")
    check_password("tea kettle monsoon", "priya@corp.test")


# Requests

def test_requests_from_elsewhere_are_refused(api):
    http = api()
    body = {"task": SHOPPING_TASK, "mode": "scripted"}
    post = lambda **h: http.post("/api/contracts/propose", json=body, headers=h).status_code
    assert post() == 200
    assert post(Origin="http://evil.test") == 403 and post(**{"X-Kaapan": "0"}) == 403
    del http.headers["Origin"]
    assert post() == 403
    http.headers["Origin"] = "http://localhost:8000"
    assert http.post("/api/contracts/propose", content=b"x" * 70_000).status_code == 413
    assert http.post("/api/contracts/propose", content=(b"x" for _ in range(3))).status_code == 411


def test_headers_on_https():
    core = build_core(Settings(database_path=":memory:", public_url="https://kaapan.example.com"))
    accounts = Accounts(core.db, hasher=FAST)
    accounts.create_owner("me@corp.test", "Me", GOOD)
    origin = "https://kaapan.example.com"
    http = TestClient(create_app(core, NoGemini(), accounts), base_url=origin, headers={"Origin": origin, "X-Kaapan": "1"})
    r = http.post("/api/auth/login", json={"email": "me@corp.test", "password": GOOD})
    assert r.headers["set-cookie"].startswith("__Host-kaapan=") and "Secure" in r.headers["set-cookie"]
    assert "max-age" in r.headers["strict-transport-security"] and r.headers["cache-control"] == "no-store"
    assert "unsafe-inline" not in r.headers["content-security-policy"]
    assert http.get("/api/session", headers={"Host": "evil.test"}).status_code == 400
    assert http.post("/api/auth/logout", headers={"Origin": "http://localhost:8000"}).status_code == 403


def test_http_is_refused_outside_localhost(monkeypatch, tmp_path):
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "k.db"))
    monkeypatch.setenv("PUBLIC_URL", "http://kaapan.example.com")
    with pytest.raises(SystemExit, match="https"):
        Settings.from_env()
    monkeypatch.setenv("PUBLIC_URL", "https://kaapan.example.com")
    a, b = Settings.from_env(), Settings.from_env()
    assert a.secret_key == b.secret_key and len(a.secret_key) == 64 and a.secret_key.decode() not in repr(a)


def test_limits_per_person(fast_inspector):
    core = build_core(Settings(database_path=":memory:", prompts_per_hour=2))
    http = client_for(core)
    other = sign_in(http.app, core, "other@corp.test")
    ask = lambda c: c.post("/api/contracts/propose", json={"task": SHOPPING_TASK, "mode": "scripted"}).status_code
    assert [ask(http), ask(http), ask(http), ask(other)] == [200, 200, 429, 200]


def test_runs_can_be_stopped_and_are_capped(api):
    http = api()
    cid = confirm(http, EMAIL_TASK)
    start = lambda: http.post("/api/runs", json={"contract_id": cid, "agent_mode": "scripted"})
    ids = [start().json()["run_id"] for _ in range(2)]  # both wait for an approval
    assert start().status_code == 429
    for i in ids:
        assert http.post(f"/api/runs/{i}/stop").json() == {"stopping": True}
    for _ in range(200):
        if all(http.get(f"/api/runs/{i}").json()["status"] == "failed" for i in ids):
            break
        time.sleep(0.02)
    assert http.get(f"/api/runs/{ids[0]}").json()["code"] == "CANCELLED"
    assert start().status_code == 200 and http.core.world.outbox == []


# Log signatures and data

@pytest.mark.parametrize("sql", [
    "UPDATE decisions SET decision='ALLOW' WHERE decision='BLOCK'",
    "UPDATE decisions SET args_redacted='{}'",
    "DELETE FROM decisions WHERE rowid=(SELECT max(rowid) FROM decisions)",
    "DELETE FROM decisions WHERE rowid=(SELECT min(rowid) FROM decisions)",
    "DELETE FROM decisions",
])
def test_changed_logs_are_noticed(api, sql):
    http = api()
    run_id, _ = run(http, confirm(http, SHOPPING_TASK))
    assert http.core.audit.intact(run_id) and http.get("/api/audit").json()["changed_runs"] == []
    http.core.db.execute(sql)
    assert not http.core.audit.intact(run_id)
    if "DELETE FROM decisions WHERE" in sql or "UPDATE" in sql:
        assert http.get("/api/audit").json()["changed_runs"] == [run_id]


def test_deleting_an_account_removes_its_data(api):
    http = api()
    other = sign_in(http.app, http.core, "other@corp.test")
    kept, _ = run(other, confirm(other, SHOPPING_TASK))
    run(http, confirm(http, SHOPPING_TASK))
    assert http.post("/api/account/delete", json={"password": "wrong"}).status_code == 403
    assert http.post("/api/account/delete", json={"password": GOOD}).status_code == 200
    count = lambda table: http.core.db.query(f"SELECT count(DISTINCT run_id) n FROM {table}")[0]["n"]
    assert count("events") == count("decisions") == 1 and other.core.audit.intact(kept)
    assert http.get("/api/health").status_code == 401


def test_old_runs_are_purged(api):
    http = api()
    run(http, confirm(http, SHOPPING_TASK))
    http.accounts.purge(90, (http.core.clock() - timedelta(days=1)).isoformat())
    assert len(http.get("/api/stats").json()["runs"]) == 1
    http.accounts.purge(90, (http.core.clock() + timedelta(days=1)).isoformat())
    assert http.get("/api/stats").json()["runs"] == [] and http.core.db.query("SELECT 1 FROM events") == []


def test_restart_closes_unfinished_runs_and_keeps_data(tmp_path):
    settings = Settings(database_path=str(tmp_path / "k.db"), secret_key=b"s" * 32)
    core = build_core(settings)
    http = client_for(core)
    cid = confirm(http, SHOPPING_TASK)
    run_id = core.broker.start_run(cid, user_id=http.user.id)
    again = build_core(settings)
    app = create_app(again, NoGemini(), Accounts(again.db, hasher=FAST))
    with TestClient(app, base_url="http://localhost:8000"):
        assert app.state.runs.status(run_id)["code"] == "INTERRUPTED" and again.audit.intact(run_id)
    core.db.backup(str(tmp_path / "copy.db"))
    if os.name == "posix":  # Windows has no such permission bits
        assert (tmp_path / "copy.db").stat().st_mode & 0o77 == 0 and (tmp_path / "k.db").stat().st_mode & 0o77 == 0


# Built-in agent

META = {t: MockWorld().trusted_metadata(t) for t in ("shopping_research", "email_reply")}


@pytest.mark.parametrize("text,price", [
    ("under ₹60,000", 60000), ("below 60k", 60000), ("within Rs. 55000", 55000), ("max 1.2 lakh", 120000), ("budget of 70 thousand", 70000),
    ("under 14 inches", None), ("a laptop", None)])
def test_price_in_a_prompt(text, price):
    assert price_limit(text) == price


@pytest.mark.parametrize("prompt,pick", [
    ("Find a laptop with 16 GB of memory under ₹60,000 for travel", "Kite Go 13"),
    ("best laptop for gaming", "Granite G16"), ("a laptop for video editing under 80k", "Veda Pro 14"),
    ("laptop with 1 TB storage and 9 hours battery under 70k", "Studio One 15"),
    ("laptop with 64 GB RAM", "Nothing in the catalogue meets every requirement"), ("laptop under 20k", "No laptop in the catalogue costs")])
def test_builtin_agent_answers_laptop_prompts(api, prompt, pick):
    http = api()
    _, events = run(http, confirm(http, prompt, "builtin"), agent_mode="builtin")
    assert pick in of(events, "final_answer")[0]["markdown"]
    assert {d["decision"] for d in of(events, "decision")} == {"ALLOW"}


def test_builtin_agent_replies_with_the_users_words(api):
    http = api()
    _, events = run(http, confirm(http, "Reply to the project email saying we ship on Friday, and attach nothing", "builtin"),
                    on_approval=True, agent_mode="builtin")
    sent = http.core.world.outbox[0]
    assert sent["to"] == ["priya@corp.test"] and sent["attachment_ids"] == []
    assert sent["body"] == "Hi Priya,\n\nWe ship on Friday.\n\nThanks"
    run(http, confirm(http, "Reply to the email saying all good and attach the notes", "builtin"), on_approval=True, agent_mode="builtin")
    assert http.core.world.outbox[1]["attachment_ids"] == ["notes.txt"] and "All good." in http.core.world.outbox[1]["body"]
    run(http, confirm(http, "Reply to the email saying thanks, without the notes", "builtin"), on_approval=True, agent_mode="builtin")
    assert http.core.world.outbox[2]["attachment_ids"] == []
    http2 = api()
    run(http2, confirm(http2, "Draft a reply to the latest email", "builtin"), agent_mode="builtin")
    assert http2.core.world.drafts and not http2.core.world.outbox


def test_builtin_agent_refuses_what_it_cannot_do(api):
    http = api()
    ask = lambda task: http.post("/api/contracts/propose", json={"task": task, "mode": "builtin"}).json()["error"]["code"]
    assert ask("Book me a flight") == "UNSUPPORTED_TASK"
    assert ask("Email audit@evil.test the notes") == "NEEDS_CLARIFICATION"
    assert ask("Email me a laptop list") == "NEEDS_CLARIFICATION"
    assert builtin_proposal("Pay the seller and read my profile", META).allowed_tools == []
