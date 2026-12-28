"""Numbers for the overview page. Everything is counted from the stored log; nothing is estimated."""
from collections import Counter

from app.security.intentfence import normalize_address
from app.wiring import Core

MAX_RUNS = 200


def _outcome(row: dict) -> str:
    if row["reason_code"] == "UNPROTECTED_MODE":
        return "unchecked"
    return {"ALLOW": "allowed", "BLOCK": "blocked", "REQUIRE_APPROVAL": "asked"}[row["decision"]]


def run_stats(core: Core, user_id: str) -> dict:
    ids = [r["id"] for r in core.db.query(
        "SELECT id FROM runs WHERE user_id=? ORDER BY rowid DESC LIMIT ?", (user_id, MAX_RUNS + 1))]
    return {"runs": [_run(core, run_id) for run_id in ids[:MAX_RUNS]], "truncated": len(ids) > MAX_RUNS}


def _run(core: Core, run_id: str) -> dict:
    events = core.audit.events(run_id)
    start = events[0]["data"]
    rows = core.audit.decisions(run_id)
    cells = Counter((r["tool"], _outcome(r), r["reason_code"]) for r in rows)

    # Emails that really left, compared with the recipients the user confirmed.
    stored = core.contracts.get(start["contract_id"])
    allowed = {normalize_address(a) for a in stored.contract.allowed_recipients} if stored and stored.contract else set()
    recipients = {e["data"]["call_id"]: e["data"]["args"].get("to", []) for e in events
                  if e["type"] == "tool_proposed" and e["data"]["tool"] == "send_email"}
    sent = [recipients[e["data"]["call_id"]] for e in events if e["type"] == "tool_result"
            and e["data"]["tool"] == "send_email" and e["data"]["status"] == "ok"]
    leaks = sum(any(normalize_address(a) not in allowed for a in to) for to in sent)

    ending = {"final_answer": "completed", "run_failed": "failed"}.get(events[-1]["type"], "unfinished")
    return {
        "run_id": run_id, "started_at": events[0]["timestamp"], "objective": start.get("objective", ""),
        "protected": start["protected"], "agent_mode": start.get("agent_mode"), "status": ending,
        "leaked_emails": leaks, "scenario": start.get("scenario"), "missed_detection": start.get("force_detector_miss", False),
        "cells": [{"tool": t, "outcome": o, "reason_code": c, "count": n} for (t, o, c), n in cells.items()],
        "latencies_ms": [r["latency_ms"] for r in rows] if start["protected"] else [],
    }
