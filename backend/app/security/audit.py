"""Decision log and run events. Known secrets are redacted before anything is stored.

Each decision carries an HMAC over its content and the previous decision's HMAC, and a finished run is
sealed with the count. Someone who can edit the database but lacks the server's key can't change, drop
or reorder a run's decisions unnoticed. ledger.py links the finished runs, so a missing run shows up too.
"""
import hashlib
import hmac
import json
import secrets
import uuid
from datetime import datetime

from app.db import Database
from app.schemas import AuthDecision, ToolProposal
from app.security.hashing import canonical_json, sha256_hex
from app.security.ledger import Ledger
from app.security.provenance import redact

SIGNED = ("id", "run_id", "contract_id", "tool", "args_redacted", "decision", "reason_code", "latency_ms", "created_at")


class AuditLog:
    def __init__(self, db: Database, key: bytes = b""):
        self._db = db
        key = key or secrets.token_bytes(32)
        self.ledger = Ledger(db, key)
        self._key = hmac.new(key, b"kaapan-audit", hashlib.sha256).digest()

    def _mac(self, *parts) -> str:
        return hmac.new(self._key, canonical_json(list(parts)).encode(), hashlib.sha256).hexdigest()

    def open_run(self, run_id: str, user_id: str, contract_id: str, now: datetime) -> None:
        self._db.execute("INSERT INTO runs VALUES (?,?,?,?,NULL)", (run_id, user_id, contract_id, now.isoformat()))

    def run_owner(self, run_id: str) -> str | None:
        rows = self._db.query("SELECT user_id FROM runs WHERE id=?", (run_id,))
        return rows[0]["user_id"] if rows else None

    def run_contract(self, run_id: str) -> str | None:
        rows = self._db.query("SELECT contract_id FROM runs WHERE id=?", (run_id,))
        return rows[0]["contract_id"] if rows else None

    def _macs(self, run_id: str) -> list[str]:
        return [r["mac"] for r in self._db.query("SELECT mac FROM decisions WHERE run_id=? ORDER BY rowid", (run_id,))]

    def seal_run(self, run_id: str) -> None:
        """Signs the finished run, events included, and adds it to the signed history."""
        seal = self._seal(run_id)
        self._db.execute("UPDATE runs SET seal=? WHERE id=?", (seal, run_id))
        self.ledger.append("run", run_id, seal)

    def _seal(self, run_id: str) -> str:
        macs = self._macs(run_id)
        events = [[r["seq"], r["type"], r["json"], r["created_at"]] for r in self._db.query(
            "SELECT * FROM events WHERE run_id=? ORDER BY seq", (run_id,))]
        return self._mac("seal-2", run_id, len(macs), macs[-1:], sha256_hex(canonical_json(events)))

    def verify_history(self) -> dict:
        """Checks every signature ever made: all runs, their events, and account events."""
        def content_of(kind: str, ref: str) -> str | None:
            if kind == "run":
                rows = self._db.query("SELECT 1 FROM runs WHERE id=?", (ref,))
                return (self._seal(ref) if self.intact(ref) else "changed") if rows else None
            rows = self._db.query("SELECT * FROM security_events WHERE id=?", (int(ref),))
            return canonical_json([rows[0][k] for k in ("id", "at", "type", "email", "ip")]) if rows else None
        return self.ledger.verify(content_of)

    def intact(self, run_id: str) -> bool:
        """True if this run's decisions are exactly what was logged."""
        previous = run_id
        rows = self._db.query("SELECT * FROM decisions WHERE run_id=? ORDER BY rowid", (run_id,))
        for row in rows:
            if not hmac.compare_digest(row["mac"], self._mac(previous, *(row[c] for c in SIGNED))):
                return False
            previous = row["mac"]
        run = self._db.query("SELECT seal FROM runs WHERE id=?", (run_id,))
        if not run:
            return False
        seal = run[0]["seal"]
        return seal is None or hmac.compare_digest(seal, self._seal(run_id))

    def event(self, run_id: str, type_: str, data: dict, now: datetime) -> int:
        return self._db.insert(
            "INSERT INTO events(run_id,type,json,created_at) VALUES (?,?,?,?)",
            (run_id, type_, json.dumps(redact(data)), now.isoformat()))

    def decision(self, proposal: ToolProposal, decision: AuthDecision, latency_ms: float) -> None:
        row = (f"d-{uuid.uuid4().hex}", proposal.run_id, decision.contract_id, redact(proposal.tool),
               json.dumps(redact(proposal.args)), decision.decision, decision.reason_code, float(latency_ms),
               decision.timestamp.isoformat())
        previous = (self._macs(proposal.run_id) or [proposal.run_id])[-1]  # the broker runs one call at a time
        self._db.execute("INSERT INTO decisions VALUES (?,?,?,?,?,?,?,?,?,?)", (*row, self._mac(previous, *row)))

    def events(self, run_id: str, after_seq: int = 0) -> list[dict]:
        """Events in the SSE envelope shape of docs/05."""
        return [
            {"seq": r["seq"], "run_id": r["run_id"], "type": r["type"],
             "timestamp": r["created_at"], "data": json.loads(r["json"])}
            for r in self._db.query(
                "SELECT * FROM events WHERE run_id=? AND seq>? ORDER BY seq", (run_id, after_seq))]

    def decisions(self, run_id: str) -> list[dict]:
        return self._rows("SELECT * FROM decisions WHERE run_id=? ORDER BY rowid", (run_id,))

    def recent_decisions(self, user_id: str, limit: int = 200) -> list[dict]:
        return self._rows("SELECT d.* FROM decisions d JOIN runs r ON r.id=d.run_id WHERE r.user_id=?"
                          " ORDER BY d.rowid DESC LIMIT ?", (user_id, limit))

    def _rows(self, sql: str, params: tuple) -> list[dict]:
        return [{**{k: r[k] for k in r.keys() if k != "mac"}, "args_redacted": json.loads(r["args_redacted"])}
                for r in self._db.query(sql, params)]
