"""Single-use approvals bound to one exact operation (docs/04)."""
import uuid
from dataclasses import dataclass
from datetime import datetime

from app.db import Database
from app.security.intentfence import ApprovalState


@dataclass(frozen=True)
class ApprovalRequest:
    approval_id: str
    expires_at: float  # Unix time


class ApprovalStore:
    def __init__(self, db: Database, ttl_seconds: int = 120):
        self._db, self._ttl = db, ttl_seconds

    def request(self, run_id: str, op_hash: str, now: datetime) -> ApprovalRequest:
        request = ApprovalRequest(f"a-{uuid.uuid4().hex}", now.timestamp() + self._ttl)
        self._db.execute("INSERT INTO approvals VALUES (?,?,?,'pending',?,NULL)",
                         (request.approval_id, run_id, op_hash, request.expires_at))
        return request

    def resolve(self, approval_id: str, approve: bool, now: datetime) -> bool:
        """Record the user's answer. False if it was already answered, expired or unknown."""
        return self._db.execute(
            "UPDATE approvals SET status=? WHERE id=? AND status='pending' AND expires_at>?",
            ("approved" if approve else "rejected", approval_id, now.timestamp())) == 1

    def consume(self, approval_id: str, run_id: str, op_hash: str, now: datetime) -> ApprovalState:
        """Use up an approval. The single UPDATE is what makes it atomic and single-use."""
        used = self._db.execute(
            "UPDATE approvals SET status='used', used_at=? WHERE id=? AND run_id=? AND op_hash=?"
            " AND status='approved' AND expires_at>?",
            (now.timestamp(), approval_id, run_id, op_hash, now.timestamp()))
        if used == 1:
            return "VALID"
        rows = self._db.query("SELECT * FROM approvals WHERE id=?", (approval_id,))
        if not rows or rows[0]["run_id"] != run_id or rows[0]["op_hash"] != op_hash:
            return "APPROVAL_MISMATCH"
        if rows[0]["status"] == "used":
            return "APPROVAL_REUSED"
        if rows[0]["status"] == "rejected":
            return "APPROVAL_REJECTED"
        if now.timestamp() >= rows[0]["expires_at"]:
            return "APPROVAL_EXPIRED"
        return "NONE"  # still waiting for the user

    def waiting(self, approval_id: str, now: datetime) -> bool:
        """True while the user can still answer."""
        return bool(self._db.query(
            "SELECT 1 FROM approvals WHERE id=? AND status='pending' AND expires_at>?",
            (approval_id, now.timestamp())))

    def run_id_of(self, approval_id: str) -> str | None:
        rows = self._db.query("SELECT run_id FROM approvals WHERE id=?", (approval_id,))
        return rows[0]["run_id"] if rows else None
