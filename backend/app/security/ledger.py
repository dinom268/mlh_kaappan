"""One signed chain over the whole history: finished runs and account events.

Each entry's HMAC covers its place, its content and the entry before it. The latest position is also kept,
signed, in a file next to the database. So an edited, removed or reordered entry shows up, and so does cutting
off the end. When the app itself deletes old data it leaves a signed "removed" marker in place of the content.

Limit: someone who controls the server has the key and both files, so they could rewrite or roll back everything.
"""
import hashlib
import hmac
import json
import os
import threading

from app.db import Database
from app.security.hashing import canonical_json, sha256_hex


class Ledger:
    def __init__(self, db: Database, key: bytes):
        self._db, self._lock = db, threading.RLock()
        self._key = hmac.new(key, b"kaapan-ledger", hashlib.sha256).digest()
        self._head_path = None if db.path == ":memory:" else f"{db.path}.head"
        self._memory_head: str | None = None

    def _mac(self, *parts) -> str:
        return hmac.new(self._key, canonical_json(list(parts)).encode(), hashlib.sha256).hexdigest()

    def _write_head(self, seq: int, mac: str) -> None:
        text = json.dumps({"seq": seq, "mac": mac, "sign": self._mac("head", seq, mac)})
        if self._head_path is None:
            self._memory_head = text
            return
        temporary = f"{self._head_path}.new"
        with os.fdopen(os.open(temporary, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600), "w") as f:
            f.write(text)
        os.replace(temporary, self._head_path)

    def _read_head(self) -> dict | None:
        try:
            if self._head_path is None:
                text = self._memory_head
            else:
                with open(self._head_path, encoding="utf-8") as f:
                    text = f.read()
            head = json.loads(text)
            return head if hmac.compare_digest(head["sign"], self._mac("head", head["seq"], head["mac"])) else None
        except (OSError, TypeError, ValueError, KeyError):
            return None

    def append(self, kind: str, ref: str, content: str) -> None:
        with self._lock:
            digest = sha256_hex(content)
            last = self._db.query("SELECT seq, mac FROM ledger ORDER BY seq DESC LIMIT 1")
            seq, previous = (last[0]["seq"] + 1, last[0]["mac"]) if last else (1, "")
            mac = self._mac(seq, kind, ref, digest, previous)
            self._db.execute("INSERT INTO ledger VALUES (?,?,?,?,?,NULL)", (seq, kind, ref, digest, mac))
            self._write_head(seq, mac)

    def removed(self, kind: str, ref: str) -> None:
        """The app deleted this item on purpose (retention, or the person deleted their account)."""
        self._db.execute("UPDATE ledger SET removed=? WHERE kind=? AND ref=?", (self._mac("removed", kind, ref), kind, ref))

    def verify(self, content_of) -> dict:
        """`content_of(kind, ref)` returns the stored content now, or None if it is gone."""
        problems, previous = [], ""
        with self._lock:
            rows = self._db.query("SELECT * FROM ledger ORDER BY seq")
            head = self._read_head()
        for expected, row in enumerate(rows, 1):
            where = f"{row['kind']} {row['ref'][:10]}"
            if row["seq"] != expected or not hmac.compare_digest(
                    row["mac"], self._mac(row["seq"], row["kind"], row["ref"], row["digest"], previous)):
                problems.append(f"The chain breaks at entry {expected} ({where}).")
                break
            previous = row["mac"]
            content = content_of(row["kind"], row["ref"])
            if row["removed"]:
                if not hmac.compare_digest(row["removed"], self._mac("removed", row["kind"], row["ref"])):
                    problems.append(f"Entry {expected} ({where}) has a false removal marker.")
            elif content is None:
                problems.append(f"Entry {expected} ({where}) was deleted.")
            elif sha256_hex(content) != row["digest"]:
                problems.append(f"Entry {expected} ({where}) was changed.")
        else:
            if rows and (head is None or head["seq"] != len(rows) or head["mac"] != previous):
                problems.append("The end of the history does not match its signed position.")
            if not rows and head:
                problems.append("The whole history was deleted.")
        return {"entries": len(rows), "problems": problems[:20], "intact": not problems}
