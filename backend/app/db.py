"""SQLite storage and migrations. One process owns the file (see README, Deployment)."""
import os
import sqlite3
import threading
from contextlib import contextmanager

# Append only: each entry upgrades the schema by one version.
MIGRATIONS = ["""
CREATE TABLE contracts(
  id TEXT PRIMARY KEY, json TEXT NOT NULL, hash TEXT NOT NULL, status TEXT NOT NULL,
  created_at TEXT NOT NULL, expires_at TEXT NOT NULL, user_id TEXT NOT NULL DEFAULT '');
CREATE TABLE runs(
  id TEXT PRIMARY KEY, user_id TEXT NOT NULL, contract_id TEXT NOT NULL, created_at TEXT NOT NULL, seal TEXT);
CREATE INDEX runs_user ON runs(user_id, created_at);
CREATE TABLE events(
  seq INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL, type TEXT NOT NULL,
  json TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE INDEX events_run ON events(run_id, seq);
CREATE TABLE decisions(
  id TEXT PRIMARY KEY, run_id TEXT NOT NULL, contract_id TEXT NOT NULL, tool TEXT NOT NULL,
  args_redacted TEXT NOT NULL, decision TEXT NOT NULL, reason_code TEXT NOT NULL,
  latency_ms REAL NOT NULL, created_at TEXT NOT NULL, mac TEXT NOT NULL);
CREATE INDEX decisions_run ON decisions(run_id);
CREATE TABLE approvals(
  id TEXT PRIMARY KEY, run_id TEXT NOT NULL, op_hash TEXT NOT NULL, status TEXT NOT NULL,
  expires_at REAL NOT NULL, used_at REAL);
CREATE TABLE users(
  id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, name TEXT NOT NULL, role TEXT NOT NULL,
  password_hash TEXT NOT NULL, disabled INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL,
  totp_secret TEXT, totp_on INTEGER NOT NULL DEFAULT 0, totp_last INTEGER NOT NULL DEFAULT 0);
CREATE TABLE sessions(
  token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, created_at REAL NOT NULL, seen_at REAL NOT NULL);
CREATE INDEX sessions_user ON sessions(user_id);
CREATE TABLE links(
  token_hash TEXT PRIMARY KEY, kind TEXT NOT NULL, email TEXT NOT NULL, role TEXT NOT NULL, expires_at REAL NOT NULL);
CREATE TABLE recovery_codes(code_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL);
CREATE TABLE security_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL, type TEXT NOT NULL, email TEXT NOT NULL, ip TEXT NOT NULL);
""", """
CREATE TABLE ledger(
  seq INTEGER PRIMARY KEY, kind TEXT NOT NULL, ref TEXT NOT NULL, digest TEXT NOT NULL, mac TEXT NOT NULL, removed TEXT);
CREATE INDEX ledger_ref ON ledger(kind, ref);
"""]


class Database:
    """One connection behind a lock, so it is safe to share between API threads."""

    def __init__(self, path: str = ":memory:"):
        self._lock = threading.RLock()
        self.path = path
        if path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
            os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))  # owner-only from the start
        self._conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        for pragma in ("journal_mode=WAL", "busy_timeout=5000", "secure_delete=ON", "synchronous=NORMAL"):
            self._conn.execute(f"PRAGMA {pragma}")
        version = self._conn.execute("PRAGMA user_version").fetchone()[0]
        for number, sql in enumerate(MIGRATIONS[version:], version + 1):
            self._conn.executescript(f"BEGIN; {sql} PRAGMA user_version={number}; COMMIT;")

    @contextmanager
    def transaction(self):
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            self._conn.execute("COMMIT")

    def execute(self, sql: str, params: tuple = ()) -> int:
        """Run one write statement and return the number of rows it changed."""
        with self._lock:
            return self._conn.execute(sql, params).rowcount

    def insert(self, sql: str, params: tuple = ()) -> int:
        with self._lock:
            return self._conn.execute(sql, params).lastrowid

    def query(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, params).fetchall()

    def backup(self, path: str) -> None:
        with self._lock:
            os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600))
            target = sqlite3.connect(path)
            try:
                self._conn.backup(target)
            finally:
                target.close()
