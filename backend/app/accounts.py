"""People, sessions, one-time links and two-step sign-in. Tokens and codes are stored only as hashes."""
import base64
import hashlib
import hmac
import re
import secrets
import struct
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.fernet import Fernet, InvalidToken

from app.db import Database
from app.limits import Limiter
from app.security.hashing import canonical_json
from app.security.ledger import Ledger

EMAIL = re.compile(r"[a-z0-9._%+\-]{1,64}@[a-z0-9\-]+(\.[a-z0-9\-]+)+")
COMMON = ("password", "qwerty", "123456", "letmein", "welcome", "admin", "iloveyou", "abc123", "kaapan")
LINK_TTL = {"invite": 7 * 86400, "reset": 3600}
FAILURE_WINDOW = 900


class AccountError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


@dataclass(frozen=True)
class User:
    id: str
    email: str
    name: str
    role: str  # "owner" or "member"
    totp_on: bool


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def totp_code(secret: str, counter: int) -> str:
    """RFC 6238 with the defaults every authenticator app uses."""
    digest = hmac.new(base64.b32decode(secret), struct.pack(">Q", counter), hashlib.sha1).digest()
    at = digest[-1] & 15
    return f"{(struct.unpack('>I', digest[at:at + 4])[0] & 0x7FFFFFFF) % 1_000_000:06}"


def clean_email(email: str) -> str:
    email = email.strip().lower()
    if len(email) > 254 or not EMAIL.fullmatch(email):
        raise AccountError(422, "BAD_EMAIL", "Enter a full email address.")
    return email


def check_password(password: str, email: str) -> None:
    low = password.lower()
    if len(password) < 12:
        raise AccountError(422, "WEAK_PASSWORD", "Use at least 12 characters. A short sentence works well.")
    core = re.sub(r"[\d\W_]", "", low)  # what is left without digits and symbols
    if (email.split("@")[0] in low or len(set(low)) < 5 or core == "" or
            any(core.replace(c, "") == "" for c in COMMON) or low.startswith(COMMON) and len(core) < 14):
        raise AccountError(422, "WEAK_PASSWORD", "That password is easy to guess. Try a few unrelated words.")


class Accounts:
    def __init__(self, db: Database, secret_key: bytes = b"", idle_minutes: int = 480, max_days: int = 7,
                 clock: Callable[[], float] = time.time, hasher: PasswordHasher | None = None,
                 ledger: Ledger | None = None):
        self._db, self._clock = db, clock
        self._idle, self._max = idle_minutes * 60, max_days * 86400
        key = hmac.new(secret_key or secrets.token_bytes(32), b"kaapan-totp", hashlib.sha256).digest()
        self._box = Fernet(base64.urlsafe_b64encode(key))
        self._hasher = hasher or PasswordHasher()
        self._slots = threading.BoundedSemaphore(4)  # each hash uses 64 MB, so cap how many run at once
        self._dummy = self._hasher.hash(secrets.token_hex(16))
        self.failures = Limiter()
        self.ledger = ledger

    # Passwords

    def _hash_password(self, password: str) -> str:
        with self._slots:
            return self._hasher.hash(password)

    def _matches(self, stored: str, password: str) -> bool:
        with self._slots:
            try:
                return self._hasher.verify(stored, password)
            except (VerificationError, InvalidHashError):
                return False

    # People

    def empty(self) -> bool:
        return not self._db.query("SELECT 1 FROM users LIMIT 1")

    def _row(self, where: str, value: str):
        rows = self._db.query(f"SELECT * FROM users WHERE {where}=?", (value,))  # `where` is always a literal here
        return rows[0] if rows else None

    @staticmethod
    def _user(row) -> User:
        return User(row["id"], row["email"], row["name"], row["role"], bool(row["totp_on"]))

    def _insert(self, email: str, name: str, role: str, password_hash: str) -> User:
        user_id = f"u-{uuid.uuid4().hex}"
        self._db.execute("INSERT INTO users(id,email,name,role,password_hash,created_at) VALUES (?,?,?,?,?,?)",
                         (user_id, email, name.strip()[:80] or email, role, password_hash, self._clock()))
        return self._user(self._row("id", user_id))

    def create_owner(self, email: str, name: str, password: str) -> User:
        """Only while there are no accounts."""
        email = clean_email(email)
        check_password(password, email)
        password_hash = self._hash_password(password)
        with self._db.transaction():
            if not self.empty():
                raise AccountError(409, "SETUP_DONE", "This app is already set up. Sign in instead.")
            return self._insert(email, name, "owner", password_hash)

    def people(self) -> dict:
        users = [{"id": r["id"], "email": r["email"], "name": r["name"], "role": r["role"], "disabled": bool(r["disabled"]),
                  "two_step": bool(r["totp_on"])} for r in self._db.query("SELECT * FROM users ORDER BY created_at")]
        invited = [{"email": r["email"], "role": r["role"], "expires_at": r["expires_at"]} for r in self._db.query(
            "SELECT * FROM links WHERE kind='invite' AND expires_at>? ORDER BY expires_at", (self._clock(),))]
        return {"users": users, "invited": invited}

    def _other_owners(self, user_id: str) -> bool:
        return bool(self._db.query("SELECT 1 FROM users WHERE role='owner' AND disabled=0 AND id<>?", (user_id,)))

    def set_disabled(self, user_id: str, disabled: bool) -> str:
        with self._db.transaction():
            row = self._row("id", user_id)
            if not row:
                raise AccountError(404, "NOT_FOUND", "No such person.")
            if disabled and row["role"] == "owner" and not self._other_owners(user_id):
                raise AccountError(409, "LAST_OWNER", "This is the only owner, so the account must stay active.")
            self._db.execute("UPDATE users SET disabled=? WHERE id=?", (disabled, user_id))
            self._db.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
        return row["email"]

    # One-time links

    def make_link(self, kind: str, email: str, role: str = "member") -> str:
        email = clean_email(email)
        exists = self._row("email", email)
        if kind == "invite" and exists:
            raise AccountError(409, "ALREADY_MEMBER", "That person already has an account.")
        if kind == "reset" and not exists:
            raise AccountError(404, "NOT_FOUND", "No account uses that email.")
        token = secrets.token_urlsafe(32)
        with self._db.transaction():
            self._db.execute("DELETE FROM links WHERE email=?", (email,))  # a new link replaces the old one
            self._db.execute("INSERT INTO links VALUES (?,?,?,?,?)",
                             (_hash(token), kind, email, role, self._clock() + LINK_TTL[kind]))
        return token

    def cancel_invite(self, email: str) -> None:
        self._db.execute("DELETE FROM links WHERE kind='invite' AND email=?", (email.strip().lower(),))

    def link_info(self, token: str) -> dict:
        rows = self._db.query("SELECT * FROM links WHERE token_hash=? AND expires_at>?", (_hash(token), self._clock()))
        if not rows:
            raise AccountError(410, "LINK_EXPIRED", "This link has expired or was already used. Ask an owner for a new one.")
        return {"kind": rows[0]["kind"], "email": rows[0]["email"], "role": rows[0]["role"]}

    def use_link(self, token: str, name: str, password: str) -> User:
        info = self.link_info(token)
        check_password(password, info["email"])
        password_hash = self._hash_password(password)
        with self._db.transaction():
            if self._db.execute("DELETE FROM links WHERE token_hash=?", (_hash(token),)) != 1:
                raise AccountError(410, "LINK_EXPIRED", "This link was already used.")
            if info["kind"] == "invite":
                return self._insert(info["email"], name, info["role"], password_hash)
            row = self._row("email", info["email"])
            self._db.execute("UPDATE users SET password_hash=? WHERE id=?", (password_hash, row["id"]))
            self._db.execute("DELETE FROM sessions WHERE user_id=?", (row["id"],))
            return self._user(row)

    # Sign-in

    def sign_in(self, email: str, password: str, code: str, ip: str) -> User:
        email = email.strip().lower()[:254]
        pair, account, address = f"pair:{email}:{ip}", f"account:{email}", f"ip:{ip}"
        if (self.failures.blocked(pair, 5, FAILURE_WINDOW) or self.failures.blocked(account, 30, FAILURE_WINDOW)
                or self.failures.blocked(address, 50, FAILURE_WINDOW)):
            raise AccountError(429, "TOO_MANY_TRIES", "Too many failed tries. Wait 15 minutes, then try again.")

        def fail(error: AccountError):
            for key, limit in ((pair, 5), (account, 30), (address, 50)):
                self.failures.hit(key, limit, FAILURE_WINDOW)
            raise error

        row = self._row("email", email)
        # Unknown emails take as long as known ones, and get the same answer.
        good = self._matches(row["password_hash"] if row else self._dummy, password)
        if not row or not good or row["disabled"]:
            fail(AccountError(401, "BAD_LOGIN", "That email and password don't match."))
        if row["totp_on"]:
            if not code:
                raise AccountError(401, "CODE_NEEDED", "Enter the 6-digit code from your authenticator app.")
            if not self._check_code(row, code):
                fail(AccountError(401, "BAD_CODE", "That code didn't work. Codes change every 30 seconds."))
        self.failures.clear(pair)
        if self._hasher.check_needs_rehash(row["password_hash"]):
            self._db.execute("UPDATE users SET password_hash=? WHERE id=?", (self._hash_password(password), row["id"]))
        return self._user(row)

    def confirm_password(self, user: User, password: str) -> None:
        """For sensitive changes. Counts failures like a sign-in does."""
        key = f"confirm:{user.id}"
        if self.failures.blocked(key, 5, FAILURE_WINDOW):
            raise AccountError(429, "TOO_MANY_TRIES", "Too many failed tries. Wait 15 minutes, then try again.")
        if not self._matches(self._row("id", user.id)["password_hash"], password):
            self.failures.hit(key, 5, FAILURE_WINDOW)
            raise AccountError(403, "BAD_PASSWORD", "That is not your current password.")
        self.failures.clear(key)

    # Sessions

    def open_session(self, user: User) -> str:
        token, now = secrets.token_urlsafe(32), self._clock()
        self._db.execute("INSERT INTO sessions VALUES (?,?,?,?)", (_hash(token), user.id, now, now))
        return token

    def user_for(self, token: str | None) -> User | None:
        if not token:
            return None
        now = self._clock()
        rows = self._db.query(
            "SELECT u.*, s.seen_at FROM sessions s JOIN users u ON u.id=s.user_id"
            " WHERE s.token_hash=? AND s.seen_at>? AND s.created_at>? AND u.disabled=0",
            (_hash(token), now - self._idle, now - self._max))
        if not rows:
            return None
        if now - rows[0]["seen_at"] > 60:
            self._db.execute("UPDATE sessions SET seen_at=? WHERE token_hash=?", (now, _hash(token)))
        return self._user(rows[0])

    def close_session(self, token: str) -> None:
        self._db.execute("DELETE FROM sessions WHERE token_hash=?", (_hash(token),))

    def close_other_sessions(self, user: User, keep: str) -> int:
        return self._db.execute("DELETE FROM sessions WHERE user_id=? AND token_hash<>?", (user.id, _hash(keep)))

    def change_password(self, user: User, current: str, new: str, keep: str) -> None:
        self.confirm_password(user, current)
        check_password(new, user.email)
        self._db.execute("UPDATE users SET password_hash=? WHERE id=?", (self._hash_password(new), user.id))
        self.close_other_sessions(user, keep)

    # Two-step sign-in

    def _check_code(self, row, code: str) -> bool:
        code = re.sub(r"[\s-]", "", code).lower()
        if re.fullmatch(r"\d{6}", code):
            try:
                secret = self._box.decrypt(row["totp_secret"].encode()).decode()
            except InvalidToken:  # SECRET_KEY changed: only a recovery code can work
                return False
            now = int(self._clock() // 30)
            for counter in (now - 1, now, now + 1):
                if hmac.compare_digest(totp_code(secret, counter), code):
                    # Each code works once, even inside its 30 seconds.
                    return self._db.execute("UPDATE users SET totp_last=? WHERE id=? AND totp_last<?",
                                            (counter, row["id"], counter)) == 1
            return False
        return self._db.execute("DELETE FROM recovery_codes WHERE code_hash=? AND user_id=?",
                                (_hash(code), row["id"])) == 1

    def start_two_step(self, user: User, password: str) -> str:
        self.confirm_password(user, password)
        if user.totp_on:
            raise AccountError(409, "ALREADY_ON", "Two-step sign-in is already on.")
        secret = base64.b32encode(secrets.token_bytes(20)).decode()
        self._db.execute("UPDATE users SET totp_secret=? WHERE id=? AND totp_on=0",
                         (self._box.encrypt(secret.encode()).decode(), user.id))
        return secret

    def finish_two_step(self, user: User, code: str) -> list[str]:
        """Turns it on once the app proves it works. Returns recovery codes, shown once."""
        row = self._row("id", user.id)
        key = f"confirm:{user.id}"
        if row["totp_on"] or not row["totp_secret"]:
            raise AccountError(409, "NOT_STARTED", "Start the setup again.")
        if not self.failures.hit(key, 10, FAILURE_WINDOW):
            raise AccountError(429, "TOO_MANY_TRIES", "Too many failed tries. Wait 15 minutes, then try again.")
        if not re.fullmatch(r"\s*\d{3}\s?\d{3}\s*", code) or not self._check_code(row, code):
            raise AccountError(403, "BAD_CODE", "That code didn't work. Check that your phone's clock is correct.")
        self.failures.clear(key)
        codes = [f"{secrets.token_hex(3)}-{secrets.token_hex(3)}" for _ in range(8)]
        codes = [c if not c.replace("-", "").isdigit() else "a" + c[1:] for c in codes]
        with self._db.transaction():
            self._db.execute("UPDATE users SET totp_on=1 WHERE id=?", (user.id,))
            self._db.execute("DELETE FROM recovery_codes WHERE user_id=?", (user.id,))
            for c in codes:
                self._db.execute("INSERT INTO recovery_codes VALUES (?,?)", (_hash(c.replace("-", "")), user.id))
        return codes

    def stop_two_step(self, user: User, password: str) -> None:
        self.confirm_password(user, password)
        with self._db.transaction():
            self._db.execute("UPDATE users SET totp_on=0, totp_secret=NULL WHERE id=?", (user.id,))
            self._db.execute("DELETE FROM recovery_codes WHERE user_id=?", (user.id,))

    # Data

    def delete_account(self, user: User, password: str) -> None:
        self.confirm_password(user, password)
        with self._db.transaction():
            if user.role == "owner" and not self._other_owners(user.id):
                raise AccountError(409, "LAST_OWNER", "You are the only owner. Invite another owner first.")
            delete_runs(self._db, self.ledger, "user_id=?", (user.id,))
            for sql in ("DELETE FROM contracts WHERE user_id=?", "DELETE FROM sessions WHERE user_id=?",
                        "DELETE FROM recovery_codes WHERE user_id=?", "DELETE FROM users WHERE id=?"):
                self._db.execute(sql, (user.id,))

    def log(self, type_: str, email: str, ip: str) -> None:
        row = (self._clock(), type_, email.strip().lower()[:254], ip)
        number = self._db.insert("INSERT INTO security_events(at,type,email,ip) VALUES (?,?,?,?)", row)
        if self.ledger:
            self.ledger.append("account", str(number), canonical_json([number, *row]))

    def session_count(self, user: User) -> int:
        now = self._clock()
        return self._db.query("SELECT count(*) n FROM sessions WHERE user_id=? AND seen_at>? AND created_at>?",
                              (user.id, now - self._idle, now - self._max))[0]["n"]

    def security_log(self) -> list[dict]:
        return [dict(r) for r in self._db.query("SELECT at,type,email,ip FROM security_events ORDER BY id DESC LIMIT 100")]

    def purge(self, retention_days: int, cutoff_iso: str) -> None:
        """Deletes old runs, and everything that has expired."""
        now = self._clock()
        with self._db.transaction():
            delete_runs(self._db, self.ledger, "created_at<?", (cutoff_iso,))
            self._db.execute("DELETE FROM contracts WHERE created_at<? AND id NOT IN (SELECT contract_id FROM runs)", (cutoff_iso,))
            self._db.execute("DELETE FROM sessions WHERE seen_at<? OR created_at<?", (now - self._idle, now - self._max))
            self._db.execute("DELETE FROM links WHERE expires_at<?", (now,))
            old = now - retention_days * 86400
            for row in self._db.query("SELECT id FROM security_events WHERE at<?", (old,)) if self.ledger else []:
                self.ledger.removed("account", str(row["id"]))
            self._db.execute("DELETE FROM security_events WHERE at<?", (old,))


def delete_runs(db: Database, ledger: Ledger | None, where: str, params: tuple) -> None:
    for row in db.query(f"SELECT id FROM runs WHERE {where}", params) if ledger else []:
        ledger.removed("run", row["id"])
    for table in ("events", "decisions", "approvals"):
        db.execute(f"DELETE FROM {table} WHERE run_id IN (SELECT id FROM runs WHERE {where})", params)
    db.execute(f"DELETE FROM runs WHERE {where}", params)
