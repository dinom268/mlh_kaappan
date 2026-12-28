"""Settings from the environment or the .env file at the repo root. Names match .env.example.

The Gemini key is not a field here, so it can't be printed or returned with the settings.
"""
import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import load_dotenv

REPO = Path(__file__).resolve().parents[2]
LOCAL = ("localhost", "127.0.0.1")


@dataclass(frozen=True)
class Settings:
    contract_ttl_minutes: int = 15
    approval_ttl_seconds: int = 120
    database_path: str = ":memory:"
    model_compiler: str = "gemini-3.5-flash-lite"
    model_agent: str = "gemini-3.8-flash"
    model_classifier: str = "gemini-3.5-flash-lite"
    gemini_timeout_seconds: int = 20
    max_agent_steps: int = 10
    public_url: str = "http://localhost:8000"
    bind_host: str = "127.0.0.1"
    port: int = 8000
    session_idle_minutes: int = 480
    session_max_days: int = 7
    prompts_per_hour: int = 60
    runs_per_hour: int = 60
    max_active_runs: int = 8
    max_active_runs_per_user: int = 2
    retention_days: int = 90
    secret_key: bytes = field(default=b"", repr=False)

    @property
    def host(self) -> str:
        return urlsplit(self.public_url).hostname or ""

    @property
    def https(self) -> bool:
        return self.public_url.startswith("https://")

    @property
    def local(self) -> bool:
        return self.host in LOCAL

    @property
    def origins(self) -> set[str]:
        parts = urlsplit(self.public_url)
        origins = {f"{parts.scheme}://{parts.netloc}"}
        if self.local:
            origins |= {f"http://{h}:{p}" for h in LOCAL for p in (self.port, 5173)}  # 5173: npm run dev
        return origins

    @classmethod
    def from_env(cls) -> "Settings":
        load_dotenv(REPO / ".env")
        env = os.environ
        path = Path(env.get("DATABASE_PATH") or REPO / "data" / "kaapan.db")
        number = lambda name, default, low=1: _number(env.get(name), name, default, low)
        settings = cls(
            contract_ttl_minutes=number("CONTRACT_TTL_MINUTES", 15),
            approval_ttl_seconds=number("APPROVAL_TTL_SECONDS", 120, 10),
            database_path=str(path),
            model_compiler=env.get("GEMINI_MODEL_COMPILER") or cls.model_compiler,
            model_agent=env.get("GEMINI_MODEL_AGENT") or cls.model_agent,
            model_classifier=env.get("GEMINI_MODEL_CLASSIFIER") or cls.model_classifier,
            gemini_timeout_seconds=number("GEMINI_TIMEOUT_SECONDS", 20),
            max_agent_steps=number("MAX_AGENT_STEPS", 10, 2),
            public_url=(env.get("PUBLIC_URL") or cls.public_url).rstrip("/"),
            bind_host=env.get("BIND_HOST") or cls.bind_host,
            port=number("PORT", 8000),
            session_idle_minutes=number("SESSION_IDLE_MINUTES", 480),
            session_max_days=number("SESSION_MAX_DAYS", 7),
            prompts_per_hour=number("PROMPTS_PER_HOUR", 60),
            runs_per_hour=number("RUNS_PER_HOUR", 60),
            max_active_runs=number("MAX_ACTIVE_RUNS", 8),
            max_active_runs_per_user=number("MAX_ACTIVE_RUNS_PER_USER", 2),
            retention_days=number("RETENTION_DAYS", 90),
            secret_key=_secret(env.get("SECRET_KEY"), path.parent / "secret.key"),
        )
        if not settings.host:
            raise SystemExit("PUBLIC_URL must be a full address, such as https://kaapan.example.com")
        if not settings.https and not settings.local:
            raise SystemExit("PUBLIC_URL must start with https:// unless it is localhost. "
                             "Without HTTPS, passwords and sessions could be read on the network.")
        return settings


def _number(value: str | None, name: str, default: int, low: int) -> int:
    try:
        n = int(value) if value else default
    except ValueError:
        raise SystemExit(f"{name} must be a whole number.") from None
    if n < low:
        raise SystemExit(f"{name} must be at least {low}.")
    return n


def _secret(value: str | None, path: Path) -> bytes:
    """From SECRET_KEY, or a key file created once next to the database with owner-only access."""
    if value:
        if len(value) < 32:
            raise SystemExit("SECRET_KEY must be at least 32 characters.")
        return value.encode()
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as f:
            f.write(secrets.token_hex(32).encode())
    except FileExistsError:
        pass
    return path.read_bytes().strip()
