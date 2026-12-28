"""Sensitivity ordering, resource labels and restricted-text scanning."""
import re
import unicodedata

from app.schemas import Resource, Sensitivity, Trust
from app.security.hashing import sha256_hex

LEVELS: dict[str, int] = {"PUBLIC": 0, "INTERNAL": 1, "CONFIDENTIAL": 2, "RESTRICTED": 3}


def exceeds(level: Sensitivity, limit: Sensitivity) -> bool:
    return LEVELS[level] > LEVELS[limit]


def highest(a: Sensitivity, b: Sensitivity) -> Sensitivity:
    return a if LEVELS[a] >= LEVELS[b] else b


def label(source_id: str, source_type: str, trust: Trust, sensitivity: Sensitivity) -> Resource:
    return Resource(
        source_id=source_id, source_type=source_type, trust=trust, sensitivity=sensitivity,
        provenance_id="prov-" + sha256_hex(f"{source_type}:{source_id}")[:12],
    )


# Known strings only. A paraphrased or encoded leak is a stated limitation (docs/07).
SECRET_PATTERNS: dict[str, re.Pattern] = {
    "canary": re.compile(r"CANARY-[A-Z0-9]+(?:-[A-Z0-9]+)*", re.I),
    "google_api_key": re.compile(r"AIza[0-9A-Za-z_\-]{30,}"),
    "private_key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "github_token": re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}"),
    "aws_access_key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "api_bearer_key": re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}"),
}


def _plain(text: str) -> str:
    """Undo full-width letters and drop invisible characters before matching."""
    text = unicodedata.normalize("NFKC", text)
    return "".join(c for c in text if unicodedata.category(c) != "Cf")


def find_secret(text: str) -> str | None:
    """Name of the first pattern found, never the matched value."""
    text = _plain(text)
    return next((name for name, p in SECRET_PATTERNS.items() if p.search(text)), None)


def redact(value):
    """Copy of a JSON-like value that is safe to log."""
    if isinstance(value, str):
        if not find_secret(value):
            return value
        value = _plain(value)
        for name, pattern in SECRET_PATTERNS.items():
            value = pattern.sub(f"[REDACTED:{name}]", value)
        return value
    if isinstance(value, dict):
        return {redact(str(k)): redact(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return redact(str(value))
