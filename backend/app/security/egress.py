"""Cleans agent outputs and minimizes/redacts external data sent to Gemini."""
import re
from collections.abc import Iterable

from app.schemas import Sensitivity
from app.security.provenance import exceeds, find_secret, redact

IMAGE = re.compile(r"!\[([^\]]*)\](\([^)]*\)|\[[^\]]*\])?")
LINK = re.compile(r"\[([^\]]+)\]\(([^)]*)\)")
REF_LINK = re.compile(r"\[([^\]]+)\]\[[^\]]*\]")
REFERENCE = re.compile(r"^\s{0,3}\[[^\]]+\]:.*$", re.M)
URL = re.compile(r"\b(?:[a-z][a-z0-9+.\-]*://|www\.|data:|javascript:|mailto:)[^\s|<>\[\]()\"']*", re.I)

MAX_MODEL_CHARS = 16_000


def prepare_for_model(
    text: str,
    *,
    sensitivity: Sensitivity,
    max_egress_sensitivity: Sensitivity = "INTERNAL",
    allow_egress: bool = True,
    max_chars: int = MAX_MODEL_CHARS,
) -> tuple[str | None, dict]:
    """Authorize, redact and minimize text before sending it to an external LLM (Gemini).

    Returns (text_or_none, audit_info). When blocked, returns (None, audit_info) so callers
    must NOT transmit the raw payload. Pattern-based redaction is defense-in-depth, not
    perfect DLP: paraphrased secrets remain a stated residual risk.
    """
    info = {
        "source_sensitivity": sensitivity,
        "max_egress_sensitivity": max_egress_sensitivity,
        "allow_egress": allow_egress,
        "original_chars": len(text),
        "redacted": False,
        "truncated": False,
        "sent": False,
        "reason": "",
    }
    if not allow_egress:
        info["reason"] = "model_egress_disabled_by_contract"
        return None, info
    if sensitivity == "RESTRICTED":
        info["reason"] = "restricted_data_blocked_from_external_model"
        return None, info
    if exceeds(sensitivity, max_egress_sensitivity):
        info["reason"] = "sensitivity_exceeds_model_egress_limit"
        return None, info

    had_secret = bool(find_secret(text))
    cleaned = redact(text)
    if had_secret or cleaned != text:
        info["redacted"] = True
    if len(cleaned) > max_chars:
        cleaned = cleaned[:max_chars] + "\n...[truncated for data minimization]"
        info["truncated"] = True
    info["sent"] = True
    info["sent_chars"] = len(cleaned)
    info["reason"] = "authorized_minimized"
    return cleaned, info


def _normalize_verified_url(raw: str) -> str:
    return raw.strip().rstrip(".,;:!?)")


def sanitize_answer(text: str, verified_urls: Iterable[str] = ()) -> tuple[str, list[str]]:
    """Returns safe Markdown and a list of what was removed.

    Preserves ONLY exact http(s) URLs that were genuinely returned or fetched by authorized
    tools in the current run (`verified_urls`). All unverified URLs, images, spoofed link
    targets, dangerous schemes, raw HTML opening tags and known secrets are stripped.
    """
    removed: list[str] = []
    allowed = {
        _normalize_verified_url(u)
        for u in verified_urls
        if isinstance(u, str) and u.strip().startswith(("http://", "https://"))
    }
    # Also allow trailing-slash stripped exact variants
    allowed |= {u.rstrip("/") for u in allowed if u.endswith("/")}

    def is_verified(candidate: str) -> bool:
        norm = _normalize_verified_url(candidate)
        return norm in allowed or norm.rstrip("/") in allowed

    def count_drop(count: int, what: str):
        if count:
            removed.append(f"{count} {what}")

    text, img_count = IMAGE.subn(r"\1", text)
    count_drop(img_count, "image(s)")
    text, ref_count = REFERENCE.subn("", text)
    count_drop(ref_count, "link reference(s)")

    unverified_links = 0

    def handle_link(m: re.Match) -> str:
        nonlocal unverified_links
        label, target = m.group(1), m.group(2).strip()
        if is_verified(target):
            norm = _normalize_verified_url(target)
            return norm if label.strip() == norm else f"{label} ({norm})"
        unverified_links += 1
        return label

    text = LINK.sub(handle_link, text)
    text, rlink_count = REF_LINK.subn(r"\1", text)
    count_drop(unverified_links + rlink_count, "link(s)")

    unverified_urls = 0

    def handle_url(m: re.Match) -> str:
        nonlocal unverified_urls
        raw = m.group(0)
        trimmed = raw.rstrip(".,;:!?")
        suffix = raw[len(trimmed):]
        if is_verified(trimmed):
            return raw
        unverified_urls += 1
        return f"[address removed]{suffix}"

    text = URL.sub(handle_url, text)
    count_drop(unverified_urls, "web address(es)")

    clean = redact(text)
    if clean != text:
        removed.append("restricted text")
    # Raw HTML is shown as text, never as markup. ">" stays, because Markdown uses it for quotes.
    return clean.replace("<", "&lt;").strip(), removed
