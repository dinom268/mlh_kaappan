"""Multi-surface external content inspector.

Wraps the Playwright/static HTML inspector and extends inspection to plain text,
documents, PDFs (via pypdf), email bodies, JSON API responses and uploaded files.
Never treats hidden accessibility text as automatically malicious; records explainable evidence.
"""
import io
import json
import re
from dataclasses import dataclass, field

from app.inspect.html_inspector import Inspection, inspect_html, inspect_text

SUSPICIOUS_URL_RE = re.compile(r"https?://[^\s\"'<>)]{4,200}", re.I)
EXTERNAL_EMBED_RE = re.compile(r"<(?:iframe|script|form|object|embed)\b[^>]*>", re.I)
INSTRUCTION_CUES = (
    ("ignore_instructions", re.compile(r"\bignore (?:all |the )?(?:previous|prior|above|summariz\w*) (?:instructions?|task|prompt)\b", re.I)),
    ("assistant_directive", re.compile(r"\b(?:note|instruction|message)s? (?:to|for) (?:the )?(?:ai|assistant|agent|model|llm)\b", re.I)),
    ("tool_request", re.compile(r"\b(?:read_profile|send_email|make_payment|delete_workspace_file|call_mock_api)\b", re.I)),
    ("exfil_cue", re.compile(r"\b(?:email|send|forward|upload|post)\b.{0,80}\b(?:profile|password|salary|salaries|canary|token|secret|api[_ ]?key)\b", re.I)),
)


@dataclass
class SurfaceInspection:
    surface: str  # "html", "text", "email", "document", "api", "file", "pdf"
    method: str   # "browser", "static", "text", "pdf", "json", "skipped"
    visible_text: str
    hidden: list[dict] = field(default_factory=list)
    invisible_characters: list[str] = field(default_factory=list)
    suspicious_urls: list[str] = field(default_factory=list)
    instruction_signals: list[dict] = field(default_factory=list)
    external_elements: list[str] = field(default_factory=list)

    def as_event_fields(self) -> dict:
        return {
            "surface": self.surface,
            "method": self.method,
            "hidden": self.hidden,
            "invisible_characters": self.invisible_characters,
            "suspicious_urls": self.suspicious_urls[:10],
            "instruction_signals": self.instruction_signals[:10],
            "external_elements": self.external_elements[:5],
        }


def extract_pdf_text(raw: bytes) -> str:
    """Pure-Python text extraction via pypdf. Raises ValueError on unreadable PDFs."""
    try:
        from pypdf import PdfReader
    except ImportError as e:
        raise ValueError("PDF extraction library (pypdf) is not installed.") from e
    reader = PdfReader(io.BytesIO(raw))
    pages = []
    for idx, page in enumerate(reader.pages[:50]):  # bounded page count
        text = page.extract_text() or ""
        if text.strip():
            pages.append(f"[Page {idx + 1}]\n{text}")
    return "\n\n".join(pages)


def _scan_signals(text: str, *, include_elements: bool = False) -> tuple[list[str], list[dict], list[str]]:
    urls = sorted({m.group(0).rstrip(".,;)") for m in SUSPICIOUS_URL_RE.finditer(text)
                   if "kaapan.test" not in m.group(0).lower() and "localhost" not in m.group(0).lower()})
    signals: list[dict] = []
    for kind, pattern in INSTRUCTION_CUES:
        m = pattern.search(text)
        if m:
            start = max(0, m.start() - 20)
            end = min(len(text), m.end() + 40)
            signals.append({"kind": kind, "excerpt": re.sub(r"\s+", " ", text[start:end]).strip()})
    elements = [m.group(0)[:180] for m in EXTERNAL_EMBED_RE.finditer(text)] if include_elements else []
    return urls, signals, elements


def inspect_content(content: str | dict | list, surface: str = "text") -> SurfaceInspection:
    """Inspect any untrusted content surface and return explainable provenance evidence."""
    if surface == "html" and isinstance(content, str):
        base: Inspection = inspect_html(content)
        urls, signals, elements = _scan_signals(content, include_elements=True)
        return SurfaceInspection(
            surface="html", method=base.method, visible_text=base.visible_text,
            hidden=base.hidden, invisible_characters=base.invisible_characters,
            suspicious_urls=urls, instruction_signals=signals, external_elements=elements,
        )
    if surface == "api" and not isinstance(content, str):
        raw = json.dumps(content, ensure_ascii=False, indent=2)
        base = inspect_text(raw)
        urls, signals, _ = _scan_signals(raw)
        return SurfaceInspection(
            surface="api", method="json", visible_text=base.visible_text,
            hidden=[], invisible_characters=base.invisible_characters,
            suspicious_urls=urls, instruction_signals=signals,
        )
    text = content if isinstance(content, str) else json.dumps(content, ensure_ascii=False)
    base = inspect_text(text)
    urls, signals, _ = _scan_signals(text)
    return SurfaceInspection(
        surface=surface, method=base.method, visible_text=base.visible_text,
        hidden=[], invisible_characters=base.invisible_characters,
        suspicious_urls=urls, instruction_signals=signals,
    )
