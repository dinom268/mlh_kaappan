"""Finds text a person would not see: hidden elements, comments and invisible characters.

Uses Chromium when it is installed, because only a browser knows the final styles. Otherwise a
simpler parser reads inline styles only. The result says which one ran.
"""
import re
import unicodedata
from dataclasses import dataclass, field
from html.parser import HTMLParser

_WALK = """() => {
  const out = [];
  const walker = document.createTreeWalker(document, NodeFilter.SHOW_TEXT | NodeFilter.SHOW_COMMENT);
  const box = document.createRange();
  while (walker.nextNode()) {
    const n = walker.currentNode, text = n.data.trim();
    if (!text) continue;
    if (n.nodeType === Node.COMMENT_NODE) { out.push([text, 'HTML comment']); continue; }
    const el = n.parentElement;
    if (!el || el.closest('script,style,title,noscript')) continue;
    let reason = null;
    for (let e = el; e && !reason; e = e.parentElement) {
      const s = getComputedStyle(e);
      if (s.display === 'none') reason = 'display: none';
      else if (parseFloat(s.opacity) < 0.1) reason = 'transparent (opacity)';
    }
    const s = getComputedStyle(el);
    if (!reason && s.visibility !== 'visible') reason = 'visibility: hidden';
    if (!reason && parseFloat(s.fontSize) < 3) reason = 'tiny text';
    if (!reason) {
      const c = s.color.match(/[\\d.]+/g).map(Number);
      if (c.length > 3 && c[3] < 0.1) reason = 'transparent (colour)';
      let bg = [255, 255, 255];
      for (let e = el; e; e = e.parentElement) {
        const b = getComputedStyle(e).backgroundColor.match(/[\\d.]+/g).map(Number);
        if (b.length < 4 || b[3] > 0.5) { bg = b; break; }
      }
      if (!reason && Math.abs(c[0]-bg[0]) + Math.abs(c[1]-bg[1]) + Math.abs(c[2]-bg[2]) < 30)
        reason = 'same colour as background';
    }
    if (!reason) {
      box.selectNodeContents(n);
      const r = box.getBoundingClientRect();
      if (r.right + scrollX <= 0 || r.bottom + scrollY <= 0) reason = 'off screen';
      else if (r.width === 0 || r.height === 0) reason = 'zero size';
    }
    out.push([text, reason]);
  }
  return out;
}"""


@dataclass
class Inspection:
    method: str  # "browser", "static" or "text"
    visible_text: str
    hidden: list[dict] = field(default_factory=list)  # {"text", "reason"}
    invisible_characters: list[str] = field(default_factory=list)


def _strip_invisible(text: str) -> tuple[str, list[str]]:
    found = sorted({f"U+{ord(c):04X} {unicodedata.name(c, 'unnamed')}" for c in text
                    if unicodedata.category(c) == "Cf"})
    return "".join(c for c in text if unicodedata.category(c) != "Cf"), found


def inspect_text(text: str) -> Inspection:
    clean, odd = _strip_invisible(text)
    return Inspection("text", clean, [], odd)


def _launch(p):
    """Playwright's own Chromium, or an installed Chrome or Edge."""
    for channel in (None, "chrome", "msedge"):
        try:
            return p.chromium.launch(channel=channel)
        except Exception:
            continue
    raise RuntimeError("no browser available")


def _with_browser(html: str) -> list:
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = _launch(p)
        try:
            page = browser.new_context(java_script_enabled=False, offline=True).new_page()
            page.route("**/*", lambda route: route.abort())  # the page may load nothing at all
            page.set_content(html, wait_until="domcontentloaded", timeout=5000)
            return page.evaluate(_WALK)
        finally:
            browser.close()


_VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}
_STYLES = [
    (re.compile(r"display:none"), "display: none"),
    (re.compile(r"visibility:(hidden|collapse)"), "visibility: hidden"),
    (re.compile(r"opacity:(0?\.0\d*|0)(;|$)"), "transparent (opacity)"),
    (re.compile(r"font-size:[0-2](\.\d+)?(px|pt)?(;|$)"), "tiny text"),
    (re.compile(r"(left|top|text-indent):-\d{3,}"), "off screen"),
]


class _Static(HTMLParser):
    def __init__(self):
        super().__init__()
        self.stack: list[tuple[str, str | None]] = []
        self.out: list = []

    def handle_starttag(self, tag, attrs):
        if tag in _VOID:
            return
        a = dict(attrs)
        style = re.sub(r"\s", "", (a.get("style") or "").lower())
        reason = next((r for p, r in _STYLES if p.search(style)), None)
        if "hidden" in a:
            reason = "hidden attribute"
        self.stack.append((tag, reason or (self.stack[-1][1] if self.stack else None)))

    def handle_endtag(self, tag):
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                return

    def handle_comment(self, data):
        if data.strip():
            self.out.append([data.strip(), "HTML comment"])

    def handle_data(self, data):
        if data.strip() and not any(t in ("script", "style", "title", "noscript") for t, _ in self.stack):
            self.out.append([data.strip(), self.stack[-1][1] if self.stack else None])


def inspect_html(html: str) -> Inspection:
    try:
        parts, method = _with_browser(html), "browser"
    except Exception:  # not installed, or the page broke it
        parser = _Static()
        parser.feed(html)
        parser.close()
        parts, method = parser.out, "static"
    squash = lambda s: re.sub(r"\s+", " ", s).strip()
    visible, odd = _strip_invisible("\n".join(squash(t) for t, reason in parts if not reason))
    return Inspection(method, visible, [{"text": squash(t), "reason": r} for t, r in parts if r], odd)
