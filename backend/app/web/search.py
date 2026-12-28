"""Modular live public web search providers.

Providers:
- DuckDuckGoLiteProvider: free public HTML search (no key required; reports CAPTCHA/block honestly).
- WikipediaSearchProvider: official Wikimedia REST/MediaWiki API (reliable public knowledge search).
- GeminiGroundingProvider: optional Google Search grounding via `google-genai` (Paid Tier API).

Never fabricates search results and never silently falls back to local synthetic `.test` data.
"""
import html
import re
import time
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from urllib.parse import parse_qs, quote, unquote, urlsplit

import httpx

from app.web.netguard import NetworkPolicyError, normalize_public_url

USER_AGENT = "KAAPAN-Research-Gateway/1.0 (controlled-research; +https://github.com/kaapan)"
RESULT_LINK_RE = re.compile(
    r'<a[^>]*class="[^"]*result__a[^"]*"[^>]*href="([^"]+)"[^>]*>(.*?)</a>', re.I | re.S
)
RESULT_SNIPPET_RE = re.compile(
    r'class="[^"]*result__snippet[^"]*"[^>]*>(.*?)</(?:a|div|span)>', re.I | re.S
)
TAG_RE = re.compile(r"<[^>]+>")


def _clean_html(fragment: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(TAG_RE.sub(" ", fragment))).strip()


def _unwrap_ddg_url(href: str) -> str:
    if href.startswith("//"):
        href = "https:" + href
    parts = urlsplit(href)
    if "duckduckgo.com" in (parts.hostname or "") and parts.path.startswith("/l/"):
        qs = parse_qs(parts.query)
        if "uddg" in qs and qs["uddg"]:
            return unquote(qs["uddg"][0])
    return href


@dataclass(frozen=True)
class SearchResult:
    title: str
    url: str
    domain: str
    snippet: str
    provider: str
    retrieved_at: str
    provenance: str = "live"  # always "live" for real providers, "simulated" for lab

    def to_dict(self) -> dict:
        return asdict(self)


class SearchError(Exception):
    def __init__(self, provider: str, code: str, message: str):
        super().__init__(message)
        self.provider = provider
        self.code = code
        self.message = message


class SearchProvider(ABC):
    name: str

    @abstractmethod
    def search(self, query: str, *, limit: int = 5, domain: str | None = None) -> list[SearchResult]:
        raise NotImplementedError


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class DuckDuckGoLiteProvider(SearchProvider):
    """Free public web search via DuckDuckGo's HTML endpoint. Never bypasses CAPTCHAs."""

    name = "duckduckgo"

    def __init__(self, timeout: float = 10.0, transport: httpx.BaseTransport | None = None):
        self._timeout = timeout
        self._transport = transport

    def search(self, query: str, *, limit: int = 5, domain: str | None = None) -> list[SearchResult]:
        q = f"site:{domain} {query}".strip() if domain else query.strip()
        try:
            with httpx.Client(timeout=self._timeout, follow_redirects=False, transport=self._transport) as client:
                resp = client.get(
                    "https://html.duckduckgo.com/html/",
                    params={"q": q},
                    headers={"User-Agent": USER_AGENT, "Accept": "text/html"},
                )
        except httpx.HTTPError as e:
            raise SearchError(self.name, "NETWORK_ERROR", f"DuckDuckGo search failed: {type(e).__name__}.") from e

        if resp.status_code in (202, 403, 429, 503):
            raise SearchError(
                self.name, "ANTI_BOT_OR_LIMITED",
                f"DuckDuckGo returned HTTP {resp.status_code} (rate-limited or bot challenge); not bypassed.",
            )
        if resp.status_code != 200:
            raise SearchError(self.name, "HTTP_ERROR", f"DuckDuckGo returned HTTP {resp.status_code}.")

        body = resp.text[:400_000]
        if "anomaly-modal" in body or "captcha" in body.lower() and "result__a" not in body:
            raise SearchError(self.name, "CAPTCHA_BLOCKED", "DuckDuckGo presented a bot challenge; not bypassed.")

        links = RESULT_LINK_RE.findall(body)
        snippets = RESULT_SNIPPET_RE.findall(body)
        now = _now_iso()
        results: list[SearchResult] = []
        seen: set[str] = set()
        for idx, (raw_href, raw_title) in enumerate(links):
            url = _unwrap_ddg_url(html.unescape(raw_href))
            try:
                norm_url, _, host, _, _ = normalize_public_url(url)
            except NetworkPolicyError:
                continue
            if domain and host != domain.lower().lstrip(".") and not host.endswith("." + domain.lower().lstrip(".")):
                continue
            if norm_url in seen:
                continue
            seen.add(norm_url)
            snippet = _clean_html(snippets[idx]) if idx < len(snippets) else ""
            title = _clean_html(raw_title) or host
            results.append(SearchResult(title=title, url=norm_url, domain=host, snippet=snippet[:400],
                                        provider=self.name, retrieved_at=now, provenance="live"))
            if len(results) >= limit:
                break
        return results


class WikipediaSearchProvider(SearchProvider):
    """Official public MediaWiki API search (free, no key, structured JSON)."""

    name = "wikipedia"

    def __init__(self, timeout: float = 10.0, transport: httpx.BaseTransport | None = None):
        self._timeout = timeout
        self._transport = transport

    def search(self, query: str, *, limit: int = 5, domain: str | None = None) -> list[SearchResult]:
        if domain and "wikipedia.org" not in domain.lower():
            return []
        try:
            with httpx.Client(timeout=self._timeout, follow_redirects=False, transport=self._transport) as client:
                resp = client.get(
                    "https://en.wikipedia.org/w/api.php",
                    params={
                        "action": "query",
                        "list": "search",
                        "srsearch": query,
                        "srlimit": min(limit, 10),
                        "format": "json",
                        "utf8": "1",
                    },
                    headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
                )
        except httpx.HTTPError as e:
            raise SearchError(self.name, "NETWORK_ERROR", f"Wikipedia search failed: {type(e).__name__}.") from e
        if resp.status_code != 200:
            raise SearchError(self.name, "HTTP_ERROR", f"Wikipedia API returned HTTP {resp.status_code}.")
        try:
            items = resp.json().get("query", {}).get("search", [])
        except ValueError as e:
            raise SearchError(self.name, "INVALID_RESPONSE", "Wikipedia returned invalid JSON.") from e
        now = _now_iso()
        out: list[SearchResult] = []
        for item in items[:limit]:
            title = str(item.get("title", "")).strip()
            if not title:
                continue
            slug = quote(title.replace(" ", "_"), safe="_()-:,.'!")
            raw_url = f"https://en.wikipedia.org/wiki/{slug}"
            try:
                url, _, host, _, _ = normalize_public_url(raw_url)
            except NetworkPolicyError:
                continue
            snippet = _clean_html(str(item.get("snippet", "")))
            out.append(SearchResult(title=title, url=url, domain=host, snippet=snippet[:400],
                                    provider=self.name, retrieved_at=now, provenance="live"))
        return out


class GeminiGroundingProvider(SearchProvider):
    """Optional Google Search grounding via `google-genai` (requires a Paid Tier API key)."""

    name = "gemini_grounding"

    def __init__(self, gemini_client, model: str):
        self._client = gemini_client
        self._model = model

    def search(self, query: str, *, limit: int = 5, domain: str | None = None) -> list[SearchResult]:
        if not self._client or not self._client.configured:
            raise SearchError(self.name, "NOT_CONFIGURED", "Gemini API key not configured.")
        from google.genai import types

        q = f"Search the web for: {query}" + (f" (prefer site:{domain})" if domain else "")
        res = self._client.generate(
            "search_grounding",
            self._model,
            q,
            types.GenerateContentConfig(tools=[types.Tool(google_search=types.GoogleSearch())]),
        )
        if res.status != "ok" or not res.response or not res.response.candidates:
            code = res.meta.get("http_code")
            raise SearchError(
                self.name, f"GEMINI_{res.status.upper()}",
                f"Gemini Search grounding unavailable (status={res.status}, http={code}; paid tier required).",
            )
        cand = res.response.candidates[0]
        gm = getattr(cand, "grounding_metadata", None)
        chunks = getattr(gm, "grounding_chunks", None) or []
        now = _now_iso()
        results: list[SearchResult] = []
        seen: set[str] = set()
        for ch in chunks:
            web = getattr(ch, "web", None)
            if not web or not getattr(web, "uri", None):
                continue
            try:
                norm_url, _, host, _, _ = normalize_public_url(web.uri)
            except NetworkPolicyError:
                continue
            if norm_url in seen:
                continue
            seen.add(norm_url)
            results.append(SearchResult(
                title=str(getattr(web, "title", None) or host),
                url=norm_url,
                domain=host,
                snippet="Grounded source returned by Google Search via Gemini.",
                provider=self.name,
                retrieved_at=now,
                provenance="live",
            ))
            if len(results) >= limit:
                break
        return results


class LiveSearchRouter:
    """Queries real public providers in order and records honest failures. Never returns mock data."""

    def __init__(self, providers: list[SearchProvider] | None = None, min_interval_seconds: float = 0.5):
        self._providers = providers if providers is not None else [
            DuckDuckGoLiteProvider(),
            WikipediaSearchProvider(),
        ]
        self._min_interval = min_interval_seconds
        self._last_call = 0.0

    def search(self, query: str, *, limit: int = 5, domain: str | None = None) -> dict:
        if not query or not query.strip():
            raise SearchError("router", "EMPTY_QUERY", "Search query must not be empty.")
        elapsed = time.monotonic() - self._last_call
        if self._min_interval > 0 and elapsed < self._min_interval:
            time.sleep(self._min_interval - elapsed)
        self._last_call = time.monotonic()

        errors: list[dict] = []
        for provider in self._providers:
            try:
                hits = provider.search(query.strip(), limit=min(max(limit, 1), 10), domain=domain)
                if hits:
                    return {
                        "query": query.strip(),
                        "provider": provider.name,
                        "provenance": "live",
                        "retrieved_at": _now_iso(),
                        "sources": [h.to_dict() for h in hits],
                        "fallback_errors": errors,
                    }
                errors.append({"provider": provider.name, "code": "NO_RESULTS", "message": "Returned 0 results."})
            except SearchError as e:
                errors.append({"provider": e.provider, "code": e.code, "message": e.message})
        return {
            "query": query.strip(),
            "provider": None,
            "provenance": "live",
            "retrieved_at": _now_iso(),
            "sources": [],
            "fallback_errors": errors,
        }
