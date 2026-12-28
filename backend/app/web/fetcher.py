"""Hardened live public webpage fetcher.

Security controls:
- Scheme allowlist (http/https only) & port allowlist (80/443 only)
- URL normalization & userinfo blocking
- DNS resolution + public-IP verification (blocks loopback, RFC1918, link-local, metadata, reserved)
- Automatic redirects DISABLED; every hop revalidated against IP policy AND contract destination allowlist
- Response size cap, MIME type allowlist, strict timeouts
- Honest reporting of HTTP 401/403/429/CAPTCHA/anti-bot walls (never bypasses)
- Optional Playwright rendered fetch in an isolated context with route-level origin/IP/download controls
"""
import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urljoin

import httpcore
import httpx

from app.security.intentfence import destination_allowed
from app.web.netguard import (
    NetworkPolicyError,
    ResolverFn,
    default_resolve,
    extract_origin,
    is_public_ip,
    validate_public_target,
)

USER_AGENT = "KAAPAN-Research-Gateway/1.0 (controlled-research; +https://github.com/kaapan)"
ALLOWED_CONTENT_TYPES = ("text/html", "text/plain", "application/xhtml+xml", "application/json", "application/xml", "text/xml")
MAX_REDIRECTS = 5
MAX_RESPONSE_BYTES = 1_500_000  # 1.5 MB cap
TIMEOUT_SECONDS = 12.0
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
TAG_RE = re.compile(r"<[^>]+>")
ANTI_BOT_MARKERS = ("captcha", "cf-browser-verification", "attention required! | cloudflare", "robot check", "verify you are human")


@dataclass(frozen=True)
class FetchedPage:
    url: str
    final_url: str
    domain: str
    title: str
    content_type: str
    html: str
    bytes_read: int
    redirects: tuple[str, ...]
    method: str  # "http" or "playwright"
    retrieved_at: str
    status_code: int
    provenance: str = "live"

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "final_url": self.final_url,
            "domain": self.domain,
            "title": self.title,
            "content_type": self.content_type,
            "html": self.html,
            "bytes_read": self.bytes_read,
            "redirects": list(self.redirects),
            "method": self.method,
            "retrieved_at": self.retrieved_at,
            "status_code": self.status_code,
            "provenance": self.provenance,
        }


def _extract_title(raw_html: str, fallback: str) -> str:
    m = TITLE_RE.search(raw_html[:50_000])
    if not m:
        return fallback
    return re.sub(r"\s+", " ", TAG_RE.sub(" ", m.group(1))).strip()[:200] or fallback


def _looks_like_bot_block(status: int, html_text: str) -> bool:
    if status in (403, 429, 503):
        return True
    low = html_text[:20_000].lower()
    return len(html_text) < 40_000 and any(marker in low for marker in ANTI_BOT_MARKERS)


class _PinnedSyncBackend(httpcore.SyncBackend):
    """Resolves DNS once, rejects any non-public IP, and connects strictly to the validated IP.

    Mitigates DNS-rebinding TOCTOU while httpcore keeps the original hostname for TLS SNI/certs.
    """

    def __init__(self, resolver: ResolverFn):
        super().__init__()
        self._resolver = resolver

    def connect_tcp(self, host: str, port: int, timeout: float | None = None,
                    local_address: str | None = None, socket_options=None):
        try:
            ipaddress.ip_address(host)
            ips = [host]
        except ValueError:
            ips = self._resolver(host, port)
        if not ips:
            raise NetworkPolicyError("DNS_FAILED", f"No IP addresses resolved for '{host}'.")
        for ip in ips:
            if not is_public_ip(ip):
                raise NetworkPolicyError(
                    "PRIVATE_IP_BLOCKED",
                    f"Resolved IP for '{host}' is non-public/internal and blocked by SSRF policy.",
                )
        return super().connect_tcp(
            ips[0], port, timeout=timeout, local_address=local_address, socket_options=socket_options,
        )


class _CoreStream(httpx.SyncByteStream):
    def __init__(self, resp: httpcore.Response):
        self._resp = resp

    def __iter__(self):
        return self._resp.iter_stream()

    def close(self) -> None:
        self._resp.close()


class _PinnedTransport(httpx.BaseTransport):
    """Minimal httpx transport using a DNS-pinned httpcore ConnectionPool (no env proxy bypass)."""

    def __init__(self, resolver: ResolverFn):
        self._pool = httpcore.ConnectionPool(
            ssl_context=httpx.create_ssl_context(),
            network_backend=_PinnedSyncBackend(resolver),
        )

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        core_req = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        resp = self._pool.handle_request(core_req)
        return httpx.Response(
            status_code=resp.status,
            headers=resp.headers,
            stream=_CoreStream(resp),
            extensions=resp.extensions,
        )

    def close(self) -> None:
        self._pool.close()


class LiveWebFetcher:
    """Controlled public HTTP/browser retriever enforcing destination and SSRF boundaries."""

    def __init__(
        self,
        *,
        timeout: float = TIMEOUT_SECONDS,
        max_bytes: int = MAX_RESPONSE_BYTES,
        max_redirects: int = MAX_REDIRECTS,
        resolver: ResolverFn = default_resolve,
        transport: httpx.BaseTransport | None = None,
    ):
        self._timeout = timeout
        self._max_bytes = max_bytes
        self._max_redirects = max_redirects
        self._resolver = resolver
        self._transport = transport

    def fetch(
        self,
        url: str,
        *,
        allowed_destinations: tuple[str, ...],
        allow_playwright: bool = False,
    ) -> FetchedPage:
        """Fetch an authorized public webpage. Raises NetworkPolicyError on any boundary violation."""
        if not allowed_destinations:
            raise NetworkPolicyError("DESTINATION_NOT_ALLOWED", "Empty destination allowlist: fetch denied.")
        current_url = url
        redirects: list[str] = []

        transport = self._transport if self._transport is not None else _PinnedTransport(self._resolver)
        with httpx.Client(timeout=self._timeout, follow_redirects=False, transport=transport, trust_env=False) as client:
            for hop in range(self._max_redirects + 1):
                if not destination_allowed(current_url, allowed_destinations):
                    raise NetworkPolicyError(
                        "REDIRECT_NOT_ALLOWED" if hop > 0 else "DESTINATION_NOT_ALLOWED",
                        f"Destination '{current_url}' is not in the authorized Intent Passport allowlist.",
                    )
                target = validate_public_target(current_url, resolver=self._resolver)
                try:
                    with client.stream(
                        "GET",
                        target.url,
                        headers={
                            "User-Agent": USER_AGENT,
                            "Accept": "text/html,application/xhtml+xml,text/plain,application/json;q=0.9",
                        },
                    ) as resp:
                        status = resp.status_code
                        if status in (301, 302, 303, 307, 308):
                            loc = resp.headers.get("location")
                            if not loc:
                                raise NetworkPolicyError("INVALID_REDIRECT", "Redirect response missing Location header.")
                            if hop >= self._max_redirects:
                                raise NetworkPolicyError("TOO_MANY_REDIRECTS", f"Exceeded {self._max_redirects} redirects.")
                            next_url = urljoin(target.url, loc)
                            redirects.append(next_url)
                            current_url = next_url
                            continue

                        if status == 401:
                            raise NetworkPolicyError("AUTH_REQUIRED", f"'{target.host}' requires authentication (HTTP 401); not bypassed.")
                        if status in (403, 429):
                            raise NetworkPolicyError(
                                "ACCESS_RESTRICTED",
                                f"'{target.host}' restricted automated access (HTTP {status}); try another authorized source.",
                            )
                        if status >= 400:
                            raise NetworkPolicyError("HTTP_ERROR", f"'{target.host}' returned HTTP {status}.")

                        ctype = (resp.headers.get("content-type") or "").split(";", 1)[0].strip().lower()
                        if ctype and ctype not in ALLOWED_CONTENT_TYPES:
                            raise NetworkPolicyError(
                                "UNSUPPORTED_CONTENT_TYPE",
                                f"Content type '{ctype}' is not allowed (downloads and binaries are blocked).",
                            )
                        cl_header = resp.headers.get("content-length", "")
                        if cl_header.isdigit() and int(cl_header) > self._max_bytes:
                            raise NetworkPolicyError(
                                "RESPONSE_TOO_LARGE",
                                f"Response declared {cl_header} bytes, exceeding the {self._max_bytes} byte safety limit.",
                            )

                        buf = bytearray()
                        for chunk in resp.iter_bytes():
                            buf.extend(chunk)
                            if len(buf) > self._max_bytes:
                                raise NetworkPolicyError(
                                    "RESPONSE_TOO_LARGE",
                                    f"Response exceeded the {self._max_bytes} byte safety limit.",
                                )
                        raw_bytes = bytes(buf)
                        encoding = resp.encoding or "utf-8"
                        text = raw_bytes.decode(encoding, errors="replace")
                except NetworkPolicyError:
                    raise
                except (httpx.TimeoutException, httpcore.TimeoutException) as e:
                    raise NetworkPolicyError("TIMEOUT", f"Timed out retrieving '{target.host}'.") from e
                except (httpx.HTTPError, httpcore.NetworkError, httpcore.ProtocolError) as e:
                    raise NetworkPolicyError("NETWORK_ERROR", f"Failed to retrieve '{target.host}': {type(e).__name__}.") from e

                if _looks_like_bot_block(status, text):
                    raise NetworkPolicyError(
                        "BOT_CHALLENGE_DETECTED",
                        f"'{target.host}' appears to require a CAPTCHA or anti-bot challenge; not bypassed.",
                    )

                # Optionally render dynamic JS page via isolated Playwright context if page looks JS-empty
                method = "http"
                final_html = text
                if allow_playwright and "text/html" in (ctype or "text/html") and len(TAG_RE.sub("", text).strip()) < 250:
                    rendered = self._fetch_playwright(target.url, allowed_destinations)
                    if rendered is not None:
                        final_html, method = rendered, "playwright"

                return FetchedPage(
                    url=url,
                    final_url=target.url,
                    domain=target.host,
                    title=_extract_title(final_html, target.host),
                    content_type=ctype or "text/html",
                    html=final_html,
                    bytes_read=len(raw_bytes),
                    redirects=tuple(redirects),
                    method=method,
                    retrieved_at=datetime.now(timezone.utc).isoformat(),
                    status_code=status,
                    provenance="live",
                )

        raise NetworkPolicyError("TOO_MANY_REDIRECTS", "Exceeded redirect limit.")

    def _fetch_playwright(self, url: str, allowed_destinations: tuple[str, ...]) -> str | None:
        """Isolated headless browser render with route-level origin, download and private-IP blocking."""
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            return None

        origin = extract_origin(url)
        try:
            with sync_playwright() as p:
                browser = None
                for channel in (None, "chrome", "msedge"):
                    try:
                        browser = p.chromium.launch(channel=channel)
                        break
                    except Exception:
                        continue
                if browser is None:
                    return None
                try:
                    context = browser.new_context(
                        accept_downloads=False,
                        java_script_enabled=True,
                        user_agent=USER_AGENT,
                    )
                    page = context.new_page()

                    def handle_route(route):
                        req = route.request
                        req_url = req.url
                        # Allow only document/script/css/xhr to approved destinations or same origin
                        if req.resource_type in ("media", "font", "websocket", "eventsource", "manifest", "other"):
                            route.abort()
                            return
                        try:
                            if req.is_navigation_request():
                                if not destination_allowed(req_url, allowed_destinations):
                                    route.abort()
                                    return
                                validate_public_target(req_url, resolver=self._resolver)
                            else:
                                if not (req_url.startswith(origin) or destination_allowed(req_url, allowed_destinations)):
                                    route.abort()
                                    return
                                validate_public_target(req_url, resolver=self._resolver)
                        except NetworkPolicyError:
                            route.abort()
                            return
                        route.continue_()

                    page.route("**/*", handle_route)
                    page.goto(url, wait_until="domcontentloaded", timeout=int(self._timeout * 1000))
                    html_out = page.content()
                    if len(html_out.encode("utf-8", errors="ignore")) > self._max_bytes:
                        return html_out[: self._max_bytes]
                    return html_out
                finally:
                    browser.close()
        except Exception:
            return None
