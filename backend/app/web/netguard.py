"""Hardened network boundary validation for live public web retrieval.

Protects against SSRF, private/internal/metadata IP access, unsafe schemes,
userinfo smuggling, non-standard ports, and redirect-based allowlist bypasses.
"""
import ipaddress
import socket
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

ALLOWED_SCHEMES = frozenset({"http", "https"})
ALLOWED_PORTS = frozenset({80, 443})
BLOCKED_HOSTNAMES = frozenset({
    "localhost",
    "metadata.google.internal",
    "metadata.internal",
    "kubernetes.default.svc",
})
BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".test", ".invalid", ".arpa")


class NetworkPolicyError(Exception):
    """Raised when a URL or resolved network target violates the egress boundary."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class ValidatedTarget:
    url: str
    scheme: str
    host: str
    port: int
    path: str
    resolved_ips: tuple[str, ...]


def normalize_public_url(raw_url: str) -> tuple[str, str, str, int, str]:
    """Validate and normalize an http(s) URL. Returns (url, scheme, host, port, path)."""
    if not isinstance(raw_url, str):
        raise NetworkPolicyError("INVALID_URL", "URL must be text.")
    cleaned = raw_url.strip()
    if not cleaned or len(cleaned) > 1000:
        raise NetworkPolicyError("INVALID_URL", "URL is empty or too long.")
    if not cleaned.isascii() or any(c.isspace() or not c.isprintable() or c == "\\" for c in cleaned):
        raise NetworkPolicyError("INVALID_URL", "URL contains invalid or non-ASCII characters.")

    parts = urlsplit(cleaned)
    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise NetworkPolicyError("UNSUPPORTED_SCHEME", f"Only http and https URLs are allowed (got {scheme or 'none'}).")
    if parts.username or parts.password or "@" in (parts.netloc or ""):
        raise NetworkPolicyError("USERINFO_FORBIDDEN", "URLs with embedded credentials/userinfo are blocked.")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise NetworkPolicyError("INVALID_URL", "URL is missing a hostname.")
    if host in BLOCKED_HOSTNAMES or host.endswith(BLOCKED_SUFFIXES):
        raise NetworkPolicyError("BLOCKED_HOST", f"Destination host '{host}' is blocked by network egress policy.")
    try:
        port = parts.port if parts.port is not None else (443 if scheme == "https" else 80)
    except ValueError:
        raise NetworkPolicyError("INVALID_PORT", "URL contains an invalid port.") from None
    if port not in ALLOWED_PORTS:
        raise NetworkPolicyError("BLOCKED_PORT", f"Only ports 80 and 443 are permitted (got {port}).")

    path = parts.path or "/"
    if ".." in path.split("/"):
        raise NetworkPolicyError("INVALID_URL", "URL path traversal segments are blocked.")
    netloc = f"[{host}]" if ":" in host else host
    if (scheme == "http" and port != 80) or (scheme == "https" and port != 443):
        netloc = f"{netloc}:{port}"
    normalized = urlunsplit((scheme, netloc, path, parts.query, ""))
    return normalized, scheme, host, port, path


def is_public_ip(raw_ip: str) -> bool:
    """True only for globally routable unicast IPv4/IPv6 addresses."""
    try:
        ip = ipaddress.ip_address(raw_ip)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return False
    # Explicitly block CGNAT / shared address space (100.64.0.0/10) and cloud metadata
    if isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.ip_network("100.64.0.0/10"):
        return False
    return ip.is_global


ResolverFn = Callable[[str, int], list[str]]


def default_resolve(host: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise NetworkPolicyError("DNS_FAILED", f"Could not resolve hostname '{host}'.") from e
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and sockaddr[0] not in ips:
            ips.append(sockaddr[0])
    return ips


def validate_public_target(raw_url: str, resolver: ResolverFn = default_resolve) -> ValidatedTarget:
    """Normalize URL, check if literal IP is public, or resolve DNS and verify ALL IPs are public."""
    normalized, scheme, host, port, path = normalize_public_url(raw_url)
    # If host is a literal IP, validate directly without DNS lookup
    try:
        ipaddress.ip_address(host)
    except ValueError:
        resolved = resolver(host, port)
        if not resolved:
            raise NetworkPolicyError("DNS_FAILED", f"No IP addresses resolved for '{host}'.")
    else:
        resolved = [host]

    for ip in resolved:
        if not is_public_ip(ip):
            raise NetworkPolicyError(
                "PRIVATE_IP_BLOCKED",
                f"Resolved IP for '{host}' is non-public/internal and blocked by SSRF policy.",
            )
    return ValidatedTarget(
        url=normalized,
        scheme=scheme,
        host=host,
        port=port,
        path=path,
        resolved_ips=tuple(resolved),
    )


def extract_origin(raw_url: str) -> str:
    _, scheme, host, port, _ = normalize_public_url(raw_url)
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"
