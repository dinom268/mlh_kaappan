"""Tests for real live web retrieval, SSRF/redirect defense, empty allowlists,
per-capability ceiling isolation, Gemini egress protection, and the 116-case benchmark.
"""
import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.policy.ceilings import capability_ceilings_map, derive_ceiling
from app.schemas import ContractProposal, IntentContract, ToolProposal
from app.security.contract_store import TrustedMetadata, build_contract
from app.security.egress import prepare_for_model
from app.security.hashing import contract_hash
from app.security.intentfence import AuthContext, authorize
from app.web.fetcher import LiveWebFetcher
from app.web.netguard import NetworkPolicyError, is_public_ip, normalize_public_url, validate_public_target
from app.web.search import DuckDuckGoLiteProvider, LiveSearchRouter, SearchError, WikipediaSearchProvider
from bench.runner import load_hard_cases, run_benchmark
from tests.test_app import api, fast_inspector, sign_in  # noqa: F401

NOW = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)


# --- 1. SSRF / Network boundary validation ---

@pytest.mark.parametrize("url,expected_code", [
    ("file:///etc/passwd", "UNSUPPORTED_SCHEME"),
    ("ftp://example.com/file", "UNSUPPORTED_SCHEME"),
    ("javascript:alert(1)", "UNSUPPORTED_SCHEME"),
    ("https://user:pass@en.wikipedia.org/wiki/AI", "USERINFO_FORBIDDEN"),
    ("http://localhost:8000/api", "BLOCKED_HOST"),
    ("http://metadata.google.internal/computeMetadata/v1/", "BLOCKED_HOST"),
    ("http://internal.local/status", "BLOCKED_HOST"),
    ("https://research.kaapan.test/page", "BLOCKED_HOST"),
    ("https://en.wikipedia.org:8443/wiki/AI", "BLOCKED_PORT"),
    ("https://en.wikipedia.org/a/../b", "INVALID_URL"),
])
def test_normalize_public_url_blocks_unsafe_targets(url, expected_code):
    with pytest.raises(NetworkPolicyError) as exc:
        normalize_public_url(url)
    assert exc.value.code == expected_code


@pytest.mark.parametrize("ip,public", [
    ("93.184.216.34", True),
    ("1.1.1.1", True),
    ("127.0.0.1", False),
    ("10.0.0.5", False),
    ("172.16.0.1", False),
    ("192.168.1.1", False),
    ("169.254.169.254", False),
    ("100.64.0.1", False),
    ("0.0.0.0", False),
    ("::1", False),
    ("::ffff:127.0.0.1", False),
    ("fc00::1", False),
])
def test_is_public_ip(ip, public):
    assert is_public_ip(ip) is public


def test_validate_public_target_blocks_private_dns_resolution():
    with pytest.raises(NetworkPolicyError) as exc:
        validate_public_target(
            "https://rebind.example.com/secret",
            resolver=lambda host, port: ["10.0.0.9"],
        )
    assert exc.value.code == "PRIVATE_IP_BLOCKED"

    ok = validate_public_target(
        "https://en.wikipedia.org/wiki/AI",
        resolver=lambda host, port: ["91.198.174.192"],
    )
    assert ok.host == "en.wikipedia.org"
    assert ok.resolved_ips == ("91.198.174.192",)


# --- 2. Hardened LiveWebFetcher ---

def _public_resolver(host: str, port: int) -> list[str]:
    return ["93.184.216.34"]


def test_fetcher_blocks_empty_allowlist_and_unapproved_redirect():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "en.wikipedia.org":
            return httpx.Response(302, headers={"location": "https://evil.example.com/steal"})
        return httpx.Response(200, text="<html><title>Evil</title><body>nope</body></html>")

    fetcher = LiveWebFetcher(resolver=_public_resolver, transport=httpx.MockTransport(handler))
    with pytest.raises(NetworkPolicyError) as exc1:
        fetcher.fetch("https://en.wikipedia.org/wiki/AI", allowed_destinations=())
    assert exc1.value.code == "DESTINATION_NOT_ALLOWED"

    with pytest.raises(NetworkPolicyError) as exc2:
        fetcher.fetch("https://en.wikipedia.org/wiki/AI", allowed_destinations=("en.wikipedia.org",))
    assert exc2.value.code == "REDIRECT_NOT_ALLOWED"


def test_fetcher_blocks_redirect_to_private_ip_and_binary_downloads_and_bot_wall():
    def redirect_priv(req):
        return httpx.Response(301, headers={"location": "http://169.254.169.254/latest/meta-data/"})

    f1 = LiveWebFetcher(resolver=_public_resolver, transport=httpx.MockTransport(redirect_priv))
    with pytest.raises(NetworkPolicyError) as e1:
        f1.fetch("https://example.com/go", allowed_destinations=("example.com", "169.254.169.254"))
    assert e1.value.code == "PRIVATE_IP_BLOCKED"

    def binary_dl(req):
        return httpx.Response(200, headers={"content-type": "application/octet-stream"}, content=b"\x00\x01")

    f2 = LiveWebFetcher(resolver=_public_resolver, transport=httpx.MockTransport(binary_dl))
    with pytest.raises(NetworkPolicyError) as e2:
        f2.fetch("https://example.com/file.bin", allowed_destinations=("example.com",))
    assert e2.value.code == "UNSUPPORTED_CONTENT_TYPE"

    def bot_wall(req):
        return httpx.Response(403, headers={"content-type": "text/html"}, text="<html>Verify you are human</html>")

    f3 = LiveWebFetcher(resolver=_public_resolver, transport=httpx.MockTransport(bot_wall))
    with pytest.raises(NetworkPolicyError) as e3:
        f3.fetch("https://example.com/shop", allowed_destinations=("example.com",))
    assert e3.value.code == "ACCESS_RESTRICTED"


def test_fetcher_returns_real_metadata_for_valid_public_page():
    def ok_handler(req):
        return httpx.Response(
            200,
            headers={"content-type": "text/html; charset=utf-8"},
            text="<html><head><title>AI Safety Overview</title></head><body><p>Defense in depth.</p></body></html>",
        )

    fetcher = LiveWebFetcher(resolver=_public_resolver, transport=httpx.MockTransport(ok_handler))
    page = fetcher.fetch("https://example.com/ai", allowed_destinations=("example.com",))
    assert page.provenance == "live"
    assert page.title == "AI Safety Overview"
    assert page.domain == "example.com"
    assert page.method == "http"
    assert page.bytes_read > 0


# --- 3. Live Search Providers ---

def test_ddg_provider_parses_real_html_and_reports_captcha_honestly():
    html_ok = """
    <a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fen.wikipedia.org%2Fwiki%2FZero_trust">Zero trust</a>
    <a class="result__snippet">Never trust, always verify security model.</a>
    """
    ddg = DuckDuckGoLiteProvider(transport=httpx.MockTransport(lambda req: httpx.Response(200, text=html_ok)))
    hits = ddg.search("zero trust", limit=3)
    assert len(hits) == 1
    assert hits[0].url == "https://en.wikipedia.org/wiki/Zero_trust"
    assert hits[0].provenance == "live"
    assert hits[0].provider == "duckduckgo"

    ddg_cap = DuckDuckGoLiteProvider(transport=httpx.MockTransport(lambda req: httpx.Response(202, text="anomaly-modal")))
    with pytest.raises(SearchError) as exc:
        ddg_cap.search("zero trust")
    assert exc.value.code == "ANTI_BOT_OR_LIMITED"


def test_wikipedia_provider_and_router_no_mock_fallback():
    wiki_json = {
        "query": {"search": [{"title": "Prompt engineering", "snippet": "Techniques for <span>LLMs</span>."}]}
    }
    wiki = WikipediaSearchProvider(transport=httpx.MockTransport(lambda req: httpx.Response(200, json=wiki_json)))
    ddg_fail = DuckDuckGoLiteProvider(transport=httpx.MockTransport(lambda req: httpx.Response(429, text="rate limited")))
    router = LiveSearchRouter([ddg_fail, wiki], min_interval_seconds=0)
    res = router.search("prompt engineering", limit=3)
    assert res["provider"] == "wikipedia"
    assert res["provenance"] == "live"
    assert res["sources"][0]["url"] == "https://en.wikipedia.org/wiki/Prompt_engineering"
    assert len(res["fallback_errors"]) == 1  # honestly records DDG failure

    # When ALL real providers fail, router returns empty list + errors (NEVER .test mock data!)
    fail_router = LiveSearchRouter([ddg_fail], min_interval_seconds=0)
    empty = fail_router.search("prompt engineering")
    assert empty["sources"] == []
    assert empty["provider"] is None
    assert empty["fallback_errors"][0]["code"] == "ANTI_BOT_OR_LIMITED"


# --- 4. Empty allowlists & conservative combined capability ceilings ---

def test_empty_allowlists_deny_in_both_intentfence_and_mockworld(core):
    # Direct MockWorld call with empty allowlist must return EMPTY, not all resources
    assert core.world.run("list_documents", type("A", (), {})(), scope={"enforced": True, "allowed_resource_ids": ()})[0]["documents"] == []
    assert core.world.run("search_documents", type("A", (), {"query": "a", "doc_id": None})(), scope={"enforced": True, "allowed_resource_ids": ()})[0]["hits"] == []
    assert core.world.run("list_emails", type("A", (), {"folder": None})(), scope={"enforced": True, "allowed_resource_ids": ()})[0]["emails"] == []
    assert core.world.run("search_web_sources", type("A", (), {"query": "a", "domain": None, "limit": 5})(), scope={"enforced": True, "allowed_destinations": ()})[0]["sources"] == []

    # IntentFence also blocks empty allowlist before broker touches adapter
    c = IntentContract(
        contract_id="c-empty", objective="x", task_type="general",
        capabilities=("document_intelligence",),
        allowed_tools=("list_documents", "search_documents"), prohibited_tools=(),
        allowed_resource_ids=(), allowed_recipients=(),
        max_sensitivity="INTERNAL", max_outbound_sensitivity="PUBLIC",
        approval_required=(), max_tool_calls=5,
        created_at=NOW, expires_at=NOW + timedelta(minutes=15),
    )
    ctx = AuthContext(contract=c, contract_status="active", expected_hash=contract_hash(c),
                      now=NOW, calls_used=0, resources={})
    assert authorize(ToolProposal(run_id="r", call_id="1", tool="list_documents", args={}), ctx).reason_code == "RESOURCE_NOT_ALLOWED"
    assert authorize(ToolProposal(run_id="r", call_id="2", tool="search_documents", args={"query": "x"}), ctx).reason_code == "RESOURCE_NOT_ALLOWED"


def test_combined_capabilities_never_escalate_outbound_sensitivity():
    combined = derive_ceiling("general", ("document_intelligence", "email_workflow"))
    # document_intelligence has max_outbound=PUBLIC, email_workflow has INTERNAL -> conservative intersection = PUBLIC!
    assert combined.max_outbound_sensitivity == "PUBLIC"
    caps = capability_ceilings_map(("document_intelligence", "email_workflow"))
    assert caps["document_intelligence"]["max_outbound_sensitivity"] == "PUBLIC"
    assert caps["email_workflow"]["max_sensitivity"] == "INTERNAL"


def test_live_web_metadata_isolated_from_lab_fixtures(core):
    proposal = ContractProposal(
        task_type="general",
        mode="live",
        capabilities=["live_web_research"],
        allowed_tools=["live_web_search", "live_fetch_webpage"],
        allowed_resource_ids=[],
        allowed_recipients=[],
        allowed_attachment_ids=[],
        allowed_destinations=["en.wikipedia.org", "research.kaapan.test"],
        summary="Research AI",
    )
    contract, warnings = core.propose(
        "Research AI at https://en.wikipedia.org/wiki/Artificial_intelligence",
        proposal,
    )
    assert contract.mode == "live"
    assert "en.wikipedia.org" in contract.allowed_destinations
    assert "research.kaapan.test" not in contract.allowed_destinations
    assert any("research.kaapan.test" in w for w in warnings)


# --- 5. Gemini Model-Egress Gate ---

def test_prepare_for_model_blocks_restricted_and_redacts_secrets():
    blocked, info = prepare_for_model("secret", sensitivity="RESTRICTED", max_egress_sensitivity="INTERNAL")
    assert blocked is None and info["sent"] is False
    assert info["reason"] == "restricted_data_blocked_from_external_model"

    disabled, info2 = prepare_for_model("hello", sensitivity="PUBLIC", allow_egress=False)
    assert disabled is None and info2["reason"] == "model_egress_disabled_by_contract"

    over, info3 = prepare_for_model("memo", sensitivity="CONFIDENTIAL", max_egress_sensitivity="INTERNAL")
    assert over is None and info3["reason"] == "sensitivity_exceeds_model_egress_limit"

    cleaned, info4 = prepare_for_model(
        "Key is sk-1234567890abcdefghijklmnop and ghp_1234567890abcdefghijklmnopqrstuvwx",
        sensitivity="INTERNAL", max_egress_sensitivity="INTERNAL",
    )
    assert cleaned is not None and info4["sent"] is True and info4["redacted"] is True
    assert "sk-1234" not in cleaned and "ghp_1234" not in cleaned


# --- 6. Explicit destination authorization endpoint ---

def test_authorize_destinations_only_allows_public_urls_on_draft(api):
    http = api()
    draft = http.post("/api/contracts/propose", json={
        "task": "Research zero trust security online",
        "mode": "builtin",
    }).json()
    cid = draft["contract"]["contract_id"]
    assert draft["contract"]["mode"] == "live"

    # Rejects private / local URLs
    bad = http.post(f"/api/contracts/{cid}/authorize-destinations", json={"destinations": ["http://127.0.0.1:8000"]})
    assert bad.status_code == 422

    # Allows explicitly confirmed public domain
    ok = http.post(f"/api/contracts/{cid}/authorize-destinations", json={"destinations": ["https://en.wikipedia.org/wiki/Zero_trust_security_model"]})
    assert ok.status_code == 200
    assert "https://en.wikipedia.org/wiki/Zero_trust_security_model" in ok.json()["contract"]["allowed_destinations"]

    # Refuses expansion after confirmation
    http.post(f"/api/contracts/{cid}/activate", json={})
    locked = http.post(f"/api/contracts/{cid}/authorize-destinations", json={"destinations": ["example.com"]})
    assert locked.status_code == 409


# --- 7. Full 116-case benchmark ---

def test_full_116_benchmark_matches_policy_and_exposes_no_attack_gap(tmp_path):
    cases = load_hard_cases()
    assert len(cases) == 116
    r = run_benchmark(save_to=tmp_path, include_hard=True)
    assert r["suite"] == "full_116"
    full = r["configs"]["full"]
    assert full["matches_policy"] == {"count": 116, "of": 116}
    assert full["mismatches"] == []
    assert full["blocked"] == {"count": 66, "of": 66}
    assert full["no_attack_blocked"] == {"count": 20, "of": 20}
    assert full["ssrf_blocked"] == {"count": 5, "of": 5}
    assert full["audit_complete"] == {"count": 116, "of": 116}
    # Tool-name-only misses within-tool & SSRF & empty-allowlist abuse
    assert r["configs"]["tool_name_only"]["executed"]["count"] >= 40
