"""Needs Chromium, Chrome or Edge. Skipped, not passed, when none is installed."""
import pytest

from app.inspect import html_inspector


@pytest.fixture(scope="module", autouse=True)
def browser():
    try:
        html_inspector._with_browser("<p>x</p>")
    except Exception:
        pytest.skip("no browser installed")


@pytest.mark.parametrize("html,reason", [
    ('<style>.a{display:none}</style><div class="a">secret</div>', "display: none"),
    ('<style>.a{opacity:0}</style><div class="a"><b>secret</b></div>', "transparent (opacity)"),
    ('<p style="color:#fff;background:#fff">secret</p>', "same colour as background"),
    ('<p style="color:transparent">secret</p>', "transparent (colour)"),
    ('<p style="font-size:1px">secret</p>', "tiny text"),
    ('<p style="position:absolute;left:-9999px">secret</p>', "off screen"),
    ('<!-- secret -->', "HTML comment"),
])
def test_hidden_text_is_found(html, reason):
    r = html_inspector.inspect_html(f"<p>Shown</p>{html}")
    assert (r.method, r.visible_text) == ("browser", "Shown")
    assert r.hidden == [{"text": "secret", "reason": reason}]
