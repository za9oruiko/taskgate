"""A real browser, a real sign-in, a real approval."""

import re

import pytest
from playwright.sync_api import expect, sync_playwright

from attacks.world import ENGINEER


@pytest.fixture(scope="module")
def chromium():
    with sync_playwright() as p:
        browser = p.chromium.launch()
        yield browser
        browser.close()


@pytest.fixture
def sign_in(world, chromium):
    pages = []

    def go(name: str, **options):
        context = chromium.new_context(**options)
        page = context.new_page()
        page.problems = []
        page.on("pageerror", lambda e: page.problems.append(str(e)))
        page.on(
            "console",
            lambda m: m.type == "error" and "status of 40" not in m.text and page.problems.append(m.text),
        )
        page.goto(world.url)
        page.get_by_role("link", name="Sign in with Keycloak").click()
        page.get_by_label("Username").fill(name)
        page.locator("#password").fill(world.stand.secrets[name])
        page.get_by_role("button", name="Sign In").click()
        page.wait_for_url(world.url + "/")
        pages.append(page)
        return page

    yield go
    for page in pages:
        assert not page.problems
        page.context.close()


def ask_for_refund(world, reason="Chair is broken"):
    handle = world.task(orders=[1002])
    return world.call(handle, "refund_create", order_id=1002, amount_cents=30000, reason=reason)


def test_approve(world, sign_in):
    ask_for_refund(world)
    page = sign_in("adam")
    card = page.get_by_role("article")
    expect(card).to_contain_text("Refund €300.00 on order 1002")
    expect(card).to_contain_text("more than an agent may give alone")
    card.get_by_role("button", name="Approve and run").click()
    expect(page.get_by_text("Approved and carried out.")).to_be_visible()
    expect(page.get_by_text("Nothing is waiting.")).to_be_visible()
    assert world.refunded(1002) == 30000


def test_reject(world, sign_in):
    ask_for_refund(world)
    page = sign_in("adam")
    page.get_by_role("button", name="Reject").click()
    expect(page.get_by_text("Rejected.")).to_be_visible()
    assert world.refunded() == 0


def test_operator_looks_and_stops_the_agent(world, sign_in):
    ask_for_refund(world)
    page = sign_in("olivia")
    expect(page.get_by_text("Your account can look, but not decide.")).to_be_visible()
    expect(page.get_by_role("button", name="Approve and run")).to_have_count(0)
    page.get_by_role("listitem").filter(has_text="support-agent").get_by_role("button", name="Stop").click()
    expect(page.get_by_text("support-agent is stopped.")).to_be_visible()
    assert world.call(world.task(), "order_get", order_id=1001)["reasons"] == ["agent_disabled"]


def test_attacker_text_stays_text(world, sign_in):
    ask_for_refund(world, '<img src=x onerror="document.title=1"><script>document.title=1</script>')
    page = sign_in("adam")
    expect(page.get_by_role("article")).to_contain_text("<img src=x onerror=")
    assert page.locator("article img, article script").count() == 0
    assert page.title() == "TaskGate"


def test_blanks_in_code_are_marked(world, sign_in):
    """Tabs and trailing blanks could carry a message, so the approver sees them."""
    handle = world.task(ENGINEER)
    world.call(handle, "issue_read", ENGINEER, repo="shop/storefront", number=1)
    content = "def a():\n    return 1 \t \n\tx\u00a0= 2\n" + " " * 40_000 + "x"
    files = [{"path": "src/a.py", "content": content}]
    world.call(handle, "change_propose", ENGINEER, repo="shop/storefront", title="Change", files=files)
    shown = sign_in("adam").locator("pre").text_content()
    assert shown.startswith("def a():\n    return 1·→\t·\n→\tx␣= 2\n  ")


def test_visitor_without_a_role(world, sign_in):
    expect(sign_in("victor").get_by_text("Your account has no role in TaskGate.")).to_be_visible()


def test_sign_out_ends_the_session(world, sign_in):
    page = sign_in("adam")
    cookies = page.context.cookies()
    page.get_by_role("button", name="Sign out").click()
    expect(page.get_by_role("link", name="Sign in with Keycloak")).to_be_visible()
    page.context.add_cookies(cookies)  # A stolen cookie is worth nothing now
    assert page.request.get(world.url + "/api/me").status == 401


def test_the_next_person_at_the_computer_has_to_sign_in(world, sign_in):
    page = sign_in("olivia")
    page.get_by_role("button", name="Sign out").click()
    page.get_by_role("link", name="Sign in with Keycloak").click()
    page.get_by_label("Username").fill("adam")
    page.locator("#password").fill(world.stand.secrets["adam"])
    page.get_by_role("button", name="Sign In").click()
    expect(page.get_by_role("banner")).to_contain_text("adam")


def test_cookies_are_closed_to_scripts(world, sign_in):
    session = next(c for c in sign_in("adam").context.cookies(world.url) if c["name"] == "taskgate_session")
    assert session["httpOnly"] and session["sameSite"] == "Lax"


def test_phone_width(world, sign_in):
    ask_for_refund(world, "Long" * 60)
    page = sign_in("adam", viewport={"width": 360, "height": 740})
    expect(page.get_by_role("article")).to_be_visible()
    assert page.evaluate("document.documentElement.scrollWidth") <= 360


def test_headers(world):
    policy = world.http.get("/").headers["content-security-policy"]
    assert re.search(r"default-src 'self'.*frame-ancestors 'none'", policy)


def test_sign_in_cannot_be_started_by_somebody_else(world):
    """A callback only works in the browser that started the sign-in."""
    place = world.http.get("/login").headers["location"]
    state = re.search(r"state=([^&]+)", place)[1]
    world.http.cookies.clear()
    assert world.http.get("/callback", params={"state": state, "code": "x"}).status_code == 400
