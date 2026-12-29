"""Smoke tests: is the home page up, and does it load without errors?"""

import re

from playwright.sync_api import Page, expect


def test_home_page_loads(page: Page):
    response = page.goto("/")
    assert response is not None and response.ok, f"The home page answered {response.status}"
    expect(page).to_have_title(re.compile(r"\S"))


def test_home_page_has_no_errors(page: Page):
    problems = []
    page.on("pageerror", lambda error: problems.append(f"script error: {error}"))
    page.on("requestfailed", lambda r: problems.append(f"no response: {r.url} ({r.failure})"))
    page.on("response", lambda r: problems.append(f"{r.status}: {r.url}") if r.status >= 400
            else None)

    page.goto("/")
    page.wait_for_timeout(1000)  # time for the page's scripts to make their first calls

    assert not problems, "\n".join(problems)


def test_unknown_page_returns_404(page: Page):
    response = page.goto("/this-page-does-not-exist-webdoctor")
    assert response is not None and response.status == 404
