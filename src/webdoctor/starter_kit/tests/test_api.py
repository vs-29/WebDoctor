"""API check. Set API_PATH to turn it on, for example: API_PATH=/api/health pytest"""

import os

import pytest
from playwright.sync_api import Playwright

API_PATH = os.environ.get("API_PATH")


@pytest.mark.skipif(not API_PATH, reason="API_PATH is not set")
def test_api_answers_with_json(playwright: Playwright, base_url: str):
    api = playwright.request.new_context(base_url=base_url)
    response = api.get(API_PATH)
    assert response.ok, f"{API_PATH} answered {response.status}"
    assert "json" in response.headers.get("content-type", "")
    api.dispose()
