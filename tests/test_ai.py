"""The MCP server, called the way an AI app calls it."""

import asyncio
import json

import pytest
from mcp import Client
from test_har import SECRETS, secret_har

from webdoctor.mcp_server import server


@pytest.fixture
def har_file(tmp_path):
    file = tmp_path / "secret.har"
    file.write_text(json.dumps(secret_har()))
    return file


# --- MCP ---

def call(name, **args):
    async def go():
        async with Client(server) as client:
            return await client.call_tool(name, args)

    return asyncio.run(go())


def test_mcp_lists_tools():
    async def go():
        async with Client(server) as client:
            return (await client.list_tools()).tools

    tools = asyncio.run(go())
    assert {t.name for t in tools} == {"diagnose_site", "check_dns", "check_tls",
                                       "check_redirects", "check_latency", "analyze_har"}
    assert all(t.description and t.annotations.read_only_hint for t in tools)


def test_mcp_har_result_has_no_secrets(har_file):
    result = call("analyze_har", path=str(har_file))
    assert result.structured_content["data"]["requests"] == 1
    assert [s for s in SECRETS if s in result.model_dump_json()] == []


def test_mcp_redirect_result_has_no_secrets(web):
    url = web(lambda path, *a: (302, {"Location": "/in?code=QUERY1"}, b"") if path == "/"
              else (200, {}, b""))
    result = call("check_redirects", url=url)
    assert result.structured_content["status"] == "ok"
    assert "QUERY1" not in result.model_dump_json()


def test_mcp_reports_bad_input():
    result = call("check_tls", host="ftp://x")
    assert result.is_error and "Only http and https" in result.content[0].text
