"""The AI parts, against stand-ins for the Ollama and Claude servers."""

import asyncio
import json

import pytest
from mcp import Client
from test_har import SECRETS, secret_har
from typer.testing import CliRunner

from webdoctor import agent
from webdoctor.cli import app
from webdoctor.llm import LLMError, open_chat
from webdoctor.mcp_server import server
from webdoctor.models import CheckResult

run_cli = CliRunner().invoke


@pytest.fixture
def ollama(web, monkeypatch):
    """`ollama(reply, ...)` queues replies and returns the list of requests received."""

    def start(*replies):
        seen, queue = [], list(replies)

        def respond(path, headers, body):
            seen.append(json.loads(body))
            reply = queue.pop(0) if len(queue) > 1 else queue[0]
            return 200, {"Content-Type": "application/json"}, json.dumps(
                {"message": {"role": "assistant", **reply}}).encode()

        monkeypatch.setenv("OLLAMA_HOST", web(respond))
        return seen

    return start


def tool(name, **args):
    return {"content": "", "tool_calls": [{"function": {"name": name, "arguments": args}}]}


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


# --- explain ---

def test_explain_sends_only_redacted_data(ollama, har_file):
    seen = ollama({"content": "Fix **it**."})
    result = run_cli(app, ["har", str(har_file), "--explain", "--provider", "ollama"])
    assert result.exit_code == 1  # the HAR has a failed call
    assert "Fix it." in result.output
    assert [s for s in SECRETS if s in json.dumps(seen)] == []


def test_explain_failure_keeps_the_checks(har_file, monkeypatch):
    monkeypatch.setenv("OLLAMA_HOST", "http://127.0.0.1:9")
    result = run_cli(app, ["har", str(har_file), "--explain", "--provider", "ollama", "--json"])
    assert "ollama serve" in result.stderr
    assert json.loads(result.stdout)["checks"][0]["check"] == "har"


def test_claude_without_credentials(har_file, monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("ANTHROPIC_CONFIG_DIR", str(tmp_path))
    result = run_cli(app, ["har", str(har_file), "--explain"])
    assert "No explanation" in result.stderr and "ANTHROPIC_API_KEY" in result.stderr


# --- agent ---

def diagnose(target, **options):
    steps = []
    answer = asyncio.run(agent.diagnose(
        target, "ollama", on_step=lambda name, args: steps.append(name), **options))
    return answer, steps


def test_agent_runs_the_tools_it_chooses(ollama, web):
    site = web(lambda *a: (503, {}, b""))
    seen = ollama(tool("check_redirects", url=site), {"content": "The server is down."})
    answer, steps = diagnose(site, problem="token=SECRET9 fails")
    assert (answer, steps) == ("The server is down.", ["check_redirects"])
    assert "server_error" in seen[1]["messages"][-1]["content"]
    assert "SECRET9" not in json.dumps(seen)
    assert "analyze_har" not in json.dumps(seen[0]["tools"])  # no HAR was given


def test_agent_cannot_contact_other_hosts(ollama):
    seen = ollama(tool("check_redirects", url="http://evil.test/?q=data"), {"content": "done"})
    answer, steps = diagnose("site.test")
    assert steps == []
    assert "Not allowed" in seen[1]["messages"][-1]["content"]


def test_agent_reads_only_the_given_har(ollama, har_file):
    seen = ollama(tool("analyze_har", path="/etc/passwd"), {"content": "done"})
    _, steps = diagnose("site.test", har=str(har_file))
    assert steps == ["analyze_har"]
    assert "secret.har" in seen[1]["messages"][-1]["content"]


def test_agent_stops_after_the_limit(ollama, monkeypatch):
    monkeypatch.setattr(agent, "MAX_ROUNDS", 2)
    seen = ollama(tool("check_dns", host="127.0.0.1"), tool("check_dns", host="127.0.0.1"),
                  {"content": "Not enough evidence."})
    answer, steps = diagnose("127.0.0.1")
    assert answer == "Not enough evidence." and len(steps) == 2
    assert "tools" not in seen[-1]


def test_guard_learns_redirect_hosts():
    guard = agent.HostGuard("site.test")
    assert guard.permits("www.site.test") and not guard.permits("login.test")
    result = CheckResult("redirects", "x", data={"hops": [{"url": "https://login.test/a"}]})
    guard.learn(result.to_dict())
    assert guard.permits("https://login.test/b")


# --- Claude's request format ---

def claude_reply(stop, *content):
    return {"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-5-6",
            "content": list(content), "stop_reason": stop, "stop_sequence": None,
            "usage": {"input_tokens": 1, "output_tokens": 1}}


def test_claude_tool_round_trip(web, monkeypatch):
    seen = []
    thinking = {"type": "thinking", "thinking": "", "signature": "sig"}
    replies = [
        claude_reply("tool_use", thinking,
                     {"type": "tool_use", "id": "t1", "name": "check_dns", "input": {"host": "a"}}),
        claude_reply("end_turn", {"type": "text", "text": "Answer"}),
    ]

    def respond(path, headers, body):
        seen.append(json.loads(body))
        return 200, {"Content-Type": "application/json"}, json.dumps(replies.pop(0)).encode()

    monkeypatch.setenv("ANTHROPIC_BASE_URL", web(respond))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test")
    spec = {"name": "check_dns", "description": "d", "schema": {"type": "object"}}
    chat = open_chat("claude", "system", [spec])
    reply = chat.ask("hi")
    assert reply.tool_calls[0].args == {"host": "a"}
    assert chat.answer_tools([(reply.tool_calls[0], "ok", False)], final=True).text == "Answer"
    assert seen[1]["messages"][1]["content"][0]["signature"] == "sig"
    assert seen[1]["messages"][2]["content"][0]["tool_use_id"] == "t1"
    assert seen[1]["tool_choice"] == {"type": "none"}


def test_claude_refusal_is_an_error(web, monkeypatch):
    body = json.dumps(claude_reply("refusal")).encode()
    monkeypatch.setenv(
        "ANTHROPIC_BASE_URL", web(lambda *a: (200, {"Content-Type": "application/json"}, body)))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test")
    with pytest.raises(LLMError, match="refusal"):
        open_chat("claude", "system").ask("hi")
