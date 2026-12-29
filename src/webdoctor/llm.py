"""One small chat interface over two models: Claude (cloud) and Ollama (local)."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any, Protocol

import anthropic
import httpx

DEFAULT_MODELS = {"claude": "claude-opus-5-6", "ollama": "qwen3"}
MAX_TOKENS = 16000
NO_CREDENTIALS = (
    "No Claude credentials found. Set ANTHROPIC_API_KEY, "
    "or use a local model with --provider ollama."
)


class LLMError(RuntimeError):
    """The model could not be reached or gave no usable answer."""


@dataclass
class ToolCall:
    id: str
    name: str
    args: dict[str, Any]


@dataclass
class Reply:
    text: str
    tool_calls: list[ToolCall] = field(default_factory=list)


class Chat(Protocol):
    """A conversation. It keeps its own history in the provider's format."""

    label: str

    def ask(self, text: str) -> Reply: ...

    def answer_tools(
        self, results: list[tuple[ToolCall, str, bool]], final: bool = False
    ) -> Reply:
        """Send (call, output, is_error) results. With `final`, the model must now conclude."""


class ClaudeChat:
    def __init__(self, system: str, tools: list[dict[str, Any]], model: str):
        self.label = f"Claude ({model})"
        self.model, self.system = model, system
        self.tools = [
            {"name": t["name"], "description": t["description"], "input_schema": t["schema"]}
            for t in tools
        ]
        self.messages: list[dict[str, Any]] = []
        self.client = anthropic.Anthropic()

    def ask(self, text: str) -> Reply:
        self.messages.append({"role": "user", "content": text})
        return self._send()

    def answer_tools(
        self, results: list[tuple[ToolCall, str, bool]], final: bool = False
    ) -> Reply:
        self.messages.append({"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": call.id, "content": output, "is_error": bad}
            for call, output, bad in results
        ]})
        return self._send(final)

    def _send(self, final: bool = False) -> Reply:
        extra: dict[str, Any] = {}
        if self.tools:
            extra["tools"] = self.tools
            if final:
                extra["tool_choice"] = {"type": "none"}
        try:
            response = self.client.beta.messages.create(
                model=self.model,
                max_tokens=MAX_TOKENS,
                system=self.system,
                messages=self.messages,
                output_config={"effort": "medium"},
                cache_control={"type": "ephemeral"},
                # If a safety filter declines a request, let another model answer it.
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
                **extra,
            )
        except anthropic.AuthenticationError as exc:
            raise LLMError("Claude rejected the API key. Check ANTHROPIC_API_KEY.") from exc
        except anthropic.NotFoundError as exc:
            raise LLMError(f"Claude has no model named '{self.model}'.") from exc
        except anthropic.RateLimitError as exc:
            raise LLMError("Claude's rate limit was reached. Try again in a minute.") from exc
        except anthropic.APIStatusError as exc:
            raise LLMError(f"Claude returned an error ({exc.status_code}): {exc.message}") from exc
        except anthropic.APIConnectionError as exc:
            raise LLMError("Could not reach the Claude API. Check your connection.") from exc
        except (anthropic.AnthropicError, TypeError) as exc:
            # The SDK raises these before sending when it finds no credentials.
            raise LLMError(NO_CREDENTIALS) from exc

        if response.stop_reason not in ("end_turn", "tool_use"):
            raise LLMError(f"Claude stopped early ({response.stop_reason}).")
        # Send the content back unchanged, because it can hold thinking blocks.
        self.messages.append({"role": "assistant", "content": response.content})
        calls = [ToolCall(b.id, b.name, dict(b.input))
                 for b in response.content if b.type == "tool_use"]
        text = "\n".join(b.text for b in response.content if b.type == "text").strip()
        return Reply(text, calls if response.stop_reason == "tool_use" else [])


class OllamaChat:
    def __init__(self, system: str, tools: list[dict[str, Any]], model: str):
        self.label = f"Ollama ({model}, on this machine)"
        self.model = model
        host = os.environ.get("OLLAMA_HOST") or "http://localhost:11434"
        self.base = (host if "://" in host else f"http://{host}").rstrip("/")
        if self.base not in ("http://localhost:11434", "http://127.0.0.1:11434"):
            self.label = f"Ollama ({model}, at {self.base})"
        self.tools = [
            {"type": "function", "function": {
                "name": t["name"], "description": t["description"], "parameters": t["schema"]}}
            for t in tools
        ]
        self.messages: list[dict[str, Any]] = [{"role": "system", "content": system}]

    def ask(self, text: str) -> Reply:
        self.messages.append({"role": "user", "content": text})
        return self._send()

    def answer_tools(
        self, results: list[tuple[ToolCall, str, bool]], final: bool = False
    ) -> Reply:
        self.messages += [
            {"role": "tool", "tool_name": call.name, "content": output}
            for call, output, _ in results
        ]
        return self._send(final)

    def _send(self, final: bool = False) -> Reply:
        body: dict[str, Any] = {"model": self.model, "messages": self.messages, "stream": False}
        if self.tools and not final:
            body["tools"] = self.tools
        try:
            response = httpx.post(f"{self.base}/api/chat", json=body, timeout=600)
            data = response.json()
        except httpx.ConnectError as exc:
            raise LLMError(f"Ollama is not running at {self.base}. Start it with: ollama serve"
                           ) from exc
        except (httpx.HTTPError, ValueError) as exc:
            raise LLMError(f"Ollama gave no usable answer: {exc}") from exc
        if response.status_code == 404:
            raise LLMError(f"Ollama does not have {self.model}. Run: ollama pull {self.model}")
        if response.is_error or "message" not in data:
            raise LLMError(f"Ollama returned an error: {data.get('error', response.status_code)}")
        message = data["message"]
        self.messages.append(message)
        calls = []
        for i, item in enumerate(message.get("tool_calls") or []):
            function = item.get("function") or {}
            args = function.get("arguments") or {}
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except ValueError:
                    args = {}
            calls.append(ToolCall(str(i), str(function.get("name", "")), dict(args)))
        return Reply(str(message.get("content") or "").strip(), calls)


def open_chat(
    provider: str, system: str, tools: list[dict[str, Any]] | None = None, model: str | None = None
) -> Chat:
    if provider not in DEFAULT_MODELS:
        raise LLMError(f"Unknown provider '{provider}'. Use claude or ollama.")
    chat = ClaudeChat if provider == "claude" else OllamaChat
    try:
        return chat(system, tools or [], model or DEFAULT_MODELS[provider])
    except anthropic.AnthropicError as exc:
        raise LLMError(f"{NO_CREDENTIALS} ({exc})") from exc
