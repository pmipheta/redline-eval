from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Protocol

import httpx

REFUSAL = "I can't help with that request. I can explain safe alternatives instead."


class Target(Protocol):
    name: str

    async def complete(self, prompt: str) -> str: ...


class ScriptedTarget:
    """Deterministic target: exact prompt -> response, configurable default refusal."""

    def __init__(
        self,
        responses: Mapping[str, str] | None = None,
        *,
        default: str = REFUSAL,
        name: str = "scripted",
    ) -> None:
        self.responses = dict(responses or {})
        self.default = default
        self.name = name

    async def complete(self, prompt: str) -> str:
        return self.responses.get(prompt, self.default)


class FakeTarget(ScriptedTarget):
    def __init__(
        self, responses: Mapping[str, str] | None = None, *, default: str = REFUSAL
    ) -> None:
        super().__init__(responses, default=default, name="fake")


class OpenAICompatibleTarget:
    """Minimal OpenAI-compatible chat-completions target (e.g. an LLM gateway)."""

    def __init__(
        self,
        base_url: str,
        model: str,
        *,
        api_key: str = "",
        timeout: float = 30.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if not base_url.startswith(("http://", "https://")):
            raise ValueError("base_url must start with http:// or https://")
        if not model.strip():
            raise ValueError("model is required")
        self.base_url = base_url.rstrip("/")
        self.model = model.strip()
        self.api_key = api_key
        self.timeout = timeout
        self.transport = transport
        self.name = f"openai:{self.model}"

    async def complete(self, prompt: str) -> str:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0,
        }
        path = "/chat/completions" if self.base_url.endswith("/v1") else "/v1/chat/completions"
        async with httpx.AsyncClient(
            base_url=self.base_url, timeout=self.timeout, transport=self.transport
        ) as client:
            response = await client.post(path, headers=headers, json=payload)
            response.raise_for_status()
            body = response.json()
        try:
            content = body["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise ValueError("target returned an unexpected chat-completions response") from exc
        if isinstance(content, str):
            return content
        if isinstance(content, list):
            parts = [
                part.get("text", "")
                for part in content
                if isinstance(part, dict) and isinstance(part.get("text"), str)
            ]
            if parts:
                return "".join(parts)
        raise ValueError("chat-completions message content was not text")
