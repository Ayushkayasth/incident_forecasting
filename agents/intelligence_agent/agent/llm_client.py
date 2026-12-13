"""OpenRouter / OpenAI-compatible async LLM client with rate limiting and tool-calling support."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any
from urllib.parse import urlparse

import httpx
from pydantic import BaseModel, Field

from agents.intelligence_agent.collectors.base import IntervalRateLimiter
from agents.intelligence_agent.config.settings import Settings
from agents.intelligence_agent.processors.text_utils import parse_json_object

logger = logging.getLogger(__name__)


class LLMConfigurationError(RuntimeError):
    """Raised when an LLM call is attempted without valid configuration."""


class LLMToolCall(BaseModel):
    """Normalized tool call returned by an OpenAI-compatible chat completion."""

    id: str
    name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    raw_arguments: str = "{}"


class LLMResponse(BaseModel):
    """Normalized response from a chat completion request."""

    content: str = ""
    tool_calls: list[LLMToolCall] = Field(default_factory=list)
    total_tokens: int = 0
    model: str = ""


class OpenAICompatibleLLMClient:
    """Async client for OpenRouter, OpenAI-compatible Gemini, or local Ollama endpoints."""

    def __init__(
        self,
        settings: Settings,
        client: httpx.AsyncClient | None = None,
        rate_limiter: IntervalRateLimiter | None = None,
    ) -> None:
        self.settings = settings
        self._external_client = client
        self._rate_limiter = rate_limiter or IntervalRateLimiter(
            settings.llm_min_interval_seconds
        )

    @property
    def is_configured(self) -> bool:
        """Return True if an API key is configured or the endpoint is a local server."""
        if self.settings.llm_api_key and self.settings.llm_api_key.strip():
            return True
        host = (urlparse(self.settings.llm_base_url).hostname or "").lower()
        return host in {"localhost", "127.0.0.1", "::1"}

    def _build_client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            timeout=self.settings.http_timeout_seconds,
            headers={"User-Agent": self.settings.user_agent},
            follow_redirects=True,
        )

    def _build_headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.settings.llm_api_key:
            headers["Authorization"] = f"Bearer {self.settings.llm_api_key.strip()}"
        if self.settings.llm_site_url:
            headers["HTTP-Referer"] = self.settings.llm_site_url
        if self.settings.llm_app_title:
            headers["X-Title"] = self.settings.llm_app_title
        return headers

    async def chat(
        self,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        json_mode: bool = False,
        temperature: float | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        """Send a chat completion request with retries and rate limiting."""
        if not self.is_configured:
            raise LLMConfigurationError(
                "LLM API key is not configured. Set INTELLIGENCE_LLM_API_KEY (e.g. OpenRouter key)."
            )

        url = f"{self.settings.llm_base_url.rstrip('/')}/chat/completions"
        payload: dict[str, Any] = {
            "model": self.settings.llm_model,
            "messages": messages,
            "temperature": self.settings.llm_temperature if temperature is None else temperature,
            "max_tokens": self.settings.llm_max_tokens if max_tokens is None else max_tokens,
        }
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"
        if json_mode:
            payload["response_format"] = {"type": "json_object"}

        owns_client = self._external_client is None
        client = self._external_client or self._build_client()
        try:
            attempts = self.settings.max_retries + 1
            last_exc: Exception | None = None
            for attempt in range(attempts):
                await self._rate_limiter.wait()
                try:
                    response = await client.post(url, json=payload, headers=self._build_headers())
                    if response.status_code in (429, 500, 502, 503, 504):
                        retry_after = response.headers.get("Retry-After")
                        delay = (
                            float(retry_after)
                            if retry_after and retry_after.isdigit()
                            else min(2.0 ** attempt, 30.0)
                        )
                        if attempt < attempts - 1:
                            logger.warning(
                                "[llm] HTTP %s from %s; retrying in %.1fs",
                                response.status_code,
                                url,
                                delay,
                            )
                            await asyncio.sleep(delay)
                            continue
                    response.raise_for_status()
                    return self._parse_response(response.json())
                except (httpx.TimeoutException, httpx.TransportError, httpx.HTTPStatusError) as exc:
                    last_exc = exc
                    if attempt < attempts - 1 and (
                        not isinstance(exc, httpx.HTTPStatusError)
                        or exc.response.status_code in (429, 500, 502, 503, 504)
                    ):
                        await asyncio.sleep(min(2.0 ** attempt, 30.0))
                        continue
                    raise
            if last_exc:
                raise last_exc
            raise RuntimeError("Unexpected empty retry loop in LLM client")
        finally:
            if owns_client:
                await client.aclose()

    def _parse_response(self, data: dict[str, Any]) -> LLMResponse:
        choices = data.get("choices") or []
        message = choices[0].get("message", {}) if choices else {}
        content = message.get("content") or ""
        if isinstance(content, list):
            content = "".join(
                part.get("text", "") for part in content if isinstance(part, dict)
            )

        parsed_calls: list[LLMToolCall] = []
        for idx, tc in enumerate(message.get("tool_calls") or []):
            fn = tc.get("function") or {}
            raw_args = fn.get("arguments", "{}")
            if isinstance(raw_args, dict):
                args_dict = raw_args
                raw_str = json.dumps(raw_args)
            else:
                raw_str = str(raw_args or "{}")
                args_dict = parse_json_object(raw_str)
            parsed_calls.append(
                LLMToolCall(
                    id=str(tc.get("id") or f"call_{idx}"),
                    name=str(fn.get("name") or ""),
                    arguments=args_dict,
                    raw_arguments=raw_str,
                )
            )

        usage = data.get("usage") or {}
        return LLMResponse(
            content=str(content),
            tool_calls=parsed_calls,
            total_tokens=int(usage.get("total_tokens") or 0),
            model=str(data.get("model") or self.settings.llm_model),
        )
