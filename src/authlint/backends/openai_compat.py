"""OpenAI-compatible backend for Ollama, vLLM, llama.cpp, LiteLLM, or private VPC gateways."""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from collections.abc import Callable

_TRANSIENT_HTTP_CODES = frozenset({429, 500, 502, 503, 504})
_MAX_DELAY_SECONDS = 30.0


def _retry_after_delay(exc: urllib.error.HTTPError) -> float | None:
    """Capped delay from an integer ``Retry-After`` on a 429/503, else ``None``."""
    headers = exc.headers
    if exc.code not in (429, 503) or headers is None:
        return None
    try:
        seconds = int(headers.get("Retry-After"))
    except (TypeError, ValueError):
        return None
    if seconds < 0:
        return None
    return min(_MAX_DELAY_SECONDS, float(seconds))


class OpenAICompatBackend:
    """Pure-stdlib HTTP client for any self-hosted OpenAI-compatible chat endpoint."""

    def __init__(
        self,
        base_url: str = "http://localhost:11434/v1",
        model: str = "qwen2.5-coder:7b",
        api_key: str | None = None,
        timeout: int = 120,
        temperature: float = 0.0,
        max_tokens: int = 512,
        max_retries: int = 2,
        backoff_seconds: float = 1.0,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if max_retries < 0:
            raise ValueError("max_retries must be non-negative")
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key or os.environ.get("AUTHLINT_API_KEY", "")
        self.timeout = timeout
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.max_retries = max_retries
        self.backoff_seconds = backoff_seconds
        self.sleep = sleep
        self.model_label = f"openai:{model}"

    def review(self, system_prompt: str, user_prompt: str) -> str:
        """Review one slice, retrying transient endpoint failures.

        Failed attempt ``n`` (0-based) waits ``backoff_seconds * 2 ** n`` before the
        retry, capped at 30 s; an integer ``Retry-After`` on a 429/503 overrides that
        delay under the same cap.
        """
        url = f"{self.base_url}/chat/completions"
        payload = {
            "model": self.model,
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        for attempt in range(self.max_retries + 1):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                break
            except urllib.error.HTTPError as exc:
                if exc.code not in _TRANSIENT_HTTP_CODES or attempt == self.max_retries:
                    body = exc.read().decode("utf-8", errors="replace")[:300]
                    raise RuntimeError(f"SLM endpoint HTTP {exc.code}: {body}") from exc
                retry_after = _retry_after_delay(exc)
            except urllib.error.URLError as exc:
                if attempt == self.max_retries:
                    raise RuntimeError(f"SLM endpoint unreachable ({url}): {exc.reason}") from exc
                retry_after = None
            backoff = min(_MAX_DELAY_SECONDS, self.backoff_seconds * 2**attempt)
            self.sleep(backoff if retry_after is None else retry_after)

        choices = data.get("choices") or []
        if not choices:
            return ""
        msg = choices[0].get("message") or {}
        return str(msg.get("content") or "")
