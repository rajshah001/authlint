"""Tests for transient-failure retries in the OpenAI-compatible SLM backend."""

from __future__ import annotations

import http.client
import io
import json
import time
import urllib.error
import urllib.request

import pytest

from authlint.backends.openai_compat import OpenAICompatBackend

_URL = "http://localhost:11434/v1/chat/completions"
_UROPEN = "authlint.backends.openai_compat.urllib.request.urlopen"


def _ok(content: str = "verdict") -> io.BytesIO:
    return io.BytesIO(json.dumps({"choices": [{"message": {"content": content}}]}).encode("utf-8"))


def _http_error(code: int, retry_after: str | None = None) -> urllib.error.HTTPError:
    hdrs = http.client.HTTPMessage()
    if retry_after is not None:
        hdrs["Retry-After"] = retry_after
    return urllib.error.HTTPError(_URL, code, "error", hdrs, io.BytesIO(b"upstream busy"))


def _url_error() -> urllib.error.URLError:
    return urllib.error.URLError("connection reset")


class _Endpoint:
    """Scripted urlopen stand-in that records every request and every sleep."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, outcomes: list[object]) -> None:
        self.outcomes = list(outcomes)
        self.calls: list[urllib.request.Request] = []
        self.sleeps: list[float] = []
        monkeypatch.setattr(_UROPEN, self._urlopen)

    def _urlopen(self, req: urllib.request.Request, timeout: int) -> object:
        self.calls.append(req)
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    def backend(self, **kwargs: object) -> OpenAICompatBackend:
        return OpenAICompatBackend(api_key="", sleep=self.sleeps.append, **kwargs)


@pytest.mark.parametrize("code", [429, 500, 502, 503, 504])
def test_success_after_one_transient_http_error(monkeypatch: pytest.MonkeyPatch, code: int) -> None:
    ep = _Endpoint(monkeypatch, [_http_error(code), _ok("all clear")])
    assert ep.backend().review("system", "user") == "all clear"
    assert len(ep.calls) == 2
    assert ep.sleeps == [1.0]
    assert (ep.calls[1].full_url, ep.calls[1].data) == (ep.calls[0].full_url, ep.calls[0].data)


@pytest.mark.parametrize(
    ("code", "retry_after", "expected"),
    [(429, "2", [2.0]), (503, "2", [2.0]), (429, "0", [0.0]), (429, "3600", [30.0])],
)
def test_integer_retry_after_replaces_backoff_delay(
    monkeypatch: pytest.MonkeyPatch, code: int, retry_after: str, expected: list[float]
) -> None:
    ep = _Endpoint(monkeypatch, [_http_error(code, retry_after), _ok()])
    ep.backend().review("system", "user")
    assert ep.sleeps == expected


@pytest.mark.parametrize("retry_after", ["soon", "1.5", "", "Wed, 21 Oct 2035 07:28:00 GMT", "-5"])
def test_malformed_retry_after_is_ignored(
    monkeypatch: pytest.MonkeyPatch, retry_after: str
) -> None:
    ep = _Endpoint(monkeypatch, [_http_error(429, retry_after), _ok()])
    ep.backend().review("system", "user")
    assert ep.sleeps == [1.0]


def test_retry_after_is_only_honoured_on_429_and_503(monkeypatch: pytest.MonkeyPatch) -> None:
    ep = _Endpoint(monkeypatch, [_http_error(500, "2"), _ok()])
    ep.backend().review("system", "user")
    assert ep.sleeps == [1.0]


def test_lowercase_retry_after_header_is_honoured(monkeypatch: pytest.MonkeyPatch) -> None:
    hdrs = http.client.HTTPMessage()
    hdrs["retry-after"] = "3"
    err = urllib.error.HTTPError(_URL, 503, "error", hdrs, io.BytesIO(b"busy"))
    ep = _Endpoint(monkeypatch, [err, _ok()])
    ep.backend().review("system", "user")
    assert ep.sleeps == [3.0]


def test_transient_http_error_without_headers_is_retried(monkeypatch: pytest.MonkeyPatch) -> None:
    err = urllib.error.HTTPError(_URL, 503, "error", None, io.BytesIO(b"busy"))
    ep = _Endpoint(monkeypatch, [err, _ok("recovered")])
    assert ep.backend().review("system", "user") == "recovered"
    assert ep.sleeps == [1.0]


def test_exhaustion_raises_runtime_error_with_last_status(monkeypatch: pytest.MonkeyPatch) -> None:
    ep = _Endpoint(monkeypatch, [_http_error(503) for _ in range(3)])
    with pytest.raises(RuntimeError, match="HTTP 503") as exc_info:
        ep.backend().review("system", "user")
    assert str(exc_info.value) == "SLM endpoint HTTP 503: upstream busy"
    assert isinstance(exc_info.value.__cause__, urllib.error.HTTPError)
    assert len(ep.calls) == 3
    assert ep.sleeps == [1.0, 2.0]


@pytest.mark.parametrize("code", [400, 401, 404, 501])
def test_non_transient_http_error_raises_at_once(
    monkeypatch: pytest.MonkeyPatch, code: int
) -> None:
    ep = _Endpoint(monkeypatch, [_http_error(code), _ok()])
    with pytest.raises(RuntimeError, match=f"HTTP {code}"):
        ep.backend().review("system", "user")
    assert len(ep.calls) == 1
    assert ep.sleeps == []


def test_url_error_is_retried(monkeypatch: pytest.MonkeyPatch) -> None:
    ep = _Endpoint(monkeypatch, [_url_error(), _ok("recovered")])
    assert ep.backend().review("system", "user") == "recovered"
    assert len(ep.calls) == 2
    assert ep.sleeps == [1.0]


def test_url_error_exhaustion_raises_runtime_error(monkeypatch: pytest.MonkeyPatch) -> None:
    ep = _Endpoint(monkeypatch, [_url_error() for _ in range(3)])
    with pytest.raises(RuntimeError) as exc_info:
        ep.backend().review("system", "user")
    assert str(exc_info.value) == f"SLM endpoint unreachable ({_URL}): connection reset"
    assert isinstance(exc_info.value.__cause__, urllib.error.URLError)
    assert len(ep.calls) == 3
    assert ep.sleeps == [1.0, 2.0]


def test_backoff_doubles_and_is_capped(monkeypatch: pytest.MonkeyPatch) -> None:
    ep = _Endpoint(monkeypatch, [_http_error(503) for _ in range(4)])
    with pytest.raises(RuntimeError, match="HTTP 503"):
        ep.backend(max_retries=3, backoff_seconds=10.0).review("system", "user")
    assert len(ep.calls) == 4
    assert ep.sleeps == [10.0, 20.0, 30.0]


def test_retry_budget_is_shared_across_failure_types(monkeypatch: pytest.MonkeyPatch) -> None:
    ep = _Endpoint(
        monkeypatch,
        [_http_error(503), _url_error(), _http_error(429, "5"), _ok("recovered")],
    )
    assert ep.backend(max_retries=3).review("system", "user") == "recovered"
    assert len(ep.calls) == 4
    assert ep.sleeps == [1.0, 2.0, 5.0]


def test_zero_max_retries_makes_one_attempt(monkeypatch: pytest.MonkeyPatch) -> None:
    ep = _Endpoint(monkeypatch, [_http_error(503), _ok()])
    with pytest.raises(RuntimeError, match="HTTP 503"):
        ep.backend(max_retries=0).review("system", "user")
    assert len(ep.calls) == 1
    assert ep.sleeps == []


def test_negative_max_retries_raises_value_error() -> None:
    with pytest.raises(ValueError, match="max_retries"):
        OpenAICompatBackend(api_key="", max_retries=-1)


def test_2xx_without_choices_returns_empty_and_is_not_retried(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ep = _Endpoint(monkeypatch, [io.BytesIO(b'{"choices": []}'), _ok()])
    assert ep.backend().review("system", "user") == ""
    assert len(ep.calls) == 1
    assert ep.sleeps == []


def test_default_construction_still_works(monkeypatch: pytest.MonkeyPatch) -> None:
    ep = _Endpoint(monkeypatch, [_ok("defaults")])
    backend = OpenAICompatBackend(api_key="")
    assert (backend.max_retries, backend.backoff_seconds) == (2, 1.0)
    assert backend.sleep is time.sleep
    assert backend.review("system", "user") == "defaults"
    assert len(ep.calls) == 1
