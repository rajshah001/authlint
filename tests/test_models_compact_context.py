"""Tests for AuthzSlice.compact_context() budget handling."""

from __future__ import annotations

import re

import pytest

from authlint.models import AuthzSlice

SHORT_CODE = "order = session.get(Order, order_id)\nreturn order"
LONG_CODE = "\n".join(f"    step_{i} = compute(order, {i})" for i in range(400))
HELPER = (
    "def owned_order(db, order_id, user_id):\n"
    "    return db.query(Order).filter_by(id=order_id, owner_id=user_id).first()"
)
HEADER = [
    "Slice ID: abc123",
    "Framework: fastapi (python)",
    "Endpoint: GET /api/orders/{order_id}",
    "Handler: get_order (app/orders.py:42-55)",
    "Auth Signals: CurrentUser",
    "Object/User ID Params: order_id",
    "DB/State Calls: session_get",
]
HANDLER = ["", "Handler Code:", "```python", *SHORT_CODE.split("\n"), "```"]
HELPERS = ["", "Linked Helpers / Middlewares:", "```python", *HELPER.split("\n"), "```"]


def _slice(
    code: str = SHORT_CODE,
    helpers: list[str] | None = None,
    language: str = "python",
) -> AuthzSlice:
    return AuthzSlice(
        slice_id="abc123",
        file_path="app/orders.py",
        line_start=42,
        line_end=55,
        language=language,
        framework="fastapi",
        http_method="get",
        route_path="/api/orders/{order_id}",
        handler_name="get_order",
        auth_signals=["CurrentUser"],
        object_id_params=["order_id"],
        db_calls=["session_get"],
        code_snippet=code,
        helper_snippets=[HELPER] if helpers is None else helpers,
    )


def _kept_handler(out: str) -> tuple[str, int]:
    """Return the handler code kept before the truncation marker and the reported cut."""
    body, note = out.split("Handler Code:\n```python\n", 1)[1].split("\n# ... [truncated: ", 1)
    return body, int(re.match(r"\d+", note).group())


def test_under_limit_output_is_unchanged() -> None:
    expected = "\n".join([*HEADER, *HANDLER, *HELPERS])
    assert _slice().compact_context() == expected
    assert _slice().compact_context(max_chars=len(expected)) == expected
    assert _slice(helpers=[]).compact_context() == "\n".join([*HEADER, *HANDLER])
    capped = _slice(helpers=["x = 1\n" * 400] * 5).compact_context(max_chars=10_000)
    assert capped.count("```python") == 4
    assert "x = 1\n" * 200 in capped
    assert "x = 1\n" * 201 not in capped


def test_over_limit_cuts_handler_on_a_line_boundary_and_keeps_helper() -> None:
    code = LONG_CODE.strip()
    out = _slice(LONG_CODE).compact_context(max_chars=1500)
    kept, cut = _kept_handler(out)
    assert len(out) <= 1500
    assert cut == len(code) - len(kept) > 0
    assert code.startswith(kept + "\n")
    next_line = code[len(kept) + 1 :].split("\n", 1)[0]
    assert next_line not in out
    assert len(out) + len(next_line) + 1 > 1500  # nothing that would have fit was cut
    assert f"```python\n{HELPER}\n```" in out
    assert out.count("```") == 4
    assert out.endswith("```")


def test_handler_that_fits_keeps_whole_helpers_while_they_fit() -> None:
    big = "def check(owner):\n" + "    verify(owner)\n" * 30
    out = _slice(helpers=[big, big, big]).compact_context(max_chars=1700)
    assert len(out) <= 1700
    assert f"```python\n{SHORT_CODE}\n" in out
    assert out.count("def check(owner):") == 2
    assert "[truncated: 1 of 3 helper snippets omitted]" in out
    assert len(out) + len(f"```python\n{big}\n```") + 1 > 1700  # the third would not fit
    assert out.count("```") == 6


def test_helper_that_cannot_fit_is_omitted_but_reported() -> None:
    huge = "def check(owner):\n" + "    verify(owner)\n" * 200
    out = _slice(helpers=[huge]).compact_context(max_chars=1000)
    assert len(out) <= 1000
    assert f"```python\n{SHORT_CODE}\n" in out
    assert "Linked Helpers" not in out
    assert "[truncated: 1 of 1 helper snippets omitted]" in out
    assert out.count("```") == 2


def test_one_char_over_limit_is_marked_not_sliced() -> None:
    sl = _slice()
    full = sl.compact_context()
    out = sl.compact_context(max_chars=len(full) - 1)
    assert len(out) <= len(full) - 1
    assert "[truncated: " in out
    assert out.endswith("```")
    assert out.count("```") % 2 == 0


def test_context_never_exceeds_max_chars_and_stays_well_formed() -> None:
    sl = _slice(LONG_CODE, helpers=[HELPER, "def audit(event):\n    log(event)\n"])
    full_lines = set(sl.compact_context(max_chars=10**9).split("\n"))
    for max_chars in [*range(0, 4200, 13), 5200, 99_999, -1]:
        out = sl.compact_context(max_chars=max_chars)
        assert len(out) <= max(max_chars, 0), max_chars
        assert out.count("```") % 2 == 0, max_chars
        lines = out.split("\n") if out else []
        assert all(line in full_lines or line.startswith("# ... [truncated: ") for line in lines), (
            max_chars
        )


@pytest.mark.parametrize("max_chars", [-5, 0, 1, 12])
def test_tiny_max_chars_is_safe(max_chars: int) -> None:
    assert _slice(LONG_CODE).compact_context(max_chars=max_chars) == ""


def test_max_chars_too_small_for_a_handler_keeps_whole_header_lines() -> None:
    out = _slice(LONG_CODE).compact_context(max_chars=60)
    assert out == "Slice ID: abc123\nFramework: fastapi (python)"


def test_marker_is_a_comment_in_the_slice_language() -> None:
    out = _slice(LONG_CODE, language="javascript").compact_context(max_chars=1500)
    assert "\n// ... [truncated: " in out


def test_output_is_deterministic() -> None:
    for max_chars in (5200, 1500, 60):
        first = _slice(LONG_CODE).compact_context(max_chars)
        assert first == _slice(LONG_CODE).compact_context(max_chars)
        assert first == _slice(LONG_CODE).compact_context(max_chars)
