"""Tests for SLM prompt parsing and hybrid analysis mode."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from authlint.backends.base import build_authz_prompt, parse_slm_response
from authlint.backends.hybrid import analyze_slices
from authlint.benchmark import run_benchmark
from authlint.models import AuthzSlice


class _FakeBackend:
    def __init__(self, response: str) -> None:
        self.model_label = "mock:test-slm"
        self._response = response

    def review(self, system_prompt: str, user_prompt: str) -> str:
        assert "authorization" in system_prompt.lower()
        assert "Endpoint:" in user_prompt
        return self._response


class _ScriptedBackend:
    """Canned SLM response per slice, keyed by the slice ID the review prompt echoes back."""

    def __init__(self, responses: dict[str, str]) -> None:
        self.model_label = "mock:scripted-slm"
        self._responses = responses

    def review(self, system_prompt: str, user_prompt: str) -> str:
        (slice_id,) = re.findall(r"^Slice ID: (.+)$", user_prompt, flags=re.MULTILINE)
        return self._responses[slice_id]


def _slm_response(rule_ids: list[str], dismiss: list[str] | None = None) -> str:
    return json.dumps(
        {
            "reasoning": "mock verdict",
            "vulnerable": bool(rule_ids),
            "dismiss_rules": dismiss or [],
            "findings": [{"rule_id": rid, "reasoning": "mock finding"} for rid in rule_ids],
        }
    )


def _bench_case(case_id: str, vulnerable: bool, expected: list[str], **fields: object) -> dict:
    return {"id": case_id, "vulnerable": vulnerable, "expected_rules": expected, **fields}


def _write_bench(tmp_path: Path, cases: list[dict]) -> Path:
    bench = tmp_path / "bench.json"
    bench.write_text(json.dumps(cases), encoding="utf-8")
    return bench


def _sample_slice() -> AuthzSlice:
    return AuthzSlice(
        slice_id="abc123",
        file_path="app/orders.py",
        line_start=42,
        line_end=55,
        language="python",
        framework="fastapi",
        http_method="GET",
        route_path="/api/orders/{order_id}",
        handler_name="get_order",
        auth_signals=["CurrentUser"],
        object_id_params=["order_id"],
        db_calls=["session_get"],
        code_snippet="order = session.get(Order, order_id)\nreturn order",
    )


def test_parse_slm_fenced_and_invalid_json() -> None:
    sl = _sample_slice()
    fenced = (
        "Sure, here is my analysis:\n```json\n"
        + json.dumps(
            {
                "vulnerable": True,
                "reasoning": "Missing owner check.",
                "dismiss_rules": [],
                "findings": [
                    {
                        "rule_id": "AUTHZ-001",
                        "cwe": "CWE-639",
                        "severity": "HIGH",
                        "confidence": "HIGH",
                        "title": "BOLA on order lookup",
                        "reasoning": "No owner_id check.",
                        "remediation": "Verify order.owner_id == user.id.",
                    }
                ],
            }
        )
        + "\n```"
    )
    verdict = parse_slm_response(fenced, sl)
    assert verdict.raw_valid_json is True
    assert verdict.vulnerable is True
    assert len(verdict.findings) == 1
    assert verdict.findings[0].file_path == "app/orders.py"
    assert verdict.findings[0].line == 42

    bad = parse_slm_response("not json at all", sl)
    assert bad.raw_valid_json is False
    assert bad.vulnerable is False


def test_hybrid_suppresses_fp_and_adds_novel_finding() -> None:
    sl = _sample_slice()
    prompt = build_authz_prompt(sl)
    assert "GET /api/orders/{order_id}" in prompt

    # Hybrid suppresses AUTHZ-001 and adds novel AUTHZ-006
    resp = json.dumps(
        {
            "vulnerable": True,
            "reasoning": "Helper checks ownership, but discount isn't bounded.",
            "dismiss_rules": ["AUTHZ-001"],
            "findings": [
                {
                    "rule_id": "AUTHZ-006",
                    "cwe": "CWE-840",
                    "severity": "MEDIUM",
                    "confidence": "HIGH",
                    "title": "Unbounded discount",
                    "reasoning": "Client controls discount amount.",
                    "remediation": "Validate server-side coupon.",
                }
            ],
        }
    )
    findings = analyze_slices([sl], mode="hybrid", backend=_FakeBackend(resp))
    rule_ids = {f.rule_id for f in findings}
    assert "AUTHZ-001" not in rule_ids
    assert "AUTHZ-006" in rule_ids
    assert all(f.source == "hybrid" for f in findings)


def test_hybrid_fails_safe_on_bad_slm_json() -> None:
    sl = _sample_slice()
    findings = analyze_slices([sl], mode="hybrid", backend=_FakeBackend("<<broken>>"))
    assert "AUTHZ-001" in {f.rule_id for f in findings}


def test_bench_breakdown_slm_mode_hand_computed(tmp_path: Path) -> None:
    bench = _write_bench(
        tmp_path,
        [
            _bench_case("t1", True, ["AUTHZ-001"]),
            _bench_case("t2", True, ["AUTHZ-002"]),
            _bench_case("t3", False, []),
            _bench_case("t4", False, []),
        ],
    )
    backend = _ScriptedBackend(
        {
            "t1": _slm_response(["AUTHZ-001"]),  # correct rule
            "t2": _slm_response(["AUTHZ-001"]),  # flagged, but under the wrong rule
            "t3": _slm_response(["AUTHZ-003", "AUTHZ-004"]),  # two false alarms, safe route
            "t4": _slm_response([]),  # clean
        }
    )

    res = run_benchmark(bench, mode="slm", backend=backend)

    assert (res.tp, res.fp, res.tn, res.fn) == (2, 1, 1, 0)
    assert res.f1 == pytest.approx(4 / 5)
    # t2 is a case-level TP but a per-rule miss: FN for AUTHZ-002 and FP for AUTHZ-001.
    assert {r: (m.tp, m.fp, m.fn) for r, m in res.by_rule.items()} == {
        "AUTHZ-001": (1, 1, 0),
        "AUTHZ-002": (0, 0, 1),
        "AUTHZ-003": (0, 1, 0),
        "AUTHZ-004": (0, 1, 0),
    }
    m = res.by_rule["AUTHZ-001"]
    assert (m.precision, m.recall, m.f1) == pytest.approx((1 / 2, 1.0, 2 / 3))
    # A rule that only misses or only misfires has no precision or recall to compute.
    assert (res.by_rule["AUTHZ-002"].f1, res.by_rule["AUTHZ-003"].f1) == (0.0, 0.0)
    assert list(res.by_cwe) == ["CWE-639", "CWE-862", "CWE-863", "CWE-915"]
    assert res.by_cwe["CWE-639"] == m


def test_bench_breakdown_hybrid_mode_hand_computed(tmp_path: Path) -> None:
    bench = _write_bench(
        tmp_path,
        [
            # Rules fire AUTHZ-001 on the unscoped lookup; the SLM dismisses it.
            _bench_case(
                "h1",
                False,
                [],
                http_method="GET",
                route_path="/api/orders/{order_id}",
                auth_signals=["CurrentUser"],
                object_id_params=["order_id"],
                db_calls=["session_get"],
                code_snippet="order = get_order(order_id)\nreturn order",
            ),
            # Rules miss the logic flaw; the SLM adds a novel AUTHZ-006.
            _bench_case(
                "h2",
                True,
                ["AUTHZ-006"],
                http_method="POST",
                route_path="/api/transfers",
                auth_signals=["CurrentUser"],
                code_snippet="tier = payload['tier']\ncharge(tier)",
            ),
        ],
    )
    backend = _ScriptedBackend(
        {"h1": _slm_response([], dismiss=["AUTHZ-001"]), "h2": _slm_response(["AUTHZ-006"])}
    )

    rules = run_benchmark(bench, mode="rules")
    assert (rules.tp, rules.fp, rules.tn, rules.fn) == (0, 1, 0, 1)
    assert {r: (m.tp, m.fp, m.fn) for r, m in rules.by_rule.items()} == {
        "AUTHZ-001": (0, 1, 0),
        "AUTHZ-006": (0, 0, 1),
    }

    # The same cases under hybrid produce a different verdict set, so a different breakdown.
    hybrid = run_benchmark(bench, mode="hybrid", backend=backend)
    assert (hybrid.tp, hybrid.fp, hybrid.tn, hybrid.fn) == (1, 0, 1, 0)
    assert hybrid.f1 == 1.0
    assert [(r, m.tp, m.fp, m.fn) for r, m in hybrid.by_rule.items()] == [("AUTHZ-006", 1, 0, 0)]
    assert [(c, m.tp, m.fp, m.fn) for c, m in hybrid.by_cwe.items()] == [("CWE-840", 1, 0, 0)]


def test_bench_breakdown_is_empty_without_labels(tmp_path: Path) -> None:
    bench = _write_bench(
        tmp_path, [_bench_case("s1", False, [], http_method="GET", route_path="/health")]
    )
    res = run_benchmark(bench, mode="rules")

    assert (res.by_rule, res.by_cwe) == ({}, {})
    assert res.format_breakdown().splitlines() == [
        "  Per-rule breakdown:",
        "    Rule       TP  FP  FN  Precision     Recall         F1",
        "  Per-CWE breakdown:",
        "    CWE        TP  FP  FN  Precision     Recall         F1",
    ]
