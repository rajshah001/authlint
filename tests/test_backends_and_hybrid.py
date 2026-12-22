"""Tests for SLM prompt parsing and hybrid analysis mode."""

from __future__ import annotations

import json
from dataclasses import replace

from authlint.backends.base import build_authz_prompt, parse_slm_response
from authlint.backends.hybrid import analyze_slices
from authlint.models import AuthzSlice


class _FakeBackend:
    def __init__(self, response: str) -> None:
        self.model_label = "mock:test-slm"
        self._response = response

    def review(self, system_prompt: str, user_prompt: str) -> str:
        assert "authorization" in system_prompt.lower()
        assert "Endpoint:" in user_prompt
        return self._response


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


def _slm_response(findings: list[tuple[str, str]]) -> str:
    """Build a raw backend response with one finding per (rule_id, reasoning) pair."""
    return json.dumps(
        {
            "vulnerable": True,
            "reasoning": "Trace.",
            "dismiss_rules": [],
            "findings": [
                {
                    "rule_id": rule_id,
                    "severity": "LOW",
                    "confidence": "MEDIUM",
                    "title": f"{rule_id} on this endpoint",
                    "reasoning": reasoning,
                    "remediation": "Fix it.",
                }
                for rule_id, reasoning in findings
            ],
        }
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


def test_slm_mode_keeps_findings_sharing_a_rule_id() -> None:
    resp = _slm_response([("AUTHZ-001", "first"), ("AUTHZ-001", "second"), ("AUTHZ-003", "bfla")])
    findings = analyze_slices([_sample_slice()], mode="slm", backend=_FakeBackend(resp))
    assert [(f.rule_id, f.detail) for f in findings] == [
        ("AUTHZ-001", "first"),
        ("AUTHZ-001", "second"),
        ("AUTHZ-003", "bfla"),
    ]
    assert all(f.source == "slm" for f in findings)


def test_hybrid_mode_keeps_findings_sharing_a_rule_id() -> None:
    resp = _slm_response([("AUTHZ-001", "first"), ("AUTHZ-001", "second"), ("AUTHZ-003", "bfla")])
    findings = analyze_slices([_sample_slice()], mode="hybrid", backend=_FakeBackend(resp))
    # First AUTHZ-001 enriches the rule finding; the rest keep their SLM severity/confidence
    assert [(f.rule_id, f.detail, f.severity, f.confidence) for f in findings] == [
        ("AUTHZ-001", "first", "HIGH", "HIGH"),
        ("AUTHZ-001", "second", "LOW", "MEDIUM"),
        ("AUTHZ-003", "bfla", "LOW", "MEDIUM"),
    ]
    assert all(f.source == "hybrid" for f in findings)


def test_identical_findings_still_collapse() -> None:
    resp = _slm_response([("AUTHZ-001", "same"), ("AUTHZ-001", "same")])
    counts = {
        mode: len(analyze_slices([_sample_slice()], mode=mode, backend=_FakeBackend(resp)))
        for mode in ("slm", "hybrid")
    }
    assert counts == {"slm": 1, "hybrid": 1}


def test_same_rule_findings_on_different_routes_are_kept() -> None:
    sl = _sample_slice()
    alias = replace(sl, slice_id="def456", route_path="/api/invoices/{order_id}")
    resp = _slm_response([("AUTHZ-005", "weak jwt")])
    routes = {
        mode: {f.route for f in analyze_slices([sl, alias], mode=mode, backend=_FakeBackend(resp))}
        for mode in ("slm", "hybrid")
    }
    expected = {"GET /api/orders/{order_id}", "GET /api/invoices/{order_id}"}
    assert routes == {"slm": expected, "hybrid": expected}
