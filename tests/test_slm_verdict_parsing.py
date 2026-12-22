"""Regression tests for untrusted SLM verdict fields: rule ids and the vulnerable flag."""

from __future__ import annotations

import json
from typing import Any

import pytest

from authlint.backends.base import parse_slm_response
from authlint.backends.hybrid import analyze_slices
from authlint.formatters import render_sarif
from authlint.models import AuthzSlice, ScanReport
from authlint.rules import RULE_CATALOG

_MODEL_META = {"cwe": "CWE-999", "title": "Invented rule", "reasoning": "No ownership check."}


class _CannedBackend:
    """Replay a single canned SLM reply."""

    model_label = "mock:test-slm"

    def __init__(self, reply: dict[str, Any]) -> None:
        self._reply = json.dumps(reply)

    def review(self, system_prompt: str, user_prompt: str) -> str:
        return self._reply


def _slice() -> AuthzSlice:
    # The ownership check keeps deterministic rules quiet, so hybrid surfaces SLM-only findings.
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
        code_snippet=(
            "order = session.get(Order, order_id)\n"
            "if order.owner_id != current_user.id:\n"
            "    raise HTTPException(404)\n"
            "return order"
        ),
    )


@pytest.mark.parametrize(
    "item",
    [
        pytest.param({"rule_id": "AUTHZ-999", **_MODEL_META}, id="unknown-id"),
        pytest.param({**_MODEL_META}, id="missing-id"),
        pytest.param({"rule_id": None, **_MODEL_META}, id="null-id"),
        pytest.param({"rule_id": " ", **_MODEL_META}, id="blank-id"),
    ],
)
def test_unknown_or_missing_rule_id_maps_to_authz_001(item: dict[str, Any]) -> None:
    reply = json.dumps({"vulnerable": True, "findings": [item]})
    (finding,) = parse_slm_response(reply, _slice()).findings
    assert finding.rule_id == "AUTHZ-001"
    assert finding.cwe == RULE_CATALOG["AUTHZ-001"]["cwe"]
    assert finding.title == RULE_CATALOG["AUTHZ-001"]["title"]
    assert finding.detail == "No ownership check."


def test_known_rule_id_keeps_model_cwe_and_title() -> None:
    item = {"rule_id": "authz-002", "cwe": "CWE-862", "title": "Anonymous order read"}
    reply = json.dumps({"vulnerable": True, "findings": [item]})
    (finding,) = parse_slm_response(reply, _slice()).findings
    assert finding.rule_id == "AUTHZ-002"
    assert finding.cwe == "CWE-862"
    assert finding.title == "Anonymous order read"


@pytest.mark.parametrize("flag", ["false", "False", "FALSE", "yes", 1])
def test_non_true_vulnerable_flag_drops_findings(flag: Any) -> None:
    reply = json.dumps({"vulnerable": flag, "findings": [{"rule_id": "AUTHZ-002"}]})
    verdict = parse_slm_response(reply, _slice())
    assert verdict.vulnerable is False
    assert verdict.findings == []
    assert verdict.raw_valid_json is True


@pytest.mark.parametrize("flag", [True, "true", "True", "TRUE"])
@pytest.mark.parametrize("has_findings", [True, False], ids=["with-finding", "without-finding"])
def test_true_vulnerable_flag_is_vulnerable(flag: Any, has_findings: bool) -> None:
    findings = [{"rule_id": "AUTHZ-002"}] if has_findings else []
    verdict = parse_slm_response(json.dumps({"vulnerable": flag, "findings": findings}), _slice())
    assert verdict.vulnerable is True
    assert [f.rule_id for f in verdict.findings] == (["AUTHZ-002"] if has_findings else [])


@pytest.mark.parametrize("mode", ["slm", "hybrid"])
def test_sarif_rule_ids_resolve_in_slm_and_hybrid_modes(mode: str) -> None:
    backend = _CannedBackend(
        {"vulnerable": True, "findings": [{"rule_id": "AUTHZ-999", **_MODEL_META}]}
    )
    findings = analyze_slices([_slice()], mode=mode, backend=backend)
    assert [f.rule_id for f in findings] == ["AUTHZ-001"]
    assert findings[0].detail == "No ownership check."
    report = ScanReport(
        target="demo",
        mode=mode,
        model=backend.model_label,
        slices_analyzed=1,
        findings=findings,
        duration_seconds=0.0,
    )
    run = json.loads(render_sarif(report))["runs"][0]
    assert {r["ruleId"] for r in run["results"]} == {"AUTHZ-001"}
    assert {"AUTHZ-001"} <= {r["id"] for r in run["tool"]["driver"]["rules"]}
