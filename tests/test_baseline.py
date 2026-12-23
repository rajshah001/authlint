"""Tests for baseline fingerprints, suppression, and the incremental scan gate."""

from __future__ import annotations

import json
import re
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from authlint.baseline import BASELINE_VERSION, fingerprint, load_baseline
from authlint.cli import main as cli_main
from authlint.formatters import render_markdown, render_sarif, render_table
from authlint.models import Finding, ScanReport

_HEADER = "from fastapi import APIRouter\n\nrouter = APIRouter()\n\n\n"

_LIST_ORDERS = """@router.get("/api/orders")
def list_orders():
    return db.query(Order).all()
"""

_DELETE_ORDER = """@router.delete("/api/orders/{order_id}")
def delete_order(order_id: int):
    return db.query(Order).get(order_id).delete()
"""

_REDEEM = """@router.post("/api/wallet/redeem")
def redeem(amount: int = Body(...)):
    return {"amount": amount}
"""

# Two handlers sharing a function name yield two findings with a single fingerprint.
_SAME_NAME_ROUTES = """@router.get("/api/orders")
def list_orders():
    return db.query(Order).all()


@router.get("/api/orders/archive")
def list_orders():
    return db.query(Order).all()
"""

# The same two handlers behind a licence header and extra imports, reformatted.
_SHIFTED_ROUTES = '''# Copyright (c) Acme
# SPDX-License-Identifier: MIT

from fastapi import APIRouter
from app.db import session


router = APIRouter()


@router.get('/api/orders')
def list_orders() -> list[Order]:
    """List every order."""
    return db.query(Order).all()


@router.delete('/api/orders/{order_id}')
def delete_order(
    order_id: int,
) -> None:
    return db.query(Order).get(order_id).delete()
'''

_ORDER_FINDINGS = [
    ("AUTHZ-002", "list_orders"),
    ("AUTHZ-002", "delete_order"),
    ("AUTHZ-001", "delete_order"),
]

_DIGEST = "0123456789abcdef" * 4

# A broken baseline must fail the scan instead of quietly suppressing nothing.
_MALFORMED_BASELINES = [
    "",
    "not json",
    '["abc"]',
    '{"version": 999, "fingerprints": []}',
    '{"version": 1}',
    '{"version": 1, "fingerprints": "abc"}',
    f'{{"version": 1, "fingerprints": "{_DIGEST}"}}',
    f'{{"version": 1, "fingerprints": {{"{_DIGEST}": true}}}}',
    '{"version": 1, "fingerprints": ["not-a-sha256-digest"]}',
    '{"version": 1, "fingerprints": [42]}',
]


def _finding(**overrides: Any) -> Finding:
    return replace(
        Finding(
            rule_id="AUTHZ-001",
            cwe="CWE-639",
            title="Potential BOLA / IDOR",
            severity="HIGH",
            confidence="HIGH",
            file_path="app/routes.py",
            line=15,
            route="GET /api/orders/{order_id}",
            handler="get_order",
            detail="Missing owner_id check.",
        ),
        **overrides,
    )


def _report(**overrides: Any) -> ScanReport:
    return replace(
        ScanReport(
            target="demo",
            mode="rules",
            model="deterministic-rules",
            files_scanned=1,
            slices_analyzed=2,
            duration_seconds=0.01,
            findings=[],
        ),
        **overrides,
    )


def _write_routes(root: Path, *handlers: str) -> Path:
    app_dir = root / "app"
    app_dir.mkdir(exist_ok=True)
    (app_dir / "routes.py").write_text(_HEADER + "\n\n".join(handlers) + "\n", encoding="utf-8")
    return root


def _scan(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str]:
    rc = cli_main(["scan", *argv])
    return rc, capsys.readouterr().out


def _scan_json(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, dict[str, Any]]:
    rc, out = _scan(capsys, "--format", "json", *argv)
    return rc, json.loads(out)


def _keys(report: dict[str, Any]) -> list[tuple[str, str]]:
    return [(f["rule_id"], f["handler"]) for f in report["findings"]]


def _baselined_repo(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], *handlers: str
) -> tuple[Path, Path]:
    """Write ``handlers`` and record their findings in ``authlint-baseline.json``."""
    repo = _write_routes(tmp_path, *handlers)
    baseline = tmp_path / "authlint-baseline.json"
    rc = cli_main(["scan", str(repo), "--update-baseline", str(baseline)])
    capsys.readouterr()
    assert rc == 1
    return repo, baseline


def test_fingerprint_hashes_only_rule_cwe_path_and_handler() -> None:
    base = _finding()
    # sha256 of the canonical preimage '["AUTHZ-001","CWE-639","app/routes.py","get_order"]'.
    assert fingerprint(base) == "d63248bb1be350fe80013d8d6e5fde8fbc3fa08d90b0f8609cdb0aa271bb4ec3"

    moved = replace(
        base,
        line=99,
        route="PUT /api/v2/orders/{order_id}",
        title="Rewritten",
        severity="CRITICAL",
        confidence="LOW",
        detail="Different detail.",
        reasoning="Different reasoning.",
        remediation="Different remediation.",
        source="hybrid",
    )
    assert fingerprint(moved) == fingerprint(base)
    assert fingerprint(replace(base, rule_id="authz-001", cwe="cwe-639")) == fingerprint(base)
    assert fingerprint(replace(base, file_path="./app//routes.py")) == fingerprint(base)
    assert fingerprint(replace(base, file_path="app\\routes.py")) == fingerprint(base)

    for changed in (
        {"rule_id": "AUTHZ-002"},
        {"cwe": "CWE-862"},
        {"file_path": "app/invoices.py"},
        {"handler": "delete_order"},
    ):
        other = fingerprint(replace(base, **changed))
        assert re.fullmatch(r"[0-9a-f]{64}", other)
        assert other != fingerprint(base)


def test_new_findings_fail_and_every_format_reports_them(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo, baseline = _baselined_repo(tmp_path, capsys, _LIST_ORDERS)
    _write_routes(tmp_path, _LIST_ORDERS, _DELETE_ORDER, _REDEEM)
    argv = [str(repo), "--baseline", str(baseline)]

    rc, report = _scan_json(capsys, *argv)
    assert rc == 1
    assert _keys(report) == [
        ("AUTHZ-002", "delete_order"),
        ("AUTHZ-001", "delete_order"),
        ("AUTHZ-006", "redeem"),
    ]
    assert report["summary"] == {"CRITICAL": 0, "HIGH": 2, "MEDIUM": 1, "LOW": 0}
    assert report["baseline"] == {
        "path": str(baseline),
        "new": 3,
        "suppressed": 1,
        "summary": "3 new, 1 baseline-suppressed",
    }

    for fmt in ("table", "markdown", "sarif"):
        rc, out = _scan(capsys, *argv, "--format", fmt)
        assert rc == 1
        assert "3 new, 1 baseline-suppressed" in out
        assert "list_orders" not in out

    sarif_run = json.loads(_scan(capsys, *argv, "--format", "sarif")[1])["runs"][0]
    assert len(sarif_run["results"]) == 3
    assert sarif_run["properties"]["baseline"] == report["baseline"]


def test_unchanged_findings_are_suppressed_and_exit_zero(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo, baseline = _baselined_repo(tmp_path, capsys, _LIST_ORDERS, _DELETE_ORDER)

    rc, report = _scan_json(capsys, str(repo), "--baseline", str(baseline))
    assert rc == 0
    assert report["findings"] == []
    assert report["summary"] == {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    assert report["baseline"]["summary"] == "0 new, 3 baseline-suppressed"

    rc, out = _scan(capsys, str(repo), "--format", "table", "--baseline", str(baseline))
    assert rc == 0
    assert f"Baseline ({baseline}): 0 new, 3 baseline-suppressed" in out


def test_shifted_lines_and_reformatting_stay_suppressed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo, baseline = _baselined_repo(tmp_path, capsys, _LIST_ORDERS, _DELETE_ORDER)
    _, before = _scan_json(capsys, str(repo))
    (repo / "app" / "routes.py").write_text(_SHIFTED_ROUTES, encoding="utf-8")
    _, shifted = _scan_json(capsys, str(repo))

    assert _keys(before) == _keys(shifted) == _ORDER_FINDINGS
    assert [f["line"] for f in shifted["findings"]] != [f["line"] for f in before["findings"]]

    rc, report = _scan_json(capsys, str(repo), "--baseline", str(baseline))
    assert rc == 0
    assert report["baseline"]["summary"] == "0 new, 3 baseline-suppressed"


def test_stale_fingerprints_are_pruned_and_reopened_findings_fail(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo, baseline = _baselined_repo(tmp_path, capsys, _LIST_ORDERS, _DELETE_ORDER)
    assert len(load_baseline(baseline)) == 3

    # delete_order is removed, so its two fingerprints go stale.
    _write_routes(tmp_path, _LIST_ORDERS)
    rc, report = _scan_json(
        capsys, str(repo), "--baseline", str(baseline), "--update-baseline", str(baseline)
    )
    assert rc == 0
    assert report["baseline"]["summary"] == "0 new, 1 baseline-suppressed"
    assert len(load_baseline(baseline)) == 1

    # Once pruned, a reintroduced finding is new again instead of staying suppressed.
    _write_routes(tmp_path, _LIST_ORDERS, _DELETE_ORDER)
    rc, report = _scan_json(capsys, str(repo), "--baseline", str(baseline))
    assert rc == 1
    assert report["baseline"]["summary"] == "2 new, 1 baseline-suppressed"


def test_repeated_fingerprints_are_written_once_and_each_finding_counted(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo, baseline = _baselined_repo(tmp_path, capsys, _SAME_NAME_ROUTES)
    assert len(load_baseline(baseline)) == 1

    rc, report = _scan_json(capsys, str(repo), "--baseline", str(baseline))
    assert rc == 0
    assert report["baseline"]["summary"] == "0 new, 2 baseline-suppressed"


def test_update_baseline_writes_versioned_sorted_fingerprints(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _write_routes(tmp_path, _LIST_ORDERS, _DELETE_ORDER)
    baseline = tmp_path / "nested" / "authlint-baseline.json"
    argv = [str(repo), "--update-baseline", str(baseline)]

    rc = cli_main(["scan", *argv])
    captured = capsys.readouterr()
    assert rc == 1
    assert "baseline-suppressed" not in captured.out
    assert f"Updated baseline {baseline} with 3 fingerprint(s)" in captured.err
    first = baseline.read_bytes()
    doc = json.loads(first)
    assert doc["version"] == BASELINE_VERSION == 1
    assert doc["fingerprints"] == sorted(doc["fingerprints"])
    assert len(doc["fingerprints"]) == 3
    assert all(re.fullmatch(r"[0-9a-f]{64}", fp) for fp in doc["fingerprints"])
    assert first.endswith(b"\n")

    cli_main(["scan", *argv, "--fail-on", "none"])
    assert baseline.read_bytes() == first


def test_baseline_is_independent_of_checkout_location(
    tmp_path: Path, tmp_path_factory: pytest.TempPathFactory
) -> None:
    baselines = []
    for root in (tmp_path, tmp_path_factory.mktemp("ci-checkout")):
        repo = _write_routes(root, _LIST_ORDERS, _DELETE_ORDER)
        baseline = root / "authlint-baseline.json"
        cli_main(["scan", str(repo), "--fail-on", "none", "--update-baseline", str(baseline)])
        baselines.append(baseline.read_bytes())
    assert baselines[0] == baselines[1]


def test_fail_on_threshold_applies_to_new_findings_only(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo, baseline = _baselined_repo(tmp_path, capsys, _LIST_ORDERS, _DELETE_ORDER)
    _write_routes(tmp_path, _LIST_ORDERS, _DELETE_ORDER, _REDEEM)
    argv = [str(repo), "--baseline", str(baseline)]

    rc, report = _scan_json(capsys, *argv)
    assert rc == 0
    assert report["baseline"]["summary"] == "1 new, 3 baseline-suppressed"
    assert _scan_json(capsys, *argv, "--fail-on", "medium")[0] == 1


@pytest.mark.parametrize("contents", _MALFORMED_BASELINES)
def test_malformed_baseline_fails_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], contents: str
) -> None:
    repo = _write_routes(tmp_path, _LIST_ORDERS)
    baseline = tmp_path / "authlint-baseline.json"
    baseline.write_text(contents, encoding="utf-8")

    rc = cli_main(["scan", str(repo), "--fail-on", "none", "--baseline", str(baseline)])
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert "baseline" in captured.err


def test_missing_baseline_fails_closed(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = _write_routes(tmp_path, _LIST_ORDERS)

    rc = cli_main(["scan", str(repo), "--fail-on", "none", "--baseline", str(tmp_path / "no.json")])
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert "baseline" in captured.err


def test_update_baseline_rejects_diff_scans(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _write_routes(tmp_path, _LIST_ORDERS)
    baseline = tmp_path / "authlint-baseline.json"

    rc = cli_main(["scan", str(repo), "--diff", "main", "--update-baseline", str(baseline)])
    captured = capsys.readouterr()
    assert rc == 2
    assert captured.out == ""
    assert "--diff" in captured.err
    assert not baseline.exists()


def test_unwritable_baseline_fails_cleanly(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = _write_routes(tmp_path, _LIST_ORDERS)

    rc = cli_main(["scan", str(repo), "--fail-on", "none", "--update-baseline", str(tmp_path)])
    captured = capsys.readouterr()
    assert rc == 2
    assert "error: cannot write baseline" in captured.err
    assert "Traceback" not in captured.err


def test_formatters_report_baseline_counts_when_nothing_is_new() -> None:
    report = _report(baseline_path="authlint-baseline.json", baseline_suppressed=3)

    table = render_table(report)
    assert "Baseline (authlint-baseline.json): 0 new, 3 baseline-suppressed" in table
    assert "PASS: No new authorization or business-logic issues detected." in table
    assert "**PASS**" in render_markdown(report)
    assert "`0 new, 3 baseline-suppressed`" in render_markdown(report)
    sarif_run = json.loads(render_sarif(report))["runs"][0]
    assert sarif_run["results"] == []
    assert sarif_run["properties"]["baseline"]["summary"] == "0 new, 3 baseline-suppressed"


def test_outputs_are_unchanged_without_a_baseline() -> None:
    report = _report()
    table = render_table(report)

    assert "PASS: No authorization or business-logic issues detected." in table
    assert "Baseline (" not in table
    assert "baseline" not in render_markdown(report)
    assert "baseline" not in report.to_dict()
    assert "properties" not in json.loads(render_sarif(report))["runs"][0]
