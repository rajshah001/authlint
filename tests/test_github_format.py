"""Tests for the GitHub Actions workflow-command formatter and its CLI wiring."""

from __future__ import annotations

from pathlib import Path

import pytest

from authlint.cli import main as cli_main
from authlint.formatters import render_github
from authlint.models import Finding, ScanReport

_VULNERABLE_APP = (
    "from fastapi import APIRouter\n"
    "router = APIRouter()\n"
    "@router.get('/api/users/{user_id}')\n"
    "def get_user(user_id: int, db=Depends(get_db)):\n"
    "    return db.get(User, user_id)\n"
)

_SAFE_APP = (
    "from fastapi import APIRouter\n"
    "router = APIRouter()\n"
    "@router.get('/api/users/{user_id}')\n"
    "def get_user(user_id: int, current_user=Depends(get_current_user), db=Depends(get_db)):\n"
    "    user = db.get(User, user_id)\n"
    "    if user.owner_id != current_user.id:\n"
    "        raise HTTPException(status_code=403)\n"
    "    return user\n"
)


def _finding(**overrides: object) -> Finding:
    values: dict[str, object] = {
        "rule_id": "AUTHZ-001",
        "cwe": "CWE-639",
        "title": "Potential BOLA / IDOR (missing ownership or tenant check)",
        "severity": "HIGH",
        "confidence": "HIGH",
        "file_path": "app/routes.py",
        "line": 15,
        "route": "GET /api/orders/{id}",
        "handler": "get_order",
        "detail": "Missing owner_id check.",
    }
    values.update(overrides)
    return Finding(**values)


def _report(*findings: Finding) -> ScanReport:
    return ScanReport(
        target="demo",
        mode="rules",
        model="deterministic-rules",
        slices_analyzed=3,
        findings=list(findings),
        duration_seconds=0.12,
    )


def _body(line: int = 15, message: str = "GET /api/orders/{id}: Missing owner_id check.") -> str:
    # title is a property value, so its ':' separator is encoded too; the runner decodes it.
    return (
        f"file=app/routes.py,line={line},"
        f"title=AUTHZ-001%3A Potential BOLA / IDOR (missing ownership or tenant check)::{message}"
    )


def test_severity_maps_to_workflow_command_level() -> None:
    expected = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "notice"}
    for severity, command in expected.items():
        assert render_github(_report(_finding(severity=severity))) == f"::{command} {_body()}"


def test_escapes_workflow_command_values() -> None:
    rendered = render_github(
        _report(
            _finding(
                file_path="app/a,b:c%.py",
                title="Owner,tenant: 100% unchecked",
                route="GET /orders/{id}",
                detail="50% off:\r\nsecond, line",
            )
        )
    )
    assert rendered == (
        "::error file=app/a%2Cb%3Ac%25.py,line=15,"
        "title=AUTHZ-001%3A Owner%2Ctenant%3A 100%25 unchecked::"
        "GET /orders/{id}: 50%25 off:%0D%0Asecond, line"
    )


def test_one_command_per_finding_with_no_raw_newlines() -> None:
    report = _report(
        _finding(),
        _finding(line=40, severity="MEDIUM", detail="first\n::stop-commands::"),
        _finding(line=60, severity="LOW"),
    )
    assert render_github(report).split("\n") == [
        f"::error {_body()}",
        f"::warning {_body(40, 'GET /api/orders/{id}: first%0A::stop-commands::')}",
        f"::notice {_body(60)}",
    ]


def test_empty_report_renders_empty_string() -> None:
    assert render_github(_report()) == ""


def test_cli_github_format_exit_codes_follow_fail_on(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "app.py").write_text(_VULNERABLE_APP, encoding="utf-8")
    scan = ["scan", str(tmp_path), "--format", "github"]

    assert cli_main([*scan, "--fail-on", "high"]) == 1
    lines = capsys.readouterr().out.splitlines()
    assert lines
    assert all(line.startswith("::") and "file=app.py,line=3,title=" in line for line in lines)

    assert cli_main([*scan, "--fail-on", "none"]) == 0
    assert cli_main([*scan, "--fail-on", "critical"]) == 0


def test_cli_github_format_clean_scan_prints_no_commands(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "app.py").write_text(_SAFE_APP, encoding="utf-8")
    rc = cli_main(["scan", str(tmp_path), "--format", "github", "--fail-on", "high"])
    assert rc == 0
    assert capsys.readouterr().out.strip() == ""
