"""Tests for formatters (table, json, markdown, SARIF 2.1.0), dataset export, and CLI."""

from __future__ import annotations

import json
from pathlib import Path

from authlint.benchmark import run_benchmark
from authlint.cli import main as cli_main
from authlint.dataset import export_mlx_dataset
from authlint.formatters import render_json, render_markdown, render_sarif, render_table
from authlint.models import Finding, ScanReport


def _sample_report() -> ScanReport:
    return ScanReport(
        target="demo",
        mode="rules",
        model="deterministic-rules",
        files_scanned=2,
        slices_analyzed=3,
        duration_seconds=0.12,
        findings=[
            Finding(
                rule_id="AUTHZ-001",
                cwe="CWE-639",
                title="Potential BOLA / IDOR",
                severity="HIGH",
                confidence="HIGH",
                file_path="app/routes.py",
                line=15,
                route="GET /api/orders/{id}",
                handler="get_order",
                detail="Missing owner_id check.",
                remediation="Filter by owner_id == current_user.id.",
                source="rules",
            )
        ],
    )


def test_all_formatters_and_sarif_schema() -> None:
    rep = _sample_report()
    assert "AUTHZ-001" in render_table(rep)
    assert json.loads(render_json(rep))["summary"]["HIGH"] == 1
    md = render_markdown(rep)
    assert "| Rule | CWE |" in md
    assert "`AUTHZ-001`" in md

    sarif = json.loads(render_sarif(rep))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "Authlint"
    assert run["results"][0]["ruleId"] == "AUTHZ-001"
    assert run["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 15


def test_cli_scan_and_exit_codes(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n"
        "@router.get('/api/users/{user_id}')\n"
        "def get_user(user_id: int, db=Depends(get_db)):\n"
        "    return db.get(User, user_id)\n",
        encoding="utf-8",
    )
    out_sarif = tmp_path / "out.sarif"
    rc = cli_main(
        [
            "scan",
            str(tmp_path),
            "--format",
            "sarif",
            "--output",
            str(out_sarif),
            "--fail-on",
            "high",
        ]
    )
    assert rc == 1
    assert out_sarif.exists()
    assert json.loads(out_sarif.read_text(encoding="utf-8"))["runs"][0]["results"]

    rc_pass = cli_main(["scan", str(tmp_path), "--fail-on", "none"])
    assert rc_pass == 0


def test_dataset_export_and_benchmark_disjoint() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    corpus = repo_root / "data" / "training_corpus.json"
    bench = repo_root / "data" / "authz_bench.json"
    if corpus.exists() and bench.exists():
        tr = json.loads(corpus.read_text(encoding="utf-8"))
        bm = json.loads(bench.read_text(encoding="utf-8"))
        assert not ({c["id"] for c in tr} & {c["id"] for c in bm})
        assert not ({c["code_snippet"] for c in tr} & {c["code_snippet"] for c in bm})

        res = run_benchmark(bench, mode="rules")
        assert res.total == len(bm)
        assert 0.0 <= res.f1 <= 1.0

        tmp_out = repo_root / ".tmp-e2e" / "ds-test"
        n_tr, n_va = export_mlx_dataset(corpus, tmp_out)
        assert n_tr > 0 and n_va > 0
        sample_row = json.loads(
            (tmp_out / "train.jsonl").read_text(encoding="utf-8").splitlines()[0]
        )
        assert [m["role"] for m in sample_row["messages"]] == ["system", "user", "assistant"]
        import shutil

        shutil.rmtree(tmp_out, ignore_errors=True)
