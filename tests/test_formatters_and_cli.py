"""Tests for formatters (table, json, markdown, SARIF 2.1.0), dataset export, and CLI."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from authlint.benchmark import run_benchmark
from authlint.cli import main as cli_main
from authlint.dataset import export_mlx_dataset
from authlint.formatters import render_json, render_markdown, render_sarif, render_table
from authlint.models import Finding, ScanReport

_REPO_ROOT = Path(__file__).resolve().parent.parent
_BENCH = str(_REPO_ROOT / "data" / "authz_bench.json")

# rule, CWE, TP, FP, FN, precision, recall, F1 -- counted by hand from the 40 rules-mode verdicts.
# A rule is a TP when expected and predicted, an FP when predicted but not expected, and an FN
# when expected but not predicted. bm-v08 (expects AUTHZ-002) is flagged as AUTHZ-001, so it is a
# case-level TP but an FN for AUTHZ-002 and an FP for AUTHZ-001.
_RULE_BREAKDOWN = [
    ("AUTHZ-001", "CWE-639", 5, 4, 1, 5 / 9, 5 / 6, 2 / 3),
    ("AUTHZ-002", "CWE-862", 1, 0, 3, 1.0, 1 / 4, 2 / 5),
    ("AUTHZ-003", "CWE-863", 3, 1, 0, 3 / 4, 1.0, 6 / 7),
    ("AUTHZ-004", "CWE-915", 1, 2, 2, 1 / 3, 1 / 3, 1 / 3),
    ("AUTHZ-005", "CWE-287", 2, 0, 0, 1.0, 1.0, 1.0),
    ("AUTHZ-006", "CWE-840", 2, 0, 0, 1.0, 1.0, 1.0),
]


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


def test_bench_rule_breakdown_hand_computed() -> None:
    res = run_benchmark(_BENCH, mode="rules")

    # Case-level verdicts and the summary are unchanged.
    assert (res.tp, res.fp, res.tn, res.fn) == (15, 4, 16, 5)
    assert (res.precision, res.recall, res.f1) == pytest.approx((15 / 19, 15 / 20, 10 / 13))
    assert res.format_summary().splitlines()[:3] == [
        "Benchmark (rules / deterministic-rules) — 40 cases",
        "  TP=15  FP=4  TN=16  FN=5",
        "  Precision=78.9%  Recall=75.0%  F1=76.9%  FPR=20.0%",
    ]

    assert list(res.by_rule) == [rule for rule, *_ in _RULE_BREAKDOWN]
    for rule, cwe, tp, fp, fn, precision, recall, f1 in _RULE_BREAKDOWN:
        m = res.by_rule[rule]
        assert (m.tp, m.fp, m.fn) == (tp, fp, fn)
        assert (m.precision, m.recall, m.f1) == pytest.approx((precision, recall, f1))
        # Each catalog rule maps to one CWE, so the CWE row re-keys the same counts.
        assert res.by_cwe[cwe] == m
    assert list(res.by_cwe) == sorted(cwe for _, cwe, *_ in _RULE_BREAKDOWN)
    # Single-rule labels: per-rule hits equal the summary's Rule-ID Accuracy (70.0% of 20).
    assert sum(m.tp for m in res.by_rule.values()) == 14
    assert res.rule_accuracy == pytest.approx(14 / 20)

    table = res.format_breakdown()
    assert table.index("Per-rule breakdown:") < table.index("Per-CWE breakdown:")
    for key, tp, fp, fn, precision, recall, f1 in [
        ("AUTHZ-001", 5, 4, 1, "55.6%", "83.3%", "66.7%"),
        ("AUTHZ-002", 1, 0, 3, "100.0%", "25.0%", "40.0%"),
        ("CWE-915", 1, 2, 2, "33.3%", "33.3%", "33.3%"),
    ]:
        row = rf"^\s+{key}\s+{tp}\s+{fp}\s+{fn}\s+{precision}\s+{recall}\s+{f1}$"
        assert re.search(row, table, flags=re.MULTILINE)

    payload = res.to_dict()
    assert payload["by_rule"]["AUTHZ-004"] == pytest.approx(
        {"tp": 1, "fp": 2, "fn": 2, "precision": 1 / 3, "recall": 1 / 3, "f1": 1 / 3}
    )
    # --json-out serialises to_dict() directly, so the breakdown must be plain JSON data.
    assert json.loads(json.dumps(payload))["by_cwe"]["CWE-287"]["tp"] == 2


def test_cli_bench_prints_breakdown_and_json_out(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out_json = tmp_path / "bench.json"
    args = ["bench", "--data", _BENCH, "--mode", "rules", "--json-out", str(out_json)]
    assert cli_main(args) == 0
    out = capsys.readouterr().out
    # The unchanged summary still leads, followed by both breakdown tables.
    assert out.startswith(
        "Benchmark (rules / deterministic-rules) — 40 cases\n"
        "  TP=15  FP=4  TN=16  FN=5\n"
        "  Precision=78.9%  Recall=75.0%  F1=76.9%  FPR=20.0%\n"
    )
    assert out.index("Per-rule breakdown:") < out.index("Per-CWE breakdown:")
    payload = json.loads(out_json.read_text(encoding="utf-8"))
    assert payload["by_rule"]["AUTHZ-001"] == pytest.approx(
        {"tp": 5, "fp": 4, "fn": 1, "precision": 5 / 9, "recall": 5 / 6, "f1": 2 / 3}
    )
    assert payload["by_cwe"]["CWE-862"] == pytest.approx(
        {"tp": 1, "fp": 0, "fn": 3, "precision": 1.0, "recall": 0.25, "f1": 0.4}
    )


def test_cli_bench_fail_under_exit_codes(capsys: pytest.CaptureFixture[str]) -> None:
    bench = ["bench", "--data", _BENCH, "--mode", "rules"]

    # Without the flag the command still exits 0 and prints no gate verdict.
    assert cli_main(bench) == 0
    assert not re.search(r"^(PASS|FAIL):", capsys.readouterr().out, flags=re.MULTILINE)

    assert cli_main([*bench, "--fail-under", "0.5"]) == 0
    assert capsys.readouterr().out.splitlines()[-1] == "PASS: F1=76.9% meets --fail-under 0.5"
    assert cli_main([*bench, "--fail-under", "0.9"]) == 1
    assert capsys.readouterr().out.splitlines()[-1] == "FAIL: F1=76.9% is below --fail-under 0.9"

    # Exactly at the threshold passes; only a strictly lower F1 fails.
    f1 = run_benchmark(_BENCH, mode="rules").f1
    assert cli_main([*bench, "--fail-under", repr(f1)]) == 0

    # A percentage typed instead of a fraction must not silently gate on an impossible F1.
    with pytest.raises(SystemExit) as excinfo:
        cli_main([*bench, "--fail-under", "70"])
    assert excinfo.value.code == 2
    assert "expected an F1 between 0 and 1, got 70" in capsys.readouterr().err
