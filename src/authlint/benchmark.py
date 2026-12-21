"""Evaluation harness for Authlint held-out authorization benchmark."""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from authlint.backends.base import ReviewBackend
from authlint.backends.hybrid import analyze_slices
from authlint.dataset import _record_to_slice


@dataclass
class BenchmarkResult:
    mode: str
    model: str
    total: int
    tp: int
    fp: int
    tn: int
    fn: int
    precision: float
    recall: float
    f1: float
    fpr: float
    rule_accuracy: float
    avg_seconds_per_slice: float
    details: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def format_summary(self) -> str:
        return (
            f"Benchmark ({self.mode} / {self.model}) — {self.total} cases\n"
            f"  TP={self.tp}  FP={self.fp}  TN={self.tn}  FN={self.fn}\n"
            f"  Precision={self.precision:.1%}  Recall={self.recall:.1%}  "
            f"F1={self.f1:.1%}  FPR={self.fpr:.1%}\n"
            f"  Rule-ID Accuracy={self.rule_accuracy:.1%}  "
            f"Avg Latency={self.avg_seconds_per_slice:.2f}s/slice"
        )


def run_benchmark(
    bench_path: str | Path,
    mode: str = "rules",
    backend: ReviewBackend | None = None,
    pass_rule_hints: bool = False,
) -> BenchmarkResult:
    """Evaluate rules, slm, or hybrid mode on a disjoint benchmark JSON dataset."""
    cases = json.loads(Path(bench_path).read_text(encoding="utf-8"))
    if not isinstance(cases, list) or not cases:
        raise ValueError(f"Benchmark dataset must be a non-empty JSON array: {bench_path}")

    tp = fp = tn = fn = 0
    rule_hits = 0
    vuln_total = 0
    details: list[dict[str, Any]] = []
    t0 = time.perf_counter()

    for case in cases:
        sl = _record_to_slice(case)
        expected_vuln = bool(case.get("vulnerable", False))
        expected_rules = {str(r).upper() for r in case.get("expected_rules", [])}
        findings = analyze_slices(
            [sl],
            mode=mode,
            backend=backend,
            pass_rule_hints=pass_rule_hints,
        )
        pred_vuln = len(findings) > 0
        pred_rules = sorted({f.rule_id.upper() for f in findings})

        if expected_vuln and pred_vuln:
            tp += 1
        elif not expected_vuln and pred_vuln:
            fp += 1
        elif not expected_vuln and not pred_vuln:
            tn += 1
        else:
            fn += 1

        if expected_vuln:
            vuln_total += 1
            if expected_rules and expected_rules.intersection(pred_rules):
                rule_hits += 1

        details.append(
            {
                "id": sl.slice_id,
                "route": f"{sl.http_method} {sl.route_path}",
                "expected_vuln": expected_vuln,
                "expected_rules": sorted(expected_rules),
                "pred_vuln": pred_vuln,
                "pred_rules": pred_rules,
                "ok": expected_vuln == pred_vuln,
            }
        )

    elapsed = time.perf_counter() - t0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    rule_acc = rule_hits / vuln_total if vuln_total else 0.0
    model_name = backend.model_label if backend is not None else "deterministic-rules"

    return BenchmarkResult(
        mode=mode,
        model=model_name,
        total=len(cases),
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        precision=precision,
        recall=recall,
        f1=f1,
        fpr=fpr,
        rule_accuracy=rule_acc,
        avg_seconds_per_slice=elapsed / len(cases),
        details=details,
    )
