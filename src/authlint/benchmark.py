"""Evaluation harness for Authlint held-out authorization benchmark."""

from __future__ import annotations

import json
import time
from collections import Counter
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from authlint.backends.base import ReviewBackend
from authlint.backends.hybrid import analyze_slices
from authlint.dataset import _record_to_slice
from authlint.rules import RULE_CATALOG


@dataclass(frozen=True)
class LabelMetrics:
    """TP/FP/FN and derived metrics for one label (a rule ID or CWE) in a verdict set."""

    tp: int
    fp: int
    fn: int
    precision: float
    recall: float
    f1: float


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
    by_rule: dict[str, LabelMetrics] = field(default_factory=dict)
    by_cwe: dict[str, LabelMetrics] = field(default_factory=dict)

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

    def format_breakdown(self) -> str:
        lines: list[str] = []
        for title, label, table in (
            ("Per-rule", "Rule", self.by_rule),
            ("Per-CWE", "CWE", self.by_cwe),
        ):
            lines.append(f"  {title} breakdown:")
            lines.append(
                f"    {label:<10} {'TP':>2}  {'FP':>2}  {'FN':>2}  "
                f"{'Precision':>9}  {'Recall':>9}  {'F1':>9}"
            )
            for key, m in table.items():
                lines.append(
                    f"    {key:<10} {m.tp:>2}  {m.fp:>2}  {m.fn:>2}  "
                    f"{m.precision:>9.1%}  {m.recall:>9.1%}  {m.f1:>9.1%}"
                )
        return "\n".join(lines)


def _prf(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return precision, recall, f1


def _label_metrics(
    verdicts: Iterable[tuple[set[str], set[str]]],
) -> dict[str, LabelMetrics]:
    """Per-label metrics over (expected labels, predicted labels) pairs.

    A label is a TP when expected and predicted, an FP when predicted but not expected, and an
    FN when expected but not predicted. Labels that are never expected or predicted are omitted.
    """
    tp: Counter[str] = Counter()
    fp: Counter[str] = Counter()
    fn: Counter[str] = Counter()
    for expected, predicted in verdicts:
        tp.update(expected & predicted)
        fp.update(predicted - expected)
        fn.update(expected - predicted)
    return {
        label: LabelMetrics(tp[label], fp[label], fn[label], *_prf(tp[label], fp[label], fn[label]))
        for label in sorted(tp.keys() | fp.keys() | fn.keys())
    }


def _cwes(rule_ids: Iterable[str]) -> set[str]:
    """Map rule IDs to their catalog CWE; IDs outside the catalog have no CWE class."""
    return {RULE_CATALOG[r]["cwe"] for r in rule_ids if r in RULE_CATALOG}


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
    precision, recall, f1 = _prf(tp, fp, fn)
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    rule_acc = rule_hits / vuln_total if vuln_total else 0.0
    model_name = backend.model_label if backend is not None else "deterministic-rules"
    verdicts = [(set(d["expected_rules"]), set(d["pred_rules"])) for d in details]
    by_rule = _label_metrics(verdicts)
    by_cwe = _label_metrics([(_cwes(exp), _cwes(pred)) for exp, pred in verdicts])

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
        by_rule=by_rule,
        by_cwe=by_cwe,
    )
