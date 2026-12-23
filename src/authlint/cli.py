"""Command-line interface for Authlint."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from authlint import __version__
from authlint.backends.base import ReviewBackend
from authlint.backends.hybrid import analyze_slices
from authlint.backends.mlx_backend import DEFAULT_MLX_MODEL, MLXBackend
from authlint.backends.openai_compat import OpenAICompatBackend
from authlint.baseline import fingerprint, load_baseline, write_baseline
from authlint.benchmark import run_benchmark
from authlint.dataset import export_mlx_dataset
from authlint.formatters import render_json, render_markdown, render_sarif, render_table
from authlint.miner import DEFAULT_CWES, mine_ghsa_authz_pairs
from authlint.models import SEVERITY_ORDER, ScanReport
from authlint.slicer import extract_slices


def _build_backend(args: argparse.Namespace) -> ReviewBackend | None:
    if args.mode == "rules":
        return None
    if args.backend == "mlx":
        return MLXBackend(
            model_name=args.model or DEFAULT_MLX_MODEL,
            adapter_path=args.adapter or None,
            max_tokens=args.max_tokens,
        )
    if args.backend == "openai":
        return OpenAICompatBackend(
            base_url=args.base_url,
            model=args.model or "qwen2.5-coder:7b",
            max_tokens=args.max_tokens,
        )
    raise ValueError(f"Unsupported backend: {args.backend}")


def _cmd_scan(args: argparse.Namespace) -> int:
    if args.update_baseline and args.diff:
        print(
            "error: --update-baseline cannot be combined with --diff: the baseline must "
            "cover every file of the target.",
            file=sys.stderr,
        )
        return 2
    t0 = time.perf_counter()
    try:
        known = load_baseline(args.baseline) if args.baseline else None
        slices, files_scanned = extract_slices(
            args.target,
            diff_base=args.diff or None,
            include_tests=args.include_tests,
        )
        backend = _build_backend(args)
        findings = analyze_slices(
            slices,
            mode=args.mode,
            backend=backend,
            pass_rule_hints=not args.no_rule_hints,
        )
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    new_findings = findings
    suppressed = 0
    if known is not None:
        new_findings = [f for f in findings if fingerprint(f) not in known]
        suppressed = len(findings) - len(new_findings)

    model_label = backend.model_label if backend is not None else "deterministic-rules"
    report = ScanReport(
        target=str(args.target),
        mode=args.mode,
        model=model_label,
        slices_analyzed=len(slices),
        findings=new_findings,
        duration_seconds=time.perf_counter() - t0,
        files_scanned=files_scanned,
        baseline_path=args.baseline,
        baseline_suppressed=suppressed,
    )

    if args.format == "table":
        rendered = render_table(report)
    elif args.format == "json":
        rendered = render_json(report)
    elif args.format == "markdown":
        rendered = render_markdown(report)
    else:
        rendered = render_sarif(report)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    if args.update_baseline:
        try:
            count = write_baseline(args.update_baseline, findings)
        except OSError as exc:
            print(f"error: cannot write baseline {args.update_baseline}: {exc}", file=sys.stderr)
            return 2
        print(
            f"Updated baseline {args.update_baseline} with {count} fingerprint(s)",
            file=sys.stderr,
        )

    if args.fail_on == "none":
        return 0
    threshold = SEVERITY_ORDER[args.fail_on.upper()]
    return 1 if report.max_severity_rank() >= threshold else 0


def _cmd_slice(args: argparse.Namespace) -> int:
    try:
        slices, files_scanned = extract_slices(
            args.target,
            diff_base=args.diff or None,
            include_tests=args.include_tests,
        )
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    payload = {
        "target": str(args.target),
        "files_scanned": files_scanned,
        "slice_count": len(slices),
        "slices": [s.to_dict() for s in slices],
    }
    print(json.dumps(payload, indent=2))
    return 0


def _cmd_bench(args: argparse.Namespace) -> int:
    try:
        backend = _build_backend(args)
        result = run_benchmark(
            args.data,
            mode=args.mode,
            backend=backend,
            pass_rule_hints=args.with_rule_hints,
        )
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(result.to_dict(), indent=2) + "\n", encoding="utf-8")
    print(result.format_summary())
    return 0


def _cmd_export_dataset(args: argparse.Namespace) -> int:
    try:
        n_train, n_val = export_mlx_dataset(
            args.corpus,
            args.out_dir,
            valid_ratio=args.valid_ratio,
            seed=args.seed,
        )
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"Exported MLX dataset to {args.out_dir}: train={n_train}, valid={n_val}")
    return 0


def _cmd_mine_ghsa(args: argparse.Namespace) -> int:
    cwes = [c.strip().upper() for c in args.cwes.split(",") if c.strip()]
    try:
        pairs = mine_ghsa_authz_pairs(
            cwes=cwes,
            limit=args.limit,
            per_cwe_pages=args.pages,
            bench_path=args.exclude_bench or None,
        )
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(pairs, indent=2) + "\n", encoding="utf-8")
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    vuln_cnt = sum(1 for p in pairs if p.get("vulnerable"))
    print(
        f"Mined {len(pairs)} GHSA records "
        f"({vuln_cnt} vuln / {len(pairs) - vuln_cnt} fix) -> {out_path}"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="authlint",
        description="Self-hosted authorization & business-logic security reviewer.",
    )
    parser.add_argument("--version", action="version", version=f"authlint {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan a repository or file for authz & logic flaws.")
    p_scan.add_argument("target", help="Path to source directory or file.")
    p_scan.add_argument("--mode", choices=["rules", "slm", "hybrid"], default="rules")
    p_scan.add_argument("--backend", choices=["mlx", "openai"], default="mlx")
    p_scan.add_argument("--model", default="", help="Model ID (MLX HF repo or Ollama/vLLM model).")
    p_scan.add_argument("--adapter", default="", help="Path to MLX LoRA adapter directory.")
    p_scan.add_argument("--base-url", default="http://localhost:11434/v1")
    p_scan.add_argument("--max-tokens", type=int, default=420)
    p_scan.add_argument("--diff", default="", help="Scan only files changed vs this git ref.")
    p_scan.add_argument(
        "--baseline",
        metavar="PATH",
        default="",
        help="Suppress findings already fingerprinted in this baseline file; "
        "only new findings affect the exit code.",
    )
    p_scan.add_argument(
        "--update-baseline",
        metavar="PATH",
        default="",
        help="Write the fingerprints of the current findings to this baseline file.",
    )
    p_scan.add_argument("--include-tests", action="store_true")
    p_scan.add_argument("--no-rule-hints", action="store_true")
    p_scan.add_argument("--format", choices=["table", "json", "markdown", "sarif"], default="table")
    p_scan.add_argument("--output", default="", help="Write report to file instead of stdout.")
    p_scan.add_argument(
        "--fail-on",
        choices=["none", "low", "medium", "high", "critical"],
        default="high",
    )

    p_slice = sub.add_parser("slice", help="Extract Tree-sitter AuthZ slices as JSON.")
    p_slice.add_argument("target", help="Path to source directory or file.")
    p_slice.add_argument("--diff", default="")
    p_slice.add_argument("--include-tests", action="store_true")

    p_bench = sub.add_parser("bench", help="Benchmark Authlint on a held-out authz dataset.")
    p_bench.add_argument("--data", default="data/authz_bench.json")
    p_bench.add_argument("--mode", choices=["rules", "slm", "hybrid"], default="rules")
    p_bench.add_argument("--backend", choices=["mlx", "openai"], default="mlx")
    p_bench.add_argument("--model", default="")
    p_bench.add_argument("--adapter", default="")
    p_bench.add_argument("--base-url", default="http://localhost:11434/v1")
    p_bench.add_argument("--max-tokens", type=int, default=420)
    p_bench.add_argument("--with-rule-hints", action="store_true")
    p_bench.add_argument("--json-out", default="")

    p_exp = sub.add_parser("export-dataset", help="Export training corpus to MLX chat JSONL.")
    p_exp.add_argument("--corpus", default="data/training_corpus.json")
    p_exp.add_argument("--out-dir", default="data/generated")
    p_exp.add_argument("--valid-ratio", type=float, default=0.15)
    p_exp.add_argument("--seed", type=int, default=42)

    p_mine = sub.add_parser(
        "mine-ghsa", help="Mine real GHSA authorization fix commits into training pairs."
    )
    p_mine.add_argument("--cwes", default=",".join(DEFAULT_CWES))
    p_mine.add_argument("--limit", type=int, default=80)
    p_mine.add_argument("--pages", type=int, default=2)
    p_mine.add_argument("--exclude-bench", default="data/authz_bench.json")
    p_mine.add_argument("--out", default="data/ghsa_mined.json")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return _cmd_scan(args)
    if args.command == "slice":
        return _cmd_slice(args)
    if args.command == "bench":
        return _cmd_bench(args)
    if args.command == "mine-ghsa":
        return _cmd_mine_ghsa(args)
    return _cmd_export_dataset(args)


if __name__ == "__main__":
    raise SystemExit(main())
