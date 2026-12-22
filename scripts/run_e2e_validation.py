"""End-to-end validation runner against real open-source repositories."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

E2E_DIR = Path("/tmp/authlint-e2e")
TARGETS = [
    ("VAmPI", "https://github.com/erev0s/VAmPI.git", "."),
    (
        "full-stack-fastapi-template",
        "https://github.com/fastapi/full-stack-fastapi-template.git",
        "backend/app/api",
    ),
]


def _run(cmd: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=str(cwd) if cwd else None, text=True, capture_output=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", default="mlx-community/Qwen2.5-Coder-7B-Instruct-4bit")
    parser.add_argument("--adapter", default="adapters/authlint-qwen25-7b-lora")
    parser.add_argument("--out-name", default="e2e_summary_7b.json")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    adapter_dir = (repo_root / args.adapter).resolve()
    if not adapter_dir.exists():
        print(f"error: adapter not found at {adapter_dir}", file=sys.stderr)
        return 1

    sys.path.insert(0, str(repo_root / "src"))
    from authlint.backends.hybrid import analyze_slices
    from authlint.backends.mlx_backend import MLXBackend
    from authlint.formatters import render_sarif, render_table
    from authlint.models import ScanReport
    from authlint.slicer import extract_slices

    E2E_DIR.mkdir(parents=True, exist_ok=True)
    results_dir = repo_root / ".tmp-e2e"
    results_dir.mkdir(parents=True, exist_ok=True)

    backend = MLXBackend(model_name=args.model, adapter_path=adapter_dir)
    summary: dict[str, dict] = {}
    for name, url, subpath in TARGETS:
        clone_dir = E2E_DIR / name
        if not clone_dir.exists():
            print(f"=== Cloning {url} ===", flush=True)
            cl = _run(["git", "clone", "--depth=1", url, str(clone_dir)])
            if cl.returncode != 0:
                print(f"Clone failed: {cl.stderr}", file=sys.stderr)
                return 1
        sha = _run(["git", "-C", str(clone_dir), "rev-parse", "--short", "HEAD"]).stdout.strip()
        target_path = clone_dir / subpath

        print(f"=== Scanning {name}@{sha} ({subpath}) with {backend.model_label} ===", flush=True)
        slices, files_scanned = extract_slices(target_path)

        t_r = time.perf_counter()
        rules_findings = analyze_slices(slices, mode="rules")
        rules_sec = time.perf_counter() - t_r

        t_h = time.perf_counter()
        hybrid_findings = analyze_slices(slices, mode="hybrid", backend=backend)
        hybrid_sec = time.perf_counter() - t_h

        rep = ScanReport(
            target=f"{name}@{sha}",
            mode="hybrid",
            model=backend.model_label,
            files_scanned=files_scanned,
            slices_analyzed=len(slices),
            findings=hybrid_findings,
            duration_seconds=hybrid_sec,
        )
        table_txt = render_table(rep)
        sarif_txt = render_sarif(rep)
        sarif_out = results_dir / f"{name}_7b.sarif"
        sarif_out.write_text(sarif_txt + "\n", encoding="utf-8")
        print(table_txt, flush=True)
        print(flush=True)

        summary[name] = {
            "url": url,
            "commit_sha": sha,
            "subpath": subpath,
            "files_scanned": files_scanned,
            "slices_analyzed": len(slices),
            "rules_findings": len(rules_findings),
            "rules_seconds": round(rules_sec, 3),
            "hybrid_findings": len(hybrid_findings),
            "hybrid_seconds": round(hybrid_sec, 2),
            "table_output": table_txt,
        }

    out_path = results_dir / args.out_name
    out_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"Saved E2E summary to {out_path}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
