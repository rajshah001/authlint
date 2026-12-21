"""End-to-end validation runner against real open-source repositories."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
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
    repo_root = Path(__file__).resolve().parent.parent
    authlint_bin = str(repo_root / ".venv" / "bin" / "authlint")
    adapter_dir = repo_root / "adapters" / "authlint-qwen25-3b-lora"
    if not adapter_dir.exists():
        print(f"error: adapter not found at {adapter_dir}", file=sys.stderr)
        return 1

    E2E_DIR.mkdir(parents=True, exist_ok=True)
    results_dir = repo_root / ".tmp-e2e"
    results_dir.mkdir(parents=True, exist_ok=True)

    summary: dict[str, dict] = {}
    for name, url, subpath in TARGETS:
        clone_dir = E2E_DIR / name
        if clone_dir.exists():
            shutil.rmtree(clone_dir)
        print(f"=== Cloning {url} ===")
        cl = _run(["git", "clone", "--depth=1", url, str(clone_dir)])
        if cl.returncode != 0:
            print(f"Clone failed: {cl.stderr}", file=sys.stderr)
            return 1
        sha = _run(["git", "-C", str(clone_dir), "rev-parse", "--short", "HEAD"]).stdout.strip()
        target_path = clone_dir / subpath

        print(f"=== Running Authlint hybrid scan on {name}@{sha} ({subpath}) ===")
        sarif_out = results_dir / f"{name}.sarif"
        table_res = _run(
            [
                authlint_bin,
                "scan",
                str(target_path),
                "--mode",
                "hybrid",
                "--backend",
                "mlx",
                "--adapter",
                str(adapter_dir),
                "--format",
                "table",
                "--fail-on",
                "none",
            ]
        )
        sarif_res = _run(
            [
                authlint_bin,
                "scan",
                str(target_path),
                "--mode",
                "hybrid",
                "--backend",
                "mlx",
                "--adapter",
                str(adapter_dir),
                "--format",
                "sarif",
                "--output",
                str(sarif_out),
                "--fail-on",
                "none",
            ]
        )
        rules_res = _run(
            [
                authlint_bin,
                "scan",
                str(target_path),
                "--mode",
                "rules",
                "--format",
                "json",
                "--fail-on",
                "none",
            ]
        )
        print(table_res.stdout)
        if table_res.stderr.strip():
            print(table_res.stderr, file=sys.stderr)
        sarif_data = json.loads(sarif_out.read_text(encoding="utf-8")) if sarif_out.exists() else {}
        rules_data = json.loads(rules_res.stdout) if rules_res.returncode == 0 else {}
        summary[name] = {
            "url": url,
            "commit_sha": sha,
            "subpath": subpath,
            "rules_findings": len(rules_data.get("findings", [])),
            "hybrid_sarif_results": len(sarif_data.get("runs", [{}])[0].get("results", [])),
            "hybrid_exit": table_res.returncode,
            "sarif_exit": sarif_res.returncode,
            "table_output": table_res.stdout,
        }

    (results_dir / "e2e_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"\nSaved E2E summary to {results_dir / 'e2e_summary.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
