"""Baseline fingerprints that let a scan gate fail only on findings newer than a baseline."""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
from collections.abc import Iterable
from pathlib import Path

from authlint.models import Finding

BASELINE_VERSION = 1

_SHA256_RE = re.compile(r"[0-9a-f]{64}")


def fingerprint(finding: Finding) -> str:
    """Hash the stable identity of a finding: rule id, CWE, repo-relative path, and handler.

    Line and column numbers and source text are excluded on purpose, so reformatting or
    shifted lines never reopen a baselined finding.
    """
    preimage = json.dumps(
        [
            finding.rule_id.strip().upper(),
            finding.cwe.strip().upper(),
            posixpath.normpath(finding.file_path.strip().replace("\\", "/")),
            finding.handler.strip(),
        ],
        separators=(",", ":"),
    )
    return hashlib.sha256(preimage.encode("utf-8")).hexdigest()


def load_baseline(path: str | Path) -> set[str]:
    """Read baseline fingerprints, rejecting missing or malformed files instead of guessing."""
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ValueError(
            f"baseline file not found: {path} (create it with --update-baseline)"
        ) from exc
    except (OSError, ValueError) as exc:
        raise ValueError(f"cannot parse baseline file {path}: {exc}") from exc

    if not isinstance(doc, dict):
        raise ValueError(f"baseline file {path} must be a JSON object with a 'version'")
    version = doc.get("version")
    if version != BASELINE_VERSION:
        raise ValueError(
            f"unsupported baseline version {version!r} in {path} (expected "
            f"{BASELINE_VERSION}); regenerate it with --update-baseline"
        )
    fingerprints = doc.get("fingerprints")
    if not isinstance(fingerprints, list) or not all(
        isinstance(fp, str) and _SHA256_RE.fullmatch(fp) for fp in fingerprints
    ):
        raise ValueError(f"baseline file {path} must list SHA-256 digests under 'fingerprints'")
    return set(fingerprints)


def write_baseline(path: str | Path, findings: Iterable[Finding]) -> int:
    """Write the fingerprints of ``findings`` and return how many were written."""
    fingerprints = sorted({fingerprint(f) for f in findings})
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps({"version": BASELINE_VERSION, "fingerprints": fingerprints}, indent=2) + "\n",
        encoding="utf-8",
    )
    return len(fingerprints)
