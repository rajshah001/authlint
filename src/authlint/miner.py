"""Mine real GitHub Security Advisory (GHSA) authorization fix commits into training pairs."""

from __future__ import annotations

import json
import os
import re
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

DEFAULT_CWES = ("CWE-639", "CWE-862", "CWE-863", "CWE-915", "CWE-840")

CWE_TO_RULE: dict[str, tuple[str, str, str]] = {
    "CWE-639": ("AUTHZ-001", "HIGH", "BOLA / IDOR authorization bypass"),
    "CWE-862": ("AUTHZ-002", "HIGH", "Missing authorization check"),
    "CWE-863": ("AUTHZ-003", "CRITICAL", "Incorrect authorization / privilege check"),
    "CWE-915": ("AUTHZ-004", "HIGH", "Mass assignment / improper field binding"),
    "CWE-287": ("AUTHZ-005", "CRITICAL", "Improper authentication"),
    "CWE-840": ("AUTHZ-006", "MEDIUM", "Business-logic flaw"),
}

_COMMIT_URL_RE = re.compile(
    r"https?://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/commit/([0-9a-f]{7,40})"
)
_ROUTE_HINT_RE = re.compile(
    r"(?:route|router|view|controller|api|endpoint|handler|auth|perm|acl|rbac|admin|user|account|"
    r"order|invoice|payment|webhook|secret|token|billing|tenant|org|project|team|doc|file)",
    re.IGNORECASE,
)
_SKIP_FILE_RE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|spec|migrations?|alembic|dist|build|vendor|node_modules|docs?)/"
    r"|\.(?:test|spec)\.(?:py|js|ts|tsx)$|test_[^/]+\.py$|\.min\.js$|\.lock$",
    re.IGNORECASE,
)
_EXT_TO_LANG = {
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".jsx": "javascript",
}


def _default_github_token() -> str:
    tok = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
    if tok:
        return tok
    try:
        res = subprocess.run(
            ["gh", "auth", "token"],
            text=True,
            capture_output=True,
            timeout=5,
            check=False,
        )
        if res.returncode == 0:
            return res.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    return ""


def _gh_get_json(url: str, token: str = "", timeout: int = 20) -> Any:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "authlint-ghsa-miner/0.2",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def split_unified_patch(patch: str, max_chars: int = 2000) -> tuple[str, str]:
    """Convert a unified git diff patch into (pre_patch_code, post_patch_code) hunks."""
    before_lines: list[str] = []
    after_lines: list[str] = []
    for raw in patch.splitlines():
        if raw.startswith("@@"):
            if before_lines or after_lines:
                before_lines.append("# ...")
                after_lines.append("# ...")
            continue
        if raw.startswith("\\ No newline"):
            continue
        if raw.startswith("-"):
            before_lines.append(raw[1:])
        elif raw.startswith("+"):
            after_lines.append(raw[1:])
        else:
            line = raw[1:] if raw.startswith(" ") else raw
            before_lines.append(line)
            after_lines.append(line)
    pre = "\n".join(before_lines).strip()[:max_chars]
    post = "\n".join(after_lines).strip()[:max_chars]
    return pre, post


def _infer_framework(filename: str, code: str, language: str) -> str:
    low = (filename + "\n" + code).lower()
    if language == "python":
        if "fastapi" in low or "apirouter" in low or "depends(" in low:
            return "fastapi"
        if "flask" in low or "jsonify" in low or "blueprint" in low:
            return "flask"
        if "django" in low or "apiview" in low or "permission_classes" in low:
            return "django"
        return "python"
    if "nextresponse" in low or "getserversession" in low or "/route.ts" in low:
        return "nextjs"
    return "express"


def _infer_route_and_handler(filename: str, code: str) -> tuple[str, str, str]:
    m_py = re.search(
        r"@\w+\.(get|post|put|patch|delete|route)\(\s*['\"]([^'\"]+)['\"]",
        code,
        re.IGNORECASE,
    )
    if m_py:
        meth = "GET" if m_py.group(1).lower() == "route" else m_py.group(1).upper()
        route = m_py.group(2)
    else:
        m_js = re.search(
            r"\.(get|post|put|patch|delete)\(\s*['\"](/[^'\"]*)['\"]",
            code,
            re.IGNORECASE,
        )
        if m_js:
            meth, route = m_js.group(1).upper(), m_js.group(2)
        else:
            meth = "POST" if re.search(r"POST|create|update|delete|save", code, re.I) else "GET"
            route = "/" + Path(filename).stem.replace("_", "-")
    m_fn = re.search(r"(?:def|function)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", code)
    handler = m_fn.group(1) if m_fn else Path(filename).stem
    return meth, route, handler


def _load_bench_fingerprints(bench_path: Path | None) -> tuple[set[str], set[str]]:
    if bench_path is None or not bench_path.exists():
        return set(), set()
    try:
        items = json.loads(bench_path.read_text(encoding="utf-8"))
    except Exception:
        return set(), set()
    ids = {str(x.get("id", "")) for x in items if isinstance(x, dict)}
    codes = {
        re.sub(r"\s+", " ", str(x.get("code_snippet", ""))).strip()[:200]
        for x in items
        if isinstance(x, dict) and x.get("code_snippet")
    }
    return ids, codes


def extract_pairs_from_commit(
    advisory: dict[str, Any],
    cwe_id: str,
    commit_data: dict[str, Any],
    repo_slug: str,
    commit_sha: str,
    bench_ids: set[str],
    bench_codes: set[str],
    max_files_per_commit: int = 2,
) -> list[dict[str, Any]]:
    """Build vulnerable (pre-patch) and fixed (post-patch) AuthZ pairs from a commit JSON."""
    ghsa_id = str(advisory.get("ghsa_id") or "GHSA-unknown")
    cve_id = str(advisory.get("cve_id") or "")
    summary = str(advisory.get("summary") or "Authorization vulnerability").strip()
    summary = re.sub(r"\s+", " ", summary)[:220]
    rule_id, severity, rule_label = CWE_TO_RULE.get(
        cwe_id, ("AUTHZ-001", "HIGH", "Authorization flaw")
    )

    pairs: list[dict[str, Any]] = []
    files = commit_data.get("files") or []
    kept = 0
    for fobj in files:
        if kept >= max_files_per_commit:
            break
        filename = str(fobj.get("filename") or "")
        ext = Path(filename).suffix.lower()
        if ext not in _EXT_TO_LANG:
            continue
        if _SKIP_FILE_RE.search(filename):
            continue
        if not _ROUTE_HINT_RE.search(filename):
            continue
        patch = str(fobj.get("patch") or "")
        if not patch or len(patch) < 60:
            continue
        # Skip massive refactors that exceed SLM context windows
        if patch.count("\n") > 120:
            continue
        pre_code, post_code = split_unified_patch(patch, max_chars=1800)
        if not pre_code or not post_code or pre_code == post_code:
            continue
        norm_pre = re.sub(r"\s+", " ", pre_code).strip()[:200]
        norm_post = re.sub(r"\s+", " ", post_code).strip()[:200]
        if norm_pre in bench_codes or norm_post in bench_codes:
            continue

        language = _EXT_TO_LANG[ext]
        framework = _infer_framework(filename, pre_code + "\n" + post_code, language)
        method, route, handler = _infer_route_and_handler(filename, post_code)
        short_sha = commit_sha[:8]
        base_id = f"ghsa-{ghsa_id.lower()}-{short_sha}-{kept}"
        if f"{base_id}-vuln" in bench_ids or f"{base_id}-fix" in bench_ids:
            continue

        vuln_reasoning = (
            f"Pre-patch code from {ghsa_id} ({cwe_id}): {summary}. "
            f"The handler lacks the authorization/validation check introduced in fix commit "
            f"{repo_slug}@{short_sha}."
        )
        fix_reasoning = (
            f"Post-patch code from {ghsa_id} ({cwe_id}, fix {repo_slug}@{short_sha}) "
            f"adds the missing authorization or validation guard addressing: {summary}."
        )
        common = {
            "source_ghsa": ghsa_id,
            "source_cve": cve_id,
            "source_repo": repo_slug,
            "source_commit": short_sha,
            "file_path": filename,
            "line_start": 1,
            "line_end": max(5, pre_code.count("\n") + 1),
            "language": language,
            "framework": framework,
            "http_method": method,
            "route_path": route,
            "handler_name": handler,
            "auth_signals": [],
            "object_id_params": [],
            "db_calls": [],
            "helper_snippets": [],
            "dismiss_rules": [],
        }
        pairs.append(
            {
                **common,
                "id": f"{base_id}-vuln",
                "code_snippet": pre_code,
                "vulnerable": True,
                "reasoning": vuln_reasoning,
                "expected_rules": [rule_id],
                "findings": [
                    {
                        "rule_id": rule_id,
                        "cwe": cwe_id,
                        "severity": severity,
                        "confidence": "HIGH",
                        "title": f"{rule_label} ({ghsa_id})",
                        "reasoning": vuln_reasoning,
                        "remediation": f"Apply authorization/validation fix pattern per {ghsa_id}.",
                    }
                ],
            }
        )
        pairs.append(
            {
                **common,
                "id": f"{base_id}-fix",
                "code_snippet": post_code,
                "vulnerable": False,
                "reasoning": fix_reasoning,
                "expected_rules": [],
                "findings": [],
            }
        )
        kept += 1
    return pairs


def mine_ghsa_authz_pairs(
    cwes: list[str] | tuple[str, ...] = DEFAULT_CWES,
    limit: int = 80,
    per_cwe_pages: int = 1,
    bench_path: str | Path | None = "data/authz_bench.json",
    token: str | None = None,
    *,
    fetch_json: Callable[[str], Any] | None = None,
    max_commits_per_advisory: int = 3,
    stats: dict[str, int] | None = None,
) -> list[dict[str, Any]]:
    """Query GitHub Advisory Database and mine real before/after Python/JS/TS authz pairs.

    Mines up to ``max_commits_per_advisory`` fix commits per advisory, fetching each distinct
    ``owner/repo@sha`` once. ``fetch_json(url)`` defaults to a token-carrying wrapper over
    ``_gh_get_json``. When ``stats`` is a dict it is filled with ``advisories_seen``,
    ``advisories_without_commit``, ``commits_fetched``, ``commit_fetch_errors`` (fetches that
    raised or returned a non-object) and ``pairs_mined`` (the returned pair count).
    """
    if max_commits_per_advisory < 1:
        raise ValueError("max_commits_per_advisory must be >= 1")
    auth_tok = token if token is not None else _default_github_token()
    fetch = fetch_json or (lambda url: _gh_get_json(url, token=auth_tok))
    b_path = Path(bench_path) if bench_path else None
    bench_ids, bench_codes = _load_bench_fingerprints(b_path)

    collected: list[dict[str, Any]] = []
    seen_commits: set[str] = set()
    advisories_seen = advisories_without_commit = commits_fetched = commit_fetch_errors = 0

    for cwe in cwes:
        if len(collected) >= limit:
            break
        cwe_clean = cwe.strip().upper()
        for page in range(1, per_cwe_pages + 1):
            if len(collected) >= limit:
                break
            query = urllib.parse.urlencode(
                {
                    "cwe_id": cwe_clean,
                    "type": "reviewed",
                    "per_page": 30,
                    "page": page,
                }
            )
            url = f"https://api.github.com/advisories?{query}"
            try:
                advisories = fetch(url)
            except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError):
                break
            if not isinstance(advisories, list) or not advisories:
                break
            for adv in advisories:
                if len(collected) >= limit:
                    break
                advisories_seen += 1
                refs = adv.get("references") or []
                commit_matches: list[tuple[str, str, str]] = []
                for ref in refs:
                    m = _COMMIT_URL_RE.search(str(ref))
                    if m:
                        commit_matches.append((m.group(1), m.group(2), m.group(3)))
                if not commit_matches:
                    advisories_without_commit += 1
                for owner, repo, sha in commit_matches[:max_commits_per_advisory]:
                    key = f"{owner}/{repo}@{sha[:12]}"
                    if key in seen_commits:
                        continue
                    seen_commits.add(key)
                    c_url = f"https://api.github.com/repos/{owner}/{repo}/commits/{sha}"
                    try:
                        c_data = fetch(c_url)
                    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError):
                        commit_fetch_errors += 1
                        continue
                    if not isinstance(c_data, dict):
                        commit_fetch_errors += 1
                        continue
                    commits_fetched += 1
                    pairs = extract_pairs_from_commit(
                        adv,
                        cwe_clean,
                        c_data,
                        f"{owner}/{repo}",
                        sha,
                        bench_ids,
                        bench_codes,
                    )
                    collected.extend(pairs)
                    if len(collected) >= limit:
                        break
    mined = collected[:limit]
    if isinstance(stats, dict):
        stats.update(
            advisories_seen=advisories_seen,
            advisories_without_commit=advisories_without_commit,
            commits_fetched=commits_fetched,
            commit_fetch_errors=commit_fetch_errors,
            pairs_mined=len(mined),
        )
    return mined
