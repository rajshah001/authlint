"""Tests for the GHSA authorization commit miner and anti-leakage filter."""

from __future__ import annotations

import re
import urllib.error
from typing import Any

import pytest

from authlint import miner
from authlint.miner import extract_pairs_from_commit, mine_ghsa_authz_pairs, split_unified_patch

_REPO = "acme/billing"
_ADVISORIES_URL = (
    "https://api.github.com/advisories?cwe_id=CWE-639&type=reviewed&per_page=30&page=1"
)


def test_split_unified_patch_separates_pre_and_post() -> None:
    patch = (
        "@@ -10,4 +10,6 @@ def get_invoice(invoice_id, user):\n"
        "     inv = db.get(Invoice, invoice_id)\n"
        "+    if inv.owner_id != user.id:\n"
        "+        raise HTTPException(403)\n"
        "     return inv\n"
    )
    pre, post = split_unified_patch(patch)
    assert "inv.owner_id != user.id" not in pre
    assert "inv.owner_id != user.id" in post
    assert "db.get(Invoice, invoice_id)" in pre
    assert "db.get(Invoice, invoice_id)" in post


def test_extract_pairs_from_commit_filters_tests_and_bench_leakage() -> None:
    adv = {"ghsa_id": "GHSA-aaaa-bbbb-cccc", "cve_id": "CVE-2026-0001", "summary": "IDOR in view"}
    commit = {
        "files": [
            {
                "filename": "tests/test_routes.py",
                "patch": "@@ -1,3 +1,5 @@\n-old_call()\n+new_call()\n" * 10,
            },
            {
                "filename": "app/api/invoices.py",
                "patch": (
                    "@@ -1,5 +1,8 @@\n"
                    "@router.get('/invoices/{id}')\n"
                    "def get_invoice(id, user):\n"
                    "    inv = db.get(Invoice, id)\n"
                    "+   if inv.owner_id != user.id:\n"
                    "+       raise HTTPException(403)\n"
                    "    return inv\n"
                ),
            },
        ]
    }
    pairs = extract_pairs_from_commit(
        adv, "CWE-639", commit, "acme/billing", "1234567890abcdef", set(), set()
    )
    assert len(pairs) == 2
    assert pairs[0]["vulnerable"] is True
    assert pairs[0]["expected_rules"] == ["AUTHZ-001"]
    assert pairs[1]["vulnerable"] is False
    assert pairs[1]["findings"] == []

    # Anti-leakage: fingerprint match suppresses emission
    norm_pre = re.sub(r"\s+", " ", pairs[0]["code_snippet"]).strip()[:200]
    leaked = extract_pairs_from_commit(
        adv, "CWE-639", commit, "acme/billing", "1234567890abcdef", set(), {norm_pre}
    )
    assert leaked == []


def _sha(n: int) -> str:
    """40-hex SHA that is unique within its first 12 chars, the miner's dedupe key."""
    return f"{n:08x}" + "0" * 32


def _commit_url(sha: str) -> str:
    return f"https://api.github.com/repos/{_REPO}/commits/{sha}"


def _advisory(*shas: str) -> dict[str, Any]:
    return {
        "ghsa_id": "GHSA-aaaa-bbbb-cccc",
        "cve_id": "CVE-2026-0001",
        "summary": "IDOR in view",
        "references": [f"https://github.com/{_REPO}/commit/{sha}" for sha in shas],
    }


def _commit() -> dict[str, Any]:
    return {
        "files": [
            {
                "filename": "app/api/invoices.py",
                "patch": (
                    "@@ -1,5 +1,8 @@\n"
                    "@router.get('/invoices/{id}')\n"
                    "def get_invoice(id, user):\n"
                    "    inv = db.get(Invoice, id)\n"
                    "+    if inv.owner_id != user.id:\n"
                    "+        raise HTTPException(403)\n"
                    "    return inv\n"
                ),
            }
        ]
    }


def _fixed(*shas: str) -> dict[str, Any]:
    """Commit table mapping each SHA's API URL to a commit yielding one vuln/fix pair."""
    return {_commit_url(sha): _commit() for sha in shas}


def _not_found(sha: str) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(_commit_url(sha), 404, "Not Found", None, None)


def _vuln_commits(pairs: list[dict[str, Any]]) -> list[str]:
    return [p["source_commit"] for p in pairs if p["vulnerable"]]


class _FakeGitHub:
    """Offline GitHub API: answers the advisories page and commit URLs, recording each call."""

    def __init__(self, advisories: list[dict[str, Any]], commits: dict[str, Any]) -> None:
        self.advisories = advisories
        self.commits = commits
        self.urls: list[str] = []

    def __call__(self, url: str) -> Any:
        self.urls.append(url)
        if url.startswith("https://api.github.com/advisories?"):
            return self.advisories
        result = self.commits[url]
        if isinstance(result, Exception):
            raise result
        return result

    def commit_urls(self) -> list[str]:
        return [url for url in self.urls if "/commits/" in url]


def _mine(api: _FakeGitHub, **kwargs: Any) -> list[dict[str, Any]]:
    """Run the miner against ``api`` with no bench leakage filter."""
    return mine_ghsa_authz_pairs(("CWE-639",), bench_path=None, token="", fetch_json=api, **kwargs)


def test_mine_ghsa_authz_pairs_mines_every_referenced_commit() -> None:
    shas = [_sha(1), _sha(2), _sha(3)]
    api = _FakeGitHub([_advisory(*shas)], _fixed(*shas))
    pairs = _mine(api)
    assert _vuln_commits(pairs) == [sha[:8] for sha in shas]
    assert len(pairs) == 6
    assert api.commit_urls() == [_commit_url(sha) for sha in shas]


@pytest.mark.parametrize(
    ("cap", "expected"), [(None, 3), (1, 1), (5, 5)], ids=["default", "lower", "raised"]
)
def test_mine_ghsa_authz_pairs_caps_commits_per_advisory(cap: int | None, expected: int) -> None:
    shas = [_sha(n) for n in range(1, 6)]
    api = _FakeGitHub([_advisory(*shas)], _fixed(*shas))
    pairs = _mine(api, **({} if cap is None else {"max_commits_per_advisory": cap}))
    assert _vuln_commits(pairs) == [sha[:8] for sha in shas[:expected]]
    assert api.commit_urls() == [_commit_url(sha) for sha in shas[:expected]]


def test_mine_ghsa_authz_pairs_fetches_repeated_sha_once() -> None:
    shared, extra = _sha(1), _sha(2)
    api = _FakeGitHub([_advisory(shared), _advisory(shared, extra)], _fixed(shared, extra))
    pairs = _mine(api)
    assert _vuln_commits(pairs) == [shared[:8], extra[:8]]
    assert api.commit_urls() == [_commit_url(shared), _commit_url(extra)]


@pytest.mark.parametrize(
    "failure",
    [
        _not_found(_sha(2)),
        urllib.error.URLError("connection refused"),
        TimeoutError(),
        "not a commit",
    ],
    ids=["http-error", "url-error", "timeout", "non-dict"],
)
def test_mine_ghsa_authz_pairs_skips_and_counts_failed_commit_fetch(failure: Any) -> None:
    ok, bad = _sha(1), _sha(2)
    api = _FakeGitHub([_advisory(ok, bad)], {**_fixed(ok), _commit_url(bad): failure})
    stats: dict[str, int] = {}
    pairs = _mine(api, stats=stats)
    assert _vuln_commits(pairs) == [ok[:8]]
    assert stats["commits_fetched"] == 1
    assert stats["commit_fetch_errors"] == 1


def test_mine_ghsa_authz_pairs_reports_matching_stats() -> None:
    a, b, c, d = _sha(1), _sha(2), _sha(3), _sha(4)
    only_pull_request = {**_advisory(), "references": [f"https://github.com/{_REPO}/pull/123"]}
    api = _FakeGitHub(
        [_advisory(a, b), only_pull_request, _advisory(b, c, d)],
        {**_fixed(a, b, d), _commit_url(c): _not_found(c)},
    )
    stats: dict[str, int] = {}
    pairs = _mine(api, stats=stats)
    assert _vuln_commits(pairs) == [a[:8], b[:8], d[:8]]
    assert stats == {
        "advisories_seen": 3,
        "advisories_without_commit": 1,
        "commits_fetched": 3,
        "commit_fetch_errors": 1,
        "pairs_mined": 6,
    }


def test_mine_ghsa_authz_pairs_stops_fetching_at_limit() -> None:
    shas = [_sha(1), _sha(2), _sha(3)]
    api = _FakeGitHub([_advisory(*shas)], _fixed(*shas))
    stats: dict[str, int] = {}
    pairs = _mine(api, limit=3, stats=stats)
    assert len(pairs) == 3
    assert api.commit_urls() == [_commit_url(sha) for sha in shas[:2]]
    assert stats == {
        "advisories_seen": 1,
        "advisories_without_commit": 0,
        "commits_fetched": 2,
        "commit_fetch_errors": 0,
        "pairs_mined": 3,
    }


@pytest.mark.parametrize("cap", [0, -1])
def test_mine_ghsa_authz_pairs_rejects_cap_below_one(cap: int) -> None:
    api = _FakeGitHub([_advisory(_sha(1))], _fixed(_sha(1)))
    with pytest.raises(ValueError, match="max_commits_per_advisory"):
        _mine(api, max_commits_per_advisory=cap)
    assert api.urls == []


def test_mine_ghsa_authz_pairs_default_fetch_carries_token(monkeypatch: pytest.MonkeyPatch) -> None:
    sha = _sha(1)
    seen: list[tuple[str, str]] = []

    def fake_gh_get_json(url: str, token: str = "", timeout: int = 20) -> Any:
        seen.append((url, token))
        return [_advisory(sha)] if url == _ADVISORIES_URL else _commit()

    monkeypatch.setattr(miner, "_gh_get_json", fake_gh_get_json)
    pairs = mine_ghsa_authz_pairs(("CWE-639",), bench_path=None, token="unit-test")
    assert len(pairs) == 2
    assert seen == [(_ADVISORIES_URL, "unit-test"), (_commit_url(sha), "unit-test")]
