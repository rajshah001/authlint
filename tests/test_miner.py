"""Tests for the GHSA authorization commit miner and anti-leakage filter."""

from __future__ import annotations

import re

from authlint.miner import extract_pairs_from_commit, split_unified_patch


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
