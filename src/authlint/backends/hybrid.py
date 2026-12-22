"""Hybrid analysis engine combining deterministic rules and SLM semantic reasoning."""

from __future__ import annotations

from authlint.backends.base import (
    SYSTEM_PROMPT,
    ReviewBackend,
    build_authz_prompt,
    parse_slm_response,
)
from authlint.models import AuthzSlice, Finding
from authlint.rules import evaluate_rules


def _needs_slm_review(sl: AuthzSlice, rule_findings: list[Finding]) -> bool:
    """In hybrid mode, focus SLM compute on endpoints with security-relevant surface."""
    if rule_findings:
        return True
    if sl.db_calls or sl.object_id_params or sl.auth_signals:
        return True
    return any(m in sl.http_method.upper() for m in ("POST", "PUT", "PATCH", "DELETE"))


def _dedupe_findings(findings: list[Finding]) -> list[Finding]:
    # All findings of a slice share file/line/route, so detail is what tells same-rule hits apart
    seen: set[tuple[str, str, int, str, str]] = set()
    out: list[Finding] = []
    for f in findings:
        key = (f.rule_id, f.file_path, f.line, f.route, f.detail)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def analyze_slices(
    slices: list[AuthzSlice],
    mode: str = "rules",
    backend: ReviewBackend | None = None,
    pass_rule_hints: bool = True,
) -> list[Finding]:
    """Analyze authorization slices in rules, slm, or hybrid mode."""
    if mode not in ("rules", "slm", "hybrid"):
        raise ValueError(f"Unsupported analysis mode: {mode}")
    if mode in ("slm", "hybrid") and backend is None:
        raise ValueError(f"Mode '{mode}' requires an SLM backend.")

    all_findings: list[Finding] = []
    for sl in slices:
        if mode == "rules":
            all_findings.extend(evaluate_rules(sl))
            continue

        if mode == "slm":
            assert backend is not None
            prompt = build_authz_prompt(sl, rule_hints=None)
            raw = backend.review(SYSTEM_PROMPT, prompt)
            verdict = parse_slm_response(raw, sl, source="slm")
            all_findings.extend(verdict.findings)
            continue

        # Hybrid mode: deterministic rules + SLM verification / blind-spot detection
        assert backend is not None
        rule_findings = evaluate_rules(sl)
        if not _needs_slm_review(sl, rule_findings):
            continue

        prompt = build_authz_prompt(sl, rule_hints=rule_findings if pass_rule_hints else None)
        raw = backend.review(SYSTEM_PROMPT, prompt)
        verdict = parse_slm_response(raw, sl, source="hybrid")

        if not verdict.raw_valid_json:
            # Fail safe: retain deterministic rule findings if SLM emits unparseable text
            all_findings.extend(rule_findings)
            continue

        dismissed = set(verdict.dismiss_rule_ids)
        kept_rules = [rf for rf in rule_findings if rf.rule_id not in dismissed]
        merged: list[Finding] = []

        # Enrich matching rule findings with SLM reasoning, keep non-dismissed rules
        slm_by_rule: dict[str, list[Finding]] = {}
        for sf in verdict.findings:
            slm_by_rule.setdefault(sf.rule_id, []).append(sf)
        for rf in kept_rules:
            matches = slm_by_rule.get(rf.rule_id)
            sf = matches.pop(0) if matches else None
            if sf is not None:
                merged.append(
                    Finding(
                        rule_id=rf.rule_id,
                        cwe=rf.cwe,
                        title=sf.title or rf.title,
                        severity=rf.severity,
                        confidence="HIGH",
                        file_path=rf.file_path,
                        line=rf.line,
                        route=rf.route,
                        handler=rf.handler,
                        detail=sf.detail or rf.detail,
                        reasoning=sf.reasoning or rf.reasoning,
                        remediation=sf.remediation or rf.remediation,
                        source="hybrid",
                    )
                )
            else:
                merged.append(rf)

        # Add remaining SLM findings: rules the deterministic pass missed, plus extra same-rule hits
        for matches in slm_by_rule.values():
            merged.extend(matches)

        all_findings.extend(merged)

    return _dedupe_findings(all_findings)
