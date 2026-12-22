"""Shared prompt builders, backend protocol, and robust JSON response parsing."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Protocol

from authlint.models import AuthzSlice, Confidence, Finding, Severity
from authlint.rules import RULE_CATALOG

SYSTEM_PROMPT = (
    "You are Authlint, a senior application security engineer specializing in authorization "
    "(BOLA/IDOR, missing auth, BFLA, mass assignment, broken JWT/password handling) and "
    "business-logic vulnerabilities. Trace the exact control flow from route entry to database "
    "read/write before deciding. Respond ONLY with a single JSON object matching the schema."
)


class ReviewBackend(Protocol):
    """Protocol implemented by MLX, OpenAI-compatible, and mock SLM backends."""

    model_label: str

    def review(self, system_prompt: str, user_prompt: str) -> str:
        """Return the raw text completion from the model."""
        ...


@dataclass
class SLMVerdict:
    """Parsed authorization verdict from an SLM backend."""

    vulnerable: bool
    findings: list[Finding] = field(default_factory=list)
    dismiss_rule_ids: list[str] = field(default_factory=list)
    reasoning: str = ""
    raw_valid_json: bool = True


def build_authz_prompt(
    authz_slice: AuthzSlice,
    rule_hints: list[Finding] | None = None,
) -> str:
    """Build the compact, chain-of-thought authorization review prompt for an AuthzSlice."""
    lines = [
        "Analyze this API endpoint authorization slice for real security flaws.",
        "",
        authz_slice.compact_context(),
    ]
    if rule_hints:
        hint_lines = [f"- {f.rule_id} ({f.cwe}): {f.detail}" for f in rule_hints]
        lines.extend(
            [
                "",
                "Static Rule Hints (verify carefully — dismiss false positives if guarded):",
                *hint_lines,
            ]
        )
    lines.extend(
        [
            "",
            "Trace step by step:",
            "1. Entry point & HTTP method (intentionally public like login/register/health?).",
            "2. Authentication guard present (decorator, Depends, middleware, token check)?",
            "3. Client-controlled object/user ID or privileged/financial fields?",
            "4. Ownership/tenant/role/bounds validation before DB read/write?",
            "",
            "Valid rule IDs: AUTHZ-001 (BOLA/IDOR, CWE-639), AUTHZ-002 (Missing Auth, CWE-862), "
            "AUTHZ-003 (BFLA/Admin, CWE-863), AUTHZ-004 (Mass Assignment, CWE-915), "
            "AUTHZ-005 (Weak Auth/JWT, CWE-287), AUTHZ-006 (Business Logic, CWE-840).",
            "",
            "Respond ONLY with JSON (write concise reasoning trace BEFORE the verdict):",
            '{"reasoning": "1) entry/auth 2) user id/action 3) ownership/role/bounds check", '
            '"vulnerable": true|false, "dismiss_rules": [], "findings": [{"rule_id": "AUTHZ-001", '
            '"cwe": "CWE-639", "severity": "HIGH", "confidence": "HIGH", "title": "...", '
            '"reasoning": "...", "remediation": "..."}]}',
        ]
    )
    return "\n".join(lines)


def _extract_json_object(raw_text: str) -> dict | None:
    text = raw_text.strip()
    if not text:
        return None
    fenced = re.findall(r"```(?:json)?\s*(\{.*?\})\s*```", text, flags=re.DOTALL)
    for candidate in reversed(fenced):
        try:
            obj = json.loads(candidate)
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            continue
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            return obj
    except json.JSONDecodeError:
        pass
    first = text.find("{")
    last = text.rfind("}")
    if first != -1 and last > first:
        try:
            obj = json.loads(text[first : last + 1])
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            pass
    return None


def _norm_severity(val: str, fallback: str) -> Severity:
    v = str(val or fallback).strip().upper()
    if v in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        return v  # type: ignore[return-value]
    return fallback if fallback in ("CRITICAL", "HIGH", "MEDIUM", "LOW") else "MEDIUM"  # type: ignore[return-value]


def _norm_confidence(val: str) -> Confidence:
    v = str(val or "MEDIUM").strip().upper()
    if v in ("HIGH", "MEDIUM", "LOW"):
        return v  # type: ignore[return-value]
    return "MEDIUM"


def parse_slm_response(
    raw_text: str,
    authz_slice: AuthzSlice,
    source: str = "slm",
) -> SLMVerdict:
    """Parse structured JSON authorization output from an SLM without crashing."""
    obj = _extract_json_object(raw_text)
    if obj is None:
        return SLMVerdict(
            vulnerable=False,
            findings=[],
            dismiss_rule_ids=[],
            reasoning=raw_text.strip()[:300],
            raw_valid_json=False,
        )

    raw_flag = obj.get("vulnerable")
    vuln_flag = raw_flag is True or (
        isinstance(raw_flag, str) and raw_flag.strip().lower() == "true"
    )
    top_reasoning = str(obj.get("reasoning", "")).strip()
    dismiss_raw = obj.get("dismiss_rules") or obj.get("dismiss_rule_ids") or []
    dismiss_rules = [str(r).strip().upper() for r in dismiss_raw if isinstance(r, str)]

    parsed_findings: list[Finding] = []
    raw_findings = obj.get("findings") or []
    if isinstance(raw_findings, list) and vuln_flag:
        for item in raw_findings:
            if not isinstance(item, dict):
                continue
            rule_id = str(item.get("rule_id") or "").strip().upper()
            meta = RULE_CATALOG.get(rule_id)
            if meta is None:
                # Unknown ids collapse onto AUTHZ-001: SARIF only advertises catalog rules.
                rule_id, meta = "AUTHZ-001", RULE_CATALOG["AUTHZ-001"]
                cwe, title = meta["cwe"], meta["title"]
            else:
                cwe = str(item.get("cwe") or meta["cwe"]).strip()
                title = str(item.get("title") or meta["title"]).strip()
            detail = str(item.get("reasoning") or top_reasoning or title).strip()
            remediation = str(item.get("remediation") or meta["remediation"]).strip()
            parsed_findings.append(
                Finding(
                    rule_id=rule_id,
                    cwe=cwe,
                    title=title,
                    severity=_norm_severity(str(item.get("severity", "")), meta["severity"]),
                    confidence=_norm_confidence(str(item.get("confidence", "MEDIUM"))),
                    file_path=authz_slice.file_path,
                    line=authz_slice.line_start,
                    route=f"{authz_slice.http_method.upper()} {authz_slice.route_path}",
                    handler=authz_slice.handler_name,
                    detail=detail,
                    reasoning=top_reasoning or detail,
                    remediation=remediation,
                    source=source,
                )
            )

    return SLMVerdict(
        vulnerable=vuln_flag,
        findings=parsed_findings,
        dismiss_rule_ids=dismiss_rules,
        reasoning=top_reasoning,
        raw_valid_json=True,
    )
