"""Core data models for Authlint."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
Confidence = Literal["HIGH", "MEDIUM", "LOW"]
AnalysisMode = Literal["rules", "slm", "hybrid"]
Language = Literal["python", "javascript", "typescript"]

SEVERITY_ORDER: dict[str, int] = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


@dataclass(frozen=True)
class AuthzSlice:
    """Compact authorization context extracted around one route/handler."""

    slice_id: str
    file_path: str
    line_start: int
    line_end: int
    language: str
    framework: str
    http_method: str
    route_path: str
    handler_name: str
    auth_signals: list[str] = field(default_factory=list)
    object_id_params: list[str] = field(default_factory=list)
    db_calls: list[str] = field(default_factory=list)
    code_snippet: str = ""
    helper_snippets: list[str] = field(default_factory=list)

    def compact_context(self, max_chars: int = 5200) -> str:
        """Render a deterministic, token-bounded authorization context for SLM review."""
        auth_txt = ", ".join(self.auth_signals) if self.auth_signals else "NONE DETECTED"
        params_txt = ", ".join(self.object_id_params) if self.object_id_params else "none"
        db_txt = ", ".join(self.db_calls) if self.db_calls else "none"
        parts = [
            f"Slice ID: {self.slice_id}",
            f"Framework: {self.framework} ({self.language})",
            f"Endpoint: {self.http_method.upper()} {self.route_path}",
            f"Handler: {self.handler_name} ({self.file_path}:{self.line_start}-{self.line_end})",
            f"Auth Signals: {auth_txt}",
            f"Object/User ID Params: {params_txt}",
            f"DB/State Calls: {db_txt}",
            "",
            "Handler Code:",
            f"```{self.language}",
            self.code_snippet.strip(),
            "```",
        ]
        if self.helper_snippets:
            parts.append("")
            parts.append("Linked Helpers / Middlewares:")
            for helper in self.helper_snippets[:3]:
                parts.append(f"```{self.language}")
                parts.append(helper.strip()[:1200])
                parts.append("```")
        rendered = "\n".join(parts)
        return rendered[:max_chars]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Finding:
    """Single authorization or business-logic security finding."""

    rule_id: str
    cwe: str
    title: str
    severity: Severity
    confidence: Confidence
    file_path: str
    line: int
    route: str
    handler: str
    detail: str
    reasoning: str = ""
    remediation: str = ""
    source: str = "rules"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanReport:
    """Aggregate report produced by an Authlint scan.

    When a baseline is applied, ``findings`` holds only the new findings; the
    baseline-suppressed ones are reduced to ``baseline_suppressed``.
    """

    target: str
    mode: str
    model: str
    slices_analyzed: int
    findings: list[Finding]
    duration_seconds: float
    files_scanned: int = 0
    baseline_path: str = ""
    baseline_suppressed: int = 0

    def baseline_summary(self) -> str:
        return f"{len(self.findings)} new, {self.baseline_suppressed} baseline-suppressed"

    def baseline_to_dict(self) -> dict[str, Any]:
        return {
            "path": self.baseline_path,
            "new": len(self.findings),
            "suppressed": self.baseline_suppressed,
            "summary": self.baseline_summary(),
        }

    def summary_counts(self) -> dict[str, int]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts

    def max_severity_rank(self) -> int:
        if not self.findings:
            return 0
        return max(SEVERITY_ORDER.get(f.severity, 0) for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "target": self.target,
            "mode": self.mode,
            "model": self.model,
            "files_scanned": self.files_scanned,
            "slices_analyzed": self.slices_analyzed,
            "duration_seconds": round(self.duration_seconds, 3),
            "summary": self.summary_counts(),
            "findings": [f.to_dict() for f in self.findings],
        }
        if self.baseline_path:
            payload["baseline"] = self.baseline_to_dict()
        return payload
