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


def _helper_section(helpers: list[str]) -> str:
    """Render fenced helper blocks under their heading, or nothing when there are none."""
    if not helpers:
        return ""
    return "\n\nLinked Helpers / Middlewares:\n" + "\n".join(helpers)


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
        """Render a deterministic, token-bounded authorization context for SLM review.

        Over ``max_chars``, the handler is cut on a line boundary behind a marker that
        states what was cut, instead of slicing the context mid-line.
        """
        auth_txt = ", ".join(self.auth_signals) if self.auth_signals else "NONE DETECTED"
        params_txt = ", ".join(self.object_id_params) if self.object_id_params else "none"
        db_txt = ", ".join(self.db_calls) if self.db_calls else "none"
        fence = f"```{self.language}"
        header = [
            f"Slice ID: {self.slice_id}",
            f"Framework: {self.framework} ({self.language})",
            f"Endpoint: {self.http_method.upper()} {self.route_path}",
            f"Handler: {self.handler_name} ({self.file_path}:{self.line_start}-{self.line_end})",
            f"Auth Signals: {auth_txt}",
            f"Object/User ID Params: {params_txt}",
            f"DB/State Calls: {db_txt}",
        ]
        code = self.code_snippet.strip()
        helpers = [f"{fence}\n{h.strip()[:1200]}\n```" for h in self.helper_snippets[:3]]
        rendered = "\n".join([*header, "", "Handler Code:", fence, code, "```"])
        rendered += _helper_section(helpers)
        if len(rendered) <= max_chars:
            return rendered
        return self._truncated_context(header, fence, code, helpers, max_chars)

    def _truncated_context(
        self,
        header: list[str],
        fence: str,
        code: str,
        helpers: list[str],
        max_chars: int,
    ) -> str:
        """Cut an over-budget context on line boundaries, keeping every fence closed."""
        comment = "#" if self.language == "python" else "//"
        head = "\n".join([*header, "", "Handler Code:", fence])

        def marker(cut: int, kept_helpers: int) -> str:
            facts: list[str] = []
            if cut:
                facts.append(f"{cut} characters cut")
            omitted = len(helpers) - kept_helpers
            if omitted:
                facts.append(f"{omitted} of {len(helpers)} helper snippets omitted")
            return f"{comment} ... [truncated: {', '.join(facts)}]"

        def context_size(shown: int, kept_lines: int, kept_helpers: int) -> int:
            """Length of the context holding `shown` handler characters and the first helpers."""
            return (
                len(head)
                + 1
                + shown
                + (1 if kept_lines else 0)
                + len(marker(len(code) - shown, kept_helpers))
                + len("\n```")
                + len(_helper_section(helpers[:kept_helpers]))
            )

        # The first helper is reserved before the handler is laid out.
        lines = code.split("\n")
        kept_helpers = 1 if helpers and context_size(0, 0, 1) <= max_chars else 0
        kept, shown = lines, len(code)
        if context_size(shown, len(lines), kept_helpers) > max_chars:
            # Shorten the handler on a line boundary.
            kept, shown = [], 0
            for line in lines:
                kept.append(line)
                candidate = shown + len(line) + (1 if len(kept) > 1 else 0)
                if context_size(candidate, len(kept), kept_helpers) > max_chars:
                    kept.pop()
                    break
                shown = candidate
        elif kept_helpers:
            # The whole handler fits, so later helpers take whatever room is left.
            for count in range(2, len(helpers) + 1):
                if context_size(shown, len(kept), count) > max_chars:
                    break
                kept_helpers = count
        if not kept and context_size(0, 0, kept_helpers) > max_chars:
            # Not even an empty, closed handler fits: keep the header lines that do.
            fitting: list[str] = []
            width = 0
            for line in header:
                width += len(line) + (1 if fitting else 0)
                if width > max_chars:
                    break
                fitting.append(line)
            return "\n".join(fitting)
        return (
            f"{head}\n"
            + "\n".join([*kept, marker(len(code) - shown, kept_helpers)])
            + "\n```"
            + _helper_section(helpers[:kept_helpers])
        )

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
    """Aggregate report produced by an Authlint scan."""

    target: str
    mode: str
    model: str
    slices_analyzed: int
    findings: list[Finding]
    duration_seconds: float
    files_scanned: int = 0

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
        return {
            "target": self.target,
            "mode": self.mode,
            "model": self.model,
            "files_scanned": self.files_scanned,
            "slices_analyzed": self.slices_analyzed,
            "duration_seconds": round(self.duration_seconds, 3),
            "summary": self.summary_counts(),
            "findings": [f.to_dict() for f in self.findings],
        }
