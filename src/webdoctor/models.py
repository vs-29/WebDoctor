"""The result shape that every check returns and every front end reads."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

Severity = Literal["info", "warn", "fail"]
Status = Literal["ok", "warn", "fail", "skip"]


@dataclass
class Finding:
    severity: Severity
    code: str
    message: str
    fix: str = ""


@dataclass
class CheckResult:
    check: str
    target: str
    summary: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    skipped: bool = False

    @property
    def status(self) -> Status:
        if self.skipped:
            return "skip"
        severities = {f.severity for f in self.findings}
        if "fail" in severities:
            return "fail"
        return "warn" if "warn" in severities else "ok"

    def add(self, severity: Severity, code: str, message: str, fix: str = "") -> None:
        self.findings.append(Finding(severity, code, message, fix))

    def to_dict(self) -> dict[str, Any]:
        return {
            "check": self.check,
            "target": self.target,
            "status": self.status,
            "summary": self.summary,
            "findings": [asdict(f) for f in self.findings],
            "data": self.data,
        }


def skipped(check: str, target: str, reason: str) -> CheckResult:
    return CheckResult(check, target, summary=reason, skipped=True)
