"""Print check results in the terminal."""

from __future__ import annotations

from rich.console import Console
from rich.markup import escape

from webdoctor.models import CheckResult

STYLE = {"ok": "green", "warn": "yellow", "fail": "red", "skip": "dim", "info": "cyan"}
LABEL = {"ok": "OK  ", "warn": "WARN", "fail": "FAIL", "skip": "SKIP"}


def print_result(console: Console, result: CheckResult) -> None:
    status = result.status
    console.print(f"[bold {STYLE[status]}]{LABEL[status]}[/] [bold]{result.check:<10}[/]"
                  f"{escape(result.summary)}")
    for finding in result.findings:
        console.print(f"     [{STYLE[finding.severity]}]{finding.severity}[/]: "
                      f"{escape(finding.message)}")
        if finding.fix:
            console.print(f"     [dim]fix: {escape(finding.fix)}[/]")
