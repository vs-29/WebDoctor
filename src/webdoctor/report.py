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
    for line in _details(result):
        console.print(f"     [dim]{escape(line)}[/]")


def _details(result: CheckResult) -> list[str]:
    data = result.data
    if result.check == "redirects" and len(data.get("hops", [])) > 1:
        return [f"{h['status']} {h['url']} ({h['ms']:.0f} ms)" for h in data["hops"]]
    if result.check == "latency" and "median_ms" in data:
        phases = ("dns", "connect", "tls", "wait", "download")
        return ["  ".join(f"{p} {data['median_ms'][p]:.0f} ms" for p in phases)]
    if result.check == "tls" and data.get("chain"):
        return [f"{i}. {c['subject']} (until {c['not_after'][:10]})"
                for i, c in enumerate(data["chain"], 1)]
    if result.check == "har":
        lines = [f"[CORS, {c['confidence']}] {c['method']} {c['url']}: {c['cause']}"
                 for c in data["cors_blocked"][:10]]
        lines += [f"[{f['status'] if f['status'] > 0 else 'no response'}] {f['method']} "
                  f"{f['url']}: {f['reason']}" for f in data["failed"][:10]]
        hidden = sum(max(0, data["counts"][k] - 10) for k in ("cors_blocked", "failed"))
        return lines + ([f"...and {hidden} more. Use --json to see them."] if hidden else [])
    return []
