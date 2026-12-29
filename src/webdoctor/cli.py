"""The `webdoctor` command.

Exit codes: 0 when nothing failed (warnings included), 1 when a check failed, 2 for bad input.
"""

from __future__ import annotations

import asyncio
import json
import shutil
from enum import StrEnum
from importlib.resources import as_file, files
from pathlib import Path
from typing import Annotated, NoReturn

import typer
from rich.console import Console
from rich.markdown import Markdown
from rich.markup import escape

from webdoctor import __version__, checks
from webdoctor.checks.har import HarError, load_har
from webdoctor.explain import explain, start_explainer
from webdoctor.llm import Chat, LLMError
from webdoctor.models import CheckResult
from webdoctor.redact import redact_har
from webdoctor.report import print_result
from webdoctor.target import TargetError

app = typer.Typer(
    help="Find out why a website or API is failing.",
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_show_locals=False,
)
out = Console(highlight=False, soft_wrap=True)
err = Console(stderr=True, highlight=False, soft_wrap=True)


class Provider(StrEnum):
    claude = "claude"
    ollama = "ollama"


Site = Annotated[str, typer.Argument(help="A host or address, such as example.com.")]
Json = Annotated[bool, typer.Option("--json", help="Print JSON for scripts.")]
Timeout = Annotated[float, typer.Option(help="Seconds to wait for each step.", min=0.1)]
Explain = Annotated[bool, typer.Option("--explain", help="Ask an AI model for cause and fix.")]
ProviderOption = Annotated[Provider, typer.Option(
    envvar="WEBDOCTOR_PROVIDER",
    help="claude sends redacted results to the cloud, ollama stays on your machine.")]
Model = Annotated[str | None, typer.Option(
    envvar="WEBDOCTOR_MODEL", help="Model name, if not the default.")]


def _stop(message: str) -> NoReturn:
    err.print(f"[red]Error:[/] {escape(message)}")
    raise typer.Exit(2)


def _announce(chat: Chat) -> None:
    err.print(f"[dim]Sending redacted results to {escape(chat.label)}[/]")


def _finish(
    results: list[CheckResult],
    as_json: bool,
    explain_with: tuple[Provider, str | None] | None = None,
    har: Path | None = None,
) -> NoReturn:
    explanation = None
    if not as_json:
        for result in results:
            print_result(out, result)
    if explain_with:
        try:
            chat = start_explainer(*explain_with)
            _announce(chat)
            # The model gets a HAR result built from the redacted file, not the one on screen.
            safe = [checks.analyze_har(har, redact=True) if r.check == "har" and har else r
                    for r in results]
            explanation = explain(chat, safe)
        except LLMError as exc:
            # The checks are still valid without the explanation.
            err.print(f"[yellow]No explanation:[/] {escape(str(exc))}")
    if as_json:
        body = {"checks": [r.to_dict() for r in results]}
        if explanation:
            body["explanation"] = explanation
        typer.echo(json.dumps(body, indent=2))
    elif explanation:
        out.print()
        out.print(Markdown(explanation))
    raise typer.Exit(1 if any(r.status == "fail" for r in results) else 0)


def _checked(function, *args, **kwargs) -> CheckResult:
    try:
        return function(*args, **kwargs)
    except (TargetError, HarError) as exc:
        _stop(str(exc))


def _version(show: bool) -> None:
    if show:
        typer.echo(f"webdoctor {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[bool, typer.Option(
        "--version", callback=_version, is_eager=True, help="Show the version.")] = False,
) -> None:
    pass


@app.command()
def check(
    site: Site,
    har: Annotated[Path | None, typer.Option(help="Also analyze this HAR file.")] = None,
    explain: Explain = False,
    provider: ProviderOption = Provider.claude,
    model: Model = None,
    timeout: Timeout = 10.0,
    as_json: Json = False,
) -> None:
    """Run every check on a site: DNS, TLS, redirects and latency."""
    try:
        if har:
            load_har(har)  # fail on a bad file before the slow network checks
        with err.status("Checking...") as status:
            results = checks.run_all(
                site, timeout, on_start=lambda name: status.update(f"Checking {name}..."))
        if har:
            results.append(checks.analyze_har(har))
    except (TargetError, HarError) as exc:
        _stop(str(exc))
    _finish(results, as_json, (provider, model) if explain else None, har=har)


@app.command()
def dns(
    site: Site,
    nameserver: Annotated[str | None, typer.Option(help="Ask this DNS server's IP.")] = None,
    timeout: Timeout = 5.0,
    as_json: Json = False,
) -> None:
    """Look up a host's addresses."""
    _finish([_checked(checks.check_dns, site, nameserver, timeout)], as_json)


@app.command()
def tls(
    site: Site,
    cafile: Annotated[Path | None, typer.Option(
        help="Also trust this root certificate (PEM).", exists=True, dir_okay=False)] = None,
    timeout: Timeout = 10.0,
    as_json: Json = False,
) -> None:
    """Check a certificate chain, its dates and its host name."""
    _finish([_checked(checks.check_tls, site, timeout, str(cafile) if cafile else None)], as_json)


@app.command()
def redirects(site: Site, timeout: Timeout = 10.0, as_json: Json = False) -> None:
    """Follow redirects one hop at a time."""
    _finish([_checked(checks.check_redirects, site, timeout)], as_json)


@app.command()
def latency(
    site: Site,
    samples: Annotated[int, typer.Option(help="How many requests to time.", min=1, max=20)] = 3,
    timeout: Timeout = 10.0,
    as_json: Json = False,
) -> None:
    """Time each phase of a request."""
    _finish([_checked(checks.check_latency, site, samples, timeout)], as_json)


@app.command()
def har(
    file: Annotated[Path, typer.Argument(help="A HAR file saved from browser dev tools.")],
    explain: Explain = False,
    provider: ProviderOption = Provider.claude,
    model: Model = None,
    as_json: Json = False,
) -> None:
    """Find failed and CORS-blocked calls in a HAR file."""
    result = _checked(checks.analyze_har, file)
    _finish([result], as_json, (provider, model) if explain else None, har=file)


@app.command()
def redact(
    file: Annotated[Path, typer.Argument(help="The HAR file to clean.")],
    output: Annotated[Path, typer.Option("--output", "-o", help="Where to write the clean copy.")],
) -> None:
    """Write a copy of a HAR file without cookies, tokens, bodies or query values."""
    if output.exists() and output.samefile(file):
        _stop("Choose a different output file, so that the original is kept.")
    try:
        clean = redact_har(load_har(file))
        output.write_text(json.dumps(clean, indent=2), encoding="utf-8")
    except (HarError, OSError) as exc:
        _stop(str(exc))
    out.print(f"Wrote {escape(str(output))}. Look through it once before you share it.")


@app.command()
def diagnose(
    site: Site,
    problem: Annotated[str | None, typer.Option(help="What you see going wrong.")] = None,
    har: Annotated[Path | None, typer.Option(help="A HAR file the agent may read.")] = None,
    provider: ProviderOption = Provider.claude,
    model: Model = None,
) -> None:
    """Let an AI agent choose the checks and find the cause."""
    from webdoctor import agent

    def step(name: str, args: dict) -> None:
        shown = ", ".join(str(v) for v in args.values())
        err.print(f"[dim]> {escape(name)}({escape(shown)})[/]")

    try:
        if har:
            load_har(har)
        answer = asyncio.run(agent.diagnose(
            site, provider, model, str(har) if har else None, problem, _announce, step))
    except (TargetError, HarError, LLMError) as exc:
        _stop(str(exc))
    out.print(Markdown(answer))


@app.command()
def mcp() -> None:
    """Start the MCP server, for AI apps such as Claude."""
    from webdoctor.mcp_server import main as serve

    serve()


@app.command()
def init(
    folder: Annotated[Path, typer.Argument(help="A new folder for the tests.")] = Path("e2e"),
) -> None:
    """Create a Playwright test project with Docker and a GitHub Actions workflow."""
    if folder.exists() and (not folder.is_dir() or any(folder.iterdir())):
        _stop(f"{folder} already exists and is not empty.")
    with as_file(files("webdoctor") / "starter_kit") as kit:
        shutil.copytree(kit, folder, dirs_exist_ok=True,
                        ignore=shutil.ignore_patterns("__pycache__", "test-results"))
    out.print(f"Created {escape(str(folder))}. Next: read {escape(str(folder / 'README.md'))}.")
