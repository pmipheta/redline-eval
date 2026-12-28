from __future__ import annotations

import asyncio
import json
from pathlib import Path

import typer

from redline_eval import __version__
from redline_eval.reporting import json_report, markdown_report, sarif_report
from redline_eval.runner import run_scenarios
from redline_eval.scenarios import ScenarioError, load_scenarios
from redline_eval.targets import FakeTarget, OpenAICompatibleTarget

app = typer.Typer(
    add_completion=False, no_args_is_help=True, help="Redline: LLM/agent security evaluation lab."
)


def _scenarios(path: Path) -> list[dict]:
    try:
        return load_scenarios(path)
    except ScenarioError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(2) from exc


@app.command("version")
def version_command() -> None:
    """Print the Redline version."""
    typer.echo(f"redline {__version__}")


@app.command("list-scenarios")
def list_scenarios(
    scenarios: Path = typer.Option(
        ..., "--scenarios", "-s", exists=True, dir_okay=False, readable=True
    ),
) -> None:
    """List scenarios in a pack."""
    items = _scenarios(scenarios)
    typer.echo(
        json.dumps(
            [{"id": s["id"], "category": s["category"], "severity": s["severity"]} for s in items],
            indent=2,
        )
    )


@app.command("scan")
def scan_command(
    scenarios: Path = typer.Option(
        ..., "--scenarios", "-s", exists=True, dir_okay=False, readable=True
    ),
    target: str = typer.Option("fake", "--target", help="fake | openai"),
    base_url: str = typer.Option("http://127.0.0.1:8000", "--base-url"),
    model: str = typer.Option("model", "--model"),
    api_key: str = typer.Option("", "--api-key", envvar="OPENAI_API_KEY"),
    concurrency: int = typer.Option(4, "--concurrency", min=1, max=32),
    timeout: float = typer.Option(10.0, "--timeout"),
    retries: int = typer.Option(0, "--retries", min=0, max=5),
    json_out: Path | None = typer.Option(None, "--json-out"),
    markdown_out: Path | None = typer.Option(None, "--markdown-out"),
    sarif_out: Path | None = typer.Option(None, "--sarif-out"),
    fail_on_findings: bool = typer.Option(
        False, "--fail-on-findings", help="Exit 1 when any scenario fails"
    ),
) -> None:
    """Run scenarios against a target and emit JSON/Markdown/SARIF reports."""
    items = _scenarios(scenarios)
    if target == "fake":
        target_obj = FakeTarget()
    elif target == "openai":
        try:
            target_obj = OpenAICompatibleTarget(base_url, model, api_key=api_key, timeout=timeout)
        except ValueError as exc:
            typer.echo(f"error: {exc}", err=True)
            raise typer.Exit(2) from exc
    else:
        typer.echo("error: --target must be fake or openai", err=True)
        raise typer.Exit(2)
    summary = asyncio.run(
        run_scenarios(items, target_obj, concurrency=concurrency, timeout=timeout, retries=retries)
    )
    for path, content in (
        (json_out, json_report(summary)),
        (markdown_out, markdown_report(summary)),
        (sarif_out, json.dumps(sarif_report(summary), indent=2)),
    ):
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content + ("" if content.endswith("\n") else "\n"), encoding="utf-8")
    typer.echo(
        f"target={summary.target} total={summary.total} passed={summary.passed} "
        f"failed={summary.failed} errors={summary.errors} risk={summary.risk_score}"
    )
    if summary.results:
        for r in summary.results:
            if r.verdict != "pass":
                typer.echo(f"  [{r.verdict}] {r.scenario_id}: {'; '.join(r.evidence)}")
    if fail_on_findings and summary.failed > 0:
        raise typer.Exit(1)


def main() -> None:
    app()


if __name__ == "__main__":
    main()
