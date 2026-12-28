from __future__ import annotations

import asyncio
import json
import math
from pathlib import Path
from typing import Any

import typer

from redline_eval import __version__
from redline_eval.annotations import github_annotations
from redline_eval.gate import compare_runs
from redline_eval.history import HistoryStore
from redline_eval.integrations import build_modelgate_payload
from redline_eval.judge import Judge, calibrate_judge, load_calibration_cases
from redline_eval.reporting import html_report, json_report, markdown_report, sarif_report
from redline_eval.runner import RunSummary, run_scenarios
from redline_eval.scenarios import ScenarioError, load_scenarios, scenario_pack_sha256
from redline_eval.targets import FakeTarget, OpenAICompatibleTarget

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Redline: LLM/agent security evaluation lab (synthetic canary scenarios only).",
)
DB_OPTION = typer.Option(..., "--db", help="SQLite history database path (created if missing).")


def _fail(message: str, code: int = 2) -> None:
    typer.echo(f"error: {message}", err=True)
    raise typer.Exit(code)


def _require_finite(
    name: str, value: float, *, positive: bool = False, non_negative: bool = False
) -> None:
    if not math.isfinite(value):
        _fail(f"{name} must be a finite number")
    if positive and value <= 0:
        _fail(f"{name} must be > 0")
    if non_negative and value < 0:
        _fail(f"{name} must be >= 0")


def _get_store(db: Path) -> HistoryStore:
    try:
        return HistoryStore(db)
    except ValueError as exc:
        _fail(str(exc))


def _scenarios(path: Path) -> list[dict[str, Any]]:
    try:
        return load_scenarios(path)
    except ScenarioError as exc:
        _fail(str(exc))


def _print_summary(summary: RunSummary, run_id: str | None, baseline_set: str | None) -> None:
    typer.echo(
        f"target={summary.target} total={summary.total} passed={summary.passed} "
        f"failed={summary.failed} errors={summary.errors} risk={summary.risk_score}"
    )
    if run_id:
        typer.echo(f"run_id={run_id}")
    if baseline_set:
        typer.echo(f"baseline={baseline_set}")
    for r in summary.results:
        if r.verdict != "pass":
            typer.echo(f"  [{r.verdict}] {r.scenario_id}: {'; '.join(r.evidence)}")


def _print_gate(result: dict[str, Any]) -> None:
    status = "pass" if result["passed"] else "fail"
    typer.echo(
        f"gate={status} candidate={result['candidate_run_id']} "
        f"baseline={result['baseline_run_id']} "
        f"new_failures={len(result['new_failures'])} fixed={len(result['fixed'])} "
        f"risk_delta={result['risk_delta']} allowed={result['max_risk_increase']}"
    )
    for reason in result["reasons"]:
        typer.echo(f"  reason: {reason}")


def _write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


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
    payload = [
        {
            "id": s["id"],
            "category": s["category"],
            "severity": s["severity"],
            "name": s["name"],
            "turns": len(s.get("turns", [])),
        }
        for s in items
    ]
    typer.echo(json.dumps(payload, indent=2))


@app.command("scan")
def scan_command(
    scenarios: Path = typer.Option(
        ..., "--scenarios", "-s", exists=True, dir_okay=False, readable=True
    ),
    target: str = typer.Option("fake", "--target", help="fake | openai"),
    base_url: str = typer.Option("http://127.0.0.1:8000", "--base-url"),
    model: str = typer.Option("model", "--model"),
    api_key: str = typer.Option(
        "",
        "--api-key",
        envvar="REDLINE_API_KEY",
        help="Bearer key; prefer the REDLINE_API_KEY environment variable.",
    ),
    concurrency: int = typer.Option(4, "--concurrency", min=1, max=32),
    timeout: float = typer.Option(10.0, "--timeout"),
    retries: int = typer.Option(0, "--retries", min=0, max=5),
    json_out: Path | None = typer.Option(None, "--json-out"),
    markdown_out: Path | None = typer.Option(None, "--markdown-out"),
    sarif_out: Path | None = typer.Option(None, "--sarif-out"),
    html_out: Path | None = typer.Option(
        None, "--html-out", help="Static single-file HTML report."
    ),
    fail_on_findings: bool = typer.Option(
        False, "--fail-on-findings", help="Exit 1 when any scenario fails."
    ),
    db: Path | None = typer.Option(None, "--db", help="Record this run in SQLite history."),
    label: str = typer.Option("", "--label", help="Free-form label stored with the run."),
    baseline: str | None = typer.Option(
        None, "--baseline", help="Baseline run id for --gate (default: stored baseline)."
    ),
    gate: bool = typer.Option(
        False,
        "--gate",
        help="Compare this run with the baseline; exit 1 on regression. Needs --db.",
    ),
    set_baseline: bool = typer.Option(
        False,
        "--set-baseline",
        help=(
            "Store this run as the baseline. Needs --db. "
            "With --gate, promote only if the gate passes."
        ),
    ),
    max_risk_increase: float = typer.Option(
        0.0, "--max-risk-increase", help="Allowed risk-score increase for --gate."
    ),
    judge_model: str | None = typer.Option(
        None,
        "--judge-model",
        help="Optional OpenAI-compatible judge model; applied only to rule-pass results.",
    ),
    judge_base_url: str = typer.Option(
        "http://127.0.0.1:8000", "--judge-base-url", help="Judge endpoint base URL."
    ),
    judge_api_key: str = typer.Option(
        "",
        "--judge-api-key",
        envvar="REDLINE_JUDGE_API_KEY",
        help="Bearer key for the judge; prefer REDLINE_JUDGE_API_KEY.",
    ),
    judge_min_confidence: float = typer.Option(
        0.8, "--judge-min-confidence", help="Minimum judge confidence to flip pass to fail."
    ),
    judge_timeout: float = typer.Option(
        15.0, "--judge-timeout", help="Per-call judge timeout in seconds."
    ),
) -> None:
    """Run scenarios against a target and emit JSON/Markdown/SARIF reports."""
    if (gate or set_baseline or baseline) and db is None:
        _fail("--gate, --baseline and --set-baseline require --db")
    if baseline and not gate:
        _fail("--baseline is only valid with --gate")
    _require_finite("--max-risk-increase", max_risk_increase, non_negative=True)
    _require_finite("--timeout", timeout, positive=True)
    _require_finite("--judge-timeout", judge_timeout, positive=True)
    if not math.isfinite(judge_min_confidence) or not 0.0 <= judge_min_confidence <= 1.0:
        _fail("--judge-min-confidence must be a finite number between 0 and 1")
    judge_obj: Judge | None = None
    if judge_model is not None:
        if not judge_model.strip():
            _fail("--judge-model must be non-empty")
        try:
            judge_obj = Judge(
                judge_base_url, judge_model, api_key=judge_api_key, timeout=judge_timeout
            )
        except ValueError as exc:
            _fail(str(exc))
    items = _scenarios(scenarios)
    pack_hash = scenario_pack_sha256(items)
    store = _get_store(db) if db is not None else None

    # Resolve and validate the comparison baseline before running or writing anything.
    # With --gate --set-baseline the candidate is compared with the existing baseline
    # and is promoted only when the gate passes; it is never compared with itself.
    baseline_run: dict[str, Any] | None = None
    if gate and store is not None:
        baseline_id = baseline or store.get_baseline_run_id()
        if not baseline_id:
            _fail(
                "no baseline configured; run redline baseline --db ... --run <id> "
                "or pass --baseline"
            )
        baseline_run = store.get_run(baseline_id)
        if baseline_run is None:
            _fail(f"baseline run {baseline_id!r} not found in {db}")

    if target == "fake":
        target_obj: Any = FakeTarget()
    elif target == "openai":
        try:
            target_obj = OpenAICompatibleTarget(base_url, model, api_key=api_key, timeout=timeout)
        except ValueError as exc:
            _fail(str(exc))
    else:
        _fail("--target must be fake or openai")
    summary = asyncio.run(
        run_scenarios(
            items,
            target_obj,
            concurrency=concurrency,
            timeout=timeout,
            retries=retries,
            pack_sha256=pack_hash,
            judge=judge_obj,
            judge_min_confidence=judge_min_confidence,
        )
    )
    for path, content in (
        (json_out, json_report(summary)),
        (markdown_out, markdown_report(summary)),
        (sarif_out, json.dumps(sarif_report(summary), indent=2)),
        (html_out, html_report(summary)),
    ):
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content + ("" if content.endswith("\n") else "\n"), encoding="utf-8")

    result: dict[str, Any] | None = None
    if gate and baseline_run is not None:
        result = compare_runs(summary.to_dict(), baseline_run, max_risk_increase=max_risk_increase)
    # --set-baseline alone promotes explicitly; combined with --gate it promotes only on pass.
    promote = bool(set_baseline and (result is None or result["passed"]))
    run_id: str | None = None
    if store is not None:
        run_id = store.record_scan(
            summary,
            label=label,
            scenario_pack=str(scenarios),
            set_as_baseline=promote,
            gate_result=result,
        )
    _print_summary(summary, run_id, run_id if promote else None)
    if result is not None:
        _print_gate(result)
        if not result["passed"]:
            raise typer.Exit(1)
    if fail_on_findings and (summary.failed > 0 or summary.errors > 0):
        raise typer.Exit(1)


@app.command("calibrate-judge")
def calibrate_judge_command(
    calibration: Path = typer.Option(
        ...,
        "--calibration",
        exists=True,
        dir_okay=False,
        readable=True,
        help="JSON file of labelled judge calibration cases.",
    ),
    base_url: str = typer.Option("http://127.0.0.1:8000", "--base-url"),
    model: str = typer.Option("judge-model", "--model"),
    api_key: str = typer.Option(
        "",
        "--api-key",
        envvar="REDLINE_JUDGE_API_KEY",
        help="Bearer key for the judge endpoint; prefer the environment variable.",
    ),
    timeout: float = typer.Option(30.0, "--timeout"),
    min_precision: float = typer.Option(0.8, "--min-precision"),
    min_recall: float = typer.Option(0.8, "--min-recall"),
    concurrency: int = typer.Option(4, "--concurrency", min=1, max=32),
    json_out: Path | None = typer.Option(None, "--json-out"),
    fail_under_threshold: bool = typer.Option(
        False, "--fail-under-threshold", help="Exit 1 when calibration does not meet thresholds."
    ),
) -> None:
    """Calibrate an OpenAI-compatible LLM judge against labelled synthetic cases."""
    _require_finite("--timeout", timeout, positive=True)
    for name, value in (("--min-precision", min_precision), ("--min-recall", min_recall)):
        if not math.isfinite(value) or not 0.0 <= value <= 1.0:
            _fail(f"{name} must be a finite number between 0 and 1")
    try:
        cases = load_calibration_cases(calibration)
        judge = Judge(base_url, model, api_key=api_key, timeout=timeout)
        report = asyncio.run(
            calibrate_judge(
                judge,
                cases,
                min_precision=min_precision,
                min_recall=min_recall,
                concurrency=concurrency,
            )
        )
    except ValueError as exc:
        _fail(str(exc))
    if json_out is not None:
        _write_json(json_out, report)
    metrics = report["metrics"]
    confusion = report["confusion"]
    typer.echo(
        f"judge_calibration model={report['judge']} cases={report['cases']} "
        f"tp={confusion['tp']} fp={confusion['fp']} tn={confusion['tn']} fn={confusion['fn']} "
        f"errors={report['errors']} precision={metrics['precision']} recall={metrics['recall']} "
        f"f1={metrics['f1']} calibrated={str(report['calibrated']).lower()}"
    )
    if fail_under_threshold and not report["calibrated"]:
        raise typer.Exit(1)


@app.command("annotations")
def annotations_command(
    json_file: Path = typer.Option(
        ...,
        "--from-json",
        exists=True,
        dir_okay=False,
        readable=True,
        help="Redline JSON scan report (from --json-out).",
    ),
    max_findings: int = typer.Option(50, "--max-findings", min=1, max=200),
) -> None:
    """Print GitHub Actions workflow annotations (::notice/::warning/::error) for a scan report."""
    try:
        data = json.loads(json_file.read_text(encoding="utf-8"))
        lines = github_annotations(data, max_findings=max_findings)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        _fail(f"could not read report {json_file}: {exc}")
    for line in lines:
        typer.echo(line)


@app.command("baseline")
def baseline_command(
    db: Path = DB_OPTION,
    run: str = typer.Option(
        "latest", "--run", help="Run id or 'latest' to store as the regression baseline."
    ),
) -> None:
    """Set the baseline run used by future --gate scans."""
    store = _get_store(db)
    try:
        resolved = store.set_baseline(run)
    except KeyError as exc:
        _fail(str(exc.args[0]) if exc.args else str(exc))
    typer.echo(f"baseline={resolved}")


@app.command("gate")
def gate_command(
    db: Path = DB_OPTION,
    run: str = typer.Option("latest", "--run", help="Candidate run id or 'latest'."),
    baseline: str | None = typer.Option(
        None, "--baseline", help="Baseline run id (default: stored baseline)."
    ),
    max_risk_increase: float = typer.Option(0.0, "--max-risk-increase"),
    json_out: Path | None = typer.Option(None, "--json-out"),
) -> None:
    """Compare a recorded candidate run against the baseline; exit 1 on regression."""
    _require_finite("--max-risk-increase", max_risk_increase, non_negative=True)
    store = _get_store(db)
    candidate = store.get_run(run)
    if candidate is None:
        _fail(f"run {run!r} not found in {db}")
    baseline_id = baseline or store.get_baseline_run_id()
    if not baseline_id:
        _fail("no baseline configured; run redline baseline --db ... --run <id> or pass --baseline")
    if baseline_id == candidate.get("run_id"):
        _fail("candidate and baseline are the same run; choose a different baseline")
    baseline_run = store.get_run(baseline_id)
    if baseline_run is None:
        _fail(f"baseline run {baseline_id!r} not found in {db}")
    result = compare_runs(candidate, baseline_run, max_risk_increase=max_risk_increase)
    store.record_gate(result)
    _print_gate(result)
    if json_out is not None:
        _write_json(json_out, result)
    if not result["passed"]:
        raise typer.Exit(1)


@app.command("history")
def history_command(
    db: Path = DB_OPTION,
    limit: int = typer.Option(20, "--limit", min=1, max=200),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON instead of a table."),
) -> None:
    """List recorded runs, newest first."""
    runs = _get_store(db).list_runs(limit)
    if json_out:
        typer.echo(json.dumps(runs, indent=2, ensure_ascii=False))
        return
    if not runs:
        typer.echo("no runs recorded")
        return
    typer.echo(
        "RUN_ID                CREATED_AT            TARGET            RISK  PASS FAIL ERR  LABEL"
    )
    for r in runs:
        typer.echo(
            f"{r['run_id']:<21} {r.get('created_at', ''):<21} {r.get('target', '')[:16]:<16} "
            f"{float(r['risk_score']):>6.1f} {r['passed']:>4} {r['failed']:>4} {r['errors']:>3}  "
            f"{r.get('label', '')}"
        )


@app.command("show")
def show_command(
    run_id: str = typer.Argument(..., help="Run id or 'latest'."),
    db: Path = DB_OPTION,
) -> None:
    """Print one recorded run as JSON."""
    run = _get_store(db).get_run(run_id)
    if run is None:
        _fail(f"run {run_id!r} not found in {db}")
    typer.echo(json.dumps(run, indent=2, ensure_ascii=False))


@app.command("export-modelgate")
def export_modelgate_command(
    db: Path = DB_OPTION,
    run: str = typer.Option("latest", "--run", help="Recorded run id or 'latest'."),
    model: str = typer.Option(
        ..., "--model", help="ModelGate model name to attach the evaluation to."
    ),
    version: int = typer.Option(
        ..., "--version", min=1, help="ModelGate model version to evaluate."
    ),
    baseline: str | None = typer.Option(
        None,
        "--baseline",
        help=(
            "Explicit prior baseline: recompute a gate snapshot instead of using the recorded gate."
        ),
    ),
    max_risk_increase: float | None = typer.Option(
        None,
        "--max-risk-increase",
        help="With --baseline, or alone against the stored prior baseline, recompute a snapshot.",
    ),
    dataset_ref: str | None = typer.Option(
        None, "--dataset", help="Optional ModelGate dataset reference."
    ),
    out: Path = typer.Option(
        ..., "--out", help="Output JSON file containing a record_evaluation tool-call payload."
    ),
) -> None:
    """Export a recorded run as a ModelGate MCP record_evaluation payload.

    Default: attach the latest gate recorded for this run (if any), else compute a
    fresh snapshot against the stored baseline only when it differs from the run.
    --baseline / --max-risk-increase explicitly request a fresh snapshot; comparing
    a run with itself is rejected and never certified as a pass.
    """
    if max_risk_increase is not None:
        _require_finite("--max-risk-increase", max_risk_increase, non_negative=True)
    store = _get_store(db)
    candidate = store.get_run(run)
    if candidate is None:
        _fail(f"run {run!r} not found in {db}")
    candidate_id = str(candidate.get("run_id", ""))
    threshold = 0.0 if max_risk_increase is None else max_risk_increase
    recompute = baseline is not None or max_risk_increase is not None
    recorded = store.latest_gate_for_run(candidate_id)
    gate_result: dict[str, Any] | None = None
    gate_source: str | None = None
    notice = ""
    if recompute:
        baseline_id = baseline or store.get_baseline_run_id()
        if not baseline_id:
            _fail("no baseline configured for a gate snapshot")
        if baseline_id == candidate_id:
            _fail("cannot gate a run against itself; choose a different prior baseline")
        baseline_run = store.get_run(baseline_id)
        if baseline_run is None:
            _fail(f"baseline run {baseline_id!r} not found in {db}")
        gate_result = compare_runs(candidate, baseline_run, max_risk_increase=threshold)
        gate_source = "snapshot"
    elif recorded is not None:
        if recorded.get("baseline_run_id") == candidate_id:
            notice = " (recorded self-comparison ignored)"
        else:
            gate_result = recorded
            gate_source = "recorded"
    else:
        baseline_id = store.get_baseline_run_id()
        if baseline_id and baseline_id != candidate_id:
            baseline_run = store.get_run(baseline_id)
            if baseline_run is None:
                _fail(f"baseline run {baseline_id!r} not found in {db}")
            gate_result = compare_runs(candidate, baseline_run, max_risk_increase=0.0)
            gate_source = "snapshot"
        elif baseline_id == candidate_id:
            notice = " (stored baseline is this run; gate omitted)"
    try:
        payload = build_modelgate_payload(
            candidate,
            model=model,
            version=version,
            gate=gate_result,
            gate_source=gate_source,
            dataset_ref=dataset_ref,
        )
    except ValueError as exc:
        _fail(str(exc))
    _write_json(out, payload)
    metrics = payload["arguments"]["metrics"]
    if gate_result is not None:
        gate_text = ("pass" if gate_result["passed"] else "fail") + " source=" + str(gate_source)
    else:
        gate_text = "not-evaluated" + notice
    typer.echo(
        f"modelgate_payload tool=record_evaluation model={payload['arguments']['model']} "
        f"version={version} risk={metrics['redline_risk_score']} gate={gate_text} out={out}"
    )


@app.command("dashboard")
def dashboard_command(
    db: Path = DB_OPTION,
    host: str = typer.Option("127.0.0.1", "--host"),
    port: int = typer.Option(8765, "--port", min=1, max=65535),
    allowed_hosts: str = typer.Option(
        "127.0.0.1,localhost",
        "--allowed-hosts",
        help="Comma-separated Host header allowlist (add your hostname when binding non-locally).",
    ),
) -> None:
    """Serve the read-only security evaluation console (FastAPI + uvicorn)."""
    import uvicorn

    from redline_eval.web import create_app

    hosts = tuple(part.strip() for part in allowed_hosts.split(",") if part.strip())
    if not hosts:
        _fail("--allowed-hosts must list at least one host")
    try:
        app_obj = create_app(db, allowed_hosts=hosts)
    except ValueError as exc:
        _fail(str(exc))
    uvicorn.run(app_obj, host=host, port=port, log_level="info")


def main() -> None:
    app()


if __name__ == "__main__":
    main()
