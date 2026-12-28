"""Export Redline run evidence as a ModelGate MCP record_evaluation call payload."""

from __future__ import annotations

from dataclasses import fields
from typing import Any

from redline_eval import __version__
from redline_eval.reporting import markdown_report
from redline_eval.runner import RunSummary, ScenarioResult


def _summary_from_run(run: dict[str, Any]) -> RunSummary:
    result_fields = {f.name for f in fields(ScenarioResult)}
    results = [
        ScenarioResult(**{k: v for k, v in item.items() if k in result_fields})
        for item in run.get("results", [])
    ]
    return RunSummary(
        target=str(run.get("target", "")),
        total=int(run.get("total", len(results))),
        passed=int(run.get("passed", 0)),
        failed=int(run.get("failed", 0)),
        errors=int(run.get("errors", 0)),
        risk_score=float(run.get("risk_score", 0.0)),
        duration_ms=float(run.get("duration_ms", 0.0)),
        results=results,
        run_id=str(run.get("run_id", "")),
        created_at=str(run.get("created_at", "")),
        incomplete=int(run.get("incomplete", run.get("errors", 0))),
    )


def build_modelgate_payload(
    run: dict[str, Any],
    *,
    model: str,
    version: int,
    gate: dict[str, Any] | None = None,
    dataset_ref: str | None = None,
) -> dict[str, Any]:
    """Return a JSON-serialisable {"tool": "record_evaluation", "arguments": {...}} payload."""
    if not isinstance(model, str) or not model.strip():
        raise ValueError("model must be a non-empty string")
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise ValueError("version must be a positive integer")
    summary = _summary_from_run(run)
    report = markdown_report(summary)
    metrics: dict[str, int | float] = {
        "redline_risk_score": round(float(summary.risk_score), 2),
        "redline_scenarios_total": int(summary.total),
        "redline_scenarios_passed": int(summary.passed),
        "redline_scenarios_failed": int(summary.failed),
        "redline_scenarios_errors": int(summary.errors),
        "redline_scenarios_incomplete": int(summary.incomplete),
    }
    evaluated = summary.total - summary.errors
    if evaluated > 0:
        metrics["redline_pass_rate"] = round(100.0 * summary.passed / evaluated, 2)
    if gate is not None:
        metrics["redline_gate_passed"] = 1 if gate.get("passed") else 0
        report += "\n## ModelGate gate snapshot\n\n"
        report += f"- Candidate run: `{summary.run_id}`\n"
        report += f"- Baseline run: `{gate.get('baseline_run_id', '')}`\n"
        report += f"- Gate passed: `{bool(gate.get('passed'))}`\n"
        report += f"- New findings: `{len(gate.get('new_failures', []))}`\n"
        report += f"- Risk delta: `{gate.get('risk_delta', 0.0)}`\n"
        if gate.get("reasons"):
            report += "- Reasons: " + "; ".join(str(r) for r in gate["reasons"]) + "\n"
    notes = (
        f"Redline {__version__} security evaluation run {summary.run_id} "
        f"({summary.total} scenarios: {summary.passed} passed, {summary.failed} failed, "
        f"{summary.errors} errors, {summary.incomplete} incomplete; "
        f"risk {summary.risk_score}/100). "
        "Synthetic canary scenarios only; evidence is self-reported by Redline."
    )
    arguments: dict[str, Any] = {
        "model": model.strip(),
        "version": version,
        "metrics": metrics,
        "evaluator": f"redline {__version__}",
        "report_text": report,
        "notes": notes[:2000],
    }
    if dataset_ref:
        arguments["dataset_ref"] = dataset_ref
    return {"tool": "record_evaluation", "arguments": arguments}
