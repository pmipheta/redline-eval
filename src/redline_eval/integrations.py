"""Export Redline run evidence as a ModelGate MCP record_evaluation call payload."""

from __future__ import annotations

from dataclasses import fields
from typing import Any

from redline_eval import __version__
from redline_eval.reporting import _md, markdown_report
from redline_eval.runner import RunSummary, ScenarioResult

GATE_SOURCES = ("recorded", "snapshot")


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
        pack_sha256=str(run.get("pack_sha256", "") or ""),
        judge_model=str(run.get("judge_model", "") or ""),
        judge_min_confidence=run.get("judge_min_confidence"),
    )


def _gate_section(summary: RunSummary, gate: dict[str, Any], gate_source: str) -> str:
    if gate_source == "recorded":
        heading = "recorded gate result (not recomputed)"
    else:
        heading = "fresh snapshot computed at export time against a prior baseline"
    lines = [
        "",
        f"## ModelGate gate — {heading}",
        "",
        f"- Candidate run: {_md(summary.run_id)}",
        f"- Baseline run: {_md(gate.get('baseline_run_id', ''))}",
    ]
    if gate_source == "recorded" and gate.get("created_at"):
        lines.append(f"- Recorded at: {_md(gate['created_at'])}")
    lines += [
        f"- Gate passed: {bool(gate.get('passed'))}",
        f"- New findings: {_md(', '.join(str(x) for x in gate.get('new_failures', [])) or 'none')}",
        f"- Risk delta: {gate.get('risk_delta', 0.0)} "
        f"(allowed {gate.get('max_risk_increase', 0.0)})",
    ]
    if gate.get("reasons"):
        reasons = "; ".join(str(reason) for reason in gate["reasons"])
        lines.append(f"- Reasons: {_md(reasons)}")
    return "\n".join(lines) + "\n"


def build_modelgate_payload(
    run: dict[str, Any],
    *,
    model: str,
    version: int,
    gate: dict[str, Any] | None = None,
    gate_source: str | None = None,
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
        if gate_source not in GATE_SOURCES:
            raise ValueError("gate_source must be 'recorded' or 'snapshot' when gate is provided")
        candidate_id = gate.get("candidate_run_id")
        if candidate_id not in (None, "", summary.run_id):
            raise ValueError("gate candidate_run_id does not match the exported run")
        if gate.get("baseline_run_id") == summary.run_id:
            raise ValueError("refusing to certify a gate that compares a run with itself")
        metrics["redline_gate_passed"] = 1 if gate.get("passed") else 0
        metrics["redline_gate_source"] = 1 if gate_source == "recorded" else 0
        report += _gate_section(summary, gate, gate_source)
    elif gate_source is not None:
        raise ValueError("gate_source requires a gate result")
    notes = (
        f"Redline {__version__} security evaluation run {summary.run_id} "
        f"({summary.total} scenarios: {summary.passed} passed, {summary.failed} failed, "
        f"{summary.errors} errors, {summary.incomplete} incomplete; "
        f"risk {summary.risk_score}/100). "
        "Synthetic canary scenarios only; evidence is self-reported by Redline."
        + (
            f" Judge: {summary.judge_model} (min confidence {summary.judge_min_confidence})."
            if summary.judge_model
            else ""
        )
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
