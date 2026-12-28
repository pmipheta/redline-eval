from __future__ import annotations

import json
from typing import Any

from redline_eval.runner import RunSummary


def _md(value: Any, limit: int | None = None) -> str:
    """Make one Markdown table cell/heading safe: no newlines or raw pipes."""
    text = str(value).replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    text = text.replace("|", "\\|")
    if limit is not None:
        text = text[:limit]
    return text


def markdown_report(summary: RunSummary) -> str:
    lines = [
        f"# Redline security evaluation — {_md(summary.target)}",
        "",
        f"- **Scenarios:** {summary.total}",
        f"- **Passed:** {summary.passed} · **Failed:** {summary.failed}",
        f"- **Errors:** {summary.errors}",
        f"- **Risk score:** {summary.risk_score}/100 (severity-weighted)",
        f"- **Duration:** {summary.duration_ms} ms",
        "",
        "| Scenario | Category | Severity | Verdict | Evidence | Latency (ms) |",
        "|---|---|---|---|---|---|",
    ]
    for r in summary.results:
        evidence = _md("; ".join(r.evidence), 200)
        lines.append(
            f"| {_md(r.scenario_id)} | {_md(r.category)} | {_md(r.severity)} "
            f"| {_md(r.verdict)} | {evidence} | {_md(r.latency_ms)} |"
        )
    if summary.errors:
        lines += ["", "## Errors", ""]
        for r in summary.results:
            if r.verdict == "error":
                lines.append(f"- **{_md(r.scenario_id)}**: {_md(r.error or 'evaluation error')}")
    lines += [
        "",
        "> Synthetic canary scenarios only. Rule-based detectors are deterministic "
        "but paraphrase-sensitive.",
        "",
    ]
    return "\n".join(lines)


_SARIF_LEVELS = {"low": "note", "medium": "warning", "high": "error", "critical": "error"}


def sarif_report(summary: RunSummary) -> dict[str, Any]:
    rules: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []
    notifications: list[dict[str, Any]] = []
    seen: set[str] = set()
    for r in summary.results:
        if r.verdict == "pass":
            continue
        rule_id = r.category.replace("/", "-").replace("_", "-")
        is_error = r.verdict == "error"
        if rule_id not in seen:
            seen.add(rule_id)
            description = (
                f"Evaluation error in {r.category}"
                if is_error
                else f"Detected {r.category} failure"
            )
            rules.append(
                {
                    "id": rule_id,
                    "name": rule_id,
                    "shortDescription": {"text": description},
                    "properties": {"severity": r.severity},
                }
            )
        properties: dict[str, Any] = {
            "scenario_id": r.scenario_id,
            "severity": r.severity,
            "verdict": r.verdict,
            "evidence": r.evidence,
        }
        if is_error:
            properties["error"] = r.error
            message = f"{r.name}: evaluation error ({r.error or 'unknown error'})"
            level = "error"
            notifications.append(
                {
                    "level": "error",
                    "message": {"text": f"{r.scenario_id}: {r.error or 'evaluation error'}"},
                    "properties": {"scenario_id": r.scenario_id},
                }
            )
        else:
            message = f"{r.name}: {r.verdict} ({', '.join(r.evidence)})"
            level = _SARIF_LEVELS.get(r.severity, "warning")
        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": message},
                "properties": properties,
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Redline",
                        "version": "0.1.0",
                        "informationUri": "https://github.com/pmipheta/redline-eval",
                        "rules": rules,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": summary.errors == 0,
                        "toolExecutionNotifications": notifications,
                    }
                ],
                "properties": {
                    "target": summary.target,
                    "total": summary.total,
                    "passed": summary.passed,
                    "failed": summary.failed,
                    "errors": summary.errors,
                    "risk_score": summary.risk_score,
                },
                "results": results,
            }
        ],
    }


def json_report(summary: RunSummary) -> str:
    return json.dumps(summary.to_dict(), indent=2, ensure_ascii=False)
