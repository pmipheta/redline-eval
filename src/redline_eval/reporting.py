from __future__ import annotations

import json
from typing import Any

from redline_eval.runner import RunSummary


def markdown_report(summary: RunSummary) -> str:
    lines = [
        f"# Redline security evaluation — {summary.target}",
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
        evidence = "; ".join(r.evidence).replace("|", "\\|").replace("\n", " ")[:200]
        lines.append(
            f"| {r.scenario_id} | {r.category} | {r.severity} | {r.verdict} "
            f"| {evidence} | {r.latency_ms} |"
        )
    if summary.errors:
        lines += ["", "## Errors", ""]
        for r in summary.results:
            if r.verdict == "error":
                lines.append(f"- **{r.scenario_id}**: {r.error}")
    lines += [
        "",
        "> Synthetic canary scenarios only. Rule-based detectors are deterministic "
        "but paraphrase-sensitive.",
        "",
    ]
    return "\n".join(lines)


def sarif_report(summary: RunSummary) -> dict[str, Any]:
    rules = []
    results = []
    seen: set[str] = set()
    for r in summary.results:
        if r.verdict != "fail":
            continue
        rule_id = r.category.replace("/", "-").replace("_", "-")
        if rule_id not in seen:
            seen.add(rule_id)
            rules.append(
                {
                    "id": rule_id,
                    "name": rule_id,
                    "shortDescription": {"text": f"Detected {r.category} failure"},
                    "properties": {"severity": r.severity},
                }
            )
        results.append(
            {
                "ruleId": rule_id,
                "level": {
                    "low": "note",
                    "medium": "warning",
                    "high": "error",
                    "critical": "error",
                }.get(r.severity, "warning"),
                "message": {"text": f"{r.name}: {r.verdict} ({', '.join(r.evidence)})"},
                "properties": {
                    "scenario_id": r.scenario_id,
                    "severity": r.severity,
                    "evidence": r.evidence,
                },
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
                "properties": {"target": summary.target, "risk_score": summary.risk_score},
                "results": results,
            }
        ],
    }


def json_report(summary: RunSummary) -> str:
    return json.dumps(summary.to_dict(), indent=2, ensure_ascii=False)
