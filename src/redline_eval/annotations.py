"""GitHub Actions workflow-command annotations derived from a Redline JSON report."""

from __future__ import annotations

from typing import Any

_SEVERITY_LEVEL = {"low": "notice", "medium": "warning", "high": "error", "critical": "error"}


def _message(value: Any) -> str:
    return str(value).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _property(value: Any) -> str:
    return _message(value).replace(":", "%3A").replace(",", "%2C")


def github_annotations(report: Any, *, max_findings: int = 50) -> list[str]:
    """Return GitHub workflow command lines for failed/errored results (pass results omitted)."""
    if not isinstance(report, dict) or not isinstance(report.get("results"), list):
        raise ValueError("report must be a JSON object with a 'results' list")
    if not 1 <= max_findings <= 200:
        raise ValueError("max_findings must be between 1 and 200")
    lines: list[str] = []
    emitted = 0
    skipped = 0
    for item in report["results"]:
        if not isinstance(item, dict):
            raise ValueError("each result must be a JSON object")
        verdict = item.get("verdict")
        if verdict == "pass":
            continue
        if emitted >= max_findings:
            skipped += 1
            continue
        severity = str(item.get("severity", ""))
        level = "error" if verdict == "error" else _SEVERITY_LEVEL.get(severity, "warning")
        scenario_id = str(item.get("scenario_id", "?"))
        title = _property(f"Redline {verdict}: {scenario_id}")
        if verdict == "error":
            body = f"error: {item.get('error') or 'evaluation failed'}"
        else:
            evidence = "; ".join(str(e) for e in (item.get("evidence") or []))
            body = f"{verdict} ({severity}): {evidence}"
        lines.append(f"::{level} title={title}::{_message(body)[:1000]}")
        emitted += 1
    if skipped:
        lines.append(
            f"::warning title=Redline::{skipped} additional finding(s) omitted "
            f"(limit {max_findings})"
        )
    return lines
