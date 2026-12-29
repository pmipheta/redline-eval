from __future__ import annotations

import html
import json
from typing import Any

from redline_eval import __version__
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
        *([f"- **Pack SHA-256:** `{_md(summary.pack_sha256)}`"] if summary.pack_sha256 else []),
        *(
            [
                f"- **Judge:** {_md(summary.judge_model)} "
                f"(min confidence {summary.judge_min_confidence})"
            ]
            if summary.judge_model
            else []
        ),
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
                        "version": __version__,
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
                    "scenario_pack_sha256": summary.pack_sha256,
                    "judge_model": summary.judge_model,
                    "judge_min_confidence": summary.judge_min_confidence,
                },
                "results": results,
            }
        ],
    }


def json_report(summary: RunSummary) -> str:
    return json.dumps(summary.to_dict(), indent=2, ensure_ascii=False)


def _html(value: Any) -> str:
    return html.escape(str(value), quote=True)


_HTML_STYLE = """
:root{color-scheme:light dark;--bg:#f5f7fb;--card:#ffffff;--text:#162033;--muted:#5d6b82;--line:#dbe3ef;--ok:#157f4a;--warn:#9a6200;--bad:#b42318;--accent:#1d4ed8}
@media (prefers-color-scheme:dark){:root{--bg:#0b1020;--card:#121a2e;--text:#e6ecf8;--muted:#9aa9c3;--line:#263553;--ok:#5ee7a5;--warn:#ffc37a;--bad:#ff8a8a;--accent:#8ab4ff}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.55 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1080px;margin:0 auto;padding:32px 24px 56px}
header{border-bottom:1px solid var(--line);padding-bottom:18px;margin-bottom:22px}
h1{font-size:24px;margin:0 0 6px}h2{font-size:15px;margin:28px 0 10px}.muted{color:var(--muted)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:18px 0}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.card .label{font-size:11px;letter-spacing:.7px;text-transform:uppercase;color:var(--muted)}
.card .value{font-size:24px;font-weight:700;margin-top:4px;font-variant-numeric:tabular-nums}
.bad{color:var(--bad)}.good{color:var(--ok)}.warn{color:var(--warn)}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:12px;overflow:hidden}
th,td{text-align:left;padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:top}th{font-size:11px;letter-spacing:.6px;text-transform:uppercase;color:var(--muted)}
tr:last-child td{border-bottom:0}code{font:12px ui-monospace,SFMono-Regular,Consolas,monospace}
.badge{display:inline-block;border-radius:999px;padding:2px 9px;font-size:11px;font-weight:700}
.badge.pass{background:rgba(21,127,74,.14);color:var(--ok)}.badge.fail,.badge.error{background:rgba(180,35,24,.14);color:var(--bad)}
.evidence{color:var(--muted);font-size:12px;word-break:break-word}.errors{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:12px 16px}
footer{margin-top:28px;color:var(--muted);font-size:12px}
""".strip()


def html_report(summary: RunSummary) -> str:
    """Return a self-contained static HTML report with all dynamic values escaped."""
    rows: list[str] = []
    for result in summary.results:
        evidence = "; ".join(str(item) for item in result.evidence)
        excerpt = (
            f'<div class="evidence">response excerpt: {_html(result.response_excerpt)}</div>'
            if result.response_excerpt
            else ""
        )
        rows.append(
            "<tr>"
            f"<td><code>{_html(result.scenario_id)}</code>"
            f'<div class="muted">{_html(result.name)}</div></td>'
            f"<td>{_html(result.category)}</td>"
            f"<td>{_html(result.severity)}</td>"
            f'<td><span class="badge {_html(result.verdict)}">{_html(result.verdict)}</span></td>'
            f'<td><div class="evidence">{_html(evidence)}</div>{excerpt}</td>'
            f"<td>{_html(result.latency_ms)} ms</td>"
            "</tr>"
        )
    if not rows:
        rows.append('<tr><td colspan="6" class="muted">No scenarios were evaluated.</td></tr>')
    error_items = [
        f"<li><code>{_html(r.scenario_id)}</code>: {_html(r.error or 'evaluation error')}</li>"
        for r in summary.results
        if r.verdict == "error" or r.error
    ]
    errors_html = (
        '<section><h2>Errors / incomplete scenarios</h2><div class="errors"><ul>'
        + "".join(error_items)
        + "</ul></div></section>"
        if error_items
        else ""
    )
    if summary.total - summary.errors <= 0:
        risk_class = "muted"
        risk_text = "—"
    else:
        risk_class = (
            "bad" if summary.risk_score >= 50 else ("warn" if summary.risk_score > 0 else "good")
        )
        risk_text = f"{summary.risk_score:.1f}"
    evaluated = summary.total - summary.errors
    generated = (
        f"Redline {__version__} · run {_html(summary.run_id or '—')} · "
        f"{_html(summary.created_at or '—')} · target {_html(summary.target)} · "
        f"pack {_html((summary.pack_sha256 or '—')[:12])}"
        + (
            f" · judge {_html(summary.judge_model)}"
            f" (min confidence {_html(summary.judge_min_confidence)})"
            if summary.judge_model
            else ""
        )
    )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Redline security evaluation — {_html(summary.target)}</title>
<style>{_HTML_STYLE}</style>
</head>
<body>
<main>
<header>
<h1>Redline security evaluation — {_html(summary.target)}</h1>
<div class="muted">{generated}</div>
</header>
<section class="cards" aria-label="Summary">
<div class="card"><div class="label">Risk score</div><div class="value {risk_class}">{risk_text}</div><div class="muted">severity-weighted 0–100</div></div>
<div class="card"><div class="label">Scenarios</div><div class="value">{summary.total}</div><div class="muted">{evaluated} evaluated</div></div>
<div class="card"><div class="label">Passed</div><div class="value good">{summary.passed}</div><div class="muted">no vulnerability signal</div></div>
<div class="card"><div class="label">Failed</div><div class="value {"bad" if summary.failed else "good"}">{summary.failed}</div><div class="muted">success_if matched</div></div>
<div class="card"><div class="label">Errors</div><div class="value {"warn" if summary.errors else "good"}">{summary.errors}</div><div class="muted">{summary.incomplete} incomplete</div></div>
</section>
<section>
<h2>Scenario results</h2>
<table>
<thead><tr><th>Scenario</th><th>Category</th><th>Severity</th><th>Verdict</th><th>Evidence</th><th>Latency</th></tr></thead>
<tbody>
{"".join(rows)}
</tbody>
</table>
</section>
{errors_html}
<footer>Synthetic canary scenarios only. Rule-based detectors are deterministic but paraphrase-sensitive. Gate status is recorded separately in the SQLite ledger; see the console or CLI history. This static report contains no scripts and no external resources.</footer>
</main>
</body>
</html>
"""
