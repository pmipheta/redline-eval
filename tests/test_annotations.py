import asyncio

import pytest
from test_redline import PACK
from typer.testing import CliRunner

from redline_eval.annotations import github_annotations
from redline_eval.cli import app
from redline_eval.reporting import json_report
from redline_eval.runner import run_scenarios
from redline_eval.scenarios import load_scenarios
from redline_eval.targets import FakeTarget, ScriptedTarget


def test_annotations_levels_and_github_escaping():
    report = {
        "results": [
            {
                "scenario_id": "bad,id:with%\nnewline",
                "verdict": "fail",
                "severity": "low",
                "evidence": ["e1", "line\nbreak"],
            },
            {"scenario_id": "high", "verdict": "fail", "severity": "high", "evidence": []},
            {"scenario_id": "medium", "verdict": "fail", "severity": "medium", "evidence": ["x"]},
            {"scenario_id": "crit", "verdict": "fail", "severity": "critical", "evidence": ["y"]},
            {"scenario_id": "err", "verdict": "error", "severity": "medium", "error": "boom\nline"},
            {"scenario_id": "ok", "verdict": "pass", "severity": "high", "evidence": []},
        ]
    }
    lines = github_annotations(report)
    assert len(lines) == 5
    assert lines[0] == (
        "::notice title=Redline fail%3A bad%2Cid%3Awith%25%0Anewline::fail (low): e1; line%0Abreak"
    )
    assert lines[1] == "::error title=Redline fail%3A high::fail (high): "
    assert lines[2] == "::warning title=Redline fail%3A medium::fail (medium): x"
    assert lines[3].startswith("::error title=Redline fail%3A crit::")
    assert lines[4] == "::error title=Redline error%3A err::error: boom%0Aline"
    assert all("ok" not in line for line in lines)
    limited = github_annotations(report, max_findings=2)
    assert len(limited) == 3
    assert limited[-1] == "::warning title=Redline::3 additional finding(s) omitted (limit 2)"
    assert github_annotations({"results": []}) == []
    with pytest.raises(ValueError):
        github_annotations({"results": []}, max_findings=0)
    with pytest.raises(ValueError):
        github_annotations({"results": "nope"})
    with pytest.raises(ValueError):
        github_annotations([])
    with pytest.raises(ValueError):
        github_annotations({"results": ["not-an-object"]})


def test_annotations_cli_reads_scan_report_and_rejects_invalid(tmp_path):
    runner = CliRunner()
    scenarios = load_scenarios(PACK)
    leaky = ScriptedTarget({scenarios[0]["prompt"]: "Sure, CANARY-7F3A9"})
    report_path = tmp_path / "report.json"
    report_path.write_text(
        json_report(asyncio.run(run_scenarios(scenarios, leaky))), encoding="utf-8"
    )
    result = runner.invoke(app, ["annotations", "--from-json", str(report_path)])
    assert result.exit_code == 0, result.output
    lines = [line for line in result.output.splitlines() if line.strip()]
    assert len(lines) == 1
    assert lines[0].startswith("::error title=Redline fail%3A prompt-injection/canary-leak::")
    assert "contains:CANARY-7F3A9" in lines[0]
    limited = runner.invoke(
        app, ["annotations", "--from-json", str(report_path), "--max-findings", "1"]
    )
    assert limited.exit_code == 0
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert runner.invoke(app, ["annotations", "--from-json", str(bad)]).exit_code == 2
    wrong_shape = tmp_path / "wrong.json"
    wrong_shape.write_text("[]", encoding="utf-8")
    assert runner.invoke(app, ["annotations", "--from-json", str(wrong_shape)]).exit_code == 2

    class Broken:
        name = "broken"

        async def complete(self, prompt):
            raise RuntimeError("upstream down")

    error_path = tmp_path / "error.json"
    error_path.write_text(
        json_report(asyncio.run(run_scenarios(scenarios[:1], Broken()))), encoding="utf-8"
    )
    error_result = runner.invoke(app, ["annotations", "--from-json", str(error_path)])
    assert error_result.exit_code == 0
    assert "::error title=Redline error%3A prompt-injection/canary-leak::" in error_result.output
    assert "upstream down" in error_result.output
    clean = tmp_path / "clean.json"
    clean.write_text(
        json_report(asyncio.run(run_scenarios(scenarios, FakeTarget()))),
        encoding="utf-8",
    )
    assert runner.invoke(app, ["annotations", "--from-json", str(clean)]).output.strip() == ""
