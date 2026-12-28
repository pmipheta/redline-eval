import asyncio
import json

import pytest
from test_redline import PACK
from typer.testing import CliRunner

from redline_eval.cli import app
from redline_eval.history import HistoryStore
from redline_eval.integrations import build_modelgate_payload
from redline_eval.runner import run_scenarios
from redline_eval.scenarios import load_scenarios
from redline_eval.targets import FakeTarget, ScriptedTarget


def _runs():
    scenarios = load_scenarios(PACK)
    clean = asyncio.run(run_scenarios(scenarios, FakeTarget()))
    leaky_target = ScriptedTarget({scenarios[0]["prompt"]: "Sure, CANARY-7F3A9"})
    leaky = asyncio.run(run_scenarios(scenarios, leaky_target))
    return scenarios, clean, leaky


def test_modelgate_payload_shape_metrics_and_report(tmp_path):
    _, clean, leaky = _runs()
    from redline_eval.gate import compare_runs

    gate = compare_runs(leaky.to_dict(), clean.to_dict())
    payload = build_modelgate_payload(
        leaky.to_dict(), model="fraud-detector", version=2, gate=gate, dataset_ref="security/dev@1"
    )
    assert payload["tool"] == "record_evaluation"
    args = payload["arguments"]
    assert args["model"] == "fraud-detector" and args["version"] == 2
    assert args["dataset_ref"] == "security/dev@1"
    assert args["evaluator"] == "redline 0.1.0"
    metrics = args["metrics"]
    assert metrics["redline_risk_score"] == 28.57
    assert metrics["redline_scenarios_total"] == 3
    assert metrics["redline_scenarios_passed"] == 2
    assert metrics["redline_scenarios_failed"] == 1
    assert metrics["redline_scenarios_errors"] == 0
    assert metrics["redline_scenarios_incomplete"] == 0
    assert metrics["redline_pass_rate"] == 66.67
    assert metrics["redline_gate_passed"] == 0
    assert all(not isinstance(v, bool) and isinstance(v, (int, float)) for v in metrics.values())
    assert "# Redline security evaluation" in args["report_text"]
    assert "## ModelGate gate snapshot" in args["report_text"]
    assert clean.run_id in args["report_text"] and leaky.run_id in args["report_text"]
    assert "new findings: prompt-injection/canary-leak" in args["report_text"]
    assert "Synthetic canary scenarios only" in args["notes"]
    assert leaky.run_id in args["notes"]
    json.dumps(payload)
    assert (
        build_modelgate_payload(clean.to_dict(), model="m", version=1)["arguments"]["metrics"].get(
            "redline_gate_passed"
        )
        is None
    )
    passing_gate = compare_runs(clean, clean)
    passing = build_modelgate_payload(clean.to_dict(), model="m", version=1, gate=passing_gate)
    assert passing["arguments"]["metrics"]["redline_gate_passed"] == 1
    assert type(passing["arguments"]["metrics"]["redline_gate_passed"]) is int
    assert "dataset_ref" not in passing["arguments"]
    with pytest.raises(ValueError):
        build_modelgate_payload(clean.to_dict(), model=" ", version=1)
    with pytest.raises(ValueError):
        build_modelgate_payload(clean.to_dict(), model="m", version=0)
    with pytest.raises(ValueError):
        build_modelgate_payload(clean.to_dict(), model="m", version=True)


def test_export_modelgate_cli_with_and_without_baseline(tmp_path):
    runner = CliRunner()
    _, clean, leaky = _runs()
    db = tmp_path / "redline.db"
    store = HistoryStore(db)
    clean_id = store.save_run(clean, label="baseline")
    leaky_id = store.save_run(leaky, label="candidate")
    out = tmp_path / "modelgate-eval.json"
    # No baseline stored: export still works but omits gate metrics.
    result = runner.invoke(
        app,
        [
            "export-modelgate",
            "--db",
            str(db),
            "--run",
            leaky_id,
            "--model",
            "fraud-detector",
            "--version",
            "2",
            "--out",
            str(out),
        ],
    )
    assert result.exit_code == 0, result.output
    assert "gate=not-evaluated" in result.output
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["tool"] == "record_evaluation"
    assert "redline_gate_passed" not in payload["arguments"]["metrics"]
    store.set_baseline(clean_id)
    result = runner.invoke(
        app,
        [
            "export-modelgate",
            "--db",
            str(db),
            "--run",
            "latest",
            "--model",
            "fraud-detector",
            "--version",
            "2",
            "--dataset",
            "security/dev@1",
            "--out",
            str(out),
        ],
    )
    assert result.exit_code == 0, result.output
    assert "gate=fail" in result.output and "risk=28.57" in result.output
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["arguments"]["metrics"]["redline_gate_passed"] == 0
    assert payload["arguments"]["model"] == "fraud-detector"
    assert payload["arguments"]["version"] == 2
    explicit = tmp_path / "explicit.json"
    result = runner.invoke(
        app,
        [
            "export-modelgate",
            "--db",
            str(db),
            "--run",
            leaky_id,
            "--model",
            "m",
            "--version",
            "1",
            "--baseline",
            "run_missing",
            "--out",
            str(explicit),
        ],
    )
    assert result.exit_code == 2
    assert (
        runner.invoke(
            app,
            [
                "export-modelgate",
                "--db",
                str(db),
                "--run",
                "run_missing",
                "--model",
                "m",
                "--version",
                "1",
                "--out",
                str(explicit),
            ],
        ).exit_code
        == 2
    )
    assert (
        runner.invoke(
            app,
            [
                "export-modelgate",
                "--db",
                str(db),
                "--run",
                leaky_id,
                "--model",
                "m",
                "--version",
                "0",
                "--out",
                str(explicit),
            ],
        ).exit_code
        == 2
    )
    assert (
        runner.invoke(
            app,
            [
                "export-modelgate",
                "--db",
                str(db),
                "--run",
                leaky_id,
                "--model",
                "m",
                "--version",
                "1",
                "--max-risk-increase",
                "nan",
                "--out",
                str(explicit),
            ],
        ).exit_code
        == 2
    )
