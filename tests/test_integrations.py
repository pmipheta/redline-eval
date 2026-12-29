import asyncio
import json

import pytest
from test_redline import PACK
from typer.testing import CliRunner

from redline_eval.cli import app
from redline_eval.gate import compare_runs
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


def _export(runner, db, out, *extra):
    return runner.invoke(
        app,
        [
            "export-modelgate",
            "--db",
            str(db),
            "--model",
            "fraud-detector",
            "--version",
            "2",
            "--out",
            str(out),
            *extra,
        ],
    )


def test_modelgate_payload_shape_metrics_and_report():
    _, clean, leaky = _runs()
    gate = compare_runs(leaky.to_dict(), clean.to_dict())
    payload = build_modelgate_payload(
        leaky.to_dict(),
        model="fraud-detector",
        version=2,
        gate=gate,
        gate_source="snapshot",
        dataset_ref="security/dev@1",
    )
    assert payload["tool"] == "record_evaluation"
    args = payload["arguments"]
    assert args["model"] == "fraud-detector" and args["version"] == 2
    assert args["dataset_ref"] == "security/dev@1"
    assert args["evaluator"] == "redline 0.2.0"
    metrics = args["metrics"]
    assert metrics["redline_risk_score"] == 28.57
    assert metrics["redline_scenarios_total"] == 3
    assert metrics["redline_scenarios_passed"] == 2
    assert metrics["redline_scenarios_failed"] == 1
    assert metrics["redline_scenarios_errors"] == 0
    assert metrics["redline_scenarios_incomplete"] == 0
    assert metrics["redline_pass_rate"] == 66.67
    assert metrics["redline_gate_passed"] == 0
    assert metrics["redline_gate_source"] == 0  # snapshot, not a recorded gate
    assert all(not isinstance(v, bool) and isinstance(v, (int, float)) for v in metrics.values())
    assert "# Redline security evaluation" in args["report_text"]
    assert "## ModelGate gate — fresh snapshot computed at export time" in args["report_text"]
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
    # A passing gate must compare two distinct runs, and a recorded gate is labelled as such.
    _, clean2, _ = _runs()
    passing_gate = compare_runs(clean, clean2)
    recorded_passing = build_modelgate_payload(
        clean.to_dict(), model="m", version=1, gate=passing_gate, gate_source="recorded"
    )
    assert recorded_passing["arguments"]["metrics"]["redline_gate_passed"] == 1
    assert recorded_passing["arguments"]["metrics"]["redline_gate_source"] == 1
    assert type(recorded_passing["arguments"]["metrics"]["redline_gate_passed"]) is int
    assert "recorded gate result (not recomputed)" in recorded_passing["arguments"]["report_text"]
    assert "dataset_ref" not in recorded_passing["arguments"]
    with pytest.raises(ValueError):
        build_modelgate_payload(clean.to_dict(), model=" ", version=1)
    with pytest.raises(ValueError):
        build_modelgate_payload(clean.to_dict(), model="m", version=0)
    with pytest.raises(ValueError):
        build_modelgate_payload(clean.to_dict(), model="m", version=True)
    with pytest.raises(ValueError):
        build_modelgate_payload(clean.to_dict(), model="m", version=1, gate=passing_gate)
    with pytest.raises(ValueError):
        build_modelgate_payload(
            clean.to_dict(),
            model="m",
            version=1,
            gate=compare_runs(clean, clean),
            gate_source="snapshot",
        )
    mismatched = {**gate, "candidate_run_id": clean2.run_id, "baseline_run_id": clean.run_id}
    with pytest.raises(ValueError):
        build_modelgate_payload(
            clean.to_dict(), model="m", version=1, gate=mismatched, gate_source="snapshot"
        )


def test_gate_snapshot_markdown_escapes_dynamic_fields():
    _, clean, leaky = _runs()
    hostile_gate = {
        "candidate_run_id": leaky.run_id,
        "baseline_run_id": clean.run_id,
        "passed": False,
        "risk_delta": 28.57,
        "max_risk_increase": 0.0,
        "new_failures": ["bad|id\nnext"],
        "reasons": ["new findings: bad|id\nnext"],
    }
    payload = build_modelgate_payload(
        leaky.to_dict(),
        model="m",
        version=1,
        gate=hostile_gate,
        gate_source="snapshot",
    )
    report = payload["arguments"]["report_text"]
    assert "bad|id\nnext" not in report
    assert "bad\\|id next" in report


def test_export_cli_uses_recorded_gate_and_never_self_certifies(tmp_path):
    runner = CliRunner()
    _, clean, leaky = _runs()
    _, _, leaky2 = _runs()
    db = tmp_path / "redline.db"
    store = HistoryStore(db)
    clean_id = store.save_run(clean, label="clean-baseline")
    leaky_id = store.save_run(leaky, label="leaky")
    leaky2_id = store.save_run(leaky2, label="leaky-other")
    out = tmp_path / "modelgate-eval.json"

    # No baseline stored: export works but omits gate metrics.
    result = _export(runner, db, out, "--run", leaky_id)
    assert result.exit_code == 0, result.output
    assert "gate=not-evaluated" in result.output
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["tool"] == "record_evaluation"
    assert "redline_gate_passed" not in payload["arguments"]["metrics"]

    # Stored baseline equals the exported run and there is no recorded gate: omit, never pass.
    store.set_baseline(leaky_id)
    result = _export(runner, db, out, "--run", leaky_id)
    assert result.exit_code == 0, result.output
    assert "gate=not-evaluated" in result.output and "stored baseline is this run" in result.output
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert "redline_gate_passed" not in payload["arguments"]["metrics"]
    assert "ModelGate gate" not in payload["arguments"]["report_text"]

    # Record a real failing gate against clean, then move the stored baseline to another
    # leaky run: export without flags must use the recorded gate, not recompute/pass.
    store.set_baseline(clean_id)
    recorded_gate = compare_runs(leaky, clean)
    store.record_gate(recorded_gate)
    store.set_baseline(leaky2_id)
    result = _export(runner, db, out, "--run", leaky_id)
    assert result.exit_code == 0, result.output
    assert "gate=fail source=recorded" in result.output
    payload = json.loads(out.read_text(encoding="utf-8"))
    metrics = payload["arguments"]["metrics"]
    assert metrics["redline_gate_passed"] == 0 and metrics["redline_gate_source"] == 1
    assert "recorded gate result (not recomputed)" in payload["arguments"]["report_text"]
    assert clean_id in payload["arguments"]["report_text"]

    # Explicit recompute against the other leaky run yields a fresh snapshot (passes,
    # because both fail the same scenario with the same risk) and is labelled snapshot.
    result = _export(runner, db, out, "--run", leaky_id, "--baseline", leaky2_id)
    assert result.exit_code == 0, result.output
    assert "gate=pass source=snapshot" in result.output
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["arguments"]["metrics"]["redline_gate_passed"] == 1
    assert payload["arguments"]["metrics"]["redline_gate_source"] == 0
    assert "fresh snapshot computed at export time" in payload["arguments"]["report_text"]

    # Explicit self-comparison is rejected (also for --max-risk-increase/self baseline).
    assert _export(runner, db, out, "--run", leaky_id, "--baseline", leaky_id).exit_code == 2
    store.set_baseline(leaky_id)
    assert _export(runner, db, out, "--run", leaky_id, "--max-risk-increase", "0").exit_code == 2
    assert (
        runner.invoke(
            app, ["gate", "--db", str(db), "--run", leaky_id, "--baseline", leaky_id]
        ).exit_code
        == 2
    )


def test_export_modelgate_cli_errors_and_plain_snapshot(tmp_path):
    runner = CliRunner()
    _, clean, leaky = _runs()
    db = tmp_path / "redline.db"
    store = HistoryStore(db)
    clean_id = store.save_run(clean, label="baseline")
    leaky_id = store.save_run(leaky, label="candidate")
    out = tmp_path / "modelgate-eval.json"
    store.set_baseline(clean_id)
    result = _export(runner, db, out, "--run", "latest", "--dataset", "security/dev@1")
    assert result.exit_code == 0, result.output
    assert "gate=fail source=snapshot" in result.output and "risk=28.57" in result.output
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["arguments"]["metrics"]["redline_gate_passed"] == 0
    assert payload["arguments"]["metrics"]["redline_gate_source"] == 0
    assert payload["arguments"]["dataset_ref"] == "security/dev@1"
    assert payload["arguments"]["model"] == "fraud-detector"
    assert payload["arguments"]["version"] == 2
    explicit = tmp_path / "explicit.json"
    assert (
        _export(runner, db, explicit, "--run", leaky_id, "--baseline", "run_missing").exit_code == 2
    )
    assert _export(runner, db, explicit, "--run", "run_missing").exit_code == 2
    assert (
        _export(runner, db, explicit, "--run", leaky_id, "--max-risk-increase", "nan").exit_code
        == 2
    )
    assert (
        _export(runner, db, explicit, "--run", leaky_id, "--max-risk-increase", "-1").exit_code == 2
    )
    # Explicit recompute without any baseline configured fails clearly.
    empty_db = tmp_path / "empty.db"
    HistoryStore(empty_db).save_run(leaky)
    assert (
        _export(
            runner, empty_db, explicit, "--run", "latest", "--baseline", "run_missing"
        ).exit_code
        == 2
    )


def test_modelgate_payload_keeps_pack_hash_and_judge_provenance():
    from redline_eval.scenarios import scenario_pack_sha256

    scenarios, _clean, _leaky = _runs()
    pack_hash = scenario_pack_sha256(scenarios)
    summary = asyncio.run(run_scenarios(scenarios, FakeTarget(), pack_sha256=pack_hash))
    run = summary.to_dict()
    run["judge_model"] = "judge-x"
    run["judge_min_confidence"] = 0.75
    payload = build_modelgate_payload(run, model="m", version=1)
    args = payload["arguments"]
    assert f"- **Pack SHA-256:** `{pack_hash}`" in args["report_text"]
    assert "- **Judge:** judge-x (min confidence 0.75)" in args["report_text"]
    assert "Judge: judge-x (min confidence 0.75)" in args["notes"]
    assert args["metrics"]["redline_risk_score"] == 0.0
