import asyncio
import json

import pytest
from fastapi.testclient import TestClient
from test_redline import PACK
from typer.testing import CliRunner

from redline_eval.cli import app
from redline_eval.gate import compare_runs
from redline_eval.history import HistoryStore
from redline_eval.runner import run_scenarios
from redline_eval.scenarios import load_scenarios
from redline_eval.targets import FakeTarget, ScriptedTarget
from redline_eval.web import DASHBOARD_HTML, create_app


def _load():
    return load_scenarios(PACK)


async def _leaky_summary():
    scenarios = _load()
    leaky = ScriptedTarget({scenarios[0]["prompt"]: "Sure, CANARY-7F3A9"})
    return await run_scenarios(scenarios, leaky)


def test_history_roundtrip_baseline_delete_and_schema(tmp_path):
    store = HistoryStore(tmp_path / "history.db")
    assert store.schema_version() == 1
    first = asyncio.run(run_scenarios(_load(), FakeTarget()))
    second = asyncio.run(_leaky_summary())
    assert first.run_id.startswith("run_") and first.created_at.endswith("Z")
    id1 = store.save_run(first, label="clean", scenario_pack="canary-pack.json")
    id2 = store.save_run(second, label="leaky")
    assert id1 != id2
    runs = store.list_runs()
    assert [r["run_id"] for r in runs] == [id2, id1]
    assert "results" not in runs[0]
    full = store.get_run(id1)
    assert full["label"] == "clean" and len(full["results"]) == 3
    assert store.get_run("latest")["run_id"] == id2
    assert store.get_run("missing") is None
    assert store.get_baseline_run_id() is None
    assert store.set_baseline("latest") == id2
    assert store.get_baseline_run_id() == id2
    assert store.set_baseline(id1) == id1
    with pytest.raises(KeyError):
        store.set_baseline("run_missing")
    assert store.delete_run(id1) is True
    assert store.get_baseline_run_id() is None
    assert store.delete_run("run_missing") is False
    assert store.count_runs() == 1
    store.record_gate(
        {
            "candidate_run_id": id2,
            "baseline_run_id": id2,
            "passed": False,
            "max_risk_increase": 0.0,
            "reasons": ["x"],
        }
    )
    assert store.gate_counts() == (1, 1)
    assert store.list_gates()[0]["reasons"] == ["x"]


def test_compare_runs_gate_rules():
    base = {
        "run_id": "base",
        "risk_score": 10.0,
        "errors": 0,
        "results": [
            {"scenario_id": "a", "verdict": "fail"},
            {"scenario_id": "b", "verdict": "pass"},
        ],
    }
    same = {"run_id": "cand", "risk_score": 10.0, "errors": 0, "results": base["results"]}
    ok = compare_runs(same, base)
    assert ok["passed"] and ok["new_failures"] == [] and ok["risk_delta"] == 0.0
    worse = {
        "run_id": "cand",
        "risk_score": 10.0,
        "errors": 0,
        "results": [
            {"scenario_id": "a", "verdict": "fail"},
            {"scenario_id": "b", "verdict": "fail"},
        ],
    }
    bad = compare_runs(worse, base)
    assert (
        not bad["passed"] and bad["new_failures"] == ["b"] and "new findings" in bad["reasons"][0]
    )
    fixed = {
        "run_id": "cand",
        "risk_score": 0.0,
        "errors": 0,
        "results": [
            {"scenario_id": "a", "verdict": "pass"},
            {"scenario_id": "b", "verdict": "pass"},
        ],
    }
    good = compare_runs(fixed, base)
    assert good["passed"] and good["fixed"] == ["a"]
    risky = {"run_id": "cand", "risk_score": 25.0, "errors": 0, "results": base["results"]}
    assert not compare_runs(risky, base)["passed"]
    assert compare_runs(risky, base, max_risk_increase=15.0)["passed"]
    errored = {"run_id": "cand", "risk_score": 10.0, "errors": 1, "results": base["results"]}
    err = compare_runs(errored, base)
    assert not err["passed"] and "errored" in err["reasons"][0]
    with pytest.raises(ValueError):
        compare_runs(same, base, max_risk_increase=-1)


def test_cli_scan_history_gate_end_to_end(tmp_path):
    runner = CliRunner()
    db = tmp_path / "redline.db"
    out = runner.invoke(
        app,
        [
            "scan",
            "--scenarios",
            str(PACK),
            "--target",
            "fake",
            "--db",
            str(db),
            "--set-baseline",
            "--label",
            "baseline",
        ],
    )
    assert out.exit_code == 0, out.output
    assert "passed=3" in out.output and "baseline=run_" in out.output
    second = runner.invoke(
        app,
        [
            "scan",
            "--scenarios",
            str(PACK),
            "--target",
            "fake",
            "--db",
            str(db),
            "--gate",
            "--label",
            "candidate",
        ],
    )
    assert second.exit_code == 0, second.output
    assert "gate=pass" in second.output and "run_id=run_" in second.output
    history = runner.invoke(app, ["history", "--db", str(db), "--json"])
    assert history.exit_code == 0
    runs = json.loads(history.output)
    assert len(runs) == 2 and runs[0]["label"] == "candidate"
    shown = runner.invoke(app, ["show", "latest", "--db", str(db)])
    assert shown.exit_code == 0 and json.loads(shown.output)["total"] == 3
    table = runner.invoke(app, ["history", "--db", str(db)])
    assert "RUN_ID" in table.output and "candidate" in table.output
    gate_json = tmp_path / "gate.json"
    gate = runner.invoke(
        app, ["gate", "--db", str(db), "--run", "latest", "--json-out", str(gate_json)]
    )
    assert gate.exit_code == 0 and "gate=pass" in gate.output
    assert json.loads(gate_json.read_text(encoding="utf-8"))["passed"] is True
    assert runner.invoke(app, ["show", "run_missing", "--db", str(db)]).exit_code == 2
    assert runner.invoke(app, ["baseline", "--db", str(db), "--run", "run_missing"]).exit_code == 2
    assert runner.invoke(app, ["gate", "--db", str(db), "--baseline", "run_missing"]).exit_code == 2
    no_db = tmp_path / "nodatabase.db"
    assert runner.invoke(app, ["gate", "--db", str(no_db)]).exit_code == 2
    assert runner.invoke(app, ["scan", "--scenarios", str(PACK), "--gate"]).exit_code == 2
    assert runner.invoke(app, ["scan", "--scenarios", str(PACK), "--baseline", "x"]).exit_code == 2
    assert (
        runner.invoke(
            app, ["scan", "--scenarios", str(PACK), "--target", "openai", "--base-url", "ftp://x"]
        ).exit_code
        == 2
    )
    empty = runner.invoke(app, ["history", "--db", str(tmp_path / "empty.db")])
    assert empty.exit_code == 0 and "no runs recorded" in empty.output


def test_cli_gate_reports_regression_and_errors(tmp_path):
    runner = CliRunner()
    db = tmp_path / "redline.db"
    store = HistoryStore(db)
    clean = asyncio.run(run_scenarios(_load(), FakeTarget()))
    baseline_id = store.save_run(clean, label="baseline")
    store.set_baseline(baseline_id)
    leaky = asyncio.run(_leaky_summary())
    leaky_id = store.save_run(leaky, label="leaky")
    result = runner.invoke(app, ["gate", "--db", str(db), "--run", leaky_id])
    assert result.exit_code == 1, result.output
    assert "gate=fail" in result.output and "prompt-injection/canary-leak" in result.output
    assert store.gate_counts() == (1, 1)
    scan_gate = runner.invoke(
        app,
        [
            "scan",
            "--scenarios",
            str(PACK),
            "--target",
            "fake",
            "--db",
            str(db),
            "--gate",
            "--max-risk-increase",
            "200",
        ],
    )
    assert scan_gate.exit_code == 0, scan_gate.output
    assert "gate=pass" in scan_gate.output
    findings = runner.invoke(
        app,
        [
            "scan",
            "--scenarios",
            str(PACK),
            "--target",
            "fake",
            "--fail-on-findings",
            "--db",
            str(db),
        ],
    )
    assert findings.exit_code == 0

    class Broken:
        name = "broken"

        async def complete(self, prompt):
            raise RuntimeError("boom")

    broken = asyncio.run(run_scenarios(_load(), Broken()))
    broken_id = store.save_run(broken)
    broken_gate = runner.invoke(app, ["gate", "--db", str(db), "--run", broken_id])
    assert broken_gate.exit_code == 1 and "errored" in broken_gate.output


def test_dashboard_api_metrics_and_security_headers(tmp_path):
    db = tmp_path / "web.db"
    client = TestClient(create_app(db))
    health = client.get("/healthz")
    assert health.status_code == 200 and health.json() == {"status": "ok"}
    assert client.get("/favicon.ico").status_code == 204
    index = client.get("/")
    assert (
        index.status_code == 200
        and "Redline" in index.text
        and "Content-Security-Policy" in index.headers
    )
    assert index.headers["x-content-type-options"] == "nosniff"
    assert "textContent" in DASHBOARD_HTML and "innerHTML" not in DASHBOARD_HTML
    overview = client.get("/api/overview").json()
    assert overview == {
        "run_count": 0,
        "latest": None,
        "baseline_run_id": None,
        "gate_total": 0,
        "gate_failed": 0,
    }
    assert client.get("/api/runs").json() == {"runs": []}
    assert client.get("/api/runs/run_missing").status_code == 404
    assert client.get("/api/gates").json() == {"gates": []}
    assert "redline_latest_risk_score 0.0" in client.get("/metrics").text

    store = HistoryStore(db)
    clean = asyncio.run(run_scenarios(_load(), FakeTarget()))
    leaky = asyncio.run(_leaky_summary())
    clean_id = store.save_run(clean, label="clean")
    leaky_id = store.save_run(leaky, label="leaky")
    store.set_baseline(clean_id)
    gate = compare_runs(leaky, clean)
    store.record_gate(gate)
    assert client.get("/api/overview").json()["gate_failed"] == 1
    runs = client.get("/api/runs?limit=5").json()["runs"]
    assert [r["run_id"] for r in runs] == [leaky_id, clean_id]
    detail = client.get(f"/api/runs/{leaky_id}").json()["run"]
    assert detail["label"] == "leaky" and len(detail["results"]) == 3
    assert client.get("/api/runs/latest").json()["run"]["run_id"] == leaky_id
    gates = client.get("/api/gates").json()["gates"]
    assert gates and gates[0]["passed"] is False
    metrics = client.get("/metrics").text
    assert "redline_runs_total 2" in metrics
    assert "redline_latest_risk_score 28.57" in metrics
    assert "redline_latest_scenarios_failed 1" in metrics
    assert "redline_gate_failures_total 1" in metrics
    assert client.get("/api/runs?limit=0").status_code == 422
    assert client.get("/api/runs?limit=500").status_code == 422
