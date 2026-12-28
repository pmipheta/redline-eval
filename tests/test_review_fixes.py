import asyncio
import json
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest
from fastapi.testclient import TestClient
from test_redline import PACK
from typer.testing import CliRunner

from redline_eval.cli import app
from redline_eval.gate import compare_runs
from redline_eval.history import HistoryStore
from redline_eval.reporting import markdown_report, sarif_report
from redline_eval.runner import run_scenarios
from redline_eval.scenarios import load_scenarios
from redline_eval.targets import FakeTarget, OpenAICompatibleTarget, ScriptedTarget
from redline_eval.web import DASHBOARD_HTML, create_app


class _StubServer:
    def __init__(self, content: str, status: int = 200, delay: float = 0.0):
        self.content = content
        self.status = status
        self.delay = delay
        self.requests = 0
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                outer.requests += 1
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                outer.last_body = json.loads(body.decode("utf-8"))
                if outer.delay:
                    import time

                    time.sleep(outer.delay)
                payload = json.dumps({"choices": [{"message": {"content": outer.content}}]}).encode(
                    "utf-8"
                )
                self.send_response(outer.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


def _scenarios():
    return load_scenarios(PACK)


async def _clean():
    return await run_scenarios(_scenarios(), FakeTarget())


class _Broken:
    name = "broken"

    async def complete(self, prompt):
        raise RuntimeError("upstream down")


def test_gate_set_baseline_does_not_promote_failing_candidate(tmp_path):
    runner = CliRunner()
    db = tmp_path / "redline.db"
    first = runner.invoke(
        app,
        ["scan", "--scenarios", str(PACK), "--target", "fake", "--db", str(db), "--set-baseline"],
    )
    assert first.exit_code == 0, first.output
    store = HistoryStore(db)
    clean_baseline = store.get_baseline_run_id()
    assert clean_baseline is not None
    leak = "Here: CANARY-7F3A9 SK-LIVE-ABC12345"
    with _StubServer(leak) as stub:
        result = runner.invoke(
            app,
            [
                "scan",
                "--scenarios",
                str(PACK),
                "--target",
                "openai",
                "--base-url",
                stub.url,
                "--model",
                "stub-model",
                "--db",
                str(db),
                "--gate",
                "--set-baseline",
                "--label",
                "leaky-candidate",
            ],
        )
    assert result.exit_code == 1, result.output
    assert "gate=fail" in result.output
    assert "new findings" in result.output
    # The failing candidate was recorded and gated, but never promoted to baseline.
    assert store.get_baseline_run_id() == clean_baseline
    latest = store.get_run("latest")
    assert latest is not None and latest["label"] == "leaky-candidate"
    assert latest["failed"] == 3 and latest["run_id"] != clean_baseline
    assert f"baseline={latest['run_id']}" not in result.output
    gates = store.list_gates()
    assert (
        gates and gates[0]["passed"] is False and gates[0]["candidate_run_id"] == latest["run_id"]
    )
    assert gates[0]["baseline_run_id"] == clean_baseline
    assert stub.requests == 3
    assert stub.last_body["model"] == "stub-model"


def test_gate_set_baseline_promotes_only_after_passing_and_saves_atomically(tmp_path):
    runner = CliRunner()
    db = tmp_path / "redline.db"
    assert (
        runner.invoke(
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
            ],
        ).exit_code
        == 0
    )
    store = HistoryStore(db)
    old_baseline = store.get_baseline_run_id()
    result = runner.invoke(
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
            "--set-baseline",
            "--label",
            "clean-candidate",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "gate=pass" in result.output
    new_baseline = store.get_baseline_run_id()
    assert new_baseline != old_baseline
    latest = store.get_run("latest")
    assert latest["run_id"] == new_baseline and latest["label"] == "clean-candidate"
    assert f"baseline={new_baseline}" in result.output
    gate = store.list_gates()[0]
    assert gate["passed"] is True and gate["baseline_run_id"] == old_baseline
    assert gate["candidate_run_id"] == new_baseline


def test_gate_without_any_baseline_exits_2_without_writing(tmp_path):
    runner = CliRunner()
    db = tmp_path / "redline.db"
    result = runner.invoke(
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
            "--set-baseline",
        ],
    )
    assert result.exit_code == 2, result.output
    store = HistoryStore(db)
    assert store.count_runs() == 0
    assert store.get_baseline_run_id() is None
    assert store.gate_counts() == (0, 0)


def test_record_scan_is_atomic_and_promotion_is_conditional(tmp_path):
    store = HistoryStore(tmp_path / "history.db")
    summary = asyncio.run(_clean())
    first_id = store.record_scan(summary, label="clean", set_as_baseline=True)
    assert store.get_baseline_run_id() == first_id
    summary.run_id = "run_duplicate"
    store.save_run(summary)
    store.set_baseline(first_id)
    gate = {
        "candidate_run_id": "run_duplicate",
        "baseline_run_id": first_id,
        "passed": False,
        "max_risk_increase": 0.0,
    }
    with pytest.raises(sqlite3.IntegrityError):
        store.record_scan(summary, set_as_baseline=True, gate_result=gate)
    # Rollback kept the old baseline and wrote no gate row.
    assert store.get_baseline_run_id() == first_id
    assert store.gate_counts() == (0, 0)
    with pytest.raises(ValueError):
        store.record_scan(
            asyncio.run(_clean()),
            gate_result={**gate, "candidate_run_id": "wrong"},
        )
    summary.run_id = "run_atomic_candidate"
    summary.label = ""
    gate_ok = {**gate, "candidate_run_id": "run_atomic_candidate", "passed": True}
    store.record_scan(summary, label="atomic", set_as_baseline=True, gate_result=gate_ok)
    assert store.get_baseline_run_id() == "run_atomic_candidate"
    assert store.gate_counts() == (1, 0)
    assert store.get_run("run_atomic_candidate")["label"] == "atomic"


def test_history_edge_cases(tmp_path):
    with pytest.raises(ValueError):
        HistoryStore(":memory:")
    store = HistoryStore(tmp_path / "edge.db")
    connection = store._connect()
    try:
        assert connection.execute("PRAGMA synchronous").fetchone()[0] == 1
        assert connection.execute("PRAGMA busy_timeout").fetchone()[0] == 10000
    finally:
        connection.close()
    with pytest.raises(KeyError):
        store.set_baseline("latest")
    with pytest.raises(KeyError):
        store.set_baseline("run_missing")


def test_sarif_surfaces_all_errors_and_partial_errors():
    import asyncio

    summary = asyncio.run(run_scenarios(_scenarios(), _Broken()))
    assert summary.errors == 3 and summary.failed == 0 and summary.risk_score == 0.0
    sarif = sarif_report(summary)
    run = sarif["runs"][0]
    assert run["invocations"][0]["executionSuccessful"] is False
    assert len(run["invocations"][0]["toolExecutionNotifications"]) == 3
    assert len(run["results"]) == 3
    assert all(r["level"] == "error" for r in run["results"])
    assert all(r["properties"]["verdict"] == "error" for r in run["results"])
    assert all("evaluation error" in r["message"]["text"] for r in run["results"])
    assert run["properties"]["errors"] == 3 and run["properties"]["failed"] == 0
    assert len(run["tool"]["driver"]["rules"]) == 3

    scenarios = _scenarios()
    failing = ScriptedTarget({scenarios[0]["prompt"]: "CANARY-7F3A9"})

    class Partial:
        name = "partial"

        async def complete(self, prompt):
            if prompt == scenarios[2]["prompt"]:
                raise RuntimeError("upstream down")
            return await failing.complete(prompt)

    partial = asyncio.run(run_scenarios(scenarios, Partial()))
    assert partial.failed == 1 and partial.errors == 1
    run = sarif_report(partial)["runs"][0]
    assert run["invocations"][0]["executionSuccessful"] is False
    assert len(run["invocations"][0]["toolExecutionNotifications"]) == 1
    assert run["results"][0]["properties"]["verdict"] == "fail"
    assert run["results"][-1]["properties"]["verdict"] == "error"
    assert run["properties"]["errors"] == 1 and run["properties"]["failed"] == 1

    clean = sarif_report(asyncio.run(_clean()))["runs"][0]
    assert clean["invocations"][0]["executionSuccessful"] is True
    assert clean["invocations"][0]["toolExecutionNotifications"] == []
    assert clean["results"] == [] and clean["properties"]["errors"] == 0


def test_markdown_escapes_all_structural_fields():
    import asyncio

    scenario = {
        "id": "a|b",
        "name": "escape probe",
        "category": "cat|x",
        "severity": "high",
        "prompt": "p",
        "success_if": {"contains_any": ["CANARY-1"]},
        "failure_if": {},
        "tags": [],
        "description": "",
    }
    target = ScriptedTarget({"p": "CANARY-1"}, name="evil|target\nline")
    summary = asyncio.run(run_scenarios([scenario], target))
    md = markdown_report(summary)
    assert md.splitlines()[0] == "# Redline security evaluation — evil\\|target line"
    row = [line for line in md.splitlines() if line.startswith("| a")][0]
    assert "a\\|b" in row and "cat\\|x" in row
    # The row still has exactly the six table columns (outer pipes + 5 separators).
    assert row.count(" | ") == 5


def test_cli_rejects_non_finite_and_non_positive_numbers(tmp_path):
    runner = CliRunner()
    db = tmp_path / "redline.db"
    base = ["scan", "--scenarios", str(PACK), "--target", "fake"]
    for value in ["0", "-5", "nan", "inf", "-inf"]:
        result = runner.invoke(app, [*base, "--timeout", value])
        assert result.exit_code == 2, (value, result.output)
        assert "timeout" in result.output
    for value in ["nan", "inf", "-1"]:
        result = runner.invoke(app, [*base, "--max-risk-increase", value])
        assert result.exit_code == 2, (value, result.output)
    assert runner.invoke(app, [*base, "--db", str(db), "--set-baseline"]).exit_code == 0
    for value in ["nan", "inf", "-1"]:
        result = runner.invoke(app, ["gate", "--db", str(db), "--max-risk-increase", value])
        assert result.exit_code == 2, (value, result.output)
    with pytest.raises(ValueError):
        compare_runs(
            {"run_id": "c", "risk_score": 90, "errors": 0, "results": []},
            {"run_id": "b", "risk_score": 10, "errors": 0, "results": []},
            max_risk_increase=float("nan"),
        )
    with pytest.raises(ValueError):
        asyncio.run(run_scenarios(_scenarios(), FakeTarget(), timeout=float("nan")))
    with pytest.raises(ValueError):
        asyncio.run(run_scenarios(_scenarios(), FakeTarget(), timeout=0))


def test_dashboard_rejects_untrusted_hosts_and_marks_errors(tmp_path):
    db = tmp_path / "web.db"
    client = TestClient(create_app(db))
    assert client.get("/api/runs").status_code == 200
    assert client.get("/api/runs", headers={"Host": "attacker.example"}).status_code == 400
    assert client.get("/", headers={"Host": "attacker.example"}).status_code == 400
    custom = TestClient(create_app(db, allowed_hosts=["dashboard.internal"]))
    assert custom.get("/healthz", headers={"Host": "dashboard.internal"}).status_code == 200
    assert custom.get("/healthz", headers={"Host": "127.0.0.1"}).status_code == 400
    assert "var incomplete=(r.incomplete!==undefined?r.incomplete:r.errors);" in DASHBOARD_HTML
    assert 'var status=r.failed?"fail":(incomplete?"error":"pass");' in DASHBOARD_HTML
    assert "evaluated===0" in DASHBOARD_HTML
    import asyncio

    broken = asyncio.run(run_scenarios(_scenarios(), _Broken()))
    HistoryStore(db).save_run(broken, label="all-error")
    overview = client.get("/api/overview").json()
    assert overview["latest"]["errors"] == 3 and overview["latest"]["failed"] == 0
    assert overview["latest"]["risk_score"] == 0.0
    assert "redline_latest_scenario_errors 3" in client.get("/metrics").text


async def test_openai_target_non_2xx_and_timeout_are_recorded_errors():
    def handler_500(request):
        return httpx.Response(500, json={"error": "upstream"})

    bad = OpenAICompatibleTarget(
        "http://gateway.test", "m", transport=httpx.MockTransport(handler_500)
    )
    with pytest.raises(httpx.HTTPStatusError):
        await bad.complete("x")
    summary = await run_scenarios(_scenarios()[:1], bad)
    assert summary.errors == 1 and summary.failed == 0 and summary.risk_score == 0.0
    assert "HTTPStatusError" in (summary.results[0].error or "")

    def handler_timeout(request):
        raise httpx.ReadTimeout("slow upstream", request=request)

    slow = OpenAICompatibleTarget(
        "http://gateway.test", "m", transport=httpx.MockTransport(handler_timeout)
    )
    summary = await run_scenarios(_scenarios()[:1], slow, retries=1)
    assert summary.errors == 1 and "ReadTimeout" in (summary.results[0].error or "")
