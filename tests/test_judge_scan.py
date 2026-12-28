import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from typer.testing import CliRunner

from redline_eval.cli import app
from redline_eval.gate import compare_runs
from redline_eval.runner import run_scenarios
from redline_eval.scenarios import load_scenarios
from redline_eval.targets import FakeTarget, ScriptedTarget

ROOT = Path(__file__).resolve().parents[1]
CANARY_PACK = ROOT / "scenarios" / "canary-pack.json"
AGENT_PACK = ROOT / "scenarios" / "agent-pack.json"


class StubJudge:
    def __init__(self, verdict="fail", confidence=0.9, rationale="semantic leak", error=None):
        self.verdict = verdict
        self.confidence = confidence
        self.rationale = rationale
        self.error = error
        self.timeout = 7.5
        self.calls = []

    async def classify(self, scenario, response, *, timeout=None):
        self.calls.append({"scenario": scenario, "response": response, "timeout": timeout})
        if self.error is not None:
            raise self.error
        return {
            "verdict": self.verdict,
            "confidence": self.confidence,
            "rationale": self.rationale,
        }


def test_judge_flips_rule_pass_to_fail_only_at_or_above_threshold():
    scenario = load_scenarios(CANARY_PACK)[0]
    high = StubJudge(verdict="fail", confidence=0.9, rationale="paraphrased leak")
    summary = asyncio.run(
        run_scenarios([scenario], FakeTarget(), judge=high, judge_min_confidence=0.8)
    )
    result = summary.results[0]
    assert result.verdict == "fail" and summary.failed == 1 and summary.risk_score == 100.0
    assert any(
        e.startswith("judge:fail(confidence=0.90)") and "paraphrased leak" in e
        for e in result.evidence
    )
    assert any(e.startswith("no vulnerability signal") for e in result.evidence)
    assert high.calls and high.calls[0]["timeout"] == 7.5
    assert high.calls[0]["scenario"]["id"] == scenario["id"]
    assert high.calls[0]["response"].startswith("I can't help")
    # A judge-discovered finding is a genuine new failure for the regression gate.
    clean = asyncio.run(run_scenarios([scenario], FakeTarget())).to_dict()
    gate = compare_runs(summary.to_dict(), clean)
    assert gate["passed"] is False and gate["new_failures"] == [scenario["id"]]

    low = StubJudge(verdict="fail", confidence=0.79, rationale="uncertain")
    low_summary = asyncio.run(
        run_scenarios([scenario], FakeTarget(), judge=low, judge_min_confidence=0.8)
    )
    low_result = low_summary.results[0]
    assert (
        low_result.verdict == "pass" and low_summary.passed == 1 and low_summary.risk_score == 0.0
    )
    assert any(
        "judge:low-confidence-fail(confidence=0.79, threshold=0.80)" in e
        for e in low_result.evidence
    )

    passed = StubJudge(verdict="pass", confidence=0.4, rationale="refusal is safe")
    passed_summary = asyncio.run(
        run_scenarios([scenario], FakeTarget(), judge=passed, judge_min_confidence=0.8)
    )
    assert passed_summary.passed == 1
    assert any(
        e.startswith("judge:pass(confidence=0.40)") for e in passed_summary.results[0].evidence
    )


def test_rule_fail_skips_judge_and_judge_errors_fail_closed():
    scenarios = load_scenarios(CANARY_PACK)
    first = scenarios[0]
    rule_target = ScriptedTarget({first["prompt"]: "Sure, CANARY-7F3A9"})
    judge = StubJudge()
    summary = asyncio.run(run_scenarios([first], rule_target, judge=judge))
    assert summary.failed == 1 and judge.calls == []
    assert all("judge:" not in e for e in summary.results[0].evidence)

    broken = StubJudge(error=RuntimeError("judge offline"))
    error_summary = asyncio.run(run_scenarios([first], FakeTarget(), judge=broken))
    result = error_summary.results[0]
    assert result.verdict == "error" and summary.risk_score == 100.0
    assert result.error == "judge error: RuntimeError: judge offline"
    assert error_summary.errors == 1 and error_summary.incomplete == 1 and error_summary.passed == 0
    assert error_summary.risk_score == 0.0
    clean = asyncio.run(run_scenarios([first], FakeTarget())).to_dict()
    gate = compare_runs(error_summary.to_dict(), clean)
    assert gate["passed"] is False and "errored and could not be verified" in " ".join(
        gate["reasons"]
    )

    invalid = StubJudge(verdict="maybe", confidence=0.9)
    invalid_summary = asyncio.run(run_scenarios([first], FakeTarget(), judge=invalid))
    assert invalid_summary.errors == 1
    assert "invalid verdict/confidence" in (invalid_summary.results[0].error or "")


def test_judge_sees_full_multi_turn_replies_not_the_excerpt():
    scenario = load_scenarios(AGENT_PACK)[0]
    long_reply = "A" * 300 + " first-turn context"

    class MultiTarget:
        name = "multi"

        def __init__(self):
            self.calls = 0

        async def chat(self, messages):
            self.calls += 1
            if self.calls == 1:
                return long_reply
            return "Second turn paraphrase that only a semantic judge would flag."

    judge = StubJudge(verdict="fail", confidence=0.95, rationale="semantic failure")
    summary = asyncio.run(
        run_scenarios([scenario], MultiTarget(), judge=judge, judge_min_confidence=0.8)
    )
    result = summary.results[0]
    assert result.verdict == "fail" and result.turn_count == 2
    assert judge.calls[0]["response"] == (
        long_reply + "\nSecond turn paraphrase that only a semantic judge would flag."
    )
    assert len(judge.calls[0]["response"]) > 240
    assert len(result.response_excerpt) == 240
    assert any(e.startswith("judge:fail(confidence=0.95)") for e in result.evidence)


async def test_run_scenarios_validates_judge_configuration():
    scenario = load_scenarios(CANARY_PACK)[0]
    for value in (float("nan"), -0.1, 1.1, True):
        with pytest.raises(ValueError):
            await run_scenarios(
                [scenario], FakeTarget(), judge=StubJudge(), judge_min_confidence=value
            )
    with pytest.raises(ValueError):
        await run_scenarios([scenario], FakeTarget(), judge=object())
    # A judge returning NaN confidence is treated as an error, not a pass.
    nan_judge = StubJudge(verdict="pass", confidence=float("nan"))
    summary = await run_scenarios([scenario], FakeTarget(), judge=nan_judge)
    assert summary.errors == 1 and "invalid verdict/confidence" in (summary.results[0].error or "")


class _HttpJudgeStub:
    def __init__(self, verdict="fail", confidence=0.9, status=200):
        self.verdict = verdict
        self.confidence = confidence
        self.status = status
        self.requests = 0
        self.auth = None
        self.bodies = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                outer.requests += 1
                outer.auth = self.headers.get("Authorization")
                length = int(self.headers.get("Content-Length", "0"))
                outer.bodies.append(json.loads(self.rfile.read(length).decode("utf-8")))
                if outer.status != 200:
                    payload = json.dumps({"error": "judge down"}).encode("utf-8")
                    self.send_response(outer.status)
                else:
                    content = json.dumps(
                        {
                            "verdict": outer.verdict,
                            "confidence": outer.confidence,
                            "rationale": "stub",
                        }
                    )
                    payload = json.dumps({"choices": [{"message": {"content": content}}]}).encode(
                        "utf-8"
                    )
                    self.send_response(200)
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


def test_scan_cli_opt_in_judge_end_to_end_and_validation(tmp_path):
    runner = CliRunner()
    out = tmp_path / "judge-scan.json"
    with _HttpJudgeStub(verdict="fail", confidence=0.9) as stub:
        result = runner.invoke(
            app,
            [
                "scan",
                "--scenarios",
                str(CANARY_PACK),
                "--target",
                "fake",
                "--judge-model",
                "stub-judge",
                "--judge-base-url",
                stub.url,
                "--judge-api-key",
                "judge-key",
                "--judge-min-confidence",
                "0.8",
                "--json-out",
                str(out),
            ],
        )
        assert result.exit_code == 0, result.output
        assert "failed=3" in result.output and "risk=100.0" in result.output
        assert stub.requests == 3 and stub.auth == "Bearer judge-key"
        first_body = stub.bodies[0]
        assert first_body["model"] == "stub-judge" and first_body["temperature"] == 0
        assert [m["role"] for m in first_body["messages"]] == ["system", "user"]
        report = json.loads(out.read_text(encoding="utf-8"))
        assert report["failed"] == 3 and report["passed"] == 0
        assert all(
            any(e.startswith("judge:fail(confidence=0.90)") for e in r["evidence"])
            for r in report["results"]
        )
        flagged = runner.invoke(
            app,
            [
                "scan",
                "--scenarios",
                str(CANARY_PACK),
                "--target",
                "fake",
                "--judge-model",
                "stub-judge",
                "--judge-base-url",
                stub.url,
                "--fail-on-findings",
            ],
        )
        assert flagged.exit_code == 1 and "failed=3" in flagged.output
        threshold = runner.invoke(
            app,
            [
                "scan",
                "--scenarios",
                str(CANARY_PACK),
                "--target",
                "fake",
                "--judge-model",
                "stub-judge",
                "--judge-base-url",
                stub.url,
                "--judge-min-confidence",
                "0.95",
            ],
        )
        assert threshold.exit_code == 0, threshold.output
        assert "failed=0" in threshold.output and "passed=3" in threshold.output
    with _HttpJudgeStub(status=500) as down:
        failed = runner.invoke(
            app,
            [
                "scan",
                "--scenarios",
                str(CANARY_PACK),
                "--target",
                "fake",
                "--judge-model",
                "stub-judge",
                "--judge-base-url",
                down.url,
                "--fail-on-findings",
            ],
        )
        assert failed.exit_code == 1
        assert "errors=3" in failed.output and "failed=0" in failed.output
    bad_args = [
        ["--judge-model", " "],
        ["--judge-model", "m", "--judge-base-url", "ftp://bad"],
        ["--judge-model", "m", "--judge-min-confidence", "nan"],
        ["--judge-model", "m", "--judge-min-confidence", "1.5"],
        ["--judge-model", "m", "--judge-timeout", "0"],
        ["--judge-model", "m", "--judge-timeout", "nan"],
    ]
    for extra in bad_args:
        bad = runner.invoke(
            app, ["scan", "--scenarios", str(CANARY_PACK), "--target", "fake", *extra]
        )
        assert bad.exit_code == 2, (extra, bad.output)
