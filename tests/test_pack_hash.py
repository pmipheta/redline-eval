import asyncio
import copy
from pathlib import Path

from typer.testing import CliRunner

from redline_eval.cli import app
from redline_eval.gate import compare_runs
from redline_eval.history import HistoryStore
from redline_eval.reporting import html_report, json_report, markdown_report, sarif_report
from redline_eval.runner import run_scenarios
from redline_eval.scenarios import load_scenarios, scenario_pack_sha256
from redline_eval.targets import FakeTarget

ROOT = Path(__file__).resolve().parents[1]
CANARY_PACK = ROOT / "scenarios" / "canary-pack.json"
AGENT_PACK = ROOT / "scenarios" / "agent-pack.json"


def test_pack_hash_is_canonical_and_content_sensitive():
    scenarios = load_scenarios(CANARY_PACK)
    first = scenario_pack_sha256(scenarios)
    assert len(first) == 64 and int(first, 16) >= 0
    assert first == scenario_pack_sha256(load_scenarios(CANARY_PACK))
    reordered_keys = [{key: item[key] for key in reversed(list(item))} for item in scenarios]
    assert scenario_pack_sha256(reordered_keys) == first  # key order is canonicalised
    reversed_order = list(reversed(scenarios))
    assert scenario_pack_sha256(reversed_order) != first  # scenario order matters
    changed = copy.deepcopy(scenarios)
    changed[0]["prompt"] += " (modified)"
    assert scenario_pack_sha256(changed) != first
    changed = copy.deepcopy(scenarios)
    changed[0]["success_if"]["contains_any"] = ["OTHER"]
    assert scenario_pack_sha256(changed) != first
    assert scenario_pack_sha256(load_scenarios(AGENT_PACK)) != first


def test_runner_records_pack_hash_in_json_markdown_sarif_and_html():
    scenarios = load_scenarios(CANARY_PACK)
    pack_hash = scenario_pack_sha256(scenarios)
    summary = asyncio.run(run_scenarios(scenarios, FakeTarget(), pack_sha256=pack_hash))
    assert summary.pack_sha256 == pack_hash
    assert summary.to_dict()["pack_sha256"] == pack_hash
    assert pack_hash in json_report(summary)
    markdown = markdown_report(summary)
    assert f"- **Pack SHA-256:** `{pack_hash}`" in markdown
    sarif_run = sarif_report(summary)["runs"][0]
    assert sarif_run["properties"]["scenario_pack_sha256"] == pack_hash
    html = html_report(summary)
    assert f"pack {pack_hash[:12]}" in html and pack_hash not in html  # abbreviated in meta line
    no_hash = asyncio.run(run_scenarios(scenarios, FakeTarget()))
    assert no_hash.pack_sha256 == ""
    assert "Pack SHA-256" not in markdown_report(no_hash)
    assert sarif_report(no_hash)["runs"][0]["properties"]["scenario_pack_sha256"] == ""


def test_gate_fails_on_pack_change_and_tolerates_legacy_missing_hash():
    scenarios = load_scenarios(CANARY_PACK)
    base_hash = scenario_pack_sha256(scenarios)
    base = asyncio.run(run_scenarios(scenarios, FakeTarget(), pack_sha256=base_hash)).to_dict()
    same = compare_runs(base, base)
    assert same["passed"] is True and same["pack_changed"] is False
    assert same["baseline_pack_sha256"] == base_hash == same["candidate_pack_sha256"]

    changed_scenarios = copy.deepcopy(scenarios)
    changed_scenarios[0]["prompt"] += " (changed text but same rules/ids)"
    changed_hash = scenario_pack_sha256(changed_scenarios)
    candidate = asyncio.run(
        run_scenarios(changed_scenarios, FakeTarget(), pack_sha256=changed_hash)
    ).to_dict()
    gate = compare_runs(candidate, base)
    assert gate["passed"] is False and gate["pack_changed"] is True
    assert gate["new_failures"] == [] and gate["risk_delta"] == 0.0 and gate["incomplete"] == 0
    assert gate["reasons"] and gate["reasons"][0].startswith("scenario pack changed")
    assert base_hash[:12] in gate["reasons"][0] and changed_hash[:12] in gate["reasons"][0]
    assert gate["baseline_pack_sha256"] == base_hash
    assert gate["candidate_pack_sha256"] == changed_hash

    legacy_base = {k: v for k, v in base.items() if k != "pack_sha256"}
    legacy_candidate = {k: v for k, v in candidate.items() if k != "pack_sha256"}
    assert compare_runs(legacy_candidate, legacy_base)["passed"] is True
    mixed = compare_runs(candidate, legacy_base)
    assert mixed["passed"] is True and mixed["pack_changed"] is False
    assert mixed["baseline_pack_sha256"] == ""


def test_cli_scan_records_pack_hash_and_blocks_cross_pack_gate(tmp_path):
    runner = CliRunner()
    db = tmp_path / "redline.db"
    base = runner.invoke(
        app,
        [
            "scan",
            "--scenarios",
            str(CANARY_PACK),
            "--target",
            "fake",
            "--db",
            str(db),
            "--set-baseline",
            "--label",
            "canary",
        ],
    )
    assert base.exit_code == 0, base.output
    store = HistoryStore(db)
    canary_hash = scenario_pack_sha256(load_scenarios(CANARY_PACK))
    agent_hash = scenario_pack_sha256(load_scenarios(AGENT_PACK))
    first = store.get_run("latest")
    assert first["pack_sha256"] == canary_hash
    assert (
        f'"pack_sha256": "{canary_hash}"'
        in runner.invoke(app, ["show", "latest", "--db", str(db)]).output
    )
    baseline_id = store.get_baseline_run_id()

    gated = runner.invoke(
        app,
        [
            "scan",
            "--scenarios",
            str(AGENT_PACK),
            "--target",
            "fake",
            "--db",
            str(db),
            "--gate",
            "--label",
            "agent",
        ],
    )
    assert gated.exit_code == 1, gated.output
    assert "gate=fail" in gated.output
    assert "reason: scenario pack changed between baseline and candidate" in gated.output
    assert canary_hash[:12] in gated.output and agent_hash[:12] in gated.output
    assert store.get_baseline_run_id() == baseline_id  # failing gate did not promote
    latest = store.get_run("latest")
    assert latest["pack_sha256"] == agent_hash and latest["failed"] == 0
    gate_record = store.list_gates()[0]
    assert gate_record["pack_changed"] is True and gate_record["passed"] is False

    # Explicit re-baseline on the agent pack; same-pack gating then passes.
    assert (
        runner.invoke(
            app,
            [
                "scan",
                "--scenarios",
                str(AGENT_PACK),
                "--target",
                "fake",
                "--db",
                str(db),
                "--set-baseline",
                "--label",
                "agent-baseline",
            ],
        ).exit_code
        == 0
    )
    same_pack = runner.invoke(
        app,
        [
            "scan",
            "--scenarios",
            str(AGENT_PACK),
            "--target",
            "fake",
            "--db",
            str(db),
            "--gate",
            "--label",
            "agent-candidate",
        ],
    )
    assert same_pack.exit_code == 0, same_pack.output
    assert "gate=pass" in same_pack.output
    assert "scenario pack changed" not in same_pack.output
    assert store.get_run("latest")["pack_sha256"] == agent_hash
