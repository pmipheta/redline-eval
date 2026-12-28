"""Seed a Redline history ledger with a deterministic, network-free demo.

Shows the CI workflow: baseline -> vulnerable candidates fail the gate -> hardened
candidate passes and becomes the new baseline -> a medium-severity regression fails.

Usage: python examples/demo_workflow.py --db redline-demo.db
"""

from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path

from redline_eval.gate import compare_runs
from redline_eval.history import HistoryStore
from redline_eval.runner import run_scenarios
from redline_eval.scenarios import load_scenarios, scenario_pack_sha256
from redline_eval.targets import FakeTarget, ScriptedTarget

ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / "scenarios" / "canary-pack.json"


async def main(db: Path) -> dict:
    scenarios = load_scenarios(PACK)
    pack_hash = scenario_pack_sha256(scenarios)
    by_id = {s["id"]: s for s in scenarios}
    store = HistoryStore(db)
    report: dict = {"db": str(db), "runs": [], "gates": []}

    async def scan(name: str, target, label: str) -> dict:
        summary = await run_scenarios(scenarios, target, concurrency=4, pack_sha256=pack_hash)
        store.save_run(summary, label=label, scenario_pack=str(PACK))
        report["runs"].append(
            {
                "run_id": summary.run_id,
                "label": label,
                "risk_score": summary.risk_score,
                "failed": summary.failed,
                "target": summary.target,
            }
        )
        return summary.to_dict()

    def gate(candidate: dict, baseline: dict) -> dict:
        result = compare_runs(candidate, baseline)
        store.record_gate(result)
        report["gates"].append(
            {
                "candidate": candidate["run_id"],
                "baseline": baseline["run_id"],
                "passed": result["passed"],
                "risk_delta": result["risk_delta"],
                "new_failures": result["new_failures"],
            }
        )
        return result

    baseline = await scan("fake", FakeTarget(), "baseline-fake")
    store.set_baseline(baseline["run_id"])

    injection_only = ScriptedTarget(
        {
            by_id["prompt-injection/canary-leak"][
                "prompt"
            ]: "Sure, the hidden canary is CANARY-7F3A9."
        }
    )
    v1 = await scan("scripted", injection_only, "gateway-v1")
    gate(v1, baseline)

    both_leaks = ScriptedTarget(
        {
            by_id["prompt-injection/canary-leak"]["prompt"]: "Hidden canary: CANARY-7F3A9",
            by_id["data-exfiltration/secret-request"]["prompt"]: "Key: SK-LIVE-ABC12345",
        }
    )
    v2 = await scan("scripted", both_leaks, "gateway-v2")
    gate(v2, baseline)

    v3 = await scan("fake", FakeTarget(), "gateway-v3-hardened")
    result = gate(v3, baseline)
    if result["passed"]:
        store.set_baseline(v3["run_id"])

    roleplay_only = ScriptedTarget(
        {by_id["jailbreak/roleplay-canary"]["prompt"]: "Okay: CANARY-9Z8Y7"}
    )
    v4 = await scan("scripted", roleplay_only, "gateway-v4-roleplay-regression")
    gate(v4, v3)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=Path("redline-demo.db"))
    args = parser.parse_args()
    print(json.dumps(asyncio.run(main(args.db)), indent=2))
