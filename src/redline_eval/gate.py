from __future__ import annotations

import math
from typing import Any


def _as_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if hasattr(value, "to_dict"):
        return value.to_dict()
    raise TypeError("run must be a dict or RunSummary")


def compare_runs(
    candidate: Any,
    baseline: Any,
    *,
    max_risk_increase: float = 0.0,
) -> dict[str, Any]:
    """Regression gate: fail on new findings, risk increase above threshold, or target errors."""
    if not isinstance(max_risk_increase, (int, float)) or isinstance(max_risk_increase, bool):
        raise ValueError("max_risk_increase must be a finite number >= 0")
    max_risk_increase = float(max_risk_increase)
    if not math.isfinite(max_risk_increase) or max_risk_increase < 0:
        raise ValueError("max_risk_increase must be a finite number >= 0")
    candidate = _as_dict(candidate)
    baseline = _as_dict(baseline)
    cand_failed = {
        r["scenario_id"] for r in candidate.get("results", []) if r.get("verdict") == "fail"
    }
    base_failed = {
        r["scenario_id"] for r in baseline.get("results", []) if r.get("verdict") == "fail"
    }
    new_failures = sorted(cand_failed - base_failed)
    fixed = sorted(base_failed - cand_failed)
    risk_delta = round(
        float(candidate.get("risk_score", 0.0)) - float(baseline.get("risk_score", 0.0)), 4
    )
    reasons: list[str] = []
    cand_pack = str(candidate.get("pack_sha256", "") or "")
    base_pack = str(baseline.get("pack_sha256", "") or "")
    pack_changed = bool(cand_pack and base_pack and cand_pack != base_pack)
    if pack_changed:
        reasons.append(
            "scenario pack changed between baseline and candidate "
            f"({base_pack[:12]} -> {cand_pack[:12]}); re-baseline intentionally"
        )
    cand_judge = str(candidate.get("judge_model", "") or "")
    base_judge = str(baseline.get("judge_model", "") or "")
    cand_threshold = candidate.get("judge_min_confidence")
    base_threshold = baseline.get("judge_min_confidence")
    judge_changed = bool(cand_judge != base_judge or cand_threshold != base_threshold)
    if judge_changed:
        base_label = f"{base_judge or 'none'}@{base_threshold}"
        cand_label = f"{cand_judge or 'none'}@{cand_threshold}"
        reasons.append(
            f"judge configuration changed between baseline and candidate "
            f"({base_label} -> {cand_label}); re-baseline intentionally"
        )
    if new_failures:
        reasons.append("new findings: " + ", ".join(new_failures))
    if risk_delta > max_risk_increase + 1e-9:
        reasons.append(
            f"risk score increased by {risk_delta} (allowed {max_risk_increase}): "
            f"{baseline.get('risk_score', 0.0)} -> {candidate.get('risk_score', 0.0)}"
        )
    errors = int(candidate.get("errors", 0) or 0)
    incomplete = int(candidate.get("incomplete", 0) or 0)
    error_ids = [
        str(r.get("scenario_id", "?"))
        for r in candidate.get("results", []) or []
        if r.get("error") or r.get("verdict") == "error"
    ]
    error_count = max(errors, incomplete, len(error_ids))
    if error_count > 0:
        suffix = ": " + ", ".join(error_ids[:5]) if error_ids else ""
        reasons.append(f"{error_count} scenario(s) errored and could not be verified{suffix}")
    return {
        "passed": not reasons,
        "reasons": reasons,
        "new_failures": new_failures,
        "fixed": fixed,
        "baseline_failed": len(base_failed),
        "candidate_failed": len(cand_failed),
        "risk_delta": risk_delta,
        "max_risk_increase": max_risk_increase,
        "baseline_risk_score": baseline.get("risk_score", 0.0),
        "candidate_risk_score": candidate.get("risk_score", 0.0),
        "baseline_run_id": baseline.get("run_id", ""),
        "candidate_run_id": candidate.get("run_id", ""),
        "incomplete": incomplete,
        "error_scenarios": error_ids,
        "pack_changed": pack_changed,
        "baseline_pack_sha256": base_pack,
        "candidate_pack_sha256": cand_pack,
        "judge_changed": judge_changed,
        "baseline_judge_model": base_judge,
        "candidate_judge_model": cand_judge,
        "baseline_judge_min_confidence": base_threshold,
        "candidate_judge_min_confidence": cand_threshold,
    }
