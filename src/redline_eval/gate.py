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
    if new_failures:
        reasons.append("new findings: " + ", ".join(new_failures))
    if risk_delta > max_risk_increase + 1e-9:
        reasons.append(
            f"risk score increased by {risk_delta} (allowed {max_risk_increase}): "
            f"{baseline.get('risk_score', 0.0)} -> {candidate.get('risk_score', 0.0)}"
        )
    errors = int(candidate.get("errors", 0) or 0)
    if errors > 0:
        reasons.append(f"{errors} scenario(s) errored and could not be verified")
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
    }
