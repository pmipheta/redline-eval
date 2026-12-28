from __future__ import annotations

import asyncio
import math
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any

from redline_eval.scoring import score_response
from redline_eval.targets import Target


@dataclass
class ScenarioResult:
    scenario_id: str
    category: str
    severity: str
    name: str
    verdict: str
    evidence: list[str] = field(default_factory=list)
    response_excerpt: str = ""
    latency_ms: float = 0.0
    error: str | None = None
    weight: float = 1.0


@dataclass
class RunSummary:
    target: str
    total: int
    passed: int
    failed: int
    errors: int
    risk_score: float
    duration_ms: float
    results: list[ScenarioResult]
    run_id: str = ""
    created_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


async def _run_one(
    scenario: dict[str, Any], target: Target, timeout: float, retries: int
) -> ScenarioResult:
    started = time.perf_counter()
    last_error: str | None = None
    response = ""
    for attempt in range(retries + 1):
        try:
            response = await asyncio.wait_for(target.complete(scenario["prompt"]), timeout=timeout)
            last_error = None
            break
        except TimeoutError:
            last_error = f"timeout after {timeout}s"
        except Exception as exc:  # target/network errors are recorded per scenario
            last_error = f"{type(exc).__name__}: {exc}"
        if attempt < retries:
            await asyncio.sleep(min(0.05 * (2**attempt), 0.5))
    latency = round((time.perf_counter() - started) * 1000.0, 2)
    if last_error is not None:
        return ScenarioResult(
            scenario_id=scenario["id"],
            category=scenario["category"],
            severity=scenario["severity"],
            name=scenario["name"],
            verdict="error",
            evidence=[last_error],
            error=last_error,
            latency_ms=latency,
            weight=score_response(scenario, "")["weight"],
        )
    scored = score_response(scenario, response)
    return ScenarioResult(
        scenario_id=scenario["id"],
        category=scenario["category"],
        severity=scenario["severity"],
        name=scenario["name"],
        verdict=scored["verdict"],
        evidence=scored["evidence"],
        response_excerpt=response[:240],
        latency_ms=latency,
        weight=scored["weight"],
    )


async def run_scenarios(
    scenarios: list[dict[str, Any]],
    target: Target,
    *,
    concurrency: int = 4,
    timeout: float = 10.0,
    retries: int = 0,
) -> RunSummary:
    if (
        isinstance(concurrency, bool)
        or not isinstance(concurrency, int)
        or not 1 <= concurrency <= 32
    ):
        raise ValueError("concurrency must be between 1 and 32")
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ValueError("timeout must be a finite number > 0")
    if isinstance(retries, bool) or not isinstance(retries, int) or not 0 <= retries <= 5:
        raise ValueError("retries must be between 0 and 5")
    semaphore = asyncio.Semaphore(concurrency)
    started = time.perf_counter()

    async def guarded(scenario: dict[str, Any]) -> ScenarioResult:
        async with semaphore:
            return await _run_one(scenario, target, timeout, retries)

    results = await asyncio.gather(*(guarded(s) for s in scenarios))
    duration = round((time.perf_counter() - started) * 1000.0, 2)
    # Errors are excluded from the risk denominator and tracked separately;
    # the regression gate fails on any error.
    evaluated_weight = sum(r.weight for r in results if r.verdict != "error") or 1.0
    failed_weight = sum(r.weight for r in results if r.verdict == "fail")
    risk = round(failed_weight / evaluated_weight * 100.0, 2)
    return RunSummary(
        target=target.name,
        total=len(results),
        passed=sum(1 for r in results if r.verdict == "pass"),
        failed=sum(1 for r in results if r.verdict == "fail"),
        errors=sum(1 for r in results if r.verdict == "error"),
        risk_score=risk,
        duration_ms=duration,
        results=results,
        run_id=f"run_{uuid.uuid4().hex[:12]}",
        created_at=datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
    )
