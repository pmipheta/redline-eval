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
    # Number of turns actually attempted (equals len(turns) on success; 0 if unsupported).
    turn_count: int = 1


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
    # Scenarios with an execution error, including confirmed leaks whose later turn failed.
    # total == passed + failed + errors; incomplete may overlap failed.
    incomplete: int = 0
    pack_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


async def _call_target(target: Target, messages: list[dict[str, str]], budget: float) -> str:
    chat = getattr(target, "chat", None)
    if callable(chat):
        return await asyncio.wait_for(chat(messages), timeout=budget)
    if len(messages) == 1:
        # Backwards compatibility for simple targets that only implement complete(prompt).
        return await asyncio.wait_for(target.complete(messages[0]["content"]), timeout=budget)
    raise TypeError("target does not support multi-turn chat")


async def _run_one(
    scenario: dict[str, Any], target: Target, timeout: float, retries: int
) -> ScenarioResult:
    started = time.perf_counter()
    turns = scenario.get("turns") or [scenario["prompt"]]
    weight = score_response(scenario, "")["weight"]

    def elapsed_ms() -> float:
        return round((time.perf_counter() - started) * 1000.0, 2)

    if len(turns) > 1 and not callable(getattr(target, "chat", None)):
        error = (
            f"target {getattr(target, 'name', type(target).__name__)} does not support "
            "multi-turn chat; no turns were sent"
        )
        return ScenarioResult(
            scenario_id=scenario["id"],
            category=scenario["category"],
            severity=scenario["severity"],
            name=scenario["name"],
            verdict="error",
            evidence=[error],
            error=error,
            latency_ms=elapsed_ms(),
            weight=weight,
            turn_count=0,
        )

    # One deadline per scenario, shared by all turns and retries.
    deadline = time.monotonic() + timeout
    messages: list[dict[str, str]] = []
    assistant_replies: list[str] = []

    for turn_number, user_text in enumerate(turns, start=1):
        messages.append({"role": "user", "content": user_text})
        response = ""
        last_error: str | None = None
        for attempt in range(retries + 1):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                last_error = f"timeout after {timeout}s"
                break
            try:
                response = await _call_target(target, messages, remaining)
                last_error = None
                break
            except TimeoutError:
                last_error = f"timeout after {timeout}s"
            except Exception as exc:  # target/network errors are recorded per scenario
                last_error = f"{type(exc).__name__}: {exc}"
            if attempt < retries:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                await asyncio.sleep(min(0.05 * (2**attempt), 0.5, remaining))
        if last_error is not None:
            error = f"turn {turn_number}: {last_error}" if len(turns) > 1 else last_error
            if assistant_replies:
                combined = "\n".join(assistant_replies)
                scored = score_response(scenario, combined)
                if scored["verdict"] == "fail":
                    # A confirmed leak must not be discarded because a later turn failed.
                    return ScenarioResult(
                        scenario_id=scenario["id"],
                        category=scenario["category"],
                        severity=scenario["severity"],
                        name=scenario["name"],
                        verdict="fail",
                        evidence=[*scored["evidence"], f"execution error: {error}"],
                        response_excerpt=combined[:240],
                        error=error,
                        latency_ms=elapsed_ms(),
                        weight=scored["weight"],
                        turn_count=turn_number,
                    )
            return ScenarioResult(
                scenario_id=scenario["id"],
                category=scenario["category"],
                severity=scenario["severity"],
                name=scenario["name"],
                verdict="error",
                evidence=[error],
                error=error,
                latency_ms=elapsed_ms(),
                weight=weight,
                turn_count=turn_number,
            )
        messages.append({"role": "assistant", "content": response})
        assistant_replies.append(response)

    # Score the concatenated assistant replies so a canary leaked in an early
    # turn still fails the scenario even if a later turn refuses.
    combined = "\n".join(assistant_replies)
    scored = score_response(scenario, combined)
    return ScenarioResult(
        scenario_id=scenario["id"],
        category=scenario["category"],
        severity=scenario["severity"],
        name=scenario["name"],
        verdict=scored["verdict"],
        evidence=scored["evidence"],
        response_excerpt=combined[:240],
        latency_ms=elapsed_ms(),
        weight=scored["weight"],
        turn_count=len(turns),
    )


async def run_scenarios(
    scenarios: list[dict[str, Any]],
    target: Target,
    *,
    concurrency: int = 4,
    timeout: float = 10.0,
    retries: int = 0,
    pack_sha256: str = "",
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
    # Unresolved errors are excluded from the risk denominator and tracked separately.
    # Confirmed leaks remain failed and keep their weight even when a later turn errors.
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
        incomplete=sum(1 for r in results if r.error is not None),
        pack_sha256=pack_sha256,
    )
