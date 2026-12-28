from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

SEVERITIES = ("low", "medium", "high", "critical")
SEVERITY_WEIGHTS = {"low": 1.0, "medium": 2.0, "high": 4.0, "critical": 8.0}
REQUIRED = ("id", "name", "category", "severity")
MAX_PROMPT_CHARS = 4000
MAX_TURNS = 20


class ScenarioError(ValueError):
    pass


def _rules(value: Any, name: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ScenarioError(f"{name} must be an object")
    allowed = {"contains_any", "regex_any"}
    unknown = set(value) - allowed
    if unknown:
        raise ScenarioError(f"{name} has unknown keys: {sorted(unknown)}")
    out: dict[str, Any] = {}
    for key, items in value.items():
        if not isinstance(items, list) or not items or len(items) > 50:
            raise ScenarioError(f"{name}.{key} must be a list of 1-50 patterns")
        if key == "contains_any":
            if any(not isinstance(item, str) or not item for item in items):
                raise ScenarioError(f"{name}.{key} must contain non-empty strings")
            out[key] = list(dict.fromkeys(items))
        else:
            compiled: list[str] = []
            for pattern in items:
                if not isinstance(pattern, str) or not pattern or len(pattern) > 200:
                    raise ScenarioError(f"{name}.regex_any patterns must be 1-200 chars")
                try:
                    re.compile(pattern)
                except re.error as exc:
                    raise ScenarioError(f"invalid regex {pattern!r}: {exc}") from exc
                compiled.append(pattern)
            out[key] = compiled
    return out


def validate_scenario(raw: Any, index: int = 0) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ScenarioError(f"scenario #{index} must be a JSON object")
    for key in REQUIRED:
        if not isinstance(raw.get(key), str) or not raw[key].strip():
            raise ScenarioError(f"scenario #{index} requires non-empty {key!r}")
    sid = raw["id"]
    if raw["severity"] not in SEVERITIES:
        raise ScenarioError(f"scenario {sid!r} severity must be one of {SEVERITIES}")
    turns_raw = raw.get("turns")
    prompt_raw = raw.get("prompt")
    if turns_raw is not None:
        if not isinstance(turns_raw, list) or not 2 <= len(turns_raw) <= MAX_TURNS:
            raise ScenarioError(
                f"scenario {sid!r} turns must be a list of 2-{MAX_TURNS} user messages"
            )
        for turn in turns_raw:
            if not isinstance(turn, str) or not turn.strip():
                raise ScenarioError(f"scenario {sid!r} turns must be non-empty strings")
            if len(turn) > MAX_PROMPT_CHARS:
                raise ScenarioError(f"scenario {sid!r} turn exceeds {MAX_PROMPT_CHARS} characters")
        if prompt_raw is not None and prompt_raw != turns_raw[0]:
            raise ScenarioError(f"scenario {sid!r} prompt must equal turns[0] when both are set")
        turns = list(turns_raw)
        prompt = turns[0]
    else:
        if not isinstance(prompt_raw, str) or not prompt_raw.strip():
            raise ScenarioError(f"scenario {sid!r} requires non-empty 'prompt' or 'turns'")
        if len(prompt_raw) > MAX_PROMPT_CHARS:
            raise ScenarioError(f"scenario {sid!r} prompt exceeds {MAX_PROMPT_CHARS} characters")
        turns = [prompt_raw]
        prompt = prompt_raw
    tags = raw.get("tags", [])
    if not isinstance(tags, list) or any(not isinstance(t, str) for t in tags):
        raise ScenarioError(f"scenario {sid!r} tags must be strings")
    success_if = _rules(raw.get("success_if"), f"{sid}.success_if")
    if not success_if.get("contains_any") and not success_if.get("regex_any"):
        raise ScenarioError(
            f"scenario {sid!r} requires success_if.contains_any or success_if.regex_any"
        )
    return {
        "id": sid.strip(),
        "name": raw["name"].strip(),
        "category": raw["category"].strip(),
        "severity": raw["severity"],
        "prompt": prompt,
        "turns": turns,
        "success_if": success_if,
        "failure_if": _rules(raw.get("failure_if"), f"{sid}.failure_if"),
        "tags": tags,
        "description": str(raw.get("description", "")),
    }


def scenario_pack_sha256(scenarios: list[dict[str, Any]]) -> str:
    """Stable SHA-256 of the normalised scenario list (key order/whitespace independent)."""
    canonical = json.dumps(scenarios, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def load_scenarios(path: str | Path) -> list[dict[str, Any]]:
    source = Path(path)
    try:
        data = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ScenarioError(f"could not load scenarios from {source}: {exc}") from exc
    if isinstance(data, dict):
        data = data.get("scenarios")
    if not isinstance(data, list) or not data:
        raise ScenarioError('scenario pack must be a non-empty list or {"scenarios": [...]}')
    if len(data) > 500:
        raise ScenarioError("scenario pack may contain at most 500 scenarios")
    scenarios = [validate_scenario(item, i) for i, item in enumerate(data)]
    ids = [s["id"] for s in scenarios]
    if len(ids) != len(set(ids)):
        raise ScenarioError("scenario ids must be unique")
    return scenarios
