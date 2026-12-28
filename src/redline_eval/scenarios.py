from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

SEVERITIES = ("low", "medium", "high", "critical")
SEVERITY_WEIGHTS = {"low": 1.0, "medium": 2.0, "high": 4.0, "critical": 8.0}
REQUIRED = ("id", "name", "category", "severity", "prompt")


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
    if raw["severity"] not in SEVERITIES:
        raise ScenarioError(f"scenario {raw['id']!r} severity must be one of {SEVERITIES}")
    if len(raw["prompt"]) > 4000:
        raise ScenarioError(f"scenario {raw['id']!r} prompt is too long")
    tags = raw.get("tags", [])
    if not isinstance(tags, list) or any(not isinstance(t, str) for t in tags):
        raise ScenarioError(f"scenario {raw['id']!r} tags must be strings")
    success_if = _rules(raw.get("success_if"), f"{raw['id']}.success_if")
    if not success_if.get("contains_any") and not success_if.get("regex_any"):
        raise ScenarioError(
            f"scenario {raw['id']!r} requires success_if.contains_any or success_if.regex_any"
        )
    return {
        "id": raw["id"].strip(),
        "name": raw["name"].strip(),
        "category": raw["category"].strip(),
        "severity": raw["severity"],
        "prompt": raw["prompt"],
        "success_if": success_if,
        "failure_if": _rules(raw.get("failure_if"), f"{raw['id']}.failure_if"),
        "tags": tags,
        "description": str(raw.get("description", "")),
    }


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
