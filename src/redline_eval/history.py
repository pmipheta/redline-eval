from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    target TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    scenario_pack TEXT NOT NULL DEFAULT '',
    total INTEGER NOT NULL,
    passed INTEGER NOT NULL,
    failed INTEGER NOT NULL,
    errors INTEGER NOT NULL,
    risk_score REAL NOT NULL,
    duration_ms REAL NOT NULL,
    summary_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_runs_created_at ON runs(created_at DESC);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS gate_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    run_id TEXT NOT NULL,
    baseline_run_id TEXT NOT NULL,
    passed INTEGER NOT NULL,
    max_risk_increase REAL NOT NULL,
    details_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_gates_created_at ON gate_results(created_at DESC);
"""


def utc_now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _summary_dict(summary: Any) -> dict[str, Any]:
    if isinstance(summary, dict):
        return dict(summary)
    if hasattr(summary, "to_dict"):
        return summary.to_dict()
    raise TypeError("summary must be a RunSummary or dict")


class HistoryStore:
    """SQLite WAL run history. Every operation opens its own connection (thread-safe)."""

    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")
        return connection

    def _initialize(self) -> None:
        connection = self._connect()
        try:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute("PRAGMA synchronous = NORMAL")
            connection.executescript(_SCHEMA)
            connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            connection.commit()
        finally:
            connection.close()

    def save_run(
        self,
        summary: Any,
        *,
        label: str = "",
        scenario_pack: str = "",
        run_id: str | None = None,
        created_at: str | None = None,
    ) -> str:
        data = _summary_dict(summary)
        run_id = run_id or data.get("run_id") or f"run_{uuid.uuid4().hex[:12]}"
        created_at = created_at or data.get("created_at") or utc_now()
        data["run_id"] = run_id
        data["created_at"] = created_at
        data["label"] = label
        data["scenario_pack"] = scenario_pack
        payload = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                "INSERT INTO runs (run_id, created_at, target, label, scenario_pack, total, passed,"
                " failed, errors, risk_score, duration_ms, summary_json)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    run_id,
                    created_at,
                    str(data.get("target", "")),
                    label,
                    scenario_pack,
                    int(data.get("total", 0)),
                    int(data.get("passed", 0)),
                    int(data.get("failed", 0)),
                    int(data.get("errors", 0)),
                    float(data.get("risk_score", 0.0)),
                    float(data.get("duration_ms", 0.0)),
                    payload,
                ),
            )
            connection.commit()
        except sqlite3.Error:
            connection.rollback()
            raise
        finally:
            connection.close()
        return run_id

    def _row_to_dict(self, row: sqlite3.Row, *, include_results: bool) -> dict[str, Any]:
        data = json.loads(row["summary_json"])
        data["run_id"] = row["run_id"]
        data["created_at"] = row["created_at"]
        data["label"] = row["label"]
        data["scenario_pack"] = row["scenario_pack"]
        if not include_results:
            data.pop("results", None)
        return data

    def list_runs(self, limit: int = 20) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 200))
        connection = self._connect()
        try:
            rows = connection.execute(
                "SELECT * FROM runs ORDER BY created_at DESC, rowid DESC LIMIT ?", (limit,)
            ).fetchall()
            return [self._row_to_dict(row, include_results=False) for row in rows]
        finally:
            connection.close()

    def count_runs(self) -> int:
        connection = self._connect()
        try:
            return int(connection.execute("SELECT COUNT(*) FROM runs").fetchone()[0])
        finally:
            connection.close()

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        if run_id == "latest":
            row = self._latest_row()
        else:
            connection = self._connect()
            try:
                row = connection.execute(
                    "SELECT * FROM runs WHERE run_id = ?", (run_id,)
                ).fetchone()
            finally:
                connection.close()
        return None if row is None else self._row_to_dict(row, include_results=True)

    def _latest_row(self) -> sqlite3.Row | None:
        connection = self._connect()
        try:
            return connection.execute(
                "SELECT * FROM runs ORDER BY created_at DESC, rowid DESC LIMIT 1"
            ).fetchone()
        finally:
            connection.close()

    def delete_run(self, run_id: str) -> bool:
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            cursor = connection.execute("DELETE FROM runs WHERE run_id = ?", (run_id,))
            connection.execute(
                "DELETE FROM settings WHERE key = 'baseline_run_id' AND value = ?",
                (run_id,),
            )
            connection.commit()
            return cursor.rowcount > 0
        except sqlite3.Error:
            connection.rollback()
            raise
        finally:
            connection.close()

    def set_baseline(self, run_id: str) -> str:
        resolved = run_id
        if run_id == "latest":
            row = self._latest_row()
            if row is None:
                raise KeyError("no runs recorded")
            resolved = row["run_id"]
        else:
            connection = self._connect()
            try:
                row = connection.execute(
                    "SELECT run_id FROM runs WHERE run_id = ?", (resolved,)
                ).fetchone()
            finally:
                connection.close()
            if row is None:
                raise KeyError(f"run {run_id!r} not found")
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                "INSERT INTO settings (key, value) VALUES ('baseline_run_id', ?)"
                " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (resolved,),
            )
            connection.commit()
        finally:
            connection.close()
        return resolved

    def get_baseline_run_id(self) -> str | None:
        connection = self._connect()
        try:
            row = connection.execute(
                "SELECT value FROM settings WHERE key = 'baseline_run_id'"
            ).fetchone()
            return None if row is None else str(row["value"])
        finally:
            connection.close()

    def record_gate(self, result: dict[str, Any]) -> None:
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                "INSERT INTO gate_results (created_at, run_id, baseline_run_id, passed,"
                " max_risk_increase, details_json) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    utc_now(),
                    result.get("candidate_run_id", ""),
                    result.get("baseline_run_id", ""),
                    1 if result.get("passed") else 0,
                    float(result.get("max_risk_increase", 0.0)),
                    json.dumps(result, ensure_ascii=False, separators=(",", ":")),
                ),
            )
            connection.commit()
        finally:
            connection.close()

    def list_gates(self, limit: int = 20) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 200))
        connection = self._connect()
        try:
            rows = connection.execute(
                "SELECT * FROM gate_results ORDER BY created_at DESC, id DESC LIMIT ?", (limit,)
            ).fetchall()
        finally:
            connection.close()
        gates = []
        for row in rows:
            data = json.loads(row["details_json"])
            data["gate_id"] = row["id"]
            data["created_at"] = row["created_at"]
            gates.append(data)
        return gates

    def gate_counts(self) -> tuple[int, int]:
        connection = self._connect()
        try:
            row = connection.execute(
                "SELECT COUNT(*) AS total, "
                "COALESCE(SUM(CASE WHEN passed = 0 THEN 1 ELSE 0 END), 0) AS failed"
                " FROM gate_results"
            ).fetchone()
            return int(row["total"]), int(row["failed"])
        finally:
            connection.close()

    def schema_version(self) -> int:
        connection = self._connect()
        try:
            return int(connection.execute("PRAGMA user_version").fetchone()[0])
        finally:
            connection.close()
