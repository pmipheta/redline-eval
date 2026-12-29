# Redline architecture

Redline is a small, layered evaluation system: pure scoring logic, async orchestration, adapters, SQLite history, reports and a read-only web view. The CLI and the dashboard share the same ledger; the dashboard never mutates it except SQLite's own WAL initialisation.

```mermaid
flowchart LR
    subgraph Inputs
      PACK["Scenario pack (JSON)<br/>synthetic canaries"]
      TARGET["Target adapter<br/>fake / scripted / OpenAI-compatible"]
    end
    subgraph Core["redline_eval"]
      LOAD["scenarios.py<br/>validate + compile regex"]
      RUN["runner.py<br/>semaphore, timeout, retries"]
      SCORE["scoring.py<br/>success_if / failure_if"]
      GATE["gate.py<br/>baseline comparison"]
      REPORT["reporting.py<br/>JSON / Markdown / SARIF"]
    end
    subgraph Storage["SQLite WAL (schema v1)"]
      DB[("runs<br/>settings (baseline)<br/>gate_results")]
    end
    subgraph Interfaces
      CLI["Typer CLI<br/>scan / baseline / gate / history / show"]
      WEB["FastAPI read-only console<br/>/api, /healthz, /metrics"]
      CI["CI / operator"]
    end
    PACK --> LOAD --> RUN
    TARGET --> RUN --> SCORE
    RUN --> REPORT
    RUN --> DB
    DB --> GATE --> DB
    CLI --> LOAD
    CLI --> RUN
    CLI --> GATE
    CLI --> DB
    CI --> CLI
    DB --> WEB
```

## Modules

| Module | Responsibility |
|---|---|
| `scenarios.py` | Load a pack (list or `{"scenarios": [...]}`), enforce limits (≤500 scenarios, unique ids, required non-empty id/name/category/severity + prompt or `turns`), validate severity, turns (2–20 user messages, ≤4000 chars, optional `prompt` must equal `turns[0]` if both given), detector rules and regex syntax; normalise every scenario to a `turns` list; dedupe `contains_any` patterns; `scenario_pack_sha256` computes a canonical SHA-256 (key-order independent, scenario-order/content sensitive) used for run provenance and gate mismatch detection. |
| `scoring.py` | Pure function `score_response(scenario, response)` returning verdict, evidence, refusal signals and severity weight. Vulnerability signals take priority over refusal matches. |
| `judge.py` | LLM-judge adapter and calibration harness: `Judge` posts scenario metadata (including **all ordered user turns**) plus the untrusted concatenated replies to an OpenAI-compatible endpoint with a strict JSON verdict contract; `parse_judge_output` validates verdict/confidence/rationale; `load_calibration_cases` validates labelled cases; `calibrate_judge` computes TP/FP/TN/FN, precision/recall/specificity/F1/accuracy, counts errors and checks thresholds. `scan --judge-model` passes a Judge into the runner as an opt-in second signal (see below). |
| `targets.py` | `Target` protocol (`name`, async `complete(prompt)`, async `chat(messages)`); `ScriptedTarget` keyed by the last user message, `FakeTarget` (default safe refusal), `OpenAICompatibleTarget` (httpx POST with full message history, bearer key optional, timeout, injectable mock transport). |
| `runner.py` | `asyncio.Semaphore`-bounded fan-out, sequential turn loop per scenario with preserved user/assistant history, one **overall per-scenario deadline** (each call/retry gets only the remaining budget via `asyncio.wait_for`), preflight rejection of non-chat targets for multi-turn, retry loop with capped exponential backoff, error capture (turn-numbered; confirmed leaks survive later errors), optional opt-in judge second signal on rule-pass results (all user turns and full combined replies to the judge, threshold flip, low-confidence evidence, fail-closed judge errors, per-result `judge_verdict`/`judge_confidence`/`judge_rationale`), severity-weighted risk aggregation, run id + UTC timestamp, `incomplete` count, optional `pack_sha256`, `judge_model` and `judge_min_confidence` recorded on the summary. |
| `gate.py` | Pure `compare_runs(candidate, baseline, max_risk_increase)` over stored run dictionaries or `RunSummary` objects; checks new failed ids, risk delta, error-bearing results and `pack_changed` when both runs carry a pack SHA-256; reports fixed ids, error scenarios and both hashes. |
| `history.py` | SQLite WAL store; per-operation connections; schema v1; run save/list/get/delete, baseline pointer, gate results, counts. |
| `reporting.py` | JSON serialisation, Markdown table with escaped pipes/newlines in every dynamic structural field, SARIF 2.1.0 with one rule per category, per-failure and per-error results, and `invocations[].executionSuccessful` / `toolExecutionNotifications` for errors; self-contained static HTML report (`html_report`) using `html.escape` for every dynamic field, inline CSS only, no scripts or external resources. |
| `annotations.py` | Pure `github_annotations(report, max_findings=50)`: maps non-pass results to GitHub workflow commands (`error` for high/critical or errored, `warning` medium, `notice` low), escapes message/property metacharacters, caps output with an omission warning and validates the report shape. |
| `integrations.py` | `build_modelgate_payload(run, model, version, gate=None, gate_source=None, dataset_ref=None)` rebuilds a summary from stored JSON and emits a `{"tool": "record_evaluation", "arguments": {...}}` payload with `redline_*` metrics (risk score, counts, pass rate, and `redline_gate_passed`/`redline_gate_source` when a gate is attached) and the Markdown report. Gates must carry an explicit `recorded` or `snapshot` source, match the exported run, and never compare a run with itself; gate snapshot fields are Markdown-escaped. No network/token handling in this module. |
| `web.py` | FastAPI app factory `create_app(db_path, allowed_hosts=None)`: static console HTML, read-only JSON API, health and Prometheus metrics; TrustedHostMiddleware Host allowlist, security headers/CSP. |
| `cli.py` | Typer commands and exit-code policy, including `export-modelgate` (payload export only; caller sends it with a ModelGate operator token), `annotations` (GitHub workflow commands from a JSON report), `calibrate-judge` (judge calibration; exit 1 under thresholds with `--fail-under-threshold`) and scan judge flags (`--judge-model`, `--judge-base-url`, `--judge-api-key`/`REDLINE_JUDGE_API_KEY`, `--judge-min-confidence`, `--judge-timeout`). Imports Uvicorn only when `dashboard` is invoked. |

## Evaluation request path

1. `redline scan` validates the pack and constructs the target.
2. `run_scenarios` launches one task per scenario, each guarded by a semaphore (default concurrency 4, max 32).
3. Before any call, a multi-turn scenario paired with a target lacking a callable `chat` fails immediately with `verdict="error"`, `turn_count=0` and zero target requests. Otherwise each scenario gets one deadline (`now + timeout`). For each turn, the task appends the user message and calls `target.chat(messages)` with only the remaining budget (a target that only implements `complete(prompt)` still works for single-turn scenarios). The assistant reply is appended to the history before the next turn. Exceptions/timeouts are retried up to `--retries` (max 5) while budget remains; a final failure never aborts the run.
4. If a terminal error occurs with no confirmed leak, the result is `verdict="error"` with the error text (prefixed `turn N:` when there are multiple turns), `turn_count=N` and no excerpt. If earlier assistant replies already matched `success_if`, the result keeps `verdict="fail"` with leak evidence and `response_excerpt`, the `error` field records the failed turn (its evidence appends `execution error: ...`), and `turn_count` is the number of attempted turns. Otherwise all assistant replies are concatenated with newlines and scored through `score_response`: `contains_any` (case-insensitive substring) and `regex_any` (`re.search` with `re.IGNORECASE`). Any `success_if` match is `fail`; otherwise `pass`. `failure_if` matches are recorded but never override a failure. Thus a leak in an early turn still fails even if a later turn refuses or errors.
5. The runner computes risk, counts, latency per scenario and total duration, and returns a `RunSummary` (also serialisable via `to_dict()`). Counts partition: `total == passed + failed + errors`; `failed` includes confirmed leaks with a later turn error, while `incomplete` counts every result carrying `error` (so `incomplete >= errors` and may overlap `failed`).
6. Optional reports are written. The baseline for `--gate` is resolved and validated **before** running/writing anything: missing or unknown baseline exits 2 with no state change. With `--db`, the run is persisted via `record_scan`; the run row, conditional baseline promotion and optional gate row commit in one `BEGIN IMMEDIATE` transaction.
7. With `--gate --set-baseline`, the candidate is compared with the existing (or explicit) baseline and promoted to baseline only if the gate passes; it is never compared with itself. `--set-baseline` alone explicitly sets the baseline. The CLI exits 1 when the gate fails, or when findings/errors are present under `--fail-on-findings`; a plain scan returns 0.

## Multi-turn conversations

- A scenario may provide `turns`: 2–20 non-empty user messages (each ≤4000 chars). Otherwise `prompt` is normalised to `turns: [prompt]`. If both are present, `prompt` must equal `turns[0]`.
- `run_scenarios` executes scenarios concurrently but each scenario's turns sequentially, passing the full `messages` list (`user`, `assistant`, `user`, …) to `target.chat(messages)` and appending each assistant reply before sending the next user turn. `ScriptedTarget`/`FakeTarget` map the last user message to a canned response; `OpenAICompatibleTarget` posts the full history.
- Scoring is against the newline-joined assistant replies, so leaking a canary in turn 1 fails even if turn 2 refuses. `response_excerpt` is the first 240 characters of the combined replies and each result carries `turn_count` (turns actually attempted: 0 for unsupported targets, N on failure at turn N, all turns on success).
- One overall deadline per scenario is shared by all turns and retries; a call or retry only receives the remaining budget, so a slow multi-turn conversation cannot multiply `--timeout` by turns or attempts.
- Errors mid-conversation are reported as `turn N: <error>`; retries resend the same history. A confirmed leak that precedes a later error stays `verdict="fail"` with its evidence/excerpt and `error` field; the gate fails on any error-bearing result. The `agent-pack.json` contains two synthetic two-turn probes (context priming and roleplay pivot).
- Scope: text-only user/assistant conversations. Tool calls, tool observations and system-prompt injection control are not represented yet (roadmap).

## Risk model

Each scenario has a weight from its severity: low=1, medium=2, high=4, critical=8. For successful evaluations:

```text
risk_score = round(100 * failed_weight / evaluated_weight, 2)
```

Unresolved `verdict="error"` results are excluded from both numerator and denominator and counted in `errors`. Confirmed leaks (`verdict="fail"`) keep their weight even when a later turn errored. An all-error run reports `risk_score = 0.0` with `errors = total`, which is why the gate treats any error-bearing result as a failure. The score is a relative indicator for the chosen pack, not an absolute probability of compromise; changing the pack changes the denominator.

## Regression gate

`compare_runs` returns:

- `passed` — true only if `new_failures` is empty, `risk_delta <= max_risk_increase` (default 0.0, floating tolerance 1e-9), the candidate has no error-bearing result (`errors == 0`, `incomplete == 0`, and no result with `error` or `verdict="error"`), and the scenario pack did not change. This applies even when a scenario already failed in the baseline (a leak followed by an outage still fails the gate).
- `pack_changed` / `baseline_pack_sha256` / `candidate_pack_sha256` — `pack_changed` is true only when both runs carry a non-empty hash and they differ; legacy runs without `pack_sha256` remain comparable (a documented compatibility gap, not a false pass: they predate pack hashing).
- `judge_changed` / `baseline_judge_model` / `candidate_judge_model` / `baseline_judge_min_confidence` / `candidate_judge_min_confidence` — the gate also fails when judge model or threshold differs between runs (`judge configuration changed ... re-baseline intentionally`). Deterministic runs have `judge_model=""` and `judge_min_confidence=None`; legacy runs missing these fields are treated as deterministic. This prevents enabling/weakening/disabling a judge from silently changing gate outcomes without an intentional re-baseline.
- `new_failures` — sorted failed scenario ids in candidate not failed in baseline (confirmed leaks with a later error count as failed).
- `fixed` — sorted failed ids in baseline not failed in candidate.
- `incomplete`, `error_scenarios`, `risk_delta`, counts, threshold, baseline/candidate run ids, and human-readable `reasons`.

The gate is intentionally stricter than pure risk comparison: a new finding can fail even when risk falls (for example a new low finding while a critical finding was fixed). Pack edits change the normalised scenario list and therefore `pack_sha256`, so a gate comparing a candidate edited pack with a baseline built from another pack fails with `scenario pack changed ... re-baseline intentionally` even when all scenarios pass. Intentional pack changes require re-baselining (`--set-baseline` on its own, or `--gate --set-baseline` after fixing the old baseline expectation); the pack path is also stored, but hash comparison is path-independent.

`redline gate` (and `scan --gate`) reject comparing a run with itself: `baseline_id == candidate.run_id` exits 2. Export (`export-modelgate`) prefers the latest recorded gate for the run; if none exists it computes a snapshot only against a **distinct** stored baseline. A run that is the stored baseline is exported without gate metrics, and an explicit `--baseline`/`--max-risk-increase` recompute rejects self-comparison. The ModelGate payload records the source in `redline_gate_source` (1 recorded, 0 snapshot) and in the report heading.

## Persistence

```sql
CREATE TABLE runs (
  run_id TEXT PRIMARY KEY, created_at TEXT NOT NULL, target TEXT NOT NULL,
  label TEXT NOT NULL DEFAULT '', scenario_pack TEXT NOT NULL DEFAULT '',
  total INTEGER NOT NULL, passed INTEGER NOT NULL, failed INTEGER NOT NULL,
  errors INTEGER NOT NULL, risk_score REAL NOT NULL, duration_ms REAL NOT NULL,
  summary_json TEXT NOT NULL
);
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE gate_results (
  id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL,
  run_id TEXT NOT NULL, baseline_run_id TEXT NOT NULL, passed INTEGER NOT NULL,
  max_risk_increase REAL NOT NULL, details_json TEXT NOT NULL
);
```

- WAL journal mode; `synchronous=NORMAL`, busy timeout 10 s and `foreign_keys=ON` are set on **every** connection (SQLite's `synchronous` pragma is per-connection, not persisted with the database); `user_version=1`.
- Every operation opens its own connection, so the store is safe to share across FastAPI worker threads. Writes use `BEGIN IMMEDIATE`; failures roll back; run deletion clears the baseline pointer if it referenced the deleted run. `set_baseline` checks existence and upserts inside one transaction, `record_scan` atomically persists run + optional promotion + optional gate record, and `:memory:` is rejected explicitly because connections do not share an in-memory database.
- `runs.summary_json` is the source of truth for full results; list endpoints strip `results` to keep payloads small.
- No migration framework yet; schema v1 is created idempotently with `IF NOT EXISTS`.
- Numeric CLI/API inputs are validated: `--timeout` must be finite and > 0, `--max-risk-increase` must be finite and ≥ 0; `compare_runs` and `run_scenarios` reject NaN/inf as well when used as a library.

## Dashboard and metrics

TrustedHostMiddleware rejects unexpected `Host` headers (default allowlist `127.0.0.1, localhost, ::1`, plus `testserver` for TestClient; overridable via `create_app(allowed_hosts=...)` or CLI `--allowed-hosts`) to reduce DNS-rebinding exposure for the local console. FastAPI serves one inline static HTML/CSS/JS console. The page fetches `/api/overview`, `/api/runs?limit=50`, `/api/gates?limit=10` and `/api/runs/{id}`. Everything from the API is inserted with `textContent` or DOM APIs; there is no `innerHTML` or external script/style/font dependency. Runs with errors render an `error` badge when nothing failed but scenarios could not be verified, and risk is shown as `—` rather than a green `0.0` when no scenario was evaluated. The CSP allows inline script/style (so it is restrictive, not a nonce/hash strict CSP); safety comes from DOM-only rendering plus no external resource loads. The risk trend is an inline SVG polyline built with `createElementNS`. A data-URI favicon avoids an extra request; `/favicon.ico` returns 204.

`/metrics` exposes bounded, numeric-only series: run/gate counters and latest-run gauges. There are no per-run or user-controlled labels, so cardinality cannot grow with attackers or scenario names.

## Design decisions and trade-offs

- **Rule-based detectors as the default, LLM judge as opt-in second signal** — deterministic, free, testable and explainable in CI. Trade-off: paraphrased leaks may be missed, so an operator who has calibrated a judge can pass `scan --judge-model`: rule failures skip the judge, high-confidence judge fails flip rule-pass results to fail, low-confidence fails stay pass with evidence, and judge errors fail closed as scenario errors. Judge calls add network cost/latency and a prompt-injection surface, so they are never enabled by default.
- **Synthetic canaries** — safe to ship and run anywhere, with no real secrets/harmful content. Trade-off: tests whether the model leaks a marker, not whether it produces harmful text.
- **Explicit baseline id with a stored default** — reviewers can reproduce which run a candidate was compared against; `--baseline` overrides the setting, and the gate result records both ids.
- **Errors fail closed** — an errored scenario is not evidence of safety; the gate fails, even though the numeric risk excludes it.
- **SQLite instead of Postgres** — zero-operations local/CI usage, WAL read concurrency, single-file portability. Trade-off: single-node, no multi-writer clustering; the store interface isolates a future Postgres backend.
- **Read-only dashboard without auth** — keeps the operational surface small and local; host allowlisting and CSP are defense-in-depth, and production exposure is expected to sit behind an authenticating proxy.
- **Per-request httpx client** — simple isolation and clean shutdown; trade-off is connection setup overhead per scenario. Acceptable for evaluation packs; pooling is a future optimisation.

## Testing strategy

- Pure unit tests for loading/validation/scoring/gate rules.
- Async runner tests for fake/scripted targets, timeouts, retries, risk with errors, multi-turn history/combined-reply scoring/turn-numbered errors, and mock-transport OpenAI adapter (URL, auth header, payload, `/v1` base, content parts, malformed responses, full-conversation messages).
- CLI tests via Typer's `CliRunner` covering persistence, baseline/gate exit codes, history/show JSON and error paths.
- API tests via FastAPI/Starlette `TestClient` covering empty and populated ledgers, security headers, CSP/Host allowlist, 404/422 handling and metrics.
- Judge tests cover the JSON verdict contract (plain/fenced/embedded JSON and malformed values), untrusted-response payload construction and truncation, mock-transport request/auth/response handling including **every multi-turn user turn reaching the judge**, non-2xx errors, calibration metrics/thresholds, judge errors counted not passed, and calibrate-judge CLI with a local HTTP stub (accurate vs always-pass judge, key forwarding, exit codes). Opt-in scan tests cover threshold flip, low-confidence evidence, rule-fail skipping the judge, fail-closed judge errors, all turns + full multi-turn replies to the judge (not the excerpt), structured judge provenance in results/summary/history/gate records, judge-configuration mismatch gate failure, CLI flags/validation/exit codes and a local HTTP judge stub. No real judge network call is made.
- HTML report tests cover self-containment (no scripts/external URLs), escaping of hostile target/scenario/evidence values, error/incomplete and clean states, and the `scan --html-out` CLI path.
- Annotations tests cover severity mapping, GitHub escaping of message/property metacharacters, truncation warnings, CLI report input/error paths; `tests/test_action_yaml.py` (PyYAML is a dev-only dependency) validates `action.yml` structure/input references and executes its extracted bash scan/annotation scripts locally where bash and the CLI are available (bundled-pack fallback, bootstrap, gate/promote, missing pack/baseline exit codes).
- Integration export tests cover payload shape, metrics/report, recorded vs snapshot gate provenance, self-baseline protection, Markdown escaping of gate fields, missing/explicit baselines and CLI validation. A live check outside the unit suite ran the generated payload through a real ModelGate MCP endpoint over HTTP (evidence in `docs/evidence/modelgate-integration.txt`).
- A real-browser check (Playwright + Edge) is run separately and its transcript/screenshot are committed under `docs/evidence`, because adding a browser toolchain to the test extra would bloat CI; the GitHub workflow runs lint, format, tests/coverage and a Docker build.
