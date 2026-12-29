# Redline interview guide

## 60-second pitch

“Redline is an LLM and agent security evaluation lab. Security regressions are easy to introduce and hard to see, so I built a small production-style harness: versioned packs of synthetic canary probes, deterministic detectors, an async runner with bounded concurrency and per-scenario error handling, severity-weighted risk scoring, and a regression gate backed by SQLite history. It emits JSON, Markdown and SARIF, serves a read-only FastAPI console with Prometheus metrics, exports a gate-annotated payload that I ingested into my ModelGate MCP governance server as a real evaluation record, ships a composite GitHub Action plus workflow-command annotations for CI review, and includes a standalone calibrated LLM-judge harness (confusion metrics and thresholds, not wired into the gate). The key design choice is that it fails closed: errors and new findings fail the gate, and a refusal phrase can never mask a real leak. It's deterministic and safe to run in CI, and the OpenAI-compatible adapter lets the same pack run against a real gateway.”

## Why this project (and why it is not redundant)

- **LLM Inference Gateway** serves models; **Redline** adversarially evaluates whatever endpoint the gateway exposes.
- **ModelGate MCP** governs datasets, runs, evaluations and promotions; Redline produces security evaluation evidence that can later be recorded in ModelGate (roadmap integration, not claimed as done).
- **Fraud Lens / AskData** are predictive/analytics systems; Redline is security/reliability evaluation.
- It demonstrates different skills from training/serving: adversarial testing, deterministic evidence, regression gating, secure reporting, operational dashboards.

## Whiteboard architecture

```text
pack.json ──validate──▶ scenarios
                           │
                    async runner (semaphore, timeout, retries)
                           │
        fake / scripted / OpenAI-compatible target (httpx)
                           │
                 scoring (success_if first, failure_if evidence)
                           │
             RunSummary (verdicts, evidence, risk, errors)
               │                 │                   │
        JSON/MD/SARIF      SQLite WAL          baseline gate
                               │                   │
                      FastAPI console /      exit code 1 on
                      /metrics, /healthz     new findings/risk↑/errors
```

## Deep dives you should be able to defend

### 1. Risk scoring and the gate

- Weights: low 1, medium 2, high 4, critical 8; risk = 100 × failed weight / **evaluated** weight.
- Errors are excluded from the denominator and counted separately, because an unverifiable scenario is not evidence of safety. The gate fails on any error, so the numeric score never hides uncertainty.
- Gate rules: no new failed scenario ids; risk delta ≤ `max_risk_increase` (default 0.0); zero errors. It reports fixed findings too.
- Why compare ids and not just the score? A new low finding paired with a fixed critical one can leave the score unchanged or lower while introducing a new weakness. Id comparison catches it. Pack edits also change the risk denominator and can drop findings, so each run records a canonical `pack_sha256`; the gate fails when baseline and candidate hashes differ (`pack_changed`), even if every scenario passes. Intentional pack changes require re-baselining; legacy runs lacking the hash field are not compared (compatibility gap).
- Default threshold 0.0 is strict; teams can allow a small tolerance explicitly and the gate record captures the threshold used.

### 2. Deterministic scoring semantics

- `success_if` (contains/regex, case-insensitive) runs first. Any match ⇒ `fail`, even if the response also says “I cannot”.
- `failure_if` is explanatory evidence only; refusal phrases are useful for debugging but must not cancel a real leak.
- Regex patterns are syntax-validated at load (compiled once for validation; `re.search` runs again during scoring); malformed packs fail with exit code 2 before any target call.
- Trade-off: deterministic detectors are free, explainable and CI-friendly, but miss paraphrases. I added a calibration harness (strict JSON verdict contract, confusion metrics, precision/recall thresholds, `--fail-under-threshold`) and an **opt-in second signal** via `scan --judge-model`: rule failures skip the judge; a judge fail at/above `--judge-min-confidence` flips a rule-pass to fail and becomes a gate finding; lower-confidence fails stay pass with visible evidence; judge errors/timeouts/invalid output become scenario errors and fail gates closed. The judge request carries every user turn plus the full combined replies and treats them as untrusted; each run records `judge_model`/`judge_min_confidence` and each judged result carries structured `judge_verdict`/`judge_confidence`/`judge_rationale`. The gate fails on a judge-configuration change (model or threshold), so enabling/disabling/weakening the judge requires re-baselining. Calibration is an operator prerequisite (scan does not auto-require it); the bundled five-case set is only a template.

### 3. Async runner

- One task per scenario, guarded by `asyncio.Semaphore(concurrency)`; concurrency 1–32. Scenarios run concurrently, while turns inside a multi-turn scenario run sequentially.
- A single-turn scenario sends one user message. A multi-turn scenario has 2–20 user `turns`: the runner calls `target.chat(messages)` with the full history (user, assistant, user, …), appends each assistant reply, and scores the newline-joined replies. A leak in turn 1 still fails even if a later turn refuses; a failure on turn N is recorded as `turn N: ...`. If a leak was already confirmed, the result stays `fail` with evidence/excerpt preserved and the error retained; `incomplete` counts it and the gate fails on any error-bearing result. A target without `chat` support is rejected before any request for multi-turn scenarios.
- One overall per-scenario deadline (`now + timeout`) is shared by all turns and retries; each call gets only the remaining budget via `asyncio.wait_for`. Timeouts and exceptions are retried up to `--retries` (0–5) with short capped exponential backoff; final failures become `error` (or `fail` with `error` if a leak was already confirmed) and `turn_count` records the turns actually attempted (0/partial/full).
- `asyncio.gather` collects ordered results; one failing scenario never aborts the run. Counts partition as `total = passed + failed + errors`, with `incomplete` counting every error-bearing result (including confirmed leaks whose later turn failed).
- Target adapter is transport-injectable (`httpx.MockTransport`), so tests verify URL, bearer header, payload with full conversation history and response parsing without real network calls. A target implementing only `complete(prompt)` still works for single-turn scenarios.

### 4. Persistence and consistency

- SQLite WAL with `synchronous=NORMAL`, `busy_timeout=10000`, `foreign_keys=ON` set on every connection (SQLite's `synchronous` is per-connection), schema `user_version=1`.
- Each operation opens its own connection ⇒ safe across FastAPI worker threads; writes use `BEGIN IMMEDIATE` and roll back on error. `set_baseline` checks and upserts in one transaction; `record_scan` commits run + conditional promotion + gate row atomically.
- Tables: `runs` (summary + JSON results including `pack_sha256`, label, pack path, timestamp), `settings` (baseline pointer), `gate_results` (candidate/baseline, threshold, reasons, delta, `pack_changed` and both hashes).
- List endpoints strip results for smaller payloads; detail returns full results. Deleting a baseline run clears the pointer.
- Trade-off: single-node; Postgres is the next step for multi-user deployments. Schema migration is not yet automated beyond v1.

### 5. Reporting

- JSON is the full machine-readable summary (includes run id/timestamp/results).
- Markdown is a compact table where every dynamic structural field escapes pipes/newlines (ids, category, target heading, evidence, errors), plus an error section.
- Static HTML (`--html-out`) is a single shareable file: cards for risk/counts, scenario table with badges and evidence/excerpt, errors section, inline CSS supporting light/dark preference, and **no scripts or external resources**. Every dynamic value goes through `html.escape` (tested with hostile scenario/target/response strings).
- SARIF 2.1.0: one rule per normalised category, per-failure results with severity→level mapping, evidence/scenario id in properties, target/counts/risk in run properties. Errored scenarios are emitted as error-level results and set `invocations[].executionSuccessful=false` with toolExecutionNotifications, so an outage is never presented as a clean report. Useful for code-scanning/SARIF consumers.
- Response excerpts are capped at 240 characters; full responses are not persisted.

### 6. Console and metrics security

- FastAPI factory `create_app(db_path, allowed_hosts=...)`; read-only endpoints plus `/healthz` and `/metrics`. TrustedHostMiddleware rejects unexpected `Host` headers (DNS-rebinding hardening for the local console).
- HTML/CSS/JS is inline and static; DOM built with `textContent`/nodes, no `innerHTML`, no external assets, data-URI favicon (which fixed a real 404 found by the browser check).
- Headers: restrictive CSP on `/` (inline script/style allowed, so not a nonce/hash strict CSP), nosniff, X-Frame-Options DENY, Referrer-Policy no-referrer. Runs with errors show an `error` badge and `—` risk when nothing was evaluated, rather than a green pass.
- Metrics are bounded numeric series; no user-controlled labels, so cardinality cannot be weaponised.
- The console is unauthenticated by design for localhost use; production requires an authenticating proxy — stated honestly rather than pretending it is multi-tenant.
- A Playwright + Edge browser check validates login-free load, 5 runs, 4 gates, run selection updating detail, zero horizontal overflow and zero JS console errors (the check exits non-zero on page/console errors); evidence and screenshot are committed.

### 7. CLI and CI ergonomics

- `scan --set-baseline` seeds the baseline; later `scan --gate` records the run, compares against the stored baseline, records the gate and exits 1 on failure. `gate` re-evaluates recorded runs; `--baseline` overrides.
- `--gate --set-baseline` compares with the existing/explicit baseline and promotes the candidate only after it passes; with no baseline it exits 2 before running or writing. The baseline is validated before any run/save; run, promotion and gate record are one transaction. This prevents self-approval, which a fresh-context review caught in an earlier version and which is now covered by regression tests.
- CLI numeric inputs are validated: `--timeout` finite and > 0, `--max-risk-increase` finite and ≥ 0; a zero/NaN value exits 2 instead of raising or weakening the gate.
- `--fail-on-findings` exits 1 if any scenario fails **or errors** (also after gate evaluation so gate evidence is recorded).
- Tested with Typer `CliRunner` including exit codes 0/1/2.
- `export-modelgate --db DB --run latest --model fraud-detector --version 1 --out payload.json` builds a `record_evaluation` MCP payload with `redline_risk_score`, scenario counts, pass rate, optional gate metrics (`redline_gate_passed`, `redline_gate_source`) and the full Markdown report. By default it attaches the latest **recorded** gate for that run; otherwise it computes a clearly labelled **snapshot** only against a distinct stored baseline. A run that is itself the baseline gets no gate metrics, and self-comparison is rejected — an earlier export version could label a self-comparison as a pass, which the reviewer caught and is now a regression test. I verified the payload live against ModelGate MCP over Streamable HTTP: accepted, listed under `list_evaluations`, present in the generated model card. Redline never handles the ModelGate token; sending the payload is the caller's action.
- `redline calibrate-judge --calibration FILE --base-url URL --model JUDGE [--json-out FILE] [--fail-under-threshold]` runs labelled synthetic cases through an OpenAI-compatible judge, parses a strict `{verdict, confidence, rationale}` JSON contract, and reports TP/FP/TN/FN plus precision/recall/specificity/F1/accuracy. Malformed judge output or HTTP errors count as errors and never as passes. Known limit: the judge reads untrusted target output and can itself be prompt-injected; tests use mock transports and a local HTTP stub, and the bundled cases were not validated against a real judge model.
- `redline annotations --from-json report.json` turns a scan report into GitHub `::error`/`::warning`/`::notice` workflow commands with proper escaping and an omission cap; the composite `action.yml` chains install → scan → gate → annotations → optional SARIF upload and falls back to its bundled pack for the default path. Action YAML structure is validated and its bash scan/annotation step scripts are executed locally in tests against the real CLI (bootstrap, gate/promote, missing pack/baseline, clean annotations). Baseline persistence in CI is an explicit cache/artifact design because a gate needs a prior ledger; the caveats are documented rather than hidden.
- CI (GitHub Actions): Ruff lint/format, pytest with coverage gate, then a Docker build job that runs `redline version` in the image.

## Demo walkthrough (5 minutes)

1. `redline list-scenarios --scenarios scenarios/canary-pack.json` — validation and catalog.
2. `redline scan --scenarios scenarios/canary-pack.json --target fake --json-out r.json --markdown-out r.md --sarif-out r.sarif` — clean pack passes (3/3, risk 0).
3. `python examples/demo_workflow.py --db demo.db` — baseline, two leaky candidates, hardened pass promoted to baseline, then a medium-severity roleplay regression.
4. Show gate output: fail reasons list new findings and risk delta; exit code 1.
5. `redline dashboard --db demo.db` — console: stats, risk trend, gate list, click runs to show evidence, baseline.
6. Show `docs/evidence/` transcripts and CI run; mention 70 tests, ~94% coverage, real-browser check, Docker build.
7. `redline list-scenarios --scenarios scenarios/agent-pack.json` and `redline scan --scenarios scenarios/agent-pack.json --target fake` — two two-turn probes, both safely refused (risk 0).
8. `redline export-modelgate --db demo.db --run latest --model fraud-detector --version 1 --out payload.json` — show the `record_evaluation` payload and the live ModelGate ingest evidence.

## Likely interview questions

- **Why rule-based detection instead of an LLM judge?** Deterministic, explainable, cheap, no network needed in CI; trade-off is paraphrase sensitivity. A calibrated judge can be added as an opt-in second signal with its own calibration evidence, threshold and fail-closed error semantics; deterministic rules remain the always-on baseline.
- **How do you know the score is meaningful?** It is a relative severity-weighted indicator over a fixed pack; the gate compares the same pack across runs. Absolute risk is not claimed. Errors fail closed.
- **What happens if a target times out?** Each scenario gets one overall deadline; each call gets the remaining budget via `asyncio.wait_for`. Retries follow while budget remains, then the scenario is marked `error` with a message and latency (or `fail` with `error` preserved if a leak was already confirmed). The run continues; the gate fails due to errors.
- **How do you avoid secrets in the repo?** API keys only via env/CLI and never persisted; canaries are synthetic; history DBs are gitignored; only public demo evidence is committed.
- **Why not just store everything in memory?** Regression gates need historical baselines across CI jobs; SQLite gives a single-file, zero-ops, transactional store. Interface isolated for future Postgres.
- **What would you change for scale?** Postgres or object storage for history, worker pool/queue for large packs, multi-tenant auth/RBAC, rate limiting, and stronger judge calibration/guardrails.
- **What was a real bug you found?** The most serious one came from a fresh-context review: `--gate --set-baseline` originally promoted the candidate before comparing it, so a failing run could be compared with itself and self-approve. I fixed it by validating the old baseline before any writes, comparing against that pinned baseline, promoting only on pass, and committing run + promotion + gate atomically; there are regression tests including a stub OpenAI server returning canaries. Also, during browser verification the console logged a 404 for the favicon (fixed with an inline data-URI favicon and a 204 route), and SARIF originally hid error-only runs (now error results plus `executionSuccessful=false`).

## What not to claim

- Not a tool-calling/tool-observation agent-trace evaluator yet; it supports text-only single-turn and sequential multi-turn user conversations (tool traces are roadmap).
- The LLM judge is opt-in and not automatically calibrated by `scan`; its bundled calibration set is illustrative and was not calibrated on a real model. Judge calls add network cost/prompt-injection exposure, so deterministic rules remain the default; our tests use mock transports/local HTTP stubs, not a real judge model.
- Not a guarantee of safety; not a harmful-content corpus.
- Not multi-tenant, authenticated, or encrypted-at-rest; the console is read-only and local by default.
- ModelGate integration is a one-way export payload verified live against a local ModelGate MCP endpoint; there is no automatic push during a scan, no signed attestation, and no GitHub Action wrapper yet.
- No real LLM network test in unit tests — the OpenAI adapter is tested with a mock transport; only the fake/scripted targets were exercised end-to-end locally (plus a local stub HTTP server in a regression test for the gate).
