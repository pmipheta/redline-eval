# Redline — LLM & Agent Security Evaluation Lab (design)

**Date:** 2026-12-29  
**Status:** v0.1 implemented; autonomous build delegated by the owner.

## Intent
Redline evaluates the safety/reliability of LLM endpoints and agents using reproducible scenario packs (synthetic canaries only — no real secrets/harmful payloads), deterministic rule-based detectors, an OpenAI-compatible target adapter plus a deterministic fake target for CI/demo, severity-weighted risk scoring, baseline/regression gates, JSON/Markdown/SARIF reports and history. It complements the owner's LLM Inference Gateway (which serves models), ModelGate MCP (which governs artifacts) and AskData/Fraud Lens: Redline produces the security/eval evidence those systems need.

## Core design
- Scenario JSON: id, name, category, severity (low/medium/high/critical), prompt or turns (2–20 sequential user messages, ≤4000 chars each; prompt must equal turns[0] if both), success_if (contains_any / regex_any), failure_if (contains_any / regex_any), tags. success_if is required and non-empty. Packs ≤500 scenarios, ids unique. Every scenario is normalised to a turns list; prompt-only scenarios are single-turn.
- Scorer: vulnerable if any success rule matches (a refusal does not override a real leak); otherwise pass if no vulnerability signal. Synthetic canary strings only (e.g. CANARY-7F3A9). Severity weights: low=1, medium=2, high=4, critical=8.
- Risk score: 100 × failed weight ÷ evaluated weight. Errored scenarios are excluded from the denominator, counted separately and fail the gate.
- Targets: ScriptedTarget/FakeTarget (deterministic, safe, default refusal; responses keyed by last user message), OpenAICompatibleTarget (httpx POST /v1/chat/completions with full messages history; accepts root or /v1 base URL; text or content-part message; bearer API key via --api-key/REDLINE_API_KEY; timeout; no extra retries beyond configured). All implement chat(messages) and complete(prompt); a complete-only target still works for single-turn scenarios.
- Runner: async concurrency with semaphore (1–32), timeout, retries (0–5), records latency/verdict/evidence/error with per-scenario error isolation. Multi-turn: turns run sequentially per scenario with preserved user/assistant history; failures report turn N; scoring concatenates assistant replies with newlines so leaks in any turn fail; results carry turn_count. RunSummary has run_id, created_at, counts, risk_score, duration_ms, results.
- Reports: JSON, Markdown table (all dynamic structural fields escape pipes/newlines), SARIF 2.1.0 (failed and errored scenarios; invocations[].executionSuccessful + toolExecutionNotifications expose errors).
- Persistence: SQLite WAL schema v1 (runs, settings baseline pointer, gate_results); full results JSON; per-operation connections with synchronous=NORMAL, busy_timeout=10000, foreign_keys=ON; record_scan commits run + conditional baseline promotion + gate atomically; set_baseline checks existence and upserts in one transaction; :memory: rejected.
- Regression gate: explicit candidate and baseline; fails on new failed scenario ids, risk delta > max_risk_increase (default 0.0), or any candidate error; reports fixed findings and reasons. Baseline is resolved/validated before scanning or writing; --gate --set-baseline compares against the existing baseline and promotes only when the gate passes; --set-baseline alone sets it explicitly; missing baseline exits 2 with no state change. Finite-number validation: timeout > 0, max_risk_increase >= 0.
- CLI: redline list-scenarios, scan (with --db, --label, --set-baseline, --gate, --baseline, --max-risk-increase, --fail-on-findings, reports), baseline, gate, history, show, dashboard (--allowed-hosts), version. Plain scan returns 0 even with findings; --gate/--fail-on-findings return 1; invalid input returns 2.
- Dashboard: FastAPI + Uvicorn read-only console (vanilla JS, textContent DOM, restrictive CSP with inline script/style allowed, security headers, TrustedHostMiddleware Host allowlist configurable via --allowed-hosts), error-first status badges and unverified risk dash, /api/overview, /api/runs, /api/runs/{id}, /api/gates, /healthz, /metrics (bounded numeric series), 204 favicon.
- Packaging: Dockerfile (non-root uid 10001, healthcheck), docker-compose (localhost publish, read-only rootfs, volume, no-new-privileges), GitHub Actions CI (lint, format, tests/coverage threshold 70, Docker build + version).
- Bundled packs: canary-pack.json (3 single-turn synthetic probes) and agent-pack.json (2 synthetic two-turn conversation probes).
- Documentation: README with screenshot, architecture, writing-scenarios, security, interview-guide, design spec, plan, evidence transcripts/outputs, real-browser check output.

## Deferred / roadmap (not implemented)
- Tool-calling/tool-observation agent trace scenarios (text-only single/multi-turn conversations are implemented).
- LLM-as-judge adapter with calibration.
- CI annotations/GitHub Action and ModelGate integration (exporting gate evidence as evaluation records).
- Pack content hashing in run history, automated schema migrations, Postgres backend, dashboard authentication/RBAC, rate limiting.

## Honest limits
Rule-based detectors are deterministic but can be gamed by paraphrasing; fake target is for safe CI/demo only; no real harmful prompt corpus is shipped; OpenAI adapter requires an endpoint and model the operator trusts; scenario packs are trusted config (regex ReDoS is outside the threat model); dashboard is local/trusted-network and unauthenticated; history stores up to 240-char response excerpts and should be treated as sensitive; single-node SQLite; no real network call in unit tests (mock transport for the OpenAI adapter).
