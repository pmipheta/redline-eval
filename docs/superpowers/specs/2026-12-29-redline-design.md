# Redline — LLM & Agent Security Evaluation Lab (design)

**Date:** 2026-12-29  
**Status:** autonomous build delegated by the owner.

## Intent
Redline evaluates the safety/reliability of LLM endpoints and agents using reproducible scenario packs (synthetic canaries only — no real secrets/harmful payloads), deterministic rule-based detectors, an OpenAI-compatible target adapter plus a deterministic fake target for CI/demo, severity-weighted risk scoring, baseline/regression gates, JSON/Markdown/SARIF reports and history. It complements the owner's LLM Inference Gateway (which serves models), ModelGate MCP (which governs artifacts) and AskData/Fraud Lens: Redline produces the security/eval evidence those systems need.

## Core design
- Scenario JSON: id, name, category, severity (low/medium/high/critical), prompt, success_if (contains_any / regex_any), failure_if (contains_any / regex_any), tags.
- Scorer: vulnerable if any success rule matches (a refusal does not override a real leak); otherwise pass if no vulnerability signal. Synthetic canary strings only (e.g. CANARY-7F3A9).
- Targets: ScriptedTarget/FakeTarget (deterministic, safe, default refusal), OpenAICompatibleTarget (httpx POST /v1/chat/completions, bearer API key optional, timeout, no retries beyond configured).
- Runner: async concurrency with semaphore, timeout, retries, records latency/verdict/evidence/error; RunSummary has severity-weighted risk score 0-100.
- Reports: JSON, Markdown table, SARIF 2.1.0.
- Persistence: SQLite WAL runs/results; baseline compare and regression gate (new high findings / risk score increase fail the gate).
- CLI: redline scan (scenarios, target, outputs), redline list-scenarios, redline history, redline gate, redline version.
- Next phases: FastAPI dashboard, multi-turn agent trace scenarios, LLM-as-judge adapter with calibration, CI annotation Action, ModelGate integration (send gate results as evaluation evidence).

## Honest limits
Rule-based detectors are deterministic but can be gamed by paraphrasing; fake target is for safe CI/demo only; no real harmful prompt corpus is shipped; OpenAI adapter requires an endpoint and model the operator trusts.
