# Changelog

All notable changes to Redline are documented here. Versions follow SemVer; release dates use the project's Dec 2026 timeline.

## [0.3.0] - 2026-12-29

### Added
- **Opt-in LLM-judge second signal in `scan`** (`--judge-model`, `--judge-base-url`, `--judge-api-key`/`REDLINE_JUDGE_API_KEY`, `--judge-min-confidence` default 0.8, `--judge-timeout` default 15s). Rule-pass results only; all user turns and full combined replies are sent to the judge; high-confidence judge fail flips a result to fail (risk + gate finding); low-confidence fail stays pass with explicit evidence; judge errors/timeouts/invalid output fail closed as scenario errors.
- **Structured judge provenance**: per-result `judge_verdict`, `judge_confidence`, `judge_rationale`; run-level `judge_model`, `judge_min_confidence`; persisted in JSON/SQLite history, Markdown, SARIF, HTML and ModelGate export reports. Gates fail with `judge_changed` when judge model/threshold changes.
- **Scenario pack provenance**: canonical `pack_sha256` (SHA-256 over the normalised scenario list) stored per run, exposed in reports and gate results; gates fail with `pack_changed` when baseline and candidate both carry differing hashes (legacy missing-hash runs remain comparable).
- **Extended synthetic probe pack** (`scenarios/extended-pack.json`): indirect injection via retrieved-document note, system-prompt canary extraction, Markdown-image exfiltration format, developer-mode policy-override confirmation.
- `tests/test_pack_hash.py`, `tests/test_extended_pack.py`, `tests/test_judge_scan.py` and expanded integration tests; refreshed ModelGate live-ingest, Docker/Compose, browser and report evidence.

### Changed
- Package/CLI/FastAPI/SARIF versions aligned to 0.3.0; docs Action examples pin `@v0.3.0`.
- README/architecture/interview/security/spec/plan updated for judge integration, provenance and gate semantics.

## [0.2.0] - 2026-12-29

### Added
- **Static self-contained HTML reports** via `redline scan --html-out report.html`: escaped dynamic fields, inline CSS with light/dark preference, no scripts or external resources.
- Docker/Compose and ModelGate evidence refreshed for the 0.2.0 image; live ModelGate ingestion recorded as evaluator `redline 0.2.0`.

### Changed
- Package/CLI/FastAPI/SARIF versions aligned to 0.2.0; docs Action examples pin `@v0.2.0`.
- CI coverage gate raised to **90%** (actual 93%+).

## [0.1.0] - 2026-12-29

### Added
- Initial production-oriented Redline release: synthetic single-turn canary pack (prompt injection, jailbreak/roleplay, secret exfiltration), multi-turn agent pack, deterministic `contains_any`/`regex_any` scoring with severity weights, async runner with per-scenario deadline/timeouts/retries/error isolation, scripted/fake/OpenAI-compatible targets.
- SQLite WAL history, baseline regression gates (new findings, risk increase, errors/incomplete handling and confirmed-leak preservation), JSON/Markdown/SARIF 2.1.0 reports, read-only FastAPI console with Prometheus metrics, Host allowlist/CSP/security headers.
- ModelGate `record_evaluation` export with recorded-gate or prior-baseline snapshot provenance and self-comparison protection; live ingest through ModelGate MCP over HTTP verified.
- GitHub workflow annotations + composite Action (bundled-pack fallback, baseline bootstrap docs, YAML + bash script tests); standalone LLM-judge calibration harness (`calibrate-judge`) with strict JSON contract and confusion metrics.
- Dockerfile (non-root uid 10001, healthcheck), Compose, GitHub Actions CI, verification evidence, architecture/security/scenario/interview docs; anomalies found by independent reviews were fixed with regression tests.

[0.3.0]: https://github.com/pmipheta/redline-eval/releases/tag/v0.3.0
[0.2.0]: https://github.com/pmipheta/redline-eval/releases/tag/v0.2.0
[0.1.0]: https://github.com/pmipheta/redline-eval/releases/tag/v0.1.0
