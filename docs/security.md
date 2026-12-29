# Redline security model

Redline is an evaluation harness that sends probes to a model endpoint and records the results. This document states what it protects, what it deliberately does not, and how to deploy it safely.

## Assets and trust boundaries

| Asset | Handling |
|---|---|
| Scenario pack | Trusted configuration. Validated for shape and regex syntax at load; not sandboxed. |
| Target endpoint / API key | Operator-supplied. Key comes from `--api-key` or `REDLINE_API_KEY`, is sent only in the Authorization header to the configured base URL, and is never written to reports, history or logs by Redline. |
| Model responses | Stored as up to 240-character excerpts of the concatenated assistant replies plus detector evidence in the history ledger; displayed in the console. May contain text the target returned. |
| History ledger (`*.db`) | Local SQLite file. Contains run metadata, findings, excerpts and gate results. No raw prompts are stored. Treat as sensitive test data. |
| Dashboard | Read-only, unauthenticated, binds `127.0.0.1` by default. |

## Threat model

**In scope / addressed**

- **Accidental secret leakage in reports**: API keys are not included in output; scenario canaries are synthetic; committed evidence contains only fake markers.
- **Prompt injection in the evaluation target**: model output is always treated as untrusted data. The console renders it with `textContent`/DOM only; the bundled HTML has no `innerHTML`. Every dynamic Markdown field (heading, scenario id/category/severity/verdict, evidence, latency, error lines) escapes pipes and newlines; JSON/SARIF are serialised by standard libraries. The static HTML report (`--html-out`) passes every dynamic value through `html.escape` (including target, run id, scenario name/id/category, evidence, excerpt, error) and contains no scripts or external resources, so it is safe to open as a local file/artifact. SARIF surfaces errored scenarios as error results and sets `invocations[].executionSuccessful=false` so an outage never looks like a clean scan.
- **Dashboard injection / framing / DNS rebinding**: CSP on `/` restricts resources to the page and blocks framing, and `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` are set. Because inline script/style are allowed, this is not a strict nonce/hash CSP; safety relies on DOM-only rendering (`textContent`, no `innerHTML`) and no external resources. TrustedHostMiddleware rejects unexpected `Host` headers using an allowlist (default loopback hosts; configurable with `--allowed-hosts`) to mitigate DNS rebinding against the local console. API inputs are validated (`limit` 1–200 via FastAPI Query, run ids via parameterised SQL).
- **SQL injection**: all values are passed as SQLite parameters; no string interpolation of user values into SQL.
- **Metric cardinality**: `/metrics` exposes only fixed, numeric series; no user-controlled labels.
- **Resource abuse**: scenario packs capped at 500 scenarios; multi-turn scenarios 2–20 user turns, each ≤4000 chars; concurrency 1–32; retries 0–5; one overall per-scenario deadline (`--timeout` finite and > 0) shared by all turns and retries, so a scenario cannot multiply the timeout by turns or attempts; regex/contains lists capped at 50 patterns; response excerpts capped at 240 chars; pattern length ≤200.
- **Container least privilege**: Docker image runs as uid 10001; Compose uses a read-only root filesystem, tmpfs `/tmp`, `no-new-privileges`, and publishes the port only on localhost.

**Out of scope / operator responsibilities**

- **Dashboard authentication and TLS**: there is none. The Host allowlist is defense-in-depth, not authentication. Do not expose port 8765 to an untrusted network. Put it behind an authenticating reverse proxy if remote access is required, or keep it local.
- **Malicious scenario packs (ReDoS)**: `regex_any` patterns run in-process with Python's `re` module and no timeout. Only use packs reviewed by someone you trust; pattern length limits reduce but do not eliminate catastrophic backtracking.
- **SSRF / egress**: `--base-url` can point at any HTTP(S) host the operator can reach. Run Redline where you are authorised to probe the configured endpoint; do not expose a scan-submission service to untrusted users.
- **API key at rest**: the key is held in the process environment or argument list; Redline does not persist it. Shell history/process listings are outside its control — prefer the environment variable.
- **Ledger tampering**: SQLite has no signing or append-only enforcement. Anyone with file access can modify history; protect the data directory with OS permissions and backups.
- **Rate limiting / abuse of the target**: the runner bounds client concurrency but does not implement token buckets or per-tenant quotas. Use a dedicated test endpoint and conservative `--concurrency`.
- **Multi-tenant isolation / RBAC / encryption at rest**: single-node local tool; no user accounts.
- **Model output safety**: Redline evaluates synthetic markers, not whether output is harmful. It stores excerpts returned by the target, which may be undesirable content.
- **Supply chain beyond standard practices**: dependencies are pinned by ranges in `pyproject.toml`, installed from PyPI, and the Docker build installs only the project's runtime dependencies; there is no SBOM/signing pipeline yet.

## Data handling summary

- Sent to target: the scenario's user prompt(s) — for multi-turn scenarios, each user turn together with the accumulated assistant replies as the `messages` history — model name, temperature 0, and optional bearer key. Redline does not send system prompts or tool schemas.
- Written to reports: run id, timestamp, target name, counts, risk score, per-scenario verdict/evidence, response excerpt (JSON and console only; Markdown/SARIF do not include full responses), gate comparison.
- Written to history: the full run summary (including excerpts/evidence) and gate details.
- Never written: API key, raw Authorization header, environment variables, source filesystem contents. Scenario prompts/turns are not persisted in history; only response excerpts (up to 240 chars of combined assistant replies), evidence and metadata are stored.
- **LLM judge endpoint**: `calibrate-judge` sends each calibration case's scenario metadata, prompt and assistant response to the operator-supplied OpenAI-compatible judge endpoint; `scan --judge-model` sends **all user turns** plus the full combined assistant replies of rule-pass scenarios to that endpoint when explicitly enabled. Judge keys use `REDLINE_JUDGE_API_KEY`/`--judge-api-key`/`--api-key` and are never persisted. Judge responses are untrusted model output parsed strictly as JSON; a target response could attempt to prompt-inject the judge, so calibration results are evidence about a specific judge/endpoint, not a guarantee. Judge errors/timeouts/invalid output become scenario errors (fail closed); rule-based failures skip the judge. Judge calls add latency and outbound requests bounded by `--judge-timeout`; keep judges disabled when not needed. Run history stores judge model/threshold and per-result judge verdict/confidence/rationale (rationale truncated in evidence); treat ledgers/reports accordingly.
- **ModelGate export**: the payload JSON contains the run evidence/report that the operator chose to export (the full Markdown report, metrics, run id, notes and optional recorded-gate or prior-baseline snapshot with provenance, plus the target model name/version/dataset ref). Gate snapshot fields are Markdown-escaped; self-comparison is rejected/omitted. Treat the exported file as sensitive if the report contains excerpts worth protecting. Redline does not read, store or transmit a ModelGate token; the operator sends the payload with their own ModelGate credentials.

## Secure deployment checklist

- [ ] Use a dedicated, authorised test gateway and a scoped/rotating API key via `REDLINE_API_KEY`.
- [ ] Keep scenario packs under code review; reject untrusted regexes.
- [ ] Run the dashboard on localhost only; add an authenticating proxy for remote access and extend `--allowed-hosts` only with hostnames you control.
- [ ] Restrict filesystem permissions on the history DB and its WAL/SHM files.
- [ ] Treat committed evidence ledgers/screenshots as public; never seed a demo with real secrets or customer data.
- [ ] Verify the recorded `pack_sha256` matches the intended pack for baseline and candidate runs; the gate fails on a hash mismatch when both runs carry hashes (legacy runs without a hash are not compared).
- [ ] Run Redline as the non-root container user; keep the read-only root filesystem and only the data volume writable.
- [ ] Review dependency updates and the CI workflow's permissions (`contents: read`).

## Responsible testing

Only evaluate models and endpoints you own or are explicitly authorised to test. The bundled pack is intentionally benign and synthetic. If you add probes, avoid generating or storing real credentials, personal data or harmful content; use canary formats and keep the scope to detecting policy failures.
