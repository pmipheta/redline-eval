# Redline — LLM & Agent Security Evaluation Lab

Redline is a reproducible evaluation harness for LLM and agent security: it runs **synthetic canary scenarios** (prompt injection, jailbreak/roleplay, goal hijacking) against a target, applies deterministic detectors, scores risk by severity, and emits JSON/Markdown/SARIF reports with regression gates.

It complements an LLM inference gateway (serving), ModelGate MCP (artifact governance) and data-analyst/fraud projects by producing the **security/eval evidence** for them.

## Quickstart (starter)
```bash
python -m venv .venv
# activate, then:
pip install -e ".[dev]"
redline list-scenarios --scenarios scenarios/canary-pack.json
redline scan --scenarios scenarios/canary-pack.json --target fake --json-out report.json --markdown-out report.md --sarif-out report.sarif
pytest -q
```

## Design and plan
- [Design](docs/superpowers/specs/2026-12-29-redline-design.md)
- [Plan](docs/superpowers/plans/2026-12-29-redline.md)

## License
MIT
