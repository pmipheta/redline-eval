# Security Policy

## Supported versions

Security fixes are provided for the latest released minor version of Redline (currently **0.3.x**). The project is a local/CI evaluation harness; see [docs/security.md](docs/security.md) for the full threat model, trust boundaries and deployment checklist.

## Reporting a vulnerability

Please do **not** open a public issue for a suspected vulnerability. Email **princemiphetattamongkhon@gmail.com** with:

- the affected version/commit,
- a minimal reproduction (scenario, trace or command) using synthetic canary values only — never include real credentials, personal data or harmful payloads,
- expected vs actual behaviour and impact.

You can expect an acknowledgement within a few days. Please allow time for a fix before public disclosure.

## Scope and expectations

In scope: Redline's own code and shipped configuration (runner, scoring, gate, history, reports, dashboard, CLI, Action wrapper, Docker/Compose). Out of scope by design: the target model/endpoint's own safety, the local read-only unauthenticated dashboard when exposed without a proxy, trusted scenario packs with adversarial regexes, and dependency vulnerabilities outside Redline's control (report them upstream and to us if they affect Redline).

Never include real secrets or sensitive model responses in reports, issues or evidence. Redline never asks for and never stores target/judge API keys beyond the process environment; do not share them.
