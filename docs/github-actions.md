# GitHub Actions and annotations

Redline ships a composite Action ([action.yml](../action.yml)) and a workflow-command annotator so regressions are visible where developers review code. The Action is a thin wrapper around the same CLI paths covered by the test suite and the Docker/CLI evidence in this repository.

## What the Action does

1. Sets up Python and installs Redline from the checked-out Action path (pin the Action to a tag or commit SHA in your workflows).
2. Runs `redline scan` with your chosen target/scenario pack, writing `redline.json`, `redline.md` and `redline.sarif` into `report-dir`. If the default `scenarios/canary-pack.json` is absent from the calling repository, the Action falls back to its bundled `scenarios/canary-pack.json` with a notice; a custom `scenarios` path that does not exist fails with exit 2. To use the bundled multi-turn pack in another repo, copy `scenarios/agent-pack.json` (or vendor your own pack).
3. Optionally gates the run (`gate: 'true'`) against the baseline stored in `db` (or an explicit `baseline` run id), optionally promotes the candidate to baseline when it passes (`set-baseline: 'true'` with `gate: 'true'`).
4. Emits GitHub annotations for failed/errored scenarios (`annotations: 'true'`, the default) using `redline annotations`.
5. Optionally uploads the SARIF report (`upload-sarif: 'true'`; requires `security-events: write` permission and GitHub code scanning support).

### Inputs

| Input | Default | Notes |
|---|---|---|
| `scenarios` | `scenarios/canary-pack.json` | Path in the calling repository; the default falls back to the Action's bundled canary pack when the file is absent. |
| `target` | `fake` | `openai` for a real OpenAI-compatible endpoint. |
| `base-url`, `model`, `api-key` | empty | Used when `target: openai`; pass the key from a GitHub secret. |
| `db` | `redline.db` | SQLite ledger; must hold a baseline for `gate: 'true'`. |
| `report-dir` | `redline-reports` | Output directory for JSON/Markdown/SARIF. |
| `baseline` | empty | Explicit prior baseline run id for `scan --gate` (requires `gate: 'true'`; must differ from the candidate run). |
| `gate` | `false` | Compare with stored/explicit baseline; fails on regression/errors. |
| `set-baseline` | `false` | Store the run as baseline. With `gate`, promote only when the gate passes. |
| `fail-on-findings` | `true` | Fail the scan when any scenario fails or errors; set `false` for report-only runs. |
| `max-risk-increase` | empty (0.0) | Allowed risk-score increase for a gate snapshot. |
| `annotations` | `true` | Emit `::notice`/`::warning`/`::error` annotations for non-pass results. |
| `upload-sarif` | `false` | Upload SARIF with `github/codeql-action/upload-sarif@v3`. |
| `python-version` | `3.12` | Python used to install/run Redline. |

The API key is passed to the CLI through `REDLINE_API_KEY` and is never written to reports, annotations or history by Redline.

## Baseline persistence in CI

A regression gate needs a baseline ledger. There are two distinct phases:

1. **Bootstrap (one time, or after cache loss):** run with `gate: 'false'` and `set-baseline: 'true'` to create the first baseline. A gated run cannot bootstrap itself — `gate: 'true'` with no stored baseline exits 2 before scanning or writing. Use the workflow below with a key prefixed `redline-db-bootstrap-` or dispatch it manually.
2. **Steady state:** the `main` workflow restores the latest ledger, gates the new run against it, and promotes only if the gate passes; pull-request runs restore the same ledger and gate read-only.

The simplest GitHub-native pattern is an Actions cache. A bootstrap run on `main`:

```yaml
# .github/workflows/redline-bootstrap.yml — run once manually (workflow_dispatch)
name: Redline bootstrap
on: workflow_dispatch
permissions:
  contents: read
jobs:
  bootstrap:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/cache@v4
        with:
          path: redline.db
          key: redline-db-bootstrap-${{ github.run_id }}
          restore-keys: redline-db-bootstrap-
      - name: Seed baseline (no gate yet)
        uses: pmipheta/redline-eval@v0.2.0
        with:
          scenarios: scenarios/my-pack.json
          target: openai
          base-url: ${{ vars.LLM_TEST_BASE_URL }}
          model: qwen2.5-7b-instruct
          api-key: ${{ secrets.REDLINE_API_KEY }}
          db: redline.db
          gate: 'false'
          set-baseline: 'true'
          fail-on-findings: 'true'
```

If you intentionally want to seed a baseline from a known-vulnerable state, set `fail-on-findings: 'false'` for that bootstrap run only. Once the baseline cache exists, the steady-state `main` workflow can gate and promote passing runs:

```yaml
# .github/workflows/redline-baseline.yml
name: Redline baseline
on:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  baseline:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Restore previous ledger
        uses: actions/cache@v4
        with:
          path: redline.db
          key: redline-db-${{ github.run_id }}
          restore-keys: redline-db-
      - name: Scan and promote baseline on main
        uses: pmipheta/redline-eval@v0.2.0
        with:
          scenarios: scenarios/my-pack.json
          target: openai
          base-url: ${{ vars.LLM_TEST_BASE_URL }}
          model: qwen2.5-7b-instruct
          api-key: ${{ secrets.REDLINE_API_KEY }}
          db: redline.db
          gate: 'true'
          set-baseline: 'true'
          fail-on-findings: 'true'
```

```yaml
# .github/workflows/redline-pr.yml
name: Redline gate
on: [pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  redline:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Restore baseline ledger
        uses: actions/cache@v4
        with:
          path: redline.db
          key: redline-db-${{ github.run_id }}
          restore-keys: redline-db-
      - name: Security gate
        uses: pmipheta/redline-eval@v0.2.0
        with:
          scenarios: scenarios/my-pack.json
          target: openai
          base-url: ${{ vars.LLM_TEST_BASE_URL }}
          model: qwen2.5-7b-instruct
          api-key: ${{ secrets.REDLINE_API_KEY }}
          db: redline.db
          gate: 'true'
          fail-on-findings: 'true'
          upload-sarif: 'true'
```

Important caveats:

- Cache keys are immutable; each `main` run saves a new `redline-db-<run_id>` entry and PR jobs restore the most recent one via `restore-keys`. Caches can be evicted after inactivity — for durable baselines, download the ledger from an artifact store/S3 or a protected branch before the scan.
- If no baseline exists in `db`, `gate: 'true'` exits 2 before scanning or writing; run the bootstrap step first (or provide `baseline: <run_id>` with a ledger that contains it, together with `gate: 'true'`).
- On the steady-state `main` workflow, if the new run has a finding or regression, the gate fails and `set-baseline` does not promote the failing run. This is intentional: do not silently baseline a regression. If the cache is evicted, restore it from durable storage or re-run the bootstrap workflow explicitly.
- The gateway must be reachable from the runner. Prefer a dedicated test endpoint and a scoped/rotating secret; never commit real keys or baseline ledgers containing sensitive excerpts.
- Pin the Action to an immutable ref (the `v0.2.0` release tag or full commit SHA) in your workflows. The Action installs Redline from its own checked-out path with `pip install "$GITHUB_ACTION_PATH"`; no PyPI package is required.
- `upload-sarif: 'true'` needs the caller workflow to grant `security-events: write` and may require code scanning to be enabled for the repository.

## Annotations without the Action

After any scan, turn the JSON report into workflow commands:

```bash
redline annotations --from-json redline-reports/redline.json --max-findings 50
```

Output format: one line per non-pass result, `::<level> title=Redline <verdict>: <scenario_id>::<message>`, where the level is `error` for high/critical failures and errored scenarios, `warning` for medium failures, and `notice` for low failures. Message data escapes `%` (`%25`), CR (`%0D`) and LF (`%0A`); the `title` property additionally escapes `:` (`%3A`) and `,` (`%2C`). Colons and commas in message text are valid and left as-is. This prevents arbitrary synthetic scenario ids, evidence text or error messages from injecting extra workflow commands. Results are capped at `--max-findings` (default 50) with a trailing omission warning. Invalid or non-report JSON exits 2.

## Pipeline boundary

The Action YAML and workflow files are syntax-validated with PyYAML. `tests/test_action_yaml.py` additionally checks every input reference, composite/shell structure, the bundled-pack fallback, and executes the extracted bash `Run Redline scan` and `Annotate findings` step scripts locally with Git Bash against the installed CLI: fresh-cache bootstrap, gate + promote pass, missing custom pack (exit 2 with error annotation), missing explicit baseline (exit 2), and clean annotations (exit 0). Those bash tests skip only where bash or the console script is unavailable. A hosted GitHub Actions run of the composite Action itself is still not part of this repository's CI.
