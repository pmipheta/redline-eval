import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
ACTION_PATH = ROOT / "action.yml"
ACTION_TEXT = ACTION_PATH.read_text(encoding="utf-8")
ACTION = yaml.safe_load(ACTION_TEXT)


def _step(name):
    for step in ACTION["runs"]["steps"]:
        if step.get("name") == name:
            return step
    raise AssertionError(f"step not found: {name}")


def test_action_yaml_structure_inputs_and_shell_steps():
    assert ACTION["runs"]["using"] == "composite"
    inputs = set(ACTION["inputs"])
    # All 15 documented inputs exist and every referenced input is declared.
    expected = {
        "scenarios",
        "target",
        "base-url",
        "model",
        "api-key",
        "db",
        "report-dir",
        "baseline",
        "gate",
        "set-baseline",
        "fail-on-findings",
        "max-risk-increase",
        "annotations",
        "upload-sarif",
        "python-version",
    }
    assert inputs == expected
    referenced = set(re.findall(r"\$\{\{\s*inputs\.([A-Za-z0-9_-]+)", ACTION_TEXT))
    assert referenced <= inputs, referenced - inputs
    for step in ACTION["runs"]["steps"]:
        if "run" in step:
            assert step["shell"] == "bash", step.get("name")
    scan = _step("Run Redline scan")
    env = set(scan["env"])
    needed = {
        "REDLINE_SCENARIOS",
        "REDLINE_TARGET",
        "REDLINE_BASE_URL",
        "REDLINE_MODEL",
        "REDLINE_API_KEY",
        "REDLINE_DB",
        "REDLINE_REPORT_DIR",
        "REDLINE_BASELINE",
        "REDLINE_GATE",
        "REDLINE_SET_BASELINE",
        "REDLINE_FAIL_ON_FINDINGS",
        "REDLINE_MAX_RISK_INCREASE",
    }
    assert needed <= env
    assert "set -uo pipefail" in scan["run"]
    assert "GITHUB_ACTION_PATH/scenarios/canary-pack.json" in scan["run"]
    annotate = _step("Annotate findings")
    assert "always()" in annotate["if"] and "annotations" in annotate["if"]
    assert "redline annotations --from-json" in annotate["run"]
    upload = _step("Upload SARIF")
    assert "always()" in upload["if"] and upload["uses"].startswith(
        "github/codeql-action/upload-sarif@"
    )
    # Grouped/action-pinned docs mention both gates.
    docs = (ROOT / "docs" / "github-actions.md").read_text(encoding="utf-8")
    assert "redline-bootstrap.yml" in docs and "gate: 'false'" in docs
    assert "security-events: write" in docs


def _find_bash():
    found = shutil.which("bash")
    if found:
        return found
    for candidate in (
        r"C:\Program Files\Git\bin\bash.exe",
        r"C:\Program Files\Git\usr\bin\bash.exe",
    ):
        if Path(candidate).exists():
            return candidate
    return None


def _find_redline():
    found = shutil.which("redline")
    if found:
        return found
    for name in ("redline.exe", "redline"):
        candidate = Path(sys.executable).parent / name
        if candidate.exists():
            return str(candidate)
    return None


def _run_scan_step(tmp_path, **overrides):
    bash = _find_bash()
    redline = _find_redline()
    if not bash or not redline:
        pytest.skip("bash and an installed redline console script are required")
    step = _step("Run Redline scan")
    env = os.environ.copy()
    env["PATH"] = str(Path(redline).parent) + os.pathsep + env.get("PATH", "")
    env["GITHUB_ACTION_PATH"] = ROOT.as_posix()
    defaults = {
        "REDLINE_SCENARIOS": "scenarios/canary-pack.json",
        "REDLINE_TARGET": "fake",
        "REDLINE_BASE_URL": "",
        "REDLINE_MODEL": "",
        "REDLINE_API_KEY": "",
        "REDLINE_DB": "redline.db",
        "REDLINE_REPORT_DIR": "redline-reports",
        "REDLINE_BASELINE": "",
        "REDLINE_GATE": "false",
        "REDLINE_SET_BASELINE": "false",
        "REDLINE_FAIL_ON_FINDINGS": "true",
        "REDLINE_MAX_RISK_INCREASE": "",
    }
    defaults.update(overrides)
    env.update(defaults)
    script = step["run"].replace("$GITHUB_ACTION_PATH", ROOT.as_posix())
    result = subprocess.run(
        [bash, "-c", script],
        cwd=str(tmp_path),
        env=env,
        text=True,
        capture_output=True,
        timeout=120,
    )
    return result, Path(redline)


def test_action_scan_script_bundled_fallback_and_gate_flow(tmp_path):
    result, _ = _run_scan_step(tmp_path, REDLINE_SET_BASELINE="true")
    assert result.returncode == 0, result.stdout + result.stderr
    assert (
        "::notice title=Redline::Using the Action's bundled scenarios/canary-pack.json"
        in result.stdout
    )
    reports = tmp_path / "redline-reports"
    assert (reports / "redline.json").exists()
    assert (reports / "redline.md").exists() and (reports / "redline.sarif").exists()
    assert (tmp_path / "redline.db").exists()
    report = json.loads((reports / "redline.json").read_text(encoding="utf-8"))
    assert report["target"] == "fake" and report["total"] == 3 and report["passed"] == 3

    # Second Action scan gates against the prior baseline and promotes when clean.
    gated, _ = _run_scan_step(
        tmp_path, REDLINE_GATE="true", REDLINE_SET_BASELINE="true", REDLINE_REPORT_DIR="gated"
    )
    assert gated.returncode == 0, gated.stdout + gated.stderr
    assert "gate=pass" in gated.stdout and "baseline=run_" in gated.stdout
    assert "Using the Action's bundled" in gated.stdout

    missing, _ = _run_scan_step(tmp_path, REDLINE_SCENARIOS="custom/missing.json")
    assert missing.returncode == 2
    assert "::error title=Redline::Scenario pack not found: custom/missing.json" in missing.stdout

    failed_gate, _ = _run_scan_step(
        tmp_path, REDLINE_GATE="true", REDLINE_BASELINE="run_missing", REDLINE_REPORT_DIR="bad"
    )
    assert failed_gate.returncode == 2
    assert "baseline run 'run_missing' not found" in (failed_gate.stdout + failed_gate.stderr)


def test_action_annotations_script_on_clean_report(tmp_path):
    bash = _find_bash()
    redline = _find_redline()
    if not bash or not redline:
        pytest.skip("bash and an installed redline console script are required")
    scan, _ = _run_scan_step(tmp_path, REDLINE_REPORT_DIR="reports")
    assert scan.returncode == 0, scan.stdout + scan.stderr
    env = os.environ.copy()
    env["PATH"] = str(Path(redline).parent) + os.pathsep + env.get("PATH", "")
    env["REDLINE_REPORT_DIR"] = "reports"
    result = subprocess.run(
        [bash, "-c", _step("Annotate findings")["run"]],
        cwd=str(tmp_path),
        env=env,
        text=True,
        capture_output=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.strip() == ""


def test_action_readme_docs_reference_action_and_bootstrap():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "action.yml" in readme and "docs/github-actions.md" in readme
    assert (ROOT / "docs" / "github-actions.md").exists()
