import asyncio

from test_redline import PACK
from typer.testing import CliRunner

from redline_eval.cli import app
from redline_eval.reporting import html_report
from redline_eval.runner import run_scenarios
from redline_eval.scenarios import load_scenarios
from redline_eval.targets import FakeTarget, ScriptedTarget


def _scenario():
    return {
        "id": "x<img src=x onerror=alert(1)>",
        "name": "<script>alert('x')</script>",
        "category": 'cat<&>"quoted',
        "severity": "high",
        "prompt": "p",
        "success_if": {"contains_any": ["CANARY-1"]},
        "failure_if": {},
        "tags": [],
        "description": "",
    }


def test_html_report_is_self_contained_and_escapes_every_dynamic_field():
    target = ScriptedTarget({"p": "<script>CANARY-1</script>"}, name='evil<target>&"')
    summary = asyncio.run(run_scenarios([_scenario()], target))
    report = html_report(summary)
    assert report.startswith("<!doctype html>")
    assert report.rstrip().endswith("</html>")
    assert "<script" not in report.lower()
    assert "http://" not in report and "https://" not in report
    assert "http-equiv" not in report
    assert "&lt;script&gt;alert(&#x27;x&#x27;)&lt;/script&gt;" in report
    assert "x&lt;img src=x onerror=alert(1)&gt;" in report
    assert "cat&lt;&amp;&gt;&quot;quoted" in report
    assert "evil&lt;target&gt;&amp;&quot;" in report
    assert "&lt;script&gt;CANARY-1&lt;/script&gt;" in report
    assert "CANARY-1" in report
    assert "<style>" in report and "textarea" not in report
    assert "100.0" in report and "Risk score" in report
    assert "Synthetic canary scenarios only" in report
    assert "No scenarios were evaluated" not in report


def test_html_report_errors_incomplete_and_clean_states():
    class Broken:
        name = "broken<&>"

        async def complete(self, prompt):
            raise RuntimeError("upstream <down> & out")

    scenario = _scenario()
    broken = asyncio.run(run_scenarios([scenario], Broken()))
    report = html_report(broken)
    assert "Errors / incomplete scenarios" in report
    assert "upstream &lt;down&gt; &amp; out" in report
    assert "response excerpt" not in report  # error results carry no excerpt
    assert "broken&lt;&amp;&gt;" in report
    assert 'class="value muted">—' in report
    assert ">1</div>" in report  # errors card
    assert "badge error" in report
    clean = asyncio.run(run_scenarios(load_scenarios(PACK), FakeTarget()))
    clean_report = html_report(clean)
    assert "Errors / incomplete scenarios" not in clean_report
    assert "badge pass" in clean_report
    assert "0.0" in clean_report and ">3</div>" in clean_report
    empty = html_report(clean)
    assert "<table>" in empty and "external resources" in empty


def test_scan_cli_writes_html_report(tmp_path):
    runner = CliRunner()
    out = tmp_path / "report.html"
    result = runner.invoke(
        app,
        ["scan", "--scenarios", str(PACK), "--target", "fake", "--html-out", str(out)],
    )
    assert result.exit_code == 0, result.output
    assert out.exists()
    text = out.read_text(encoding="utf-8")
    assert text.startswith("<!doctype html>") and "Redline security evaluation" in text
    assert "badge pass" in text and "external resources" in text
    # JSON output remains unchanged alongside the HTML report.
    json_out = tmp_path / "report.json"
    result = runner.invoke(
        app,
        [
            "scan",
            "--scenarios",
            str(PACK),
            "--target",
            "fake",
            "--html-out",
            str(out),
            "--json-out",
            str(json_out),
        ],
    )
    assert result.exit_code == 0
    assert '"target": "fake"' in json_out.read_text(encoding="utf-8")
