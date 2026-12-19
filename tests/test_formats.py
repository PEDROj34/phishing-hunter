import json
from pathlib import Path

from phishing_hunter import analyze_url
from phishing_hunter.cli import main
from phishing_hunter.models import Report, Severity
from phishing_hunter.report_formats import to_markdown, to_sarif

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def test_sarif_structure():
    report = analyze_url("http://paypa1.com/login")
    sarif = json.loads(json.dumps(to_sarif([report])))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert {r["id"] for r in run["tool"]["driver"]["rules"]} == {f.rule for f in report.findings}
    assert {r["ruleId"] for r in run["results"]} == {f.rule for f in report.findings}
    assert all(r["level"] in {"error", "warning", "note"} for r in run["results"])


def test_sarif_includes_child_findings():
    report = analyze_url("https://www.google.com/url?q=https://paypa1.xyz/login")
    rule_ids = {r["ruleId"] for r in to_sarif([report])["runs"][0]["results"]}
    assert "lookalike-domain" in rule_ids  # comes from the redirect destination


def test_markdown_escapes_tables():
    report = Report(target="x|y", kind="url")
    report.add("r", "Title", "a|b\nc", Severity.HIGH, 30)
    md = to_markdown([report])
    assert "**Verdict:** SUSPICIOUS (30/100)" in md
    assert "a\\|b c" in md


def test_cli_sarif_to_file(tmp_path):
    out = tmp_path / "report.sarif"
    assert main(["email", str(SAMPLES / "phishing_paypal.eml"), "--format", "sarif", "-o", str(out)]) == 2
    assert json.loads(out.read_text(encoding="utf-8"))["version"] == "2.1.0"
