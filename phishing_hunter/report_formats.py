"""Report exporters: SARIF 2.1.0 (GitHub Code Scanning, SIEMs) and Markdown (tickets, wikis)."""

from __future__ import annotations

import unicodedata
from collections.abc import Iterator

from . import __version__
from .models import Finding, Report, Severity

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_SARIF_LEVEL = {
    Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning",
    Severity.LOW: "note", Severity.INFO: "note",
}


def safe_text(text: str) -> str:
    """Make attacker-controlled text safe to print in a terminal or a document.

    Control and format characters (ANSI escapes, bidi overrides like U+202E, zero-width
    chars) are replaced by a visible escape such as '\\x1b' or '\\u202e'.
    """
    out = []
    for ch in text:
        if unicodedata.category(ch) in ("Cc", "Cf"):
            out.append(f"\\x{ord(ch):02x}" if ord(ch) < 256 else f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    return "".join(out)


def _walk(report: Report) -> Iterator[tuple[Report, Finding]]:
    """Yield (report, finding) for a report and all its children (links, redirects)."""
    for finding in report.findings:
        yield report, finding
    for child in report.children:
        yield from _walk(child)


def to_sarif(reports: list[Report]) -> dict:
    rules: dict[str, dict] = {}
    results = []
    for top in reports:
        for report, finding in _walk(top):
            rules.setdefault(finding.rule, {
                "id": finding.rule,
                "name": finding.rule,
                "shortDescription": {"text": finding.title},
                "defaultConfiguration": {"level": _SARIF_LEVEL[finding.severity]},
            })
            results.append({
                "ruleId": finding.rule,
                "level": _SARIF_LEVEL[finding.severity],
                "message": {"text": f"{finding.title}: {finding.detail}"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": report.target}}}],
                "properties": {
                    "severity": finding.severity.value,
                    "points": finding.score,
                    "reportScore": report.score,
                    "reportVerdict": report.verdict.value,
                    "topLevelTarget": top.target,
                },
            })
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "phishing-hunter",
                "version": __version__,
                "informationUri": "https://github.com/PEDROj34/phishing-hunter",
                "rules": list(rules.values()),
            }},
            "results": results,
        }],
    }


def _md_cell(text: str) -> str:
    text = " ".join(text.split())  # newlines/tabs would break the table row
    return safe_text(text).replace("\\", "\\\\").replace("|", "\\|").replace("`", "'")


def _md_report(report: Report, level: int) -> list[str]:
    lines = [
        f"{'#' * level} {report.kind.upper()} `{_md_cell(report.target)}`",
        "",
        f"**Verdict:** {report.verdict.value.upper()} ({report.score}/100)",
        "",
    ]
    if report.findings:
        lines += ["| Severity | Points | Rule | Detail |", "|---|---|---|---|"]
        for f in sorted(report.findings, key=lambda f: -f.score):
            lines.append(f"| {f.severity.value} | +{f.score} | `{f.rule}` | "
                         f"**{_md_cell(f.title)}**: {_md_cell(f.detail)} |")
        lines.append("")
    flagged = [c for c in report.children if c.verdict.value != "safe"]
    if report.children:
        lines += [f"Links analysed: {len(report.children)} ({len(flagged)} flagged)", ""]
    for child in flagged:
        lines += _md_report(child, min(level + 1, 6))
    return lines


def to_markdown(reports: list[Report]) -> str:
    lines = ["# Phishing Hunter report", ""]
    for report in reports:
        lines += _md_report(report, 2)
    return "\n".join(lines).rstrip() + "\n"
