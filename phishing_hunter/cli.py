"""Command-line interface.

Exit codes make it usable in scripts / pipelines:
    0 = safe, 1 = suspicious, 2 = phishing, 3 = usage / input error
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import sys
from pathlib import Path
from typing import TextIO

from . import __version__
from .email_analyzer import analyze_email
from .iocs import defang_iocs, extract_iocs
from .models import Report, Severity, Verdict
from .report_formats import safe_text, to_markdown, to_sarif
from .url_analyzer import analyze_url

EXIT_CODES = {Verdict.SAFE: 0, Verdict.SUSPICIOUS: 1, Verdict.PHISHING: 2}
EXIT_ERROR = 3

_COLORS = {
    Verdict.SAFE: "\033[32m", Verdict.SUSPICIOUS: "\033[33m", Verdict.PHISHING: "\033[31m",
    Severity.CRITICAL: "\033[1;31m", Severity.HIGH: "\033[31m", Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m", Severity.INFO: "\033[90m",
}
_RESET, _BOLD = "\033[0m", "\033[1m"


def _use_color(stream: TextIO) -> bool:
    return stream.isatty() and "NO_COLOR" not in os.environ


def _c(text: str, key: Severity | Verdict, color: bool) -> str:
    return f"{_COLORS[key]}{text}{_RESET}" if color else text


def _bar(score: int, width: int = 30) -> str:
    filled = round(score / 100 * width)
    return "█" * filled + "░" * (width - filled)


def render(report: Report, color: bool, indent: str = "") -> str:
    """Human-readable report. Every attacker-controlled string goes through safe_text,
    so a URL or filename can't inject ANSI escapes or bidi overrides into the terminal."""
    v = report.verdict
    lines = [
        f"{indent}{_BOLD if color else ''}{report.kind.upper()}{_RESET if color else ''}  {safe_text(report.target)}",
        f"{indent}Score  {_c(_bar(report.score), v, color)} {report.score}/100  → {_c(v.value.upper(), v, color)}",
    ]
    for f in sorted(report.findings, key=lambda f: -f.score):
        tag = _c(f"[{f.severity.value.upper():8}]", f.severity, color)
        lines.append(f"{indent}  {tag} +{f.score:<3} {safe_text(f.title)}")
        lines.append(f"{indent}               {safe_text(f.detail)}")
    if report.children:
        flagged = [c for c in report.children if c.verdict is not Verdict.SAFE]
        lines.append(f"{indent}  Links analysed: {len(report.children)} ({len(flagged)} flagged)")
        for child in flagged:
            lines.append("")
            lines.append(render(child, color, indent + "    "))
    return "\n".join(lines)


def _format_reports(reports: list[Report], fmt: str, color: bool) -> str:
    if fmt == "json":
        # ensure_ascii escapes control/bidi characters as \uXXXX, so the output is always inert.
        payload = [r.to_dict() for r in reports]
        return json.dumps(payload[0] if len(payload) == 1 else payload, indent=2, ensure_ascii=True)
    if fmt == "sarif":
        return json.dumps(to_sarif(reports), indent=2, ensure_ascii=True)
    if fmt == "md":
        return to_markdown(reports)
    return "\n\n".join(render(r, color) for r in reports)


def _write(text: str, output: str | None) -> bool:
    if output:
        try:
            Path(output).write_text(text if text.endswith("\n") else text + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"error: {safe_text(str(exc))}", file=sys.stderr)
            return False
    else:
        print(text)
    return True


def _iocs_csv(iocs: dict) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["type", "value"])
    for kind, singular in (("urls", "url"), ("domains", "domain"), ("ips", "ip"), ("emails", "email")):
        for value in iocs[kind]:
            writer.writerow([singular, safe_text(value)])
    for att in iocs["attachments"]:
        writer.writerow(["attachment", safe_text(att["filename"])])
        for algo in ("md5", "sha1", "sha256"):
            writer.writerow([algo, att[algo]])
    return buffer.getvalue().rstrip("\n")


def _read_input(path: str) -> bytes | None:
    try:
        return sys.stdin.buffer.read() if path == "-" else Path(path).read_bytes()
    except OSError as exc:
        print(f"error: {safe_text(str(exc))}", file=sys.stderr)
        return None


def _add_output_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--format", choices=["text", "json", "sarif", "md"], default="text",
                        help="output format (default: text)")
    parser.add_argument("--json", action="store_const", const="json", dest="format",
                        help="shortcut for --format json")
    parser.add_argument("-o", "--output", metavar="FILE", help="write the report to FILE instead of stdout")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="phishing-hunter",
        description="Offline, explainable phishing detection for URLs and emails.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_url = sub.add_parser("url", help="analyse one or more URLs")
    p_url.add_argument("urls", nargs="+", help="URL(s) to analyse ('-' reads one per line from stdin)")
    _add_output_args(p_url)

    p_mail = sub.add_parser("email", help="analyse a raw .eml file")
    p_mail.add_argument("file", help="path to .eml file ('-' for stdin)")
    _add_output_args(p_mail)

    p_iocs = sub.add_parser("iocs", help="extract indicators of compromise from a .eml file")
    p_iocs.add_argument("file", help="path to .eml file ('-' for stdin)")
    p_iocs.add_argument("--format", choices=["json", "csv"], default="json")
    p_iocs.add_argument("--defang", action="store_true", help="defang URLs/domains/IPs (hxxp, [.])")
    p_iocs.add_argument("-o", "--output", metavar="FILE")

    p_srv = sub.add_parser("serve", help="run the REST API (requires the 'api' extra)")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8000)

    args = parser.parse_args(argv)
    color = args.command in ("url", "email") and not args.output and _use_color(sys.stdout)

    if args.command == "url":
        urls = args.urls
        if urls == ["-"]:
            urls = [line.strip() for line in sys.stdin if line.strip()]
        reports = [analyze_url(u) for u in urls]
        if not _write(_format_reports(reports, args.format, color), args.output):
            return EXIT_ERROR
        return max(EXIT_CODES[r.verdict] for r in reports)

    if args.command == "email":
        raw = _read_input(args.file)
        if raw is None:
            return EXIT_ERROR
        report = analyze_email(raw, name=args.file)
        if not _write(_format_reports([report], args.format, color), args.output):
            return EXIT_ERROR
        return EXIT_CODES[report.verdict]

    if args.command == "iocs":
        raw = _read_input(args.file)
        if raw is None:
            return EXIT_ERROR
        iocs = extract_iocs(raw)
        if args.defang:
            iocs = defang_iocs(iocs)
        text = _iocs_csv(iocs) if args.format == "csv" else json.dumps(iocs, indent=2, ensure_ascii=True)
        return 0 if _write(text, args.output) else EXIT_ERROR

    if args.command == "serve":
        try:
            import uvicorn
        except ImportError:
            print("error: install the API extra first:  pip install 'phishing-hunter[api]'", file=sys.stderr)
            return EXIT_ERROR
        uvicorn.run("phishing_hunter.api:app", host=args.host, port=args.port)
        return 0

    return EXIT_ERROR  # pragma: no cover


if __name__ == "__main__":
    sys.exit(main())
