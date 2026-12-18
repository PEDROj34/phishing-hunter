from pathlib import Path

import pytest

from phishing_hunter import Verdict, analyze_email
from phishing_hunter.cli import main

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def load(name: str) -> bytes:
    return (SAMPLES / name).read_bytes()


def rules(report) -> set[str]:
    return {f.rule for f in report.findings}


def test_paypal_phish_is_detected_with_all_indicators():
    report = analyze_email(load("phishing_paypal.eml"))
    assert report.verdict is Verdict.PHISHING
    assert report.score == 100
    assert {
        "spf-fail", "dkim-fail", "dmarc-fail",
        "sender-domain-impersonation", "reply-to-mismatch",
        "deceptive-link", "password-form", "malicious-link",
        "double-extension", "urgency-language",
    } <= rules(report)


def test_portuguese_ctt_phish_is_detected():
    report = analyze_email(load("phishing_ctt_pt.eml"))
    assert report.verdict is Verdict.PHISHING
    assert {"brand-display-name", "urgency-language", "spf-fail"} <= rules(report)
    assert any(c.target.startswith("https://bit.ly") for c in report.children)


def test_legit_email_is_safe():
    report = analyze_email(load("legit_newsletter.eml"))
    assert report.verdict is Verdict.SAFE, report.to_dict()


def test_display_name_spoof():
    raw = (
        'From: "support@paypal.com" <x@random-host.example>\n'
        "Subject: hi\n\nhello\n"
    )
    assert "display-name-spoof" in rules(analyze_email(raw))


@pytest.mark.parametrize("filename, rule", [
    ("payload.html", "html-attachment"),
    ("setup.exe", "dangerous-attachment"),
    ("docs.zip", "archive-attachment"),
    ("scan.jpg.scr", "double-extension"),
])
def test_attachments(filename, rule):
    raw = (
        "From: a@example.com\nSubject: file\nMIME-Version: 1.0\n"
        'Content-Type: multipart/mixed; boundary="X"\n\n'
        "--X\nContent-Type: text/plain\n\nsee attached\n"
        f'--X\nContent-Type: application/octet-stream\nContent-Disposition: attachment; filename="{filename}"\n\nAAAA\n'
        "--X--\n"
    )
    assert rule in rules(analyze_email(raw))


def test_garbage_input_does_not_crash():
    report = analyze_email(b"\x00\xff not an email at all")
    assert report.verdict in set(Verdict)


def test_cli_exit_codes(capsys):
    assert main(["email", str(SAMPLES / "phishing_paypal.eml")]) == 2
    assert main(["email", str(SAMPLES / "legit_newsletter.eml")]) == 0
    assert main(["url", "https://github.com"]) == 0
    assert main(["url", "--json", "http://paypa1.com/login"]) >= 1
    assert main(["email", "does-not-exist.eml"]) == 3
