import time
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


# --------------------------------------------------------------------------- #
# Swarm review: evasions, false positives, attachments, header forensics
# --------------------------------------------------------------------------- #


AUTH_OK = "Authentication-Results: mx; spf=pass; dkim=pass; dmarc=pass\n"


def html_email(body: str, extra_headers: str = "") -> str:
    return (
        f"From: Someone <a@example.com>\n{extra_headers}Subject: hi\n"
        f"MIME-Version: 1.0\nContent-Type: text/html; charset=utf-8\n\n{body}\n"
    )


def test_unclosed_anchor_is_still_analysed():
    report = analyze_email(html_email('<p>Hi</p><a href="http://paypa1-login.xyz/verify">https://www.paypal.com/'))
    assert "deceptive-link" in rules(report)
    assert len(report.children) == 1


def test_nested_anchors_are_both_analysed():
    report = analyze_email(html_email('<a href="https://github.com/a">x<a href="https://github.com/b">y</a>'))
    assert {c.target for c in report.children} == {"https://github.com/a", "https://github.com/b"}


def test_padding_with_benign_links_does_not_hide_phishing():
    padding = "".join(f'<a href="https://github.com/p{i}">x</a>' for i in range(25))
    report = analyze_email(html_email(padding + '<a href="http://paypa1-login.xyz/verify">go</a>'))
    assert "malicious-link" in rules(report)
    assert report.verdict is not Verdict.SAFE


def test_too_many_links_is_reported():
    links = "".join(f'<a href="https://example.com/{i}">x</a>' for i in range(150))
    assert "links-truncated" in rules(analyze_email(html_email(links)))


def test_nbsp_does_not_hide_urgency():
    report = analyze_email(html_email("<p>Verifique&nbsp;a&nbsp;sua&nbsp;conta</p>"))
    finding = next(f for f in report.findings if f.rule == "urgency-language")
    assert "verifique a sua conta" in finding.detail


def test_urgency_matches_whole_phrases_only():
    raw = "From: a@example.com\nSubject: Reuniao urgente\n\nO Benfica ganhou ontem.\n"
    finding = next(f for f in analyze_email(raw).findings if f.rule == "urgency-language")
    assert finding.score == 7


def test_style_content_is_not_visible_text():
    assert "urgency-language" not in rules(analyze_email(html_email("<style>urgent</style><p>hello</p>")))


def test_pathological_html_is_fast():
    start = time.perf_counter()
    analyze_email(html_email("<" * 200_000))
    assert time.perf_counter() - start < 2


def test_single_slash_href_is_analysed():
    report = analyze_email(html_email('<a href="https:/paypa1.com/login">open</a>'))
    assert any("paypa1.com" in c.target for c in report.children)


def test_huge_display_name_is_fast():
    raw = f'From: "{"a" * 200_000}" <x@example.com>\nSubject: hi\n\nhello\n'
    start = time.perf_counter()
    analyze_email(raw)
    assert time.perf_counter() - start < 1


def _with_attachment(filename_header: str, content_type: str = "application/octet-stream",
                     payload: str = "AAAA", nest: bool = False) -> str:
    part = f"Content-Type: {content_type}\nContent-Disposition: attachment; {filename_header}\n\n{payload}\n"
    if nest:
        part = 'Content-Type: multipart/mixed; boundary="Y"\n\n--Y\n' + part + "--Y--\n"
    return (
        "From: a@example.com\nSubject: file\nMIME-Version: 1.0\n"
        'Content-Type: multipart/mixed; boundary="X"\n\n'
        "--X\nContent-Type: text/plain\n\nsee attached\n"
        f"--X\n{part}--X--\n"
    )


def test_nested_attachment_is_found():
    assert "dangerous-attachment" in rules(analyze_email(_with_attachment('filename="setup.exe"', nest=True)))


def test_attachment_inside_forwarded_message_is_found():
    inner = _with_attachment('filename="setup.exe"')
    raw = (
        "From: a@example.com\nSubject: fwd\nMIME-Version: 1.0\n"
        'Content-Type: multipart/mixed; boundary="Z"\n\n'
        "--Z\nContent-Type: text/plain\n\nfwd\n"
        f"--Z\nContent-Type: message/rfc822\n\n{inner}\n--Z--\n"
    )
    assert "dangerous-attachment" in rules(analyze_email(raw))


def test_trailing_dot_filename():
    assert "dangerous-attachment" in rules(analyze_email(_with_attachment('filename="setup.exe."')))


def test_rtl_override_filename_is_neutralised():
    report = analyze_email(_with_attachment("filename*=utf-8''invoice%E2%80%AEfdp.exe"))
    finding = next(f for f in report.findings if f.rule == "dangerous-attachment")
    assert "\u202e" not in finding.detail


def test_legit_facebook_and_dhl_notifications_are_safe():
    fb = AUTH_OK + "From: Facebook <notification@facebookmail.com>\nSubject: New login\n\nhello\n"
    dhl = AUTH_OK + "From: DHL <noreply@dhl.de>\nSubject: Your parcel\n\nhello\n"
    assert analyze_email(fb).verdict is Verdict.SAFE, analyze_email(fb).to_dict()
    assert analyze_email(dhl).verdict is Verdict.SAFE, analyze_email(dhl).to_dict()


def test_idn_sender_alone_is_not_impersonation():
    report = analyze_email(AUTH_OK + "From: Shop <info@xn--bcher-kva.de>\nSubject: order\n\nhello\n")
    assert report.verdict is Verdict.SAFE
    assert "sender-idn" in rules(report)
    assert "sender-domain-impersonation" not in rules(report)


def test_idn_lookalike_sender_is_still_impersonation():
    report = analyze_email("From: x@xn--pypal-4ve.com\nSubject: hi\n\nhello\n")
    assert "sender-domain-impersonation" in rules(report)


def test_html_attachment_sample_is_phishing():
    report = analyze_email(load("phishing_html_attachment.eml"))
    assert report.verdict is Verdict.PHISHING
    assert {"attachment-password-form", "attachment-smuggling", "double-extension",
            "received-unknown-rdns", "message-id-mismatch"} <= rules(report)
    assert any("rnicrosoft-docs.top" in c.target for c in report.children)


def test_html_attachment_disguised_as_pdf():
    body = '<form action="http://paypa1.com/login"><input type="password"></form>'
    report = analyze_email(_with_attachment('filename="scan.pdf"', "text/html", body))
    assert {"attachment-password-form", "content-type-mismatch"} <= rules(report)
    assert any("paypa1.com" in c.target for c in report.children)


def test_executable_disguised_as_pdf():
    raw = _with_attachment('filename="report.pdf"', payload="TVqQAAMAAAAEAAAA")
    raw = raw.replace("Content-Disposition: attachment;",
                      "Content-Transfer-Encoding: base64\nContent-Disposition: attachment;")
    assert "content-type-mismatch" in rules(analyze_email(raw))


def test_large_html_attachment_is_truncated_not_crashing():
    body = "<p>" + "x" * (2 * 1024 * 1024) + "</p>"
    report = analyze_email(_with_attachment('filename="big.html"', "text/html", body))
    assert "html-attachment" in rules(report)


def test_message_id_mismatch_and_esp_exception():
    base = "From: a@example.com\nSubject: hi\n{mid}\nhello\n"
    assert "message-id-mismatch" in rules(analyze_email(base.format(mid="Message-ID: <x@other.com>\n")))
    assert "message-id-mismatch" not in rules(analyze_email(base.format(mid="Message-ID: <x@amazonses.com>\n")))


def test_samples_keep_their_verdicts():
    assert analyze_email(load("phishing_paypal.eml")).score == 100
    assert "received-unknown-rdns" in rules(analyze_email(load("phishing_paypal.eml")))
    legit = analyze_email(load("legit_newsletter.eml"))
    assert legit.verdict is Verdict.SAFE and not legit.findings[1:]
