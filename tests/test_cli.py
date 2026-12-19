import json
from pathlib import Path

from phishing_hunter.cli import main, render
from phishing_hunter.models import Report, Severity

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def test_render_neutralises_terminal_escapes():
    report = Report(target="\x1b[31mhttp://x.com\u202e", kind="url")
    report.add("r", "t\x1b[2J", "detail\x07", Severity.LOW, 5)
    text = render(report, color=False)
    assert "\x1b" not in text and "\u202e" not in text and "\x07" not in text
    assert "\\x1b" in text and "\\u202e" in text


def test_malicious_filename_does_not_reach_stdout(tmp_path, capsys):
    eml = tmp_path / "evil.eml"
    eml.write_text(
        "From: a@example.com\nSubject: x\nMIME-Version: 1.0\n"
        'Content-Type: multipart/mixed; boundary="X"\n\n'
        "--X\nContent-Type: text/plain\n\nhi\n"
        "--X\nContent-Type: application/octet-stream\n"
        "Content-Disposition: attachment; filename*=utf-8''%1B%5B2Jinvoice.pdf.exe\n\nAAAA\n--X--\n"
    )
    main(["email", str(eml)])
    assert "\x1b" not in capsys.readouterr().out


def test_json_alias_keeps_the_same_shape(capsys):
    main(["url", "--json", "http://paypa1.com/login"])
    alias = json.loads(capsys.readouterr().out)
    main(["url", "--format", "json", "http://paypa1.com/login"])
    explicit = json.loads(capsys.readouterr().out)
    assert alias == explicit
    assert {"target", "score", "verdict", "findings", "children"} <= alias.keys()


def test_output_file_and_exit_code(tmp_path):
    out = tmp_path / "report.md"
    assert main(["email", str(SAMPLES / "phishing_paypal.eml"), "--format", "md", "-o", str(out)]) == 2
    assert out.read_text(encoding="utf-8").startswith("# Phishing Hunter report")


def test_unwritable_output_returns_error(tmp_path):
    assert main(["url", "https://github.com", "-o", str(tmp_path / "missing-dir" / "x.json")]) == 3
