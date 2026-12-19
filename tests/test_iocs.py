import hashlib
from pathlib import Path

from phishing_hunter.cli import main
from phishing_hunter.iocs import defang, defang_iocs, extract_iocs

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def test_paypal_sample_iocs():
    iocs = extract_iocs((SAMPLES / "phishing_paypal.eml").read_bytes())
    assert "paypa1-security.xyz" in iocs["domains"]
    assert "185.220.101.4" in iocs["ips"]
    assert "help-desk@protonmail.com" in iocs["emails"]
    assert any("secure-login.xyz" in u for u in iocs["urls"])
    assert iocs["attachments"][0]["filename"] == "Invoice_2026.pdf.exe"


def test_attachment_hashes_match_hashlib():
    raw = (
        "From: a@example.com\nSubject: f\nMIME-Version: 1.0\n"
        'Content-Type: multipart/mixed; boundary="X"\n\n'
        "--X\nContent-Type: text/plain\n\nhi\n"
        '--X\nContent-Type: application/octet-stream\nContent-Disposition: attachment; filename="a.bin"\n\nAAAA\n'
        "--X--\n"
    )
    att = extract_iocs(raw)["attachments"][0]
    payload = b"AAAA"  # the newline before the MIME boundary belongs to the boundary
    assert att["sha256"] == hashlib.sha256(payload).hexdigest()
    assert att["md5"] == hashlib.md5(payload, usedforsecurity=False).hexdigest()
    assert att["size"] == len(payload)


def test_defang():
    assert defang("http://a.b/c") == "hxxp://a[.]b/c"
    assert defang("https://evil.example/x.y") == "hxxps://evil[.]example/x.y"
    assert defang("1.2.3.4") == "1[.]2[.]3[.]4"
    defanged = defang_iocs(extract_iocs((SAMPLES / "phishing_paypal.eml").read_bytes()))
    assert all("." not in d.replace("[.]", "") for d in defanged["domains"])


def test_cli_iocs_csv(capsys):
    assert main(["iocs", str(SAMPLES / "phishing_paypal.eml"), "--format", "csv"]) == 0
    out = capsys.readouterr().out
    assert out.splitlines()[0] == "type,value"
    assert "sha256," in out


def test_cli_iocs_missing_file():
    assert main(["iocs", "does-not-exist.eml"]) == 3
