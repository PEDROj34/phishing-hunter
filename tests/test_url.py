import time

import pytest

from phishing_hunter import Verdict, analyze_url
from phishing_hunter.url_analyzer import levenshtein, parse_host, skeleton


def rules(url: str) -> set[str]:
    return {f.rule for f in analyze_url(url).findings}


@pytest.mark.parametrize("url", [
    "https://www.paypal.com/signin",
    "https://accounts.google.com/ServiceLogin",
    "https://github.com/settings/keys",
    "https://www.amazon.co.uk/gp/your-account",
    "https://www.cgd.pt/Particulares/Pages/Particulares_v2.aspx",
    "https://pineapple-recipes.com/",
    "https://stream.example.com/watch",
    "https://en.wikipedia.org/wiki/Phishing",
    # False positives reported by the swarm review
    "https://www.google.pt/",
    "https://www.amazon.com.br/",
    "https://s3.amazonaws.com/bucket/file",
    "https://appleinsider.com/",
    "https://www.finance.si/",
    "https://upload.wikimedia.org/wikipedia/commons/a/ab/Logo.svg",
    "https://code.jquery.com/jquery.js",
])
def test_legitimate_urls_are_safe(url):
    assert analyze_url(url).verdict is Verdict.SAFE, analyze_url(url).to_dict()


@pytest.mark.parametrize("url, expected_rule", [
    ("http://paypa1.com/login", "lookalike-domain"),
    ("https://rnicrosoft.com/account", "lookalike-domain"),
    ("https://netfiix.com", "typosquat"),
    ("https://app1e.com", "lookalike-domain"),
    ("https://paypall.com", "typosquat"),
    ("https://coinbsae.com", "typosquat"),
    ("https://paypal-secure-login.com/verify", "brand-in-domain"),
    ("http://paypal.com.account-verify.xyz/webscr", "brand-in-subdomain"),
    ("http://192.168.10.5/login.php", "ip-host"),
    ("http://3232238085/login", "ip-host"),
    ("https://www.google.com@evil.example/login", "userinfo-trick"),
    ("https://xn--pypal-4ve.com", "idn-homograph"),
    ("https://bit.ly/3abcdef", "shortener"),
    ("https://example.com/files/invoice.pdf.exe", "executable-download"),
    ("https://example.com/redirect?to=https://evil.example", "embedded-url"),
    ("javascript:alert(1)", "dangerous-scheme"),
    ("https://paypalsecure.com", "brand-in-domain"),
    # Browser-style parsing (WHATWG): one slash, backslash in the authority
    ("https:/paypa1.com/login", "lookalike-domain"),
    ("https://paypa1.com\\@paypal.com/signin", "lookalike-domain"),
    # inet_aton IP tricks
    ("http://0300.0250.0012.0005/paypal/login", "ip-host"),
    ("http://127.1/login", "ip-host"),
    ("http://0177.0.0.1/", "ip-host"),
    ("http://0xc0a80a05/", "ip-host"),
    # Homographs from other scripts
    ("https://\u0251pple.com/signin", "lookalike-domain"),        # IPA 'ɑ'
    ("https://a\u03c1\u03c1le.com", "lookalike-domain"),          # Greek 'ρρ'
    ("https://g\u0585\u0585gle.com", "mixed-script-label"),       # Armenian 'օօ'
])
def test_indicators_are_detected(url, expected_rule):
    assert expected_rule in rules(url)


@pytest.mark.parametrize("url", [
    "http://paypal.com.account-verify.secure-login.xyz/webscr/login?cmd=update",
    "http://paypa1-security.xyz/signin/verify-account",
    "http://192.168.10.5/apple/verify/login.php",
    "https://xn--pypal-4ve.com/signin",
])
def test_obvious_phishing_scores_high(url):
    assert analyze_url(url).verdict is Verdict.PHISHING, analyze_url(url).to_dict()


def test_cyrillic_homograph_is_lookalike():
    # "pаypal" with a Cyrillic 'а'
    assert "lookalike-domain" in rules("https://pаypal.com/")


def test_score_is_capped():
    report = analyze_url("http://paypal.com.a.b.c.verify-secure-update.top:8080/login/verify/account/update.exe")
    assert report.score == 100


def test_parse_host_multi_label_suffix():
    p = parse_host("login.secure.amazon.co.uk")
    assert (p.registered, p.label, p.subdomain) == ("amazon.co.uk", "amazon", "login.secure")


def test_helpers():
    assert levenshtein("paypal", "paypa1") == 1
    assert skeleton("rnicr0soft") == "microsoft"


def test_url_without_scheme():
    assert analyze_url("paypa1.com").verdict is not Verdict.SAFE


@pytest.mark.parametrize("host", ["1" * 50_000, "q" * 100_000, "a." * 200 + "com"])
def test_oversized_host_is_rejected_fast(host):
    start = time.perf_counter()
    report = analyze_url(f"http://{host}.com/")
    assert time.perf_counter() - start < 1
    assert "oversized-host" in {f.rule for f in report.findings}


def test_random_domain_regex_is_linear():
    start = time.perf_counter()
    analyze_url("http://" + "a1" * 30 + ".com/")
    assert time.perf_counter() - start < 1


def test_backslash_userinfo_names_the_real_host():
    report = analyze_url("https://paypa1.com\\@paypal.com/signin")
    for f in report.findings:
        if f.rule == "userinfo-trick":
            assert "'paypal.com'" not in f.detail


def test_cyrillic_only_domain_is_not_mixed_script():
    assert "mixed-script-label" not in rules("https://\u043f\u0440\u0438\u043c\u0435\u0440.\u0440\u0444")


def test_open_redirect_to_phishing_is_scored():
    report = analyze_url("https://www.google.com/url?q=https://paypa1.xyz/login")
    assert report.verdict is Verdict.PHISHING
    assert "redirect-to-malicious" in {f.rule for f in report.findings}
    assert len(report.children) == 1


def test_open_redirect_to_safe_site_is_not_flagged():
    found = rules("https://example.com/redirect?to=https://github.com")
    assert not found & {"redirect-to-malicious", "redirect-to-suspicious"}


def test_redirect_chain_stops_at_depth_one():
    report = analyze_url("https://a.example/r?u=https://b.example/r?u=https://paypa1.xyz/login")
    assert len(report.children) == 1
    assert report.children[0].children == []
