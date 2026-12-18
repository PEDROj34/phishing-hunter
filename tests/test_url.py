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
