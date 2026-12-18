"""Static, offline URL analysis.

No network request is ever made to the analysed URL: everything is derived
from the URL string itself, so it is safe to run against live phishing links.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

from .data import (
    ARCHIVE_EXTENSIONS,
    BRANDS,
    DANGEROUS_EXTENSIONS,
    LOOKALIKE_SUBSTITUTIONS,
    MULTI_LABEL_SUFFIXES,
    PHISHY_PATH_KEYWORDS,
    SUSPICIOUS_TLDS,
    URL_SHORTENERS,
)
from .models import Report, Severity

# Cyrillic / Greek / other confusables -> Latin skeleton.
_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
    "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "ӏ": "l", "ɡ": "g",
    "ο": "o", "α": "a", "ν": "v", "τ": "t", "ⅼ": "l", "ı": "i",
})

_TOKEN_SPLIT = re.compile(r"[^a-z0-9]+")


@dataclass(frozen=True)
class ParsedHost:
    host: str              # full hostname, lower-case, IDNA-decoded where possible
    registered: str        # e.g. "example.co.uk"
    label: str             # registrable label, e.g. "example"
    subdomain: str         # e.g. "login.secure"
    tld: str               # e.g. "uk"


def parse_host(host: str) -> ParsedHost:
    host = host.lower().rstrip(".")
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_LABEL_SUFFIXES:
        reg_labels = labels[-3:]
    else:
        reg_labels = labels[-2:]
    registered = ".".join(reg_labels)
    subdomain = ".".join(labels[: len(labels) - len(reg_labels)])
    return ParsedHost(host, registered, reg_labels[0], subdomain, labels[-1])


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def skeleton(text: str) -> str:
    """Reduce a string to a Latin 'skeleton' to expose look-alike characters."""
    text = unicodedata.normalize("NFKD", text.lower().translate(_CONFUSABLES))
    text = "".join(c for c in text if not unicodedata.combining(c))
    for fake, real in LOOKALIKE_SUBSTITUTIONS:
        text = text.replace(fake, real)
    return text


def _decode_idna(host: str) -> str:
    try:
        return host.encode("ascii").decode("idna")
    except (UnicodeError, ValueError):
        return host


def _is_legit_for(brand: str, registered: str) -> bool:
    return registered in BRANDS[brand]


def _is_ip(host: str) -> str | None:
    """Return a description if host is an IP address (plain or obfuscated)."""
    host = host.strip("[]")
    try:
        ipaddress.ip_address(host)
        return "plain"
    except ValueError:
        pass
    if re.fullmatch(r"\d{8,10}", host):
        return "decimal-encoded"
    if re.fullmatch(r"0x[0-9a-f]{6,8}", host):
        return "hex-encoded"
    if re.fullmatch(r"(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){1,3}", host) and "0x" in host:
        return "hex/octal-encoded"
    return None


def analyze_url(raw_url: str) -> Report:
    url = raw_url.strip()
    report = Report(target=url, kind="url")

    lowered = url.lower()
    if lowered.startswith(("javascript:", "data:", "vbscript:")):
        report.add("dangerous-scheme", "Dangerous URL scheme",
                   f"Scheme '{lowered.split(':', 1)[0]}' can execute code or embed a fake page.",
                   Severity.CRITICAL, 70)
        return report

    if "://" not in url:
        url = "http://" + url
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        report.add("unparseable", "Malformed URL", str(exc), Severity.MEDIUM, 25)
        return report

    raw_host = parts.hostname or ""
    if not raw_host:
        report.add("no-host", "URL has no host", "Could not extract a hostname.", Severity.MEDIUM, 25)
        return report

    path_and_query = unquote(f"{parts.path}?{parts.query}").lower()

    # --- Host-level checks -------------------------------------------------
    ip_kind = _is_ip(raw_host)
    if ip_kind:
        score = 30 if ip_kind == "plain" else 45
        report.add("ip-host", "Raw IP address instead of a domain",
                   f"Host '{raw_host}' is a {ip_kind} IP; legitimate services use domain names.",
                   Severity.HIGH, score)

    if parts.username or "@" in parts.netloc:
        report.add("userinfo-trick", "'@' in the URL authority",
                   f"Everything before '@' is ignored by the browser; the real host is '{raw_host}'.",
                   Severity.HIGH, 35)

    if port and port not in (80, 443):
        report.add("odd-port", "Non-standard port", f"Port {port} is unusual for public websites.",
                   Severity.LOW, 10)

    if parts.scheme == "http" and not ip_kind:
        report.add("no-tls", "No HTTPS", "The connection is not encrypted.", Severity.LOW, 5)

    if ip_kind:
        _brand_in_path(report, path_and_query, raw_host)
        _path_checks(report, path_and_query, url)
        return report

    host = _decode_idna(raw_host)
    parsed = parse_host(host)

    if "xn--" in raw_host or not host.isascii():
        report.add("idn-homograph", "Internationalised (punycode) domain",
                   f"'{raw_host}' renders as '{host}'. IDNs are a classic homograph trick.",
                   Severity.MEDIUM, 20)

    if parsed.tld in SUSPICIOUS_TLDS:
        report.add("suspicious-tld", "High-abuse top-level domain",
                   f"'.{parsed.tld}' is disproportionately used for phishing.", Severity.MEDIUM, 15)

    if parsed.registered in URL_SHORTENERS or host in URL_SHORTENERS:
        report.add("shortener", "URL shortener",
                   "The real destination is hidden behind a redirect.", Severity.MEDIUM, 20)

    depth = parsed.subdomain.count(".") + 1 if parsed.subdomain else 0
    if depth >= 3:
        report.add("deep-subdomains", "Excessive subdomains",
                   f"{depth} subdomain levels ('{parsed.subdomain}') often hide the real domain.",
                   Severity.MEDIUM, 15)

    if parsed.label.count("-") >= 2:
        report.add("hyphenated-domain", "Heavily hyphenated domain",
                   f"'{parsed.registered}' uses many hyphens, typical of throwaway phishing domains.",
                   Severity.LOW, 10)

    if re.search(r"[a-z]\d{4,}|\d{4,}[a-z]", parsed.label) or (
        len(parsed.label) >= 20 and not re.search(r"[aeiou]{1}", parsed.label[:8])
    ):
        report.add("random-domain", "Random-looking domain",
                   f"'{parsed.label}' looks machine-generated.", Severity.LOW, 10)

    _brand_checks(report, parsed, path_and_query)
    _path_checks(report, path_and_query, url)
    return report


def _brand_checks(report: Report, parsed: ParsedHost, path_and_query: str) -> None:
    label_skel = skeleton(parsed.label)
    sub_tokens = set(_TOKEN_SPLIT.split(skeleton(parsed.subdomain))) - {""}
    flagged_brand = False

    for brand in BRANDS:
        if _is_legit_for(brand, parsed.registered):
            return  # Genuine brand domain: no impersonation possible.

    for brand in BRANDS:
        # 1. Look-alike / typo-squatted registrable label (paypa1.com, rnicrosoft.com).
        if parsed.label != brand:
            if label_skel == brand:
                report.add("lookalike-domain", f"Look-alike of '{brand}'",
                           f"'{parsed.registered}' visually imitates {brand} using substituted characters.",
                           Severity.CRITICAL, 55)
                flagged_brand = True
                continue
            # Short brands (apple, steam) collide with real words, so require 6+ chars.
            tolerance = 1 if len(brand) <= 7 else 2
            if len(brand) >= 6 and 0 < levenshtein(label_skel, brand) <= tolerance:
                report.add("typosquat", f"Typosquat of '{brand}'",
                           f"'{parsed.registered}' is {levenshtein(label_skel, brand)} edit(s) away from '{brand}'.",
                           Severity.HIGH, 45)
                flagged_brand = True
                continue

        # 2. Brand embedded in an unrelated registrable domain (paypal-secure-login.com).
        # Token match (or prefix for longer brands) avoids hits like "pineapple" -> "apple".
        label_tokens = _TOKEN_SPLIT.split(label_skel)
        in_label = brand in label_tokens or (len(brand) >= 5 and label_skel.startswith(brand))
        if in_label:
            report.add("brand-in-domain", f"'{brand}' inside a foreign domain",
                       f"'{parsed.registered}' contains '{brand}' but is not an official {brand} domain.",
                       Severity.HIGH, 40)
            flagged_brand = True
            continue

        # 3. Brand as a subdomain (paypal.com.account-verify.xyz).
        if brand in sub_tokens:
            report.add("brand-in-subdomain", f"'{brand}' used as a subdomain",
                       f"The real domain is '{parsed.registered}'; '{brand}' only appears in the subdomain.",
                       Severity.HIGH, 40)
            flagged_brand = True
            continue

    # 4. Brand only in the path (weaker signal), skip if already flagged.
    if not flagged_brand:
        _brand_in_path(report, path_and_query, parsed.registered)


def _brand_in_path(report: Report, path_and_query: str, host: str) -> None:
    path_tokens = set(_TOKEN_SPLIT.split(path_and_query)) - {""}
    for brand in BRANDS:
        if brand in path_tokens:
            report.add("brand-in-path", f"'{brand}' referenced in the path",
                       f"The page path mentions '{brand}' on unrelated host '{host}'.",
                       Severity.MEDIUM, 15)
            return


def _path_checks(report: Report, path_and_query: str, url: str) -> None:
    keywords = sorted(k for k in PHISHY_PATH_KEYWORDS if k in path_and_query)
    if keywords:
        score = min(20, 8 * len(keywords))
        report.add("phishy-keywords", "Credential-harvesting keywords in path",
                   f"Found: {', '.join(keywords)}.", Severity.MEDIUM if score >= 16 else Severity.LOW, score)

    filename = path_and_query.split("?", 1)[0].rsplit("/", 1)[-1]
    exts = filename.split(".")[1:]
    if exts and exts[-1] in DANGEROUS_EXTENSIONS - {"html", "htm", "com"}:
        report.add("executable-download", "Links directly to a risky file",
                   f"'{filename}' is a potentially executable file type.", Severity.HIGH, 35)
    elif exts and exts[-1] in ARCHIVE_EXTENSIONS:
        report.add("archive-download", "Links directly to an archive",
                   f"'{filename}' may contain malware.", Severity.MEDIUM, 15)

    if re.search(r"(https?://|www\.)", path_and_query):
        report.add("embedded-url", "Another URL embedded in the path/query",
                   "Typical of open redirects used to bounce victims to the phishing page.",
                   Severity.MEDIUM, 15)

    if len(url) > 120:
        report.add("long-url", "Very long URL", f"{len(url)} characters can hide the real destination.",
                   Severity.LOW, 5)

    if url.count("%") >= 6:
        report.add("heavy-encoding", "Heavy percent-encoding",
                   "Many encoded characters are used to obfuscate the URL.", Severity.LOW, 10)
