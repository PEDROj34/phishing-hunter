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
    BRAND_SUFFIX_HINTS,
    BRANDS,
    CONFUSABLE_SCRIPTS,
    CONFUSABLES,
    DANGEROUS_EXTENSIONS,
    LOOKALIKE_SUBSTITUTIONS,
    MULTI_LABEL_SUFFIXES,
    PHISHY_PATH_KEYWORDS,
    SUSPICIOUS_TLDS,
    TYPOSQUAT_EXCEPTIONS,
    URL_SHORTENERS,
)
from .models import Report, Severity, Verdict

_CONFUSABLES_TABLE = str.maketrans(CONFUSABLES)
_TOKEN_SPLIT = re.compile(r"[^a-z0-9]+")
_SCHEME_RE = re.compile(r"^\s*(https?):/*", re.IGNORECASE)
_EMBEDDED_URL_RE = re.compile(r"https?://[^\s&#]+")
# Extensions that are risky as a download link. js/svg/html are everyday web resources,
# so they only count as dangerous when they arrive as email attachments.
_RISKY_DOWNLOAD_EXTENSIONS = DANGEROUS_EXTENSIONS - {"html", "htm", "com", "js", "svg"}

LEGIT_DOMAINS: set[str] = set().union(*BRANDS.values())
MAX_HOST_LENGTH = 253   # RFC 1035
MAX_LABEL_LENGTH = 63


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
    text = unicodedata.normalize("NFKD", text.lower().translate(_CONFUSABLES_TABLE))
    text = "".join(c for c in text if not unicodedata.combining(c))
    for fake, real in LOOKALIKE_SUBSTITUTIONS:
        text = text.replace(fake, real)
    return text


def _normalize(url: str) -> str:
    """Rewrite the URL the way a browser would (WHATWG) before parsing it.

    Browsers drop tabs/newlines, accept 'https:/host' or 'https:host', and treat
    '\\' as '/' in http(s) URLs. urlsplit does none of this, which attackers abuse.
    """
    url = re.sub(r"[\t\r\n]", "", url).strip()
    match = _SCHEME_RE.match(url)
    if match:
        rest = url[match.end():]
        cut = min((i for i in (rest.find("?"), rest.find("#")) if i != -1), default=len(rest))
        url = f"{match.group(1).lower()}://{rest[:cut].replace(chr(92), '/')}{rest[cut:]}"
    return url


def _decode_idna(host: str) -> str:
    try:
        return host.encode("ascii").decode("idna")
    except (UnicodeError, ValueError):
        return host


def _parse_ip_part(part: str) -> tuple[int, int] | None:
    """Parse one dotted component like inet_aton does: 0x.. hex, 0.. octal, else decimal."""
    if part[:2].lower() == "0x":
        base, digits = 16, part[2:]
    elif len(part) > 1 and part.startswith("0"):
        base, digits = 8, part[1:]
    else:
        base, digits = 10, part
    try:
        return int(digits, base), base
    except ValueError:
        return None


def _is_ip(host: str) -> str | None:
    """Return a description if host is an IP address, including inet_aton tricks
    browsers still accept: 3232238085, 0xc0a80a05, 0300.0250.0012.0005, 127.1."""
    host = host.strip("[]")
    try:
        ipaddress.ip_address(host)
        return "plain"
    except ValueError:
        pass
    parts = host.split(".")
    if not 1 <= len(parts) <= 4 or not all(parts):
        return None
    parsed = [_parse_ip_part(p) for p in parts]
    if any(p is None for p in parsed):
        return None
    values = [p[0] for p in parsed]
    bases = {p[1] for p in parsed}
    # Every part but the last is one byte; the last fills the remaining bytes.
    if any(v > 255 for v in values[:-1]) or values[-1] >= 256 ** (5 - len(parts)):
        return None
    if 16 in bases:
        return "hex-encoded"
    if len(parts) == 1:
        return "decimal-encoded"
    return "octal/short-form"


def _scripts(label: str) -> set[str]:
    """Unicode scripts (first word of the character name) of the letters in a label."""
    scripts = set()
    for ch in label:
        if ch.isalpha():
            try:
                scripts.add(unicodedata.name(ch).split()[0])
            except ValueError:
                continue
    return scripts


def analyze_url(raw_url: str, _depth: int = 0) -> Report:
    original = raw_url.strip()
    report = Report(target=original, kind="url")
    url = _normalize(original)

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

    # Bound the work done on attacker-controlled input before any heavier check.
    if len(raw_host) > MAX_HOST_LENGTH or any(len(lbl) > MAX_LABEL_LENGTH for lbl in raw_host.split(".")):
        report.add("oversized-host", "Oversized hostname",
                   f"Host is {len(raw_host)} characters; DNS allows at most {MAX_HOST_LENGTH} "
                   f"(labels up to {MAX_LABEL_LENGTH}). Crafted to break parsers.",
                   Severity.MEDIUM, 25)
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
        _path_checks(report, path_and_query, url, _depth)
        return report

    host = _decode_idna(raw_host)
    parsed = parse_host(host)
    non_ascii = not host.isascii()

    if "xn--" in raw_host or non_ascii:
        report.add("idn-homograph", "Internationalised (punycode) domain",
                   f"'{raw_host}' renders as '{host}'. IDNs are a classic homograph trick.",
                   Severity.MEDIUM, 20)

    for label in host.split("."):
        scripts = _scripts(label)
        if "LATIN" in scripts and scripts & CONFUSABLE_SCRIPTS:
            report.add("mixed-script-label", "Latin mixed with look-alike script",
                       f"Label '{label}' mixes Latin with {', '.join(sorted(scripts & CONFUSABLE_SCRIPTS))} "
                       "characters; real domains almost never do this.",
                       Severity.HIGH, 35)
            break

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

    # Fixed-width pattern: the old \d{4,} variant was quadratic on long digit runs (ReDoS).
    if re.search(r"[a-z]\d{4}|\d{4}[a-z]", parsed.label) or (
        len(parsed.label) >= 20 and not re.search(r"[aeiou]", parsed.label[:8])
    ):
        report.add("random-domain", "Random-looking domain",
                   f"'{parsed.label}' looks machine-generated.", Severity.LOW, 10)

    _brand_checks(report, parsed, path_and_query, non_ascii)
    _path_checks(report, path_and_query, url, _depth)
    return report


def _prefix_match(label: str, brand: str) -> bool:
    """'paypalsecure' / 'paypal2fa' match 'paypal'; 'appleinsider' does not match 'apple'."""
    if len(brand) < 5 or label == brand or not label.startswith(brand):
        return False
    rest = label[len(brand):]
    return rest[0].isdigit() or any(rest.startswith(h) for h in BRAND_SUFFIX_HINTS | PHISHY_PATH_KEYWORDS)


def _brand_checks(report: Report, parsed: ParsedHost, path_and_query: str, non_ascii: bool) -> None:
    if parsed.registered in LEGIT_DOMAINS:
        return  # Genuine brand domain: no impersonation possible.

    label_skel = skeleton(parsed.label)
    label_tokens = _TOKEN_SPLIT.split(label_skel)
    sub_tokens = set(_TOKEN_SPLIT.split(skeleton(parsed.subdomain))) - {""}
    flagged_brand = False

    for brand in BRANDS:
        # 1. Look-alike / typo-squatted registrable label (paypa1.com, rnicrosoft.com).
        if parsed.label != brand:
            if label_skel == brand:
                report.add("lookalike-domain", f"Look-alike of '{brand}'",
                           f"'{parsed.registered}' visually imitates {brand} using substituted characters.",
                           Severity.CRITICAL, 55)
                flagged_brand = True
                continue
            if label_skel not in TYPOSQUAT_EXCEPTIONS:
                distance = levenshtein(label_skel, brand)
                # Short brands (apple, steam) collide with real words, so require 6+ chars,
                # unless the domain is an IDN: that is already a strong signal on its own.
                tolerance = 1 if len(brand) <= 7 else 2
                if (len(brand) >= 6 and 0 < distance <= tolerance) or (non_ascii and 0 < distance <= 1):
                    report.add("typosquat", f"Typosquat of '{brand}'",
                               f"'{parsed.registered}' is {distance} edit(s) away from '{brand}'.",
                               Severity.HIGH, 45)
                    flagged_brand = True
                    continue

        # 2. Brand embedded in an unrelated registrable domain (paypal-secure-login.com).
        if brand in label_tokens or _prefix_match(label_skel, brand):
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


def _path_checks(report: Report, path_and_query: str, url: str, depth: int) -> None:
    keywords = sorted(k for k in PHISHY_PATH_KEYWORDS if k in path_and_query)
    if keywords:
        score = min(20, 8 * len(keywords))
        report.add("phishy-keywords", "Credential-harvesting keywords in path",
                   f"Found: {', '.join(keywords)}.", Severity.MEDIUM if score >= 16 else Severity.LOW, score)

    filename = path_and_query.split("?", 1)[0].rsplit("/", 1)[-1]
    exts = filename.split(".")[1:]
    if exts and exts[-1] in _RISKY_DOWNLOAD_EXTENSIONS:
        report.add("executable-download", "Links directly to a risky file",
                   f"'{filename}' is a potentially executable file type.", Severity.HIGH, 35)
    elif exts and exts[-1] in ARCHIVE_EXTENSIONS:
        report.add("archive-download", "Links directly to an archive",
                   f"'{filename}' may contain malware.", Severity.MEDIUM, 15)

    if re.search(r"(https?://|www\.)", path_and_query):
        report.add("embedded-url", "Another URL embedded in the path/query",
                   "Typical of open redirects used to bounce victims to the phishing page.",
                   Severity.MEDIUM, 15)
        if depth == 0:
            _redirect_check(report, path_and_query)

    if len(url) > 120:
        report.add("long-url", "Very long URL", f"{len(url)} characters can hide the real destination.",
                   Severity.LOW, 5)

    if url.count("%") >= 6:
        report.add("heavy-encoding", "Heavy percent-encoding",
                   "Many encoded characters are used to obfuscate the URL.", Severity.LOW, 10)


def _redirect_check(report: Report, path_and_query: str) -> None:
    """Score the destination hidden in an open redirect (google.com/url?q=https://evil...).

    Runs one level deep only, so a chain of redirects cannot cause unbounded recursion.
    """
    match = _EMBEDDED_URL_RE.search(path_and_query)
    if not match:
        return
    child = analyze_url(match.group(0), _depth=1)
    report.children.append(child)
    if child.verdict is Verdict.PHISHING:
        report.add("redirect-to-malicious", "Redirects to a phishing URL",
                   f"Embedded destination '{child.target}' scores {child.score}/100.",
                   Severity.CRITICAL, 45)
    elif child.verdict is Verdict.SUSPICIOUS:
        report.add("redirect-to-suspicious", "Redirects to a suspicious URL",
                   f"Embedded destination '{child.target}' scores {child.score}/100.",
                   Severity.MEDIUM, 20)
