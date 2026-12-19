"""Static analysis of raw RFC 5322 emails (.eml files).

Attachments are never executed or written to disk, and links are never visited.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from itertools import islice

from .data import (
    ARCHIVE_EXTENSIONS,
    BRANDS,
    DANGEROUS_EXTENSIONS,
    KNOWN_ESP_DOMAINS,
    URGENCY_PHRASES,
)
from .models import Report, Severity, Verdict
from .url_analyzer import analyze_url, parse_host

FREE_MAIL_DOMAINS = {
    "gmail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com", "aol.com",
    "icloud.com", "proton.me", "protonmail.com", "gmx.com", "mail.com", "sapo.pt",
}

MAX_LINKS_EXTRACTED = 1000          # hard cap on links collected from one document
MAX_LINKS_ANALYSED = 100            # unique URLs scored per email (analyze_url is cheap and bounded)
MAX_ATTACHMENT_SCAN = 1024 * 1024   # bytes of an HTML/SVG/text attachment that are inspected
MAX_HEADER_SCAN = 2000              # characters of a header value fed to a regex

_DOCUMENT_EXTENSIONS = {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "txt"}
_SCANNABLE_TYPES = {"text/html", "image/svg+xml", "text/plain"}
_SCANNABLE_EXTENSIONS = {"html", "htm", "shtml", "svg"}
_SMUGGLING_MARKERS = (
    "atob(", "new blob(", "mssaveoropenblob", "data:application/octet-stream;base64",
    'http-equiv="refresh"', "http-equiv=refresh",
)

_URL_RE = re.compile(r"""https?://[^\s"'<>)\]]+""", re.IGNORECASE)
_HREF_RE = re.compile(r"^\s*(https?:|javascript:|data:)", re.IGNORECASE)
_DOMAIN_LIKE_RE = re.compile(r"^(https?://)?([a-z0-9-]+\.)+[a-z]{2,}(/\S*)?$", re.IGNORECASE)
# The lookbehind anchors the match start, so the scan stays linear on long display names.
_EMBEDDED_ADDRESS_RE = re.compile(r"(?<![\w.+-])[\w.+-]+@(?:[\w-]+\.)+[a-z]{2,}", re.IGNORECASE)
_RECEIVED_UNKNOWN_RE = re.compile(r"from\s+(\S+)\s+\(unknown\s+\[([0-9a-f:.]+)\]\)", re.IGNORECASE)
_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"))
_URGENCY_RES = [(p, re.compile(r"(?<!\w)" + re.escape(p) + r"(?!\w)")) for p in URGENCY_PHRASES]
_IMPERSONATION_RULES = {
    "lookalike-domain", "typosquat", "brand-in-domain", "brand-in-subdomain", "mixed-script-label",
}


class _LinkExtractor(HTMLParser):
    """Collects links, form usage and visible text from an HTML document.

    Robust to the tricks real phishing uses against naive parsers: unclosed <a> tags,
    text hidden in <script>/<style>, and huge link counts (capped, never silently).
    """

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str]] = []   # (href, visible text)
        self.form_actions: list[str] = []
        self.text: list[str] = []                # visible text, entities already decoded
        self.has_form = False
        self.has_password_input = False
        self.truncated = False
        self._href: str | None = None
        self._link_text: list[str] = []
        self._skip_depth = 0

    def _flush(self) -> None:
        """Record the currently open <a>, whether or not it was ever closed."""
        if self._href is None:
            return
        if len(self.links) < MAX_LINKS_EXTRACTED:
            self.links.append((self._href, " ".join("".join(self._link_text).split())))
        else:
            self.truncated = True
        self._href, self._link_text = None, []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr = {k: (v or "") for k, v in attrs}
        if tag in ("script", "style"):
            self._skip_depth += 1
        elif tag == "a":
            self._flush()
            href = attr.get("href", "").strip()
            if href:
                self._href = href
        elif tag == "form":
            self.has_form = True
            action = attr.get("action", "").strip()
            if action:
                if len(self.form_actions) < MAX_LINKS_EXTRACTED:
                    self.form_actions.append(action)
                else:
                    self.truncated = True
        elif tag == "input" and attr.get("type", "").lower() == "password":
            self.has_password_input = True

    def handle_endtag(self, tag: str) -> None:
        if tag in ("script", "style"):
            self._skip_depth = max(0, self._skip_depth - 1)
        elif tag == "a":
            self._flush()

    def handle_data(self, data: str) -> None:
        if self._skip_depth:
            return
        self.text.append(data)
        if self._href is not None:
            self._link_text.append(data)

    def close(self) -> None:
        super().close()
        self._flush()


def _extract_html(html: str) -> _LinkExtractor:
    extractor = _LinkExtractor()
    if html:
        extractor.feed(html)
    extractor.close()
    return extractor


def _domain_of(address: str) -> str:
    return address.rsplit("@", 1)[-1].lower().strip(" >") if "@" in address else ""


def _registered(domain: str) -> str:
    return parse_host(domain).registered if domain else ""


def _link_domain(url: str) -> str:
    match = re.match(r"^(?:[a-z]+:/*)?([^/?#:@]+@)?([^/\\?#:]+)", url.strip(), re.IGNORECASE)
    return match.group(2).lower() if match else ""


def _clean_filename(name: str) -> str:
    """Drop control/format chars (incl. RTL override U+202E) and trailing dots/spaces."""
    name = "".join(c for c in name if unicodedata.category(c) not in ("Cc", "Cf"))
    return name.strip().rstrip(". ").lower()


def parse_email(raw: bytes) -> EmailMessage:
    return BytesParser(policy=policy.default).parsebytes(raw)  # type: ignore[return-value]


def iter_attachments(msg: EmailMessage) -> Iterator[EmailMessage]:
    """Every leaf part that is an attachment, including ones nested in multiparts or
    in attached messages (message/rfc822), which msg.iter_attachments() does not reach."""
    for part in msg.walk():
        if part.is_multipart():
            continue
        if part.get_filename() or part.get_content_disposition() == "attachment":
            yield part


def analyze_email(raw: bytes | str, name: str = "email") -> Report:
    if isinstance(raw, str):
        raw = raw.encode("utf-8", errors="replace")
    msg = parse_email(raw)
    report = Report(target=name, kind="email")

    from_name, from_addr = parseaddr(str(msg.get("From", "")))
    from_domain = _domain_of(from_addr)
    from_reg = _registered(from_domain)

    _auth_checks(report, msg)
    _sender_checks(report, msg, from_name, from_addr, from_domain, from_reg)
    _header_forensics(report, msg, from_reg)

    plain, html = _bodies(msg)
    extractor = _extract_html(html)
    subject = str(msg.get("Subject", ""))
    _language_checks(report, f"{subject}\n{plain}\n{' '.join(extractor.text)}")

    urls = _link_checks(report, plain, extractor)
    attachment_urls, attachment_truncated = _attachment_checks(report, msg)
    _analyse_urls(report, urls + attachment_urls, extractor.truncated or attachment_truncated)
    return report


# --------------------------------------------------------------------------- #
# Header checks
# --------------------------------------------------------------------------- #

def _auth_checks(report: Report, msg: EmailMessage) -> None:
    auth = " ".join(str(v) for v in msg.get_all("Authentication-Results", [])).lower()
    received_spf = " ".join(str(v) for v in msg.get_all("Received-SPF", [])).lower()

    spf = re.search(r"\bspf=(\w+)", auth)
    spf_result = spf.group(1) if spf else (received_spf.split()[0] if received_spf else None)
    dkim = re.search(r"\bdkim=(\w+)", auth)
    dmarc = re.search(r"\bdmarc=(\w+)", auth)

    if spf_result in {"fail", "softfail"}:
        report.add("spf-fail", f"SPF {spf_result}",
                   "The sending server is not authorised to send for the From domain.",
                   Severity.HIGH, 25 if spf_result == "fail" else 15)
    if dkim and dkim.group(1) in {"fail", "none", "neutral"}:
        report.add("dkim-fail", f"DKIM {dkim.group(1)}",
                   "The message signature is missing or invalid; content may have been forged.",
                   Severity.MEDIUM, 15)
    if dmarc and dmarc.group(1) in {"fail", "none"}:
        report.add("dmarc-fail", f"DMARC {dmarc.group(1)}",
                   "The From domain does not align with an authenticated sender.",
                   Severity.HIGH if dmarc.group(1) == "fail" else Severity.LOW,
                   25 if dmarc.group(1) == "fail" else 5)
    if not auth and not received_spf:
        report.add("no-auth-results", "No authentication results",
                   "No SPF/DKIM/DMARC verdicts present; sender authenticity can't be confirmed.",
                   Severity.INFO, 0)


def _sender_checks(report: Report, msg: EmailMessage, from_name: str, from_addr: str,
                   from_domain: str, from_reg: str) -> None:
    if not from_addr:
        report.add("no-from", "Missing From address", "The sender address could not be parsed.",
                   Severity.MEDIUM, 20)
        return

    # Display name contains a *different* email address: "support@paypal.com" <x@evil.ru>
    embedded = _EMBEDDED_ADDRESS_RE.search(from_name[:320])
    if embedded and _registered(_domain_of(embedded.group(0))) != from_reg:
        report.add("display-name-spoof", "Display name shows a different address",
                   f"Shows '{embedded.group(0)}' but the real sender is '{from_addr}'.",
                   Severity.HIGH, 35)

    # Display name claims a brand the sending domain doesn't belong to.
    name_tokens = set(re.split(r"[^a-z0-9]+", from_name.lower()))
    for brand, domains in BRANDS.items():
        if brand in name_tokens and from_reg not in domains:
            freemail = from_reg in FREE_MAIL_DOMAINS
            report.add("brand-display-name", f"Sender claims to be '{brand}'",
                       f"Display name '{from_name}' but sent from '{from_domain}'"
                       + (" (free webmail)." if freemail else "."),
                       Severity.HIGH, 35 if freemail else 25)
            break

    # Is the sender domain itself a look-alike? An IDN on its own is not impersonation.
    domain_report = analyze_url(from_domain)
    rules = {f.rule: f for f in domain_report.findings}
    impersonation = next((rules[r] for r in rules if r in _IMPERSONATION_RULES), None)
    if impersonation:
        report.add("sender-domain-impersonation", "Sender domain impersonates a brand",
                   impersonation.detail, Severity.CRITICAL, 40)
    elif "idn-homograph" in rules:
        report.add("sender-idn", "Internationalised sender domain",
                   rules["idn-homograph"].detail, Severity.LOW, 10)

    _, reply_addr = parseaddr(str(msg.get("Reply-To", "")))
    reply_reg = _registered(_domain_of(reply_addr))
    if reply_reg and reply_reg != from_reg:
        report.add("reply-to-mismatch", "Reply-To points elsewhere",
                   f"Replies go to '{reply_addr}' instead of '{from_addr}'.", Severity.MEDIUM, 20)

    _, return_path = parseaddr(str(msg.get("Return-Path", "")))
    rp_reg = _registered(_domain_of(return_path))
    if rp_reg and rp_reg != from_reg:
        report.add("return-path-mismatch", "Return-Path differs from From",
                   f"Bounce address domain '{rp_reg}' ≠ From domain '{from_reg}'. "
                   "Common with mailing services, but also with spoofing.", Severity.LOW, 5)


def _header_forensics(report: Report, msg: EmailMessage, from_reg: str) -> None:
    """Weak but useful signals from the transport headers."""
    for value in msg.get_all("Received", []):
        match = _RECEIVED_UNKNOWN_RE.search(str(value)[:MAX_HEADER_SCAN])
        if match:
            report.add("received-unknown-rdns", "Relay without reverse DNS",
                       f"Received from '{match.group(1)}' at [{match.group(2)}] with no reverse DNS "
                       "(typical of compromised hosts and throwaway servers).",
                       Severity.LOW, 5)
            break

    message_id = str(msg.get("Message-ID", ""))[:MAX_HEADER_SCAN]
    match = re.search(r"@([^>\s]+)", message_id)
    if match and from_reg:
        mid_reg = _registered(match.group(1).lower())
        if mid_reg != from_reg and mid_reg not in KNOWN_ESP_DOMAINS:
            report.add("message-id-mismatch", "Message-ID from another domain",
                       f"Message-ID was generated by '{mid_reg}', not by the From domain '{from_reg}'.",
                       Severity.LOW, 10)


# --------------------------------------------------------------------------- #
# Body checks
# --------------------------------------------------------------------------- #

def _bodies(msg: EmailMessage) -> tuple[str, str]:
    plain, html = [], []
    for part in msg.walk():
        if part.is_multipart() or part.get_content_disposition() == "attachment" or part.get_filename():
            continue
        ctype = part.get_content_type()
        if ctype not in {"text/plain", "text/html"}:
            continue
        try:
            content = part.get_content()
        except (LookupError, ValueError):
            payload = part.get_payload(decode=True) or b""
            content = payload.decode("utf-8", errors="replace")
        (plain if ctype == "text/plain" else html).append(content)
    return "\n".join(plain), "\n".join(html)


def _normalize_text(text: str) -> str:
    """Lower-case, drop zero-width chars, map NBSP to space and collapse whitespace,
    so 'Verifique&nbsp;a sua\nconta' still matches 'verifique a sua conta'."""
    text = text.translate(_ZERO_WIDTH).replace("\xa0", " ")
    return " ".join(text.lower().split())


def _language_checks(report: Report, text: str) -> None:
    normalized = _normalize_text(text)
    # Whole-phrase matches only: 'urgent' must not fire inside 'urgente'.
    hits = sorted({phrase for phrase, regex in _URGENCY_RES if regex.search(normalized)})
    if hits:
        score = min(25, 7 * len(hits))
        report.add("urgency-language", "Pressure / urgency language",
                   "Found: " + ", ".join(f"'{h}'" for h in hits[:8]) + ".",
                   Severity.MEDIUM if score >= 14 else Severity.LOW, score)


def _link_checks(report: Report, plain: str, extractor: _LinkExtractor) -> list[str]:
    """Flag deceptive anchors and embedded forms; return the URLs to score, riskiest first."""
    deceptive: list[str] = []
    for href, text in extractor.links:
        if not text or not _DOMAIN_LIKE_RE.match(text):
            continue
        shown, real = _registered(_link_domain(text)), _registered(_link_domain(href))
        if shown and real and shown != real:
            if not deceptive:
                report.add("deceptive-link", "Link text doesn't match its destination",
                           f"Shows '{text}' but opens '{href}'.", Severity.HIGH, 35)
            deceptive.append(href)

    if extractor.has_password_input:
        report.add("password-form", "Password field embedded in the email",
                   "Legitimate services never ask for a password inside an email.",
                   Severity.CRITICAL, 50)
    elif extractor.has_form:
        report.add("html-form", "HTML form embedded in the email",
                   "Forms inside emails are used to harvest data directly.", Severity.HIGH, 30)

    forms = [a for a in extractor.form_actions if _HREF_RE.match(a)]
    hrefs = [h for h, _ in extractor.links if _HREF_RE.match(h)]
    plain_urls = [m.group(0) for m in islice(_URL_RE.finditer(plain), MAX_LINKS_EXTRACTED)]
    # Order matters only if the per-email limit is hit: the riskiest URLs go first.
    return forms + deceptive + hrefs + plain_urls


def _analyse_urls(report: Report, urls: list[str], truncated: bool) -> None:
    """Score every unique URL (up to the limit) as a child report and summarise the worst."""
    unique = list(dict.fromkeys(u.strip().rstrip(".,;") for u in urls if u.strip()))
    if truncated or len(unique) > MAX_LINKS_ANALYSED:
        report.add("links-truncated", "Not every link was analysed",
                   f"{len(unique)}{'+' if truncated else ''} unique links found; "
                   f"the first {MAX_LINKS_ANALYSED} (riskiest first) were analysed.",
                   Severity.INFO, 0)

    for url in unique[:MAX_LINKS_ANALYSED]:
        report.children.append(analyze_url(url))

    phishing = [c.target for c in report.children if c.verdict is Verdict.PHISHING]
    suspicious = [c.target for c in report.children if c.verdict is Verdict.SUSPICIOUS]
    if phishing:
        report.add("malicious-link", "Contains a phishing link",
                   f"{len(phishing)} link(s) scored as phishing, e.g. '{phishing[0]}'.", Severity.CRITICAL, 40)
    elif suspicious:
        report.add("suspicious-link", "Contains a suspicious link",
                   f"{len(suspicious)} link(s) scored as suspicious, e.g. '{suspicious[0]}'.", Severity.MEDIUM, 20)


# --------------------------------------------------------------------------- #
# Attachment checks
# --------------------------------------------------------------------------- #

def _attachment_checks(report: Report, msg: EmailMessage) -> tuple[list[str], bool]:
    """Check attachment names and, for HTML/SVG/text, their content.

    Returns the URLs found inside attachments and whether extraction was truncated.
    """
    urls: list[str] = []
    truncated = False
    for part in iter_attachments(msg):
        filename = _clean_filename(part.get_filename() or "")
        ctype = part.get_content_type()
        exts = filename.split(".")[1:] if filename else []
        last = exts[-1] if exts else ""

        if len(exts) >= 2 and last in DANGEROUS_EXTENSIONS and exts[-2] in _DOCUMENT_EXTENSIONS:
            report.add("double-extension", "Attachment with a double extension",
                       f"'{filename}' disguises a '.{last}' file as a document.", Severity.CRITICAL, 50)
        elif last in {"html", "htm", "svg"}:
            report.add("html-attachment", "HTML/SVG attachment",
                       f"'{filename}' can open a local fake login page (HTML smuggling).", Severity.HIGH, 35)
        elif last in DANGEROUS_EXTENSIONS:
            report.add("dangerous-attachment", "Potentially executable attachment",
                       f"'{filename}' can run code when opened.", Severity.HIGH, 40)
        elif last in ARCHIVE_EXTENSIONS:
            report.add("archive-attachment", "Archive attachment",
                       f"'{filename}' may hide malware from scanners.", Severity.MEDIUM, 15)

        payload = part.get_payload(decode=True) or b""
        if not isinstance(payload, bytes):
            continue

        if last in _DOCUMENT_EXTENSIONS and (ctype in {"text/html", "image/svg+xml"} or payload[:2] == b"MZ"):
            actual = "a Windows executable" if payload[:2] == b"MZ" else ctype
            report.add("content-type-mismatch", "Attachment content doesn't match its name",
                       f"'{filename}' claims to be a .{last} but is {actual}.", Severity.HIGH, 30)

        if ctype in _SCANNABLE_TYPES or last in _SCANNABLE_EXTENSIONS:
            found, cut = _scan_attachment_content(report, filename, ctype, payload)
            urls += found
            truncated = truncated or cut
    return urls, truncated


def _scan_attachment_content(report: Report, filename: str, ctype: str, payload: bytes) -> tuple[list[str], bool]:
    """Inspect (never render) the first MAX_ATTACHMENT_SCAN bytes of a textual attachment."""
    text = payload[:MAX_ATTACHMENT_SCAN].decode("utf-8", errors="replace")
    plain_urls = [m.group(0) for m in islice(_URL_RE.finditer(text), MAX_LINKS_EXTRACTED)]
    if ctype == "text/plain" and not filename.endswith((".html", ".htm", ".shtml", ".svg")):
        return plain_urls, False

    extractor = _extract_html(text)
    if extractor.has_password_input:
        report.add("attachment-password-form", "Attachment contains a login form",
                   f"'{filename}' asks for a password: a local phishing page.", Severity.CRITICAL, 50)
    elif extractor.has_form:
        report.add("attachment-form", "Attachment contains a form",
                   f"'{filename}' submits data to a remote server.", Severity.HIGH, 30)

    lowered = text.lower()
    markers = [m for m in _SMUGGLING_MARKERS if m in lowered]
    if markers:
        report.add("attachment-smuggling", "HTML smuggling / auto-redirect code",
                   f"'{filename}' contains {', '.join(markers)}.", Severity.HIGH, 35)

    forms = [a for a in extractor.form_actions if _HREF_RE.match(a)]
    hrefs = [h for h, _ in extractor.links if _HREF_RE.match(h)]
    return forms + hrefs + plain_urls, extractor.truncated
