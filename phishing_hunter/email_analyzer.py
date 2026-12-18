"""Static analysis of raw RFC 5322 emails (.eml files).

Attachments are never executed or written to disk, and links are never visited.
"""

from __future__ import annotations

import re
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser

from .data import ARCHIVE_EXTENSIONS, BRANDS, DANGEROUS_EXTENSIONS, URGENCY_PHRASES
from .models import Report, Severity, Verdict
from .url_analyzer import analyze_url, parse_host

FREE_MAIL_DOMAINS = {
    "gmail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com", "aol.com",
    "icloud.com", "proton.me", "protonmail.com", "gmx.com", "mail.com", "sapo.pt",
}

MAX_LINKS_ANALYSED = 25
_DOCUMENT_EXTENSIONS = {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "txt"}
_URL_RE = re.compile(r"""https?://[^\s"'<>)\]]+""", re.IGNORECASE)
_DOMAIN_LIKE_RE = re.compile(r"^(https?://)?([a-z0-9-]+\.)+[a-z]{2,}(/\S*)?$", re.IGNORECASE)
_IMPERSONATION_RULES = {"lookalike-domain", "typosquat", "brand-in-domain", "brand-in-subdomain", "idn-homograph"}


class _LinkExtractor(HTMLParser):
    """Collects (href, visible text) pairs plus form / password-field usage."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str]] = []
        self.has_form = False
        self.has_password_input = False
        self.form_actions: list[str] = []
        self._href: str | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr = {k: (v or "") for k, v in attrs}
        if tag == "a" and attr.get("href"):
            self._href, self._text = attr["href"].strip(), []
        elif tag == "form":
            self.has_form = True
            if attr.get("action"):
                self.form_actions.append(attr["action"])
        elif tag == "input" and attr.get("type", "").lower() == "password":
            self.has_password_input = True

    def handle_data(self, data: str) -> None:
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "a" and self._href is not None:
            self.links.append((self._href, " ".join("".join(self._text).split())))
            self._href = None


def _domain_of(address: str) -> str:
    return address.rsplit("@", 1)[-1].lower().strip(" >") if "@" in address else ""


def _registered(domain: str) -> str:
    return parse_host(domain).registered if domain else ""


def _link_domain(url: str) -> str:
    match = re.match(r"^(?:[a-z]+://)?([^/?#:@]+@)?([^/?#:]+)", url.strip(), re.IGNORECASE)
    return match.group(2).lower() if match else ""


def parse_email(raw: bytes) -> EmailMessage:
    return BytesParser(policy=policy.default).parsebytes(raw)  # type: ignore[return-value]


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

    plain, html = _bodies(msg)
    subject = str(msg.get("Subject", ""))
    _language_checks(report, f"{subject}\n{plain}\n{_strip_tags(html)}")
    _link_checks(report, plain, html)
    _attachment_checks(report, msg)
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
    embedded = re.search(r"[\w.+-]+@([\w-]+\.)+[a-z]{2,}", from_name, re.IGNORECASE)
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

    # Is the sender domain itself a look-alike?
    domain_report = analyze_url(from_domain)
    for f in domain_report.findings:
        if f.rule in _IMPERSONATION_RULES:
            report.add("sender-domain-impersonation", "Sender domain impersonates a brand",
                       f.detail, Severity.CRITICAL, 40)
            break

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


# --------------------------------------------------------------------------- #
# Body checks
# --------------------------------------------------------------------------- #

def _bodies(msg: EmailMessage) -> tuple[str, str]:
    plain, html = [], []
    for part in msg.walk():
        if part.is_multipart() or part.get_content_disposition() == "attachment":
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


def _strip_tags(html: str) -> str:
    return re.sub(r"<[^>]+>", " ", html)


def _language_checks(report: Report, text: str) -> None:
    lowered = text.lower()
    hits = sorted({p for p in URGENCY_PHRASES if p in lowered})
    if hits:
        score = min(25, 7 * len(hits))
        report.add("urgency-language", "Pressure / urgency language",
                   "Found: " + ", ".join(f"'{h}'" for h in hits[:8]) + ".",
                   Severity.MEDIUM if score >= 14 else Severity.LOW, score)


def _link_checks(report: Report, plain: str, html: str) -> None:
    extractor = _LinkExtractor()
    if html:
        extractor.feed(html)

    # Anchor text that looks like one URL but links to another domain.
    for href, text in extractor.links:
        if not text or not _DOMAIN_LIKE_RE.match(text):
            continue
        shown, real = _registered(_link_domain(text)), _registered(_link_domain(href))
        if shown and real and shown != real:
            report.add("deceptive-link", "Link text doesn't match its destination",
                       f"Shows '{text}' but opens '{href}'.", Severity.HIGH, 35)
            break

    if extractor.has_password_input:
        report.add("password-form", "Password field embedded in the email",
                   "Legitimate services never ask for a password inside an email.",
                   Severity.CRITICAL, 50)
    elif extractor.has_form:
        report.add("html-form", "HTML form embedded in the email",
                   "Forms inside emails are used to harvest data directly.", Severity.HIGH, 30)

    urls: list[str] = []
    for href, _ in extractor.links:
        if href.lower().startswith(("http://", "https://", "javascript:", "data:")):
            urls.append(href)
    urls += extractor.form_actions
    urls += _URL_RE.findall(plain)
    unique = list(dict.fromkeys(u.rstrip(".,;") for u in urls))[:MAX_LINKS_ANALYSED]

    worst = Verdict.SAFE
    for url in unique:
        child = analyze_url(url)
        report.children.append(child)
        if child.verdict is Verdict.PHISHING:
            worst = Verdict.PHISHING
        elif child.verdict is Verdict.SUSPICIOUS and worst is Verdict.SAFE:
            worst = Verdict.SUSPICIOUS

    if worst is Verdict.PHISHING:
        bad = [c.target for c in report.children if c.verdict is Verdict.PHISHING]
        report.add("malicious-link", "Contains a phishing link",
                   f"{len(bad)} link(s) scored as phishing, e.g. '{bad[0]}'.", Severity.CRITICAL, 40)
    elif worst is Verdict.SUSPICIOUS:
        bad = [c.target for c in report.children if c.verdict is Verdict.SUSPICIOUS]
        report.add("suspicious-link", "Contains a suspicious link",
                   f"{len(bad)} link(s) scored as suspicious, e.g. '{bad[0]}'.", Severity.MEDIUM, 20)


def _attachment_checks(report: Report, msg: EmailMessage) -> None:
    for part in msg.iter_attachments():
        filename = (part.get_filename() or "").strip().lower()
        if not filename:
            continue
        exts = filename.split(".")[1:]
        if not exts:
            continue
        last = exts[-1]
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
