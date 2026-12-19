"""Indicator of Compromise (IOC) extraction for SOC workflows.

Pulls URLs, domains, IPs, email addresses and attachment hashes out of a raw email so
they can be pasted into a blocklist, a SIEM search or a threat-intel platform.
Everything happens in memory: attachments are hashed, never written to disk.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from email.utils import parseaddr

from .email_analyzer import (
    _HREF_RE,
    _URL_RE,
    _bodies,
    _domain_of,
    _extract_html,
    _link_domain,
    iter_attachments,
    parse_email,
)

MAX_IOCS_PER_TYPE = 1000
_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_IPV6_RE = re.compile(r"\[([0-9a-fA-F:]{2,45})\]")


def _ordered_unique(items: list[str]) -> list[str]:
    return list(dict.fromkeys(i for i in items if i))[:MAX_IOCS_PER_TYPE]


def _valid_ip(candidate: str) -> str | None:
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def extract_iocs(raw: bytes | str) -> dict:
    if isinstance(raw, str):
        raw = raw.encode("utf-8", errors="replace")
    msg = parse_email(raw)

    plain, html = _bodies(msg)
    extractor = _extract_html(html)
    urls = [a for a in extractor.form_actions if _HREF_RE.match(a)]
    urls += [h for h, _ in extractor.links if _HREF_RE.match(h)]
    urls += _URL_RE.findall(plain)
    urls = _ordered_unique([
        u.strip().rstrip(".,;") for u in urls if not u.lower().startswith(("javascript:", "data:"))
    ])

    emails = []
    for header in ("From", "Sender", "Reply-To", "Return-Path"):
        _, addr = parseaddr(str(msg.get(header, "")))
        if "@" in addr:
            emails.append(addr.lower())
    emails = _ordered_unique(emails)

    ips: list[str] = []
    for value in msg.get_all("Received", []):
        text = str(value)[:2000]
        ips += [ip for ip in map(_valid_ip, _IPV4_RE.findall(text)) if ip]
        ips += [ip for ip in map(_valid_ip, _IPV6_RE.findall(text)) if ip]

    domains: list[str] = []
    for url in urls:
        host = _link_domain(url.split("://", 1)[-1])
        ip = _valid_ip(host.strip("[]"))
        if ip:
            ips.append(ip)
        elif host:
            domains.append(host)
    domains += [_domain_of(e) for e in emails]

    attachments = []
    for part in iter_attachments(msg):
        payload = part.get_payload(decode=True) or b""
        if not isinstance(payload, bytes):
            continue
        attachments.append({
            "filename": part.get_filename() or "",
            "content_type": part.get_content_type(),
            "size": len(payload),
            "md5": hashlib.md5(payload, usedforsecurity=False).hexdigest(),
            "sha1": hashlib.sha1(payload, usedforsecurity=False).hexdigest(),
            "sha256": hashlib.sha256(payload).hexdigest(),
        })

    return {
        "urls": urls,
        "domains": _ordered_unique(domains),
        "ips": _ordered_unique(ips),
        "emails": emails,
        "attachments": attachments[:MAX_IOCS_PER_TYPE],
    }


def defang(value: str) -> str:
    """Make an indicator non-clickable: hxxp://evil[.]com/path, 1[.]2[.]3[.]4, a@b[.]com."""
    match = re.match(r"^(https?)(://)([^/?#]*)(.*)$", value, re.IGNORECASE)
    if match:
        scheme = "hxxp" + match.group(1)[4:].lower()
        return f"{scheme}{match.group(2)}{match.group(3).replace('.', '[.]')}{match.group(4)}"
    return value.replace(".", "[.]")


def defang_iocs(iocs: dict) -> dict:
    out = {key: [defang(v) for v in iocs[key]] for key in ("urls", "domains", "ips", "emails")}
    out["attachments"] = iocs["attachments"]  # hashes and filenames are not clickable
    return out
