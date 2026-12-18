# 🎣 Phishing Hunter

**Offline, explainable phishing detection for URLs and emails, as a CLI and a REST API.**

Phishing Hunter analyses a suspicious link or a raw `.eml` file and returns a **risk score (0–100)**, a
**verdict** (`safe` / `suspicious` / `phishing`) and, above all, **the reason behind each point**. Every
indicator is a named rule with a severity and a human-readable explanation, so an analyst (or an end user)
can see *why* something was flagged.

> 🔒 **Safe by design:** analysis is 100% static. Links are never visited, attachments are never opened or
> written to disk, and nothing leaves your machine. You can safely feed it live phishing samples.

![CI](https://github.com/PEDROj34/phishing-hunter/actions/workflows/ci.yml/badge.svg)

---

## Demo

```text
$ phishing-hunter email samples/phishing_paypal.eml

EMAIL  samples/phishing_paypal.eml
Score  ██████████████████████████████ 100/100  → PHISHING
  [CRITICAL] +50  Password field embedded in the email
  [CRITICAL] +50  Attachment with a double extension
               'invoice_2026.pdf.exe' disguises a '.exe' file as a document.
  [CRITICAL] +40  Sender domain impersonates a brand
               'paypa1-security.xyz' contains 'paypal' but is not an official paypal domain.
  [HIGH    ] +35  Link text doesn't match its destination
               Shows 'https://www.paypal.com/signin' but opens 'http://paypal.com.account-verify.secure-login.xyz/…'
  [HIGH    ] +25  SPF fail
  [HIGH    ] +25  DMARC fail
  [MEDIUM  ] +25  Pressure / urgency language
  [MEDIUM  ] +20  Reply-To points elsewhere
  ...
```

```text
$ phishing-hunter url https://xn--pypal-4ve.com/signin

URL  https://xn--pypal-4ve.com/signin
Score  █████████████████████████░░░░░ 83/100  → PHISHING
  [CRITICAL] +55  Look-alike of 'paypal'
               'pаypal.com' visually imitates paypal using substituted characters.
  [MEDIUM  ] +20  Internationalised (punycode) domain
               'xn--pypal-4ve.com' renders as 'pаypal.com'. IDNs are a classic homograph trick.
```

---

## What it detects

### 🔗 URLs
| Rule | Technique detected |
|---|---|
| `lookalike-domain` | Character substitution: `paypa1`, `rnicrosoft` (rn→m), Cyrillic homographs (`pаypal`) |
| `typosquat` | Levenshtein distance to known brands (`paypall`, `coinbsae`, `netfiix`) |
| `brand-in-domain` / `brand-in-subdomain` | `paypal-secure-login.com`, `paypal.com.account-verify.xyz` |
| `idn-homograph` | Punycode / internationalised domains (`xn--…`) |
| `ip-host` | Raw IPs, including decimal/hex obfuscation (`http://3232238085/`) |
| `userinfo-trick` | `https://www.google.com@evil.example/` (the browser ignores everything before `@`) |
| `shortener`, `embedded-url` | Hidden destinations and open redirects |
| `suspicious-tld`, `deep-subdomains`, `hyphenated-domain`, `random-domain` | Cheap throwaway infrastructure |
| `phishy-keywords`, `executable-download`, `dangerous-scheme` | `login/verify/webscr`, `.exe`/`.scr` links, `javascript:`/`data:` URIs |

### 📧 Emails (`.eml`)
| Rule | Technique detected |
|---|---|
| `spf-fail`, `dkim-fail`, `dmarc-fail` | Failed sender authentication (`Authentication-Results`, `Received-SPF`) |
| `display-name-spoof` | `"support@paypal.com" <x@evil.ru>` |
| `brand-display-name` | Display name claims a brand the sending domain doesn't belong to (extra weight for free webmail) |
| `sender-domain-impersonation` | The sender domain itself is a look-alike / typosquat |
| `reply-to-mismatch`, `return-path-mismatch` | Replies or bounces routed to a different domain |
| `deceptive-link` | Anchor text shows one URL but links to another |
| `password-form`, `html-form` | Credential-harvesting forms embedded in the email body |
| `malicious-link`, `suspicious-link` | Every link is run through the URL engine (nested report) |
| `double-extension`, `dangerous-attachment`, `html-attachment`, `archive-attachment` | `invoice.pdf.exe`, `.js`, `.iso`, HTML smuggling |
| `urgency-language` | Pressure tactics in **English and Portuguese** ("account suspended", "encomenda retida", "taxa alfandegária") |

Brand lists include global targets (PayPal, Microsoft, Apple, banks, crypto exchanges) plus commonly
impersonated **Portuguese** organisations (CTT, CGD, Millennium, MB WAY, Portal das Finanças).

---

## Installation

```bash
git clone https://github.com/PEDROj34/phishing-hunter.git
cd phishing-hunter
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate

pip install -e .          # CLI only: zero dependencies, standard library only
pip install -e ".[api]"   # + REST API (FastAPI)
pip install -e ".[dev]"   # + tests and linter
```

Or with Docker:

```bash
docker build -t phishing-hunter .
docker run --rm -p 8000:8000 phishing-hunter                            # API on :8000
docker run --rm -v "$PWD/samples:/data" phishing-hunter email /data/phishing_paypal.eml
```

## Usage

### CLI
```bash
phishing-hunter url "http://paypa1.com/login"
phishing-hunter url https://a.example https://b.example --json   # several at once, JSON output
cat urls.txt | phishing-hunter url -                              # one URL per line from stdin
phishing-hunter email suspicious.eml
phishing-hunter email suspicious.eml --json | jq '.findings[].rule'
```

**Exit codes** make it easy to use in scripts, mail filters or CI: `0` safe · `1` suspicious · `2` phishing · `3` error.

### REST API
```bash
phishing-hunter serve            # http://127.0.0.1:8000/docs  (interactive Swagger UI)
```

| Method | Endpoint | Body |
|---|---|---|
| `GET` | `/health` | n/a |
| `POST` | `/analyze/url` | `{"url": "http://paypa1.com/login"}` |
| `POST` | `/analyze/urls` | `{"urls": ["...", "..."]}` (max 100) |
| `POST` | `/analyze/email` | `{"raw": "<full .eml content>"}` |
| `POST` | `/analyze/eml` | raw `.eml` as the request body (`Content-Type: message/rfc822`) |

```bash
curl -s localhost:8000/analyze/eml --data-binary @samples/phishing_paypal.eml \
     -H "Content-Type: message/rfc822" | jq '{score, verdict}'
```

### As a library
```python
from phishing_hunter import analyze_url, analyze_email

report = analyze_url("http://paypal.com.account-verify.xyz/webscr")
print(report.score, report.verdict)
for f in report.findings:
    print(f.severity.value, f.title, "-", f.detail)
```

---

## How it works

```
               ┌──────────────┐
  .eml ──────► │ email engine │──┬─ headers: SPF/DKIM/DMARC, From/Reply-To/Return-Path
               └──────────────┘  ├─ body: urgency language, forms, deceptive anchors
                      │          ├─ attachments: extensions, double extensions
                      ▼          └─ every link ───┐
               ┌──────────────┐                   │
  URL ───────► │  URL engine  │◄──────────────────┘
               └──────────────┘
                      │  each rule adds weighted Findings (rule, severity, score, explanation)
                      ▼
               score = min(100, Σ finding scores)
               verdict: < 25 safe · 25–59 suspicious · ≥ 60 phishing
```

Design decisions:
- **Explainable heuristics over a black-box model.** Each verdict can be audited and each rule tested
  in isolation. That matters in a SOC, where an analyst has to justify a decision.
- **Zero runtime dependencies** for the core engine (only the standard library), so it drops into any pipeline.
- **Static only.** Following a phishing link from an analysis tool can tip off the attacker, trigger
  downloads or expose the analyst's IP.
- **False-positive awareness.** Short brand names (`apple`, `steam`) need exact token matches, so
  `pineapple-recipes.com` and `stream.example.com` stay *safe*. This is covered by tests.

## Project structure

```
phishing_hunter/
├── url_analyzer.py     # URL heuristics: homographs, typosquatting, brand abuse, obfuscation
├── email_analyzer.py   # .eml parsing: auth results, sender spoofing, links, attachments, language
├── models.py           # Finding / Report / scoring and verdict thresholds
├── data.py             # brand ↔ domain map, TLDs, shorteners, keyword lists (EN + PT)
├── cli.py              # command-line interface with colours and exit codes
└── api.py              # FastAPI REST API
samples/                # synthetic phishing + legitimate emails for demos and tests
tests/                  # pytest suite (URL, email, CLI and API)
```

## Testing

```bash
pytest -q
ruff check .
```

CI runs the linter and the test suite on Python 3.10 to 3.13 for every push.

## Limitations & roadmap

Phishing Hunter is a heuristic triage tool. It does not replace a secure email gateway.

- [ ] Optional threat-intel enrichment (VirusTotal, URLhaus, PhishTank) behind an API key
- [ ] Domain age via WHOIS/RDAP (newly registered domains are a strong signal)
- [ ] Full Public Suffix List support (currently a curated subset)
- [ ] QR-code ("quishing") extraction from image attachments
- [ ] Web UI on top of the API
- [ ] ML model trained on the rule outputs as features

## License

MIT. Use responsibly and only to analyse messages you are authorised to handle.
