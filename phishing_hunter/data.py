"""Static threat-intel lists used by the heuristics.

Kept deliberately small and readable; extend them to fit your environment.
"""

# Brand -> legitimate registered domains.
BRANDS: dict[str, set[str]] = {
    "paypal": {"paypal.com", "paypal.me"},
    "apple": {"apple.com", "icloud.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"},
    "google": {"google.com", "gmail.com", "youtube.com"},
    "amazon": {"amazon.com", "amazon.es", "amazon.co.uk", "amazon.de", "amazon.fr"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "fb.com"},
    "instagram": {"instagram.com"},
    "linkedin": {"linkedin.com"},
    "dropbox": {"dropbox.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
    "binance": {"binance.com"},
    "coinbase": {"coinbase.com"},
    "steam": {"steampowered.com", "steamcommunity.com"},
    # Portuguese brands frequently impersonated
    "ctt": {"ctt.pt"},
    "millennium": {"millenniumbcp.pt"},
    "cgd": {"cgd.pt"},
    "santander": {"santander.pt", "santander.com"},
    "novobanco": {"novobanco.pt"},
    "mbway": {"mbway.pt"},
    "portaldasfinancas": {"portaldasfinancas.gov.pt"},
}

# Multi-label public suffixes (minimal set, avoids a heavy dependency).
MULTI_LABEL_SUFFIXES: set[str] = {
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.br", "net.br", "gov.br",
    "com.au", "net.au",
    "co.jp", "co.nz", "co.za", "com.mx", "com.ar",
    "gov.pt", "com.pt", "org.pt",
}

SUSPICIOUS_TLDS: set[str] = {
    "zip", "mov", "xyz", "top", "click", "link", "work", "support", "rest",
    "tk", "ml", "ga", "cf", "gq", "icu", "cyou", "buzz", "monster", "cam",
    "quest", "sbs", "lol", "online", "site", "live", "shop", "info",
}

URL_SHORTENERS: set[str] = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rebrand.ly", "shorturl.at", "rb.gy", "tiny.cc", "s.id", "t.ly",
}

PHISHY_PATH_KEYWORDS: set[str] = {
    "login", "signin", "sign-in", "logon", "verify", "verification", "secure",
    "account", "update", "confirm", "banking", "wallet", "password", "unlock",
    "suspend", "billing", "invoice", "webscr", "recover", "authenticate",
}

DANGEROUS_EXTENSIONS: set[str] = {
    "exe", "scr", "pif", "com", "bat", "cmd", "vbs", "vbe", "js", "jse",
    "wsf", "hta", "msi", "jar", "ps1", "lnk", "iso", "img", "dll", "cpl",
    "docm", "xlsm", "pptm", "one", "html", "htm", "svg",
}

ARCHIVE_EXTENSIONS: set[str] = {"zip", "rar", "7z", "gz", "tar", "cab"}

# Urgency / pressure language, English and Portuguese.
URGENCY_PHRASES: list[str] = [
    "urgent", "immediately", "within 24 hours", "account will be suspended",
    "account has been suspended", "verify your account", "unusual activity",
    "unusual sign-in", "confirm your identity", "action required", "final notice",
    "your password expires", "click here", "payment failed", "you have won",
    "urgente", "imediatamente", "nas próximas 24 horas", "conta será suspensa",
    "conta foi suspensa", "verifique a sua conta", "atividade invulgar",
    "atividade suspeita", "confirme a sua identidade", "ação necessária",
    "último aviso", "a sua palavra-passe expira", "clique aqui", "pagamento falhou",
    "encomenda retida", "taxa alfandegária", "reembolso", "ganhou",
]

# Characters commonly swapped to fake a brand name (after lower-casing).
LOOKALIKE_SUBSTITUTIONS: list[tuple[str, str]] = [
    ("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"),
    ("4", "a"), ("5", "s"), ("7", "t"), ("8", "b"), ("|", "l"),
]
