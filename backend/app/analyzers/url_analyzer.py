"""URL analyzer (Member 2).

Pure string analysis. It NEVER opens, fetches or resolves the URL: all
decisions come from the text of the link itself. Contract:

    analyze_url(url) -> {"valid", "normalized_url", "domain", "indicators", "error"}

Indicators are plain dicts: name, severity (low|medium|high), description,
category (url_characteristics | impersonation | obfuscation).
The function never raises: bad input returns valid=False plus an error text.
"""
import ipaddress
import re
import unicodedata
from typing import Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, unquote, urlsplit, urlunsplit

MAX_URL_LENGTH = 2048

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rebrand.ly", "shorturl.at", "tiny.cc", "rb.gy", "t.ly",
}
# TLDs that are cheap and heavily abused. A weak signal on its own.
RISKY_TLDS = {
    "zip", "mov", "top", "xyz", "click", "gq", "tk", "ml", "cf", "ga", "work",
    "country", "kim", "loan", "men", "icu", "cyou", "rest", "monster", "buzz",
}
SECOND_LEVEL_LABELS = {"co", "com", "org", "net", "gov", "edu", "ac", "ltd"}
KEYWORDS = (
    "login", "signin", "verify", "verification", "account", "update", "secure",
    "banking", "password", "confirm", "wallet", "suspend", "recover", "unlock",
    "billing", "invoice", "prize", "claim", "refund",
)
REDIRECT_PARAMS = {"redirect", "redirect_uri", "url", "next", "return",
                   "returnurl", "continue", "dest", "destination", "goto", "link"}
SENSITIVE_PARAMS = {"password", "pass", "pwd", "passwd", "token", "otp", "pin",
                    "cvv", "ssn", "cnic"}
DANGEROUS_EXTENSIONS = (".exe", ".scr", ".bat", ".cmd", ".msi", ".apk", ".jar",
                        ".js", ".vbs", ".ps1", ".iso", ".dmg")

# Brand -> registrable domains that legitimately belong to it.
BRANDS: Dict[str, set] = {
    "paypal": {"paypal.com", "paypal.me"},
    "google": {"google.com", "google.com.pk", "google.co.uk", "googleapis.com",
               "gstatic.com", "goo.gl"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "outlook.com",
                  "microsoftonline.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.co.uk", "amazonaws.com"},
    "facebook": {"facebook.com", "fb.com", "fb.me"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com", "whatsapp.net", "wa.me"},
    "netflix": {"netflix.com"},
    "dhl": {"dhl.com", "dhl.de"},
    "fedex": {"fedex.com"},
    "binance": {"binance.com"},
    "easypaisa": {"easypaisa.com.pk"},
    "jazzcash": {"jazzcash.com.pk"},
    "hbl": {"hbl.com"},
    "meezanbank": {"meezanbank.com"},
    "nadra": {"nadra.gov.pk"},
}
# Real words that happen to sit one letter away from a brand name.
LOOKALIKE_IGNORE = {"finance", "finances", "financed"}
LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "$": "s"})


def _ind(name: str, severity: str, description: str, category: str) -> dict:
    return {"name": name, "severity": severity,
            "description": description, "category": category}


def _invalid(url: str, message: str) -> dict:
    return {"valid": False, "normalized_url": url, "domain": None,
            "indicators": [], "error": message}


def edit_distance(a: str, b: str) -> int:
    """Classic Levenshtein distance (small strings only)."""
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def registrable_domain(host: str) -> str:
    """Approximate eTLD+1 without a public-suffix list (good enough here)."""
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if len(labels[-1]) == 2 and labels[-2] in SECOND_LEVEL_LABELS:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _scripts(text: str) -> set:
    found = set()
    for ch in text:
        if ch.isalpha():
            found.add(unicodedata.name(ch, "UNKNOWN").split(" ")[0])
    return found


def _parse(url: str) -> Tuple[Optional[dict], Optional[str]]:
    """Return (parts, error). parts has scheme, host, port, rest, assumed."""
    text = url.strip()
    if not text:
        return None, "The URL is empty."
    if len(text) > MAX_URL_LENGTH:
        return None, "The URL is too long."
    if any(ord(c) < 32 or ord(c) == 127 for c in text) or " " in text:
        return None, "The URL contains spaces or control characters."
    assumed = False
    if "://" not in text:
        if re.match(r"^[a-zA-Z][a-zA-Z0-9+.\-]*:(?!\d)", text):
            return None, "Only http and https links are supported."
        text, assumed = "http://" + text.lstrip("/"), True
    try:
        parts = urlsplit(text)
        port = parts.port
        host = parts.hostname
    except ValueError:
        return None, "The URL is malformed."
    if parts.scheme.lower() not in ("http", "https"):
        return None, "Only http and https links are supported."
    if not host:
        return None, "The URL does not contain a host name."
    host = host.lower().rstrip(".")
    return {"scheme": parts.scheme.lower(), "host": host, "port": port,
            "parts": parts, "assumed": assumed}, None


def analyze_url(url: str) -> dict:
    try:
        return _analyze(url)
    except Exception:  # noqa: BLE001 - contract: never raise
        return _invalid(str(url)[:200], "The URL could not be analyzed.")


def _analyze(url: str) -> dict:
    info, error = _parse(url)
    if error:
        return _invalid(url, error)
    host, scheme, port, parts = info["host"], info["scheme"], info["port"], info["parts"]
    ind: List[dict] = []

    # --- host validity: IP address or a proper domain name -----------------
    is_ip = False
    try:
        ip = ipaddress.ip_address(host)
        is_ip = True
        ind.append(_ind("IP address used instead of a domain", "high",
                        "The link points to a raw IP address, which legitimate "
                        "services rarely use for sign-in pages.",
                        "url_characteristics"))
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            ind.append(_ind("Private or local network address", "medium",
                            "The address belongs to a private network and cannot "
                            "be a public website.", "url_characteristics"))
    except ValueError:
        pass

    ascii_host = host
    if not is_ip:
        if re.fullmatch(r"(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}", host):
            ind.append(_ind("Obfuscated IP address", "high",
                            "The host is written as a number or in hexadecimal to "
                            "hide that it is an IP address.", "obfuscation"))
            is_ip = True
        else:
            try:
                ascii_host = host.encode("idna").decode("ascii")
            except UnicodeError:
                return _invalid(url, "The domain name is not valid.")
            labels = ascii_host.split(".")
            if len(labels) < 2 or any(
                not l or len(l) > 63 or not re.fullmatch(r"[a-z0-9-]+", l)
                or l.startswith("-") or l.endswith("-") for l in labels
            ):
                return _invalid(url, "The URL does not contain a valid domain name.")
            if re.fullmatch(r"\d+", labels[-1]):
                return _invalid(url, "The URL does not contain a valid domain name.")

    domain = ascii_host
    reg = registrable_domain(domain) if not is_ip else domain
    labels = domain.split(".") if not is_ip else []

    # --- homograph / punycode -------------------------------------------
    if not is_ip and any(l.startswith("xn--") for l in labels):
        try:
            shown = domain.encode("ascii").decode("idna")
        except UnicodeError:
            shown = domain
        scripts = _scripts(shown)
        if len(scripts - {"UNKNOWN"}) > 1:
            ind.append(_ind("Mixed alphabets in domain", "high",
                            "The domain mixes letters from different alphabets, a "
                            "common trick to imitate a real site.", "impersonation"))
        else:
            ind.append(_ind("Internationalized (punycode) domain", "medium",
                            "The domain uses non-English characters that can look "
                            "like ordinary letters.", "impersonation"))

    # --- credentials in the URL ---------------------------------------------
    if "@" in (parts.netloc or ""):
        ind.append(_ind("User info (@) in the address", "high",
                        "Text before an @ sign is ignored by browsers; attackers use "
                        "it to show a trusted name before the real host.",
                        "obfuscation"))

    # --- structure ----------------------------------------------------------
    if not is_ip:
        tld = labels[-1]
        if tld in RISKY_TLDS:
            ind.append(_ind("Frequently abused top-level domain", "low",
                            f"The .{tld} ending is cheap and often used in scams. "
                            "Many legitimate sites exist there too.",
                            "url_characteristics"))
        extra = len(labels) - len(reg.split("."))
        if extra >= 3:
            ind.append(_ind("Many subdomains", "medium",
                            "The address has several subdomain levels, often used to "
                            "bury the real domain.", "url_characteristics"))
        hyphens = sum(
            l[4:].count("-") if l.startswith("xn--") else l.count("-") for l in labels
        )
        if hyphens >= 3:
            ind.append(_ind("Many hyphens in domain", "low",
                            "Several hyphens in a domain name are typical of "
                            "throwaway scam domains.", "url_characteristics"))
        digits = sum(ch.isdigit() for ch in reg.split(".")[0])
        if digits >= 4:
            ind.append(_ind("Many digits in domain", "low",
                            "The domain name contains many digits.",
                            "url_characteristics"))
        if reg in SHORTENERS or domain in SHORTENERS:
            ind.append(_ind("URL shortener hides the destination", "medium",
                            "The real destination cannot be seen from a shortened "
                            "link.", "obfuscation"))

    if scheme == "http" and not info["assumed"]:
        ind.append(_ind("Connection is not encrypted (HTTP)", "low",
                        "The link does not use HTTPS. Note: HTTPS alone does not "
                        "make a site trustworthy.", "url_characteristics"))
    if port not in (None, 80, 443):
        ind.append(_ind("Unusual port number", "low",
                        f"The link uses port {port}, which ordinary websites "
                        "rarely do.", "url_characteristics"))
    if len(url) > 150:
        ind.append(_ind("Very long URL", "low",
                        "Very long links can hide the important part of the "
                        "address.", "url_characteristics"))

    # --- impersonation of known brands -------------------------------------
    if not is_ip:
        tokens = set(re.split(r"[.\-]", domain))
        reg_name = reg.split(".")[0]
        for brand, legit in BRANDS.items():
            if reg in legit:
                continue
            if brand in tokens:
                ind.append(_ind("Brand name used in a misleading position", "high",
                                f"The domain mentions \"{brand}\" but is not an "
                                f"official {brand} domain.", "impersonation"))
                break
            cleaned = reg_name.translate(LEET).replace("rn", "m").replace("vv", "w")
            lookalike = cleaned == brand and reg_name != brand
            close = len(brand) >= 6 and any(
                t not in LOOKALIKE_IGNORE and edit_distance(t, brand) == 1
                for t in tokens | {reg_name}
            )
            if lookalike or close:
                ind.append(_ind("Look-alike of a well-known brand", "high",
                                f"The domain looks like a misspelling of \"{brand}\".",
                                "impersonation"))
                break

    # --- path, query and obfuscation ------------------------------------------
    path_query = unquote(parts.path + "?" + parts.query).lower()
    hits = sorted({k for k in KEYWORDS if k in path_query or k in domain})
    if len(hits) >= 2:
        ind.append(_ind("Sensitive wording in the link", "medium",
                        "The link contains several words used in phishing: "
                        + ", ".join(hits[:4]) + ".", "url_characteristics"))
    elif len(hits) == 1:
        ind.append(_ind("Sensitive wording in the link", "low",
                        f"The link contains the word \"{hits[0]}\", which is common "
                        "in phishing but also in real sites.", "url_characteristics"))

    if parts.path.lower().endswith(DANGEROUS_EXTENSIONS):
        ind.append(_ind("Link to a downloadable program", "medium",
                        "The link points directly to a file type that can run code.",
                        "url_characteristics"))

    encoded = len(re.findall(r"%[0-9a-fA-F]{2}", url))
    if "%25" in url or encoded >= 4:
        ind.append(_ind("Heavy percent-encoding", "medium",
                        "Many encoded characters can disguise the real address.",
                        "obfuscation"))

    params = parse_qsl(parts.query, keep_blank_values=True)
    if any(k.lower() in REDIRECT_PARAMS and v.lower().startswith(("http", "//"))
           for k, v in params) or re.search(r"https?://", unquote(parts.path), re.I):
        ind.append(_ind("Embedded redirect to another address", "medium",
                        "The link contains another web address, which can send you "
                        "somewhere unexpected.", "obfuscation"))
    if any(k.lower() in SENSITIVE_PARAMS for k, _ in params):
        ind.append(_ind("Sensitive data in the link", "medium",
                        "The link carries passwords, codes or tokens in its address.",
                        "url_characteristics"))

    # de-duplicate by name, keep order
    seen, unique = set(), []
    for item in ind:
        if item["name"] not in seen:
            seen.add(item["name"])
            unique.append(item)

    netloc = domain + (f":{port}" if port not in (None, 80, 443) else "")
    normalized = urlunsplit((scheme, netloc, parts.path or "/", parts.query, ""))
    return {"valid": True, "normalized_url": normalized, "domain": domain,
            "indicators": unique, "error": None,
            "registrable_domain": reg, "is_ip": is_ip}