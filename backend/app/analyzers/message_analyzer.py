"""Message analyzer (Member 3): rule-based scam-wording detection.
 
    analyze_message(content, language="en")
        -> {"indicators": [...], "extracted_urls": [...], "sanitized_excerpt": str}
 
The analyzer finds MEASURABLE warning signs (urgency, threats, requests for
credentials or money, impersonation...). It does not decide whether the message
is a scam: that is the risk engine's job. It never raises and never calls a
network service.
"""
import re
import unicodedata
from dataclasses import dataclass
from typing import Dict, List, Tuple
 
ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff"), None)
LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "@": "a", "$": "s"})
NEGATION = re.compile(
    r"(do not|don't|never|dont|won't|will not|should not|shouldn't)\s+"
    r"(share|disclose|give|tell|reveal|provide)[^.!?\n]{0,40}$", re.I)
 
 
@dataclass(frozen=True)
class Rule:
    key: str
    name: str
    category: str
    severity: str
    description: str
    pattern: "re.Pattern"
    check_negation: bool = False
 
 
def _r(key, name, category, severity, description, pattern, neg=False) -> Rule:
    return Rule(key, name, category, severity, description,
                re.compile(pattern, re.I), neg)
 
 
RULES: List[Rule] = [
    _r("urgency", "Urgency or time pressure", "urgency", "medium",
       "The message pushes you to act quickly, which stops you from thinking.",
       r"\b(urgent(ly)?|immediately|right now|asap|act now|last warning|final notice|"
       r"within \d+ ?(hours?|hrs?|minutes?|mins?)|expires? (today|soon|in)|"
       r"today only|limited time|before it'?s too late)\b"),
    _r("threat", "Threat of account problems or penalties", "urgency", "medium",
       "The message threatens suspension, closure, fines or legal trouble.",
       r"\b(account (will be |has been |is )?(suspend(ed)?|block(ed)?|clos(ed|ure)|"
       r"deactivat(ed)?|terminat(ed)?|lock(ed)?|restrict(ed)?)|legal action|"
       r"arrest(ed)?|penalt(y|ies)|blacklist(ed)?|frozen|will be (deleted|disabled))\b"),
    _r("credential", "Request for login or personal verification details", "credential_payment",
       "high", "The message asks for passwords, codes, card details or identity "
       "verification.",
       r"\b(password|passcode|pin code|one[- ]time (password|code)|otp|cvv|cvc|"
       r"security code|login (details|credentials)|card (number|details)|"
       r"account number|social security|cnic|"
       r"(verify|confirm|update|validate) your (account|identity|details|information|"
       r"billing|payment|card|bank))\b", neg=True),
    _r("payment", "Request for money or untraceable payment", "credential_payment",
       "high", "The message asks for gift cards, wire transfers, crypto or advance fees.",
       r"\b(gift cards?|wire transfer|western union|moneygram|bitcoin|btc|usdt|"
       r"crypto(currency)?|send (money|payment)|processing (fee|charges)|release fee|"
       r"advance fee|bank (transfer|details)|easypaisa|jazzcash|cash ?app|"
       r"pay (now|immediately))\b"),
    _r("prize", "Unexpected prize, refund or windfall", "credential_payment", "medium",
       "The message promises money or prizes you did not ask for.",
       r"\b(you (have )?won|lottery|prize|claim your (prize|reward|refund|gift)|"
       r"unclaimed (funds|refund)|inheritance|guaranteed returns?|double your|"
       r"investment opportunity|bisp|ehsaas|cash reward)\b"),
    _r("authority", "Claims to be a bank, courier or authority", "impersonation", "medium",
       "The message uses the name of an organisation people trust.",
       r"\b(customer (care|support|service)|security (team|department|alert)|"
       r"fraud (department|team|alert)|bank(ing)? (officer|team|department)|"
       r"tax (department|authority)|fbr|nadra|state bank|irs|hmrc|"
       r"microsoft support|apple support|amazon (support|security)|"
       r"delivery (failed|attempt)|parcel|courier|dhl|fedex|paypal|netflix)\b"),
    _r("greeting", "Generic greeting", "impersonation", "low",
       "Real organisations usually address you by name.",
       r"\bdear (customer|user|client|member|account holder|valued customer|sir|madam|"
       r"sir/madam|friend)\b"),
    _r("click", "Asks you to click a link or open an attachment", "other", "low",
       "Scam messages usually rely on a link or file to do the damage.",
       r"\b(click (the |on |this )?(link|here|below)|tap (the |on )?link|"
       r"open (the |this )?(link|attachment)|download (the |this )?(attachment|file|app))\b"),
    _r("secrecy", "Asks you to keep it secret", "urgency", "low",
       "Secrecy requests stop you from asking someone you trust.",
       r"\b(do not tell|don'?t tell|keep (this|it) (secret|confidential)|"
       r"tell no one|between us)\b"),
    _r("roman_urdu", "Pressure or prize wording in Roman Urdu", "urgency", "medium",
       "Urgent or prize wording in Roman Urdu commonly used in scam SMS.",
       r"\b(foran|jaldi|account (band|block)|inaam|inam|mubarak ho|kamyab)\b"),
    _r("injection", "Text that tries to instruct an AI system", "other", "medium",
       "The message contains wording aimed at manipulating automated tools.",
       r"\b(ignore (all |any )?(previous|prior|above) (instructions|prompts)|"
       r"disregard (the )?(system|previous) (prompt|instructions)|system prompt|"
       r"you are now|act as (an?|the) )\b"),
]
 
URL_PATTERN = re.compile(
    r"(?i)\b(?:https?://|www\.)[^\s<>\"'`]+|"
    r"\b[a-z0-9][a-z0-9-]{0,62}(?:\.[a-z0-9-]{1,63})*\."
    r"(?:com|net|org|info|xyz|top|ly|me|io|co|pk|in|uk|us|ru|cn|site|online|click|"
    r"link|live|shop|store|app|support|help|tk|ml|ga|cf|gq|icu|vip|club|biz|cc|to|gl|"
    r"ee|is|tech|cyou|buzz|work)(?:/[^\s<>\"'`]*)?(?![a-z0-9.-])"
)
TRAILING = ".,;:!?)]}'\""
EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
LONG_NUMBER = re.compile(r"(?<!\w)(?:\d[ -]?){6,}\d(?!\w)")
SHORT_CODE = re.compile(r"(?<![\w.])\d{4,6}(?![\w.])")
CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
 
 
def _normalize(content: str) -> Tuple[str, bool]:
    text = unicodedata.normalize("NFKC", content)
    hidden = bool(text.translate(ZERO_WIDTH) != text)
    text = text.translate(ZERO_WIDTH)
    text = CONTROL.sub(" ", text)
    return re.sub(r"[ \t]+", " ", text).strip(), hidden
 
 
def _deobfuscate(text: str) -> str:
    """Undo simple character swaps such as 'v3rify' or 'p@ssword'."""
    def fix(match: "re.Match") -> str:
        word = match.group(0)
        if re.search(r"[A-Za-z]", word) and re.search(r"[0-9@$]", word):
            return word.translate(LEET)
        return word
    return re.sub(r"\S+", fix, text)
 
 
WARNING_CONTEXT = re.compile(
    r"\b(never|do not|don't|dont) (share|disclose|give|reveal|tell)\b", re.I)
REQUEST_VERBS = ("verify", "confirm", "update", "validate")
 
 
def _matches(rule: Rule, text: str, warning: bool = False) -> List[str]:
    """Return matched snippets. Genuine 'never share your OTP' warnings are skipped."""
    found = []
    for m in rule.pattern.finditer(text):
        hit = m.group(0).lower()
        if rule.check_negation:
            if NEGATION.search(text[max(0, m.start() - 60):m.start()]):
                continue
            if warning and not hit.startswith(REQUEST_VERBS):
                continue
        found.append(hit)
    return found
 
 
def extract_urls(text: str, limit: int = 10) -> List[str]:
    seen: Dict[str, None] = {}
    for m in URL_PATTERN.finditer(EMAIL.sub(" ", text)):
        url = m.group(0).rstrip(TRAILING)
        if "@" in url and not url.lower().startswith(("http", "www")):
            continue  # looks like an e-mail address
        if url and url not in seen:
            seen[url] = None
        if len(seen) >= limit:
            break
    return list(seen)
 
 
def sanitize_excerpt(text: str, limit: int = 500) -> str:
    """Mask personal data and strip prompt-injection wording before any reuse."""
    out = EMAIL.sub("[email]", text)
    out = re.sub(r"(https?://[^\s?#]+)[?#]\S*", r"\1?[...]", out)
    out = LONG_NUMBER.sub("[number]", out)
    out = SHORT_CODE.sub("[code]", out)
    for rule in RULES:
        if rule.key == "injection":
            out = rule.pattern.sub("[removed]", out)
    out = re.sub(r"\s+", " ", out).strip()
    return out[:limit]
 
 
def analyze_message(content: str, language: str = "en") -> dict:
    try:
        return _analyze(content)
    except Exception:  # noqa: BLE001 - contract: never raise
        return {"indicators": [], "extracted_urls": [], "sanitized_excerpt": ""}
 
 
def _analyze(content: str) -> dict:
    text, hidden = _normalize(str(content))
    deob = _deobfuscate(text)
    indicators: List[dict] = []
    obfuscated_only = False
    urls = extract_urls(text)
    warning = bool(WARNING_CONTEXT.search(text)) and not urls
 
    for rule in RULES:
        direct = _matches(rule, text, warning)
        hits = direct
        if not direct:
            hits = _matches(rule, deob, warning)
            obfuscated_only = obfuscated_only or bool(hits)
        if hits:
            shown = ", ".join(f"\u201c{h[:30]}\u201d" for h in list(dict.fromkeys(hits))[:3])
            indicators.append({"name": rule.name, "severity": rule.severity,
                               "description": f"{rule.description} (found: {shown})",
                               "category": rule.category})
 
    if obfuscated_only:
        indicators.append({"name": "Disguised wording (character swaps)", "severity": "medium",
                           "description": "Letters were replaced by digits or symbols, "
                           "a trick used to slip past filters.", "category": "obfuscation"})
    if hidden:
        indicators.append({"name": "Hidden characters in the text", "severity": "medium",
                           "description": "The message contains invisible characters "
                           "sometimes used to hide wording.", "category": "obfuscation"})
    letters = [c for c in text if c.isalpha()]
    if len(letters) >= 20 and sum(c.isupper() for c in letters) / len(letters) > 0.6:
        indicators.append({"name": "Mostly capital letters", "severity": "low",
                           "description": "Shouting in capitals is a common pressure tactic.",
                           "category": "urgency"})
    if text.count("!") >= 3:
        indicators.append({"name": "Many exclamation marks", "severity": "low",
                           "description": "Repeated exclamation marks add artificial urgency.",
                           "category": "urgency"})
 
    return {"indicators": indicators, "extracted_urls": urls,
            "sanitized_excerpt": sanitize_excerpt(text)}
