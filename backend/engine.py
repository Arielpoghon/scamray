"""ScamRay — deterministic red-flag engine.

The engine, not the LLM, decides. Every flag carries the exact quoted evidence
and a human explanation, so a verdict can always be audited. Written from a
blank slate for LaunchHacks V (Dec 11-15, 2026).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field, asdict
from typing import Optional

MAX_MESSAGE_CHARS = 4000

# --------------------------------------------------------------------------
# Data model
# --------------------------------------------------------------------------


@dataclass
class Flag:
    id: str
    type: str          # e.g. "url", "urgency", "payment", "credential", ...
    title: str         # short headline shown in the UI
    evidence: str      # exact quote from the message
    why: str           # plain-language explanation of the danger
    weight: int        # contribution to the risk score

    def to_dict(self) -> dict:
        return asdict(self)


# --------------------------------------------------------------------------
# Reference data
# --------------------------------------------------------------------------

# Official domains of brands scammers most often impersonate.
BRAND_DOMAINS = {
    "paypal": "paypal.com",
    "google": "google.com",
    "microsoft": "microsoft.com",
    "apple": "apple.com",
    "amazon": "amazon.com",
    "netflix": "netflix.com",
    "facebook": "facebook.com",
    "instagram": "instagram.com",
    "whatsapp": "whatsapp.com",
    "chase": "chase.com",
    "wellsfargo": "wellsfargo.com",
    "bankofamerica": "bankofamerica.com",
    "dhl": "dhl.com",
    "fedex": "fedex.com",
    "ups": "ups.com",
    "usps": "usps.com",
    "mpesa": "mpesa.safaricom.co.ke",
    "safaricom": "safaricom.co.ke",
    "coinbase": "coinbase.com",
    "binance": "binance.com",
}

# Domains that legitimately contain a brand name inside a longer host are
# judged by their registrable domain (last two labels), not by substring.
SUFFIX_EXCEPTIONS = {"co.uk", "co.ke", "com.au", "com.ng", "co.za", "org.uk", "ac.uk"}

SUSPICIOUS_TLDS = {
    ".zip", ".top", ".xyz", ".click", ".loan", ".work", ".bar", ".rest",
    ".live", ".icu", ".cam", ".surf", ".gq", ".tk", ".ml", ".cf", ".country",
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "cutt.ly", "is.gd", "rb.gy", "shorturl.at",
    "ow.ly", "buff.ly", "rebrand.ly", "tiny.cc", "s.id", "shorte.st",
}

URL_RE = re.compile(
    r"(?:https?://|www\.)[^\s<>\"')\]]+|[a-z0-9][a-z0-9.-]*\.(?:com|net|org|io|co|ke|uk|za|ng|in|info|biz|online|site|shop|top|xyz|zip|click|loan|live|icu|rest|bar|work|surf|cam|app|dev|me|cc|tk|ml|gq|cf|to|st|at|ly|gy|gd|cc)\b[^\s<>\"')\]]*",
    re.IGNORECASE,
)

IP_HOST_RE = re.compile(r"^https?://\d{1,3}(?:\.\d{1,3}){3}", re.IGNORECASE)
PUNYCODE_RE = re.compile(r"(^|\.)xn--", re.IGNORECASE)
USERINFO_RE = re.compile(r"^https?://[^/@:\s]+:[^/@\s]+@", re.IGNORECASE)


def _levenshtein(a: str, b: str) -> int:
    """Classic dynamic-programming edit distance (single-row variant)."""
    if a == b:
        return 0
    if not a or not b:
        return max(len(a), len(b))
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _registrable_domain(host: str) -> str:
    """Return the registrable domain (roughly the eTLD+1) of a hostname."""
    labels = [l for l in host.lower().split(".") if l]
    if len(labels) >= 3 and ".".join(labels[-2:]) in SUFFIX_EXCEPTIONS:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:]) if len(labels) >= 2 else host.lower()


def extract_urls(text: str) -> list[str]:
    """Pull candidate URLs out of free text."""
    out = []
    for m in URL_RE.finditer(text):
        u = m.group(0).rstrip(".,!?;:'\"")
        out.append(u)
    return out


def _host_of(url: str) -> str:
    u = url if "://" in url else "http://" + url
    m = re.match(r"[a-z]+://([^/:?#]+)", u, re.IGNORECASE)
    return m.group(1).lower() if m else ""


# --------------------------------------------------------------------------
# URL-layer detectors
# --------------------------------------------------------------------------


def detect_url_flags(text: str, brands_seen: set[str]) -> list[Flag]:
    flags: list[Flag] = []
    urls = extract_urls(text)
    for url in urls:
        host = _host_of(url)
        if not host:
            continue
        rd = _registrable_domain(host)

        if IP_HOST_RE.match(url):
            flags.append(Flag(
                id=f"url-raw-ip-{len(flags)}", type="url",
                title="Link goes to a bare IP address",
                evidence=url[:120],
                why="Real banks and shops own proper domain names. A link that points "
                    "straight to numbers (an IP address) is a classic phishing host.",
                weight=20))
        if PUNYCODE_RE.search(host):
            flags.append(Flag(
                id=f"url-punycode-{len(flags)}", type="url",
                title="Domain uses punycode (lookalike characters)",
                evidence=host,
                why="Punycode hosts (xn--) can render as characters that mimic a real "
                    "brand's alphabet while being a completely different domain.",
                weight=15))
        if USERINFO_RE.match(url):
            flags.append(Flag(
                id=f"url-userinfo-{len(flags)}", type="url",
                title="Link hides credentials inside it",
                evidence=url[:120],
                why="A 'user:password@host' URL is sometimes used to disguise the real "
                    "destination in front of an unsuspecting victim.",
                weight=15))
        if rd in SHORTENERS:
            flags.append(Flag(
                id=f"url-shortener-{len(flags)}", type="url",
                title="Shortened link hides the destination",
                evidence=url[:120],
                why="Shorteners are often abused in phishing because you cannot see where "
                    "you will actually land until you are already there.",
                weight=8))
        for brand, official in BRAND_DOMAINS.items():
            if brand in brands_seen:
                if rd == official:
                    continue
                # Brand appears in the host but the registrable domain is different.
                if brand in rd and rd != official:
                    flags.append(Flag(
                        id=f"url-brand-in-host-{len(flags)}", type="url",
                        title=f"Link pretends to involve {brand} but the domain is {rd}",
                        evidence=host,
                        why=f"Only {official} is {brand}'s real site. Anyone can put a brand "
                            "name inside a longer domain they registered yesterday.",
                        weight=25))
                    break
                # Typosquat: one or two edits away from the official name.
                base = official.split(".")[0]
                if len(base) >= 5 and _levenshtein(rd.split(".")[0], base) in (1, 2) \
                        and rd != official and rd.split(".")[0] != base:
                    flags.append(Flag(
                        id=f"url-typosquat-{len(flags)}", type="url",
                        title="Lookalike domain imitates a known brand",
                        evidence=f"{rd}  (vs the real {official})",
                        why="Swapped letters (rn→m, 0→o, 1→l) create a near-identical "
                            "domain that is easy to read as the real thing on a phone.",
                        weight=45))
                    break
        if any(rd.endswith(t) for t in SUSPICIOUS_TLDS):
            flags.append(Flag(
                id=f"url-tld-{len(flags)}", type="url",
                title="Link ends in a TLD common in scams",
                evidence=rd,
                why="Cheap, loosely-registered TLDs are over-represented in phishing "
                    "campaigns compared to .com or country TLDs.",
                weight=12))
        if url.lower().startswith("http://") and not url.lower().startswith("http://localhost"):
            flags.append(Flag(
                id=f"url-insecure-{len(flags)}", type="url",
                title="Link uses plain http, not https",
                evidence=url[:120],
                why="Anything typed into a plain http page travels unencrypted. Legit "
                    "bank and shopping links are practically always https.",
                weight=6))
    return flags


# --------------------------------------------------------------------------
# Text-layer detectors
# --------------------------------------------------------------------------

# Phrases that instruct the reader to hand over a code/PIN. The negative
# guard keeps legitimate "never share this code" advice out of the match.
OTP_HARVEST_RE = re.compile(
    r"\b(send|reply|share|give|provide|text|forward)\b[^.\n]{0,40}\b(code|codes|otp|pin|password|cvv)\b",
    re.IGNORECASE,
)
NEGATIVE_GUARD_RE = re.compile(
    r"\b(never|do not|don'?t)\b[^.\n]{0,25}\b(share|send|give|reveal|disclose)\b",
    re.IGNORECASE,
)
URGENCY_RE = re.compile(
    r"\b(act now|immediately|right now|within (?:24|12|48|1) hours?|expires today|final notice|"
    r"final warning|last warning|last chance|don'?t (?:ignore|delay)|time[- ]sensitive|urgent)\b",
    re.IGNORECASE,
)
THREAT_RE = re.compile(
    r"\b(account (?:will be )?(?:suspended|closed|locked|blocked|frozen|terminated)|"
    r"legal action|law enforcement|arrest|warrant|lawsuit|deportation|unauthorized (?:login )?attempt|"
    r"verify your (?:identity|account)|account security)\b",
    re.IGNORECASE,
)
PAYMENT_RE = re.compile(
    r"\b(gift ?cards?|itunes card|google ?play card|steam card|wire transfer|western union|"
    r"moneygram|processing fee|clearance fee|unlock fee|delivery fee|registration fee)\b",
    re.IGNORECASE,
)
CRYPTO_PAY_RE = re.compile(
    r"\b(bitcoin|ethereum|usdt|crypto wallet|wallet address|bitcoin address)\b",
    re.IGNORECASE,
)
IMPOSSIBLE_RETURNS_RE = re.compile(
    r"\b(double your (?:money|bitcoin|crypto|investment)|guaranteed (?:returns?|profit)|"
    r"\d{2,3}% (?:return|profit|roi)|risk[- ]free (?:investment|profit)|get rich quick)\b",
    re.IGNORECASE,
)
PRIZE_RE = re.compile(
    r"\b(you (?:have )?won|you(?:'re| are) (?:a )?winner|congratulations[^.\n]{0,30}(won|selected|winner)|"
    r"lottery|prize|claim your|inheritance|beneficiary|next of kin|free (?:iphone|gift|vacation|cruise)|"
    r"lucky (?:winner|draw))\b",
    re.IGNORECASE,
)
CREDENTIAL_VERIFY_RE = re.compile(
    r"\b(click(?:ing)? (?:the )?link|(?:click|tap|open)[^.\n]{0,30}link)[^.\n]{0,40}\b"
    r"(verify|confirm|validate|update|restore|unlock|review)\b|\bconfirm your (?:password|pin|identity|details?)\b",
    re.IGNORECASE,
)
PERSONAL_INFO_RE = re.compile(
    r"\b(social security|ssn|mother'?s maiden name|card number|credit card (?:number|details)|"
    r"cvv|full name (?:and|with) (?:address|dob)|send (?:us )?(?:your )?(?:id|passport|license))\b",
    re.IGNORECASE,
)
TOO_GOOD_RE = re.compile(
    r"\b(work from home[^.\n]{0,30}(\$\d|earn)|earn \$?\d[\d,]* (?:a|per) (?:day|week|hour)|"
    r"no experience (?:needed|required)|passive income|financial freedom|get rich)\b",
    re.IGNORECASE,
)
CONTACT_REDIRECT_RE = re.compile(
    r"\b(whatsapp (?:me|us)|join (?:our|my) (?:whatsapp|telegram)[^.\n]{0,10}[:\s]*\+?\d[\d -]{7,}|"
    r"telegram me|dm me[^.\n]{0,25}(?:number|profile)|call this number|"
    r"reach (?:me|us) (?:on|at|via)[^.\n]{0,25}(?:whatsapp|telegram|\+?\d[\d -]{7,}))\b",
    re.IGNORECASE,
)
GENERIC_GREETING_RE = re.compile(
    r"^\s*(dear (?:customer|client|user|sir\/madam|account holder)|attention (?:customer|user)|"
    r"valued customer)\b",
    re.IGNORECASE | re.MULTILINE,
)
BRAND_MENTION_RE = re.compile(
    r"\b(" + "|".join(BRAND_DOMAINS.keys()) + r")\b",
    re.IGNORECASE,
)


def _match_span(pattern: re.Pattern, text: str) -> str:
    m = pattern.search(text)
    return m.group(0)[:120] if m else ""


def detect_text_flags(text: str) -> list[Flag]:
    flags: list[Flag] = []

    # Split sentences so the negative guard ("never share this code") can
    # neutralise the OTP-harvest pattern inside the same sentence only.
    sentences = re.split(r"(?<=[.!?])\s+|\n", text)
    for s in sentences:
        if OTP_HARVEST_RE.search(s) and not NEGATIVE_GUARD_RE.search(s):
            flags.append(Flag(
                id=f"otp-harvest-{len(flags)}", type="credential",
                title="Asks you to hand over a security code",
                evidence=_match_span(OTP_HARVEST_RE, s),
                why="One-time codes exist so that only YOU can act. No real bank or shop "
                    "ever needs your OTP, PIN or CVV — asking for it is the scam itself.",
                weight=35))
            break

    if URGENCY_RE.search(text):
        flags.append(Flag(
            id="urgency", type="pressure",
            title="Manufactured urgency",
            evidence=_match_span(URGENCY_RE, text),
            why="A ticking clock is social engineering: it pushes you to act before you "
                "think. Legit institutions give you time and multiple ways to verify.",
            weight=10))
    if THREAT_RE.search(text):
        flags.append(Flag(
            id="threat", type="pressure",
            title="Fear or authority pressure",
            evidence=_match_span(THREAT_RE, text),
            why="Fake 'unauthorized attempt' / 'account suspended' notices are designed to "
                "make you click first and question later. Verify in the official app instead.",
            weight=12))
    if PAYMENT_RE.search(text):
        flags.append(Flag(
            id="payment", type="payment",
            title="Unusual payment method requested",
            evidence=_match_span(PAYMENT_RE, text),
            why="Gift cards, wire transfers and 'processing fees' are irreversible and "
                "untraceable — that is exactly why scammers demand them.",
            weight=25))
    if CRYPTO_PAY_RE.search(text):
        flags.append(Flag(
            id="crypto-pay", type="payment",
            title="Wants payment in crypto",
            evidence=_match_span(CRYPTO_PAY_RE, text),
            why="Crypto transfers cannot be reversed. Anyone who insists on paying by "
                "bitcoin is structurally choosing the one rail where you have no recourse.",
            weight=14))
    if IMPOSSIBLE_RETURNS_RE.search(text):
        flags.append(Flag(
            id="impossible-returns", type="payment",
            title="Mathematically impossible returns",
            evidence=_match_span(IMPOSSIBLE_RETURNS_RE, text),
            why="'Double your money' and 'guaranteed returns' do not exist in real "
                "investing — this phrase alone is the signature of a Ponzi or "
                "pig-butchering scam.",
            weight=40))
    if PRIZE_RE.search(text):
        flags.append(Flag(
            id="prize", type="bait",
            title="Too-good-to-be-true bait",
            evidence=_match_span(PRIZE_RE, text),
                why="You cannot win a lottery you never entered. Prizes, inheritances and "
                    "'claim your' offers exist to trigger the next step: pay a small fee.",
            weight=25))
    if CREDENTIAL_VERIFY_RE.search(text):
        flags.append(Flag(
            id="cred-verify", type="credential",
            title="Link 'verification' of your credentials",
            evidence=_match_span(CREDENTIAL_VERIFY_RE, text),
            why="Phishing pages are copies of real login screens. Clicking a link to "
                "'confirm your password' hands your keys straight to the attacker.",
            weight=25))
    if PERSONAL_INFO_RE.search(text):
        flags.append(Flag(
            id="personal-info", type="credential",
            title="Requests sensitive personal details",
            evidence=_match_span(PERSONAL_INFO_RE, text),
            why="Real institutions already have your identity on file and never collect "
                "SSNs or card numbers over chat or email forms.",
            weight=18))
    if TOO_GOOD_RE.search(text):
        flags.append(Flag(
            id="too-good", type="bait",
            title="Get-rich-easy promise",
            evidence=_match_span(TOO_GOOD_RE, text),
            why="Jobs that pay a lot for no skill and no interview are money-mule "
                "recruitment: your bank account launders their money, and you take the fall.",
            weight=20))
    if CONTACT_REDIRECT_RE.search(text):
        has_phone = re.search(r"\+?\d[\d -]{7,}", _match_span(CONTACT_REDIRECT_RE, text) + " " + text)
        flags.append(Flag(
            id="contact-redirect", type="pressure",
            title="Moves you to a private channel",
            evidence=_match_span(CONTACT_REDIRECT_RE, text),
            why="Taking the conversation to WhatsApp or a random phone number removes "
                "the safety of the official channel — support agents never need this.",
            weight=16 if has_phone else 12))
    if GENERIC_GREETING_RE.search(text):
        flags.append(Flag(
            id="generic-greeting", type="impersonation",
            title="Generic greeting",
            evidence=_match_span(GENERIC_GREETING_RE, text),
            why="Your bank knows your name. 'Dear customer' means the sender is spraying "
                "the same bait at thousands of people.",
            weight=8))
    return flags


# --------------------------------------------------------------------------
# Scoring and verdict
# --------------------------------------------------------------------------

VERDICT_SCAM = "SCAM LIKELY"
VERDICT_SUSPICIOUS = "SUSPICIOUS"
VERDICT_CLEAN = "NO MAJOR RED FLAGS"

SCAM_THRESHOLD = 65
SUSPICIOUS_THRESHOLD = 35


def analyze(message: str, claimed_sender: Optional[str] = None) -> dict:
    """Full deterministic analysis of one message."""
    message = (message or "").strip()[:MAX_MESSAGE_CHARS]
    if not message:
        return {
            "verdict": "EMPTY", "score": 0, "flags": [], "summary": "",
            "next_steps": [], "sender_note": None,
        }

    brands_seen = {m.group(0).lower() for m in BRAND_MENTION_RE.finditer(message)}
    url_flags = detect_url_flags(message, brands_seen)
    text_flags = detect_text_flags(message)
    flags = url_flags + text_flags

    score = min(100, sum(f.weight for f in flags))
    # Synergies: the combination is worse than the parts.
    flag_types = {f.type for f in flags}
    if "payment" in flag_types and "pressure" in flag_types:
        score += 10
    if "url" in flag_types and "credential" in flag_types:
        score += 12
    if "payment" in flag_types and "bait" in flag_types:
        score += 15
    if "credential" in flag_types and "pressure" in flag_types:
        score += 12
    score = min(100, score)

    if score >= SCAM_THRESHOLD:
        verdict = VERDICT_SCAM
    elif score >= SUSPICIOUS_THRESHOLD:
        verdict = VERDICT_SUSPICIOUS
    else:
        verdict = VERDICT_CLEAN

    sender_note = None
    if claimed_sender and claimed_sender.strip():
        s = claimed_sender.strip()
        if not re.match(r"^[\w.+@' -]{2,64}$", s):
            sender_note = "Sender name could not be parsed safely; ignored."
        else:
            note_brands = {m.group(0).lower() for m in BRAND_MENTION_RE.finditer(s)}
            mismatch = note_brands - brands_seen
            if mismatch:
                sender_note = (
                    "The sender name mentions a brand that never appears in the message "
                    "itself — impersonation attempts often get this sloppy."
                )

    next_steps = _next_steps(verdict, flags)
    summary = _summary(verdict, score, flags)

    return {
        "verdict": verdict,
        "score": score,
        "flags": [f.to_dict() for f in flags],
        "summary": summary,
        "next_steps": next_steps,
        "sender_note": sender_note,
    }


def _next_steps(verdict: str, flags: list[Flag]) -> list[str]:
    steps = ["Do not reply, and do not tap any link in the message.",
             "If it claims to be your bank or a shop, open their official app or type "
             "the website yourself and check your account there.",
             "Report it: forward phishing texts to 7726 (SPAM) or file at "
             "reportfraud.ftc.gov; in Kenya use the DCI via 0800 722 222."]
    if verdict == VERDICT_CLEAN:
        steps = ["No classic scam patterns were found — still verify via the official "
                 "app or website if it asks you to log in or pay.",
                 "Never approve transfers or share codes you did not initiate."]
    return steps


def _summary(verdict: str, score: int, flags: list[Flag]) -> str:
    n = len(flags)
    if verdict == VERDICT_SCAM:
        head = f"ScamRay found {n} red flag{'s' if n != 1 else ''} totalling a risk score of {score}/100."
        worst = max(flags, key=lambda f: f.weight, default=None)
        if worst:
            head += f" The strongest signal: {worst.title.lower()}."
        head += " Treat this message as hostile: do not click, reply or pay."
        return head
    if verdict == VERDICT_SUSPICIOUS:
        return (f"Some pressure patterns showed up (score {score}/100) but ScamRay did not "
                "find the decisive scam markers. Verify through the official channel before "
                "acting, and stay alert for a follow-up message that adds urgency.")
    return (f"ScamRay found no classic scam patterns in this message (score {score}/100). "
            "Stay careful anyway: scammers keep messages bland until you reply.")
