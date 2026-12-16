"""
QUANT Pre-Send Phishing & Malicious Link Inspection Firewall.
Runs server-side prior to persisting or routing chat messages, group streams, and emails.
Runs client-side and server-side prior to encrypting, persisting, or routing
chat messages (1:1 & Group) and outgoing emails.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import unquote, urlparse

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]")
_DEFANGED_SCHEME_RE = re.compile(r"\bhxxp(s?)(?:\[:\]|:)//", re.IGNORECASE)

_TLD_ALTERNATION = (
    r"com|net|org|io|co|edu|gov|dev|app|xyz|top|tk|ml|ga|cf|gq|click|zip|mov|"
    r"icu|work|support|ru|cn|info|biz|online|site|shop|club|live|link|vip|buzz|"
    r"cc|ws|su|pw|me|pro|in|uk|us|ai|tv|ly|gg|to|kim|loan|win|bid|stream|download|"
    r"racing|party|review|trade|date|faith|science|webcam|men|accountant"
)

URL_EXTRACT_RE = re.compile(
    r"(https?://[^\s\"'<>()]+|(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|co|edu|gov|dev|app|xyz|top|tk|ml|ga|cf|gq|click|zip|mov|icu|work|support|ru|cn)(?:/[^\s\"'<>()]*)?)",
    rf"("
    rf"(?:javascript|vbscript):[^\s\"'<>()]+|"
    rf"data:text/html[^\s\"'<>()]*|"
    rf"(?:https?|hxxps?)://[^\s\"'<>()]+|"
    rf"www\.[a-zA-Z0-9.-]+\.[a-zA-Z]{{2,}}(?:/[^\s\"'<>()]*)?|"
    rf"(?:\d{{1,3}}\.){{3}}\d{{1,3}}(?::\d{{1,5}})?(?:/[^\s\"'<>()]+)|"
    rf"(?:[a-zA-Z0-9-]+\.)+(?:{_TLD_ALTERNATION})(?:/[^\s\"'<>()]*)?"
    rf")",
    re.IGNORECASE,
)

_PROTECTED_BRANDS = (
    "paypal",
    "google",
    "microsoft",
    "apple",
    "amazon",
    "facebook",
    "instagram",
    "whatsapp",
    "telegram",
    "discord",
    "netflix",
    "github",
    "dropbox",
    "protonmail",
    "binance",
    "coinbase",
    "metamask",
    "trustwallet",
    "phantom",
    "ledger",
    "trezor",
    "chase",
    "wellsfargo",
    "bankofamerica",
    "citibank",
    "hsbc",
    "hdfc",
    "icici",
    "axisbank",
    "paytm",
    "phonepe",
    "stripe",
    "ebay",
    "walmart",
    "fedex",
    "cloudflare",
    "linkedin",
    "icloud",
    "office365",
    "outlook",
    "yahoo",
    "steam",
    "roblox",
    "adobe",
    "openai",
    "chatgpt",
    "quant",
)

_HIGH_RISK_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "zip", "mov", "icu", "work", "support",
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "zip", "mov",
    "icu", "work", "support", "buzz", "loan", "win", "bid", "vip", "pw",
}

_SHORTENER_HOSTS = {
    "bit.ly", "tinyurl.com", "t.co", "cutt.ly", "is.gd", "rebrand.ly", "rb.gy", "ow.ly",
    "bit.ly", "tinyurl.com", "t.co", "cutt.ly", "is.gd", "rebrand.ly",
    "rb.gy", "ow.ly", "shorturl.at", "tiny.cc", "v.gd",
}

_DISPOSABLE_TUNNEL_SUFFIXES = (
    "ngrok.io",
    "ngrok-free.app",
    "ngrok.app",
    "trycloudflare.com",
    "serveo.net",
    "localtunnel.me",
    "loca.lt",
    "000webhostapp.com",
    "duckdns.org",
    "no-ip.com",
    "ddns.net",
    "bplaced.net",
    "weebly.com",
    "blogspot.com",
    "firebaseapp.com",
    "web.app",
    "pages.dev",
    "vercel.app",
    "netlify.app",
    "herokuapp.com",
    "workers.dev",
)

_KNOWN_MALICIOUS_DOMAINS = {
    "malware-drop.test",
    "phishing-login.test",
    "evil-phish.com",
    "steal-credentials.net",
    "phishing-test.com",
    "phishing.com",
}

_CREDENTIAL_KEYWORDS = (
    "login", "signin", "sign-in", "verify", "verification", "password", "passwd",
    "wallet", "seed", "recover", "suspend", "security", "auth", "credential", "banking",
    "wallet", "seed", "recover", "recovery", "suspend", "suspended", "security",
    "auth", "credential", "banking", "kyc", "otp", "update", "confirm", "unlock",
    "billing", "claim", "airdrop", "reward", "prize", "nitro", "gift",
)

_EXPLICIT_PHISH_DOMAIN_TOKENS = (
    "phish", "phishing", "malware", "keylogger", "ransom", "carding", "stealer",
)

_LURE_DOMAIN_ACTION_TOKENS = (
    "verify", "verification", "login", "signin", "auth", "kyc", "otp",
    "wallet", "seed", "recover", "recovery", "suspend", "suspended",
    "unlock", "confirm", "billing", "password", "passwd", "update",
    "claim", "airdrop", "reward", "prize", "nitro", "webmail", "secure",
)

_LURE_ACTION_PAIRS = (
    re.compile(
        r"(?:verify|confirm|update|unlock|restore|reactivate|validate).{0,35}(?:account|identity|wallet|kyc|bank|card|password|otp|pin|email|session)",
        re.I,
    ),
    re.compile(
        r"(?:account|wallet|profile|card).{0,30}(?:suspended|locked|restricted|compromised|deactivated|blocked)",
        re.I,
    ),
    re.compile(
        r"(?:claim|redeem|collect).{0,30}(?:reward|prize|bonus|airdrop|gift|nitro|refund)",
        re.I,
    ),
)


def _normalize_obfuscated_text(text: str) -> str:
    cleaned = _ZERO_WIDTH_RE.sub("", str(text or ""))
    cleaned = _DEFANGED_SCHEME_RE.sub(lambda m: f"http{m.group(1)}://", cleaned)
    return cleaned


def levenshtein_distance(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _normalize_homoglyphs(token: str) -> str:
    t = token.lower()
    t = t.replace("rn", "m").replace("vv", "w")
    t = (
        t.replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("4", "a")
        .replace("5", "s")
        .replace("7", "t")
        .replace("@", "a")
    )
    return t


def extract_urls(text: str) -> list[str]:
    if not text:
        return []
    raw_matches = URL_EXTRACT_RE.findall(str(text))
    normalized_text = _normalize_obfuscated_text(text)
    raw_matches = URL_EXTRACT_RE.findall(normalized_text)
    cleaned: list[str] = []
    seen: set[str] = set()
    for match in raw_matches:
        candidate = match.rstrip(".,;:!?)]}\"'")
        low = candidate.lower()
        if "@" in low and not low.startswith(("http://", "https://")):
            idx = text.find(candidate)
            if idx > 0 and text[idx - 1] == "@":
        if "@" in low and not low.startswith(("http://", "https://", "javascript:", "vbscript:", "data:")):
            idx = normalized_text.find(candidate)
            if idx > 0 and normalized_text[idx - 1] == "@":
                continue
        if low.endswith(".local") and not low.startswith(("http://", "https://")):
            continue
        if low not in seen:
            seen.add(low)
            cleaned.append(candidate)
    return cleaned


def _decode_punycode_label(label: str) -> str:
    if label.lower().startswith("xn--"):
        try:
            return label.encode("ascii").decode("idna")
        except Exception:
            return label
    return label


def _contains_non_ascii_spoof(host: str) -> bool:
    return any(ord(ch) > 127 for ch in host)


def _inspect_single_url(raw_url: str) -> dict | None:
    target = str(raw_url or "").strip()
def _has_lure_text(text: str) -> bool:
    if not text:
        return False
    for rx, _, _ in _MAIL_PHISHING_LURE_PATTERNS:
        if rx.search(text):
            return True
    return any(rx.search(text) for rx in _LURE_ACTION_PAIRS)


def _inspect_single_url(raw_url: str, has_lure_context: bool = False) -> dict | None:
    target = _normalize_obfuscated_text(raw_url).strip()
    if not target:
        return None

    low_target = target.lower()
    if low_target.startswith(("javascript:", "vbscript:", "data:text/html")):
        return {
            "url": raw_url,
            "domain": low_target.split(":", 1)[0],
            "category": "MALICIOUS_URI_SCHEME",
            "severity": "CRITICAL",
            "reason": "Executable or script URI scheme blocked to prevent phishing/XSS.",
        }

    has_explicit_http = low_target.startswith("http://")
    normalized_for_parse = target if re.match(r"^https?://", target, re.I) else f"http://{target}"
    try:
        parsed = urlparse(normalized_for_parse)
    except Exception:
        return {
            "url": raw_url,
            "domain": raw_url[:80],
            "category": "MALFORMED_URL",
            "severity": "HIGH",
            "reason": "Malformed or obfuscated URL rejected.",
        }

    netloc = (parsed.netloc or "").strip().lower()
    if not netloc:
        return None

    # 1. Authority '@' obfuscation
    if "@" in netloc:
        real_host = netloc.split("@")[-1].split(":")[0]
        return {
            "url": raw_url,
            "domain": real_host or netloc,
            "category": "AUTHORITY_OBFUSCATION",
            "severity": "CRITICAL",
            "reason": "Deceptive '@' authority obfuscation hides the true destination domain.",
        }

    host = netloc.split(":")[0].strip(".")
    if not host:
        return None

    path_and_query = unquote(f"{parsed.path}?{parsed.query}".lower())

    # 2. Punycode / IDN Homograph spoofing
    labels = [lbl for lbl in host.split(".") if lbl]
    if any(lbl.startswith("xn--") for lbl in labels) or _contains_non_ascii_spoof(host):
        return {
            "url": raw_url,
            "domain": host,
            "category": "PUNYCODE_HOMOGRAPH",
            "severity": "CRITICAL",
            "reason": f"Punycode / IDN homograph domain '{host}' detected and blocked.",
        }

    # 3. Direct IP literal URL check (block external public IPs or private IPs with credential paths)
    is_loopback_host = host in ("localhost", "127.0.0.1", "::1")
    try:
        ip_obj = ipaddress.ip_address(host.strip("[]"))
        is_loopback_host = ip_obj.is_loopback
        if not ip_obj.is_loopback and (not ip_obj.is_private or any(k in path_and_query for k in _CREDENTIAL_KEYWORDS)):
            return {
                "url": raw_url,
                "domain": host,
                "category": "RAW_IP_PHISHING",
                "severity": "HIGH",
                "reason": f"Direct raw IP destination '{host}' blocked as a suspicious credential vector.",
                "reason": f"Direct raw IP destination '{host}' blocked as a suspicious phishing vector.",
            }
    except ValueError:
        pass

    # 4. Known malicious domains
    if host in _KNOWN_MALICIOUS_DOMAINS:
    if host in _KNOWN_MALICIOUS_DOMAINS or any(host.endswith(f".{d}") for d in _KNOWN_MALICIOUS_DOMAINS):
        return {
            "url": raw_url,
            "domain": host,
            "category": "THREAT_INTEL_MATCH",
            "severity": "CRITICAL",
            "reason": f"Domain '{host}' matched QUANT threat intelligence feed.",
            "reason": f"Domain '{host}' matched QUANT threat intelligence blocklist.",
        }

    # 5. Levenshtein & homoglyph typosquatting against major brands
    # 5. Explicit phishing / malicious host tokens (e.g. phishing-site.com, fake-stealer.net)
    host_tokens = [tok for tok in re.split(r"[-.]", host) if tok]
    if any(ex in tok for tok in host_tokens for ex in _EXPLICIT_PHISH_DOMAIN_TOKENS):
        return {
            "url": raw_url,
            "domain": host,
            "category": "PHISHING_DOMAIN_PATTERN",
            "severity": "CRITICAL",
            "reason": f"Explicit phishing/malicious domain pattern detected in '{host}'.",
        }

    # 6. Levenshtein & homoglyph typosquatting against major brands (host & brand+lure in path)
    if len(labels) >= 2:
        tld = labels[-1]
        sld = labels[-2]
        full_tokens = set(re.split(r"[-.]", host))
        full_tokens = set(host_tokens)
        is_genuine_brand_root = any(sld == b and len(labels) <= 3 for b in _PROTECTED_BRANDS)

        for tok in full_tokens:
            if not tok or len(tok) < 4:
                continue
            raw_tok_alpha = re.sub(r"[^a-z]", "", tok)
            homoglyph_tok = _normalize_homoglyphs(tok)
            for brand in _PROTECTED_BRANDS:
                # Exact genuine domain root (e.g. paypal.com, github.com) is allowed
                if sld == brand and len(labels) <= 3:
                    continue
                if tok == brand and sld == brand:
                    continue
                dist_norm = levenshtein_distance(homoglyph_tok, brand)
                dist_raw = levenshtein_distance(raw_tok_alpha, brand)
                if (
                    homoglyph_tok == brand
                    or (len(brand) >= 5 and dist_norm <= 1)
                    or (len(brand) >= 6 and dist_raw <= 1)
                    or (brand in tok and sld != brand and any(k in f"{host}{path_and_query}" for k in _CREDENTIAL_KEYWORDS))
                ):
                    return {
                        "url": raw_url,
                        "domain": host,
                        "category": "TYPOSQUATTING",
                        "severity": "CRITICAL",
                        "reason": f"Lookalike typosquatting targeting protected brand '{brand}'.",
                    }

        # 6. High-risk TLDs + credential terms
        # Brand impersonation inside path on an unrelated domain paired with credential/lure keyword
        if not is_genuine_brand_root and not is_loopback_host:
            for brand in _PROTECTED_BRANDS:
                if brand in path_and_query and any(k in f"{host}{path_and_query}" for k in _CREDENTIAL_KEYWORDS):
                    return {
                        "url": raw_url,
                        "domain": host,
                        "category": "BRAND_IMPERSONATION_PATH",
                        "severity": "CRITICAL",
                        "reason": f"Brand impersonation path targeting '{brand}' on unverified host '{host}'.",
                    }

        # 7. Deceptive credential-lure domain slugs (e.g. verify-account-now.com, kyc-update-bank.info)
        host_sans_tld = ".".join(labels[:-1])
        slug_parts = [p for p in re.split(r"[-.]", host_sans_tld) if p]
        matched_lure_slugs = [p for p in slug_parts if p in _LURE_DOMAIN_ACTION_TOKENS]
        if (
            not is_genuine_brand_root
            and not is_loopback_host
            and (
                len(set(matched_lure_slugs)) >= 2
                or (
                    len(matched_lure_slugs) == 1
                    and len(slug_parts) >= 2
                    and any(k in path_and_query for k in _CREDENTIAL_KEYWORDS)
                )
            )
        ):
            return {
                "url": raw_url,
                "domain": host,
                "category": "PHISHING_DOMAIN_SLUG",
                "severity": "HIGH",
                "reason": f"Deceptive credential-harvesting domain '{host}' detected.",
            }

        # 8. High-risk TLDs + credential terms
        if tld in _HIGH_RISK_TLDS and any(k in f"{host}{path_and_query}" for k in _CREDENTIAL_KEYWORDS):
            return {
                "url": raw_url,
                "domain": host,
                "category": "HIGH_RISK_TLD_CREDENTIAL",
                "severity": "HIGH",
                "reason": f"High-risk '.{tld}' domain paired with credential-harvesting keywords.",
            }

    # 7. Link shorteners + credential keywords, or dangerous credential query params
    if host in _SHORTENER_HOSTS and any(k in path_and_query for k in _CREDENTIAL_KEYWORDS):
    # 9. Link shorteners (obfuscate true destination domain)
    if host in _SHORTENER_HOSTS:
        return {
            "url": raw_url,
            "domain": host,
            "category": "OBFUSCATED_SHORTENER",
            "severity": "HIGH",
            "reason": "Obfuscated URL shortener paired with sensitive credential path.",
            "reason": f"Masked URL shortener '{host}' hides the true destination and is blocked to prevent phishing.",
        }
    if re.search(r"(?:^|[?&])(passwd|password|credential|seed|ssn|redirect=http)=", path_and_query):

    # 10. Disposable / tunnel hosting paired with credential or phishing path
    if any(host == suf or host.endswith(f".{suf}") for suf in _DISPOSABLE_TUNNEL_SUFFIXES):
        if has_lure_context or any(k in f"{host}{path_and_query}" for k in _CREDENTIAL_KEYWORDS):
            return {
                "url": raw_url,
                "domain": host,
                "category": "DISPOSABLE_HOST_PHISHING",
                "severity": "HIGH",
                "reason": f"Temporary tunnel/free host '{host}' paired with credential or verification lure detected.",
            }

    # 11. Suspicious credential query parameters
    if re.search(r"(?:^|[?&])(passwd|password|credential|seed|ssn|otp|pin|redirect=http)=", path_and_query):
        return {
            "url": raw_url,
            "domain": host,
            "category": "CREDENTIAL_HARVEST_PARAMS",
            "severity": "HIGH",
            "reason": "Suspicious credential-harvesting query parameters detected.",
        }

    # 12. Unencrypted explicit HTTP link carrying credential paths
    if has_explicit_http and not is_loopback_host and any(k in path_and_query for k in (
        "login", "signin", "verify", "password", "passwd", "kyc", "otp", "wallet", "seed", "banking", "credential"
    )):
        return {
            "url": raw_url,
            "domain": host,
            "category": "INSECURE_HTTP_CREDENTIAL_LINK",
            "severity": "HIGH",
            "reason": f"Unencrypted HTTP credential link ('{host}') blocked to prevent credential interception.",
        }

    # 13. Social-engineering lure message paired with any external non-loopback URL
    if has_lure_context and not is_loopback_host:
        return {
            "url": raw_url,
            "domain": host,
            "category": "PHISHING_LURE_WITH_LINK",
            "severity": "HIGH",
            "reason": f"Urgent credential or reward lure paired with external link '{host}' detected.",
        }

    return None


def inspect_urls(urls: list[str]) -> tuple[bool, dict | None, list[str]]:
def inspect_urls(urls: list[str], has_lure_context: bool = False) -> tuple[bool, dict | None, list[str]]:
    """Inspects an explicit list of URLs. Returns `(is_safe, blocking_finding, inspected_domains)`."""
    domains: list[str] = []
    for raw in urls:
        u = str(raw or "").strip()
        if not u:
            continue
        norm_u = _normalize_obfuscated_text(u)
        parsed_host = (
            urlparse(u if re.match(r"^https?://", u, re.I) else f"http://{u}")
            urlparse(norm_u if re.match(r"^https?://", norm_u, re.I) else f"http://{norm_u}")
            .netloc.split("@")[-1]
            .split(":")[0]
            .lower()
        )
        if parsed_host and parsed_host not in domains:
            domains.append(parsed_host)
        finding = _inspect_single_url(u)
        finding = _inspect_single_url(u, has_lure_context=has_lure_context)
        if finding:
            return False, finding, domains
    return True, None, domains


def inspect_text_and_urls(text: str = "", extra_urls: list[str] | None = None) -> tuple[bool, dict | None, list[str]]:
def inspect_text_and_urls(
    text: str = "",
    extra_urls: list[str] | None = None,
    has_lure_context: bool = False,
) -> tuple[bool, dict | None, list[str]]:
    """Extracts URLs from text + combines explicit URLs and runs multi-layer phishing inspection."""
    extracted = extract_urls(text or "")
    combined = list(extracted)
    for u in (extra_urls or []):
        su = str(u or "").strip()
        if su and su not in combined:
            combined.append(su)
    lure_flag = bool(has_lure_context or _has_lure_text(text or ""))
    if not combined:
        return True, None, []
    return inspect_urls(combined)
    return inspect_urls(combined, has_lure_context=lure_flag)


_MAIL_PHISHING_LURE_PATTERNS = (
    (
        re.compile(r"(seed\s*phrase|recovery\s*phrase|12[-\s]?word|24[-\s]?word|private\s*key).{0,60}(send|reply|enter|verify|share|submit|confirm)", re.I | re.S),
        "CREDENTIAL_HARVEST_LURE",
        "Sensitive secret/recovery-phrase solicitation pattern detected in outgoing email.",
        "Sensitive secret/recovery-phrase solicitation pattern detected in outgoing content.",
    ),
    (
        re.compile(r"(urgent|immediately|within\s+24\s*hours|account\s+suspended|unauthorized\s+login).{0,80}(password|pin|otp|ssn|bank\s*account|verify\s+your\s+(?:account|identity))", re.I | re.S),
        re.compile(r"(urgent|immediately|within\s+24\s*hours|account\s+suspended|unauthorized\s+login).{0,80}(password|pin|otp|ssn|bank\s*account|verify\s+your\s+(?:account|identity)|click)", re.I | re.S),
        "URGENT_PHISHING_LURE",
        "Coercive urgency paired with credential or identity verification solicitation detected.",
    ),
    (
        re.compile(r"<\s*(?:script|iframe)\b|javascript\s*:", re.I),
        "MALICIOUS_SCRIPT_PAYLOAD",
        "Active HTML/JavaScript injection payload detected inside outgoing email content.",
        "Active HTML/JavaScript injection payload detected inside outgoing content.",
    ),
)


def inspect_mail_payload(
    subject: str = "",
    body: str = "",
    sender_email: str = "",
    recipient_email: str = "",
) -> tuple[bool, dict | None, list[str]]:
    """
    Comprehensive outbound Mail Phishing & Social-Engineering Guard.
    Inspects subject, body, embedded URLs/domains, and address spoofing patterns.
    """
    combined_text = f"{subject or ''}\n{body or ''}"
    is_safe, finding, domains = inspect_text_and_urls(combined_text)
    if not is_safe and finding:
        return False, finding, domains

    # Check recipient / sender email domains for Punycode or non-ASCII homograph spoofing
    for addr_label, addr_val in (("recipient", recipient_email), ("sender", sender_email)):
        clean_addr = str(addr_val or "").strip()
        if "@" in clean_addr:
            domain_part = clean_addr.rsplit("@", 1)[-1].lower()
            labels = [lbl for lbl in domain_part.split(".") if lbl]
            if any(lbl.startswith("xn--") for lbl in labels) or _contains_non_ascii_spoof(domain_part):
                return False, {
                    "url": clean_addr,
                    "domain": domain_part,
                    "category": "PUNYCODE_HOMOGRAPH",
                    "severity": "CRITICAL",
                    "reason": f"Deceptive Punycode / IDN homograph {addr_label} address '{domain_part}' blocked.",
                }, domains

    for rx, cat, msg in _MAIL_PHISHING_LURE_PATTERNS:
        if rx.search(combined_text):
            return False, {
                "url": "",
                "domain": "outbound-content-policy",
                "category": cat,
                "severity": "HIGH",
                "reason": msg,
            }, domains

    return True, None, domains

