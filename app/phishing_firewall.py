"""
QUANT Pre-Send Phishing & Malicious Link Inspection Firewall.
Runs server-side prior to persisting or routing chat messages, group streams, and emails.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import unquote, urlparse

URL_EXTRACT_RE = re.compile(
    r"(https?://[^\s\"'<>()]+|(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|io|co|edu|gov|dev|app|xyz|top|tk|ml|ga|cf|gq|click|zip|mov|icu|work|support|ru|cn)(?:/[^\s\"'<>()]*)?)",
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
    "netflix",
    "github",
    "dropbox",
    "protonmail",
    "binance",
    "coinbase",
    "chase",
    "wellsfargo",
    "bankofamerica",
    "cloudflare",
    "linkedin",
)

_HIGH_RISK_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "zip", "mov", "icu", "work", "support",
}

_SHORTENER_HOSTS = {
    "bit.ly", "tinyurl.com", "t.co", "cutt.ly", "is.gd", "rebrand.ly", "rb.gy", "ow.ly",
}

_KNOWN_MALICIOUS_DOMAINS = {
    "malware-drop.test",
    "phishing-login.test",
    "evil-phish.com",
    "steal-credentials.net",
}

_CREDENTIAL_KEYWORDS = (
    "login", "signin", "sign-in", "verify", "verification", "password", "passwd",
    "wallet", "seed", "recover", "suspend", "security", "auth", "credential", "banking",
)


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
    cleaned: list[str] = []
    seen: set[str] = set()
    for match in raw_matches:
        candidate = match.rstrip(".,;:!?)]}\"'")
        low = candidate.lower()
        if "@" in low and not low.startswith(("http://", "https://")):
            idx = text.find(candidate)
            if idx > 0 and text[idx - 1] == "@":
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
    if not target:
        return None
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
    try:
        ip_obj = ipaddress.ip_address(host.strip("[]"))
        if not ip_obj.is_loopback and (not ip_obj.is_private or any(k in path_and_query for k in _CREDENTIAL_KEYWORDS)):
            return {
                "url": raw_url,
                "domain": host,
                "category": "RAW_IP_PHISHING",
                "severity": "HIGH",
                "reason": f"Direct raw IP destination '{host}' blocked as a suspicious credential vector.",
            }
    except ValueError:
        pass

    # 4. Known malicious domains
    if host in _KNOWN_MALICIOUS_DOMAINS:
        return {
            "url": raw_url,
            "domain": host,
            "category": "THREAT_INTEL_MATCH",
            "severity": "CRITICAL",
            "reason": f"Domain '{host}' matched QUANT threat intelligence feed.",
        }

    # 5. Levenshtein & homoglyph typosquatting against major brands
    if len(labels) >= 2:
        tld = labels[-1]
        sld = labels[-2]
        full_tokens = set(re.split(r"[-.]", host))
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
        return {
            "url": raw_url,
            "domain": host,
            "category": "OBFUSCATED_SHORTENER",
            "severity": "HIGH",
            "reason": "Obfuscated URL shortener paired with sensitive credential path.",
        }
    if re.search(r"(?:^|[?&])(passwd|password|credential|seed|ssn|redirect=http)=", path_and_query):
        return {
            "url": raw_url,
            "domain": host,
            "category": "CREDENTIAL_HARVEST_PARAMS",
            "severity": "HIGH",
            "reason": "Suspicious credential-harvesting query parameters detected.",
        }

    return None


def inspect_urls(urls: list[str]) -> tuple[bool, dict | None, list[str]]:
    """Inspects an explicit list of URLs. Returns `(is_safe, blocking_finding, inspected_domains)`."""
    domains: list[str] = []
    for raw in urls:
        u = str(raw or "").strip()
        if not u:
            continue
        parsed_host = (
            urlparse(u if re.match(r"^https?://", u, re.I) else f"http://{u}")
            .netloc.split("@")[-1]
            .split(":")[0]
            .lower()
        )
        if parsed_host and parsed_host not in domains:
            domains.append(parsed_host)
        finding = _inspect_single_url(u)
        if finding:
            return False, finding, domains
    return True, None, domains


def inspect_text_and_urls(text: str = "", extra_urls: list[str] | None = None) -> tuple[bool, dict | None, list[str]]:
    """Extracts URLs from text + combines explicit URLs and runs multi-layer phishing inspection."""
    extracted = extract_urls(text or "")
    combined = list(extracted)
    for u in (extra_urls or []):
        su = str(u or "").strip()
        if su and su not in combined:
            combined.append(su)
    if not combined:
        return True, None, []
    return inspect_urls(combined)


_MAIL_PHISHING_LURE_PATTERNS = (
    (
        re.compile(r"(seed\s*phrase|recovery\s*phrase|12[-\s]?word|24[-\s]?word|private\s*key).{0,60}(send|reply|enter|verify|share|submit|confirm)", re.I | re.S),
        "CREDENTIAL_HARVEST_LURE",
        "Sensitive secret/recovery-phrase solicitation pattern detected in outgoing email.",
    ),
    (
        re.compile(r"(urgent|immediately|within\s+24\s*hours|account\s+suspended|unauthorized\s+login).{0,80}(password|pin|otp|ssn|bank\s*account|verify\s+your\s+(?:account|identity))", re.I | re.S),
        "URGENT_PHISHING_LURE",
        "Coercive urgency paired with credential or identity verification solicitation detected.",
    ),
    (
        re.compile(r"<\s*(?:script|iframe)\b|javascript\s*:", re.I),
        "MALICIOUS_SCRIPT_PAYLOAD",
        "Active HTML/JavaScript injection payload detected inside outgoing email content.",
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

