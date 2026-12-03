"""15-rule lexical and structural phishing URL heuristic engine."""
from __future__ import annotations

import ipaddress
import math
import re
from typing import Any, Dict, List
from urllib.parse import urlparse

KNOWN_BRANDS = [
    {"name": "paypal", "domains": ["paypal.com"]},
    {"name": "google", "domains": ["google.com", "gmail.com", "googleapis.com"]},
    {"name": "microsoft", "domains": ["microsoft.com", "microsoftonline.com", "live.com", "office.com", "outlook.com"]},
    {"name": "apple", "domains": ["apple.com", "icloud.com"]},
    {"name": "amazon", "domains": ["amazon.com", "amazon.in", "amazon.co.uk", "aws.amazon.com"]},
    {"name": "netflix", "domains": ["netflix.com"]},
    {"name": "facebook", "domains": ["facebook.com", "fb.com", "meta.com"]},
    {"name": "instagram", "domains": ["instagram.com"]},
    {"name": "linkedin", "domains": ["linkedin.com"]},
    {"name": "github", "domains": ["github.com"]},
    {"name": "chase", "domains": ["chase.com"]},
    {"name": "bankofamerica", "domains": ["bankofamerica.com"]},
    {"name": "wellsfargo", "domains": ["wellsfargo.com"]},
    {"name": "citibank", "domains": ["citi.com", "citibank.com"]},
    {"name": "dhl", "domains": ["dhl.com"]},
    {"name": "fedex", "domains": ["fedex.com"]},
    {"name": "usps", "domains": ["usps.com"]},
    {"name": "dropbox", "domains": ["dropbox.com"]},
    {"name": "adobe", "domains": ["adobe.com"]},
    {"name": "coinbase", "domains": ["coinbase.com"]},
    {"name": "binance", "domains": ["binance.com"]},
    {"name": "whatsapp", "domains": ["whatsapp.com"]},
    {"name": "stripe", "domains": ["stripe.com"]},
    {"name": "sbi", "domains": ["onlinesbi.sbi", "sbi.co.in"]},
    {"name": "hdfcbank", "domains": ["hdfcbank.com"]},
]

HIGH_RISK_TLDS = {
    "xyz", "tk", "ml", "ga", "cf", "gq", "top", "click", "link", "zip", "mov",
    "buzz", "work", "country", "kim", "science", "party", "racing", "win",
    "loan", "men", "date", "stream", "download", "bid", "trade", "accountant",
    "review", "vip", "icu", "cyou", "cfd", "sbs", "rest",
}

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rb.gy", "cutt.ly", "rebrand.ly", "shorturl.at", "tiny.cc", "bl.ink",
}

SUSPICIOUS_KEYWORDS = [
    "login", "signin", "sign-in", "verify", "verification", "account", "update",
    "secure", "security", "banking", "confirm", "password", "credential",
    "suspend", "suspended", "urgent", "wallet", "unlock", "billing", "invoice",
    "recovery", "validate", "authenticate", "support-desk", "alert",
]

MULTI_PART_TLDS = {
    "co.uk", "co.in", "com.au", "co.jp", "com.br", "org.uk", "ac.uk", "gov.uk", "gov.in", "net.in"
}


def normalize_leet(text: str) -> str:
    return (
        text.lower()
        .replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("4", "a")
        .replace("5", "s")
        .replace("7", "t")
        .replace("rn", "m")
        .replace("vv", "w")
    )


def levenshtein(a: str, b: str) -> int:
    m, n = len(a), len(b)
    if m == 0:
        return n
    if n == 0:
        return m
    dp = [[0] * (n + 1) for _ in range(m + 1)]
    for i in range(m + 1):
        dp[i][0] = i
    for j in range(n + 1):
        dp[0][j] = j
    for i in range(1, m + 1):
        for j in range(1, n + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost)
    return dp[m][n]


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def parse_host_parts(hostname: str) -> Dict[str, Any]:
    clean = hostname.lower().rstrip(".")
    try:
        ipaddress.ip_address(clean.strip("[]"))
        return {"subdomain": "", "registrable": clean, "sld": clean, "tld": "", "isIp": True, "labels": [clean]}
    except ValueError:
        pass

    labels = [lbl for lbl in clean.split(".") if lbl]
    if len(labels) < 2:
        return {"subdomain": "", "registrable": clean, "sld": clean, "tld": "", "isIp": False, "labels": labels}

    last_two = ".".join(labels[-2:])
    if last_two in MULTI_PART_TLDS and len(labels) >= 3:
        return {
            "subdomain": ".".join(labels[:-3]),
            "registrable": ".".join(labels[-3:]),
            "sld": labels[-3],
            "tld": last_two,
            "isIp": False,
            "labels": labels,
        }
    return {
        "subdomain": ".".join(labels[:-2]),
        "registrable": last_two,
        "sld": labels[-2],
        "tld": labels[-1],
        "isIp": False,
        "labels": labels,
    }


def analyze_url_heuristics(raw_input: str) -> Dict[str, Any]:
    raw = (raw_input or "").strip()
    if not raw:
        raise ValueError("URL cannot be empty.")

    assumed_scheme = False
    candidate = raw
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", candidate):
        candidate = "http://" + candidate
        assumed_scheme = True

    parsed = urlparse(candidate)
    if not parsed.hostname:
        raise ValueError("Invalid URL format. Include a valid hostname (e.g., https://example.com).")

    protocol = parsed.scheme.lower()
    hostname = parsed.hostname.lower()
    port = str(parsed.port) if parsed.port else ""
    pathname = parsed.path or "/"
    search = ("?" + parsed.query) if parsed.query else ""
    has_userinfo = bool(parsed.username or parsed.password or "@" in raw)
    host_parts = parse_host_parts(hostname)

    rules: List[Dict[str, Any]] = []
    categories: Dict[str, int] = {
        "Domain & Identity": 0,
        "Protocol & Network": 0,
        "Obfuscation": 0,
        "Social Engineering": 0,
    }

    def add_rule(rule_id: str, name: str, category: str, status: str, points: int, detail: str) -> None:
        rules.append({
            "id": rule_id,
            "name": name,
            "category": category,
            "status": status,
            "points": points,
            "detail": detail,
        })
        if points > 0:
            categories[category] = categories.get(category, 0) + points

    # 1. Protocol
    if protocol != "https":
        add_rule(
            "https",
            "Unencrypted HTTP Protocol",
            "Protocol & Network",
            "warn" if assumed_scheme else "fail",
            8 if assumed_scheme else 14,
            "No protocol was specified; defaulting to HTTP." if assumed_scheme
            else "Uses unencrypted http:// instead of https://. Legitimate login pages encrypt traffic.",
        )
    else:
        add_rule("https", "HTTPS Encryption Present", "Protocol & Network", "pass", 0, "Uses HTTPS transport encryption.")

    # 2. Raw IP Hostname
    if host_parts["isIp"]:
        add_rule("ip_host", "Raw IP Address Hostname", "Protocol & Network", "fail", 28,
                 f"Uses raw IP address ({hostname}) instead of a registered domain name.")
    else:
        add_rule("ip_host", "Registered Domain Name", "Protocol & Network", "pass", 0,
                 f"Uses domain hostname ({host_parts['registrable']}) rather than a raw IP.")

    # 3. @ Symbol Trick
    if has_userinfo:
        add_rule("at_symbol", 'Embedded "@" Authority Trick', "Obfuscation", "fail", 25,
                 'Contains an "@" symbol that can disguise the true host in the URL authority section.')
    else:
        add_rule("at_symbol", 'No "@" Authority Spoofing', "Obfuscation", "pass", 0,
                 'No embedded userinfo or "@" redirection trick detected.')

    # 4. Punycode / IDN Homograph
    has_punycode = "xn--" in hostname
    has_non_ascii = any(ord(c) > 127 for c in raw)
    if has_punycode or has_non_ascii:
        add_rule("punycode", "IDN Homograph / Punycode Detected", "Obfuscation", "fail", 28,
                 "Contains punycode (xn--) or non-ASCII lookalike characters used in homograph spoofing.")
    else:
        add_rule("punycode", "Standard ASCII Characters", "Obfuscation", "pass", 0,
                 "No punycode or Unicode lookalike characters detected.")

    # 5 & 6. Brand Spoofing & Typosquatting
    official_match = next((b for b in KNOWN_BRANDS if host_parts["registrable"] in b["domains"]), None)
    spoofed_brand = None
    typo_brand = None

    if not official_match and not host_parts["isIp"]:
        sub_lower = host_parts["subdomain"].lower()
        sld_lower = host_parts["sld"].lower()
        sld_norm = normalize_leet(sld_lower)
        sld_tokens = [t for t in sld_lower.split("-") if t]

        for brand in KNOWN_BRANDS:
            bname = brand["name"]
            if sub_lower and (bname in sub_lower or bname in normalize_leet(sub_lower)):
                spoofed_brand = bname
                break

        for brand in KNOWN_BRANDS:
            bname = brand["name"]
            if len(bname) < 4:
                continue
            if bname in sld_lower or bname in sld_norm:
                typo_brand = bname
                break
            candidates = [sld_lower, sld_norm] + sld_tokens + [normalize_leet(t) for t in sld_tokens]
            for cand in candidates:
                if abs(len(cand) - len(bname)) <= 2 and len(cand) >= 4:
                    dist = levenshtein(cand, bname)
                    if 0 < dist <= (2 if len(bname) >= 7 else 1):
                        typo_brand = bname
                        break
            if typo_brand:
                break

    if spoofed_brand:
        add_rule("sub_spoof", "Subdomain Brand Impersonation", "Domain & Identity", "fail", 30,
                 f'Subdomain mentions "{spoofed_brand}", while the true host is "{host_parts["registrable"]}".')
    else:
        add_rule("sub_spoof", "No Subdomain Brand Spoofing", "Domain & Identity", "pass", 0,
                 "Subdomain does not impersonate a monitored major brand.")

    if typo_brand:
        add_rule("typosquat", "Brand Typosquatting / Lookalike Domain", "Domain & Identity", "fail", 30,
                 f'Domain "{host_parts["registrable"]}" closely mimics "{typo_brand}" via lookalike characters or stuffing.')
    else:
        add_rule("typosquat", "No Typosquatting Detected", "Domain & Identity", "pass", 0,
                 f"Matches official domain for {official_match['name']}." if official_match
                 else "Domain does not mimic a monitored brand.")

    # 7. High-Risk TLD
    top_tld = host_parts["tld"].split(".")[-1] if host_parts["tld"] else ""
    if top_tld in HIGH_RISK_TLDS:
        add_rule("risk_tld", "High-Abuse Top-Level Domain", "Domain & Identity", "warn", 15,
                 f'Uses ".{host_parts["tld"]}", a low-cost TLD frequently abused in disposable phishing campaigns.')
    else:
        add_rule("risk_tld", "Standard Top-Level Domain", "Domain & Identity", "pass", 0,
                 f'Uses ".{host_parts["tld"]}", not flagged as a high-abuse disposable TLD.' if host_parts["tld"] else "No TLD.")

    # 8. URL Shortener
    if host_parts["registrable"] in SHORTENER_DOMAINS:
        add_rule("shortener", "URL Shortener Conceals Destination", "Obfuscation", "warn", 18,
                 f'"{host_parts["registrable"]}" masks the true destination URL.')
    else:
        add_rule("shortener", "Direct Destination (Not Shortened)", "Obfuscation", "pass", 0,
                 "Link does not use a known URL shortening service.")

    # 9. Subdomain Depth
    sub_count = len(host_parts["subdomain"].split(".")) if host_parts["subdomain"] else 0
    if sub_count >= 3:
        add_rule("sub_depth", "Excessive Subdomain Nesting", "Domain & Identity", "fail", 14,
                 f"Contains {sub_count} subdomain levels, which can hide the real domain on smaller screens.")
    elif sub_count == 2:
        add_rule("sub_depth", "Multiple Subdomain Levels", "Domain & Identity", "warn", 6,
                 f"Contains {sub_count} subdomain levels. Verify the rightmost registrable domain.")
    else:
        add_rule("sub_depth", "Normal Subdomain Depth", "Domain & Identity", "pass", 0,
                 "Subdomain structure is concise.")

    # 10. Hyphen Stuffing
    hyphen_count = host_parts["sld"].count("-")
    if hyphen_count >= 2:
        add_rule("hyphens", "Multi-Hyphen Domain Stuffing", "Domain & Identity", "fail", 14,
                 f'Registrable domain "{host_parts["sld"]}" contains {hyphen_count} hyphens.')
    elif hyphen_count == 1 and not official_match:
        add_rule("hyphens", "Hyphenated Domain Name", "Domain & Identity", "warn", 5,
                 f'Domain "{host_parts["sld"]}" contains a hyphen.')
    else:
        add_rule("hyphens", "Clean Domain Formatting", "Domain & Identity", "pass", 0,
                 "No suspicious hyphen stuffing in the main domain.")

    # 11. Suspicious Keywords
    inspect_text = f"{host_parts['subdomain']} {pathname} {search}".lower()
    matched_kw = [kw for kw in SUSPICIOUS_KEYWORDS if kw in inspect_text]
    if len(matched_kw) >= 2 and not official_match:
        add_rule("keywords", "Urgent / Credential Lure Keywords", "Social Engineering", "fail", 16,
                 f"Contains multiple high-pressure or credential lure keywords: {', '.join(matched_kw[:5])}.")
    elif len(matched_kw) == 1 and not official_match:
        add_rule("keywords", "Sensitive Keyword Present", "Social Engineering", "warn", 7,
                 f'Contains sensitive keyword "{matched_kw[0]}".')
    else:
        add_rule("keywords", "No Lure Keywords Flagged", "Social Engineering", "pass", 0,
                 "Keywords appear on an official recognized domain." if official_match else "No lure keywords detected.")

    # 12. Open Redirect / Nested URL
    if re.search(r"(//|https?%3a|redirect=|next=http|url=http|goto=http|return_to=http)", pathname + search, re.I):
        add_rule("redirect", "Embedded Redirect / Nested URL", "Obfuscation", "fail", 18,
                 "Path or query string embeds another URL or redirect parameter.")
    else:
        add_rule("redirect", "No Nested Redirects", "Obfuscation", "pass", 0,
                 "No embedded secondary URLs or open-redirect parameters found.")

    # 13. Non-Standard Port
    if port and port not in ("80", "443"):
        add_rule("port", "Non-Standard Network Port", "Protocol & Network", "fail", 15,
                 f"Connects to unusual port :{port} instead of standard ports 80/443.")
    else:
        add_rule("port", "Standard Web Port", "Protocol & Network", "pass", 0,
                 "Uses standard HTTP/HTTPS web port.")

    # 14. Length & Entropy
    entropy = round(shannon_entropy(hostname + pathname), 2)
    if len(raw) > 90 or entropy > 4.6:
        add_rule("length_entropy", "High Length or Random Entropy", "Obfuscation", "warn", 10,
                 f"URL length is {len(raw)} chars (entropy {entropy} bits).")
    else:
        add_rule("length_entropy", "Normal Length & Readability", "Obfuscation", "pass", 0,
                 f"URL length ({len(raw)} chars) and entropy ({entropy} bits) are within normal bounds.")

    # 15. Digits / Risky Extension
    digits_in_sld = sum(ch.isdigit() for ch in host_parts["sld"])
    suspicious_ext = bool(re.search(r"\.(exe|scr|bat|cmd|js|vbs|zip|rar|apk|msi|php)$", pathname, re.I))
    if suspicious_ext or (not host_parts["isIp"] and digits_in_sld >= 3):
        add_rule(
            "digits_ext",
            "Executable or Script Endpoint" if suspicious_ext else "Heavy Digit Substitution in Domain",
            "Social Engineering",
            "warn",
            10,
            f"Path ends with a sensitive script or downloadable file extension ({pathname.split('.')[-1]})."
            if suspicious_ext else f'Domain "{host_parts["sld"]}" contains {digits_in_sld} digits.',
        )
    else:
        add_rule("digits_ext", "Clean Endpoint & Character Mix", "Social Engineering", "pass", 0,
                 "No risky executable extensions or excessive numeric substitution detected.")

    raw_score = sum(r["points"] for r in rules)
    score = min(100, raw_score)
    verdict = "HIGH" if score >= 50 else ("SUSPICIOUS" if score >= 20 else "SAFE")
    flagged_rules = sorted([r for r in rules if r["status"] != "pass"], key=lambda x: -x["points"])

    return {
        "raw": raw,
        "normalized": candidate,
        "protocol": protocol,
        "hostname": hostname,
        "port": port,
        "pathname": pathname,
        "search": search,
        "hasUserinfo": has_userinfo,
        "hostParts": host_parts,
        "score": score,
        "verdict": verdict,
        "rules": rules,
        "flaggedRules": flagged_rules,
        "categories": categories,
        "entropy": entropy,
        "length": len(raw),
    }
