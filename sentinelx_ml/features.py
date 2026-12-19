"""URL feature extraction for SentinelX (Member 2 - AI/ML engine).

Purely lexical / structural features: no network calls, no DNS, no page
fetching. That keeps extraction fast (~microseconds), deterministic, and safe
(the URL is never visited).
"""
from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from typing import Dict, List, Tuple
from urllib.parse import parse_qsl, urlsplit

MAX_URL_LENGTH = 2048


class InvalidURLError(ValueError):
    """Raised when a string cannot be treated as a URL."""


SUSPICIOUS_KEYWORDS = (
    "login", "signin", "sign-in", "verify", "verification", "secure", "account",
    "update", "confirm", "password", "banking", "bank", "wallet", "billing",
    "invoice", "payment", "suspend", "unlock", "recover", "support", "alert",
    "security", "webscr", "authenticate", "credential", "otp", "kyc", "refund",
    "prize", "winner", "free", "bonus", "claim",
)

BRANDS = (
    "paypal", "apple", "microsoft", "google", "amazon", "netflix", "facebook",
    "instagram", "whatsapp", "linkedin", "dropbox", "binance", "coinbase",
    "chase", "wellsfargo", "sbi", "hdfc", "icici", "axis", "paytm", "phonepe",
    "gpay", "outlook", "office365", "dhl", "fedex", "steam", "telegram",
)

SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "work", "click", "link", "rest",
    "zip", "mov", "country", "kim", "loan", "men", "party", "review", "stream",
    "download", "racing", "win", "bid", "icu", "buzz", "cyou", "monster", "sbs",
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy", "t.ly",
}

EXECUTABLE_EXTENSIONS = (
    ".exe", ".apk", ".msi", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js",
    ".jar", ".sh", ".bin", ".dmg", ".pkg", ".zip", ".rar", ".7z", ".iso", ".php",
)

# second-level labels used under country TLDs (co.uk, com.au, co.in ...)
_SECOND_LEVEL = {"co", "com", "org", "net", "gov", "ac", "edu", "nic"}
_IP_LIKE_INT = re.compile(r"^(0x[0-9a-f]+|\d{6,})$")
_VOWELS = set("aeiou")
_SPECIAL_CHARS = set("@?&=%~#!$*")


def _entropy(text: str) -> float:
    """Shannon entropy in bits per character (0.0 for empty text)."""
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _is_ip_host(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(_IP_LIKE_INT.match(host))


def _split_host(host: str) -> Tuple[List[str], str, str, str]:
    """Return (subdomain_labels, registered_domain, domain_label, tld)."""
    labels = host.split(".")
    if len(labels) == 1:
        return [], host, host, host
    reg_len = 3 if (len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL) else 2
    reg_labels = labels[-reg_len:]
    return labels[:-reg_len], ".".join(reg_labels), reg_labels[0], labels[-1]


def normalize_url(url: str) -> str:
    """Validate and normalise raw input. Scheme-less input is treated as http://."""
    if not isinstance(url, str):
        raise InvalidURLError("URL must be a string")
    cleaned = url.strip()
    if not cleaned:
        raise InvalidURLError("URL is empty")
    if len(cleaned) > MAX_URL_LENGTH:
        raise InvalidURLError(f"URL longer than {MAX_URL_LENGTH} characters")
    if re.search(r"\s", cleaned):
        raise InvalidURLError("URL contains whitespace")
    if "://" not in cleaned:
        cleaned = "http://" + cleaned
    return cleaned


FEATURE_NAMES: List[str] = [
    "url_length", "host_length", "path_length", "query_length",
    "num_dots_url", "num_dots_host", "num_hyphens_url", "num_hyphens_host",
    "num_underscores", "num_digits_host", "digit_ratio_url", "digit_ratio_host",
    "letter_ratio_url", "num_special_chars", "num_percent", "num_query_params",
    "is_https", "has_ip_host", "has_at_symbol", "has_port", "nonstandard_port",
    "subdomain_count", "path_depth", "has_double_slash_path", "tld_length",
    "is_suspicious_tld", "is_shortener", "has_punycode", "host_entropy",
    "url_entropy", "path_entropy", "keyword_count_host", "keyword_count_path",
    "brand_in_subdomain", "brand_in_domain_not_exact", "brand_in_path",
    "has_executable_extension", "longest_host_label", "longest_digit_run",
    "vowel_ratio_host", "hex_encoded_count", "domain_label_length",
]


def extract_features(url: str) -> Dict[str, float]:
    """Extract the numeric feature dict for one URL. Raises InvalidURLError."""
    full = normalize_url(url)
    try:
        parts = urlsplit(full)
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
    except ValueError as exc:
        raise InvalidURLError(f"Malformed URL: {exc}") from exc
    if not host:
        raise InvalidURLError("URL has no host")

    scheme = parts.scheme.lower()
    path = parts.path or ""
    query = parts.query or ""
    lower_url = full.lower()
    lower_path = (path + "?" + query).lower()

    ip_host = _is_ip_host(host)
    if ip_host:
        sub_labels, reg_domain, domain_label, tld = [], host, host, ""
    else:
        sub_labels, reg_domain, domain_label, tld = _split_host(host)
    sub_str = ".".join(sub_labels)

    host_labels = host.split(".")
    n_url = max(len(full), 1)
    n_host = max(len(host), 1)

    brand_in_sub = any(b in sub_str for b in BRANDS) if sub_labels else False
    brand_in_domain_not_exact = (
        not ip_host and any(b in domain_label and domain_label != b for b in BRANDS)
    )
    brand_in_path = any(b in lower_path for b in BRANDS)

    digit_runs = re.findall(r"\d+", full)
    path_segments = [s for s in path.split("/") if s]

    feats = {
        "url_length": len(full),
        "host_length": len(host),
        "path_length": len(path),
        "query_length": len(query),
        "num_dots_url": full.count("."),
        "num_dots_host": host.count("."),
        "num_hyphens_url": full.count("-"),
        "num_hyphens_host": host.count("-"),
        "num_underscores": full.count("_"),
        "num_digits_host": sum(c.isdigit() for c in host),
        "digit_ratio_url": sum(c.isdigit() for c in full) / n_url,
        "digit_ratio_host": sum(c.isdigit() for c in host) / n_host,
        "letter_ratio_url": sum(c.isalpha() for c in full) / n_url,
        "num_special_chars": sum(c in _SPECIAL_CHARS for c in full),
        "num_percent": full.count("%"),
        "num_query_params": len(parse_qsl(query, keep_blank_values=True)),
        "is_https": int(scheme == "https"),
        "has_ip_host": int(ip_host),
        "has_at_symbol": int("@" in parts.netloc),
        "has_port": int(port is not None),
        "nonstandard_port": int(port is not None and port not in (80, 443)),
        "subdomain_count": len(sub_labels),
        "path_depth": len(path_segments),
        "has_double_slash_path": int("//" in path),
        "tld_length": len(tld),
        "is_suspicious_tld": int(tld in SUSPICIOUS_TLDS),
        "is_shortener": int(reg_domain in SHORTENERS),
        "has_punycode": int(any(l.startswith("xn--") for l in host_labels)),
        "host_entropy": _entropy(host),
        "url_entropy": _entropy(lower_url),
        "path_entropy": _entropy(path),
        "keyword_count_host": sum(k in host for k in SUSPICIOUS_KEYWORDS),
        "keyword_count_path": sum(k in lower_path for k in SUSPICIOUS_KEYWORDS),
        "brand_in_subdomain": int(brand_in_sub),
        "brand_in_domain_not_exact": int(brand_in_domain_not_exact),
        "brand_in_path": int(brand_in_path),
        "has_executable_extension": int(path.lower().endswith(EXECUTABLE_EXTENSIONS)),
        "longest_host_label": max(len(l) for l in host_labels),
        "longest_digit_run": max((len(r) for r in digit_runs), default=0),
        "vowel_ratio_host": sum(c in _VOWELS for c in host) / n_host,
        "hex_encoded_count": len(re.findall(r"%[0-9a-fA-F]{2}", full)),
        "domain_label_length": len(domain_label),
    }
    return {name: float(feats[name]) for name in FEATURE_NAMES}


def features_to_vector(feats: Dict[str, float]) -> List[float]:
    """Order a feature dict to match FEATURE_NAMES (the model's column order)."""
    return [feats[name] for name in FEATURE_NAMES]


def describe_indicators(feats: Dict[str, float]) -> List[str]:
    """Human-readable risk indicators derived from the features.

    These are rule-based explanations of *what looks unusual about the URL*.
    They are NOT the model's internal reasoning.
    """
    out: List[str] = []
    if feats["has_ip_host"]:
        out.append("Uses a raw IP address instead of a domain name")
    if feats["has_at_symbol"]:
        out.append("Contains '@' which can hide the real destination host")
    if feats["brand_in_subdomain"]:
        out.append("Mentions a well-known brand in the subdomain, not the real domain")
    if feats["brand_in_domain_not_exact"]:
        out.append("Domain imitates a well-known brand name")
    if feats["is_suspicious_tld"]:
        out.append("Uses a top-level domain frequently abused for scams")
    if feats["is_shortener"]:
        out.append("Link shortener hides the final destination")
    if feats["has_punycode"]:
        out.append("Uses punycode (possible look-alike characters)")
    if feats["has_executable_extension"]:
        out.append("Points directly to a downloadable executable/archive/script")
    if feats["nonstandard_port"]:
        out.append("Uses a non-standard port")
    if feats["keyword_count_host"] + feats["keyword_count_path"] >= 2:
        out.append("Contains multiple credential/urgency keywords (login, verify, secure...)")
    if feats["subdomain_count"] >= 3:
        out.append("Unusually deep subdomain chain")
    if feats["num_hyphens_host"] >= 3:
        out.append("Many hyphens in the hostname")
    if feats["host_entropy"] > 3.6 and feats["host_length"] > 14:
        out.append("Hostname looks randomly generated")
    if not feats["is_https"]:
        out.append("Not using HTTPS")
    return out
