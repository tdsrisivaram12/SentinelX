"""URL feature engineering (Feature 3) - builds the numeric vector fed to XGBoost.

Feature groups
--------------
1. Lexical     : lengths, character counts, ratios, Shannon entropy, token stats,
                 suspicious keywords, embedded URLs, file extensions ...
2. Host/domain : from :mod:`domain_features` (IP host, sub-domain depth, TLD risk,
                 shorteners, free hosting ...)
3. Brand       : from :mod:`brand_similarity` (typo/combo-squatting, brand in sub-domain/path)
4. Homoglyph   : from :mod:`homoglyph_detection` (punycode, mixed scripts, skeleton match)

Design notes (important for generalisation):
  * Features are computed on the *canonical body* of the URL (host without
    ``www.`` + path + query). The scheme and ``www`` prefix are deliberately
    excluded because public datasets record them inconsistently between classes
    (e.g. benign lists often have no scheme), which would let a model "cheat".
    HTTPS / scheme information is used by the rule engine instead.
  * Reputation lists and domain age are *not* model features (they would leak
    labels from the very feeds used to build the dataset); they are applied as
    deterministic rules in :mod:`predict_url`.
"""
from __future__ import annotations

import math
import re
from collections import Counter

from .brand_similarity import analyze_brand
from .domain_features import domain_features, shannon_entropy, split_host
from .homoglyph_detection import analyze_host
from .lexicon import lexicon
from .url_normalizer import NormalizedURL, normalize_url

_TOKEN_SPLIT = re.compile(r"[/?&=._\-:@~+%#!,;]+")
_HEX_ENC = re.compile(r"%[0-9a-fA-F]{2}")
_IPV4_IN_TEXT = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")
_B64ISH = re.compile(r"[A-Za-z0-9+/_-]{24,}={0,2}")
_HEX_HASH = re.compile(r"\b[0-9a-fA-F]{16,}\b")
_DIGIT_RUN = re.compile(r"\d+")
_DIGIT_LETTER_MIX = re.compile(r"[a-z]+\d+[a-z]*|\d+[a-z]+")
_EMBEDDED_URL = re.compile(r"(?i)(https?:|https?%3a|www\.)")
_SPECIAL = set("-_.~!*'();:@&=+$,/?%#[]")

SPECIAL_CHARS = {
    "dot": ".", "hyphen": "-", "underscore": "_", "slash": "/", "question": "?", "equal": "=",
    "at": "@", "ampersand": "&", "exclamation": "!", "tilde": "~", "comma": ",", "plus": "+",
    "asterisk": "*", "dollar": "$", "percent": "%", "semicolon": ";", "colon": ":",
}

# Columns used by the model (order matters - saved into model metadata).
FEATURE_NAMES: list[str] = []  # populated at import time below


def _body(n: NormalizedURL) -> tuple[str, str, str]:
    host = n.host[4:] if n.host.startswith("www.") else n.host
    path = n.path if n.path != "/" else ""
    query = n.query
    body = host + (f":{n.port}" if n.port else "") + path + (("?" + query) if query else "")
    return body, path, query


def _max_char_run(s: str) -> int:
    best = cur = 0
    prev = None
    for c in s:
        cur = cur + 1 if c == prev else 1
        best = max(best, cur)
        prev = c
    return best


def _file_extension(path: str) -> str:
    last = path.rsplit("/", 1)[-1]
    if "." in last:
        ext = last.rsplit(".", 1)[-1].lower()
        if 1 <= len(ext) <= 12 and ext.isalnum():
            return ext
    return ""


def lexical_features(n: NormalizedURL) -> dict[str, float]:
    lex = lexicon()
    body, path, query = _body(n)
    lower = body.lower()
    f: dict[str, float] = {}
    f["url_length"] = len(body)
    f["path_length"] = len(path)
    f["query_length"] = len(query)
    f["path_depth"] = path.count("/")
    f["num_query_params"] = (query.count("&") + 1) if query else 0
    for name, ch in SPECIAL_CHARS.items():
        f[f"count_{name}"] = body.count(ch)
    digits = sum(c.isdigit() for c in body)
    letters = sum(c.isalpha() for c in body)
    upper = sum(c.isupper() for c in path + query)
    specials = sum(c in _SPECIAL for c in body)
    L = max(len(body), 1)
    f["digit_ratio"] = digits / L
    f["letter_ratio"] = letters / L
    f["special_ratio"] = specials / L
    f["uppercase_ratio_path"] = upper / max(len(path + query), 1)
    f["url_entropy"] = shannon_entropy(body)
    f["path_entropy"] = shannon_entropy(path)
    f["query_entropy"] = shannon_entropy(query)
    tokens = [t for t in _TOKEN_SPLIT.split(lower) if t]
    f["num_tokens"] = len(tokens)
    f["longest_token"] = max((len(t) for t in tokens), default=0)
    f["avg_token_length"] = (sum(len(t) for t in tokens) / len(tokens)) if tokens else 0.0
    f["longest_digit_run"] = max((len(m) for m in _DIGIT_RUN.findall(body)), default=0)
    f["max_char_repeat"] = _max_char_run(body)
    f["hex_encoded_count"] = len(_HEX_ENC.findall(body))
    f["has_credentials_at"] = int(n.had_credentials)
    orig_after_scheme = n.original.split("://", 1)[1] if "://" in n.original else n.original
    f["has_double_slash_path"] = int("//" in orig_after_scheme)
    f["has_embedded_url"] = int(bool(_EMBEDDED_URL.search(path + "?" + query)))
    f["has_ip_in_path"] = int(bool(_IPV4_IN_TEXT.search(path + query)))
    f["has_email_in_url"] = int(bool(_EMAIL.search(path + query)))
    f["has_base64_token"] = int(bool(_B64ISH.search(path + query)))
    f["was_redirect_wrapped"] = int(bool(n.unwrapped_from))
    tok_set = set(tokens)
    f["phish_keyword_count"] = sum(1 for k in lex["phishing_keywords"] if (k in lower if len(k) > 4 else k in tok_set))
    f["malware_keyword_count"] = sum(1 for k in lex["malware_keywords"] if (k in lower if len(k) > 4 else k in tok_set))
    ext = _file_extension(path)
    f["file_ext_length"] = len(ext)
    f["ext_is_executable"] = int(ext in lex["executable_extensions"])
    f["ext_is_archive"] = int(ext in lex["archive_extensions"])
    f["ext_is_macro_doc"] = int(ext in lex["document_macro_extensions"])
    f["ext_is_webpage"] = int(ext in {"html", "htm", "php", "asp", "aspx", "jsp", "cgi", "shtml", "phtml"})
    f["ext_is_php"] = int(ext == "php")
    f["ext_is_media"] = int(ext in {"jpg", "jpeg", "png", "gif", "svg", "webp", "mp3", "mp4", "css", "pdf"})
    f["tld_in_path"] = int(bool(re.search(r"\.(com|net|org|info|ru|cn|in|io|xyz|top)(/|$|\?|\.)", path.lower())))
    f["path_has_tilde"] = int("~" in path)
    f["path_to_url_ratio"] = len(path) / L
    f["count_www_in_path"] = lower.count("www", len(n.host))
    f["count_http_tokens"] = lower.count("http")
    f["vowel_ratio"] = sum(c in "aeiou" for c in lower) / L
    # Additional real-world lexical & obfuscation features
    path_segs = [s for s in path.split("/") if s]
    f["longest_path_segment"] = max((len(s) for s in path_segs), default=0)
    f["avg_path_segment_len"] = (sum(len(s) for s in path_segs) / len(path_segs)) if path_segs else 0.0
    f["path_digit_count"] = sum(c.isdigit() for c in path)
    f["query_digit_count"] = sum(c.isdigit() for c in query)
    f["path_digit_ratio"] = f["path_digit_count"] / max(len(path), 1)
    f["has_hex_hash_token"] = int(bool(_HEX_HASH.search(path + " " + query)))
    f["num_digit_letter_mix_tokens"] = sum(1 for t in tokens if _DIGIT_LETTER_MIX.fullmatch(t))
    f["host_to_url_ratio"] = len(n.host) / L
    f["query_to_url_ratio"] = len(query) / L
    f["has_port_nonstandard"] = int(n.port is not None and n.port not in (80, 443, 8080, 8443))
    f["num_percent_encoded_path"] = len(_HEX_ENC.findall(path))
    f["consonant_to_vowel_ratio"] = (
        sum(c.isalpha() and c not in "aeiou" for c in lower) / max(sum(c in "aeiou" for c in lower), 1)
    )
    return f


def brand_features(n: NormalizedURL) -> dict[str, float]:
    hp = split_host(n.host)
    _, path, query = _body(n)
    rep = analyze_brand(hp.registered_domain, hp.subdomain, path + "?" + query)
    return {
        "brand_is_official_domain": int(rep.is_official_domain),
        "brand_in_domain": int(bool(rep.brands_in_domain)),
        "brand_in_subdomain": int(bool(rep.brands_in_subdomain)),
        "brand_in_path": int(bool(rep.brands_in_path)),
        "brand_count": len(set(rep.brands_in_domain + rep.brands_in_subdomain + rep.brands_in_path)),
        "brand_typosquat": int(rep.typosquat),
        "brand_combosquat": int(rep.combosquat),
        "brand_closest_distance": min(rep.closest_distance, 10),
        "brand_closest_similarity": rep.closest_similarity,
        "brand_impersonation": int(rep.brand_mismatch),
    }


def homoglyph_features(n: NormalizedURL) -> dict[str, float]:
    hp = split_host(n.host)
    rep = analyze_host(n.host, hp.registered_domain)
    return {
        "idn_non_ascii_chars": rep.non_ascii_chars,
        "idn_confusable_chars": rep.confusable_chars,
        "idn_mixed_script": int(rep.mixed_script),
        "homoglyph_brand_match": int(rep.brand_skeleton_match),
        "label_lookalike_digits": rep.ascii_lookalike_digits,
    }


_EXCLUDED_FROM_MODEL = {"has_www"}  # dataset artefact, see module docstring


def extract_features(url: str | NormalizedURL) -> dict[str, float]:
    """Return the complete feature dictionary for a URL."""
    n = url if isinstance(url, NormalizedURL) else normalize_url(url)
    feats: dict[str, float] = {}
    feats.update(lexical_features(n))
    feats.update({k: v for k, v in domain_features(n.host, n.port).items() if k not in _EXCLUDED_FROM_MODEL})
    feats.update(brand_features(n))
    feats.update(homoglyph_features(n))
    for k, v in feats.items():
        if isinstance(v, float) and (math.isnan(v) or math.isinf(v)):
            feats[k] = 0.0
    return feats


def feature_vector(url: str | NormalizedURL) -> list[float]:
    f = extract_features(url)
    return [float(f[name]) for name in FEATURE_NAMES]


def _init_names() -> None:
    FEATURE_NAMES.extend(extract_features("http://example.com/a/b?c=d").keys())


_init_names()


if __name__ == "__main__":
    import json, sys
    url = sys.argv[1] if len(sys.argv) > 1 else "http://paypal.com.secure-verify.xyz/webscr/login.php?cmd=_login"
    print(json.dumps(extract_features(url), indent=2))
    print(len(FEATURE_NAMES), "features")
