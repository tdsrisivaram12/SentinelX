"""Brand impersonation detection (Feature 4).

Detects the classic impersonation techniques documented in phishing research
(Kintis et al. "Hiding in Plain Sight: combosquatting", Agten et al. typosquatting,
APWG reports):

  * **Typosquatting**     – ``paypai.com``, ``amaz0n.com`` (small edit distance to a brand)
  * **Combosquatting**    – ``paypal-secure-login.com`` (brand + extra words)
  * **Subdomain abuse**   – ``paypal.com.account-verify.xyz`` (brand in sub-domain)
  * **Path abuse**        – ``evil.tk/paypal/signin`` (brand in path on unrelated host)
  * **Homoglyphs**        – delegated to :mod:`homoglyph_detection`

Short brand names (< 5 chars like ``hp``/``ups``/``ing``) are matched only as whole
tokens to avoid false positives ("shipping" contains "hp").
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache

try:
    from rapidfuzz.distance import DamerauLevenshtein as _DL
    from rapidfuzz import fuzz as _fuzz

    def _distance(a: str, b: str) -> int:
        return _DL.distance(a, b)

    def _ratio(a: str, b: str) -> float:
        return _fuzz.ratio(a, b) / 100.0
except ImportError:  # pure-python fallback
    from difflib import SequenceMatcher

    def _distance(a: str, b: str) -> int:
        prev = list(range(len(b) + 1))
        for i, ca in enumerate(a, 1):
            cur = [i]
            for j, cb in enumerate(b, 1):
                cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
            prev = cur
        return prev[-1]

    def _ratio(a: str, b: str) -> float:
        return SequenceMatcher(None, a, b).ratio()

from .lexicon import brands, official_domains

_TOKEN_RE = re.compile(r"[a-z0-9]+")


@lru_cache(maxsize=1)
def _brand_sets():
    names = sorted(brands().keys())
    long_names = [b for b in names if len(b) >= 5]
    short_names = {b for b in names if len(b) < 5}
    return names, long_names, short_names


def _is_official(registered_domain: str, brand: str | None = None) -> bool:
    rd = registered_domain.lower()
    if brand:
        return rd in {d.lower() for d in brands().get(brand, [])}
    return rd in official_domains()


def find_brands(text: str) -> set[str]:
    """Return the set of brand names that appear in ``text``."""
    text = text.lower()
    names, long_names, short_names = _brand_sets()
    found = {b for b in long_names if b in text}
    tokens = set(_TOKEN_RE.findall(text))
    found |= (tokens & short_names)
    return found


@dataclass
class BrandReport:
    registered_domain: str
    is_official_domain: bool
    brands_in_domain: list[str] = field(default_factory=list)
    brands_in_subdomain: list[str] = field(default_factory=list)
    brands_in_path: list[str] = field(default_factory=list)
    closest_brand: str | None = None
    closest_distance: int = 99
    closest_similarity: float = 0.0
    typosquat: bool = False
    combosquat: bool = False
    impersonated_brand: str | None = None

    @property
    def brand_mismatch(self) -> bool:
        return bool(self.impersonated_brand)

    def to_dict(self) -> dict:
        d = self.__dict__.copy()
        d["brand_mismatch"] = self.brand_mismatch
        return d


def analyze_brand(registered_domain: str, subdomain: str, path_and_query: str) -> BrandReport:
    rd = (registered_domain or "").lower()
    label = rd.split(".")[0] if rd else ""
    official = _is_official(rd)
    rep = BrandReport(registered_domain=rd, is_official_domain=official)
    if not rd:
        return rep

    in_dom = find_brands(label)
    in_sub = find_brands(subdomain or "")
    in_path = find_brands(path_and_query or "")
    # A brand appearing on its own official domain is fine.
    rep.brands_in_domain = sorted(b for b in in_dom if not _is_official(rd, b))
    rep.brands_in_subdomain = sorted(b for b in in_sub if not _is_official(rd, b))
    rep.brands_in_path = sorted(b for b in in_path if not _is_official(rd, b))

    # Typosquatting: edit distance between the registrable label and brand names.
    _, long_names, _ = _brand_sets()
    if label and not official:
        best, best_d, best_r = None, 99, 0.0
        for b in long_names + [n for n in brands() if 4 <= len(n) < 5]:
            if abs(len(b) - len(label)) > 2:
                continue
            d = _distance(label, b)
            if d < best_d or (d == best_d and _ratio(label, b) > best_r):
                best, best_d, best_r = b, d, _ratio(label, b)
        if best is not None:
            rep.closest_brand, rep.closest_distance, rep.closest_similarity = best, best_d, round(best_r, 4)
            max_d = 1 if len(best) <= 5 else 2
            if 0 < best_d <= max_d and label != best:
                rep.typosquat = True

    if rep.brands_in_domain and not official:
        # brand + other words inside the registrable label, e.g. paypal-verify
        b = rep.brands_in_domain[0]
        rep.combosquat = label != b
        rep.impersonated_brand = b
    elif rep.typosquat:
        rep.impersonated_brand = rep.closest_brand
    elif rep.brands_in_subdomain and not official:
        rep.impersonated_brand = rep.brands_in_subdomain[0]
    elif rep.brands_in_path and not official:
        # weaker signal; only counts as impersonation if paired with credential words
        if re.search(r"login|signin|verify|account|secure|update|password|auth|webscr", path_and_query or "", re.I):
            rep.impersonated_brand = rep.brands_in_path[0]
    return rep


if __name__ == "__main__":
    import json
    for args in [("paypal-secure-login.com", "", "/"), ("evil.xyz", "paypal.com.verify", "/"),
                 ("amaz0n.com", "www", "/"), ("paypai.com", "", "/signin"), ("google.com", "mail", "/"),
                 ("evil.tk", "", "/microsoft/login.php")]:
        print(json.dumps(analyze_brand(*args).to_dict()))
