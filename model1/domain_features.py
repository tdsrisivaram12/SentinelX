"""Domain-level features (Feature 3 / 6 support).

* Offline host parsing using the Public Suffix List (``tldextract`` bundled
  snapshot - no network needed): registered domain, sub-domain, suffix.
* Structural host features (IP host, port, depth, digits, hyphens, TLD risk,
  URL shortener, free hosting / tunnelling services ...).
* **Domain age "where available"**: queried live through RDAP (the IETF
  successor of WHOIS, RFC 9082/9083) via the public bootstrap ``rdap.org``.
  Results are cached on disk. Domain age is NOT a model training feature
  (unavailable for historic/dead phishing domains -> label leakage); instead it
  is used by the rule layer in :mod:`predict_url` at prediction time.
"""
from __future__ import annotations

import json
import math
import socket
import threading
import time
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache

from .config import CACHE_DIR, ENABLE_ONLINE_LOOKUPS, NETWORK_TIMEOUT
from .lexicon import lexicon
from .url_normalizer import is_ip_host

try:
    import tldextract

    _EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=str(CACHE_DIR / "tldextract"))
except Exception:  # pragma: no cover
    _EXTRACT = None


@dataclass
class HostParts:
    host: str
    subdomain: str
    domain: str
    suffix: str
    registered_domain: str


@lru_cache(maxsize=200_000)
def split_host(host: str) -> HostParts:
    host = (host or "").lower().strip(".")
    if is_ip_host(host) or not host:
        return HostParts(host, "", host, "", host)
    if _EXTRACT is not None:
        r = _EXTRACT(host)
        suffix = r.suffix
        domain = r.domain
        sub = r.subdomain
    else:
        bits = host.split(".")
        suffix = bits[-1] if len(bits) > 1 else ""
        domain = bits[-2] if len(bits) > 1 else bits[0]
        sub = ".".join(bits[:-2])
    registered = f"{domain}.{suffix}" if domain and suffix else (domain or host)
    return HostParts(host, sub, domain, suffix, registered)


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _matches_list(host: str, registered: str, items: set[str]) -> bool:
    if host in items or registered in items:
        return True
    # suffix match (e.g. abc.000webhostapp.com matches 000webhostapp.com, sites.google.com)
    parts = host.split(".")
    for i in range(1, len(parts) - 1):
        if ".".join(parts[i:]) in items:
            return True
    return False


def domain_features(host: str, port: int | None = None) -> dict[str, float]:
    """Numeric host features for the ML model (offline, deterministic)."""
    lex = lexicon()
    hp = split_host(host)
    is_ip = is_ip_host(host)
    sub = hp.subdomain
    sub_clean = sub[4:] if sub.startswith("www.") else ("" if sub == "www" else sub)
    label = hp.domain
    suffix = hp.suffix
    last_tld = suffix.split(".")[-1] if suffix else ""
    vowels = sum(c in "aeiou" for c in label)
    return {
        "host_length": len(host),
        "host_is_ip": int(is_ip),
        "host_has_port": int(port is not None),
        "host_num_dots": host.count("."),
        "host_num_hyphens": host.count("-"),
        "host_num_digits": sum(c.isdigit() for c in host),
        "host_digit_ratio": (sum(c.isdigit() for c in host) / len(host)) if host else 0.0,
        "host_entropy": shannon_entropy(host),
        "host_is_punycode": int("xn--" in host),
        "subdomain_count": 0 if not sub_clean else sub_clean.count(".") + 1,
        "subdomain_length": len(sub_clean),
        "has_www": int(sub == "www" or sub.startswith("www.")),
        "domain_label_length": len(label),
        "domain_label_entropy": shannon_entropy(label),
        "domain_label_digits": sum(c.isdigit() for c in label),
        "domain_label_hyphens": label.count("-"),
        "domain_label_vowel_ratio": (vowels / len(label)) if label else 0.0,
        "domain_label_max_consonant_run": _max_consonant_run(label),
        "tld_length": len(last_tld),
        "tld_is_suspicious": int(last_tld in lex["suspicious_tlds"]),
        "tld_is_trusted": int(suffix in lex["trusted_tlds"] or last_tld in {"gov", "edu", "mil"}),
        "tld_is_com_org_net": int(last_tld in {"com", "org", "net"}),
        "tld_is_country_code": int(len(last_tld) == 2),
        "suffix_levels": suffix.count(".") + 1 if suffix else 0,
        "is_shortener": int(_matches_list(host, hp.registered_domain, lex["shorteners"])),
        "is_free_hosting": int(_matches_list(host, hp.registered_domain, lex["free_hosting"])),
        "host_has_tld_in_subdomain": int(any(t in sub.split(".") for t in ("com", "net", "org", "co", "in", "gov"))),
    }


def _max_consonant_run(s: str) -> int:
    best = cur = 0
    for c in s:
        if c.isalpha() and c not in "aeiouy":
            cur += 1
            best = max(best, cur)
        else:
            cur = 0
    return best


# ------------------------------------------------------------------ live lookups (runtime only)
_RDAP_CACHE_FILE = CACHE_DIR / "rdap_cache.json"
_rdap_lock = threading.Lock()
_rdap_cache: dict | None = None


def _load_rdap_cache() -> dict:
    global _rdap_cache
    if _rdap_cache is None:
        try:
            _rdap_cache = json.loads(_RDAP_CACHE_FILE.read_text(encoding="utf-8"))
        except Exception:
            _rdap_cache = {}
    return _rdap_cache


def domain_age_days(registered_domain: str, timeout: float = NETWORK_TIMEOUT) -> int | None:
    """Return the domain age in days using RDAP, or ``None`` if unavailable."""
    if not ENABLE_ONLINE_LOOKUPS or not registered_domain or is_ip_host(registered_domain):
        return None
    cache = _load_rdap_cache()
    entry = cache.get(registered_domain)
    now = time.time()
    if entry and now - entry.get("checked", 0) < 7 * 86400:
        created = entry.get("created")
    else:
        created = None
        try:
            import requests

            r = requests.get(f"https://rdap.org/domain/{registered_domain}", timeout=timeout,
                             headers={"Accept": "application/rdap+json"})
            if r.status_code == 200:
                for ev in r.json().get("events", []):
                    if ev.get("eventAction") in ("registration", "created"):
                        created = ev.get("eventDate")
                        break
        except Exception:
            return None
        with _rdap_lock:
            cache[registered_domain] = {"created": created, "checked": now}
            try:
                _RDAP_CACHE_FILE.write_text(json.dumps(cache), encoding="utf-8")
            except Exception:
                pass
    if not created:
        return None
    try:
        dt = datetime.fromisoformat(created.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return max(0, (datetime.now(timezone.utc) - dt).days)
    except Exception:
        return None


def resolves(host: str, timeout: float = 2.0) -> bool | None:
    """DNS resolution check (runtime only)."""
    if not ENABLE_ONLINE_LOOKUPS:
        return None
    old = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(timeout)
        socket.getaddrinfo(host, None)
        return True
    except socket.gaierror:
        return False
    except Exception:
        return None
    finally:
        socket.setdefaulttimeout(old)


if __name__ == "__main__":
    import sys
    for h in sys.argv[1:] or ["login.paypal.com.secure-check.xyz", "192.168.1.10", "www.google.co.uk"]:
        print(split_host(h), domain_features(h))
