"""Domain / URL reputation checking (Feature 6).

Reputation sources (all local, refreshed by ``python -m model1.reputation_checker --update``):

  * ``allow_trusted.txt``  - Tranco top-N registered domains + official brand domains
  * ``allow_popular.txt``  - Tranco top-M (weaker "popular" signal)
  * ``block_urls.tsv``     - exact canonical URLs from URLhaus / OpenPhish / Phishing.Database / phishing-filter
  * ``block_hosts.tsv``    - hosts listed as wholly malicious in those feeds
  * ``custom_allow.txt`` / ``custom_block.txt`` - analyst overrides (one host or URL per line)

Optional online sources (only when keys are configured):
  * Google Safe Browsing v4 Lookup API (``GOOGLE_SAFE_BROWSING_KEY``)
  * URLhaus host lookup API (``URLHAUS_AUTH_KEY``)

Shared-hosting / tunnelling services (weebly, github.io, ngrok ...) and URL
shorteners are never treated as "trusted" even when popular, because anyone can
publish content under them.
"""
from __future__ import annotations

import argparse
import json
import threading
from dataclasses import dataclass, field
from pathlib import Path

from .config import GOOGLE_SAFE_BROWSING_KEY, NETWORK_TIMEOUT, RAW_DIR, REPUTATION_DIR
from .domain_features import _matches_list, split_host
from .lexicon import lexicon, official_domains
from .url_normalizer import normalize_url

ALLOW_TRUSTED = REPUTATION_DIR / "allow_trusted.txt"
ALLOW_POPULAR = REPUTATION_DIR / "allow_popular.txt"
BLOCK_URLS = REPUTATION_DIR / "block_urls.tsv"
BLOCK_HOSTS = REPUTATION_DIR / "block_hosts.tsv"
CUSTOM_ALLOW = REPUTATION_DIR / "custom_allow.txt"
CUSTOM_BLOCK = REPUTATION_DIR / "custom_block.txt"


def _key_of(url: str) -> tuple[str, str]:
    n = normalize_url(url, unwrap=False)
    host = n.host[4:] if n.host.startswith("www.") else n.host
    key = host + (f":{n.port}" if n.port else "") + (n.path if n.path != "/" else "") + (("?" + n.query) if n.query else "")
    return key.rstrip("/"), host


@dataclass
class ReputationResult:
    status: str = "unknown"          # trusted | popular | malicious | suspicious | unknown
    label: str | None = None         # Phishing / Malware when malicious
    sources: list[str] = field(default_factory=list)
    matched: str | None = None
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return self.__dict__.copy()


class ReputationChecker:
    _instance = None
    _lock = threading.Lock()

    def __init__(self):
        self.trusted: set[str] = set()
        self.popular: set[str] = set()
        self.block_urls: dict[str, tuple[str, str]] = {}
        self.block_hosts: dict[str, tuple[str, str]] = {}
        self.custom_allow: set[str] = set()
        self.custom_block: set[str] = set()
        self.reload()

    @classmethod
    def get(cls) -> "ReputationChecker":
        with cls._lock:
            if cls._instance is None:
                cls._instance = cls()
            return cls._instance

    # ------------------------------------------------------------ loading
    @staticmethod
    def _read_set(path: Path) -> set[str]:
        if not path.exists():
            return set()
        return {l.strip().lower() for l in path.read_text(encoding="utf-8", errors="ignore").splitlines()
                if l.strip() and not l.startswith("#")}

    @staticmethod
    def _read_tsv(path: Path) -> dict[str, tuple[str, str]]:
        out: dict[str, tuple[str, str]] = {}
        if not path.exists():
            return out
        with open(path, encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                parts = line.rstrip("\n").split("\t")
                if len(parts) >= 3:
                    out[parts[0]] = (parts[1], parts[2])
        return out

    def reload(self) -> None:
        self.trusted = self._read_set(ALLOW_TRUSTED) | official_domains()
        self.popular = self._read_set(ALLOW_POPULAR)
        self.block_urls = self._read_tsv(BLOCK_URLS)
        self.block_hosts = self._read_tsv(BLOCK_HOSTS)
        for p in (CUSTOM_ALLOW, CUSTOM_BLOCK):
            if not p.exists():
                p.write_text("# one host or URL per line\n", encoding="utf-8")
        self.custom_allow = {(_key_of(x)[0]) for x in self._read_set(CUSTOM_ALLOW)}
        self.custom_block = {(_key_of(x)[0]) for x in self._read_set(CUSTOM_BLOCK)}

    @staticmethod
    def _write_custom_file(path: Path, entries: set[str]) -> None:
        lines = ["# one host or URL per line"] + sorted(entries)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    def add_custom(self, url_or_host: str, allow: bool) -> None:
        target = url_or_host.strip().lower()
        if not target:
            return
        key = _key_of(target)[0]
        allow_entries = self._read_set(CUSTOM_ALLOW)
        block_entries = self._read_set(CUSTOM_BLOCK)
        if allow:
            allow_entries.add(target)
            block_entries = {e for e in block_entries if e != target and _key_of(e)[0] != key}
        else:
            block_entries.add(target)
            allow_entries = {e for e in allow_entries if e != target and _key_of(e)[0] != key}
        self._write_custom_file(CUSTOM_ALLOW, allow_entries)
        self._write_custom_file(CUSTOM_BLOCK, block_entries)
        self.reload()

    def remove_custom(self, url_or_host: str) -> bool:
        target = url_or_host.strip().lower()
        if not target:
            return False
        key = _key_of(target)[0]
        allow_entries = self._read_set(CUSTOM_ALLOW)
        block_entries = self._read_set(CUSTOM_BLOCK)
        new_allow = {e for e in allow_entries if e != target and _key_of(e)[0] != key}
        new_block = {e for e in block_entries if e != target and _key_of(e)[0] != key}
        removed = (len(new_allow) != len(allow_entries)) or (len(new_block) != len(block_entries))
        if removed:
            self._write_custom_file(CUSTOM_ALLOW, new_allow)
            self._write_custom_file(CUSTOM_BLOCK, new_block)
            self.reload()
        return removed

    def list_custom(self) -> dict[str, list[str]]:
        return {
            "allow": sorted(self._read_set(CUSTOM_ALLOW)),
            "block": sorted(self._read_set(CUSTOM_BLOCK)),
        }

    # ------------------------------------------------------------ lookup
    def is_shared_hosting(self, host: str) -> bool:
        reg = split_host(host).registered_domain
        lex = lexicon()
        return _matches_list(host, reg, lex["free_hosting"]) or _matches_list(host, reg, lex["shorteners"])

    def check(self, url: str, online: bool = False) -> ReputationResult:
        key, host = _key_of(url)
        reg = split_host(host).registered_domain
        res = ReputationResult(details={"registered_domain": reg})

        # 1. analyst overrides
        if key in self.custom_block or host in self.custom_block or reg in self.custom_block:
            return ReputationResult("malicious", "Phishing", ["custom_block"], key, res.details)
        if key in self.custom_allow or host in self.custom_allow or reg in self.custom_allow:
            return ReputationResult("trusted", None, ["custom_allow"], host, res.details)

        # 2. exact URL / host blocklists
        if key in self.block_urls:
            lab, src = self.block_urls[key]
            return ReputationResult("malicious", lab, src.split(","), key, res.details)
        for h in (host, "www." + host):
            if h in self.block_hosts:
                lab, src = self.block_hosts[h]
                return ReputationResult("malicious", lab, src.split(","), h, res.details)
        # 3. allow lists (never for shared hosting / shorteners)
        shared = self.is_shared_hosting(host)
        res.details["shared_hosting_or_shortener"] = shared

        # host has malicious URLs listed (e.g. compromised site) -> suspicious
        # (do not downgrade trusted top domains like google.com; exact bad URLs are already caught above)
        if host in self._hosts_with_bad_urls and (shared or reg not in self.trusted):
            res.status, res.sources, res.matched = "suspicious", ["feed_host_history"], host
            res.details["listed_urls_on_host"] = self._hosts_with_bad_urls[host]

        if res.status == "unknown" and not shared:
            if reg in self.trusted:
                res.status, res.sources, res.matched = "trusted", ["tranco_top/brand_official"], reg
            elif reg in self.popular:
                res.status, res.sources, res.matched = "popular", ["tranco_popular"], reg

        # 4. optional online services
        if online and GOOGLE_SAFE_BROWSING_KEY:
            gsb = self._google_safe_browsing(url)
            if gsb:
                return ReputationResult("malicious", gsb, ["google_safe_browsing"], url, res.details)
        return res

    @property
    def _hosts_with_bad_urls(self) -> dict[str, int]:
        if not hasattr(self, "_hbu"):
            counts: dict[str, int] = {}
            for k in self.block_urls:
                h = k.split("/", 1)[0]
                if "/" in k:
                    counts[h] = counts.get(h, 0) + 1
            self._hbu = counts
        return self._hbu

    @staticmethod
    def _google_safe_browsing(url: str) -> str | None:
        try:
            import requests
            body = {
                "client": {"clientId": "sentinelx", "clientVersion": "1.0"},
                "threatInfo": {
                    "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                    "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": url}],
                },
            }
            r = requests.post(f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GOOGLE_SAFE_BROWSING_KEY}",
                              json=body, timeout=NETWORK_TIMEOUT)
            matches = r.json().get("matches", [])
            if matches:
                t = matches[0].get("threatType", "")
                return "Phishing" if t == "SOCIAL_ENGINEERING" else "Malware"
        except Exception:
            return None
        return None

    # ------------------------------------------------------------ building lists from raw feeds
    @classmethod
    def build_from_raw(cls, tranco_trusted: int = 10000, tranco_popular: int = 100000) -> dict:
        from .dataset_preparation import (_adblock_to_url, _read_lines, download, load_tranco,
                                          parse_urlhaus_official, RAW_DIR as _RAW)
        feeds = [("phishing_database", "Phishing"), ("openphish", "Phishing"),
                 ("phishing_filter", "Phishing"), ("urlhaus_filter", "Malware")]
        urls: dict[str, tuple[str, set[str]]] = {}
        hosts: dict[str, tuple[str, set[str]]] = {}
        lex = lexicon()
        for name, label in feeds:
            path = download(name)
            if not path:
                continue
            for line in _read_lines(path):
                u = _adblock_to_url(line)
                if not u:
                    continue
                key, host = _key_of(u)
                target = urls if "/" in key or "?" in key else hosts
                prev = target.get(key)
                lab = "Malware" if (prev and prev[0] == "Malware") or label == "Malware" else label
                srcs = (prev[1] if prev else set()) | {name}
                target[key] = (lab, srcs)
        off = parse_urlhaus_official(_RAW / "urlhaus_official.csv" if (_RAW / "urlhaus_official.csv").exists() else None)
        for u in off["url"].tolist():
            key, _ = _key_of(u)
            urls[key] = ("Malware", {"urlhaus_official"})

        tranco = load_tranco(download("tranco"), tranco_popular)
        trusted_set = set(tranco[:tranco_trusted])
        # never block an entire popular registered domain because one feed listed it as host
        protected = trusted_set | official_domains()
        def _keep(h: str) -> bool:
            reg = split_host(h).registered_domain
            if reg not in protected:
                return True
            # user sub-site on a shared host (abc.weebly.com) is fine to block, the platform itself is not
            return (h not in lex["free_hosting"] and h != reg and
                    _matches_list(h, "", lex["free_hosting"]))
        hosts = {h: v for h, v in hosts.items() if _keep(h)}
        # remove trusted from popular-file duplicates for clarity
        ALLOW_TRUSTED.write_text("\n".join(sorted(trusted_set)), encoding="utf-8")
        ALLOW_POPULAR.write_text("\n".join(sorted(set(tranco))), encoding="utf-8")
        with open(BLOCK_URLS, "w", encoding="utf-8") as fh:
            for k, (lab, srcs) in urls.items():
                fh.write(f"{k}\t{lab}\t{','.join(sorted(srcs))}\n")
        with open(BLOCK_HOSTS, "w", encoding="utf-8") as fh:
            for k, (lab, srcs) in hosts.items():
                fh.write(f"{k}\t{lab}\t{','.join(sorted(srcs))}\n")
        stats = {"trusted": len(trusted_set), "popular": len(tranco), "block_urls": len(urls), "block_hosts": len(hosts)}
        (REPUTATION_DIR / "stats.json").write_text(json.dumps(stats, indent=2), encoding="utf-8")
        print("[reputation] lists built:", stats, flush=True)
        if cls._instance is not None:
            cls._instance.reload()
        return stats


def update_feeds() -> dict:
    """Re-download the feeds and rebuild the reputation lists (used by schedulers)."""
    from .dataset_preparation import download, SOURCES
    for name in ("phishing_database", "openphish", "phishing_filter", "urlhaus_filter"):
        download(name, force=True)
    return ReputationChecker.build_from_raw()


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="SentinelX reputation checker")
    ap.add_argument("urls", nargs="*")
    ap.add_argument("--update", action="store_true", help="refresh feeds and rebuild lists")
    ap.add_argument("--build", action="store_true", help="rebuild lists from cached raw feeds")
    a = ap.parse_args()
    if a.update:
        update_feeds()
    elif a.build:
        ReputationChecker.build_from_raw()
    rc = ReputationChecker.get()
    for u in a.urls:
        print(u, "->", json.dumps(rc.check(u).to_dict()))
