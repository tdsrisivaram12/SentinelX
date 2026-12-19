"""URL normalization (Feature 2).

Turns the many textual variations of the same URL into one canonical form so
that feature extraction, reputation lookups and evidence hashing are stable.

Steps performed by :func:`normalize_url`:
  * strip whitespace / control chars, refang defanged IOCs (hxxp, [.], (dot))
  * add a scheme when missing (``example.com/a`` -> ``http://example.com/a``)
  * lowercase scheme and host, remove trailing dot, strip ``user:pass@``
  * IDNA: convert punycode to Unicode for display and Unicode to punycode for the key
  * drop default ports (80/443), fragments and tracking parameters (utm_*, fbclid ...)
  * resolve ``.``/``..`` path segments, collapse duplicate slashes
  * decode percent-escapes of unreserved characters, re-encode consistently
  * sort query parameters
  * unwrap well known redirect wrappers (Google, Outlook SafeLinks, Facebook ...)

:func:`url_hash` gives the SHA-256 of the canonical form (used by the backend /
Evidence Book as a stable identifier).
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
import posixpath
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit, urlunsplit

TRACKING_PARAMS = {
    "fbclid", "gclid", "dclid", "gclsrc", "msclkid", "mc_cid", "mc_eid", "yclid",
    "_ga", "_gl", "igshid", "si", "ref_src", "spm", "scid", "twclid", "ttclid",
    "_hsenc", "_hsmi", "mkt_tok", "oly_anon_id", "oly_enc_id", "vero_id", "wickedid",
}
TRACKING_PREFIXES = ("utm_", "pk_", "mtm_", "hsa_")

# (host suffix, path prefix or None, query parameter holding the real URL)
REDIRECT_WRAPPERS = [
    ("google.com", "/url", ("q", "url")),
    ("safelinks.protection.outlook.com", None, ("url",)),
    ("l.facebook.com", "/l.php", ("u",)),
    ("lm.facebook.com", "/l.php", ("u",)),
    ("l.instagram.com", None, ("u",)),
    ("out.reddit.com", None, ("url",)),
    ("t.umblr.com", "/redirect", ("z",)),
    ("youtube.com", "/redirect", ("q",)),
    ("slack-redir.net", "/link", ("url",)),
    ("urldefense.proofpoint.com", None, ("u",)),
    ("linkedin.com", "/redir/redirect", ("url",)),
    ("steamcommunity.com", "/linkfilter", ("url", "u")),
    ("vk.com", "/away.php", ("to",)),
    ("away.vk.com", None, ("to",)),
]

DEFAULT_PORTS = {"http": 80, "https": 443, "ftp": 21}
_UNRESERVED = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f\s]+")


def refang(text: str) -> str:
    """Undo common IOC defanging: hxxp -> http, [.] -> ., (dot) -> . etc."""
    t = text
    t = re.sub(r"(?i)\bh(xx|\*\*|XX)p(s?)", r"http\2", t)
    t = re.sub(r"(?i)\bfxp\b", "ftp", t)
    t = re.sub(r"\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}", ".", t)
    t = re.sub(r"(?i)\[\s*dot\s*\]|\(\s*dot\s*\)|\s+dot\s+(?=[a-z0-9])", ".", t)
    t = re.sub(r"\[\s*:\s*\]|\[://\]", lambda m: m.group(0).strip("[]"), t)
    t = t.replace("[:]", ":").replace("[/]", "/")
    return t


def _decode_unreserved(component: str) -> str:
    """Decode %XX only when XX is an unreserved char (RFC 3986 6.2.2.2)."""
    def repl(m: re.Match) -> str:
        ch = chr(int(m.group(1), 16))
        return ch if ch in _UNRESERVED else "%" + m.group(1).upper()
    return re.sub(r"%([0-9a-fA-F]{2})", repl, component)


def _host_to_ascii(host: str) -> str:
    try:
        return host.encode("idna").decode("ascii")
    except Exception:
        # Fall back to per-label punycode for labels the strict codec rejects.
        labels = []
        for label in host.split("."):
            if label and not label.isascii():
                try:
                    label = "xn--" + label.encode("punycode").decode("ascii")
                except Exception:
                    pass
            labels.append(label)
        return ".".join(labels)


def host_to_unicode(host: str) -> str:
    labels = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                label = label[4:].encode("ascii").decode("punycode")
            except Exception:
                pass
        labels.append(label)
    return ".".join(labels)


def is_ip_host(host: str) -> bool:
    h = host.strip("[]")
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        pass
    # Obfuscated IPv4 forms: decimal (3232235777), hex (0xC0A80101), octal parts
    if re.fullmatch(r"\d{8,10}", h):
        return int(h) <= 0xFFFFFFFF
    if re.fullmatch(r"0x[0-9a-fA-F]{1,8}", h):
        return True
    if re.fullmatch(r"(0x[0-9a-f]+|0[0-7]*|\d+)(\.(0x[0-9a-f]+|0[0-7]*|\d+)){1,3}", h, re.I):
        return True
    return False


@dataclass
class NormalizedURL:
    original: str
    normalized: str            # canonical URL (ASCII host) used as key
    display: str               # same URL but with a Unicode host
    scheme: str
    host: str                  # ASCII / punycode host
    host_unicode: str
    port: int | None
    path: str
    query: str
    had_scheme: bool
    had_credentials: bool
    unwrapped_from: list[str] = field(default_factory=list)
    removed_params: list[str] = field(default_factory=list)
    valid: bool = True
    error: str = ""

    @property
    def sha256(self) -> str:
        return url_hash(self.normalized)

    def to_dict(self) -> dict:
        d = self.__dict__.copy()
        d["sha256"] = self.sha256
        return d


def _clean_query(query: str, removed: list[str]) -> str:
    if not query:
        return ""
    pairs = parse_qsl(query, keep_blank_values=True)
    kept = []
    for k, v in pairs:
        kl = k.lower()
        if kl in TRACKING_PARAMS or kl.startswith(TRACKING_PREFIXES):
            removed.append(k)
            continue
        kept.append((k, v))
    kept.sort()
    return urlencode(kept, doseq=True, quote_via=quote, safe="/:@!$'()*,;~")


def _normalize_path(path: str) -> str:
    if not path:
        return "/"
    path = _decode_unreserved(path)
    path = re.sub(r"/{2,}", "/", path)
    trailing = path.endswith("/")
    norm = posixpath.normpath(path)
    if norm in (".", ""):
        norm = "/"
    if not norm.startswith("/"):
        norm = "/" + norm
    if norm.startswith("//"):
        norm = "/" + norm.lstrip("/")
    if trailing and norm != "/":
        norm += "/"
    # Re-encode characters that must not appear raw (spaces, quotes, non-ASCII).
    return quote(norm, safe="/%:@!$&'()*+,;=~-._")


def _unwrap_redirect(parts, host: str) -> str | None:
    for suffix, path_prefix, params in REDIRECT_WRAPPERS:
        if host == suffix or host.endswith("." + suffix):
            if path_prefix and not parts.path.startswith(path_prefix):
                continue
            q = dict(parse_qsl(parts.query, keep_blank_values=True))
            for p in params:
                target = q.get(p)
                if target and re.match(r"(?i)^(https?:)?//|^https?%3a", target):
                    return unquote(target) if target.lower().startswith("http%3a") or target.lower().startswith("https%3a") else target
    return None


def normalize_url(url: str, unwrap: bool = True, strip_tracking: bool = True, _depth: int = 0) -> NormalizedURL:
    original = url
    raw = refang(_CTRL_RE.sub("", url or "").strip().strip("<>\"'`"))
    had_scheme = bool(_SCHEME_RE.match(raw))
    if raw.startswith("//"):
        raw = "http:" + raw
    elif not had_scheme:
        raw = "http://" + raw
    try:
        parts = urlsplit(raw)
    except ValueError as exc:
        return NormalizedURL(original, raw, raw, "", "", "", None, "", "", had_scheme, False,
                             valid=False, error=str(exc))

    scheme = parts.scheme.lower()
    netloc = parts.netloc
    had_credentials = "@" in netloc
    hostport = netloc.rsplit("@", 1)[-1]

    host, port = hostport, None
    if hostport.startswith("["):  # IPv6
        end = hostport.find("]")
        host = hostport[: end + 1]
        rest = hostport[end + 1:]
        if rest.startswith(":") and rest[1:].isdigit():
            port = int(rest[1:])
    elif ":" in hostport:
        h, _, p = hostport.rpartition(":")
        if p.isdigit():
            host, port = h, int(p)
        elif p == "":
            host = h
    host = unquote(host).lower().rstrip(".")
    host = host.replace("\u3002", ".").replace("\uff0e", ".").replace("\uff61", ".")  # ideographic dots
    if not host or (" " in host):
        return NormalizedURL(original, raw, raw, scheme, host, host, port, parts.path, parts.query,
                             had_scheme, had_credentials, valid=False, error="empty or invalid host")

    ascii_host = _host_to_ascii(host)
    uni_host = host_to_unicode(ascii_host)
    if port is not None and DEFAULT_PORTS.get(scheme) == port:
        port = None

    removed: list[str] = []
    query = _clean_query(parts.query, removed) if strip_tracking else parts.query
    path = _normalize_path(parts.path)

    netloc_ascii = ascii_host + (f":{port}" if port else "")
    netloc_uni = uni_host + (f":{port}" if port else "")
    normalized = urlunsplit((scheme, netloc_ascii, path, query, ""))
    display = urlunsplit((scheme, netloc_uni, path, query, ""))

    result = NormalizedURL(original, normalized, display, scheme, ascii_host, uni_host, port, path, query,
                           had_scheme, had_credentials, removed_params=removed)

    if unwrap and _depth < 3:
        target = _unwrap_redirect(parts, ascii_host)
        if target:
            inner = normalize_url(target, unwrap=True, strip_tracking=strip_tracking, _depth=_depth + 1)
            if inner.valid:
                inner.original = original
                inner.unwrapped_from = [normalized] + inner.unwrapped_from
                return inner
    return result


def canonical_key(url: str) -> str:
    """Scheme-less, www-less key used for de-duplication of datasets."""
    n = normalize_url(url)
    host = n.host[4:] if n.host.startswith("www.") else n.host
    key = host + (f":{n.port}" if n.port else "") + (n.path if n.path != "/" else "")
    if n.query:
        key += "?" + n.query
    return key.rstrip("/")


def url_hash(url: str) -> str:
    return hashlib.sha256(url.encode("utf-8", "surrogatepass")).hexdigest()


if __name__ == "__main__":
    import sys, json
    for u in sys.argv[1:] or [
        "HTTP://WWW.Example.COM:80/a/./b/../c/?utm_source=x&b=2&a=1#frag",
        "hxxps://paypal-login[.]com/secure",
        "https://www.google.com/url?q=https://evil.example/login&sa=D",
        "xn--pple-43d.com/login",
    ]:
        print(json.dumps(normalize_url(u).to_dict(), indent=2, ensure_ascii=False))
