"""Homoglyph / IDN-spoofing detection (Feature 5).

Attackers register domains such as ``аpple.com`` (Cyrillic 'а'), ``paypa1.com``
(digit 1 for l) or ``rnicrosoft.com`` ('rn' looks like 'm'). This module

  * decodes punycode (``xn--``) labels,
  * detects mixed Unicode scripts inside a single label (UTS #39 style),
  * maps confusable characters to a Latin *skeleton* (Unicode confusables subset
    + ASCII look-alikes like 0/o, 1/l, rn/m, vv/w),
  * reports whether the skeleton equals / contains a protected brand while the
    real domain is not one of the brand's official domains.
"""
from __future__ import annotations

import unicodedata
from dataclasses import dataclass, field

# Subset of the Unicode TR39 confusables table most used in IDN phishing.
UNICODE_CONFUSABLES = {
    # Cyrillic
    "а": "a", "в": "b", "е": "e", "ё": "e", "һ": "h", "і": "i", "ї": "i", "ј": "j", "к": "k", "ӏ": "l",
    "м": "m", "н": "h", "о": "o", "р": "p", "с": "c", "ѕ": "s", "т": "t", "у": "y", "ү": "y", "х": "x",
    "ԁ": "d", "ԛ": "q", "ԝ": "w", "ɡ": "g", "ь": "b", "ѡ": "w", "ш": "w", "п": "n", "г": "r", "з": "3",
    "А": "a", "В": "b", "Е": "e", "К": "k", "М": "m", "Н": "h", "О": "o", "Р": "p", "С": "c", "Т": "t",
    "Х": "x", "Ү": "y", "Ѕ": "s", "І": "i", "Ј": "j",
    # Greek
    "α": "a", "β": "b", "ε": "e", "η": "n", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t",
    "υ": "u", "χ": "x", "ω": "w", "γ": "y", "μ": "u", "Α": "a", "Β": "b", "Ε": "e", "Η": "h", "Ι": "i",
    "Κ": "k", "Μ": "m", "Ν": "n", "Ο": "o", "Ρ": "p", "Τ": "t", "Υ": "y", "Χ": "x", "Ζ": "z",
    # Armenian / Cherokee / misc
    "օ": "o", "ս": "u", "հ": "h", "ո": "n", "ց": "g", "ք": "p", "զ": "q", "ա": "w", "Ꭺ": "a", "Ꮯ": "c",
    "Ꭼ": "e", "Ꮋ": "h", "Ꮃ": "w", "Ꮪ": "s", "Ꭲ": "t",
    # Latin look-alikes and IPA
    "ı": "i", "ȷ": "j", "ɑ": "a", "ɩ": "i", "ɪ": "i", "ʟ": "l", "ɴ": "n", "ʀ": "r", "ʏ": "y", "ꞵ": "b",
    "ɢ": "g", "ʜ": "h", "ᴀ": "a", "ᴄ": "c", "ᴅ": "d", "ᴇ": "e", "ᴊ": "j", "ᴋ": "k", "ᴍ": "m", "ᴏ": "o",
    "ᴘ": "p", "ᴛ": "t", "ᴜ": "u", "ᴠ": "v", "ᴡ": "w", "ᴢ": "z", "ƅ": "b", "ɓ": "b", "ƈ": "c", "ɗ": "d",
    "ƒ": "f", "ɠ": "g", "ɦ": "h", "ƙ": "k", "ɱ": "m", "ɲ": "n", "ƥ": "p", "ʠ": "q", "ʂ": "s", "ƭ": "t",
    "ʋ": "v", "ⱳ": "w", "ƴ": "y", "ȥ": "z", "ł": "l", "ø": "o", "đ": "d", "ħ": "h", "ŧ": "t", "ß": "ss",
    "æ": "ae", "œ": "oe", "ð": "d", "þ": "p", "ŀ": "l",
    # Full-width / math are handled by NFKC.
}

# ASCII substitutions that *look* alike (applied only for skeleton comparison).
ASCII_LOOKALIKE_SEQ = [("rn", "m"), ("vv", "w"), ("cl", "d"), ("nn", "m"), ("ii", "u")]
ASCII_LOOKALIKE_CHR = {"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "9": "g",
                       "!": "i", "|": "l", "$": "s", "@": "a"}


def _script_of(ch: str) -> str:
    if ch.isascii():
        return "Latin" if ch.isalpha() else "Common"
    try:
        name = unicodedata.name(ch)
    except ValueError:
        return "Unknown"
    for script in ("LATIN", "CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE", "HEBREW", "ARABIC", "CJK",
                   "HIRAGANA", "KATAKANA", "HANGUL", "THAI", "DEVANAGARI", "GEORGIAN", "FULLWIDTH"):
        if name.startswith(script) or f" {script} " in f" {name} ":
            return script.title()
    if ch.isdigit() or not ch.isalpha():
        return "Common"
    return "Other"


def decode_punycode_host(host: str) -> str:
    out = []
    for label in host.lower().split("."):
        if label.startswith("xn--"):
            try:
                label = label[4:].encode("ascii").decode("punycode")
            except Exception:
                pass
        out.append(label)
    return ".".join(out)


def unicode_skeleton(text: str) -> str:
    """Map Unicode confusables to ASCII (does NOT apply digit look-alikes)."""
    text = unicodedata.normalize("NFKC", text)
    out = []
    for ch in text:
        if ch in UNICODE_CONFUSABLES:
            out.append(UNICODE_CONFUSABLES[ch])
            continue
        if not ch.isascii():
            # strip accents: é -> e
            decomposed = unicodedata.normalize("NFKD", ch)
            base = "".join(c for c in decomposed if not unicodedata.combining(c))
            if base and base.isascii():
                out.append(base.lower())
                continue
        out.append(ch.lower())
    return "".join(out)


def ascii_skeleton(text: str) -> str:
    """Full skeleton: Unicode confusables + ASCII look-alikes (0->o, rn->m ...)."""
    s = unicode_skeleton(text)
    s = "".join(ASCII_LOOKALIKE_CHR.get(c, c) for c in s)
    for a, b in ASCII_LOOKALIKE_SEQ:
        s = s.replace(a, b)
    return s


@dataclass
class HomoglyphReport:
    host: str
    unicode_host: str
    is_punycode: bool
    non_ascii_chars: int
    confusable_chars: int
    mixed_script: bool
    scripts: list[str] = field(default_factory=list)
    skeleton: str = ""
    ascii_lookalike_digits: int = 0
    impersonated_brand: str | None = None
    brand_skeleton_match: bool = False

    @property
    def is_suspicious(self) -> bool:
        return bool(self.brand_skeleton_match or self.mixed_script or
                    (self.is_punycode and self.confusable_chars > 0))

    def to_dict(self) -> dict:
        d = self.__dict__.copy()
        d["is_suspicious"] = self.is_suspicious
        return d


def analyze_host(host: str, registered_domain: str | None = None) -> HomoglyphReport:
    """Analyse a hostname for homoglyph spoofing.

    ``registered_domain`` (e.g. ``paypal.com``) is used to avoid flagging the
    brand's own official domains.
    """
    from .lexicon import brands, official_domains

    host = (host or "").lower().strip(".")
    uni = decode_punycode_host(host)
    is_puny = any(l.startswith("xn--") for l in host.split("."))
    non_ascii = sum(1 for c in uni if not c.isascii())
    confusable = sum(1 for c in uni if c in UNICODE_CONFUSABLES or
                     (not c.isascii() and unicodedata.normalize("NFKD", c)[0].isascii()))

    mixed = False
    all_scripts: set[str] = set()
    for label in uni.split("."):
        scripts = {_script_of(c) for c in label} - {"Common"}
        all_scripts |= scripts
        if len(scripts) > 1:
            mixed = True

    rep = HomoglyphReport(host=host, unicode_host=uni, is_punycode=is_puny, non_ascii_chars=non_ascii,
                          confusable_chars=confusable, mixed_script=mixed, scripts=sorted(all_scripts))

    # Compare the skeleton of the registrable label with brand names.
    reg = (registered_domain or host).lower()
    reg_uni = decode_punycode_host(reg)
    label = reg_uni.split(".")[0] if reg_uni else ""
    rep.ascii_lookalike_digits = sum(1 for c in label if c in "013457890")
    skel = ascii_skeleton(label)
    rep.skeleton = skel
    if reg in official_domains():
        return rep

    for brand in brands():
        if len(brand) < 4:
            continue
        brand_skel = ascii_skeleton(brand)
        # Exact skeleton equality where the visible label differs => spoof (paypa1 / аpple)
        if skel == brand_skel and label != brand:
            rep.impersonated_brand, rep.brand_skeleton_match = brand, True
            break
        # Skeleton contains brand only thanks to substitutions (e.g. "secure-paypa1-login")
        if len(brand) >= 5 and brand_skel in skel and brand not in label and brand not in unicode_skeleton(label):
            rep.impersonated_brand, rep.brand_skeleton_match = brand, True
            break
        # IDN whose Unicode skeleton (accents/Cyrillic stripped) reveals a brand
        if non_ascii and brand in unicode_skeleton(label):
            rep.impersonated_brand, rep.brand_skeleton_match = brand, True
            break
    return rep


if __name__ == "__main__":
    import json, sys
    for h in sys.argv[1:] or ["xn--pple-43d.com", "paypa1.com", "rnicrosoft.com", "google.com", "gооgle.com"]:
        print(json.dumps(analyze_host(h).to_dict(), ensure_ascii=False))
