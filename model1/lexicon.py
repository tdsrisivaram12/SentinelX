"""Shared loader for the curated rule files in ``model1/rules``."""
from __future__ import annotations

import json
from functools import lru_cache

from .config import RULES_DIR


@lru_cache(maxsize=1)
def lexicon() -> dict:
    with open(RULES_DIR / "lexicon.json", encoding="utf-8") as fh:
        data = json.load(fh)
    return {k: (set(v) if isinstance(v, list) else v) for k, v in data.items() if not k.startswith("_")}


@lru_cache(maxsize=1)
def brands() -> dict[str, list[str]]:
    with open(RULES_DIR / "brands.json", encoding="utf-8") as fh:
        data = json.load(fh)
    return {k.lower(): v for k, v in data.items() if not k.startswith("_")}


@lru_cache(maxsize=1)
def official_domains() -> set[str]:
    out: set[str] = set()
    for doms in brands().values():
        out.update(d.lower() for d in doms)
    return out
