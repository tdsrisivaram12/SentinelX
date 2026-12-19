"""Synthetic URL generator used ONLY to bootstrap a DEMO model.

Real detection quality requires a real labelled dataset (see README). This
generator exists so the module trains, tests and runs end-to-end out of the box.
Models built from it are tagged ``model_mode = "demo-synthetic"``.
"""
from __future__ import annotations

import random
import string
from typing import List, Tuple

WORDS = ("blue river stone garden market north south cloud bright quick fresh green tech data "
         "smart home travel music photo health sport learn code design media shop store news "
         "daily world city book craft studio labs works hub zone point group trade solar "
         "forest ocean mountain coffee kitchen fitness finance legal career events").split()
KNOWN = ("google.com wikipedia.org github.com stackoverflow.com bbc.co.uk nytimes.com amazon.com "
         "microsoft.com apple.com mozilla.org python.org reddit.com linkedin.com youtube.com "
         "flipkart.com irctc.co.in gov.in nasa.gov mit.edu ox.ac.uk npmjs.com cloudflare.com "
         "paypal.com netflix.com dropbox.com zoom.us medium.com").split()
SUBS = ["www", "mail", "docs", "support", "blog", "accounts", "shop", "help", "en"]
GOOD_TLDS = ["com", "org", "net", "edu", "in", "io", "co.uk", "dev", "info"]
BAD_TLDS = ["xyz", "top", "tk", "ml", "ga", "cf", "gq", "work", "click", "link", "icu", "buzz", "zip", "win"]
BRANDS = ("paypal apple microsoft google amazon netflix facebook instagram whatsapp sbi hdfc icici "
          "paytm phonepe dropbox linkedin binance coinbase chase wellsfargo outlook dhl").split()
KW = "login verify secure account update confirm password billing wallet support alert unlock kyc refund".split()
SHORT = ["bit.ly", "tinyurl.com", "cutt.ly", "rb.gy", "t.ly", "is.gd"]
DL_NAMES = ["setup", "update", "invoice", "installer", "patch", "document", "crack", "player", "flash"]


def _rs(r: random.Random, n: int, alphabet: str = string.ascii_lowercase + string.digits) -> str:
    return "".join(r.choice(alphabet) for _ in range(n))


def _ip(r: random.Random) -> str:
    return ".".join(str(r.randint(1, 254)) for _ in range(4))


def _word_domain(r: random.Random) -> str:
    sep = r.choice(["", "", "-"])
    return r.choice(WORDS) + sep + r.choice(WORDS) + "." + r.choice(GOOD_TLDS)


def _benign_path(r: random.Random) -> str:
    style = r.randint(0, 5)
    if style == 0:
        return ""
    if style == 1:
        return "/" + r.choice(WORDS) + "/" + r.choice(WORDS) + "-" + r.choice(WORDS)
    if style == 2:
        return f"/blog/{r.randint(2015, 2026)}/{r.randint(1, 12):02d}/" + "-".join(r.choice(WORDS) for _ in range(r.randint(2, 5)))
    if style == 3:
        return f"/products/item-{r.randint(1, 99999)}?ref={r.choice(WORDS)}&page={r.randint(1, 9)}"
    if style == 4:
        return "/wiki/" + r.choice(WORDS).capitalize() + "_" + r.choice(WORDS)
    return f"/search?q={r.choice(WORDS)}+{r.choice(WORDS)}&lang=en"


def _scheme(r: random.Random, https_p: float) -> str:
    return "https://" if r.random() < https_p else "http://"


def benign(r: random.Random) -> str:
    s = r.randint(0, 6)
    if s == 0:
        return _scheme(r, .92) + r.choice(KNOWN) + _benign_path(r)
    if s == 1:
        return _scheme(r, .92) + r.choice(SUBS) + "." + r.choice(KNOWN) + _benign_path(r)
    if s == 2:
        return _scheme(r, .85) + "www." + _word_domain(r) + _benign_path(r)
    if s == 3:  # legit login-ish pages (keywords alone must not decide)
        return "https://" + r.choice(SUBS + ["www"]) + "." + r.choice(KNOWN) + r.choice(
            ["/login", "/signin?next=/home", "/account/settings", "/support/password-reset", "/billing"])
    if s == 4:  # legit downloads
        return "https://" + r.choice(KNOWN) + f"/downloads/{r.choice(WORDS)}-{r.randint(1, 9)}.{r.randint(0, 9)}." + r.choice(["zip", "exe", "dmg", "pdf"])
    if s == 5:
        return _scheme(r, .75) + _word_domain(r) + _benign_path(r)
    return _scheme(r, .5) + r.choice(SHORT) + "/" + _rs(r, r.randint(5, 8), string.ascii_letters + string.digits)


def phishing(r: random.Random) -> str:
    b, k = r.choice(BRANDS), r.choice(KW)
    bad, sch = r.choice(BAD_TLDS), _scheme(r, .3)
    s = r.randint(0, 8)
    if s == 0:
        return f"{sch}{b}-{k}.{bad}/{k}"
    if s == 1:
        return f"{sch}{b}.{k}-{r.choice(WORDS)}.{r.choice(GOOD_TLDS + [bad])}/{r.choice(KW)}/index.html"
    if s == 2:
        return f"{sch}{b}.com.{_rs(r, r.randint(5, 9))}.{bad}/{k}?session={_rs(r, 16)}"
    if s == 3:
        return f"http://{_ip(r)}/{b}/{k}.php?id={_rs(r, 10)}"
    if s == 4:
        return f"{sch}{_rs(r, r.randint(8, 14))}.{r.choice(GOOD_TLDS + [bad])}/{b}/{k}.html"
    if s == 5:
        return f"https://{b}.com@{_rs(r, 9)}.{bad}/{k}"
    if s == 6:
        return f"{sch}{r.choice(SHORT)}/{_rs(r, 7, string.ascii_letters)}"
    if s == 7:  # hard: clean-looking
        return f"https://{r.choice(WORDS)}{k}.com/{k}"
    return f"{sch}secure-{b}{r.choice(['', '-online', '-help', '-care'])}.{r.choice(GOOD_TLDS + [bad])}/{k}/{r.choice(WORDS)}"


def malicious(r: random.Random) -> str:
    s = r.randint(0, 6)
    dl = r.choice(DL_NAMES)
    if s == 0:
        return f"http://{_rs(r, r.randint(7, 12))}.{r.choice(BAD_TLDS)}/download/{dl}.exe"
    if s == 1:
        return f"http://{_ip(r)}:{r.choice([8080, 8000, 4444, 9001, 6667])}/{_rs(r, 8)}." + r.choice(["apk", "sh", "bin", "exe"])
    if s == 2:
        return f"http://{_word_domain(r)}/wp-content/uploads/{_rs(r, 6)}.php?cmd={_rs(r, 8)}"
    if s == 3:
        return f"http://{_rs(r, 10)}.{r.choice(GOOD_TLDS + BAD_TLDS)}/{_rs(r, 5)}/{_rs(r, 7)}.zip"
    if s == 4:
        return f"http://{_rs(r, 9)}.{r.choice(BAD_TLDS)}/gate.php?id={_rs(r, 6)}&b64=" + "%2F".join(_rs(r, 5) for _ in range(r.randint(2, 5)))
    if s == 5:  # hard: looks tame
        return f"http://{_word_domain(r)}/files/{dl}-{r.randint(1, 20)}.exe"
    return f"http://{_ip(r)}/{_rs(r, 4)}/{dl}.msi"


def generate_dataset(n_total: int = 6000, seed: int = 42) -> List[Tuple[str, str]]:
    """Return [(url, label)] with labels safe / phishing / malicious (50/25/25)."""
    r = random.Random(seed)
    rows: List[Tuple[str, str]] = []
    for _ in range(int(n_total * 0.50)):
        rows.append((benign(r), "safe"))
    for _ in range(int(n_total * 0.25)):
        rows.append((phishing(r), "phishing"))
    for _ in range(int(n_total * 0.25)):
        rows.append((malicious(r), "malicious"))
    r.shuffle(rows)
    return rows
