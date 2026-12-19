"""Dataset preparation & feature validation (Member 1).

Builds the 3-class training set (Genuine / Phishing / Malware) from public,
openly downloadable threat-intelligence feeds and research datasets:

=====================  ==========  ===========================================================
Source                 Class       Notes
=====================  ==========  ===========================================================
Phishing.Database      Phishing    mitchellkrogza/Phishing.Database ACTIVE links (aggregated)
OpenPhish community    Phishing    openphish.com/feed.txt (live feed)
phishing-filter        Phishing    malware-filter project (OpenPhish + PhishTank + ipthreat)
PhiUSIIL (UCI 2024)    Both        235k URLs, label 0=phishing 1=legitimate (Prasad & Chandra)
URLhaus (abuse.ch)     Malware     via malware-filter/urlhaus-filter mirror, or the official
                                   URLhaus API when ``URLHAUS_AUTH_KEY`` is set
faizann24 data.csv     Genuine     "good" URLs with full paths (research corpus)
incertum mega dataset  Genuine     isMalicious=0 URLs with full paths
Tranco top-1M          Genuine     research-grade popularity ranking (homepages of top N)
Common Crawl index     Genuine     optional: recent real page URLs of popular domains
=====================  ==========  ===========================================================

Processing pipeline
  1. download (cached in data/raw)            4. drop label conflicts
  2. parse + label + normalize                5. class balancing / caps
  3. de-duplicate on canonical key            6. parallel feature extraction + validation

Outputs (data/processed):
  dataset.csv          url, label, label_id, source, registered_domain
  features.npz         X (float32), y, feature names, groups (registered domain)
  feature_validation.json
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import os
import random
import sys
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from multiprocessing import Pool
from pathlib import Path

import numpy as np
import pandas as pd
import requests

from .config import LABEL_TO_ID, LABELS, PROCESSED_DIR, RAW_DIR, REPUTATION_DIR
from .domain_features import split_host
from .url_normalizer import canonical_key, normalize_url

UA = {"User-Agent": "Mozilla/5.0 (SentinelX research dataset builder)"}

SOURCES = {
    "phishing_database": "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-links-ACTIVE.txt",
    "openphish": "https://openphish.com/feed.txt",
    "phishing_filter": "https://malware-filter.gitlab.io/malware-filter/phishing-filter.txt",
    "phiusiil": "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip",
    "urlhaus_filter": "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter.txt",
    "faizann24": "https://raw.githubusercontent.com/faizann24/Using-machine-learning-to-detect-malicious-URLs/master/data/data.csv",
    "incertum": "https://raw.githubusercontent.com/incertum/cyber-matrix-ai/master/Malicious-URL-Detection-Deep-Learning/data/url_data_mega_deep_learning.csv",
    "tranco": "https://tranco-list.eu/top-1m.csv.zip",
}
FILENAMES = {
    "phishing_database": "phishing_database_active.txt",
    "openphish": "openphish_feed.txt",
    "phishing_filter": "phishing_filter.txt",
    "phiusiil": "phiusiil.zip",
    "urlhaus_filter": "urlhaus_filter.txt",
    "faizann24": "faizann24_data.csv",
    "incertum": "incertum_mega.csv",
    "tranco": "tranco_top1m.csv.zip",
}


def log(msg: str) -> None:
    print(f"[dataset {time.strftime('%H:%M:%S')}] {msg}", flush=True)


# ---------------------------------------------------------------- download
def download(name: str, force: bool = False, max_age_h: float = 24 * 7) -> Path | None:
    path = RAW_DIR / FILENAMES[name]
    if path.exists() and not force and (time.time() - path.stat().st_mtime) < max_age_h * 3600:
        return path
    url = SOURCES[name]
    for attempt in range(3):
        try:
            log(f"downloading {name} <- {url}")
            with requests.get(url, headers=UA, stream=True, timeout=60) as r:
                r.raise_for_status()
                tmp = path.with_suffix(path.suffix + ".part")
                with open(tmp, "wb") as fh:
                    for chunk in r.iter_content(1 << 16):
                        fh.write(chunk)
                tmp.replace(path)
            log(f"  saved {path.name} ({path.stat().st_size / 1e6:.1f} MB)")
            return path
        except Exception as exc:
            log(f"  attempt {attempt + 1} failed: {exc}")
            time.sleep(3)
    return path if path.exists() else None


def download_urlhaus_official(force: bool = False) -> Path | None:
    """Official URLhaus export (needs a free Auth-Key from https://auth.abuse.ch/)."""
    key = os.environ.get("URLHAUS_AUTH_KEY") or os.environ.get("ABUSE_CH_AUTH_KEY")
    path = RAW_DIR / "urlhaus_official.csv"
    if not key:
        return path if path.exists() else None
    if path.exists() and not force and time.time() - path.stat().st_mtime < 86400:
        return path
    try:
        url = f"https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv"
        log("downloading official URLhaus export")
        r = requests.get(url, headers=UA, timeout=120)
        r.raise_for_status()
        data = r.content
        if data[:2] == b"PK":
            data = zipfile.ZipFile(io.BytesIO(data)).read(zipfile.ZipFile(io.BytesIO(data)).namelist()[0])
        path.write_bytes(data)
        return path
    except Exception as exc:
        log(f"  URLhaus official export failed: {exc}")
        return path if path.exists() else None


# ---------------------------------------------------------------- parsers
def _read_lines(path: Path) -> list[str]:
    out = []
    with open(path, encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            line = line.strip()
            if not line or line[0] in "!#;[" or line.startswith("//"):
                continue
            out.append(line)
    return out


def _adblock_to_url(line: str) -> str | None:
    """malware-filter lists contain bare hosts, URLs and some ``||host^`` rules."""
    line = line.split("$", 1)[0].strip()
    if line.startswith("||"):
        line = line[2:]
    line = line.rstrip("^").strip()
    if not line or " " in line:
        return None
    return line


def parse_text_feed(path: Path | None, label: str, source: str, limit: int | None = None) -> pd.DataFrame:
    if not path:
        return pd.DataFrame(columns=["url", "label", "source"])
    urls = [u for u in (_adblock_to_url(l) for l in _read_lines(path)) if u]
    if limit:
        random.Random(7).shuffle(urls)
        urls = urls[:limit]
    return pd.DataFrame({"url": urls, "label": label, "source": source})


def parse_phiusiil(path: Path | None) -> pd.DataFrame:
    if not path:
        return pd.DataFrame(columns=["url", "label", "source"])
    with zipfile.ZipFile(path) as z:
        name = [n for n in z.namelist() if n.lower().endswith(".csv")][0]
        df = pd.read_csv(z.open(name), usecols=["URL", "label"], encoding_errors="ignore")
    df = df.rename(columns={"URL": "url"})
    df["label"] = df["label"].map({1: "Genuine", 0: "Phishing"})
    df["source"] = "phiusiil"
    return df.dropna()


def parse_faizann(path: Path | None) -> pd.DataFrame:
    if not path:
        return pd.DataFrame(columns=["url", "label", "source"])
    df = pd.read_csv(path, encoding_errors="ignore", on_bad_lines="skip")
    df = df[df["label"] == "good"].copy()  # "bad" has no malware/phishing subtype -> skipped
    df["label"] = "Genuine"
    df["source"] = "faizann24"
    return df[["url", "label", "source"]]


def parse_incertum(path: Path | None) -> pd.DataFrame:
    if not path:
        return pd.DataFrame(columns=["url", "label", "source"])
    df = pd.read_csv(path, encoding_errors="ignore", on_bad_lines="skip")
    df = df[df["isMalicious"] == 0].copy()
    df["label"] = "Genuine"
    df["source"] = "incertum"
    return df[["url", "label", "source"]]


def load_tranco(path: Path | None, top: int) -> list[str]:
    if not path:
        return []
    with zipfile.ZipFile(path) as z:
        name = z.namelist()[0]
        out = []
        with z.open(name) as fh:
            for i, line in enumerate(io.TextIOWrapper(fh, encoding="utf-8")):
                if i >= top:
                    break
                parts = line.strip().split(",")
                if len(parts) == 2:
                    out.append(parts[1].lower())
    return out


def parse_urlhaus_official(path: Path | None) -> pd.DataFrame:
    if not path:
        return pd.DataFrame(columns=["url", "label", "source"])
    rows = []
    with open(path, encoding="utf-8", errors="ignore") as fh:
        reader = csv.reader(l for l in fh if not l.startswith("#"))
        for row in reader:
            if len(row) > 2 and row[2].startswith("http"):
                rows.append(row[2])
    return pd.DataFrame({"url": rows, "label": "Malware", "source": "urlhaus_official"})


def parse_kaggle_malicious_phish(path: Path | None) -> pd.DataFrame:
    """Kaggle sid321axn/malicious-urls-dataset (651k URLs: benign, phishing, malware)."""
    if not path or not path.exists():
        return pd.DataFrame(columns=["url", "label", "source"])
    df = pd.read_csv(path, encoding_errors="ignore", on_bad_lines="skip")
    if "url" not in df.columns or "type" not in df.columns:
        return pd.DataFrame(columns=["url", "label", "source"])
    mapping = {"benign": "Genuine", "phishing": "Phishing", "malware": "Malware"}
    df = df[df["type"].str.lower().isin(mapping)].copy()
    df["label"] = df["type"].str.lower().map(mapping)
    df["source"] = "kaggle_malicious_phish"
    return df[["url", "label", "source"]]


def parse_kaggle_phishing_site_urls(path: Path | None) -> pd.DataFrame:
    """Kaggle taruntiwarihp/phishing-site-urls (549k URLs: good, bad)."""
    if not path or not path.exists():
        return pd.DataFrame(columns=["url", "label", "source"])
    df = pd.read_csv(path, encoding_errors="ignore", on_bad_lines="skip")
    cols = {c.lower(): c for c in df.columns}
    if "url" not in cols or "label" not in cols:
        return pd.DataFrame(columns=["url", "label", "source"])
    df = df.rename(columns={cols["url"]: "url", cols["label"]: "raw_label"})
    mapping = {"good": "Genuine", "bad": "Phishing"}
    df = df[df["raw_label"].astype(str).str.lower().isin(mapping)].copy()
    df["label"] = df["raw_label"].astype(str).str.lower().map(mapping)
    df["source"] = "kaggle_phishing_urls"
    return df[["url", "label", "source"]]


# ---------------------------------------------------------------- Common Crawl (optional)
def fetch_commoncrawl_benign(domains: list[str], per_domain: int = 6, workers: int = 4) -> pd.DataFrame:
    cache = RAW_DIR / "commoncrawl_benign.txt"
    if cache.exists() and cache.stat().st_size > 0:
        urls = _read_lines(cache)
        log(f"Common Crawl cache: {len(urls)} URLs")
        return pd.DataFrame({"url": urls, "label": "Genuine", "source": "commoncrawl"})
    try:
        coll = requests.get("https://index.commoncrawl.org/collinfo.json", timeout=30, headers=UA).json()[0]
        api = coll["cdx-api"]
    except Exception as exc:
        log(f"Common Crawl unavailable: {exc}")
        return pd.DataFrame(columns=["url", "label", "source"])
    log(f"querying Common Crawl {coll['id']} for {len(domains)} domains ...")

    def one(domain: str) -> list[str]:
        params = {"url": f"{domain}/*", "output": "json", "limit": 40, "fl": "url,status,mime",
                  "filter": ["status:200", "mime:text/html"]}
        for attempt in range(3):
            try:
                r = requests.get(api, params=params, timeout=40, headers=UA)
                if r.status_code == 503:
                    time.sleep(5 * (attempt + 1))
                    continue
                if r.status_code != 200:
                    return []
                rows = [json.loads(l) for l in r.text.splitlines() if l.strip()]
                urls = list({row["url"] for row in rows if "url" in row and len(row["url"]) < 300})
                urls = [u for u in urls if urlsplit_path(u) not in ("", "/")]
                random.Random(domain).shuffle(urls)
                return urls[:per_domain]
            except Exception:
                time.sleep(2)
        return []

    out: list[str] = []
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(one, d): d for d in domains}
        for i, f in enumerate(as_completed(futs), 1):
            out.extend(f.result())
            if i % 200 == 0:
                log(f"  Common Crawl {i}/{len(domains)} domains -> {len(out)} URLs")
    cache.write_text("\n".join(out), encoding="utf-8")
    return pd.DataFrame({"url": out, "label": "Genuine", "source": "commoncrawl"})


def urlsplit_path(u: str) -> str:
    from urllib.parse import urlsplit
    try:
        return urlsplit(u).path
    except ValueError:
        return ""


# ---------------------------------------------------------------- feature extraction (parallel)
def _feat_worker(url: str):
    from .url_features import extract_features, FEATURE_NAMES
    try:
        f = extract_features(url)
        return [float(f[n]) for n in FEATURE_NAMES]
    except Exception:
        return None


def extract_feature_matrix(urls: list[str], processes: int | None = None) -> tuple[np.ndarray, np.ndarray]:
    from .url_features import FEATURE_NAMES
    processes = processes or max(1, (os.cpu_count() or 2) - 1)
    log(f"extracting {len(FEATURE_NAMES)} features for {len(urls)} URLs with {processes} processes")
    t0 = time.time()
    with Pool(processes) as pool:
        rows = pool.map(_feat_worker, urls, chunksize=2000)
    ok = np.array([r is not None for r in rows])
    X = np.array([r if r is not None else [0.0] * len(FEATURE_NAMES) for r in rows], dtype=np.float32)
    log(f"  done in {time.time() - t0:.1f}s ({(~ok).sum()} failures)")
    return X, ok


# ---------------------------------------------------------------- feature validation
def validate_features(X: np.ndarray, y: np.ndarray, names: list[str]) -> dict:
    """Sanity checks: NaN/inf, constant columns, per-class means and single-feature
    separability (AUC) to spot leakage (a single feature with AUC ~ 1.0)."""
    from sklearn.metrics import roc_auc_score

    report = {"n_samples": int(X.shape[0]), "n_features": int(X.shape[1]), "features": {}, "warnings": []}
    nan_rows = int(np.isnan(X).any(axis=1).sum())
    inf_rows = int(np.isinf(X).any(axis=1).sum())
    if nan_rows or inf_rows:
        report["warnings"].append(f"{nan_rows} rows with NaN, {inf_rows} rows with inf")
    y_mal = (y != LABEL_TO_ID["Genuine"]).astype(int)
    rng = np.random.default_rng(0)
    idx = rng.choice(len(y), size=min(len(y), 100_000), replace=False)
    for j, name in enumerate(names):
        col = X[:, j]
        info = {"min": float(col.min()), "max": float(col.max()), "mean": float(col.mean()), "std": float(col.std())}
        for cid, lab in enumerate(LABELS):
            m = y == cid
            info[f"mean_{lab}"] = float(col[m].mean()) if m.any() else None
        if info["std"] == 0:
            report["warnings"].append(f"constant feature: {name}")
            info["auc_malicious"] = 0.5
        else:
            try:
                auc = roc_auc_score(y_mal[idx], col[idx])
                info["auc_malicious"] = float(max(auc, 1 - auc))
                if info["auc_malicious"] > 0.97:
                    report["warnings"].append(f"possible leakage - {name} alone separates classes (AUC {info['auc_malicious']:.3f})")
            except ValueError:
                info["auc_malicious"] = None
        report["features"][name] = info
    return report


# ---------------------------------------------------------------- main build
def build_dataset(args) -> pd.DataFrame:
    paths = {k: download(k, force=args.refresh) for k in SOURCES}
    official = download_urlhaus_official(force=args.refresh)

    frames = [
        parse_text_feed(paths["phishing_database"], "Phishing", "phishing_database"),
        parse_text_feed(paths["openphish"], "Phishing", "openphish"),
        parse_text_feed(paths["phishing_filter"], "Phishing", "phishing_filter"),
        parse_phiusiil(paths["phiusiil"]),
        parse_text_feed(paths["urlhaus_filter"], "Malware", "urlhaus_filter"),
        parse_urlhaus_official(official),
        parse_faizann(paths["faizann24"]),
        parse_incertum(paths["incertum"]),
        parse_kaggle_malicious_phish(RAW_DIR / "kaggle_malicious_phish.csv"),
        parse_kaggle_phishing_site_urls(RAW_DIR / "kaggle_phishing_site_urls.csv"),
    ]
    tranco = load_tranco(paths["tranco"], args.tranco_top)
    frames.append(pd.DataFrame({"url": tranco, "label": "Genuine", "source": "tranco"}))
    if args.commoncrawl > 0 and tranco:
        frames.append(fetch_commoncrawl_benign(tranco[: args.commoncrawl], per_domain=args.cc_per_domain))

    df = pd.concat(frames, ignore_index=True)
    df["url"] = df["url"].astype(str).str.strip()
    df = df[(df["url"].str.len() > 3) & (df["url"].str.len() < 2000)]
    log(f"raw rows: {len(df)}\n{df.groupby(['source', 'label']).size().to_string()}")

    # Normalise + canonical de-duplication key
    log("normalising URLs ...")
    keys, regs, valids = [], [], []
    for u in df["url"].tolist():
        n = normalize_url(u, unwrap=False)
        valids.append(n.valid and "." in n.host)
        host = n.host[4:] if n.host.startswith("www.") else n.host
        k = host + (f":{n.port}" if n.port else "") + (n.path if n.path != "/" else "") + (("?" + n.query) if n.query else "")
        keys.append(k.rstrip("/"))
        regs.append(split_host(n.host).registered_domain if n.valid else "")
    df["key"] = keys
    df["registered_domain"] = regs
    df = df[np.array(valids)]

    # Conflicting labels: same canonical URL with different classes -> drop entirely,
    # except Malware vs Phishing where the malware feed (payload URLs) wins.
    lab_sets = df.groupby("key")["label"].agg(lambda s: frozenset(s))
    conflict_genuine = {k for k, s in lab_sets.items() if "Genuine" in s and len(s) > 1}
    df = df[~df["key"].isin(conflict_genuine)]
    priority = {"Malware": 0, "Phishing": 1, "Genuine": 2}
    df = df.assign(_p=df["label"].map(priority)).sort_values("_p").drop_duplicates("key").drop(columns="_p")
    log(f"after de-dup / conflict removal: {len(df)} (dropped {len(conflict_genuine)} genuine-vs-malicious conflicts)")

    # Genuine URLs hosted on a registered domain that is blocklisted as a whole are suspicious -> drop.
    mal_hosts_only = set(df.loc[(df["label"] != "Genuine") & (~df["key"].str.contains("/")), "key"])
    before = len(df)
    df = df[~((df["label"] == "Genuine") & (df["key"].str.split("/").str[0].isin(mal_hosts_only)))]
    log(f"dropped {before - len(df)} genuine rows on blocklisted hosts")

    # Cap URLs per (label, registered_domain) so no single domain/platform (e.g. raw.githubusercontent.com)
    # dominates a class or skews domain-grouped splits.
    if args.max_per_domain and args.max_per_domain > 0:
        before_dom = len(df)
        df = df.sample(frac=1.0, random_state=42)
        df = df.groupby(["label", "registered_domain"], sort=False).head(args.max_per_domain)
        log(f"per-domain cap ({args.max_per_domain}/domain/class): {before_dom} -> {len(df)}")

    # Class caps (keeps training tractable and less imbalanced)
    caps = {"Genuine": args.max_genuine, "Phishing": args.max_phishing, "Malware": args.max_malware}
    parts = []
    for lab, grp in df.groupby("label"):
        cap = caps[lab]
        if cap and len(grp) > cap:
            # stratify the sample by source so small sources survive
            sub_parts = []
            for _src, g in grp.groupby("source"):
                n_take = min(len(g), max(1, int(round(cap * len(g) / len(grp)))))
                sub_parts.append(g.sample(n=n_take, random_state=42) if len(g) > n_take else g)
            grp = pd.concat(sub_parts, ignore_index=True)
        parts.append(grp)
    df = pd.concat(parts, ignore_index=True).sample(frac=1.0, random_state=42).reset_index(drop=True)
    df["label_id"] = df["label"].map(LABEL_TO_ID)
    log(f"final dataset: {len(df)}\n{df['label'].value_counts().to_string()}")
    return df


def write_reputation_lists(args) -> None:
    """Export blocklists/allowlist used by reputation_checker (from the raw feeds)."""
    from .reputation_checker import ReputationChecker
    ReputationChecker.build_from_raw(tranco_trusted=args.trusted_top, tranco_popular=args.popular_top)


def main(argv=None):
    p = argparse.ArgumentParser(description="Build the SentinelX URL dataset and feature matrix")
    p.add_argument("--refresh", action="store_true", help="re-download all sources")
    p.add_argument("--tranco-top", type=int, default=60000, help="Tranco homepages to add as Genuine")
    p.add_argument("--commoncrawl", type=int, default=0, help="query Common Crawl for N top domains (0=off)")
    p.add_argument("--cc-per-domain", type=int, default=6)
    p.add_argument("--max-genuine", type=int, default=100000)
    p.add_argument("--max-phishing", type=int, default=100000)
    p.add_argument("--max-malware", type=int, default=0, help="0 = keep all")
    p.add_argument("--max-per-domain", type=int, default=150, help="max URLs per registered domain per class")
    p.add_argument("--trusted-top", type=int, default=10000)
    p.add_argument("--popular-top", type=int, default=100000)
    p.add_argument("--processes", type=int, default=None)
    p.add_argument("--skip-features", action="store_true")
    args = p.parse_args(argv)

    df = build_dataset(args)
    df[["url", "label", "label_id", "source", "registered_domain"]].to_csv(PROCESSED_DIR / "dataset.csv", index=False)
    write_reputation_lists(args)
    if args.skip_features:
        return

    from .url_features import FEATURE_NAMES
    X, ok = extract_feature_matrix(df["url"].tolist(), args.processes)
    df, X = df[ok].reset_index(drop=True), X[ok]
    y = df["label_id"].to_numpy(dtype=np.int32)
    groups = df["registered_domain"].fillna("").to_numpy()
    np.savez_compressed(PROCESSED_DIR / "features.npz", X=X, y=y, names=np.array(FEATURE_NAMES),
                        groups=groups, urls=df["url"].to_numpy(), sources=df["source"].to_numpy())
    report = validate_features(X, y, FEATURE_NAMES)
    report["class_counts"] = df["label"].value_counts().to_dict()
    report["source_counts"] = df.groupby(["source", "label"]).size().rename("n").reset_index().to_dict("records")
    (PROCESSED_DIR / "feature_validation.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    log(f"feature validation warnings: {len(report['warnings'])}")
    for w in report["warnings"]:
        log("  - " + w)
    log(f"saved {PROCESSED_DIR / 'features.npz'}")


if __name__ == "__main__":
    main()
