"""Real-time URL threat prediction engine (Features 1-7, 10, 11, 15).

Combines:
  1. URL normalization (:mod:`url_normalizer`)
  2. 98-feature vector + exported XGBoost 3-class model (Genuine / Phishing / Malware)
  3. Deterministic security rules:
       * Reputation lists (blocklists, allowlists, custom overrides)
       * Brand impersonation (typosquatting, combosquatting, subdomain/path abuse)
       * Homoglyph / IDN spoofing (mixed scripts, confusable skeletons)
       * Dangerous external protocols (ms-msdt, search-ms, javascript, data, file ...)
       * Executable payload URLs (.exe, .apk, .msi, .hta, .ps1, .scr ...)
       * Live RDAP domain age where available (newly registered domains < 30 days)
       * Insecure HTTP on credential/login pages

Produces a structured verdict with ``decision`` in ``{"allow", "warn", "block"}``,
``label`` in ``{"Genuine", "Phishing", "Malware"}``, ``risk_score`` in ``[0, 1]``,
and clear ``reasons`` suitable for the browser warning page and Evidence Book.
"""
from __future__ import annotations

import argparse
import json
import threading
from dataclasses import asdict, dataclass, field
from typing import Iterable

import numpy as np
import xgboost as xgb

from .alerts import AlertManager
from .brand_similarity import analyze_brand
from .config import (BLOCK_THRESHOLD, ENABLE_ONLINE_LOOKUPS, LABELS, LGB_MODEL_PATH, MODEL_META_PATH, MODEL_PATH,
                     TEXT_STACK_PATH, WARN_THRESHOLD)
from .domain_features import domain_age_days, split_host
from .homoglyph_detection import analyze_host
from .lexicon import lexicon
from .reputation_checker import ReputationChecker
from .url_extractor import extract_urls_from_text
from .url_features import FEATURE_NAMES, extract_features
from .url_normalizer import NormalizedURL, is_ip_host, normalize_url


@dataclass
class URLVerdict:
    url: str
    normalized_url: str
    display_url: str
    sha256: str
    label: str                  # Genuine | Phishing | Malware
    decision: str               # allow | warn | block
    risk_score: float           # 0.0 - 1.0
    confidence: float           # probability of predicted label
    probabilities: dict[str, float]
    reasons: list[str] = field(default_factory=list)
    reputation: dict = field(default_factory=dict)
    brand_analysis: dict = field(default_factory=dict)
    homoglyph_analysis: dict = field(default_factory=dict)
    domain_age_days: int | None = None
    unwrapped_from: list[str] = field(default_factory=list)
    source_rule: str = "ml+rules"

    def to_dict(self) -> dict:
        return asdict(self)


class URLThreatPredictor:
    _instance: "URLThreatPredictor | None" = None
    _lock = threading.Lock()

    def __init__(self) -> None:
        self.booster: xgb.Booster | None = None
        self.lgb_booster = None
        self.text_stack = None
        self.w_xgb: float = 1.0
        self.w_lgb: float = 0.0
        self.meta: dict = {}
        self.feature_names: list[str] = list(FEATURE_NAMES)
        self.warn_threshold: float = WARN_THRESHOLD
        self.block_threshold: float = BLOCK_THRESHOLD
        self.best_iteration: int | None = None
        self.lgb_best_iteration: int | None = None
        self._load_model()

    @classmethod
    def get(cls) -> "URLThreatPredictor":
        with cls._lock:
            if cls._instance is None:
                cls._instance = cls()
            return cls._instance

    def _load_model(self) -> None:
        if MODEL_META_PATH.exists():
            self.meta = json.loads(MODEL_META_PATH.read_text(encoding="utf-8"))
            self.feature_names = self.meta.get("feature_names", list(FEATURE_NAMES))
            self.best_iteration = self.meta.get("best_iteration")
            self.lgb_best_iteration = self.meta.get("lgb_best_iteration")
            th = self.meta.get("thresholds", {})
            self.warn_threshold = float(th.get("warn", WARN_THRESHOLD))
            self.block_threshold = float(th.get("block", BLOCK_THRESHOLD))
            ew = self.meta.get("ensemble_weights", {})
            self.w_xgb = float(ew.get("xgboost", 1.0))
            self.w_lgb = float(ew.get("lightgbm", 0.0))
        if MODEL_PATH.exists():
            b = xgb.Booster()
            b.load_model(str(MODEL_PATH))
            self.booster = b
        if self.meta.get("lgb_model_file") and LGB_MODEL_PATH.exists():
            try:
                import lightgbm as lgb
                self.lgb_booster = lgb.Booster(model_file=str(LGB_MODEL_PATH))
            except Exception:
                self.lgb_booster = None
                self.w_xgb, self.w_lgb = 1.0, 0.0
        if self.meta.get("text_stack_file") and TEXT_STACK_PATH.exists():
            try:
                from .text_stack import URLTextStacker
                self.text_stack = URLTextStacker.load(TEXT_STACK_PATH)
            except Exception:
                self.text_stack = None

    def reload(self) -> None:
        self._load_model()
        ReputationChecker.get().reload()

    def _ml_predict(self, feats: dict[str, float], norm_url: NormalizedURL | None = None) -> np.ndarray:
        if self.booster is None:
            return np.array([0.85, 0.10, 0.05], dtype=np.float32)
        full_feats = dict(feats)
        if self.text_stack is not None and norm_url is not None:
            full_feats.update(self.text_stack.transform_one(norm_url))
        vec = np.array([[float(full_feats.get(n, 0.0)) for n in self.feature_names]], dtype=np.float32)
        dm = xgb.DMatrix(vec, feature_names=self.feature_names)
        if self.best_iteration is not None:
            p_xgb = self.booster.predict(dm, iteration_range=(0, self.best_iteration + 1))[0]
        else:
            p_xgb = self.booster.predict(dm)[0]
        if self.lgb_booster is not None and self.w_lgb > 0:
            p_lgb = self.lgb_booster.predict(vec, num_iteration=self.lgb_best_iteration)[0]
            proba = self.w_xgb * p_xgb + self.w_lgb * p_lgb
        else:
            proba = p_xgb
        return proba.astype(np.float64)

    def predict(
        self,
        url: str,
        *,
        check_online: bool = False,
        emit_alert: bool = False,
        source_tag: str = "url",
    ) -> URLVerdict:
        raw = (url or "").strip()
        lex = lexicon()

        # 0. Dangerous non-HTTP schemes (e.g. ms-msdt:, javascript:, file://, search-ms:)
        scheme_prefix = raw.split(":", 1)[0].lower() if ":" in raw else ""
        if scheme_prefix in lex["dangerous_protocols"]:
            verdict = URLVerdict(
                url=raw,
                normalized_url=raw,
                display_url=raw,
                sha256=normalize_url(raw).sha256,
                label="Malware",
                decision="block",
                risk_score=0.98,
                confidence=0.98,
                probabilities={"Genuine": 0.01, "Phishing": 0.01, "Malware": 0.98},
                reasons=[f"Dangerous external/script protocol detected: {scheme_prefix}:"],
                source_rule="dangerous_protocol",
            )
            if emit_alert:
                self._emit_alert(verdict, source_tag)
            return verdict

        n: NormalizedURL = normalize_url(raw)
        hp = split_host(n.host)
        feats = extract_features(n)
        proba = self._ml_predict(feats, n)
        p_gen, p_phish, p_mal = float(proba[0]), float(proba[1]), float(proba[2])
        ml_risk = 1.0 - p_gen

        rep = ReputationChecker.get().check(n.normalized, online=check_online)
        brand = analyze_brand(hp.registered_domain, hp.subdomain, n.path + "?" + n.query)
        homo = analyze_host(n.host, hp.registered_domain)

        age: int | None = None
        if check_online and ENABLE_ONLINE_LOOKUPS and rep.status not in ("trusted", "malicious"):
            age = domain_age_days(hp.registered_domain)

        reasons: list[str] = []
        risk = ml_risk
        label = LABELS[int(np.argmax(proba))]
        source_rule = "ml"

        # 1. Hard reputation rules
        if rep.status == "malicious":
            label = rep.label or ("Malware" if p_mal >= p_phish else "Phishing")
            risk = max(risk, 0.98)
            reasons.append(f"Listed in threat intelligence blocklist ({', '.join(rep.sources)})")
            source_rule = "reputation_blocklist"
        elif rep.status == "trusted" and not rep.details.get("shared_hosting_or_shortener"):
            # Trusted registered domain (Tranco top-10k / official brand domain)
            # Still check for direct executable download on compromised/open paths
            if feats.get("ext_is_executable", 0) and not brand.is_official_domain:
                reasons.append("Direct executable file link on external domain")
                risk = max(risk, self.warn_threshold)
            else:
                risk = min(risk, 0.12)
                label = "Genuine"
                reasons.append(f"Trusted domain ({', '.join(rep.sources)})")
                source_rule = "reputation_allowlist"
        elif rep.status == "suspicious":
            risk = max(risk, 0.72)
            reasons.append(f"Host has active malicious URLs in threat feeds ({rep.details.get('listed_urls_on_host', 1)} listed)")
        elif rep.status == "popular" and not rep.details.get("shared_hosting_or_shortener"):
            # Dampen false positives slightly on popular sites when no spoofing is present
            if not brand.brand_mismatch and not homo.is_suspicious and feats.get("ext_is_executable", 0) == 0:
                risk *= 0.65

        # 2. Homoglyph / IDN spoofing rules
        if homo.brand_skeleton_match:
            risk = max(risk, 0.97)
            label = "Phishing"
            reasons.append(
                f"Homoglyph/look-alike spoofing of '{homo.impersonated_brand}' "
                f"(domain '{homo.unicode_host}' -> skeleton '{homo.skeleton}')"
            )
            source_rule = "homoglyph_rule"
        elif homo.mixed_script:
            risk = max(risk, 0.86)
            if label == "Genuine":
                label = "Phishing"
            reasons.append(f"Mixed Unicode scripts in domain label ({', '.join(homo.scripts)})")

        # 3. Brand impersonation rules
        if brand.brand_mismatch and rep.status != "trusted":
            if brand.typosquat:
                risk = max(risk, 0.90)
                reasons.append(f"Typosquatting detected: closely mimics '{brand.closest_brand}' (edit distance {brand.closest_distance})")
            elif brand.combosquat:
                risk = max(risk, 0.82)
                reasons.append(f"Combosquatting detected: combines brand '{brand.impersonated_brand}' with unrelated domain")
            elif brand.brands_in_subdomain:
                risk = max(risk, 0.88)
                reasons.append(f"Brand '{brand.impersonated_brand}' placed in subdomain of unrelated host '{hp.registered_domain}'")
            elif brand.brands_in_path:
                risk = max(risk, 0.72)
                reasons.append(f"Brand '{brand.impersonated_brand}' combined with credential keywords in URL path")
            if label == "Genuine":
                label = "Phishing"

        # 4. Structural & contextual risk rules
        if n.had_credentials:
            risk = max(risk, 0.86)
            reasons.append("URL contains embedded user@host credentials (obfuscation technique)")
            if label == "Genuine":
                label = "Phishing"

        if is_ip_host(n.host):
            reasons.append("Direct IP address used instead of a domain name")
            if feats.get("ext_is_executable", 0) or feats.get("malware_keyword_count", 0) > 0:
                risk = max(risk, 0.97)
                label = "Malware"
            else:
                risk = max(risk, 0.62)

        if feats.get("ext_is_executable", 0) and rep.status != "trusted":
            reasons.append("URL points directly to an executable/installer file")
            risk = max(risk, 0.78)
            if label == "Genuine":
                label = "Malware"

        if feats.get("is_shortener", 0):
            reasons.append("URL shortener hides final destination")
            risk = max(risk, min(self.warn_threshold, 0.45))

        if feats.get("is_free_hosting", 0) and (feats.get("phish_keyword_count", 0) >= 1 or brand.brand_mismatch):
            reasons.append("Hosted on free/tunnelling platform with credential or brand indicators")
            risk = max(risk, 0.74)

        if age is not None and age < 30 and rep.status not in ("trusted", "popular"):
            reasons.append(f"Newly registered domain ({age} days old)")
            risk = max(risk, 0.68)
            if risk >= self.warn_threshold and label == "Genuine":
                label = "Phishing"

        if n.scheme == "http" and feats.get("phish_keyword_count", 0) >= 2 and rep.status != "trusted":
            reasons.append("Unencrypted HTTP used with login/credential keywords")
            risk = max(risk, 0.58)

        # 5. Final decision mapping (Allow / Warn / Block)
        risk = float(np.clip(risk, 0.0, 1.0))
        if risk >= self.block_threshold:
            decision = "block"
            if label == "Genuine":
                label = "Malware" if p_mal > p_phish else "Phishing"
        elif risk >= self.warn_threshold:
            decision = "warn"
            if label == "Genuine":
                label = "Malware" if p_mal > p_phish else "Phishing"
        else:
            decision = "allow"
            label = "Genuine"

        if not reasons:
            if decision == "allow":
                reasons.append("No malicious indicators detected by ML classifier or security rules")
            else:
                reasons.append(f"ML classifier flagged URL as {label} (score {risk:.2f})")

        # Reflect adjusted risk cleanly in probabilities if overridden by hard rules
        probs = {"Genuine": round(p_gen, 4), "Phishing": round(p_phish, 4), "Malware": round(p_mal, 4)}
        conf = round(max(risk, 1.0 - risk) if source_rule != "ml" else probs.get(label, risk), 4)

        verdict = URLVerdict(
            url=raw,
            normalized_url=n.normalized,
            display_url=n.display,
            sha256=n.sha256,
            label=label,
            decision=decision,
            risk_score=round(risk, 4),
            confidence=conf,
            probabilities=probs,
            reasons=reasons,
            reputation=rep.to_dict(),
            brand_analysis=brand.to_dict(),
            homoglyph_analysis=homo.to_dict(),
            domain_age_days=age,
            unwrapped_from=n.unwrapped_from,
            source_rule=source_rule,
        )
        if emit_alert and decision in ("warn", "block"):
            self._emit_alert(verdict, source_tag)
        return verdict

    def predict_batch(self, urls: Iterable[str], check_online: bool = False) -> list[URLVerdict]:
        return [self.predict(u, check_online=check_online) for u in urls]

    def scan_text(self, text: str, check_online: bool = False, emit_alert: bool = False) -> dict:
        extracted = extract_urls_from_text(text)
        verdicts = [self.predict(u, check_online=check_online, emit_alert=emit_alert) for u in extracted]
        overall = "allow"
        if any(v.decision == "block" for v in verdicts):
            overall = "block"
        elif any(v.decision == "warn" for v in verdicts):
            overall = "warn"
        return {
            "extracted_count": len(extracted),
            "overall_decision": overall,
            "results": [v.to_dict() for v in verdicts],
        }

    @staticmethod
    def _emit_alert(verdict: URLVerdict, source_tag: str) -> None:
        sev = "critical" if verdict.decision == "block" else "medium"
        AlertManager.get().emit(
            category=source_tag,
            severity=sev,
            decision=verdict.decision,
            title=f"SentinelX {verdict.decision.upper()}: {verdict.label} URL detected",
            message=f"{verdict.display_url[:100]} — {verdict.reasons[0]}",
            indicator=verdict.normalized_url,
            details={"label": verdict.label, "risk_score": verdict.risk_score, "reasons": verdict.reasons},
        )


def predict_url(url: str, check_online: bool = False, emit_alert: bool = False) -> dict:
    """Functional wrapper for external callers (FastAPI backend, Streamlit UI, Model 2)."""
    return URLThreatPredictor.get().predict(url, check_online=check_online, emit_alert=emit_alert).to_dict()


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description="Predict whether URLs are Genuine, Phishing, or Malware")
    ap.add_argument("urls", nargs="*", help="URLs to scan")
    ap.add_argument("--text", help="Extract and scan URLs from a text snippet")
    ap.add_argument("--online", action="store_true", help="Enable live RDAP domain-age / Safe Browsing lookups")
    args = ap.parse_args()

    pred = URLThreatPredictor.get()
    if args.text:
        print(json.dumps(pred.scan_text(args.text, check_online=args.online), indent=2, ensure_ascii=False))
        return

    targets = args.urls or [
        "https://www.google.com/search?q=machine+learning",
        "http://paypal.com.secure-login-verify.xyz/webscr/login.php",
        "http://xn--pple-43d.com/icloud/signin",
        "http://185.220.101.4/bins/mozi.arm7.exe",
    ]
    for u in targets:
        print(json.dumps(pred.predict(u, check_online=args.online).to_dict(), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
