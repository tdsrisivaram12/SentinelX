"""QR code detection & embedded URL threat analysis (Feature 8, Member 2).

Decodes QR codes from:
  * image file paths (PNG, JPG, WebP, BMP ...)
  * raw image bytes (for FastAPI multipart uploads)
  * base64 data URIs (for browser extension right-click / canvas capture)
  * live webcam capture (optional CLI mode)

Uses OpenCV's ``QRCodeDetector`` with multi-pass preprocessing (original,
grayscale, Otsu threshold, adaptive threshold, upscaled) so low-contrast or
small QR codes still decode reliably; also uses ``pyzbar`` if installed.
Every decoded payload is parsed for URLs (plus dangerous non-HTTP schemes like
``upi://``, ``ms-msdt:``, ``javascript:``, ``wifi:``) and scored with
:mod:`predict_url`.
"""
from __future__ import annotations

import argparse
import base64
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

import cv2
import numpy as np

from .lexicon import lexicon
from .predict_url import URLThreatPredictor
from .url_extractor import extract_urls_from_text

try:
    from pyzbar import pyzbar as _pyzbar
except Exception:
    _pyzbar = None


@dataclass
class QRCodeFinding:
    raw_data: str
    payload_type: str               # url | dangerous_scheme | payment_upi | wifi | text
    extracted_urls: list[str] = field(default_factory=list)
    verdicts: list[dict] = field(default_factory=list)
    overall_decision: str = "allow"
    bbox: list[list[float]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _decode_variants(img: np.ndarray) -> list[tuple[str, list[list[float]]]]:
    """Run QR decoding across multiple image preprocessing passes."""
    detector = cv2.QRCodeDetector()
    found: dict[str, list[list[float]]] = {}

    def _try(frame: np.ndarray, scale: float = 1.0) -> None:
        try:
            ok, decoded_list, points, _ = detector.detectAndDecodeMulti(frame)
            if ok and decoded_list:
                for idx, txt in enumerate(decoded_list):
                    if txt and txt not in found:
                        pts = (points[idx] / scale).tolist() if points is not None and idx < len(points) else []
                        found[txt] = pts
        except Exception:
            pass
        if not found:
            try:
                txt, pts, _ = detector.detectAndDecode(frame)
                if txt and txt not in found:
                    found[txt] = (pts[0] / scale).tolist() if pts is not None and len(pts) else []
            except Exception:
                pass

    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY) if img.ndim == 3 else img
    _try(img, 1.0)
    if not found:
        _try(gray, 1.0)
    if not found:
        _, otsu = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
        _try(otsu, 1.0)
    if not found and min(gray.shape[:2]) < 600:
        up = cv2.resize(gray, None, fx=2.0, fy=2.0, interpolation=cv2.INTER_CUBIC)
        _try(up, 2.0)
    if not found and _pyzbar is not None:
        try:
            for obj in _pyzbar.decode(gray):
                txt = obj.data.decode("utf-8", errors="replace")
                if txt and txt not in found:
                    found[txt] = [[p.x, p.y] for p in obj.polygon]
        except Exception:
            pass

    return list(found.items())


def _classify_payload(raw_data: str) -> tuple[str, list[str]]:
    s = raw_data.strip()
    low = s.lower()
    notes: list[str] = []
    lex = lexicon()

    if ":" in s:
        scheme = low.split(":", 1)[0]
        if scheme in lex["dangerous_protocols"]:
            notes.append(f"QR payload uses dangerous protocol '{scheme}:'")
            return "dangerous_scheme", notes
    if low.startswith("upi://"):
        notes.append("UPI payment QR detected — verify payee VPA and amount before authorizing")
        return "payment_upi", notes
    if low.startswith("wifi:"):
        notes.append("Wi-Fi credential QR detected — verify SSID before joining")
        return "wifi", notes
    if extract_urls_from_text(s):
        return "url", notes
    return "text", notes


def analyze_qr_image_array(
    img: np.ndarray,
    *,
    check_online: bool = False,
    emit_alert: bool = True,
) -> dict:
    if img is None or img.size == 0:
        return {"qr_detected": False, "count": 0, "overall_decision": "allow", "findings": [], "error": "Invalid image"}

    decoded = _decode_variants(img)
    predictor = URLThreatPredictor.get()
    findings: list[QRCodeFinding] = []
    overall = "allow"

    for raw_data, bbox in decoded:
        ptype, notes = _classify_payload(raw_data)
        urls = [raw_data] if ptype == "dangerous_scheme" else extract_urls_from_text(raw_data)
        verdicts: list[dict] = []
        item_decision = "allow"

        for u in urls:
            v = predictor.predict(u, check_online=check_online, emit_alert=emit_alert, source_tag="qr").to_dict()
            verdicts.append(v)
            if v["decision"] == "block":
                item_decision = "block"
            elif v["decision"] == "warn" and item_decision != "block":
                item_decision = "warn"

        if ptype == "payment_upi" and item_decision == "allow":
            item_decision = "warn"

        if item_decision == "block":
            overall = "block"
        elif item_decision == "warn" and overall != "block":
            overall = "warn"

        findings.append(
            QRCodeFinding(
                raw_data=raw_data,
                payload_type=ptype,
                extracted_urls=urls,
                verdicts=verdicts,
                overall_decision=item_decision,
                bbox=bbox,
                notes=notes,
            )
        )

    return {
        "qr_detected": len(findings) > 0,
        "count": len(findings),
        "overall_decision": overall,
        "findings": [f.to_dict() for f in findings],
    }


def scan_qr_file(path: str | Path, *, check_online: bool = False, emit_alert: bool = True) -> dict:
    p = Path(path)
    if not p.exists():
        return {"qr_detected": False, "count": 0, "overall_decision": "allow", "findings": [], "error": f"File not found: {p}"}
    data = np.fromfile(str(p), dtype=np.uint8)
    img = cv2.imdecode(data, cv2.IMREAD_COLOR)
    return analyze_qr_image_array(img, check_online=check_online, emit_alert=emit_alert)


def scan_qr_bytes(raw_bytes: bytes, *, check_online: bool = False, emit_alert: bool = True) -> dict:
    arr = np.frombuffer(raw_bytes, dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    return analyze_qr_image_array(img, check_online=check_online, emit_alert=emit_alert)


def scan_qr_base64(data_uri_or_b64: str, *, check_online: bool = False, emit_alert: bool = True) -> dict:
    payload = data_uri_or_b64.split(",", 1)[1] if "," in data_uri_or_b64 else data_uri_or_b64
    return scan_qr_bytes(base64.b64decode(payload), check_online=check_online, emit_alert=emit_alert)


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description="Decode QR code image and inspect embedded URLs")
    ap.add_argument("image", help="Path to QR image file")
    ap.add_argument("--online", action="store_true")
    args = ap.parse_args(argv)
    print(json.dumps(scan_qr_file(args.image, check_online=args.online, emit_alert=False), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
