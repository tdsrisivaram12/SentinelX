"""Regression tests for malformed IPv6 URLs, invalid ports/hosts, and Public Suffix List extraction."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.schemas import UserRole
from app.services.url_analyzer import (
    URLValidationError,
    domain_hierarchy,
    extract_registrable_domain,
    normalize_domain_indicator,
    validate_and_normalize_url,
)
from tests.helpers import make_test_client, provision_user_headers


@pytest.mark.parametrize(
    "malformed_url",
    [
        "https://[::1",
        "https://[::1]]/login",
        "https://[invalid-ipv6]/path",
        "https://[::1]:abc/path",
        "https://[::1]extra/path",
        "https://example.com:99999/path",
        "https://example.com:0/path",
        "https://example.com:-1/path",
        "https://example.com:/path",
        "https://example.com:80:80/path",
        "https://exa\rmple.com/path",
        "https://example.com/path\nnewline",
        "https://example.com/null\x00byte",
        "https://-badlabel.example.com/",
        "https://bad..dots.example.com/",
        "https://12345.67890/",
        "gopher://example.com/",
        "data:text/html,<script>alert(1)</script>",
    ],
)
def test_malformed_urls_return_422_never_500(tmp_path: Path, malformed_url: str) -> None:
    with pytest.raises(URLValidationError):
        validate_and_normalize_url(malformed_url)

    with make_test_client(tmp_path, db_name="malformed_urls.db") as client:
        res = client.post("/api/scan", json={"url": malformed_url, "source": "manual"})
        assert res.status_code == 422, f"Expected 422 for {malformed_url!r}, got {res.status_code}"


def test_valid_ipv6_url_normalizes_cleanly() -> None:
    analyzed = validate_and_normalize_url("HTTPS://[2001:0db8::1]:443/check?x=1#frag")
    assert analyzed.hostname == "2001:db8::1"
    assert analyzed.normalized_url == "https://[2001:db8::1]/check?x=1"
    assert analyzed.is_ip_literal is True


@pytest.mark.parametrize(
    ("hostname", "expected_domain"),
    [
        ("sub.portal.gov.in", "portal.gov.in"),
        ("app.service.co.uk", "service.co.uk"),
        ("mail.dept.ac.uk", "dept.ac.uk"),
        ("a.b.c.com.au", "c.com.au"),
        ("shop.tokyo.co.jp", "tokyo.co.jp"),
        ("login.k12.ca.us", "login.k12.ca.us"),
        ("portal.example.org.nz", "example.org.nz"),
        ("login.phishing-bank.test", "phishing-bank.test"),
        ("deep.sub.malware-drop.example", "malware-drop.example"),
        ("sub.münchen.de", "xn--mnchen-3ya.de"),
        ("192.0.2.1", "192.0.2.1"),
    ],
)
def test_psl_registrable_domain_extraction(hostname: str, expected_domain: str) -> None:
    assert extract_registrable_domain(hostname) == expected_domain


def test_idn_url_normalization_and_psl_matching(tmp_path: Path) -> None:
    analyzed = validate_and_normalize_url("https://Sub.München.DE:443/banking")
    assert analyzed.hostname == "sub.xn--mnchen-3ya.de"
    assert analyzed.domain == "xn--mnchen-3ya.de"
    assert any("Punycode" in s for s in analyzed.structural_signals)
    assert domain_hierarchy(analyzed.hostname) == [
        "sub.xn--mnchen-3ya.de",
        "xn--mnchen-3ya.de",
    ]

    # Bare public suffixes must be rejected as Evidence Book domain indicators
    with pytest.raises(URLValidationError):
        normalize_domain_indicator("co.uk")
    with pytest.raises(URLValidationError):
        normalize_domain_indicator("gov.in")

    with make_test_client(tmp_path, db_name="psl_ev.db") as client:
        admin_headers = provision_user_headers(client, username="psl_admin", role=UserRole.ADMIN)
        # Bare public suffix rejected with 422
        bad = client.post(
            "/api/evidence",
            headers=admin_headers,
            json={"indicator_type": "domain", "value": "co.uk", "threat_type": "phishing", "verified": True},
        )
        assert bad.status_code == 422

        # IDN domain indicator normalized to Punycode and matches Unicode URL on scan
        ok = client.post(
            "/api/evidence",
            headers=admin_headers,
            json={"indicator_type": "domain", "value": "münchen.de", "threat_type": "phishing", "verified": True},
        )
        assert ok.status_code == 201
        assert ok.json()["value"] == "xn--mnchen-3ya.de"

        scan = client.post("/api/scan", json={"url": "https://login.münchen.de/verify", "source": "browser"})
        assert scan.status_code == 200
        assert scan.json()["evidence_matched"] is True
        assert scan.json()["action"] == "block"
