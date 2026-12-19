"""Tests for report review, existing unverified evidence upgrade, indicator scoping, and transactions."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.schemas import PromotionIndicatorType, ReportStatus, SeverityLevel, UserRole
from tests.helpers import make_test_client, provision_user_headers


def test_report_promotion_upgrades_existing_unverified_evidence_without_duplicate(tmp_path: Path) -> None:
    with make_test_client(tmp_path, db_name="rep_upgrade.db") as client:
        user_headers = provision_user_headers(client, username="citizen1", role=UserRole.USER)
        reviewer_headers = provision_user_headers(client, username="analyst1", role=UserRole.REVIEWER)

        # 1. Existing UNVERIFIED Evidence Book entry for the domain
        ev_res = client.post(
            "/api/evidence",
            headers=user_headers,
            json={
                "indicator_type": "domain",
                "value": "scam-subsidy.test",
                "threat_type": "phishing",
                "severity": "medium",
                "confidence": 60,
                "description": "Initial unverified community note",
            },
        )
        assert ev_res.status_code == 201
        existing_id = ev_res.json()["id"]
        assert ev_res.json()["verified"] is False

        # 2. User submits a report for a subdomain/URL of the same registrable domain
        rep_res = client.post(
            "/api/reports",
            json={
                "url": "https://claim.scam-subsidy.test/form",
                "threat_type": "phishing",
                "description": "SMS phishing link for tractor subsidy",
                "reporter": "citizen1",
            },
        )
        assert rep_res.status_code == 201
        report_id = rep_res.json()["id"]

        # 3. Unauthorized caller or ordinary user CANNOT review reports
        assert (
            client.patch(
                f"/api/reports/{report_id}/review",
                json={"status": "verified", "promote_to_evidence": True, "indicator_type": "domain"},
            ).status_code
            == 401
        )
        assert (
            client.patch(
                f"/api/reports/{report_id}/review",
                headers=user_headers,
                json={"status": "verified", "promote_to_evidence": True, "indicator_type": "domain"},
            ).status_code
            == 403
        )

        # 4. Authorized reviewer approves and promotes registrable domain -> updates EXISTING entry
        rev_res = client.patch(
            f"/api/reports/{report_id}/review",
            headers=reviewer_headers,
            json={
                "status": "verified",
                "promote_to_evidence": True,
                "indicator_type": "domain",
                "severity": "critical",
                "review_notes": "Verified active phishing campaign",
            },
        )
        assert rev_res.status_code == 200
        rev_body = rev_res.json()
        assert rev_body["status"] == "verified"
        assert rev_body["reviewed_by"] == "analyst1"
        assert rev_body["reviewed_at"] is not None
        assert rev_body["promoted_evidence_id"] == existing_id

        # 5. Confirm NO duplicate Evidence Book entry was created and original history was preserved
        all_ev = client.get("/api/evidence?search=scam-subsidy.test").json()
        assert all_ev["total"] == 1
        updated_ev = all_ev["items"][0]
        assert updated_ev["id"] == existing_id
        assert updated_ev["verified"] is True
        assert updated_ev["verified_by"] == "analyst1"
        assert updated_ev["verified_at"] is not None
        assert updated_ev["severity"] == "critical"
        assert "Initial unverified community note" in updated_ev["description"]
        assert "Verified active phishing campaign" in updated_ev["description"]

        # Audit log recorded 0 -> 1 transition tied to report_id
        audit = client.get(f"/api/evidence/{existing_id}/audit", headers=reviewer_headers).json()
        assert len(audit) == 1
        assert audit[0]["old_verified"] is False
        assert audit[0]["new_verified"] is True
        assert audit[0]["report_id"] == report_id
        assert audit[0]["changed_by"] == "analyst1"

        # 6. Re-reviewing an already finalized report returns 409 Conflict
        re_review = client.patch(
            f"/api/reports/{report_id}/review",
            headers=reviewer_headers,
            json={"status": "rejected", "promote_to_evidence": False},
        )
        assert re_review.status_code == 409


def test_report_promotion_distinguishes_url_domain_subdomain_and_rejects_pattern(tmp_path: Path) -> None:
    with make_test_client(tmp_path, db_name="rep_types.db") as client:
        reviewer_headers = provision_user_headers(client, username="analyst2", role=UserRole.REVIEWER)

        # Report with subdomain under multi-label PSL domain
        r1 = client.post(
            "/api/reports",
            json={"url": "https://login.evil-portal.co.uk/kyc", "threat_type": "phishing"},
        ).json()["id"]

        # Attempting to auto-promote as regex pattern MUST be rejected (422)
        bad_pattern = client.patch(
            f"/api/reports/{r1}/review",
            headers=reviewer_headers,
            json={"status": "verified", "promote_to_evidence": True, "indicator_type": "pattern"},
        )
        assert bad_pattern.status_code == 422

        # Attempting to promote a rejected report MUST be rejected (422)
        bad_rejected = client.patch(
            f"/api/reports/{r1}/review",
            headers=reviewer_headers,
            json={"status": "rejected", "promote_to_evidence": True, "indicator_type": "domain"},
        )
        assert bad_rejected.status_code == 422

        # Promote as exact SUBDOMAIN -> blocks login.evil-portal.co.uk but NOT other.evil-portal.co.uk
        sub_rev = client.patch(
            f"/api/reports/{r1}/review",
            headers=reviewer_headers,
            json={"status": "verified", "promote_to_evidence": True, "indicator_type": "subdomain"},
        )
        assert sub_rev.status_code == 200
        ev_sub = client.get(f"/api/evidence/{sub_rev.json()['promoted_evidence_id']}").json()
        assert ev_sub["indicator_type"] == "domain"
        assert ev_sub["value"] == "login.evil-portal.co.uk"

        # Report 2: promote as registrable DOMAIN -> promotes evil-bank.co.uk (not just subdomain)
        r2 = client.post(
            "/api/reports",
            json={"url": "https://portal.evil-bank.co.uk/step1", "threat_type": "phishing"},
        ).json()["id"]
        dom_rev = client.patch(
            f"/api/reports/{r2}/review",
            headers=reviewer_headers,
            json={"status": "verified", "promote_to_evidence": True, "indicator_type": "domain"},
        )
        assert dom_rev.status_code == 200
        ev_dom = client.get(f"/api/evidence/{dom_rev.json()['promoted_evidence_id']}").json()
        assert ev_dom["indicator_type"] == "domain"
        assert ev_dom["value"] == "evil-bank.co.uk"

        # Report 3: promote as exact URL
        r3 = client.post(
            "/api/reports",
            json={"url": "https://shared-host.example/phish-page?a=1#frag", "threat_type": "phishing"},
        ).json()["id"]
        url_rev = client.patch(
            f"/api/reports/{r3}/review",
            headers=reviewer_headers,
            json={"status": "verified", "promote_to_evidence": True, "indicator_type": "url"},
        )
        assert url_rev.status_code == 200
        ev_url = client.get(f"/api/evidence/{url_rev.json()['promoted_evidence_id']}").json()
        assert ev_url["indicator_type"] == "url"
        assert ev_url["value"] == "https://shared-host.example/phish-page?a=1"


def test_report_promotion_transaction_rollback_prevents_partial_updates(tmp_path: Path) -> None:
    with make_test_client(tmp_path, db_name="rep_tx.db") as client:
        rep = client.post(
            "/api/reports",
            json={"url": "https://atomic-check.test/login", "threat_type": "phishing"},
        ).json()
        report_id = rep["id"]

        repo = client.app.state.repository

        def _simulate_db_crash(_conn) -> None:
            raise RuntimeError("Simulated disk failure before commit")

        with pytest.raises(RuntimeError, match="Simulated disk failure"):
            repo.review_and_promote_report(
                report_id,
                status=ReportStatus.VERIFIED,
                promote_to_evidence=True,
                indicator_type=PromotionIndicatorType.DOMAIN,
                severity=SeverityLevel.CRITICAL,
                reviewer_username="analyst_tx",
                before_commit_hook=_simulate_db_crash,
            )

        # Report MUST still be 'pending' and Evidence Book MUST NOT contain 'atomic-check.test'
        stored_report = repo.get_report(report_id)
        assert stored_report is not None
        assert stored_report.status == ReportStatus.PENDING
        assert stored_report.promoted_evidence_id is None

        total_ev, _ = repo.list_evidence(search="atomic-check.test")
        assert total_ev == 0
