"""Tests for Stage 5: Risk Classification & Security Recommendations."""

import pytest

from tests.conftest import fetch_csrf_token
from vulnx.extensions import db
from vulnx.models import Assessment, Asset, VulnerabilityFinding
from vulnx.services.risk_service import classify_risk_level, compute_risk_metrics


def _login_as(app, email, password="Password123!"):
    client = app.test_client()
    token = fetch_csrf_token(client, "/login")
    resp = client.post(
        "/login",
        data={"csrf_token": token, "email": email, "password": password},
        follow_redirects=False,
    )
    assert resp.status_code == 302
    return client


def _seed_asset_and_assessment(app, owner_id, name, target):
    with app.app_context():
        asset = Asset(
            name=name,
            target=target,
            asset_type="Server",
            environment="Lab",
            description="Risk test asset",
            is_authorized=True,
            owner_id=owner_id,
        )
        db.session.add(asset)
        db.session.flush()
        assessment = Assessment(
            asset_id=asset.id,
            owner_id=owner_id,
            target=target,
            scan_profile="quick",
            status="Completed",
        )
        db.session.add(assessment)
        db.session.commit()
        return asset.id, assessment.id


def _seed_finding(
    app,
    assessment_id,
    asset_id,
    cve_id,
    title,
    cvss_score,
    severity,
    status="Open",
    service="http",
):
    with app.app_context():
        finding = VulnerabilityFinding(
            assessment_id=assessment_id,
            asset_id=asset_id,
            cve_id=cve_id,
            title=title,
            affected_service=service,
            affected_version="1.0",
            port_number=80,
            cvss_score=cvss_score,
            severity=severity,
            description=f"Detailed issue description for {cve_id}.",
            remediation=f"Apply vendor patch for {cve_id}.",
            source="Offline Fallback",
            status=status,
        )
        db.session.add(finding)
        db.session.commit()
        return finding.id


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (10.0, "Critical"),
        (9.0, "Critical"),
        (8.9, "High"),
        (7.0, "High"),
        (6.9, "Medium"),
        (4.0, "Medium"),
        (3.9, "Low"),
        (0.1, "Low"),
        (0.0, "Informational"),
    ],
)
def test_cvss_severity_classification_boundaries(score, expected):
    assert classify_risk_level(score) == expected


@pytest.mark.parametrize("missing_or_invalid", [None, "", "invalid", -0.5, 10.5])
def test_missing_or_invalid_cvss_handled_without_inventing_scores(missing_or_invalid):
    assert classify_risk_level(missing_or_invalid) == "Unscored"


def test_missing_cvss_metrics_never_invent_numeric_score():
    unscored_finding = VulnerabilityFinding(
        assessment_id=1,
        asset_id=1,
        cve_id="CVE-2024-0001",
        title="Unscored Banner Match",
        affected_service="http",
        affected_version="custom",
        cvss_score=None,
        severity="Low",
        description="No CVSS vector published yet.",
        remediation="Verify package manually.",
        status="Open",
    )
    metrics = compute_risk_metrics([unscored_finding])
    assert metrics["risk_level"] == "Unscored"
    assert metrics["risk_score"] is None
    assert metrics["max_cvss"] is None
    assert metrics["average_cvss"] is None
    assert metrics["unscored_active"] == 1
    assert metrics["severity_counts"]["Unscored"] == 1


def test_risk_routes_require_authentication(client):
    assert client.get("/risk", follow_redirects=False).status_code == 302
    assert client.get("/api/risk/overview").status_code == 401
    assert client.get("/api/risk/recommendations").status_code == 401


def test_risk_overview_page_and_static_assets_render_empty_without_dummy_data(auth_client):
    page = auth_client.get("/risk")
    assert page.status_code == 200
    assert b"Risk Overview" in page.data
    assert b"Overall Risk Distribution" in page.data
    assert b"Asset Risk Ranking" in page.data
    assert b"Security Recommendations" in page.data

    assert auth_client.get("/static/css/risk.css").status_code == 200
    assert auth_client.get("/static/js/risk.js").status_code == 200

    # Empty database must return 0 findings and empty recommendations (no sample data)
    api = auth_client.get("/api/risk/overview")
    assert api.status_code == 200
    data = api.get_json()
    assert data["summary"]["total_findings"] == 0
    assert data["recommendations"] == []
    assert data["highest_risk_assets"] == []


def test_risk_aggregation_ranking_and_recommendations_from_stored_findings(app, create_user):
    user_id = create_user(full_name="Risk Analyst", email="risk@vulnx.local")
    client = _login_as(app, "risk@vulnx.local")

    asset_crit, assess_crit = _seed_asset_and_assessment(
        app, user_id, "Critical Lab Server", "127.0.0.1"
    )
    asset_high, assess_high = _seed_asset_and_assessment(
        app, user_id, "High Risk Web", "192.168.56.10"
    )
    asset_unscored, assess_unscored = _seed_asset_and_assessment(
        app, user_id, "Unscored Lab Box", "192.168.56.20"
    )

    f_crit = _seed_finding(
        app, assess_crit, asset_crit, "CVE-2023-38408", "OpenSSH Critical", 9.8, "Critical"
    )
    _seed_finding(
        app, assess_crit, asset_crit, "CVE-2024-6387", "OpenSSH High", 8.1, "High"
    )
    _seed_finding(
        app, assess_high, asset_high, "CVE-2024-24989", "nginx High", 7.5, "High"
    )
    _seed_finding(
        app, assess_high, asset_high, "CVE-2024-34069", "Werkzeug Medium", 6.6, "Medium"
    )
    _seed_finding(
        app, assess_high, asset_high, "CVE-2020-0001", "Low Banner Note", 2.6, "Low"
    )
    _seed_finding(
        app, assess_high, asset_high, "CVE-2020-0000", "Info Notice", 0.0, "Low"
    )
    _seed_finding(
        app, assess_unscored, asset_unscored, "CVE-2024-9999", "Pending CVSS", None, "Low"
    )

    resp = client.get("/api/risk/overview")
    assert resp.status_code == 200
    data = resp.get_json()

    summary = data["summary"]
    assert summary["total_findings"] == 7
    assert summary["active_findings"] == 7
    assert summary["severity_counts"] == {
        "Critical": 1,
        "High": 2,
        "Medium": 1,
        "Low": 1,
        "Informational": 1,
        "Unscored": 1,
    }
    assert summary["overall_risk_level"] == "Critical"
    assert summary["max_cvss"] == 9.8

    # Asset ranking: Critical Lab Server > High Risk Web > Unscored Lab Box
    ranked_names = [a["asset_name"] for a in data["asset_risks"]]
    assert ranked_names == ["Critical Lab Server", "High Risk Web", "Unscored Lab Box"]
    assert data["asset_risks"][0]["risk_level"] == "Critical"
    assert data["asset_risks"][0]["risk_score"] > data["asset_risks"][1]["risk_score"]
    assert data["asset_risks"][2]["risk_level"] == "Unscored"
    assert data["asset_risks"][2]["risk_score"] is None

    # Assessment risk summaries exist for all 3 assessments
    assert len(data["assessment_summaries"]) == 3

    # Recommendations match stored findings and are ordered by priority
    recs = data["recommendations"]
    assert len(recs) == 7
    assert recs[0]["cve_id"] == "CVE-2023-38408"
    assert recs[0]["priority"] == "P1 - Immediate"
    assert recs[0]["risk_level"] == "Critical"
    assert "Apply vendor patch" in recs[0]["remediation"]
    assert "Detailed issue description" in recs[0]["explanation"]
    assert recs[0]["status"] == "Open"

    unscored_rec = next(r for r in recs if r["cve_id"] == "CVE-2024-9999")
    assert unscored_rec["cvss_score"] is None
    assert unscored_rec["risk_level"] == "Unscored"
    assert unscored_rec["priority"] == "Review Required"

    # Dedicated recommendations filter endpoint
    p1_resp = client.get("/api/risk/recommendations?priority=P1+-+Immediate")
    assert p1_resp.status_code == 200
    assert p1_resp.get_json()["count"] == 1

    # Resolving the Critical finding updates risk posture & priority immediately
    token = fetch_csrf_token(client, "/risk")
    resolve_resp = client.patch(
        f"/api/findings/{f_crit}/status",
        headers={"X-CSRFToken": token},
        json={"status": "Resolved"},
    )
    assert resolve_resp.status_code == 200

    updated = client.get("/api/risk/overview").get_json()
    assert updated["summary"]["overall_risk_level"] == "High"
    assert updated["summary"]["resolved_findings"] == 1
    resolved_rec = next(
        r for r in updated["recommendations"] if r["finding_id"] == f_crit
    )
    assert resolved_rec["status"] == "Resolved"
    assert resolved_rec["priority"] == "Completed"


def test_risk_overview_enforces_asset_ownership_and_admin_visibility(app, create_user):
    owner_id = create_user(full_name="Owner A", email="ownera@vulnx.local", role="user")
    create_user(full_name="User B", email="userb@vulnx.local", role="user")
    create_user(full_name="Admin C", email="adminc@vulnx.local", role="admin")

    asset_id, assess_id = _seed_asset_and_assessment(
        app, owner_id, "Private Lab Box", "127.0.0.1"
    )
    _seed_finding(
        app, assess_id, asset_id, "CVE-2024-6387", "Owner SSH Finding", 8.1, "High"
    )

    # User B cannot see Owner A's assets, findings, or recommendations
    other_client = _login_as(app, "userb@vulnx.local")
    other_data = other_client.get("/api/risk/overview").get_json()
    assert other_data["summary"]["total_findings"] == 0
    assert other_data["asset_risks"] == []
    assert other_data["recommendations"] == []

    # Admin sees all assets and recommendations
    admin_client = _login_as(app, "adminc@vulnx.local")
    admin_data = admin_client.get("/api/risk/overview").get_json()
    assert admin_data["summary"]["total_findings"] == 1
    assert len(admin_data["asset_risks"]) == 1
    assert len(admin_data["recommendations"]) == 1


def test_repeated_historical_scans_do_not_inflate_asset_risk_score(app, create_user):
    """Phase 3: Scanning the same asset repeatedly uses only the latest completed scan."""
    user_id = create_user(full_name="Repeat Scanner", email="repeat@vulnx.local")
    client = _login_as(app, "repeat@vulnx.local")

    asset_id, assess_1 = _seed_asset_and_assessment(
        app, user_id, "Repeat Target", "127.0.0.1"
    )
    _seed_finding(app, assess_1, asset_id, "CVE-2024-6387", "OpenSSH High", 8.1, "High")

    baseline = client.get("/api/risk/overview").get_json()
    baseline_score = baseline["asset_risks"][0]["risk_score"]
    assert baseline["summary"]["active_findings"] == 1

    # Add two more completed scans of the exact same asset with the same finding
    with app.app_context():
        for _ in range(2):
            scan = Assessment(
                asset_id=asset_id,
                owner_id=user_id,
                target="127.0.0.1",
                scan_profile="quick",
                status="Completed",
            )
            db.session.add(scan)
            db.session.flush()
            db.session.add(
                VulnerabilityFinding(
                    assessment_id=scan.id,
                    asset_id=asset_id,
                    cve_id="CVE-2024-6387",
                    title="OpenSSH High",
                    affected_service="ssh",
                    affected_version="8.9p1",
                    port_number=22,
                    cvss_score=8.1,
                    severity="High",
                    description="Repeated scan finding.",
                    remediation="Upgrade OpenSSH.",
                    source="Offline Fallback",
                    status="Open",
                )
            )
        db.session.commit()

    after_repeats = client.get("/api/risk/overview").get_json()
    assert after_repeats["summary"]["active_findings"] == 1
    assert after_repeats["asset_risks"][0]["active_findings"] == 1
    assert after_repeats["asset_risks"][0]["risk_score"] == baseline_score
    assert len(after_repeats["recommendations"]) == 1

    # Now add a newer clean scan with 0 findings -> active risk should drop to None / 0.0
    with app.app_context():
        clean_scan = Assessment(
            asset_id=asset_id,
            owner_id=user_id,
            target="127.0.0.1",
            scan_profile="quick",
            status="Completed",
        )
        db.session.add(clean_scan)
        db.session.commit()

    after_clean = client.get("/api/risk/overview").get_json()
    assert after_clean["summary"]["active_findings"] == 0
    assert after_clean["asset_risks"][0]["risk_level"] == "None"
    assert after_clean["asset_risks"][0]["risk_score"] == 0.0


def test_api_risk_recommendations_deduplicates_repeated_historical_scans(
    app, create_user
):
    """GET /api/risk/recommendations must match build_risk_overview() and avoid historical duplicates."""
    owner_id = create_user(full_name="Rec Owner", email="recowner@vulnx.local")
    create_user(full_name="Rec Other", email="recother@vulnx.local")
    client = _login_as(app, "recowner@vulnx.local")

    asset_rep, assess_1 = _seed_asset_and_assessment(
        app, owner_id, "Repeated SSH Host", "127.0.0.1"
    )
    _seed_finding(app, assess_1, asset_rep, "CVE-2024-6387", "OpenSSH High", 8.1, "High")

    # Add 2 more completed scans of the same asset with the same CVE
    with app.app_context():
        for _ in range(2):
            scan = Assessment(
                asset_id=asset_rep,
                owner_id=owner_id,
                target="127.0.0.1",
                scan_profile="quick",
                status="Completed",
            )
            db.session.add(scan)
            db.session.flush()
            db.session.add(
                VulnerabilityFinding(
                    assessment_id=scan.id,
                    asset_id=asset_rep,
                    cve_id="CVE-2024-6387",
                    title="OpenSSH High",
                    affected_service="ssh",
                    affected_version="8.9p1",
                    port_number=22,
                    cvss_score=8.1,
                    severity="High",
                    description="Repeated scan finding.",
                    remediation="Upgrade OpenSSH.",
                    source="Offline Fallback",
                    status="Open",
                )
            )
        db.session.commit()

    # Add a second asset with a distinct Critical CVE to verify filters still work
    asset_other, assess_other = _seed_asset_and_assessment(
        app, owner_id, "Critical Web Host", "192.168.56.11"
    )
    _seed_finding(
        app, assess_other, asset_other, "CVE-2023-38408", "OpenSSH Critical", 9.8, "Critical"
    )

    overview = client.get("/api/risk/overview").get_json()
    all_recs = client.get("/api/risk/recommendations").get_json()
    assert all_recs["count"] == 2
    assert all_recs["count"] == len(overview["recommendations"])

    # Filtering by repeatedly scanned asset returns exactly 1 recommendation (not 3)
    by_asset = client.get(
        f"/api/risk/recommendations?asset_id={asset_rep}&risk_level=High&priority=P2+-+High&status=Open"
    ).get_json()
    assert by_asset["count"] == 1
    assert by_asset["recommendations"][0]["cve_id"] == "CVE-2024-6387"

    # Authorization preserved: other user sees 0 recommendations
    other_client = _login_as(app, "recother@vulnx.local")
    assert other_client.get("/api/risk/recommendations").get_json()["count"] == 0

    # After a newer clean completed scan on asset_rep, its stale finding disappears
    with app.app_context():
        db.session.add(
            Assessment(
                asset_id=asset_rep,
                owner_id=owner_id,
                target="127.0.0.1",
                scan_profile="quick",
                status="Completed",
            )
        )
        db.session.commit()

    after_clean = client.get(
        f"/api/risk/recommendations?asset_id={asset_rep}"
    ).get_json()
    assert after_clean["count"] == 0
