"""Tests for Stage 6: Assessment History & Scan Comparison."""

from datetime import datetime, timezone

from tests.conftest import fetch_csrf_token
from vulnx.extensions import db
from vulnx.models import Assessment, Asset, PortResult, VulnerabilityFinding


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


def _seed_asset(app, owner_id, name="Lab Server", target="127.0.0.1"):
    with app.app_context():
        asset = Asset(
            name=name,
            target=target,
            asset_type="Server",
            environment="Lab",
            description="History test asset",
            is_authorized=True,
            owner_id=owner_id,
        )
        db.session.add(asset)
        db.session.commit()
        return asset.id


def _seed_assessment(
    app,
    asset_id,
    owner_id,
    target="127.0.0.1",
    status="Completed",
    started_at=None,
    completed_at=None,
    ports=None,
    findings=None,
):
    with app.app_context():
        started = started_at or datetime(2026, 12, 20, 10, 0, 0, tzinfo=timezone.utc)
        completed = completed_at or datetime(2026, 12, 20, 10, 0, 12, tzinfo=timezone.utc)
        assessment = Assessment(
            asset_id=asset_id,
            owner_id=owner_id,
            target=target,
            scan_profile="quick",
            status=status,
            started_at=started,
            completed_at=completed,
        )
        db.session.add(assessment)
        db.session.flush()

        for p in ports or []:
            db.session.add(
                PortResult(
                    assessment_id=assessment.id,
                    port_number=p["port"],
                    protocol=p.get("protocol", "tcp"),
                    state=p.get("state", "open"),
                    service=p.get("service", "http"),
                    product=p.get("product", ""),
                    version=p.get("version", ""),
                    extra_info=p.get("extra_info", ""),
                )
            )

        for f in findings or []:
            db.session.add(
                VulnerabilityFinding(
                    assessment_id=assessment.id,
                    asset_id=asset_id,
                    cve_id=f["cve_id"],
                    title=f["title"],
                    affected_service=f.get("service", "http"),
                    affected_version=f.get("version", "1.0"),
                    port_number=f.get("port", 80),
                    cvss_score=f.get("cvss"),
                    severity=f.get("severity", "High"),
                    description=f"Description for {f['cve_id']}",
                    remediation=f"Remediation for {f['cve_id']}",
                    source="Offline Fallback",
                    status=f.get("status", "Open"),
                )
            )

        db.session.commit()
        return assessment.id


def test_history_and_compare_routes_require_authentication(client):
    assert client.get("/history", follow_redirects=False).status_code == 302
    assert client.get("/history/compare", follow_redirects=False).status_code == 302
    assert client.get("/api/history").status_code == 401
    assert client.get("/api/history/compare?baseline_id=1&current_id=2").status_code == 401


def test_history_page_and_static_assets_render_empty_without_fake_data(auth_client):
    page = auth_client.get("/history")
    assert page.status_code == 200
    assert b"Assessment History" in page.data
    assert b"Assessment Timeline" in page.data

    compare_page = auth_client.get("/history/compare")
    assert compare_page.status_code == 200
    assert b"Scan Comparison" in compare_page.data

    assert auth_client.get("/static/css/history.css").status_code == 200
    assert auth_client.get("/static/js/history.js").status_code == 200
    assert auth_client.get("/static/js/compare.js").status_code == 200

    api = auth_client.get("/api/history")
    assert api.status_code == 200
    assert api.get_json() == {"history": [], "count": 0}


def test_history_retrieval_filters_and_enriched_assessment_details(app, create_user):
    user_id = create_user(full_name="History Analyst", email="hist@vulnx.local")
    client = _login_as(app, "hist@vulnx.local")

    asset_1 = _seed_asset(app, user_id, name="Web Node A", target="127.0.0.1")
    asset_2 = _seed_asset(app, user_id, name="DB Node B", target="192.168.56.10")

    scan_1 = _seed_assessment(
        app,
        asset_1,
        user_id,
        target="127.0.0.1",
        status="Completed",
        started_at=datetime(2026, 12, 10, 9, 0, 0, tzinfo=timezone.utc),
        completed_at=datetime(2026, 12, 10, 9, 0, 15, tzinfo=timezone.utc),
        ports=[{"port": 22, "service": "ssh", "product": "OpenSSH", "version": "8.9"}],
        findings=[
            {
                "cve_id": "CVE-2023-38408",
                "title": "OpenSSH Critical",
                "service": "ssh",
                "port": 22,
                "cvss": 9.8,
                "severity": "Critical",
            },
            {
                "cve_id": "CVE-2024-6387",
                "title": "OpenSSH High",
                "service": "ssh",
                "port": 22,
                "cvss": 8.1,
                "severity": "High",
            },
        ],
    )
    scan_2 = _seed_assessment(
        app,
        asset_2,
        user_id,
        target="192.168.56.10",
        status="Failed",
        started_at=datetime(2026, 12, 22, 14, 0, 0, tzinfo=timezone.utc),
        completed_at=datetime(2026, 12, 22, 14, 1, 5, tzinfo=timezone.utc),
    )

    # Full history check
    all_resp = client.get("/api/history").get_json()
    assert all_resp["count"] == 2
    newest, oldest = all_resp["history"]
    assert newest["id"] == scan_2
    assert newest["duration_label"] == "1m 5s"
    assert oldest["id"] == scan_1
    assert oldest["duration_label"] == "15s"
    assert oldest["total_ports"] == 1
    assert oldest["total_findings"] == 2
    assert oldest["severity_counts"]["Critical"] == 1
    assert oldest["severity_counts"]["High"] == 1

    # Filter by asset, status, search, and date range
    by_asset = client.get(f"/api/history?asset_id={asset_1}").get_json()
    assert [item["id"] for item in by_asset["history"]] == [scan_1]

    by_status = client.get("/api/history?status=Failed").get_json()
    assert [item["id"] for item in by_status["history"]] == [scan_2]

    by_search = client.get(f"/api/history?search=%23{scan_1}").get_json()
    assert [item["id"] for item in by_search["history"]] == [scan_1]

    by_dates = client.get("/api/history?date_from=2026-12-20&date_to=2026-12-25").get_json()
    assert [item["id"] for item in by_dates["history"]] == [scan_2]

    # Invalid date range rejected with 400
    bad_range = client.get("/api/history?date_from=2026-12-25&date_to=2026-12-10")
    assert bad_range.status_code == 400

    # Enriched assessment detail page shows risk classification and recommendations
    detail_page = client.get(f"/assessments/{scan_1}")
    assert detail_page.status_code == 200
    assert b"Risk Classification Summary" in detail_page.data
    assert b"Security Recommendations" in detail_page.data
    assert b"CVE-2023-38408" in detail_page.data

    detail_api = client.get(f"/api/assessments/{scan_1}").get_json()
    assert detail_api["risk"]["risk_level"] == "Critical"
    assert len(detail_api["recommendations"]) == 2


def test_scan_comparison_detects_ports_versions_findings_severity_and_risk_changes(
    app, create_user
):
    user_id = create_user(full_name="Compare Analyst", email="cmp@vulnx.local")
    client = _login_as(app, "cmp@vulnx.local")

    asset_id = _seed_asset(app, user_id, name="Lab Host", target="127.0.0.1")
    other_asset_id = _seed_asset(app, user_id, name="Other Host", target="192.168.56.50")

    baseline_id = _seed_assessment(
        app,
        asset_id,
        user_id,
        started_at=datetime(2026, 12, 15, 10, 0, 0, tzinfo=timezone.utc),
        completed_at=datetime(2026, 12, 15, 10, 0, 10, tzinfo=timezone.utc),
        ports=[
            {"port": 22, "service": "ssh", "product": "OpenSSH", "version": "8.9"},
            {"port": 23, "service": "telnet", "product": "", "version": ""},
            {"port": 80, "service": "http", "product": "nginx", "version": "1.24.0"},
        ],
        findings=[
            {
                "cve_id": "CVE-2023-38408",
                "title": "OpenSSH Critical",
                "service": "ssh",
                "port": 22,
                "cvss": 9.8,
                "severity": "Critical",
            },
            {
                "cve_id": "CVE-1999-0619",
                "title": "Telnet Cleartext",
                "service": "telnet",
                "port": 23,
                "cvss": 7.5,
                "severity": "High",
            },
            {
                "cve_id": "CVE-2024-24989",
                "title": "nginx HTTP/3",
                "service": "http",
                "port": 80,
                "cvss": 7.5,
                "severity": "High",
            },
        ],
    )

    current_id = _seed_assessment(
        app,
        asset_id,
        user_id,
        started_at=datetime(2026, 12, 20, 10, 0, 0, tzinfo=timezone.utc),
        completed_at=datetime(2026, 12, 20, 10, 0, 9, tzinfo=timezone.utc),
        ports=[
            # 22 upgraded (version changed), 23 removed, 80 unchanged, 5432 newly discovered
            {"port": 22, "service": "ssh", "product": "OpenSSH", "version": "9.8"},
            {"port": 80, "service": "http", "product": "nginx", "version": "1.24.0"},
            {"port": 5432, "service": "postgresql", "product": "PostgreSQL", "version": "16.1"},
        ],
        findings=[
            # CVE-2023-38408 & CVE-1999-0619 resolved (no longer detected)
            # CVE-2024-24989 severity shifted from 7.5 High -> 5.3 Medium
            {
                "cve_id": "CVE-2024-24989",
                "title": "nginx HTTP/3",
                "service": "http",
                "port": 80,
                "cvss": 5.3,
                "severity": "Medium",
            },
            # New PostgreSQL finding introduced
            {
                "cve_id": "CVE-2024-0985",
                "title": "PostgreSQL View Issue",
                "service": "postgresql",
                "port": 5432,
                "cvss": 8.0,
                "severity": "High",
            },
        ],
    )

    other_scan = _seed_assessment(app, other_asset_id, user_id, target="192.168.56.50")

    # Compare baseline vs current
    resp = client.get(
        f"/api/history/compare?baseline_id={baseline_id}&current_id={current_id}"
    )
    assert resp.status_code == 200
    data = resp.get_json()

    # Ports diff verification
    assert [p["port_number"] for p in data["ports"]["new"]] == [5432]
    assert [p["port_number"] for p in data["ports"]["removed"]] == [23]
    assert len(data["ports"]["changed"]) == 1
    assert data["ports"]["changed"][0]["port_number"] == 22
    assert data["ports"]["changed"][0]["before"]["version"] == "8.9"
    assert data["ports"]["changed"][0]["after"]["version"] == "9.8"
    assert [p["port_number"] for p in data["ports"]["unchanged"]] == [80]

    # Findings diff verification
    assert [f["cve_id"] for f in data["findings"]["new"]] == ["CVE-2024-0985"]
    resolved_ids = {f["cve_id"] for f in data["findings"]["resolved"]}
    assert resolved_ids == {"CVE-2023-38408", "CVE-1999-0619"}
    assert len(data["findings"]["severity_changed"]) == 1
    sev_change = data["findings"]["severity_changed"][0]
    assert sev_change["cve_id"] == "CVE-2024-24989"
    assert sev_change["before_risk_level"] == "High"
    assert sev_change["after_risk_level"] == "Medium"

    # Risk score decreased after fixing Critical 9.8 + Telnet
    rc = data["risk_comparison"]
    assert rc["baseline_level"] == "Critical"
    assert rc["current_level"] == "High"
    assert rc["score_delta"] < 0
    assert rc["trend"] == "Decreased"

    # Compare HTML page loads pre-populated
    compare_html = client.get(
        f"/history/compare?baseline_id={baseline_id}&current_id={current_id}"
    )
    assert compare_html.status_code == 200
    assert b"CVE-2024-0985" in compare_html.data

    # Invalid comparisons rejected: same ID or different assets
    assert (
        client.get(
            f"/api/history/compare?baseline_id={baseline_id}&current_id={baseline_id}"
        ).status_code
        == 400
    )
    assert (
        client.get(
            f"/api/history/compare?baseline_id={baseline_id}&current_id={other_scan}"
        ).status_code
        == 400
    )


def test_history_detail_and_compare_enforce_asset_ownership(app, create_user):
    owner_id = create_user(full_name="Owner Hist", email="ownerh@vulnx.local", role="user")
    create_user(full_name="Other Hist", email="otherh@vulnx.local", role="user")
    create_user(full_name="Admin Hist", email="adminh@vulnx.local", role="admin")

    asset_id = _seed_asset(app, owner_id, name="Private Box", target="127.0.0.1")
    scan_1 = _seed_assessment(app, asset_id, owner_id)
    scan_2 = _seed_assessment(app, asset_id, owner_id)

    other_client = _login_as(app, "otherh@vulnx.local")
    assert other_client.get("/api/history").get_json()["history"] == []
    assert other_client.get(f"/assessments/{scan_1}").status_code == 403
    assert other_client.get(f"/api/assessments/{scan_1}").status_code == 403
    assert (
        other_client.get(
            f"/api/history/compare?baseline_id={scan_1}&current_id={scan_2}"
        ).status_code
        == 403
    )

    admin_client = _login_as(app, "adminh@vulnx.local")
    assert admin_client.get("/api/history").get_json()["count"] == 2
    assert admin_client.get(f"/assessments/{scan_1}").status_code == 200
    assert (
        admin_client.get(
            f"/api/history/compare?baseline_id={scan_1}&current_id={scan_2}"
        ).status_code
        == 200
    )
