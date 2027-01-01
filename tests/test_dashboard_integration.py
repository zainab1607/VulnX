"""Stage 8 tests: Real Dashboard Analytics, Reports/Exports, and End-to-End Integration."""

import csv
import io
import json

from tests.conftest import fetch_csrf_token
from vulnx.models import Activity
from vulnx.services import assessment_service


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


def test_dashboard_analytics_requires_auth_and_shows_zero_empty_state(client, auth_client):
    assert client.get("/api/dashboard/analytics").status_code == 401

    resp = auth_client.get("/api/dashboard/analytics")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["is_sample"] is False
    assert data["summary"]["total_assets"] == 0
    assert data["summary"]["total_assessments"] == 0
    assert data["summary"]["completed_assessments"] == 0
    assert data["summary"]["open_ports"] == 0
    assert data["summary"]["total_findings"] == 0
    assert sum(data["weekly"]["values"]) == 0
    assert data["recent_assessments"] == []
    assert data["latest_findings"] == []
    assert data["asset_risks"] == []


def test_end_to_end_pipeline_updates_dashboard_analytics_and_exports(
    app, client, monkeypatch
):
    # 1. Register & Sign in
    reg_token = fetch_csrf_token(client, "/register")
    assert (
        client.post(
            "/register",
            data={
                "csrf_token": reg_token,
                "full_name": "Viva Student",
                "email": "viva@vulnx.local",
                "password": "StrongPassword123!",
                "confirm_password": "StrongPassword123!",
            },
            follow_redirects=False,
        ).status_code
        == 302
    )

    login_token = fetch_csrf_token(client, "/login")
    assert (
        client.post(
            "/login",
            data={
                "csrf_token": login_token,
                "email": "viva@vulnx.local",
                "password": "StrongPassword123!",
            },
            follow_redirects=False,
        ).status_code
        == 302
    )

    # 2. Register an authorized localhost asset
    csrf = fetch_csrf_token(client, "/assets")
    headers = {"X-CSRFToken": csrf}
    asset_resp = client.post(
        "/api/assets",
        headers=headers,
        json={
            "name": "Localhost Lab Node",
            "target": "127.0.0.1",
            "asset_type": "Server",
            "environment": "Lab",
            "description": "End-to-end integration test host",
            "is_authorized": True,
        },
    )
    assert asset_resp.status_code == 201
    asset_id = asset_resp.get_json()["asset"]["id"]

    # 3. Run an authorized assessment (mocked Nmap output)
    monkeypatch.setattr(
        assessment_service,
        "execute_tcp_service_scan",
        lambda **kwargs: [
            {
                "port_number": 22,
                "protocol": "tcp",
                "state": "open",
                "service": "ssh",
                "product": "OpenSSH",
                "version": "8.9p1",
                "extra_info": "",
            },
            {
                "port_number": 80,
                "protocol": "tcp",
                "state": "open",
                "service": "http",
                "product": "nginx",
                "version": "1.24.0",
                "extra_info": "",
            },
        ],
    )

    scan_resp = client.post(
        "/api/assessments",
        headers=headers,
        json={"asset_id": asset_id, "scan_profile": "quick"},
    )
    assert scan_resp.status_code == 201
    assessment_id = scan_resp.get_json()["assessment"]["id"]
    findings = scan_resp.get_json()["assessment"]["findings"]
    assert len(findings) >= 3

    # 4. Verify Dashboard Analytics updated dynamically from real SQLite data
    analytics = client.get("/api/dashboard/analytics").get_json()
    summary = analytics["summary"]
    assert summary["total_assets"] == 1
    assert summary["authorized_assets"] == 1
    assert summary["total_assessments"] == 1
    assert summary["completed_assessments"] == 1
    assert summary["open_ports"] == 2
    assert summary["total_findings"] == len(findings)
    assert summary["severity_counts"]["Critical"] == 1
    assert summary["severity_counts"]["High"] == 2
    assert summary["overall_risk_level"] == "Critical"
    assert sum(analytics["weekly"]["values"]) == 1
    assert len(analytics["recent_assessments"]) == 1
    assert len(analytics["latest_findings"]) == len(findings)
    assert analytics["asset_risks"][0]["asset_name"] == "Localhost Lab Node"
    assert analytics["asset_risks"][0]["risk_level"] == "Critical"

    # Dashboard HTML page renders live numbers, clickable links, and tables
    dash_html = client.get("/")
    assert dash_html.status_code == 200
    assert b"Live data" in dash_html.data
    assert b"Localhost Lab Node" in dash_html.data
    assert b"CVE-2023-38408" in dash_html.data
    assert b"/reports" in dash_html.data

    # 5. Resolve Critical finding -> dashboard analytics immediately recalculates
    crit_finding = next(f for f in findings if f["cve_id"] == "CVE-2023-38408")
    assert (
        client.patch(
            f"/api/findings/{crit_finding['id']}/status",
            headers=headers,
            json={"status": "Resolved"},
        ).status_code
        == 200
    )
    updated_analytics = client.get("/api/dashboard/analytics").get_json()
    assert updated_analytics["summary"]["resolved_findings"] == 1
    assert updated_analytics["summary"]["overall_risk_level"] == "High"

    # 6. Verify CSV, JSON, and Printable Report exports
    csv_resp = client.get(f"/reports/assessment/{assessment_id}/export.csv")
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.mimetype
    assert f"vulnx_assessment_{assessment_id}.csv" in csv_resp.headers["Content-Disposition"]
    rows = list(csv.reader(io.StringIO(csv_resp.get_data(as_text=True))))
    assert rows[0][0] == "Assessment ID"
    assert any("CVE-2023-38408" in row for row in rows[1:])

    json_resp = client.get(f"/reports/assessment/{assessment_id}/export.json")
    assert json_resp.status_code == 200
    exported_json = json.loads(json_resp.get_data(as_text=True))
    assert exported_json["assessment"]["id"] == assessment_id
    assert "Potential Vulnerabilities Notice" in exported_json["disclaimer"]
    assert len(exported_json["ports"]) == 2
    assert len(exported_json["recommendations"]) >= 3

    print_resp = client.get(f"/reports/assessment/{assessment_id}/print")
    assert print_resp.status_code == 200
    assert b"Assessment Security Report" in print_resp.data
    assert b"Localhost Lab Node" in print_resp.data
    assert b"CVE-2023-38408" in print_resp.data

    # Workspace-level exports
    assert client.get("/reports/workspace/export.csv").status_code == 200
    assert client.get("/reports/workspace/export.json").status_code == 200
    assert client.get("/reports/workspace/print").status_code == 200

    with app.app_context():
        assert Activity.query.filter_by(action="Report Exported").count() >= 4


def test_reports_enforce_authentication_and_asset_ownership(
    app, client, create_user, monkeypatch
):
    assert client.get("/reports", follow_redirects=False).status_code == 302
    assert client.get("/reports/workspace/export.csv", follow_redirects=False).status_code == 302

    create_user(full_name="Report Owner", email="repowner@vulnx.local", role="user")
    create_user(full_name="Other User", email="repother@vulnx.local", role="user")

    owner_client = _login_as(app, "repowner@vulnx.local")
    token = fetch_csrf_token(owner_client, "/assets")
    asset_id = owner_client.post(
        "/api/assets",
        headers={"X-CSRFToken": token},
        json={
            "name": "Owner Box",
            "target": "127.0.0.1",
            "asset_type": "Server",
            "environment": "Lab",
            "is_authorized": True,
        },
    ).get_json()["asset"]["id"]

    monkeypatch.setattr(assessment_service, "execute_tcp_service_scan", lambda **kw: [])
    assess_id = owner_client.post(
        "/api/assessments",
        headers={"X-CSRFToken": token},
        json={"asset_id": asset_id, "scan_profile": "quick"},
    ).get_json()["assessment"]["id"]

    other_client = _login_as(app, "repother@vulnx.local")
    assert other_client.get(f"/reports/assessment/{assess_id}/export.csv").status_code == 403
    assert other_client.get(f"/reports/assessment/{assess_id}/export.json").status_code == 403
    assert other_client.get(f"/reports/assessment/{assess_id}/print").status_code == 403

    # Other user's dashboard must not expose Owner's private asset or activity
    other_dash = other_client.get("/api/dashboard/analytics").get_json()
    assert other_dash["summary"]["total_assets"] == 0
    assert not any("Owner Box" in entry["title"] for entry in other_dash["activity"])


def test_all_primary_workspace_pages_and_report_css_render_cleanly(auth_client):
    for path in (
        "/",
        "/assets",
        "/assessments",
        "/history",
        "/history/compare",
        "/findings",
        "/risk",
        "/reports",
        "/records",
    ):
        resp = auth_client.get(path)
        assert resp.status_code == 200, f"Expected 200 for {path}, got {resp.status_code}"

    css_resp = auth_client.get("/static/css/reports.css")
    assert css_resp.status_code == 200
    assert css_resp.mimetype == "text/css"


def test_reports_preserve_open_ports_and_sanitize_csv_formulas(
    auth_client, monkeypatch
):
    """Phase 5: Assessment CSV keeps unmapped open ports, workspace reports include open ports, and leading '-' is escaped."""
    csrf = fetch_csrf_token(auth_client, "/assets")
    headers = {"X-CSRFToken": csrf}
    asset_resp = auth_client.post(
        "/api/assets",
        headers=headers,
        json={
            "name": "-1+cmd|'/C calc'!A0",
            "target": "127.0.0.1",
            "asset_type": "Server",
            "environment": "Lab",
            "description": "=HYPERLINK(\"http://evil\")",
            "is_authorized": True,
        },
    )
    assert asset_resp.status_code == 201
    asset_id = asset_resp.get_json()["asset"]["id"]

    monkeypatch.setattr(
        assessment_service,
        "execute_tcp_service_scan",
        lambda **kwargs: [
            {
                "port_number": 22,
                "protocol": "tcp",
                "state": "open",
                "service": "ssh",
                "product": "OpenSSH",
                "version": "8.9p1",
                "extra_info": "",
            },
            {
                "port_number": 135,
                "protocol": "tcp",
                "state": "open",
                "service": "msrpc",
                "product": "Microsoft Windows RPC",
                "version": "",
                "extra_info": "",
            },
            {
                "port_number": 5000,
                "protocol": "tcp",
                "state": "open",
                "service": "http",
                "product": "CustomInternalService",
                "version": "1.0",
                "extra_info": "",
            },
        ],
    )

    scan_resp = auth_client.post(
        "/api/assessments",
        headers=headers,
        json={"asset_id": asset_id, "scan_profile": "quick"},
    )
    assert scan_resp.status_code == 201
    assessment_id = scan_resp.get_json()["assessment"]["id"]

    # 1. Assessment CSV contains CVE rows AND unmapped open ports 135 & 5000, with formula prefix neutralized
    csv_resp = auth_client.get(f"/reports/assessment/{assessment_id}/export.csv")
    assert csv_resp.status_code == 200
    rows = list(csv.reader(io.StringIO(csv_resp.get_data(as_text=True))))
    header = rows[0]
    assert "CVSS Version" in header
    assert "CVSS Vector" in header
    assert "Classification" in header

    port_idx = header.index("Port")
    asset_idx = header.index("Asset Name")
    cve_idx = header.index("CVE ID")
    exported_ports = {row[port_idx] for row in rows[1:]}
    assert "22" in exported_ports
    assert "135" in exported_ports
    assert "5000" in exported_ports
    assert any(row[cve_idx] == "CVE-2024-6387" for row in rows[1:])
    assert all(row[asset_idx].startswith("'-1+cmd") for row in rows[1:])

    # 2. Workspace JSON, CSV, and Printable reports include open port inventory
    ws_json = json.loads(
        auth_client.get("/reports/workspace/export.json").get_data(as_text=True)
    )
    ws_ports = {p["port_number"] for p in ws_json["open_ports"]}
    assert ws_ports == {22, 135, 5000}

    ws_csv_rows = list(
        csv.reader(
            io.StringIO(
                auth_client.get("/reports/workspace/export.csv").get_data(as_text=True)
            )
        )
    )
    ws_port_idx = ws_csv_rows[0].index("Port")
    ws_asset_idx = ws_csv_rows[0].index("Asset Name")
    ws_csv_ports = {row[ws_port_idx] for row in ws_csv_rows[1:]}
    assert {"22", "135", "5000"}.issubset(ws_csv_ports)
    assert all(row[ws_asset_idx].startswith("'-1+cmd") for row in ws_csv_rows[1:])

    ws_print = auth_client.get("/reports/workspace/print")
    assert ws_print.status_code == 200
    assert b"Discovered Open Ports Inventory" in ws_print.data
    assert b"135" in ws_print.data
    assert b"5000" in ws_print.data
