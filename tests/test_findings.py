"""Tests for Stage 4: Vulnerability Assessment, NVD CVE Mapping, and Findings UI."""

import io
import json
import urllib.error

import pytest

from tests.conftest import fetch_csrf_token
from vulnx.extensions import db
from vulnx.models import Activity, Asset, PortResult, VulnerabilityFinding
from vulnx.services import assessment_service
from vulnx.services.cve_service import (
    classify_cvss_severity,
    fetch_nvd_cves,
    map_port_to_potential_cves,
)


class FakeHTTPResponse:
    def __init__(self, payload_dict):
        self._bytes = json.dumps(payload_dict).encode("utf-8")

    def read(self):
        return self._bytes

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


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


def _create_asset(client, name="Lab Host", target="127.0.0.1", is_authorized=True):
    token = fetch_csrf_token(client, "/assets")
    resp = client.post(
        "/api/assets",
        headers={"X-CSRFToken": token},
        json={
            "name": name,
            "target": target,
            "asset_type": "Server",
            "environment": "Lab",
            "description": "Stage 4 test host",
            "is_authorized": is_authorized,
        },
    )
    assert resp.status_code == 201
    return resp.get_json()["asset"]


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (9.8, "Critical"),
        (9.0, "Critical"),
        (8.1, "High"),
        (7.0, "High"),
        (5.5, "Medium"),
        (4.0, "Medium"),
        (3.1, "Low"),
        (None, "Low"),
    ],
)
def test_cvss_severity_classification(score, expected):
    assert classify_cvss_severity(score) == expected


def test_findings_routes_require_authentication(client):
    assert client.get("/findings", follow_redirects=False).status_code == 302
    assert client.get("/api/findings").status_code == 401


def test_findings_page_renders_potential_vulnerability_disclaimer_and_assets(auth_client):
    resp = auth_client.get("/findings")
    assert resp.status_code == 200
    assert b"Potential Vulnerabilities" in resp.data
    assert b"does <em>not</em> confirm" in resp.data
    assert b"cve-filter" in resp.data
    assert b"severity-filter" in resp.data
    assert b"asset-filter" in resp.data
    assert b"status-filter" in resp.data

    assert auth_client.get("/static/css/findings.css").status_code == 200
    assert auth_client.get("/static/js/findings.js").status_code == 200


def test_nvd_live_lookup_parses_mocked_response_and_enriches_findings():
    mock_nvd_payload = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2021-41773",
                    "descriptions": [
                        {
                            "lang": "en",
                            "value": "Live NVD description for Apache HTTP Server 2.4.49 path traversal.",
                        }
                    ],
                    "metrics": {
                        "cvssMetricV31": [
                            {"cvssData": {"baseScore": 7.5}}
                        ]
                    },
                }
            },
            {
                "cve": {
                    "id": "CVE-2021-42013",
                    "descriptions": [
                        {
                            "lang": "en",
                            "value": "Live NVD follow-up path traversal fix bypass in Apache 2.4.49/2.4.50.",
                        }
                    ],
                    "metrics": {
                        "cvssMetricV31": [
                            {"cvssData": {"baseScore": 9.8}}
                        ]
                    },
                }
            },
        ]
    }

    captured = {}

    def fake_opener(request_obj, timeout=6):
        captured["url"] = request_obj.full_url
        captured["timeout"] = timeout
        captured["api_key"] = request_obj.get_header("Apikey")
        return FakeHTTPResponse(mock_nvd_payload)

    port = PortResult(
        id=10,
        assessment_id=1,
        port_number=80,
        protocol="tcp",
        state="open",
        service="http",
        product="Apache httpd",
        version="2.4.49",
        extra_info="",
    )

    findings = map_port_to_potential_cves(
        port,
        nvd_enabled=True,
        nvd_timeout=5,
        nvd_api_key="demo-key",
        http_opener=fake_opener,
    )

    assert "Apache+httpd+2.4.49" in captured["url"]
    assert captured["timeout"] == 5
    assert captured["api_key"] == "demo-key"

    by_cve = {item["cve_id"]: item for item in findings}
    assert "CVE-2021-41773" in by_cve
    assert "CVE-2021-42013" in by_cve
    assert by_cve["CVE-2021-41773"]["source"] == "NVD Live API"
    assert "Live NVD description" in by_cve["CVE-2021-41773"]["description"]
    assert by_cve["CVE-2021-42013"]["cvss_score"] == 9.8
    assert by_cve["CVE-2021-42013"]["severity"] == "Critical"


def test_nvd_timeout_and_http_errors_fall_back_gracefully_to_offline_catalog():
    def timeout_opener(request_obj, timeout=6):
        raise TimeoutError("NVD request timed out")

    def http_503_opener(request_obj, timeout=6):
        raise urllib.error.HTTPError(
            request_obj.full_url, 503, "Service Unavailable", {}, io.BytesIO(b"")
        )

    cves, err = fetch_nvd_cves("OpenSSH 8.9", http_opener=timeout_opener)
    assert cves == []
    assert "timed out" in err

    cves_503, err_503 = fetch_nvd_cves("OpenSSH 8.9", http_opener=http_503_opener)
    assert cves_503 == []
    assert "503" in err_503

    # Mapping still produces offline fallback findings cleanly without crashing
    ssh_port = PortResult(
        id=11,
        assessment_id=1,
        port_number=22,
        protocol="tcp",
        state="open",
        service="ssh",
        product="OpenSSH",
        version="8.9p1",
        extra_info="Ubuntu",
    )
    findings = map_port_to_potential_cves(
        ssh_port, nvd_enabled=True, http_opener=timeout_opener
    )
    cve_ids = {item["cve_id"] for item in findings}
    assert "CVE-2024-6387" in cve_ids
    assert "CVE-2023-38408" in cve_ids
    assert all(item["source"] == "Offline Fallback" for item in findings)

    # Closed ports produce zero findings
    closed_port = PortResult(
        id=12,
        assessment_id=1,
        port_number=23,
        protocol="tcp",
        state="closed",
        service="telnet",
        product="",
        version="",
        extra_info="",
    )
    assert map_port_to_potential_cves(closed_port, nvd_enabled=False) == []


def test_assessment_maps_findings_filters_and_updates_status_with_activity_log(
    app, auth_client, monkeypatch
):
    asset = _create_asset(auth_client, name="Lab App Server", target="127.0.0.1")

    def sample_scan_runner(target, scan_profile, nmap_path, timeout):
        return [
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
            {
                "port_number": 23,
                "protocol": "tcp",
                "state": "closed",
                "service": "telnet",
                "product": "",
                "version": "",
                "extra_info": "",
            },
        ]

    monkeypatch.setattr(assessment_service, "execute_tcp_service_scan", sample_scan_runner)

    token = fetch_csrf_token(auth_client, "/assessments")
    headers = {"X-CSRFToken": token}
    scan_resp = auth_client.post(
        "/api/assessments",
        headers=headers,
        json={"asset_id": asset["id"], "scan_profile": "quick"},
    )
    assert scan_resp.status_code == 201
    assessment_data = scan_resp.get_json()["assessment"]
    assert assessment_data["findings_count"] >= 3

    # Verify detail page displays mapped Potential Vulnerabilities
    detail_resp = auth_client.get(f"/assessments/{assessment_data['id']}")
    assert detail_resp.status_code == 200
    assert b"Potential Vulnerabilities" in detail_resp.data
    assert b"CVE-2024-6387" in detail_resp.data
    assert b"CVE-2024-24989" in detail_resp.data

    # Filter by CVE ID, severity, asset, and status
    cve_list = auth_client.get("/api/findings?cve=CVE-2024-6387").get_json()["findings"]
    assert len(cve_list) == 1
    finding_id = cve_list[0]["id"]
    assert cve_list[0]["classification_label"] == "Potential Vulnerability"
    assert cve_list[0]["status"] == "Open"

    crit_list = auth_client.get(
        f"/api/findings?severity=Critical&asset_id={asset['id']}&status=Open"
    ).get_json()["findings"]
    assert any(item["cve_id"] == "CVE-2023-38408" for item in crit_list)

    # Update status: Open -> Under Review -> Resolved
    review_resp = auth_client.patch(
        f"/api/findings/{finding_id}/status",
        headers=headers,
        json={"status": "Under Review"},
    )
    assert review_resp.status_code == 200
    assert review_resp.get_json()["finding"]["status"] == "Under Review"

    resolved_resp = auth_client.patch(
        f"/api/findings/{finding_id}/status",
        headers=headers,
        json={"status": "Resolved"},
    )
    assert resolved_resp.status_code == 200
    assert resolved_resp.get_json()["finding"]["status"] == "Resolved"
    assert resolved_resp.get_json()["stats"]["resolved"] == 1

    # Invalid status rejected
    bad_status = auth_client.patch(
        f"/api/findings/{finding_id}/status",
        headers=headers,
        json={"status": "Exploited"},
    )
    assert bad_status.status_code == 400

    # Verify Activity log recorded vulnerability analysis and status updates
    with app.app_context():
        assert VulnerabilityFinding.query.filter_by(asset_id=asset["id"]).count() >= 3
        actions = [a.action for a in Activity.query.all()]
        assert "Vulnerability Analysis" in actions
        assert "Finding Status Updated" in actions


def test_finding_ownership_and_authorization_enforced(app, create_user, monkeypatch):
    create_user(full_name="Owner One", email="owner1@vulnx.local", role="user")
    create_user(full_name="Other Two", email="other2@vulnx.local", role="user")
    create_user(full_name="Admin User", email="admin4@vulnx.local", role="admin")

    owner_client = _login_as(app, "owner1@vulnx.local")
    asset = _create_asset(owner_client, name="Owner Lab Box", target="127.0.0.1")

    monkeypatch.setattr(
        assessment_service,
        "execute_tcp_service_scan",
        lambda **kwargs: [
            {
                "port_number": 80,
                "protocol": "tcp",
                "state": "open",
                "service": "http",
                "product": "Apache httpd",
                "version": "2.4.49",
                "extra_info": "",
            }
        ],
    )

    owner_token = fetch_csrf_token(owner_client, "/assessments")
    scan_resp = owner_client.post(
        "/api/assessments",
        headers={"X-CSRFToken": owner_token},
        json={"asset_id": asset["id"], "scan_profile": "quick"},
    )
    assessment_id = scan_resp.get_json()["assessment"]["id"]
    finding_id = scan_resp.get_json()["assessment"]["findings"][0]["id"]

    # Another regular user cannot see, update, or re-analyze owner1's findings
    other_client = _login_as(app, "other2@vulnx.local")
    other_token = fetch_csrf_token(other_client, "/findings")
    assert other_client.get("/api/findings").get_json()["findings"] == []
    assert other_client.get(f"/api/findings/{finding_id}").status_code == 403
    assert (
        other_client.patch(
            f"/api/findings/{finding_id}/status",
            headers={"X-CSRFToken": other_token},
            json={"status": "Resolved"},
        ).status_code
        == 403
    )
    assert (
        other_client.post(
            f"/api/assessments/{assessment_id}/analyze",
            headers={"X-CSRFToken": other_token},
        ).status_code
        == 403
    )

    # Admin can inspect and update status
    admin_client = _login_as(app, "admin4@vulnx.local")
    admin_token = fetch_csrf_token(admin_client, "/findings")
    assert len(admin_client.get("/api/findings").get_json()["findings"]) >= 1
    admin_update = admin_client.patch(
        f"/api/findings/{finding_id}/status",
        headers={"X-CSRFToken": admin_token},
        json={"status": "Under Review"},
    )
    assert admin_update.status_code == 200

    # If asset authorization is revoked, re-analysis is blocked with 403
    with app.app_context():
        orm_asset = db.session.get(Asset, asset["id"])
        orm_asset.is_authorized = False
        db.session.commit()

    revoked_resp = owner_client.post(
        f"/api/assessments/{assessment_id}/analyze",
        headers={"X-CSRFToken": owner_token},
    )
    assert revoked_resp.status_code == 403
