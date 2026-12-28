"""Tests for Stage 3: Nmap Network Assessment & Port/Service Discovery."""

import pytest
from python_nmap import nmap

from tests.conftest import fetch_csrf_token
from vulnx.extensions import db
from vulnx.models import Activity, Assessment, Asset, PortResult
from vulnx.services import assessment_service
from vulnx.services.assessment_service import validate_assessment_target
from vulnx.services.nmap_service import (
    NmapExecutionError,
    execute_tcp_service_scan,
)


class FakeHostResult(dict):
    def all_protocols(self):
        return list(self.keys())


class FakePortScanner:
    """Mock python-nmap PortScanner for fast, deterministic offline tests."""

    def __init__(self, hosts_data=None, error=None):
        self._hosts_data = hosts_data or {}
        self._error = error
        self.last_scan_kwargs = None
        self.search_path = None

    def __call__(self, nmap_search_path=()):
        self.search_path = nmap_search_path
        return self

    def scan(self, **kwargs):
        self.last_scan_kwargs = kwargs
        if self._error is not None:
            raise self._error
        return {"scan": self._hosts_data}

    def all_hosts(self):
        return list(self._hosts_data.keys())

    def __getitem__(self, host):
        return FakeHostResult(self._hosts_data[host])


def _create_asset_via_api(
    auth_client,
    name="Local Lab Server",
    target="127.0.0.1",
    environment="Lab",
    is_authorized=True,
):
    token = fetch_csrf_token(auth_client, "/assets")
    resp = auth_client.post(
        "/api/assets",
        headers={"X-CSRFToken": token},
        json={
            "name": name,
            "target": target,
            "asset_type": "Server",
            "environment": environment,
            "description": "Test asset",
            "is_authorized": is_authorized,
        },
    )
    assert resp.status_code == 201
    return resp.get_json()["asset"]


def test_assessments_routes_require_authentication(client):
    assert client.get("/assessments", follow_redirects=False).status_code == 302
    assert client.get("/assessments/1", follow_redirects=False).status_code == 302
    assert client.get("/api/assessments").status_code == 401


def test_assessments_page_and_static_assets_render(auth_client):
    resp = auth_client.get("/assessments")
    assert resp.status_code == 200
    assert b"Network Assessments" in resp.data
    assert b"start-assessment-btn" in resp.data
    assert b"assessment-asset" in resp.data
    assert b"assessments-history-body" in resp.data

    css_resp = auth_client.get("/static/css/assessments.css")
    assert css_resp.status_code == 200
    assert css_resp.mimetype == "text/css"

    js_resp = auth_client.get("/static/js/assessments.js")
    assert js_resp.status_code == 200
    assert js_resp.mimetype in ("text/javascript", "application/javascript")


def test_nmap_service_parses_mocked_tcp_service_scan_and_uses_safe_flags():
    fake = FakePortScanner(
        hosts_data={
            "127.0.0.1": {
                "tcp": {
                    5000: {
                        "state": "open",
                        "name": "http",
                        "product": "Werkzeug httpd",
                        "version": "3.1.9",
                        "extrainfo": "Python 3.14",
                    },
                    22: {
                        "state": "open",
                        "name": "ssh",
                        "product": "OpenSSH",
                        "version": "9.6",
                        "extrainfo": "",
                    },
                }
            }
        }
    )

    results = execute_tcp_service_scan(
        target="127.0.0.1",
        scan_profile="quick",
        nmap_path=r"D:\Tools\Nmap\nmap.exe",
        timeout=60,
        scanner_factory=fake,
    )

    assert fake.last_scan_kwargs["hosts"] == "127.0.0.1"
    assert fake.last_scan_kwargs["sudo"] is False
    assert fake.last_scan_kwargs["timeout"] == 60
    assert "-sT" in fake.last_scan_kwargs["arguments"]
    assert "-sV" in fake.last_scan_kwargs["arguments"]
    assert "-sS" not in fake.last_scan_kwargs["arguments"]
    assert "--script" not in fake.last_scan_kwargs["arguments"]

    assert len(results) == 2
    assert results[0]["port_number"] == 22
    assert results[0]["service"] == "ssh"
    assert results[0]["product"] == "OpenSSH"
    assert results[1]["port_number"] == 5000
    assert results[1]["service"] == "http"
    assert results[1]["version"] == "3.1.9"


def test_nmap_service_handles_missing_binary_and_scanner_errors():
    with pytest.raises(NmapExecutionError, match="not found"):
        execute_tcp_service_scan(
            target="127.0.0.1",
            nmap_path=r"Z:\NonExistent\nmap.exe",
        )

    err_scanner = FakePortScanner(error=nmap.PortScannerError("nmap crashed"))
    with pytest.raises(NmapExecutionError, match="Nmap scan failed"):
        execute_tcp_service_scan(target="127.0.0.1", scanner_factory=err_scanner)

    timeout_scanner = FakePortScanner(error=TimeoutError("timed out"))
    with pytest.raises(NmapExecutionError, match="timed out"):
        execute_tcp_service_scan(
            target="127.0.0.1", timeout=30, scanner_factory=timeout_scanner
        )


@pytest.mark.parametrize(
    "allowed_target",
    ["127.0.0.1", "::1", "localhost", "192.168.56.10", "10.0.0.5", "lab-web.local"],
)
def test_validate_assessment_target_permits_localhost_and_lab_targets(allowed_target):
    normalized, error = validate_assessment_target(allowed_target)
    assert error is None
    assert normalized == allowed_target


@pytest.mark.parametrize(
    "blocked_target",
    ["8.8.8.8", "1.1.1.1", "example.com", "scanme.nmap.org", "127.0.0.1; calc"],
)
def test_validate_assessment_target_blocks_public_and_unsafe_targets(blocked_target):
    normalized, error = validate_assessment_target(blocked_target)
    assert normalized is None
    assert error is not None


def test_start_assessment_persists_ports_activity_and_renders_detail_page(
    app, auth_client, monkeypatch
):
    asset = _create_asset_via_api(auth_client, target="127.0.0.1", is_authorized=True)

    def mock_runner(target, scan_profile, nmap_path, timeout):
        assert target == "127.0.0.1"
        assert scan_profile == "quick"
        return [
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
                "port_number": 5000,
                "protocol": "tcp",
                "state": "open",
                "service": "http",
                "product": "Werkzeug httpd",
                "version": "3.1.9",
                "extra_info": "Python 3.14",
            },
        ]

    monkeypatch.setattr(assessment_service, "execute_tcp_service_scan", mock_runner)

    token = fetch_csrf_token(auth_client, "/assessments")
    resp = auth_client.post(
        "/api/assessments",
        headers={"X-CSRFToken": token},
        json={"asset_id": asset["id"], "scan_profile": "quick"},
    )
    assert resp.status_code == 201
    payload = resp.get_json()
    assessment = payload["assessment"]
    assert assessment["status"] == "Completed"
    assert assessment["open_ports"] == 2
    assert len(assessment["ports"]) == 2
    assert payload["stats"]["completed"] == 1
    assert payload["stats"]["open_ports"] == 2

    # Check persistence in SQLite + Activity log
    with app.app_context():
        saved = db.session.get(Assessment, assessment["id"])
        assert saved is not None
        assert saved.status == "Completed"
        assert saved.completed_at is not None
        assert PortResult.query.filter_by(assessment_id=saved.id).count() == 2
        actions = [a.action for a in Activity.query.all()]
        assert "Assessment Started" in actions
        assert "Assessment Completed" in actions

    # Check detail HTML page & detail JSON endpoint
    detail_page = auth_client.get(f"/assessments/{assessment['id']}")
    assert detail_page.status_code == 200
    assert b"nginx 1.24.0" in detail_page.data
    assert b"Werkzeug httpd 3.1.9 (Python 3.14)" in detail_page.data

    detail_api = auth_client.get(f"/api/assessments/{assessment['id']}")
    assert detail_api.status_code == 200
    assert detail_api.get_json()["assessment"]["id"] == assessment["id"]


def test_assessment_authorization_and_raw_argument_protections(
    auth_client, monkeypatch
):
    unauth_asset = _create_asset_via_api(
        auth_client,
        name="Unapproved Host",
        target="127.0.0.1",
        is_authorized=False,
    )
    public_asset = _create_asset_via_api(
        auth_client,
        name="Public DNS",
        target="8.8.8.8",
        environment="Production",
        is_authorized=True,
    )
    valid_asset = _create_asset_via_api(
        auth_client,
        name="Valid Localhost",
        target="127.0.0.1",
        is_authorized=True,
    )

    called = False

    def fail_if_called(**kwargs):
        nonlocal called
        called = True
        return []

    monkeypatch.setattr(assessment_service, "execute_tcp_service_scan", fail_if_called)

    token = fetch_csrf_token(auth_client, "/assessments")
    headers = {"X-CSRFToken": token}

    # Missing CSRF rejected
    assert (
        auth_client.post(
            "/api/assessments",
            json={"asset_id": valid_asset["id"], "scan_profile": "quick"},
        ).status_code
        == 400
    )

    # Unauthorized asset blocked with 403
    unauth_resp = auth_client.post(
        "/api/assessments",
        headers=headers,
        json={"asset_id": unauth_asset["id"], "scan_profile": "quick"},
    )
    assert unauth_resp.status_code == 403
    assert "not explicitly authorized" in unauth_resp.get_json()["error"]

    # Public IP blocked with 400
    public_resp = auth_client.post(
        "/api/assessments",
        headers=headers,
        json={"asset_id": public_asset["id"], "scan_profile": "quick"},
    )
    assert public_resp.status_code == 400
    assert "Public IP" in public_resp.get_json()["error"]

    # Raw Nmap arguments rejected with 400
    raw_args_resp = auth_client.post(
        "/api/assessments",
        headers=headers,
        json={
            "asset_id": valid_asset["id"],
            "scan_profile": "quick",
            "arguments": "-sS -T5 --script vuln",
        },
    )
    assert raw_args_resp.status_code == 400
    assert "not permitted" in raw_args_resp.get_json()["error"]

    assert called is False


def test_scanner_failure_persists_failed_assessment_and_error_details(
    app, auth_client, monkeypatch
):
    asset = _create_asset_via_api(auth_client, target="127.0.0.1", is_authorized=True)

    def broken_runner(**kwargs):
        raise NmapExecutionError("Nmap executable not found at configured path.")

    monkeypatch.setattr(assessment_service, "execute_tcp_service_scan", broken_runner)

    token = fetch_csrf_token(auth_client, "/assessments")
    resp = auth_client.post(
        "/api/assessments",
        headers={"X-CSRFToken": token},
        json={"asset_id": asset["id"], "scan_profile": "quick"},
    )
    assert resp.status_code == 502
    data = resp.get_json()
    assert data["assessment"]["status"] == "Failed"
    assert "not found" in data["assessment"]["error_message"]
    assert data["stats"]["failed"] == 1

    # Error detail should also appear on the assessment detail page
    detail = auth_client.get(f"/assessments/{data['assessment']['id']}")
    assert detail.status_code == 200
    assert b"Nmap executable not found" in detail.data

    with app.app_context():
        assert Activity.query.filter_by(action="Assessment Failed").count() == 1

    # Deleting the asset cascades assessments cleanly without FK errors
    del_resp = auth_client.delete(
        f"/api/assets/{asset['id']}", headers={"X-CSRFToken": token}
    )
    assert del_resp.status_code == 200
    with app.app_context():
        assert Asset.query.count() == 0
        assert Assessment.query.count() == 0
