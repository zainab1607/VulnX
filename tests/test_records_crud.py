"""Tests for SQLite-backed Records CRUD, validation, authorization, and Activity logging."""

from tests.conftest import fetch_csrf_token
from vulnx.models import Activity, Record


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


def test_records_crud_lifecycle_and_activity_logging(app, auth_client):
    token = fetch_csrf_token(auth_client, "/records")
    headers = {"X-CSRFToken": token}

    # 1. Create
    create_resp = auth_client.post(
        "/api/records",
        headers=headers,
        json={
            "title": "Exposed Telnet Port",
            "description": "Port 23 open on lab host 127.0.0.1.",
            "category": "Network",
            "severity": "Critical",
            "status": "Open",
        },
    )
    assert create_resp.status_code == 201
    created = create_resp.get_json()["record"]
    record_id = created["id"]
    assert created["title"] == "Exposed Telnet Port"
    assert created["severity"] == "Critical"
    assert created["status"] == "Open"

    # 2. List & View
    list_resp = auth_client.get("/api/records?severity=Critical&status=Open")
    assert list_resp.status_code == 200
    items = list_resp.get_json()["records"]
    assert len(items) == 1
    assert items[0]["id"] == record_id

    view_resp = auth_client.get(f"/api/records/{record_id}")
    assert view_resp.status_code == 200
    assert view_resp.get_json()["record"]["description"] == "Port 23 open on lab host 127.0.0.1."

    # 3. Edit
    edit_resp = auth_client.put(
        f"/api/records/{record_id}",
        headers=headers,
        json={
            "title": "Telnet Disabled",
            "description": "Disabled Telnet and enabled SSH.",
            "category": "Network",
            "severity": "High",
            "status": "Resolved",
        },
    )
    assert edit_resp.status_code == 200
    updated = edit_resp.get_json()["record"]
    assert updated["title"] == "Telnet Disabled"
    assert updated["severity"] == "High"
    assert updated["status"] == "Resolved"

    # 4. Delete
    delete_resp = auth_client.delete(f"/api/records/{record_id}", headers=headers)
    assert delete_resp.status_code == 200
    assert delete_resp.get_json()["deleted"] is True

    # Confirm deleted in DB and all 3 CRUD actions recorded in Activity.
    with app.app_context():
        assert Record.query.count() == 0
        actions = [entry.action for entry in Activity.query.order_by(Activity.id).all()]
        assert "Record Created" in actions
        assert "Record Updated" in actions
        assert "Record Deleted" in actions


def test_records_validation_enforces_severity_and_status(auth_client):
    token = fetch_csrf_token(auth_client, "/records")
    headers = {"X-CSRFToken": token}

    bad_severity = auth_client.post(
        "/api/records",
        headers=headers,
        json={
            "title": "Bad Severity",
            "description": "Testing invalid severity",
            "category": "System",
            "severity": "Extreme",
            "status": "Open",
        },
    )
    assert bad_severity.status_code == 400
    assert "Severity" in bad_severity.get_json()["error"]

    bad_status = auth_client.post(
        "/api/records",
        headers=headers,
        json={
            "title": "Bad Status",
            "description": "Testing invalid status",
            "category": "System",
            "severity": "Medium",
            "status": "Complete",
        },
    )
    assert bad_status.status_code == 400
    assert "Status" in bad_status.get_json()["error"]

    missing_desc = auth_client.post(
        "/api/records",
        headers=headers,
        json={
            "title": "Missing Description",
            "description": "   ",
            "category": "System",
            "severity": "Low",
            "status": "Open",
        },
    )
    assert missing_desc.status_code == 400
    assert "Description" in missing_desc.get_json()["error"]


def test_record_modification_restricted_to_owner_or_admin(app, create_user):
    create_user(full_name="Owner User", email="owner@vulnx.local", role="user")
    create_user(full_name="Other User", email="other@vulnx.local", role="user")
    create_user(full_name="Admin User", email="admin@vulnx.local", role="admin")

    owner_client = _login_as(app, "owner@vulnx.local")
    owner_token = fetch_csrf_token(owner_client, "/records")
    create_resp = owner_client.post(
        "/api/records",
        headers={"X-CSRFToken": owner_token},
        json={
            "title": "Owner Finding",
            "description": "Created by owner",
            "category": "Configuration",
            "severity": "Medium",
            "status": "In Progress",
        },
    )
    record_id = create_resp.get_json()["record"]["id"]

    # Another regular user cannot list, view, edit, or delete owner's record,
    # nor see it on their dashboard.
    other_client = _login_as(app, "other@vulnx.local")
    other_token = fetch_csrf_token(other_client, "/records")
    assert other_client.get("/api/records").get_json()["records"] == []
    assert other_client.get(f"/api/records/{record_id}").status_code == 403
    assert b"Owner Finding" not in other_client.get("/").data

    edit_denied = other_client.put(
        f"/api/records/{record_id}",
        headers={"X-CSRFToken": other_token},
        json={
            "title": "Hijacked",
            "description": "Should fail",
            "category": "Configuration",
            "severity": "Low",
            "status": "Resolved",
        },
    )
    assert edit_denied.status_code == 403

    delete_denied = other_client.delete(
        f"/api/records/{record_id}",
        headers={"X-CSRFToken": other_token},
    )
    assert delete_denied.status_code == 403

    # Admin user can list, view, and delete it.
    admin_client = _login_as(app, "admin@vulnx.local")
    admin_token = fetch_csrf_token(admin_client, "/records")
    assert len(admin_client.get("/api/records").get_json()["records"]) == 1
    assert admin_client.get(f"/api/records/{record_id}").status_code == 200
    admin_delete = admin_client.delete(
        f"/api/records/{record_id}",
        headers={"X-CSRFToken": admin_token},
    )
    assert admin_delete.status_code == 200


def test_dashboard_displays_live_records_when_authenticated(client, auth_client):
    token = fetch_csrf_token(auth_client, "/records")
    auth_client.post(
        "/api/records",
        headers={"X-CSRFToken": token},
        json={
            "title": "SQLite Live Check",
            "description": "Verify dashboard pulls live record",
            "category": "Web Application",
            "severity": "Low",
            "status": "Resolved",
        },
    )

    anon_dash = client.get("/")
    assert anon_dash.status_code == 200
    assert b"Sign in required" in anon_dash.data
    assert b"Sample data" not in anon_dash.data
    assert b"SQLite Live Check" not in anon_dash.data

    auth_dash = auth_client.get("/")
    assert auth_dash.status_code == 200
    assert b"Live data" in auth_dash.data
    assert b"SQLite Live Check" in auth_dash.data
    assert b"Resolved" in auth_dash.data

    # Also verify API preserves 'Resolved' without rewriting it to 'Completed'
    analytics = auth_client.get("/api/dashboard/analytics").get_json()
    assert analytics["records"][0]["status"] == "Resolved"
