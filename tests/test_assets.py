"""Tests for Stage 2: Network Asset Management CRUD, validation, and security."""

import pytest

from tests.conftest import fetch_csrf_token
from vulnx.extensions import db
from vulnx.models import Activity, Asset
from vulnx.services.asset_service import is_eligible_for_assessment, validate_target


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


def test_assets_page_requires_authentication(client):
    page_resp = client.get("/assets", follow_redirects=False)
    assert page_resp.status_code == 302
    assert "/login" in page_resp.headers["Location"]

    api_resp = client.get("/api/assets")
    assert api_resp.status_code == 401


def test_assets_page_and_static_assets_render_for_authenticated_user(auth_client):
    response = auth_client.get("/assets")
    assert response.status_code == 200
    assert b"Network Assets" in response.data
    assert b"assets-body" in response.data
    assert b"asset-dialog" in response.data
    assert b"type-filter" in response.data
    assert b"environment-filter" in response.data
    assert b"authorization-filter" in response.data

    css_resp = auth_client.get("/static/css/assets.css")
    assert css_resp.status_code == 200
    assert css_resp.mimetype == "text/css"

    js_resp = auth_client.get("/static/js/assets.js")
    assert js_resp.status_code == 200
    assert js_resp.mimetype in ("text/javascript", "application/javascript")


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("127.0.0.1", "127.0.0.1"),
        ("192.168.56.10", "192.168.56.10"),
        ("::1", "::1"),
        ("localhost", "localhost"),
        ("Lab-Web-01.Internal.Local", "lab-web-01.internal.local"),
    ],
)
def test_validate_target_accepts_valid_ips_and_hostnames(raw, expected):
    normalized, error = validate_target(raw)
    assert error is None
    assert normalized == expected


@pytest.mark.parametrize(
    "bad_target",
    [
        "",
        "   ",
        "http://127.0.0.1",
        "127.0.0.1:8080",
        "192.168.1.0/24",
        "999.999.999.999",
        "192.168.1",
        "0.0.0.0",
        "224.0.0.1",
        "127.0.0.1; whoami",
        "localhost && dir",
        "-badhost.local",
        "bad..host.local",
        "host with spaces",
    ],
)
def test_validate_target_rejects_malformed_and_unsafe_targets(bad_target):
    normalized, error = validate_target(bad_target)
    assert normalized is None
    assert error is not None


def test_asset_crud_stats_filters_and_activity_logging(app, auth_client):
    token = fetch_csrf_token(auth_client, "/assets")
    headers = {"X-CSRFToken": token}

    # 1. Create an authorized lab server
    create_1 = auth_client.post(
        "/api/assets",
        headers=headers,
        json={
            "name": "Local Lab Web Server",
            "target": "127.0.0.1",
            "asset_type": "Server",
            "environment": "Lab",
            "description": "Local Flask & Nmap test target",
            "is_authorized": True,
        },
    )
    assert create_1.status_code == 201
    body_1 = create_1.get_json()
    asset_1 = body_1["asset"]
    assert asset_1["is_authorized"] is True
    assert asset_1["assessment_ready"] is True
    assert body_1["stats"] == {
        "total": 1,
        "authorized": 1,
        "pending": 0,
        "environments": 1,
    }

    # 2. Create an unauthorized production database
    create_2 = auth_client.post(
        "/api/assets",
        headers=headers,
        json={
            "name": "Campus DB",
            "target": "db-01.lab.local",
            "asset_type": "Database",
            "environment": "Production",
            "description": "Pending written approval",
            "is_authorized": False,
        },
    )
    assert create_2.status_code == 201
    body_2 = create_2.get_json()
    asset_2 = body_2["asset"]
    assert asset_2["is_authorized"] is False
    assert asset_2["assessment_ready"] is False
    assert body_2["stats"] == {
        "total": 2,
        "authorized": 1,
        "pending": 1,
        "environments": 2,
    }

    # Verify assessment eligibility rule directly on ORM models
    with app.app_context():
        orm_1 = db.session.get(Asset, asset_1["id"])
        orm_2 = db.session.get(Asset, asset_2["id"])
        assert orm_1.is_eligible_for_assessment is True
        assert is_eligible_for_assessment(orm_1) is True
        assert orm_2.is_eligible_for_assessment is False
        assert is_eligible_for_assessment(orm_2) is False

    # 3. Search and filter endpoints
    filtered_auth = auth_client.get("/api/assets?authorization=authorized")
    assert filtered_auth.status_code == 200
    assert len(filtered_auth.get_json()["assets"]) == 1
    assert filtered_auth.get_json()["assets"][0]["id"] == asset_1["id"]

    filtered_search = auth_client.get("/api/assets?search=db-01&asset_type=Database&environment=Production")
    assert filtered_search.status_code == 200
    assert len(filtered_search.get_json()["assets"]) == 1
    assert filtered_search.get_json()["assets"][0]["id"] == asset_2["id"]

    # 4. View individual asset details & 404 check
    detail_resp = auth_client.get(f"/api/assets/{asset_1['id']}")
    assert detail_resp.status_code == 200
    assert detail_resp.get_json()["asset"]["target"] == "127.0.0.1"
    assert auth_client.get("/api/assets/99999").status_code == 404

    # 5. Edit asset (authorize the second asset)
    edit_resp = auth_client.put(
        f"/api/assets/{asset_2['id']}",
        headers=headers,
        json={
            "name": "Campus DB (Approved)",
            "target": "db-01.lab.local",
            "asset_type": "Database",
            "environment": "Testing",
            "description": "Approved for lab testing",
            "is_authorized": True,
        },
    )
    assert edit_resp.status_code == 200
    updated = edit_resp.get_json()["asset"]
    assert updated["name"] == "Campus DB (Approved)"
    assert updated["environment"] == "Testing"
    assert updated["is_authorized"] is True
    assert edit_resp.get_json()["stats"]["authorized"] == 2

    # 6. Delete asset
    delete_resp = auth_client.delete(f"/api/assets/{asset_1['id']}", headers=headers)
    assert delete_resp.status_code == 200
    assert delete_resp.get_json()["deleted"] is True
    assert delete_resp.get_json()["stats"]["total"] == 1

    # Confirm Activity audit trail captured all asset operations
    with app.app_context():
        actions = [entry.action for entry in Activity.query.order_by(Activity.id).all()]
        assert "Asset Created" in actions
        assert "Asset Updated" in actions
        assert "Asset Deleted" in actions


def test_asset_api_rejects_invalid_inputs_and_missing_csrf(auth_client):
    # Missing CSRF token
    no_csrf = auth_client.post(
        "/api/assets",
        json={
            "name": "No CSRF",
            "target": "127.0.0.1",
            "asset_type": "Server",
            "environment": "Lab",
            "is_authorized": True,
        },
    )
    assert no_csrf.status_code == 400

    token = fetch_csrf_token(auth_client, "/assets")
    headers = {"X-CSRFToken": token}

    bad_target = auth_client.post(
        "/api/assets",
        headers=headers,
        json={
            "name": "Bad Target",
            "target": "127.0.0.1; rm -rf /",
            "asset_type": "Server",
            "environment": "Lab",
            "is_authorized": False,
        },
    )
    assert bad_target.status_code == 400

    bad_type = auth_client.post(
        "/api/assets",
        headers=headers,
        json={
            "name": "Bad Type",
            "target": "127.0.0.1",
            "asset_type": "Firewall",
            "environment": "Lab",
            "is_authorized": False,
        },
    )
    assert bad_type.status_code == 400

    bad_env = auth_client.post(
        "/api/assets",
        headers=headers,
        json={
            "name": "Bad Env",
            "target": "127.0.0.1",
            "asset_type": "Server",
            "environment": "Staging",
            "is_authorized": False,
        },
    )
    assert bad_env.status_code == 400


def test_asset_modification_restricted_to_owner_or_admin(app, create_user):
    create_user(full_name="Asset Owner", email="assetowner@vulnx.local", role="user")
    create_user(full_name="Other Analyst", email="otheranalyst@vulnx.local", role="user")
    create_user(full_name="Workspace Admin", email="assetadmin@vulnx.local", role="admin")

    owner_client = _login_as(app, "assetowner@vulnx.local")
    owner_token = fetch_csrf_token(owner_client, "/assets")
    created = owner_client.post(
        "/api/assets",
        headers={"X-CSRFToken": owner_token},
        json={
            "name": "Owner Router",
            "target": "192.168.1.1",
            "asset_type": "Router",
            "environment": "Lab",
            "description": "Lab gateway",
            "is_authorized": True,
        },
    )
    asset_id = created.get_json()["asset"]["id"]

    other_client = _login_as(app, "otheranalyst@vulnx.local")
    other_token = fetch_csrf_token(other_client, "/assets")
    assert other_client.get("/api/assets").get_json()["assets"] == []
    assert other_client.get(f"/api/assets/{asset_id}").status_code == 403
    assert (
        other_client.put(
            f"/api/assets/{asset_id}",
            headers={"X-CSRFToken": other_token},
            json={
                "name": "Tampered",
                "target": "192.168.1.1",
                "asset_type": "Router",
                "environment": "Lab",
                "is_authorized": False,
            },
        ).status_code
        == 403
    )
    assert (
        other_client.delete(
            f"/api/assets/{asset_id}",
            headers={"X-CSRFToken": other_token},
        ).status_code
        == 403
    )

    admin_client = _login_as(app, "assetadmin@vulnx.local")
    admin_token = fetch_csrf_token(admin_client, "/assets")
    assert (
        admin_client.delete(
            f"/api/assets/{asset_id}",
            headers={"X-CSRFToken": admin_token},
        ).status_code
        == 200
    )
