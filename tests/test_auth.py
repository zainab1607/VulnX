"""Tests for authentication, CSRF protection, authorization, and config."""

import importlib

import config as config_module
from tests.conftest import fetch_csrf_token
from vulnx.models import Activity, User


def test_register_creates_hashed_user_and_logs_activity(app, client):
    token = fetch_csrf_token(client, "/register")
    response = client.post(
        "/register",
        data={
            "csrf_token": token,
            "full_name": "Ayesha Khan",
            "email": "AYESHA@example.com",
            "password": "StrongPassword123",
            "confirm_password": "StrongPassword123",
        },
        follow_redirects=False,
    )

    assert response.status_code == 302
    assert response.headers["Location"].endswith("/login")

    with app.app_context():
        user = User.query.filter_by(email="ayesha@example.com").first()
        assert user is not None
        assert user.full_name == "Ayesha Khan"
        assert user.password_hash != "StrongPassword123"
        assert user.check_password("StrongPassword123")
        assert user.role == "user"

        activity = Activity.query.filter_by(user_id=user.id, action="User Registered").first()
        assert activity is not None


def test_register_rejects_duplicate_email_and_invalid_inputs(client, create_user):
    create_user(email="taken@example.com")
    token = fetch_csrf_token(client, "/register")

    dup_resp = client.post(
        "/register",
        data={
            "csrf_token": token,
            "full_name": "Duplicate User",
            "email": "taken@example.com",
            "password": "Password123!",
            "confirm_password": "Password123!",
        },
    )
    assert dup_resp.status_code == 400
    assert b"already exists" in dup_resp.data

    short_resp = client.post(
        "/register",
        data={
            "csrf_token": token,
            "full_name": "Short Pass",
            "email": "new@example.com",
            "password": "123",
            "confirm_password": "123",
        },
    )
    assert short_resp.status_code == 400
    assert b"between 8 and 128" in short_resp.data

    mismatch_resp = client.post(
        "/register",
        data={
            "csrf_token": token,
            "full_name": "Mismatch User",
            "email": "mismatch@example.com",
            "password": "Password123!",
            "confirm_password": "DifferentPassword123!",
        },
    )
    assert mismatch_resp.status_code == 400
    assert b"do not match" in mismatch_resp.data


def test_login_succeeds_and_rejects_invalid_credentials(app, client, create_user):
    create_user(email="student@vulnx.local", password="ValidPassword99")
    token = fetch_csrf_token(client, "/login")

    bad_resp = client.post(
        "/login",
        data={
            "csrf_token": token,
            "email": "student@vulnx.local",
            "password": "WrongPassword99",
        },
    )
    assert bad_resp.status_code == 401
    assert b"Invalid email address or password" in bad_resp.data

    ok_resp = client.post(
        "/login",
        data={
            "csrf_token": token,
            "email": "student@vulnx.local",
            "password": "ValidPassword99",
        },
        follow_redirects=False,
    )
    assert ok_resp.status_code == 302
    assert ok_resp.headers["Location"].endswith("/")

    with app.app_context():
        activity = Activity.query.filter_by(action="User Login").first()
        assert activity is not None


def test_logout_clears_session_and_logs_activity(app, auth_client):
    token = fetch_csrf_token(auth_client, "/records")
    response = auth_client.post(
        "/logout",
        data={"csrf_token": token},
        follow_redirects=False,
    )
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/login")

    # Protected route should now redirect again.
    records_resp = auth_client.get("/records", follow_redirects=False)
    assert records_resp.status_code == 302
    assert "/login" in records_resp.headers["Location"]

    with app.app_context():
        activity = Activity.query.filter_by(action="User Logout").first()
        assert activity is not None


def test_csrf_rejects_missing_or_invalid_tokens(client, auth_client):
    # Form POST without CSRF token
    resp = client.post(
        "/login",
        data={"email": "analyst@vulnx.local", "password": "Password123!"},
    )
    assert resp.status_code == 400

    # Authenticated API POST without CSRF header
    api_resp = auth_client.post(
        "/api/records",
        json={
            "title": "Blocked",
            "description": "No CSRF header",
            "category": "Network",
            "severity": "Low",
            "status": "Open",
        },
    )
    assert api_resp.status_code == 400
    assert "CSRF" in api_resp.get_json()["error"]


def test_protected_routes_require_authentication(client):
    page_resp = client.get("/records", follow_redirects=False)
    assert page_resp.status_code == 302
    assert "/login" in page_resp.headers["Location"]

    api_list_resp = client.get("/api/records")
    assert api_list_resp.status_code == 401

    token = fetch_csrf_token(client, "/login")
    api_create_resp = client.post(
        "/api/records",
        headers={"X-CSRFToken": token},
        json={
            "title": "Unauthorized",
            "description": "Should fail",
            "category": "Network",
            "severity": "High",
            "status": "Open",
        },
    )
    assert api_create_resp.status_code == 401


def test_login_ignores_unsafe_external_next_url(client, create_user):
    create_user(email="safe@vulnx.local", password="Password123!")
    token = fetch_csrf_token(client, "/login?next=https://evil.example/phish")
    response = client.post(
        "/login",
        data={
            "csrf_token": token,
            "next": "https://evil.example/phish",
            "email": "safe@vulnx.local",
            "password": "Password123!",
        },
        follow_redirects=False,
    )
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/")


def test_nmap_and_timeout_config_read_from_environment(monkeypatch):
    monkeypatch.setenv("NMAP_PATH", r"C:\Custom\nmap.exe")
    monkeypatch.setenv("SCAN_TIMEOUT", "45")
    reloaded = importlib.reload(config_module)
    try:
        assert reloaded.Config.NMAP_PATH == r"C:\Custom\nmap.exe"
        assert reloaded.Config.SCAN_TIMEOUT == 45
    finally:
        monkeypatch.delenv("NMAP_PATH", raising=False)
        monkeypatch.delenv("SCAN_TIMEOUT", raising=False)
        importlib.reload(config_module)


def test_login_rate_limiting_blocks_repeated_failures_with_429(client, create_user):
    create_user(email="brute@vulnx.local", password="CorrectPassword123!")
    token = fetch_csrf_token(client, "/login")

    for _ in range(5):
        resp = client.post(
            "/login",
            data={
                "csrf_token": token,
                "email": "brute@vulnx.local",
                "password": "WrongPassword!",
            },
        )
        assert resp.status_code == 401

    locked = client.post(
        "/login",
        data={
            "csrf_token": token,
            "email": "brute@vulnx.local",
            "password": "CorrectPassword123!",
        },
    )
    assert locked.status_code == 429
    assert b"Too many failed sign-in attempts" in locked.data


def test_csrf_token_rotates_after_successful_login(client, create_user):
    create_user(email="rotate@vulnx.local", password="CorrectPassword123!")
    pre_login_token = fetch_csrf_token(client, "/login")

    login_resp = client.post(
        "/login",
        data={
            "csrf_token": pre_login_token,
            "email": "rotate@vulnx.local",
            "password": "CorrectPassword123!",
        },
        follow_redirects=False,
    )
    assert login_resp.status_code == 302

    post_login_token = fetch_csrf_token(client, "/records")
    assert post_login_token != pre_login_token

    # Old pre-login token must now be rejected
    stale_post = client.post(
        "/api/records",
        headers={"X-CSRFToken": pre_login_token},
        json={
            "title": "Stale CSRF",
            "description": "Must fail",
            "category": "Network",
            "severity": "Low",
            "status": "Open",
        },
    )
    assert stale_post.status_code == 400
