"""Shared fixtures for isolated in-memory Flask and SQLite tests."""

import re

import pytest

from config import Config
from vulnx import create_app
from vulnx.extensions import db
from vulnx.models import User
from vulnx.security import reset_login_rate_limits

CSRF_META_RE = re.compile(r'<meta name="csrf-token" content="([^"]+)">')


class TestingConfig(Config):
    TESTING = True
    SECRET_KEY = "test-only"
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    CSRF_ENABLED = True
    NVD_ENABLED = False


def fetch_csrf_token(client, path="/login"):
    """Load a page and extract the active session CSRF token."""
    response = client.get(path)
    match = CSRF_META_RE.search(response.get_data(as_text=True))
    assert match is not None, f"CSRF meta tag missing on {path}"
    return match.group(1)


@pytest.fixture
def app():
    reset_login_rate_limits()
    flask_app = create_app(TestingConfig)
    with flask_app.app_context():
        db.create_all()
    yield flask_app
    reset_login_rate_limits()
    with flask_app.app_context():
        db.session.remove()
        db.engine.dispose()


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def create_user(app):
    """Factory fixture to insert test users directly into in-memory SQLite."""

    def _create_user(
        full_name="Test Analyst",
        email="analyst@vulnx.local",
        password="Password123!",
        role="user",
    ):
        with app.app_context():
            user = User(full_name=full_name, email=email, role=role)
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            return user.id

    return _create_user


@pytest.fixture
def auth_client(app, create_user):
    """Return a logged-in test client backed by a standard user."""
    create_user()
    test_client = app.test_client()
    token = fetch_csrf_token(test_client, "/login")
    response = test_client.post(
        "/login",
        data={
            "csrf_token": token,
            "email": "analyst@vulnx.local",
            "password": "Password123!",
        },
        follow_redirects=False,
    )
    assert response.status_code == 302
    return test_client
