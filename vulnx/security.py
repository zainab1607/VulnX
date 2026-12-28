"""Session-based CSRF protection and safe redirect helpers."""

import hmac
import secrets
from urllib.parse import urlsplit

from flask import current_app, jsonify, request, session

CSRF_SESSION_KEY = "_csrf_token"
PROTECTED_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def generate_csrf_token():
    """Return the current session CSRF token, creating one if needed."""
    token = session.get(CSRF_SESSION_KEY)
    if not token:
        token = secrets.token_urlsafe(32)
        session[CSRF_SESSION_KEY] = token
    return token


def validate_csrf_token(submitted_token):
    """Compare a submitted token with the session token in constant time."""
    expected = session.get(CSRF_SESSION_KEY)
    if not expected or not submitted_token:
        return False
    return hmac.compare_digest(str(expected), str(submitted_token))


def enforce_csrf():
    """Reject state-changing requests that lack a valid CSRF token."""
    if not current_app.config.get("CSRF_ENABLED", True):
        return None
    if request.method not in PROTECTED_METHODS:
        return None

    submitted = request.form.get("csrf_token") or request.headers.get("X-CSRFToken")
    if validate_csrf_token(submitted):
        return None

    message = "Invalid or missing CSRF token."
    if request.path.startswith("/api/") or request.is_json:
        return jsonify({"error": message}), 400
    return message, 400


def is_safe_redirect_url(target):
    """Allow redirects only to relative paths on this application."""
    if not target or not target.startswith("/") or target.startswith("//"):
        return False
    parts = urlsplit(target)
    return not parts.scheme and not parts.netloc
