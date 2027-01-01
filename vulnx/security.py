"""Session-based CSRF protection, login rate limiting, and safe redirect helpers."""

import hmac
import secrets
import time
from collections import defaultdict, deque
from urllib.parse import urlsplit

from flask import current_app, jsonify, request, session

CSRF_SESSION_KEY = "_csrf_token"
PROTECTED_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

_failed_login_attempts = defaultdict(deque)


def generate_csrf_token():
    """Return the current session CSRF token, creating one if needed."""
    token = session.get(CSRF_SESSION_KEY)
    if not token:
        token = secrets.token_urlsafe(32)
        session[CSRF_SESSION_KEY] = token
    return token


def rotate_csrf_token():
    """Generate and store a fresh CSRF token (e.g. after authentication)."""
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


def _prune_attempts(key, now, window_seconds):
    bucket = _failed_login_attempts[key]
    cutoff = now - window_seconds
    while bucket and bucket[0] < cutoff:
        bucket.popleft()
    if not bucket:
        _failed_login_attempts.pop(key, None)
        return 0
    return len(bucket)


def is_login_rate_limited(client_ip, email):
    """Return True if failed login attempts exceed the configured window limit."""
    max_attempts = int(current_app.config.get("LOGIN_RATE_LIMIT_MAX_ATTEMPTS", 5))
    window_seconds = int(current_app.config.get("LOGIN_RATE_LIMIT_WINDOW_SECONDS", 300))
    now = time.monotonic()
    ip_key = f"ip:{client_ip}"
    acct_key = f"acct:{client_ip}:{(email or '').strip().lower()}"

    acct_count = _prune_attempts(acct_key, now, window_seconds)
    ip_count = _prune_attempts(ip_key, now, window_seconds)
    return acct_count >= max_attempts or ip_count >= (max_attempts * 3)


def record_failed_login(client_ip, email):
    """Record a failed login timestamp for sliding-window rate limiting."""
    now = time.monotonic()
    _failed_login_attempts[f"ip:{client_ip}"].append(now)
    _failed_login_attempts[f"acct:{client_ip}:{(email or '').strip().lower()}"].append(now)


def clear_failed_logins(client_ip, email):
    """Clear per-account failed attempts after a successful login."""
    _failed_login_attempts.pop(f"acct:{client_ip}:{(email or '').strip().lower()}", None)


def reset_login_rate_limits():
    """Clear all tracked login attempts (primarily for isolated test runs)."""
    _failed_login_attempts.clear()


def is_safe_redirect_url(target):
    """Allow redirects only to relative paths on this application."""
    if not target or not target.startswith("/") or target.startswith("//"):
        return False
    parts = urlsplit(target)
    return not parts.scheme and not parts.netloc
