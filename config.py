import os


def _get_int_env(name, default):
    value = os.environ.get(name)
    if value is None:
        return default
    try:
        parsed = int(value)
        return parsed if parsed > 0 else default
    except ValueError:
        return default


class Config:
    # Set SECRET_KEY in the environment for persistent sessions.
    SECRET_KEY = os.environ.get("SECRET_KEY") or os.urandom(32)
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL") or "sqlite:///vulnx.db"
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Session and CSRF protection defaults.
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "").lower() in (
        "1",
        "true",
        "yes",
    )
    CSRF_ENABLED = True
    LOGIN_RATE_LIMIT_MAX_ATTEMPTS = _get_int_env("LOGIN_RATE_LIMIT_MAX_ATTEMPTS", 5)
    LOGIN_RATE_LIMIT_WINDOW_SECONDS = _get_int_env("LOGIN_RATE_LIMIT_WINDOW_SECONDS", 300)

    # Environment-based Nmap configuration.
    NMAP_PATH = os.environ.get("NMAP_PATH", r"D:\Tools\Nmap\nmap.exe")
    SCAN_TIMEOUT = _get_int_env("SCAN_TIMEOUT", 120)
    ALLOWED_SCAN_TARGETS = os.environ.get("ALLOWED_SCAN_TARGETS", "")

    # Environment-based NVD CVE lookup configuration (with offline fallback).
    NVD_ENABLED = os.environ.get("NVD_ENABLED", "true").lower() in ("1", "true", "yes")
    NVD_API_URL = os.environ.get(
        "NVD_API_URL", "https://services.nvd.nist.gov/rest/json/cves/2.0"
    )
    NVD_API_KEY = os.environ.get("NVD_API_KEY", "")
    NVD_TIMEOUT = _get_int_env("NVD_TIMEOUT", 6)

