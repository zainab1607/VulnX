"""Validation, authorization, and SQLite CRUD helpers for network assets."""

import ipaddress
import re

from sqlalchemy import func, or_
from sqlalchemy.orm import joinedload

from ..extensions import db
from ..models import Activity, Asset

VALID_ASSET_TYPES = ("Server", "Workstation", "Router", "Database", "Other")
VALID_ENVIRONMENTS = ("Production", "Development", "Testing", "Lab")

HOSTNAME_LABEL_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")
FORBIDDEN_TARGET_CHARS = set(" \t\r\n/\\:;@?#&|$`<>'\"()*![]{}~^")


def validate_target(raw_target):
    """Validate and normalize an IPv4/IPv6 address or RFC 1123 hostname.

    Returns (normalized_target, error_message).
    """
    if raw_target is None:
        return None, "IP address or hostname is required."

    cleaned = str(raw_target).strip()
    if not cleaned:
        return None, "IP address or hostname is required."
    if len(cleaned) > 253:
        return None, "Target must be at most 253 characters."
    if any(ch.isspace() for ch in cleaned):
        return (
            None,
            "Enter a valid IP address or hostname only (no spaces, schemes, ports, or paths).",
        )

    # 1. Try IPv4 or IPv6 address first (IPv6 legitimately uses colons, e.g. ::1).
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if ip_obj.is_unspecified or ip_obj.is_multicast:
            return None, "Unspecified or multicast IP addresses are not valid asset targets."
        return str(ip_obj), None

    # 2. Reject schemes, ports, paths, and shell metacharacters for hostnames.
    if any(ch in FORBIDDEN_TARGET_CHARS for ch in cleaned):
        return (
            None,
            "Enter a valid IP address or hostname only (no spaces, schemes, ports, or paths).",
        )

    # 2. Otherwise validate as a hostname (single label like 'localhost' or dotted domain).
    if cleaned.startswith(".") or cleaned.endswith(".") or ".." in cleaned:
        return None, "Enter a valid IP address or hostname."

    labels = cleaned.split(".")
    if any(not HOSTNAME_LABEL_RE.match(label) for label in labels):
        return None, "Enter a valid IP address or hostname."

    # Reject numeric-only last labels (e.g. '999.999.999.999' or '192.168.1').
    if labels[-1].isdigit():
        return None, "Enter a valid IPv4/IPv6 address or hostname."

    return cleaned.lower(), None


def parse_authorization_flag(value):
    """Convert JSON booleans or form checkbox values into a strict bool."""
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in ("true", "1", "yes", "on"):
            return True
        if lowered in ("false", "0", "no", "off", ""):
            return False
    return None


def can_modify_asset(user, asset):
    """Allow edits and deletes only for the asset owner or an admin."""
    return user.is_authenticated and (
        asset.owner_id == user.id or user.role == "admin"
    )


def is_eligible_for_assessment(asset):
    """Confirm an asset is explicitly authorized before any future assessment."""
    return asset is not None and bool(asset.is_authorized)


def serialize_asset(asset, user):
    """Convert an Asset ORM object into a JSON-safe dictionary."""
    created_at = (
        asset.created_at.strftime("%d %b %Y, %H:%M") if asset.created_at else ""
    )
    return {
        "id": asset.id,
        "name": asset.name,
        "target": asset.target,
        "asset_type": asset.asset_type,
        "environment": asset.environment,
        "description": asset.description,
        "is_authorized": bool(asset.is_authorized),
        "assessment_ready": is_eligible_for_assessment(asset),
        "owner": asset.owner.full_name if asset.owner else "Unknown",
        "owner_id": asset.owner_id,
        "created_at": created_at,
        "can_edit": can_modify_asset(user, asset),
    }


def validate_asset_payload(payload):
    """Validate incoming create/update asset fields."""
    if not isinstance(payload, dict):
        return None, "Invalid request payload."

    name = str(payload.get("name", "")).strip()
    description = str(payload.get("description", "")).strip()
    asset_type = str(payload.get("asset_type", "")).strip()
    environment = str(payload.get("environment", "")).strip()
    target, target_error = validate_target(payload.get("target"))
    is_authorized = parse_authorization_flag(payload.get("is_authorized", False))

    if not name or len(name) > 120:
        return None, "Asset name is required and must be at most 120 characters."
    if target_error:
        return None, target_error
    if asset_type not in VALID_ASSET_TYPES:
        return (
            None,
            f"Asset type must be one of: {', '.join(VALID_ASSET_TYPES)}.",
        )
    if environment not in VALID_ENVIRONMENTS:
        return (
            None,
            f"Environment must be one of: {', '.join(VALID_ENVIRONMENTS)}.",
        )
    if len(description) > 2000:
        return None, "Description must be at most 2000 characters."
    if is_authorized is None:
        return None, "Authorization confirmation must be true or false."

    return {
        "name": name,
        "target": target,
        "asset_type": asset_type,
        "environment": environment,
        "description": description,
        "is_authorized": is_authorized,
    }, None


def get_asset_stats(user=None):
    """Calculate live asset summary statistics directly from SQLite."""
    base_query = db.session.query(Asset)
    if user is not None and user.role != "admin":
        base_query = base_query.filter(Asset.owner_id == user.id)

    total = base_query.count()
    authorized = base_query.filter(Asset.is_authorized.is_(True)).count()
    env_query = db.session.query(func.count(func.distinct(Asset.environment)))
    if user is not None and user.role != "admin":
        env_query = env_query.filter(Asset.owner_id == user.id)
    environments = env_query.scalar() or 0
    return {
        "total": total,
        "authorized": authorized,
        "pending": total - authorized,
        "environments": environments,
    }


def list_assets(search="", asset_type="", environment="", authorization="", user=None):
    """Fetch assets newest first, scoped by ownership (admin sees all)."""
    query = Asset.query.options(joinedload(Asset.owner))
    if user is not None and user.role != "admin":
        query = query.filter(Asset.owner_id == user.id)
    term = search.strip()
    if term:
        pattern = f"%{term}%"
        query = query.filter(
            or_(
                Asset.name.ilike(pattern),
                Asset.target.ilike(pattern),
                Asset.description.ilike(pattern),
            )
        )
    if asset_type.strip():
        query = query.filter(Asset.asset_type == asset_type.strip())
    if environment.strip():
        query = query.filter(Asset.environment == environment.strip())

    auth_filter = authorization.strip().lower()
    if auth_filter == "authorized":
        query = query.filter(Asset.is_authorized.is_(True))
    elif auth_filter == "unauthorized":
        query = query.filter(Asset.is_authorized.is_(False))

    return query.order_by(Asset.created_at.desc(), Asset.id.desc()).all()


def get_asset(asset_id):
    """Return a single Asset with its owner loaded, or None."""
    return (
        Asset.query.options(joinedload(Asset.owner))
        .filter(Asset.id == asset_id)
        .first()
    )


def create_asset(user, cleaned_data):
    """Create an Asset and record the operation in Activity."""
    asset = Asset(owner_id=user.id, **cleaned_data)
    db.session.add(asset)
    db.session.flush()
    auth_label = "Authorized" if asset.is_authorized else "Pending Authorization"
    db.session.add(
        Activity(
            user_id=user.id,
            action="Asset Created",
            description=(
                f"Added asset '{asset.name}' ({asset.target}, "
                f"{asset.asset_type}, {asset.environment}, {auth_label})."
            ),
        )
    )
    db.session.commit()
    return get_asset(asset.id)


def update_asset(user, asset, cleaned_data):
    """Update an existing Asset and record the operation in Activity."""
    asset.name = cleaned_data["name"]
    asset.target = cleaned_data["target"]
    asset.asset_type = cleaned_data["asset_type"]
    asset.environment = cleaned_data["environment"]
    asset.description = cleaned_data["description"]
    asset.is_authorized = cleaned_data["is_authorized"]
    auth_label = "Authorized" if asset.is_authorized else "Pending Authorization"
    db.session.add(
        Activity(
            user_id=user.id,
            action="Asset Updated",
            description=(
                f"Updated asset '{asset.name}' ({asset.target}, "
                f"{asset.environment}, {auth_label})."
            ),
        )
    )
    db.session.commit()
    return get_asset(asset.id)


def delete_asset(user, asset):
    """Delete an Asset and record the deletion in Activity."""
    name = asset.name
    target = asset.target
    db.session.delete(asset)
    db.session.add(
        Activity(
            user_id=user.id,
            action="Asset Deleted",
            description=f"Deleted asset '{name}' ({target}).",
        )
    )
    db.session.commit()
