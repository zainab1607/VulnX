"""Database CRUD and validation helpers for workspace records."""

from sqlalchemy import or_
from sqlalchemy.orm import joinedload

from ..extensions import db
from ..models import Activity, Record

VALID_SEVERITIES = ("Critical", "High", "Medium", "Low")
VALID_STATUSES = ("Open", "In Progress", "Resolved")
DEFAULT_CATEGORIES = (
    "Network",
    "Web Application",
    "System",
    "Configuration",
    "Access Control",
    "General",
)


def can_modify_record(user, record):
    """Allow edits/deletes only for the record owner or an admin."""
    return user.is_authenticated and (
        record.user_id == user.id or user.role == "admin"
    )


def serialize_record(record, user):
    """Convert a Record ORM object into a JSON-safe dictionary."""
    created_at = (
        record.created_at.strftime("%d %b %Y, %H:%M") if record.created_at else ""
    )
    return {
        "id": record.id,
        "title": record.title,
        "description": record.description,
        "category": record.category,
        "severity": record.severity,
        "status": record.status,
        "created_at": created_at,
        "owner": record.user.full_name if record.user else "Unknown",
        "user_id": record.user_id,
        "can_edit": can_modify_record(user, record),
    }


def validate_record_payload(payload):
    """Validate incoming create/update record data against database rules."""
    if not isinstance(payload, dict):
        return None, "Invalid request payload."

    title = str(payload.get("title", "")).strip()
    description = str(payload.get("description", "")).strip()
    category = str(payload.get("category", "")).strip()
    severity = str(payload.get("severity", "")).strip()
    status = str(payload.get("status", "Open")).strip()

    if not title or len(title) > 200:
        return None, "Title is required and must be at most 200 characters."
    if not description or len(description) > 2000:
        return None, "Description is required and must be at most 2000 characters."
    if not category or len(category) > 100:
        return None, "Category is required and must be at most 100 characters."
    if severity not in VALID_SEVERITIES:
        return (
            None,
            f"Severity must be one of: {', '.join(VALID_SEVERITIES)}.",
        )
    if status not in VALID_STATUSES:
        return (
            None,
            f"Status must be one of: {', '.join(VALID_STATUSES)}.",
        )

    return {
        "title": title,
        "description": description,
        "category": category,
        "severity": severity,
        "status": status,
    }, None


def list_records(search="", category="", severity="", status="", user=None):
    """Fetch records ordered newest first, scoped to user ownership (admin sees all)."""
    query = Record.query.options(joinedload(Record.user))
    if user is not None and user.role != "admin":
        query = query.filter(Record.user_id == user.id)
    search_term = search.strip()
    if search_term:
        pattern = f"%{search_term}%"
        query = query.filter(
            or_(Record.title.ilike(pattern), Record.description.ilike(pattern))
        )
    if category.strip():
        query = query.filter(Record.category == category.strip())
    if severity.strip():
        query = query.filter(Record.severity == severity.strip())
    if status.strip():
        query = query.filter(Record.status == status.strip())
    return query.order_by(Record.created_at.desc(), Record.id.desc()).all()


def get_record(record_id):
    """Return a single Record with its owner loaded, or None."""
    return (
        Record.query.options(joinedload(Record.user))
        .filter(Record.id == record_id)
        .first()
    )


def create_record(user, cleaned_data):
    """Create a Record and log the action to Activity."""
    record = Record(user_id=user.id, **cleaned_data)
    db.session.add(record)
    db.session.flush()
    db.session.add(
        Activity(
            user_id=user.id,
            action="Record Created",
            description=(
                f"Created record '{record.title}' "
                f"({record.severity}, {record.status})."
            ),
        )
    )
    db.session.commit()
    return get_record(record.id)


def update_record(user, record, cleaned_data):
    """Update an existing Record and log the action to Activity."""
    record.title = cleaned_data["title"]
    record.description = cleaned_data["description"]
    record.category = cleaned_data["category"]
    record.severity = cleaned_data["severity"]
    record.status = cleaned_data["status"]
    db.session.add(
        Activity(
            user_id=user.id,
            action="Record Updated",
            description=(
                f"Updated record '{record.title}' "
                f"({record.severity}, {record.status})."
            ),
        )
    )
    db.session.commit()
    return get_record(record.id)


def delete_record(user, record):
    """Delete a Record and log the deletion to Activity."""
    title = record.title
    severity = record.severity
    db.session.delete(record)
    db.session.add(
        Activity(
            user_id=user.id,
            action="Record Deleted",
            description=f"Deleted record '{title}' ({severity}).",
        )
    )
    db.session.commit()
