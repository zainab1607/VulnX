"""Build the dashboard view from existing database models."""

from datetime import datetime, time, timedelta, timezone

from sqlalchemy import func, inspect
from sqlalchemy.orm import joinedload

from .extensions import db
from .models import Activity, Record, User


def display_time(value):
    return value.strftime("%d %b %Y, %H:%M")


def chart_series(daily_counts, today):
    """Group record creation dates into the two chart periods."""
    days = [today - timedelta(days=offset) for offset in range(6, -1, -1)]
    weeks = [today - timedelta(days=offset) for offset in range(27, -1, -7)]
    return {
        "weekly": {
            "labels": [day.strftime("%a") for day in days],
            "values": [daily_counts.get(day, 0) for day in days],
        },
        "monthly": {
            "labels": [day.strftime("%d %b") for day in weeks],
            "values": [
                sum(daily_counts.get(day + timedelta(days=i), 0) for i in range(7))
                for day in weeks
            ],
        },
    }


def status_items(counts):
    return [
        {"label": "Open", "value": counts.get("Open", 0), "color": "#67d9ec"},
        {"label": "In Progress", "value": counts.get("In Progress", 0), "color": "#9e91fa"},
        {"label": "Completed", "value": counts.get("Resolved", 0), "color": "#70819e"},
    ]


def metrics(projects, records, members, completed):
    return [
        {"label": "Total projects", "value": projects, "detail": "Distinct record categories", "icon": "projects"},
        {"label": "Total records", "value": records, "detail": "All workspace records", "icon": "tasks"},
        {"label": "Members", "value": members, "detail": "Registered members", "icon": "members"},
        {"label": "Completed", "value": completed, "detail": "Resolved records", "icon": "completed"},
    ]


def sample_dashboard(today):
    """Provide a display-only example when the database contains no data."""
    dates = [today - timedelta(days=i) for i in range(28)]
    daily = {day: (index % 4) + 1 for index, day in enumerate(dates)}
    return {
        "is_sample": True,
        "metrics": metrics(3, 70, 4, 31),
        "status": status_items({"Open": 24, "In Progress": 15, "Resolved": 31}),
        **chart_series(daily, today),
        "records": [
            {"title": "Campus Portal", "category": "Web", "owner": "Ayesha Khan", "status": "Open", "created": "Sample"},
            {"title": "Library Catalogue", "category": "Library", "owner": "Ali Raza", "status": "In Progress", "created": "Sample"},
            {"title": "Event Planner", "category": "Events", "owner": "Sara Ahmed", "status": "Completed", "created": "Sample"},
        ],
        "activity": [
            {"title": "Record updated", "person": "Ayesha Khan", "time": "Sample", "kind": "Update"},
            {"title": "Record completed", "person": "Sara Ahmed", "time": "Sample", "kind": "Completed"},
        ],
    }


def get_dashboard():
    today = datetime.now(timezone.utc).date()
    # A new installation may not have run init-db yet.
    inspector = inspect(db.engine)
    if not any(inspector.has_table(name) for name in ("users", "records", "activities")):
        return sample_dashboard(today)

    record_count = db.session.query(func.count(Record.id)).scalar()
    member_count = db.session.query(func.count(User.id)).scalar()
    activity_count = db.session.query(func.count(Activity.id)).scalar()
    if not any((record_count, member_count, activity_count)):
        return sample_dashboard(today)

    counts = dict(db.session.query(Record.status, func.count(Record.id)).group_by(Record.status).all())
    project_count = db.session.query(func.count(func.distinct(Record.category))).scalar()
    recent_records = Record.query.options(joinedload(Record.user)).order_by(
        Record.created_at.desc(), Record.id.desc()
    ).limit(6).all()
    recent_activity = Activity.query.options(joinedload(Activity.user)).order_by(
        Activity.timestamp.desc(), Activity.id.desc()
    ).limit(5).all()

    start = datetime.combine(today - timedelta(days=27), time.min)
    end = datetime.combine(today + timedelta(days=1), time.min)
    rows = db.session.query(func.date(Record.created_at), func.count(Record.id)).filter(
        Record.created_at >= start, Record.created_at < end
    ).group_by(func.date(Record.created_at)).all()
    daily = {datetime.strptime(day, "%Y-%m-%d").date(): count for day, count in rows}

    return {
        "is_sample": False,
        "metrics": metrics(project_count, record_count, member_count, counts.get("Resolved", 0)),
        "status": status_items(counts),
        **chart_series(daily, today),
        "records": [
            {"title": record.title, "category": record.category,
             "owner": record.user.full_name if record.user else "Unknown",
             "status": "Completed" if record.status == "Resolved" else record.status,
             "created": display_time(record.created_at)}
            for record in recent_records
        ],
        "activity": [
            {"title": entry.description, "person": entry.user.full_name if entry.user else "Unknown",
             "time": display_time(entry.timestamp), "kind": entry.action}
            for entry in recent_activity
        ],
    }
