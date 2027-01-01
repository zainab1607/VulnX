"""Build live security dashboard analytics directly from persisted SQLite models."""

from datetime import datetime, time, timedelta, timezone

from sqlalchemy import func, inspect
from sqlalchemy.orm import joinedload

from .extensions import db
from .models import Activity, Assessment, Asset, PortResult, Record, VulnerabilityFinding
from .services.history_service import list_assessment_history
from .services.risk_service import (
    RISK_COLORS,
    RISK_LEVELS,
    build_risk_overview,
    classify_risk_level,
    empty_severity_counts,
)


def display_time(value):
    return value.strftime("%d %b %Y, %H:%M") if value else ""


def chart_series(daily_counts, today):
    """Group assessment dates into 7-day and 4-week chart series."""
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


def _severity_distribution(counts):
    return [
        {"label": level, "value": counts.get(level, 0), "color": RISK_COLORS[level]}
        for level in RISK_LEVELS
    ]


def _kpi_cards(
    total_assets,
    authorized_assets,
    total_assessments,
    completed_assessments,
    open_ports,
    total_findings,
    active_findings,
):
    return [
        {
            "label": "Registered assets",
            "value": total_assets,
            "detail": f"{authorized_assets} authorized for scanning",
            "icon": "assets",
            "href": "/assets",
        },
        {
            "label": "Network assessments",
            "value": total_assessments,
            "detail": f"{completed_assessments} completed scans",
            "icon": "assessments",
            "href": "/assessments",
        },
        {
            "label": "Discovered open ports",
            "value": open_ports,
            "detail": "Across saved assessments",
            "icon": "ports",
            "href": "/history",
        },
        {
            "label": "Vulnerability findings",
            "value": total_findings,
            "detail": f"{active_findings} active · {max(0, total_findings - active_findings)} resolved",
            "icon": "findings",
            "href": "/findings",
        },
    ]


def empty_dashboard(today, is_sample=True):
    """Return a clean zero-count dashboard view with no fabricated statistics."""
    zero_counts = empty_severity_counts()
    return {
        "is_sample": is_sample,
        "sign_in_required": is_sample,
        "metrics": _kpi_cards(0, 0, 0, 0, 0, 0, 0),
        "summary": {
            "total_assets": 0,
            "authorized_assets": 0,
            "total_assessments": 0,
            "completed_assessments": 0,
            "open_ports": 0,
            "total_findings": 0,
            "active_findings": 0,
            "resolved_findings": 0,
            "overall_risk_level": "None",
            "max_cvss": None,
            "severity_counts": zero_counts,
        },
        "severity_distribution": _severity_distribution(zero_counts),
        **chart_series({}, today),
        "asset_risks": [],
        "recent_assessments": [],
        "latest_findings": [],
        "records": [],
        "activity": [],
    }


def get_dashboard(authenticated=True, user=None):
    """Aggregate real SQLite security analytics for the authenticated user."""
    today = datetime.now(timezone.utc).date()
    if not authenticated or user is None or not getattr(user, "is_authenticated", False):
        return empty_dashboard(today, is_sample=True)

    inspector = inspect(db.engine)
    required_tables = (
        "users",
        "records",
        "activities",
        "assets",
        "assessments",
        "port_results",
        "vulnerability_findings",
    )
    if not all(inspector.has_table(name) for name in required_tables):
        return empty_dashboard(today, is_sample=False)

    is_admin = getattr(user, "role", "user") == "admin"

    # Assets
    asset_query = Asset.query
    if not is_admin:
        asset_query = asset_query.filter(Asset.owner_id == user.id)
    total_assets = asset_query.count()
    authorized_assets = asset_query.filter(Asset.is_authorized.is_(True)).count()

    # Assessments & Open Ports
    assess_query = Assessment.query.join(Asset, Assessment.asset_id == Asset.id)
    port_query = (
        PortResult.query.join(Assessment, PortResult.assessment_id == Assessment.id)
        .join(Asset, Assessment.asset_id == Asset.id)
    )
    if not is_admin:
        assess_query = assess_query.filter(Asset.owner_id == user.id)
        port_query = port_query.filter(Asset.owner_id == user.id)

    total_assessments = assess_query.count()
    completed_assessments = assess_query.filter(Assessment.status == "Completed").count()
    open_ports = port_query.filter(PortResult.state == "open").count()

    # Assessment activity trend over the last 28 days (real Assessment.started_at rows)
    start = datetime.combine(today - timedelta(days=27), time.min)
    end = datetime.combine(today + timedelta(days=1), time.min)
    trend_query = (
        db.session.query(func.date(Assessment.started_at), func.count(Assessment.id))
        .join(Asset, Assessment.asset_id == Asset.id)
        .filter(Assessment.started_at >= start, Assessment.started_at < end)
    )
    if not is_admin:
        trend_query = trend_query.filter(Asset.owner_id == user.id)
    trend_rows = trend_query.group_by(func.date(Assessment.started_at)).all()
    daily_assessments = {
        datetime.strptime(day, "%Y-%m-%d").date(): count
        for day, count in trend_rows
        if day
    }

    # Risk & Findings overview (reusing Stage 5 risk service)
    risk_overview = build_risk_overview(user)
    risk_summary = risk_overview["summary"]
    severity_counts = risk_summary["severity_counts"]

    # Recent Assessments (latest 5)
    recent_assessments = list_assessment_history(user=user)[:5]

    # Latest Findings (latest 5)
    findings_query = (
        VulnerabilityFinding.query.options(
            joinedload(VulnerabilityFinding.asset),
            joinedload(VulnerabilityFinding.assessment),
        )
        .join(Asset, VulnerabilityFinding.asset_id == Asset.id)
    )
    if not is_admin:
        findings_query = findings_query.filter(Asset.owner_id == user.id)
    latest_finding_rows = (
        findings_query.order_by(
            VulnerabilityFinding.created_at.desc(), VulnerabilityFinding.id.desc()
        )
        .limit(5)
        .all()
    )
    latest_findings = [
        {
            "id": f.id,
            "assessment_id": f.assessment_id,
            "cve_id": f.cve_id,
            "title": f.title,
            "asset_name": f.asset.name if f.asset else "Removed Asset",
            "affected_service": f.affected_service,
            "port_number": f.port_number,
            "cvss_score": f.cvss_score,
            "risk_level": classify_risk_level(f.cvss_score),
            "status": f.status,
            "created": display_time(f.created_at),
        }
        for f in latest_finding_rows
    ]

    # Recent Workspace Records & Activity (scoped to user ownership; admin sees all)
    record_query = Record.query.options(joinedload(Record.user))
    if not is_admin:
        record_query = record_query.filter(Record.user_id == user.id)
    recent_records = (
        record_query.order_by(Record.created_at.desc(), Record.id.desc())
        .limit(5)
        .all()
    )
    activity_query = Activity.query.options(joinedload(Activity.user))
    if not is_admin:
        activity_query = activity_query.filter(Activity.user_id == user.id)
    recent_activity = (
        activity_query.order_by(Activity.timestamp.desc(), Activity.id.desc())
        .limit(6)
        .all()
    )

    return {
        "is_sample": False,
        "sign_in_required": False,
        "metrics": _kpi_cards(
            total_assets,
            authorized_assets,
            total_assessments,
            completed_assessments,
            open_ports,
            risk_summary["total_findings"],
            risk_summary["active_findings"],
        ),
        "summary": {
            "total_assets": total_assets,
            "authorized_assets": authorized_assets,
            "total_assessments": total_assessments,
            "completed_assessments": completed_assessments,
            "open_ports": open_ports,
            "total_findings": risk_summary["total_findings"],
            "active_findings": risk_summary["active_findings"],
            "resolved_findings": risk_summary["resolved_findings"],
            "overall_risk_level": risk_summary["overall_risk_level"],
            "max_cvss": risk_summary["max_cvss"],
            "severity_counts": severity_counts,
        },
        "severity_distribution": _severity_distribution(severity_counts),
        **chart_series(daily_assessments, today),
        "asset_risks": risk_overview["asset_risks"][:6],
        "recent_assessments": recent_assessments,
        "latest_findings": latest_findings,
        "records": [
            {
                "title": record.title,
                "category": record.category,
                "severity": record.severity,
                "owner": record.user.full_name if record.user else "Unknown",
                "status": record.status,
                "created": display_time(record.created_at),
            }
            for record in recent_records
        ],
        "activity": [
            {
                "title": entry.description,
                "person": entry.user.full_name if entry.user else "Unknown",
                "time": display_time(entry.timestamp),
                "kind": entry.action,
            }
            for entry in recent_activity
        ],
    }
