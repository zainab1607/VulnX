"""Assessment history queries, enriched detail bundles, and scan comparison."""

from datetime import datetime, time, timedelta, timezone

from sqlalchemy import or_
from sqlalchemy.orm import joinedload

from ..models import Assessment, Asset
from .nmap_service import SCAN_PROFILES
from .recommendation_service import generate_recommendations
from .risk_service import RISK_LEVELS, classify_risk_level, compute_risk_metrics
from .vulnerability_service import can_access_asset, serialize_finding


class HistoryRequestError(ValueError):
    """Raised when a history or comparison request is invalid or unauthorized."""

    def __init__(self, message, status_code=400):
        super().__init__(message)
        self.status_code = status_code


def _format_dt(value):
    return value.strftime("%d %b %Y, %H:%M") if value else ""


def _duration_seconds(started_at, completed_at):
    if not started_at or not completed_at:
        return None
    start = (
        started_at.replace(tzinfo=timezone.utc)
        if started_at.tzinfo is None
        else started_at
    )
    end = (
        completed_at.replace(tzinfo=timezone.utc)
        if completed_at.tzinfo is None
        else completed_at
    )
    return max(0, int((end - start).total_seconds()))


def format_duration(seconds):
    if seconds is None:
        return "—"
    if seconds < 60:
        return f"{seconds}s"
    minutes, rem = divmod(seconds, 60)
    return f"{minutes}m {rem}s"


def _parse_iso_date(raw_value, field_name):
    cleaned = str(raw_value or "").strip()
    if not cleaned:
        return None
    try:
        return datetime.strptime(cleaned, "%Y-%m-%d").date()
    except ValueError as exc:
        raise HistoryRequestError(
            f"Invalid {field_name} date format. Use YYYY-MM-DD.", 400
        ) from exc


def serialize_history_item(assessment):
    """Build a complete history summary dictionary from a persisted Assessment."""
    ports = list(assessment.port_results) if assessment.port_results else []
    findings = list(assessment.findings) if assessment.findings else []
    open_ports = sum(1 for p in ports if p.state == "open")
    risk = compute_risk_metrics(findings)
    duration = _duration_seconds(assessment.started_at, assessment.completed_at)
    profile = SCAN_PROFILES.get(assessment.scan_profile, {})

    return {
        "id": assessment.id,
        "asset_id": assessment.asset_id,
        "asset_name": assessment.asset.name if assessment.asset else "Removed Asset",
        "asset_environment": assessment.asset.environment if assessment.asset else "",
        "target": assessment.target,
        "scan_profile": assessment.scan_profile,
        "scan_profile_label": profile.get("label", assessment.scan_profile),
        "status": assessment.status,
        "owner": assessment.owner.full_name if assessment.owner else "Unknown",
        "started_at": _format_dt(assessment.started_at),
        "started_date": (
            assessment.started_at.strftime("%Y-%m-%d") if assessment.started_at else ""
        ),
        "completed_at": _format_dt(assessment.completed_at),
        "duration_seconds": duration,
        "duration_label": format_duration(duration),
        "total_ports": len(ports),
        "open_ports": open_ports,
        "total_findings": risk["total_findings"],
        "active_findings": risk["active_findings"],
        "severity_counts": risk["severity_counts"],
        "risk_score": risk["risk_score"],
        "risk_level": risk["risk_level"],
        "max_cvss": risk["max_cvss"],
        "error_message": assessment.error_message or "",
    }


def list_assessment_history(
    user,
    search="",
    asset_id=None,
    status="",
    date_from="",
    date_to="",
):
    """Query persisted assessments scoped to user-owned assets (or all for admin)."""
    start_date = _parse_iso_date(date_from, "start")
    end_date = _parse_iso_date(date_to, "end")
    if start_date and end_date and start_date > end_date:
        raise HistoryRequestError(
            "Start date cannot be later than end date.", 400
        )

    query = (
        Assessment.query.options(
            joinedload(Assessment.asset),
            joinedload(Assessment.owner),
            joinedload(Assessment.port_results),
            joinedload(Assessment.findings),
        )
        .join(Asset, Assessment.asset_id == Asset.id)
    )

    if user.role != "admin":
        query = query.filter(Asset.owner_id == user.id)

    term = str(search or "").strip()
    if term:
        filters = [
            Asset.name.ilike(f"%{term}%"),
            Assessment.target.ilike(f"%{term}%"),
        ]
        numeric_term = term.lstrip("#")
        if numeric_term.isdigit():
            filters.append(Assessment.id == int(numeric_term))
        query = query.filter(or_(*filters))

    if asset_id is not None:
        query = query.filter(Assessment.asset_id == asset_id)

    if str(status or "").strip():
        query = query.filter(Assessment.status == str(status).strip())

    if start_date is not None:
        query = query.filter(
            Assessment.started_at >= datetime.combine(start_date, time.min)
        )
    if end_date is not None:
        next_day = end_date + timedelta(days=1)
        query = query.filter(
            Assessment.started_at < datetime.combine(next_day, time.min)
        )

    assessments = query.order_by(
        Assessment.started_at.desc(), Assessment.id.desc()
    ).all()
    return [serialize_history_item(item) for item in assessments]


def get_assessment_for_user(user, assessment_id):
    """Load an Assessment and enforce ownership or admin authorization."""
    assessment = (
        Assessment.query.options(
            joinedload(Assessment.asset),
            joinedload(Assessment.owner),
            joinedload(Assessment.port_results),
            joinedload(Assessment.findings),
        )
        .filter(Assessment.id == assessment_id)
        .first()
    )
    if assessment is None:
        raise HistoryRequestError("Assessment not found.", 404)
    if not can_access_asset(user, assessment.asset):
        raise HistoryRequestError(
            "You do not have permission to view this assessment.", 403
        )
    return assessment


def build_assessment_detail_bundle(user, assessment_id):
    """Build complete assessment details including risk classification and recommendations."""
    assessment = get_assessment_for_user(user, assessment_id)
    summary = serialize_history_item(assessment)
    findings_list = list(assessment.findings) if assessment.findings else []
    risk_metrics = compute_risk_metrics(findings_list)
    recommendations = generate_recommendations(user=user, findings=findings_list)

    peers = (
        Assessment.query.filter(
            Assessment.asset_id == assessment.asset_id,
            Assessment.id != assessment.id,
        )
        .order_by(Assessment.started_at.desc(), Assessment.id.desc())
        .all()
    )

    return {
        "assessment": assessment,
        "summary": summary,
        "risk": risk_metrics,
        "findings": [serialize_finding(f, user=user) for f in findings_list],
        "recommendations": recommendations,
        "peer_assessments": [
            {
                "id": p.id,
                "started_at": _format_dt(p.started_at),
                "status": p.status,
            }
            for p in peers
        ],
    }


def _port_snapshot(port):
    return {
        "port_number": port.port_number,
        "protocol": port.protocol,
        "state": port.state,
        "service": port.service,
        "product": port.product,
        "version": port.version,
        "extra_info": port.extra_info,
        "full_version": port.full_version,
    }


def _finding_key(finding):
    return (finding.cve_id, finding.port_number, finding.affected_service)


def _finding_snapshot(finding):
    return {
        "id": finding.id,
        "cve_id": finding.cve_id,
        "title": finding.title,
        "port_number": finding.port_number,
        "affected_service": finding.affected_service,
        "affected_version": finding.affected_version,
        "cvss_score": finding.cvss_score,
        "risk_level": classify_risk_level(finding.cvss_score),
        "severity": finding.severity,
        "status": finding.status,
        "remediation": finding.remediation,
    }


def compare_assessments(user, baseline_id, current_id):
    """Compare two persisted assessments of the same asset."""
    try:
        base_id = int(baseline_id)
        curr_id = int(current_id)
    except (TypeError, ValueError) as exc:
        raise HistoryRequestError(
            "Select two valid assessments to compare.", 400
        ) from exc

    if base_id == curr_id:
        raise HistoryRequestError(
            "Select two different assessments to compare.", 400
        )

    baseline = get_assessment_for_user(user, base_id)
    current = get_assessment_for_user(user, curr_id)

    if baseline.asset_id != current.asset_id:
        raise HistoryRequestError(
            "Both assessments must belong to the same asset to compare scan changes.",
            400,
        )

    # 1. Compare discovered ports & service versions
    base_ports = {
        (p.port_number, p.protocol.lower()): p for p in baseline.port_results
    }
    curr_ports = {
        (p.port_number, p.protocol.lower()): p for p in current.port_results
    }

    new_ports = []
    removed_ports = []
    changed_services = []
    unchanged_ports = []

    for key in sorted(set(base_ports.keys()) | set(curr_ports.keys())):
        b_port = base_ports.get(key)
        c_port = curr_ports.get(key)
        if b_port is None and c_port is not None:
            new_ports.append(_port_snapshot(c_port))
        elif c_port is None and b_port is not None:
            removed_ports.append(_port_snapshot(b_port))
        else:
            b_snap = _port_snapshot(b_port)
            c_snap = _port_snapshot(c_port)
            changed = (
                b_snap["state"] != c_snap["state"]
                or b_snap["service"] != c_snap["service"]
                or b_snap["full_version"] != c_snap["full_version"]
            )
            if changed:
                changed_services.append(
                    {
                        "port_number": c_snap["port_number"],
                        "protocol": c_snap["protocol"],
                        "before": b_snap,
                        "after": c_snap,
                    }
                )
            else:
                unchanged_ports.append(c_snap)

    # 2. Compare vulnerability findings & severity changes
    base_findings = {_finding_key(f): f for f in baseline.findings}
    curr_findings = {_finding_key(f): f for f in current.findings}

    new_findings = []
    resolved_findings = []
    severity_changes = []
    unchanged_findings = []

    for key in sorted(
        set(base_findings.keys()) | set(curr_findings.keys()),
        key=lambda item: (item[0], item[1] or 0, item[2]),
    ):
        b_f = base_findings.get(key)
        c_f = curr_findings.get(key)
        if b_f is None and c_f is not None:
            new_findings.append(_finding_snapshot(c_f))
        elif c_f is None and b_f is not None:
            snap = _finding_snapshot(b_f)
            snap["resolution_reason"] = "No longer detected in newer scan"
            resolved_findings.append(snap)
        else:
            b_snap = _finding_snapshot(b_f)
            c_snap = _finding_snapshot(c_f)
            if b_snap["status"] != "Resolved" and c_snap["status"] == "Resolved":
                c_snap["resolution_reason"] = "Marked Resolved"
                resolved_findings.append(c_snap)
            elif (
                b_snap["risk_level"] != c_snap["risk_level"]
                or b_snap["cvss_score"] != c_snap["cvss_score"]
            ):
                severity_changes.append(
                    {
                        "cve_id": c_snap["cve_id"],
                        "title": c_snap["title"],
                        "port_number": c_snap["port_number"],
                        "affected_service": c_snap["affected_service"],
                        "before_risk_level": b_snap["risk_level"],
                        "after_risk_level": c_snap["risk_level"],
                        "before_cvss": b_snap["cvss_score"],
                        "after_cvss": c_snap["cvss_score"],
                        "status": c_snap["status"],
                    }
                )
            else:
                unchanged_findings.append(c_snap)

    # 3. Overall risk score & severity deltas
    base_risk = compute_risk_metrics(list(baseline.findings))
    curr_risk = compute_risk_metrics(list(current.findings))

    if base_risk["risk_score"] is not None and curr_risk["risk_score"] is not None:
        risk_delta = round(curr_risk["risk_score"] - base_risk["risk_score"], 1)
        if risk_delta > 0:
            risk_trend = "Increased"
        elif risk_delta < 0:
            risk_trend = "Decreased"
        else:
            risk_trend = "Unchanged"
    else:
        risk_delta = None
        risk_trend = "Unscored"

    severity_deltas = {
        level: curr_risk["severity_counts"][level] - base_risk["severity_counts"][level]
        for level in RISK_LEVELS
    }

    return {
        "asset": {
            "id": baseline.asset.id,
            "name": baseline.asset.name,
            "target": baseline.asset.target,
            "environment": baseline.asset.environment,
        },
        "baseline": serialize_history_item(baseline),
        "current": serialize_history_item(current),
        "risk_comparison": {
            "baseline_score": base_risk["risk_score"],
            "current_score": curr_risk["risk_score"],
            "score_delta": risk_delta,
            "trend": risk_trend,
            "baseline_level": base_risk["risk_level"],
            "current_level": curr_risk["risk_level"],
            "baseline_max_cvss": base_risk["max_cvss"],
            "current_max_cvss": curr_risk["max_cvss"],
            "severity_deltas": severity_deltas,
        },
        "ports": {
            "new": new_ports,
            "removed": removed_ports,
            "changed": changed_services,
            "unchanged": unchanged_ports,
        },
        "findings": {
            "new": new_findings,
            "resolved": resolved_findings,
            "severity_changed": severity_changes,
            "unchanged": unchanged_findings,
        },
        "summary_counts": {
            "new_ports": len(new_ports),
            "removed_ports": len(removed_ports),
            "changed_services": len(changed_services),
            "unchanged_ports": len(unchanged_ports),
            "new_findings": len(new_findings),
            "resolved_findings": len(resolved_findings),
            "severity_changes": len(severity_changes),
            "unchanged_findings": len(unchanged_findings),
        },
    }
