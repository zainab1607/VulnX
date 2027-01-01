"""CVSS-based risk classification and aggregation across assets and assessments.

Severity tiers follow standard CVSS base score bands:
- Critical: 9.0 - 10.0
- High: 7.0 - 8.9
- Medium: 4.0 - 6.9
- Low: 0.1 - 3.9
- Informational: 0.0
- Unscored: missing CVSS score (never invented)
"""

from sqlalchemy.orm import joinedload

from ..models import Assessment, Asset, VulnerabilityFinding

RISK_LEVELS = ("Critical", "High", "Medium", "Low", "Informational", "Unscored")

RISK_COLORS = {
    "Critical": "#f26d7d",
    "High": "#f39c6b",
    "Medium": "#f0cb6e",
    "Low": "#67d9ec",
    "Informational": "#9e91fa",
    "Unscored": "#70819e",
}

RISK_RANK = {
    "Critical": 5,
    "High": 4,
    "Medium": 3,
    "Low": 2,
    "Unscored": 1,
    "Informational": 0,
    "None": -1,
}


def classify_risk_level(cvss_score):
    """Classify a numeric CVSS score (0.0-10.0) without inventing missing values."""
    if cvss_score is None:
        return "Unscored"
    try:
        score = float(cvss_score)
    except (TypeError, ValueError):
        return "Unscored"

    if score < 0.0 or score > 10.0:
        return "Unscored"
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score >= 0.1:
        return "Low"
    return "Informational"


def empty_severity_counts():
    return {level: 0 for level in RISK_LEVELS}


def compute_risk_metrics(findings):
    """Aggregate CVSS-based risk metrics for a collection of findings.

    Only active (non-Resolved) findings contribute to the current risk score.
    Missing CVSS scores are tracked as 'Unscored' and never replaced with
    synthetic numeric values.
    """
    all_counts = empty_severity_counts()
    active_counts = empty_severity_counts()
    active_scored = []
    active_unscored = 0
    resolved_count = 0

    for finding in findings:
        level = classify_risk_level(finding.cvss_score)
        all_counts[level] += 1

        if finding.status == "Resolved":
            resolved_count += 1
            continue

        active_counts[level] += 1
        if level == "Unscored":
            active_unscored += 1
        else:
            active_scored.append(float(finding.cvss_score))

    active_total = len(findings) - resolved_count
    if active_total == 0:
        return {
            "total_findings": len(findings),
            "active_findings": 0,
            "resolved_findings": resolved_count,
            "unscored_active": 0,
            "risk_score": 0.0,
            "risk_level": "None",
            "max_cvss": None,
            "average_cvss": None,
            "severity_counts": all_counts,
            "active_severity_counts": active_counts,
        }

    if not active_scored:
        # All active findings lack CVSS scores: do not invent a numeric risk score.
        return {
            "total_findings": len(findings),
            "active_findings": active_total,
            "resolved_findings": resolved_count,
            "unscored_active": active_unscored,
            "risk_score": None,
            "risk_level": "Unscored",
            "max_cvss": None,
            "average_cvss": None,
            "severity_counts": all_counts,
            "active_severity_counts": active_counts,
        }

    ordered_scores = sorted(active_scored, reverse=True)
    max_cvss = round(ordered_scores[0], 1)
    avg_cvss = round(sum(ordered_scores) / len(ordered_scores), 1)
    extra_exposure = min(20.0, sum(ordered_scores[1:]) * 0.6)
    risk_score = round(min(100.0, (max_cvss * 8.0) + extra_exposure), 1)

    return {
        "total_findings": len(findings),
        "active_findings": active_total,
        "resolved_findings": resolved_count,
        "unscored_active": active_unscored,
        "risk_score": risk_score,
        "risk_level": classify_risk_level(max_cvss),
        "max_cvss": max_cvss,
        "average_cvss": avg_cvss,
        "severity_counts": all_counts,
        "active_severity_counts": active_counts,
    }


def _scoped_assets(user):
    query = Asset.query.options(joinedload(Asset.owner)).order_by(Asset.name.asc())
    if user.role != "admin":
        query = query.filter(Asset.owner_id == user.id)
    return query.all()


def _scoped_assessments(user):
    query = (
        Assessment.query.options(
            joinedload(Assessment.asset),
            joinedload(Assessment.owner),
            joinedload(Assessment.findings),
        )
        .join(Asset, Assessment.asset_id == Asset.id)
        .order_by(Assessment.started_at.desc(), Assessment.id.desc())
    )
    if user.role != "admin":
        query = query.filter(Asset.owner_id == user.id)
    return query.all()


def _scoped_findings(user):
    query = (
        VulnerabilityFinding.query.options(
            joinedload(VulnerabilityFinding.asset),
            joinedload(VulnerabilityFinding.assessment),
        )
        .join(Asset, VulnerabilityFinding.asset_id == Asset.id)
        .order_by(VulnerabilityFinding.created_at.desc(), VulnerabilityFinding.id.desc())
    )
    if user.role != "admin":
        query = query.filter(Asset.owner_id == user.id)
    return query.all()


def _latest_completed_assessments_by_asset(assessments):
    """Map each asset_id to its most recent Completed assessment."""
    latest = {}
    for assessment in assessments:
        if assessment.status == "Completed" and assessment.asset_id not in latest:
            latest[assessment.asset_id] = assessment
    return latest


def _deduplicate_findings(findings):
    """Deduplicate findings by (asset_id, cve_id, port_number, affected_service)."""
    seen = set()
    unique = []
    for finding in findings:
        key = (
            finding.asset_id,
            finding.cve_id,
            finding.port_number,
            finding.affected_service,
        )
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique


def build_risk_overview(user):
    """Build complete risk dashboard data using each asset's latest completed scan.

    Using the latest completed assessment per asset prevents repeated historical
    scans of the same host from artificially inflating asset risk scores or
    duplicating active findings.
    """
    assets = _scoped_assets(user)
    assessments = _scoped_assessments(user)

    latest_by_asset = _latest_completed_assessments_by_asset(assessments)
    findings_by_asset = {}
    current_findings = []
    for asset in assets:
        latest_scan = latest_by_asset.get(asset.id)
        if latest_scan is not None:
            asset_findings = _deduplicate_findings(list(latest_scan.findings))
        else:
            asset_findings = []
        findings_by_asset[asset.id] = asset_findings
        current_findings.extend(asset_findings)

    overall = compute_risk_metrics(current_findings)
    counts = overall["severity_counts"]
    distribution = [
        {"label": level, "count": counts[level], "color": RISK_COLORS[level]}
        for level in RISK_LEVELS
    ]

    asset_risks = []
    for asset in assets:
        metrics = compute_risk_metrics(findings_by_asset.get(asset.id, []))
        asset_risks.append(
            {
                "asset_id": asset.id,
                "asset_name": asset.name,
                "target": asset.target,
                "asset_type": asset.asset_type,
                "environment": asset.environment,
                "is_authorized": bool(asset.is_authorized),
                "owner": asset.owner.full_name if asset.owner else "Unknown",
                **metrics,
            }
        )

    asset_risks.sort(
        key=lambda item: (
            -(item["risk_score"] if item["risk_score"] is not None else -0.5),
            -RISK_RANK.get(item["risk_level"], -1),
            -item["active_findings"],
            item["asset_name"].lower(),
        )
    )

    highest_risk_assets = [
        item for item in asset_risks if item["active_findings"] > 0
    ][:5]

    assessment_summaries = []
    for assessment in assessments:
        metrics = compute_risk_metrics(_deduplicate_findings(list(assessment.findings)))
        assessment_summaries.append(
            {
                "assessment_id": assessment.id,
                "asset_id": assessment.asset_id,
                "asset_name": assessment.asset.name if assessment.asset else "Removed Asset",
                "target": assessment.target,
                "status": assessment.status,
                "started_at": (
                    assessment.started_at.strftime("%d %b %Y, %H:%M")
                    if assessment.started_at
                    else ""
                ),
                **metrics,
            }
        )

    return {
        "summary": {
            "total_findings": overall["total_findings"],
            "active_findings": overall["active_findings"],
            "resolved_findings": overall["resolved_findings"],
            "unscored_active": overall["unscored_active"],
            "overall_risk_score": overall["risk_score"],
            "overall_risk_level": overall["risk_level"],
            "max_cvss": overall["max_cvss"],
            "average_cvss": overall["average_cvss"],
            "severity_counts": counts,
            "active_severity_counts": overall["active_severity_counts"],
            "assets_count": len(assets),
            "assessments_count": len(assessments),
        },
        "distribution": distribution,
        "asset_risks": asset_risks,
        "highest_risk_assets": highest_risk_assets,
        "assessment_summaries": assessment_summaries,
        "findings": current_findings,
    }
