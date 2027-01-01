"""Actionable security recommendations generated from stored vulnerability findings."""

from .risk_service import RISK_RANK, classify_risk_level
from .vulnerability_service import can_access_asset, list_findings

PRIORITY_BY_RISK = {
    "Critical": "P1 - Immediate",
    "High": "P2 - High",
    "Medium": "P3 - Medium",
    "Low": "P4 - Low",
    "Informational": "P5 - Informational",
    "Unscored": "Review Required",
}

PRIORITY_ORDER = {
    "P1 - Immediate": 6,
    "P2 - High": 5,
    "P3 - Medium": 4,
    "Review Required": 3,
    "P4 - Low": 2,
    "P5 - Informational": 1,
    "Completed": 0,
}


def determine_priority(risk_level, status):
    """Map risk level and remediation status to a clear action priority."""
    if status == "Resolved":
        return "Completed"
    return PRIORITY_BY_RISK.get(risk_level, "Review Required")


def build_recommendation_item(finding, user=None):
    """Convert a stored VulnerabilityFinding into a structured security recommendation."""
    risk_level = classify_risk_level(finding.cvss_score)
    priority = determine_priority(risk_level, finding.status)
    cve_id = finding.cve_id if finding.cve_id else None
    port_text = f" on TCP port {finding.port_number}" if finding.port_number else ""
    version_text = (
        f" ({finding.affected_version})"
        if finding.affected_version and finding.affected_version != "Not detected"
        else ""
    )

    issue_context = (
        f"Detected service '{finding.affected_service}'{version_text}{port_text}. "
        f"{finding.description}"
    )

    return {
        "finding_id": finding.id,
        "assessment_id": finding.assessment_id,
        "asset_id": finding.asset_id,
        "asset_name": finding.asset.name if finding.asset else "Removed Asset",
        "asset_target": finding.asset.target if finding.asset else "",
        "title": finding.title,
        "cve_id": cve_id,
        "affected_service": finding.affected_service,
        "affected_version": finding.affected_version,
        "port_number": finding.port_number,
        "cvss_score": finding.cvss_score,
        "cvss_version": finding.cvss_version or "",
        "cvss_vector": finding.cvss_vector or "",
        "verification_status": finding.verification_status or "Potential",
        "risk_level": risk_level,
        "explanation": issue_context,
        "remediation": finding.remediation,
        "priority": priority,
        "status": finding.status,
        "source": finding.source,
        "can_manage": can_access_asset(user, finding.asset) if user else False,
    }


def generate_recommendations(
    user,
    findings=None,
    risk_level="",
    priority="",
    status="",
    asset_id=None,
):
    """Generate prioritized security recommendations solely from stored findings."""
    source_findings = (
        findings
        if findings is not None
        else list_findings(user=user, asset_id=asset_id, status=status)
    )

    items = [build_recommendation_item(finding, user=user) for finding in source_findings]

    if risk_level.strip():
        items = [item for item in items if item["risk_level"] == risk_level.strip()]
    if priority.strip():
        items = [item for item in items if item["priority"] == priority.strip()]
    if status.strip():
        items = [item for item in items if item["status"] == status.strip()]
    if asset_id is not None:
        items = [item for item in items if item["asset_id"] == asset_id]

    items.sort(
        key=lambda item: (
            -PRIORITY_ORDER.get(item["priority"], 0),
            -RISK_RANK.get(item["risk_level"], -1),
            -(item["cvss_score"] if item["cvss_score"] is not None else -1.0),
            item["finding_id"],
        )
    )
    return items
